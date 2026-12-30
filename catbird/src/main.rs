//! Catbird Nest - ATProto BFF Gateway
//!
//! A Backend-for-Frontend (BFF) gateway that acts as a confidential OAuth client
//! for the AT Protocol. This gateway:
//!
//! - Handles OAuth authentication with ATProto PDS servers
//! - Manages user sessions and token refresh
//! - Proxies XRPC requests to the user's PDS
//! - Enriches responses (e.g., handling blocked posts)
//!
//! The iOS app communicates only with this gateway, never directly with the PDS.

#![cfg_attr(not(test), forbid(unsafe_code))]

use axum::{middleware as axum_mw, routing::get, Router};
use catbird::{config, metrics, middleware, routes, services};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "catbird=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!(
        "Starting Catbird Nest Gateway v{}",
        env!("CARGO_PKG_VERSION")
    );

    // Load configuration
    let app_config = config::AppConfig::load().map_err(|e| {
        tracing::error!("Failed to load configuration: {}", e);
        anyhow::anyhow!("Configuration error: {}", e)
    })?;

    tracing::info!(
        "Configuration loaded. Server will listen on {}:{}",
        app_config.server.host,
        app_config.server.port
    );

    // Initialize application state
    let mut state = config::AppState::new(app_config.clone()).await?;

    if let Some(push_db) = state.push_db.as_ref() {
        sqlx::migrate!("./migrations").run(push_db).await?;
        state.init_push_services().await?;
    }

    let state = Arc::new(state);
    tracing::info!(
        "Connected to Redis at {}",
        config::redact_redis_url(&app_config.redis.url)
    );

    // Reconcile session indexes for pre-existing sessions in the background.
    // Health endpoints and listener bind immediately; /ready reflects reconciliation state
    // and background workers wait on session_index_readiness.
    // If reconciliation is truncated or encounters errors, re-arms periodically on a timer.
    let recon_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            match recon_state.reconcile_session_indexes().await {
                Ok(outcome) => {
                    if outcome.is_complete && outcome.failed == 0 {
                        tracing::info!(
                            reconciled = outcome.reconciled,
                            "Session index reconciliation fully completed"
                        );
                        break;
                    }
                    tracing::warn!(
                        reconciled = outcome.reconciled,
                        failed = outcome.failed,
                        "Session index reconciliation incomplete or had failures; will retry on timer"
                    );
                }
                Err(err) => {
                    tracing::error!(error = %err, "Failed during background session index reconciliation; will retry on timer");
                }
            }
            interval.tick().await;
        }
    });
    // Register Prometheus metrics
    metrics::register_metrics();
    tracing::info!("Prometheus metrics registered");

    if let Some(push) = state.push.clone() {
        push.spawn_worker(state.clone());
    }

    // Retries upstream grant revocations that failed during logout (sealed, bounded jobs).
    services::revocation::spawn_retry_worker(state.clone());
    services::logout_cleanup::spawn_cleanup_worker(state.clone());

    let chat_gate_open = state.config.push.is_chat_poll_release_gate_open();
    metrics::set_chat_poll_enabled_metric(chat_gate_open);

    if state.config.push.chat_poll_enabled {
        if chat_gate_open {
            tracing::warn!("CHAT POLL IS ENABLED via configuration and release gate is OPEN");
            if let Some(push_db) = state.push_db.clone() {
                let chat_poll = services::chat_poll::ChatPollService::new(push_db);
                chat_poll.spawn(state.clone());
                tracing::info!("Chat poll service started");
            }
        } else {
            tracing::error!(
                "CHAT POLL is enabled in config (chat_poll_enabled=true), but independent release gate is CLOSED (NEST_CHAT_POLL_RELEASE_GATE != 'open'). Service will NOT start."
            );
        }
    } else {
        tracing::info!("Chat poll is disabled by default (security gate closed)");
    }
    // Start background task to update active sessions gauge
    let metrics_state = state.clone();
    let key_prefix = app_config.redis.key_prefix.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            match count_active_sessions(&metrics_state.redis, &key_prefix).await {
                Ok(count) => metrics::set_active_sessions(count as f64),
                Err(e) => tracing::warn!("Failed to count active sessions: {}", e),
            }
        }
    });

    // Build CORS layer
    let cors = build_cors_layer(&app_config.server.allowed_origins)?;

    // Start admin metrics server on internal-only port
    let admin_port = app_config.server.admin_port;
    tokio::spawn(async move {
        let admin_app = Router::new().route("/metrics", get(metrics::metrics_handler));
        let admin_addr = SocketAddr::from(([127, 0, 0, 1], admin_port));
        tracing::info!("Admin metrics listening on http://{}", admin_addr);
        let listener = tokio::net::TcpListener::bind(admin_addr)
            .await
            .expect("Failed to bind admin metrics port");
        axum::serve(listener, admin_app)
            .await
            .expect("Admin metrics server failed");
    });

    // Build the router
    let app = Router::new()
        // Health endpoints
        .route("/health", get(routes::health::health_check))
        .route("/ready", get(routes::health::readiness_check))
        .route("/live", get(routes::health::liveness_check))
        // ATProto routes (auth + xrpc proxy)
        .merge(routes::atproto::create_router(state.clone()))
        // Global middleware
        .layer(TraceLayer::new_for_http())
        .layer(axum_mw::from_fn(middleware::request_id_middleware))
        .layer(cors)
        .with_state(state);

    // Start the server
    let addr = SocketAddr::from((
        app_config
            .server
            .host
            .parse::<std::net::IpAddr>()
            .unwrap_or([127, 0, 0, 1].into()),
        app_config.server.port,
    ));

    tracing::info!("Listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    // A token refresh still in flight must be stored before the process exits: once the
    // authorization server has consumed the old refresh token, losing the new one costs the
    // account its session (`services::session_refresh`).
    let unfinished =
        services::session_refresh::finish_detached_work(std::time::Duration::from_secs(20)).await;
    if unfinished > 0 {
        tracing::warn!(
            unfinished,
            "Exiting with session reads still in flight; a refresh among them may be lost"
        );
    }

    Ok(())
}

/// Build the HTTP CORS layer from configured allowed origins.
///
/// In debug builds, an empty allowlist logs a warning and installs `CorsLayer::permissive()`
/// for local development convenience. In release builds, an empty allowlist fails closed.
fn build_cors_layer(allowed_origins: &[String]) -> anyhow::Result<CorsLayer> {
    #[cfg(debug_assertions)]
    {
        build_cors_layer_with_policy(allowed_origins, false)
    }
    #[cfg(not(debug_assertions))]
    {
        build_cors_layer_with_policy(allowed_origins, true)
    }
}

fn build_cors_layer_with_policy(
    allowed_origins: &[String],
    require_non_empty: bool,
) -> anyhow::Result<CorsLayer> {
    let origins = config::validate_allowed_origins(allowed_origins, require_non_empty)
        .map_err(|e| anyhow::anyhow!("Invalid CORS configuration: {e}"))?;

    if origins.is_empty() {
        if require_non_empty {
            anyhow::bail!(
                "server.allowed_origins must not be empty in release builds; \
                 configure explicit origins via CATBIRD__SERVER__ALLOWED_ORIGINS"
            );
        }
        tracing::warn!(
            "server.allowed_origins is empty; enabling permissive CORS for debug build only"
        );
        return Ok(CorsLayer::permissive());
    }

    Ok(CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::DELETE,
            axum::http::Method::PUT,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::HeaderName::from_static("accept-signature"),
            axum::http::HeaderName::from_static("atproto-accept-labelers"),
            axum::http::HeaderName::from_static("atproto-proxy"),
            axum::http::HeaderName::from_static("atproto-space-credential"),
            axum::http::HeaderName::from_static("atproto-space-audience"),
            axum::http::HeaderName::from_static("signature-input"),
            axum::http::HeaderName::from_static("signature"),
            axum::http::HeaderName::from_static("catbird-chat-read"),
            axum::http::HeaderName::from_static("catbird-chat-read-signature"),
            axum::http::HeaderName::from_static("catbird-partridge-write"),
            axum::http::HeaderName::from_static("catbird-partridge-write-signature"),
            axum::http::HeaderName::from_static("catbird-partridge-key-proof"),
            axum::http::HeaderName::from_static("catbird-partridge-revocation-proof"),
            axum::http::HeaderName::from_static("catbird-require-erasure-completion"),
            axum::http::HeaderName::from_static("x-catbird-chat-device-id"),
            axum::http::HeaderName::from_static("x-catbird-device-id"),
            axum::http::HeaderName::from_static("x-catbird-request-id"),
        ])
        .expose_headers([
            axum::http::HeaderName::from_static("atproto-space-commit"),
            axum::http::HeaderName::from_static("atproto-space-record"),
            axum::http::HeaderName::from_static("signature-input"),
            axum::http::HeaderName::from_static("signature"),
            axum::http::header::RETRY_AFTER,
        ]))
}

/// Wait for SIGTERM or CTRL+C for graceful shutdown
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    tokio::select! {
        _ = ctrl_c => tracing::info!("Received CTRL+C, shutting down gracefully..."),
        _ = sigterm.recv() => tracing::info!("Received SIGTERM, shutting down gracefully..."),
    }
}

/// Count active sessions in Redis by scanning session keys
async fn count_active_sessions(
    redis: &redis::aio::ConnectionManager,
    key_prefix: &str,
) -> Result<usize, redis::RedisError> {
    let pattern = format!("{}session:*", key_prefix);
    let mut conn = redis.clone();
    let mut count = 0usize;
    let mut cursor: u64 = 0;
    loop {
        let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(100)
            .query_async(&mut conn)
            .await?;
        count += keys.len();
        cursor = next_cursor;
        if cursor == 0 {
            break;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt;

    fn test_router_with_cors(cors: CorsLayer) -> Router {
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .layer(cors)
    }

    #[tokio::test]
    async fn test_debug_cors_layer_explicitly_allows_empty_allowlist_permissively() {
        let cors = build_cors_layer_with_policy(&[], false)
            .expect("debug policy should allow empty allowlist with permissive CORS");
        let app = test_router_with_cors(cors);

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/health")
                    .header(header::ORIGIN, "https://local-dev.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
    }

    #[tokio::test]
    async fn test_release_cors_layer_accepts_supported_exact_origins_and_rejects_others() {
        let configured = vec![
            "https://catbird.blue".to_string(),
            " https://app.catbird.blue ".to_string(),
            "http://localhost:3000".to_string(),
        ];
        let cors = build_cors_layer_with_policy(&configured, true)
            .expect("release policy should accept valid exact origins");
        let app = test_router_with_cors(cors);

        for allowed in [
            "https://catbird.blue",
            "https://app.catbird.blue",
            "http://localhost:3000",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/health")
                        .header(header::ORIGIN, allowed)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .and_then(|v| v.to_str().ok()),
                Some(allowed),
                "expected exact origin {allowed} to be reflected in Access-Control-Allow-Origin"
            );
        }

        // Preflight OPTIONS request for a supported exact origin with Catbird headers
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/health")
                    .header(header::ORIGIN, "https://catbird.blue")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(
                        header::ACCESS_CONTROL_REQUEST_HEADERS,
                        "authorization, atproto-proxy, x-catbird-request-id",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::OK);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://catbird.blue")
        );

        // Non-allowlisted origins must not receive Access-Control-Allow-Origin
        for disallowed in [
            "https://evil.example",
            "https://catbird.blue.evil.example",
            "http://catbird.blue",
            "https://catbird.blue:8443",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/health")
                        .header(header::ORIGIN, disallowed)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_none(),
                "disallowed origin {disallowed} must not receive Access-Control-Allow-Origin"
            );
        }
    }

    #[test]
    fn test_release_cors_layer_rejects_empty_blank_wildcard_and_malformed_entries() {
        let empty_err = build_cors_layer_with_policy(&[], true)
            .expect_err("release policy must reject empty allowlist");
        assert!(
            empty_err
                .to_string()
                .contains("CATBIRD__SERVER__ALLOWED_ORIGINS"),
            "error should instruct operators to set CATBIRD__SERVER__ALLOWED_ORIGINS: {empty_err}"
        );

        let invalid_cases = vec![
            vec!["".to_string()],
            vec!["   ".to_string()],
            vec!["https://catbird.blue".to_string(), " ".to_string()],
            vec!["*".to_string()],
            vec![" * ".to_string()],
            vec!["https://*.catbird.blue".to_string()],
            vec!["not-a-valid-origin".to_string()],
            vec!["ftp://catbird.blue".to_string()],
            vec!["https://catbird.blue/path".to_string()],
            vec!["https://catbird.blue/".to_string()],
            vec!["https://catbird.blue?foo=bar".to_string()],
            vec!["https://catbird.blue#frag".to_string()],
            vec!["https://user:pass@catbird.blue".to_string()],
            vec!["https://catbird.blue\r\nX-Injected: 1".to_string()],
        ];

        for case in invalid_cases {
            assert!(
                build_cors_layer_with_policy(&case, true).is_err(),
                "expected release policy to reject {case:?}"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn test_debug_build_cors_layer_accepts_empty_allowlist() {
        assert!(
            build_cors_layer(&[]).is_ok(),
            "debug build should allow empty allowlist with explicit warning"
        );
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn test_release_build_cors_layer_fails_closed_on_empty_blank_and_malformed_entries() {
        assert!(build_cors_layer(&[]).is_err());
        assert!(build_cors_layer(&["".to_string()]).is_err());
        assert!(build_cors_layer(&["   ".to_string()]).is_err());
        assert!(build_cors_layer(&["*".to_string()]).is_err());
        assert!(build_cors_layer(&["not-a-valid-origin".to_string()]).is_err());
        assert!(build_cors_layer(&["https://catbird.blue/path".to_string()]).is_err());
        assert!(build_cors_layer(&["https://catbird.blue".to_string()]).is_ok());
    }
}
