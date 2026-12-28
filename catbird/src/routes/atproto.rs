//! ATProto Routes
//!
//! Defines the routing structure for ATProto-related endpoints including:
//! - Authentication endpoints (/auth/*)
//! - XRPC proxy endpoints (/xrpc/*)
//! - OAuth metadata endpoints (/.well-known/*)

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
    Router,
};
use base64::Engine;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use std::sync::Arc;

use crate::config::AppState;
use crate::handlers::{atproto, oauth_upgrade, push};
use crate::middleware::{
    auth_middleware, ip_rate_limit, push_deliver_ip_rate_limit, session_rate_limit,
};

/// Create the ATProto router
///
/// This creates all routes for:
/// - /auth/* - Authentication endpoints
/// - /xrpc/* - AT Protocol XRPC proxy
/// - /.well-known/* - OAuth metadata
pub fn create_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    let rate_limit_state = state.rate_limit.clone();
    // Auth routes (some protected, some public)
    // Login has stricter IP-based rate limiting
    let auth_routes = Router::new()
        .route(
            "/login",
            get(atproto::login)
                .post(atproto::login)
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        .route(
            "/callback",
            get(atproto::oauth_callback).layer(middleware::from_fn_with_state(
                rate_limit_state.clone(),
                ip_rate_limit,
            )),
        )
        .route(
            "/exchange",
            post(atproto::exchange_code)
                .layer(DefaultBodyLimit::max(4096))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        // Progressive OAuth scope upgrade routes
        .route(
            "/upgrade",
            post(oauth_upgrade::upgrade_start)
                .layer(DefaultBodyLimit::max(4096))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        .route(
            "/upgrade/exchange",
            post(oauth_upgrade::upgrade_exchange)
                .layer(DefaultBodyLimit::max(4096))
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        .route(
            "/upgrade/commit",
            post(oauth_upgrade::upgrade_commit)
                .layer(DefaultBodyLimit::max(4096))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        // Protected auth routes
        .route(
            "/logout",
            post(atproto::logout).layer(middleware::from_fn_with_state(
                rate_limit_state.clone(),
                ip_rate_limit,
            )),
        )
        .route(
            "/session",
            get(atproto::get_session)
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    auth_middleware,
                ))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        );

    // Routes with handler-managed auth (outside session-only auth_middleware):
    // - `/blue.catbird.push.deliver`: server-to-server `mls-ds` `#atproto` DID-JWT
    // - `/blue.catbird.push.registerKey`: dual Nest session OR PDS `ServiceJWT` (`D-09`)
    // - `/com.atproto.moderation.createReport`: dual Nest session (first-party Catbird
    //   `#atproto_labeler` intake + public labeler passthrough) OR PDS `ServiceJWT`
    let public_xrpc_routes = Router::new()
        .route(
            "/blue.catbird.push.deliver",
            post(crate::handlers::push_gateway::deliver)
                .layer(DefaultBodyLimit::max(16 * 1024))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    push_deliver_ip_rate_limit,
                )),
        )
        .route(
            "/blue.catbird.push.registerKey",
            post(crate::handlers::push_gateway::register_key)
                .layer(DefaultBodyLimit::max(16 * 1024))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        .route(
            "/com.atproto.moderation.createReport",
            post(crate::handlers::moderation::create_report)
                .layer(DefaultBodyLimit::max(64 * 1024))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        )
        .route(
            "/blue.catbird.chat.requestWorkspaceAdmission",
            post(crate::handlers::workspace_admission::request_workspace_admission)
                .layer(DefaultBodyLimit::max(4 * 1024))
                .layer(middleware::from_fn_with_state(
                    rate_limit_state.clone(),
                    ip_rate_limit,
                )),
        );

    // XRPC proxy routes - protected with auth and session-based rate limiting
    let xrpc_routes = Router::new()
        .route(
            "/app.bsky.notification.registerPush",
            post(push::register_push),
        )
        .route(
            "/app.bsky.notification.unregisterPush",
            post(push::unregister_push),
        )
        .route(
            "/app.bsky.notification.getPreferences",
            get(push::get_preferences),
        )
        .route(
            "/blue.catbird.notification.getSetupStatus",
            get(push::get_setup_status),
        )
        .route(
            "/app.bsky.notification.putPreferencesV2",
            post(push::put_preferences_v2),
        )
        .route(
            "/app.bsky.notification.listActivitySubscriptions",
            get(push::list_activity_subscriptions),
        )
        .route(
            "/app.bsky.notification.putActivitySubscription",
            post(push::put_activity_subscription),
        )
        .route(
            "/blue.catbird.bskychat.pushHeartbeat",
            post(crate::handlers::chat_poll::push_heartbeat),
        )
        .route(
            "/blue.catbird.bskychat.updateMuteStatus",
            post(crate::handlers::chat_poll::update_mute_status),
        )
        .route(
            "/blue.catbird.trends.getTopicPreviews",
            get(crate::handlers::trends::get_topic_previews),
        )
        .route(
            "/:lexicon",
            get(atproto::proxy_xrpc).post(atproto::proxy_xrpc),
        )
        // `proxy_xrpc` reads its body itself, up to `proxy_body_limit`.
        .layer(DefaultBodyLimit::max(11 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            rate_limit_state.clone(),
            session_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // Well-known routes for OAuth metadata
    let wellknown_routes = Router::new()
        .route("/did.json", get(did_document))
        .route("/jwks.json", get(jwks))
        .route("/oauth-client-metadata", get(oauth_client_metadata));

    Router::new()
        .route(
            "/oauth/client-config",
            get(oauth_client_config).layer(middleware::from_fn_with_state(
                rate_limit_state.clone(),
                ip_rate_limit,
            )),
        )
        .nest("/auth", auth_routes)
        .nest("/xrpc", public_xrpc_routes.merge(xrpc_routes))
        .nest("/.well-known", wellknown_routes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfigResponse {
    pub mls_chat_enabled: bool,
    pub circles_spaces_enabled: bool,
}

pub(crate) fn build_client_config_response(
    features: &crate::config::FeaturesConfig,
) -> impl axum::response::IntoResponse {
    (
        [(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        )],
        axum::Json(ClientConfigResponse {
            mls_chat_enabled: features.mls_chat_enabled,
            circles_spaces_enabled: features.circles_spaces_enabled,
        }),
    )
}

/// Public client runtime feature-flag endpoint (`A2`).
///
/// `GET /oauth/client-config`
///
/// Fails closed (`false` / `false`) unless explicitly enabled via `[features]` or env.
async fn oauth_client_config(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> impl axum::response::IntoResponse {
    build_client_config_response(&state.config.features)
}

/// OAuth client metadata endpoint
///
/// GET /.well-known/oauth-client-metadata
///
/// Returns the OAuth client metadata document for this gateway.
/// Required by AT Protocol OAuth for client_id validation.
async fn oauth_client_metadata(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> axum::Json<serde_json::Value> {
    let base_url = &state.config.server.base_url;
    axum::Json(serde_json::json!({
        "client_id": state.config.oauth.client_id,
        "client_name": "Catbird",
        "client_uri": base_url,
        "logo_uri": format!("{}/logo.png", base_url),
        "tos_uri": format!("{}/terms", base_url),
        "policy_uri": format!("{}/privacy", base_url),
        "redirect_uris": [&state.config.oauth.redirect_uri],
        "scope": state.config.oauth.scopes.join(" "),
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks_uri": format!("{}/.well-known/jwks.json", base_url),
        "application_type": "web",
        "dpop_bound_access_tokens": true,
    }))
}

/// JWKS endpoint
///
/// GET /.well-known/jwks.json
///
/// Returns the public keys for client authentication.
/// Supports multiple keys for key rotation.
async fn jwks(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> axum::Json<serde_json::Value> {
    if let Some(key_store) = &state.key_store {
        let keys = key_store.to_jwks();
        return axum::Json(serde_json::json!({ "keys": keys }));
    }

    axum::Json(serde_json::json!({ "keys": [] }))
}

/// DID Document endpoint
///
/// GET /.well-known/did.json
///
/// Returns the DID document for this gateway (did:web resolution).
/// This allows the MLS server to verify JWTs signed by this gateway.
/// Includes all configured keys for key rotation support.
async fn did_document(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> axum::Json<serde_json::Value> {
    // Get the gateway DID from config (stripping any `#fragment`), or derive from base_url
    let gateway_did = state
        .config
        .mls
        .gateway_did
        .as_deref()
        .map(|did| did.split_once('#').map_or(did, |(bare, _)| bare).trim())
        .filter(|did| !did.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            // Derive did:web from base_url (e.g., https://api.catbird.blue -> did:web:api.catbird.blue)
            let base = &state.config.server.base_url;
            let host = base
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("localhost");
            format!("did:web:{}", host)
        });
    let service_endpoint = state.config.server.base_url.trim_end_matches('/');
    let services = serde_json::json!([
        {
            "id": "#atproto_labeler",
            "type": "AtprotoLabeler",
            "serviceEndpoint": service_endpoint
        }
    ]);

    let mut contexts = vec![
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/suites/jws-2020/v1",
    ];
    let mut verification_methods: Vec<serde_json::Value> = Vec::new();
    let mut authentication: Vec<String> = Vec::new();
    let mut assertion_method: Vec<String> = Vec::new();

    if let Some(key_store) = &state.key_store {
        let keys = key_store.all_keys();
        for key in keys {
            let public_key = key.secret_key.public_key();
            let encoded = public_key.to_encoded_point(false);
            let x = encoded
                .x()
                .map(|bytes| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
                .unwrap_or_default();
            let y = encoded
                .y()
                .map(|bytes| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
                .unwrap_or_default();

            let key_id = format!("{}#{}", gateway_did, key.kid);
            verification_methods.push(serde_json::json!({
                "id": key_id,
                "type": "JsonWebKey2020",
                "controller": gateway_did,
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "kid": key.kid,
                    "x": x,
                    "y": y,
                }
            }));
            authentication.push(key_id.clone());
            assertion_method.push(key_id);
        }
    }

    // Publish `#atproto` Multikey when the Option 5A founder admission signing key is configured
    // for this gateway DID so stock `group-host` (`FOUNDER_ISSUERS`) can verify
    // `org.atgrp.internal.redeemAdmission` JWTs via standard `did:web` resolution.
    let issuer_matches_gateway = state
        .config
        .workspace_admission
        .issuer_did
        .as_deref()
        .map(|did| did.split_once('#').map_or(did, |(bare, _)| bare).trim())
        .filter(|did| !did.is_empty())
        .is_none_or(|issuer| issuer == gateway_did);

    if issuer_matches_gateway {
        if let Some(raw_key) = state
            .config
            .workspace_admission
            .signing_key_base64
            .as_deref()
        {
            match crate::handlers::workspace_admission::parse_admission_signing_key(raw_key) {
                Ok(signing_key) => {
                    let multibase = crate::handlers::workspace_admission::p256_public_key_multibase(
                        signing_key.verifying_key(),
                    );
                    let atproto_key_id = format!("{gateway_did}#atproto");
                    contexts.push("https://w3id.org/security/multikey/v1");
                    verification_methods.push(serde_json::json!({
                        "id": atproto_key_id,
                        "type": "Multikey",
                        "controller": gateway_did,
                        "publicKeyMultibase": multibase,
                    }));
                    assertion_method.push(atproto_key_id);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Configured workspace_admission signing key could not be parsed; omitting #atproto Multikey from DID document"
                    );
                }
            }
        }
    }

    axum::Json(serde_json::json!({
        "@context": contexts,
        "id": gateway_did,
        "verificationMethod": verification_methods,
        "authentication": authentication,
        "assertionMethod": assertion_method,
        "service": services
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::RateLimitState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;
    #[tokio::test]
    async fn test_callback_route_ip_rate_limit_enforced() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        let rate_limit_state = Arc::new(RateLimitState::with_trusted_proxies(vec![trusted_net]));
        let proxy_peer = std::net::SocketAddr::from(([10, 0, 0, 1], 12345));

        let app = Router::new().route(
            "/auth/callback",
            get(|req: Request<Body>| async move {
                let uri = req.uri().to_string();
                assert!(uri.contains("code=test_code"));
                assert!(uri.contains("state=test_state"));
                StatusCode::OK
            })
            .layer(middleware::from_fn_with_state(
                rate_limit_state.clone(),
                ip_rate_limit,
            )),
        );

        // First 20 requests from same IP through trusted proxy should succeed and pass query params through
        for _ in 0..20 {
            let req = Request::builder()
                .uri("/auth/callback?code=test_code&state=test_state")
                .header("x-forwarded-for", "198.51.100.42")
                .extension(axum::extract::ConnectInfo(proxy_peer))
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        // 21st request from same IP should be rate limited with 429
        let req = Request::builder()
            .uri("/auth/callback?code=test_code&state=test_state")
            .header("x-forwarded-for", "198.51.100.42")
            .extension(axum::extract::ConnectInfo(proxy_peer))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

        // Request from a different IP through trusted proxy should still succeed
        let req = Request::builder()
            .uri("/auth/callback?code=test_code&state=test_state")
            .header("x-forwarded-for", "198.51.100.43")
            .extension(axum::extract::ConnectInfo(proxy_peer))
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_client_config_defaults_to_fail_closed_and_honors_feature_overrides() {
        let default_cfg = crate::config::AppConfig::test_default();
        assert!(!default_cfg.features.mls_chat_enabled);
        assert!(!default_cfg.features.circles_spaces_enabled);

        let default_app = Router::new().route(
            "/oauth/client-config",
            get({
                let features = default_cfg.features.clone();
                move || {
                    let f = features.clone();
                    async move { build_client_config_response(&f) }
                }
            }),
        );
        let res = default_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/oauth/client-config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "mlsChatEnabled": false,
                "circlesSpacesEnabled": false,
            })
        );

        let mut overridden = crate::config::FeaturesConfig::default();
        overridden.apply_env_overrides_from(Some("true"), Some("0"));
        assert!(overridden.mls_chat_enabled);
        assert!(!overridden.circles_spaces_enabled);

        let enabled_app = Router::new().route(
            "/oauth/client-config",
            get(move || async move { build_client_config_response(&overridden) }),
        );
        let res2 = enabled_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/oauth/client-config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res2.status(), StatusCode::OK);
        let bytes2 = axum::body::to_bytes(res2.into_body(), 4096).await.unwrap();
        let json2: serde_json::Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(
            json2,
            serde_json::json!({
                "mlsChatEnabled": true,
                "circlesSpacesEnabled": false,
            })
        );
    }

    #[tokio::test]
    async fn did_document_exposes_first_party_atproto_labeler_service() {
        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue/".to_string();
        config.mls.gateway_did = Some("did:web:api.catbird.blue#atproto_gateway".to_string());

        let http_client = crate::services::build_hardened_http_client().unwrap();
        let raw_http_client = crate::services::build_hardened_raw_http_client().unwrap();
        let redis_client = redis::Client::open(config.redis.url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();

        let state = Arc::new(AppState {
            config: Arc::new(config),
            http_client,
            raw_http_client,
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let app = create_router(state.clone()).with_state(state);
        let res = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/.well-known/did.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["id"], "did:web:api.catbird.blue");
        assert_eq!(
            doc["service"],
            serde_json::json!([
                {
                    "id": "#atproto_labeler",
                    "type": "AtprotoLabeler",
                    "serviceEndpoint": "https://api.catbird.blue"
                }
            ])
        );
        // Without a configured workspace admission signing key, no `#atproto` Multikey is emitted.
        assert!(!doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .any(|vm| vm["id"] == "did:web:api.catbird.blue#atproto"));
    }

    #[tokio::test]
    async fn did_document_exposes_atproto_multikey_when_workspace_admission_key_configured() {
        use p256::pkcs8::EncodePrivateKey;

        let sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let pem = sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string();
        let expected_multibase =
            crate::handlers::workspace_admission::p256_public_key_multibase(sk.verifying_key());

        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue/".to_string();
        config.mls.gateway_did = Some("did:web:api.catbird.blue#atproto_gateway".to_string());
        config.workspace_admission.signing_key_base64 =
            Some(base64::engine::general_purpose::STANDARD.encode(pem.as_bytes()));

        let http_client = crate::services::build_hardened_http_client().unwrap();
        let raw_http_client = crate::services::build_hardened_raw_http_client().unwrap();
        let redis_client = redis::Client::open(config.redis.url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();

        let state = Arc::new(AppState {
            config: Arc::new(config),
            http_client,
            raw_http_client,
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let app = create_router(state.clone()).with_state(state);
        let res = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/.well-known/did.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let vm = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vm| vm["id"] == "did:web:api.catbird.blue#atproto")
            .expect("DID document must expose #atproto Multikey when admission key is configured");
        assert_eq!(vm["type"], "Multikey");
        assert_eq!(vm["controller"], "did:web:api.catbird.blue");
        assert_eq!(vm["publicKeyMultibase"], expected_multibase);
        assert!(doc["@context"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "https://w3id.org/security/multikey/v1"));
        assert!(doc["assertionMethod"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "did:web:api.catbird.blue#atproto"));
        // Also verify Petrel's own DidDocument::atproto_signing_key() parses it cleanly.
        crate::services::push::gateway::parse_atproto_key("did:web:api.catbird.blue", &bytes)
            .expect("Petrel DidDocument parser must accept published #atproto Multikey");
    }
}
