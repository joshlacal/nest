//! `/health` and `/ready` against a Redis server and a push database that fail.

use std::process::{Child, Command, Stdio};
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

use axum::{body::Body, http::Request, http::StatusCode, routing::get, Router};
use catbird::config::{AppConfig, AppState};
use catbird::middleware::RateLimitState;
use catbird::routes::health::{health_check, readiness_check};
use catbird::services::DpopNonceCache;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;

struct OwnedRedis(Child);

impl OwnedRedis {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for OwnedRedis {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn fixture(push_db: Option<PgPool>) -> (Router, OwnedRedis) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let process = OwnedRedis(
        Command::new("redis-server")
            .args([
                "--bind",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--save",
                "",
                "--appendonly",
                "no",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("local Redis fixture"),
    );
    let redis_url = format!("redis://127.0.0.1:{port}");
    let client = redis::Client::open(redis_url.as_str()).unwrap();
    for attempt in 0..100 {
        if client.get_multiplexed_async_connection().await.is_ok() {
            break;
        }
        assert!(attempt < 99, "owned Redis fixture failed to start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let config: AppConfig = serde_json::from_value(json!({
        "server": {"base_url":"http://localhost:1"},
        "redis": {"url":redis_url,"key_prefix":"health-endpoints:session:"},
        "oauth": {"client_id":"http://localhost:1","redirect_uri":"http://localhost:1/auth/callback"}
    }))
    .unwrap();
    let http_client = reqwest::Client::new();
    let state = Arc::new(AppState {
        config: Arc::new(config),
        http_client: http_client.clone(),
        raw_http_client: http_client,
        redis: redis::aio::ConnectionManager::new(client).await.unwrap(),
        push_db,
        key_store: None,
        oauth_client: None,
        catmos_oauth_client: None,
        catmos_oauth_scopes: vec![],
        catmos_oauth_upgrade_scopes: vec![],
        trusted_proxies: vec![],
        auth_store: None,
        push: None,
        dpop_nonce_cache: Arc::new(DpopNonceCache::new()),
        session_encryption_key: None,
        active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
        xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
        rate_limit: Arc::new(RateLimitState::default()),
        session_index_ready: Arc::new(AtomicBool::new(true)),
        session_index_readiness: Arc::new(tokio::sync::Notify::new()),
    });
    let router = Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(readiness_check))
        .with_state(state);
    (router, process)
}

/// A probe that hangs is as bad as one that lies, so every call is bounded.
async fn probe(router: &Router, path: &str) -> (StatusCode, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, body.to_vec())
    })
    .await
    .unwrap_or_else(|_| panic!("{path} did not answer within 10 s"))
}

#[tokio::test]
async fn health_and_ready_are_ok_while_redis_runs() {
    let (router, _redis) = fixture(None).await;

    let (health_status, health_body) = probe(&router, "/health").await;
    assert_eq!(health_status, StatusCode::OK);
    let health: Value = serde_json::from_slice(&health_body).unwrap();
    assert_eq!(health["status"], "healthy");
    assert_eq!(health["redis_connected"], true);

    assert_eq!(probe(&router, "/ready").await.0, StatusCode::OK);
}

#[tokio::test]
async fn health_and_ready_fail_after_redis_stops() {
    let (router, mut redis) = fixture(None).await;
    redis.stop();

    let (health_status, health_body) = probe(&router, "/health").await;
    assert_eq!(health_status, StatusCode::SERVICE_UNAVAILABLE);
    let health: Value = serde_json::from_slice(&health_body).unwrap();
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["redis_connected"], false);

    assert_eq!(
        probe(&router, "/ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn ready_fails_when_push_database_is_unreachable() {
    let push_db = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .unwrap();
    let (router, _redis) = fixture(Some(push_db)).await;

    let (ready_status, ready_body) = probe(&router, "/ready").await;
    assert_eq!(ready_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready_body, b"push database not ready");

    // Sign-in and proxying work without the push database.
    assert_eq!(probe(&router, "/health").await.0, StatusCode::OK);
}
