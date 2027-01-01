//! Deterministic latency benchmarks for the Nest OAuth BFF clean-chat hot path.
//!
//! Measures:
//! 1. End-to-end `create_router` clean-chat `POST /xrpc/blue.catbird.chat.sendMessage` (4 KiB +
//!    128 KiB payloads) and `GET /xrpc/blue.catbird.chat.getEntries` proxy latency (Redis
//!    encrypted session lookup + OAuth profile resolution + rate limiting + PDS `getServiceAuth`
//!    DPoP signing + `mls-ds` HTTP forwarding + response buffering/probing/JSON shape).
//! 2. Multi-task contention on `RateLimitState::check_and_record_bytes` across chunked responses.

use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    extract::Request,
    http::{header::AUTHORIZATION, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::Engine as _;
use catbird::{
    config::{AppConfig, AppState, GatewayOAuth},
    middleware::{RateLimitConfig, RateLimitState},
    routes::atproto::create_router,
    services::{
        petrel_storage::{ClientSessionData, DpopClientData, OAuthTokenType, TokenSet},
        RedisAuthStore,
    },
};
use petrel_core::Did;
use petrel_oauth_scopes::ScopeSet;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

const BENCH_ENCRYPTION_KEY: [u8; 32] = [0x42u8; 32];
const BENCH_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgED1AAgC7Fc9kPh5T
4i4Tn+z+tc47W1zYgzXtyjJtD92hRANCAAT80DqC+Z/JpTO7/pkPBmWqIV1IGh1P
gbGGr0pN+oSing7cZ0169JaRHTNh+0LNQXrFobInX6cj95FzEdRyT4T3
-----END PRIVATE KEY-----"#;

struct EphemeralRedis(Child);

impl Drop for EphemeralRedis {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn spawn_ephemeral_redis() -> (String, EphemeralRedis) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve Redis port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let child = Command::new("redis-server")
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
        .expect("spawn local redis-server");

    let guard = EphemeralRedis(child);
    let url = format!("redis://127.0.0.1:{port}");
    let client = redis::Client::open(url.as_str()).unwrap();
    for _ in 0..100 {
        if let Ok(mut conn) = client.get_multiplexed_async_connection().await {
            if redis::cmd("PING")
                .query_async::<_, String>(&mut conn)
                .await
                .is_ok()
            {
                return (url, guard);
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("ephemeral redis-server did not become ready");
}

fn percentiles_us(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let p50 = samples[n / 2];
    let p95 = samples[(n * 95) / 100];
    let mean = samples.iter().sum::<f64>() / (n as f64);
    (p50, p95, mean)
}

async fn spawn_loopback_axum(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

fn make_signed_chat_body(ciphertext_bytes: usize, device_id: Uuid) -> Vec<u8> {
    let blob = base64::engine::general_purpose::STANDARD.encode(vec![0xABu8; ciphertext_bytes]);
    let group_id = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    serde_json::to_vec(&json!({
        "signedRequest": {
            "signature": base64::engine::general_purpose::STANDARD.encode([0x22u8; 64]),
            "body": {
                "$type": "blue.catbird.chat.defs#applicationSendBody",
                "messageId": Uuid::new_v4().to_string(),
                "actorDid": "did:plc:abcdefghijklmnopqrstuvwx",
                "actorDeviceId": device_id.to_string(),
                "keyId": "bench-key-1",
                "authGeneration": 1,
                "sendCounter": 42,
                "prior": {
                    "conversationId": Uuid::new_v4().to_string(),
                    "generation": 0,
                    "stateVersion": 1,
                    "groupId": { "$bytes": group_id },
                    "epoch": 3,
                    "groupContextHash": { "$bytes": group_id },
                    "confirmationTag": { "$bytes": group_id }
                },
                "applicationMessage": {
                    "framing": "mlsMessage",
                    "contentType": "privateMessageApplication",
                    "bytes": blob
                }
            }
        }
    }))
    .unwrap()
}

fn bench_rate_limit_state() -> RateLimitState {
    RateLimitState::new(
        RateLimitConfig {
            max_requests: 500_000,
            window: Duration::from_secs(60),
        },
        RateLimitConfig {
            max_requests: 1_000_000,
            window: Duration::from_secs(60),
        },
        Vec::new(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_nest_byte_rate_limiter_contention() {
    let limiter = Arc::new(bench_rate_limit_state());
    let tasks = 16usize;
    let chunks_per_task = 200usize;

    for i in 0..tasks {
        let key = format!("session-bench-{i}");
        limiter.check_and_record_bytes(&key, 4096).await.unwrap();
    }

    let start = Instant::now();
    let mut handles = Vec::with_capacity(tasks);
    for i in 0..tasks {
        let limiter = Arc::clone(&limiter);
        let key = format!("session-bench-{i}");
        handles.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(chunks_per_task);
            for _ in 0..chunks_per_task {
                let t0 = Instant::now();
                limiter.check_and_record_bytes(&key, 4096).await.unwrap();
                local.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            }
            local
        }));
    }

    let mut all_samples = Vec::with_capacity(tasks * chunks_per_task);
    for h in handles {
        all_samples.extend(h.await.unwrap());
    }
    let total_ms = start.elapsed().as_secs_f64() * 1_000.0;
    let (p50, p95, mean) = percentiles_us(&mut all_samples);
    println!(
        "[BENCH nest::byte_rate_limiter 16x200 chunks] total={total_ms:.2}ms p50={p50:.2}us p95={p95:.2}us mean={mean:.2}us"
    );
}

#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_nest_full_proxy_xrpc_clean_chat_e2e() {
    let (redis_url, _redis_guard) = spawn_ephemeral_redis().await;

    let jti_counter = Arc::new(AtomicU64::new(1));
    let pds_jti = Arc::clone(&jti_counter);
    let pds_router = Router::new().route(
        "/xrpc/com.atproto.server.getServiceAuth",
        get(move || {
            let n = pds_jti.fetch_add(1, Ordering::Relaxed);
            async move {
                (
                    [("DPoP-Nonce", "bench-dpop-nonce-1")],
                    Json(json!({ "token": format!("eyJhbGciOiJFUzI1NiJ9.jti-{n}.sig") })),
                )
            }
        }),
    );
    let (pds_url, _pds_task) = spawn_loopback_axum(pds_router).await;

    let group_b64 = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    let send_resp_bytes = Arc::new(
        serde_json::to_vec(&json!({
            "entry": {
                "entryId": Uuid::new_v4().to_string(),
                "conversationId": Uuid::new_v4().to_string(),
                "seq": 12,
                "coordinates": {
                    "groupId": { "$bytes": group_b64 },
                    "epoch": 3,
                    "groupContextHash": { "$bytes": group_b64 },
                    "confirmationTag": { "$bytes": group_b64 }
                }
            }
        }))
        .unwrap(),
    );
    let entries_resp_bytes = Arc::new(
        serde_json::to_vec(&json!({
            "entries": (0..40)
                .map(|seq| json!({
                    "entryId": Uuid::new_v4().to_string(),
                    "seq": seq + 1,
                    "coordinates": {
                        "groupId": { "$bytes": group_b64 },
                        "groupContextHash": { "$bytes": group_b64 },
                        "confirmationTag": { "$bytes": group_b64 }
                    },
                    "payload": base64::engine::general_purpose::STANDARD.encode([0x55u8; 2048])
                }))
                .collect::<Vec<_>>(),
            "hasMore": false
        }))
        .unwrap(),
    );

    let send_resp = Arc::clone(&send_resp_bytes);
    let entries_resp = Arc::clone(&entries_resp_bytes);
    let space_blob_resp = Arc::new(vec![0x7Au8; 65_536]);
    let ds_router = Router::new()
        .route(
            "/xrpc/blue.catbird.chat.sendMessage",
            post(move |_req_body: axum::body::Bytes| {
                let body = Arc::clone(&send_resp);
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/json")],
                        (*body).clone(),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/xrpc/blue.catbird.chat.getEntries",
            get(move |req_headers: axum::http::HeaderMap| {
                let body = Arc::clone(&entries_resp);
                let saw_read_hdr = req_headers.contains_key("catbird-chat-read")
                    && req_headers.contains_key("catbird-chat-read-signature");
                async move {
                    let mut resp = (
                        StatusCode::OK,
                        [("content-type", "application/json")],
                        (*body).clone(),
                    )
                        .into_response();
                    if saw_read_hdr {
                        resp.headers_mut().insert(
                            "etag",
                            axum::http::HeaderValue::from_static("\"read-auth-verified\""),
                        );
                    }
                    resp
                }
            }),
        )
        .route(
            "/xrpc/blue.catbird.chat.relaySpaceRead",
            post({
                let blob = Arc::clone(&space_blob_resp);
                move |_req_body: axum::body::Bytes| {
                    let body = Arc::clone(&blob);
                    async move {
                        (
                            StatusCode::OK,
                            [
                                ("content-type", "application/octet-stream"),
                                ("atproto-space-mac", "retired-oct29-mac"),
                                ("atproto-space-commit", "commit-proof-v1"),
                                ("atproto-space-record", "record-proof-v1"),
                                (
                                    "signature-input",
                                    "sig1=(\"atproto-space-commit\");created=1700000000",
                                ),
                                ("signature", "sig1=:YWJj:"),
                                ("vary", "Accept-Signature"),
                            ],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024));
    let (ds_url, _ds_task) = spawn_loopback_axum(ds_router).await;

    let mut config = AppConfig::test_default();
    config.redis.url = redis_url;
    config.redis.key_prefix = format!("catbird:v2:bench_{}:", Uuid::new_v4().simple());
    config.mls.service_url = Some(ds_url);
    config.mls.service_did = "did:web:chat.catbird.blue#atproto_mls".into();
    config.oauth.client_id = "https://api.catbird.blue/.well-known/oauth-client-metadata".into();
    config.oauth.redirect_uri = "https://api.catbird.blue/auth/callback".into();
    config.oauth.private_key_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(BENCH_PRIVATE_KEY_PEM));
    config.oauth.active_key_id = "catbird-key-1".into();

    std::env::set_var(
        "SESSION_ENCRYPTION_KEY",
        base64::engine::general_purpose::STANDARD.encode(BENCH_ENCRYPTION_KEY),
    );
    let mut state_obj = AppState::new(config).await.expect("init AppState");
    state_obj.session_encryption_key = Some(BENCH_ENCRYPTION_KEY);
    state_obj
        .session_index_ready
        .store(true, std::sync::atomic::Ordering::Release);
    state_obj.rate_limit = Arc::new(bench_rate_limit_state());

    let store = RedisAuthStore::new(
        state_obj.redis.clone(),
        state_obj.config.redis.key_prefix.clone(),
        state_obj.config.redis.session_ttl_seconds,
        Some(BENCH_ENCRYPTION_KEY),
    )
    .expect("RedisAuthStore");
    let catmos_store = store.with_oauth_profile("catmos");

    let key = state_obj.key_store.as_ref().expect("client key");
    let scope = state_obj.config.oauth.max_scopes.join(" ");
    let oauth_client = GatewayOAuth::new(
        store.clone(),
        key,
        &state_obj.config.oauth.client_id,
        &state_obj.config.oauth.redirect_uri,
        &scope,
    )
    .unwrap();
    let catmos_oauth_client = GatewayOAuth::new(
        catmos_store,
        key,
        "https://catmos.catbird.blue/.well-known/oauth-client-metadata",
        "https://catmos.catbird.blue/oauth/callback",
        &scope,
    )
    .unwrap();

    state_obj.auth_store = Some(Arc::new(store.clone()));
    state_obj.oauth_client = Some(Arc::new(oauth_client));
    state_obj.catmos_oauth_client = Some(Arc::new(catmos_oauth_client));

    // Seed an active encrypted OAuth session in Redis
    let session_id = Uuid::new_v4().to_string();
    let did = Did::parse("did:plc:abcdefghijklmnopqrstuvwx".to_string()).unwrap();
    let scalar = [7u8; 32];
    let jwk = petrel::crypto::DpopSigner::public_jwk(
        &petrel::crypto::SoftwareDpopSigner::from_bytes(&scalar).unwrap(),
    );
    let dpop_key: jose_jwk::Key = serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": jwk.x,
        "y": jwk.y,
        "d": petrel::crypto::base64url(&scalar),
    }))
    .unwrap();
    let pds_localhost = pds_url.replace("127.0.0.1", "localhost");
    store
        .upsert_session(ClientSessionData {
            account_did: did.clone(),
            session_id: session_id.clone(),
            host_url: url::Url::parse(&pds_localhost).unwrap(),
            authserver_url: pds_localhost.clone(),
            authserver_token_endpoint: format!("{pds_localhost}/oauth/token"),
            authserver_revocation_endpoint: None,
            scopes: ScopeSet::parse("atproto").unwrap(),
            dpop_data: DpopClientData {
                dpop_key,
                dpop_authserver_nonce: "bench-auth-nonce".into(),
                dpop_host_nonce: "bench-dpop-nonce-1".into(),
            },
            token_set: TokenSet {
                iss: pds_localhost.clone(),
                sub: did,
                aud: pds_localhost,
                scope: Some("atproto".into()),
                refresh_token: Some("bench-refresh".into()),
                access_token: "bench-access".into(),
                token_type: OAuthTokenType::DPoP,
                expires_at: Some(
                    petrel_core::Datetime::parse(
                        (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339(),
                    )
                    .unwrap(),
                ),
                member: None,
            },
            resolved_scopes: None,
            requested_scopes: None,
            handle: None,
            created_at: None,
        })
        .await
        .expect("seed encrypted session");

    let state = Arc::new(state_obj);
    let app = create_router(state.clone()).with_state(state);
    let device_id = Uuid::new_v4();
    let send_body_4k = make_signed_chat_body(4096, device_id);
    let send_body_128k = make_signed_chat_body(128 * 1024, device_id);
    let bearer = format!("Bearer {session_id}");

    // Warmup (establishes pooled loopback keep-alive connections + DPoP nonce cache)
    for _ in 0..10 {
        let req = Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.chat.sendMessage")
            .header(AUTHORIZATION, &bearer)
            .header("content-type", "application/json")
            .body(Body::from(send_body_4k.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        if st != StatusCode::OK {
            let b = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
            panic!("warmup got {st}: {}", String::from_utf8_lossy(&b));
        }
    }

    let iters = 80usize;
    for (label, payload) in [("4KiB", &send_body_4k), ("128KiB", &send_body_128k)] {
        let mut send_samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let req = Request::builder()
                .method("POST")
                .uri("/xrpc/blue.catbird.chat.sendMessage")
                .header(AUTHORIZATION, &bearer)
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap();
            let t0 = Instant::now();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            send_samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        }
        let (send_p50, send_p95, send_mean) = percentiles_us(&mut send_samples);
        println!(
            "[BENCH nest::proxy_xrpc sendMessage {label}] p50={send_p50:.1}us p95={send_p95:.1}us mean={send_mean:.1}us (n={iters})"
        );
    }

    let get_uri = format!(
        "/xrpc/blue.catbird.chat.getEntries?actorDeviceId={device_id}&conversationId={}&afterSeq=0&limit=40&includeState=true&deletionsAfter=0",
        Uuid::new_v4()
    );
    let mut get_samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let req = Request::builder()
            .method("GET")
            .uri(&get_uri)
            .header(AUTHORIZATION, &bearer)
            .header("catbird-chat-read", "eyJ2IjoxfQ")
            .header("catbird-chat-read-signature", "c2lnbmF0dXJl")
            .body(Body::empty())
            .unwrap();
        let t0 = Instant::now();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("etag").and_then(|v| v.to_str().ok()),
            Some("\"read-auth-verified\""),
            "nest must forward catbird-chat-read + catbird-chat-read-signature to mls-ds"
        );
        let _ = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        get_samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    let (get_p50, get_p95, get_mean) = percentiles_us(&mut get_samples);
    println!(
        "[BENCH nest::proxy_xrpc getEntries+includeState 40-rows (~110KiB)] p50={get_p50:.1}us p95={get_p95:.1}us mean={get_mean:.1}us (n={iters})"
    );

    let relay_body = serde_json::to_vec(&json!({
        "actorDeviceId": device_id.to_string(),
        "targetDid": "did:plc:z72i7hdynmk6r22z27h6tvur",
        "nsid": "com.atproto.space.getBlob",
        "query": "space=at%3Aspace%2Fdid%3Aplc%3Az72i7hdynmk6r22z27h6tvur%2Fblue.catbird.partridge.conversation%2Fc-0&cid=bafkreia",
        "credential": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
        "spaceAudience": "did:plc:z72i7hdynmk6r22z27h6tvur",
        "signatureInput": "sig1=(\"@method\" \"@target-uri\");created=1700000000",
        "signature": "sig1=:YWJj:"
    }))
    .unwrap();
    let mut relay_samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let req = Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.chat.relaySpaceRead")
            .header(AUTHORIZATION, &bearer)
            .header("content-type", "application/json")
            .body(Body::from(relay_body.clone()))
            .unwrap();
        let t0 = Instant::now();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            !resp.headers().contains_key("atproto-space-mac"),
            "nest must not forward retired Oct-29 atproto-space-mac header"
        );
        for hdr in [
            "atproto-space-commit",
            "atproto-space-record",
            "signature-input",
            "signature",
            "vary",
        ] {
            assert!(
                resp.headers().contains_key(hdr),
                "nest must preserve Space proof response header {hdr}"
            );
        }
        let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 65_536);
        relay_samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    let (relay_p50, relay_p95, relay_mean) = percentiles_us(&mut relay_samples);
    println!(
        "[BENCH nest::proxy_xrpc relaySpaceRead 64KiB-blob] p50={relay_p50:.1}us p95={relay_p95:.1}us mean={relay_mean:.1}us (n={iters})"
    );
}
