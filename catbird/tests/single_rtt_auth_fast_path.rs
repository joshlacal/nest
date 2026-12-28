//! Integration tests for the single-RTT Redis read fast path with lazy refresh,
//! gated sliding-TTL touches, detached near-expiry refresh durability, immediate
//! retirement/erasure rejection, and bounded sharded DashMap concurrency in `GatewayOAuth`.

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Once};
use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use base64::Engine;
use chrono::Utc;
use petrel::storage::{MemorySecretStore, SessionStore};
use petrel_core::Did;
use petrel_oauth_scopes::ScopeSet;
use serde_json::json;
use tokio::sync::Barrier;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use catbird::config::{AppConfig, AppState, GatewayOAuth};
use catbird::error::AppError;
use catbird::middleware::authenticate_session_headers;
use catbird::services::petrel_storage::{
    ClientSessionData, DpopClientData, OAuthTokenType, TokenSet,
};
use catbird::services::session_refresh::{detached_spawn_count, finish_detached_work};
use catbird::services::{
    default_ttl_touch_threshold, session_decrypt_count, RedisAuthStore, SESSION_INDEX_TTL_SECONDS,
};

#[path = "support/petrel_fixture.rs"]
mod petrel_fixture;
use petrel_fixture::{ISSUER, PLC};

const TEST_ENCRYPTION_KEY: [u8; 32] = [0x55u8; 32];
static INIT_TEST_ENV: Once = Once::new();
/// Serializes tests that assert exact deltas on process-wide atomic counters.
static COUNTER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TEST_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgED1AAgC7Fc9kPh5T
4i4Tn+z+tc47W1zYgzXtyjJtD92hRANCAAT80DqC+Z/JpTO7/pkPBmWqIV1IGh1P
gbGGr0pN+oSing7cZ0169JaRHTNh+0LNQXrFobInX6cj95FzEdRyT4T3
-----END PRIVATE KEY-----"#;

struct LocalRedis {
    child: Child,
    port: u16,
}

impl Drop for LocalRedis {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_isolated_redis() -> (String, LocalRedis) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let child = Command::new("redis-server")
        .arg("--port")
        .arg(port.to_string())
        .arg("--bind")
        .arg("127.0.0.1")
        .arg("--save")
        .arg("")
        .arg("--appendonly")
        .arg("no")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn isolated redis-server");

    let local = LocalRedis { child, port };

    let url = format!("redis://127.0.0.1:{port}");
    let client = redis::Client::open(url.as_str()).expect("redis client");
    for _ in 0..50 {
        if let Ok(mut conn) = client.get_multiplexed_async_connection().await {
            let pong: Result<String, _> = redis::cmd("PING").query_async(&mut conn).await;
            if pong.as_deref() == Ok("PONG") {
                return (url, local);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("isolated redis-server on port {port} did not become ready");
}

async fn build_state(
    redis_url: &str,
    session_ttl: u64,
    provider: Option<&MockServer>,
) -> (Arc<AppState>, RedisAuthStore) {
    INIT_TEST_ENV.call_once(|| {
        std::env::set_var(
            "SESSION_ENCRYPTION_KEY",
            base64::engine::general_purpose::STANDARD.encode(TEST_ENCRYPTION_KEY),
        );
    });
    let mut config = AppConfig::load().expect("load default config");
    config.push.database_url = None;
    config.redis.url = redis_url.to_string();
    config.redis.key_prefix = format!("catbird:v2:fastpath_{}:", Uuid::new_v4().simple());
    config.redis.session_ttl_seconds = session_ttl;
    config.oauth.client_id = "https://api.catbird.blue/.well-known/oauth-client-metadata".into();
    config.oauth.redirect_uri = "https://api.catbird.blue/auth/callback".into();
    config.oauth.private_key_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(TEST_PRIVATE_KEY_PEM));
    config.oauth.active_key_id = "catbird-key-1".into();

    let mut state = AppState::new(config).await.expect("create AppState");
    state.session_encryption_key = Some(TEST_ENCRYPTION_KEY);

    let store = RedisAuthStore::new(
        state.redis.clone(),
        state.config.redis.key_prefix.clone(),
        session_ttl,
        Some(TEST_ENCRYPTION_KEY),
    )
    .expect("create RedisAuthStore");
    state.auth_store = Some(Arc::new(store.clone()));

    let key = state.key_store.as_ref().expect("test key store");
    let oauth_cfg = &state.config.oauth;
    let scope = oauth_cfg.max_scopes.join(" ");
    let oauth_client = match provider {
        Some(mock) => GatewayOAuth::with_transport(
            store.clone(),
            key,
            &oauth_cfg.client_id,
            &oauth_cfg.redirect_uri,
            &scope,
            petrel_fixture::transport(mock),
            url::Url::parse(PLC).unwrap(),
        ),
        None => GatewayOAuth::new(
            store.clone(),
            key,
            &oauth_cfg.client_id,
            &oauth_cfg.redirect_uri,
            &scope,
        ),
    }
    .expect("create GatewayOAuth");
    state.oauth_client = Some(Arc::new(oauth_client));

    (Arc::new(state), store)
}

fn make_session(
    did_str: &str,
    session_id: &str,
    pds_url: &str,
    access_token: &str,
    expires_in_secs: i64,
) -> ClientSessionData {
    let did = Did::parse(did_str.to_string()).expect("valid DID");
    let scope = "atproto transition:generic";
    ClientSessionData {
        account_did: did.clone(),
        session_id: session_id.to_string(),
        host_url: url::Url::parse(pds_url).expect("valid PDS URL"),
        authserver_url: pds_url.to_string(),
        authserver_token_endpoint: format!("{pds_url}/oauth/token"),
        authserver_revocation_endpoint: None,
        scopes: ScopeSet::parse(scope).expect("valid scopes"),
        dpop_data: DpopClientData {
            dpop_key: petrel_fixture::dpop_key(),
            dpop_authserver_nonce: String::new(),
            dpop_host_nonce: "host-nonce-1".into(),
        },
        token_set: TokenSet {
            iss: pds_url.to_string(),
            sub: did,
            aud: pds_url.to_string(),
            scope: Some(scope.to_string()),
            refresh_token: Some("refresh-token-initial".into()),
            access_token: access_token.to_string(),
            token_type: OAuthTokenType::DPoP,
            expires_at: Some(
                petrel_core::Datetime::parse(
                    (Utc::now() + chrono::Duration::seconds(expires_in_secs)).to_rfc3339(),
                )
                .expect("valid datetime"),
            ),
        },
        resolved_scopes: None,
        requested_scopes: None,
    }
}

fn bearer_headers(session_id: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {session_id}")).unwrap(),
    );
    headers
}

async fn redis_evalsha_calls(conn: &mut redis::aio::ConnectionManager) -> (u64, u64) {
    let info: String = redis::cmd("INFO")
        .arg("commandstats")
        .query_async(conn)
        .await
        .expect("INFO commandstats");
    let mut evalsha = 0u64;
    let mut eval = 0u64;
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("cmdstat_evalsha:calls=") {
            if let Some(num) = rest.split(',').next() {
                evalsha = num.parse::<u64>().expect("parse evalsha calls");
            }
        } else if let Some(rest) = line.strip_prefix("cmdstat_eval:calls=") {
            if let Some(num) = rest.split(',').next() {
                eval = num.parse::<u64>().expect("parse eval calls");
            }
        }
    }
    (evalsha, eval)
}

#[tokio::test]
async fn fresh_session_uses_single_rtt_single_decrypt_zero_spawns_and_zero_ttl_writes() {
    let _guard = COUNTER_LOCK.lock().await;
    let (redis_url, _redis) = start_isolated_redis().await;
    let (state, store) = build_state(&redis_url, SESSION_INDEX_TTL_SECONDS, None).await;
    let did = "did:plc:fastpathfreshuser1234";
    let session_id = Uuid::new_v4().to_string();

    store
        .upsert_session(make_session(
            did,
            &session_id,
            "https://pds.example.com",
            "fresh-access-token",
            3600,
        ))
        .await
        .expect("seed fresh session");

    // Set remaining TTL slightly below 30d but well above the 75% touch threshold so we can
    // confirm no mutating EXPIRE/SETEX extends it back to 30d.
    let session_key = store.session_key(did, &session_id);
    let mut conn = store.redis_connection();
    let high_ttl_secs: i64 = (SESSION_INDEX_TTL_SECONDS - 120) as i64;
    let _: () = redis::cmd("EXPIRE")
        .arg(&session_key)
        .arg(high_ttl_secs)
        .query_async(&mut conn)
        .await
        .unwrap();

    let headers = bearer_headers(&session_id);

    // Warm up Lua script SHA cache on this isolated Redis instance.
    let (warm_session, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("warm-up authentication");
    assert_eq!(warm_session.access_token, "fresh-access-token");

    // Measure exact Redis EVALSHA/EVAL RTTs, decryption count, detached spawn count, and TTL.
    let ttl_before_ms: i64 = redis::cmd("PTTL")
        .arg(&session_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    let spawns_before = detached_spawn_count();
    let decrypts_before = session_decrypt_count();
    let (evalsha_before, eval_before) = redis_evalsha_calls(&mut conn).await;

    let (session, dpop) = authenticate_session_headers(&state, &headers)
        .await
        .expect("fast-path authentication");

    let (evalsha_after, eval_after) = redis_evalsha_calls(&mut conn).await;
    let decrypts_after = session_decrypt_count();
    let spawns_after = detached_spawn_count();
    let ttl_after_ms: i64 = redis::cmd("PTTL")
        .arg(&session_key)
        .query_async(&mut conn)
        .await
        .unwrap();

    assert_eq!(session.did, did);
    assert_eq!(session.id.to_string(), session_id);
    assert_eq!(session.access_token, "fresh-access-token");
    assert_eq!(dpop.dpop_host_nonce, "host-nonce-1");
    assert!(session.granted_scopes.iter().any(|s| s == "atproto"));

    assert_eq!(
        evalsha_after - evalsha_before,
        1,
        "fresh authenticated request must execute exactly 1 Redis EVALSHA round trip"
    );
    assert_eq!(
        eval_after - eval_before,
        0,
        "fresh authenticated request must execute 0 uncached EVAL script compilations"
    );
    assert_eq!(
        decrypts_after - decrypts_before,
        1,
        "fresh authenticated request must perform exactly 1 AES-256-GCM decryption"
    );
    assert_eq!(
        spawns_after - spawns_before,
        0,
        "fresh authenticated request must spawn 0 detached tasks"
    );
    assert!(
        ttl_after_ms <= ttl_before_ms,
        "fresh session above TTL threshold must not trigger mutating TTL touch: before={ttl_before_ms}ms, after={ttl_after_ms}ms"
    );
}

#[tokio::test]
async fn session_below_ttl_threshold_triggers_touch_and_slides_30_day_window() {
    let _guard = COUNTER_LOCK.lock().await;
    let (redis_url, _redis) = start_isolated_redis().await;
    let (state, store) = build_state(&redis_url, SESSION_INDEX_TTL_SECONDS, None).await;
    let did = "did:plc:ttlslidethreshold123";
    let session_id = Uuid::new_v4().to_string();

    store
        .upsert_session(make_session(
            did,
            &session_id,
            "https://pds.example.com",
            "fresh-access-token",
            3600,
        ))
        .await
        .expect("seed session");

    let threshold = default_ttl_touch_threshold(SESSION_INDEX_TTL_SECONDS);
    assert_eq!(store.ttl_touch_threshold(), threshold);

    let keys = [
        store.session_key(did, &session_id),
        store.session_index_key(&session_id),
        store.session_fp_index_key(&session_id),
        store.did_index_key(did),
    ];
    let mut conn = store.redis_connection();
    let shortened_secs: i64 = (threshold - 60) as i64;
    for key in &keys {
        let _: () = redis::cmd("EXPIRE")
            .arg(key)
            .arg(shortened_secs)
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    let headers = bearer_headers(&session_id);
    let (session, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("authentication below TTL threshold");
    assert_eq!(session.did, did);

    // All 4 keys must have been slid back up near the full 30-day window.
    for key in &keys {
        let ttl_secs: i64 = redis::cmd("TTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(
            ttl_secs > (SESSION_INDEX_TTL_SECONDS - 60) as i64,
            "expected sliding TTL near {}s for {key}, got {ttl_secs}s",
            SESSION_INDEX_TTL_SECONDS
        );
    }
}

#[tokio::test]
async fn near_expiry_session_invokes_run_detached_and_persists_when_caller_drops() {
    let _guard = COUNTER_LOCK.lock().await;
    let (redis_url, _redis) = start_isolated_redis().await;
    let mock = MockServer::start().await;
    let did = "did:plc:nearexpirydetached12";
    let session_id = Uuid::new_v4().to_string();

    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": ["at://nearexpiry.bsky.social"],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": ISSUER
        }]
    });
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(did_doc))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": ISSUER,
            "authorization_servers": [ISSUER],
            "scopes_supported": ["atproto", "transition:generic"]
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/oauth/authorize"),
            "token_endpoint": format!("{ISSUER}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{ISSUER}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["atproto", "transition:generic"],
            "protected_resources": [ISSUER]
        })))
        .mount(&mock)
        .await;

    // Delay the token refresh response so the HTTP caller times out and drops its future
    // while the detached refresh task is still in flight.
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(400))
                .insert_header("DPoP-Nonce", "refresh-nonce-1")
                .set_body_json(json!({
                    "access_token": "rotated-access-token-2",
                    "refresh_token": "rotated-refresh-token-2",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "sub": did,
                    "scope": "atproto transition:generic"
                })),
        )
        .mount(&mock)
        .await;

    let (state, store) = build_state(&redis_url, SESSION_INDEX_TTL_SECONDS, Some(&mock)).await;

    // Token is at expiry (inside the proactive refresh margin), so Petrel executes the
    // upstream `/oauth/token` refresh inside `run_detached`.
    store
        .upsert_session(make_session(
            did,
            &session_id,
            ISSUER,
            "expiring-access-token-1",
            0,
        ))
        .await
        .expect("seed near-expiry session");

    let headers = bearer_headers(&session_id);
    let spawns_before = detached_spawn_count();

    // Caller drops the request future after 100ms while the 400ms refresh is in flight.
    let dropped = tokio::time::timeout(
        Duration::from_millis(100),
        authenticate_session_headers(&state, &headers),
    )
    .await;
    assert!(
        dropped.is_err(),
        "caller future must time out and drop before token endpoint replies"
    );

    // Wait for detached work to finish persisting the rotated tokens.
    let remaining = finish_detached_work(Duration::from_secs(5)).await;
    assert_eq!(remaining, 0, "detached refresh task must finish cleanly");
    assert!(
        detached_spawn_count() > spawns_before,
        "near-expiry session must invoke run_detached"
    );

    // Next request now hits the single-RTT fast path and receives the persisted rotated token.
    let (session, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("subsequent request after detached refresh");
    assert_eq!(session.access_token, "rotated-access-token-2");
    assert_eq!(session.refresh_token, "rotated-refresh-token-2");
}

#[tokio::test]
async fn retired_sessions_and_erased_accounts_are_rejected_immediately() {
    let _guard = COUNTER_LOCK.lock().await;
    let (redis_url, _redis) = start_isolated_redis().await;
    let (state, store) = build_state(&redis_url, SESSION_INDEX_TTL_SECONDS, None).await;

    // 1. Retired session (logout) must fail closed on the very next request.
    let did_logout = "did:plc:retiredlogoutuser123";
    let sid_logout = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_logout,
            &sid_logout,
            "https://pds.example.com",
            "logout-access",
            3600,
        ))
        .await
        .unwrap();
    let logout_headers = bearer_headers(&sid_logout);
    assert!(authenticate_session_headers(&state, &logout_headers)
        .await
        .is_ok());

    store
        .delete_session(&Did::parse(did_logout.to_string()).unwrap(), &sid_logout)
        .await
        .unwrap();

    let err = authenticate_session_headers(&state, &logout_headers)
        .await
        .err()
        .expect("retired session must be rejected");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken for retired session, got {other:?}"),
    }

    // 2. Account under erasure must fail closed immediately even while session keys remain.
    let did_erasure = "did:plc:accounterasureuser12";
    let sid_erasure = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_erasure,
            &sid_erasure,
            "https://pds.example.com",
            "erasure-access",
            3600,
        ))
        .await
        .unwrap();
    let erasure_headers = bearer_headers(&sid_erasure);
    assert!(authenticate_session_headers(&state, &erasure_headers)
        .await
        .is_ok());

    let mut conn = store.redis_connection();
    let _: () = redis::cmd("SET")
        .arg(store.account_erasure_key(did_erasure))
        .arg("erasure-receipt-1")
        .arg("EX")
        .arg(600)
        .query_async(&mut conn)
        .await
        .unwrap();

    let err = authenticate_session_headers(&state, &erasure_headers)
        .await
        .err()
        .expect("account under erasure must be rejected");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken for erased account, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_oauth_dashmap_cache_handles_over_128_concurrent_sessions_without_thrashing() {
    let (redis_url, _redis) = start_isolated_redis().await;
    let (state, _store) = build_state(&redis_url, SESSION_INDEX_TTL_SECONDS, None).await;
    let oauth = state.oauth_client.as_ref().expect("oauth client").clone();

    const ACTIVE_SESSIONS: usize = 256;
    let barrier = Arc::new(Barrier::new(ACTIVE_SESSIONS));

    // Phase 1: 256 concurrent sessions populate the cache simultaneously.
    let mut handles = Vec::with_capacity(ACTIVE_SESSIONS);
    for idx in 0..ACTIVE_SESSIONS {
        let oauth = Arc::clone(&oauth);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let ns = format!("s{idx:064x}");
            let storage =
                SessionStore::new(Arc::new(MemorySecretStore::new()), ns.clone()).unwrap();
            barrier.wait().await;
            let first = oauth.get_or_create_client(storage.clone()).unwrap();
            let second = oauth.get_or_create_client(storage).unwrap();
            assert!(
                Arc::ptr_eq(&first, &second),
                "repeated lookups for the same session must hit the cache without eviction thrashing"
            );
            (ns, first)
        }));
    }

    let mut results = Vec::with_capacity(ACTIVE_SESSIONS);
    for h in handles {
        results.push(h.await.unwrap());
    }

    assert_eq!(
        oauth.cached_client_count(),
        ACTIVE_SESSIONS,
        "all 256 active sessions must stay cached (no 128-entry eviction thrashing)"
    );

    // Phase 2: Re-verify every single one of the 256 sessions still hits the exact same Arc.
    for (ns, original) in results {
        let storage = SessionStore::new(Arc::new(MemorySecretStore::new()), ns).unwrap();
        let cached = oauth.get_or_create_client(storage).unwrap();
        assert!(Arc::ptr_eq(&original, &cached));
    }

    // Phase 3: Verify bounded eviction holds when exceeding a small max_clients bound.
    let bounded = GatewayOAuth::new(
        oauth.store.clone(),
        state.key_store.as_ref().unwrap(),
        &state.config.oauth.client_id,
        &state.config.oauth.redirect_uri,
        "atproto",
    )
    .unwrap()
    .with_max_clients(32);

    for idx in 0..100 {
        let storage =
            SessionStore::new(Arc::new(MemorySecretStore::new()), format!("b{idx}")).unwrap();
        let _ = bounded.get_or_create_client(storage).unwrap();
    }
    assert!(
        bounded.cached_client_count() <= 32,
        "bounded cache must not exceed max_clients, got {}",
        bounded.cached_client_count()
    );
}
