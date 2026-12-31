//! Disposable Redis integration tests for the combined Redis auth read fast path,
//! lazy refresh, preserved sliding-TTL session lifetime behavior on reads,
//! expiration, concurrent token refresh coalescing, account switching, revocation,
//! and bounded sharded DashMap concurrency in `GatewayOAuth`.
//!
//! Uses the repository's disposable loopback Redis fixture (`LITE_PUSH_DISPOSABLE=1`
//! and `REDIS_URL` on a non-default port, matching `nest-ci.yml`).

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
use catbird::services::{session_decrypt_count, RedisAuthStore, SESSION_INDEX_TTL_SECONDS};

#[path = "support/cleanup_auth.rs"]
mod cleanup_auth;
#[path = "support/petrel_fixture.rs"]
mod petrel_fixture;
use petrel_fixture::{ISSUER, PLC};

static INIT_TEST_ENV: Once = Once::new();
/// Serializes tests that assert exact deltas on process-wide atomic counters or
/// Redis `INFO commandstats` counters on the shared disposable Redis instance.
static COUNTER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TEST_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgED1AAgC7Fc9kPh5T
4i4Tn+z+tc47W1zYgzXtyjJtD92hRANCAAT80DqC+Z/JpTO7/pkPBmWqIV1IGh1P
gbGGr0pN+oSing7cZ0169JaRHTNh+0LNQXrFobInX6cj95FzEdRyT4T3
-----END PRIVATE KEY-----"#;

async fn build_disposable_state(
    session_ttl: u64,
    provider: Option<&MockServer>,
) -> (Arc<AppState>, RedisAuthStore) {
    let redis_url = cleanup_auth::disposable_url("REDIS_URL", "redis", 6379);
    INIT_TEST_ENV.call_once(|| {
        std::env::set_var(
            "SESSION_ENCRYPTION_KEY",
            base64::engine::general_purpose::STANDARD.encode(cleanup_auth::KEY),
        );
    });
    let mut config = AppConfig::load().expect("load default config");
    config.push.database_url = None;
    config.redis.url = redis_url;
    config.redis.key_prefix = format!("catbird:v2:cleanup_fixture_{}:", Uuid::new_v4().simple());
    config.redis.session_ttl_seconds = session_ttl;
    config.oauth.client_id = "https://api.catbird.blue/.well-known/oauth-client-metadata".into();
    config.oauth.redirect_uri = "https://api.catbird.blue/auth/callback".into();
    config.oauth.private_key_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(TEST_PRIVATE_KEY_PEM));
    config.oauth.active_key_id = "catbird-key-1".into();

    let mut state = AppState::new(config).await.expect("create AppState");
    state.session_encryption_key = Some(cleanup_auth::KEY);

    let store = RedisAuthStore::new(
        state.redis.clone(),
        state.config.redis.key_prefix.clone(),
        session_ttl,
        Some(cleanup_auth::KEY),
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
    dpop_host_nonce: &str,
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
            dpop_host_nonce: dpop_host_nonce.to_string(),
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
            member: None,
        },
        resolved_scopes: None,
        requested_scopes: None,
        handle: None,
        created_at: None,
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

fn session_keys(store: &RedisAuthStore, did: &str, session_id: &str) -> [String; 4] {
    [
        store.session_key(did, session_id),
        store.session_index_key(session_id),
        store.session_fp_index_key(session_id),
        store.did_index_key(did),
    ]
}

async fn pttls(store: &RedisAuthStore, keys: &[String]) -> Vec<i64> {
    let mut conn = store.redis_connection();
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        out.push(
            redis::cmd("PTTL")
                .arg(key)
                .query_async(&mut conn)
                .await
                .unwrap(),
        );
    }
    out
}

async fn shorten_ms(store: &RedisAuthStore, keys: &[String], ms: i64) -> Vec<i64> {
    let mut conn = store.redis_connection();
    for key in keys {
        let changed: i64 = redis::cmd("PEXPIRE")
            .arg(key)
            .arg(ms)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            changed, 1,
            "fixture key must exist before shortening: {key}"
        );
    }
    pttls(store, keys).await
}

fn assert_not_extended(before: &[i64], after: &[i64], max_ms: i64) {
    assert_eq!(before.len(), after.len());
    for (&b, &a) in before.iter().zip(after) {
        assert!(b > 0 && b <= max_ms);
        assert!(
            a > 0 && a <= b,
            "unverified or rejected read must not extend TTL: before={b}ms, after={a}ms"
        );
    }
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

async fn mount_oauth_discovery(mock: &MockServer, did: &str, handle: &str) {
    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": [format!("at://{handle}")],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": ISSUER
        }]
    });
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(did_doc))
        .mount(mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": ISSUER,
            "authorization_servers": [ISSUER],
            "scopes_supported": ["atproto", "transition:generic"]
        })))
        .mount(mock)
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
        .mount(mock)
        .await;
}

#[tokio::test]
async fn fresh_session_uses_fast_path_and_preserves_sliding_ttl() {
    let _guard = COUNTER_LOCK.lock().await;
    let (state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, None).await;
    let did = "did:plc:fastpathfreshuser1234";
    let session_id = Uuid::new_v4().to_string();

    store
        .upsert_session(make_session(
            did,
            &session_id,
            "https://pds.example.com",
            "fresh-access-token",
            "host-nonce-1",
            3600,
        ))
        .await
        .expect("seed fresh session");

    let all_keys = session_keys(&store, did, &session_id);
    let headers = bearer_headers(&session_id);

    // Warm up Lua script SHA cache on the disposable Redis instance.
    let (warm_session, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("warm-up authentication");
    assert_eq!(warm_session.access_token, "fresh-access-token");

    // 1. Shorten all 4 keys slightly below the full 30-day window (still well above
    //    any 75% threshold) and confirm the verified read slides all 4 keys back to
    //    the full configured TTL (existing session lifetime behavior on reads).
    let high_ttl_ms = ((SESSION_INDEX_TTL_SECONDS - 120) * 1000) as i64;
    let _ = shorten_ms(&store, &all_keys, high_ttl_ms).await;

    let mut conn = store.redis_connection();
    let spawns_before = detached_spawn_count();
    let decrypts_before = session_decrypt_count();
    let (evalsha_before, eval_before) = redis_evalsha_calls(&mut conn).await;

    let (session, dpop) = authenticate_session_headers(&state, &headers)
        .await
        .expect("fast-path authentication");

    let (evalsha_after, eval_after) = redis_evalsha_calls(&mut conn).await;
    let decrypts_after = session_decrypt_count();
    let spawns_after = detached_spawn_count();

    assert_eq!(session.did, did);
    assert_eq!(session.id.to_string(), session_id);
    assert_eq!(session.access_token, "fresh-access-token");
    assert_eq!(dpop.dpop_host_nonce, "host-nonce-1");
    assert!(session.granted_scopes.iter().any(|s| s == "atproto"));

    // Fast path executes exactly 2 EVALSHA scripts:
    // 1. LOOKUP_AND_GET_SESSION_SCRIPT (combined retirement/erasure/index/blob read)
    // 2. TOUCH_VERIFIED_SESSION_SCRIPT (verified sliding-TTL touch)
    assert_eq!(
        evalsha_after - evalsha_before,
        2,
        "fresh authenticated request must execute exactly 2 cached Redis EVALSHA calls (lookup+read and verified touch)"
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

    let full_window_floor_ms = ((SESSION_INDEX_TTL_SECONDS - 30) * 1000) as i64;
    for (key, ttl_ms) in all_keys.iter().zip(pttls(&store, &all_keys).await) {
        assert!(
            ttl_ms > full_window_floor_ms,
            "verified read must slide {key} back to configured TTL even from high remaining TTL: got {ttl_ms}ms"
        );
    }

    // 2. Also verify sliding TTL from a short remaining TTL (30s).
    let _ = shorten_ms(&store, &all_keys, 30_000).await;
    let (session2, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("fast-path authentication from short TTL");
    assert_eq!(session2.did, did);
    for (key, ttl_ms) in all_keys.iter().zip(pttls(&store, &all_keys).await) {
        assert!(
            ttl_ms > full_window_floor_ms,
            "verified read must slide {key} back to configured TTL from short TTL: got {ttl_ms}ms"
        );
    }
}

#[tokio::test]
async fn expiration_rejects_expired_session_and_unverified_reads_never_slide_ttl() {
    let _guard = COUNTER_LOCK.lock().await;
    let (state, store) = build_disposable_state(3600, None).await;
    let short_ms: i64 = 30_000;

    // 1. Corrupt ciphertext blob fails closed with 503 TemporarilyUnavailable and never slides TTL.
    let did_corrupt = "did:plc:expirycorruptuser123";
    let sid_corrupt = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_corrupt,
            &sid_corrupt,
            "https://pds.example.com",
            "corrupt-access",
            "nonce-c",
            3600,
        ))
        .await
        .unwrap();
    let corrupt_keys = session_keys(&store, did_corrupt, &sid_corrupt);
    let mut conn = store.redis_connection();
    let _: () = redis::cmd("SET")
        .arg(&corrupt_keys[0])
        .arg("synthetic-invalid-ciphertext")
        .arg("PX")
        .arg(short_ms)
        .query_async(&mut conn)
        .await
        .unwrap();
    let before_corrupt = shorten_ms(&store, &corrupt_keys, short_ms).await;
    let err = authenticate_session_headers(&state, &bearer_headers(&sid_corrupt))
        .await
        .err()
        .expect("corrupt blob must fail closed");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error, "TemporarilyUnavailable");
        }
        other => panic!("expected 503 TemporarilyUnavailable for corrupt blob, got {other:?}"),
    }
    assert_not_extended(
        &before_corrupt,
        &pttls(&store, &corrupt_keys).await,
        short_ms,
    );

    // 2. Missing session blob with remaining index keys fails closed and never slides index TTLs.
    let did_missing = "did:plc:expirymissinguser123";
    let sid_missing = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_missing,
            &sid_missing,
            "https://pds.example.com",
            "missing-access",
            "nonce-m",
            3600,
        ))
        .await
        .unwrap();
    let missing_keys = session_keys(&store, did_missing, &sid_missing);
    let before_missing = shorten_ms(&store, &missing_keys[1..], short_ms).await;
    let _: () = redis::cmd("DEL")
        .arg(&missing_keys[0])
        .query_async(&mut conn)
        .await
        .unwrap();
    let err = authenticate_session_headers(&state, &bearer_headers(&sid_missing))
        .await
        .err()
        .expect("missing blob must fail closed");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken for missing blob, got {other:?}"),
    }
    assert_not_extended(
        &before_missing,
        &pttls(&store, &missing_keys[1..]).await,
        short_ms,
    );
    let recreated: bool = redis::cmd("EXISTS")
        .arg(&missing_keys[0])
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(
        !recreated,
        "rejected read must not recreate missing session blob"
    );

    // 3. Session whose Redis TTL actually expires is rejected with 401 InvalidToken.
    let did_expired = "did:plc:expiryelapseduser123";
    let sid_expired = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_expired,
            &sid_expired,
            "https://pds.example.com",
            "expiring-access",
            "nonce-e",
            3600,
        ))
        .await
        .unwrap();
    let expired_keys = session_keys(&store, did_expired, &sid_expired);
    let _ = shorten_ms(&store, &expired_keys, 50).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let err = authenticate_session_headers(&state, &bearer_headers(&sid_expired))
        .await
        .err()
        .expect("expired session must be rejected");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken for expired session, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_token_refresh_coalesces_and_persists_when_caller_drops() {
    let _guard = COUNTER_LOCK.lock().await;
    let mock = MockServer::start().await;
    let did = "did:plc:concurrentrefresh123";
    let session_id = Uuid::new_v4().to_string();

    mount_oauth_discovery(&mock, did, "concurrent.bsky.social").await;

    // Delay the token refresh response so concurrent callers overlap and one caller
    // drops its HTTP future mid-refresh. `.expect(1)` proves per-session client
    // coalescing in GatewayOAuth's DashMap cache prevents duplicate token refreshes.
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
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
        .expect(1)
        .mount(&mock)
        .await;

    let (state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, Some(&mock)).await;

    // Token is at expiry (inside PROACTIVE_REFRESH_MARGIN_SECS), forcing the
    // detached Petrel refresh path.
    store
        .upsert_session(make_session(
            did,
            &session_id,
            ISSUER,
            "expiring-access-token-1",
            "host-nonce-old",
            0,
        ))
        .await
        .expect("seed near-expiry session");

    let headers = bearer_headers(&session_id);
    let spawns_before = detached_spawn_count();
    let barrier = Arc::new(Barrier::new(4));

    // Caller 0 drops after 80ms while the 250ms refresh is in flight.
    let drop_state = Arc::clone(&state);
    let drop_headers = headers.clone();
    let drop_barrier = Arc::clone(&barrier);
    let dropper = tokio::spawn(async move {
        drop_barrier.wait().await;
        let res = tokio::time::timeout(
            Duration::from_millis(80),
            authenticate_session_headers(&drop_state, &drop_headers),
        )
        .await;
        assert!(
            res.is_err(),
            "dropping caller must time out before the 250ms token endpoint replies"
        );
    });

    // Callers 1..=3 run concurrently and all wait for the coalesced refresh to finish.
    let mut waiters = Vec::new();
    for _ in 0..3 {
        let s = Arc::clone(&state);
        let h = headers.clone();
        let b = Arc::clone(&barrier);
        waiters.push(tokio::spawn(async move {
            b.wait().await;
            authenticate_session_headers(&s, &h)
                .await
                .expect("concurrent caller must receive refreshed session")
        }));
    }

    dropper.await.unwrap();
    for w in waiters {
        let (session, _) = w.await.unwrap();
        assert_eq!(session.did, did);
        assert_eq!(session.access_token, "rotated-access-token-2");
        assert_eq!(session.refresh_token, "rotated-refresh-token-2");
    }

    let remaining = finish_detached_work(Duration::from_secs(5)).await;
    assert_eq!(remaining, 0, "detached refresh task must finish cleanly");
    assert!(
        detached_spawn_count() > spawns_before,
        "near-expiry session must invoke run_detached"
    );

    // Subsequent request now takes the fast path (0 detached spawns, 1 decrypt)
    // and reads the persisted rotated tokens directly.
    let spawns_after_refresh = detached_spawn_count();
    let decrypts_before = session_decrypt_count();
    let (session, _) = authenticate_session_headers(&state, &headers)
        .await
        .expect("subsequent request after refresh");
    assert_eq!(session.access_token, "rotated-access-token-2");
    assert_eq!(session.refresh_token, "rotated-refresh-token-2");
    assert_eq!(
        detached_spawn_count(),
        spawns_after_refresh,
        "post-refresh fresh request must bypass run_detached"
    );
    assert_eq!(
        session_decrypt_count() - decrypts_before,
        1,
        "post-refresh fresh request must perform exactly 1 decryption"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_switching_isolates_sessions_profiles_and_client_cache() {
    let _guard = COUNTER_LOCK.lock().await;
    let (state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, None).await;

    let did_a = "did:plc:accountswitchalice12";
    let did_b = "did:plc:accountswitchbob1234";
    let sid_a1 = Uuid::new_v4().to_string();
    let sid_a2 = Uuid::new_v4().to_string();
    let sid_b1 = Uuid::new_v4().to_string();

    store
        .with_oauth_profile("catbird")
        .upsert_session(make_session(
            did_a,
            &sid_a1,
            "https://pds-a.example.com",
            "alice-token-1",
            "alice-nonce-1",
            3600,
        ))
        .await
        .unwrap();
    store
        .with_oauth_profile("catmos")
        .upsert_session(make_session(
            did_b,
            &sid_b1,
            "https://pds-b.example.com",
            "bob-token-1",
            "bob-nonce-1",
            3600,
        ))
        .await
        .unwrap();
    store
        .with_oauth_profile("catbird")
        .upsert_session(make_session(
            did_a,
            &sid_a2,
            "https://pds-a.example.com",
            "alice-token-2",
            "alice-nonce-2",
            3600,
        ))
        .await
        .unwrap();

    // Switch back and forth across accounts and multiple sessions for the same DID.
    let sequence = [
        (&sid_a1, did_a, "alice-token-1", "alice-nonce-1", "catbird"),
        (&sid_b1, did_b, "bob-token-1", "bob-nonce-1", "catmos"),
        (&sid_a2, did_a, "alice-token-2", "alice-nonce-2", "catbird"),
        (&sid_a1, did_a, "alice-token-1", "alice-nonce-1", "catbird"),
        (&sid_b1, did_b, "bob-token-1", "bob-nonce-1", "catmos"),
    ];

    for (sid, expected_did, expected_token, expected_nonce, expected_profile) in sequence {
        let (session, dpop) = authenticate_session_headers(&state, &bearer_headers(sid))
            .await
            .expect("account-switched session must authenticate");
        assert_eq!(session.did, expected_did);
        assert_eq!(session.id.to_string(), *sid);
        assert_eq!(session.access_token, expected_token);
        assert_eq!(dpop.dpop_host_nonce, expected_nonce);
        assert_eq!(
            store
                .cached_session_oauth_profile(expected_did, sid)
                .as_deref(),
            Some(expected_profile),
            "cached OAuth profile must remain isolated per session across account switches"
        );
    }

    // Verify GatewayOAuth's sharded DashMap client cache isolates >128 concurrent
    // sessions without eviction thrashing and enforces bounded capacity.
    let oauth = state.oauth_client.as_ref().expect("oauth client").clone();
    const ACTIVE_SESSIONS: usize = 256;
    let barrier = Arc::new(Barrier::new(ACTIVE_SESSIONS));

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

    for (ns, original) in results {
        let storage = SessionStore::new(Arc::new(MemorySecretStore::new()), ns).unwrap();
        let cached = oauth.get_or_create_client(storage).unwrap();
        assert!(Arc::ptr_eq(&original, &cached));
    }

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

#[tokio::test]
async fn revocation_rejects_retired_sessions_and_erased_accounts_immediately() {
    let _guard = COUNTER_LOCK.lock().await;
    let mock = MockServer::start().await;
    let did_invalid_grant = "did:plc:revokedinvalidgrant1";
    mount_oauth_discovery(&mock, did_invalid_grant, "revoked.bsky.social").await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "refresh token revoked"
        })))
        .mount(&mock)
        .await;

    let (state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, Some(&mock)).await;
    let oauth = state.oauth_client.as_ref().expect("oauth client");

    // 1. Logout (`delete_session` -> `upgrade_retired` tombstone) + `evict_session`
    //    must fail closed on the very next request and remove the cached client.
    let did_logout = "did:plc:retiredlogoutuser123";
    let sid_logout = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_logout,
            &sid_logout,
            "https://pds.example.com",
            "logout-access",
            "nonce-l",
            3600,
        ))
        .await
        .unwrap();
    let logout_ns = format!("s{}", store.fingerprint(&sid_logout));
    let _ = oauth
        .get_or_create_client(
            SessionStore::new(Arc::new(MemorySecretStore::new()), logout_ns).unwrap(),
        )
        .unwrap();
    assert_eq!(oauth.cached_client_count(), 1);

    let logout_headers = bearer_headers(&sid_logout);
    assert!(authenticate_session_headers(&state, &logout_headers)
        .await
        .is_ok());

    store
        .delete_session(&Did::parse(did_logout.to_string()).unwrap(), &sid_logout)
        .await
        .unwrap();
    oauth.evict_session(&sid_logout);
    assert_eq!(
        oauth.cached_client_count(),
        0,
        "evict_session must remove the revoked session from the DashMap cache"
    );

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

    // 2. Account under erasure must fail closed immediately even while session keys
    //    remain, and must not slide TTL.
    let did_erasure = "did:plc:accounterasureuser12";
    let sid_erasure = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_erasure,
            &sid_erasure,
            "https://pds.example.com",
            "erasure-access",
            "nonce-er",
            3600,
        ))
        .await
        .unwrap();
    let erasure_headers = bearer_headers(&sid_erasure);
    assert!(authenticate_session_headers(&state, &erasure_headers)
        .await
        .is_ok());

    let erasure_keys = session_keys(&store, did_erasure, &sid_erasure);
    let before_erasure = shorten_ms(&store, &erasure_keys, 30_000).await;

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
    assert_not_extended(&before_erasure, &pttls(&store, &erasure_keys).await, 30_000);

    // 3. Upstream `invalid_grant` during refresh retires the session, evicts its
    //    cached client, returns 401 ExpiredToken, and causes subsequent reads on
    //    the fast path to fail closed immediately with 401 InvalidToken.
    let sid_revoked = Uuid::new_v4().to_string();
    store
        .upsert_session(make_session(
            did_invalid_grant,
            &sid_revoked,
            ISSUER,
            "revoked-access",
            "nonce-r",
            0,
        ))
        .await
        .unwrap();
    let revoked_headers = bearer_headers(&sid_revoked);

    let err = authenticate_session_headers(&state, &revoked_headers)
        .await
        .err()
        .expect("invalid_grant refresh must fail");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "ExpiredToken");
        }
        other => panic!("expected 401 ExpiredToken on invalid_grant refresh, got {other:?}"),
    }
    let _ = finish_detached_work(Duration::from_secs(5)).await;

    let err = authenticate_session_headers(&state, &revoked_headers)
        .await
        .err()
        .expect("subsequent read after invalid_grant retirement must fail closed");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken after invalid_grant retirement, got {other:?}"),
    }
}

#[tokio::test]
async fn concurrent_record_replacement_between_read_and_touch_retries_and_succeeds() {
    let _guard = COUNTER_LOCK.lock().await;
    let (base_state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, None).await;
    let did = "did:plc:refreshcommitrace123";
    let session_id = Uuid::new_v4().to_string();

    store
        .upsert_session(make_session(
            did,
            &session_id,
            "https://pds.example.com",
            "pre-refresh-access-token",
            "nonce-before-refresh",
            3600,
        ))
        .await
        .expect("seed initial session");

    let all_keys = session_keys(&store, did, &session_id);
    let _ = shorten_ms(&store, &all_keys, 30_000).await;

    // 1. Replace the session record between the read and the touch (as a concurrent
    //    refresh commit does) on attempt 0; lookup_and_get_session must retry and
    //    succeed with the new record while sliding all 4 TTLs.
    let writer = store.clone();
    let writer_sid = session_id.clone();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_hook = Arc::clone(&attempts);
    let hooked_store = store.with_before_touch_hook(move |attempt| {
        let writer = writer.clone();
        let writer_sid = writer_sid.clone();
        let attempts_hook = Arc::clone(&attempts_hook);
        async move {
            attempts_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if attempt == 0 {
                writer
                    .upsert_session(make_session(
                        did,
                        &writer_sid,
                        "https://pds.example.com",
                        "post-refresh-access-token",
                        "nonce-after-refresh",
                        3600,
                    ))
                    .await
                    .expect("simulate concurrent refresh commit");
            }
        }
    });

    let mut state = (*base_state).clone();
    state.auth_store = Some(Arc::new(hooked_store));
    let state = Arc::new(state);

    let (session, dpop) = authenticate_session_headers(&state, &bearer_headers(&session_id))
        .await
        .expect("request must retry after concurrent refresh commit and succeed");
    assert_eq!(session.did, did);
    assert_eq!(session.id.to_string(), session_id);
    assert_eq!(session.access_token, "post-refresh-access-token");
    assert_eq!(dpop.dpop_host_nonce, "nonce-after-refresh");
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "initial touch must fail on stale blob and retry once with the new record"
    );

    let full_window_floor_ms = ((SESSION_INDEX_TTL_SECONDS - 30) * 1000) as i64;
    for (key, ttl_ms) in all_keys.iter().zip(pttls(&store, &all_keys).await) {
        assert!(
            ttl_ms > full_window_floor_ms,
            "successful retry must slide {key} back to configured TTL: got {ttl_ms}ms"
        );
    }

    // 2. If the record keeps changing on every attempt past the retry bound, return
    //    503 TemporarilyUnavailable instead of 401 InvalidToken so the client does not sign out.
    let churn_writer = store.clone();
    let churn_sid = session_id.clone();
    let churn_store = store.with_before_touch_hook(move |attempt| {
        let churn_writer = churn_writer.clone();
        let churn_sid = churn_sid.clone();
        async move {
            churn_writer
                .upsert_session(make_session(
                    did,
                    &churn_sid,
                    "https://pds.example.com",
                    &format!("churn-access-token-{attempt}"),
                    &format!("nonce-churn-{attempt}"),
                    3600,
                ))
                .await
                .expect("simulate continuous concurrent refresh commits");
        }
    });
    let mut churn_state = (*base_state).clone();
    churn_state.auth_store = Some(Arc::new(churn_store));
    let churn_state = Arc::new(churn_state);

    let err = authenticate_session_headers(&churn_state, &bearer_headers(&session_id))
        .await
        .err()
        .expect("exhausted concurrent modification retries must fail with 503");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error, "TemporarilyUnavailable");
        }
        other => panic!("expected 503 TemporarilyUnavailable on retry exhaustion, got {other:?}"),
    }

    // 3. If the session is retired between read and touch, the retry sees the retirement
    //    and returns 401 InvalidToken.
    let retire_writer = store.clone();
    let retire_sid = session_id.clone();
    let retire_store = store.with_before_touch_hook(move |attempt| {
        let retire_writer = retire_writer.clone();
        let retire_sid = retire_sid.clone();
        async move {
            if attempt == 0 {
                retire_writer
                    .delete_session(&Did::parse(did.to_string()).unwrap(), &retire_sid)
                    .await
                    .expect("simulate concurrent logout retirement");
            }
        }
    });
    let mut retire_state = (*base_state).clone();
    retire_state.auth_store = Some(Arc::new(retire_store));
    let retire_state = Arc::new(retire_state);

    let err = authenticate_session_headers(&retire_state, &bearer_headers(&session_id))
        .await
        .err()
        .expect("session retired between read and touch must fail closed with 401");
    match err {
        AppError::AtprotoResponse { status, error, .. } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(error, "InvalidToken");
        }
        other => panic!("expected 401 InvalidToken after concurrent retirement, got {other:?}"),
    }
}

#[tokio::test]
async fn update_session_handle_between_read_and_touch_preserves_handle_validity_and_expiry() {
    let _guard = COUNTER_LOCK.lock().await;
    let (_base_state, store) = build_disposable_state(SESSION_INDEX_TTL_SECONDS, None).await;
    let did = "did:plc:handleupdatetouchrace123";
    let session_id = Uuid::new_v4().to_string();
    let created_at = Utc::now() - chrono::Duration::minutes(10);

    let mut initial = make_session(
        did,
        &session_id,
        "https://pds.example.com",
        "access-token-before-rename",
        "nonce-before-rename",
        3600,
    );
    initial.handle = Some("alice-old.example.com".to_string());
    initial.created_at = Some(created_at);
    store
        .upsert_session(initial)
        .await
        .expect("seed initial session");

    let all_keys = session_keys(&store, did, &session_id);
    let _ = shorten_ms(&store, &all_keys, 30_000).await;
    let ttls_before = pttls(&store, &all_keys).await;
    for (key, ttl_ms) in all_keys.iter().zip(&ttls_before) {
        assert!(
            *ttl_ms > 0,
            "expected positive TTL before lookup for {key}: got {ttl_ms}ms"
        );
    }

    let writer = store.clone();
    let writer_sid = session_id.clone();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_hook = Arc::clone(&attempts);
    let hooked_store = store.with_before_touch_hook(move |attempt| {
        let writer = writer.clone();
        let writer_sid = writer_sid.clone();
        let attempts_hook = Arc::clone(&attempts_hook);
        async move {
            attempts_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if attempt == 0 {
                let updated = writer
                    .update_session_handle(did, &writer_sid, "alice-new.example.com")
                    .await
                    .expect("update_session_handle between read and touch must not error");
                assert!(
                    updated,
                    "update_session_handle must persist the new handle on the live session"
                );
            }
        }
    });

    let verified = hooked_store
        .lookup_and_get_session(&session_id)
        .await
        .expect("lookup_and_get_session must retry after update_session_handle and succeed")
        .expect("session must remain valid after concurrent handle update");
    assert_eq!(verified.did.as_str(), did);
    assert_eq!(
        verified.session.handle.as_deref(),
        Some("alice-new.example.com")
    );
    assert_eq!(verified.session.created_at, Some(created_at));
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "initial touch must miss CAS after update_session_handle and retry once"
    );

    let full_window_floor_ms = ((SESSION_INDEX_TTL_SECONDS - 30) * 1000) as i64;
    let ttls_after = pttls(&store, &all_keys).await;
    for (key, (before_ms, after_ms)) in all_keys.iter().zip(ttls_before.into_iter().zip(ttls_after))
    {
        assert!(
            after_ms >= before_ms,
            "expiry of {key} must not be shortened: before={before_ms}ms after={after_ms}ms"
        );
        assert!(
            after_ms > full_window_floor_ms,
            "successful retry must slide {key} back to configured TTL: got {after_ms}ms"
        );
    }

    let reloaded = store
        .lookup_and_get_session(&session_id)
        .await
        .expect("subsequent lookup_and_get_session must succeed")
        .expect("session must remain valid in Redis");
    assert_eq!(reloaded.did.as_str(), did);
    assert_eq!(
        reloaded.session.handle.as_deref(),
        Some("alice-new.example.com")
    );
    assert_eq!(reloaded.session.created_at, Some(created_at));
}
