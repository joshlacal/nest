//! Progressive OAuth Upgrade Integration Tests
//!
//! Thorough test suite for progressive OAuth scope upgrades covering:
//! 1. Missing/cookie-only/wrong/malformed bearer start rejected (401)
//! 2. Unknown/disallowed/excluded scope rejected (400)
//! 3. Initial login still sends core subset (no progressive upgrade scopes)
//! 4. Denial/cancellation leaves old /auth/session valid (302 to permission callback, no cookie)
//! 5. Upgrade callback sets no cookie and leaks no raw session/DID/grants in redirect URL
//! 6. Wrong nonce/origin/bearer cannot burn exchange (composite key GETDEL)
//! 7. Staged candidate gets 401 on /auth/session and /xrpc
//! 8. Commit is idempotent (receipt returned on replay)
//! 9. Old session rejected after commit (401 on /auth/session and /xrpc)
//! 10. Commit returns same DID and authoritative updated scopes
//! 11. Concurrent candidate loses without leaking winning candidate ID

use std::collections::BTreeSet;
use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use axum::http::StatusCode;
use axum_test::{TestResponse, TestServer};
use base64::Engine;
use catbird::services::petrel_storage::{
    ClientSessionData, DpopClientData, OAuthTokenType, TokenSet,
};
use chrono::Utc;
use petrel_core::Did;
use petrel_oauth_scopes::ScopeSet;
#[path = "support/petrel_fixture.rs"]
mod petrel_fixture;
use petrel_fixture::{ISSUER, PLC};
use serde_json::{json, Value};
use testcontainers::runners::AsyncRunner;
use testcontainers::ContainerAsync;
use testcontainers_modules::redis::Redis;
use tokio::sync::Barrier;
use tokio::time::sleep;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WiremockRequest, ResponseTemplate};

use catbird::config::{AppConfig, AppState, GatewayOAuth};
use catbird::models::{ALLOWLISTED_UPGRADE_SCOPES, FIXED_UPGRADE_CALLBACK_URL};
use catbird::routes::atproto::create_router;
use catbird::services::{OAuthUpgradeService, RedisAuthStore, DEFAULT_UPGRADE_CALLBACK_URL};

/// Test encryption key for deterministic AES-256-GCM fixture storage
const TEST_ENCRYPTION_KEY: [u8; 32] = [0x42u8; 32];
static INIT_TEST_ENV: Once = Once::new();
const BROWSER_NONCE: &str = "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V";
const CATBIRD_ORIGIN: &str = "https://catbird.blue";
const FIXED_TEST_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";

/// Deterministic ES256 PKCS#8 PEM private key for test confidential client
const TEST_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgED1AAgC7Fc9kPh5T
4i4Tn+z+tc47W1zYgzXtyjJtD92hRANCAAT80DqC+Z/JpTO7/pkPBmWqIV1IGh1P
gbGGr0pN+oSing7cZ0169JaRHTNh+0LNQXrFobInX6cj95FzEdRyT4T3
-----END PRIVATE KEY-----"#;

/// Create a deterministic `ClientSessionData` fixture for testing with a specified PDS URL
fn create_test_session_data_with_pds(
    session_id: &str,
    did_str: &str,
    scopes: Vec<&str>,
    pds_url: &str,
) -> ClientSessionData {
    let did = Did::parse(did_str.to_string()).expect("valid DID");
    let scope = scopes.join(" ");
    let scopes_obj = ScopeSet::parse(&scope).expect("valid scopes");

    ClientSessionData {
        account_did: did.clone(),
        session_id: session_id.to_string(),
        host_url: url::Url::parse(pds_url).expect("valid PDS URI").to_owned(),
        authserver_url: pds_url.to_string(),
        authserver_token_endpoint: format!("{pds_url}/oauth/token"),
        authserver_revocation_endpoint: None,
        scopes: scopes_obj,
        dpop_data: DpopClientData {
            dpop_key: petrel_fixture::dpop_key(),
            dpop_authserver_nonce: "".into(),
            dpop_host_nonce: "".into(),
        },
        token_set: TokenSet {
            iss: pds_url.to_string(),
            sub: did.clone(),
            aud: pds_url.to_string(),
            scope: Some(scope),
            refresh_token: Some("refresh_token_xyz".into()),
            access_token: "access_token_abc".into(),
            token_type: OAuthTokenType::DPoP,
            expires_at: Some(
                petrel_core::Datetime::parse(
                    (Utc::now() + chrono::Duration::hours(2)).to_rfc3339(),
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

/// Create a deterministic `ClientSessionData` fixture for testing (default PDS)
fn create_test_session_data(
    session_id: &str,
    did_str: &str,
    scopes: Vec<&str>,
) -> ClientSessionData {
    create_test_session_data_with_pds(session_id, did_str, scopes, "https://pds.example.com")
}

async fn seed_active_session_with_pds(
    state: &AppState,
    session_id: &str,
    did: &str,
    scopes: Vec<&str>,
    pds_url: &str,
) {
    state
        .auth_store
        .as_ref()
        .expect("auth store")
        .upsert_session(create_test_session_data_with_pds(
            session_id, did, scopes, pds_url,
        ))
        .await
        .expect("seed active session");
}

async fn seed_active_session(state: &AppState, session_id: &str, did: &str, scopes: Vec<&str>) {
    seed_active_session_with_pds(state, session_id, did, scopes, "https://pds.example.com").await;
}

fn scope_names(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_string()).collect()
}

fn assert_status(response: &TestResponse, expected: StatusCode, context: &str) {
    assert_eq!(
        response.status_code(),
        expected,
        "{context}, got {}: {}",
        response.status_code(),
        response.text()
    );
}

fn granted_scopes(response: &Value) -> BTreeSet<&str> {
    response["granted_scopes"]
        .as_array()
        .expect("granted_scopes array")
        .iter()
        .map(|scope| scope.as_str().expect("scope string"))
        .collect()
}

async fn assert_session_routes_status(
    server: &TestServer,
    session_id: &str,
    expected: StatusCode,
    context: &str,
) {
    let bearer = format!("Bearer {session_id}");
    for route in [
        "/auth/session",
        "/xrpc/app.bsky.actor.getProfile?actor=test.bsky.social",
    ] {
        let response = server.get(route).add_header(AUTHORIZATION, &bearer).await;
        assert_status(&response, expected, &format!("{context} on {route}"));
    }
}

async fn commit_after_barrier(
    server: &TestServer,
    barrier: &Barrier,
    candidate_id: &str,
) -> TestResponse {
    barrier.wait().await;
    server
        .post("/auth/upgrade/commit")
        .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
        .await
}

fn env_var_mutex() -> &'static Arc<tokio::sync::Mutex<()>> {
    static LOCK: std::sync::OnceLock<Arc<tokio::sync::Mutex<()>>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Arc::new(tokio::sync::Mutex::new(())))
}

struct EnvVarGuard {
    key: &'static str,
    previous: Option<String>,
    _lock: tokio::sync::OwnedMutexGuard<()>,
}

impl EnvVarGuard {
    async fn set(key: &'static str, value: &str) -> Self {
        let lock = env_var_mutex().clone().lock_owned().await;
        let previous = std::env::var(key).ok();
        // SAFETY: Serialized across async tests via ENV_VAR_LOCK.
        unsafe {
            std::env::set_var(key, value);
        }
        Self {
            key,
            previous,
            _lock: lock,
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        // SAFETY: Restoring prior environment variable state on test teardown.
        unsafe {
            if let Some(prev) = &self.previous {
                std::env::set_var(self.key, prev);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }
}

struct LocalRedis {
    child: Child,
}

impl Drop for LocalRedis {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum RedisGuard {
    Local(
        #[expect(
            dead_code,
            reason = "RAII guard keeps local redis-server process alive"
        )]
        LocalRedis,
    ),
    Container(
        #[expect(dead_code, reason = "RAII guard keeps Redis testcontainer alive")]
        Box<ContainerAsync<Redis>>,
    ),
}

/// Formats received mock requests for diagnostic assertion output.
/// Method and path are included along with safe body field names (redacting assertion/code/nonce/token).
fn format_mock_requests_diagnostics(requests: &[WiremockRequest]) -> String {
    if requests.is_empty() {
        return "<none>".to_string();
    }
    requests
        .iter()
        .map(|r| {
            let method = &r.method;
            let path = r.url.path();
            let fields = extract_safe_body_field_names(&r.body);
            if fields.is_empty() {
                format!("{method} {path}")
            } else {
                format!("{method} {path} (body fields: [{}])", fields.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Extracts safe body field names from a request body (JSON or form-urlencoded),
/// redacting sensitive field names containing assertion, code, nonce, or token.
/// Raw body values/secrets are never returned.
fn extract_safe_body_field_names(body: &[u8]) -> Vec<String> {
    if body.is_empty() {
        return Vec::new();
    }

    let is_sensitive = |name: &str| -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("assertion")
            || lower.contains("code")
            || lower.contains("nonce")
            || lower.contains("token")
    };

    let sanitize_field = |name: &str| -> String {
        if is_sensitive(name) {
            "[redacted]".to_string()
        } else {
            name.to_string()
        }
    };

    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
        return map.keys().map(|k| sanitize_field(k)).collect();
    }

    if let Ok(body_str) = std::str::from_utf8(body) {
        if body_str.contains('=') {
            return url::form_urlencoded::parse(body)
                .map(|(k, _)| sanitize_field(&k))
                .collect();
        }
    }

    Vec::new()
}

async fn setup_mock_oauth_provider(mock: &MockServer, did: &str, token_scope: &str) {
    let provider_url = ISSUER;
    let supported_scopes = [
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "identity:handle",
        "account:email",
        "account:status",
    ];
    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": [format!("at://{}.bsky.social", did.replace(':', "."))],
        "service": [
            {
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }
        ]
    });
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(did_doc))
        .mount(mock)
        .await;

    let protected_resource_md = json!({
        "resource": provider_url,
        "authorization_servers": [provider_url],
        "scopes_supported": supported_scopes
    });
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(protected_resource_md))
        .mount(mock)
        .await;

    let auth_server_md = json!({
        "issuer": provider_url,
        "authorization_endpoint": format!("{provider_url}/oauth/authorize"),
        "token_endpoint": format!("{provider_url}/oauth/token"),
        "pushed_authorization_request_endpoint": format!("{provider_url}/oauth/par"),
        "require_pushed_authorization_requests": true,
        "client_id_metadata_document_supported": true,
        "dpop_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": true,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": supported_scopes,
        "protected_resources": [provider_url]
    });
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_server_md))
        .mount(mock)
        .await;

    let par_resp = json!({
        "request_uri": "urn:ietf:params:oauth:request_uri:mock-par-req-999",
        "expires_in": 300
    });
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", "mock-par-nonce")
                .set_body_json(par_resp),
        )
        .mount(mock)
        .await;

    let token_resp = json!({
        "access_token": "mock-access-token-token123",
        "refresh_token": "mock-refresh-token-token123",
        "token_type": "DPoP",
        "expires_in": 3600,
        "sub": did,
        "scope": token_scope
    });
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "mock-token-nonce")
                .set_body_json(token_resp),
        )
        .mount(mock)
        .await;
}

/// Set up an isolated Redis-backed AppState and TestServer with optional custom resolver.
async fn setup_test_server_with_provider(
    provider: Option<&MockServer>,
) -> (Arc<AppState>, TestServer, OAuthUpgradeService, RedisGuard) {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (redis_url, redis_guard) = if let Some((url, local)) = start_local_redis().await {
        (url, RedisGuard::Local(local))
    } else {
        let redis = Redis::default()
            .start()
            .await
            .expect("test Redis container must start");
        let redis_url = format!(
            "redis://127.0.0.1:{}",
            redis
                .get_host_port_ipv4(6379)
                .await
                .expect("test Redis container must expose port 6379")
        );
        (redis_url, RedisGuard::Container(Box::new(redis)))
    };

    let mut config = AppConfig::load().expect("default test config must load");
    config.push.database_url = None;
    config.redis.url = redis_url;
    config.oauth.client_id = "https://api.catbird.blue/.well-known/oauth-client-metadata".into();
    config.oauth.redirect_uri = "https://api.catbird.blue/auth/callback".into();
    config.oauth.private_key_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(TEST_PRIVATE_KEY_PEM));
    config.oauth.active_key_id = "catbird-key-1".to_string();
    INIT_TEST_ENV.call_once(|| {
        std::env::set_var(
            "SESSION_ENCRYPTION_KEY",
            base64::engine::general_purpose::STANDARD.encode(TEST_ENCRYPTION_KEY),
        );
    });
    let mut state_obj = AppState::new(config)
        .await
        .expect("test Redis must be reachable");
    state_obj.session_encryption_key = Some(TEST_ENCRYPTION_KEY);

    let store = RedisAuthStore::new(
        state_obj.redis.clone(),
        state_obj.config.redis.key_prefix.clone(),
        state_obj.config.redis.session_ttl_seconds,
        Some(TEST_ENCRYPTION_KEY),
    )
    .expect("create RedisAuthStore");

    let upgrade_service = OAuthUpgradeService::from_auth_store(
        &store,
        Some(DEFAULT_UPGRADE_CALLBACK_URL.to_string()),
    );

    state_obj.auth_store = Some(Arc::new(store.clone()));

    let key = state_obj.key_store.as_ref().expect("test client key");
    let config = &state_obj.config.oauth;
    let scope = config.max_scopes.join(" ");
    let oauth_client = match provider {
        Some(mock) => GatewayOAuth::with_transport(
            store,
            key,
            &config.client_id,
            &config.redirect_uri,
            &scope,
            petrel_fixture::transport(mock),
            url::Url::parse(PLC).unwrap(),
        ),
        None => GatewayOAuth::new(store, key, &config.client_id, &config.redirect_uri, &scope),
    }
    .unwrap();
    state_obj.oauth_client = Some(Arc::new(oauth_client));

    let state = Arc::new(state_obj);
    let app = create_router(state.clone()).with_state(state.clone());
    let server = TestServer::new(app).expect("create TestServer");

    (state, server, upgrade_service, redis_guard)
}

/// Set up an isolated Redis-backed AppState and TestServer for every test.
async fn setup_test_server() -> (Arc<AppState>, TestServer, OAuthUpgradeService, RedisGuard) {
    setup_test_server_with_provider(None).await
}

async fn start_local_redis() -> Option<(String, LocalRedis)> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .expect("reserve a free loopback port for test Redis");
    let port = listener
        .local_addr()
        .expect("read reserved Redis port")
        .port();
    drop(listener);

    let candidates = std::env::var("REDIS_SERVER")
        .ok()
        .into_iter()
        .chain(["redis-server".to_string()]);

    for executable in candidates {
        let child = match Command::new(&executable)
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
            .spawn()
        {
            Ok(child) => child,
            Err(_) => continue,
        };

        let redis = LocalRedis { child };
        let redis_url = format!("redis://127.0.0.1:{port}");
        let client =
            redis::Client::open(redis_url.as_str()).expect("local Redis URL must be valid");
        for _ in 0..100 {
            if let Ok(mut connection) = client.get_multiplexed_async_connection().await {
                if redis::cmd("PING")
                    .query_async::<_, String>(&mut connection)
                    .await
                    .is_ok()
                {
                    return Some((redis_url, redis));
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
        drop(redis);
        panic!("redis-server started but did not become ready");
    }

    None
}

#[tokio::test]
async fn test_upgrade_start_missing_or_cookie_only_or_wrong_bearer_rejected() {
    let (state, server, _service, _redis) = setup_test_server().await;
    let valid_session_id = Uuid::new_v4().to_string();
    seed_active_session(
        &state,
        &valid_session_id,
        "did:plc:cookieonly",
        vec!["atproto"],
    )
    .await;

    let body = json!({
        "additional_scopes": ["identity:handle"],
        "browser_nonce": BROWSER_NONCE
    });
    let wrong_session_id = Uuid::new_v4().to_string();
    let cases = [
        (
            None,
            "Missing Authorization header must be rejected with 401",
        ),
        (
            Some(("cookie", format!("catbird_session={valid_session_id}"))),
            "Cookie-only authentication must be rejected with 401",
        ),
        (
            Some(("authorization", format!("Bearer {wrong_session_id}"))),
            "Non-existent bearer session must be rejected with 401",
        ),
        (
            Some(("authorization", "Bearer not-a-uuid-token".to_string())),
            "Malformed non-UUID bearer must be rejected with 401",
        ),
    ];

    for (header, context) in cases {
        let request = server.post("/auth/upgrade");
        let request = match header {
            Some((name, value)) => request.add_header(name, value),
            None => request,
        };
        let response = request.json(&body).await;
        assert_status(&response, StatusCode::UNAUTHORIZED, context);
    }
}

#[tokio::test]
async fn test_upgrade_start_unknown_or_disallowed_scope_rejected() {
    let (state, server, _service, _redis) = setup_test_server().await;
    let old_session_id = Uuid::new_v4().to_string();

    seed_active_session(
        &state,
        &old_session_id,
        "did:plc:upgradeuser123",
        vec!["atproto", "transition:generic"],
    )
    .await;

    let bearer = format!("Bearer {old_session_id}");
    let cases = [
        (
            json!({
                "additional_scopes": ["scope:not-allowed"],
                "browser_nonce": BROWSER_NONCE
            }),
            "Unknown scope must be rejected with 400",
        ),
        (
            json!({
                "additional_scopes": ["account:delete"],
                "browser_nonce": BROWSER_NONCE
            }),
            "Excluded scope must be rejected with 400",
        ),
        (
            json!({
                "additional_scopes": [],
                "browser_nonce": BROWSER_NONCE
            }),
            "Empty scopes must be rejected with 400",
        ),
        (
            json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": "short"
            }),
            "Invalid browser nonce must be rejected with 400",
        ),
    ];

    for (body, context) in cases {
        let response = server
            .post("/auth/upgrade")
            .add_header("authorization", &bearer)
            .json(&body)
            .await;
        assert_status(&response, StatusCode::BAD_REQUEST, context);
    }
}

#[tokio::test]
async fn test_initial_login_still_sends_core_subset() {
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    setup_mock_oauth_provider(
        &mock,
        did,
        "atproto transition:generic transition:chat.bsky",
    )
    .await;

    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let encoded_did = urlencoding::encode(did);
    let login_resp = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    let requests = mock.received_requests().await.expect("received requests");
    assert_eq!(
        login_resp.status_code(),
        StatusCode::FOUND,
        "Expected 302 Found on /auth/login, got {}: {} | mock requests: {}",
        login_resp.status_code(),
        login_resp.text(),
        format_mock_requests_diagnostics(&requests)
    );

    let location = login_resp.header("Location");
    let location_str = location.to_str().expect("valid Location header");
    assert!(
        location_str.starts_with(&format!("{}/oauth/authorize", ISSUER)),
        "Location must redirect to mock authorization endpoint, got: {location_str}"
    );

    let par_req = requests
        .iter()
        .find(|r| r.url.path() == "/oauth/par")
        .expect("PAR request recorded by mock server");

    let par_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_req.body)
            .into_owned()
            .collect();
    let par_scope = par_params.get("scope").expect("scope in PAR request");

    let actual_scopes: Vec<&str> = par_scope.split_whitespace().collect();
    let expected = default_core_and_extra_scopes();

    for scope in &expected {
        assert!(
            actual_scopes.contains(&scope.as_str()),
            "PAR scope must contain sign-in scope '{scope}', got: {par_scope}"
        );
    }
    assert_eq!(
        actual_scopes.len(),
        expected.len(),
        "PAR scope must contain exactly the sign-in scopes, got: {par_scope}"
    );

    // This server does not implement Spaces, so the upgrade scopes left out are the ones only
    // such a server can grant.
    for optional_scope in ALLOWLISTED_UPGRADE_SCOPES {
        if expected.contains(*optional_scope) {
            continue;
        }
        assert!(
            catbird::config::default_spaces_sign_in_scopes()
                .iter()
                .any(|scope| scope == optional_scope),
            "sign-in leaves out '{optional_scope}', which does not need Spaces"
        );
    }
}

#[tokio::test]
async fn test_upgrade_callback_denial_leaves_old_session_valid() {
    let provider = MockServer::start().await;
    let did_str = FIXED_TEST_DID;
    setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
    let (state, server, _service, _redis) = setup_test_server_with_provider(Some(&provider)).await;
    let old_session_id = Uuid::new_v4().to_string();
    seed_active_session_with_pds(
        &state,
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic"],
        ISSUER,
    )
    .await;
    server
        .post("/auth/upgrade")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({"additional_scopes":["identity:handle"],"browser_nonce":BROWSER_NONCE}))
        .await
        .assert_status_ok();
    let requests = provider.received_requests().await.unwrap();
    let par = requests
        .iter()
        .find(|request| request.url.path() == "/oauth/par")
        .unwrap();
    let upg_state = url::form_urlencoded::parse(&par.body)
        .find(|(name, _)| name == "state")
        .unwrap()
        .1;
    assert!(upg_state.starts_with("upg_"));

    // Simulate callback denial redirect from provider
    let callback_url = format!(
        "/auth/callback?state={}&error=access_denied&error_description=User+denied+upgrade",
        upg_state
    );
    let resp = server.get(&callback_url).await;

    // Must redirect to fixed permission callback with error
    assert_status(
        &resp,
        StatusCode::FOUND,
        "Upgrade denial must return 302 Found",
    );
    let location = resp
        .headers()
        .get("location")
        .expect("location header")
        .to_str()
        .expect("valid header value");
    assert!(
        location.starts_with("https://catbird.blue/oauth/permission-callback?error="),
        "Redirect target must be fixed permission callback: got {}",
        location
    );

    // Assert NO cookie was set
    assert!(
        resp.headers().get("set-cookie").is_none(),
        "Upgrade callback denial must NOT set session cookie"
    );

    // Assert old session remains 100% valid and active
    let session_resp = server
        .get("/auth/session")
        .add_header("authorization", format!("Bearer {}", old_session_id))
        .await;
    assert_status(
        &session_resp,
        StatusCode::OK,
        "Old session must remain valid and active after upgrade denial",
    );
    let session_json: Value = session_resp.json();
    assert_eq!(session_json["did"], did_str);
}

#[tokio::test]
async fn test_upgrade_start_and_callback_flow_success() {
    let _env_guard = EnvVarGuard::set("CATBIRD_TEST_OAUTH_IDENTIFIER", FIXED_TEST_DID).await;
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    setup_mock_oauth_provider(
        &mock,
        did,
        "atproto transition:generic transition:chat.bsky identity:handle",
    )
    .await;

    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let old_session_id = Uuid::new_v4().to_string();
    seed_active_session(
        &state,
        &old_session_id,
        did,
        vec!["atproto", "transition:generic", "transition:chat.bsky"],
    )
    .await;
    // 1. POST /auth/upgrade
    let start_body = json!({
        "additional_scopes": ["identity:handle"],
        "browser_nonce": BROWSER_NONCE,
    });
    let start_resp = server
        .post("/auth/upgrade")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&start_body)
        .await;
    let requests = mock.received_requests().await.expect("received requests");
    assert_eq!(
        start_resp.status_code(),
        StatusCode::OK,
        "Expected 200 OK on /auth/upgrade, got {}: {} | mock requests: {}",
        start_resp.status_code(),
        start_resp.text(),
        format_mock_requests_diagnostics(&requests)
    );

    let start_data: Value = start_resp.json();
    let auth_url = start_data["authorization_url"]
        .as_str()
        .expect("authorization_url string");
    assert!(
        auth_url.starts_with(&format!("{}/oauth/authorize", ISSUER)),
        "Authorization URL must point to mock provider, got: {auth_url}"
    );

    // 2. Assert upgrade PAR request parameters: redirect_uri and exact target scopes
    let par_req = requests
        .iter()
        .rfind(|r| r.url.path() == "/oauth/par")
        .expect("upgrade PAR request recorded");
    let par_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_req.body)
            .into_owned()
            .collect();

    let par_redirect_uri = par_params
        .get("redirect_uri")
        .expect("redirect_uri in PAR request");
    assert_eq!(
        par_redirect_uri, &state.config.oauth.redirect_uri,
        "Upgrade PAR redirect_uri must match registered Nest /auth/callback"
    );

    let par_scope = par_params.get("scope").expect("scope in PAR request");
    let par_scopes: Vec<&str> = par_scope.split_whitespace().collect();
    let expected_upgrade_scopes = &[
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "identity:handle",
    ];
    for s in expected_upgrade_scopes {
        assert!(
            par_scopes.contains(s),
            "PAR scope must contain '{s}', got: {par_scope}"
        );
    }
    assert_eq!(
        par_scopes.len(),
        expected_upgrade_scopes.len(),
        "PAR scope must contain exact target scopes, got: {par_scope}"
    );

    let upgrade_state = par_params
        .get("state")
        .expect("state in PAR request")
        .clone();
    assert!(
        upgrade_state.starts_with("upg_"),
        "Upgrade state must start with upg_, got: {upgrade_state}"
    );

    // 3. Provider callback: GET /auth/callback?code=...&state=...&iss=...
    let mock_uri = ISSUER;
    let callback_resp = server
        .get(&format!(
            "/auth/callback?code=mock_upgrade_code_777&state={upgrade_state}&iss={}",
            urlencoding::encode(mock_uri)
        ))
        .await;
    assert_status(
        &callback_resp,
        StatusCode::FOUND,
        "Expected 302 Found on /auth/callback",
    );

    // Assert actual callback sets no cookie
    assert!(
        callback_resp.maybe_header("Set-Cookie").is_none(),
        "Upgrade callback must not set Cookie"
    );

    // Assert Location points to FIXED_UPGRADE_CALLBACK_URL with one-time code only
    let location = callback_resp.header("Location");
    let location_str = location.to_str().expect("valid Location header");
    let loc_url = url::Url::parse(location_str).expect("valid Location URL");
    let loc_base = format!(
        "{}://{}{}",
        loc_url.scheme(),
        loc_url.host_str().unwrap(),
        loc_url.path()
    );
    assert_eq!(
        loc_base, FIXED_UPGRADE_CALLBACK_URL,
        "Callback redirect must point to FIXED_UPGRADE_CALLBACK_URL"
    );

    let query_pairs: Vec<(String, String)> = loc_url.query_pairs().into_owned().collect();
    assert_eq!(
        query_pairs.len(),
        1,
        "Location query must contain only 'code', got: {location_str}"
    );
    assert_eq!(
        query_pairs[0].0, "code",
        "Location query parameter must be 'code'"
    );
    let exchange_code = query_pairs[0].1.clone();
    assert!(!exchange_code.is_empty(), "Exchange code must not be empty");

    // Assert Location does not leak DID, grants, old session ID, or state
    assert!(!location_str.contains(did), "Location must not leak DID");
    assert!(
        !location_str.contains("identity:handle"),
        "Location must not leak grants"
    );
    assert!(
        !location_str.contains(&old_session_id),
        "Location must not leak old session ID"
    );
    assert!(
        !location_str.contains(&upgrade_state),
        "Location must not leak state"
    );

    // 4. Exchange one-time code to observe candidate_session_id
    let exchange_body = json!({
        "code": exchange_code,
        "browser_nonce": BROWSER_NONCE,
    });
    let exchange_resp = server
        .post("/auth/upgrade/exchange")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&exchange_body)
        .await;
    assert_status(
        &exchange_resp,
        StatusCode::OK,
        "Expected 200 OK on /auth/upgrade/exchange",
    );
    let exchange_data: Value = exchange_resp.json();
    let candidate_id = exchange_data["candidate_session_id"]
        .as_str()
        .expect("candidate_session_id string")
        .to_string();

    let expected_scopes = [
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "identity:handle",
    ]
    .into_iter()
    .collect();

    assert_eq!(
        exchange_data["did"].as_str(),
        Some(did),
        "Exchange response must match expected DID"
    );
    let exchange_scopes = granted_scopes(&exchange_data);
    assert_eq!(
        exchange_scopes, expected_scopes,
        "Exchange granted_scopes must match expected normalized scope set"
    );

    // Assert distinct IDs where observable
    assert_ne!(
        old_session_id, upgrade_state,
        "Old session ID and upgrade state must be distinct"
    );
    assert_ne!(
        old_session_id, candidate_id,
        "Old session ID and candidate ID must be distinct"
    );
    assert_ne!(
        upgrade_state, candidate_id,
        "Upgrade state and candidate ID must be distinct"
    );
    assert!(
        !location_str.contains(&candidate_id),
        "Location must not leak candidate session ID"
    );

    // 5. Staged candidate gets 401 on /auth/session and /xrpc before commit
    assert_session_routes_status(
        &server,
        &candidate_id,
        StatusCode::UNAUTHORIZED,
        "Staged candidate must be rejected before commit",
    )
    .await;

    // 6. Commit candidate via POST /auth/upgrade/commit
    let commit_resp = server
        .post("/auth/upgrade/commit")
        .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
        .await;
    assert_status(
        &commit_resp,
        StatusCode::OK,
        "Expected 200 OK on /auth/upgrade/commit",
    );
    let commit_data: Value = commit_resp.json();
    assert_eq!(commit_data["status"], "committed");
    assert_eq!(
        commit_data["session_id"].as_str(),
        Some(candidate_id.as_str())
    );
    assert_eq!(
        commit_data["did"].as_str(),
        Some(did),
        "Commit response must match expected DID"
    );
    let commit_scopes = granted_scopes(&commit_data);
    assert_eq!(
        commit_scopes, expected_scopes,
        "Commit granted_scopes must match expected normalized scope set"
    );

    // 7. Final /auth/session with candidate bearer succeeds
    let session_resp = server
        .get("/auth/session")
        .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
        .await;
    assert_status(
        &session_resp,
        StatusCode::OK,
        "Expected 200 OK on final /auth/session",
    );
    let session_data: Value = session_resp.json();
    assert_eq!(
        session_data["did"].as_str(),
        Some(did),
        "Final /auth/session must match expected DID"
    );
    let final_session_scopes = granted_scopes(&session_data);
    assert_eq!(
        final_session_scopes, expected_scopes,
        "Final session granted_scopes must match expected normalized scope set"
    );

    // 8. Old bearer rejected (401) on both /auth/session and /xrpc
    assert_session_routes_status(
        &server,
        &old_session_id,
        StatusCode::UNAUTHORIZED,
        "Old bearer must be rejected after commit",
    )
    .await;
}

#[tokio::test]
async fn test_upgrade_exchange_wrong_nonce_origin_or_bearer_cannot_burn_exchange() {
    let (state, server, upgrade_service, _redis) = setup_test_server().await;
    let old_session_id = Uuid::new_v4().to_string();
    let did_str = "did:plc:exchangeuser101";

    seed_active_session(
        &state,
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic"],
    )
    .await;
    let start_result = upgrade_service
        .start_upgrade_flow(
            &old_session_id,
            did_str,
            &scope_names(&["atproto", "transition:generic"]),
            &state.config.oauth.max_scopes,
            &scope_names(&["identity:handle"]),
            BROWSER_NONCE,
        )
        .await
        .expect("start upgrade flow");

    let upgraded_session = create_test_session_data(
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic", "identity:handle"],
    );
    let callback_res = upgrade_service
        .complete_callback(
            &start_result.state,
            upgraded_session,
            scope_names(&["atproto", "transition:generic", "identity:handle"]),
        )
        .await
        .expect("complete callback");

    let valid_code = callback_res.exchange_code;
    let old_bearer = format!("Bearer {}", old_session_id);

    let other_session_id = Uuid::new_v4().to_string();
    seed_active_session(
        &state,
        &other_session_id,
        "did:plc:otheruser999",
        vec!["atproto"],
    )
    .await;

    let exchange_req = json!({"code": valid_code.clone(), "browser_nonce": BROWSER_NONCE});
    let wrong_nonce_req = json!({
        "code": valid_code,
        "browser_nonce": "WRONG2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0V"
    });
    let other_bearer = format!("Bearer {other_session_id}");
    let invalid_cases = [
        (
            &other_bearer,
            CATBIRD_ORIGIN,
            &exchange_req,
            "Wrong bearer must return 401",
        ),
        (
            &old_bearer,
            CATBIRD_ORIGIN,
            &wrong_nonce_req,
            "Wrong browser nonce must return 401",
        ),
        (
            &old_bearer,
            "https://evil.attacker.com",
            &exchange_req,
            "Wrong origin must return 401",
        ),
    ];
    for (bearer, origin, body, context) in invalid_cases {
        let response = server
            .post("/auth/upgrade/exchange")
            .add_header(AUTHORIZATION, bearer)
            .add_header("origin", origin)
            .json(body)
            .await;
        assert_status(&response, StatusCode::UNAUTHORIZED, context);
    }

    // 6d. Correct bearer + correct nonce + exact origin https://catbird.blue -> 200 OK
    let resp = server
        .post("/auth/upgrade/exchange")
        .add_header("authorization", &old_bearer)
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&exchange_req)
        .await;
    assert_status(
        &resp,
        StatusCode::OK,
        "Correct exchange parameters must return 200 OK",
    );

    let exchange_resp: Value = resp.json();
    assert_eq!(
        exchange_resp["candidate_session_id"].as_str(),
        Some(callback_res.candidate_session_id.as_str())
    );
    assert_eq!(exchange_resp["did"], did_str);
    assert!(exchange_resp["granted_scopes"]
        .as_array()
        .expect("granted_scopes array")
        .iter()
        .any(|scope| scope == "identity:handle"));

    // 6e. Replay with burned exchange code -> 401
    let replay_resp = server
        .post("/auth/upgrade/exchange")
        .add_header("authorization", &old_bearer)
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&exchange_req)
        .await;
    assert_status(
        &replay_resp,
        StatusCode::UNAUTHORIZED,
        "Burned exchange code must return 401 on replay",
    );
}

#[tokio::test]
async fn test_staged_candidate_gets_401_on_auth_session_and_xrpc() {
    let (state, server, upgrade_service, _redis) = setup_test_server().await;
    let old_session_id = Uuid::new_v4().to_string();
    let did_str = "did:plc:stageduser202";

    seed_active_session(&state, &old_session_id, did_str, vec!["atproto"]).await;
    let start_result = upgrade_service
        .start_upgrade_flow(
            &old_session_id,
            did_str,
            &scope_names(&["atproto"]),
            &state.config.oauth.max_scopes,
            &scope_names(&["identity:handle"]),
            BROWSER_NONCE,
        )
        .await
        .expect("start upgrade flow");

    let upgraded_session =
        create_test_session_data(&old_session_id, did_str, vec!["atproto", "identity:handle"]);
    let callback_res = upgrade_service
        .complete_callback(
            &start_result.state,
            upgraded_session,
            scope_names(&["atproto", "identity:handle"]),
        )
        .await
        .expect("complete callback");

    let candidate_id = callback_res.candidate_session_id;
    let candidate_bearer = format!("Bearer {}", candidate_id);
    // A staged candidate cannot be used to begin or exchange another upgrade.
    let start_resp = server
        .post("/auth/upgrade")
        .add_header("authorization", &candidate_bearer)
        .json(&json!({
            "additional_scopes": ["identity:handle"],
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(
        &start_resp,
        StatusCode::UNAUTHORIZED,
        "Staged candidate must not start upgrade flow",
    );
    let exchange_resp = server
        .post("/auth/upgrade/exchange")
        .add_header("authorization", &candidate_bearer)
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({
            "code": "not-a-real-code",
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(
        &exchange_resp,
        StatusCode::UNAUTHORIZED,
        "Staged candidate must not exchange code",
    );

    // 7. Staged candidate on /auth/session and /xrpc -> 401 Unauthorized
    assert_session_routes_status(
        &server,
        &candidate_id,
        StatusCode::UNAUTHORIZED,
        "Staged candidate must not be recognized before commit",
    )
    .await;
}

#[tokio::test]
async fn test_upgrade_commit_idempotent_and_lifecycle() {
    let (state, server, upgrade_service, _redis) = setup_test_server().await;
    let old_session_id = Uuid::new_v4().to_string();
    let did_str = "did:plc:committestuser303";

    seed_active_session(
        &state,
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic"],
    )
    .await;
    let start_result = upgrade_service
        .start_upgrade_flow(
            &old_session_id,
            did_str,
            &scope_names(&["atproto", "transition:generic"]),
            &state.config.oauth.max_scopes,
            &scope_names(&["identity:handle"]),
            BROWSER_NONCE,
        )
        .await
        .expect("start upgrade flow");

    let upgraded_session = create_test_session_data(
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic", "identity:handle"],
    );
    let callback_res = upgrade_service
        .complete_callback(
            &start_result.state,
            upgraded_session,
            scope_names(&["atproto", "transition:generic", "identity:handle"]),
        )
        .await
        .expect("complete callback");
    // The superseded old session is not allowed to commit the candidate.
    let old_commit = server
        .post("/auth/upgrade/commit")
        .add_header("authorization", format!("Bearer {}", old_session_id))
        .await;
    assert_status(
        &old_commit,
        StatusCode::UNAUTHORIZED,
        "Old session cannot commit candidate",
    );

    let candidate_id = callback_res.candidate_session_id;
    let candidate_bearer = format!("Bearer {}", candidate_id);

    // 8a. First commit -> 200 OK
    let resp = server
        .post("/auth/upgrade/commit")
        .add_header("authorization", &candidate_bearer)
        .await;
    assert_status(
        &resp,
        StatusCode::OK,
        "First commit must succeed with 200 OK",
    );

    let commit_resp1: Value = resp.json();
    assert_eq!(commit_resp1["status"], "committed");
    assert_eq!(
        commit_resp1["session_id"].as_str(),
        Some(candidate_id.as_str())
    );
    assert_eq!(commit_resp1["did"], did_str);
    assert!(commit_resp1["granted_scopes"]
        .as_array()
        .expect("granted_scopes array")
        .iter()
        .any(|scope| scope == "identity:handle"));

    // 8b. Idempotent commit replay with same candidate -> 200 OK with identical payload
    let replay_resp = server
        .post("/auth/upgrade/commit")
        .add_header("authorization", &candidate_bearer)
        .await;
    assert_status(
        &replay_resp,
        StatusCode::OK,
        "Commit replay must be idempotent and return 200 OK",
    );
    let commit_resp2: Value = replay_resp.json();
    assert_eq!(commit_resp1, commit_resp2);

    // 9a. Old session rejected after commit on /auth/session -> 401
    let old_session_resp = server
        .get("/auth/session")
        .add_header("authorization", format!("Bearer {}", old_session_id))
        .await;
    assert_status(
        &old_session_resp,
        StatusCode::UNAUTHORIZED,
        "Old session must be rejected with 401 after commit",
    );

    // 9b. Promoted candidate is now active on /auth/session -> 200 OK
    let candidate_session_resp = server
        .get("/auth/session")
        .add_header("authorization", &candidate_bearer)
        .await;
    assert_status(
        &candidate_session_resp,
        StatusCode::OK,
        "Promoted candidate session must be active on /auth/session",
    );

    let session_val: Value = candidate_session_resp.json();
    assert_eq!(session_val["did"], did_str);
    let scopes_arr = session_val["granted_scopes"]
        .as_array()
        .expect("granted_scopes array");
    assert!(scopes_arr
        .iter()
        .any(|s| s.as_str() == Some("identity:handle")));
}

#[tokio::test]
async fn test_concurrent_candidate_loses_without_winner_id() {
    let (state, server, upgrade_service, _redis) = setup_test_server().await;
    let old_session_id = Uuid::new_v4().to_string();
    let did_str = "did:plc:concurrentuser404";

    seed_active_session(&state, &old_session_id, did_str, vec!["atproto"]).await;

    let flow_specs = [
        (BROWSER_NONCE, "identity:handle", "identity:handle"),
        (
            "B1C2D3E4F5G6H7I8J9K0L1M2N3O4P5Q6R7S8T9U0V1W",
            "account:email?action=manage",
            "account:email?action=manage",
        ),
    ];
    let mut candidate_ids = Vec::with_capacity(flow_specs.len());
    for (nonce, additional_scope, parsed_scope) in flow_specs {
        let start = upgrade_service
            .start_upgrade_flow(
                &old_session_id,
                did_str,
                &scope_names(&["atproto"]),
                &state.config.oauth.max_scopes,
                &scope_names(&[additional_scope]),
                nonce,
            )
            .await
            .expect("start competing upgrade flow");
        let upgraded_session =
            create_test_session_data(&old_session_id, did_str, vec!["atproto", parsed_scope]);
        let callback = upgrade_service
            .complete_callback(
                &start.state,
                upgraded_session,
                scope_names(&["atproto", additional_scope]),
            )
            .await
            .expect("complete competing upgrade callback");
        candidate_ids.push(callback.candidate_session_id);
    }
    let [candidate1_id, candidate2_id]: [String; 2] = candidate_ids
        .try_into()
        .expect("exactly two competing candidates");

    // Both requests must reach the barrier before either commit is issued.
    let barrier = Barrier::new(2);
    let (resp1, resp2) = tokio::join!(
        commit_after_barrier(&server, &barrier, &candidate1_id),
        commit_after_barrier(&server, &barrier, &candidate2_id),
    );
    let status1 = resp1.status_code();
    let status2 = resp2.status_code();

    // Assert exactly one 200 OK and one 409 Conflict regardless of winner
    assert!(
        (status1 == StatusCode::OK && status2 == StatusCode::CONFLICT)
            || (status1 == StatusCode::CONFLICT && status2 == StatusCode::OK),
        "Expected exactly one 200 OK and one 409 Conflict, got status1={status1}, status2={status2}"
    );

    let (winner_id, winner_resp, loser_id, loser_resp, expected_winner_scopes) =
        if status1 == StatusCode::OK {
            (
                &candidate1_id,
                resp1,
                &candidate2_id,
                resp2,
                BTreeSet::from(["atproto", "identity:handle"]),
            )
        } else {
            (
                &candidate2_id,
                resp2,
                &candidate1_id,
                resp1,
                BTreeSet::from(["atproto", "account:email?action=manage"]),
            )
        };

    let winner_commit_data: Value = winner_resp.json();
    assert_eq!(winner_commit_data["status"], "committed");
    assert_eq!(
        winner_commit_data["session_id"].as_str(),
        Some(winner_id.as_str()),
        "Commit response session_id must match the winning candidate ID"
    );
    assert_eq!(
        winner_commit_data["did"].as_str(),
        Some(did_str),
        "Commit response DID must match expected DID"
    );
    let commit_scopes = granted_scopes(&winner_commit_data);
    assert_eq!(
        commit_scopes, expected_winner_scopes,
        "Commit granted_scopes must match expected scope set for winning candidate"
    );

    // Invariant: Loser response body and headers must NOT leak winner's candidate UUID
    let loser_text = loser_resp.text();
    assert!(
        !loser_text.contains(winner_id),
        "Error response body must NOT leak winning candidate ID"
    );

    for (hdr_name, hdr_val) in loser_resp.headers() {
        if let Ok(val_str) = hdr_val.to_str() {
            assert!(
                !val_str.contains(winner_id),
                "Header {hdr_name} must NOT leak winning candidate ID"
            );
        }
    }

    // Winner bearer is active on /auth/session with exact DID and scope set
    let winner_bearer = format!("Bearer {winner_id}");
    let winner_session_resp = server
        .get("/auth/session")
        .add_header(AUTHORIZATION, &winner_bearer)
        .await;
    assert_status(
        &winner_session_resp,
        StatusCode::OK,
        "Winning candidate session must be active on /auth/session",
    );
    let winner_session_data: Value = winner_session_resp.json();
    assert_eq!(
        winner_session_data["did"].as_str(),
        Some(did_str),
        "Winner session DID on /auth/session must match expected DID"
    );
    let winner_session_scopes = granted_scopes(&winner_session_data);
    assert_eq!(
        winner_session_scopes, expected_winner_scopes,
        "Winner session granted_scopes on /auth/session must match exact scope set"
    );

    // Winner bearer is active and authenticated on /xrpc (does not return 401 Unauthorized)
    let winner_xrpc_resp = server
        .get("/xrpc/app.bsky.actor.getProfile?actor=test.bsky.social")
        .add_header(AUTHORIZATION, &winner_bearer)
        .await;
    assert_ne!(
        winner_xrpc_resp.status_code(),
        StatusCode::UNAUTHORIZED,
        "Winning candidate must pass authentication on /xrpc"
    );

    // Loser bearer returns 401 Unauthorized on both /auth/session and /xrpc
    assert_session_routes_status(
        &server,
        loser_id,
        StatusCode::UNAUTHORIZED,
        "Losing candidate must be rejected with 401",
    )
    .await;

    // Old superseded bearer returns 401 Unauthorized on both /auth/session and /xrpc
    assert_session_routes_status(
        &server,
        &old_session_id,
        StatusCode::UNAUTHORIZED,
        "Old bearer must be rejected with 401 after commit",
    )
    .await;
}

#[tokio::test]
async fn test_upgrade_limiter_runs_before_auth_for_stable_client_ip() {
    let (_state, server, _service, _redis) = setup_test_server().await;
    let body = json!({
        "additional_scopes": ["identity:handle"],
        "browser_nonce": BROWSER_NONCE
    });

    for _ in 0..20 {
        let response = server
            .post("/auth/upgrade")
            .add_header("x-forwarded-for", "198.51.100.42")
            .json(&body)
            .await;
        assert_status(
            &response,
            StatusCode::UNAUTHORIZED,
            "Expected 401 Unauthorized before rate limit",
        );
    }

    let limited = server
        .post("/auth/upgrade")
        .add_header("x-forwarded-for", "198.51.100.42")
        .json(&body)
        .await;
    assert_status(
        &limited,
        StatusCode::TOO_MANY_REQUESTS,
        "Expected 429 Too Many Requests when rate limited",
    );
    assert!(limited
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|seconds| seconds > 0));
}

fn extract_oauth_request_client_id(req: &WiremockRequest) -> Option<String> {
    let params: std::collections::HashMap<String, String> = url::form_urlencoded::parse(&req.body)
        .into_owned()
        .collect();
    if let Some(cid) = params.get("client_id") {
        if !cid.is_empty() {
            return Some(cid.clone());
        }
    }
    let assertion = params.get("client_assertion")?;
    let payload_b64 = assertion.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    json.get("sub")
        .or_else(|| json.get("iss"))
        .and_then(|v| v.as_str())
        .map(String::from)
}

#[tokio::test]
async fn test_b2_catmos_oauth_profile_selects_catmos_client_across_refresh_upgrade_and_logout() {
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    let provider_url = ISSUER;
    let catmos_client_id_str = "https://catmos.catbird.blue/client-metadata.json";

    // Mount DID doc + OAuth metadata WITH revocation_endpoint
    let supported_scopes = [
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "identity:handle",
        "account:email",
        "account:status",
    ];
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "alsoKnownAs": [format!("at://{}.bsky.social", did.replace(':', "."))],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": provider_url,
            "authorization_servers": [provider_url],
            "scopes_supported": supported_scopes
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": provider_url,
            "authorization_endpoint": format!("{provider_url}/oauth/authorize"),
            "token_endpoint": format!("{provider_url}/oauth/token"),
            "revocation_endpoint": format!("{provider_url}/oauth/revoke"),
            "pushed_authorization_request_endpoint": format!("{provider_url}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": supported_scopes,
            "protected_resources": [provider_url]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", "catmos-par-nonce")
                .set_body_json(json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:catmos-par-1",
                    "expires_in": 300
                })),
        )
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "refreshed-catmos-access-token",
            "refresh_token": "refreshed-catmos-refresh-token",
            "token_type": "DPoP",
            "expires_in": 3600,
            "sub": did,
            "scope": "atproto transition:generic identity:handle"
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;

    let (base_state, _old_server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let base_store = base_state
        .auth_store
        .as_ref()
        .expect("auth_store")
        .as_ref()
        .clone();
    let catmos_store = base_store.with_oauth_profile("catmos");

    let catmos_scope_names = scope_names(&["atproto", "transition:generic", "identity:handle"]);
    let catmos_scopes_vec =
        catbird::config::OAuthConfig::parse_and_validate_scopes(&catmos_scope_names).unwrap();
    let catmos_client = GatewayOAuth::with_transport(
        catmos_store.clone(),
        base_state.key_store.as_ref().expect("test client key"),
        catmos_client_id_str,
        "https://api.catbird.blue/auth/callback",
        &catmos_scope_names.join(" "),
        petrel_fixture::transport(&mock),
        url::Url::parse(PLC).unwrap(),
    )
    .unwrap();

    let mut state_clone: AppState = (*base_state).clone();
    state_clone.catmos_oauth_client = Some(Arc::new(catmos_client));
    state_clone.catmos_oauth_scopes = catmos_scopes_vec;
    state_clone.catmos_oauth_upgrade_scopes = catmos_scope_names;
    let state = Arc::new(state_clone);
    let app = create_router(state.clone()).with_state(state.clone());
    let server = TestServer::new(app).expect("create TestServer");

    // 1. Verify oauth_client_for_profile helper + legacy session default ("catbird")
    assert!(Arc::ptr_eq(
        state
            .oauth_client_for_profile("catmos")
            .expect("catmos client"),
        state.catmos_oauth_client.as_ref().unwrap()
    ));
    assert!(Arc::ptr_eq(
        state
            .oauth_client_for_profile("catbird")
            .expect("catbird client"),
        state.oauth_client.as_ref().unwrap()
    ));

    let legacy_session_id = Uuid::new_v4().to_string();
    let legacy_data =
        create_test_session_data_with_pds(&legacy_session_id, did, vec!["atproto"], provider_url);
    // Write raw ClientSessionData JSON WITHOUT oauth_profile field to verify #[serde(default)] backwards compatibility
    let legacy_session_key = base_store.session_key(did, &legacy_session_id);
    let legacy_json = serde_json::to_string(&legacy_data).unwrap();
    assert!(!legacy_json.contains("oauth_profile"));
    let legacy_meta =
        catbird::services::EnvelopeMetadata::new("session", &legacy_session_key, Some(did), None);
    let legacy_sealed =
        catbird::services::seal_v2_with_metadata(&TEST_ENCRYPTION_KEY, &legacy_json, &legacy_meta)
            .unwrap();
    {
        let mut conn = state.redis.clone();
        redis::cmd("SET")
            .arg(&legacy_session_key)
            .arg(&legacy_sealed)
            .arg("EX")
            .arg(3600)
            .query_async::<_, ()>(&mut conn)
            .await
            .unwrap();
    }
    assert_eq!(
        state.session_oauth_profile(did, &legacy_session_id).await,
        "catbird",
        "Legacy sessions without oauth_profile field must default to 'catbird'"
    );

    // 2. Seed an expired catmos session so auth_middleware refreshes it via catmos_oauth_client
    let catmos_session_id = Uuid::new_v4().to_string();
    let mut catmos_session_data = create_test_session_data_with_pds(
        &catmos_session_id,
        did,
        vec!["atproto", "transition:generic"],
        provider_url,
    );
    catmos_session_data.authserver_token_endpoint = format!("{provider_url}/oauth/token");
    catmos_session_data.authserver_revocation_endpoint =
        Some(format!("{provider_url}/oauth/revoke"));
    catmos_session_data.token_set.expires_at = Some(
        petrel_core::Datetime::parse((Utc::now() - chrono::Duration::minutes(5)).to_rfc3339())
            .unwrap(),
    );
    catmos_store
        .upsert_session(catmos_session_data)
        .await
        .expect("seed catmos session");
    assert_eq!(
        state.session_oauth_profile(did, &catmos_session_id).await,
        "catmos"
    );

    let bearer = format!("Bearer {catmos_session_id}");
    let session_resp = server
        .get("/auth/session")
        .add_header(AUTHORIZATION, &bearer)
        .await;
    assert_status(
        &session_resp,
        StatusCode::OK,
        "catmos /auth/session refresh",
    );

    let reqs_after_refresh = mock.received_requests().await.unwrap();
    let refresh_req = reqs_after_refresh
        .iter()
        .find(|r| r.url.path() == "/oauth/token")
        .expect("auth_middleware should refresh expired catmos token at /oauth/token");
    assert_eq!(
        extract_oauth_request_client_id(refresh_req).as_deref(),
        Some(catmos_client_id_str),
        "Token refresh in auth_middleware MUST use catmos OAuth client"
    );

    // 3. Upgrade start MUST use catmos OAuth client for PAR
    let _id_guard = EnvVarGuard::set("CATBIRD_TEST_OAUTH_IDENTIFIER", did).await;
    let upgrade_resp = server
        .post("/auth/upgrade")
        .add_header(AUTHORIZATION, &bearer)
        .json(&json!({
            "additional_scopes": ["identity:handle"],
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(&upgrade_resp, StatusCode::OK, "catmos /auth/upgrade start");

    let reqs_after_par = mock.received_requests().await.unwrap();
    let par_req = reqs_after_par
        .iter()
        .rfind(|r| r.url.path() == "/oauth/par")
        .expect("upgrade_start should send PAR");
    assert_eq!(
        extract_oauth_request_client_id(par_req).as_deref(),
        Some(catmos_client_id_str),
        "upgrade_start PAR MUST use catmos OAuth client"
    );
    let par_form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_req.body)
            .into_owned()
            .collect();
    let par_scopes = par_form
        .get("scope")
        .expect("upgrade PAR carries an explicit scope set");
    assert!(
        par_scopes
            .split_whitespace()
            .any(|scope| scope == "transition:generic"),
        "Catmos registered grants must survive an unrelated upgrade: {par_scopes}"
    );

    // 4. Logout MUST use catmos OAuth client for remote PDS token revocation.
    // Under main's logout_cleanup coordinator, upstream revocation executes only
    // when retiring the final active session for an account and requires push_db
    // for SQL inventory fencing.
    let logout_did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    Mock::given(method("GET"))
        .and(path(format!("/{logout_did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": logout_did,
            "alsoKnownAs": ["at://catmoslogout.bsky.social"],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }]
        })))
        .mount(&mock)
        .await;

    let admin_db_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://localhost/postgres".to_string());
    let admin_pool = sqlx::PgPool::connect(&admin_db_url)
        .await
        .expect("connect local postgres for B-2 logout test");
    let temp_db_name = format!("test_b2_logout_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE \"{temp_db_name}\""))
        .execute(&admin_pool)
        .await
        .expect("create temp db for B-2 logout test");
    let mut temp_db_url = url::Url::parse(&admin_db_url).expect("parse DATABASE_URL");
    temp_db_url.set_path(&temp_db_name);
    let temp_pool = sqlx::PgPool::connect(temp_db_url.as_str())
        .await
        .expect("connect temp db for B-2 logout test");
    sqlx::migrate!("./migrations")
        .run(&temp_pool)
        .await
        .expect("run migrations on temp db for B-2 logout test");

    let mut logout_state_clone: AppState = (*state).clone();
    logout_state_clone.push_db = Some(temp_pool.clone());
    let logout_state = Arc::new(logout_state_clone);
    let logout_app = create_router(logout_state.clone()).with_state(logout_state.clone());
    let logout_server = TestServer::new(logout_app).expect("create logout TestServer");

    let catmos_logout_id = Uuid::new_v4().to_string();
    let mut logout_data = create_test_session_data_with_pds(
        &catmos_logout_id,
        logout_did,
        vec!["atproto", "transition:generic"],
        provider_url,
    );
    logout_data.authserver_token_endpoint = format!("{provider_url}/oauth/token");
    logout_data.authserver_revocation_endpoint = Some(format!("{provider_url}/oauth/revoke"));
    catmos_store
        .upsert_session(logout_data)
        .await
        .expect("seed catmos logout session");

    let logout_resp = logout_server
        .post("/auth/logout")
        .add_header(AUTHORIZATION, format!("Bearer {catmos_logout_id}"))
        .await;
    assert_status(&logout_resp, StatusCode::OK, "catmos /auth/logout");

    temp_pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE \"{temp_db_name}\" WITH (FORCE)"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;

    let reqs_after_logout = mock.received_requests().await.unwrap();
    let revoke_req = reqs_after_logout
        .iter()
        .rfind(|r| r.url.path() == "/oauth/revoke")
        .expect("logout should call /oauth/revoke on PDS");
    assert_eq!(
        extract_oauth_request_client_id(revoke_req).as_deref(),
        Some(catmos_client_id_str),
        "logout remote PDS revocation MUST use catmos OAuth client"
    );
}

async fn setup_test_server_with_granular_initial_scopes(
    provider: &MockServer,
) -> (Arc<AppState>, TestServer, OAuthUpgradeService, RedisGuard) {
    let (state, _server, upgrade_service, redis_guard) =
        setup_test_server_with_provider(Some(provider)).await;
    let mut cfg = (*state.config).clone();
    cfg.oauth.initial_scopes = catbird::config::granular_initial_scopes();
    cfg.oauth.max_scopes = catbird::config::default_max_scopes();
    cfg.oauth.scopes = cfg.oauth.max_scopes.clone();

    let mut cloned_state = (*state).clone();
    cloned_state.config = Arc::new(cfg);
    let updated_state = Arc::new(cloned_state);
    let app = create_router(updated_state.clone()).with_state(updated_state.clone());
    let server = TestServer::new(app).expect("create granular TestServer");
    (updated_state, server, upgrade_service, redis_guard)
}

#[tokio::test]
async fn test_granular_login_par_invalid_scope_ends_with_legacy_scopes() {
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    let provider_url = ISSUER;

    // DID doc + OAuth discovery metadata
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "alsoKnownAs": ["at://alice.bsky.social"],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": provider_url,
            "authorization_servers": [provider_url],
            "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky"]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": provider_url,
            "authorization_endpoint": format!("{provider_url}/oauth/authorize"),
            "token_endpoint": format!("{provider_url}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{provider_url}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky"],
            "protected_resources": [provider_url]
        })))
        .mount(&mock)
        .await;

    // Reject granular PAR with `invalid_scope`; accept legacy PAR on retry.
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(|req: &WiremockRequest| {
            let params: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(&req.body)
                    .into_owned()
                    .collect();
            let scope = params.get("scope").map(String::as_str).unwrap_or("");
            if scope.contains("include:") {
                ResponseTemplate::new(400)
                    .insert_header("DPoP-Nonce", "mock-par-nonce-1")
                    .set_body_json(json!({
                        "error": "invalid_scope",
                        "error_description": "Permission sets are not supported on this PDS"
                    }))
            } else {
                ResponseTemplate::new(201)
                    .insert_header("DPoP-Nonce", "mock-par-nonce-2")
                    .set_body_json(json!({
                        "request_uri": "urn:ietf:params:oauth:request_uri:legacy-fallback-1",
                        "expires_in": 300
                    }))
            }
        })
        .mount(&mock)
        .await;

    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_granular_initial_scopes(&mock).await;

    let encoded_did = urlencoding::encode(did);
    let login_resp = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    assert_status(
        &login_resp,
        StatusCode::FOUND,
        "Granular login must fall back to legacy PAR on invalid_scope",
    );
    let location = login_resp.header("Location").to_str().unwrap().to_string();
    assert!(
        location.contains("legacy-fallback-1"),
        "Expected redirect to legacy fallback request_uri, got: {location}"
    );

    let requests = mock.received_requests().await.unwrap();
    let par_reqs: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/oauth/par")
        .collect();
    assert_eq!(
        par_reqs.len(),
        4,
        "Expected exactly 4 PAR requests (widest, baseline extra, granular, then legacy), got {}",
        par_reqs.len()
    );

    let first_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_reqs[0].body)
            .into_owned()
            .collect();
    let first_scopes: Vec<&str> = first_params["scope"].split_whitespace().collect();
    assert!(first_scopes
        .contains(&"include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview"));
    assert!(first_scopes.contains(&catbird::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE));
    assert!(first_scopes.contains(&"rpc:app.bsky.video.getUploadLimits?aud=*"));
    assert!(first_scopes.contains(&"rpc:app.bsky.video.uploadVideo?aud=*"));
    assert!(first_scopes.contains(&"rpc:com.atproto.moderation.createReport?aud=*"));

    let baseline_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_reqs[1].body)
            .into_owned()
            .collect();
    let baseline_scopes: BTreeSet<String> = baseline_params["scope"]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    assert_eq!(baseline_scopes, default_baseline_core_and_extra_scopes());

    let second_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_reqs[2].body)
            .into_owned()
            .collect();
    let second_scopes: BTreeSet<String> = second_params["scope"]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    assert_eq!(second_scopes, default_core_scopes());

    let third_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_reqs[3].body)
            .into_owned()
            .collect();
    let third_scopes: BTreeSet<&str> = third_params["scope"].split_whitespace().collect();
    let expected_legacy: BTreeSet<&str> = ["atproto", "transition:generic", "transition:chat.bsky"]
        .into_iter()
        .collect();
    assert_eq!(third_scopes, expected_legacy);
}

#[tokio::test]
async fn test_granular_login_par_invalid_scope_stops_after_legacy_retry() {
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    let provider_url = ISSUER;

    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "alsoKnownAs": ["at://alice.bsky.social"],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": provider_url,
            "authorization_servers": [provider_url],
            "scopes_supported": ["atproto"]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": provider_url,
            "authorization_endpoint": format!("{provider_url}/oauth/authorize"),
            "token_endpoint": format!("{provider_url}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{provider_url}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["atproto"],
            "protected_resources": [provider_url]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("DPoP-Nonce", "mock-par-nonce-fail")
                .set_body_json(json!({
                    "error": "invalid_scope",
                    "error_description": "Scope rejected"
                })),
        )
        .mount(&mock)
        .await;

    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_granular_initial_scopes(&mock).await;

    let encoded_did = urlencoding::encode(did);
    let login_resp = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    assert_status(
        &login_resp,
        StatusCode::BAD_REQUEST,
        "Repeated invalid_scope must fail cleanly after the legacy attempt",
    );
    let par_reqs: Vec<_> = mock
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/oauth/par")
        .collect();
    assert_eq!(
        par_reqs.len(),
        4,
        "Must attempt the widest, baseline extra, and granular PARs + at most 1 legacy retry"
    );
}

#[tokio::test]
async fn test_granular_login_callback_refuses_stripped_token_and_falls_back_to_legacy() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    let provider_url = ISSUER;

    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "alsoKnownAs": ["at://alice.bsky.social"],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": provider_url
            }]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": provider_url,
            "authorization_servers": [provider_url],
            "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky"]
        })))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": provider_url,
            "authorization_endpoint": format!("{provider_url}/oauth/authorize"),
            "token_endpoint": format!("{provider_url}/oauth/token"),
            "revocation_endpoint": format!("{provider_url}/oauth/revoke"),
            "pushed_authorization_request_endpoint": format!("{provider_url}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky"],
            "protected_resources": [provider_url]
        })))
        .mount(&mock)
        .await;

    let par_count = Arc::new(AtomicUsize::new(0));
    let par_count_clone = par_count.clone();
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(move |_req: &WiremockRequest| {
            let n = par_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", format!("par-nonce-{n}"))
                .set_body_json(json!({
                    "request_uri": format!("urn:ietf:params:oauth:request_uri:req-{n}"),
                    "expires_in": 300
                }))
        })
        .mount(&mock)
        .await;

    let token_count = Arc::new(AtomicUsize::new(0));
    let token_count_clone = token_count.clone();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(move |_req: &WiremockRequest| {
            let n = token_count_clone.fetch_add(1, Ordering::SeqCst);
            let scope = if n == 0 {
                // First token: older PDS silently stripped unknown granular scopes -> ONLY `atproto`!
                "atproto"
            } else {
                // Second token (legacy retry): grants full legacy scopes
                "atproto transition:generic transition:chat.bsky"
            };
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", format!("token-nonce-{n}"))
                .set_body_json(json!({
                    "access_token": format!("mock-access-{n}"),
                    "refresh_token": format!("mock-refresh-{n}"),
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "sub": did,
                    "scope": scope
                }))
        })
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200).insert_header("DPoP-Nonce", "revoke-nonce"))
        .mount(&mock)
        .await;

    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_granular_initial_scopes(&mock).await;

    // 1. Start granular login
    let encoded_did = urlencoding::encode(did);
    let login_resp = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    assert_status(&login_resp, StatusCode::FOUND, "Initial granular login PAR");

    let reqs1 = mock.received_requests().await.unwrap();
    let par1 = reqs1.iter().find(|r| r.url.path() == "/oauth/par").unwrap();
    let state1 = url::form_urlencoded::parse(&par1.body)
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // 2. Callback returns token with ONLY `atproto` -> must NOT persist session,
    //    must revoke upstream token, and must 302 to legacy-scope PAR!
    let cb1_resp = server
        .get(&format!(
            "/auth/callback?code=code-1&state={}&iss={}",
            urlencoding::encode(&state1),
            urlencoding::encode(provider_url)
        ))
        .await;
    assert_status(
        &cb1_resp,
        StatusCode::FOUND,
        "Stripped granular callback must redirect to legacy retry",
    );
    let cb1_loc = cb1_resp.header("Location").to_str().unwrap().to_string();
    assert!(
        cb1_loc.starts_with(&format!("{provider_url}/oauth/authorize"))
            && cb1_loc.contains("req-2"),
        "Callback must redirect to retry authorize URL, got: {cb1_loc}"
    );

    // Confirm ZERO sessions were persisted in Redis for this DID!
    let mut redis_conn = state.redis.clone();
    let session_keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("{}session:{did}_*", state.config.redis.key_prefix))
        .query_async(&mut redis_conn)
        .await
        .unwrap();
    assert!(
        session_keys.is_empty(),
        "Broken scope-stripped session must NEVER be persisted in Redis; found: {session_keys:?}"
    );

    // Confirm upstream revocation was called and second PAR requested legacy scopes.
    let reqs2 = mock.received_requests().await.unwrap();
    assert!(
        reqs2.iter().any(|r| r.url.path() == "/oauth/revoke"),
        "Broken token must be revoked upstream"
    );
    let par_reqs: Vec<_> = reqs2
        .iter()
        .filter(|r| r.url.path() == "/oauth/par")
        .collect();
    assert_eq!(par_reqs.len(), 2);
    let par2_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_reqs[1].body)
            .into_owned()
            .collect();
    let par2_scopes: BTreeSet<&str> = par2_params["scope"].split_whitespace().collect();
    let expected_legacy: BTreeSet<&str> = ["atproto", "transition:generic", "transition:chat.bsky"]
        .into_iter()
        .collect();
    assert_eq!(par2_scopes, expected_legacy);
    let state2 = par2_params["state"].clone();

    // 3. Completing the second (legacy) callback succeeds and persists the session cleanly!
    let cb2_resp = server
        .get(&format!(
            "/auth/callback?code=code-2&state={}&iss={}",
            urlencoding::encode(&state2),
            urlencoding::encode(provider_url)
        ))
        .await;
    assert_status(
        &cb2_resp,
        StatusCode::FOUND,
        "Legacy fallback callback must succeed",
    );
    let cb2_loc = cb2_resp.header("Location").to_str().unwrap().to_string();
    assert!(
        cb2_loc.starts_with("https://catbird.blue/oauth/callback?code="),
        "Legacy fallback callback must return exchange redirect, got: {cb2_loc}"
    );

    let exchange_code = url::Url::parse(&cb2_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let exchange_resp = server
        .post("/auth/exchange")
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({
            "code": exchange_code,
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(
        &exchange_resp,
        StatusCode::OK,
        "Legacy fallback /auth/exchange",
    );
    let session_id = exchange_resp.json::<Value>()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = state
        .auth_store
        .as_ref()
        .unwrap()
        .get_session(&Did::parse(did).unwrap(), &session_id)
        .await
        .unwrap()
        .expect("fallback session persisted");
    assert_eq!(
        stored.requested_scopes,
        Some(catbird::config::legacy_initial_scopes())
    );
}

#[tokio::test]
async fn test_granular_upgrade_preserves_include_sets_across_expanded_server_grants() {
    let mock = MockServer::start().await;
    let did = FIXED_TEST_DID;
    let provider_url = ISSUER;

    // Build an expanded token scope set simulating a PDS/Swan that expanded both Bluesky
    // `include:` permission sets into concrete `rpc:` and `repo:` scopes.
    let expanded_base_scopes = vec![
        "atproto",
        "blob:*/*",
        "rpc:com.atproto.moderation.createReport?aud=*",
        "rpc:app.bsky.video.getUploadLimits?aud=*",
        "rpc:app.bsky.video.uploadVideo?aud=*",
        "rpc:com.atproto.repo.uploadBlob?aud=*",
        "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls",
        "rpc:*?aud=did:web:circles.catbird.blue%23atproto_circles",
        "rpc:*?aud=did:web:intel.catbird.blue%23catbird_intel",
        "repo:blue.catbird.chat.declaration",
        // Expanded `app.bsky.authFullApp`
        "rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=app.bsky.actor.getPreferences&lxm=app.bsky.actor.getProfile&lxm=app.bsky.feed.getAuthorFeed&lxm=app.bsky.feed.getPostThread&lxm=app.bsky.feed.getTimeline&lxm=app.bsky.notification.listNotifications",
        "repo?action=create&action=delete&action=update&collection=app.bsky.actor.profile&collection=app.bsky.feed.like&collection=app.bsky.feed.post&collection=app.bsky.feed.repost&collection=app.bsky.graph.block&collection=app.bsky.graph.follow&collection=app.bsky.graph.list&collection=app.bsky.notification.declaration",
        // Expanded `chat.bsky.authFullChatClient`
        "rpc?aud=did:web:api.bsky.chat%23bsky_chat&lxm=chat.bsky.convo.getLog&lxm=chat.bsky.convo.getMessages&lxm=chat.bsky.convo.listConvos&lxm=chat.bsky.convo.sendMessage",
        "repo:chat.bsky.actor.declaration",
    ];
    let mut upgraded_token_scopes = expanded_base_scopes.clone();
    upgraded_token_scopes.push(catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE);
    upgraded_token_scopes.push(catbird::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE);
    let upgraded_token_scope_str = upgraded_token_scopes.join(" ");

    setup_mock_oauth_provider(&mock, did, &upgraded_token_scope_str).await;
    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_granular_initial_scopes(&mock).await;

    // Seed an active session whose token has expanded concrete scopes, while
    // `requested_scopes` remembers the original granular sign-in request (with `include:*`).
    let old_session_id = Uuid::new_v4().to_string();
    let mut seeded = create_test_session_data_with_pds(
        &old_session_id,
        did,
        expanded_base_scopes.clone(),
        provider_url,
    );
    seeded.requested_scopes = Some(catbird::config::granular_initial_scopes());
    state
        .auth_store
        .as_ref()
        .unwrap()
        .upsert_session(seeded)
        .await
        .expect("seed granular expanded session");

    // 1. Start upgrade adding Circle Space + Web Tile repo scopes
    let start_resp = server
        .post("/auth/upgrade")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({
            "additional_scopes": [
                catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE,
                catbird::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE,
            ],
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(&start_resp, StatusCode::OK, "Granular /auth/upgrade start");

    let reqs = mock.received_requests().await.unwrap();
    let par_req = reqs
        .iter()
        .rfind(|r| r.url.path() == "/oauth/par")
        .expect("upgrade PAR recorded");
    let par_params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&par_req.body)
            .into_owned()
            .collect();
    let par_scopes: Vec<&str> = par_params["scope"].split_whitespace().collect();
    assert!(
        par_scopes
            .contains(&"include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview"),
        "Upgrade PAR MUST preserve include:app.bsky.authFullApp; got: {:?}",
        par_scopes
    );
    assert!(
        par_scopes.contains(
            &"include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat"
        ),
        "Upgrade PAR MUST preserve include:chat.bsky.authFullChatClient; got: {:?}",
        par_scopes
    );
    assert!(par_scopes.contains(&catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE));
    assert!(par_scopes.contains(&catbird::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE));
    let upg_state = par_params["state"].clone();

    // 2. Callback returns expanded concrete scopes + Circle + Web Tile -> must pass coverage!
    let cb_resp = server
        .get(&format!(
            "/auth/callback?code=upg-code-1&state={}&iss={}",
            urlencoding::encode(&upg_state),
            urlencoding::encode(provider_url)
        ))
        .await;
    assert_status(
        &cb_resp,
        StatusCode::FOUND,
        "Upgrade callback with expanded include grants must succeed",
    );
    let cb_loc = cb_resp.header("Location").to_str().unwrap().to_string();
    assert!(
        cb_loc.starts_with(&format!("{FIXED_UPGRADE_CALLBACK_URL}?code=")),
        "Expected upgrade permission callback with code, got: {cb_loc}"
    );
    let ex_code = url::Url::parse(&cb_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // 3. Exchange + Commit
    let ex_resp = server
        .post("/auth/upgrade/exchange")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({
            "code": ex_code,
            "browser_nonce": BROWSER_NONCE
        }))
        .await;
    assert_status(&ex_resp, StatusCode::OK, "Granular /auth/upgrade/exchange");
    let candidate_id = ex_resp.json::<Value>()["candidate_session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let commit_resp = server
        .post("/auth/upgrade/commit")
        .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
        .await;
    assert_status(
        &commit_resp,
        StatusCode::OK,
        "Granular /auth/upgrade/commit",
    );

    // 4. Verify committed session remembered `requested_scopes` (preserving `include:*` + upgrades)
    let committed = state
        .auth_store
        .as_ref()
        .unwrap()
        .get_session(&Did::parse(did).unwrap(), &candidate_id)
        .await
        .unwrap()
        .expect("committed session present");
    let remembered = committed
        .requested_scopes
        .expect("committed session remembers requested_scopes");
    assert!(remembered.contains(
        &"include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview".to_string()
    ));
    assert!(remembered.contains(
        &"include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat".to_string()
    ));
    assert!(remembered.contains(&catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()));
    assert!(
        remembered.contains(&catbird::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string())
    );
}

#[path = "support/petrel_storage_cases.rs"]
mod petrel_storage_cases;

// --- Sign-in on servers that implement Spaces -------------------------------------------

const SPACES_PROBE_PATH: &str = "/xrpc/com.atproto.space.getSpace";

/// Mount how the mock repository host answers the unauthenticated Spaces probe.
async fn mount_spaces_probe(mock: &MockServer, status: u16, body: Value) {
    Mock::given(method("GET"))
        .and(path(SPACES_PROBE_PATH))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(mock)
        .await;
}

async fn login_par_scopes_for(
    mock: &MockServer,
    server: &TestServer,
    client_param: Option<&str>,
) -> Vec<BTreeSet<String>> {
    let encoded_did = urlencoding::encode(FIXED_TEST_DID);
    let client_suffix = client_param
        .map(|c| format!("&client={c}"))
        .unwrap_or_default();
    let login_resp = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}{client_suffix}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    let requests = mock.received_requests().await.expect("received requests");
    assert_eq!(
        login_resp.status_code(),
        StatusCode::FOUND,
        "Expected 302 on /auth/login, got {}: {} | mock requests: {}",
        login_resp.status_code(),
        login_resp.text(),
        format_mock_requests_diagnostics(&requests)
    );
    requests
        .iter()
        .filter(|r| r.url.path() == "/oauth/par")
        .map(|r| {
            let params: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(&r.body).into_owned().collect();
            params["scope"]
                .split_whitespace()
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
        })
        .collect()
}

async fn login_par_scopes(mock: &MockServer, server: &TestServer) -> Vec<BTreeSet<String>> {
    login_par_scopes_for(mock, server, None).await
}

fn default_core_scopes() -> BTreeSet<String> {
    scope_names(catbird::config::GRANULAR_INITIAL_SCOPES)
        .into_iter()
        .collect()
}

/// What sign-in asks for first on a server without Spaces.
fn default_core_and_extra_scopes() -> BTreeSet<String> {
    let mut scopes = default_core_scopes();
    scopes.extend(catbird::config::default_extra_sign_in_scopes());
    scopes
}

/// Prior baseline extra scopes without the additive Atmosphere Groups / Partridge v2 scopes.
fn default_baseline_core_and_extra_scopes() -> BTreeSet<String> {
    let mut scopes = default_core_scopes();
    scopes.extend(
        catbird::config::default_extra_sign_in_scopes()
            .into_iter()
            .filter(|s| {
                !catbird::config::ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str())
            }),
    );
    scopes
}

/// Prior baseline Spaces scopes without the additive Atmosphere Groups / Partridge v2 scopes.
fn default_baseline_spaces_scopes() -> BTreeSet<String> {
    catbird::config::default_spaces_sign_in_scopes()
        .into_iter()
        .filter(|s| !catbird::config::ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str()))
        .collect()
}

/// Refuses, with `invalid_scope`, every PAR whose scope contains `refused`. The narrower rule
/// and the priority put it ahead of the provider's accepting PAR mock.
async fn mount_par_refusing(mock: &MockServer, refused: &'static str) {
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .and(move |req: &WiremockRequest| {
            url::form_urlencoded::parse(&req.body).any(|(k, v)| k == "scope" && v.contains(refused))
        })
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("DPoP-Nonce", "mock-par-nonce-1")
                .set_body_json(json!({
                    "error": "invalid_scope",
                    "error_description": "scope not declared in client metadata"
                })),
        )
        .with_priority(1)
        .mount(mock)
        .await;
}

#[tokio::test]
async fn test_login_on_spaces_server_adds_encrypted_chat_scopes_byte_exact() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(pars.len(), 1, "one PAR for a Spaces server");
    let mut expected = default_core_and_extra_scopes();
    expected.extend(state.config.oauth.spaces_sign_in_scopes.iter().cloned());
    assert_eq!(
        pars[0], expected,
        "PAR must carry the sign-in, Spaces and extra scopes, each as written"
    );
    for scope in catbird::config::default_optional_scopes() {
        assert!(pars[0].contains(&scope), "sign-in leaves out {scope}");
    }
    assert!(pars[0]
        .iter()
        .any(|s| s == catbird::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE));
}

#[tokio::test]
async fn test_login_on_spaces_server_falls_back_to_baseline_when_additive_scope_refused() {
    use catbird::models::oauth_upgrade::{
        ATGRP_PARTICIPATE_SCOPE, CHAT_CHANNELS_SPACE_SCOPE, CHAT_WORKSPACE_SPACE_SCOPE,
        PARTRIDGE_CONVERSATION_SPACE_SCOPE, PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE,
        PARTRIDGE_MAILBOX_SPACE_SCOPE, PARTRIDGE_MAILBOX_V2_SPACE_SCOPE,
    };
    let additive = [
        ATGRP_PARTICIPATE_SCOPE,
        CHAT_WORKSPACE_SPACE_SCOPE,
        CHAT_CHANNELS_SPACE_SCOPE,
        PARTRIDGE_MAILBOX_V2_SPACE_SCOPE,
        PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE,
    ];
    for refused in additive {
        let mock = MockServer::start().await;
        setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
        mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
        mount_par_refusing(&mock, refused).await;
        let (state, server, _upgrade_service, _redis) =
            setup_test_server_with_provider(Some(&mock)).await;

        let pars = login_par_scopes(&mock, &server).await;
        assert_eq!(
            pars.len(),
            2,
            "refusing {refused} must fall back directly in PAR #2"
        );
        for tok in additive {
            assert!(pars[0].contains(tok), "PAR #1 missing {tok}");
            assert!(
                !pars[1].contains(tok),
                "PAR #2 baseline must omit additive scope {tok}"
            );
        }
        let mut expected_baseline = default_core_scopes();
        expected_baseline.extend(
            state
                .config
                .oauth
                .extra_sign_in_scopes
                .iter()
                .filter(|s| !additive.contains(&s.as_str()))
                .cloned(),
        );
        expected_baseline.extend(
            state
                .config
                .oauth
                .spaces_sign_in_scopes
                .iter()
                .filter(|s| !additive.contains(&s.as_str()))
                .cloned(),
        );
        assert_eq!(
            pars[1], expected_baseline,
            "PAR #2 must match exact prior Spaces baseline when refusing {refused}"
        );
        assert!(pars[1].contains(PARTRIDGE_MAILBOX_SPACE_SCOPE));
        assert!(pars[1].contains(PARTRIDGE_CONVERSATION_SPACE_SCOPE));
    }
}

#[tokio::test]
async fn test_login_on_non_spaces_server_falls_back_to_baseline_when_atgrp_refused() {
    use catbird::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE;
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_par_refusing(&mock, ATGRP_PARTICIPATE_SCOPE).await;
    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(
        pars.len(),
        2,
        "non-Spaces server refusing atgrp must fall back in PAR #2"
    );
    assert!(pars[0].contains(ATGRP_PARTICIPATE_SCOPE));
    let mut expected_baseline = default_core_scopes();
    expected_baseline.extend(
        state
            .config
            .oauth
            .extra_sign_in_scopes
            .iter()
            .filter(|s| s.as_str() != ATGRP_PARTICIPATE_SCOPE)
            .cloned(),
    );
    assert_eq!(pars[1], expected_baseline);
}

fn attach_default_catmos_client(
    base_state: &Arc<AppState>,
    mock: &MockServer,
) -> (Arc<AppState>, TestServer) {
    let base_store = base_state
        .auth_store
        .as_ref()
        .expect("auth_store")
        .as_ref()
        .clone();
    let catmos_store = base_store.with_oauth_profile("catmos");
    let catmos_signin = scope_names(&["atproto", "transition:generic"]);
    let catmos_upgrade = catbird::config::parse_catmos_upgrade_scopes(&catmos_signin, None)
        .expect("default catmos upgrade scopes");
    let catmos_scopes_vec =
        catbird::config::OAuthConfig::parse_and_validate_scopes(&catmos_signin).unwrap();
    let catmos_client = GatewayOAuth::with_transport(
        catmos_store,
        base_state.key_store.as_ref().expect("test client key"),
        "https://catmos.catbird.blue/client-metadata.json",
        "https://api.catbird.blue/auth/callback",
        &catmos_upgrade.join(" "),
        petrel_fixture::transport(mock),
        url::Url::parse(PLC).unwrap(),
    )
    .unwrap();
    let mut state_clone: AppState = (**base_state).clone();
    state_clone.catmos_oauth_client = Some(Arc::new(catmos_client));
    state_clone.catmos_oauth_scopes = catmos_scopes_vec;
    state_clone.catmos_oauth_upgrade_scopes = catmos_upgrade;
    let state = Arc::new(state_clone);
    let app = create_router(state.clone()).with_state(state.clone());
    let server = TestServer::new(app).expect("create TestServer");
    (state, server)
}

#[tokio::test]
async fn test_catmos_login_on_spaces_server_bundles_partridge_scopes_upfront_without_circle_scopes()
{
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    let (base_state, _server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let (_state, server) = attach_default_catmos_client(&base_state, &mock);

    let pars = login_par_scopes_for(&mock, &server, Some("catmos-web")).await;
    assert_eq!(pars.len(), 1, "one PAR for a Spaces server on catmos-web");
    let mut expected: BTreeSet<String> = scope_names(&["atproto", "transition:generic"])
        .into_iter()
        .collect();
    expected.extend(catbird::config::default_catmos_upgrade_scopes());
    assert_eq!(
        pars[0], expected,
        "catmos-web fresh login on Spaces PDS must bundle Partridge/chat scopes upfront"
    );
    assert!(
        !pars[0].contains(catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE),
        "catmos-web must not ask for Circle space scopes"
    );
    assert!(
        !pars[0].contains(catbird::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE),
        "catmos-web must not ask for encrypted Circle space scopes"
    );
}

#[tokio::test]
async fn test_catmos_login_on_non_spaces_server_keeps_narrow_scopes_only() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 401, json!({"error": "AuthMissing"})).await;
    let (base_state, _server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let (_state, server) = attach_default_catmos_client(&base_state, &mock);

    let pars = login_par_scopes_for(&mock, &server, Some("catmos-web")).await;
    let expected: BTreeSet<String> = scope_names(&["atproto", "transition:generic"])
        .into_iter()
        .collect();
    assert_eq!(pars, vec![expected]);
}

#[tokio::test]
async fn test_catmos_login_spaces_scopes_rejected_with_invalid_scope_retries_without_them() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .and(|req: &WiremockRequest| {
            url::form_urlencoded::parse(&req.body)
                .any(|(k, v)| k == "scope" && v.contains("space:"))
        })
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("DPoP-Nonce", "mock-par-nonce-1")
                .set_body_json(json!({
                    "error": "invalid_scope",
                    "error_description": "scope not declared in client metadata"
                })),
        )
        .with_priority(1)
        .mount(&mock)
        .await;
    let (base_state, _server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let (_state, server) = attach_default_catmos_client(&base_state, &mock);

    let pars = login_par_scopes_for(&mock, &server, Some("catmos-web")).await;
    assert_eq!(
        pars.len(),
        2,
        "Spaces attempt, then one narrow catmos retry"
    );
    assert!(pars[0].iter().any(|s| s.starts_with("space:")));
    let expected_retry: BTreeSet<String> = scope_names(&["atproto", "transition:generic"])
        .into_iter()
        .collect();
    assert_eq!(pars[1], expected_retry);
}

#[tokio::test]
async fn test_login_on_servers_without_spaces_requests_everything_but_spaces_scopes() {
    for (status, body) in [
        (
            401,
            json!({"error": "AuthMissing", "message": "Authentication Required"}),
        ),
        (501, json!({"error": "MethodNotImplemented"})),
        (400, json!({"error": "MethodNotImplemented"})),
        (500, json!({"error": "InvalidRequest"})),
    ] {
        let mock = MockServer::start().await;
        setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
        mount_spaces_probe(&mock, status, body.clone()).await;
        let (_state, server, _upgrade_service, _redis) =
            setup_test_server_with_provider(Some(&mock)).await;

        let pars = login_par_scopes(&mock, &server).await;
        assert_eq!(
            pars,
            vec![default_core_and_extra_scopes()],
            "probe answer {status} {body} must leave the Spaces scopes out"
        );
        let probes = mock
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == SPACES_PROBE_PATH)
            .count();
        assert_eq!(probes, 1, "exactly one probe per sign-in");
    }
}

#[tokio::test]
async fn test_login_spaces_scopes_rejected_with_invalid_scope_keeps_extra_scopes() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    mount_par_refusing(&mock, "space:").await;
    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(
        pars.len(),
        4,
        "widest + two baseline Spaces attempts, then one without them"
    );
    assert!(pars[..3]
        .iter()
        .all(|par| par.iter().any(|s| s.starts_with("space:"))));
    assert_eq!(
        pars[3],
        default_baseline_core_and_extra_scopes(),
        "refused Spaces scopes must not cost the baseline extra scopes"
    );
}

#[tokio::test]
async fn test_login_spaces_and_extra_scopes_rejected_ends_with_granular_scopes() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    mount_par_refusing(&mock, "space:").await;
    mount_par_refusing(&mock, "identity:handle").await;
    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(pars.len(), 5, "each narrower request is tried once");
    assert_eq!(pars[3], default_baseline_core_and_extra_scopes());
    assert_eq!(pars[4], default_core_scopes());
}

#[tokio::test]
async fn test_login_extra_scope_rejected_with_invalid_scope_keeps_granular_and_spaces_scopes() {
    for (probe_status, probe_body, spaces) in [
        (401, json!({"error": "AuthMissing"}), false),
        (400, json!({"error": "InvalidRequest"}), true),
    ] {
        let mock = MockServer::start().await;
        setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
        mount_spaces_probe(&mock, probe_status, probe_body).await;
        mount_par_refusing(&mock, "identity:handle").await;
        let (_state, server, _upgrade_service, _redis) =
            setup_test_server_with_provider(Some(&mock)).await;

        let pars = login_par_scopes(&mock, &server).await;
        let mut expected = default_core_scopes();
        if spaces {
            expected.extend(default_baseline_spaces_scopes());
        }
        assert_eq!(
            pars.len(),
            3,
            "widest, baseline extra, then one without extras"
        );
        assert_eq!(
            pars[2], expected,
            "a refused extra scope must not cost the granular or baseline Spaces scopes"
        );
    }
}

#[tokio::test]
async fn test_login_with_legacy_initial_scopes_never_adds_extra_scopes() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 401, json!({"error": "AuthMissing"})).await;
    let (state, _server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let mut cfg = (*state.config).clone();
    cfg.oauth.initial_scopes = catbird::config::legacy_initial_scopes();
    let mut cloned_state = (*state).clone();
    cloned_state.config = Arc::new(cfg);
    let updated_state = Arc::new(cloned_state);
    let app = create_router(updated_state.clone()).with_state(updated_state.clone());
    let server = TestServer::new(app).expect("create TestServer");

    let pars = login_par_scopes(&mock, &server).await;
    let legacy: BTreeSet<String> = catbird::config::legacy_initial_scopes()
        .into_iter()
        .collect();
    assert_eq!(pars, vec![legacy]);
}

#[tokio::test]
async fn test_login_spaces_sign_in_turned_off_never_probes() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    let (state, _server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let mut cfg = (*state.config).clone();
    cfg.oauth.spaces_sign_in_scopes = Vec::new();
    let mut cloned_state = (*state).clone();
    cloned_state.config = Arc::new(cfg);
    let updated_state = Arc::new(cloned_state);
    let app = create_router(updated_state.clone()).with_state(updated_state.clone());
    let server = TestServer::new(app).expect("create TestServer");

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(pars, vec![default_core_and_extra_scopes()]);
    assert!(!mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .any(|r| r.url.path() == SPACES_PROBE_PATH));
}

// ---------------------------------------------------------------------------
// Repeated and dropped callback requests
//
// A browser sometimes asks for the provider's redirect twice: it sends the request, drops it,
// and sends it again, or reloads it after the answer. The authorization code works once, so
// the second request must get the first one's answer rather than an error.
// ---------------------------------------------------------------------------

/// Starts an `identity:handle` upgrade for a freshly seeded session and returns the path the
/// provider sends the browser back to.
async fn start_upgrade_and_callback_path(
    mock: &MockServer,
    state: &AppState,
    server: &TestServer,
) -> String {
    let old_session_id = Uuid::new_v4().to_string();
    seed_active_session(
        state,
        &old_session_id,
        FIXED_TEST_DID,
        vec!["atproto", "transition:generic", "transition:chat.bsky"],
    )
    .await;
    let start_resp = server
        .post("/auth/upgrade")
        .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
        .add_header("origin", CATBIRD_ORIGIN)
        .json(&json!({
            "additional_scopes": ["identity:handle"],
            "browser_nonce": BROWSER_NONCE,
        }))
        .await;
    assert_status(&start_resp, StatusCode::OK, "Expected 200 on /auth/upgrade");
    let requests = mock.received_requests().await.expect("received requests");
    let upgrade_state = par_state(&requests);
    format!(
        "/auth/callback?code=mock_upgrade_code_777&state={}&iss={}",
        urlencoding::encode(&upgrade_state),
        urlencoding::encode(ISSUER)
    )
}

/// The `state` of the most recent pushed authorization request.
fn par_state(requests: &[WiremockRequest]) -> String {
    let par = requests
        .iter()
        .rfind(|r| r.url.path() == "/oauth/par")
        .expect("PAR request recorded");
    url::form_urlencoded::parse(&par.body)
        .find(|(k, _)| k == "state")
        .expect("state in PAR request")
        .1
        .into_owned()
}

async fn token_request_count(mock: &MockServer) -> usize {
    mock.received_requests()
        .await
        .expect("received requests")
        .iter()
        .filter(|r| r.url.path() == "/oauth/token")
        .count()
}

fn location_of(response: &TestResponse) -> String {
    response
        .header("Location")
        .to_str()
        .expect("valid Location header")
        .to_string()
}

#[tokio::test]
async fn test_upgrade_callback_repeated_request_gets_the_first_redirect() {
    let _env_guard = EnvVarGuard::set("CATBIRD_TEST_OAUTH_IDENTIFIER", FIXED_TEST_DID).await;
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(
        &mock,
        FIXED_TEST_DID,
        "atproto transition:generic transition:chat.bsky identity:handle",
    )
    .await;
    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let callback_path = start_upgrade_and_callback_path(&mock, &state, &server).await;

    let first = server.get(&callback_path).await;
    assert_status(&first, StatusCode::FOUND, "First callback must redirect");
    let first_location = location_of(&first);
    assert!(
        first_location.starts_with(&format!("{FIXED_UPGRADE_CALLBACK_URL}?code=")),
        "First callback must carry the one-time code, got: {first_location}"
    );

    let second = server.get(&callback_path).await;
    assert_status(
        &second,
        StatusCode::FOUND,
        "A repeated callback must be answered, not refused",
    );
    assert_eq!(
        location_of(&second),
        first_location,
        "A repeated callback must get the first request's redirect"
    );
    assert!(
        second.maybe_header("Set-Cookie").is_none(),
        "A repeated callback must not set a cookie"
    );
    assert_eq!(
        token_request_count(&mock).await,
        1,
        "The authorization code must be redeemed exactly once"
    );
}

#[tokio::test]
async fn test_upgrade_callback_finishes_when_the_browser_drops_the_request() {
    let _env_guard = EnvVarGuard::set("CATBIRD_TEST_OAUTH_IDENTIFIER", FIXED_TEST_DID).await;
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(
        &mock,
        FIXED_TEST_DID,
        "atproto transition:generic transition:chat.bsky identity:handle",
    )
    .await;
    // A slow token endpoint, so the first request is still redeeming the code when it is dropped.
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "mock-token-nonce")
                .set_delay(Duration::from_millis(700))
                .set_body_json(json!({
                    "access_token": "mock-access-token-slow",
                    "refresh_token": "mock-refresh-token-slow",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "sub": FIXED_TEST_DID,
                    "scope": "atproto transition:generic transition:chat.bsky identity:handle"
                })),
        )
        .with_priority(1)
        .mount(&mock)
        .await;
    let (state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;
    let callback_path = start_upgrade_and_callback_path(&mock, &state, &server).await;

    let dropped = tokio::time::timeout(Duration::from_millis(150), async {
        server.get(&callback_path).await
    })
    .await;
    assert!(
        dropped.is_err(),
        "The first request must still be in flight when the browser drops it"
    );

    let second = server.get(&callback_path).await;
    assert_status(
        &second,
        StatusCode::FOUND,
        "The request the browser sends again must redirect",
    );
    let location = location_of(&second);
    assert!(
        location.starts_with(&format!("{FIXED_UPGRADE_CALLBACK_URL}?code=")),
        "The upgrade must finish despite the dropped request, got: {location}"
    );
    assert_eq!(
        token_request_count(&mock).await,
        1,
        "The authorization code must be redeemed exactly once"
    );
}

#[tokio::test]
async fn test_login_callback_repeated_request_gets_the_first_redirect() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(
        &mock,
        FIXED_TEST_DID,
        "atproto transition:generic transition:chat.bsky",
    )
    .await;
    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let encoded_did = urlencoding::encode(FIXED_TEST_DID);
    let login = server
        .get(&format!(
            "/auth/login?identifier={encoded_did}&redirect_to=https://catbird.blue/oauth/callback&browser_nonce={BROWSER_NONCE}"
        ))
        .await;
    assert_status(&login, StatusCode::FOUND, "Expected 302 on /auth/login");
    let login_state = par_state(&mock.received_requests().await.expect("received requests"));
    let callback_path = format!(
        "/auth/callback?code=mock_login_code_1&state={}&iss={}",
        urlencoding::encode(&login_state),
        urlencoding::encode(ISSUER)
    );

    let first = server.get(&callback_path).await;
    assert_status(&first, StatusCode::FOUND, "First callback must redirect");
    let first_location = location_of(&first);
    assert!(
        first_location.starts_with("https://catbird.blue/oauth/callback?code="),
        "First callback must hand the app its exchange code, got: {first_location}"
    );

    let second = server.get(&callback_path).await;
    assert_status(
        &second,
        StatusCode::FOUND,
        "A repeated sign-in callback must be answered, not refused",
    );
    assert_eq!(
        location_of(&second),
        first_location,
        "A repeated sign-in callback must get the first request's redirect"
    );
    assert_eq!(
        token_request_count(&mock).await,
        1,
        "The authorization code must be redeemed exactly once"
    );
}

#[tokio::test]
async fn test_login_on_spaces_server_asks_for_circle_scopes_too() {
    let mock = MockServer::start().await;
    setup_mock_oauth_provider(&mock, FIXED_TEST_DID, "atproto transition:generic").await;
    mount_spaces_probe(&mock, 400, json!({"error": "InvalidRequest"})).await;
    let (_state, server, _upgrade_service, _redis) =
        setup_test_server_with_provider(Some(&mock)).await;

    let pars = login_par_scopes(&mock, &server).await;
    assert_eq!(pars.len(), 1, "one PAR for a Spaces server");
    for scope in [
        catbird::models::oauth_upgrade::CIRCLE_SPACE_SCOPE,
        catbird::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE,
    ] {
        assert!(
            pars[0].contains(scope),
            "sign-in on a Spaces server must ask for {scope}"
        );
    }
}

#[tokio::test]
async fn test_upgrade_restart_supersedes_unfinished_flow() {
    let provider = MockServer::start().await;
    let did_str = FIXED_TEST_DID;
    setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
    let (state, server, _service, _redis) = setup_test_server_with_provider(Some(&provider)).await;
    let old_session_id = Uuid::new_v4().to_string();
    seed_active_session_with_pds(
        &state,
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic"],
        ISSUER,
    )
    .await;

    let start = || {
        server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", CATBIRD_ORIGIN)
            .json(&json!({"additional_scopes":["identity:handle"],"browser_nonce":BROWSER_NONCE}))
    };

    // The user opens the consent sheet and closes it: no callback ever reaches the gateway.
    start().await.assert_status_ok();
    let first_state = par_state(&provider.received_requests().await.unwrap());

    // Retrying right away must start a new flow instead of answering 409.
    let retry = start().await;
    assert_status(
        &retry,
        StatusCode::OK,
        "A retry must supersede the unfinished flow",
    );
    let second_state = par_state(&provider.received_requests().await.unwrap());
    assert_ne!(first_state, second_state, "The retry must use a fresh flow");

    // A late callback for the superseded flow must not stage a candidate.
    let late = server
        .get(&format!(
            "/auth/callback?code=late_code&state={}&iss={}",
            urlencoding::encode(&first_state),
            urlencoding::encode(ISSUER)
        ))
        .await;
    let location = late
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        !location.contains("code="),
        "A superseded flow must not hand out an exchange code: status={} location={location}",
        late.status_code()
    );

    // The old session stays valid throughout.
    let session_resp = server
        .get("/auth/session")
        .add_header("authorization", format!("Bearer {old_session_id}"))
        .await;
    assert_status(&session_resp, StatusCode::OK, "Old session must stay valid");
}

#[tokio::test]
async fn test_upgrade_rejects_disallowed_redirect_to_with_400() {
    let provider = MockServer::start().await;
    let did_str = FIXED_TEST_DID;
    setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
    let (state, server, _service, _redis) = setup_test_server_with_provider(Some(&provider)).await;
    let old_session_id = Uuid::new_v4().to_string();
    seed_active_session_with_pds(
        &state,
        &old_session_id,
        did_str,
        vec!["atproto", "transition:generic"],
        ISSUER,
    )
    .await;

    for bad_redirect in [
        "https://evil.example/oauth/callback",
        "https://catbird.blue/other",
        "https://catmos.catbird.blue.evil.com/callback",
        "https://user:pass@catmos.catbird.blue/oauth/callback",
        "http://user@localhost:5173/oauth/callback",
        "https://catmos.catbird.blue/oauth/callback#fragment",
        "https://catbird.blue/oauth/permission-callback",
        "https://catbird.blue/oauth/permission-callback#fragment",
        "not-a-url",
        "",
    ] {
        let resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
                "redirect_to": bad_redirect,
            }))
            .await;
        assert_status(
            &resp,
            StatusCode::BAD_REQUEST,
            &format!("Disallowed redirect_to '{bad_redirect}' must be rejected with HTTP 400"),
        );
    }
}

#[tokio::test]
async fn test_catmos_web_upgrade_lifecycle_per_origin_and_origin_isolation() {
    let cases = [
        (
            "https://catmos.catbird.blue/oauth/callback",
            "https://catmos.catbird.blue",
            "https://catbird.blue",
        ),
        (
            "https://catmos.pages.dev/oauth/callback",
            "https://catmos.pages.dev",
            "https://catmos.catbird.blue",
        ),
        (
            "https://pr-42.catmos.pages.dev/oauth/callback",
            "https://pr-42.catmos.pages.dev",
            "https://catmos.pages.dev",
        ),
        (
            "http://localhost:5173/oauth/callback",
            "http://localhost:5173",
            "http://localhost:3000",
        ),
    ];

    for (idx, (redirect_to, expected_origin, wrong_origin)) in cases.iter().enumerate() {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        setup_mock_oauth_provider(
            &provider,
            did_str,
            "atproto transition:generic identity:handle",
        )
        .await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        // 1. POST /auth/upgrade with per-flow redirect_to
        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", *expected_origin)
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
                "redirect_to": redirect_to,
            }))
            .await;
        assert_status(
            &start_resp,
            StatusCode::OK,
            &format!("Upgrade start must succeed for {redirect_to}"),
        );

        let upgrade_state = par_state(&provider.received_requests().await.unwrap());

        // 2. Callback redirects to the flow's redirect_to with one-time code
        let callback_resp = server
            .get(&format!(
                "/auth/callback?code=mock_catmos_code_{idx}&state={}&iss={}",
                urlencoding::encode(&upgrade_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(
            &callback_resp,
            StatusCode::FOUND,
            &format!("Upgrade callback must redirect for {redirect_to}"),
        );
        let location_str = location_of(&callback_resp);
        let loc_url = url::Url::parse(&location_str).expect("valid Location URL");
        let loc_base = format!(
            "{}://{}{}{}",
            loc_url.scheme(),
            loc_url.host_str().unwrap(),
            loc_url.port().map(|p| format!(":{p}")).unwrap_or_default(),
            loc_url.path()
        );
        assert_eq!(
            loc_base, *redirect_to,
            "Callback must redirect to per-flow redirect_to"
        );
        let exchange_code = loc_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("code query param must be present");

        // 3. Exchange with mismatched Origin fails with 401 and MUST NOT consume the exchange record
        let bad_exchange = server
            .post("/auth/upgrade/exchange")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", *wrong_origin)
            .json(&json!({
                "code": exchange_code,
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &bad_exchange,
            StatusCode::UNAUTHORIZED,
            &format!("Mismatched origin {wrong_origin} must fail with 401"),
        );

        // 4. Subsequent exchange with matching Origin still succeeds
        let good_exchange = server
            .post("/auth/upgrade/exchange")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", *expected_origin)
            .json(&json!({
                "code": exchange_code,
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &good_exchange,
            StatusCode::OK,
            &format!("Matching origin {expected_origin} must succeed after wrong-origin attempt"),
        );
        let exchange_json: serde_json::Value = good_exchange.json();
        let candidate_id = exchange_json["candidate_session_id"]
            .as_str()
            .expect("candidate_session_id");

        // 5. Commit candidate session succeeds
        let commit_resp = server
            .post("/auth/upgrade/commit")
            .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
            .await;
        assert_status(
            &commit_resp,
            StatusCode::OK,
            &format!("Upgrade commit must succeed for {redirect_to}"),
        );
        let commit_json: serde_json::Value = commit_resp.json();
        assert_eq!(commit_json["status"], "committed");
    }
}

#[tokio::test]
async fn test_catmos_web_upgrade_error_callbacks_redirect_to_flow_target() {
    let redirect_to = "https://catmos.catbird.blue/oauth/callback?next=/settings";

    // Case A: User denies consent (code omitted) -> redirects to redirect_to with error=access_denied
    {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
                "redirect_to": redirect_to,
            }))
            .await;
        assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
        let upgrade_state = par_state(&provider.received_requests().await.unwrap());

        let deny_resp = server
            .get(&format!(
                "/auth/callback?error=access_denied&error_description=raw_untrusted&state={}&iss={}",
                urlencoding::encode(&upgrade_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(&deny_resp, StatusCode::FOUND, "Deny callback must redirect");
        let loc = location_of(&deny_resp);
        assert_eq!(
            loc,
            "https://catmos.catbird.blue/oauth/callback?next=%2Fsettings&error=access_denied"
        );
    }

    // Case B: Upstream token exchange returns scope downgrade -> redirects to redirect_to with error=invalid_grant
    {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        // Provider returns only existing scopes (missing requested identity:handle -> ScopeDowngrade)
        setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
                "redirect_to": redirect_to,
            }))
            .await;
        assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
        let upgrade_state = par_state(&provider.received_requests().await.unwrap());

        let fail_resp = server
            .get(&format!(
                "/auth/callback?code=downgraded_code&state={}&iss={}",
                urlencoding::encode(&upgrade_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(
            &fail_resp,
            StatusCode::FOUND,
            "Failed upgrade callback must redirect",
        );
        let loc = location_of(&fail_resp);
        assert_eq!(
            loc,
            "https://catmos.catbird.blue/oauth/callback?next=%2Fsettings&error=invalid_grant"
        );
    }
}

/// Find the single `upgrade_flow:*` key stored in this test's isolated Redis instance.
async fn find_single_upgrade_flow_key(state: &Arc<AppState>) -> String {
    use redis::AsyncCommands;

    let mut conn = state.redis.clone();
    let pattern = format!("{}upgrade_flow:*", state.config.redis.key_prefix);
    let keys: Vec<String> = conn.keys(&pattern).await.expect("redis KEYS upgrade_flow");
    assert_eq!(
        keys.len(),
        1,
        "expected exactly one upgrade_flow key matching {pattern}, found {keys:?}"
    );
    keys.into_iter().next().unwrap()
}

/// Rewrite a sealed `upgrade_flow` record in Redis into the legacy pre-PR JSON shape
/// (without `redirect_to` or `canonical_origin`) so tests exercise previously stored records.
async fn rewrite_flow_record_as_legacy_without_redirect_fields(state: &Arc<AppState>) {
    use catbird::services::redis_crypto::{open_v2_with_metadata, seal_v2_with_metadata};
    use redis::AsyncCommands;

    let mut conn = state.redis.clone();
    let flow_key = find_single_upgrade_flow_key(state).await;
    let sealed: String = conn
        .get::<_, Option<String>>(&flow_key)
        .await
        .expect("redis GET upgrade_flow")
        .expect("upgrade_flow record must exist");
    let (json, meta, _) =
        open_v2_with_metadata(&TEST_ENCRYPTION_KEY, &sealed, "upgrade_flow", &flow_key)
            .expect("unseal upgrade_flow");
    let mut value: Value = serde_json::from_str(&json).expect("parse upgrade_flow JSON");
    let obj = value
        .as_object_mut()
        .expect("upgrade_flow must be a JSON object");
    assert!(obj.remove("redirect_to").is_some());
    assert!(obj.remove("canonical_origin").is_some());
    let legacy_json = serde_json::to_string(&value).expect("serialize legacy upgrade_flow JSON");
    let resealed =
        seal_v2_with_metadata(&TEST_ENCRYPTION_KEY, &legacy_json, &meta).expect("reseal legacy");
    let _: () = conn
        .set_ex(&flow_key, resealed, 300)
        .await
        .expect("redis SETEX legacy upgrade_flow");
}

#[tokio::test]
async fn test_upgrade_expired_state_and_native_error_paths() {
    use redis::AsyncCommands;

    // 1. Native flow error path (scope downgrade -> invalid_grant on FIXED_UPGRADE_CALLBACK_URL)
    {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &start_resp,
            StatusCode::OK,
            "Native upgrade start must succeed",
        );
        let upgrade_state = par_state(&provider.received_requests().await.unwrap());

        let fail_resp = server
            .get(&format!(
                "/auth/callback?code=downgraded_native&state={}&iss={}",
                urlencoding::encode(&upgrade_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(
            &fail_resp,
            StatusCode::FOUND,
            "Native error callback must redirect",
        );
        assert_eq!(
            location_of(&fail_resp),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=invalid_grant")
        );
    }

    // 2. Expired state paths for both native (redirect_to omitted) and web flows
    for redirect_to in [
        None,
        Some("https://catmos.catbird.blue/oauth/callback?next=/settings"),
    ] {
        // 2a. Expired state on code callback -> falls back to FIXED_UPGRADE_CALLBACK_URL?error=invalid_grant
        {
            let provider = MockServer::start().await;
            let did_str = FIXED_TEST_DID;
            setup_mock_oauth_provider(
                &provider,
                did_str,
                "atproto transition:generic identity:handle",
            )
            .await;
            let (state, server, _service, _redis) =
                setup_test_server_with_provider(Some(&provider)).await;
            let old_session_id = Uuid::new_v4().to_string();
            seed_active_session_with_pds(
                &state,
                &old_session_id,
                did_str,
                vec!["atproto", "transition:generic"],
                ISSUER,
            )
            .await;

            let mut body = json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            });
            if let Some(target) = redirect_to {
                body["redirect_to"] = json!(target);
            }
            let start_resp = server
                .post("/auth/upgrade")
                .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
                .json(&body)
                .await;
            assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
            let upgrade_state = par_state(&provider.received_requests().await.unwrap());

            // Simulate TTL expiration of the upgrade_flow record in Redis
            let flow_key = find_single_upgrade_flow_key(&state).await;
            let mut conn = state.redis.clone();
            let deleted: usize = conn
                .del(&flow_key)
                .await
                .expect("delete upgrade_flow to simulate expiry");
            assert_eq!(deleted, 1, "upgrade_flow key must be deleted");

            let expired_resp = server
                .get(&format!(
                    "/auth/callback?code=expired_code&state={}&iss={}",
                    urlencoding::encode(&upgrade_state),
                    urlencoding::encode(ISSUER)
                ))
                .await;
            assert_status(
                &expired_resp,
                StatusCode::FOUND,
                "Expired state callback must redirect",
            );
            assert_eq!(
                location_of(&expired_resp),
                format!("{FIXED_UPGRADE_CALLBACK_URL}?error=invalid_grant")
            );
        }

        // 2b. Expired state on deny callback (code omitted) -> falls back to FIXED_UPGRADE_CALLBACK_URL?error=access_denied
        {
            let provider = MockServer::start().await;
            let did_str = FIXED_TEST_DID;
            setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
            let (state, server, _service, _redis) =
                setup_test_server_with_provider(Some(&provider)).await;
            let old_session_id = Uuid::new_v4().to_string();
            seed_active_session_with_pds(
                &state,
                &old_session_id,
                did_str,
                vec!["atproto", "transition:generic"],
                ISSUER,
            )
            .await;

            let mut body = json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            });
            if let Some(target) = redirect_to {
                body["redirect_to"] = json!(target);
            }
            let start_resp = server
                .post("/auth/upgrade")
                .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
                .json(&body)
                .await;
            assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
            let upgrade_state = par_state(&provider.received_requests().await.unwrap());

            let flow_key = find_single_upgrade_flow_key(&state).await;
            let mut conn = state.redis.clone();
            let deleted: usize = conn
                .del(&flow_key)
                .await
                .expect("delete upgrade_flow to simulate expiry");
            assert_eq!(deleted, 1, "upgrade_flow key must be deleted");

            let expired_deny_resp = server
                .get(&format!(
                    "/auth/callback?error=access_denied&state={}&iss={}",
                    urlencoding::encode(&upgrade_state),
                    urlencoding::encode(ISSUER)
                ))
                .await;
            assert_status(
                &expired_deny_resp,
                StatusCode::FOUND,
                "Expired state deny callback must redirect",
            );
            assert_eq!(
                location_of(&expired_deny_resp),
                format!("{FIXED_UPGRADE_CALLBACK_URL}?error=access_denied")
            );
        }
    }
}

#[tokio::test]
async fn test_upgrade_previously_stored_flow_records_success_and_error_paths() {
    // Case A: Previously stored flow record (missing redirect_to/canonical_origin) succeeds,
    // redirects to FIXED_UPGRADE_CALLBACK_URL, and scopes exchange code to https://catbird.blue
    {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        setup_mock_oauth_provider(
            &provider,
            did_str,
            "atproto transition:generic identity:handle",
        )
        .await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
        let upgrade_state = par_state(&provider.received_requests().await.unwrap());

        rewrite_flow_record_as_legacy_without_redirect_fields(&state).await;

        let callback_resp = server
            .get(&format!(
                "/auth/callback?code=legacy_flow_code&state={}&iss={}",
                urlencoding::encode(&upgrade_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(
            &callback_resp,
            StatusCode::FOUND,
            "Legacy flow callback must redirect",
        );
        let loc_url = url::Url::parse(&location_of(&callback_resp)).expect("valid Location URL");
        assert_eq!(
            format!(
                "{}://{}{}",
                loc_url.scheme(),
                loc_url.host_str().unwrap(),
                loc_url.path()
            ),
            FIXED_UPGRADE_CALLBACK_URL
        );
        let exchange_code = loc_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .expect("code query param must be present");

        // Exchange with a web origin must fail with 401 without consuming the exchange code
        let wrong_origin_resp = server
            .post("/auth/upgrade/exchange")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", "https://catmos.catbird.blue")
            .json(&json!({
                "code": exchange_code,
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &wrong_origin_resp,
            StatusCode::UNAUTHORIZED,
            "Legacy flow exchange must reject non-catbird.blue origin",
        );

        // Exchange with default https://catbird.blue origin succeeds
        let good_exchange = server
            .post("/auth/upgrade/exchange")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .add_header("origin", CATBIRD_ORIGIN)
            .json(&json!({
                "code": exchange_code,
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &good_exchange,
            StatusCode::OK,
            "Legacy flow exchange must succeed for https://catbird.blue",
        );
        let exchange_json: Value = good_exchange.json();
        let candidate_id = exchange_json["candidate_session_id"]
            .as_str()
            .expect("candidate_session_id");

        let commit_resp = server
            .post("/auth/upgrade/commit")
            .add_header(AUTHORIZATION, format!("Bearer {candidate_id}"))
            .await;
        assert_status(
            &commit_resp,
            StatusCode::OK,
            "Legacy flow commit must succeed",
        );
        let commit_json: Value = commit_resp.json();
        assert_eq!(commit_json["status"], "committed");
    }

    // Case B: Previously stored flow record error paths (access_denied & invalid_grant)
    {
        let provider = MockServer::start().await;
        let did_str = FIXED_TEST_DID;
        setup_mock_oauth_provider(&provider, did_str, "atproto transition:generic").await;
        let (state, server, _service, _redis) =
            setup_test_server_with_provider(Some(&provider)).await;
        let old_session_id = Uuid::new_v4().to_string();
        seed_active_session_with_pds(
            &state,
            &old_session_id,
            did_str,
            vec!["atproto", "transition:generic"],
            ISSUER,
        )
        .await;

        // Denial (code omitted)
        let start_resp = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(&start_resp, StatusCode::OK, "Upgrade start must succeed");
        let deny_state = par_state(&provider.received_requests().await.unwrap());
        rewrite_flow_record_as_legacy_without_redirect_fields(&state).await;

        let deny_resp = server
            .get(&format!(
                "/auth/callback?error=access_denied&state={}&iss={}",
                urlencoding::encode(&deny_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(&deny_resp, StatusCode::FOUND, "Legacy deny must redirect");
        assert_eq!(
            location_of(&deny_resp),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=access_denied")
        );

        // Scope downgrade (invalid_grant)
        let start_resp2 = server
            .post("/auth/upgrade")
            .add_header(AUTHORIZATION, format!("Bearer {old_session_id}"))
            .json(&json!({
                "additional_scopes": ["identity:handle"],
                "browser_nonce": BROWSER_NONCE,
            }))
            .await;
        assert_status(
            &start_resp2,
            StatusCode::OK,
            "Second upgrade start must succeed",
        );
        let fail_state = par_state(&provider.received_requests().await.unwrap());
        rewrite_flow_record_as_legacy_without_redirect_fields(&state).await;

        let fail_resp = server
            .get(&format!(
                "/auth/callback?code=legacy_downgrade&state={}&iss={}",
                urlencoding::encode(&fail_state),
                urlencoding::encode(ISSUER)
            ))
            .await;
        assert_status(
            &fail_resp,
            StatusCode::FOUND,
            "Legacy failure must redirect",
        );
        assert_eq!(
            location_of(&fail_resp),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=invalid_grant")
        );
    }
}
