//! AppView Service Authentication Provider
//!
//! Obtains fresh PDS-issued service-auth tokens for endpoint-bound AppView requests.
//! Tokens are deliberately not cached because AppViews may enforce single-use `jti`s.

use crate::config::AppState;
use crate::error::{AppError, AppResult};
use crate::middleware::SessionDpopData;
use crate::models::CatbirdSession;
use crate::services::{AtProtoClient, ProxyResponse};
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::borrow::Cow;
use std::sync::Arc;
pub const MLS_APPVIEW_SERVICE_REF: &str = "did:web:chat.catbird.blue#atproto_mls";
pub const CIRCLE_APPVIEW_SERVICE_REF: &str = "did:web:circles.catbird.blue#atproto_circles";
pub const INTEL_APPVIEW_SERVICE_REF: &str = "did:web:intel.catbird.blue#catbird_intel";
pub const CIRCLE_ENDPOINTS: &[&str] = &[
    "blue.catbird.circle.activateCircle",
    "blue.catbird.circle.endStory",
    "blue.catbird.circle.getFeed",
    "blue.catbird.circle.getKeys",
    "blue.catbird.circle.getMedia",
    "blue.catbird.circle.getPostThread",
    "blue.catbird.circle.getStoryHalf",
    "blue.catbird.circle.listCircles",
    "blue.catbird.circle.listNotifications",
    "blue.catbird.circle.listStories",
    "blue.catbird.circle.putStoryHalf",
    "blue.catbird.circle.reportRecord",
    "blue.catbird.circle.updatePreferences",
];
pub const INTEL_ENDPOINTS: &[&str] = &[
    "blue.catbird.intel.listCommunities",
    "blue.catbird.intel.getCommunity",
    "blue.catbird.intel.getAuthorModes",
    "blue.catbird.intel.getGraphNeighborhoodBundle",
    "blue.catbird.intel.getActorVectors",
    "blue.catbird.intel.getPostVectors",
    "blue.catbird.intel.searchGraphPosts",
    "blue.catbird.intel.expandGraphNeighborhood",
    "blue.catbird.intel.getQuoteChain",
    "blue.catbird.intel.getTopicClusters",
    "blue.catbird.intel.getClusterTrends",
    "blue.catbird.intel.getClusterTrendFeed",
    "blue.catbird.intel.getSpamLabels",
    "blue.catbird.onboarding.getCatalog",
    "blue.catbird.onboarding.getSceneCards",
    "blue.catbird.onboarding.getCalibrationSwipes",
    "blue.catbird.onboarding.previewTimeline",
    "blue.catbird.onboarding.solveBundle",
];

pub struct ServiceAuthProvider {
    state: Arc<AppState>,
}

impl ServiceAuthProvider {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// MLS helper: delegates directly to `token_for_audience` with the MLS audience.
    /// PDS-issued service-auth JWT: `iss` is the user's own bare DID, `aud` is
    /// MLS_APPVIEW_SERVICE_REF, `lxm` is exactly `lexicon`. Returned verbatim —
    /// never re-signed or re-wrapped. Minted fresh on every call because the
    /// token is single-use; see the module comment.
    pub async fn token_for(&self, session: &CatbirdSession, lexicon: &str) -> AppResult<String> {
        self.token_for_audience(session, MLS_APPVIEW_SERVICE_REF, lexicon)
            .await
    }

    /// Parameterized service-auth token fetcher for the exact MLS and Circle
    /// AppView audiences and endpoint allowlists.
    pub async fn token_for_audience(
        &self,
        session: &CatbirdSession,
        audience: &str,
        lexicon: &str,
    ) -> AppResult<String> {
        self.validate_audience_and_lexicon(audience, lexicon)?;
        self.fetch_service_auth_from_pds(session, audience, lexicon, None)
            .await
    }

    /// Mint a PDS service-auth token for `MLS_APPVIEW_SERVICE_REF` using the DPoP key
    /// already authenticated by gateway middleware.
    pub async fn token_for_with_dpop(
        &self,
        session: &CatbirdSession,
        lexicon: &str,
        dpop_data: &SessionDpopData,
    ) -> AppResult<String> {
        self.token_for_audience_with_dpop(session, MLS_APPVIEW_SERVICE_REF, lexicon, dpop_data)
            .await
    }

    /// Mint with the DPoP key already authenticated by gateway middleware.
    /// Circle routing uses this path so a registry miss can never substitute a
    /// random key that does not match the OAuth access token's binding.
    pub async fn token_for_audience_with_dpop(
        &self,
        session: &CatbirdSession,
        audience: &str,
        lexicon: &str,
        dpop_data: &SessionDpopData,
    ) -> AppResult<String> {
        self.validate_audience_and_lexicon(audience, lexicon)?;
        self.fetch_service_auth_from_pds(session, audience, lexicon, Some(dpop_data))
            .await
    }

    /// Prefer PDS service auth, falling back only for Intel RPC scope rejections
    /// from an otherwise valid Catbird session.
    pub async fn token_for_intel_with_dpop(
        &self,
        session: &CatbirdSession,
        audience: &str,
        lexicon: &str,
        dpop_data: &SessionDpopData,
    ) -> AppResult<String> {
        match self
            .token_for_audience_with_dpop(session, audience, lexicon, dpop_data)
            .await
        {
            Ok(token) => Ok(token),
            Err(error) => {
                if INTEL_ENDPOINTS.contains(&lexicon) && is_pds_scope_rejection(&error) {
                    if let Some(key) = self
                        .state
                        .config
                        .intel
                        .internal_bff_secret
                        .as_deref()
                        .and_then(internal_bff_key)
                    {
                        return mint_internal_bff_token(session, audience, lexicon, key.as_ref());
                    }
                }
                Err(error)
            }
        }
    }

    fn validate_audience_and_lexicon(&self, audience: &str, lexicon: &str) -> AppResult<()> {
        if audience.is_empty()
            || audience != audience.trim()
            || audience.contains('*')
            || audience.contains(char::is_whitespace)
        {
            return Err(AppError::BadRequest(format!(
                "Invalid service auth audience: {audience:?}"
            )));
        }
        if lexicon.is_empty()
            || lexicon != lexicon.trim()
            || lexicon.contains('*')
            || lexicon.contains(char::is_whitespace)
        {
            return Err(AppError::BadRequest(format!(
                "Invalid service auth lexicon: {lexicon:?}"
            )));
        }

        let is_mls_aud = audience == MLS_APPVIEW_SERVICE_REF
            || (!self.state.config.mls.service_did.is_empty()
                && audience == self.state.config.mls.service_did);
        if is_mls_aud {
            let is_allowed_lxm = crate::services::CHAT_ENDPOINTS.contains(&lexicon);
            if !is_allowed_lxm {
                return Err(AppError::BadRequest(format!(
                    "Unsupported MLS service auth lexicon: {lexicon}"
                )));
            }
            return Ok(());
        }

        if audience == CIRCLE_APPVIEW_SERVICE_REF
            || audience == self.state.config.circle.service_did
        {
            if !CIRCLE_ENDPOINTS.contains(&lexicon) {
                return Err(AppError::BadRequest(format!(
                    "Unsupported Circle service auth lexicon: {lexicon}"
                )));
            }
            return Ok(());
        }

        if audience == INTEL_APPVIEW_SERVICE_REF || audience == self.state.config.intel.service_did
        {
            if !INTEL_ENDPOINTS.contains(&lexicon) {
                return Err(AppError::BadRequest(format!(
                    "Unsupported Intel service auth lexicon: {lexicon}"
                )));
            }
            return Ok(());
        }

        Err(AppError::BadRequest(format!(
            "Unsupported service auth audience: {audience}"
        )))
    }
    async fn fetch_service_auth_from_pds(
        &self,
        session: &CatbirdSession,
        audience: &str,
        lexicon: &str,
        dpop_data: Option<&SessionDpopData>,
    ) -> AppResult<String> {
        let client = AtProtoClient::new(self.state.clone());
        let now = Utc::now().timestamp();
        // Leave 10s of clock-skew headroom under the 60s lifetime ceiling enforced by
        // `circle-appview` and `mls-ds` (`exp - iat <= 60`). Requesting `now + 60`
        // causes `lifetime_exceeded` (401 AuthRequired) whenever the PDS clock is even
        // 1 second behind the gateway.
        let requested_exp = now + 50;

        let query = format!(
            "aud={}&lxm={}&exp={}",
            urlencoding::encode(audience),
            urlencoding::encode(lexicon),
            requested_exp
        );
        let dpop_data = match dpop_data {
            Some(dpop_data) => dpop_data.clone(),
            None => self.resolve_dpop_data(session).await?,
        };

        let response = client
            .proxy_request(
                session,
                reqwest::Method::GET,
                "/xrpc/com.atproto.server.getServiceAuth",
                Some(&query),
                None,
                None,
                None,
                "service-auth-mint",
                Some(&dpop_data),
            )
            .await?;

        let body = match response {
            ProxyResponse::Buffered { status, body, .. } => {
                if !(200..300).contains(&status) {
                    let msg = String::from_utf8_lossy(&body).into_owned();
                    let status_code =
                        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                    let error_code = xrpc_error_code(&body).unwrap_or_else(|| {
                        match status {
                            401 => "AuthRequired",
                            403 => "AccessRemoved",
                            400 => "InvalidRequest",
                            _ => "UpstreamUnavailable",
                        }
                        .to_string()
                    });
                    return Err(AppError::AtprotoResponse {
                        status: status_code,
                        error: error_code,
                        message: format!(
                            "com.atproto.server.getServiceAuth failed ({status}): {msg}"
                        ),
                    });
                }
                body
            }
            ProxyResponse::Streaming { status, .. } => {
                return Err(AppError::AtprotoResponse {
                    status: StatusCode::BAD_GATEWAY,
                    error: "UpstreamUnavailable".into(),
                    message: format!("Unexpected streaming response for getServiceAuth ({status})"),
                });
            }
        };
        #[derive(serde::Deserialize)]
        struct ServiceAuthTokenResponse {
            token: Option<serde_json::Value>,
        }

        let parsed: ServiceAuthTokenResponse = serde_json::from_slice(&body).map_err(|e| {
            AppError::Internal(format!("Invalid getServiceAuth JSON response: {}", e))
        })?;

        let token = match parsed.token {
            Some(serde_json::Value::String(s)) => s,
            _ => {
                return Err(AppError::Internal(
                    "getServiceAuth response missing 'token' string".into(),
                ))
            }
        };

        Ok(token)
    }

    async fn resolve_dpop_data(&self, session: &CatbirdSession) -> AppResult<SessionDpopData> {
        let session_id_str = session.id.to_string();
        let profile = self
            .state
            .session_oauth_profile(&session.did, &session_id_str)
            .await;
        let oauth_client = self
            .state
            .oauth_client_for_profile(&profile)
            .ok_or(AppError::InvalidSession)?;
        let did =
            petrel_core::Did::parse(session.did.as_str()).map_err(|_| AppError::InvalidSession)?;
        let session_data = crate::services::session_refresh::get_refreshed_session(
            oauth_client,
            did.as_str(),
            &session_id_str,
        )
        .await
        .map_err(|error| {
            if error.is_permanent() {
                AppError::InvalidSession
            } else {
                // A store or authorization server that could not be reached is not a dead
                // session. Answering "invalid session" for it signs a working account out.
                tracing::warn!(error = %error, "Session read for service auth failed; retryable");
                AppError::AuthTemporarilyUnavailable(
                    "Authentication service is temporarily unavailable. Please retry.".into(),
                )
            }
        })?;

        Ok(SessionDpopData {
            dpop_key: session_data.dpop_data.dpop_key.clone(),
            dpop_host_nonce: session_data.dpop_data.dpop_host_nonce.to_string(),
        })
    }
}

type HmacSha256 = Hmac<Sha256>;

fn xrpc_error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = value.get("error")?.as_str()?;
    let valid = !code.is_empty()
        && code.len() <= 64
        && code
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.'));
    valid.then(|| code.to_string())
}

fn is_pds_scope_rejection(error: &AppError) -> bool {
    matches!(
        error,
        AppError::AtprotoResponse {
            status: StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN,
            error,
            ..
        } if matches!(error.as_str(), "InvalidToken" | "InsufficientScope" | "BadRequest")
    )
}

#[allow(clippy::manual_is_multiple_of)]
fn internal_bff_key(secret: &str) -> Option<Cow<'_, [u8]>> {
    let is_hex = secret.len() % 2 == 0 && secret.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !is_hex {
        return (secret.len() >= 32).then_some(Cow::Borrowed(secret.as_bytes()));
    }

    let decoded: Vec<u8> = secret
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
        .collect();
    (decoded.len() >= 32).then_some(Cow::Owned(decoded))
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("caller validates hexadecimal input"),
    }
}

fn mint_internal_bff_token(
    session: &CatbirdSession,
    audience: &str,
    lexicon: &str,
    key: &[u8],
) -> AppResult<String> {
    mint_internal_bff_token_for_did(session.did.as_str(), audience, lexicon, key)
}

pub(crate) fn mint_internal_bff_token_for_intel(
    config: &crate::config::IntelConfig,
    issuer_did: &str,
    lexicon: &str,
) -> AppResult<Option<String>> {
    let Some(key) = config
        .internal_bff_secret
        .as_deref()
        .and_then(internal_bff_key)
    else {
        return Ok(None);
    };
    mint_internal_bff_token_for_did(issuer_did, &config.service_did, lexicon, key.as_ref())
        .map(Some)
}

fn mint_internal_bff_token_for_did(
    issuer_did: &str,
    audience: &str,
    lexicon: &str,
    key: &[u8],
) -> AppResult<String> {
    let now = Utc::now().timestamp();
    let payload = serde_json::to_vec(&serde_json::json!({
        "iss": issuer_did,
        "aud": audience,
        "lxm": lexicon,
        "iat": now,
        "exp": now + 60,
        "jti": uuid::Uuid::new_v4().to_string(),
    }))
    .map_err(|error| AppError::Internal(format!("Failed to serialize BFF assertion: {error}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|error| AppError::Internal(format!("Failed to initialize BFF HMAC: {error}")))?;
    mac.update(payload_b64.as_bytes());
    let signature = mac.finalize().into_bytes();
    Ok(format!(
        "bff.{payload_b64}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use chrono::Utc;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct RecordedCall {
        nsid: String,
        query: HashMap<String, String>,
    }

    impl RecordedCall {
        fn query(&self, key: &str) -> Option<&str> {
            self.query.get(key).map(|s| s.as_str())
        }
    }

    struct MockPds {
        server: MockServer,
    }

    impl MockPds {
        async fn new() -> Self {
            let server = MockServer::start().await;
            let lifetime_secs = Arc::new(AtomicI64::new(60));
            let lifetime_clone = lifetime_secs.clone();

            struct ServiceAuthResponder {
                lifetime_secs: Arc<AtomicI64>,
            }

            impl wiremock::Respond for ServiceAuthResponder {
                fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
                    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
                    use base64::Engine;

                    let query: HashMap<String, String> =
                        request.url.query_pairs().into_owned().collect();
                    let aud = query
                        .get("aud")
                        .cloned()
                        .unwrap_or_else(|| MLS_APPVIEW_SERVICE_REF.to_string());
                    let lxm = query.get("lxm").cloned().unwrap_or_default();

                    let now = Utc::now().timestamp();
                    let lifetime = self.lifetime_secs.load(Ordering::SeqCst);
                    let exp = now + lifetime;

                    let header = serde_json::json!({
                        "alg": "ES256",
                        "typ": "JWT"
                    });
                    let payload = serde_json::json!({
                        "iss": "did:plc:alice",
                        "aud": aud,
                        "lxm": lxm,
                        "exp": exp,
                        "iat": now,
                        "jti": Uuid::new_v4().to_string()
                    });
                    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
                    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
                    let token = format!("{}.{}.mock-signature", header_b64, payload_b64);

                    let body = serde_json::json!({
                        "token": token
                    });
                    ResponseTemplate::new(200).set_body_json(body)
                }
            }

            Mock::given(method("GET"))
                .and(path("/xrpc/com.atproto.server.getServiceAuth"))
                .respond_with(ServiceAuthResponder {
                    lifetime_secs: lifetime_clone,
                })
                .mount(&server)
                .await;

            Self { server }
        }

        fn uri(&self) -> String {
            self.server.uri().replace("127.0.0.1", "localhost")
        }

        async fn call_count(&self) -> usize {
            self.server
                .received_requests()
                .await
                .map(|r| r.len())
                .unwrap_or(0)
        }

        async fn single_call(&self) -> RecordedCall {
            let requests = self.server.received_requests().await.unwrap();
            assert_eq!(
                requests.len(),
                1,
                "expected exactly 1 call, got {}",
                requests.len()
            );
            let req = &requests[0];
            let path = req.url.path();
            let nsid = path.strip_prefix("/xrpc/").unwrap_or(path).to_string();
            let query: HashMap<String, String> = req.url.query_pairs().into_owned().collect();
            RecordedCall { nsid, query }
        }
    }

    async fn test_state() -> Arc<AppState> {
        let config = AppConfig::load().unwrap();
        let http_client = crate::services::build_hardened_http_client().unwrap();
        let redis_client = redis::Client::open(config.redis.url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();

        Arc::new(AppState {
            config: Arc::new(config),
            http_client: http_client.clone(),
            raw_http_client: http_client,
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
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        })
    }
    fn test_session(did: &str, pds_url: &str) -> CatbirdSession {
        CatbirdSession {
            id: Uuid::new_v4(),
            did: did.to_string(),
            handle: format!("{}.test", did),
            pds_url: pds_url.to_string(),
            access_token: "mock-access-token".to_string(),
            refresh_token: "mock-refresh-token".to_string(),
            scopes: Vec::new(),
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        }
    }

    /// Read the `jti` from an unverified JWT payload. mls-ds keys its replay
    /// protection on this claim, so distinctness per call is the invariant.
    fn decode_claim(token: &str, claim: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let payload = token.split('.').nth(1).expect("jwt payload segment");
        let bytes = URL_SAFE_NO_PAD.decode(payload).expect("payload decodes");
        let claims: serde_json::Value = serde_json::from_slice(&bytes).expect("payload is json");
        claims[claim].as_str().unwrap_or_default().to_string()
    }

    fn jti_of(token: &str) -> String {
        decode_claim(token, "jti")
    }

    fn test_dpop_data() -> SessionDpopData {
        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        }
    }

    #[tokio::test]
    async fn requests_a_pds_token_audienced_to_the_mls_appview_and_bound_to_one_nsid() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let session = test_session("did:plc:alice-req", &pds.uri());
        let dpop = test_dpop_data();

        let _ = provider
            .token_for_with_dpop(&session, "blue.catbird.chat.getConversations", &dpop)
            .await
            .expect("token minted");

        let call = pds.single_call().await;
        assert_eq!(call.nsid, "com.atproto.server.getServiceAuth");
        assert_eq!(call.query("aud"), Some(MLS_APPVIEW_SERVICE_REF));
        assert_eq!(
            call.query("lxm"),
            Some("blue.catbird.chat.getConversations")
        );
        let requested_exp: i64 = call.query("exp").expect("exp requested").parse().unwrap();
        let now = Utc::now().timestamp();
        assert!(
            requested_exp - now <= 55,
            "requested lifetime {} leaves insufficient clock-skew margin under the 60s AppView ceiling",
            requested_exp - now
        );
        assert!(
            requested_exp - now > 0,
            "requested lifetime must be in the future"
        );
    }

    #[tokio::test]
    async fn requests_a_pds_token_for_an_exact_circle_appview_endpoint() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let session = test_session("did:plc:alice-circle", &pds.uri());
        let dpop = test_dpop_data();
        let circle_service = "did:web:circles.catbird.blue#atproto_circles";
        let circle_lxm = "blue.catbird.circle.listCircles";

        let _ = provider
            .token_for_audience_with_dpop(&session, circle_service, circle_lxm, &dpop)
            .await
            .expect("Circle service-auth token minted");

        let call = pds.single_call().await;
        assert_eq!(call.query("aud"), Some(circle_service));
        assert_eq!(call.query("lxm"), Some(circle_lxm));
    }

    /// Pins the Circle AppView endpoints the gateway will mint tokens for and proxy. Every
    /// authenticated `blue.catbird.circle.*` route the AppView serves must be here.
    #[tokio::test]
    async fn validates_authenticated_invite_link_lexicons_and_rejects_public_preview() {
        let provider = ServiceAuthProvider::new(test_state().await);
        for nsid in [
            "blue.catbird.chat.createInviteLink",
            "blue.catbird.chat.listInviteLinks",
            "blue.catbird.chat.listJoinRequests",
            "blue.catbird.chat.listOwnJoinRequests",
            "blue.catbird.chat.redeemInviteLink",
            "blue.catbird.chat.resolveJoinRequest",
            "blue.catbird.chat.revokeInviteLink",
            "blue.catbird.chat.withdrawJoinRequest",
        ] {
            provider
                .validate_audience_and_lexicon(MLS_APPVIEW_SERVICE_REF, nsid)
                .unwrap_or_else(|e| panic!("{nsid} must be allowed for MLS service auth: {e:?}"));
        }
        assert!(
            provider
                .validate_audience_and_lexicon(
                    MLS_APPVIEW_SERVICE_REF,
                    "blue.catbird.chat.getInviteLinkPreview"
                )
                .is_err(),
            "public unauthenticated getInviteLinkPreview must not mint PDS service auth"
        );
    }

    #[test]
    fn circle_endpoint_list_is_pinned() {
        assert_eq!(
            CIRCLE_ENDPOINTS,
            &[
                "blue.catbird.circle.activateCircle",
                "blue.catbird.circle.endStory",
                "blue.catbird.circle.getFeed",
                "blue.catbird.circle.getKeys",
                "blue.catbird.circle.getMedia",
                "blue.catbird.circle.getPostThread",
                "blue.catbird.circle.getStoryHalf",
                "blue.catbird.circle.listCircles",
                "blue.catbird.circle.listNotifications",
                "blue.catbird.circle.listStories",
                "blue.catbird.circle.putStoryHalf",
                "blue.catbird.circle.reportRecord",
                "blue.catbird.circle.updatePreferences",
            ]
        );
    }

    #[tokio::test]
    async fn mints_a_circle_token_for_get_keys() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let session = test_session("did:plc:alice-getkeys", &pds.uri());
        let lxm = "blue.catbird.circle.getKeys";
        provider
            .token_for_audience_with_dpop(
                &session,
                CIRCLE_APPVIEW_SERVICE_REF,
                lxm,
                &test_dpop_data(),
            )
            .await
            .expect("getKeys is a routed Circle endpoint");
        assert_eq!(pds.single_call().await.query("lxm"), Some(lxm));
    }

    /// Regression test for the production defect found 2026-08-22. Tokens were
    /// cached per `(did, lexicon)` for ~50s, but mls-ds records every `jti` in
    /// the Postgres `auth_jti_nonce` table and rejects any second presentation
    /// (`auth.rs:1163-1178`, applied at `:1253`). The first poll returned 200 and
    /// every poll inside the cache window returned 401. A service-auth token is
    /// single-use: each call MUST mint a fresh one.
    #[tokio::test]
    async fn mints_a_distinct_single_use_token_on_every_call() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let session = test_session("did:plc:alice-single-use", &pds.uri());
        let dpop = test_dpop_data();

        let first = provider
            .token_for_with_dpop(&session, "blue.catbird.chat.getConversations", &dpop)
            .await
            .unwrap();
        let second = provider
            .token_for_with_dpop(&session, "blue.catbird.chat.getConversations", &dpop)
            .await
            .unwrap();

        assert_ne!(
            first, second,
            "a replayed token is rejected by mls-ds; every call must mint a fresh token"
        );
        assert_ne!(
            jti_of(&first),
            jti_of(&second),
            "distinct jti is exactly what mls-ds replay protection keys on"
        );
        assert_eq!(
            pds.call_count().await,
            2,
            "one getServiceAuth call per chat request is the correct, required cost"
        );
    }

    #[tokio::test]
    async fn does_not_share_a_token_across_nsids_or_accounts() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let alice = test_session("did:plc:alice-share", &pds.uri());
        let bob = test_session("did:plc:bob-share", &pds.uri());
        let alice_dpop = test_dpop_data();
        let bob_dpop = test_dpop_data();

        provider
            .token_for_with_dpop(&alice, "blue.catbird.chat.getConversations", &alice_dpop)
            .await
            .unwrap();
        provider
            .token_for_with_dpop(&alice, "blue.catbird.chat.enrollDevice", &alice_dpop)
            .await
            .unwrap();
        provider
            .token_for_with_dpop(&bob, "blue.catbird.chat.getConversations", &bob_dpop)
            .await
            .unwrap();

        // lxm is single-endpoint by mls-ds contract and tokens are per-account:
        // three distinct cache keys, three distinct PDS calls.
        assert_eq!(pds.call_count().await, 3);
    }

    #[tokio::test]
    async fn proxy_clean_chat_request_passes_preloaded_dpop_without_registry() {
        let pds = MockPds::new().await;
        let chat_ds = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.chat.getConversations"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "convos": [] })),
            )
            .expect(1)
            .mount(&chat_ds)
            .await;

        let mut config = AppConfig::load().unwrap();
        config.chat.enabled = true;
        config.chat.ds_internal_url = chat_ds.uri();
        let http_client = crate::services::build_hardened_http_client().unwrap();
        let redis_client = redis::Client::open(config.redis.url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();
        let state = Arc::new(AppState {
            config: Arc::new(config),
            http_client: http_client.clone(),
            raw_http_client: http_client,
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
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let mls = crate::services::MlsAuthService::new(state);
        let session = test_session("did:plc:alice-chat", &pds.uri());
        let dpop = test_dpop_data();

        let (status, _, _) = mls
            .proxy_clean_chat_request(
                &session,
                reqwest::Method::GET,
                "blue.catbird.chat.getConversations",
                None,
                None,
                None,
                Some("device-valid-1"),
                Some(&dpop),
            )
            .await
            .expect("preloaded dpop_data must succeed without registry");
        assert_eq!(status, 200);
        assert_eq!(pds.call_count().await, 1);
    }

    #[tokio::test]
    async fn account_deletion_reaches_the_delivery_service_with_its_signed_headers() {
        use crate::services::{
            account_deletion_headers, MlsAuthService, ACCOUNT_DELETION_HEADERS,
            DELETE_ACCOUNT_DATA_NSID,
        };

        let pds = MockPds::new().await;
        let chat_ds = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&chat_ds)
            .await;
        let mut config = AppConfig::load().unwrap();
        config.chat.enabled = true;
        config.chat.ds_internal_url = chat_ds.uri();
        let mut state = Arc::into_inner(test_state().await).expect("sole owner");
        state.config = Arc::new(config);
        let mls = MlsAuthService::new(Arc::new(state));
        let session = test_session("did:plc:alice-deletes", &pds.uri());
        let dpop = test_dpop_data();

        let mut client_headers = reqwest::header::HeaderMap::new();
        for name in ACCOUNT_DELETION_HEADERS {
            client_headers.insert(name, "signed".parse().unwrap());
        }
        for nsid in [DELETE_ACCOUNT_DATA_NSID, "blue.catbird.chat.revokeDevice"] {
            let (status, _, _) = mls
                .proxy_clean_chat_request_with_signed_headers(
                    &session,
                    reqwest::Method::POST,
                    nsid,
                    None,
                    Some(bytes::Bytes::from_static(b"{}")),
                    Some("application/json"),
                    Some("device-valid-1"),
                    Some(&dpop),
                    None,
                    account_deletion_headers(nsid, &client_headers),
                )
                .await
                .unwrap();
            assert_eq!(status, 200);
        }

        let requests = chat_ds.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        let (deletion, revocation) = (&requests[0], &requests[1]);
        assert!(deletion.url.path().ends_with(DELETE_ACCOUNT_DATA_NSID));
        assert_eq!(deletion.body, b"{}");
        for name in ACCOUNT_DELETION_HEADERS {
            assert_eq!(deletion.headers.get(name).unwrap(), "signed", "{name}");
            assert!(revocation.headers.get(name).is_none(), "{name}");
        }
    }

    #[tokio::test]
    async fn missing_dpop_data_fails_closed_instead_of_random_key() {
        let pds = MockPds::new().await;
        let provider = ServiceAuthProvider::new(test_state().await);
        let session = test_session("did:plc:alice-missing-dpop", &pds.uri());

        let err = provider
            .token_for(&session, "blue.catbird.chat.getConversations")
            .await
            .expect_err("missing session DPoP material must fail closed");
        assert!(
            matches!(err, AppError::InvalidSession),
            "expected AppError::InvalidSession, got: {err:?}"
        );
        assert_eq!(
            pds.call_count().await,
            0,
            "must never call PDS with an unbound random DPoP key"
        );
    }

    #[test]
    fn bff_fallback_never_treats_local_invalid_session_as_scope_rejection() {
        assert!(!is_pds_scope_rejection(&AppError::InvalidSession));
    }

    #[test]
    fn bff_secret_accepts_strong_raw_and_hex_keys() {
        let raw = "raw-secret-that-is-at-least-thirty-two-bytes";
        assert_eq!(internal_bff_key(raw).unwrap().as_ref(), raw.as_bytes());

        let hex = "11".repeat(32);
        assert_eq!(internal_bff_key(&hex).unwrap(), vec![0x11; 32]);
        assert!(internal_bff_key("too-short").is_none());
    }
}
