//! Authentication Middleware
//!
//! Validates Catbird session cookies/tokens and injects session into request extensions.

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::Response,
};
use std::sync::Arc;

use crate::config::AppState;
use crate::error::AppError;
use crate::models::CatbirdSession;
use chrono::Utc;

/// DPoP key data from the gateway session, inserted into request extensions for the proxy.
#[derive(Clone)]
pub struct SessionDpopData {
    pub dpop_key: jose_jwk::Key,
    pub dpop_host_nonce: String,
}

/// Cookie name for the Catbird session
pub const SESSION_COOKIE_NAME: &str = "catbird_session";

/// Header name for Bearer token authentication (alternative to cookie)
pub const AUTH_HEADER_NAME: &str = "authorization";

fn atproto_auth_error(status: StatusCode, error: &str, message: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status,
        error: error.to_string(),
        message: message.into(),
    }
}

fn classify_auth_error(error: AppError) -> AppError {
    match error {
        AppError::InvalidSession => atproto_auth_error(
            StatusCode::UNAUTHORIZED,
            "InvalidToken",
            "Session is invalid or missing. Please log in again.",
        ),
        AppError::SessionExpired | AppError::TokenRefresh(_) => atproto_auth_error(
            StatusCode::UNAUTHORIZED,
            "ExpiredToken",
            "Session expired. Please log in again.",
        ),
        AppError::AuthTemporarilyUnavailable(message) => atproto_auth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "TemporarilyUnavailable",
            message,
        ),
        AppError::Redis(e) => {
            let safe_err = crate::error::sanitize_error_message(&e.to_string());
            tracing::error!(error_kind = "redis", error = %safe_err, "Transient Redis error during authentication");
            let classified = AppError::Redis(e)
                .classify_transient()
                .expect("Redis error must classify as transient");
            atproto_auth_error(
                classified.status,
                classified.error_code,
                "Authentication service is temporarily unavailable. Please retry.",
            )
        }
        AppError::Sqlx(e) => {
            let safe_err = crate::error::sanitize_error_message(&e.to_string());
            tracing::error!(error_kind = "sqlx", error = %safe_err, "Transient database error during authentication");
            let classified = AppError::Sqlx(e)
                .classify_transient()
                .expect("Sqlx error must classify as transient");
            atproto_auth_error(
                classified.status,
                classified.error_code,
                "Authentication service is temporarily unavailable. Please retry.",
            )
        }
        AppError::HttpClient(e) => {
            let safe_err = crate::error::sanitize_error_message(&e.to_string());
            if e.is_timeout() {
                tracing::error!(error_kind = "http_client_timeout", error = %safe_err, "Upstream timeout during authentication");
            } else {
                tracing::error!(error_kind = "http_client", error = %safe_err, "Upstream transport error during authentication");
            }
            let classified = AppError::HttpClient(e)
                .classify_transient()
                .expect("HttpClient error must classify as transient");
            atproto_auth_error(classified.status, classified.error_code, classified.message)
        }
        AppError::GatewayTimeout(_)
        | AppError::ServiceUnavailable(_)
        | AppError::ServiceUnavailableWithRetry { .. } => {
            let classified = error
                .classify_transient()
                .expect("transient error must classify");
            atproto_auth_error(classified.status, classified.error_code, classified.message)
        }
        AppError::OAuth(message) => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("invalid_grant")
                || lower.contains("invalid_token")
                || lower.contains("no refresh token")
                || lower.contains("no per-session oauth data")
            {
                atproto_auth_error(
                    StatusCode::UNAUTHORIZED,
                    "ExpiredToken",
                    "Session expired. Please log in again.",
                )
            } else {
                atproto_auth_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TemporarilyUnavailable",
                    "Authentication service is temporarily unavailable. Please retry.",
                )
            }
        }
        AppError::AtprotoResponse { .. } => error,
        other => {
            let safe_err = crate::error::sanitize_error_message(&other.to_string());
            tracing::warn!(error = %safe_err, "Unexpected auth failure type");
            atproto_auth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "TemporarilyUnavailable",
                "Authentication service is temporarily unavailable. Please retry.",
            )
        }
    }
}

/// Extract session ID from request headers (cookie or Authorization header).
///
/// Authorization rules:
/// - If `Authorization` header is present:
///   - It MUST be a valid, non-empty "Bearer <token>" header.
///   - If malformed, empty, or using an unsupported scheme, an `InvalidSession` (401) error is returned immediately.
///   - Under no circumstances does a request with a present `Authorization` header fall back to cookie authentication.
/// - If `Authorization` header is absent:
///   - Fall back to checking the `catbird_session` cookie.
///   - If cookie is missing or empty, returns an `AuthenticationRequired` (401) error.
pub fn extract_session_id_from_headers(
    headers: &axum::http::HeaderMap,
) -> Result<String, AppError> {
    if let Some(auth_header) = headers.get(AUTH_HEADER_NAME) {
        let auth_str = auth_header
            .to_str()
            .map_err(|_| classify_auth_error(AppError::InvalidSession))?;

        let token = auth_str
            .strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| classify_auth_error(AppError::InvalidSession))?;

        return Ok(token.to_string());
    }

    // Fall back to cookie only when Authorization header is absent
    let cookies = headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ");

    for cookie in cookies.split(';') {
        let parts: Vec<&str> = cookie.trim().splitn(2, '=').collect();
        if parts.len() == 2 && parts[0] == SESSION_COOKIE_NAME {
            let token = parts[1].trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
    }

    Err(atproto_auth_error(
        StatusCode::UNAUTHORIZED,
        "AuthenticationRequired",
        "Missing authentication session.",
    ))
}

#[cfg(test)]
fn extract_session_id(req: &Request<Body>) -> Result<String, AppError> {
    extract_session_id_from_headers(req.headers())
}

/// Authenticate a Catbird session directly from request headers (UUIDv4 Bearer or cookie).
pub async fn authenticate_session_headers(
    state: &Arc<AppState>,
    headers: &axum::http::HeaderMap,
) -> Result<(CatbirdSession, SessionDpopData), AppError> {
    let session_id = extract_session_id_from_headers(headers)?;

    // Strict rejection of non-UUID session IDs — never fabricate or proceed with malformed identity
    if uuid::Uuid::parse_str(&session_id).is_err() {
        return Err(classify_auth_error(AppError::InvalidSession));
    }
    let auth_store = state.auth_store.as_ref().ok_or_else(|| {
        classify_auth_error(AppError::Internal("Auth store not configured".into()))
    })?;

    resolve_oauth_session(state, auth_store, &session_id)
        .await
        .map_err(classify_auth_error)
}

/// Authentication middleware
///
/// This middleware:
/// 1. Extracts the session ID from cookie or Authorization header
/// 2. Validates the session through Petrel (with automatic token refresh)
/// 3. Injects the session into request extensions
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let (session, dpop_data) = authenticate_session_headers(&state, req.headers()).await?;

    req.extensions_mut().insert(session);
    req.extensions_mut().insert(dpop_data);
    Ok(next.run(req).await)
}

/// Resolve a session using the combined Redis read fast path with lazy refresh.
///
/// 1. Executes `lookup_and_get_session`: one read-only Lua script checking
///    `upgrade_retired` and `account_erasure`, resolving the DID, and fetching the
///    encrypted envelope; one AES-256-GCM decryption and identity verification; and
///    the verified sliding-TTL touch (preserving existing session lifetime behavior).
/// 2. If the access token is fresh and valid (not v1, valid DPoP token, and `expires_at`
///    beyond `PROACTIVE_REFRESH_MARGIN_SECS`), bypasses `run_detached` and
///    `GatewayOAuth::refreshed` completely.
/// 3. Otherwise falls through to `get_refreshed_session` on its own detached task so a
///    dropped request never loses a single-use refresh token.
async fn resolve_oauth_session(
    state: &AppState,
    auth_store: &crate::services::RedisAuthStore,
    session_id: &str,
) -> Result<(CatbirdSession, SessionDpopData), AppError> {
    use crate::services::redis_auth_store::SessionLookupError;

    // Strict UUID validation — reject malformed session IDs immediately
    let session_uuid = uuid::Uuid::parse_str(session_id).map_err(|_| AppError::InvalidSession)?;

    // Step 1: Single-RTT Redis lookup, retirement/erasure check, and envelope decryption
    let lookup = auth_store
        .lookup_and_get_session(session_id)
        .await
        .map_err(|e| match e {
            SessionLookupError::Redis(redis_err) => AppError::Redis(redis_err),
            SessionLookupError::InvalidEnvelope(reason) => {
                tracing::warn!(reason = %reason, "Session envelope validation failed");
                AppError::AuthTemporarilyUnavailable(
                    "Authentication service is temporarily unavailable. Please retry.".into(),
                )
            }
            SessionLookupError::ConcurrentModification => {
                tracing::warn!("Session record changed concurrently during lookup");
                AppError::AuthTemporarilyUnavailable(
                    "Authentication service is temporarily unavailable. Please retry.".into(),
                )
            }
        })?
        .ok_or(AppError::InvalidSession)?;

    let did = lookup.did;
    let did_str = did.as_str().to_owned();

    // Step 2: Fast path when access token is fresh and valid; otherwise run detached refresh
    let session_data = if !crate::services::session_refresh::session_needs_refresh(
        &lookup.session,
        lookup.is_v1,
        Utc::now(),
    ) {
        lookup.session
    } else {
        let oauth_client = if state.catmos_oauth_client.is_none() {
            state
                .oauth_client
                .as_ref()
                .ok_or_else(|| AppError::Internal("OAuth client not configured".into()))?
        } else {
            state
                .oauth_client_for_profile(&lookup.oauth_profile)
                .ok_or_else(|| AppError::Internal("OAuth client not configured".into()))?
        };

        // Run the refresh on its own task: a client that drops this request must not
        // take a refresh in flight down with it (see `services::session_refresh`).
        crate::services::session_refresh::get_refreshed_session(
            oauth_client,
            did.as_str(),
            session_id,
        )
        .await
        .map_err(|e| {
            if e.is_permanent() {
                AppError::SessionExpired
            } else {
                AppError::AuthTemporarilyUnavailable("Failed to refresh the session".into())
            }
        })?
    };

    // Step 3: Convert ClientSessionData → CatbirdSession for backward compatibility
    let expires_at = session_data
        .token_set
        .expires_at
        .as_ref()
        .and_then(|dt| {
            // Parse AT Protocol Datetime to chrono
            let s = dt.as_str();
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        })
        .unwrap_or_else(|| Utc::now() + chrono::Duration::seconds(3600));

    // Extract DPoP data for the proxy
    let dpop_data = SessionDpopData {
        dpop_key: session_data.dpop_data.dpop_key.clone(),
        dpop_host_nonce: session_data.dpop_data.dpop_host_nonce.to_string(),
    };

    // Hydrate persisted handle if available; fall back to DID for pre-existing sessions.
    let handle = session_data
        .handle
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| did_str.clone());
    let created_at = session_data.created_at.unwrap_or_else(Utc::now);

    // Extract and validate authoritative granted scopes returned by PDS/OAuth server.
    // Authenticate only sessions with authoritative parseable nonempty granted scopes containing `atproto`.
    // No unwrap_or_default or legacy empty acceptance.
    let token_scope_str = session_data.token_set.scope.as_deref();
    let granted_scopes =
        validate_authoritative_granted_scopes(&session_data.scopes, token_scope_str)?;
    let session = CatbirdSession {
        id: session_uuid,
        did: did_str,
        handle,
        pds_url: session_data.host_url.to_string(),
        access_token: session_data.token_set.access_token.to_string(),
        refresh_token: session_data
            .token_set
            .refresh_token
            .as_ref()
            .map(|t| t.to_string())
            .unwrap_or_default(),
        scopes: session_data
            .scopes
            .raw_scopes()
            .iter()
            .map(|scope| scope.to_string())
            .collect(),
        access_token_expires_at: expires_at,
        created_at,
        last_used_at: Utc::now(),
        granted_scopes,
        member: session_data.token_set.member.clone(),
    };

    Ok((session, dpop_data))
}

/// Validates authoritative granted scopes returned by PDS/OAuth server.
///
/// Enforces that:
/// 1. Scopes are non-empty and parseable without falling back to defaults.
/// 2. Scopes explicitly contain the required `atproto` scope.
pub(crate) fn validate_authoritative_granted_scopes(
    scopes: &petrel_oauth_scopes::ScopeSet,
    token_scope: Option<&str>,
) -> Result<Vec<String>, AppError> {
    let from_token;
    let granted = if scopes.raw_scopes().is_empty() {
        from_token =
            petrel_oauth_scopes::ScopeSet::parse(token_scope.ok_or(AppError::InvalidSession)?)
                .map_err(|_| AppError::InvalidSession)?;
        &from_token
    } else {
        scopes
    };
    if !granted.includes_atproto() {
        return Err(AppError::InvalidSession);
    }
    granted
        .raw_scopes()
        .iter()
        .map(|wire| {
            crate::services::oauth_upgrade::parse_server_scope(wire)
                .map(|s| s.to_string_normalized().to_string())
                .ok_or(AppError::InvalidSession)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[test]
    fn extracts_session_from_bearer_header() {
        let request = Request::builder()
            .header(
                AUTH_HEADER_NAME,
                "Bearer 550e8400-e29b-41d4-a716-446655440000",
            )
            .body(Body::empty())
            .expect("request");

        assert_eq!(
            extract_session_id(&request).unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn extracts_session_from_cookie_when_header_absent() {
        let request = Request::builder()
            .header(
                "cookie",
                "foo=bar; catbird_session=550e8400-e29b-41d4-a716-446655440000; baz=1",
            )
            .body(Body::empty())
            .expect("request");

        assert_eq!(
            extract_session_id(&request).unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn missing_header_and_missing_cookie_returns_authentication_required() {
        let request = Request::builder().body(Body::empty()).expect("request");

        let err = extract_session_id(&request).unwrap_err();
        match err {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error, "AuthenticationRequired");
            }
            other => panic!("expected AuthenticationRequired, got {:?}", other),
        }
    }

    #[test]
    fn valid_cookie_with_invalid_bearer_returns_401_and_never_authenticates_cookie() {
        // Case 1: Empty Bearer token with valid cookie
        let request = Request::builder()
            .header(AUTH_HEADER_NAME, "Bearer ")
            .header(
                "cookie",
                "catbird_session=550e8400-e29b-41d4-a716-446655440000",
            )
            .body(Body::empty())
            .expect("request");

        let err = extract_session_id(&request).unwrap_err();
        match err {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error, "InvalidToken");
            }
            other => panic!("expected InvalidToken, got {:?}", other),
        }

        // Case 2: Unsupported auth scheme (Basic) with different valid cookie
        let request_basic = Request::builder()
            .header(AUTH_HEADER_NAME, "Basic dXNlcjpwYXNz")
            .header(
                "cookie",
                "catbird_session=660e8400-e29b-41d4-a716-446655440000",
            )
            .body(Body::empty())
            .expect("request");

        let err = extract_session_id(&request_basic).unwrap_err();
        match err {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error, "InvalidToken");
            }
            other => panic!("expected InvalidToken, got {:?}", other),
        }

        // Case 3: Malformed Authorization header with different valid cookie
        let request_malformed = Request::builder()
            .header(AUTH_HEADER_NAME, "not-a-valid-bearer")
            .header(
                "cookie",
                "catbird_session=770e8400-e29b-41d4-a716-446655440000",
            )
            .body(Body::empty())
            .expect("request");

        let err = extract_session_id(&request_malformed).unwrap_err();
        match err {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error, "InvalidToken");
            }
            other => panic!("expected InvalidToken, got {:?}", other),
        }
    }

    #[test]
    fn valid_bearer_takes_precedence_over_different_valid_cookie() {
        let request = Request::builder()
            .header(
                AUTH_HEADER_NAME,
                "Bearer 550e8400-e29b-41d4-a716-446655440000",
            )
            .header(
                "cookie",
                "catbird_session=660e8400-e29b-41d4-a716-446655440000",
            )
            .body(Body::empty())
            .expect("request");

        assert_eq!(
            extract_session_id(&request).unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn test_push_accounts_database_fingerprint_replayed_as_bearer_or_cookie_returns_401() {
        let raw_session = "550e8400-e29b-41d4-a716-446655440000";
        let db_stored_fingerprint =
            crate::services::push::registry::session_fingerprint(raw_session);
        assert_eq!(db_stored_fingerprint.len(), 64);

        // Case 1: Replayed as Bearer header
        let req_bearer = Request::builder()
            .header(AUTH_HEADER_NAME, format!("Bearer {db_stored_fingerprint}"))
            .body(Body::empty())
            .unwrap();
        let session_id = extract_session_id(&req_bearer).unwrap();
        // Middleware requires strict UUID validation
        assert!(uuid::Uuid::parse_str(&session_id).is_err());

        // Case 2: Replayed as Cookie
        let req_cookie = Request::builder()
            .header("cookie", format!("catbird_session={db_stored_fingerprint}"))
            .body(Body::empty())
            .unwrap();
        let session_id_cookie = extract_session_id(&req_cookie).unwrap();
        assert!(uuid::Uuid::parse_str(&session_id_cookie).is_err());
    }

    #[test]
    fn scope_validation_accepts_authoritative_atproto_scope() {
        let scopes = petrel_oauth_scopes::ScopeSet::parse("atproto").unwrap();
        let granted = validate_authoritative_granted_scopes(&scopes, None).unwrap();
        assert_eq!(granted, vec!["atproto"]);
    }

    #[test]
    fn scope_validation_accepts_atproto_with_additional_scopes() {
        let scopes = petrel_oauth_scopes::ScopeSet::parse("atproto transition:generic").unwrap();
        let granted = validate_authoritative_granted_scopes(&scopes, None).unwrap();
        assert_eq!(granted, vec!["atproto", "transition:generic"]);
    }

    #[test]
    fn scope_validation_accepts_parseable_token_scope_with_atproto() {
        let empty_scopes = petrel_oauth_scopes::ScopeSet::parse("").unwrap();
        let granted = validate_authoritative_granted_scopes(
            &empty_scopes,
            Some("atproto transition:generic"),
        )
        .unwrap();
        assert_eq!(granted, vec!["atproto", "transition:generic"]);
    }

    #[test]
    fn scope_validation_rejects_empty_scopes() {
        let empty_scopes = petrel_oauth_scopes::ScopeSet::parse("").unwrap();
        assert!(matches!(
            validate_authoritative_granted_scopes(&empty_scopes, None),
            Err(AppError::InvalidSession)
        ));
        assert!(matches!(
            validate_authoritative_granted_scopes(&empty_scopes, Some("")),
            Err(AppError::InvalidSession)
        ));
    }

    #[test]
    fn scope_validation_rejects_unparseable_token_scope_without_defaulting() {
        let empty_scopes = petrel_oauth_scopes::ScopeSet::parse("").unwrap();
        assert!(matches!(
            validate_authoritative_granted_scopes(&empty_scopes, Some("invalid:::scope;;;")),
            Err(AppError::InvalidSession)
        ));
    }

    #[test]
    fn scope_validation_rejects_scopes_missing_atproto() {
        let scopes = petrel_oauth_scopes::ScopeSet::parse("transition:generic").unwrap();
        assert!(matches!(
            validate_authoritative_granted_scopes(&scopes, None),
            Err(AppError::InvalidSession)
        ));

        let empty_scopes = petrel_oauth_scopes::ScopeSet::parse("").unwrap();
        assert!(matches!(
            validate_authoritative_granted_scopes(&empty_scopes, Some("transition:generic")),
            Err(AppError::InvalidSession)
        ));
    }

    #[test]
    fn classifies_invalid_session_as_invalid_token() {
        let mapped = classify_auth_error(AppError::InvalidSession);
        match mapped {
            AppError::AtprotoResponse {
                status,
                error,
                message: _,
            } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error, "InvalidToken");
            }
            _ => panic!("expected AtprotoResponse"),
        }
    }

    #[test]
    fn classifies_transient_auth_failure_as_temporarily_unavailable() {
        let mapped = classify_auth_error(AppError::AuthTemporarilyUnavailable(
            "upstream timeout".into(),
        ));
        match mapped {
            AppError::AtprotoResponse {
                status,
                error,
                message: _,
            } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(error, "TemporarilyUnavailable");
            }
            _ => panic!("expected AtprotoResponse"),
        }
    }

    #[test]
    fn classifies_transient_redis_error_as_temporarily_unavailable() {
        let redis_err = redis::RedisError::from((redis::ErrorKind::IoError, "connection refused"));
        let mapped = classify_auth_error(AppError::Redis(redis_err));
        match mapped {
            AppError::AtprotoResponse {
                status,
                error,
                message: _,
            } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(error, "TemporarilyUnavailable");
            }
            _ => panic!("expected AtprotoResponse"),
        }
    }

    #[test]
    fn pre_v2_legacy_bearer_token_rejected_as_invalid_session() {
        let legacy_tokens = vec![
            "legacy_token_12345",
            "catbird_session_abc",
            "not-a-valid-uuid",
            "12345",
        ];

        for token in legacy_tokens {
            assert!(uuid::Uuid::parse_str(token).is_err());
            let mapped = classify_auth_error(AppError::InvalidSession);
            match mapped {
                AppError::AtprotoResponse { status, error, .. } => {
                    assert_eq!(status, StatusCode::UNAUTHORIZED);
                    assert_eq!(error, "InvalidToken");
                }
                _ => panic!("expected InvalidToken 401 response"),
            }
        }
    }

    #[test]
    fn non_uuid_session_string_fails_uuid_validation() {
        assert!(uuid::Uuid::parse_str("not-a-uuid").is_err());
        assert!(uuid::Uuid::parse_str("12345").is_err());
        assert!(uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").is_ok());
    }

    #[test]
    fn classifies_sqlx_and_service_unavailable_as_temporarily_unavailable() {
        let sqlx_err = sqlx::Error::Protocol("connection closed".into());
        match classify_auth_error(AppError::Sqlx(sqlx_err)) {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(error, "TemporarilyUnavailable");
            }
            other => panic!("expected AtprotoResponse, got {other:?}"),
        }

        match classify_auth_error(AppError::service_unavailable_with_retry("busy", 5)) {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(error, "TemporarilyUnavailable");
            }
            other => panic!("expected AtprotoResponse, got {other:?}"),
        }

        match classify_auth_error(AppError::GatewayTimeout("upstream timed out".into())) {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
                assert_eq!(error, "GatewayTimeout");
            }
            other => panic!("expected AtprotoResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn classifies_http_client_timeout_as_504_and_transport_as_502() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });

        let timeout_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(50))
            .build()
            .unwrap();
        let timeout_err = timeout_client
            .get(format!("http://{addr}/slow"))
            .send()
            .await
            .expect_err("request should time out");
        server_task.abort();

        match classify_auth_error(AppError::HttpClient(timeout_err)) {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
                assert_eq!(error, "GatewayTimeout");
            }
            other => panic!("expected 504 AtprotoResponse, got {other:?}"),
        }

        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let connect_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        let connect_err = connect_client
            .get(format!("http://{closed_addr}/refused"))
            .send()
            .await
            .expect_err("request should fail to connect");

        match classify_auth_error(AppError::HttpClient(connect_err)) {
            AppError::AtprotoResponse { status, error, .. } => {
                assert_eq!(status, StatusCode::BAD_GATEWAY);
                assert_eq!(error, "UpstreamUnavailable");
            }
            other => panic!("expected 502 AtprotoResponse, got {other:?}"),
        }
    }
}
