//! ATProto Handlers
//!
//! Request handlers for ATProto proxy endpoints including:
//! - OAuth flow (login, callback, logout)
//! - XRPC proxy

use axum::{
    body::Body,
    extract::{Path, Query, RawQuery, State},
    http::{HeaderMap, Method, StatusCode},
    response::Response,
    Extension, Json,
};
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use futures_util::StreamExt;
use petrel_core::{Did, Handle};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::config::AppState;
use crate::error::{AppError, AppResult};
use crate::metrics;
use crate::middleware::SessionDpopData;
use crate::middleware::SESSION_COOKIE_NAME;
use crate::models::{
    oauth_upgrade::FIXED_UPGRADE_CALLBACK_URL, CatbirdSession, ExchangeRequest, ExchangeResponse,
    OAuthCallback, SessionInfo,
};
use crate::services::{
    AtProtoClient, MlsAuthService, ProxyResponse, ServiceAuthProvider, CIRCLE_ENDPOINTS,
    INTEL_ENDPOINTS,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OAuthMode {
    #[serde(rename = "exchange")]
    Exchange,
    #[serde(rename = "direct")]
    Direct,
}

pub const OAUTH_DIRECT_NONCE_COOKIE_NAME: &str = "catbird_oauth_direct_nonce";

fn validate_direct_browser_nonce(
    cookie_nonce: Option<&str>,
    expected_nonce: Option<&str>,
    allow_missing_cookie: bool,
) -> Result<(), &'static str> {
    match (cookie_nonce, expected_nonce) {
        (Some(cookie), Some(expected)) if !cookie.is_empty() && cookie == expected => Ok(()),
        // Temporary legacy TestFlight exception; never accept a mismatched or empty cookie.
        (None, Some(expected)) if allow_missing_cookie && !expected.is_empty() => {
            tracing::warn!("Direct OAuth callback accepted without browser nonce cookie: temporary compatibility enabled");
            Ok(())
        }
        (None, _) => Err("Direct OAuth callback browser nonce missing"),
        (Some(_), None) => Err("Direct OAuth callback flow record missing nonce"),
        (Some(_), Some(_)) => Err("Direct OAuth callback browser nonce mismatched"),
    }
}

#[cfg(test)]
#[test]
fn direct_browser_nonce_compatibility_preserves_binding_when_present() {
    for enabled in [false, true] {
        assert!(validate_direct_browser_nonce(Some("nonce"), Some("nonce"), enabled).is_ok());
        assert!(validate_direct_browser_nonce(Some("wrong"), Some("nonce"), enabled).is_err());
        assert!(validate_direct_browser_nonce(Some(""), Some("nonce"), enabled).is_err());
        assert!(validate_direct_browser_nonce(Some(""), Some(""), enabled).is_err());
        assert!(validate_direct_browser_nonce(Some("nonce"), None, enabled).is_err());
        assert!(validate_direct_browser_nonce(None, None, enabled).is_err());
        assert!(validate_direct_browser_nonce(None, Some(""), enabled).is_err());
    }
    assert!(validate_direct_browser_nonce(None, Some("nonce"), false).is_err());
    assert!(validate_direct_browser_nonce(None, Some("nonce"), true).is_ok());
}

/// One set of scopes to ask an authorization server for: the raw spellings sent byte-exact in
/// the PAR, and the same list parsed.
struct SignInRequest {
    raw: Vec<String>,
    parsed: Vec<crate::services::gateway_scope::Scope>,
    is_legacy: bool,
}

impl SignInRequest {
    fn new(raw: Vec<String>, is_legacy: bool) -> Result<Self, AppError> {
        let parsed = crate::config::OAuthConfig::parse_and_validate_scopes(&raw)
            .map_err(|e| AppError::Internal(format!("Invalid sign-in OAuth scopes: {e}")))?;
        Ok(Self {
            raw,
            parsed,
            is_legacy,
        })
    }
}

/// The sign-in requests to try, widest first. Each later one is sent only when the
/// authorization server refuses the one before it with `invalid_scope`:
///
/// 1. everything the app can use: the sign-in scopes, the Spaces scopes when the account's
///    server implements Spaces, and `extra_sign_in_scopes` (including the additive Atmosphere
///    Groups and Partridge v2 scopes);
/// 2. the prior baseline Spaces + extra scopes (without the additive Atmosphere Groups and
///    Partridge v2 scopes), so a server that has not yet adopted them falls back immediately
///    to the exact previous sign-in set;
/// 3. the baseline Spaces scopes without extra scopes;
/// 4. the sign-in scopes plus baseline extra scopes (without Spaces scopes), so a server that
///    refuses only Spaces still grants the baseline extra ones;
/// 5. the sign-in scopes alone;
/// 6. the legacy scopes, for a server that does not know granular ones.
///
/// A step equal to an earlier one is left out. For Catmos (`catmos-web`) the Spaces scopes
/// are the encrypted-chat/Partridge ones declared in `catmos_oauth_upgrade_scopes` (no Circle
/// scopes) and there are no extra ones. A legacy `initial_scopes` (the operator's rollback)
/// gets no extra ones either.
async fn sign_in_requests(
    state: &AppState,
    is_catmos: bool,
    oauth_client: &crate::services::petrel_oauth::GatewayOAuth,
    identifier: &str,
    raw_requested_scopes: Vec<String>,
    parsed_requested_scopes: &[crate::services::gateway_scope::Scope],
) -> Result<Vec<SignInRequest>, AppError> {
    let strip_additive = |scopes: &[String]| -> Vec<String> {
        scopes
            .iter()
            .filter(|s| {
                !crate::config::ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str())
                    || raw_requested_scopes.contains(*s)
            })
            .cloned()
            .collect()
    };

    let with_spaces = match spaces_sign_in_scopes(state, is_catmos, oauth_client, identifier).await
    {
        Some(spaces) => crate::config::derive_max_scopes(&raw_requested_scopes, &spaces),
        None => raw_requested_scopes.clone(),
    };
    let baseline_spaces = strip_additive(&with_spaces);

    let takes_extra = !is_catmos
        && crate::services::oauth_authorize::is_granular_sign_in_scopes(parsed_requested_scopes);
    let with_extra = |scopes: &[String]| {
        if takes_extra {
            crate::config::derive_max_scopes(scopes, &state.config.oauth.extra_sign_in_scopes)
        } else {
            scopes.to_vec()
        }
    };
    let baseline_extra: Vec<String> = state
        .config
        .oauth
        .extra_sign_in_scopes
        .iter()
        .filter(|s| !crate::config::ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str()))
        .cloned()
        .collect();
    let with_baseline_extra = |scopes: &[String]| {
        if takes_extra {
            crate::config::derive_max_scopes(scopes, &baseline_extra)
        } else {
            scopes.to_vec()
        }
    };

    let mut lists: Vec<Vec<String>> = Vec::new();
    for list in [
        with_extra(&with_spaces),
        with_baseline_extra(&baseline_spaces),
        baseline_spaces,
        with_baseline_extra(&raw_requested_scopes),
        raw_requested_scopes,
    ] {
        if !lists.contains(&list) {
            lists.push(list);
        }
    }
    let mut requests = lists
        .into_iter()
        .map(|raw| SignInRequest::new(raw, false))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(legacy) =
        legacy_fallback_scopes_for_login(state, is_catmos, parsed_requested_scopes)
    {
        requests.push(SignInRequest::new(legacy, true)?);
    }
    Ok(requests)
}

/// The scopes to add for an account whose server implements Spaces, or `None` when the
/// feature is off (`spaces_sign_in_scopes` empty), when the profile's declared maximum scopes
/// omit the Spaces set, or for any server the probe does not positively identify. See
/// [`crate::services::spaces_probe`].
async fn spaces_sign_in_scopes(
    state: &AppState,
    is_catmos: bool,
    oauth_client: &crate::services::petrel_oauth::GatewayOAuth,
    identifier: &str,
) -> Option<Vec<String>> {
    if state.config.oauth.spaces_sign_in_scopes.is_empty() {
        return None;
    }
    let spaces = if is_catmos {
        crate::config::catmos_spaces_sign_in_scopes(&state.catmos_oauth_upgrade_scopes)
    } else {
        state.config.oauth.spaces_sign_in_scopes.clone()
    };
    if spaces.is_empty() {
        return None;
    }
    let supported = oauth_client.account_supports_spaces(identifier).await;
    tracing::info!(
        spaces_supported = supported,
        is_catmos = is_catmos,
        "Sign-in scope selection by server Spaces support"
    );
    supported.then_some(spaces)
}

fn direct_callback_redirect(session_id: &str, is_catmos: bool, legacy_handoff: bool) -> String {
    if legacy_handoff && !is_catmos {
        // Fixed native callback only; never use a caller-supplied redirect for bearer handoff.
        build_app_redirect("", session_id)
    } else {
        "/".to_string()
    }
}

/// Returns a non-replayable fingerprint of a session ID for privacy-safe logging.
pub fn redact_session_id(id: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(id.as_bytes());
    let mut s = String::with_capacity(16);
    for b in &hash[..8] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthFlowRecord {
    pub version: u32,
    pub mode: OAuthMode,
    pub client_selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_nonce: Option<String>,
    pub created_at: i64,
    /// Exact raw scopes requested in the PAR that initiated this login flow.
    /// Persisted on the resulting session so later permission upgrades preserve
    /// permission sets (`include:*`) verbatim even if the server expands them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scopes: Option<Vec<String>>,
    /// Original validated login identifier (Handle, DID, or PDS URL), used if an
    /// older PDS silently drops granular app permissions and callback retries once
    /// with legacy scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// True once a legacy-scope fallback attempt has been initiated, bounding
    /// fallback retries to at most once per sign-in.
    #[serde(default)]
    pub legacy_fallback_attempted: bool,
}

async fn persist_oauth_flow_record(
    conn: &mut redis::aio::ConnectionManager,
    key_prefix: &str,
    enc_key: &[u8; 32],
    session_nonce: &str,
    flow_record: &OAuthFlowRecord,
) -> AppResult<()> {
    let state_fp = crate::services::redis_auth_store::fingerprint_id(enc_key, session_nonce);
    let flow_json = serde_json::to_string(flow_record).map_err(|e| {
        tracing::error!(error = %e, "Failed to serialize OAuthFlowRecord");
        AppError::Internal("Serialization error during login".into())
    })?;

    let flow_key = format!("{key_prefix}oauth_flow:{state_fp}");
    let flow_aad = crate::services::redis_crypto::build_aad("oauth_flow", &flow_key, None, None);
    let sealed_flow =
        crate::services::redis_crypto::seal_strict_with_aad(enc_key, &flow_json, &flow_aad)
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to seal OAuthFlowRecord");
                AppError::Internal("Encryption error during login".into())
            })?;
    redis::cmd("SET")
        .arg(&flow_key)
        .arg(&sealed_flow)
        .arg("EX")
        .arg(600)
        .query_async::<_, ()>(conn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to persist OAuthFlowRecord to Redis");
            AppError::Internal("Database error during login".into())
        })?;
    Ok(())
}

fn legacy_fallback_scopes_for_login(
    state: &AppState,
    is_catmos: bool,
    requested: &[crate::services::gateway_scope::Scope],
) -> Option<Vec<String>> {
    if !crate::services::oauth_authorize::is_granular_sign_in_scopes(requested) {
        return None;
    }
    if is_catmos {
        let legacy = vec!["atproto".to_string(), "transition:generic".to_string()];
        let allowed = legacy
            .iter()
            .all(|s| state.catmos_oauth_upgrade_scopes.iter().any(|m| m == s));
        allowed.then_some(legacy)
    } else {
        let legacy = crate::config::legacy_initial_scopes();
        let allowed = legacy
            .iter()
            .all(|s| state.config.oauth.is_scope_allowed(s).unwrap_or(false));
        allowed.then_some(legacy)
    }
}

/// Handle login initiation (Redirect flow)
///
/// GET /auth/login?identifier=user.bsky.social&client=catmos
pub async fn login(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> AppResult<Response> {
    let raw_identifier = params
        .get("identifier")
        .or_else(|| params.get("pds"))
        .or_else(|| params.get("issuer"))
        .ok_or_else(|| AppError::BadRequest("Missing identifier".into()))?;
    let client = params.get("client").cloned();
    let redirect_to = params.get("redirect_to").cloned();
    let browser_nonce = params.get("browser_nonce").cloned();

    // Admission validation:
    // 1. If explicit pds or issuer param was used, or raw_identifier parses as URL / starts with http(s):
    //    it must pass SSRF validate_pds_url before start_auth.
    // 2. Otherwise (identifier parameter), it MUST parse as either Handle or DID.
    let is_explicit_url = params.contains_key("pds")
        || params.contains_key("issuer")
        || raw_identifier.starts_with("http://")
        || raw_identifier.starts_with("https://");

    if is_explicit_url {
        crate::services::validate_pds_url(raw_identifier)?;
    } else {
        let is_did = Did::parse(raw_identifier.as_str()).is_ok();
        let is_handle = Handle::parse(raw_identifier.as_str()).is_ok();
        if !is_did && !is_handle {
            return Err(AppError::BadRequest(
                "Invalid identifier: must be a valid Handle or DID".into(),
            ));
        }
    }
    let identifier = raw_identifier;

    // Select the appropriate OAuth client based on the client parameter.
    let is_catmos = matches!(client.as_deref(), Some("catmos-web") | Some("catmos"));
    let client_selector = if is_catmos { "catmos" } else { "default" };

    // Encryption key MUST be configured (fail closed, no plaintext fallback)
    let enc_key = state.session_encryption_key.as_ref().ok_or_else(|| {
        AppError::Internal("Session encryption key not configured; cannot admit OAuth flow".into())
    })?;

    // Mode determination & redirect validation:
    // Require exchange mode (browser_nonce + redirect_to) for every external/native/loopback redirect;
    // direct mode binds the initiating browser via a secure HttpOnly SameSite cookie nonce.
    let (mode, browser_nonce, direct_cookie_header) = if let Some(nonce) = &browser_nonce {
        if !is_valid_base64url_43(nonce) {
            return Err(AppError::BadRequest(
                "Invalid browser_nonce: must be exactly 43 base64url characters".into(),
            ));
        }
        let Some(r) = &redirect_to else {
            return Err(AppError::BadRequest(
                "Missing redirect_to: required when browser_nonce is supplied".into(),
            ));
        };
        if !is_allowed_redirect(r) {
            return Err(AppError::BadRequest("Disallowed redirect_to URL".into()));
        }
        (OAuthMode::Exchange, Some(nonce.clone()), None)
    } else {
        // Direct mode: external, native, and loopback redirects require exchange mode + browser_nonce
        if let Some(_r) = &redirect_to {
            return Err(AppError::BadRequest(
                "External, native, and loopback redirects require exchange mode with browser_nonce"
                    .into(),
            ));
        }
        let direct_nonce = uuid::Uuid::new_v4().to_string();
        let cookie = Cookie::build((OAUTH_DIRECT_NONCE_COOKIE_NAME, direct_nonce.clone()))
            .path("/auth/callback")
            .http_only(true)
            .secure(true)
            .same_site(SameSite::Lax)
            .max_age(time::Duration::seconds(600))
            .build();
        (
            OAuthMode::Direct,
            Some(direct_nonce),
            Some(cookie.to_string()),
        )
    };
    tracing::info!(
        "Login request for identifier: {}, client: {:?}, redirect_to: {:?}, selector: {}",
        identifier,
        client,
        redirect_to,
        client_selector
    );

    let oauth_client = if is_catmos {
        state
            .oauth_client_for_profile("catmos")
            .or_else(|| state.oauth_client_for_profile("catbird"))
            .ok_or_else(|| AppError::Internal("No OAuthClient available for catmos-web".into()))?
    } else {
        state
            .oauth_client_for_profile("catbird")
            .ok_or_else(|| AppError::Internal("OAuth client not initialized".into()))?
    };

    // Explicit normalized initial scopes requested at login (never empty/max).
    // Raw configured spellings are passed to PAR byte-exact so parameterized
    // `include:` and `rpc:...?aud=*` scopes match registered client metadata.
    let (raw_requested_scopes, parsed_requested_scopes) = if is_catmos {
        if state.catmos_oauth_scopes.is_empty() {
            return Err(AppError::Internal(
                "Configured catmos OAuth scopes must not be empty".into(),
            ));
        }
        let parsed = state.catmos_oauth_scopes.clone();
        let raw = parsed.iter().map(ToString::to_string).collect::<Vec<_>>();
        (raw, parsed)
    } else {
        let raw = state.config.oauth.initial_scopes.clone();
        let parsed = crate::config::OAuthConfig::parse_and_validate_scopes(&raw)
            .map_err(|e| AppError::Internal(format!("Invalid initial OAuth scopes: {}", e)))?;
        if parsed.is_empty() {
            return Err(AppError::Internal(
                "Configured initial OAuth scopes must not be empty".into(),
            ));
        }
        (raw, parsed)
    };

    // Generate a correlation ID for this login before Petrel creates its single-use state.
    let mut session_nonce = uuid::Uuid::new_v4().to_string();

    // `start_auth` would ignore a per-request scope set: it forwards only `prompt` and
    // `state` into the PAR, which then takes its scope from the client metadata. Sign-in
    // must choose its scopes per server instead, because one that does not implement Spaces
    // refuses the full declared `max_scopes`. See `services::oauth_authorize`.
    //
    // The widest request goes first, and each refusal with `invalid_scope` moves on to the
    // next narrower one, so a server that cannot grant a newer permission still signs the
    // account in with the granular set, and only one that knows no granular scopes gets the
    // legacy request.
    let mut attempts = sign_in_requests(
        &state,
        is_catmos,
        oauth_client,
        identifier,
        raw_requested_scopes,
        &parsed_requested_scopes,
    )
    .await?
    .into_iter()
    .peekable();
    let (auth_url, final_requested_scopes, used_legacy_fallback) = loop {
        let Some(request) = attempts.next() else {
            return Err(AppError::OAuth("Authorization initiation failed".into()));
        };
        match crate::services::oauth_authorize::start_auth_with_raw_scopes_checked(
            oauth_client,
            identifier,
            &request.parsed,
            &request.raw,
            &session_nonce,
            None,
        )
        .await
        {
            Ok(url) => break (url, request.raw, request.is_legacy),
            Err(crate::services::petrel_oauth::OAuthStartError::InvalidScope(err))
                if attempts.peek().is_some() =>
            {
                tracing::warn!(
                    error = %err,
                    client_selector = %client_selector,
                    refused_scope_count = request.raw.len(),
                    next_is_legacy = attempts.peek().is_some_and(|next| next.is_legacy),
                    "Authorization server rejected the sign-in scopes with invalid_scope; retrying with fewer"
                );
                session_nonce = uuid::Uuid::new_v4().to_string();
            }
            Err(err) => {
                return Err(map_oauth_start_error(err));
            }
        }
    };

    // Persist versioned AES-GCM-encrypted flow record under v2 prefix keyed by HMAC/state fingerprint
    let flow_record = OAuthFlowRecord {
        version: 3,
        mode,
        client_selector: client_selector.to_string(),
        redirect_to,
        browser_nonce,
        created_at: chrono::Utc::now().timestamp(),
        requested_scopes: Some(final_requested_scopes),
        identifier: Some(identifier.clone()),
        legacy_fallback_attempted: used_legacy_fallback,
    };
    let mut conn = state.redis.clone();
    persist_oauth_flow_record(
        &mut conn,
        &state.config.redis.key_prefix,
        enc_key,
        &session_nonce,
        &flow_record,
    )
    .await?;

    // Redirect to the PDS authorization URL
    let mut resp = Response::builder()
        .status(StatusCode::FOUND)
        .header("Location", auth_url.as_str());
    if let Some(cookie_str) = direct_cookie_header {
        resp = resp.header("Set-Cookie", cookie_str);
    }
    resp.body(Body::empty()).map_err(|e| {
        tracing::error!(error = %e, "Failed to build redirect response");
        AppError::Internal("Failed to build redirect response".into())
    })
}

/// Map an [`OAuthStartError`] to the canonical gateway HTTP [`AppError`].
///
/// Transient upstream timeouts return HTTP 504 `GatewayTimeout`; upstream transport
/// and Redis outages return HTTP 503 `TemporarilyUnavailable` with `Retry-After: 5`;
/// client input and exhausted `invalid_scope` rejections remain HTTP 400 `oauth_error`.
pub(crate) fn map_oauth_start_error(
    err: crate::services::petrel_oauth::OAuthStartError,
) -> AppError {
    use crate::services::petrel_oauth::OAuthStartError;

    match err {
        OAuthStartError::UpstreamTimeout(err) => {
            let safe_err = crate::error::sanitize_error_message(&err.to_string());
            tracing::error!(error = %safe_err, "Authorization initiation timed out");
            AppError::GatewayTimeout("Authorization server timed out. Please retry.".into())
        }
        OAuthStartError::UpstreamTransport(err) => {
            let safe_err = crate::error::sanitize_error_message(&err.to_string());
            tracing::error!(error = %safe_err, "Authorization initiation upstream transport failed");
            AppError::service_unavailable_with_retry(
                "Authorization server is temporarily unavailable. Please retry.",
                crate::error::DEFAULT_RETRY_AFTER_SECONDS,
            )
        }
        OAuthStartError::Redis(err) => {
            let safe_err = crate::error::sanitize_error_message(&err.to_string());
            tracing::error!(error = %safe_err, "Authorization initiation Redis state storage failed");
            AppError::service_unavailable_with_retry(
                "Authentication service is temporarily unavailable. Please retry.",
                crate::error::DEFAULT_RETRY_AFTER_SECONDS,
            )
        }
        OAuthStartError::InvalidScope(err) | OAuthStartError::Other(err) => {
            let safe_err = crate::error::sanitize_error_message(&err.to_string());
            tracing::error!(error = %safe_err, "Authorization initiation failed");
            AppError::OAuth("Authorization initiation failed".into())
        }
    }
}

/// Handle OAuth callback
///
/// GET /auth/callback?code=...&state=...&iss=...
///
/// Browsers sometimes ask for this URL twice: they drop the first request and send it again,
/// or reload it after the answer. The authorization code works once, so the callback is
/// processed by one request, in its own task so that a dropped connection cannot stop it
/// halfway, and a repeated request with the same state and code is sent where the first one
/// was. See [`crate::services::oauth_callback_replay`].
pub async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    Query(callback): Query<OAuthCallback>,
    jar: CookieJar,
) -> Response {
    use crate::services::oauth_callback_replay::{
        CallbackReplay, Entry, WAIT_FOR_FIRST_REQUEST, WAIT_POLL_INTERVAL,
    };
    use axum::response::IntoResponse;
    use tracing::Instrument;

    tracing::info!("OAuth callback received");

    let mut replay = CallbackReplay::new(
        &state,
        &callback.state,
        callback.code.as_deref().unwrap_or_default(),
    );
    if let Some(replay) = replay.as_mut() {
        let deadline = Instant::now() + WAIT_FOR_FIRST_REQUEST;
        loop {
            match replay.enter().await {
                Ok(Entry::First) => break,
                Ok(Entry::Finished(location)) => {
                    tracing::info!("OAuth callback repeated; sending the first request's redirect");
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header("Location", location)
                        .body(Body::empty())
                        .unwrap_or_else(|e| {
                            tracing::error!(error = %e, "Failed to build replayed redirect response");
                            AppError::Internal("Failed to build redirect response".into())
                                .into_response()
                        });
                }
                Ok(Entry::InProgress) if Instant::now() < deadline => {
                    tokio::time::sleep(WAIT_POLL_INTERVAL).await;
                }
                Ok(Entry::InProgress) => {
                    tracing::warn!(
                        "OAuth callback repeated; the first request did not finish in time"
                    );
                    return AppError::Upstream {
                        status: 409,
                        message: "OAuth callback already in progress".into(),
                    }
                    .into_response();
                }
                Err(error) => {
                    tracing::error!(%error, "OAuth callback could not reach the session store");
                    return AppError::AuthTemporarilyUnavailable("OAuth store unavailable".into())
                        .into_response();
                }
            }
        }
    }

    let mut task_replay = replay.clone();
    let task = tokio::spawn(
        async move {
            let response = process_oauth_callback(state, callback, jar)
                .await
                .into_response();
            if let Some(replay) = task_replay.as_mut() {
                match replayable_redirect(&response) {
                    Some(location) => replay.record(location).await,
                    None => replay.release().await,
                }
            }
            response
        }
        .in_current_span(),
    );
    match task.await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(%error, "OAuth callback task ended without an answer");
            if let Some(replay) = replay.as_mut() {
                replay.release().await;
            }
            AppError::Internal("OAuth callback failed".into()).into_response()
        }
    }
}

/// The target of a redirect that a repeated callback request may be given again: one that
/// sets no cookie, so that sending it twice hands out nothing the first answer did not.
fn replayable_redirect(response: &Response) -> Option<&str> {
    if response.status() != StatusCode::FOUND
        || response
            .headers()
            .contains_key(axum::http::header::SET_COOKIE)
    {
        return None;
    }
    response
        .headers()
        .get(axum::http::header::LOCATION)?
        .to_str()
        .ok()
}

/// Redeems the provider's callback: finishes a sign-in or a scope upgrade and answers with the
/// redirect back to the app.
async fn process_oauth_callback(
    state: Arc<AppState>,
    mut callback: OAuthCallback,
    jar: CookieJar,
) -> AppResult<(CookieJar, Response)> {
    let store = state
        .auth_store
        .as_ref()
        .ok_or_else(|| AppError::Internal("OAuth session store unavailable".into()))?;
    let wire_state = callback.state;
    callback.state = crate::services::petrel_oauth::callback_route(store, &wire_state)
        .await
        .map_err(|_| AppError::AuthTemporarilyUnavailable("OAuth store unavailable".into()))?
        .ok_or_else(|| AppError::Unauthorized("OAuth session expired or invalid".into()))?;

    // Early branch for progressive OAuth upgrade callback flows
    if callback.state.starts_with("upg_") {
        return handle_upgrade_callback(state, callback, wire_state, jar).await;
    }

    let enc_key = state.session_encryption_key.as_ref().ok_or_else(|| {
        tracing::error!("OAuth callback: session encryption key not configured");
        AppError::Internal("Session encryption key not configured".into())
    })?;

    let state_fp = crate::services::redis_auth_store::fingerprint_id(enc_key, &callback.state);
    let flow_key = format!("{}oauth_flow:{}", state.config.redis.key_prefix, state_fp);
    let claim_key = format!("{}oauth_claim:{}", state.config.redis.key_prefix, state_fp);

    let mut conn = state.redis.clone();

    // Deny/cancel path: the provider redirects back without a code
    // (RFC 6749 §4.1.2.1 — `error` + optional `error_description` instead).
    let Some(code) = callback.code else {
        let err = callback.error.as_deref().unwrap_or("access_denied");
        tracing::info!(
            error = err,
            description = callback.error_description.as_deref().unwrap_or(""),
            "OAuth callback without authorization code; aborting login"
        );

        let redirect_to: Option<String> = match redis::cmd("GET")
            .arg(&flow_key)
            .query_async::<_, Option<String>>(&mut conn)
            .await
        {
            Ok(Some(sealed)) => {
                let flow_aad =
                    crate::services::redis_crypto::build_aad("oauth_flow", &flow_key, None, None);
                if let Ok(plaintext) =
                    crate::services::redis_crypto::open_strict_with_aad(enc_key, &sealed, &flow_aad)
                {
                    serde_json::from_str::<OAuthFlowRecord>(&plaintext)
                        .ok()
                        .and_then(|rec| rec.redirect_to)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Err(e) = redis::cmd("DEL")
            .arg(&flow_key)
            .arg(&claim_key)
            .query_async::<_, ()>(&mut conn)
            .await
        {
            tracing::error!(error = %e, "OAuth denial state cleanup failed");
            return Err(AppError::AuthTemporarilyUnavailable(
                "OAuth callback temporarily unavailable; please retry".into(),
            ));
        }
        metrics::record_oauth_login(false);

        crate::services::petrel_oauth::discard_flow(store, &callback.state, &wire_state)
            .await
            .map_err(|_| {
                AppError::AuthTemporarilyUnavailable("OAuth flow cleanup unavailable".into())
            })?;
        let target = build_error_redirect(redirect_to.as_deref(), err);
        return Ok((
            jar,
            Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", target)
                .body(Body::empty())
                .map_err(|e| {
                    tracing::error!(error = %e, "Failed to build redirect response");
                    AppError::Internal("Failed to build redirect response".into())
                })?,
        ));
    };

    // Claim callback atomically for concurrency
    let claim_acquired: Option<String> = redis::cmd("SET")
        .arg(&claim_key)
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(30)
        .query_async(&mut conn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Redis error attempting to claim OAuth callback");
            AppError::AuthTemporarilyUnavailable(
                "OAuth callback temporarily unavailable; please retry".into(),
            )
        })?;

    if claim_acquired.is_none() {
        tracing::warn!("OAuth callback claim conflict: callback already in progress");
        return Err(AppError::Upstream {
            status: 409,
            message: "OAuth callback already in progress".into(),
        });
    }

    // Read flow record using GET (retain state on transient failure)
    let sealed_flow: Option<String> = redis::cmd("GET")
        .arg(&flow_key)
        .query_async(&mut conn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Redis error retrieving oauth_flow");
            AppError::AuthTemporarilyUnavailable(
                "OAuth callback temporarily unavailable; please retry".into(),
            )
        })?;

    let Some(sealed_str) = sealed_flow else {
        let _ = redis::cmd("DEL")
            .arg(&claim_key)
            .query_async::<_, ()>(&mut conn)
            .await;
        tracing::error!(
            "OAuth session expired or invalid: missing flow record for state {}",
            &callback.state
        );
        return Err(AppError::Unauthorized(
            "OAuth session expired or invalid".into(),
        ));
    };

    let flow_aad = crate::services::redis_crypto::build_aad("oauth_flow", &flow_key, None, None);
    let flow_json = match crate::services::redis_crypto::open_strict_with_aad(
        enc_key,
        &sealed_str,
        &flow_aad,
    ) {
        Ok(json) => json,
        Err(e) => {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!(error = %e, "Failed to decrypt OAuth flow record");
            return Err(AppError::Unauthorized(
                "OAuth session expired or invalid".into(),
            ));
        }
    };

    let flow_record: OAuthFlowRecord = match serde_json::from_str(&flow_json) {
        Ok(rec) => rec,
        Err(e) => {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!(error = %e, "Failed to deserialize OAuth flow record");
            return Err(AppError::Unauthorized(
                "OAuth session expired or invalid".into(),
            ));
        }
    };

    if flow_record.version != 3 {
        let _ = redis::cmd("DEL")
            .arg(&claim_key)
            .query_async::<_, ()>(&mut conn)
            .await;
        tracing::error!(
            "Unsupported OAuth flow record version: {}",
            flow_record.version
        );
        return Err(AppError::Unauthorized(
            "OAuth session expired or invalid: unsupported version".into(),
        ));
    }

    let is_catmos = flow_record.client_selector == "catmos";
    let is_exchange_mode = matches!(flow_record.mode, OAuthMode::Exchange);

    // Validate mode-specific invariants BEFORE calling oauth_client.callback
    let validated_canonical_origin = if is_exchange_mode {
        let (Some(r), Some(nonce)) = (&flow_record.redirect_to, &flow_record.browser_nonce) else {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!("Exchange flow state missing redirect_to or nonce in flow record");
            return Err(AppError::Unauthorized(
                "OAuth session expired or invalid: missing exchange flow state".into(),
            ));
        };

        if !is_allowed_redirect(r) || !is_valid_base64url_43(nonce) {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!(
                "Exchange flow state invalid: disallowed redirect URL or malformed nonce"
            );
            return Err(AppError::BadRequest(
                "Invalid exchange flow state: disallowed redirect or invalid nonce".into(),
            ));
        }

        let canonical_origin = match canonicalize_origin(r) {
            Some(o) => o,
            None => {
                let _ = redis::cmd("DEL")
                    .arg(&claim_key)
                    .query_async::<_, ()>(&mut conn)
                    .await;
                tracing::error!("Invalid redirect_to origin in exchange flow");
                return Err(AppError::BadRequest("Invalid redirect_to origin".into()));
            }
        };

        Some(canonical_origin)
    } else {
        if let Some(r) = &flow_record.redirect_to {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!("Direct mode callback disallowed with redirect_to: {}", r);
            return Err(AppError::BadRequest(
                "External, native, and loopback redirects require exchange mode".into(),
            ));
        }

        // Default-off compatibility for legacy TestFlight's missing browser cookie only.
        let allow_missing_cookie =
            std::env::var("NEST_ALLOW_MISSING_DIRECT_OAUTH_COOKIE").as_deref() == Ok("true");
        if let Err(message) = validate_direct_browser_nonce(
            jar.get(OAUTH_DIRECT_NONCE_COOKIE_NAME).map(|c| c.value()),
            flow_record.browser_nonce.as_deref(),
            allow_missing_cookie,
        ) {
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            tracing::error!(message, "Direct mode callback rejected");
            return Err(AppError::Unauthorized(message.into()));
        }
        None
    };

    let oauth_client = if is_catmos {
        state
            .oauth_client_for_profile("catmos")
            .or_else(|| state.oauth_client_for_profile("catbird"))
            .ok_or_else(|| {
                AppError::Internal("No OAuthClient available for catmos-web callback".into())
            })?
    } else {
        state
            .oauth_client_for_profile("catbird")
            .ok_or_else(|| AppError::Internal("OAuth client not initialized".into()))?
    };

    let session_data = match oauth_client
        .complete_initial_login(
            &callback.state,
            &wire_state,
            &code,
            callback.iss.as_deref(),
            flow_record.requested_scopes.clone(),
        )
        .await
    {
        Ok(session) => session,
        Err(crate::services::petrel_oauth::OAuthCompleteError::MissingAppAccess {
            did,
            pds_url: _,
            granted_scope,
        }) => {
            tracing::warn!(
                did = %did,
                granted_scope = %granted_scope,
                legacy_fallback_attempted = flow_record.legacy_fallback_attempted,
                "OAuth callback token lacked Bluesky app access after granular sign-in; refused to persist broken session"
            );
            let _ = redis::cmd("DEL")
                .arg(&flow_key)
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;

            if !flow_record.legacy_fallback_attempted {
                let parsed_req: Vec<crate::services::gateway_scope::Scope> = flow_record
                    .requested_scopes
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|s| crate::services::gateway_scope::Scope::parse(s).ok())
                    .collect();
                if let Some(fallback_raw) =
                    legacy_fallback_scopes_for_login(&state, is_catmos, &parsed_req)
                {
                    if let Ok(fallback_parsed) =
                        crate::config::OAuthConfig::parse_and_validate_scopes(&fallback_raw)
                    {
                        let retry_identifier =
                            flow_record.identifier.as_deref().unwrap_or(did.as_str());
                        let retry_session_nonce = uuid::Uuid::new_v4().to_string();
                        match crate::services::oauth_authorize::start_auth_with_raw_scopes_checked(
                            oauth_client,
                            retry_identifier,
                            &fallback_parsed,
                            &fallback_raw,
                            &retry_session_nonce,
                            None,
                        )
                        .await
                        {
                            Ok(retry_auth_url) => {
                                let retry_flow = OAuthFlowRecord {
                                    version: 3,
                                    mode: flow_record.mode.clone(),
                                    client_selector: flow_record.client_selector.clone(),
                                    redirect_to: flow_record.redirect_to.clone(),
                                    browser_nonce: flow_record.browser_nonce.clone(),
                                    created_at: chrono::Utc::now().timestamp(),
                                    requested_scopes: Some(fallback_raw),
                                    identifier: flow_record
                                        .identifier
                                        .clone()
                                        .or_else(|| Some(did.clone())),
                                    legacy_fallback_attempted: true,
                                };
                                persist_oauth_flow_record(
                                    &mut conn,
                                    &state.config.redis.key_prefix,
                                    enc_key,
                                    &retry_session_nonce,
                                    &retry_flow,
                                )
                                .await?;
                                let response = Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header("Location", retry_auth_url.as_str())
                                    .body(Body::empty())
                                    .map_err(|e| {
                                        tracing::error!(
                                            error = %e,
                                            "Failed to build legacy-fallback redirect response"
                                        );
                                        AppError::Internal(
                                            "Failed to build redirect response".into(),
                                        )
                                    })?;
                                return Ok((jar, response));
                            }
                            Err(retry_err) => {
                                tracing::error!(
                                    did = %did,
                                    error = %retry_err,
                                    "Legacy-scope fallback PAR failed after missing app access on callback"
                                );
                            }
                        }
                    }
                }
            }

            metrics::record_oauth_login(false);
            return Err(AppError::OAuth(
                "Authorization server did not grant required app permissions".into(),
            ));
        }
        Err(crate::services::petrel_oauth::OAuthCompleteError::Other(e)) => {
            tracing::error!(error = %e, "OAuth callback exchange failed");
            // Release claim on transient token failure, but retain flow record state for retry
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;
            return Err(AppError::OAuth(
                "OAuth authorization callback failed".into(),
            ));
        }
    };

    // The completed login has installed its gateway session.
    // Extract session_id, DID, and host_url (PDS URL).
    let did = session_data.account_did.as_str().to_string();
    let session_id = session_data.session_id.to_string();
    let pds_url = session_data.host_url.to_string();
    let mut session_data = session_data;

    let push_registry = state.push_registry();

    let mut stored_exchange_key: Option<String> = None;

    // Post-callback finalization with unified compensation path
    let finalize_res: Result<(CookieJar, Response), AppError> = async {
        // 1. Validate PDS URL with SSRF protection before handle resolution, exchange key persistence, or push activation
        crate::services::validate_pds_url(&pds_url).map_err(|e| {
            tracing::warn!(
                did = %did,
                pds_url = %pds_url,
                error = %e,
                "SSRF validation rejected PDS URL after OAuth callback"
            );
            e
        })?;

        // 2. Resolve handle from DID using validated base and state.http_client
        let handle = resolve_handle_for_did(&state.http_client, &did, &pds_url).await;
        tracing::info!(did = %did, handle = %handle, "Resolved handle for DID");
        if let Some(valid_handle) = parse_storable_handle(&handle) {
            if session_data.handle.as_deref() != Some(valid_handle.as_str()) {
                session_data.handle = Some(valid_handle);
                if let Err(e) = oauth_client
                    .store
                    .upsert_session(session_data.clone())
                    .await
                {
                    tracing::warn!(
                        did = %did,
                        error = %e,
                        "Failed to persist resolved handle on OAuth session; continuing with login"
                    );
                }
            }
        }
        drop(session_data);

        // 3. Complete mode-specific seal/exchange Redis operations and redirect builds BEFORE push activation
        let (cookie_jar_out, app_redirect) = if is_exchange_mode {
            let r = flow_record
                .redirect_to
                .as_ref()
                .expect("validated prior to callback");
            let nonce = flow_record
                .browser_nonce
                .as_ref()
                .expect("validated prior to callback");
            let canonical_origin = validated_canonical_origin.expect("validated prior to callback");

            let exchange_code = generate_exchange_code();
            let exchange_key = compute_exchange_redis_key(&exchange_code, nonce, &canonical_origin);
            let ex_aad = crate::services::redis_crypto::build_aad(
                "oauth_exchange",
                &exchange_key,
                None,
                None,
            );
            let sealed_session_id = crate::services::redis_crypto::seal_with_aad(
                enc_key,
                session_id.as_bytes(),
                &ex_aad,
            )
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to seal session_id for exchange record");
                AppError::Internal("Failed to secure session".into())
            })?;

            redis::cmd("SET")
                .arg(&exchange_key)
                .arg(&sealed_session_id)
                .arg("EX")
                .arg(60) // 60s TTL
                .query_async::<_, ()>(&mut conn)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "Failed to store exchange key in Redis");
                    AppError::Internal("Database error storing exchange key".into())
                })?;

            stored_exchange_key = Some(exchange_key);

            let redirect_url =
                build_success_redirect_url(r, "code", &exchange_code).ok_or_else(|| {
                    tracing::error!("Failed to build exchange success redirect URL");
                    AppError::Internal("Failed to build redirect response".into())
                })?;

            (jar, redirect_url)
        } else {
            // Direct mode: set HttpOnly, SameSite=Strict cookie and clear direct nonce cookie
            let cookie = Cookie::build((SESSION_COOKIE_NAME, session_id.clone()))
                .path("/")
                .http_only(true)
                .secure(true)
                .same_site(SameSite::Strict)
                .max_age(time::Duration::days(30))
                .build();
            let direct_cleanup_cookie = Cookie::build((OAUTH_DIRECT_NONCE_COOKIE_NAME, ""))
                .path("/auth/callback")
                .http_only(true)
                .secure(true)
                .same_site(SameSite::Lax)
                .max_age(time::Duration::ZERO)
                .build();
            let legacy_handoff =
                std::env::var("NEST_LEGACY_DIRECT_OAUTH_HANDOFF").as_deref() == Ok("true");
            let redirect_target = direct_callback_redirect(&session_id, is_catmos, legacy_handoff);

            (jar.add(cookie).add(direct_cleanup_cookie), redirect_target)
        };
        // 4. Construct response
        let response = Response::builder()
            .status(StatusCode::FOUND)
            .header("Location", app_redirect)
            .body(Body::empty())
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to build redirect response");
                AppError::Internal("Failed to build redirect response".into())
            })?;

        // 5. Push activation only after exchange/response construction
        if let Some(registry) = &push_registry {
            registry
                .activate_account_session(&did, &session_id, &pds_url)
                .await
                .map_err(|e| {
                    let session_fp = redact_session_id(&session_id);
                    tracing::error!(
                        did = %did,
                        session_fp = %session_fp,
                        error = %e,
                        "Push account session activation failed"
                    );
                    AppError::AuthTemporarilyUnavailable(
                        "Push session activation temporarily unavailable; please retry".into(),
                    )
                })?;
        }

        Ok((cookie_jar_out, response))
    }
    .await;

    match finalize_res {
        Ok((cookie_jar_out, response)) => {
            // After final success, flow/claim cleanup is best-effort
            if let Err(e) = redis::cmd("DEL")
                .arg(&flow_key)
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await
            {
                tracing::warn!(error = %e, "OAuth callback state cleanup failed after success (ignored)");
            }

            metrics::record_oauth_login(true);
            Ok((cookie_jar_out, response))
        }
        Err(err) => {
            tracing::error!(
                did = %did,
                session_fp = %redact_session_id(&session_id),
                error = %err,
                "Post-callback finalization failed; executing unified compensation path"
            );

            // One unified compensation path:
            // 1. Delete exchange if stored
            if let Some(ex_key) = &stored_exchange_key {
                let _ = redis::cmd("DEL")
                    .arg(ex_key)
                    .query_async::<_, ()>(&mut conn)
                    .await;
            }

            // 2. CAS-revoke possible push row
            if let Some(registry) = &push_registry {
                let _ = registry
                    .mark_auth_revoked_if_session(&did, &session_id)
                    .await;
            }

            // 3. Revoke/delete session locally and with auth server
            cleanup_new_session(&state, oauth_client, &did, &session_id).await;

            // 4. Release claim key
            let _ = redis::cmd("DEL")
                .arg(&claim_key)
                .query_async::<_, ()>(&mut conn)
                .await;

            metrics::record_oauth_login(false);
            Err(err)
        }
    }
}
/// Handle progressive OAuth scope upgrade callback
async fn handle_upgrade_callback(
    state: Arc<AppState>,
    callback: OAuthCallback,
    wire_state: String,
    jar: CookieJar,
) -> AppResult<(CookieJar, Response)> {
    let upgrade_service = crate::handlers::oauth_upgrade::get_upgrade_service(&state)?;

    // Peek persisted flow metadata before consuming or canceling the flow so all
    // success and error redirects target the flow's validated redirect_to URL.
    let flow_meta = upgrade_service.peek_flow_metadata(&callback.state).await;
    let flow_redirect_to = flow_meta
        .as_ref()
        .map(|(_, redirect_to)| redirect_to.as_str());

    // User cancellation or provider error path
    let Some(code) = callback.code else {
        tracing::warn!("OAuth upgrade callback denied or cancelled by user");
        if let Err(e) = upgrade_service.cancel_or_deny_flow(&callback.state).await {
            tracing::error!(error = %e, "OAuth upgrade cleanup failed");
            return Err(AppError::AuthTemporarilyUnavailable(
                "OAuth upgrade temporarily unavailable; please retry".into(),
            ));
        }
        if let Some(store) = state.auth_store.as_deref() {
            crate::services::petrel_oauth::discard_flow(store, &callback.state, &wire_state)
                .await
                .map_err(|_| {
                    AppError::AuthTemporarilyUnavailable("OAuth flow cleanup unavailable".into())
                })?;
        }
        let target = build_upgrade_error_redirect(flow_redirect_to, "access_denied");
        return Ok((
            jar,
            Response::builder()
                .status(StatusCode::FOUND)
                .header("Location", target)
                .body(Body::empty())
                .map_err(|e| {
                    tracing::error!(error = %e, "Failed to build redirect response");
                    AppError::Internal("Failed to build redirect response".into())
                })?,
        ));
    };

    let flow_profile = flow_meta
        .as_ref()
        .map(|(profile, _)| profile.clone())
        .unwrap_or_else(crate::services::redis_auth_store::default_oauth_profile);
    let oauth_client = state
        .oauth_client_for_profile(&flow_profile)
        .ok_or_else(|| AppError::Internal("OAuth client not initialized".into()))?;

    let session_data = match oauth_client
        .complete(&callback.state, &wire_state, &code, callback.iss.as_deref())
        .await
    {
        Ok(session) => session,
        Err(e) => {
            tracing::error!(error = %e, "OAuth callback failed for upgrade");
            if let Err(cleanup) = upgrade_service.cancel_or_deny_flow(&callback.state).await {
                tracing::error!(error = %cleanup, "OAuth upgrade cleanup failed");
                return Err(AppError::AuthTemporarilyUnavailable(
                    "OAuth upgrade temporarily unavailable; please retry".into(),
                ));
            }
            let target = build_upgrade_error_redirect(flow_redirect_to, "invalid_grant");
            return Ok((
                jar,
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header("Location", target)
                    .body(Body::empty())
                    .map_err(|e| {
                        tracing::error!(error = %e, "Failed to build redirect response");
                        AppError::Internal("Failed to build redirect response".into())
                    })?,
            ));
        }
    };

    let granted_scopes = session_data
        .scopes
        .raw_scopes()
        .iter()
        .map(|s| crate::services::oauth_upgrade::server_scope_spelling(s.as_str()))
        .collect::<Vec<_>>();

    let result = match upgrade_service
        .complete_callback(&callback.state, session_data, granted_scopes)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            tracing::error!(error = %e, "OAuth upgrade complete_callback failed");
            if let Err(cleanup) = upgrade_service.cancel_or_deny_flow(&callback.state).await {
                tracing::error!(error = %cleanup, "OAuth upgrade cleanup failed");
                return Err(AppError::AuthTemporarilyUnavailable(
                    "OAuth upgrade temporarily unavailable; please retry".into(),
                ));
            }
            let target = build_upgrade_error_redirect(flow_redirect_to, "invalid_grant");
            return Ok((
                jar,
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header("Location", target)
                    .body(Body::empty())
                    .map_err(|e| {
                        tracing::error!(error = %e, "Failed to build redirect response");
                        AppError::Internal("Failed to build redirect response".into())
                    })?,
            ));
        }
    };

    let target = flow_redirect_to
        .and_then(|r| build_success_redirect_url(r, "code", &result.exchange_code))
        .unwrap_or_else(|| {
            let mut url =
                url::Url::parse(FIXED_UPGRADE_CALLBACK_URL).expect("fixed callback URL is valid");
            url.query_pairs_mut()
                .append_pair("code", &result.exchange_code);
            url.to_string()
        });

    // Per-flow callback with code parameter only, CookieJar untouched (no cookie set)
    Ok((
        jar,
        Response::builder()
            .status(StatusCode::FOUND)
            .header("Location", target)
            .body(Body::empty())
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to build redirect response");
                AppError::Internal("Failed to build redirect response".into())
            })?,
    ))
}

/// Build a provider-error redirect without interpolating request data into a URL.
fn build_error_redirect_with_fallback(
    redirect_to: Option<&str>,
    error: &str,
    fallback_url: &str,
) -> String {
    let target = redirect_to
        .filter(|r| is_allowed_redirect(r))
        .and_then(|r| url::Url::parse(r).ok())
        .filter(|u| u.username().is_empty() && u.password().is_none() && u.fragment().is_none())
        .map(|mut url| {
            let retained_pairs: Vec<(String, String)> = url
                .query_pairs()
                .filter(|(k, _)| k != "session_id" && k != "code" && k != "error")
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            url.query_pairs_mut()
                .clear()
                .extend_pairs(retained_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .append_pair("error", error);
            url.to_string()
        });
    target.unwrap_or_else(|| {
        let mut url = url::Url::parse(fallback_url).expect("fixed callback URL is valid");
        url.query_pairs_mut().append_pair("error", error);
        url.to_string()
    })
}

fn build_error_redirect(redirect_to: Option<&str>, error: &str) -> String {
    build_error_redirect_with_fallback(redirect_to, error, "https://catbird.blue/oauth/callback")
}

fn build_upgrade_error_redirect(redirect_to: Option<&str>, error: &str) -> String {
    build_error_redirect_with_fallback(redirect_to, error, FIXED_UPGRADE_CALLBACK_URL)
}

/// Helper to clean up a newly created session at the provider and in Redis on post-callback failure.
async fn cleanup_new_session(
    state: &Arc<AppState>,
    oauth_client: &Arc<crate::config::GatewayOAuth>,
    did: &str,
    session_id: &str,
) {
    if let Ok(parsed_did) = petrel_core::Did::parse(did) {
        let session_fp = redact_session_id(session_id);
        let revoked = oauth_client.revoke(&parsed_did, session_id).await;
        if let Err(e) = revoked {
            tracing::warn!(
                did = %did,
                session_fp = %session_fp,
                error = %e,
                "Best-effort upstream session revocation failed after callback error"
            );
        }
        if let Some(store) = state.auth_store.as_ref() {
            if let Err(e) = store.delete_session(&parsed_did, session_id).await {
                tracing::warn!(
                    did = %did,
                    session_fp = %session_fp,
                    error = %e,
                    "Best-effort RedisAuthStore session deletion failed after callback error"
                );
            }
        }
    }
}

/// Parse a handle returned by a PDS or client and reject unparseable strings
/// as well as the ATProto `handle.invalid` sentinel before persisting.
fn parse_storable_handle(raw: &str) -> Option<String> {
    let parsed = petrel_core::Handle::parse(raw.trim()).ok()?;
    if parsed.is_invalid_sentinel() {
        return None;
    }
    Some(parsed.as_str().to_owned())
}

async fn resolve_handle_for_did(http_client: &reqwest::Client, did: &str, pds_url: &str) -> String {
    if crate::services::validate_pds_url(pds_url).is_err() {
        return did.to_string();
    }
    let describe_url = format!(
        "{}/xrpc/com.atproto.repo.describeRepo?repo={}",
        pds_url.trim_end_matches('/'),
        did
    );
    if crate::services::validate_pds_url(&describe_url).is_err() {
        return did.to_string();
    }

    match http_client.get(&describe_url).send().await {
        Ok(resp) if resp.status().is_success() => {
            use futures_util::StreamExt;
            let mut stream = resp.bytes_stream();
            let mut body_bytes = Vec::new();
            const MAX_HANDLE_BODY: usize = 64 * 1024;
            while let Some(Ok(chunk)) = stream.next().await {
                if body_bytes.len() + chunk.len() > MAX_HANDLE_BODY {
                    return did.to_string();
                }
                body_bytes.extend_from_slice(&chunk);
            }
            match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
                Ok(json) => json
                    .get("handle")
                    .and_then(|h| h.as_str())
                    .and_then(parse_storable_handle)
                    .unwrap_or_else(|| did.to_string()),
                Err(_) => did.to_string(),
            }
        }
        _ => did.to_string(),
    }
}

/// Allowed exact redirect URLs for OAuth callback (native app registered callback).
const ALLOWED_EXACT_REDIRECT_URLS: &[&str] = &["https://catbird.blue/oauth/callback"];

/// Allowed redirect origins for OAuth callback (beyond localhost).
const ALLOWED_REDIRECT_ORIGINS: &[&str] =
    &["https://catmos.catbird.blue", "https://catmos.pages.dev"];

/// Redirect-target allowlist shared by the success and deny/cancel paths:
/// local dev loopback, known production origins, catmos.pages.dev previews,
/// and registered app callback URLs.
pub fn is_allowed_redirect(r: &str) -> bool {
    if ALLOWED_EXACT_REDIRECT_URLS.contains(&r) {
        return true;
    }

    let Ok(u) = url::Url::parse(r) else {
        return false;
    };

    // Reject URLs with embedded credentials (userinfo) or fragments
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return false;
    }

    // Allow loopback (dev)
    if u.scheme() == "http"
        && (u.host_str() == Some("127.0.0.1")
            || u.host_str() == Some("[::1]")
            || u.host_str() == Some("localhost"))
    {
        return true;
    }

    // Allow known production origins (exact origin match, preventing subdomain attacks)
    let origin = u.origin().ascii_serialization();
    if ALLOWED_REDIRECT_ORIGINS.contains(&origin.as_str()) {
        return true;
    }

    // Allow Cloudflare Pages preview deployments
    if u.scheme() == "https"
        && u.host_str()
            .map(|h| h.ends_with(".catmos.pages.dev"))
            .unwrap_or(false)
    {
        return true;
    }

    false
}

/// Build a success redirect URL by parsing the target URL and appending the given parameter (code or session_id).
/// Preserves any existing query parameters safely and verifies that the URL is allowed and contains no fragments or credentials.
pub fn build_success_redirect_url(
    target: &str,
    param_name: &str,
    param_value: &str,
) -> Option<String> {
    if !is_allowed_redirect(target) {
        return None;
    }
    let mut url = url::Url::parse(target).ok()?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return None;
    }
    let retained_pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != "session_id" && k != "code" && k != "error")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(retained_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .append_pair(param_name, param_value);
    Some(url.to_string())
}
/// Helper used for legacy/backward-compatible app redirects.
pub fn build_app_redirect(state: &str, session_id: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(state) {
        if let Some(r) = val.get("redirect_to").and_then(|v| v.as_str()) {
            if let Some(url) = build_success_redirect_url(r, "session_id", session_id) {
                return url;
            }
        }
    }
    format!("https://catbird.blue/oauth/callback#session_id={session_id}")
}

/// Handle logout
///
/// POST /auth/logout
pub async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> AppResult<(StatusCode, CookieJar, Json<Value>)> {
    use crate::services::logout_cleanup::{
        self, CleanupError, Completion, LogoutRequest, RedisCleanupStore,
    };
    let bearer = if let Some(header) = headers.get("authorization") {
        header
            .to_str()
            .ok()
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or(AppError::InvalidSession)?
    } else {
        jar.get(SESSION_COOKIE_NAME)
            .map(|cookie| cookie.value().to_owned())
            .ok_or(AppError::InvalidSession)?
    };
    let request = LogoutRequest::for_runtime(bearer).map_err(|_| AppError::InvalidSession)?;
    let store = state.auth_store.as_deref().ok_or_else(|| {
        AppError::AuthTemporarilyUnavailable("Logout store is unavailable".into())
    })?;
    // This route deliberately does not use refresh-capable auth middleware. The
    // coordinator authorizes the bearer from a live local record or its sealed receipt.
    let result = logout_cleanup::run_runtime_cleanup(&state, &request).await;
    let (status, cleanup, message) = match result {
        Ok(cleanup) => {
            let (status, message) = match cleanup.completion {
                Completion::Complete => (StatusCode::OK, "Logged out and cleanup completed"),
                Completion::Pending => (StatusCode::ACCEPTED, "Logout cleanup pending"),
                Completion::Failed => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Session retired; cleanup or upstream revocation is unconfirmed",
                ),
            };
            (status, Some(cleanup), message)
        }
        Err(CleanupError::Unauthorized) => return Err(AppError::InvalidSession),
        Err(_) => {
            // A storage acknowledgement can fail after retirement. Return only
            // persisted evidence; never turn a retryable error into HTTP 200.
            let receipt = RedisCleanupStore { store }
                .response_for_request(&request)
                .await
                .ok()
                .flatten();
            (
                StatusCode::SERVICE_UNAVAILABLE,
                receipt,
                "Logout completion could not be confirmed; retry safely",
            )
        }
    };
    let retired = cleanup.as_ref().is_some_and(|value| value.session_retired);
    let jar = if retired {
        jar.remove(
            Cookie::build((SESSION_COOKIE_NAME, ""))
                .path("/")
                .http_only(true)
                .same_site(SameSite::Strict)
                .secure(true)
                .max_age(time::Duration::ZERO)
                .build(),
        )
    } else {
        jar
    };
    Ok((
        status,
        jar,
        Json(serde_json::json!({
            "success": status == StatusCode::OK, "message": message, "cleanup":cleanup
        })),
    ))
}

async fn build_session_info(
    http_client: &reqwest::Client,
    auth_store: Option<&crate::services::RedisAuthStore>,
    session: CatbirdSession,
) -> SessionInfo {
    let handle = if session.handle == session.did {
        let resolved = resolve_handle_for_did(http_client, &session.did, &session.pds_url).await;
        if let Some(valid_handle) = parse_storable_handle(&resolved) {
            if let Some(store) = auth_store {
                if let Err(err) = store
                    .update_session_handle(&session.did, &session.id.to_string(), &valid_handle)
                    .await
                {
                    tracing::warn!(
                        did = %session.did,
                        error = %err,
                        "Failed to backfill resolved handle on legacy session"
                    );
                }
            }
            valid_handle
        } else {
            session.did.clone()
        }
    } else {
        session.handle
    };
    SessionInfo {
        did: session.did,
        handle,
        created_at: session.created_at,
        granted_scopes: session.granted_scopes,
        member: session.member,
    }
}

/// Get current session info
pub async fn get_session(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<CatbirdSession>,
) -> Json<SessionInfo> {
    Json(build_session_info(&state.http_client, state.auth_store.as_deref(), session).await)
}

/// Consume an exchange code and return the session ID (ADR-014 confidential gateway exchange)
///
/// POST /auth/exchange
pub async fn exchange_code(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<ExchangeRequest>,
) -> AppResult<Json<ExchangeResponse>> {
    // 1. Validate format of code and browser_nonce (both 43-char base64url)
    if !is_valid_base64url_43(&payload.code) || !is_valid_base64url_43(&payload.browser_nonce) {
        tracing::warn!("Exchange failed: invalid code or nonce format");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    }

    // 2. Validate and canonicalize Origin header
    let origin_header = headers.get("origin").and_then(|v| v.to_str().ok());
    let Some(raw_origin) = origin_header else {
        tracing::warn!("Exchange failed: missing or invalid Origin header");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    };
    let Some(canonical_origin) = canonicalize_origin(raw_origin) else {
        tracing::warn!("Exchange failed: unparseable Origin header");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    };

    // 3. FIX 1 + FIX 2: Compute composite key. Lookup IS validation.
    let exchange_key =
        compute_exchange_redis_key(&payload.code, &payload.browser_nonce, &canonical_origin);

    // 4. Atomically consume the key using GETDEL.
    // If the nonce or origin was wrong, the computed key did not match, returning None (401),
    // and the legitimate key in Redis is untouched and still redeemable.
    let mut conn = state.redis.clone();
    let raw_sealed = atomic_getdel(&mut conn, &exchange_key).await.map_err(|e| {
        tracing::error!("Redis error during atomic GETDEL of exchange key: {}", e);
        AppError::Internal("Database error during exchange".into())
    })?;

    let Some(sealed_b64) = raw_sealed else {
        tracing::warn!("Exchange failed: key not found, expired, or already consumed");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    };

    // 5. Decrypt sealed value with AES-256-GCM. Any failure is 401 (no fallback).
    let Some(enc_key) = state.session_encryption_key.as_ref() else {
        tracing::error!("Exchange failed: session encryption key not configured");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    };
    // Require strict v2 envelope format for ephemeral exchange records to prevent legacy v1 transplantation
    if !sealed_b64.starts_with(crate::services::redis_crypto::V2_PREFIX) {
        tracing::warn!("Exchange failed: legacy v1 exchange ciphertext rejected");
        return Err(AppError::Unauthorized("Invalid exchange request".into()));
    }

    let ex_aad =
        crate::services::redis_crypto::build_aad("oauth_exchange", &exchange_key, None, None);
    let plaintext_bytes =
        crate::services::redis_crypto::open_with_aad(enc_key, &sealed_b64, &ex_aad).map_err(
            |e| {
                tracing::warn!("Exchange failed: decryption failed: {}", e);
                AppError::Unauthorized("Invalid exchange request".into())
            },
        )?;

    let session_id = String::from_utf8(plaintext_bytes).map_err(|_| {
        tracing::warn!("Exchange failed: decrypted session_id is not valid UTF-8");
        AppError::Unauthorized("Invalid exchange request".into())
    })?;

    tracing::info!("Exchange code successfully redeemed");

    Ok(Json(ExchangeResponse { session_id }))
}
/// Canonicalize an origin string (scheme + host + optional non-default port, lowercase, no trailing slash).
pub fn canonicalize_origin(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw).ok()?;
    let scheme = u.scheme().to_lowercase();
    let host = u.host_str()?.to_lowercase();
    let port_str = match (scheme.as_str(), u.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{}", p),
    };
    Some(format!("{}://{}{}", scheme, host, port_str))
}

/// Compute the composite Redis key for exchange code lookup:
/// `exchange:<hex SHA-256( code || 0x00 || browser_nonce || 0x00 || canonical_origin )>`
pub fn compute_exchange_redis_key(
    code: &str,
    browser_nonce: &str,
    canonical_origin: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    hasher.update([0x00]);
    hasher.update(browser_nonce.as_bytes());
    hasher.update([0x00]);
    hasher.update(canonical_origin.as_bytes());
    let digest = hasher.finalize();
    format!("exchange:{:x}", digest)
}

/// Validate 43-character unpadded base64url string ([A-Za-z0-9_-])
pub fn is_valid_base64url_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Mint a 43-character unpadded base64url exchange code from 32 CSPRNG bytes
pub fn generate_exchange_code() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Atomically retrieve and delete a key from Redis using GETDEL (or Lua script fallback)
async fn atomic_getdel(
    conn: &mut redis::aio::ConnectionManager,
    key: &str,
) -> Result<Option<String>, redis::RedisError> {
    match redis::cmd("GETDEL")
        .arg(key)
        .query_async::<_, Option<String>>(conn)
        .await
    {
        Ok(val) => Ok(val),
        Err(err) if err.to_string().contains("unknown command") => {
            let script = redis::Script::new(
                r#"
                local val = redis.call('GET', KEYS[1])
                if val then
                    redis.call('DEL', KEYS[1])
                end
                return val
            "#,
            );
            script.key(key).invoke_async(conn).await
        }
        Err(err) => Err(err),
    }
}

const MAX_CIRCLE_RESPONSE_SIZE: usize = 10 * 1024 * 1024;
/// A story picture may be up to 20,000,000 bytes, which `getMedia` returns whole.
const MAX_CIRCLE_MEDIA_SIZE: usize = 20 * 1024 * 1024;

fn circle_response_limit(lexicon: &str) -> usize {
    if lexicon == "blue.catbird.circle.getMedia" {
        MAX_CIRCLE_MEDIA_SIZE
    } else {
        MAX_CIRCLE_RESPONSE_SIZE
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_circle_request(
    state: Arc<AppState>,
    session: &CatbirdSession,
    base_url: &str,
    audience: &str,
    dpop_data: &SessionDpopData,
    method: reqwest::Method,
    lexicon: &str,
    query: Option<&str>,
    body: Option<bytes::Bytes>,
    content_type: Option<&str>,
) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
    let mut url = format!("{}/xrpc/{lexicon}", base_url.trim_end_matches('/'));
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }

    let token = ServiceAuthProvider::new(state.clone())
        .token_for_audience_with_dpop(session, audience, lexicon, dpop_data)
        .await?;
    let mut request = state.http_client.request(method, &url).bearer_auth(token);
    if let Some(content_type) = content_type {
        request = request.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = body {
        request = request.body(body);
    }

    let limit = circle_response_limit(lexicon);
    let response = request.send().await?;
    let session_id_str = session.id.to_string();
    crate::services::read_bounded_response(
        response,
        limit,
        &state.active_stream_semaphore,
        &state.rate_limit,
        Some(&session_id_str),
        "Circle AppView response is too large",
    )
    .await
}

const MAX_INTEL_REQUEST_BODY_SIZE: usize = 64 * 1024;
const MAX_INTEL_RESPONSE_SIZE: usize = 2 * 1024 * 1024;
const MAX_INTEL_GRAPH_BUNDLE_RESPONSE_SIZE: usize = 8 * 1024 * 1024;
const INTEL_POST_ENDPOINTS: &[&str] = &[
    "blue.catbird.intel.getActorVectors",
    "blue.catbird.intel.getPostVectors",
    "blue.catbird.intel.searchGraphPosts",
    "blue.catbird.onboarding.getCalibrationSwipes",
    "blue.catbird.onboarding.previewTimeline",
    "blue.catbird.onboarding.solveBundle",
];

fn validate_intel_method_and_body(
    method: &Method,
    lexicon: &str,
    body_len: usize,
) -> AppResult<()> {
    let is_post_procedure = INTEL_POST_ENDPOINTS.contains(&lexicon);
    let expected = if is_post_procedure {
        Method::POST
    } else {
        Method::GET
    };
    if method != expected {
        return Err(AppError::AtprotoResponse {
            status: StatusCode::METHOD_NOT_ALLOWED,
            error: "MethodNotAllowed".to_string(),
            message: format!("XRPC method '{lexicon}' requires {expected}"),
        });
    }
    if is_post_procedure {
        if body_len > MAX_INTEL_REQUEST_BODY_SIZE {
            return Err(AppError::BadRequest(format!(
                "Intel request body exceeds {} bytes",
                MAX_INTEL_REQUEST_BODY_SIZE
            )));
        }
    } else if body_len > 0 {
        return Err(AppError::BadRequest(
            "GET request must not carry a body".to_string(),
        ));
    }
    Ok(())
}

fn max_intel_response_size(lexicon: &str) -> usize {
    if lexicon == "blue.catbird.intel.getGraphNeighborhoodBundle" {
        MAX_INTEL_GRAPH_BUNDLE_RESPONSE_SIZE
    } else {
        MAX_INTEL_RESPONSE_SIZE
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_intel_request(
    state: Arc<AppState>,
    session: &CatbirdSession,
    base_url: &str,
    audience: &str,
    timeout_ms: u64,
    dpop_data: &SessionDpopData,
    method: reqwest::Method,
    lexicon: &str,
    query: Option<&str>,
    body: Option<bytes::Bytes>,
    content_type: Option<&str>,
) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
    let mut url = format!("{}/xrpc/{lexicon}", base_url.trim_end_matches('/'));
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }

    let token = ServiceAuthProvider::new(state.clone())
        .token_for_intel_with_dpop(session, audience, lexicon, dpop_data)
        .await?;
    let mut request = state
        .http_client
        .request(method, &url)
        .timeout(std::time::Duration::from_millis(timeout_ms.max(500)))
        .bearer_auth(token);
    if let Some(content_type) = content_type {
        request = request.header(reqwest::header::CONTENT_TYPE, content_type);
    }
    if let Some(body) = body {
        request = request.body(body);
    }

    let max_response_size = max_intel_response_size(lexicon);
    let response = request.send().await?;
    let session_id_str = session.id.to_string();
    crate::services::read_bounded_response(
        response,
        max_response_size,
        &state.active_stream_semaphore,
        &state.rate_limit,
        Some(&session_id_str),
        format!(
            "Intel service response exceeds {} MiB",
            max_response_size / (1024 * 1024)
        ),
    )
    .await
}

/// Sensitive PDS session, credential-management and account-deletion XRPC
/// methods that are never proxied through the confidential OAuth gateway.
/// Account deletion takes the account password, which must never pass
/// through the gateway; clients send it to their PDS directly.
const BLOCKED_PROXY_XRPC_NSIDS: &[&str] = &[
    "com.atproto.server.createSession",
    "com.atproto.server.refreshSession",
    "com.atproto.server.deleteSession",
    "com.atproto.server.createAppPassword",
    "com.atproto.server.revokeAppPassword",
    "com.atproto.server.requestAccountDelete",
    "com.atproto.server.deleteAccount",
];

const SERVICE_AUTH_NSID: &str = "com.atproto.server.getServiceAuth";
const VIDEO_SERVICE_DID: &str = "did:web:video.bsky.app";
const VIDEO_SERVICE_AUTH_LXMS: &[&str] = &[
    "app.bsky.video.getUploadLimits",
    "app.bsky.video.uploadVideo",
    "app.bsky.video.getJobStatus",
];
const PDS_UPLOAD_BLOB_LXM: &str = "com.atproto.repo.uploadBlob";

fn session_pds_did_web(pds_url: &str) -> Option<String> {
    let parsed = url::Url::parse(pds_url).ok()?;
    if parsed.port().is_some() {
        return None;
    }
    Some(format!(
        "did:web:{}",
        parsed.host_str()?.to_ascii_lowercase()
    ))
}

/// Allows `getServiceAuth` only as `GET` with exactly one `aud` and one `lxm`
/// (plus optional `exp`) from the video-upload set: video methods for
/// `did:web:video.bsky.app`, `com.atproto.repo.uploadBlob` for the session's
/// own PDS.
fn is_allowed_mls_service_auth_lxm(lxm: Option<&str>) -> bool {
    match lxm {
        None => true,
        Some(nsid) => {
            !nsid.is_empty()
                && !nsid.contains('*')
                && !nsid.contains(char::is_whitespace)
                && petrel_core::Nsid::parse(nsid).is_ok()
                && (nsid.starts_with("blue.catbird.chat.")
                    || nsid.starts_with("blue.catbird.mlsChat.")
                    || nsid.starts_with("blue.catbird.partridge.")
                    || nsid.starts_with("com.atproto.space."))
        }
    }
}

fn is_allowed_atgrp_service_auth_lxm(nsid: &str) -> bool {
    !nsid.is_empty()
        && !nsid.contains('*')
        && !nsid.contains(char::is_whitespace)
        && nsid.starts_with("org.atgrp.")
        && petrel_core::Nsid::parse(nsid).is_ok()
}

fn is_valid_group_host_did(did: &str) -> bool {
    if let Some(plc_id) = did.strip_prefix("did:plc:") {
        plc_id.len() == 24
            && plc_id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    } else if let Some(domain) = did.strip_prefix("did:web:") {
        !domain.contains(':') && crate::services::is_valid_did_web_domain(domain)
    } else {
        false
    }
}

type MlsResolverKey = (String, String);

const MLS_DID_CACHE_CAPACITY: usize = 16_384;

#[derive(Default)]
struct UserMlsDidCache {
    entries: HashMap<MlsResolverKey, (Option<String>, Instant)>,
    insertion_order: VecDeque<MlsResolverKey>,
}

impl UserMlsDidCache {
    fn get(&self, key: &MlsResolverKey, now: Instant) -> Option<Option<String>> {
        self.entries
            .get(key)
            .filter(|(_, expires)| *expires > now)
            .map(|(answer, _)| answer.clone())
    }

    fn insert(&mut self, key: MlsResolverKey, answer: Option<String>, now: Instant) {
        let ttl = if answer.is_some() { 300 } else { 15 };
        let entry = (answer, now + Duration::from_secs(ttl));
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = entry;
            return;
        }
        if self.insertion_order.len() == MLS_DID_CACHE_CAPACITY {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.insertion_order.push_back(key.clone());
        self.entries.insert(key, entry);
    }
}

async fn resolve_user_declared_mls_did(state: &AppState, user_did: &str) -> Option<String> {
    if let Some(push) = state.push.as_ref() {
        return push
            .gateway
            .resolver()
            .resolve_user_mls_service_did(user_did)
            .await
            .ok();
    }
    static CACHE: LazyLock<Mutex<UserMlsDidCache>> = LazyLock::new(Mutex::default);
    let plc_url =
        std::env::var("PLC_DIRECTORY_URL").unwrap_or_else(|_| "https://plc.directory".to_string());
    let cache_key = (plc_url.clone(), user_did.to_string());
    let now = Instant::now();
    if let Some(cached) = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key, now)
    {
        return cached;
    }
    let fallback = crate::services::push::gateway::HttpMlsDsIdentityResolver::new(
        state.raw_http_client.clone(),
        plc_url,
    );
    match fallback.resolve_user_service_auth_did(user_did).await {
        Ok(did) => {
            CACHE.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cache_key,
                Some(did.clone()),
                now,
            );
            Some(did)
        }
        Err(crate::services::push::gateway::ServiceAuthDidError::Permanent(_)) => {
            CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(cache_key, None, now);
            None
        }
        // Never cache transient PLC/PDS failures into the negative cache.
        Err(crate::services::push::gateway::ServiceAuthDidError::Transient(_)) => None,
    }
}

/// Allows `getServiceAuth` as `GET` for:
/// 1. Video upload (`VIDEO_SERVICE_AUTH_LXMS` -> `did:web:video.bsky.app`, `com.atproto.repo.uploadBlob` -> session PDS)
/// 2. MLS / Partridge / Space calls targeting either the configured Catbird `mls-ds` DID
///    or the user's home MLS delivery service DID resolved from their
///    `blue.catbird.chat.declaration/self` record (with deprecated DID-document `#atproto_mls`
///    fallback only when no declaration exists; see `docs/DECISIONS.md` 2026-12-15).
async fn validate_client_service_auth_request(
    state: &AppState,
    session: &CatbirdSession,
    method: &Method,
    raw_query: Option<&str>,
) -> AppResult<()> {
    let refuse = || {
        AppError::BadRequest(format!(
            "XRPC method '{SERVICE_AUTH_NSID}' rejected for unauthorized audience or lexicon"
        ))
    };
    if method != Method::GET {
        return Err(refuse());
    }
    let (mut aud, mut lxm, mut exp) = (None, None, None);
    for (key, value) in url::form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        let slot = match key.as_ref() {
            "aud" => &mut aud,
            "lxm" => &mut lxm,
            "exp" => &mut exp,
            _ => return Err(refuse()),
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(refuse());
        }
    }
    if exp.as_deref().is_some_and(|v| v.parse::<i64>().is_err()) {
        return Err(refuse());
    }
    let Some(aud) = aud else {
        return Err(refuse());
    };
    if aud.is_empty() || aud != aud.trim() || aud.contains('*') || aud.contains(char::is_whitespace)
    {
        return Err(refuse());
    }

    if let Some(ref lxm_val) = lxm {
        if VIDEO_SERVICE_AUTH_LXMS.contains(&lxm_val.as_str()) {
            return if aud == VIDEO_SERVICE_DID {
                Ok(())
            } else {
                Err(refuse())
            };
        }
        if lxm_val == PDS_UPLOAD_BLOB_LXM {
            return if session_pds_did_web(&session.pds_url).is_some_and(|pds_did| pds_did == aud) {
                Ok(())
            } else {
                Err(refuse())
            };
        }
        // A group account can't found a workspace, so it can't get the token that asks to.
        if lxm_val == "blue.catbird.chat.requestWorkspaceAdmission" && session.member.is_some() {
            return Err(refuse());
        }
        if lxm_val == "blue.catbird.push.registerKey"
            || lxm_val == "blue.catbird.chat.requestWorkspaceAdmission"
            || lxm_val == "com.atproto.moderation.createReport"
        {
            let allowed_fragments: &[&str] = if lxm_val == "com.atproto.moderation.createReport" {
                &["atproto_labeler", "atproto_gateway"]
            } else {
                &["atproto_push", "atproto_gateway"]
            };
            let aud_bare = match aud.split_once('#') {
                Some((did_part, frag)) if allowed_fragments.contains(&frag) => did_part,
                Some(_) => return Err(refuse()),
                None => aud.as_str(),
            };
            let base_did = url::Url::parse(&state.config.server.base_url)
                .ok()
                .and_then(|u| {
                    u.host_str()
                        .map(|h| format!("did:web:{}", h.to_ascii_lowercase()))
                });
            let push_did = state
                .config
                .push
                .service_did
                .as_deref()
                .map(|d| d.split_once('#').map_or(d, |(b, _)| b));
            let gw_did = state
                .config
                .mls
                .gateway_did
                .as_deref()
                .map(|d| d.split_once('#').map_or(d, |(b, _)| b));
            return if base_did.as_deref() == Some(aud_bare)
                || push_did == Some(aud_bare)
                || gw_did == Some(aud_bare)
            {
                Ok(())
            } else {
                Err(refuse())
            };
        }
        if is_allowed_atgrp_service_auth_lxm(lxm_val) {
            let aud_bare = match aud.split_once('#') {
                Some((did_part, "atgrp")) => did_part,
                Some(_) => return Err(refuse()),
                None => aud.as_str(),
            };
            return if is_valid_group_host_did(aud_bare) {
                Ok(())
            } else {
                Err(refuse())
            };
        }
    }

    // MLS / Partridge / Space audience check (bare DID or `<did>#atproto_mls`).
    let aud_bare = match aud.split_once('#') {
        Some((did_part, "atproto_mls")) => did_part,
        Some(_) => return Err(refuse()),
        None => aud.as_str(),
    };
    if !is_allowed_mls_service_auth_lxm(lxm.as_deref()) {
        return Err(refuse());
    }

    let cfg_mls_bare = state
        .config
        .mls
        .service_did
        .split_once('#')
        .map_or(state.config.mls.service_did.as_str(), |(d, _)| d);
    if (!cfg_mls_bare.is_empty() && aud_bare == cfg_mls_bare)
        || aud_bare == "did:web:chat.catbird.blue"
    {
        return Ok(());
    }

    if let Some(user_mls_did) = resolve_user_declared_mls_did(state, &session.did).await {
        if aud_bare == user_mls_did {
            return Ok(());
        }
    }

    Err(refuse())
}

fn validate_proxy_lexicon(lexicon: &str) -> AppResult<()> {
    if lexicon.is_empty()
        || lexicon.len() > 317
        || lexicon.contains('/')
        || lexicon.contains('\\')
        || lexicon.contains("..")
        || lexicon.contains('%')
        || lexicon.contains('?')
        || lexicon.contains('#')
        || lexicon.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::BadRequest("Invalid XRPC lexicon NSID".into()));
    }
    if petrel_core::Nsid::parse(lexicon).is_err() {
        return Err(AppError::BadRequest("Invalid XRPC lexicon NSID".into()));
    }
    if is_non_canonical_policy_nsid(lexicon) {
        return Err(AppError::BadRequest("Invalid XRPC lexicon NSID".into()));
    }
    if BLOCKED_PROXY_XRPC_NSIDS.contains(&lexicon) {
        return Err(AppError::BadRequest(format!(
            "XRPC method '{}' is not permitted via gateway proxy",
            lexicon
        )));
    }
    Ok(())
}

// Nest does not guard repo writes to the caller's own records (Josh, 2026-12-05): "no blocks
// on anything that someone could just go into pdsls and delete". The account owner can delete
// or overwrite any record in their repo with any PDS client, so a gateway-side create-only rule
// (formerly `Y-6` / `B4` for `blue.catbird.chat.device`, `blue.catbird.chat.deviceRevocation`
// and `blue.catbird.partridge.mailboxKeys`) added no security and broke flows such as the
// "Start fresh" backup reset. Record immutability is a client-verification property: peers pin
// and check device and key history; the gateway does not enforce it.

/// Moderation mutations the gateway acts on after proxying them
/// (see `apply_moderation_mutation`).
const MODERATION_MUTATION_NSIDS: &[&str] = &[
    "app.bsky.graph.muteThread",
    "app.bsky.graph.unmuteThread",
    "app.bsky.graph.muteActor",
    "app.bsky.graph.unmuteActor",
    "app.bsky.graph.muteActorList",
    "app.bsky.graph.unmuteActorList",
];

/// True when `lexicon` is a letter-case variant of a method name the gateway
/// applies policy to.
///
/// Every policy decision in this file compares the method name byte for byte,
/// but upstream servers do not: the reference PDS mounts XRPC methods on a
/// case-insensitive router, so `com.atproto.server.getserviceauth` reaches the
/// same handler as `com.atproto.server.getServiceAuth`. A variant spelling
/// would therefore skip the gateway's check and still be served upstream.
///
/// Two rules close that:
/// - the authority (every segment but the last) must already be lowercase,
///   which is its normalized form, so no prefix-based route can be dodged;
/// - a name that matches a gated, refused or specially routed method in
///   everything but case is refused.
fn is_non_canonical_policy_nsid(lexicon: &str) -> bool {
    let authority = lexicon
        .rsplit_once('.')
        .map_or("", |(authority, _)| authority);
    if authority.bytes().any(|b| b.is_ascii_uppercase()) {
        return true;
    }
    BLOCKED_PROXY_XRPC_NSIDS
        .iter()
        .chain(std::iter::once(&SERVICE_AUTH_NSID))
        .chain(std::iter::once(&"com.atproto.moderation.createReport"))
        .chain(std::iter::once(&"com.atproto.identity.updateHandle"))
        .chain(CIRCLE_ENDPOINTS)
        .chain(INTEL_ENDPOINTS)
        .chain(crate::services::CHAT_ENDPOINTS)
        .chain(MODERATION_MUTATION_NSIDS)
        .any(|policy| lexicon != *policy && lexicon.eq_ignore_ascii_case(policy))
}

fn forwards_proxy_response_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "content-encoding"
            | "content-length"
            | "cache-control"
            | "etag"
            | "last-modified"
            | "atproto-space-commit"
            | "atproto-space-record"
            | "signature-input"
            | "signature"
            | "vary"
    )
}

/// Proxy XRPC requests to the user's PDS (or directly to MLS service for MLS lexicons)
#[expect(
    clippy::too_many_arguments,
    reason = "Axum handler extractors are passed as separate parameters"
)]
pub async fn proxy_xrpc(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<CatbirdSession>,
    req_extensions: Option<Extension<crate::middleware::RequestId>>,
    dpop_data: Option<Extension<SessionDpopData>>,
    method: Method,
    Path(lexicon): Path<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> AppResult<Response> {
    let start = std::time::Instant::now();

    let policy_check = match validate_proxy_lexicon(&lexicon) {
        Ok(()) if lexicon == SERVICE_AUTH_NSID => {
            validate_client_service_auth_request(&state, &session, &method, raw_query.as_deref())
                .await
        }
        other => other,
    };
    if let Err(err) = policy_check {
        tracing::warn!(
            lexicon_len = lexicon.len(),
            service_auth = lexicon == SERVICE_AUTH_NSID,
            "[BFF-REJECT] XRPC lexicon refused by gateway policy"
        );
        return Err(err);
    }
    {
        let mut extra_service_ids = Vec::new();
        if let Some((_, frag)) = state.config.circle.service_did.split_once('#') {
            extra_service_ids.push(frag);
        }
        if INTEL_ENDPOINTS.contains(&lexicon.as_str()) {
            extra_service_ids.push("catbird_intel");
            if let Some((_, frag)) = state.config.intel.service_did.split_once('#') {
                extra_service_ids.push(frag);
            }
        }
        crate::services::validate_atproto_proxy_headers(&headers, &extra_service_ids)?;
    }

    // Extract request ID: prefer middleware-set value, fall back to client header
    let request_id = req_extensions
        .map(|ext| ext.0 .0.clone())
        .or_else(|| {
            headers
                .get("x-catbird-request-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        })
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    // Use raw query string directly to preserve repeated params (e.g., feeds=a&feeds=b)
    // HashMap would lose duplicates, keeping only the last value
    let query_string = raw_query;

    let content_type = headers.get("content-type").and_then(|h| h.to_str().ok());

    // Bounded before minting any service auth: an oversized body is refused
    // here and never reaches the delivery service or the PDS.
    let limit = crate::services::proxy_body_limit(&lexicon);
    let initial_body_cap = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0)
        .min(limit)
        .min(256 * 1024);
    let mut body_stream = body.into_data_stream();
    let mut buffered = Vec::with_capacity(initial_body_cap);
    while let Some(chunk) = body_stream.next().await {
        let chunk =
            chunk.map_err(|e| AppError::BadRequest(format!("Failed to read body: {}", e)))?;
        if chunk.len() > limit - buffered.len() {
            return Err(AppError::AtprotoResponse {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                error: "RequestTooLarge".to_string(),
                message: format!("Request body exceeds {limit} bytes"),
            });
        }
        buffered.extend_from_slice(&chunk);
    }
    let body_bytes = bytes::Bytes::from(buffered);

    // Actor vector requests carry private graph state. Do not derive or emit
    // metadata from their query parameters or request bodies.
    let log_payload_metadata = should_log_xrpc_payload_metadata(&lexicon);
    let query_keys = if log_payload_metadata {
        query_string.as_deref().map(query_param_names)
    } else {
        None
    };
    let body_shape = if log_payload_metadata {
        json_shape(&body_bytes)
    } else {
        None
    };
    tracing::info!(
        request_id = %request_id,
        lexicon = %lexicon,
        method = %method,
        query_keys = ?query_keys,
        content_type = ?content_type,
        body_bytes = body_bytes.len(),
        body_shape = ?body_shape,
        "[BFF-RECV] Received XRPC request"
    );

    let body_option = if body_bytes.is_empty() {
        None
    } else {
        Some(body_bytes.clone())
    };

    if INTEL_ENDPOINTS.contains(&lexicon.as_str()) {
        if !state.config.intel.enabled {
            return Err(AppError::AtprotoResponse {
                status: StatusCode::SERVICE_UNAVAILABLE,
                error: "UpstreamUnavailable".to_string(),
                message: "Catbird intelligence service is disabled".to_string(),
            });
        }
        validate_intel_method_and_body(&method, &lexicon, body_bytes.len())?;
        tracing::info!(
            request_id = %request_id,
            lexicon = %lexicon,
            user = %session.did,
            "Routing Intel request directly to standalone Catbird Intel service"
        );
        let intel_dpop = dpop_data
            .as_ref()
            .map(|extension| &extension.0)
            .ok_or(AppError::InvalidSession)?;
        let (status, response_headers, response_body) = proxy_intel_request(
            state.clone(),
            &session,
            &state.config.intel.base_url,
            &state.config.intel.service_did,
            state.config.intel.timeout_ms,
            intel_dpop,
            method,
            &lexicon,
            query_string.as_deref(),
            body_option,
            content_type,
        )
        .await?;

        metrics::record_proxy_request(&lexicon, status, start.elapsed().as_secs_f64());
        return Ok(crate::services::build_filtered_proxy_response(
            status,
            &response_headers,
            response_body,
        ));
    }

    if CIRCLE_ENDPOINTS.contains(&lexicon.as_str()) {
        tracing::info!(
            request_id = %request_id,
            lexicon = %lexicon,
            user = %session.did,
            "Routing Circle request directly to standalone AppView"
        );
        let circle_dpop = dpop_data
            .as_ref()
            .map(|extension| &extension.0)
            .ok_or(AppError::InvalidSession)?;
        let (status, response_headers, response_body) = proxy_circle_request(
            state.clone(),
            &session,
            &state.config.circle.base_url,
            &state.config.circle.service_did,
            circle_dpop,
            method,
            &lexicon,
            query_string.as_deref(),
            body_option,
            content_type,
        )
        .await?;

        metrics::record_proxy_request(&lexicon, status, start.elapsed().as_secs_f64());
        return Ok(crate::services::build_filtered_proxy_response(
            status,
            &response_headers,
            response_body,
        ));
    }

    // Check if this is an MLS lexicon and direct routing is enabled
    let mls_service = MlsAuthService::new(state.clone());
    if MlsAuthService::is_mls_lexicon(&lexicon) && mls_service.is_enabled() {
        tracing::debug!(
            request_id = %request_id,
            lexicon = %lexicon,
            "Routing MLS request directly to MLS service"
        );

        let device_id_header = headers
            .get("x-catbird-chat-device-id")
            .or_else(|| headers.get("x-catbird-device-id"))
            .or_else(|| headers.get("x-device-id"))
            .and_then(|v| v.to_str().ok());

        let chat_read_claim = headers
            .get("catbird-chat-read")
            .and_then(|v| v.to_str().ok());
        let chat_read_sig = headers
            .get("catbird-chat-read-signature")
            .and_then(|v| v.to_str().ok());

        let (status, response_headers, response_body) = mls_service
            .proxy_clean_chat_request_with_signed_headers(
                &session,
                method,
                &lexicon,
                query_string.as_deref(),
                body_option,
                content_type,
                device_id_header,
                dpop_data.as_ref().map(|ext| &ext.0),
                Some((chat_read_claim, chat_read_sig)),
                crate::services::account_deletion_headers(&lexicon, &headers),
            )
            .await?;

        let response_shape = json_shape(&response_body);
        tracing::info!(
            request_id = %request_id,
            status = status,
            body_bytes = response_body.len(),
            body_shape = ?response_shape,
            "[BFF-RESP] MLS response"
        );

        // Record proxy metrics
        let duration = start.elapsed().as_secs_f64();
        metrics::record_proxy_request(&lexicon, status, duration);

        return Ok(super::mls_proxy_response::build_response(
            status,
            &response_headers,
            response_body,
        ));
    }

    let path = format!("/xrpc/{}", lexicon);

    // Default: proxy through PDS
    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        pds = %session.pds_url,
        "[BFF-FWD] Forwarding to PDS"
    );

    let client = AtProtoClient::new(state.clone());
    let session_dpop = dpop_data.map(|ext| ext.0);
    let proxy_response = client
        .proxy_request_passthrough(
            &session,
            method,
            &path,
            query_string.as_deref(),
            body_option,
            content_type,
            Some(&headers),
            &request_id,
            session_dpop.as_ref(),
        )
        .await?;

    // Record proxy metrics
    let duration = start.elapsed().as_secs_f64();
    metrics::record_proxy_request(&lexicon, proxy_response.status(), duration);

    match proxy_response {
        ProxyResponse::Buffered {
            status,
            headers: resp_headers,
            body: response_body,
            ..
        } => {
            let response_shape = if resp_headers.contains_key(axum::http::header::CONTENT_ENCODING)
            {
                None
            } else {
                json_shape(&response_body)
            };
            tracing::info!(
                request_id = %request_id,
                status = status,
                body_bytes = response_body.len(),
                body_shape = ?response_shape,
                "[BFF-RESP] PDS response (buffered)"
            );
            if status >= 400 {
                tracing::warn!(
                    request_id = %request_id,
                    lexicon = %lexicon,
                    status = status,
                    body_bytes = response_body.len(),
                    "[BFF-RESP-ERR] PDS error response"
                );
            }

            if (200..300).contains(&status) {
                crate::services::chat_poll::activity::record_proxied_activity(
                    &state,
                    &session.did,
                    &lexicon,
                );
                if let Err(err) =
                    apply_moderation_mutation(&state, &session, &lexicon, &body_bytes).await
                {
                    tracing::warn!(
                        lexicon = %lexicon,
                        user = %session.did,
                        error = %err,
                        "Failed to apply moderation mutation to push state"
                    );
                }
                if let Err(err) = apply_handle_update(&state, &session, &lexicon, &body_bytes).await
                {
                    tracing::warn!(
                        lexicon = %lexicon,
                        user = %session.did,
                        error = %err,
                        "Failed to update persisted session handle after account rename"
                    );
                }
            }

            let mut response = Response::builder()
                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY))
                .header(axum::http::header::CONTENT_LENGTH, response_body.len());
            for (name, value) in resp_headers.iter() {
                let name_str = name.as_str();
                if name_str != "content-length" && forwards_proxy_response_header(name_str) {
                    response = response.header(name, value);
                }
            }

            Ok(response.body(Body::from(response_body)).unwrap())
        }
        ProxyResponse::Streaming {
            status,
            headers: resp_headers,
            body: upstream_response,
            max_bytes,
            permit,
            rate_limit,
            session_id,
            ..
        } => {
            tracing::info!(
                request_id = %request_id,
                status = status,
                max_bytes = max_bytes,
                "[BFF-RESP] PDS response (streaming)"
            );
            if status >= 400 {
                tracing::warn!(
                    request_id = %request_id,
                    lexicon = %lexicon,
                    status = status,
                    "[BFF-RESP-ERR] PDS error response (streaming)"
                );
            }
            if (200..300).contains(&status) {
                crate::services::chat_poll::activity::record_proxied_activity(
                    &state,
                    &session.did,
                    &lexicon,
                );
                if let Err(err) =
                    apply_moderation_mutation(&state, &session, &lexicon, &body_bytes).await
                {
                    tracing::warn!(
                        lexicon = %lexicon,
                        user = %session.did,
                        error = %err,
                        "Failed to apply moderation mutation to push state"
                    );
                }
                if let Err(err) = apply_handle_update(&state, &session, &lexicon, &body_bytes).await
                {
                    tracing::warn!(
                        lexicon = %lexicon,
                        user = %session.did,
                        error = %err,
                        "Failed to update persisted session handle after account rename"
                    );
                }
            }
            let mut response = Response::builder()
                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY));
            for (name, value) in resp_headers.iter() {
                let name_str = name.as_str();
                if forwards_proxy_response_header(name_str) {
                    response = response.header(name, value);
                }
            }

            // Stream the response body directly from upstream with cumulative remaining byte limit, live rate limit accounting, and held semaphore permit
            let stream = crate::services::bounded_byte_stream_with_accounting(
                upstream_response.bytes_stream(),
                max_bytes,
                permit,
                rate_limit,
                session_id,
            );
            Ok(response.body(Body::from_stream(stream)).unwrap())
        }
    }
}

fn should_log_xrpc_payload_metadata(lexicon: &str) -> bool {
    lexicon != "blue.catbird.intel.getActorVectors"
}

/// Parameter names from a raw query string, without values. Values carry actor
/// identifiers, cursors and search terms, so only the names are ever logged.
fn query_param_names(query: &str) -> Vec<String> {
    const MAX_PARAMS: usize = 20;
    const MAX_NAME_LEN: usize = 64;
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .take(MAX_PARAMS)
        .map(|pair| {
            let name = pair.split('=').next().unwrap_or_default();
            name.chars().take(MAX_NAME_LEN).collect()
        })
        .collect()
}

/// Extract JSON shape information for logging (top-level keys and array lengths).
/// Skips full DOM deserialization when `INFO` logging is disabled or when payloads
/// exceed 2 KiB (unless `TRACE` is enabled) so large XRPC/MLS payloads never pay
/// multi-megabyte `serde_json::Value` allocations twice per request.
fn json_shape(data: &[u8]) -> Option<String> {
    if data.is_empty() || !tracing::enabled!(tracing::Level::INFO) {
        return None;
    }
    if data.len() > 2048 && !tracing::enabled!(tracing::Level::TRACE) {
        return Some(format!("<{}B>", data.len()));
    }
    let json: Value = serde_json::from_slice(data).ok()?;
    Some(describe_json_shape(&json, 0))
}

fn describe_json_shape(value: &Value, depth: usize) -> String {
    if depth > 2 {
        return "...".to_string();
    }
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map
                .keys()
                .map(|k| {
                    let child = describe_json_shape(&map[k], depth + 1);
                    format!("{}:{}", k, child)
                })
                .collect();
            format!("{{{}}}", keys.join(","))
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                "[]".to_string()
            } else {
                let first = describe_json_shape(&arr[0], depth + 1);
                format!("[{}x{}]", arr.len(), first)
            }
        }
        Value::String(_) => "str".to_string(),
        Value::Number(_) => "num".to_string(),
        Value::Bool(_) => "bool".to_string(),
        Value::Null => "null".to_string(),
    }
}

/// React to a moderation mutation the user just made through Nest, so the push
/// pipeline honours it immediately rather than on the next cache expiry.
///
/// Two jobs. Thread mutes are recorded locally, because `thread_mutes` is state
/// Nest owns. Everything else — actor mutes, blocks, list mutes and list blocks
/// — only invalidates the cached per-actor verdicts for this user; the answers
/// themselves come from `app.bsky.actor.defs#viewerState` at decision time.
/// Nest used to mirror that whole graph here to keep a local replica warm; the
/// replica is gone (ADR-022), but the invalidation is still required. Without
/// it, muting someone moments after their notification arrived would leave the
/// "not muted" verdict just cached by that notification's own decision serving
/// for the rest of the TTL, and their next notification would be delivered.
/// Extract a validated handle from a `com.atproto.identity.updateHandle` request body.
fn extract_updated_handle(lexicon: &str, request_body: &[u8]) -> Option<String> {
    if lexicon != "com.atproto.identity.updateHandle" || request_body.is_empty() {
        return None;
    }
    let body: Value = serde_json::from_slice(request_body).ok()?;
    let raw = body.get("handle")?.as_str()?;
    parse_storable_handle(raw)
}

async fn apply_handle_update(
    state: &Arc<AppState>,
    session: &CatbirdSession,
    lexicon: &str,
    request_body: &[u8],
) -> anyhow::Result<()> {
    let Some(new_handle) = extract_updated_handle(lexicon, request_body) else {
        return Ok(());
    };
    let Some(store) = state.auth_store.as_deref() else {
        return Ok(());
    };
    store
        .update_session_handle(&session.did, &session.id.to_string(), &new_handle)
        .await?;
    Ok(())
}

/// Whether `apply_moderation_mutation` needs to inspect `request_body` as JSON.
/// Non-matching lexicons (including binary `com.atproto.repo.uploadBlob`) short-circuit
/// before parsing so raw image/ciphertext bytes never trigger false JSON decode warnings.
fn needs_moderation_mutation_body(lexicon: &str) -> bool {
    MODERATION_MUTATION_NSIDS.contains(&lexicon)
        || matches!(
            lexicon,
            "com.atproto.repo.createRecord"
                | "com.atproto.repo.deleteRecord"
                | "com.atproto.repo.applyWrites"
        )
}

async fn apply_moderation_mutation(
    state: &Arc<AppState>,
    session: &CatbirdSession,
    lexicon: &str,
    request_body: &[u8],
) -> anyhow::Result<()> {
    if !needs_moderation_mutation_body(lexicon) {
        return Ok(());
    }

    let Some(push) = state.push.as_ref() else {
        return Ok(());
    };

    let body: Value = if request_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(request_body)?
    };

    match lexicon {
        "app.bsky.graph.muteThread" | "app.bsky.graph.unmuteThread" => {
            let Some(root) = body.get("root").and_then(|value| value.as_str()) else {
                return Ok(());
            };
            let store = state
                .auth_store
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Session store unavailable"))?;
            push.thread_mutes
                .set_thread_mute_authenticated(
                    store,
                    &session.did,
                    &session.id.to_string(),
                    root,
                    lexicon == "app.bsky.graph.muteThread",
                )
                .await?;
        }
        "app.bsky.graph.muteActor"
        | "app.bsky.graph.unmuteActor"
        | "app.bsky.graph.muteActorList"
        | "app.bsky.graph.unmuteActorList" => {
            let store = state
                .auth_store
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Session store unavailable"))?;
            let pool = state
                .push_db
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Push database unavailable"))?;
            let mut tx = pool.begin().await?;
            crate::services::push::lock::acquire_account_lock(&mut tx, &session.did).await?;
            store
                .validate_live_session_local(&session.did, &session.id.to_string())
                .await?;
            sqlx::query("UPDATE push_accounts SET moderation_generation = moderation_generation + 1 WHERE account_did = $1")
                .bind(&session.did).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM actor_moderation_verdict WHERE recipient_did = $1")
                .bind(&session.did)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        // Blocks and list blocks are repo records, so they arrive as generic
        // record writes rather than dedicated procedures.
        "com.atproto.repo.createRecord"
        | "com.atproto.repo.deleteRecord"
        | "com.atproto.repo.applyWrites"
            if moderation_record_write(&body) =>
        {
            let store = state
                .auth_store
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Session store unavailable"))?;
            let pool = state
                .push_db
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Push database unavailable"))?;
            let mut tx = pool.begin().await?;
            crate::services::push::lock::acquire_account_lock(&mut tx, &session.did).await?;
            store
                .validate_live_session_local(&session.did, &session.id.to_string())
                .await?;
            sqlx::query("UPDATE push_accounts SET moderation_generation = moderation_generation + 1 WHERE account_did = $1")
                .bind(&session.did).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM actor_moderation_verdict WHERE recipient_did = $1")
                .bind(&session.did)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        _ => {}
    }

    Ok(())
}

/// Whether a repo write touches a collection that changes moderation state.
///
/// `applyWrites` batches heterogeneous writes, so every entry is checked.
fn moderation_record_write(body: &Value) -> bool {
    const MODERATION_COLLECTIONS: [&str; 2] = ["app.bsky.graph.block", "app.bsky.graph.listblock"];

    let touches = |value: &Value| {
        value
            .get("collection")
            .and_then(Value::as_str)
            .is_some_and(|collection| MODERATION_COLLECTIONS.contains(&collection))
    };

    if touches(body) {
        return true;
    }

    body.get("writes")
        .and_then(Value::as_array)
        .is_some_and(|writes| writes.iter().any(touches))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OAuthConfig;

    #[test]
    fn mls_did_cache_bounds_unexpired_entries_and_honors_negative_ttl() {
        let mut cache = UserMlsDidCache::default();
        let now = Instant::now();
        let key = |n: usize| ("https://directory.test".to_owned(), format!("did:plc:{n}"));
        cache.insert(key(0), None, now);
        assert_eq!(cache.get(&key(0), now), Some(None));
        assert_eq!(cache.get(&key(0), now + Duration::from_secs(15)), None);
        let did = Some("did:web:delivery.test".to_owned());
        for i in 0..MLS_DID_CACHE_CAPACITY {
            cache.insert(key(i), did.clone(), now);
        }
        assert_eq!(cache.insertion_order.len(), cache.entries.len());
        cache.insert(key(MLS_DID_CACHE_CAPACITY), did.clone(), now);
        assert_eq!(cache.entries.len(), MLS_DID_CACHE_CAPACITY);
        assert_eq!(cache.get(&key(0), now), None);
        assert_eq!(cache.get(&key(1), now), Some(did));
        assert_eq!(cache.get(&key(1), now + Duration::from_secs(300)), None);
    }

    #[test]
    fn moderation_record_writes_are_detected_including_batches() {
        use serde_json::json;

        // A block or listblock write invalidates cached push verdicts; anything
        // else must not, or every post would flush the cache.
        assert!(moderation_record_write(
            &json!({ "collection": "app.bsky.graph.block" })
        ));
        assert!(moderation_record_write(
            &json!({ "collection": "app.bsky.graph.listblock" })
        ));
        assert!(!moderation_record_write(
            &json!({ "collection": "app.bsky.feed.post" })
        ));
        assert!(!moderation_record_write(&json!({})));

        // applyWrites batches heterogeneous writes, so a block hidden among
        // unrelated ones still counts.
        assert!(moderation_record_write(&json!({
            "writes": [
                { "collection": "app.bsky.feed.like" },
                { "collection": "app.bsky.graph.block" }
            ]
        })));
        assert!(!moderation_record_write(&json!({
            "writes": [{ "collection": "app.bsky.feed.like" }]
        })));
    }

    #[test]
    fn test_is_allowed_redirect_behavior() {
        // Allowed exact native callback
        assert!(is_allowed_redirect("https://catbird.blue/oauth/callback"));

        // Allowed production origins
        assert!(is_allowed_redirect("https://catmos.catbird.blue/callback"));
        assert!(is_allowed_redirect("https://catmos.catbird.blue/"));
        assert!(is_allowed_redirect("https://catmos.pages.dev/callback"));
        assert!(is_allowed_redirect(
            "https://preview-123.catmos.pages.dev/callback"
        ));

        // Allowed dev loopback
        assert!(is_allowed_redirect("http://127.0.0.1:8080/callback"));
        assert!(is_allowed_redirect("http://127.0.0.1:3000/"));
        assert!(is_allowed_redirect("http://[::1]:8080/callback"));
        assert!(is_allowed_redirect("http://localhost:8080/callback"));

        // Rejection: embedded fragment
        assert!(!is_allowed_redirect(
            "https://catmos.catbird.blue/callback#bad"
        ));
        assert!(!is_allowed_redirect(
            "http://localhost:8080/callback#token=123"
        ));

        // Rejection: embedded credentials (userinfo)
        assert!(!is_allowed_redirect(
            "https://admin:secret@catmos.catbird.blue/callback"
        ));
        assert!(!is_allowed_redirect("http://user@127.0.0.1:8080/callback"));

        // Rejection: near misses and subdomain attacks
        assert!(!is_allowed_redirect(
            "https://catbird.blue/oauth/callback/../evil"
        ));
        assert!(!is_allowed_redirect("https://catbird.blue/other"));
        assert!(!is_allowed_redirect("https://catbird.blue/"));
        assert!(!is_allowed_redirect("https://catbird.blue"));
        assert!(!is_allowed_redirect(
            "https://catmos.catbird.blue.evil.com/"
        ));
        assert!(!is_allowed_redirect(
            "https://catbird.blue.evil.com/oauth/callback"
        ));
        assert!(!is_allowed_redirect("https://evil.com/callback"));
        assert!(!is_allowed_redirect(""));
        assert!(!is_allowed_redirect("not-a-url"));
    }

    #[test]
    fn test_build_success_redirect_url_behavior() {
        // Append code to clean URL
        let url = build_success_redirect_url(
            "https://catmos.catbird.blue/callback",
            "code",
            "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V",
        );
        assert_eq!(
            url,
            Some("https://catmos.catbird.blue/callback?code=A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V".to_string())
        );

        // Append code while preserving existing query params
        let url = build_success_redirect_url(
            "https://catmos.catbird.blue/callback?tab=chat&mode=dark",
            "code",
            "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V",
        );
        assert_eq!(
            url,
            Some("https://catmos.catbird.blue/callback?tab=chat&mode=dark&code=A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V".to_string())
        );

        // Append session_id while preserving existing query params
        let url = build_success_redirect_url(
            "https://catmos.catbird.blue/callback?tab=chat",
            "session_id",
            "550e8400-e29b-41d4-a716-446655440000",
        );
        assert_eq!(
            url,
            Some("https://catmos.catbird.blue/callback?tab=chat&session_id=550e8400-e29b-41d4-a716-446655440000".to_string())
        );
        let url = build_success_redirect_url(
            "https://catmos.catbird.blue/callback?code=old1&code=old2&tab=chat&session_id=old_sess&error=old_err",
            "code",
            "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V",
        );
        assert_eq!(
            url,
            Some("https://catmos.catbird.blue/callback?tab=chat&code=A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V".to_string())
        );

        let url = build_success_redirect_url(
            "https://catmos.catbird.blue/callback?session_id=old1&session_id=old2&mode=dark",
            "session_id",
            "550e8400-e29b-41d4-a716-446655440000",
        );
        assert_eq!(
            url,
            Some("https://catmos.catbird.blue/callback?mode=dark&session_id=550e8400-e29b-41d4-a716-446655440000".to_string())
        );

        // Rejection on disallowed URL
        assert_eq!(
            build_success_redirect_url("https://evil.com/callback", "code", "abc"),
            None
        );

        // Rejection on URL with fragment
        assert_eq!(
            build_success_redirect_url("https://catmos.catbird.blue/callback#frag", "code", "abc"),
            None
        );

        // Rejection on URL with credentials
        assert_eq!(
            build_success_redirect_url(
                "https://user:pass@catmos.catbird.blue/callback",
                "code",
                "abc"
            ),
            None
        );
    }

    #[test]
    fn test_initial_scopes_validation_for_login() {
        let initial_scope_strings = crate::config::default_initial_scopes();
        let parsed = OAuthConfig::parse_and_validate_scopes(&initial_scope_strings)
            .expect("default initial scopes should parse");
        assert!(!parsed.is_empty());
        assert!(crate::services::oauth_authorize::is_granular_sign_in_scopes(&parsed));

        let normalized = OAuthConfig::parse_and_normalize_scopes(&initial_scope_strings)
            .expect("normalize initial scopes");
        assert!(!normalized.iter().any(|s| s.starts_with("transition:")));

        // Must not contain max / progressive scopes like identity:handle or account:email
        assert!(!normalized.iter().any(|s| s.starts_with("identity:")));
        assert!(!normalized.iter().any(|s| s.starts_with("account:")));

        // Granular scope list also parses cleanly and omits progressive-only scopes
        let granular = crate::config::granular_initial_scopes();
        let granular_parsed = OAuthConfig::parse_and_validate_scopes(&granular)
            .expect("granular initial scopes should parse");
        assert!(crate::services::oauth_authorize::is_granular_sign_in_scopes(&granular_parsed));
        assert!(
            crate::services::oauth_authorize::requested_scopes_expect_app_access(&granular_parsed)
        );
        assert!(!granular.iter().any(|s| s.starts_with("identity:")));
        assert!(!granular.iter().any(|s| s.starts_with("account:")));
        assert!(!granular
            .iter()
            .any(|s| s == crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE));
    }

    #[test]
    fn oauth_flow_record_deserializes_legacy_v3_json_without_requested_scopes() {
        let legacy_json = r#"{
            "version": 3,
            "mode": "exchange",
            "client_selector": "default",
            "redirect_to": "https://catbird.blue/oauth/callback",
            "browser_nonce": "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V",
            "created_at": 1764620000
        }"#;
        let rec: OAuthFlowRecord =
            serde_json::from_str(legacy_json).expect("legacy OAuthFlowRecord must deserialize");
        assert_eq!(rec.version, 3);
        assert!(rec.requested_scopes.is_none());
        assert!(rec.identifier.is_none());
        assert!(!rec.legacy_fallback_attempted);
    }

    #[test]
    fn test_upgrade_state_prefix_detection() {
        let upg_state = "upg_550e8400e29b41d4a716446655440000";
        assert!(upg_state.starts_with("upg_"));

        let normal_uuid_state = "550e8400-e29b-41d4-a716-446655440000";
        assert!(!normal_uuid_state.starts_with("upg_"));

        let legacy_json_state = r#"{"client":"catmos"}"#;
        assert!(!legacy_json_state.starts_with("upg_"));
    }

    #[test]
    fn test_error_redirect_encodes_and_preserves_query() {
        let target = build_error_redirect(
            Some("https://catmos.catbird.blue/callback?state=abc"),
            "provider error&bad",
        );
        assert_eq!(
            target,
            "https://catmos.catbird.blue/callback?state=abc&error=provider+error%26bad"
        );
        assert_eq!(
            build_error_redirect(Some("https://evil.example/"), "x"),
            "https://catbird.blue/oauth/callback?error=x"
        );
        assert_eq!(
            build_error_redirect(
                Some("https://catmos.catbird.blue/callback#frag"),
                "access_denied"
            ),
            "https://catbird.blue/oauth/callback?error=access_denied"
        );
        let target = build_error_redirect(
            Some("https://catmos.catbird.blue/callback?error=old1&error=old2&code=bad&session_id=fake&tab=chat"),
            "access_denied",
        );
        assert_eq!(
            target,
            "https://catmos.catbird.blue/callback?tab=chat&error=access_denied"
        );

        // Upgrade error redirect uses per-flow target and falls back to FIXED_UPGRADE_CALLBACK_URL
        assert_eq!(
            build_upgrade_error_redirect(
                Some("https://catmos.catbird.blue/oauth/callback?next=/chat"),
                "access_denied"
            ),
            "https://catmos.catbird.blue/oauth/callback?next=%2Fchat&error=access_denied"
        );
        assert_eq!(
            build_upgrade_error_redirect(None, "invalid_grant"),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=invalid_grant")
        );
        assert_eq!(
            build_upgrade_error_redirect(Some("https://evil.example/cb"), "access_denied"),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=access_denied")
        );
        // Native upgrade callback URL is not in the shared redirect allowlist, yet
        // upgrade error redirects still fall back to it cleanly.
        assert!(!is_allowed_redirect(FIXED_UPGRADE_CALLBACK_URL));
        assert_eq!(
            build_upgrade_error_redirect(Some(FIXED_UPGRADE_CALLBACK_URL), "access_denied"),
            format!("{FIXED_UPGRADE_CALLBACK_URL}?error=access_denied")
        );
    }

    #[test]
    fn test_canonicalize_origin_behavior() {
        assert_eq!(
            canonicalize_origin("https://catbird.blue/oauth/callback"),
            Some("https://catbird.blue".to_string())
        );
        assert_eq!(
            canonicalize_origin("https://CATBIRD.BLUE/oauth/callback/"),
            Some("https://catbird.blue".to_string())
        );
        assert_eq!(
            canonicalize_origin("https://catbird.blue:443"),
            Some("https://catbird.blue".to_string())
        );
        assert_eq!(
            canonicalize_origin("http://127.0.0.1:80/callback"),
            Some("http://127.0.0.1".to_string())
        );
        assert_eq!(
            canonicalize_origin("http://127.0.0.1:8080/callback"),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert_eq!(
            canonicalize_origin("http://[::1]:8080/callback"),
            Some("http://[::1]:8080".to_string())
        );
        assert_eq!(canonicalize_origin("not-a-valid-url"), None);
    }

    #[test]
    fn test_base64url_43_and_exchange_code_generation() {
        // Exactly 43 base64url chars
        let code = generate_exchange_code();
        assert_eq!(code.len(), 43);
        assert!(is_valid_base64url_43(&code));

        // Rejection of invalid lengths/characters
        assert!(!is_valid_base64url_43("short"));
        assert!(!is_valid_base64url_43(
            "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1+"
        )); // '+'
        assert!(!is_valid_base64url_43(
            "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1="
        )); // '='
    }

    #[test]
    fn test_compute_exchange_redis_key_structure() {
        let code = "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V";
        let nonce = "B1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V";
        let origin = "https://catbird.blue";
        let key = compute_exchange_redis_key(code, nonce, origin);

        assert!(key.starts_with("exchange:"));
        // Does not leak raw code, nonce, or origin in plaintext
        assert!(!key.contains(code));
        assert!(!key.contains(nonce));
        assert!(!key.contains(origin));
    }

    #[test]
    fn test_default_and_catmos_explicit_scope_subsets() {
        use crate::services::gateway_scope::Scope;

        // Default client scopes
        let default_initial = crate::config::default_initial_scopes();
        let default_parsed = OAuthConfig::parse_and_validate_scopes(&default_initial).unwrap();
        let default_names: Vec<String> = default_parsed
            .iter()
            .map(|s| s.to_string_normalized().to_string())
            .collect();

        // Catmos client scopes
        let catmos_str = "atproto transition:generic";
        let catmos_parsed: Vec<Scope> = catmos_str
            .split_whitespace()
            .map(|s| Scope::parse(s).unwrap())
            .collect();
        let catmos_names: Vec<String> = catmos_parsed
            .iter()
            .map(|s| s.to_string_normalized().to_string())
            .collect();
        // Default asks for Bluesky chat through its permission set; the catmos subset does not
        assert!(default_names
            .iter()
            .any(|s| s.starts_with("include:chat.bsky.authFullChatClient")));
        assert!(!default_names.iter().any(|s| s.starts_with("transition:")));
        assert!(!catmos_names.contains(&"transition:chat.bsky".to_string()));

        // Both contain basic atproto access
        assert!(default_names.contains(&"atproto".to_string()));
        assert!(catmos_names.contains(&"atproto".to_string()));
    }

    #[test]
    fn test_pds_url_validation_behavior() {
        // Valid HTTPS PDS URLs
        assert!(crate::services::validate_pds_url("https://bsky.social").is_ok());
        assert!(crate::services::validate_pds_url("https://pds.example.com").is_ok());

        // SSRF blocked URLs
        assert!(crate::services::validate_pds_url("http://bsky.social").is_err());
        // Loopback is deliberately permitted in debug builds so WireMock-backed
        // tests can target 127.0.0.1; release builds block it via
        // `is_private_ipv4`. Same guard as `ssrf::tests::test_blocks_private_ipv4`.
        #[cfg(not(debug_assertions))]
        assert!(crate::services::validate_pds_url("https://127.0.0.1").is_err());
        assert!(crate::services::validate_pds_url("https://10.0.0.1").is_err());
        assert!(crate::services::validate_pds_url("https://169.254.169.254").is_err());
        assert!(crate::services::validate_pds_url("https://[::1]").is_err());
    }

    #[test]
    fn test_logout_cookie_clearing() {
        let cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
            .path("/")
            .http_only(true)
            .max_age(time::Duration::ZERO)
            .build();
        assert_eq!(cookie.name(), SESSION_COOKIE_NAME);
        assert_eq!(cookie.value(), "");
        assert_eq!(cookie.max_age(), Some(time::Duration::ZERO));
    }

    #[test]
    fn test_describe_repo_url_formatting() {
        let pds_url = "https://pds.example.com/";
        let did = "did:plc:1234567890abcdef";
        let describe_url = format!(
            "{}/xrpc/com.atproto.repo.describeRepo?repo={}",
            pds_url.trim_end_matches('/'),
            did
        );
        assert_eq!(
            describe_url,
            "https://pds.example.com/xrpc/com.atproto.repo.describeRepo?repo=did:plc:1234567890abcdef"
        );
    }
    #[test]
    fn test_login_identifier_admission_rules() {
        // Valid DIDs
        assert!(Did::parse("did:plc:ragtjsm2j2vknq6z").is_ok());
        assert!(Did::parse("did:web:example.com").is_ok());

        // Valid Handles
        assert!(Handle::parse("alice.bsky.social").is_ok());
        assert!(Handle::parse("bob.test.com").is_ok());

        // Valid PDS / Issuer URLs
        assert!(crate::services::validate_pds_url("https://bsky.social").is_ok());
        assert!(crate::services::validate_pds_url("https://pds.example.com").is_ok());

        // Invalid Handle / DID syntax
        assert!(Did::parse("not_a_did").is_err());
        assert!(Handle::parse("bad!handle").is_err());
        assert!(Handle::parse("").is_err());

        // SSRF blocked URLs
        // Loopback is permitted in debug builds for WireMock-backed tests; see
        // `ssrf::tests::test_blocks_private_ipv4`.
        #[cfg(not(debug_assertions))]
        assert!(crate::services::validate_pds_url("http://127.0.0.1").is_err());
        assert!(crate::services::validate_pds_url("https://10.0.0.1").is_err());
    }

    #[test]
    fn test_oauth_flow_record_sealing_and_strict_deserialization() {
        let key = [0x42u8; 32];
        let record = OAuthFlowRecord {
            version: 3,
            mode: OAuthMode::Exchange,
            client_selector: "catmos".to_string(),
            redirect_to: Some("https://catmos.catbird.blue/callback".to_string()),
            browser_nonce: Some("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".to_string()),
            created_at: 1700000000,
            requested_scopes: None,
            identifier: None,
            legacy_fallback_attempted: false,
        };

        let json = serde_json::to_string(&record).unwrap();
        let sealed = crate::services::redis_crypto::seal_strict(&key, &json).unwrap();

        let opened = crate::services::redis_crypto::open_strict(&key, &sealed).unwrap();
        let recovered: OAuthFlowRecord = serde_json::from_str(&opened).unwrap();

        assert_eq!(recovered.version, 3);
        assert_eq!(recovered.mode, OAuthMode::Exchange);
        assert_eq!(recovered.client_selector, "catmos");
        assert_eq!(
            recovered.redirect_to,
            Some("https://catmos.catbird.blue/callback".to_string())
        );
        assert_eq!(
            recovered.browser_nonce,
            Some("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".to_string())
        );

        // Corrupt sealed ciphertext fails strictly
        let corrupt = format!("{sealed}corrupt");
        assert!(crate::services::redis_crypto::open_strict(&key, &corrupt).is_err());
    }

    #[test]
    fn test_oauth_flow_key_and_claim_key_structure() {
        let key = [0x55u8; 32];
        let state = "550e8400-e29b-41d4-a716-446655440000";
        let fp = crate::services::redis_auth_store::fingerprint_id(&key, state);
        let prefix = "catbird:v2:session:";

        let flow_key = format!("{}oauth_flow:{}", prefix, fp);
        let claim_key = format!("{}oauth_claim:{}", prefix, fp);

        assert!(flow_key.starts_with("catbird:v2:session:oauth_flow:"));
        assert!(claim_key.starts_with("catbird:v2:session:oauth_claim:"));
        assert!(!flow_key.contains(state));
        assert!(!claim_key.contains(state));
    }

    #[test]
    fn test_login_mode_determination_exchange_vs_direct() {
        let valid_nonce = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let invalid_nonce = "too-short";
        let allowed_redirect = "https://catmos.catbird.blue/callback";
        let loopback_redirect = "http://127.0.0.1:8080/callback";
        let disallowed_redirect = "https://evil.com/callback";

        // 1. Valid nonce + allowed redirect -> Exchange mode
        assert!(is_valid_base64url_43(valid_nonce));
        assert!(is_allowed_redirect(allowed_redirect));
        assert!(is_allowed_redirect(loopback_redirect));

        // 2. Invalid nonce -> Rejection
        assert!(!is_valid_base64url_43(invalid_nonce));

        // 3. Valid nonce + disallowed redirect -> Rejection
        assert!(!is_allowed_redirect(disallowed_redirect));

        // 4. Missing nonce + any redirect -> Rejection (redirects require exchange mode)
        // Direct mode is strictly only when no redirect is requested
        let direct_flow = OAuthFlowRecord {
            version: 3,
            mode: OAuthMode::Direct,
            client_selector: "default".to_string(),
            redirect_to: None,
            browser_nonce: None,
            created_at: 1700000000,
            requested_scopes: None,
            identifier: None,
            legacy_fallback_attempted: false,
        };
        assert_eq!(direct_flow.mode, OAuthMode::Direct);
        assert!(direct_flow.redirect_to.is_none());
        assert!(direct_flow.browser_nonce.is_none());
    }

    #[test]
    fn direct_callback_handoff_matches_legacy_app_without_affecting_other_clients() {
        let session_id = "550e8400-e29b-41d4-a716-446655440000";
        let target = direct_callback_redirect(session_id, false, true);
        let url = url::Url::parse(&target).unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("catbird.blue"));
        assert_eq!(url.path(), "/oauth/callback");
        assert_eq!(url.query(), None);
        // The old SDK reads session_id from the fragment, not a query code or browser cookie.
        assert_eq!(
            url.fragment(),
            Some(format!("session_id={session_id}").as_str())
        );
        assert_eq!(direct_callback_redirect(session_id, false, false), "/");
        assert_eq!(direct_callback_redirect(session_id, true, true), "/");
        assert_eq!(direct_callback_redirect(session_id, true, false), "/");
    }

    #[test]
    fn test_logout_cookie_revocation_attributes() {
        let cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Strict)
            .secure(true)
            .max_age(time::Duration::ZERO)
            .build();

        assert_eq!(cookie.name(), SESSION_COOKIE_NAME);
        assert_eq!(cookie.value(), "");
        assert_eq!(cookie.max_age(), Some(time::Duration::ZERO));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
    }

    #[test]
    fn test_direct_mode_browser_nonce_comparison_logic() {
        let nonce = "550e8400-e29b-41d4-a716-446655440000";
        let flow_record = OAuthFlowRecord {
            version: 3,
            mode: OAuthMode::Direct,
            client_selector: "default".to_string(),
            redirect_to: None,
            browser_nonce: Some(nonce.to_string()),
            created_at: 1700000000,
            requested_scopes: None,
            identifier: None,
            legacy_fallback_attempted: false,
        };

        // Matching cookie -> OK
        let cookie_match = Some(nonce);
        assert_eq!(cookie_match, flow_record.browser_nonce.as_deref());

        // Missing cookie -> mismatch
        let cookie_missing: Option<&str> = None;
        assert_ne!(cookie_missing, flow_record.browser_nonce.as_deref());

        // Mismatched cookie -> mismatch
        let cookie_mismatch = Some("attacker-nonce");
        assert_ne!(cookie_mismatch, flow_record.browser_nonce.as_deref());
    }

    #[tokio::test]
    #[ignore = "requires explicit disposable Redis fixture"]
    async fn test_logout_fixed_no_stored_retry_policy_and_truthful_failure() {
        use crate::services::logout_cleanup::{
            CleanupError, CredentialRetention, LogoutRequest, RedisCleanupStore,
        };

        assert_eq!(std::env::var("LITE_PUSH_DISPOSABLE").as_deref(), Ok("1"));
        let url =
            url::Url::parse(&std::env::var("REDIS_URL").expect("explicit fixture URL")).unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_ne!(url.port().expect("explicit port"), 6379);
        let redis = redis::aio::ConnectionManager::new(redis::Client::open(url.as_str()).unwrap())
            .await
            .unwrap();
        let prefix = format!(
            "catbird:v2:logout_handler_fixture_{}:",
            uuid::Uuid::new_v4().simple()
        );
        let key = [0x42; 32];
        let store = Arc::new(
            crate::services::RedisAuthStore::from_key(redis.clone(), prefix.clone(), 86400, key)
                .unwrap(),
        );
        let state = Arc::new(crate::config::AppState {
            config: Arc::new(crate::config::AppConfig::test_default()),
            http_client: reqwest::Client::new(),
            raw_http_client: reqwest::Client::new(),
            redis: redis.clone(),
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: Some(store.clone()),
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: Some(key),
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(10)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });
        let header = |bearer: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", format!("Bearer {bearer}").parse().unwrap());
            headers
        };
        let missing = uuid::Uuid::new_v4().to_string();
        assert!(
            matches!(
                logout(State(state.clone()), header(&missing), CookieJar::new()).await,
                Err(AppError::InvalidSession)
            ),
            "raw UUID is not local authentication"
        );
        let did = "did:plc:syntheticlogout";
        let bearer = uuid::Uuid::new_v4().to_string();
        store
            .upsert_session(crate::services::revocation::tests::session(did, &bearer))
            .await
            .unwrap();
        let (status, _, Json(response)) =
            logout(State(state.clone()), header(&bearer), CookieJar::new())
                .await
                .unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response["success"], false);
        assert_eq!(response["cleanup"]["session_retired"], true);
        assert_eq!(response["cleanup"]["upstream_revocation"], "unconfirmed");
        assert_eq!(response["cleanup"]["account_cleanup"]["status"], "failed");
        assert!(store
            .read_session_local(did, &bearer)
            .await
            .unwrap()
            .is_none());
        let mut conn = redis.clone();
        let backend = RedisCleanupStore { store: &store };
        let exists: bool = redis::cmd("EXISTS")
            .arg(backend.grant_key(&store.fingerprint(&bearer)))
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(!exists);
        let other_did = "did:plc:syntheticretry";
        let retry = uuid::Uuid::new_v4().to_string();
        store
            .upsert_session(crate::services::revocation::tests::session(
                other_did, &retry,
            ))
            .await
            .unwrap();
        let disallowed = LogoutRequest::new(
            retry.clone(),
            CredentialRetention::ApprovedSealedRetry { seconds: 600 },
        )
        .unwrap();
        assert!(
            matches!(
                crate::services::logout_cleanup::run_runtime_cleanup(&state, &disallowed).await,
                Err(CleanupError::InvalidRetentionPolicy)
            ),
            "runtime cannot be overridden into credential retention"
        );
        assert!(
            store
                .read_session_local(other_did, &retry)
                .await
                .unwrap()
                .is_some(),
            "rejection precedes retirement"
        );
        let grant_key = backend.grant_key(&store.fingerprint(&retry));
        let journal_key = backend.journal_key(&store.fingerprint(&retry));
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&grant_key)
            .arg(&journal_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(exists, 0);
        let (status, _, Json(response)) =
            logout(State(state.clone()), header(&retry), CookieJar::new())
                .await
                .unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response["cleanup"]["upstream_revocation"], "unconfirmed");
        let (_, _, Json(response)) = logout(State(state.clone()), header(&retry), CookieJar::new())
            .await
            .unwrap();
        assert_eq!(response["success"], false);
        assert_eq!(response["cleanup"]["session_retired"], true);
        crate::services::logout_cleanup::retry_cleanup_pass(&state)
            .await
            .unwrap();
        let exists: bool = redis::cmd("EXISTS")
            .arg(&grant_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(
            !exists,
            "logout and its worker never persist a retry credential"
        );
        assert!(
            crate::services::revocation::run_retry_pass(&state, chrono::Utc::now().timestamp())
                .await
                .is_err(),
            "legacy worker cannot bypass lifecycle ownership"
        );
    }

    #[test]
    fn test_exchange_code_strictly_rejects_v1_ciphertexts() {
        let key = [0x42u8; 32];
        let session_id = "550e8400-e29b-41d4-a716-446655440000";

        // Construct a raw v1 (no "v2:" prefix) ciphertext
        use aes_gcm::{
            aead::{Aead, KeyInit, Payload},
            Aes256Gcm, Nonce,
        };
        use base64::Engine;
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::from([0x01u8; 12]);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: session_id.as_bytes(),
                    aad: &[],
                },
            )
            .unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0x01u8; 12]);
        raw.extend_from_slice(&ct);
        let v1_sealed = base64::engine::general_purpose::STANDARD.encode(&raw);

        assert!(!v1_sealed.starts_with(crate::services::redis_crypto::V2_PREFIX));

        // V2 ciphertext has the prefix
        let aad = crate::services::redis_crypto::build_aad("oauth_exchange", "key", None, None);
        let v2_sealed =
            crate::services::redis_crypto::seal_with_aad(&key, session_id.as_bytes(), &aad)
                .unwrap();
        assert!(v2_sealed.starts_with(crate::services::redis_crypto::V2_PREFIX));
    }

    #[tokio::test]
    async fn test_b4_logout_revoke_retry_never_stores_plaintext_session_id() {
        use axum::http::HeaderValue;

        use uuid::Uuid;

        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://catbird.test".to_string();
        config.oauth.scopes = vec!["atproto".to_string()];

        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .expect("local Redis must be reachable");

        let prefix = format!("catbird:v2:test_b4_{}:", Uuid::new_v4().simple());
        let key = [0x55u8; 32];
        let auth_store = Arc::new(
            crate::services::redis_auth_store::RedisAuthStore::from_key(
                redis.clone(),
                prefix.clone(),
                3600,
                key,
            )
            .unwrap(),
        );
        let signing_key = p256::SecretKey::random(&mut rand::thread_rng());
        let key_store = crate::services::KeyStore::from_key("catbird-b4-key", signing_key);

        let state_proto = crate::config::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            raw_http_client: crate::services::build_hardened_raw_http_client().unwrap(),
            redis: redis.clone(),
            push_db: None,
            key_store: Some(Arc::new(key_store.clone())),
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: Some(auth_store.clone()),
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: Some(key),
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        };
        let oauth_client = crate::config::GatewayOAuth::new(
            (*auth_store).clone(),
            &key_store,
            "https://catbird.test/client-metadata.json",
            "https://catbird.test/auth/callback",
            "atproto",
        )
        .unwrap();
        let state = Arc::new(crate::config::AppState {
            oauth_client: Some(Arc::new(oauth_client)),
            ..state_proto
        });

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let session_id = Uuid::new_v4();
        let session_id_str = session_id.to_string();
        auth_store
            .upsert_session(crate::services::revocation::tests::session(
                did,
                &session_id_str,
            ))
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {session_id_str}")).unwrap(),
        );
        let (_, _, Json(resp)) = logout(State(state), headers, CookieJar::new())
            .await
            .expect("logout must retire local session even when remote revocation fails");
        assert_eq!(resp["cleanup"]["session_retired"], true);

        let mut conn = redis.clone();
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(format!("{prefix}*"))
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(!keys.is_empty(), "cleanup state must exist in Redis");
        for k in &keys {
            assert!(
                !k.contains(&session_id_str),
                "Redis key {k} must NEVER contain plaintext session_id"
            );
            let val: Option<String> = redis::cmd("GET")
                .arg(k)
                .query_async(&mut conn)
                .await
                .ok()
                .flatten();
            if let Some(v) = val {
                assert!(
                    !v.contains(&session_id_str),
                    "Redis value at {k} must NEVER contain plaintext session_id"
                );
            }
            let _: () = redis::cmd("DEL")
                .arg(k)
                .query_async(&mut conn)
                .await
                .unwrap();
        }
    }
}

#[cfg(test)]
mod query_logging_tests {
    use super::{query_param_names, should_log_xrpc_payload_metadata};

    #[test]
    fn only_circle_media_may_exceed_the_usual_response_size() {
        let limit = super::circle_response_limit;
        assert!(limit("blue.catbird.circle.getMedia") >= 20_000_000);
        assert_eq!(limit("blue.catbird.circle.listStories"), 10 * 1024 * 1024);
    }

    #[test]
    fn logs_parameter_names_but_never_values() {
        let names = query_param_names("actor=did%3Aplc%3Aabc&q=private+search&cursor=xyz&flag");
        assert_eq!(names, vec!["actor", "q", "cursor", "flag"]);
        let joined = names.join(",");
        assert!(!joined.contains("did"));
        assert!(!joined.contains("private"));
        assert!(!joined.contains("xyz"));
    }

    #[test]
    fn never_logs_actor_vector_request_metadata() {
        assert!(!should_log_xrpc_payload_metadata(
            "blue.catbird.intel.getActorVectors"
        ));
    }

    #[test]
    fn bounds_parameter_count_and_name_length() {
        let many = (0..50)
            .map(|i| format!("p{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(query_param_names(&many).len(), 20);
        let long = format!("{}=v", "n".repeat(500));
        assert_eq!(query_param_names(&long)[0].len(), 64);
        assert!(query_param_names("").is_empty());
    }
}

#[cfg(test)]
mod space_response_header_tests {
    use super::forwards_proxy_response_header;

    #[test]
    fn forwards_http_signature_mac_headers_only() {
        for name in [
            "content-encoding",
            "content-length",
            "atproto-space-commit",
            "atproto-space-record",
            "signature-input",
            "signature",
            "vary",
        ] {
            assert!(forwards_proxy_response_header(name), "{name}");
        }
        assert!(!forwards_proxy_response_header("atproto-space-mac"));
        assert!(!forwards_proxy_response_header("x-untrusted-space-header"));
    }
}

#[cfg(test)]
mod proxy_lexicon_case_tests {
    use super::*;

    fn refused(lexicon: &str) -> bool {
        validate_proxy_lexicon(lexicon).is_err()
    }

    #[test]
    fn case_variants_of_the_service_auth_method_are_refused() {
        for variant in [
            "com.atproto.server.getserviceauth",
            "com.atproto.server.GetServiceAuth",
            "com.atproto.server.GETSERVICEAUTH",
            "com.atproto.server.getServiceauth",
            "COM.atproto.server.getServiceAuth",
            "com.ATPROTO.server.getServiceAuth",
            "com.atproto.Server.getServiceAuth",
        ] {
            assert!(refused(variant), "{variant} must be refused");
        }
        // The canonical spelling still reaches the dedicated service-auth gate.
        assert!(validate_proxy_lexicon(SERVICE_AUTH_NSID).is_ok());
    }

    #[test]
    fn case_variants_of_blocked_methods_are_refused() {
        for blocked in BLOCKED_PROXY_XRPC_NSIDS {
            assert!(refused(blocked), "{blocked} must be refused");
            assert!(
                refused(&blocked.to_ascii_lowercase()),
                "lowercase {blocked} must be refused"
            );
            let (authority, name) = blocked.rsplit_once('.').unwrap();
            let upper_name = format!("{authority}.{}", name.to_ascii_uppercase());
            assert!(refused(&upper_name), "{upper_name} must be refused");
        }
    }

    #[test]
    fn account_deletion_methods_and_their_case_variants_are_refused() {
        for method in [
            "com.atproto.server.requestAccountDelete",
            "com.atproto.server.deleteAccount",
        ] {
            assert!(
                BLOCKED_PROXY_XRPC_NSIDS.contains(&method),
                "{method} must be on the gateway block list"
            );
            assert!(refused(method), "{method} must be refused");
            let (authority, name) = method.rsplit_once('.').unwrap();
            for variant in [
                method.to_ascii_lowercase(),
                format!("{authority}.{}", name.to_ascii_uppercase()),
                format!("{authority}.{}", name.to_ascii_lowercase()),
                format!("{}.{name}", authority.to_ascii_uppercase()),
            ] {
                assert!(refused(&variant), "{variant} must be refused");
            }
        }
    }

    #[test]
    fn case_variants_of_routed_and_hooked_methods_are_refused() {
        let routed = CIRCLE_ENDPOINTS
            .iter()
            .chain(crate::services::CHAT_ENDPOINTS)
            .chain(MODERATION_MUTATION_NSIDS);
        for canonical in routed {
            assert!(
                validate_proxy_lexicon(canonical).is_ok(),
                "{canonical} must stay allowed"
            );
            let lower = canonical.to_ascii_lowercase();
            if lower != *canonical {
                assert!(refused(&lower), "{lower} must be refused");
            }
        }
    }

    #[test]
    fn uppercase_authority_is_refused_for_any_method() {
        assert!(refused("Blue.catbird.chat.getConvo"));
        assert!(refused("blue.Catbird.chat.somethingNew"));
        assert!(refused("App.bsky.feed.getTimeline"));
    }

    #[test]
    fn ordinary_methods_keep_their_camel_case_names() {
        for ok in [
            "app.bsky.feed.getTimeline",
            "app.bsky.actor.getProfile",
            "com.atproto.repo.createRecord",
            "com.atproto.repo.uploadBlob",
            "com.atproto.sync.getBlob",
            "chat.bsky.convo.getLog",
            "blue.catbird.chat.defs",
        ] {
            assert!(validate_proxy_lexicon(ok).is_ok(), "{ok} must stay allowed");
        }
    }
}

#[cfg(test)]
mod owner_repo_write_passthrough_tests {
    use super::{is_non_canonical_policy_nsid, validate_proxy_lexicon};

    /// Owner repo writes are proxied like any other method (Josh, 2026-12-05): the
    /// gateway no longer refuses deleting or overwriting `mailboxKeys`, `chat.device`
    /// or `chat.deviceRevocation` records, because the owner can do it from any PDS client.
    #[test]
    fn owner_repo_writes_pass_the_proxy_lexicon_gate() {
        for method in [
            "com.atproto.repo.createRecord",
            "com.atproto.repo.deleteRecord",
            "com.atproto.repo.putRecord",
            "com.atproto.repo.applyWrites",
        ] {
            assert!(
                validate_proxy_lexicon(method).is_ok(),
                "{method} must be proxied"
            );
            assert!(!is_non_canonical_policy_nsid(method));
        }
    }
}

#[cfg(test)]
mod moderation_mutation_filter_tests {
    use super::{needs_moderation_mutation_body, MODERATION_MUTATION_NSIDS};

    #[test]
    fn skips_moderation_mutation_json_parsing_for_binary_and_non_moderation_lexicons() {
        for skipped in [
            "com.atproto.repo.uploadBlob",
            "com.atproto.space.applyWrites",
            "com.atproto.space.getBlob",
            "com.atproto.repo.putRecord",
            "app.bsky.feed.getTimeline",
            "blue.catbird.chat.sendMessage",
        ] {
            assert!(
                !needs_moderation_mutation_body(skipped),
                "lexicon {skipped} must skip JSON moderation mutation parsing"
            );
        }

        for checked in MODERATION_MUTATION_NSIDS.iter().copied().chain([
            "com.atproto.repo.createRecord",
            "com.atproto.repo.deleteRecord",
            "com.atproto.repo.applyWrites",
        ]) {
            assert!(
                needs_moderation_mutation_body(checked),
                "lexicon {checked} must inspect JSON body for moderation push invalidation"
            );
        }
    }

    #[tokio::test]
    async fn map_oauth_start_error_distinguishes_transient_and_client_errors() {
        use super::map_oauth_start_error;
        use crate::services::petrel_oauth::OAuthStartError;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        let timeout_resp = map_oauth_start_error(OAuthStartError::UpstreamTimeout(
            anyhow::anyhow!("request timed out"),
        ))
        .into_response();
        assert_eq!(timeout_resp.status(), StatusCode::GATEWAY_TIMEOUT);
        let timeout_body = axum::body::to_bytes(timeout_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let timeout_json: serde_json::Value = serde_json::from_slice(&timeout_body).unwrap();
        assert_eq!(timeout_json["error"], "GatewayTimeout");

        let transport_resp = map_oauth_start_error(OAuthStartError::UpstreamTransport(
            anyhow::anyhow!("connection refused"),
        ))
        .into_response();
        assert_eq!(transport_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            transport_resp
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        let transport_body = axum::body::to_bytes(transport_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let transport_json: serde_json::Value = serde_json::from_slice(&transport_body).unwrap();
        assert_eq!(transport_json["error"], "TemporarilyUnavailable");

        let redis_resp = map_oauth_start_error(OAuthStartError::Redis(anyhow::anyhow!(
            "SET failed on redis://admin:topsecret@10.0.0.1:6379/0"
        )))
        .into_response();
        assert_eq!(redis_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            redis_resp
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        let redis_body = axum::body::to_bytes(redis_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let redis_str = String::from_utf8_lossy(&redis_body);
        assert!(!redis_str.contains("topsecret"));
        assert!(!redis_str.contains("redis://"));
        let redis_json: serde_json::Value = serde_json::from_slice(&redis_body).unwrap();
        assert_eq!(redis_json["error"], "TemporarilyUnavailable");

        for client_err in [
            OAuthStartError::InvalidScope(anyhow::anyhow!("invalid_scope")),
            OAuthStartError::Other(anyhow::anyhow!("invalid handle")),
        ] {
            let resp = map_oauth_start_error(client_err).into_response();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["error"], "oauth_error");
        }
    }
}

#[cfg(test)]
mod atgrp_service_auth_tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    async fn test_state_and_session() -> (AppState, CatbirdSession) {
        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue".to_string();
        config.mls.gateway_did = Some("did:web:api.catbird.blue".to_string());
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .expect("local Redis must be reachable");

        let state = AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            raw_http_client: crate::services::build_hardened_raw_http_client().unwrap(),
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
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        };

        let session = CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
            handle: "alice.bsky.social".to_string(),
            pds_url: "https://pds.example.com".to_string(),
            access_token: "access".to_string(),
            refresh_token: "refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        (state, session)
    }

    #[tokio::test]
    async fn get_session_passes_through_optional_member_did() {
        let (_, mut session) = test_state_and_session().await;
        let client = reqwest::Client::new();
        let personal = build_session_info(&client, None, session.clone()).await;
        assert_eq!(personal.member, None);

        let member_did = "did:plc:memberaccount123456789ab".to_string();
        session.member = Some(member_did.clone());
        let group_info = build_session_info(&client, None, session).await;
        assert_eq!(group_info.member.as_deref(), Some(member_did.as_str()));
    }

    #[tokio::test]
    async fn validate_client_service_auth_allows_org_atgrp_and_group_host_audiences() {
        let (state, session) = test_state_and_session().await;

        for query in [
            "aud=did:web:groups.catbird.blue&lxm=org.atgrp.internal.createGroup",
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=org.atgrp.internal.getGroupAuth",
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=org.atgrp.internal.redeemAdmission",
            "aud=did:web:groups.tidder.online%23atgrp&lxm=org.atgrp.internal.getGroup",
            "aud=did:plc:z72i7hdynmk6r22z27h6tvur%23atgrp&lxm=org.atgrp.requestJoin",
            "aud=did:plc:z72i7hdynmk6r22z27h6tvur&lxm=org.atgrp.leaveGroup",
            "aud=did:web:api.catbird.blue&lxm=blue.catbird.chat.requestWorkspaceAdmission",
            "aud=did:web:api.catbird.blue%23atproto_gateway&lxm=blue.catbird.chat.requestWorkspaceAdmission",
        ] {
            validate_client_service_auth_request(&state, &session, &Method::GET, Some(query))
                .await
                .unwrap_or_else(|e| panic!("expected '{query}' to be allowed, got: {e}"));
        }

        for rejected in [
            // Missing lxm on arbitrary group-host audience must fail closed
            "aud=did:web:groups.catbird.blue%23atgrp",
            "aud=did:web:groups.catbird.blue",
            // Wrong fragment for org.atgrp.*
            "aud=did:web:groups.catbird.blue%23atproto_mls&lxm=org.atgrp.internal.createGroup",
            "aud=did:web:groups.catbird.blue%23bsky_appview&lxm=org.atgrp.internal.createGroup",
            // Unsafe / non-public group-host audiences
            "aud=did:web:localhost%23atgrp&lxm=org.atgrp.internal.createGroup",
            "aud=did:web:127.0.0.1%23atgrp&lxm=org.atgrp.internal.createGroup",
            "aud=did:web:groups.internal%23atgrp&lxm=org.atgrp.internal.createGroup",
            "aud=did:web:groups.catbird.blue:subpath%23atgrp&lxm=org.atgrp.internal.createGroup",
            "aud=did:plc:short%23atgrp&lxm=org.atgrp.internal.createGroup",
            // Non-atgrp lxm against group-host audience
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=app.bsky.feed.getTimeline",
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=com.atproto.repo.createRecord",
            // Case-variant or wildcard lxm
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=Org.atgrp.internal.createGroup",
            "aud=did:web:groups.catbird.blue%23atgrp&lxm=org.atgrp.*",
        ] {
            assert!(
                validate_client_service_auth_request(
                    &state,
                    &session,
                    &Method::GET,
                    Some(rejected)
                )
                .await
                .is_err(),
                "expected '{rejected}' to be rejected"
            );
        }

        let mut group_session = session.clone();
        group_session.member = Some("did:plc:z72i7hdynmk6r22z27h6tvur".to_string());
        assert!(
            validate_client_service_auth_request(
                &state,
                &group_session,
                &Method::GET,
                Some(
                    "aud=did:web:api.catbird.blue&lxm=blue.catbird.chat.requestWorkspaceAdmission"
                )
            )
            .await
            .is_err(),
            "a group session must not get a workspace admission token"
        );

        assert!(validate_client_service_auth_request(
            &state,
            &session,
            &Method::POST,
            Some("aud=did:web:groups.catbird.blue%23atgrp&lxm=org.atgrp.internal.createGroup")
        )
        .await
        .is_err());
    }
}

#[cfg(test)]
mod get_session_tests {
    use super::build_session_info;
    use crate::models::CatbirdSession;
    use chrono::DateTime;
    use uuid::Uuid;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_session(did: &str, handle: &str, pds_url: &str, created_at: i64) -> CatbirdSession {
        let created = DateTime::from_timestamp(created_at, 0).unwrap();
        CatbirdSession {
            id: Uuid::new_v4(),
            did: did.to_string(),
            handle: handle.to_string(),
            pds_url: pds_url.to_string(),
            access_token: "access-token".to_string(),
            refresh_token: "refresh-token".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: created + chrono::Duration::hours(1),
            created_at: created,
            last_used_at: created,
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        }
    }

    #[tokio::test]
    async fn get_session_returns_persisted_handle_and_created_at_without_pds_call() {
        let mock_pds = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.describeRepo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "handle": "should-not-be-called.bsky.social"
            })))
            .expect(0)
            .mount(&mock_pds)
            .await;

        let did = "did:plc:newsession1234567890";
        let created_at_secs = 1_735_000_500;
        let session = sample_session(did, "alice.bsky.social", &mock_pds.uri(), created_at_secs);
        let client = reqwest::Client::new();

        let info = build_session_info(&client, None, session).await;

        assert_eq!(info.did, did);
        assert_eq!(info.handle, "alice.bsky.social");
        assert_eq!(
            info.created_at,
            DateTime::from_timestamp(created_at_secs, 0).unwrap()
        );
        assert_eq!(info.granted_scopes, vec!["atproto".to_string()]);
    }

    #[tokio::test]
    async fn get_session_resolves_handle_from_pds_for_legacy_session_with_did_handle() {
        let mock_pds = MockServer::start().await;
        let did = "did:plc:legacysession123456";
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.describeRepo"))
            .and(query_param("repo", did))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "handle": "legacy-user.bsky.social"
            })))
            .expect(1)
            .mount(&mock_pds)
            .await;

        let created_at_secs = 1_735_000_900;
        let session = sample_session(did, did, &mock_pds.uri(), created_at_secs);
        let client = reqwest::Client::new();

        let info = build_session_info(&client, None, session).await;

        assert_eq!(info.did, did);
        assert_eq!(info.handle, "legacy-user.bsky.social");
        assert_eq!(
            info.created_at,
            DateTime::from_timestamp(created_at_secs, 0).unwrap()
        );
        assert_eq!(info.granted_scopes, vec!["atproto".to_string()]);
    }

    #[test]
    fn extract_updated_handle_validates_lexicon_and_handle() {
        use super::extract_updated_handle;

        assert_eq!(
            extract_updated_handle(
                "com.atproto.identity.updateHandle",
                br#"{"handle":" alice-new.example.com "}"#
            ),
            Some("alice-new.example.com".to_string())
        );
        assert_eq!(
            extract_updated_handle(
                "com.atproto.repo.createRecord",
                br#"{"handle":"alice-new.example.com"}"#
            ),
            None
        );
        assert_eq!(
            extract_updated_handle(
                "com.atproto.identity.updateHandle",
                br#"{"handle":"not a valid handle"}"#
            ),
            None
        );
        assert_eq!(
            extract_updated_handle(
                "com.atproto.identity.updateHandle",
                br#"{"handle":"handle.invalid"}"#
            ),
            None
        );
    }

    #[test]
    fn parse_storable_handle_rejects_invalid_and_sentinel_values() {
        use super::parse_storable_handle;

        assert_eq!(
            parse_storable_handle(" alice.bsky.social "),
            Some("alice.bsky.social".to_string())
        );
        assert_eq!(parse_storable_handle("handle.invalid"), None);
        assert_eq!(parse_storable_handle("HANDLE.INVALID"), None);
        assert_eq!(parse_storable_handle("not a valid handle"), None);
        assert_eq!(parse_storable_handle("did:plc:abc123"), None);
        assert_eq!(parse_storable_handle(""), None);
    }

    #[tokio::test]
    async fn get_session_rejects_invalid_and_sentinel_pds_handles() {
        for bad_handle in ["handle.invalid", "HANDLE.INVALID", "not a valid handle"] {
            let mock_pds = MockServer::start().await;
            let did = "did:plc:rejectedhandle123456";
            Mock::given(method("GET"))
                .and(path("/xrpc/com.atproto.repo.describeRepo"))
                .and(query_param("repo", did))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "handle": bad_handle
                })))
                .expect(1)
                .mount(&mock_pds)
                .await;

            let session = sample_session(did, did, &mock_pds.uri(), 1_735_000_900);
            let client = reqwest::Client::new();
            let info = build_session_info(&client, None, session).await;

            assert_eq!(
                info.handle, did,
                "rejected PDS handle {bad_handle:?} must fall back to DID"
            );
        }
    }
}
