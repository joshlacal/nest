//! Atmosphere Groups Option 5A Founder Admission Issuer
//! (`POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission`).
//!
//! Accepts dual authentication (matching `blue.catbird.push.registerKey`):
//! - First-party Nest gateway session (`Bearer <session_uuid>` or `catbird_session` cookie)
//! - Standard PDS `ServiceJWT` (`aud == gateway DID`, `lxm == "blue.catbird.chat.requestWorkspaceAdmission"`,
//!   signed with the caller's `#atproto` key)
//!
//! After verifying minimum account age and atomically reserving per-DID quota in PostgreSQL,
//! signs a short-lived `org.atgrp.internal.redeemAdmission` JWT (`ES256`, low-S) with Catbird's
//! configured `FOUNDER_ISSUERS` key (published as `#atproto` Multikey in `/.well-known/did.json`).

use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use dashmap::DashMap;
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

use crate::{
    config::{AppConfig, AppState, WorkspaceAdmissionConfig},
    error::{AppError, AppResult},
    middleware::authenticate_session_headers,
    models::CatbirdSession,
    services::{
        parse_p256_signing_key,
        push::gateway::{
            authenticate_pds_service_jwt_with_resolver, HttpMlsDsIdentityResolver,
            MlsDsIdentityResolver,
        },
    },
};

/// XRPC procedure NSID handled by this endpoint.
pub const REQUEST_WORKSPACE_ADMISSION_NSID: &str = "blue.catbird.chat.requestWorkspaceAdmission";
/// `group-host` redemption method bound into the minted founder admission JWT's `lxm` claim.
pub const REDEEM_ADMISSION_NSID: &str = "org.atgrp.internal.redeemAdmission";

const P256_MULTICODEC_PREFIX: [u8; 2] = [0x80, 0x24];
const MAX_PLC_AUDIT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_APPVIEW_PROFILE_RESPONSE_BYTES: usize = 256 * 1024;
const ACCOUNT_AGE_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const ACCOUNT_AGE_CACHE_CAPACITY: usize = 16_384;
const MIN_ADMISSION_TTL_SECS: u64 = 60;
const MAX_ADMISSION_TTL_SECS: u64 = 3_600;
const MAX_QUOTA_RETURN_VALUE: u32 = 10_000;
const MAX_ADMISSION_TOKEN_LEN: usize = 4_096;

/// Parses a P-256 signing key from raw PKCS#8 PEM, base64-encoded PKCS#8 PEM,
/// base64 PKCS#8 DER, or base64 32-byte raw SEC1 scalar.
pub fn parse_admission_signing_key(input: &str) -> AppResult<SigningKey> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AppError::Crypto(
            "Empty workspace admission signing key".into(),
        ));
    }
    if let Ok(key) = parse_p256_signing_key(trimmed) {
        return Ok(key);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| AppError::Crypto(format!("Failed to decode base64 signing key: {e}")))?;
    if let Ok(pem_str) = std::str::from_utf8(&decoded) {
        let pem_trimmed = pem_str.trim();
        if pem_trimmed.starts_with("-----BEGIN") {
            return parse_p256_signing_key(pem_trimmed);
        }
    }
    Err(AppError::Crypto(
        "Unsupported P-256 signing key format (expected PEM, base64 PEM, base64 PKCS#8 DER, or base64 32-byte SEC1)"
            .into(),
    ))
}

/// Request body for `POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestWorkspaceAdmissionInput {
    #[serde(default)]
    pub group_host_did: Option<String>,
}

/// Response body for `POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RequestWorkspaceAdmissionOutput {
    pub token: String,
    pub expires_at: String,
    pub group_host_did: String,
    pub issuer_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_quota: Option<u32>,
}

/// Signed founder admission JWT bundle.
#[derive(Debug, Clone)]
pub struct SignedFounderAdmission {
    pub token: String,
    pub jti: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Encodes a P-256 verifying key as an ATProto `Multikey` `publicKeyMultibase`
/// (`z` + base58btc(`[0x80, 0x24] || compressed_sec1_33b`), matching `atproto::keys::PublicKey`).
pub fn p256_public_key_multibase(vk: &VerifyingKey) -> String {
    let sec1 = vk.to_encoded_point(true);
    let mut prefixed = Vec::with_capacity(2 + sec1.as_bytes().len());
    prefixed.extend_from_slice(&P256_MULTICODEC_PREFIX);
    prefixed.extend_from_slice(sec1.as_bytes());
    multibase::encode(multibase::Base::Base58Btc, prefixed)
}

/// Account creation timestamp resolver for Option 5A standing checks.
#[derive(Debug, thiserror::Error)]
pub enum AccountAgeError {
    #[error("transient upstream failure: {0}")]
    Transient(String),
    #[error("permanent lookup failure: {0}")]
    Permanent(String),
}

#[async_trait::async_trait]
pub trait AccountAgeChecker: Send + Sync {
    async fn account_created_at(&self, did: &str)
        -> Result<Option<DateTime<Utc>>, AccountAgeError>;
}

/// Quota reservation request passed to [`WorkspaceAdmissionStore`].
#[derive(Debug, Clone)]
pub struct ReserveAdmission<'a> {
    pub account_did: &'a str,
    pub group_host_did: &'a str,
    pub issuer_did: &'a str,
    pub jti: &'a str,
    pub auth_mode: &'static str,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub window_start: DateTime<Utc>,
    pub max_per_window: u32,
    pub max_total_per_did: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaReservation {
    pub remaining_quota: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum QuotaError {
    #[error("workspace creation quota exceeded")]
    Exceeded,
    #[error("storage unavailable: {0}")]
    Storage(String),
}

#[async_trait::async_trait]
pub trait WorkspaceAdmissionStore: Send + Sync {
    async fn reserve_admission(
        &self,
        req: ReserveAdmission<'_>,
    ) -> Result<QuotaReservation, QuotaError>;
}

#[derive(Deserialize)]
struct PlcAuditEntry {
    #[serde(rename = "createdAt")]
    created_at: Option<String>,
    #[serde(default)]
    nullified: Option<bool>,
}

/// Parses the earliest `createdAt` timestamp from a PLC directory `/<did>/log/audit` JSON payload.
pub fn parse_plc_audit_created_at(body: &[u8]) -> Result<Option<DateTime<Utc>>, AccountAgeError> {
    let entries: Vec<PlcAuditEntry> = serde_json::from_slice(body)
        .map_err(|e| AccountAgeError::Permanent(format!("invalid PLC audit log JSON: {e}")))?;

    let mut earliest_active: Option<DateTime<Utc>> = None;
    let mut earliest_any: Option<DateTime<Utc>> = None;
    for entry in entries {
        let Some(raw_ts) = entry.created_at.as_deref() else {
            continue;
        };
        let Ok(parsed) = DateTime::parse_from_rfc3339(raw_ts) else {
            continue;
        };
        let utc = parsed.with_timezone(&Utc);
        earliest_any = Some(earliest_any.map_or(utc, |cur| cur.min(utc)));
        if !entry.nullified.unwrap_or(false) {
            earliest_active = Some(earliest_active.map_or(utc, |cur| cur.min(utc)));
        }
    }

    Ok(earliest_active.or(earliest_any))
}

#[derive(Serialize)]
struct FounderAdmissionJwtHeader {
    alg: &'static str,
    typ: &'static str,
}

#[derive(Serialize)]
struct FounderAdmissionJwtClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: String,
    lxm: &'static str,
    iat: i64,
    exp: i64,
    jti: &'a str,
}

fn generate_admission_jti() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Signs an `org.atgrp.internal.redeemAdmission` JWT (`ES256`, low-S) accepted by stock `group-host`.
pub fn sign_founder_admission_jwt(
    signing_key: &SigningKey,
    issuer_did: &str,
    subject_did: &str,
    group_host_did: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> AppResult<SignedFounderAdmission> {
    let bare_host = group_host_did
        .split_once('#')
        .map_or(group_host_did, |(bare, _)| bare)
        .trim();
    if bare_host.is_empty() {
        return Err(invalid_request("Target groupHostDid must not be empty"));
    }

    let clamped_ttl = ttl_secs.clamp(MIN_ADMISSION_TTL_SECS, MAX_ADMISSION_TTL_SECS);
    let iat = now.timestamp();
    let exp = iat.saturating_add(clamped_ttl as i64);
    let expires_at = DateTime::from_timestamp(exp, 0)
        .unwrap_or_else(|| now + Duration::seconds(clamped_ttl as i64));
    let jti = generate_admission_jti();

    let header = FounderAdmissionJwtHeader {
        alg: "ES256",
        typ: "JWT",
    };
    let claims = FounderAdmissionJwtClaims {
        iss: issuer_did,
        sub: subject_did,
        aud: format!("{bare_host}#atgrp"),
        lxm: REDEEM_ADMISSION_NSID,
        iat,
        exp,
        jti: &jti,
    };

    let hdr_bytes = serde_json::to_vec(&header).map_err(|e| AppError::Internal(e.to_string()))?;
    let claims_bytes =
        serde_json::to_vec(&claims).map_err(|e| AppError::Internal(e.to_string()))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_bytes),
        URL_SAFE_NO_PAD.encode(claims_bytes)
    );

    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let normalized = sig.normalize_s().unwrap_or(sig);
    let token = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(normalized.to_bytes())
    );
    if token.len() > MAX_ADMISSION_TOKEN_LEN {
        return Err(AppError::Internal(
            "Signed founder admission JWT exceeds maxLength".into(),
        ));
    }

    Ok(SignedFounderAdmission {
        token,
        jti,
        issued_at: now,
        expires_at,
    })
}

pub struct PostgresWorkspaceAdmissionStore {
    pool: PgPool,
}

impl PostgresWorkspaceAdmissionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl WorkspaceAdmissionStore for PostgresWorkspaceAdmissionStore {
    async fn reserve_admission(
        &self,
        req: ReserveAdmission<'_>,
    ) -> Result<QuotaReservation, QuotaError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| QuotaError::Storage(e.to_string()))?;

        // Serialize concurrent admission requests for the same caller DID within PostgreSQL
        // so parallel calls cannot race past the rolling-window or lifetime quota.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("workspace_admission:{}", req.account_did))
            .execute(&mut *tx)
            .await
            .map_err(|e| QuotaError::Storage(e.to_string()))?;

        let row = sqlx::query(
            r#"
            SELECT
                COUNT(*) FILTER (WHERE issued_at >= $2)::BIGINT AS window_count,
                COUNT(*)::BIGINT AS total_count
            FROM workspace_admissions
            WHERE account_did = $1
            "#,
        )
        .bind(req.account_did)
        .bind(req.window_start)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| QuotaError::Storage(e.to_string()))?;

        let window_count: i64 = row
            .try_get("window_count")
            .map_err(|e| QuotaError::Storage(e.to_string()))?;
        let total_count: i64 = row
            .try_get("total_count")
            .map_err(|e| QuotaError::Storage(e.to_string()))?;

        let window_u32 = u32::try_from(window_count.max(0)).unwrap_or(u32::MAX);
        let total_u32 = u32::try_from(total_count.max(0)).unwrap_or(u32::MAX);

        if window_u32 >= req.max_per_window || total_u32 >= req.max_total_per_did {
            return Err(QuotaError::Exceeded);
        }

        sqlx::query(
            r#"
            INSERT INTO workspace_admissions (
                account_did,
                group_host_did,
                issuer_did,
                jti,
                auth_mode,
                issued_at,
                expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(req.account_did)
        .bind(req.group_host_did)
        .bind(req.issuer_did)
        .bind(req.jti)
        .bind(req.auth_mode)
        .bind(req.issued_at)
        .bind(req.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| QuotaError::Storage(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| QuotaError::Storage(e.to_string()))?;

        let rem_window = req
            .max_per_window
            .saturating_sub(window_u32.saturating_add(1));
        let rem_total = req
            .max_total_per_did
            .saturating_sub(total_u32.saturating_add(1));
        Ok(QuotaReservation {
            remaining_quota: rem_window.min(rem_total).min(MAX_QUOTA_RETURN_VALUE),
        })
    }
}

pub struct HttpAccountAgeChecker {
    client: reqwest::Client,
    plc_url: String,
    appview_url: Option<String>,
    cache: DashMap<String, DateTime<Utc>>,
}

impl HttpAccountAgeChecker {
    pub fn new(client: reqwest::Client, plc_url: String, appview_url: Option<String>) -> Self {
        Self {
            client,
            plc_url,
            appview_url,
            cache: DashMap::new(),
        }
    }

    async fn read_bounded_body(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AccountAgeError> {
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| AccountAgeError::Transient(format!("upstream read error: {e}")))?
        {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(AccountAgeError::Permanent(
                    "upstream response exceeded byte limit".into(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    fn cache_created_at(&self, did: &str, created_at: DateTime<Utc>) {
        if self.cache.len() < ACCOUNT_AGE_CACHE_CAPACITY {
            self.cache.insert(did.to_string(), created_at);
        }
    }
}

#[async_trait::async_trait]
impl AccountAgeChecker for HttpAccountAgeChecker {
    async fn account_created_at(
        &self,
        did: &str,
    ) -> Result<Option<DateTime<Utc>>, AccountAgeError> {
        if let Some(cached) = self.cache.get(did) {
            return Ok(Some(*cached.value()));
        }

        if did.contains(['/', '?', '#', '\\', '%']) || petrel_core::Did::parse(did).is_err() {
            return Err(AccountAgeError::Permanent("invalid caller DID".into()));
        }

        if did.starts_with("did:plc:") {
            let mut url = url::Url::parse(&self.plc_url).map_err(|e| {
                AccountAgeError::Permanent(format!("invalid PLC directory URL: {e}"))
            })?;
            url.path_segments_mut()
                .map_err(|_| AccountAgeError::Permanent("PLC URL cannot be a base".into()))?
                .pop_if_empty()
                .push(did)
                .push("log")
                .push("audit");

            let resp = self
                .client
                .get(url)
                .timeout(ACCOUNT_AGE_LOOKUP_TIMEOUT)
                .send()
                .await
                .map_err(|e| AccountAgeError::Transient(format!("PLC request failed: {e}")))?;

            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
                return Err(AccountAgeError::Transient(format!(
                    "PLC returned transient status {}",
                    status.as_u16()
                )));
            }
            if !status.is_success() {
                return Err(AccountAgeError::Permanent(format!(
                    "PLC returned status {}",
                    status.as_u16()
                )));
            }

            let body = Self::read_bounded_body(resp, MAX_PLC_AUDIT_RESPONSE_BYTES).await?;
            let created_at = parse_plc_audit_created_at(&body)?;
            if let Some(ts) = created_at {
                self.cache_created_at(did, ts);
            }
            return Ok(created_at);
        }

        if did.starts_with("did:web:") {
            let Some(appview_base) = self.appview_url.as_deref() else {
                return Ok(None);
            };
            let mut url = url::Url::parse(appview_base)
                .map_err(|e| AccountAgeError::Permanent(format!("invalid AppView URL: {e}")))?;
            url.path_segments_mut()
                .map_err(|_| AccountAgeError::Permanent("AppView URL cannot be a base".into()))?
                .pop_if_empty()
                .push("xrpc")
                .push("app.bsky.actor.getProfile");
            url.query_pairs_mut().append_pair("actor", did);

            let resp = self
                .client
                .get(url)
                .timeout(ACCOUNT_AGE_LOOKUP_TIMEOUT)
                .send()
                .await
                .map_err(|e| AccountAgeError::Transient(format!("AppView request failed: {e}")))?;

            let status = resp.status();
            if status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST {
                return Ok(None);
            }
            if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
                return Err(AccountAgeError::Transient(format!(
                    "AppView returned transient status {}",
                    status.as_u16()
                )));
            }
            if !status.is_success() {
                return Err(AccountAgeError::Permanent(format!(
                    "AppView returned status {}",
                    status.as_u16()
                )));
            }

            let body = Self::read_bounded_body(resp, MAX_APPVIEW_PROFILE_RESPONSE_BYTES).await?;
            let val: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|e| AccountAgeError::Permanent(format!("invalid profile JSON: {e}")))?;
            let created_at = val
                .get("createdAt")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            if let Some(ts) = created_at {
                self.cache_created_at(did, ts);
            }
            return Ok(created_at);
        }

        Ok(None)
    }
}

fn admission_unavailable(msg: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status: StatusCode::SERVICE_UNAVAILABLE,
        error: "AdmissionUnavailable".to_string(),
        message: msg.into(),
    }
}

fn invalid_request(msg: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status: StatusCode::BAD_REQUEST,
        error: "InvalidRequest".to_string(),
        message: msg.into(),
    }
}

fn unsupported_group_host(msg: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status: StatusCode::BAD_REQUEST,
        error: "UnsupportedGroupHost".to_string(),
        message: msg.into(),
    }
}

fn account_too_new(msg: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status: StatusCode::FORBIDDEN,
        error: "AccountTooNew".to_string(),
        message: msg.into(),
    }
}

fn workspace_quota_exceeded(msg: impl Into<String>) -> AppError {
    AppError::AtprotoResponse {
        status: StatusCode::TOO_MANY_REQUESTS,
        error: "WorkspaceQuotaExceeded".to_string(),
        message: msg.into(),
    }
}

fn map_auth_error(err: AppError) -> AppError {
    match err {
        AppError::SessionExpired => AppError::AtprotoResponse {
            status: StatusCode::UNAUTHORIZED,
            error: "AccountSessionExpired".to_string(),
            message: "Your session has expired. Please sign in again.".to_string(),
        },
        AppError::InvalidSession => AppError::AtprotoResponse {
            status: StatusCode::UNAUTHORIZED,
            error: "NotAuthorized".to_string(),
            message: "Authentication required".to_string(),
        },
        AppError::Unauthorized(msg) => AppError::AtprotoResponse {
            status: StatusCode::UNAUTHORIZED,
            error: "NotAuthorized".to_string(),
            message: msg,
        },
        AppError::AtprotoResponse {
            status: StatusCode::UNAUTHORIZED,
            message,
            ..
        } => AppError::AtprotoResponse {
            status: StatusCode::UNAUTHORIZED,
            error: "NotAuthorized".to_string(),
            message,
        },
        other => other,
    }
}

fn bare_did(raw: &str) -> &str {
    raw.split_once('#').map_or(raw, |(bare, _)| bare).trim()
}

fn is_valid_bare_did(did: &str) -> bool {
    !did.is_empty()
        && !did.contains('#')
        && (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && petrel_core::Did::parse(did).is_ok()
}

/// Core testable admission issuance flow used by both the production Axum handler and unit tests.
#[allow(clippy::too_many_arguments)]
pub async fn issue_workspace_admission(
    cfg: &WorkspaceAdmissionConfig,
    gateway_did: &str,
    caller_did: &str,
    auth_mode: &'static str,
    session_member: Option<&str>,
    raw_body: &[u8],
    now: DateTime<Utc>,
    age_checker: &dyn AccountAgeChecker,
    store: &dyn WorkspaceAdmissionStore,
) -> AppResult<RequestWorkspaceAdmissionOutput> {
    if !cfg.enabled {
        return Err(admission_unavailable(
            "Workspace admission issuance is currently disabled",
        ));
    }

    let signing_key = cfg
        .signing_key_base64
        .as_deref()
        .ok_or_else(|| admission_unavailable("Workspace admission signing key is not configured"))
        .and_then(|raw| {
            parse_admission_signing_key(raw).map_err(|err| {
                tracing::error!(
                    error = %err,
                    "Configured workspace admission signing key failed to parse"
                );
                admission_unavailable("Workspace admission signing key is unavailable")
            })
        })?;

    if session_member.is_some() {
        return Err(invalid_request(
            "Acting-as-group sessions cannot request founder workspace admission; use your personal account session",
        ));
    }

    let caller_did = caller_did.trim();
    if !is_valid_bare_did(caller_did) {
        return Err(invalid_request("Authenticated caller DID is invalid"));
    }

    let input: RequestWorkspaceAdmissionInput = if raw_body.iter().all(u8::is_ascii_whitespace) {
        RequestWorkspaceAdmissionInput::default()
    } else {
        serde_json::from_slice(raw_body)
            .map_err(|_| invalid_request("Invalid requestWorkspaceAdmission JSON payload"))?
    };

    let group_host_did = match input.group_host_did {
        Some(requested) => {
            let trimmed = requested.trim();
            if !is_valid_bare_did(trimmed) {
                return Err(invalid_request("groupHostDid must be a valid bare DID"));
            }
            if !cfg.allows_group_host(trimmed) {
                return Err(unsupported_group_host(
                    "Requested groupHostDid is not enabled for founder workspace admission",
                ));
            }
            trimmed.to_string()
        }
        None => {
            let default_host = bare_did(&cfg.default_group_host_did);
            if !is_valid_bare_did(default_host) {
                return Err(admission_unavailable(
                    "Default groupHostDid is not properly configured",
                ));
            }
            default_host.to_string()
        }
    };

    let issuer_did = cfg
        .issuer_did
        .as_deref()
        .map(bare_did)
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| bare_did(gateway_did));
    if !is_valid_bare_did(issuer_did) {
        return Err(admission_unavailable(
            "Workspace admission issuer DID is not properly configured",
        ));
    }

    // Check minimum account age BEFORE reserving per-DID quota so ineligible accounts
    // never burn quota slots.
    if cfg.min_account_age_hours > 0 {
        let created_at = match age_checker.account_created_at(caller_did).await {
            Ok(Some(ts)) => ts,
            Ok(None) => {
                return Err(account_too_new(
                    "Unable to verify account creation date for automatic workspace creation",
                ));
            }
            Err(AccountAgeError::Permanent(_)) => {
                return Err(account_too_new(
                    "Unable to verify account creation date for automatic workspace creation",
                ));
            }
            Err(AccountAgeError::Transient(err)) => {
                tracing::warn!(
                    error = %err,
                    "Transient upstream failure checking account age for workspace admission"
                );
                return Err(admission_unavailable(
                    "Unable to verify account standing right now; please try again shortly",
                ));
            }
        };

        let min_age = Duration::hours(cfg.min_account_age_hours.min(24 * 365 * 20) as i64);
        if now.signed_duration_since(created_at) < min_age {
            return Err(account_too_new(format!(
                "Account must be at least {} hours old for automatic workspace creation",
                cfg.min_account_age_hours
            )));
        }
    }

    let signed = sign_founder_admission_jwt(
        &signing_key,
        issuer_did,
        caller_did,
        &group_host_did,
        now,
        cfg.token_ttl_secs,
    )?;

    let window_hours = cfg.quota_window_hours.clamp(1, 24 * 365 * 20) as i64;
    let reservation = store
        .reserve_admission(ReserveAdmission {
            account_did: caller_did,
            group_host_did: &group_host_did,
            issuer_did,
            jti: &signed.jti,
            auth_mode,
            issued_at: signed.issued_at,
            expires_at: signed.expires_at,
            window_start: now - Duration::hours(window_hours),
            max_per_window: cfg.max_per_window,
            max_total_per_did: cfg.max_total_per_did,
        })
        .await
        .map_err(|err| match err {
            QuotaError::Exceeded => {
                workspace_quota_exceeded("Workspace creation quota exceeded for this account")
            }
            QuotaError::Storage(msg) => {
                tracing::error!(
                    error = %msg,
                    "PostgreSQL failure reserving workspace admission quota"
                );
                admission_unavailable("Workspace admission storage is temporarily unavailable")
            }
        })?;

    Ok(RequestWorkspaceAdmissionOutput {
        token: signed.token,
        expires_at: signed
            .expires_at
            .to_rfc3339_opts(SecondsFormat::Millis, true),
        group_host_did,
        issuer_did: issuer_did.to_string(),
        remaining_quota: Some(reservation.remaining_quota),
    })
}

fn bearer_looks_like_compact_jwt(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())?;
    if token.contains('.') {
        Some(raw)
    } else {
        None
    }
}

fn configured_gateway_bare_dids(config: &AppConfig) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    let mut push_bare = |raw: &str| {
        let bare = bare_did(raw);
        if !bare.is_empty() && !out.iter().any(|existing| existing == bare) {
            out.push(bare.to_string());
        }
    };
    // First, because the first entry is the default admission issuer and the DID
    // document publishes the admission key under this DID.
    push_bare(&config.gateway_bare_did());
    if let Some(did) = config.push.service_did.as_deref() {
        push_bare(did);
    }
    if let Some(did) = config.workspace_admission.issuer_did.as_deref() {
        push_bare(did);
    }
    if let Ok(parsed) = url::Url::parse(&config.server.base_url) {
        if let Some(host) = parsed.host_str() {
            push_bare(&format!("did:web:{}", host.to_ascii_lowercase()));
        }
    }
    out
}

struct FallbackAdmissionJwtVerifier {
    resolver: HttpMlsDsIdentityResolver,
    jti_replay_cache: DashMap<(String, String), i64>,
}

static FALLBACK_ADMISSION_VERIFIER: OnceLock<FallbackAdmissionJwtVerifier> = OnceLock::new();
static DEFAULT_AGE_CHECKER: OnceLock<Arc<HttpAccountAgeChecker>> = OnceLock::new();

fn fallback_verifier(state: &AppState) -> &'static FallbackAdmissionJwtVerifier {
    FALLBACK_ADMISSION_VERIFIER.get_or_init(|| FallbackAdmissionJwtVerifier {
        resolver: HttpMlsDsIdentityResolver::new(
            state.raw_http_client.clone(),
            state.config.workspace_admission.plc_directory_url.clone(),
        ),
        jti_replay_cache: DashMap::new(),
    })
}

fn default_age_checker(state: &AppState) -> Arc<HttpAccountAgeChecker> {
    DEFAULT_AGE_CHECKER
        .get_or_init(|| {
            Arc::new(HttpAccountAgeChecker::new(
                state.raw_http_client.clone(),
                state.config.workspace_admission.plc_directory_url.clone(),
                state.config.workspace_admission.appview_url.clone(),
            ))
        })
        .clone()
}

async fn authenticate_admission_jwt_for_state(
    state: &AppState,
    raw_auth: &str,
    override_resolver: Option<&dyn MlsDsIdentityResolver>,
    override_replay_cache: Option<&DashMap<(String, String), i64>>,
) -> AppResult<String> {
    let allowed = configured_gateway_bare_dids(&state.config);
    let allowed_refs: Vec<&str> = allowed.iter().map(String::as_str).collect();
    let default_gw = allowed.first().map(String::as_str);

    if let (Some(resolver), Some(cache)) = (override_resolver, override_replay_cache) {
        return authenticate_pds_service_jwt_with_resolver(
            resolver,
            cache,
            Some(raw_auth),
            REQUEST_WORKSPACE_ADMISSION_NSID,
            &["atproto_gateway", "atproto_push"],
            "workspace_admission",
            true,
            default_gw,
            &allowed_refs,
        )
        .await
        .map_err(map_auth_error);
    }

    if let Some(push) = state.push.as_ref() {
        return push
            .gateway
            .authenticate_workspace_admission_service_jwt(Some(raw_auth), &allowed_refs)
            .await
            .map_err(map_auth_error);
    }

    let fb = fallback_verifier(state);
    authenticate_pds_service_jwt_with_resolver(
        &fb.resolver,
        &fb.jti_replay_cache,
        Some(raw_auth),
        REQUEST_WORKSPACE_ADMISSION_NSID,
        &["atproto_gateway", "atproto_push"],
        "workspace_admission",
        true,
        default_gw,
        &allowed_refs,
    )
    .await
    .map_err(map_auth_error)
}

/// Production Axum handler for `POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission`.
pub async fn request_workspace_admission(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<RequestWorkspaceAdmissionOutput>> {
    let store = state.push_db.as_ref().cloned().map(|pool| {
        Arc::new(PostgresWorkspaceAdmissionStore::new(pool)) as Arc<dyn WorkspaceAdmissionStore>
    });
    let age_checker: Arc<dyn AccountAgeChecker> = default_age_checker(&state);
    request_workspace_admission_with_components(
        state,
        headers,
        body,
        age_checker,
        store,
        None,
        None,
        None,
    )
    .await
}

/// Component-injected handler backing [`request_workspace_admission`] for dual-auth router tests.
#[allow(clippy::too_many_arguments)]
pub async fn request_workspace_admission_with_components(
    state: Arc<AppState>,
    headers: HeaderMap,
    body: Bytes,
    age_checker: Arc<dyn AccountAgeChecker>,
    store: Option<Arc<dyn WorkspaceAdmissionStore>>,
    override_session: Option<CatbirdSession>,
    override_resolver: Option<&dyn MlsDsIdentityResolver>,
    override_replay_cache: Option<&DashMap<(String, String), i64>>,
) -> AppResult<Json<RequestWorkspaceAdmissionOutput>> {
    let (caller_did, auth_mode, session_member) =
        if let Some(raw_auth) = bearer_looks_like_compact_jwt(&headers) {
            let caller_did = authenticate_admission_jwt_for_state(
                &state,
                raw_auth,
                override_resolver,
                override_replay_cache,
            )
            .await?;
            if let Err(retry_after) = state
                .rate_limit
                .session_limiter
                .check(
                    &format!("service_jwt:{caller_did}"),
                    &state.rate_limit.session_config,
                )
                .await
            {
                return Err(AppError::RateLimitExceeded { retry_after });
            }
            (caller_did, "service_jwt", None)
        } else {
            let session = match override_session {
                Some(session) => session,
                None => {
                    authenticate_session_headers(&state, &headers)
                        .await
                        .map_err(map_auth_error)?
                        .0
                }
            };
            if let Err(retry_after) = state
                .rate_limit
                .session_limiter
                .check(&session.id.to_string(), &state.rate_limit.session_config)
                .await
            {
                return Err(AppError::RateLimitExceeded { retry_after });
            }
            (session.did, "gateway_session", session.member)
        };

    let Some(store) = store else {
        return Err(admission_unavailable(
            "Workspace admission storage is not configured",
        ));
    };

    let gateway_dids = configured_gateway_bare_dids(&state.config);
    let primary_gateway_did = gateway_dids.first().map(String::as_str).unwrap_or_default();

    let out = issue_workspace_admission(
        &state.config.workspace_admission,
        primary_gateway_did,
        &caller_did,
        auth_mode,
        session_member.as_deref(),
        &body,
        Utc::now(),
        age_checker.as_ref(),
        store.as_ref(),
    )
    .await?;

    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::EncodePrivateKey;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct StubAgeChecker {
        created_at: Option<DateTime<Utc>>,
    }

    #[async_trait::async_trait]
    impl AccountAgeChecker for StubAgeChecker {
        async fn account_created_at(
            &self,
            _did: &str,
        ) -> Result<Option<DateTime<Utc>>, AccountAgeError> {
            Ok(self.created_at)
        }
    }

    #[derive(Default)]
    struct MemoryAdmissionStore {
        entries: Mutex<HashMap<String, Vec<DateTime<Utc>>>>,
    }

    impl MemoryAdmissionStore {
        fn count_for(&self, did: &str) -> usize {
            self.entries.lock().unwrap().get(did).map_or(0, Vec::len)
        }
    }

    #[async_trait::async_trait]
    impl WorkspaceAdmissionStore for MemoryAdmissionStore {
        async fn reserve_admission(
            &self,
            req: ReserveAdmission<'_>,
        ) -> Result<QuotaReservation, QuotaError> {
            let mut map = self.entries.lock().unwrap();
            let list = map.entry(req.account_did.to_string()).or_default();
            let window_count = list.iter().filter(|ts| **ts >= req.window_start).count() as u32;
            let total_count = list.len() as u32;
            if window_count >= req.max_per_window || total_count >= req.max_total_per_did {
                return Err(QuotaError::Exceeded);
            }
            list.push(req.issued_at);
            let rem_window = req.max_per_window.saturating_sub(window_count + 1);
            let rem_total = req.max_total_per_did.saturating_sub(total_count + 1);
            Ok(QuotaReservation {
                remaining_quota: rem_window.min(rem_total).min(10_000),
            })
        }
    }

    struct StaticResolver {
        key: petrel::crypto::ATProtoJWTVerificationKey,
    }

    #[async_trait::async_trait]
    impl MlsDsIdentityResolver for StaticResolver {
        async fn resolve_ds_atproto_key(
            &self,
            _did: &str,
            _force_refresh: bool,
        ) -> anyhow::Result<petrel::crypto::ATProtoJWTVerificationKey> {
            Ok(self.key.clone())
        }

        async fn resolve_user_mls_service_did(&self, _user_did: &str) -> anyhow::Result<String> {
            anyhow::bail!("unused")
        }
    }

    fn space_verifying_key(vk: &VerifyingKey) -> petrel::crypto::ATProtoJWTVerificationKey {
        let encoded = vk.to_encoded_point(true);
        petrel::crypto::ATProtoJWTVerificationKey::from_public_key(
            &petrel::crypto::PublicKey::from_sec1(
                petrel::crypto::ATProtoKeyCurve::P256,
                encoded.as_bytes(),
            )
            .expect("valid compressed P-256 SEC1 key"),
        )
    }

    fn test_config_with_key() -> (WorkspaceAdmissionConfig, SigningKey) {
        let sk = SigningKey::random(&mut rand::thread_rng());
        let pem = sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string();
        let cfg = WorkspaceAdmissionConfig {
            enabled: true,
            issuer_did: Some("did:web:api.catbird.blue".to_string()),
            default_group_host_did: "did:web:groups.catbird.blue".to_string(),
            allowed_group_host_dids: vec!["did:web:staging-groups.catbird.blue".to_string()],
            signing_key_base64: Some(
                base64::engine::general_purpose::STANDARD.encode(pem.as_bytes()),
            ),
            min_account_age_hours: 168,
            quota_window_hours: 720,
            max_per_window: 2,
            max_total_per_did: 5,
            token_ttl_secs: 600,
            plc_directory_url: "https://plc.directory".to_string(),
            appview_url: None,
        };
        (cfg, sk)
    }

    fn decode_p256_multibase(multibase_str: &str) -> VerifyingKey {
        let (base, raw) = multibase::decode(multibase_str).expect("valid multibase");
        assert_eq!(base, multibase::Base::Base58Btc);
        assert_eq!(&raw[..2], &P256_MULTICODEC_PREFIX);
        assert_eq!(raw.len(), 35);
        VerifyingKey::from_sec1_bytes(&raw[2..]).expect("valid compressed P-256 key")
    }

    fn sign_pds_service_jwt(sk: &SigningKey, iss: &str, aud: &str, lxm: &str, jti: &str) -> String {
        let now = Utc::now().timestamp();
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({ "alg": "ES256", "typ": "JWT" })).unwrap(),
        );
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": iss,
                "aud": aud,
                "lxm": lxm,
                "iat": now,
                "exp": now + 60,
                "jti": jti,
            }))
            .unwrap(),
        );
        let input = format!("{header}.{claims}");
        let sig: Signature = sk.sign(input.as_bytes());
        let normalized = sig.normalize_s().unwrap_or(sig);
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(normalized.to_bytes()))
    }

    #[tokio::test]
    async fn issues_valid_redeem_admission_jwt_for_nest_session_and_verifies_multikey() {
        let (cfg, sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::days(30)),
        };
        let store = MemoryAdmissionStore::default();
        let caller = "did:plc:aliceaccount123456789012";

        let out = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .expect("eligible Nest session must receive founder admission JWT");

        assert_eq!(out.group_host_did, "did:web:groups.catbird.blue");
        assert_eq!(out.issuer_did, "did:web:api.catbird.blue");
        assert_eq!(out.remaining_quota, Some(1));

        // Verify compact JWT structure, claims, low-S signature, and Multikey parity with group-host.
        let parts: Vec<&str> = out.token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let hdr: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(hdr["alg"], "ES256");
        assert_eq!(hdr["typ"], "JWT");
        assert_eq!(claims["iss"], "did:web:api.catbird.blue");
        assert_eq!(claims["sub"], caller);
        assert_eq!(claims["aud"], "did:web:groups.catbird.blue#atgrp");
        assert_eq!(claims["lxm"], REDEEM_ADMISSION_NSID);
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            600
        );
        assert!(claims["jti"].as_str().unwrap().len() >= 16);

        let multibase = p256_public_key_multibase(sk.verifying_key());
        let decoded_vk = decode_p256_multibase(&multibase);
        let sig = Signature::from_slice(&sig_bytes).expect("64-byte compact sig");
        assert!(sig.normalize_s().is_none(), "signature must be low-S");
        decoded_vk
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("signature must verify under published #atproto Multikey");
    }

    #[tokio::test]
    async fn authenticates_pds_service_jwt_and_rejects_replay() {
        let caller_sk = SigningKey::random(&mut rand::thread_rng());
        let caller_did = "did:plc:catmosuser12345678901234";
        let resolver = StaticResolver {
            key: space_verifying_key(caller_sk.verifying_key()),
        };
        let replay = DashMap::new();
        let jwt = sign_pds_service_jwt(
            &caller_sk,
            caller_did,
            "did:web:api.catbird.blue#atproto_gateway",
            REQUEST_WORKSPACE_ADMISSION_NSID,
            "unique-jti-001",
        );
        let auth_header = format!("Bearer {jwt}");

        let verified_did = authenticate_pds_service_jwt_with_resolver(
            &resolver,
            &replay,
            Some(&auth_header),
            REQUEST_WORKSPACE_ADMISSION_NSID,
            &["atproto_gateway", "atproto_push"],
            "workspace_admission",
            true,
            Some("did:web:api.catbird.blue"),
            &["did:web:api.catbird.blue"],
        )
        .await
        .expect("valid PDS ServiceJWT must authenticate");
        assert_eq!(verified_did, caller_did);

        // Replaying the same jti must fail closed.
        assert!(
            authenticate_pds_service_jwt_with_resolver(
                &resolver,
                &replay,
                Some(&auth_header),
                REQUEST_WORKSPACE_ADMISSION_NSID,
                &["atproto_gateway", "atproto_push"],
                "workspace_admission",
                true,
                Some("did:web:api.catbird.blue"),
                &["did:web:api.catbird.blue"],
            )
            .await
            .is_err(),
            "replayed ServiceJWT jti must be rejected"
        );

        // Issue admission using the verified PDS ServiceJWT caller.
        let (cfg, _sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::days(60)),
        };
        let store = MemoryAdmissionStore::default();
        let out = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            &verified_did,
            "service_jwt",
            None,
            br#"{"groupHostDid":"did:web:staging-groups.catbird.blue"}"#,
            now,
            &age,
            &store,
        )
        .await
        .expect("PDS ServiceJWT caller must receive admission for allowlisted host");
        assert_eq!(out.group_host_did, "did:web:staging-groups.catbird.blue");
    }

    #[tokio::test]
    async fn refuses_account_younger_than_minimum_age_without_consuming_quota() {
        let (cfg, _sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::hours(12)),
        };
        let store = MemoryAdmissionStore::default();
        let caller = "did:plc:newaccount12345678901234";

        let err = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"",
            now,
            &age,
            &store,
        )
        .await
        .expect_err("account younger than 168h must be refused");

        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "AccountTooNew");
        assert_eq!(store.count_for(caller), 0, "refusal must not burn quota");
    }

    #[tokio::test]
    async fn enforces_per_did_creation_quota() {
        let (cfg, _sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::days(30)),
        };
        let store = MemoryAdmissionStore::default();
        let caller = "did:plc:quotauser123456789012345";

        let first = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"",
            now,
            &age,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(first.remaining_quota, Some(1));

        let second = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"",
            now,
            &age,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(second.remaining_quota, Some(0));

        let third = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"",
            now,
            &age,
            &store,
        )
        .await
        .expect_err("3rd request must exceed max_per_window=2");
        let resp = third.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "WorkspaceQuotaExceeded");
    }

    #[tokio::test]
    async fn refuses_unsupported_group_host_group_sessions_and_unconfigured_key() {
        let (mut cfg, _sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::days(30)),
        };
        let store = MemoryAdmissionStore::default();
        let caller = "did:plc:aliceaccount123456789012";

        // Unsupported groupHostDid -> 400 UnsupportedGroupHost
        let err_host = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            br#"{"groupHostDid":"did:web:evil.example"}"#,
            now,
            &age,
            &store,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_host.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(err_host.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "UnsupportedGroupHost"
        );

        // Acting-as-group session (member.is_some()) -> 400 InvalidRequest
        let err_group = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            "did:plc:groupdid1234567890123456",
            "gateway_session",
            Some(caller),
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_group.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(err_group.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "InvalidRequest"
        );

        // Unknown fields -> 400 InvalidRequest
        let err_bad_json = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            br#"{"unexpected":"field"}"#,
            now,
            &age,
            &store,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_bad_json.status(), StatusCode::BAD_REQUEST);

        // Unconfigured signing key -> 503 AdmissionUnavailable
        cfg.signing_key_base64 = None;
        let err_unconf = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_unconf.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(err_unconf.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "AdmissionUnavailable"
        );
    }

    #[test]
    fn parses_earliest_created_at_from_plc_audit_log() {
        let audit_json = br#"[
            {"did":"did:plc:test","createdAt":"2024-03-15T12:00:00.000Z","nullified":false},
            {"did":"did:plc:test","createdAt":"2025-01-01T00:00:00.000Z","nullified":false}
        ]"#;
        let ts = parse_plc_audit_created_at(audit_json)
            .expect("valid audit log")
            .expect("must return earliest createdAt");
        assert_eq!(ts.to_rfc3339(), "2024-03-15T12:00:00+00:00");
        assert!(parse_plc_audit_created_at(b"[]").unwrap().is_none());
        assert!(parse_plc_audit_created_at(b"not json").is_err());
    }

    #[test]
    fn parse_admission_signing_key_supports_pem_base64_pem_der_and_sec1() {
        let sk = SigningKey::random(&mut rand::thread_rng());
        let expected_vk = *sk.verifying_key();

        let pem = sk
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        assert_eq!(
            *parse_admission_signing_key(&pem).unwrap().verifying_key(),
            expected_vk
        );

        let b64_pem = base64::engine::general_purpose::STANDARD.encode(pem.as_bytes());
        assert_eq!(
            *parse_admission_signing_key(&b64_pem)
                .unwrap()
                .verifying_key(),
            expected_vk
        );

        let der = sk.to_pkcs8_der().unwrap();
        let b64_der = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
        assert_eq!(
            *parse_admission_signing_key(&b64_der)
                .unwrap()
                .verifying_key(),
            expected_vk
        );

        let b64_sec1 = base64::engine::general_purpose::STANDARD.encode(sk.to_bytes());
        assert_eq!(
            *parse_admission_signing_key(&b64_sec1)
                .unwrap()
                .verifying_key(),
            expected_vk
        );
    }

    #[test]
    fn default_issuer_is_the_did_that_publishes_the_admission_key() {
        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue/".to_string();
        config.mls.gateway_did = None;
        config.push.service_did = Some("did:web:push.catbird.blue".to_string());

        let dids = configured_gateway_bare_dids(&config);
        assert_eq!(
            dids,
            ["did:web:api.catbird.blue", "did:web:push.catbird.blue"]
        );
        assert_eq!(dids[0], config.gateway_bare_did());

        config.mls.gateway_did = Some("did:web:gateway.catbird.blue#atproto_gateway".to_string());
        assert_eq!(
            configured_gateway_bare_dids(&config)[0],
            "did:web:gateway.catbird.blue"
        );
    }

    #[tokio::test]
    async fn handler_supports_dual_auth_nest_session_and_pds_service_jwt() {
        let (admission_cfg, issuer_sk) = test_config_with_key();
        let mut config = crate::config::AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue".to_string();
        config.mls.gateway_did = Some("did:web:api.catbird.blue#atproto_gateway".to_string());
        config.workspace_admission = admission_cfg;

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

        let age_checker: Arc<dyn AccountAgeChecker> = Arc::new(StubAgeChecker {
            created_at: Some(Utc::now() - Duration::days(45)),
        });
        let store: Arc<dyn WorkspaceAdmissionStore> = Arc::new(MemoryAdmissionStore::default());

        let make_session = |did: &str, handle: &str, member: Option<&str>| CatbirdSession {
            id: uuid::Uuid::new_v4(),
            did: did.to_string(),
            handle: handle.to_string(),
            pds_url: "https://bsky.social".to_string(),
            access_token: "test-access-token".to_string(),
            refresh_token: "test-refresh-token".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: member.map(str::to_string),
        };

        // 1. Nest gateway session auth path
        let session = make_session(
            "did:plc:nestsessionuser123456789",
            "alice.bsky.social",
            None,
        );
        let Json(out_session) = request_workspace_admission_with_components(
            state.clone(),
            HeaderMap::new(),
            Bytes::from_static(b"{}"),
            age_checker.clone(),
            Some(store.clone()),
            Some(session),
            None,
            None,
        )
        .await
        .expect("Nest gateway session must obtain admission token");
        assert_eq!(out_session.issuer_did, "did:web:api.catbird.blue");
        assert_eq!(out_session.group_host_did, "did:web:groups.catbird.blue");
        assert_eq!(out_session.remaining_quota, Some(1));

        // Verify signature against issuer key
        let parts: Vec<&str> = out_session.token.split('.').collect();
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        issuer_sk
            .verifying_key()
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();

        // 2. PDS ServiceJWT auth path
        let caller_sk = SigningKey::random(&mut rand::thread_rng());
        let caller_did = "did:plc:directclientuser12345678";
        let resolver = StaticResolver {
            key: space_verifying_key(caller_sk.verifying_key()),
        };
        let replay = DashMap::new();
        let jwt = sign_pds_service_jwt(
            &caller_sk,
            caller_did,
            "did:web:api.catbird.blue#atproto_gateway",
            REQUEST_WORKSPACE_ADMISSION_NSID,
            "handler-jti-001",
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {jwt}").parse().unwrap(),
        );
        let Json(out_jwt) = request_workspace_admission_with_components(
            state.clone(),
            headers.clone(),
            Bytes::from_static(br#"{"groupHostDid":"did:web:staging-groups.catbird.blue"}"#),
            age_checker.clone(),
            Some(store.clone()),
            None,
            Some(&resolver),
            Some(&replay),
        )
        .await
        .expect("PDS ServiceJWT must obtain admission token");
        assert_eq!(
            out_jwt.group_host_did,
            "did:web:staging-groups.catbird.blue"
        );
        assert_eq!(out_jwt.remaining_quota, Some(1));

        // 3. Replaying the same ServiceJWT must fail with 401 NotAuthorized
        let err_replay = request_workspace_admission_with_components(
            state.clone(),
            headers,
            Bytes::from_static(b"{}"),
            age_checker.clone(),
            Some(store.clone()),
            None,
            Some(&resolver),
            Some(&replay),
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_replay.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(err_replay.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            "NotAuthorized"
        );

        // 4. Acting-as-group Nest session must be refused with 400 InvalidRequest
        let group_session = make_session(
            "did:plc:groupaccount123456789012",
            "design.groups.catbird.blue",
            Some("did:plc:nestsessionuser123456789"),
        );
        let err_group = request_workspace_admission_with_components(
            state.clone(),
            HeaderMap::new(),
            Bytes::from_static(b"{}"),
            age_checker.clone(),
            Some(store),
            Some(group_session),
            None,
            None,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_group.status(), StatusCode::BAD_REQUEST);

        // 5. Missing PostgreSQL store must fail closed with 503 AdmissionUnavailable
        let err_no_db = request_workspace_admission_with_components(
            state,
            HeaderMap::new(),
            Bytes::from_static(b"{}"),
            age_checker,
            None,
            Some(make_session(
                "did:plc:nodatabaseuser1234567890",
                "nodb.bsky.social",
                None,
            )),
            None,
            None,
        )
        .await
        .unwrap_err()
        .into_response();
        assert_eq!(err_no_db.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    #[ignore = "requires running PostgreSQL (DATABASE_URL)"]
    async fn postgres_workspace_admission_migration_and_quota_roundtrip() {
        let db_url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set to run PostgreSQL migration test");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&db_url)
            .await
            .expect("connect to disposable PostgreSQL database");

        let up_sql = include_str!("../../migrations/20261228000000_workspace_admissions.up.sql");
        let down_sql =
            include_str!("../../migrations/20261228000000_workspace_admissions.down.sql");

        // Ensure clean state, apply up migration, verify quota enforcement, then apply down migration.
        for stmt in down_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        for stmt in up_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }

        let store = PostgresWorkspaceAdmissionStore::new(pool.clone());
        let (cfg, _sk) = test_config_with_key();
        let now = Utc::now();
        let age = StubAgeChecker {
            created_at: Some(now - Duration::days(30)),
        };
        let caller = "did:plc:pgquotauser1234567890123";

        let r1 = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "gateway_session",
            None,
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .expect("1st admission succeeds");
        assert_eq!(r1.remaining_quota, Some(1));

        let r2 = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "service_jwt",
            None,
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .expect("2nd admission succeeds");
        assert_eq!(r2.remaining_quota, Some(0));

        let r3 = issue_workspace_admission(
            &cfg,
            "did:web:api.catbird.blue",
            caller,
            "service_jwt",
            None,
            b"{}",
            now,
            &age,
            &store,
        )
        .await
        .expect_err("3rd admission must fail with WorkspaceQuotaExceeded")
        .into_response();
        assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);

        // Verify down migration reverses cleanly.
        for stmt in down_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'workspace_admissions')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !exists,
            "down migration must drop workspace_admissions table"
        );
    }
}
