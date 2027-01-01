use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::DecodePrivateKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use unicode_segmentation::UnicodeSegmentation;

use crate::config::ApnsConfig;

use super::types::RegistrationRow;

/// Apple APNs production HTTP/2 endpoint.
pub const APNS_PRODUCTION_BASE_URL: &str = "https://api.push.apple.com";
/// Apple APNs sandbox HTTP/2 endpoint.
pub const APNS_SANDBOX_BASE_URL: &str = "https://api.development.push.apple.com";

/// Apple requires provider JWTs to be refreshed at least every 60 minutes and
/// no more than once every 20 minutes. Refreshing at 50 minutes stays comfortably
/// within both bounds even with clock skew.
const APNS_JWT_REFRESH_WINDOW: Duration = Duration::from_secs(50 * 60);

const MAX_COLLAPSE_ID_BYTES: usize = 64;

/// Target APNs environment endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApnsEndpoint {
    Production,
    Sandbox,
}

impl ApnsEndpoint {
    pub fn base_url(self) -> &'static str {
        match self {
            Self::Production => APNS_PRODUCTION_BASE_URL,
            Self::Sandbox => APNS_SANDBOX_BASE_URL,
        }
    }
}

/// `apns-push-type` header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApnsPushType {
    Alert,
    Background,
}

impl ApnsPushType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Background => "background",
        }
    }
}

impl fmt::Display for ApnsPushType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `apns-priority` header value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApnsPriority {
    High,
    Normal,
}

impl ApnsPriority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "10",
            Self::Normal => "5",
        }
    }
}

impl fmt::Display for ApnsPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated `apns-collapse-id` header value (<= 64 bytes per Apple APNs spec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsCollapseId<'a> {
    pub value: &'a str,
}

impl<'a> ApnsCollapseId<'a> {
    pub fn new(value: &'a str) -> Result<Self> {
        ensure!(
            value.len() <= MAX_COLLAPSE_ID_BYTES,
            "APNs collapse ID exceeds {} bytes",
            MAX_COLLAPSE_ID_BYTES
        );
        Ok(Self { value })
    }
}

/// Per-request APNs HTTP/2 headers.
#[derive(Debug, Clone)]
pub struct ApnsRequestOptions<'a> {
    pub apns_topic: Option<&'a str>,
    pub apns_priority: Option<ApnsPriority>,
    pub apns_collapse_id: Option<ApnsCollapseId<'a>>,
    pub apns_expiration: Option<u64>,
    pub apns_push_type: Option<ApnsPushType>,
    pub apns_id: Option<&'a str>,
}

/// APNs error reason strings returned in the JSON response body (`{"reason": "..."}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApnsErrorReason {
    BadCollapseId,
    BadDeviceToken,
    BadExpirationDate,
    BadMessageId,
    BadPriority,
    BadTopic,
    DeviceTokenNotForTopic,
    DuplicateHeaders,
    IdleTimeout,
    InvalidPushType,
    MissingDeviceToken,
    MissingTopic,
    PayloadEmpty,
    TopicDisallowed,
    BadCertificate,
    BadCertificateEnvironment,
    ExpiredProviderToken,
    Forbidden,
    InvalidProviderToken,
    MissingProviderToken,
    BadPath,
    MethodNotAllowed,
    ExpiredToken,
    Unregistered,
    PayloadTooLarge,
    TooManyProviderTokenUpdates,
    TooManyRequests,
    InternalServerError,
    ServiceUnavailable,
    Shutdown,
    Other(String),
}

impl ApnsErrorReason {
    pub fn from_reason_str(s: &str) -> Self {
        match s {
            "BadCollapseId" => Self::BadCollapseId,
            "BadDeviceToken" => Self::BadDeviceToken,
            "BadExpirationDate" => Self::BadExpirationDate,
            "BadMessageId" => Self::BadMessageId,
            "BadPriority" => Self::BadPriority,
            "BadTopic" => Self::BadTopic,
            "DeviceTokenNotForTopic" => Self::DeviceTokenNotForTopic,
            "DuplicateHeaders" => Self::DuplicateHeaders,
            "IdleTimeout" => Self::IdleTimeout,
            "InvalidPushType" => Self::InvalidPushType,
            "MissingDeviceToken" => Self::MissingDeviceToken,
            "MissingTopic" => Self::MissingTopic,
            "PayloadEmpty" => Self::PayloadEmpty,
            "TopicDisallowed" => Self::TopicDisallowed,
            "BadCertificate" => Self::BadCertificate,
            "BadCertificateEnvironment" => Self::BadCertificateEnvironment,
            "ExpiredProviderToken" => Self::ExpiredProviderToken,
            "Forbidden" => Self::Forbidden,
            "InvalidProviderToken" => Self::InvalidProviderToken,
            "MissingProviderToken" => Self::MissingProviderToken,
            "BadPath" => Self::BadPath,
            "MethodNotAllowed" => Self::MethodNotAllowed,
            "ExpiredToken" => Self::ExpiredToken,
            "Unregistered" => Self::Unregistered,
            "PayloadTooLarge" => Self::PayloadTooLarge,
            "TooManyProviderTokenUpdates" => Self::TooManyProviderTokenUpdates,
            "TooManyRequests" => Self::TooManyRequests,
            "InternalServerError" => Self::InternalServerError,
            "ServiceUnavailable" => Self::ServiceUnavailable,
            "Shutdown" => Self::Shutdown,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::BadCollapseId => "BadCollapseId",
            Self::BadDeviceToken => "BadDeviceToken",
            Self::BadExpirationDate => "BadExpirationDate",
            Self::BadMessageId => "BadMessageId",
            Self::BadPriority => "BadPriority",
            Self::BadTopic => "BadTopic",
            Self::DeviceTokenNotForTopic => "DeviceTokenNotForTopic",
            Self::DuplicateHeaders => "DuplicateHeaders",
            Self::IdleTimeout => "IdleTimeout",
            Self::InvalidPushType => "InvalidPushType",
            Self::MissingDeviceToken => "MissingDeviceToken",
            Self::MissingTopic => "MissingTopic",
            Self::PayloadEmpty => "PayloadEmpty",
            Self::TopicDisallowed => "TopicDisallowed",
            Self::BadCertificate => "BadCertificate",
            Self::BadCertificateEnvironment => "BadCertificateEnvironment",
            Self::ExpiredProviderToken => "ExpiredProviderToken",
            Self::Forbidden => "Forbidden",
            Self::InvalidProviderToken => "InvalidProviderToken",
            Self::MissingProviderToken => "MissingProviderToken",
            Self::BadPath => "BadPath",
            Self::MethodNotAllowed => "MethodNotAllowed",
            Self::ExpiredToken => "ExpiredToken",
            Self::Unregistered => "Unregistered",
            Self::PayloadTooLarge => "PayloadTooLarge",
            Self::TooManyProviderTokenUpdates => "TooManyProviderTokenUpdates",
            Self::TooManyRequests => "TooManyRequests",
            Self::InternalServerError => "InternalServerError",
            Self::ServiceUnavailable => "ServiceUnavailable",
            Self::Shutdown => "Shutdown",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl fmt::Display for ApnsErrorReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Deserialize)]
struct RawApnsErrorBody {
    reason: String,
    #[serde(default)]
    timestamp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsErrorBody {
    pub reason: ApnsErrorReason,
    pub timestamp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsResponse {
    pub error: Option<ApnsErrorBody>,
    pub apns_id: Option<String>,
    pub code: u16,
}

impl fmt::Display for ApnsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.error {
            Some(body) => write!(f, "HTTP {} ({})", self.code, body.reason),
            None => write!(f, "HTTP {}", self.code),
        }
    }
}

/// Structured APNs error. Never embeds device tokens, request URLs, or alert text.
#[derive(Debug, thiserror::Error)]
pub enum ApnsError {
    #[error("APNs returned {0}")]
    ResponseError(ApnsResponse),
    #[error("APNs HTTP/2 transport error: {0}")]
    Transport(String),
    #[error("APNs request error: {0}")]
    InvalidRequest(String),
}

struct CachedJwt {
    token: String,
    issued_at: Instant,
}

/// ES256 JWT signer for APNs provider authentication tokens, with bounded
/// in-memory caching within Apple's 60-minute refresh window.
pub struct ApnsJwtSigner {
    key_id: String,
    team_id: String,
    signing_key: SigningKey,
    cached: Mutex<Option<CachedJwt>>,
    refresh_window: Duration,
}

impl fmt::Debug for ApnsJwtSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsJwtSigner")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    iat: u64,
}

impl ApnsJwtSigner {
    pub fn from_pem(pem: &str, key_id: &str, team_id: &str) -> Result<Self> {
        ensure!(!key_id.trim().is_empty(), "APNs key_id must not be empty");
        ensure!(!team_id.trim().is_empty(), "APNs team_id must not be empty");
        let signing_key = SigningKey::from_pkcs8_pem(pem)
            .context("Failed to parse APNs PKCS#8 ES256 private key")?;
        Ok(Self {
            key_id: key_id.to_string(),
            team_id: team_id.to_string(),
            signing_key,
            cached: Mutex::new(None),
            refresh_window: APNS_JWT_REFRESH_WINDOW,
        })
    }

    pub fn from_key_file(key_path: &Path, key_id: &str, team_id: &str) -> Result<Self> {
        let pem = std::fs::read_to_string(key_path)
            .with_context(|| format!("Failed to read APNs key file: {}", key_path.display()))?;
        Self::from_pem(&pem, key_id, team_id)
    }

    /// Returns a cached ES256 JWT bearer token or signs a fresh one if absent
    /// or past the refresh window.
    pub fn bearer_token(&self) -> Result<String, ApnsError> {
        let now_instant = Instant::now();
        {
            let guard = self
                .cached
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.as_ref() {
                if now_instant.saturating_duration_since(entry.issued_at) < self.refresh_window {
                    return Ok(entry.token.clone());
                }
            }
        }

        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ApnsError::InvalidRequest("system clock before UNIX_EPOCH".into()))?
            .as_secs();
        let token = self.sign_at(iat)?;

        let mut guard = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(CachedJwt {
            token: token.clone(),
            issued_at: now_instant,
        });
        Ok(token)
    }

    /// Clears the cached token (e.g., if APNs responds with `ExpiredProviderToken`).
    pub fn invalidate(&self) {
        let mut guard = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    fn sign_at(&self, iat: u64) -> Result<String, ApnsError> {
        let header_json = serde_json::to_vec(&JwtHeader {
            alg: "ES256",
            kid: &self.key_id,
        })
        .map_err(|e| ApnsError::InvalidRequest(format!("JWT header serialization failed: {e}")))?;
        let claims_json = serde_json::to_vec(&JwtClaims {
            iss: &self.team_id,
            iat,
        })
        .map_err(|e| ApnsError::InvalidRequest(format!("JWT claims serialization failed: {e}")))?;

        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(claims_json)
        );
        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let encoded_sig = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signing_input}.{encoded_sig}"))
    }
}

/// Shared builder for the hardened HTTP/2 + TLS 1.2+ `reqwest::Client` used
/// for APNs delivery, backed by `rustls 0.23` (`aws-lc-rs`, with
/// `prefer-post-quantum` feature unification via `rustls-pq`, preferring TLS
/// 1.3 with hybrid post-quantum key exchange when negotiated).
fn apns_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_version_min(reqwest::tls::Version::TLS_1_2)
        .https_only(true)
        .http2_prior_knowledge()
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(30)))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
}

/// Builds the hardened HTTP/2 + TLS 1.2+ `reqwest::Client` used for APNs
/// delivery, backed by `rustls 0.23` (`aws-lc-rs`, with `prefer-post-quantum`
/// feature unification via `rustls-pq`, preferring TLS 1.3 with hybrid
/// post-quantum key exchange when negotiated).
pub fn build_apns_http_client() -> Result<reqwest::Client, reqwest::Error> {
    apns_http_client_builder().build()
}

/// HTTP/2 APNs JWT client built on `reqwest` and `rustls 0.23`.
#[derive(Clone)]
pub struct ApnsClient {
    http_client: reqwest::Client,
    base_url: String,
    signer: Arc<ApnsJwtSigner>,
}

impl ApnsClient {
    pub fn new(
        http_client: reqwest::Client,
        signer: Arc<ApnsJwtSigner>,
        endpoint: ApnsEndpoint,
    ) -> Self {
        Self {
            http_client,
            base_url: endpoint.base_url().to_string(),
            signer,
        }
    }

    pub fn from_key_file(
        key_path: &Path,
        key_id: &str,
        team_id: &str,
        endpoint: ApnsEndpoint,
    ) -> Result<Self> {
        let signer = Arc::new(ApnsJwtSigner::from_key_file(key_path, key_id, team_id)?);
        let http_client = build_apns_http_client().context("Failed to build APNs HTTP/2 client")?;
        Ok(Self::new(http_client, signer, endpoint))
    }

    #[cfg(test)]
    fn with_custom_endpoint(
        http_client: reqwest::Client,
        signer: Arc<ApnsJwtSigner>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            http_client,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            signer,
        }
    }

    /// Sends a pre-serialized JSON payload to APNs `/3/device/{device_token}`.
    pub async fn send_raw(
        &self,
        device_token: &str,
        options: &ApnsRequestOptions<'_>,
        body_json: String,
    ) -> Result<Option<String>, ApnsError> {
        if device_token.is_empty()
            || !device_token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ApnsError::InvalidRequest(
                "APNs device token contains invalid characters".to_string(),
            ));
        }

        let bearer = self.signer.bearer_token()?;
        let url = format!("{}/3/device/{}", self.base_url, device_token);

        let mut req = self
            .http_client
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("bearer {bearer}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_json);

        if let Some(topic) = options.apns_topic {
            req = req.header("apns-topic", topic);
        }
        if let Some(push_type) = options.apns_push_type {
            req = req.header("apns-push-type", push_type.as_str());
        }
        if let Some(priority) = options.apns_priority {
            req = req.header("apns-priority", priority.as_str());
        }
        if let Some(collapse_id) = options.apns_collapse_id.as_ref() {
            req = req.header("apns-collapse-id", collapse_id.value);
        }
        if let Some(expiration) = options.apns_expiration {
            req = req.header("apns-expiration", expiration.to_string());
        }
        if let Some(apns_id) = options.apns_id {
            req = req.header("apns-id", apns_id);
        }

        let resp = req
            .send()
            .await
            // Strip URL so device tokens are never exposed in transport error logs.
            .map_err(|err| ApnsError::Transport(err.without_url().to_string()))?;

        let status = resp.status().as_u16();
        let apns_id = resp
            .headers()
            .get("apns-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        if status == 200 {
            return Ok(apns_id);
        }

        let body_bytes = resp
            .bytes()
            .await
            .map_err(|err| ApnsError::Transport(err.without_url().to_string()))?;

        let error_body = serde_json::from_slice::<RawApnsErrorBody>(&body_bytes)
            .ok()
            .map(|raw| ApnsErrorBody {
                reason: ApnsErrorReason::from_reason_str(&raw.reason),
                timestamp: raw.timestamp,
            });

        if error_body
            .as_ref()
            .is_some_and(|b| b.reason == ApnsErrorReason::ExpiredProviderToken)
        {
            self.signer.invalidate();
        }

        Err(ApnsError::ResponseError(ApnsResponse {
            error: error_body,
            apns_id,
            code: status,
        }))
    }
}

/// Maximum serialized UTF-8 byte length permitted by APNs for alert payloads.
pub const APNS_MAX_PAYLOAD_BYTES: usize = 4096;

pub(super) const ELLIPSIS: &str = "\u{2026}";
pub(super) const ELLIPSIS_JSON_BYTES: usize = ELLIPSIS.len();
pub(super) const MIN_BODY_JSON_BYTES: usize = 128;
pub(super) const MIN_LABEL_JSON_BYTES: usize = 64;

/// Optional or redundant custom metadata keys that may be dropped in priority
/// order when truncating alert copy alone is not enough to fit `APNS_MAX_PAYLOAD_BYTES`.
const OPTIONAL_DATA_KEYS: &[&str] = &[
    "messageText",
    "actorLabel",
    super::alert_image::IMAGE_URL_KEY,
    "actorAvatarUrl",
    "thread-id",
    "threadRootUri",
    "subjectUri",
    "eventPath",
    "eventCid",
    "eventTimestamp",
];

/// Core routing and delivery metadata preserved in the safe reduced fallback
/// payload whenever it fits.
pub(super) const CORE_DATA_KEYS: &[&str] = &[
    "reason",
    "type",
    "recipientDid",
    "actorDid",
    "senderDid",
    "convoId",
    "messageId",
    "pushDeliveryId",
];

// The title, body and custom data can hold post or message text, so `Debug`
// leaves them out.
impl fmt::Debug for ApnsNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsNotification")
            .field("user_did", &self.user_did)
            .field("mutable_content", &self.mutable_content)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct ApnsNotification {
    pub title: String,
    pub subtitle: Option<String>,
    pub body: String,
    pub user_did: String,
    pub custom_data: HashMap<String, String>,
    pub mutable_content: bool,
    pub thread_id: Option<String>,
    pub interruption_level: Option<&'static str>,
    pub collapse_id: Option<String>,
    pub category: Option<&'static str>,
}

#[derive(Clone, Serialize)]
struct AlertPayload {
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<String>,
    body: String,
}

// Own the serialized `aps` dictionary so `build_payload` can measure and budget
// the exact JSON payload (including `thread-id`, `interruption-level`, repeated
// labels, JSON escaping, and custom metadata) to the 4,096-byte APNs limit.
#[derive(Clone, Serialize)]
struct NotificationAps {
    alert: AlertPayload,
    sound: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'static str>,
    #[serde(rename = "mutable-content", skip_serializing_if = "Option::is_none")]
    mutable_content: Option<u8>,
    #[serde(rename = "thread-id", skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(rename = "interruption-level", skip_serializing_if = "Option::is_none")]
    interruption_level: Option<&'static str>,
}

#[derive(Clone, Serialize)]
pub(super) struct NotificationPayload<'a> {
    #[serde(skip)]
    options: ApnsRequestOptions<'a>,
    #[serde(skip)]
    device_token: &'a str,
    aps: NotificationAps,
    #[serde(flatten)]
    data: BTreeMap<String, Value>,
}

// The payload holds the alert text and device token, so print none of it.
impl fmt::Debug for NotificationPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationPayload")
            .finish_non_exhaustive()
    }
}

impl NotificationPayload<'_> {
    pub(super) fn to_json_string(&self) -> Result<String> {
        serde_json::to_string(self).context("Failed to serialize APNs notification payload")
    }
}

/// Exact UTF-8 byte length of `value` after JSON string escaping (excluding the
/// surrounding quotes), matching `serde_json::to_string`.
pub(super) fn json_escaped_len(value: &str) -> usize {
    value
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

/// Truncates `value` on Unicode extended grapheme cluster boundaries so that
/// its JSON-escaped UTF-8 byte length is at most `max_json_bytes`.
pub(super) fn truncate_to_json_bytes(value: &str, max_json_bytes: usize) -> String {
    if json_escaped_len(value) <= max_json_bytes {
        return value.to_string();
    }
    if max_json_bytes < ELLIPSIS_JSON_BYTES {
        return String::new();
    }
    let budget = max_json_bytes - ELLIPSIS_JSON_BYTES;
    let graphemes: Vec<&str> = value.graphemes(true).collect();
    let mut used = 0usize;
    let mut fit = 0usize;
    for g in &graphemes {
        let g_len = json_escaped_len(g);
        if used + g_len > budget {
            break;
        }
        used += g_len;
        fit += 1;
    }
    let cut = if fit < graphemes.len() && graphemes[fit] == " " {
        fit
    } else {
        match graphemes[..fit].iter().rposition(|g| *g == " ") {
            Some(idx) if idx >= fit / 2 && idx > 0 => idx,
            _ => fit,
        }
    };
    let mut out = String::with_capacity(
        graphemes[..cut].iter().map(|g| g.len()).sum::<usize>() + ELLIPSIS.len(),
    );
    for g in &graphemes[..cut] {
        out.push_str(g);
    }
    out.push_str(ELLIPSIS);
    out
}

/// Like `truncate_to_json_bytes`, preserving surrounding curly quotation marks
/// (`“...”`) for liked/reposted post previews when space allows.
pub(super) fn truncate_body_preserving_quotes(value: &str, max_json_bytes: usize) -> String {
    if json_escaped_len(value) <= max_json_bytes {
        return value.to_string();
    }
    if let Some(inner) = value
        .strip_prefix('\u{201C}')
        .and_then(|s| s.strip_suffix('\u{201D}'))
    {
        const QUOTE_WRAP_BYTES: usize = '\u{201C}'.len_utf8() + '\u{201D}'.len_utf8();
        if max_json_bytes >= QUOTE_WRAP_BYTES + ELLIPSIS_JSON_BYTES {
            let cut = truncate_to_json_bytes(inner, max_json_bytes - QUOTE_WRAP_BYTES);
            return format!("\u{201C}{cut}\u{201D}");
        }
    }
    truncate_to_json_bytes(value, max_json_bytes)
}

pub(super) fn safe_fallback_body(notification: &ApnsNotification) -> &'static str {
    if notification.custom_data.get("type").map(String::as_str) == Some("chat_message") {
        return "New message";
    }
    match notification.custom_data.get("reason").map(String::as_str) {
        Some("like") => "Liked your post",
        Some("via_like") => "Liked your repost",
        Some("repost") => "Reposted your post",
        Some("via_repost") => "Reposted your repost",
        Some("follow") => "Followed you",
        Some("reply") => "Replied to you",
        Some("mention") => "Mentioned you",
        Some("quote") => "Quoted your post",
        Some("activity_post") => "Posted",
        Some("activity_reply") => "Replied",
        _ => "New notification",
    }
}

fn serialized_payload_len(payload: &NotificationPayload<'_>) -> Result<usize> {
    Ok(serde_json::to_vec(payload)?.len())
}

fn fit_payload_to_apns_limit(
    payload: &mut NotificationPayload<'_>,
    notification: &ApnsNotification,
) -> Result<()> {
    let mut current_len = serialized_payload_len(payload)?;
    if current_len <= APNS_MAX_PAYLOAD_BYTES {
        return Ok(());
    }

    // Stage 1: Shrink `body` (and synced `messageText` when present) on
    // grapheme boundaries down to `MIN_BODY_JSON_BYTES`.
    let body_json_len = json_escaped_len(&payload.aps.alert.body);
    if body_json_len > MIN_BODY_JSON_BYTES {
        let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
        let synced_message_text = payload.data.get("messageText").and_then(Value::as_str)
            == Some(payload.aps.alert.body.as_str());
        let copies = if synced_message_text { 2 } else { 1 };
        let needed_per_copy = excess.div_ceil(copies);
        let target = body_json_len
            .saturating_sub(needed_per_copy)
            .max(MIN_BODY_JSON_BYTES);
        if target < body_json_len {
            payload.aps.alert.body =
                truncate_body_preserving_quotes(&payload.aps.alert.body, target);
            if synced_message_text {
                payload.data.insert(
                    "messageText".to_string(),
                    Value::String(payload.aps.alert.body.clone()),
                );
            }
            current_len = serialized_payload_len(payload)?;
            if current_len <= APNS_MAX_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }

    // Stage 2: Shrink repeated actor labels (`actorLabel` and `title`) and
    // oversized `subtitle` on grapheme boundaries down to `MIN_LABEL_JSON_BYTES`.
    let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
    let title_json_len = json_escaped_len(&payload.aps.alert.title);
    let actor_label = payload
        .data
        .get("actorLabel")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(label) = actor_label {
        let label_json_len = json_escaped_len(&label);
        if label == payload.aps.alert.title && label_json_len > MIN_LABEL_JSON_BYTES {
            let needed_per_copy = excess.div_ceil(2);
            let target = label_json_len
                .saturating_sub(needed_per_copy)
                .max(MIN_LABEL_JSON_BYTES);
            if target < label_json_len {
                let shrunk = truncate_to_json_bytes(&label, target);
                payload.aps.alert.title = shrunk.clone();
                payload
                    .data
                    .insert("actorLabel".to_string(), Value::String(shrunk));
                current_len = serialized_payload_len(payload)?;
                if current_len <= APNS_MAX_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        } else {
            if label_json_len > MIN_LABEL_JSON_BYTES {
                let target = label_json_len
                    .saturating_sub(excess)
                    .max(MIN_LABEL_JSON_BYTES);
                if target < label_json_len {
                    let shrunk = truncate_to_json_bytes(&label, target);
                    payload
                        .data
                        .insert("actorLabel".to_string(), Value::String(shrunk));
                    current_len = serialized_payload_len(payload)?;
                    if current_len <= APNS_MAX_PAYLOAD_BYTES {
                        return Ok(());
                    }
                }
            }
            let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
            if title_json_len > MIN_LABEL_JSON_BYTES {
                let target = title_json_len
                    .saturating_sub(excess)
                    .max(MIN_LABEL_JSON_BYTES);
                if target < title_json_len {
                    payload.aps.alert.title =
                        truncate_to_json_bytes(&payload.aps.alert.title, target);
                    current_len = serialized_payload_len(payload)?;
                    if current_len <= APNS_MAX_PAYLOAD_BYTES {
                        return Ok(());
                    }
                }
            }
        }
    } else if title_json_len > MIN_LABEL_JSON_BYTES {
        let target = title_json_len
            .saturating_sub(excess)
            .max(MIN_LABEL_JSON_BYTES);
        if target < title_json_len {
            payload.aps.alert.title = truncate_to_json_bytes(&payload.aps.alert.title, target);
            current_len = serialized_payload_len(payload)?;
            if current_len <= APNS_MAX_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }
    if let Some(subtitle) = payload.aps.alert.subtitle.as_deref() {
        let sub_len = json_escaped_len(subtitle);
        if sub_len > MIN_LABEL_JSON_BYTES {
            let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
            let target = sub_len.saturating_sub(excess).max(MIN_LABEL_JSON_BYTES);
            if target < sub_len {
                payload.aps.alert.subtitle = Some(truncate_to_json_bytes(subtitle, target));
                current_len = serialized_payload_len(payload)?;
                if current_len <= APNS_MAX_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }

    // Stage 3: Drop optional or redundant custom metadata keys in priority order.
    for key in OPTIONAL_DATA_KEYS {
        if payload.data.remove(*key).is_some() {
            current_len = serialized_payload_len(payload)?;
            if current_len <= APNS_MAX_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }

    // Stage 4: Shrink visible alert copy further and omit `subtitle` if needed.
    let body_json_len = json_escaped_len(&payload.aps.alert.body);
    if body_json_len > ELLIPSIS_JSON_BYTES {
        let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
        let target = body_json_len
            .saturating_sub(excess)
            .max(ELLIPSIS_JSON_BYTES);
        if target < body_json_len {
            payload.aps.alert.body =
                truncate_body_preserving_quotes(&payload.aps.alert.body, target);
            current_len = serialized_payload_len(payload)?;
            if current_len <= APNS_MAX_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }
    let title_json_len = json_escaped_len(&payload.aps.alert.title);
    if title_json_len > ELLIPSIS_JSON_BYTES {
        let excess = current_len - APNS_MAX_PAYLOAD_BYTES;
        let target = title_json_len
            .saturating_sub(excess)
            .max(ELLIPSIS_JSON_BYTES);
        if target < title_json_len {
            payload.aps.alert.title = truncate_to_json_bytes(&payload.aps.alert.title, target);
            current_len = serialized_payload_len(payload)?;
            if current_len <= APNS_MAX_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }
    if payload.aps.alert.subtitle.take().is_some() {
        current_len = serialized_payload_len(payload)?;
        if current_len <= APNS_MAX_PAYLOAD_BYTES {
            return Ok(());
        }
    }

    // Stage 5: Safe reduced payload fallback. Drop non-core custom metadata,
    // substitute short safe alert copy, and trim oversized routing fields if
    // necessary so the serialized payload never exceeds `APNS_MAX_PAYLOAD_BYTES`.
    let non_core_keys: Vec<String> = payload
        .data
        .keys()
        .filter(|k| !CORE_DATA_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    for key in non_core_keys {
        payload.data.remove(&key);
    }
    payload.aps.alert.title = "Catbird".to_string();
    payload.aps.alert.subtitle = None;
    payload.aps.alert.body = safe_fallback_body(notification).to_string();
    current_len = serialized_payload_len(payload)?;
    if current_len <= APNS_MAX_PAYLOAD_BYTES {
        return Ok(());
    }

    if payload.aps.thread_id.take().is_some() {
        current_len = serialized_payload_len(payload)?;
        if current_len <= APNS_MAX_PAYLOAD_BYTES {
            return Ok(());
        }
    }

    while current_len > APNS_MAX_PAYLOAD_BYTES {
        let Some(largest_key) = payload
            .data
            .iter()
            .max_by_key(|(k, v)| k.len() + serde_json::to_string(v).map_or(0, |s| s.len()))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        payload.data.remove(&largest_key);
        current_len = serialized_payload_len(payload)?;
    }

    ensure!(
        current_len <= APNS_MAX_PAYLOAD_BYTES,
        "APNs payload exceeds {APNS_MAX_PAYLOAD_BYTES}-byte limit ({current_len} bytes)"
    );
    Ok(())
}

/// The bird's call for this kind of push: a sound file bundled with the app
/// (Catbird `Core/Settings/PushNotificationSound.swift`; keep the two lists the
/// same). iOS plays its default sound when the installed build does not have
/// the named file, so builds older than the sounds are unaffected.
fn sound_for(notification: &ApnsNotification) -> &'static str {
    if notification.custom_data.get("type").map(String::as_str) == Some("chat_message") {
        return "bird-notify-message.wav";
    }
    match notification.custom_data.get("reason").map(String::as_str) {
        Some("like" | "via_like") => "bird-notify-like.wav",
        Some("repost" | "via_repost") => "bird-notify-repost.wav",
        Some("follow") => "bird-notify-follow.wav",
        Some("reply" | "mention" | "quote") => "bird-notify-reply.wav",
        // Someone the reader subscribed to posted or replied.
        Some("activity_post" | "activity_reply") => "bird-notify-post.wav",
        _ => "default",
    }
}

pub(super) fn build_payload<'a>(
    topic: &'a str,
    registration: &'a RegistrationRow,
    notification: &'a ApnsNotification,
) -> Result<NotificationPayload<'a>> {
    ensure!(
        registration.did == notification.user_did,
        "APNs notification recipient does not match device registration"
    );

    let category = notification.category.or_else(|| {
        (notification.custom_data.get("type").map(String::as_str) == Some("chat_message"))
            .then_some("CHAT_MESSAGE")
    });

    let delivery_id = notification
        .custom_data
        .get("pushDeliveryId")
        .map(String::as_str);
    if let Some(delivery_id) = delivery_id {
        uuid::Uuid::parse_str(delivery_id).context("Invalid APNs delivery identifier")?;
    }
    let collapse_id = notification.collapse_id.as_deref().or(delivery_id);
    let options = ApnsRequestOptions {
        apns_topic: Some(topic),
        apns_priority: Some(ApnsPriority::High),
        // Engagement rollups share a deterministic <=64-byte collapse key;
        // all other deliveries reuse the per-device UUID for retry safety.
        apns_collapse_id: collapse_id.map(ApnsCollapseId::new).transpose()?,
        apns_expiration: None,
        // Communication presentation is applied by the extension using
        // INSendMessageIntent; a visible message is still an alert push.
        apns_push_type: Some(ApnsPushType::Alert),
        apns_id: delivery_id,
    };

    let mut data = BTreeMap::new();
    for (key, value) in &notification.custom_data {
        ensure!(key != "aps", "APNs custom data cannot replace aps");
        data.insert(key.clone(), Value::String(value.clone()));
    }
    if let Some(ref thread_id) = notification.thread_id {
        // Preserve the existing custom field for older consumers as well.
        data.insert("thread-id".to_string(), Value::String(thread_id.clone()));
    }

    let mut payload = NotificationPayload {
        options,
        device_token: &registration.device_token,
        aps: NotificationAps {
            alert: AlertPayload {
                title: notification.title.clone(),
                subtitle: notification
                    .subtitle
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                body: notification.body.clone(),
            },
            sound: sound_for(notification),
            category,
            mutable_content: notification.mutable_content.then_some(1),
            thread_id: notification.thread_id.clone(),
            interruption_level: notification.interruption_level,
        },
        data,
    };

    fit_payload_to_apns_limit(&mut payload, notification)?;
    Ok(payload)
}

#[async_trait::async_trait]
pub trait ApnsSender: Send + Sync {
    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<&'static str>;
}

/// The two APNs environments. Sandbox tokens (Xcode debug builds) and
/// production tokens (TestFlight/App Store builds) are not interchangeable —
/// each device token is only valid against the endpoint matching how the app
/// was signed/installed.
const ENV_PRODUCTION: &str = "production";
const ENV_SANDBOX: &str = "sandbox";

/// Picks which APNs environment to try first for a registration.
///
/// If we've previously learned (or the client told us) which environment a
/// device token belongs to, use that. Otherwise fall back to the configured
/// default (`ApnsConfig.production`: true tries production first).
pub fn first_try_env(registration_env: Option<&str>, default_production: bool) -> &'static str {
    match registration_env {
        Some(ENV_SANDBOX) => ENV_SANDBOX,
        Some(ENV_PRODUCTION) => ENV_PRODUCTION,
        _ => {
            if default_production {
                ENV_PRODUCTION
            } else {
                ENV_SANDBOX
            }
        }
    }
}

/// The environment on the other side of the one just tried.
fn other_env(env: &str) -> &'static str {
    if env == ENV_PRODUCTION {
        ENV_SANDBOX
    } else {
        ENV_PRODUCTION
    }
}

fn is_bad_device_token(err: &ApnsError) -> bool {
    matches!(
        err,
        ApnsError::ResponseError(response)
            if response
                .error
                .as_ref()
                .map(|body| body.reason == ApnsErrorReason::BadDeviceToken)
                .unwrap_or(false)
    )
}

#[derive(Clone)]
pub struct ApnsDelivery {
    production_client: Arc<ApnsClient>,
    sandbox_client: Arc<ApnsClient>,
    topic: String,
    default_production: bool,
}

impl ApnsDelivery {
    pub fn new(config: &ApnsConfig) -> Result<Option<Self>> {
        if !config.enabled {
            tracing::warn!("APNs delivery is disabled by configuration; all Nest push delivery will stay disabled");
            return Ok(None);
        }

        let (Some(key_path), Some(key_id), Some(team_id), Some(topic)) = (
            config.key_path.as_deref(),
            config.key_id.as_deref(),
            config.team_id.as_deref(),
            config.topic.as_deref(),
        ) else {
            tracing::warn!("APNs delivery is not configured; push worker will stay disabled");
            return Ok(None);
        };

        let key_path = Path::new(key_path);
        // Both endpoints share the same ES256 JWT signer and HTTP/2 client pool —
        // APNs auth tokens aren't endpoint-specific, only which host we POST to.
        let signer = Arc::new(ApnsJwtSigner::from_key_file(key_path, key_id, team_id)?);
        let http_client = build_apns_http_client().context("Failed to build APNs HTTP/2 client")?;

        let production_client = ApnsClient::new(
            http_client.clone(),
            Arc::clone(&signer),
            ApnsEndpoint::Production,
        );
        let sandbox_client = ApnsClient::new(http_client, signer, ApnsEndpoint::Sandbox);

        Ok(Some(Self {
            production_client: Arc::new(production_client),
            sandbox_client: Arc::new(sandbox_client),
            topic: topic.to_string(),
            default_production: config.production,
        }))
    }

    fn client_for(&self, env: &str) -> &ApnsClient {
        if env == ENV_PRODUCTION {
            &self.production_client
        } else {
            &self.sandbox_client
        }
    }

    /// Sends a notification to a device, trying the environment recorded on
    /// the registration (or the configured default if unknown) first.
    ///
    /// If APNs rejects the token with `BadDeviceToken` — which happens when a
    /// sandbox token is sent to the production endpoint or vice versa — the
    /// notification is retried once against the other environment. If that
    /// also fails, its error is returned. A second `BadDeviceToken` permits
    /// token deactivation, an explicit transient rejection permits bounded
    /// retry, and a lost/failed response remains an ambiguous held delivery.
    ///
    /// Returns the APNs environment ("production" or "sandbox") that
    /// successfully delivered the notification, so callers can persist a
    /// learned environment when it differs from what's on file.
    pub async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<&'static str> {
        let payload = build_payload(&self.topic, registration, notification)?;
        let body_json = payload.to_json_string()?;

        let first_env = first_try_env(
            registration.apns_environment.as_deref(),
            self.default_production,
        );

        match self
            .client_for(first_env)
            .send_raw(payload.device_token, &payload.options, body_json.clone())
            .await
        {
            Ok(_) => Ok(first_env),
            Err(err) if is_bad_device_token(&err) => {
                let second_env = other_env(first_env);
                tracing::info!(
                    did = %registration.did,
                    first_env,
                    second_env,
                    "APNs BadDeviceToken on first attempt; retrying on other environment"
                );
                match self
                    .client_for(second_env)
                    .send_raw(payload.device_token, &payload.options, body_json)
                    .await
                {
                    Ok(_) => Ok(second_env),
                    Err(second_err) => {
                        // BadDeviceToken on both endpoints means the token is
                        // genuinely invalid, not just aimed at the wrong
                        // environment. Preserve the SECOND error: substituting
                        // the first BadDeviceToken for a second transport error
                        // would discard an ambiguous possible acceptance.
                        Err(anyhow::Error::new(second_err))
                    }
                }
            }
            Err(err) => Err(anyhow::Error::new(err)),
        }
    }
}

#[async_trait::async_trait]
impl ApnsSender for ApnsDelivery {
    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<&'static str> {
        self.send(registration, notification).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use p256::{
        ecdsa::{
            signature::{Signer, Verifier},
            SigningKey, VerifyingKey,
        },
        pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
        SecretKey,
    };
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::collections::VecDeque;
    use std::sync::OnceLock;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    struct TestTlsMaterial {
        ca_cert_der: Vec<u8>,
        server_cert_der: Vec<u8>,
        server_key_pkcs8_der: Vec<u8>,
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 5 + content.len());
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x31, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(0x00); // zero unused bits
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName)
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0c, cn.as_bytes()); // UTF8String
        let atv = der_seq(&[&oid_cn, &val]);
        let rdn = der_set(&[&atv]);
        der_seq(&[&rdn])
    }

    fn der_ext(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let oid = der_tlv(0x06, oid_bytes);
        let octet = der_tlv(0x04, value);
        if critical {
            let crit = der_tlv(0x01, &[0xff]);
            der_seq(&[&oid, &crit, &octet])
        } else {
            der_seq(&[&oid, &octet])
        }
    }

    fn sign_x509_v3_p256(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_spki_der: &[u8],
        extensions: &[Vec<u8>],
        issuer_key: &SigningKey,
    ) -> Vec<u8> {
        // [0] EXPLICIT INTEGER 2 (v3)
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial_num = der_tlv(0x02, &[serial]);
        // ecdsa-with-SHA256: OID 1.2.840.10045.4.3.2
        let sig_alg = der_seq(&[&der_tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        )]);
        let issuer = der_cn_name(issuer_cn);
        // UTCTime 2020-01-01 .. GeneralizedTime 2099-01-01
        let not_before = der_tlv(0x17, b"200101000000Z");
        let not_after = der_tlv(0x18, b"20990101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let subject = der_cn_name(subject_cn);

        let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let exts_seq = der_seq(&ext_refs);
        let exts_explicit = der_tlv(0xa3, &exts_seq);

        let tbs = der_seq(&[
            &version,
            &serial_num,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            subject_spki_der,
            &exts_explicit,
        ]);

        let sig: p256::ecdsa::DerSignature = issuer_key.sign(&tbs);
        let sig_bits = der_bit_string(sig.as_bytes());
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }

    // Generates an ephemeral test-only P-256 loopback CA + server leaf
    // certificate (SAN: IP:127.0.0.1, DNS:localhost, valid 2020-2099) at
    // runtime so no private key material is committed to the repository.
    fn test_tls_material() -> &'static TestTlsMaterial {
        static MATERIAL: OnceLock<TestTlsMaterial> = OnceLock::new();
        MATERIAL.get_or_init(|| {
            let ca_secret = SecretKey::random(&mut rand::thread_rng());
            let ca_signing = SigningKey::from(&ca_secret);
            let ca_spki = ca_secret
                .public_key()
                .to_public_key_der()
                .expect("encode test CA SPKI");

            let ca_cn = "Catbird APNs Test Root CA";
            // basicConstraints (2.5.29.19): CA=TRUE
            let ca_bc = der_ext(
                &[0x55, 0x1d, 0x13],
                true,
                &der_seq(&[&der_tlv(0x01, &[0xff])]),
            );
            // keyUsage (2.5.29.15): keyCertSign (bit 5) | cRLSign (bit 6) => 0x06, 1 unused bit
            let ca_ku = der_ext(&[0x55, 0x1d, 0x0f], true, &der_tlv(0x03, &[0x01, 0x06]));
            let ca_cert_der = sign_x509_v3_p256(
                1,
                ca_cn,
                ca_cn,
                ca_spki.as_bytes(),
                &[ca_bc, ca_ku],
                &ca_signing,
            );

            let server_secret = SecretKey::random(&mut rand::thread_rng());
            let server_spki = server_secret
                .public_key()
                .to_public_key_der()
                .expect("encode test server SPKI");
            let server_key_pkcs8_der = server_secret
                .to_pkcs8_der()
                .expect("encode test server PKCS#8")
                .as_bytes()
                .to_vec();

            // basicConstraints (2.5.29.19): CA=FALSE
            let leaf_bc = der_ext(&[0x55, 0x1d, 0x13], true, &der_seq(&[]));
            // keyUsage (2.5.29.15): digitalSignature (bit 0) => 0x80, 7 unused bits
            let leaf_ku = der_ext(&[0x55, 0x1d, 0x0f], true, &der_tlv(0x03, &[0x07, 0x80]));
            // extKeyUsage (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
            let leaf_eku = der_ext(
                &[0x55, 0x1d, 0x25],
                false,
                &der_seq(&[&der_tlv(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
                )]),
            );
            // subjectAltName (2.5.29.17): IP 127.0.0.1 ([7]) + DNS localhost ([2])
            let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
            let san_dns = der_tlv(0x82, b"localhost");
            let leaf_san = der_ext(&[0x55, 0x1d, 0x11], false, &der_seq(&[&san_ip, &san_dns]));

            let server_cert_der = sign_x509_v3_p256(
                2,
                ca_cn,
                "127.0.0.1",
                server_spki.as_bytes(),
                &[leaf_bc, leaf_ku, leaf_eku, leaf_san],
                &ca_signing,
            );

            TestTlsMaterial {
                ca_cert_der,
                server_cert_der,
                server_key_pkcs8_der,
            }
        })
    }

    #[derive(Debug, Clone)]
    struct RecordedH2Request {
        method: http::Method,
        path: String,
        version: http::Version,
        headers: http::HeaderMap,
        body: Bytes,
        tls_version: Option<rustls_pq::ProtocolVersion>,
        alpn: Option<Vec<u8>>,
    }

    #[derive(Clone)]
    struct ScriptedH2Response {
        status: u16,
        apns_id: Option<&'static str>,
        body: String,
    }

    struct LocalH2ApnsFixture {
        base_url: String,
        recorded: Arc<Mutex<Vec<RecordedH2Request>>>,
        headers_received: Arc<tokio::sync::Notify>,
        server_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for LocalH2ApnsFixture {
        fn drop(&mut self) {
            self.server_task.abort();
        }
    }

    impl LocalH2ApnsFixture {
        async fn start(responses: Vec<ScriptedH2Response>) -> Self {
            let material = test_tls_material();
            let server_cert = CertificateDer::from(material.server_cert_der.clone());
            let ca_cert = CertificateDer::from(material.ca_cert_der.clone());
            let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                material.server_key_pkcs8_der.clone(),
            ));

            let mut tls_config = rustls_pq::ServerConfig::builder_with_provider(Arc::new(
                rustls_pq::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls_pq::version::TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert, ca_cert], server_key)
            .expect("valid test server cert chain");
            tls_config.alpn_protocols = vec![b"h2".to_vec()];

            let acceptor = TlsAcceptor::from(Arc::new(tls_config));
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback H2 fixture");
            let port = listener.local_addr().expect("local addr").port();
            let recorded = Arc::new(Mutex::new(Vec::new()));
            let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
            let recorded_clone = Arc::clone(&recorded);
            let headers_received = Arc::new(tokio::sync::Notify::new());
            let accepted = Arc::clone(&headers_received);

            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let recorded = Arc::clone(&recorded_clone);
                    let queue = Arc::clone(&queue);
                    let accepted = Arc::clone(&accepted);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let (_, server_conn) = tls_stream.get_ref();
                        let tls_version = server_conn.protocol_version();
                        let alpn = server_conn.alpn_protocol().map(|p| p.to_vec());

                        let Ok(mut conn) = h2::server::handshake(tls_stream).await else {
                            return;
                        };
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            accepted.notify_one();
                            let next =
                                queue
                                    .lock()
                                    .unwrap()
                                    .pop_front()
                                    .unwrap_or(ScriptedH2Response {
                                        status: 500,
                                        apns_id: None,
                                        body: r#"{"reason":"InternalServerError"}"#.to_string(),
                                    });
                            // h2 advances the connection when accept is polled. Read the
                            // stream separately so later DATA frames can make progress.
                            let recorded = Arc::clone(&recorded);
                            let alpn = alpn.clone();
                            tokio::spawn(async move {
                                let (parts, mut body_stream) = request.into_parts();
                                let mut body = Vec::new();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    body.extend_from_slice(&chunk);
                                    let _ =
                                        body_stream.flow_control().release_capacity(chunk.len());
                                }
                                recorded.lock().unwrap().push(RecordedH2Request {
                                    method: parts.method,
                                    path: parts.uri.path().to_string(),
                                    version: parts.version,
                                    headers: parts.headers,
                                    body: Bytes::from(body),
                                    tls_version,
                                    alpn,
                                });

                                let mut builder = http::Response::builder().status(next.status);
                                if let Some(id) = next.apns_id {
                                    builder = builder.header("apns-id", id);
                                }
                                let response = builder.body(()).unwrap();
                                let end_of_stream = next.body.is_empty();
                                if let Ok(mut send_stream) =
                                    respond.send_response(response, end_of_stream)
                                {
                                    if !end_of_stream {
                                        let _ = send_stream.send_data(Bytes::from(next.body), true);
                                    }
                                }
                            });
                        }
                    });
                }
            });

            Self {
                base_url: format!("https://127.0.0.1:{port}"),
                recorded,
                headers_received,
                server_task,
            }
        }

        fn recorded_requests(&self) -> Vec<RecordedH2Request> {
            self.recorded.lock().unwrap().clone()
        }
    }

    fn build_test_production_apns_http_client() -> reqwest::Client {
        let ca_cert = reqwest::Certificate::from_der(&test_tls_material().ca_cert_der)
            .expect("parse test CA DER");
        apns_http_client_builder()
            .tls_certs_only([ca_cert])
            .build()
            .expect("production APNs HTTP/2 builder with test CA should build")
    }

    fn registration() -> RegistrationRow {
        RegistrationRow {
            id: uuid::Uuid::nil(),
            did: "did:plc:recipient".to_string(),
            device_token: "test-device-token".to_string(),
            platform: "ios".to_string(),
            app_id: "blue.catbird".to_string(),
            service_did: None,
            age_restricted: false,
            is_active: true,
            apns_environment: Some(ENV_PRODUCTION.to_string()),
        }
    }

    fn chat_notification() -> ApnsNotification {
        ApnsNotification {
            title: "New Message".to_string(),
            subtitle: None,
            body: "You have a new message".to_string(),
            user_did: "did:plc:recipient".to_string(),
            custom_data: HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), "did:plc:recipient".to_string()),
                ("senderDid".to_string(), "did:plc:sender".to_string()),
                ("convoId".to_string(), "conversation-1".to_string()),
                ("messageId".to_string(), "message-1".to_string()),
                (
                    "pushDeliveryId".to_string(),
                    "ca896c16-a404-47b0-842c-90fb5aefc5ce".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("chat:account-hash:conversation-1".to_string()),
            interruption_level: None,
            collapse_id: None,
            category: Some("CHAT_MESSAGE"),
        }
    }

    fn test_p256_pem_and_verifying_key() -> (String, VerifyingKey) {
        let secret = SecretKey::random(&mut rand::rngs::OsRng);
        let verifying = VerifyingKey::from(&SigningKey::from(&secret));
        let pem = secret
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode test PKCS#8 PEM")
            .to_string();
        (pem, verifying)
    }

    #[test]
    fn chat_payload_uses_visible_alert_headers_and_standard_aps_fields() {
        let registration = registration();
        let notification = chat_notification();
        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        let options = &payload.options;
        assert_eq!(options.apns_push_type, Some(ApnsPushType::Alert));
        assert_eq!(options.apns_push_type.unwrap().to_string(), "alert");
        assert_eq!(options.apns_priority.as_ref().unwrap().to_string(), "10");
        assert_eq!(options.apns_topic, Some("blue.catbird"));

        let json: Value = serde_json::from_str(&payload.to_json_string().unwrap()).unwrap();
        assert_eq!(
            json["aps"],
            serde_json::json!({
                "alert": { "title": "New Message", "body": "You have a new message" },
                "sound": "bird-notify-message.wav",
                "category": "CHAT_MESSAGE",
                "mutable-content": 1,
                "thread-id": "chat:account-hash:conversation-1"
            })
        );
        assert_eq!(json["type"], "chat_message");
        assert_eq!(json["recipientDid"], "did:plc:recipient");
        assert_eq!(json["senderDid"], "did:plc:sender");
        assert_eq!(json["convoId"], "conversation-1");
        assert_eq!(json["messageId"], "message-1");
        assert_eq!(json["thread-id"], json["aps"]["thread-id"]);
        assert!(json.get("messageText").is_none());
        assert!(json.get("device_token").is_none());
        assert!(json.get("options").is_none());
    }

    #[test]
    fn message_delivery_id_survives_retries_without_collapsing_the_conversation() {
        let registration = registration();
        let notification = chat_notification();
        let first = build_payload("blue.catbird", &registration, &notification).unwrap();
        let retry = build_payload("blue.catbird", &registration, &notification).unwrap();
        assert_eq!(first.options.apns_id, retry.options.apns_id);
        assert_eq!(
            first.options.apns_id,
            Some("ca896c16-a404-47b0-842c-90fb5aefc5ce")
        );
        assert_eq!(
            first.options.apns_collapse_id.as_ref().unwrap().value,
            first.options.apns_id.unwrap()
        );

        let mut next_message = notification.clone();
        next_message.custom_data.insert(
            "pushDeliveryId".to_string(),
            "16b2d004-4027-41ba-8d7b-590d619a95ba".to_string(),
        );
        next_message
            .custom_data
            .insert("messageId".to_string(), "message-2".to_string());
        let next = build_payload("blue.catbird", &registration, &next_message).unwrap();
        assert_eq!(first.aps.thread_id, next.aps.thread_id);
        assert_ne!(
            first.options.apns_collapse_id.unwrap().value,
            next.options.apns_collapse_id.unwrap().value
        );
    }

    #[test]
    fn social_alert_keeps_existing_presentation_and_no_chat_category() {
        let registration = registration();
        let notification = ApnsNotification {
            title: "New like".to_string(),
            subtitle: None,
            body: "Someone liked your post".to_string(),
            user_did: registration.did.clone(),
            custom_data: HashMap::from([("reason".to_string(), "like".to_string())]),
            mutable_content: false,
            thread_id: None,
            interruption_level: None,
            collapse_id: None,
            category: None,
        };
        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        assert_eq!(payload.options.apns_push_type, Some(ApnsPushType::Alert));
        assert!(payload.options.apns_id.is_none());
        assert!(payload.options.apns_collapse_id.is_none());
        let json = serde_json::to_value(payload).unwrap();
        assert_eq!(json["aps"]["alert"]["body"], "Someone liked your post");
        assert_eq!(json["aps"]["sound"], "bird-notify-like.wav");
        assert!(json["aps"].get("category").is_none());
        assert!(json["aps"].get("thread-id").is_none());
        assert_ne!(json["aps"]["mutable-content"], 1);
    }

    #[test]
    fn each_kind_of_push_names_its_own_bird_call() {
        let sound = |key: &str, value: &str| {
            let registration = registration();
            let notification = ApnsNotification {
                title: "Title".to_string(),
                subtitle: None,
                body: "Body".to_string(),
                user_did: registration.did.clone(),
                custom_data: HashMap::from([(key.to_string(), value.to_string())]),
                mutable_content: false,
                thread_id: None,
                interruption_level: None,
                collapse_id: None,
                category: None,
            };
            let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
            serde_json::to_value(payload).unwrap()["aps"]["sound"]
                .as_str()
                .unwrap()
                .to_string()
        };

        // The names are files in the app bundle; Catbird's PushNotificationSoundTests
        // holds the same list.
        for (reason, expected) in [
            ("like", "bird-notify-like.wav"),
            ("via_like", "bird-notify-like.wav"),
            ("repost", "bird-notify-repost.wav"),
            ("via_repost", "bird-notify-repost.wav"),
            ("follow", "bird-notify-follow.wav"),
            ("reply", "bird-notify-reply.wav"),
            ("mention", "bird-notify-reply.wav"),
            ("quote", "bird-notify-reply.wav"),
            ("activity_post", "bird-notify-post.wav"),
            ("activity_reply", "bird-notify-post.wav"),
        ] {
            assert_eq!(sound("reason", reason), expected, "{reason}");
        }
        assert_eq!(sound("type", "chat_message"), "bird-notify-message.wav");
        // A kind this table does not know keeps the system sound.
        assert_eq!(sound("reason", "starterpack-joined"), "default");
    }

    #[test]
    fn recipient_mismatch_is_rejected_before_sending() {
        let mut registration = registration();
        registration.did = "did:plc:different-account".to_string();
        let error = build_payload("blue.catbird", &registration, &chat_notification()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "APNs notification recipient does not match device registration"
        );
    }

    #[test]
    fn invalid_delivery_id_and_reserved_aps_are_rejected() {
        let registration = registration();
        let mut notification = chat_notification();
        notification
            .custom_data
            .insert("pushDeliveryId".to_string(), "not-a-uuid".to_string());
        assert!(build_payload("blue.catbird", &registration, &notification).is_err());
        notification.custom_data.remove("pushDeliveryId");
        notification
            .custom_data
            .insert("aps".to_string(), "override".to_string());
        assert!(build_payload("blue.catbird", &registration, &notification).is_err());
    }

    #[test]
    fn disabled_apns_skips_configured_credentials() {
        let config: ApnsConfig = serde_json::from_value(serde_json::json!({
            "enabled": false,
            "key_path": "/dev/null/nest-apns-disabled-test.p8",
            "key_id": "test-key",
            "team_id": "test-team",
            "topic": "blue.catbird"
        }))
        .unwrap();

        match ApnsDelivery::new(&config) {
            Ok(None) => {}
            Ok(Some(_)) => panic!("disabled APNs must not create a delivery client"),
            Err(err) => panic!("disabled APNs must not read configured credentials: {err}"),
        }
    }

    #[test]
    fn enabled_apns_still_validates_configured_credentials() {
        let config: ApnsConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "key_path": "/dev/null/nest-apns-enabled-test.p8",
            "key_id": "test-key",
            "team_id": "test-team",
            "topic": "blue.catbird"
        }))
        .unwrap();

        assert!(ApnsDelivery::new(&config).is_err());
    }

    #[test]
    fn first_try_env_prefers_known_registration_env() {
        assert_eq!(first_try_env(Some(ENV_SANDBOX), true), ENV_SANDBOX);
        assert_eq!(first_try_env(Some(ENV_PRODUCTION), false), ENV_PRODUCTION);
    }

    #[test]
    fn first_try_env_falls_back_to_configured_default_when_unknown() {
        assert_eq!(first_try_env(None, true), ENV_PRODUCTION);
        assert_eq!(first_try_env(None, false), ENV_SANDBOX);
    }

    #[test]
    fn first_try_env_falls_back_to_configured_default_on_unrecognized_value() {
        assert_eq!(first_try_env(Some("bogus"), true), ENV_PRODUCTION);
        assert_eq!(first_try_env(Some("bogus"), false), ENV_SANDBOX);
    }

    #[test]
    fn other_env_flips() {
        assert_eq!(other_env(ENV_PRODUCTION), ENV_SANDBOX);
        assert_eq!(other_env(ENV_SANDBOX), ENV_PRODUCTION);
    }

    #[test]
    fn is_bad_device_token_matches_response_error_reason() {
        let bad_token_err = ApnsError::ResponseError(ApnsResponse {
            error: Some(ApnsErrorBody {
                reason: ApnsErrorReason::BadDeviceToken,
                timestamp: None,
            }),
            apns_id: None,
            code: 400,
        });
        assert!(is_bad_device_token(&bad_token_err));

        let unregistered_err = ApnsError::ResponseError(ApnsResponse {
            error: Some(ApnsErrorBody {
                reason: ApnsErrorReason::Unregistered,
                timestamp: None,
            }),
            apns_id: None,
            code: 410,
        });
        assert!(!is_bad_device_token(&unregistered_err));
    }

    #[test]
    fn social_payload_serializes_subtitle_interruption_level_thread_id_and_collapse_id() {
        let registration = registration();
        let notification = ApnsNotification {
            title: "Robin liked your post".to_string(),
            subtitle: Some("Your post".to_string()),
            body: "\u{201C}hello world\u{201D}".to_string(),
            user_did: registration.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "like".to_string()),
                ("recipientDid".to_string(), registration.did.clone()),
                (
                    "pushDeliveryId".to_string(),
                    "ca896c16-a404-47b0-842c-90fb5aefc5ce".to_string(),
                ),
            ]),
            mutable_content: false,
            thread_id: Some("likes:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("passive"),
            collapse_id: Some("like:0123456789abcdef:0123456789abcdef01234567".to_string()),
            category: None,
        };
        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        assert_eq!(
            payload.options.apns_id,
            Some("ca896c16-a404-47b0-842c-90fb5aefc5ce")
        );
        assert_eq!(
            payload.options.apns_collapse_id.as_ref().map(|c| c.value),
            Some("like:0123456789abcdef:0123456789abcdef01234567")
        );
        let json = serde_json::to_value(payload).unwrap();
        assert_eq!(json["aps"]["alert"]["title"], "Robin liked your post");
        assert_eq!(json["aps"]["alert"]["subtitle"], "Your post");
        assert_eq!(json["aps"]["alert"]["body"], "\u{201C}hello world\u{201D}");
        assert_eq!(json["aps"]["interruption-level"], "passive");
        assert_eq!(
            json["aps"]["thread-id"],
            "likes:0123456789abcdef:0123456789abcdef01234567"
        );
    }

    #[test]
    fn jwt_signer_produces_verifiable_es256_token_and_caches_within_window() {
        let (pem, verifying_key) = test_p256_pem_and_verifying_key();
        let signer = ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap();

        let token1 = signer.bearer_token().unwrap();
        let token2 = signer.bearer_token().unwrap();
        assert_eq!(
            token1, token2,
            "token should be cached within refresh window"
        );

        let parts: Vec<&str> = token1.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KEY1234567");

        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "TEAM123456");
        assert!(claims["iat"].as_u64().unwrap() > 1_700_000_000);

        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(
            sig_bytes.len(),
            64,
            "ES256 JWT signature must be 64-byte IEEE P1363"
        );
        let signature = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .expect("ES256 signature must verify");
    }

    #[tokio::test]
    async fn production_apns_request_path_uses_tls13_http2_and_valid_es256_jwt() {
        let prod_server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 200,
            apns_id: Some("ca896c16-a404-47b0-842c-90fb5aefc5ce"),
            body: String::new(),
        }])
        .await;
        let sandbox_server = LocalH2ApnsFixture::start(vec![]).await;

        let (pem, verifying_key) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let http_client = build_test_production_apns_http_client();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client.clone(),
                Arc::clone(&signer),
                prod_server.base_url.clone(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client,
                signer,
                sandbox_server.base_url.clone(),
            )),
            topic: "blue.catbird".to_string(),
            default_production: true,
        };

        let env = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect("production TLS 1.3 + HTTP/2 delivery should succeed");
        assert_eq!(env, ENV_PRODUCTION);

        let recorded = prod_server.recorded_requests();
        assert_eq!(recorded.len(), 1);
        assert!(sandbox_server.recorded_requests().is_empty());

        let req = &recorded[0];
        assert_eq!(req.tls_version, Some(rustls_pq::ProtocolVersion::TLSv1_3));
        assert_eq!(req.alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(req.version, http::Version::HTTP_2);
        assert_eq!(req.method, http::Method::POST);
        assert_eq!(req.path, "/3/device/test-device-token");
        assert_eq!(req.headers.get("apns-topic").unwrap(), "blue.catbird");
        assert_eq!(req.headers.get("apns-push-type").unwrap(), "alert");
        assert_eq!(req.headers.get("apns-priority").unwrap(), "10");
        assert_eq!(
            req.headers.get("apns-id").unwrap(),
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );
        assert_eq!(
            req.headers.get("apns-collapse-id").unwrap(),
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );
        assert_eq!(
            req.headers.get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        let auth = req
            .headers
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        let jwt = auth
            .strip_prefix("bearer ")
            .expect("authorization header must use bearer prefix");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let signature = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .expect("HTTP/2 bearer JWT must verify with P-256 key");

        let body_json: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body_json["aps"]["alert"]["title"], "New Message");
        assert_eq!(body_json["aps"]["alert"]["body"], "You have a new message");
        assert_eq!(body_json["type"], "chat_message");
    }

    #[tokio::test]
    async fn apns_fixture_reads_data_sent_after_request_headers() {
        let server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 200,
            apns_id: None,
            body: String::new(),
        }])
        .await;
        let headers_received = Arc::clone(&server.headers_received);
        let body = reqwest::Body::wrap_stream(futures_util::stream::once(async move {
            // Ensure DATA cannot arrive in the same read as the HEADERS frame.
            headers_received.notified().await;
            Ok::<_, std::io::Error>(Bytes::from_static(b"delayed body"))
        }));
        let request = build_test_production_apns_http_client()
            .post(format!("{}/3/device/fixture", server.base_url))
            .body(body);
        let response = tokio::time::timeout(Duration::from_secs(5), request.send())
            .await
            .expect("the HTTP/2 connection must keep accepting frames while awaiting DATA")
            .expect("loopback request");
        assert_eq!(response.status(), 200);
        let requests = server.recorded_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body.as_ref(), b"delayed body");
    }

    #[tokio::test]
    async fn bad_device_token_retries_on_other_environment_and_succeeds() {
        let prod_server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 400,
            apns_id: None,
            body: r#"{"reason":"BadDeviceToken"}"#.to_string(),
        }])
        .await;
        let sandbox_server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 200,
            apns_id: Some("ca896c16-a404-47b0-842c-90fb5aefc5ce"),
            body: String::new(),
        }])
        .await;

        let (pem, _) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let http_client = build_test_production_apns_http_client();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client.clone(),
                Arc::clone(&signer),
                prod_server.base_url.clone(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client,
                signer,
                sandbox_server.base_url.clone(),
            )),
            topic: "blue.catbird".to_string(),
            default_production: true,
        };

        let env = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect("sandbox fallback over TLS 1.3 + HTTP/2 should succeed");
        assert_eq!(env, ENV_SANDBOX);
        assert_eq!(prod_server.recorded_requests().len(), 1);
        assert_eq!(sandbox_server.recorded_requests().len(), 1);
        assert_eq!(
            sandbox_server.recorded_requests()[0].version,
            http::Version::HTTP_2
        );
    }

    #[tokio::test]
    async fn double_bad_device_token_returns_response_error_without_leaking_token() {
        let prod_server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 400,
            apns_id: None,
            body: r#"{"reason":"BadDeviceToken"}"#.to_string(),
        }])
        .await;
        let sandbox_server = LocalH2ApnsFixture::start(vec![ScriptedH2Response {
            status: 400,
            apns_id: None,
            body: r#"{"reason":"BadDeviceToken"}"#.to_string(),
        }])
        .await;

        let (pem, _) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let http_client = build_test_production_apns_http_client();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client.clone(),
                Arc::clone(&signer),
                prod_server.base_url.clone(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client,
                signer,
                sandbox_server.base_url.clone(),
            )),
            topic: "blue.catbird".to_string(),
            default_production: true,
        };

        let err = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect_err("both endpoints rejecting must fail");
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("test-device-token"));
        assert!(!rendered.contains("You have a new message"));
        let apns_err = err
            .downcast_ref::<ApnsError>()
            .expect("error should downcast to ApnsError");
        assert!(is_bad_device_token(apns_err));
    }

    #[tokio::test]
    async fn h2_fixture_preserves_delivery_classification_and_expired_jwt_invalidation() {
        let prod_server = LocalH2ApnsFixture::start(vec![
            ScriptedH2Response {
                status: 410,
                apns_id: Some("apns-unreg-1"),
                body: r#"{"reason":"Unregistered","timestamp":1700000000}"#.to_string(),
            },
            ScriptedH2Response {
                status: 503,
                apns_id: Some("apns-503-1"),
                body: r#"{"reason":"ServiceUnavailable"}"#.to_string(),
            },
            ScriptedH2Response {
                status: 403,
                apns_id: None,
                body: r#"{"reason":"ExpiredProviderToken"}"#.to_string(),
            },
            ScriptedH2Response {
                status: 200,
                apns_id: Some("apns-ok-after-refresh"),
                body: String::new(),
            },
        ])
        .await;
        let sandbox_server = LocalH2ApnsFixture::start(vec![]).await;

        let (pem, _) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let http_client = build_test_production_apns_http_client();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client.clone(),
                Arc::clone(&signer),
                prod_server.base_url.clone(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                http_client,
                Arc::clone(&signer),
                sandbox_server.base_url.clone(),
            )),
            topic: "blue.catbird".to_string(),
            default_production: true,
        };

        // 410 Unregistered must not fall back to sandbox and preserves reason + timestamp.
        let unreg_err = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect_err("410 Unregistered must fail");
        match unreg_err.downcast_ref::<ApnsError>() {
            Some(ApnsError::ResponseError(resp)) => {
                assert_eq!(resp.code, 410);
                assert_eq!(
                    resp.error.as_ref().map(|b| &b.reason),
                    Some(&ApnsErrorReason::Unregistered)
                );
                assert_eq!(
                    resp.error.as_ref().and_then(|b| b.timestamp),
                    Some(1_700_000_000)
                );
            }
            other => panic!("expected ResponseError(410 Unregistered), got {other:?}"),
        }

        // 503 ServiceUnavailable must not fall back to sandbox and preserves retryable status.
        let unavail_err = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect_err("503 ServiceUnavailable must fail");
        match unavail_err.downcast_ref::<ApnsError>() {
            Some(ApnsError::ResponseError(resp)) => {
                assert_eq!(resp.code, 503);
                assert_eq!(
                    resp.error.as_ref().map(|b| &b.reason),
                    Some(&ApnsErrorReason::ServiceUnavailable)
                );
            }
            other => panic!("expected ResponseError(503 ServiceUnavailable), got {other:?}"),
        }

        // 403 ExpiredProviderToken must invalidate the cached JWT so the next request re-signs.
        let expired_err = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect_err("403 ExpiredProviderToken must fail");
        match expired_err.downcast_ref::<ApnsError>() {
            Some(ApnsError::ResponseError(resp)) => {
                assert_eq!(resp.code, 403);
                assert_eq!(
                    resp.error.as_ref().map(|b| &b.reason),
                    Some(&ApnsErrorReason::ExpiredProviderToken)
                );
            }
            other => panic!("expected ResponseError(403 ExpiredProviderToken), got {other:?}"),
        }
        assert!(
            signer.cached.lock().unwrap().is_none(),
            "ExpiredProviderToken must clear cached JWT"
        );

        let env = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect("request after JWT invalidation should succeed");
        assert_eq!(env, ENV_PRODUCTION);
        assert!(
            signer.cached.lock().unwrap().is_some(),
            "subsequent request should cache a freshly signed JWT"
        );
        assert!(
            sandbox_server.recorded_requests().is_empty(),
            "non-BadDeviceToken rejections must not fall back to sandbox"
        );
        assert_eq!(prod_server.recorded_requests().len(), 4);
    }

    #[test]
    fn apns_http_client_builds_with_rustls_tls13_and_http2() {
        let _client = build_apns_http_client().expect("APNs HTTP/2 rustls client should build");
    }

    #[test]
    fn json_escaped_len_matches_serde_json() {
        let samples = [
            "",
            "plain ascii",
            "\"quotes\" and \\backslashes\\",
            "line1\nline2\r\ttab\x08\x0c",
            "\x00\x01\x02\x1b\x1f",
            "👨\u{200d}👩\u{200d}👧\u{200d}👦 e\u{0301} 日本語 …",
        ];
        for sample in samples {
            let encoded = serde_json::to_string(sample).unwrap();
            assert_eq!(
                json_escaped_len(sample),
                encoded.len() - 2,
                "mismatch for {sample:?}"
            );
        }
    }

    #[test]
    fn truncate_to_json_bytes_respects_graphemes_word_boundaries_and_escapes() {
        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        assert_eq!(family.len(), 25);

        // 2 family emoji (50 bytes) + ellipsis (3 bytes) = 53 bytes <= 60;
        // 3rd family emoji would be 78 bytes > 60.
        let cut = truncate_to_json_bytes(&family.repeat(5), 60);
        assert_eq!(cut, format!("{}{ELLIPSIS}", family.repeat(2)));
        assert!(json_escaped_len(&cut) <= 60);

        // Control chars expand 6x in JSON (`\u0001`). Budget 21 => 3 chars (18) + ellipsis (3).
        let ctrl = "\x01".repeat(10);
        let cut_ctrl = truncate_to_json_bytes(&ctrl, 21);
        assert_eq!(cut_ctrl, format!("{}{ELLIPSIS}", "\x01".repeat(3)));
        assert_eq!(json_escaped_len(&cut_ctrl), 21);

        // Word-boundary trimming and tiny budgets.
        assert_eq!(
            truncate_to_json_bytes("hello world foo", 12),
            "hello\u{2026}"
        );
        assert_eq!(truncate_to_json_bytes("hello", 3), ELLIPSIS);
        assert_eq!(truncate_to_json_bytes("hello", 2), "");
        assert_eq!(truncate_to_json_bytes("hello", 0), "");
    }

    #[test]
    fn family_emoji_post_and_display_name_fit_apns_4096_byte_limit() {
        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        assert_eq!(family.len(), 25);

        // 120 family emoji in a post (3,000 UTF-8 bytes) and 25 in a display name
        // (625 bytes, repeated in `title` and `actorLabel` = 1,250 bytes) total
        // 4,250 bytes before JSON overhead.
        let body = family.repeat(120);
        let display_name = family.repeat(25);
        assert_eq!(body.len(), 3000);
        assert_eq!(display_name.len(), 625);
        assert_eq!(body.len() + display_name.len() * 2, 4250);

        let registration = registration();
        let notification = ApnsNotification {
            title: display_name.clone(),
            subtitle: Some("Replied to you".to_string()),
            body,
            user_did: registration.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), registration.did.clone()),
                ("actorDid".to_string(), "did:plc:alice123".to_string()),
                ("actorLabel".to_string(), display_name.clone()),
                (
                    "eventCid".to_string(),
                    "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".to_string(),
                ),
                (
                    "eventPath".to_string(),
                    "app.bsky.feed.post/3k2yihcrp6f2c".to_string(),
                ),
                ("eventTimestamp".to_string(), "1700000000".to_string()),
                (
                    "subjectUri".to_string(),
                    "at://did:plc:recipient/app.bsky.feed.post/3rootpost".to_string(),
                ),
                (
                    "threadRootUri".to_string(),
                    "at://did:plc:recipient/app.bsky.feed.post/3rootpost".to_string(),
                ),
                (
                    "actorAvatarUrl".to_string(),
                    "https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/bafkreiavatar@jpeg"
                        .to_string(),
                ),
                (
                    "pushDeliveryId".to_string(),
                    "ca896c16-a404-47b0-842c-90fb5aefc5ce".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("replies:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: None,
        };

        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        let serialized = payload.to_json_string().unwrap();
        assert!(
            serialized.len() <= APNS_MAX_PAYLOAD_BYTES,
            "serialized APNs payload was {} bytes (> {APNS_MAX_PAYLOAD_BYTES})",
            serialized.len()
        );

        let json: Value = serde_json::from_str(&serialized).unwrap();
        let final_body = json["aps"]["alert"]["body"].as_str().unwrap();
        assert!(final_body.ends_with(ELLIPSIS));
        let prefix = final_body.strip_suffix(ELLIPSIS).unwrap();
        assert!(!prefix.is_empty());
        assert!(
            prefix.graphemes(true).all(|g| g == family),
            "truncation must stay on grapheme boundaries"
        );
        assert_eq!(json["aps"]["alert"]["title"], display_name);
        assert_eq!(json["aps"]["alert"]["subtitle"], "Replied to you");
        assert_eq!(json["actorLabel"], display_name);
    }

    #[test]
    fn json_escapes_in_copy_and_metadata_fit_apns_4096_byte_limit() {
        // Raw UTF-8 bytes are well under 4,096, but JSON escaping (`\u0001` = 6
        // bytes, `\"` and `\\` = 2 bytes) pushes the unbudgeted payload past 4,096.
        let body = format!("{}\"{}\\", "\x01".repeat(450), "\x02".repeat(200));
        let display_name = format!("Alice \"{}\"", "\\\x01".repeat(80));
        assert!(
            body.len() + display_name.len() * 2 < APNS_MAX_PAYLOAD_BYTES,
            "raw bytes should be under 4096 so JSON escaping is what triggers budgeting"
        );

        let registration = registration();
        let notification = ApnsNotification {
            title: display_name.clone(),
            subtitle: Some("Mentioned you".to_string()),
            body,
            user_did: registration.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "mention".to_string()),
                ("recipientDid".to_string(), registration.did.clone()),
                ("actorDid".to_string(), "did:plc:alice123".to_string()),
                ("actorLabel".to_string(), display_name),
                (
                    "pushDeliveryId".to_string(),
                    "ca896c16-a404-47b0-842c-90fb5aefc5ce".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("mentions:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: None,
        };

        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        let serialized = payload.to_json_string().unwrap();
        assert!(
            serialized.len() <= APNS_MAX_PAYLOAD_BYTES,
            "serialized APNs payload with JSON escapes was {} bytes (> {APNS_MAX_PAYLOAD_BYTES})",
            serialized.len()
        );

        let json: Value = serde_json::from_str(&serialized).unwrap();
        let final_body = json["aps"]["alert"]["body"].as_str().unwrap();
        assert!(final_body.ends_with(ELLIPSIS));
        assert_eq!(json["aps"]["alert"]["subtitle"], "Mentioned you");
    }

    #[test]
    fn chat_duplicate_message_text_and_quoted_like_body_budget_cleanly() {
        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        let registration = registration();

        // Chat duplicates `body` in `custom_data["messageText"]`.
        let mut chat = chat_notification();
        chat.body = family.repeat(120);
        chat.custom_data
            .insert("messageText".to_string(), chat.body.clone());
        let chat_payload = build_payload("blue.catbird", &registration, &chat).unwrap();
        let chat_serialized = chat_payload.to_json_string().unwrap();
        assert!(chat_serialized.len() <= APNS_MAX_PAYLOAD_BYTES);
        let chat_json: Value = serde_json::from_str(&chat_serialized).unwrap();
        assert_eq!(chat_json["aps"]["alert"]["body"], chat_json["messageText"]);
        let chat_body = chat_json["aps"]["alert"]["body"].as_str().unwrap();
        assert!(chat_body.ends_with(ELLIPSIS));
        assert!(chat_body
            .strip_suffix(ELLIPSIS)
            .unwrap()
            .graphemes(true)
            .all(|g| g == family));

        // Liked post quotes the subject in curly quotes `“...”`.
        let display_name = family.repeat(25);
        let like = ApnsNotification {
            title: format!("{display_name} liked your post"),
            subtitle: Some("Your post".to_string()),
            body: format!("\u{201C}{}\u{201D}", family.repeat(120)),
            user_did: registration.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "like".to_string()),
                ("recipientDid".to_string(), registration.did.clone()),
                ("actorLabel".to_string(), display_name),
            ]),
            mutable_content: false,
            thread_id: Some("likes:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("passive"),
            collapse_id: None,
            category: None,
        };
        let like_payload = build_payload("blue.catbird", &registration, &like).unwrap();
        let like_serialized = like_payload.to_json_string().unwrap();
        assert!(like_serialized.len() <= APNS_MAX_PAYLOAD_BYTES);
        let like_json: Value = serde_json::from_str(&like_serialized).unwrap();
        let like_body = like_json["aps"]["alert"]["body"].as_str().unwrap();
        assert!(like_body.starts_with('\u{201C}'));
        assert!(like_body.ends_with("\u{2026}\u{201D}"));
    }

    #[test]
    fn oversized_custom_metadata_falls_back_to_safe_reduced_payload() {
        let registration = registration();
        let notification = ApnsNotification {
            title: "Robin".to_string(),
            subtitle: Some("Replied to you".to_string()),
            body: "hello".to_string(),
            user_did: registration.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), registration.did.clone()),
                ("actorDid".to_string(), "did:plc:alice123".to_string()),
                (
                    "pushDeliveryId".to_string(),
                    "ca896c16-a404-47b0-842c-90fb5aefc5ce".to_string(),
                ),
                ("oversizedExtra".to_string(), "x".repeat(5000)),
            ]),
            mutable_content: true,
            thread_id: Some("t".repeat(5000)),
            interruption_level: Some("active"),
            collapse_id: None,
            category: None,
        };

        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        let serialized = payload.to_json_string().unwrap();
        assert!(
            serialized.len() <= APNS_MAX_PAYLOAD_BYTES,
            "fallback payload was {} bytes (> {APNS_MAX_PAYLOAD_BYTES})",
            serialized.len()
        );
        let json: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(json["aps"]["alert"]["title"], "Catbird");
        assert_eq!(json["aps"]["alert"]["body"], "Replied to you");
        assert!(json.get("oversizedExtra").is_none());
        assert_eq!(json["recipientDid"], registration.did);
        assert_eq!(json["reason"], "reply");
        assert_eq!(
            json["pushDeliveryId"],
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );
    }
}
