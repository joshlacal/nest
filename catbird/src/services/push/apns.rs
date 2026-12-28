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

/// Builds the hardened HTTP/2 + TLS 1.3 `reqwest::Client` used for APNs
/// delivery, backed by `rustls 0.23` (`aws-lc-rs`, with `prefer-post-quantum`
/// feature unification via `rustls-pq`).
pub fn build_apns_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_version_min(reqwest::tls::Version::TLS_1_3)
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
        .build()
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
struct ApnsAlert<'a> {
    title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<&'a str>,
    body: &'a str,
}

#[derive(Clone, Serialize)]
struct NotificationAps<'a> {
    alert: ApnsAlert<'a>,
    sound: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'a str>,
    #[serde(rename = "mutable-content", skip_serializing_if = "Option::is_none")]
    mutable_content: Option<u8>,
    #[serde(rename = "thread-id", skip_serializing_if = "Option::is_none")]
    thread_id: Option<&'a str>,
    #[serde(rename = "interruption-level", skip_serializing_if = "Option::is_none")]
    interruption_level: Option<&'a str>,
}

#[derive(Clone, Serialize)]
struct NotificationPayload<'a> {
    #[serde(skip)]
    options: ApnsRequestOptions<'a>,
    #[serde(skip)]
    device_token: &'a str,
    aps: NotificationAps<'a>,
    #[serde(flatten)]
    data: BTreeMap<&'a str, Value>,
}

// The payload holds the alert text and device token, so print none of it.
impl fmt::Debug for NotificationPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationPayload")
            .finish_non_exhaustive()
    }
}

impl NotificationPayload<'_> {
    fn to_json_string(&self) -> Result<String> {
        serde_json::to_string(self).context("Failed to serialize APNs notification payload")
    }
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

fn build_payload<'a>(
    topic: &'a str,
    registration: &'a RegistrationRow,
    notification: &'a ApnsNotification,
) -> Result<NotificationPayload<'a>> {
    ensure!(
        registration.did == notification.user_did,
        "APNs notification recipient does not match device registration"
    );

    let subtitle = notification.subtitle.as_deref().filter(|s| !s.is_empty());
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

    let mut data: BTreeMap<&'a str, Value> = BTreeMap::new();
    for (key, value) in &notification.custom_data {
        ensure!(key != "aps", "APNs custom data cannot replace aps");
        data.insert(key.as_str(), Value::String(value.clone()));
    }
    if let Some(ref thread_id) = notification.thread_id {
        // Preserve the existing custom field for older consumers as well.
        data.insert("thread-id", Value::String(thread_id.clone()));
    }

    Ok(NotificationPayload {
        options,
        device_token: &registration.device_token,
        aps: NotificationAps {
            alert: ApnsAlert {
                title: &notification.title,
                subtitle,
                body: &notification.body,
            },
            sound: sound_for(notification),
            category,
            mutable_content: notification.mutable_content.then_some(1),
            thread_id: notification.thread_id.as_deref(),
            interruption_level: notification.interruption_level,
        },
        data,
    })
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
    use p256::{
        ecdsa::{signature::Verifier, VerifyingKey},
        pkcs8::{EncodePrivateKey, LineEnding},
        SecretKey,
    };
    use wiremock::{
        matchers::{header, header_exists, method, path},
        Mock, MockServer, ResponseTemplate,
    };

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
    async fn bad_device_token_retries_on_other_environment_and_succeeds() {
        let prod_server = MockServer::start().await;
        let sandbox_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/3/device/test-device-token"))
            .and(header("apns-topic", "blue.catbird"))
            .and(header("apns-push-type", "alert"))
            .and(header("apns-priority", "10"))
            .and(header_exists("authorization"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"reason": "BadDeviceToken"})),
            )
            .mount(&prod_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/3/device/test-device-token"))
            .and(header("apns-topic", "blue.catbird"))
            .and(header_exists("authorization"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("apns-id", "ca896c16-a404-47b0-842c-90fb5aefc5ce"),
            )
            .mount(&sandbox_server)
            .await;

        let (pem, _) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let plain_client = reqwest::Client::new();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                plain_client.clone(),
                Arc::clone(&signer),
                prod_server.uri(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                plain_client,
                signer,
                sandbox_server.uri(),
            )),
            topic: "blue.catbird".to_string(),
            default_production: true,
        };

        let env = delivery
            .send(&registration(), &chat_notification())
            .await
            .expect("sandbox fallback should succeed");
        assert_eq!(env, ENV_SANDBOX);
    }

    #[tokio::test]
    async fn double_bad_device_token_returns_response_error_without_leaking_token() {
        let prod_server = MockServer::start().await;
        let sandbox_server = MockServer::start().await;

        for server in [&prod_server, &sandbox_server] {
            Mock::given(method("POST"))
                .and(path("/3/device/test-device-token"))
                .respond_with(
                    ResponseTemplate::new(400)
                        .set_body_json(serde_json::json!({"reason": "BadDeviceToken"})),
                )
                .mount(server)
                .await;
        }

        let (pem, _) = test_p256_pem_and_verifying_key();
        let signer = Arc::new(ApnsJwtSigner::from_pem(&pem, "KEY1234567", "TEAM123456").unwrap());
        let plain_client = reqwest::Client::new();
        let delivery = ApnsDelivery {
            production_client: Arc::new(ApnsClient::with_custom_endpoint(
                plain_client.clone(),
                Arc::clone(&signer),
                prod_server.uri(),
            )),
            sandbox_client: Arc::new(ApnsClient::with_custom_endpoint(
                plain_client,
                signer,
                sandbox_server.uri(),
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

    #[test]
    fn apns_http_client_builds_with_rustls_tls13_and_http2() {
        let _client = build_apns_http_client().expect("APNs HTTP/2 rustls client should build");
    }
}
