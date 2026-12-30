use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rsa::{
    pkcs1v15::SigningKey,
    pkcs8::DecodePrivateKey,
    signature::{SignatureEncoding, Signer},
    RsaPrivateKey,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::config::FcmConfig;

use super::{
    apns::{
        json_escaped_len, safe_fallback_body, truncate_body_preserving_quotes,
        truncate_to_json_bytes, ApnsNotification, CORE_DATA_KEYS, ELLIPSIS_JSON_BYTES,
        MIN_BODY_JSON_BYTES, MIN_LABEL_JSON_BYTES,
    },
    types::RegistrationRow,
};

const DEFAULT_GOOGLE_OAUTH_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const MAX_FCM_COLLAPSE_KEY_LEN: usize = 64;

/// Maximum serialized UTF-8 byte length permitted by FCM for `message.data` payloads.
pub const FCM_MAX_DATA_PAYLOAD_BYTES: usize = 4096;

/// Optional or redundant FCM data keys that may be dropped in priority order
/// when truncating alert copy alone is not enough to fit `FCM_MAX_DATA_PAYLOAD_BYTES`.
const FCM_OPTIONAL_DATA_KEYS: &[&str] = &[
    "messageText",
    "actorLabel",
    super::alert_image::IMAGE_URL_KEY,
    "actorAvatarUrl",
    "thread-id",
    "threadRootUri",
    "subjectUri",
    "subject",
    "eventPath",
    "uri",
    "eventCid",
    "eventTimestamp",
    "collapseKey",
    "interruptionLevel",
];

#[derive(Debug, thiserror::Error)]
#[error("FCM HTTP v1 returned HTTP {status}")]
pub struct FcmHttpError {
    pub status: reqwest::StatusCode,
    pub body: String,
}

#[async_trait::async_trait]
pub trait FcmSender: Send + Sync {
    async fn send_raw(&self, envelope: &Value) -> Result<()>;
    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<()>;
}

#[derive(Debug, Deserialize)]
struct ServiceAccountCredentials {
    #[serde(default)]
    project_id: Option<String>,
    client_email: String,
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

struct CachedAccessToken {
    access_token: String,
    expires_at: tokio::time::Instant,
}

#[derive(Clone)]
enum FcmAuth {
    StaticBearer(String),
    ServiceAccount {
        client_email: String,
        signing_key: Arc<SigningKey<Sha256>>,
        token_uri: String,
        cached_token: Arc<Mutex<Option<CachedAccessToken>>>,
    },
}

#[derive(Clone)]
pub struct FcmDelivery {
    http_client: reqwest::Client,
    endpoint: String,
    auth: FcmAuth,
}

fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .as_deref()
        .and_then(|s| non_empty_trimmed(Some(s)))
}

impl FcmDelivery {
    pub fn from_config_and_env(
        config: &FcmConfig,
        http_client: reqwest::Client,
    ) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }

        let sa_json = if let Some(raw) = non_empty_trimmed(config.service_account_json.as_deref()) {
            Some(raw)
        } else if let Some(raw) = non_empty_env("CATBIRD_FCM_SERVICE_ACCOUNT_JSON") {
            Some(raw)
        } else if let Some(path) = non_empty_trimmed(config.service_account_path.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_SERVICE_ACCOUNT_PATH"))
        {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("read FCM service account file {path}"))?;
            non_empty_trimmed(Some(&content))
        } else {
            None
        };

        let endpoint_override = non_empty_trimmed(config.endpoint_override.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_ENDPOINT_OVERRIDE"));
        let configured_project_id = non_empty_trimmed(config.project_id.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_PROJECT_ID"));

        if let Some(sa_json) = sa_json {
            let creds: ServiceAccountCredentials =
                serde_json::from_str(&sa_json).context("parse FCM service account JSON")?;
            let client_email = non_empty_trimmed(Some(&creds.client_email))
                .ok_or_else(|| anyhow!("FCM service account JSON missing client_email"))?;
            let private_key = RsaPrivateKey::from_pkcs8_pem(&creds.private_key)
                .context("parse FCM service account PKCS#8 private key")?;
            let signing_key = Arc::new(SigningKey::<Sha256>::new(private_key));

            let project_id =
                configured_project_id.or_else(|| non_empty_trimmed(creds.project_id.as_deref()));
            let endpoint = match (endpoint_override, project_id) {
                (Some(ep), _) => ep,
                (None, Some(pid)) => {
                    format!("https://fcm.googleapis.com/v1/projects/{pid}/messages:send")
                }
                (None, None) => {
                    return Err(anyhow!(
                        "FCM service account configured without project_id or endpoint_override"
                    ));
                }
            };
            let token_uri = non_empty_trimmed(config.token_uri.as_deref())
                .or_else(|| non_empty_trimmed(creds.token_uri.as_deref()))
                .unwrap_or_else(|| DEFAULT_GOOGLE_OAUTH_TOKEN_URI.to_string());

            return Ok(Some(Self {
                http_client,
                endpoint,
                auth: FcmAuth::ServiceAccount {
                    client_email,
                    signing_key,
                    token_uri,
                    cached_token: Arc::new(Mutex::new(None)),
                },
            }));
        }

        let bearer_token = non_empty_trimmed(config.bearer_token.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_BEARER_TOKEN"));

        match (bearer_token, endpoint_override, configured_project_id) {
            (Some(token), Some(ep), _) => Ok(Some(Self {
                http_client,
                endpoint: ep,
                auth: FcmAuth::StaticBearer(token),
            })),
            (Some(token), None, Some(pid)) => Ok(Some(Self {
                http_client,
                endpoint: format!("https://fcm.googleapis.com/v1/projects/{pid}/messages:send"),
                auth: FcmAuth::StaticBearer(token),
            })),
            _ => Ok(None),
        }
    }

    async fn get_access_token(&self) -> Result<String> {
        match &self.auth {
            FcmAuth::StaticBearer(token) => Ok(token.clone()),
            FcmAuth::ServiceAccount {
                client_email,
                signing_key,
                token_uri,
                cached_token,
            } => {
                let mut guard = cached_token.lock().await;
                let now = tokio::time::Instant::now();
                if let Some(cached) = guard.as_ref() {
                    if now < cached.expires_at {
                        return Ok(cached.access_token.clone());
                    }
                }

                let iat = chrono::Utc::now().timestamp();
                let exp = iat + 3600;
                let header = serde_json::json!({
                    "alg": "RS256",
                    "typ": "JWT",
                });
                let claims = serde_json::json!({
                    "iss": client_email,
                    "scope": FCM_OAUTH_SCOPE,
                    "aud": token_uri,
                    "iat": iat,
                    "exp": exp,
                });
                let signing_input = format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?),
                );
                let signature = signing_key.sign(signing_input.as_bytes());
                let assertion = format!(
                    "{signing_input}.{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                );

                let form_body = format!(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
                    urlencoding::encode(&assertion)
                );
                let resp = self
                    .http_client
                    .post(token_uri)
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .body(form_body)
                    .send()
                    .await
                    .context("FCM OAuth2 token exchange request failed")?;
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(anyhow!(
                        "FCM OAuth2 token exchange returned HTTP {status}: {body}"
                    ));
                }

                let token_resp: OAuthTokenResponse = resp
                    .json()
                    .await
                    .context("parse FCM OAuth2 token exchange response")?;
                let ttl_secs = token_resp.expires_in.unwrap_or(3600);
                let refresh_margin = if ttl_secs > 60 { 60 } else { 5 };
                let valid_for = Duration::from_secs(ttl_secs.saturating_sub(refresh_margin));
                *guard = Some(CachedAccessToken {
                    access_token: token_resp.access_token.clone(),
                    expires_at: tokio::time::Instant::now() + valid_for,
                });
                Ok(token_resp.access_token)
            }
        }
    }

    pub async fn send_raw(&self, envelope: &Value) -> Result<()> {
        let token = self.get_access_token().await?;
        let resp = self
            .http_client
            .post(&self.endpoint)
            .bearer_auth(&token)
            .json(envelope)
            .send()
            .await
            .context("FCM HTTP v1 request failed")?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(anyhow::Error::new(FcmHttpError { status, body }))
    }
}

#[async_trait::async_trait]
impl FcmSender for FcmDelivery {
    async fn send_raw(&self, envelope: &Value) -> Result<()> {
        self.send_raw(envelope).await
    }

    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<()> {
        let envelope = build_social_or_chat_fcm_envelope(registration, notification)?;
        self.send_raw(&envelope).await
    }
}

pub fn build_social_or_chat_fcm_envelope(
    registration: &RegistrationRow,
    notification: &ApnsNotification,
) -> Result<Value> {
    let mut data = Map::new();
    for (k, v) in &notification.custom_data {
        data.insert(k.clone(), Value::String(v.clone()));
    }

    if !notification.title.is_empty() {
        data.insert(
            "title".to_string(),
            Value::String(notification.title.clone()),
        );
    }
    if let Some(subtitle) = notification.subtitle.as_deref().filter(|s| !s.is_empty()) {
        data.insert("subtitle".to_string(), Value::String(subtitle.to_string()));
    }
    if !notification.body.is_empty() {
        data.insert("body".to_string(), Value::String(notification.body.clone()));
    }
    if let Some(thread_id) = notification.thread_id.as_deref().filter(|s| !s.is_empty()) {
        data.insert("threadId".to_string(), Value::String(thread_id.to_string()));
    }
    if let Some(collapse_id) = notification
        .collapse_id
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        data.insert(
            "collapseKey".to_string(),
            Value::String(collapse_id.to_string()),
        );
    }
    if let Some(interruption_level) = notification.interruption_level {
        data.insert(
            "interruptionLevel".to_string(),
            Value::String(interruption_level.to_string()),
        );
    }
    if !notification.user_did.is_empty() {
        data.entry("recipientDid".to_string())
            .or_insert_with(|| Value::String(notification.user_did.clone()));
    }

    if !data.contains_key("uri") {
        if let (Some(actor_did), Some(event_path)) = (
            notification
                .custom_data
                .get("actorDid")
                .map(String::as_str)
                .filter(|s| !s.is_empty()),
            notification
                .custom_data
                .get("eventPath")
                .map(String::as_str)
                .filter(|s| !s.is_empty()),
        ) {
            data.insert(
                "uri".to_string(),
                Value::String(format!(
                    "at://{actor_did}/{}",
                    event_path.trim_start_matches('/')
                )),
            );
        }
    }

    if !data.contains_key("subject") {
        if let Some(subject_uri) = notification
            .custom_data
            .get("subjectUri")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            data.insert(
                "subject".to_string(),
                Value::String(subject_uri.to_string()),
            );
        }
    }

    fit_fcm_data_to_limit(&mut data, notification)?;

    let priority = if notification.interruption_level == Some("passive") {
        "normal"
    } else {
        "high"
    };

    let mut android = Map::new();
    android.insert("priority".to_string(), Value::String(priority.to_string()));
    if let Some(collapse_id) = notification
        .collapse_id
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= MAX_FCM_COLLAPSE_KEY_LEN)
    {
        android.insert(
            "collapse_key".to_string(),
            Value::String(collapse_id.to_string()),
        );
    }

    Ok(serde_json::json!({
        "message": {
            "token": registration.device_token,
            "android": Value::Object(android),
            "data": Value::Object(data),
        }
    }))
}

fn serialized_fcm_data_len(data: &Map<String, Value>) -> Result<usize> {
    Ok(serde_json::to_vec(data)?.len())
}

fn shrink_fcm_string_field(
    data: &mut Map<String, Value>,
    key: &str,
    target_json_bytes: usize,
    preserve_quotes: bool,
) -> bool {
    let Some(existing) = data.get(key).and_then(Value::as_str) else {
        return false;
    };
    let existing_len = json_escaped_len(existing);
    if target_json_bytes >= existing_len {
        return false;
    }
    let shrunk = if preserve_quotes {
        truncate_body_preserving_quotes(existing, target_json_bytes)
    } else {
        truncate_to_json_bytes(existing, target_json_bytes)
    };
    if shrunk.is_empty() {
        data.remove(key);
    } else {
        data.insert(key.to_string(), Value::String(shrunk));
    }
    true
}

fn fit_fcm_data_to_limit(
    data: &mut Map<String, Value>,
    notification: &ApnsNotification,
) -> Result<()> {
    let mut current_len = serialized_fcm_data_len(data)?;
    if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
        return Ok(());
    }

    // Stage 1: Shrink `body` (and synced `messageText` when present) on
    // extended grapheme cluster boundaries down to `MIN_BODY_JSON_BYTES`.
    if let Some(body) = data.get("body").and_then(Value::as_str).map(str::to_string) {
        let body_json_len = json_escaped_len(&body);
        if body_json_len > MIN_BODY_JSON_BYTES {
            let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
            let synced_message_text =
                data.get("messageText").and_then(Value::as_str) == Some(body.as_str());
            let copies = if synced_message_text { 2 } else { 1 };
            let needed_per_copy = excess.div_ceil(copies);
            let target = body_json_len
                .saturating_sub(needed_per_copy)
                .max(MIN_BODY_JSON_BYTES);
            if target < body_json_len {
                let shrunk = truncate_body_preserving_quotes(&body, target);
                data.insert("body".to_string(), Value::String(shrunk.clone()));
                if synced_message_text {
                    data.insert("messageText".to_string(), Value::String(shrunk));
                }
                current_len = serialized_fcm_data_len(data)?;
                if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }
    if let Some(msg) = data
        .get("messageText")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let msg_json_len = json_escaped_len(&msg);
        if msg_json_len > MIN_BODY_JSON_BYTES {
            let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
            let target = msg_json_len.saturating_sub(excess).max(MIN_BODY_JSON_BYTES);
            if shrink_fcm_string_field(data, "messageText", target, false) {
                current_len = serialized_fcm_data_len(data)?;
                if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }

    // Stage 2: Shrink repeated actor labels (`actorLabel` and `title`) and
    // oversized `subtitle` on grapheme boundaries down to `MIN_LABEL_JSON_BYTES`.
    let title = data
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_string);
    let actor_label = data
        .get("actorLabel")
        .and_then(Value::as_str)
        .map(str::to_string);
    match (title, actor_label) {
        (Some(title), Some(label)) if label == title => {
            let label_json_len = json_escaped_len(&label);
            if label_json_len > MIN_LABEL_JSON_BYTES {
                let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
                let needed_per_copy = excess.div_ceil(2);
                let target = label_json_len
                    .saturating_sub(needed_per_copy)
                    .max(MIN_LABEL_JSON_BYTES);
                if target < label_json_len {
                    let shrunk = truncate_to_json_bytes(&label, target);
                    data.insert("title".to_string(), Value::String(shrunk.clone()));
                    data.insert("actorLabel".to_string(), Value::String(shrunk));
                    current_len = serialized_fcm_data_len(data)?;
                    if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                        return Ok(());
                    }
                }
            }
        }
        (title, actor_label) => {
            if let Some(label) = actor_label {
                let label_json_len = json_escaped_len(&label);
                if label_json_len > MIN_LABEL_JSON_BYTES {
                    let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
                    let target = label_json_len
                        .saturating_sub(excess)
                        .max(MIN_LABEL_JSON_BYTES);
                    if shrink_fcm_string_field(data, "actorLabel", target, false) {
                        current_len = serialized_fcm_data_len(data)?;
                        if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                            return Ok(());
                        }
                    }
                }
            }
            if let Some(title) = title {
                let title_json_len = json_escaped_len(&title);
                if title_json_len > MIN_LABEL_JSON_BYTES {
                    let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
                    let target = title_json_len
                        .saturating_sub(excess)
                        .max(MIN_LABEL_JSON_BYTES);
                    if shrink_fcm_string_field(data, "title", target, false) {
                        current_len = serialized_fcm_data_len(data)?;
                        if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    if let Some(subtitle) = data
        .get("subtitle")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let sub_len = json_escaped_len(&subtitle);
        if sub_len > MIN_LABEL_JSON_BYTES {
            let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
            let target = sub_len.saturating_sub(excess).max(MIN_LABEL_JSON_BYTES);
            if shrink_fcm_string_field(data, "subtitle", target, false) {
                current_len = serialized_fcm_data_len(data)?;
                if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }

    // Stage 3: Drop optional or redundant metadata keys in priority order.
    for key in FCM_OPTIONAL_DATA_KEYS {
        if data.remove(*key).is_some() {
            current_len = serialized_fcm_data_len(data)?;
            if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                return Ok(());
            }
        }
    }

    // Stage 4: Shrink visible alert copy further and omit `subtitle` if needed.
    if let Some(body) = data.get("body").and_then(Value::as_str).map(str::to_string) {
        let body_json_len = json_escaped_len(&body);
        if body_json_len > ELLIPSIS_JSON_BYTES {
            let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
            let target = body_json_len
                .saturating_sub(excess)
                .max(ELLIPSIS_JSON_BYTES);
            if shrink_fcm_string_field(data, "body", target, true) {
                current_len = serialized_fcm_data_len(data)?;
                if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }
    if let Some(title) = data
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        let title_json_len = json_escaped_len(&title);
        if title_json_len > ELLIPSIS_JSON_BYTES {
            let excess = current_len - FCM_MAX_DATA_PAYLOAD_BYTES;
            let target = title_json_len
                .saturating_sub(excess)
                .max(ELLIPSIS_JSON_BYTES);
            if shrink_fcm_string_field(data, "title", target, false) {
                current_len = serialized_fcm_data_len(data)?;
                if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
                    return Ok(());
                }
            }
        }
    }
    if data.remove("subtitle").is_some() {
        current_len = serialized_fcm_data_len(data)?;
        if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
            return Ok(());
        }
    }

    // Stage 5: Safe reduced payload fallback. Drop non-core metadata (including
    // oversized extra fields and `threadId`), substitute short safe alert copy,
    // and preserve core routing identifiers (`recipientDid`, `convoId`,
    // `messageId`, `reason`, `type`, `actorDid`, `senderDid`, `pushDeliveryId`).
    let non_core_keys: Vec<String> = data
        .keys()
        .filter(|k| {
            !CORE_DATA_KEYS.contains(&k.as_str()) && !matches!(k.as_str(), "title" | "body")
        })
        .cloned()
        .collect();
    for key in non_core_keys {
        data.remove(&key);
    }
    data.insert("title".to_string(), Value::String("Catbird".to_string()));
    data.insert(
        "body".to_string(),
        Value::String(safe_fallback_body(notification).to_string()),
    );
    current_len = serialized_fcm_data_len(data)?;
    if current_len <= FCM_MAX_DATA_PAYLOAD_BYTES {
        return Ok(());
    }

    while current_len > FCM_MAX_DATA_PAYLOAD_BYTES {
        let Some(largest_key) = data
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "title" | "body"))
            .max_by_key(|(k, v)| k.len() + serde_json::to_string(v).map_or(0, |s| s.len()))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        data.remove(&largest_key);
        current_len = serialized_fcm_data_len(data)?;
    }

    ensure!(
        current_len <= FCM_MAX_DATA_PAYLOAD_BYTES,
        "FCM data payload exceeds {FCM_MAX_DATA_PAYLOAD_BYTES}-byte limit ({current_len} bytes)"
    );
    Ok(())
}

pub fn is_unregistered_fcm_error(err: &anyhow::Error) -> bool {
    let Some(http_err) = err.downcast_ref::<FcmHttpError>() else {
        return false;
    };
    http_err.status == reqwest::StatusCode::NOT_FOUND
        || http_err.status == reqwest::StatusCode::GONE
        || http_err.body.contains("UNREGISTERED")
}

pub fn is_retryable_fcm_error(err: &anyhow::Error) -> bool {
    let Some(http_err) = err.downcast_ref::<FcmHttpError>() else {
        return false;
    };
    http_err.status == reqwest::StatusCode::TOO_MANY_REQUESTS || http_err.status.is_server_error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::RsaPrivateKey;
    use std::collections::HashMap;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn registration() -> RegistrationRow {
        RegistrationRow {
            id: uuid::Uuid::nil(),
            did: "did:plc:recipient".to_string(),
            device_token: "fcm-device-token-123".to_string(),
            platform: "android".to_string(),
            app_id: "blue.catbird".to_string(),
            service_did: None,
            age_restricted: false,
            is_active: true,
            apns_environment: None,
        }
    }

    #[tokio::test]
    async fn service_account_oauth_caches_access_token_across_consecutive_sends() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "oauth-access-token-1",
                "expires_in": 3600,
                "token_type": "Bearer"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/projects/catbird-test/messages:send"))
            .and(header("authorization", "Bearer oauth-access-token-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "projects/catbird-test/messages/1"
            })))
            .expect(2)
            .mount(&mock_server)
            .await;

        let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let sa_json = serde_json::json!({
            "type": "service_account",
            "project_id": "catbird-test",
            "client_email": "push@catbird-test.iam.gserviceaccount.com",
            "private_key": pem,
            "token_uri": format!("{}/token", mock_server.uri()),
        })
        .to_string();

        let config = FcmConfig {
            enabled: true,
            service_account_json: Some(sa_json),
            endpoint_override: Some(format!(
                "{}/v1/projects/catbird-test/messages:send",
                mock_server.uri()
            )),
            ..Default::default()
        };

        let client = FcmDelivery::from_config_and_env(&config, reqwest::Client::new())
            .unwrap()
            .expect("configured service account must initialize FcmDelivery");

        let envelope = serde_json::json!({ "message": { "token": "tok-1", "data": { "k": "v" } } });
        client.send_raw(&envelope).await.unwrap();
        client.send_raw(&envelope).await.unwrap();
    }

    #[test]
    fn build_social_or_chat_fcm_envelope_splits_passive_and_high_priority_and_is_data_only() {
        let reg = registration();
        let like = ApnsNotification {
            title: "Robin liked your post".to_string(),
            subtitle: Some("Your post".to_string()),
            body: "\u{201C}hello world\u{201D}".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "like".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("actorDid".to_string(), "did:plc:robin".to_string()),
                ("actorLabel".to_string(), "Robin".to_string()),
                (
                    "eventPath".to_string(),
                    "app.bsky.feed.like/3kabc".to_string(),
                ),
                (
                    "subjectUri".to_string(),
                    "at://did:plc:recipient/app.bsky.feed.post/3jxyz".to_string(),
                ),
            ]),
            mutable_content: false,
            thread_id: Some("likes:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("passive"),
            collapse_id: Some("like:0123456789abcdef:0123456789abcdef01234567".to_string()),
            category: None,
        };
        let like_env = build_social_or_chat_fcm_envelope(&reg, &like).unwrap();
        assert!(like_env["message"].get("notification").is_none());
        assert_eq!(like_env["message"]["token"], "fcm-device-token-123");
        assert_eq!(like_env["message"]["android"]["priority"], "normal");
        assert_eq!(
            like_env["message"]["android"]["collapse_key"],
            "like:0123456789abcdef:0123456789abcdef01234567"
        );
        assert_eq!(
            like_env["message"]["data"]["uri"],
            "at://did:plc:robin/app.bsky.feed.like/3kabc"
        );
        assert_eq!(
            like_env["message"]["data"]["subject"],
            "at://did:plc:recipient/app.bsky.feed.post/3jxyz"
        );
        assert_eq!(like_env["message"]["data"]["interruptionLevel"], "passive");
        assert_eq!(like_env["message"]["data"]["subtitle"], "Your post");

        let reply = ApnsNotification {
            title: "Robin replied".to_string(),
            subtitle: Some("Replied to you".to_string()),
            body: "sounds good".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("actorDid".to_string(), "did:plc:robin".to_string()),
                (
                    "eventPath".to_string(),
                    "app.bsky.feed.post/3r1".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("replies:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: None,
        };
        let reply_env = build_social_or_chat_fcm_envelope(&reg, &reply).unwrap();
        assert!(reply_env["message"].get("notification").is_none());
        assert_eq!(reply_env["message"]["android"]["priority"], "high");
        assert!(reply_env["message"]["android"]
            .get("collapse_key")
            .is_none());

        let chat = ApnsNotification {
            title: "Robin".to_string(),
            subtitle: None,
            body: "hey".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("convoId".to_string(), "convo-1".to_string()),
                ("messageId".to_string(), "msg-1".to_string()),
                ("senderDid".to_string(), "did:plc:robin".to_string()),
                ("messageText".to_string(), "hey".to_string()),
            ]),
            mutable_content: true,
            thread_id: Some("chat:hash:convo-1".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: Some("CHAT_MESSAGE"),
        };
        let chat_env = build_social_or_chat_fcm_envelope(&reg, &chat).unwrap();
        assert!(chat_env["message"].get("notification").is_none());
        assert_eq!(chat_env["message"]["android"]["priority"], "high");
        assert_eq!(chat_env["message"]["data"]["type"], "chat_message");
        assert!(chat_env["message"]["data"].get("uri").is_none());
    }

    #[test]
    fn fcm_error_classification_separates_unregistered_retryable_and_held() {
        let not_found = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::NOT_FOUND,
            body: r#"{"error":{"status":"NOT_FOUND"}}"#.to_string(),
        });
        assert!(is_unregistered_fcm_error(&not_found));
        assert!(!is_retryable_fcm_error(&not_found));

        let gone = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::GONE,
            body: String::new(),
        });
        assert!(is_unregistered_fcm_error(&gone));

        let unreg_body = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::BAD_REQUEST,
            body: r#"{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}"#.to_string(),
        });
        assert!(is_unregistered_fcm_error(&unreg_body));
        assert!(!is_retryable_fcm_error(&unreg_body));

        for status in [
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let err = anyhow::Error::new(FcmHttpError {
                status,
                body: String::new(),
            });
            assert!(is_retryable_fcm_error(&err), "{status}");
            assert!(!is_unregistered_fcm_error(&err), "{status}");
        }

        for status in [
            reqwest::StatusCode::BAD_REQUEST,
            reqwest::StatusCode::FORBIDDEN,
        ] {
            let err = anyhow::Error::new(FcmHttpError {
                status,
                body: r#"{"error":{"status":"INVALID_ARGUMENT"}}"#.to_string(),
            });
            assert!(!is_retryable_fcm_error(&err), "{status}");
            assert!(!is_unregistered_fcm_error(&err), "{status}");
        }
    }

    fn fcm_data_key_value_bytes(data: &Value) -> usize {
        data.as_object()
            .expect("FCM data must be a JSON object")
            .iter()
            .map(|(k, v)| k.len() + v.as_str().expect("FCM data value must be string").len())
            .sum()
    }

    #[test]
    fn family_emoji_post_and_display_name_fit_fcm_4096_byte_limit() {
        use unicode_segmentation::UnicodeSegmentation;

        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        assert_eq!(family.len(), 25);

        // 120 family emoji in post (3,000 bytes) + 25 in display name (625 bytes in
        // title + 625 bytes in actorLabel = 4,250 value bytes; 4,269 key+value bytes
        // before identifiers).
        let body = family.repeat(120);
        let display_name = family.repeat(25);
        assert_eq!(body.len() + display_name.len() * 2, 4250);
        assert_eq!(
            "body".len()
                + body.len()
                + "title".len()
                + display_name.len()
                + "actorLabel".len()
                + display_name.len(),
            4269
        );

        let reg = registration();
        let notification = ApnsNotification {
            title: display_name.clone(),
            subtitle: Some("Replied to you".to_string()),
            body,
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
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

        let env = build_social_or_chat_fcm_envelope(&reg, &notification).unwrap();
        let data = &env["message"]["data"];
        let serialized_len = serde_json::to_vec(data).unwrap().len();
        let kv_len = fcm_data_key_value_bytes(data);
        assert!(
            serialized_len <= FCM_MAX_DATA_PAYLOAD_BYTES,
            "serialized FCM data was {serialized_len} bytes (> {FCM_MAX_DATA_PAYLOAD_BYTES})"
        );
        assert!(
            kv_len <= FCM_MAX_DATA_PAYLOAD_BYTES,
            "FCM data key+value bytes was {kv_len} (> {FCM_MAX_DATA_PAYLOAD_BYTES})"
        );

        let final_body = data["body"].as_str().unwrap();
        assert!(final_body.ends_with(super::super::apns::ELLIPSIS));
        let prefix = final_body
            .strip_suffix(super::super::apns::ELLIPSIS)
            .unwrap();
        assert!(!prefix.is_empty());
        assert!(
            prefix.graphemes(true).all(|g| g == family),
            "FCM truncation must stay on grapheme boundaries"
        );
        assert_eq!(data["title"], display_name);
        assert_eq!(data["subtitle"], "Replied to you");
        assert_eq!(data["actorLabel"], display_name);
        assert_eq!(data["recipientDid"], reg.did);
        assert_eq!(data["reason"], "reply");
        assert_eq!(data["actorDid"], "did:plc:alice123");
        assert_eq!(
            data["pushDeliveryId"],
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );
    }

    #[test]
    fn chat_copy_with_repeated_message_text_fits_fcm_4096_byte_limit() {
        use unicode_segmentation::UnicodeSegmentation;

        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        let display_name = family.repeat(25);
        let body = family.repeat(120);
        let reg = registration();

        let chat = ApnsNotification {
            title: display_name.clone(),
            subtitle: None,
            body: body.clone(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("convoId".to_string(), "convo-1".to_string()),
                ("messageId".to_string(), "msg-1".to_string()),
                ("senderDid".to_string(), "did:plc:robin".to_string()),
                ("actorLabel".to_string(), display_name.clone()),
                ("messageText".to_string(), body),
                (
                    "pushDeliveryId".to_string(),
                    "16b2d004-4027-41ba-8d7b-590d619a95ba".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("chat:hash:convo-1".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: Some("CHAT_MESSAGE"),
        };

        let env = build_social_or_chat_fcm_envelope(&reg, &chat).unwrap();
        let data = &env["message"]["data"];
        let serialized_len = serde_json::to_vec(data).unwrap().len();
        let kv_len = fcm_data_key_value_bytes(data);
        assert!(
            serialized_len <= FCM_MAX_DATA_PAYLOAD_BYTES,
            "serialized chat FCM data was {serialized_len} bytes"
        );
        assert!(kv_len <= FCM_MAX_DATA_PAYLOAD_BYTES);

        assert_eq!(data["body"], data["messageText"]);
        let final_body = data["body"].as_str().unwrap();
        assert!(final_body.ends_with(super::super::apns::ELLIPSIS));
        let prefix = final_body
            .strip_suffix(super::super::apns::ELLIPSIS)
            .unwrap();
        assert!(!prefix.is_empty());
        assert!(
            prefix.graphemes(true).all(|g| g == family),
            "chat FCM truncation must stay on grapheme boundaries"
        );
        assert_eq!(data["type"], "chat_message");
        assert_eq!(data["recipientDid"], reg.did);
        assert_eq!(data["convoId"], "convo-1");
        assert_eq!(data["messageId"], "msg-1");
        assert_eq!(data["senderDid"], "did:plc:robin");
        assert_eq!(
            data["pushDeliveryId"],
            "16b2d004-4027-41ba-8d7b-590d619a95ba"
        );
    }

    #[test]
    fn json_escapes_in_fcm_copy_fit_4096_byte_limit() {
        let body = format!("{}\"{}\\", "\x01".repeat(450), "\x02".repeat(200));
        let display_name = format!("Alice \"{}\"", "\\\x01".repeat(80));
        let reg = registration();

        let notification = ApnsNotification {
            title: display_name.clone(),
            subtitle: Some("Mentioned you".to_string()),
            body,
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "mention".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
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

        let env = build_social_or_chat_fcm_envelope(&reg, &notification).unwrap();
        let data = &env["message"]["data"];
        let serialized_len = serde_json::to_vec(data).unwrap().len();
        assert!(
            serialized_len <= FCM_MAX_DATA_PAYLOAD_BYTES,
            "serialized FCM data with JSON escapes was {serialized_len} bytes"
        );
        assert!(data["body"]
            .as_str()
            .unwrap()
            .ends_with(super::super::apns::ELLIPSIS));
        assert_eq!(data["recipientDid"], reg.did);
        assert_eq!(data["reason"], "mention");
        assert_eq!(
            data["pushDeliveryId"],
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );
    }

    #[test]
    fn staged_fallback_preserves_recipient_conversation_reason_and_delivery_id() {
        let reg = registration();

        // Social notification with oversized extra metadata and thread_id.
        let social = ApnsNotification {
            title: "Robin".to_string(),
            subtitle: Some("Replied to you".to_string()),
            body: "hello".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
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
        let social_env = build_social_or_chat_fcm_envelope(&reg, &social).unwrap();
        let social_data = &social_env["message"]["data"];
        assert!(serde_json::to_vec(social_data).unwrap().len() <= FCM_MAX_DATA_PAYLOAD_BYTES);
        assert!(fcm_data_key_value_bytes(social_data) <= FCM_MAX_DATA_PAYLOAD_BYTES);
        assert_eq!(social_data["title"], "Catbird");
        assert_eq!(social_data["body"], "Replied to you");
        assert!(social_data.get("subtitle").is_none());
        assert!(social_data.get("oversizedExtra").is_none());
        assert!(social_data.get("threadId").is_none());
        assert_eq!(social_data["recipientDid"], reg.did);
        assert_eq!(social_data["reason"], "reply");
        assert_eq!(social_data["actorDid"], "did:plc:alice123");
        assert_eq!(
            social_data["pushDeliveryId"],
            "ca896c16-a404-47b0-842c-90fb5aefc5ce"
        );

        // Chat notification with oversized extra metadata and thread_id.
        let chat = ApnsNotification {
            title: "Robin".to_string(),
            subtitle: None,
            body: "hey there".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("reason".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("convoId".to_string(), "convo-42".to_string()),
                ("messageId".to_string(), "msg-99".to_string()),
                ("senderDid".to_string(), "did:plc:robin".to_string()),
                ("messageText".to_string(), "hey there".to_string()),
                (
                    "pushDeliveryId".to_string(),
                    "16b2d004-4027-41ba-8d7b-590d619a95ba".to_string(),
                ),
                ("oversizedExtra".to_string(), "y".repeat(5000)),
            ]),
            mutable_content: true,
            thread_id: Some("chat-thread-".to_string() + &"z".repeat(5000)),
            interruption_level: Some("active"),
            collapse_id: None,
            category: Some("CHAT_MESSAGE"),
        };
        let chat_env = build_social_or_chat_fcm_envelope(&reg, &chat).unwrap();
        let chat_data = &chat_env["message"]["data"];
        assert!(serde_json::to_vec(chat_data).unwrap().len() <= FCM_MAX_DATA_PAYLOAD_BYTES);
        assert!(fcm_data_key_value_bytes(chat_data) <= FCM_MAX_DATA_PAYLOAD_BYTES);
        assert_eq!(chat_data["title"], "Catbird");
        assert_eq!(chat_data["body"], "New message");
        assert!(chat_data.get("oversizedExtra").is_none());
        assert!(chat_data.get("threadId").is_none());
        assert_eq!(chat_data["recipientDid"], reg.did);
        assert_eq!(chat_data["convoId"], "convo-42");
        assert_eq!(chat_data["messageId"], "msg-99");
        assert_eq!(chat_data["reason"], "chat_message");
        assert_eq!(chat_data["type"], "chat_message");
        assert_eq!(
            chat_data["pushDeliveryId"],
            "16b2d004-4027-41ba-8d7b-590d619a95ba"
        );
    }
}
