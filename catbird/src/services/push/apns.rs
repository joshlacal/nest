use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

use a2::{
    request::payload::PayloadLike, Client, CollapseId, Error as A2Error, ErrorReason,
    NotificationOptions, Priority, PushType,
};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;
use unicode_segmentation::UnicodeSegmentation;

use crate::config::ApnsConfig;

use super::types::RegistrationRow;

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
impl std::fmt::Debug for ApnsNotification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
    options: NotificationOptions<'a>,
    #[serde(skip)]
    device_token: &'a str,
    aps: NotificationAps,
    #[serde(flatten)]
    data: BTreeMap<String, Value>,
}

// a2 requires `Debug`. The payload holds the alert text, so print none of it.
impl std::fmt::Debug for NotificationPayload<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationPayload")
            .finish_non_exhaustive()
    }
}

impl PayloadLike for NotificationPayload<'_> {
    fn get_device_token(&self) -> &str {
        self.device_token
    }

    fn get_options(&self) -> &NotificationOptions<'_> {
        &self.options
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
    let options = NotificationOptions {
        apns_topic: Some(topic),
        apns_priority: Some(Priority::High),
        // Engagement rollups share a deterministic <=64-byte collapse key;
        // all other deliveries reuse the per-device UUID for retry safety.
        apns_collapse_id: collapse_id.map(CollapseId::new).transpose()?,
        apns_expiration: None,
        // Communication presentation is applied by the extension using
        // INSendMessageIntent; a visible message is still an alert push.
        apns_push_type: Some(PushType::Alert),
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

fn is_bad_device_token(err: &A2Error) -> bool {
    matches!(
        err,
        A2Error::ResponseError(response)
            if response.error.as_ref().map(|body| body.reason == ErrorReason::BadDeviceToken).unwrap_or(false)
    )
}

#[derive(Clone)]
pub struct ApnsDelivery {
    production_client: Arc<Client>,
    sandbox_client: Arc<Client>,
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
        let _key = std::fs::read(key_path).context(format!(
            "Failed to read APNs key file: {}",
            key_path.display()
        ))?;

        // Both clients are built from the same key file — APNs auth tokens
        // aren't endpoint-specific, only which host we POST to.
        let production_client = Client::token(
            std::fs::File::open(key_path)?,
            key_id,
            team_id,
            a2::ClientConfig::new(a2::Endpoint::Production),
        )?;
        let sandbox_client = Client::token(
            std::fs::File::open(key_path)?,
            key_id,
            team_id,
            a2::ClientConfig::new(a2::Endpoint::Sandbox),
        )?;

        Ok(Some(Self {
            production_client: Arc::new(production_client),
            sandbox_client: Arc::new(sandbox_client),
            topic: topic.to_string(),
            default_production: config.production,
        }))
    }

    fn client_for(&self, env: &str) -> &Client {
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

        let first_env = first_try_env(
            registration.apns_environment.as_deref(),
            self.default_production,
        );

        match self.client_for(first_env).send(payload.clone()).await {
            Ok(_) => Ok(first_env),
            Err(err) if is_bad_device_token(&err) => {
                let second_env = other_env(first_env);
                tracing::info!(
                    did = %registration.did,
                    first_env,
                    second_env,
                    "APNs BadDeviceToken on first attempt; retrying on other environment"
                );
                match self.client_for(second_env).send(payload).await {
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

    #[test]
    fn chat_payload_uses_visible_alert_headers_and_standard_aps_fields() {
        let registration = registration();
        let notification = chat_notification();
        let payload = build_payload("blue.catbird", &registration, &notification).unwrap();
        let options = payload.get_options();
        assert_eq!(options.apns_push_type, Some(PushType::Alert));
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
        assert_eq!(payload.options.apns_push_type, Some(PushType::Alert));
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
        let bad_token_err = A2Error::ResponseError(a2::Response {
            error: Some(a2::ErrorBody {
                reason: ErrorReason::BadDeviceToken,
                timestamp: None,
            }),
            apns_id: None,
            code: 400,
        });
        assert!(is_bad_device_token(&bad_token_err));

        let unregistered_err = A2Error::ResponseError(a2::Response {
            error: Some(a2::ErrorBody {
                reason: ErrorReason::Unregistered,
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
