use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

use crate::config::AppState;

use super::{
    apns::ApnsNotification,
    moderation_verdict::Freshness,
    types::{PushPreferencesDocument, QueueRow, RegistrationRow},
    PushServices,
};

#[derive(Clone, Default)]
pub struct PushDecisionEngine;

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Short-lived per-notification disposition; boxing adds heap allocation on delivery"
)]
pub enum QueueDisposition {
    Drop(&'static str),
    /// Readiness may recover; retry under the normal queue age/lease limits.
    Retry(&'static str),
    Deliver(Vec<(RegistrationRow, ApnsNotification)>),
    DeliverWithEvidence(
        Vec<(RegistrationRow, ApnsNotification)>,
        super::thread_evidence::ThreadEvidence,
    ),
}

impl PushDecisionEngine {
    pub fn new() -> Self {
        Self
    }

    pub async fn evaluate(
        &self,
        state: &Arc<AppState>,
        services: &PushServices,
        row: &QueueRow,
    ) -> Result<QueueDisposition> {
        let registrations = services
            .registry
            .list_active_registrations(&row.recipient_did)
            .await?;
        if registrations.is_empty() {
            return Ok(QueueDisposition::Drop("no_active_registrations"));
        }

        // Preferences before any network call: no point asking the appview
        // about a notification the recipient has switched off.
        let Some(policy) = services
            .preferences
            .get_delivery_policy(&row.recipient_did)
            .await?
        else {
            return Ok(QueueDisposition::Retry("preferences_restore_required"));
        };
        let prefs = &policy.preferences;
        if !prefs.is_push_enabled_for(&row.notification_type) {
            return Ok(QueueDisposition::Drop("preferences_disabled"));
        }
        match policy.event_readiness(
            &row.notification_type,
            Some(row.event_timestamp),
            row.thread_root_uri.as_deref(),
        ) {
            super::preferences::EventReadiness::Ready => {}
            super::preferences::EventReadiness::BeforeConsent => {
                return Ok(QueueDisposition::Drop(
                    "source_event_before_catbird_consent",
                ));
            }
            super::preferences::EventReadiness::Hold(reason) => {
                return Ok(QueueDisposition::Retry(reason));
            }
            super::preferences::EventReadiness::NotFollowing => {
                return Ok(QueueDisposition::Drop("actor_not_followed"));
            }
        }

        // One authenticated `getProfile` answers the whole moderation question
        // and supplies the display label. `viewerState` already reports mutes,
        // blocks and list-based mutes/blocks, so Nest no longer mirrors any of
        // it — the mirror had to page every member of every subscribed list
        // inline here, and a list too large for the decision budget wedged the
        // sequential worker and stopped all push delivery. See ADR-022.
        //
        // An `Err` here means the verdict is genuinely unknown: no cached
        // verdict at any age and the appview unreachable. Propagating defers the
        // event rather than delivering it, because a notification from someone
        // the recipient blocked by list cannot be recalled. The queue's 24h
        // staleness guard bounds that deferral.
        let moderation = services
            .moderation
            .resolve_for_notification(
                state,
                &row.recipient_did,
                &row.actor_did,
                policy.requires_following(&row.notification_type)
                    || policy.requires_actor_filter_following(
                        &row.notification_type,
                        &row.recipient_did,
                        &row.actor_did,
                    ),
                policy.requires_actor_filter_evidence(
                    &row.notification_type,
                    &row.recipient_did,
                    &row.actor_did,
                ),
            )
            .await?;

        // A stale verdict means the appview was unreachable and we fell back to
        // a cached answer of unknown age. That is the deliberate availability
        // trade (ADR-022), but it is exactly the case where a since-added list
        // mute could be missed, so it must be visible rather than silent.
        if moderation.freshness == Freshness::Stale {
            tracing::warn!(
                recipient = %row.recipient_did,
                actor = %row.actor_did,
                notification_type = %row.notification_type,
                "Deciding push on stale moderation verdict; appview was unreachable"
            );
        }

        if moderation.verdict.suppresses(&row.notification_type) {
            return Ok(QueueDisposition::Drop("actor_moderated"));
        }
        match policy.actor_filter_readiness(
            &row.notification_type,
            &row.recipient_did,
            &row.actor_did,
            Some(&moderation.verdict),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        ) {
            super::preferences::ActorFilterReadiness::Ready => {}
            super::preferences::ActorFilterReadiness::Filtered(reason) => {
                return Ok(QueueDisposition::Drop(reason));
            }
            super::preferences::ActorFilterReadiness::Hold(reason) => {
                return Ok(QueueDisposition::Retry(reason));
            }
        }

        let thread_evidence = if policy.requires_thread_evidence(&row.notification_type) {
            let evidence = super::thread_evidence::resolve(state, row).await?;
            if evidence.is_muted()
                || services
                    .thread_mutes
                    .is_thread_muted(&row.recipient_did, evidence.root_uri())
                    .await?
            {
                return Ok(QueueDisposition::Drop("thread_muted"));
            }
            Some(evidence)
        } else {
            None
        };
        match policy.suppression_readiness(
            &row.notification_type,
            moderation.verdict.following,
            thread_evidence.is_some(),
        ) {
            super::preferences::EventReadiness::Ready => {}
            super::preferences::EventReadiness::NotFollowing => {
                return Ok(QueueDisposition::Drop("actor_not_followed"))
            }
            super::preferences::EventReadiness::Hold(reason) => anyhow::bail!(reason),
            super::preferences::EventReadiness::BeforeConsent => {
                unreachable!("suppression check does not change source cutoff")
            }
        }

        if let Some(thread_root_uri) = row.thread_root_uri.as_deref() {
            if services
                .thread_mutes
                .is_thread_muted(&row.recipient_did, thread_root_uri)
                .await?
            {
                return Ok(QueueDisposition::Drop("thread_muted"));
            }
        }

        let actor_label = moderation.display_label.clone();
        let actor_avatar_url = moderation.avatar_url.clone();

        let subject_text = thread_evidence
            .as_ref()
            .and_then(|evidence| evidence.subject_text());
        let resolved_root_uri = thread_evidence.as_ref().map(|evidence| {
            if row.notification_type == "quote" {
                evidence.relevant_uri()
            } else {
                evidence.root_uri()
            }
        });
        // A picture is shown only when the recipient has a reason to expect it.
        let picture_allowed =
            super::alert_image::may_show(&row.notification_type, moderation.verdict.following);
        let extras = AlertExtras {
            subject_text,
            image: thread_evidence
                .as_ref()
                .and_then(|evidence| evidence.image())
                .filter(|_| picture_allowed),
            picture_allowed,
            thread_root_uri: resolved_root_uri,
            actor_avatar_url: actor_avatar_url.as_deref(),
        };
        let notification = build_notification(row, prefs, actor_label.as_deref(), extras);
        let deliveries = registrations
            .into_iter()
            .map(|registration| (registration, notification.clone()))
            .collect();

        Ok(match thread_evidence {
            Some(evidence) => QueueDisposition::DeliverWithEvidence(deliveries, evidence),
            None => QueueDisposition::Deliver(deliveries),
        })
    }
}

/// The words on the lock screen.
///
/// Whenever the body carries a post or a message, the title says who did what
/// ("Robin replied", "Robin liked your post") so the body is never mistaken
/// for something else. Words the actor wrote are shown bare. A post the actor
/// only liked or reposted is shown inside quotation marks: it is not their
/// words, and both a reader and the system's notification summary need to see
/// that. With no text to show, the title is the person and the body names what
/// happened.
struct AlertWords {
    title: String,
    body: String,
}

fn alert_words(
    notification_type: &str,
    actor: &str,
    text: &str,
    subject_text: Option<&str>,
) -> AlertWords {
    let text = truncate(text.trim(), ALERT_TEXT_MAX_CHARS);
    let subject = truncate(
        subject_text.unwrap_or_default().trim(),
        ALERT_TEXT_MAX_CHARS,
    );
    let plain = |body: &str| AlertWords {
        title: actor.to_string(),
        body: body.to_string(),
    };
    // A push that quotes someone says what they did in the title, so the body
    // is free for their words.
    let quoting = |did: &str, without_text: &str| {
        if text.is_empty() {
            plain(without_text)
        } else {
            AlertWords {
                title: format!("{actor} {did}"),
                body: text.clone(),
            }
        }
    };
    // A like or a repost: the body is the post it was about, in quotation marks.
    let acting_on = |did: &str, without_text: &str| {
        if subject.is_empty() {
            plain(without_text)
        } else {
            AlertWords {
                title: format!("{actor} {did}"),
                body: format!("\u{201C}{subject}\u{201D}"),
            }
        }
    };
    match notification_type {
        "like" => acting_on("liked your post", "Liked your post"),
        "via_like" => acting_on("liked your repost", "Liked your repost"),
        "repost" => acting_on("reposted your post", "Reposted your post"),
        "via_repost" => acting_on("reposted your repost", "Reposted your repost"),
        "follow" => plain("Followed you"),
        "reply" => quoting("replied", "Replied to you"),
        "mention" => quoting("mentioned you", "Mentioned you"),
        "quote" => quoting("quoted you", "Quoted your post"),
        "activity_post" => quoting("posted", "Posted"),
        "activity_reply" => quoting("replied", "Replied"),
        "chat_message" => {
            if text.is_empty() {
                plain("Sent you a message")
            } else {
                AlertWords {
                    title: actor.to_string(),
                    body: text,
                }
            }
        }
        _ => AlertWords {
            title: "Catbird".to_string(),
            body: "New notification".to_string(),
        },
    }
}

/// The most post or message text an alert shows, in characters.
const ALERT_TEXT_MAX_CHARS: usize = 160;

/// What the delivery decision learned beyond the queue row.
#[derive(Clone, Copy, Default)]
struct AlertExtras<'a> {
    /// The liked or reposted post's text.
    subject_text: Option<&'a str>,
    /// A social push's picture, already cleared by `alert_image::may_show`.
    image: Option<&'a str>,
    /// Whether this push may show a picture at all. A chat push carries its
    /// picture inside the sealed preview, so the rule is applied when it opens.
    picture_allowed: bool,
    /// Thread root (or quoted post URI for `quote`) resolved from `ThreadEvidence`.
    thread_root_uri: Option<&'a str>,
    /// Allowlisted Bluesky CDN avatar URL for the actor (when unlabeled).
    actor_avatar_url: Option<&'a str>,
}

pub fn acct_hash16(did: &str) -> String {
    let digest = Sha256::digest(did.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn uri_hash24(uri: &str) -> String {
    let digest = Sha256::digest(uri.as_bytes());
    let mut out = String::with_capacity(24);
    for b in &digest[..12] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn extract_quoted_uri(row: &QueueRow) -> Option<&str> {
    let embed = row.event_record_json.get("embed")?;
    match embed.get("$type").and_then(serde_json::Value::as_str) {
        Some("app.bsky.embed.record") => embed.get("record"),
        Some("app.bsky.embed.recordWithMedia") => embed
            .get("record")
            .filter(|record| {
                record.get("$type").and_then(serde_json::Value::as_str)
                    == Some("app.bsky.embed.record")
            })
            .and_then(|record| record.get("record")),
        _ => None,
    }
    .and_then(|record| record.get("uri"))
    .and_then(serde_json::Value::as_str)
}

pub fn social_thread_id(row: &QueueRow, root_uri: Option<&str>) -> String {
    let acct = acct_hash16(&row.recipient_did);
    let own_uri = format!("at://{}/{}", row.actor_did, row.event_path);
    match row.notification_type.as_str() {
        "like" => {
            let target = row.subject_uri.as_deref().unwrap_or(&own_uri);
            format!("likes:{acct}:{}", uri_hash24(target))
        }
        "via_like" => {
            let target = row.subject_uri.as_deref().unwrap_or(&own_uri);
            format!("via_likes:{acct}:{}", uri_hash24(target))
        }
        "repost" => {
            let target = row.subject_uri.as_deref().unwrap_or(&own_uri);
            format!("reposts:{acct}:{}", uri_hash24(target))
        }
        "via_repost" => {
            let target = row.subject_uri.as_deref().unwrap_or(&own_uri);
            format!("via_reposts:{acct}:{}", uri_hash24(target))
        }
        "follow" => format!("follows:{acct}"),
        "reply" => {
            let target = root_uri
                .or(row.thread_root_uri.as_deref())
                .or(row.subject_uri.as_deref())
                .unwrap_or(&own_uri);
            format!("replies:{acct}:{}", uri_hash24(target))
        }
        "mention" => {
            let target = root_uri
                .or(row.thread_root_uri.as_deref())
                .or(row.subject_uri.as_deref())
                .unwrap_or(&own_uri);
            format!("mentions:{acct}:{}", uri_hash24(target))
        }
        "quote" => {
            let target = root_uri
                .or_else(|| extract_quoted_uri(row))
                .or(row.subject_uri.as_deref())
                .unwrap_or(&own_uri);
            format!("quotes:{acct}:{}", uri_hash24(target))
        }
        "activity_post" | "activity_reply" => {
            format!("activity:{acct}:{}", uri_hash24(&row.actor_did))
        }
        _ => format!("social:{acct}"),
    }
}

pub fn engagement_collapse_id(
    notification_type: &str,
    recipient_did: &str,
    subject_uri: Option<&str>,
) -> Option<String> {
    let prefix = match notification_type {
        "like" => "like",
        "via_like" => "vlike",
        "repost" => "repost",
        "via_repost" => "vrepost",
        _ => return None,
    };
    let subject = subject_uri.map(str::trim).filter(|s| !s.is_empty())?;
    Some(format!(
        "{prefix}:{}:{}",
        acct_hash16(recipient_did),
        uri_hash24(subject)
    ))
}

pub fn apply_rollup_title(
    notification: &mut ApnsNotification,
    notification_type: &str,
    rollup: &super::rollup::RollupSummary,
    has_subject_text: bool,
) {
    notification.title =
        super::rollup::format_rolled_up_title(notification_type, rollup, has_subject_text);
}

fn subtitle_for(notification_type: &str, has_subject_text: bool) -> Option<String> {
    match notification_type {
        "like" | "repost" if has_subject_text => Some("Your post".to_string()),
        "via_like" | "via_repost" if has_subject_text => Some("Your repost".to_string()),
        "reply" => Some("Replied to you".to_string()),
        "mention" => Some("Mentioned you".to_string()),
        "quote" => Some("Quoted your post".to_string()),
        "activity_post" | "activity_reply" => Some("Subscribed activity".to_string()),
        _ => None,
    }
}

fn interruption_level_for(notification_type: &str) -> Option<&'static str> {
    match notification_type {
        "like" | "via_like" | "repost" | "via_repost" | "follow" => Some("passive"),
        "reply" | "mention" | "quote" | "activity_post" | "activity_reply" | "chat_message" => {
            Some("active")
        }
        _ => Some("passive"),
    }
}

fn build_chat_notification(
    row: &QueueRow,
    actor_label: Option<&str>,
    picture_allowed: bool,
) -> ApnsNotification {
    let field = |key: &str| {
        row.event_record_json
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
    };
    let convo_id = field("convoId");
    let message_id = field("messageId");
    // The preview, sealed in the row by this process. It does not open after a
    // restart, and it is gone once the queue has erased it (a held or
    // long-retried row); the alert then says only that a message arrived.
    let preview = super::chat_text_seal::open_preview(
        field(super::chat_text_seal::SEALED_TEXT_KEY),
        &row.recipient_did,
        message_id,
    )
    .unwrap_or_default();
    let image = preview
        .image
        .as_deref()
        .filter(|_| picture_allowed)
        .and_then(super::alert_image::allowed);
    let preview = preview.text;
    let words = alert_words(
        "chat_message",
        actor_label.unwrap_or("New message"),
        &preview,
        None,
    );

    let mut custom_data = HashMap::new();
    custom_data.insert("type".to_string(), "chat_message".to_string());
    custom_data.insert("recipientDid".to_string(), row.recipient_did.clone());
    custom_data.insert("convoId".to_string(), convo_id.to_string());
    custom_data.insert("messageId".to_string(), message_id.to_string());
    custom_data.insert("senderDid".to_string(), row.actor_did.clone());
    // The app's notification extension rewrites the alert from this key; without
    // it the extension falls back to its own generic line.
    if words.body != "Sent you a message" {
        custom_data.insert("messageText".to_string(), words.body.clone());
    }
    // The picture of a post the message shares. The extension downloads it.
    if let Some(image) = image {
        custom_data.insert(super::alert_image::IMAGE_URL_KEY.to_string(), image);
    }

    ApnsNotification {
        title: words.title,
        subtitle: None,
        body: words.body,
        user_did: row.recipient_did.clone(),
        custom_data,
        mutable_content: true,
        thread_id: Some(format!(
            "chat:{:x}:{}",
            Sha256::digest(row.recipient_did.as_bytes()),
            convo_id
        )),
        interruption_level: Some("active"),
        collapse_id: None,
        category: Some("CHAT_MESSAGE"),
    }
}

fn build_notification(
    row: &QueueRow,
    _prefs: &PushPreferencesDocument,
    actor_label: Option<&str>,
    extras: AlertExtras<'_>,
) -> ApnsNotification {
    if row.notification_type == "chat_message" {
        return build_chat_notification(row, actor_label, extras.picture_allowed);
    }
    let actor_label = actor_label
        .map(str::to_string)
        .unwrap_or_else(|| fallback_actor_label(&row.actor_did));

    let text = row
        .event_record_json
        .get("text")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let words = alert_words(
        &row.notification_type,
        &actor_label,
        text,
        extras.subject_text,
    );
    // Re-checked here so nothing but a Bluesky CDN address can leave in a push.
    let image = extras.image.and_then(super::alert_image::allowed);

    let mut custom_data = HashMap::new();
    custom_data.insert("reason".to_string(), row.notification_type.clone());
    custom_data.insert("recipientDid".to_string(), row.recipient_did.clone());
    custom_data.insert("actorDid".to_string(), row.actor_did.clone());
    custom_data.insert("actorLabel".to_string(), actor_label);
    custom_data.insert("eventCid".to_string(), row.event_cid.clone());
    custom_data.insert("eventPath".to_string(), row.event_path.clone());
    custom_data.insert(
        "eventTimestamp".to_string(),
        row.event_timestamp.to_string(),
    );
    if let Some(subject_uri) = &row.subject_uri {
        custom_data.insert("subjectUri".to_string(), subject_uri.clone());
    }
    if let Some(thread_root_uri) = &row.thread_root_uri {
        custom_data.insert("threadRootUri".to_string(), thread_root_uri.clone());
    }
    let is_speech = matches!(
        row.notification_type.as_str(),
        "reply" | "mention" | "quote"
    );
    if is_speech {
        if let Some(avatar_url) = extras
            .actor_avatar_url
            .and_then(super::alert_image::allowed)
        {
            custom_data.insert("actorAvatarUrl".to_string(), avatar_url);
        }
    }
    // A push with a picture or speech classification wakes the app's notification extension.
    let has_image = image.is_some();
    if let Some(image) = image {
        custom_data.insert(super::alert_image::IMAGE_URL_KEY.to_string(), image);
    }
    let has_subject_text = extras
        .subject_text
        .is_some_and(|text| !text.trim().is_empty());

    ApnsNotification {
        title: words.title,
        subtitle: subtitle_for(&row.notification_type, has_subject_text),
        body: words.body,
        user_did: row.recipient_did.clone(),
        custom_data,
        mutable_content: has_image || is_speech,
        thread_id: Some(social_thread_id(row, extras.thread_root_uri)),
        interruption_level: interruption_level_for(&row.notification_type),
        collapse_id: engagement_collapse_id(
            &row.notification_type,
            &row.recipient_did,
            row.subject_uri.as_deref(),
        ),
        category: None,
    }
}

fn fallback_actor_label(actor_did: &str) -> String {
    if actor_did.starts_with("did:") {
        "Someone".to_string()
    } else {
        truncate(actor_did, 80)
    }
}

fn truncate(value: &str, max_len: usize) -> String {
    if value.chars().count() <= max_len {
        return value.to_string();
    }
    value.chars().take(max_len).collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::OffsetDateTime;

    fn queue_row(notification_type: &str) -> QueueRow {
        QueueRow {
            id: 1,
            recipient_did: "did:plc:recipient".to_string(),
            actor_did: "did:plc:alice123".to_string(),
            notification_type: notification_type.to_string(),
            event_cid: "bafy-cid".to_string(),
            event_path: "app.bsky.feed.like/3abc".to_string(),
            subject_uri: None,
            thread_root_uri: None,
            event_record_json: json!({ "text": "hello from the post" }),
            event_timestamp: 1_771_234_567,
            created_at: OffsetDateTime::now_utc(),
            attempts: 0,
            lease_token: None,
            lease_version: 0,
            auth_generation: 1,
        }
    }

    #[test]
    fn social_notification_body_uses_hydrated_actor_label() {
        let row = queue_row("like");

        let notification = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Alice Example"),
            AlertExtras::default(),
        );

        assert_eq!(notification.title, "Alice Example");
        assert_eq!(notification.body, "Liked your post");
        assert!(!notification.body.contains("did:plc"));
    }

    #[test]
    fn social_notification_body_avoids_raw_did_when_label_missing() {
        let row = queue_row("repost");

        let notification = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            None,
            AlertExtras::default(),
        );

        assert_eq!(notification.title, "Someone");
        assert_eq!(notification.body, "Reposted your post");
        assert!(!notification.body.contains("did:plc"));
    }

    #[test]
    fn chat_notification_shows_the_message_and_keeps_account_and_message_routing() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({
            "convoId": "conversation-1",
            "messageId": "message-1",
            "sealedText": sealed("see you at six", "did:plc:recipient", "message-1"),
            "messageText": "a key the chat alert never reads",
            "text": "a key the chat alert never reads",
            "recipientDid": "did:plc:untrusted-event-recipient",
            "senderDid": "did:plc:untrusted-event-sender"
        });
        let notification = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Alice"),
            AlertExtras::default(),
        );
        assert_eq!(notification.title, "Alice");
        assert_eq!(notification.body, "see you at six");
        assert_eq!(notification.user_did, row.recipient_did);
        assert_eq!(
            notification.custom_data,
            HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), row.recipient_did.clone()),
                ("senderDid".to_string(), row.actor_did.clone()),
                ("convoId".to_string(), "conversation-1".to_string()),
                ("messageId".to_string(), "message-1".to_string()),
                ("messageText".to_string(), "see you at six".to_string()),
            ])
        );
        assert!(notification.mutable_content);
        assert_eq!(notification.thread_id.as_deref(), Some("chat:aade54abfc42f9f1c0919f253ea44189672ec4125865c3cb292e4b933df6ad1a:conversation-1"));
    }

    fn sealed(text: &str, recipient_did: &str, message_id: &str) -> Option<String> {
        sealed_with(text, None, recipient_did, message_id)
    }

    fn sealed_with(
        text: &str,
        image: Option<&str>,
        recipient_did: &str,
        message_id: &str,
    ) -> Option<String> {
        use super::super::chat_text_seal::{seal_preview, ChatPreview};
        seal_preview(
            &ChatPreview {
                text: text.to_string(),
                image: image.map(str::to_string),
            },
            recipient_did,
            message_id,
        )
    }

    const THUMB: &str = "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:a/bafy@jpeg";

    #[test]
    fn a_social_push_with_a_picture_wakes_the_extension_and_one_without_does_not() {
        let row = queue_row("like");
        let with_picture = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                subject_text: None,
                image: Some(THUMB),
                picture_allowed: true,
                ..Default::default()
            },
        );
        assert!(with_picture.mutable_content);
        assert_eq!(with_picture.custom_data["imageUrl"], THUMB);
        assert!(!with_picture.custom_data.contains_key("type"));

        let plain = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras::default(),
        );
        assert!(!plain.mutable_content);
        assert!(!plain.custom_data.contains_key("imageUrl"));

        let off_cdn = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                subject_text: None,
                image: Some("https://evil.example/x.jpg"),
                picture_allowed: true,
                ..Default::default()
            },
        );
        assert!(!off_cdn.mutable_content);
        assert!(!off_cdn.custom_data.contains_key("imageUrl"));
    }

    #[test]
    fn a_chat_picture_is_shown_only_when_the_sender_is_followed() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({
            "convoId": "c", "messageId": "m",
            "sealedText": sealed_with("look at this", Some(THUMB), &row.recipient_did, "m")
        });
        let followed = build_chat_notification(&row, Some("Alice"), true);
        assert_eq!(followed.body, "look at this");
        assert_eq!(followed.custom_data["imageUrl"], THUMB);
        let stranger = build_chat_notification(&row, Some("Alice"), false);
        assert_eq!(stranger.body, "look at this");
        assert!(!stranger.custom_data.contains_key("imageUrl"));
    }

    #[test]
    fn a_preview_sealed_for_another_row_is_not_shown() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({
            "convoId": "c", "messageId": "m",
            "sealedText": sealed("not yours", "did:plc:someone-else", "m")
        });
        let notification = build_chat_notification(&row, Some("Alice"), false);
        assert_eq!(notification.body, "Sent you a message");
    }

    #[test]
    fn chat_notification_without_text_says_only_that_a_message_arrived() {
        // An image-only message, or a row whose text the queue has erased.
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({ "convoId": "conversation-1", "messageId": "message-1" });
        let notification = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            Some("Alice"),
            AlertExtras::default(),
        );
        assert_eq!(notification.title, "Alice");
        assert_eq!(notification.body, "Sent you a message");
        assert!(!notification.custom_data.contains_key("messageText"));

        let unnamed = build_notification(
            &row,
            &PushPreferencesDocument::default(),
            None,
            AlertExtras::default(),
        );
        assert_eq!(unnamed.title, "New message");
    }

    #[test]
    fn chat_preview_is_cut_to_what_the_alert_shows() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({
            "convoId": "c", "messageId": "m",
            "sealedText": sealed(&"é".repeat(500), &row.recipient_did, "m")
        });
        let notification = build_chat_notification(&row, Some("Alice"), false);
        assert_eq!(notification.body.chars().count(), ALERT_TEXT_MAX_CHARS);
        assert_eq!(notification.custom_data["messageText"], notification.body);
    }

    #[test]
    fn every_kind_of_push_reads_who_then_what() {
        let words = |kind: &str, text: &str| {
            let w = alert_words(kind, "Robin", text, None);
            (w.title, w.body)
        };
        let pair = |title: &str, body: &str| (title.to_string(), body.to_string());
        assert_eq!(words("like", "ignored"), pair("Robin", "Liked your post"));
        assert_eq!(words("via_like", ""), pair("Robin", "Liked your repost"));
        assert_eq!(words("repost", ""), pair("Robin", "Reposted your post"));
        assert_eq!(
            words("via_repost", ""),
            pair("Robin", "Reposted your repost")
        );
        assert_eq!(words("follow", ""), pair("Robin", "Followed you"));
        assert_eq!(
            words("reply", " hi there "),
            pair("Robin replied", "hi there")
        );
        assert_eq!(words("reply", ""), pair("Robin", "Replied to you"));
        assert_eq!(words("mention", "hey"), pair("Robin mentioned you", "hey"));
        assert_eq!(words("mention", ""), pair("Robin", "Mentioned you"));
        assert_eq!(words("quote", "look"), pair("Robin quoted you", "look"));
        assert_eq!(words("quote", ""), pair("Robin", "Quoted your post"));
        assert_eq!(words("activity_post", "news"), pair("Robin posted", "news"));
        assert_eq!(words("activity_post", ""), pair("Robin", "Posted"));
        assert_eq!(words("activity_reply", "yes"), pair("Robin replied", "yes"));
        assert_eq!(words("chat_message", "hello"), pair("Robin", "hello"));
        assert_eq!(
            words("chat_message", ""),
            pair("Robin", "Sent you a message")
        );
        assert_eq!(
            words("something_new", "x"),
            pair("Catbird", "New notification")
        );
    }

    #[test]
    fn a_like_or_repost_quotes_the_post_it_was_about() {
        let words = |kind: &str, subject: Option<&str>| {
            let w = alert_words(kind, "Robin", "", subject);
            (w.title, w.body)
        };
        let pair = |title: &str, body: &str| (title.to_string(), body.to_string());
        assert_eq!(
            words("like", Some(" spring is here ")),
            pair("Robin liked your post", "\u{201C}spring is here\u{201D}")
        );
        assert_eq!(
            words("via_like", Some("a")),
            pair("Robin liked your repost", "\u{201C}a\u{201D}")
        );
        assert_eq!(
            words("repost", Some("a")),
            pair("Robin reposted your post", "\u{201C}a\u{201D}")
        );
        assert_eq!(
            words("via_repost", Some("a")),
            pair("Robin reposted your repost", "\u{201C}a\u{201D}")
        );
        // A post with no text (a photo), or no read of it: name what happened.
        assert_eq!(words("like", Some("  ")), pair("Robin", "Liked your post"));
        assert_eq!(words("like", None), pair("Robin", "Liked your post"));
        // Only likes and reposts quote. A reply shows the reply.
        let reply = alert_words("reply", "Robin", "agreed", Some("my post"));
        assert_eq!((reply.title, reply.body), pair("Robin replied", "agreed"));
        // The quotation is cut to the alert length, marks outside the cut.
        let long = alert_words("like", "Robin", "", Some(&"x".repeat(400)));
        assert_eq!(long.body.chars().count(), ALERT_TEXT_MAX_CHARS + 2);
    }

    #[test]
    fn debug_output_never_carries_text() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({ "convoId": "c", "messageId": "m", "sealedText": sealed("sekrit words", &row.recipient_did, "m") });
        let notification = build_chat_notification(&row, Some("Alice"), false);
        assert!(!format!("{row:?}").contains("sekrit"));
        assert!(!format!("{notification:?}").contains("sekrit"));
    }

    #[test]
    fn chat_thread_is_stable_for_messages_and_scoped_to_account_and_conversation() {
        let mut row = queue_row("chat_message");
        row.event_record_json = json!({ "convoId": "conversation-1", "messageId": "message-1" });
        let first = build_chat_notification(&row, None, false);
        row.event_record_json["messageId"] = json!("message-2");
        assert_eq!(
            first.thread_id,
            build_chat_notification(&row, None, false).thread_id
        );
        row.recipient_did = "did:plc:other-account".to_string();
        assert_ne!(
            first.thread_id,
            build_chat_notification(&row, None, false).thread_id
        );
        row.recipient_did = first.user_did.clone();
        row.event_record_json["convoId"] = json!("conversation-2");
        assert_ne!(
            first.thread_id,
            build_chat_notification(&row, None, false).thread_id
        );
    }

    #[test]
    fn reaction_and_speech_notifications_enforce_speaker_delimiters_and_thread_isolation() {
        let mut like_row = queue_row("like");
        like_row.subject_uri = Some("at://did:plc:recipient/app.bsky.feed.post/3jxyz".to_string());
        let like = build_notification(
            &like_row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                subject_text: Some("can you change your language from russian..."),
                image: None,
                picture_allowed: true,
                actor_avatar_url: Some(
                    "https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/cid@jpeg",
                ),
                ..Default::default()
            },
        );
        assert_eq!(like.title, "Robin liked your post");
        assert_eq!(like.subtitle.as_deref(), Some("Your post"));
        assert_eq!(
            like.body,
            "\u{201C}can you change your language from russian...\u{201D}"
        );
        assert_eq!(like.interruption_level, Some("passive"));
        assert!(!like.mutable_content);
        assert_eq!(
            like.custom_data.get("recipientDid").map(String::as_str),
            Some("did:plc:recipient")
        );
        assert!(!like.custom_data.contains_key("actorAvatarUrl"));
        let acct = acct_hash16(&like_row.recipient_did);
        let subj_hash = uri_hash24(like_row.subject_uri.as_deref().unwrap());
        assert_eq!(
            like.thread_id.as_deref(),
            Some(format!("likes:{acct}:{subj_hash}").as_str())
        );
        let like_collapse = like.collapse_id.as_deref().unwrap();
        assert_eq!(like_collapse, format!("like:{acct}:{subj_hash}"));
        assert!(like_collapse.len() <= 64);

        let mut via_like_row = queue_row("via_like");
        via_like_row.subject_uri = Some("at://did:plc:other/app.bsky.feed.post/3jxyz".to_string());
        let via_like = build_notification(
            &via_like_row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                subject_text: Some("reposted gem"),
                ..Default::default()
            },
        );
        assert_eq!(via_like.subtitle.as_deref(), Some("Your repost"));
        assert_eq!(via_like.interruption_level, Some("passive"));
        assert!(via_like
            .thread_id
            .as_deref()
            .unwrap()
            .starts_with("via_likes:"));
        assert!(via_like
            .collapse_id
            .as_deref()
            .unwrap()
            .starts_with("vlike:"));
        assert!(via_like.collapse_id.as_deref().unwrap().len() <= 64);

        let mut via_repost_row = queue_row("via_repost");
        via_repost_row.subject_uri =
            Some("at://did:plc:other/app.bsky.feed.post/3jxyz".to_string());
        let via_repost = build_notification(
            &via_repost_row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                subject_text: Some("reposted gem"),
                ..Default::default()
            },
        );
        assert_eq!(via_repost.subtitle.as_deref(), Some("Your repost"));
        assert_eq!(via_repost.interruption_level, Some("passive"));
        assert!(via_repost
            .thread_id
            .as_deref()
            .unwrap()
            .starts_with("via_reposts:"));
        assert!(via_repost
            .collapse_id
            .as_deref()
            .unwrap()
            .starts_with("vrepost:"));
        assert!(via_repost.collapse_id.as_deref().unwrap().len() <= 64);

        let mut reply_row = queue_row("reply");
        reply_row.event_path = "app.bsky.feed.post/3r1".to_string();
        reply_row.subject_uri = Some("at://did:plc:alice123/app.bsky.feed.post/3r1".to_string());
        reply_row.thread_root_uri =
            Some("at://did:plc:recipient/app.bsky.feed.post/3root".to_string());
        let reply = build_notification(
            &reply_row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                actor_avatar_url: Some(
                    "https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/cid@jpeg",
                ),
                ..Default::default()
            },
        );
        assert_eq!(reply.subtitle.as_deref(), Some("Replied to you"));
        assert_eq!(reply.interruption_level, Some("active"));
        assert!(reply.mutable_content);
        assert!(reply.collapse_id.is_none());
        assert!(reply.thread_id.as_deref().unwrap().starts_with("replies:"));
        assert_eq!(
            reply.custom_data.get("actorAvatarUrl").map(String::as_str),
            Some("https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/cid@jpeg")
        );

        let mut mention_row = queue_row("mention");
        mention_row.event_path = "app.bsky.feed.post/3m1".to_string();
        let mention = build_notification(
            &mention_row,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras {
                actor_avatar_url: Some("https://evil.example/avatar.jpg"),
                ..Default::default()
            },
        );
        assert_eq!(mention.subtitle.as_deref(), Some("Mentioned you"));
        assert_eq!(mention.interruption_level, Some("active"));
        assert!(mention.mutable_content);
        assert!(mention.collapse_id.is_none());
        assert!(mention
            .thread_id
            .as_deref()
            .unwrap()
            .starts_with("mentions:"));
        assert!(!mention.custom_data.contains_key("actorAvatarUrl"));

        let mut quote_row_val = queue_row("quote");
        quote_row_val.event_path = "app.bsky.feed.post/3q1".to_string();
        quote_row_val.event_record_json = json!({
            "text": "adding thoughts",
            "embed": {
                "$type": "app.bsky.embed.record",
                "record": { "uri": "at://did:plc:recipient/app.bsky.feed.post/3quoted" }
            }
        });
        let quote = build_notification(
            &quote_row_val,
            &PushPreferencesDocument::default(),
            Some("Robin"),
            AlertExtras::default(),
        );
        assert_eq!(quote.subtitle.as_deref(), Some("Quoted your post"));
        assert_eq!(quote.interruption_level, Some("active"));
        assert!(quote.mutable_content);
        assert!(quote.collapse_id.is_none());
        let quoted_hash = uri_hash24("at://did:plc:recipient/app.bsky.feed.post/3quoted");
        assert_eq!(
            quote.thread_id.as_deref(),
            Some(format!("quotes:{acct}:{quoted_hash}").as_str())
        );
    }
}
