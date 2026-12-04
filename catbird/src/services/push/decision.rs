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
                policy.requires_following(&row.notification_type),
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

        let subject_text = thread_evidence
            .as_ref()
            .and_then(|evidence| evidence.subject_text());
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
        body: words.body,
        user_did: row.recipient_did.clone(),
        custom_data,
        mutable_content: true,
        thread_id: Some(format!(
            "chat:{:x}:{}",
            Sha256::digest(row.recipient_did.as_bytes()),
            convo_id
        )),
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
    // A push with a picture wakes the app's notification extension, which
    // downloads and attaches it. One without stays a plain alert.
    let has_image = image.is_some();
    if let Some(image) = image {
        custom_data.insert(super::alert_image::IMAGE_URL_KEY.to_string(), image);
    }

    ApnsNotification {
        title: words.title,
        body: words.body,
        user_did: row.recipient_did.clone(),
        custom_data,
        mutable_content: has_image,
        thread_id: None,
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
}
