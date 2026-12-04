use serde::Deserialize;
use sqlx::FromRow;
use time::OffsetDateTime;

/// Row from chat_poll_state table
#[derive(Debug, Clone, FromRow)]
pub struct ChatPollRow {
    pub account_did: String,
    pub chat_cursor: Option<String>,
    pub next_poll_at: OffsetDateTime,
    pub last_poll_at: Option<OffsetDateTime>,
    pub poll_tier: i16,
    pub foreground_lease_until: Option<OffsetDateTime>,
    pub pds_host: String,
    pub last_429_at: Option<OffsetDateTime>,
    pub last_retry_after_secs: Option<i32>,
    pub last_notified_message_id: Option<String>,
    pub primed_at: Option<OffsetDateTime>,
    #[sqlx(default)]
    pub last_chat_activity_at: Option<OffsetDateTime>,
    #[sqlx(default)]
    pub last_app_activity_at: Option<OffsetDateTime>,
}

/// Deserialized response from chat.bsky.convo.getLog
#[derive(Debug, Deserialize)]
pub struct GetLogResponse {
    /// getLog may omit the cursor when there are no log entries.
    #[serde(default)]
    pub cursor: String,
    pub logs: Vec<LogEntry>,
}

/// A single log entry from getLog — uses serde tagged enum
#[derive(Debug, Deserialize)]
#[serde(tag = "$type")]
pub enum LogEntry {
    #[serde(rename = "chat.bsky.convo.defs#logCreateMessage")]
    CreateMessage(LogMessageEvent),
    #[serde(rename = "chat.bsky.convo.defs#logDeleteMessage")]
    DeleteMessage(LogMessageEvent),
    #[serde(
        rename = "chat.bsky.convo.defs#logReadMessage",
        alias = "chat.bsky.convo.defs#logReadConvo"
    )]
    ReadMessage(LogConvoEvent),
    #[serde(rename = "chat.bsky.convo.defs#logMuteConvo")]
    MuteConvo(LogConvoEvent),
    #[serde(rename = "chat.bsky.convo.defs#logUnmuteConvo")]
    UnmuteConvo(LogConvoEvent),
    #[serde(other)]
    Unknown,
}

/// Minimal shared shape for account read and mute log events. Read events
/// may reference system messages without a sender; the unused message union
/// does not need to be deserialized for revision-based suppression.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogConvoEvent {
    pub convo_id: String,
    pub rev: String,
}

#[cfg(test)]
impl From<LogMessageEvent> for LogConvoEvent {
    fn from(event: LogMessageEvent) -> Self {
        Self {
            convo_id: event.convo_id,
            rev: event.rev,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogMessageEvent {
    pub convo_id: String,
    pub rev: String,
    pub message: LogMessage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogMessage {
    pub id: String,
    pub sender: LogSender,
    #[serde(default)]
    pub text: Option<String>,
    /// A shared post or a join link. Message content: never logged.
    #[serde(default)]
    pub embed: Option<serde_json::Value>,
    pub sent_at: String,
}

// Message text must never reach a log line, so `Debug` leaves it out.
impl std::fmt::Debug for LogMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogMessage")
            .field("id", &self.id)
            .field("sender", &self.sender)
            .field("text", &self.text.as_ref().map(|_| "<redacted>"))
            .field("embed", &self.embed.as_ref().map(|_| "<redacted>"))
            .field("sent_at", &self.sent_at)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct LogSender {
    pub did: String,
}

/// For mute sync — minimal convo view from listConvos
#[derive(Debug, Deserialize)]
pub struct ListConvosResponse {
    pub convos: Vec<ConvoView>,
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConvoView {
    pub id: String,
    #[serde(default)]
    pub muted: bool,
}

/// The most message text a push alert shows, in characters. Nothing longer is
/// ever queued.
pub const CHAT_PUSH_TEXT_MAX_CHARS: usize = 160;

/// The part of a message a push alert shows: trimmed, and cut to
/// `CHAT_PUSH_TEXT_MAX_CHARS`. Empty for a message with no text.
pub fn chat_push_preview(text: Option<&str>) -> String {
    text.unwrap_or_default()
        .trim()
        .chars()
        .take(CHAT_PUSH_TEXT_MAX_CHARS)
        .collect()
}

/// Push event passed from poller to the durable queue.
///
/// `message_text` is the alert preview, in memory only. The queue never
/// writes it to the database in the clear: `push::queue` stores it sealed
/// (`push::chat_text_seal`) and erases even that when the push is handed to
/// Apple, the row is held, or `CHAT_TEXT_RETENTION_SECS` pass. It must never
/// be logged: `Debug` leaves it out.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatPushEvent {
    pub recipient_did: String,
    pub sender_did: String,
    pub convo_id: String,
    pub message_id: String,
    #[serde(default)]
    pub message_text: String,
    /// The picture of a post the message shares, if it may be shown
    /// (`push::alert_image`). Message content: never serialized in the clear,
    /// only inside the sealed preview.
    #[serde(default, skip_serializing)]
    pub image_url: Option<String>,
    pub sent_at: String,
    pub auth_generation: i64,
    /// Source log revision for durable read suppression; legacy events omit it.
    #[serde(default)]
    pub log_rev: Option<String>,
}

impl std::fmt::Debug for ChatPushEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatPushEvent")
            .field("recipient_did", &self.recipient_did)
            .field("sender_did", &self.sender_did)
            .field("convo_id", &self.convo_id)
            .field("message_id", &self.message_id)
            .field("message_text", &"<redacted>")
            .field("image_url", &self.image_url.as_ref().map(|_| "<redacted>"))
            .field("sent_at", &self.sent_at)
            .field("auth_generation", &self.auth_generation)
            .field("log_rev", &self.log_rev)
            .finish()
    }
}

impl ChatPushEvent {
    /// Stable identity shared by outbox insertion and durable delivery receipts.
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}:chat_message:{}:{}",
            self.recipient_did, self.convo_id, self.message_id
        )
    }
}

pub const TIER_HOT: i16 = 1;
pub const TIER_WARM: i16 = 2;
pub const TIER_IDLE: i16 = 3;
pub const TIER_COLD: i16 = 4;

/// Stay in TIER_HOT (5s) for 10 minutes after the last sent or received DM.
pub const HOT_ACTIVITY_WINDOW_SECS: i64 = 10 * 60;
/// Stay in TIER_WARM (15s) for 4 hours after the last chat or app activity.
pub const WARM_ACTIVITY_WINDOW_SECS: i64 = 4 * 3600;
/// Stay in TIER_IDLE (60s) for 24 hours after the last chat or app activity before decaying to TIER_COLD (300s).
pub const IDLE_ACTIVITY_WINDOW_SECS: i64 = 24 * 3600;

pub fn tier_interval_secs(tier: i16) -> i64 {
    match tier {
        TIER_HOT => 5,
        TIER_WARM => 15,
        TIER_IDLE => 60,
        TIER_COLD => 300,
        _ => 15,
    }
}

/// Compute the next adaptive poll tier from recent chat and app activity timestamps.
///
/// - `had_chat_activity_now` or `last_chat_activity_at` within 10 min → `TIER_HOT` (5s)
/// - `max(last_chat_activity_at, last_app_activity_at)` within 4h → `TIER_WARM` (15s)
/// - within 24h → `TIER_IDLE` (60s)
/// - older than 24h → `TIER_COLD` (300s)
/// - neither timestamp present (unseeded legacy row) → `TIER_IDLE` (60s)
pub fn compute_poll_tier(
    now: OffsetDateTime,
    last_chat_activity_at: Option<OffsetDateTime>,
    last_app_activity_at: Option<OffsetDateTime>,
    had_chat_activity_now: bool,
) -> i16 {
    if had_chat_activity_now {
        return TIER_HOT;
    }

    if let Some(chat_at) = last_chat_activity_at {
        let age_secs = (now - chat_at).whole_seconds();
        if age_secs <= HOT_ACTIVITY_WINDOW_SECS {
            return TIER_HOT;
        }
    }

    let latest_activity = match (last_chat_activity_at, last_app_activity_at) {
        (Some(a), Some(b)) => Some(std::cmp::max(a, b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    match latest_activity {
        Some(ts) => {
            let age_secs = (now - ts).whole_seconds();
            if age_secs <= WARM_ACTIVITY_WINDOW_SECS {
                TIER_WARM
            } else if age_secs <= IDLE_ACTIVITY_WINDOW_SECS {
                TIER_IDLE
            } else {
                TIER_COLD
            }
        }
        None => TIER_IDLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn adaptive_tier_intervals_match_four_tier_schedule() {
        assert_eq!(tier_interval_secs(TIER_HOT), 5);
        assert_eq!(tier_interval_secs(TIER_WARM), 15);
        assert_eq!(tier_interval_secs(TIER_IDLE), 60);
        assert_eq!(tier_interval_secs(TIER_COLD), 300);
        assert_eq!(tier_interval_secs(99), 15);
    }

    #[test]
    fn compute_poll_tier_keeps_hot_within_window_and_decays_smoothly() {
        let now = OffsetDateTime::now_utc();

        // Any chat activity on this poll promotes immediately to HOT regardless of prior timestamps.
        assert_eq!(
            compute_poll_tier(
                now,
                Some(now - Duration::days(3)),
                Some(now - Duration::days(3)),
                true,
            ),
            TIER_HOT
        );

        // No message on this poll, but recent chat activity (5 min ago) stays HOT — no 1-poll cliff.
        assert_eq!(
            compute_poll_tier(
                now,
                Some(now - Duration::minutes(5)),
                Some(now - Duration::hours(10)),
                false,
            ),
            TIER_HOT
        );

        // Chat activity past 10 min window drops to WARM (15s) while within 4h window.
        assert_eq!(
            compute_poll_tier(
                now,
                Some(now - Duration::minutes(11)),
                Some(now - Duration::hours(2)),
                false,
            ),
            TIER_WARM
        );

        // Pure app activity (no chat yet) within 4h stays WARM.
        assert_eq!(
            compute_poll_tier(now, None, Some(now - Duration::hours(3)), false),
            TIER_WARM
        );

        // Quiet between 4h and 24h decays to IDLE (60s).
        assert_eq!(
            compute_poll_tier(
                now,
                Some(now - Duration::hours(6)),
                Some(now - Duration::hours(5)),
                false,
            ),
            TIER_IDLE
        );

        // Quiet past 24h decays to COLD/Dormant (300s).
        assert_eq!(
            compute_poll_tier(
                now,
                Some(now - Duration::hours(30)),
                Some(now - Duration::hours(25)),
                false,
            ),
            TIER_COLD
        );

        // Legacy row with neither timestamp populated defaults safely to IDLE (60s).
        assert_eq!(compute_poll_tier(now, None, None, false), TIER_IDLE);
    }
}
