//! In-memory coalescer for bumping `chat_poll_state` activity from the XRPC proxy.
//!
//! Proxied `chat.bsky.convo.sendMessage` calls immediately promote the account to
//! `TIER_HOT` (5s) so replies arrive within seconds after the user locks their phone,
//! while general XRPC traffic refreshes `last_app_activity_at` at most once per 5 minutes
//! per DID so active users stay in `TIER_WARM` (15s) without adding DB write pressure.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::config::AppState;

use super::scheduler::ChatPollScheduler;

const CHAT_SEND_COOLDOWN: Duration = Duration::from_secs(3);
const APP_ACTIVITY_COOLDOWN: Duration = Duration::from_secs(300);
const MAX_TRACKED_DIDS: usize = 10_000;

static GLOBAL_COALESCER: LazyLock<ActivityCoalescer> = LazyLock::new(ActivityCoalescer::new);

pub fn is_chat_send_lexicon(lexicon: &str) -> bool {
    matches!(
        lexicon,
        "chat.bsky.convo.sendMessage" | "chat.bsky.convo.sendMessageBatch"
    )
}

#[derive(Debug, Default)]
pub struct ActivityCoalescer {
    chat_sends: Mutex<HashMap<String, Instant>>,
    app_activity: Mutex<HashMap<String, Instant>>,
}

impl ActivityCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn should_record_chat_activity(&self, did: &str, now: Instant) -> bool {
        Self::check_and_mark(&self.chat_sends, did, now, CHAT_SEND_COOLDOWN)
    }

    pub fn should_record_app_activity(&self, did: &str, now: Instant) -> bool {
        Self::check_and_mark(&self.app_activity, did, now, APP_ACTIVITY_COOLDOWN)
    }

    fn check_and_mark(
        map: &Mutex<HashMap<String, Instant>>,
        did: &str,
        now: Instant,
        cooldown: Duration,
    ) -> bool {
        let mut guard = map.lock().unwrap();
        if let Some(&last) = guard.get(did) {
            if now.saturating_duration_since(last) < cooldown {
                return false;
            }
        }
        if guard.len() >= MAX_TRACKED_DIDS && !guard.contains_key(did) {
            guard.retain(|_, &mut ts| now.saturating_duration_since(ts) < cooldown);
            if guard.len() >= MAX_TRACKED_DIDS {
                guard.clear();
            }
        }
        guard.insert(did.to_string(), now);
        true
    }
}

/// Fire-and-forget hook called by `handlers::atproto::proxy_xrpc` after a 2xx PDS response.
/// Never blocks the client response and silently no-ops when push DB is disabled or the
/// account is unenrolled / unprimed / held for catch-up.
pub fn record_proxied_activity(state: &Arc<AppState>, did: &str, lexicon: &str) {
    let Some(push_db) = state.push_db.clone() else {
        return;
    };
    let now = Instant::now();
    let is_chat_send = is_chat_send_lexicon(lexicon);
    let should_write = if is_chat_send {
        GLOBAL_COALESCER.should_record_chat_activity(did, now)
    } else {
        GLOBAL_COALESCER.should_record_app_activity(did, now)
    };
    if !should_write {
        return;
    }

    let did = did.to_string();
    tokio::spawn(async move {
        let scheduler = ChatPollScheduler::new(push_db);
        let res = if is_chat_send {
            scheduler.record_chat_activity(&did).await
        } else {
            scheduler.record_app_activity(&did).await
        };
        if let Err(err) = res {
            tracing::debug!(
                did = %did,
                is_chat_send,
                error = %err,
                "Failed to record chat_poll activity bump"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_bsky_chat_send_lexicons() {
        assert!(is_chat_send_lexicon("chat.bsky.convo.sendMessage"));
        assert!(is_chat_send_lexicon("chat.bsky.convo.sendMessageBatch"));
        assert!(!is_chat_send_lexicon("chat.bsky.convo.getLog"));
        assert!(!is_chat_send_lexicon("app.bsky.feed.getTimeline"));
    }

    #[test]
    fn coalescer_debounces_chat_and_app_activity_independently() {
        let coalescer = ActivityCoalescer::new();
        let t0 = Instant::now();

        assert!(coalescer.should_record_chat_activity("did:plc:alice", t0));
        assert!(
            !coalescer.should_record_chat_activity("did:plc:alice", t0 + Duration::from_secs(2))
        );
        assert!(coalescer.should_record_chat_activity("did:plc:alice", t0 + Duration::from_secs(3)));

        // App activity uses its own 5-minute cooldown, independent of chat sends.
        assert!(coalescer.should_record_app_activity("did:plc:alice", t0));
        assert!(
            !coalescer.should_record_app_activity("did:plc:alice", t0 + Duration::from_secs(299))
        );
        assert!(
            coalescer.should_record_app_activity("did:plc:alice", t0 + Duration::from_secs(300))
        );
        assert!(coalescer.should_record_app_activity("did:plc:bob", t0 + Duration::from_secs(1)));
    }
}
