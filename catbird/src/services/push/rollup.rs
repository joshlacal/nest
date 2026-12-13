use anyhow::Result;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};

use super::types::QueueRow;

pub const ROLLUP_WINDOW: Duration = Duration::hours(6);
pub const MAX_SEEN_EVENT_CIDS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollupRow {
    pub latest_actor_did: String,
    pub latest_actor_label: String,
    pub previous_actor_did: Option<String>,
    pub previous_actor_label: Option<String>,
    pub seen_event_cids: Vec<String>,
    pub actor_count: i32,
    pub auth_generation: i64,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollupSummary {
    pub latest_actor_label: String,
    pub previous_actor_label: Option<String>,
    pub actor_count: i32,
}

pub fn is_rollup_eligible(notification_type: &str) -> bool {
    matches!(
        notification_type,
        "like" | "via_like" | "repost" | "via_repost"
    )
}

fn push_bounded_cid(cids: &mut Vec<String>, event_cid: &str) {
    if event_cid.is_empty() {
        return;
    }
    cids.push(event_cid.to_string());
    if cids.len() > MAX_SEEN_EVENT_CIDS {
        let excess = cids.len() - MAX_SEEN_EVENT_CIDS;
        cids.drain(0..excess);
    }
}

pub fn advance_rollup(
    existing: Option<RollupRow>,
    actor_did: &str,
    actor_label: &str,
    event_cid: &str,
    auth_generation: i64,
    now: OffsetDateTime,
) -> RollupRow {
    let reset = |now: OffsetDateTime| RollupRow {
        latest_actor_did: actor_did.to_string(),
        latest_actor_label: actor_label.to_string(),
        previous_actor_did: None,
        previous_actor_label: None,
        seen_event_cids: if event_cid.is_empty() {
            Vec::new()
        } else {
            vec![event_cid.to_string()]
        },
        actor_count: 1,
        auth_generation,
        updated_at: now,
    };

    let Some(mut current) = existing else {
        return reset(now);
    };

    if current.auth_generation != auth_generation || now - current.updated_at > ROLLUP_WINDOW {
        return reset(now);
    }

    if !event_cid.is_empty() && current.seen_event_cids.iter().any(|c| c == event_cid) {
        return current;
    }

    if current.latest_actor_did == actor_did {
        current.latest_actor_label = actor_label.to_string();
        push_bounded_cid(&mut current.seen_event_cids, event_cid);
        current.updated_at = now;
        return current;
    }

    current.previous_actor_did = Some(current.latest_actor_did);
    current.previous_actor_label = Some(current.latest_actor_label);
    current.latest_actor_did = actor_did.to_string();
    current.latest_actor_label = actor_label.to_string();
    current.actor_count = current.actor_count.saturating_add(1);
    push_bounded_cid(&mut current.seen_event_cids, event_cid);
    current.updated_at = now;
    current
}

pub fn format_rolled_up_title(
    notification_type: &str,
    summary: &RollupSummary,
    has_subject_text: bool,
) -> String {
    let actor_phrase = if summary.actor_count <= 1 {
        summary.latest_actor_label.clone()
    } else if summary.actor_count == 2 {
        match summary.previous_actor_label.as_deref() {
            Some(prev) => format!("{} and {prev}", summary.latest_actor_label),
            None => format!("{} and 1 other", summary.latest_actor_label),
        }
    } else {
        format!(
            "{} and {} others",
            summary.latest_actor_label,
            summary.actor_count - 1
        )
    };

    if !has_subject_text {
        return actor_phrase;
    }

    let verb = match notification_type {
        "like" => "liked your post",
        "via_like" => "liked your repost",
        "repost" => "reposted your post",
        "via_repost" => "reposted your repost",
        _ => return actor_phrase,
    };
    format!("{actor_phrase} {verb}")
}

pub async fn record_and_summarize_tx(
    tx: &mut PgConnection,
    row: &QueueRow,
    collapse_key: &str,
    actor_label: &str,
    now: OffsetDateTime,
) -> Result<Option<RollupSummary>> {
    if !is_rollup_eligible(&row.notification_type) {
        return Ok(None);
    }
    let Some(subject_uri) = row.subject_uri.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };

    let existing_row = sqlx::query(
        r#"
        SELECT
            latest_actor_did,
            latest_actor_label,
            previous_actor_did,
            previous_actor_label,
            seen_event_cids,
            actor_count,
            auth_generation,
            updated_at
        FROM push_engagement_rollups
        WHERE recipient_did = $1 AND collapse_key = $2
        FOR UPDATE
        "#,
    )
    .bind(&row.recipient_did)
    .bind(collapse_key)
    .fetch_optional(&mut *tx)
    .await?;

    let existing = match existing_row {
        Some(r) => Some(RollupRow {
            latest_actor_did: r.try_get("latest_actor_did")?,
            latest_actor_label: r.try_get("latest_actor_label")?,
            previous_actor_did: r.try_get("previous_actor_did")?,
            previous_actor_label: r.try_get("previous_actor_label")?,
            seen_event_cids: r.try_get("seen_event_cids")?,
            actor_count: r.try_get("actor_count")?,
            auth_generation: r.try_get("auth_generation")?,
            updated_at: r.try_get("updated_at")?,
        }),
        None => None,
    };

    let next = advance_rollup(
        existing,
        &row.actor_did,
        actor_label,
        &row.event_cid,
        row.auth_generation,
        now,
    );

    sqlx::query(
        r#"
        INSERT INTO push_engagement_rollups (
            recipient_did,
            collapse_key,
            notification_type,
            subject_uri,
            latest_actor_did,
            latest_actor_label,
            previous_actor_did,
            previous_actor_label,
            seen_event_cids,
            actor_count,
            auth_generation,
            updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (recipient_did, collapse_key) DO UPDATE SET
            notification_type = EXCLUDED.notification_type,
            subject_uri = EXCLUDED.subject_uri,
            latest_actor_did = EXCLUDED.latest_actor_did,
            latest_actor_label = EXCLUDED.latest_actor_label,
            previous_actor_did = EXCLUDED.previous_actor_did,
            previous_actor_label = EXCLUDED.previous_actor_label,
            seen_event_cids = EXCLUDED.seen_event_cids,
            actor_count = EXCLUDED.actor_count,
            auth_generation = EXCLUDED.auth_generation,
            updated_at = EXCLUDED.updated_at
        "#,
    )
    .bind(&row.recipient_did)
    .bind(collapse_key)
    .bind(&row.notification_type)
    .bind(subject_uri)
    .bind(&next.latest_actor_did)
    .bind(&next.latest_actor_label)
    .bind(&next.previous_actor_did)
    .bind(&next.previous_actor_label)
    .bind(&next.seen_event_cids)
    .bind(next.actor_count)
    .bind(next.auth_generation)
    .bind(next.updated_at)
    .execute(&mut *tx)
    .await?;

    Ok(Some(RollupSummary {
        latest_actor_label: next.latest_actor_label,
        previous_actor_label: next.previous_actor_label,
        actor_count: next.actor_count,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary_from(row: &RollupRow) -> RollupSummary {
        RollupSummary {
            latest_actor_label: row.latest_actor_label.clone(),
            previous_actor_label: row.previous_actor_label.clone(),
            actor_count: row.actor_count,
        }
    }

    #[test]
    fn rollup_tracks_one_two_and_five_actors_with_and_without_subject_text() {
        let t0 = OffsetDateTime::UNIX_EPOCH + Duration::hours(100);
        let r1 = advance_rollup(None, "did:plc:al", "big al", "cid-1", 1, t0);
        assert_eq!(r1.actor_count, 1);
        assert_eq!(
            format_rolled_up_title("like", &summary_from(&r1), true),
            "big al liked your post"
        );
        assert_eq!(
            format_rolled_up_title("like", &summary_from(&r1), false),
            "big al"
        );

        let r2 = advance_rollup(
            Some(r1),
            "did:plc:robin",
            "Robin",
            "cid-2",
            1,
            t0 + Duration::minutes(5),
        );
        assert_eq!(r2.actor_count, 2);
        assert_eq!(
            format_rolled_up_title("like", &summary_from(&r2), true),
            "Robin and big al liked your post"
        );
        assert_eq!(
            format_rolled_up_title("repost", &summary_from(&r2), false),
            "Robin and big al"
        );

        let r3 = advance_rollup(
            Some(r2),
            "did:plc:three",
            "Alex",
            "cid-3",
            1,
            t0 + Duration::minutes(10),
        );
        let r4 = advance_rollup(
            Some(r3),
            "did:plc:four",
            "Pat",
            "cid-4",
            1,
            t0 + Duration::minutes(15),
        );
        let r5 = advance_rollup(
            Some(r4),
            "did:plc:sam",
            "Sam",
            "cid-5",
            1,
            t0 + Duration::minutes(20),
        );
        assert_eq!(r5.actor_count, 5);
        assert_eq!(
            format_rolled_up_title("like", &summary_from(&r5), true),
            "Sam and 4 others liked your post"
        );
        assert_eq!(
            format_rolled_up_title("via_like", &summary_from(&r5), true),
            "Sam and 4 others liked your repost"
        );
        assert_eq!(
            format_rolled_up_title("via_repost", &summary_from(&r5), true),
            "Sam and 4 others reposted your repost"
        );
    }

    #[test]
    fn rollup_is_idempotent_on_duplicate_cid_and_same_actor_relike() {
        let t0 = OffsetDateTime::UNIX_EPOCH + Duration::hours(100);
        let r1 = advance_rollup(None, "did:plc:al", "big al", "cid-1", 1, t0);
        let r2 = advance_rollup(
            Some(r1),
            "did:plc:robin",
            "Robin",
            "cid-2",
            1,
            t0 + Duration::minutes(1),
        );
        let r3 = advance_rollup(
            Some(r2),
            "did:plc:sam",
            "Sam",
            "cid-3",
            1,
            t0 + Duration::minutes(2),
        );
        assert_eq!(r3.actor_count, 3);

        // Retry of cid-2 after cid-3 must not increment actor_count.
        let retry_cid2 = advance_rollup(
            Some(r3.clone()),
            "did:plc:robin",
            "Robin",
            "cid-2",
            1,
            t0 + Duration::minutes(3),
        );
        assert_eq!(retry_cid2.actor_count, 3);
        assert_eq!(retry_cid2.latest_actor_did, "did:plc:sam");

        // Same latest actor unlikes and re-likes with a new CID: count stays 3.
        let relike = advance_rollup(
            Some(retry_cid2),
            "did:plc:sam",
            "Sam",
            "cid-6",
            1,
            t0 + Duration::minutes(4),
        );
        assert_eq!(relike.actor_count, 3);
        assert!(relike.seen_event_cids.contains(&"cid-6".to_string()));
    }

    #[test]
    fn rollup_resets_after_six_hours_or_auth_generation_change_and_caps_cids() {
        let t0 = OffsetDateTime::UNIX_EPOCH + Duration::hours(100);
        let mut state = advance_rollup(None, "did:plc:0", "Actor 0", "cid-0", 1, t0);
        for i in 1..40 {
            state = advance_rollup(
                Some(state),
                &format!("did:plc:{i}"),
                &format!("Actor {i}"),
                &format!("cid-{i}"),
                1,
                t0 + Duration::minutes(i),
            );
        }
        assert_eq!(state.actor_count, 40);
        assert_eq!(state.seen_event_cids.len(), MAX_SEEN_EVENT_CIDS);
        assert_eq!(
            state.seen_event_cids.first().map(String::as_str),
            Some("cid-8")
        );
        assert_eq!(
            state.seen_event_cids.last().map(String::as_str),
            Some("cid-39")
        );

        // Older than 6 hours resets cleanly to 1.
        let expired = advance_rollup(
            Some(state.clone()),
            "did:plc:fresh",
            "Fresh",
            "cid-fresh",
            1,
            state.updated_at + Duration::hours(6) + Duration::seconds(1),
        );
        assert_eq!(expired.actor_count, 1);
        assert_eq!(expired.previous_actor_label, None);
        assert_eq!(expired.seen_event_cids, vec!["cid-fresh".to_string()]);

        // Newer auth_generation resets cleanly to 1.
        let new_gen = advance_rollup(
            Some(state),
            "did:plc:reauth",
            "Reauth",
            "cid-reauth",
            2,
            t0 + Duration::hours(1),
        );
        assert_eq!(new_gen.actor_count, 1);
        assert_eq!(new_gen.previous_actor_label, None);
        assert_eq!(new_gen.seen_event_cids, vec!["cid-reauth".to_string()]);
        assert_eq!(new_gen.auth_generation, 2);
    }
}
