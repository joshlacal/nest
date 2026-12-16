use std::time::Duration;

use anyhow::Result;
use sqlx::{Pool, Postgres};

use super::types::{compute_poll_tier, tier_interval_secs, ChatPollRow, TIER_HOT, TIER_WARM};

/// Maximum number of muted conversations an account can have.
pub const MAX_CHAT_MUTES_PER_ACCOUNT: usize = 1000;

/// Maximum length in bytes of a conversation identifier.
pub const MAX_CONVO_ID_LEN: usize = 256;

/// Validate conversation identifier format and length.
/// Rejects empty strings, strings exceeding `MAX_CONVO_ID_LEN`, and non-canonical characters.
pub fn is_valid_convo_id(convo_id: &str) -> bool {
    !convo_id.is_empty()
        && convo_id.len() <= MAX_CONVO_ID_LEN
        && convo_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
}

#[derive(Clone)]
pub struct ChatPollScheduler {
    db_pool: Pool<Postgres>,
}

impl ChatPollScheduler {
    pub fn new(db_pool: Pool<Postgres>) -> Self {
        Self { db_pool }
    }

    // MARK: - Work Claiming

    /// Claim a batch of accounts whose `next_poll_at` is due.
    ///
    /// Uses `FOR UPDATE SKIP LOCKED` so that multiple worker tasks can claim
    /// non-overlapping sets concurrently without contention.
    pub async fn claim_due_accounts(&self, batch_size: i64) -> Result<Vec<ChatPollRow>> {
        let rows = sqlx::query_as::<_, ChatPollRow>(
            r#"
            WITH claimed AS (
                SELECT account_did
                FROM chat_poll_state
                WHERE next_poll_at <= NOW()
                  AND catch_up_required_at IS NULL
                ORDER BY next_poll_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE chat_poll_state s
            SET next_poll_at = NOW() + INTERVAL '30 seconds'
            FROM claimed
            WHERE s.account_did = claimed.account_did
            RETURNING
                s.account_did,
                s.chat_cursor,
                s.next_poll_at,
                s.last_poll_at,
                s.poll_tier,
                s.foreground_lease_until,
                s.pds_host,
                s.last_429_at,
                s.last_retry_after_secs,
                s.last_notified_message_id,
                s.primed_at,
                s.last_chat_activity_at,
                s.last_app_activity_at
            "#,
        )
        .bind(batch_size)
        .fetch_all(&self.db_pool)
        .await?;

        Ok(rows)
    }

    /// Compute how long the poll loop should sleep before the next account becomes due.
    ///
    /// Clamped to `[100ms, max_wait]` so 5-second hot accounts wake up promptly without
    /// busy-looping when all accounts are idle or the table is empty.
    pub async fn next_due_delay(&self, max_wait: Duration) -> Result<Duration> {
        let secs: Option<f64> = sqlx::query_scalar(
            r#"
            SELECT EXTRACT(EPOCH FROM (MIN(next_poll_at) - NOW()))::double precision
            FROM chat_poll_state
            WHERE catch_up_required_at IS NULL
            "#,
        )
        .fetch_one(&self.db_pool)
        .await?;

        let min_wait = Duration::from_millis(100);
        let delay = match secs {
            Some(s) if s <= 0.0 => min_wait,
            Some(s) if s.is_finite() => Duration::from_secs_f64(s).clamp(min_wait, max_wait),
            _ => max_wait,
        };
        Ok(delay)
    }

    /// Hold stale or previously initialized but unattested cursors for explicit
    /// operator review. No cursor, watermark, or upstream history is changed.
    /// Registration/foreground activity deliberately does not clear this hold.
    pub async fn hold_if_catch_up_required(&self, did: &str) -> Result<bool> {
        let held: Option<bool> = sqlx::query_scalar(
            r#"
            UPDATE chat_poll_state
            SET catch_up_required_at = COALESCE(catch_up_required_at, NOW()),
                catch_up_reason = COALESCE(catch_up_reason,
                    CASE WHEN last_successful_poll_at IS NULL
                         THEN 'unattested_initialized_cursor'
                         ELSE 'last_successful_poll_older_than_24h' END)
            WHERE account_did = $1 AND primed_at IS NOT NULL
              AND (catch_up_required_at IS NOT NULL
                   OR last_successful_poll_at IS NULL
                   OR last_successful_poll_at < NOW() - INTERVAL '24 hours')
            RETURNING true
            "#,
        )
        .bind(did)
        .fetch_optional(&self.db_pool)
        .await?;
        Ok(held.unwrap_or(false))
    }

    // MARK: - Post-Poll Updates

    /// Update state after a successful poll.
    pub async fn update_after_poll(
        &self,
        did: &str,
        cursor: &str,
        had_chat_activity: bool,
        _current_tier: i16,
    ) -> Result<()> {
        let activity: Option<(Option<time::OffsetDateTime>, Option<time::OffsetDateTime>)> =
            sqlx::query_as(
                "SELECT last_chat_activity_at, last_app_activity_at FROM chat_poll_state WHERE account_did = $1",
            )
            .bind(did)
            .fetch_optional(&self.db_pool)
            .await?;
        let (last_chat, last_app) = activity.unwrap_or((None, None));
        let new_tier = compute_poll_tier(
            time::OffsetDateTime::now_utc(),
            last_chat,
            last_app,
            had_chat_activity,
        );
        let interval_secs = tier_interval_secs(new_tier);

        sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET chat_cursor = $2,
                poll_tier = $3,
                next_poll_at = NOW() + make_interval(secs => $4),
                last_poll_at = NOW(),
                last_successful_poll_at = NOW(),
                last_chat_activity_at = CASE WHEN $5 THEN NOW() ELSE last_chat_activity_at END
            WHERE account_did = $1
            "#,
        )
        .bind(did)
        .bind(cursor)
        .bind(new_tier)
        .bind(interval_secs)
        .bind(had_chat_activity)
        .execute(&self.db_pool)
        .await?;

        Ok(())
    }

    // MARK: - Prime Pass

    /// Mark an account as fully primed: the prime pass has fast-forwarded
    /// through all backlog and seeded watermarks, so the normal poll loop is
    /// now safe to run (and safe to notify) for this account.
    pub async fn mark_primed(&self, did: &str) -> Result<()> {
        sqlx::query("UPDATE chat_poll_state SET primed_at = NOW(), last_successful_poll_at = NOW() WHERE account_did = $1")
            .bind(did)
            .execute(&self.db_pool)
            .await?;

        Ok(())
    }

    /// Persist the prime pass's cursor progress for a single page, without
    /// touching `poll_tier` / `next_poll_at`. Called after each page during
    /// priming so a crash or page-cap exhaustion mid-prime resumes from where
    /// it left off instead of restarting from `cursor=None`.
    pub async fn update_prime_cursor(&self, did: &str, cursor: &str) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET chat_cursor = $2,
                last_poll_at = NOW()
            WHERE account_did = $1
            "#,
        )
        .bind(did)
        .bind(cursor)
        .execute(&self.db_pool)
        .await?;

        Ok(())
    }

    /// Push `next_poll_at` forward by `delay_secs` from now.
    pub async fn reschedule(&self, did: &str, delay_secs: i64) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET next_poll_at = NOW() + make_interval(secs => $2)
            WHERE account_did = $1
            "#,
        )
        .bind(did)
        .bind(delay_secs)
        .execute(&self.db_pool)
        .await?;

        Ok(())
    }

    /// An old poll's backoff must not change a newly signed-in enrollment.
    pub async fn reschedule_fenced(
        &self,
        did: &str,
        delay_secs: i64,
        auth_generation: i64,
    ) -> Result<()> {
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        sqlx::query("UPDATE chat_poll_state SET next_poll_at = NOW() + make_interval(secs => $2) WHERE account_did = $1 AND EXISTS (SELECT 1 FROM push_accounts WHERE account_did = $1 AND auth_generation = $3 AND auth_revoked_at IS NULL)")
            .bind(did).bind(delay_secs).bind(auth_generation).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    // MARK: - PDS Back-off

    /// Reschedule all accounts on the given PDS host after a PDS-scoped 429 response.
    ///
    /// `retry_after_secs` is taken from `Retry-After` / `RateLimit-Reset` when present;
    /// clamped to `[MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS]`.
    pub async fn backoff_pds_host(&self, host: &str, retry_after_secs: i64) -> Result<u64> {
        let effective_secs = if retry_after_secs <= 0 {
            super::rate_budget::MIN_RETRY_AFTER_SECS
        } else {
            (retry_after_secs as u64).clamp(
                super::rate_budget::MIN_RETRY_AFTER_SECS,
                super::rate_budget::MAX_RETRY_AFTER_SECS,
            )
        };

        let result = sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET next_poll_at = NOW() + make_interval(secs => $2),
                last_429_at = NOW(),
                last_retry_after_secs = $3
            WHERE pds_host = $1
            "#,
        )
        .bind(host)
        .bind(effective_secs as i64)
        .bind(effective_secs as i32)
        .execute(&self.db_pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Back off a single account after an upstream per-DID 429 (e.g. `api.bsky.chat`
    /// returned 429 while the PDS still had `RateLimit-Remaining > 0`), without stalling
    /// other accounts sharing the same PDS host.
    pub async fn backoff_account_fenced(
        &self,
        did: &str,
        retry_after_secs: i64,
        auth_generation: i64,
    ) -> Result<()> {
        let effective_secs = if retry_after_secs <= 0 {
            super::rate_budget::MIN_RETRY_AFTER_SECS
        } else {
            (retry_after_secs as u64).clamp(
                super::rate_budget::MIN_RETRY_AFTER_SECS,
                super::rate_budget::MAX_RETRY_AFTER_SECS,
            )
        };
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET next_poll_at = NOW() + make_interval(secs => $2),
                last_429_at = NOW(),
                last_retry_after_secs = $3
            WHERE account_did = $1
              AND EXISTS (
                  SELECT 1 FROM push_accounts
                  WHERE account_did = $1 AND auth_generation = $4 AND auth_revoked_at IS NULL
              )
            "#,
        )
        .bind(did)
        .bind(effective_secs as i64)
        .bind(effective_secs as i32)
        .bind(auth_generation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // MARK: - Activity Signals

    /// Promote a primed, unheld account to `TIER_HOT` (5s) after a proxied chat send so
    /// replies arrive quickly even if the user immediately backgrounds or locks the app.
    /// Never overrides an active 429 backoff window.
    pub async fn record_chat_activity(&self, did: &str) -> Result<u64> {
        let hot_interval = tier_interval_secs(TIER_HOT);
        let result = sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET last_chat_activity_at = NOW(),
                last_app_activity_at = NOW(),
                poll_tier = $2,
                next_poll_at = CASE
                    WHEN last_429_at IS NOT NULL
                     AND last_retry_after_secs IS NOT NULL
                     AND last_429_at + make_interval(secs => last_retry_after_secs) > NOW()
                    THEN next_poll_at
                    ELSE LEAST(next_poll_at, NOW() + make_interval(secs => $3))
                END,
                updated_at = NOW()
            WHERE account_did = $1
              AND primed_at IS NOT NULL
              AND catch_up_required_at IS NULL
            "#,
        )
        .bind(did)
        .bind(TIER_HOT)
        .bind(hot_interval)
        .execute(&self.db_pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Refresh `last_app_activity_at` from general proxied XRPC traffic and wake idle/cold
    /// accounts back up to `TIER_WARM` (15s). Never overrides an active 429 backoff window
    /// or demotes an already-hot account.
    pub async fn record_app_activity(&self, did: &str) -> Result<u64> {
        let warm_interval = tier_interval_secs(TIER_WARM);
        let result = sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET last_app_activity_at = NOW(),
                poll_tier = LEAST(poll_tier, $2),
                next_poll_at = CASE
                    WHEN last_429_at IS NOT NULL
                     AND last_retry_after_secs IS NOT NULL
                     AND last_429_at + make_interval(secs => last_retry_after_secs) > NOW()
                    THEN next_poll_at
                    WHEN poll_tier > $2
                    THEN LEAST(next_poll_at, NOW() + make_interval(secs => $3))
                    ELSE next_poll_at
                END,
                updated_at = NOW()
            WHERE account_did = $1
              AND primed_at IS NOT NULL
              AND catch_up_required_at IS NULL
            "#,
        )
        .bind(did)
        .bind(TIER_WARM)
        .bind(warm_interval)
        .execute(&self.db_pool)
        .await?;
        Ok(result.rows_affected())
    }

    // MARK: - Foreground Lease

    /// Extend (or create) the foreground lease for a DID.
    ///
    /// While the lease is active the poller should run at TIER_HOT frequency
    /// because the user has the app in the foreground. Returns the number of
    /// rows updated so callers can detect a missing enrollment (0 rows).
    pub async fn update_foreground_lease(&self, did: &str, secs: i64) -> Result<u64> {
        self.update_foreground_lease_inner(did, secs, None).await
    }

    pub async fn update_foreground_lease_authenticated(
        &self,
        session: &crate::models::CatbirdSession,
        store: &crate::services::RedisAuthStore,
        secs: i64,
    ) -> Result<u64> {
        self.update_foreground_lease_inner(
            &session.did,
            secs,
            Some((store, session.id.to_string())),
        )
        .await
    }

    async fn update_foreground_lease_inner(
        &self,
        did: &str,
        secs: i64,
        guard: Option<(&crate::services::RedisAuthStore, String)>,
    ) -> Result<u64> {
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        if let Some((store, bearer)) = guard {
            store.validate_live_session_local(did, &bearer).await?;
        }
        let result = sqlx::query(
            r#"
            UPDATE chat_poll_state
            SET foreground_lease_until = NOW() + make_interval(secs => $2),
                last_app_activity_at = NOW(),
                poll_tier = LEAST(poll_tier, $3),
                next_poll_at = CASE
                    WHEN last_429_at IS NOT NULL
                     AND last_retry_after_secs IS NOT NULL
                     AND last_429_at + make_interval(secs => last_retry_after_secs) > NOW()
                    THEN next_poll_at
                    ELSE LEAST(next_poll_at, NOW() + make_interval(secs => $4))
                END
            WHERE account_did = $1
            "#,
        )
        .bind(did)
        .bind(secs)
        .bind(TIER_WARM)
        .bind(tier_interval_secs(TIER_WARM))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(result.rows_affected())
    }

    // MARK: - Enrollment

    /// Enroll an account for chat polling (UPSERT).
    ///
    /// If the account is already enrolled the PDS host is updated but existing
    /// cursor / tier data is preserved.
    pub async fn enroll_account(&self, did: &str, pds_host: &str) -> Result<()> {
        self.enroll_account_inner(did, pds_host, None).await
    }

    pub async fn enroll_account_authenticated(
        &self,
        session: &crate::models::CatbirdSession,
        store: &crate::services::RedisAuthStore,
        pds_host: &str,
    ) -> Result<()> {
        self.enroll_account_inner(
            &session.did,
            pds_host,
            Some((store, session.id.to_string())),
        )
        .await
    }

    async fn enroll_account_inner(
        &self,
        did: &str,
        pds_host: &str,
        guard: Option<(&crate::services::RedisAuthStore, String)>,
    ) -> Result<()> {
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        if let Some((store, bearer)) = guard {
            store.validate_live_session_local(did, &bearer).await?;
        }
        sqlx::query(
            r#"
            INSERT INTO chat_poll_state (account_did, pds_host, poll_tier, next_poll_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (account_did)
            DO UPDATE SET pds_host = EXCLUDED.pds_host
            "#,
        )
        .bind(did)
        .bind(pds_host)
        .bind(TIER_WARM)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Remove an account from chat polling.
    pub async fn unenroll_account(&self, did: &str) -> Result<()> {
        sqlx::query("DELETE FROM chat_poll_state WHERE account_did = $1")
            .bind(did)
            .execute(&self.db_pool)
            .await?;

        Ok(())
    }

    /// A terminal error for an old background session must not unenroll a
    /// newer sign-in that won while the network request was in flight.
    pub async fn unenroll_account_if_auth_generation(
        &self,
        did: &str,
        expected_generation: i64,
    ) -> Result<bool> {
        if expected_generation <= 0 {
            return Ok(false);
        }
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        let deleted = sqlx::query(
            "DELETE FROM chat_poll_state WHERE account_did = $1 AND EXISTS \
             (SELECT 1 FROM push_accounts WHERE account_did = $1 AND auth_generation = $2)",
        )
        .bind(did)
        .bind(expected_generation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected() != 0)
    }

    /// Unenroll only if the account has no active devices — atomic, so a
    /// concurrent re-registration's enrollment can't be wiped between a
    /// check and a delete.
    pub async fn unenroll_account_if_no_active_devices(&self, did: &str) -> Result<bool> {
        let result = sqlx::query(
            r#"
            DELETE FROM chat_poll_state
            WHERE account_did = $1
              AND NOT EXISTS (
                  SELECT 1 FROM user_devices
                  WHERE did = $1 AND is_active
              )
            "#,
        )
        .bind(did)
        .execute(&self.db_pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Remove an orphaned `chat_poll_state` row only when the account currently
    /// has no active (non-revoked) `push_accounts` row. Serialized with the
    /// per-account lock so a concurrent sign-in / push registration cannot be
    /// undone between check and delete.
    pub async fn unenroll_account_if_no_active_push_account(&self, did: &str) -> Result<bool> {
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        let deleted = sqlx::query(
            r#"
            DELETE FROM chat_poll_state
            WHERE account_did = $1
              AND NOT EXISTS (
                  SELECT 1 FROM push_accounts
                  WHERE account_did = $1 AND auth_revoked_at IS NULL
              )
            "#,
        )
        .bind(did)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected() > 0)
    }

    // MARK: - Mute Management

    /// Returns `true` if the conversation is muted for the given DID.
    pub async fn is_convo_muted(&self, did: &str, convo_id: &str) -> Result<bool> {
        let muted = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM chat_muted_convos
                WHERE account_did = $1 AND convo_id = $2
            )
            "#,
        )
        .bind(did)
        .bind(convo_id)
        .fetch_one(&self.db_pool)
        .await?;

        Ok(muted)
    }

    /// Insert or remove a single muted conversation entry with quota enforcement.
    pub async fn set_convo_muted(&self, did: &str, convo_id: &str, muted: bool) -> Result<()> {
        self.set_convo_muted_inner(did, convo_id, muted, None).await
    }

    pub async fn set_convo_muted_authenticated(
        &self,
        session: &crate::models::CatbirdSession,
        store: &crate::services::RedisAuthStore,
        convo_id: &str,
        muted: bool,
    ) -> Result<()> {
        self.set_convo_muted_inner(
            &session.did,
            convo_id,
            muted,
            Some((store, session.id.to_string())),
        )
        .await
    }

    async fn set_convo_muted_inner(
        &self,
        did: &str,
        convo_id: &str,
        muted: bool,
        guard: Option<(&crate::services::RedisAuthStore, String)>,
    ) -> Result<()> {
        if muted {
            if !is_valid_convo_id(convo_id) {
                anyhow::bail!("Invalid conversation ID format or length");
            }

            let mut tx = self.db_pool.begin().await?;
            crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
            if let Some((store, bearer)) = &guard {
                store.validate_live_session_local(did, bearer).await?;
            }

            // Serialize quota cardinality with shared account advisory transaction lock across all writers
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('chat_muted_convos:' || $1))")
                .bind(did)
                .execute(&mut *tx)
                .await?;

            let already_muted: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM chat_muted_convos
                    WHERE account_did = $1 AND convo_id = $2
                )
                "#,
            )
            .bind(did)
            .bind(convo_id)
            .fetch_one(&mut *tx)
            .await?;

            if !already_muted {
                let current_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM chat_muted_convos WHERE account_did = $1",
                )
                .bind(did)
                .fetch_one(&mut *tx)
                .await?;

                if current_count as usize >= MAX_CHAT_MUTES_PER_ACCOUNT {
                    anyhow::bail!(
                        "Chat mute quota exceeded: account already has {} mutes (max {})",
                        current_count,
                        MAX_CHAT_MUTES_PER_ACCOUNT
                    );
                }

                sqlx::query(
                    r#"
                    INSERT INTO chat_muted_convos (account_did, convo_id, updated_at)
                    VALUES ($1, $2, NOW())
                    ON CONFLICT (account_did, convo_id) DO UPDATE SET updated_at = NOW()
                    "#,
                )
                .bind(did)
                .bind(convo_id)
                .execute(&mut *tx)
                .await?;
            }

            bump_mute_generation(&mut tx, did).await?;
            tx.commit().await?;
        } else {
            // Allow delete/unmute of legacy invalid rows regardless of creation-time syntax
            let mut tx = self.db_pool.begin().await?;
            crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
            if let Some((store, bearer)) = &guard {
                store.validate_live_session_local(did, bearer).await?;
            }
            sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1 AND convo_id = $2")
                .bind(did)
                .bind(convo_id)
                .execute(&mut *tx)
                .await?;
            bump_mute_generation(&mut tx, did).await?;
            tx.commit().await?;
        }

        Ok(())
    }

    /// Version captured before the background listConvos fetch begins.
    pub async fn mute_generation(&self, did: &str) -> Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT generation FROM chat_mute_sync_generations WHERE account_did = $1",
        )
        .bind(did)
        .fetch_optional(&self.db_pool)
        .await?
        .unwrap_or(0))
    }

    /// A reset account must establish the complete mute set, including a
    /// successfully empty set, before its first normal (alerting) log poll.
    pub async fn needs_initial_mute_sync(&self, did: &str, auth_generation: i64) -> Result<bool> {
        let row: Option<(serde_json::Value, i64)> = sqlx::query_as(
            "SELECT pp.preferences_json,COALESCE(mg.generation,0) FROM push_preferences pp LEFT JOIN chat_mute_sync_generations mg USING(account_did) WHERE pp.account_did=$1",
        ).bind(did).fetch_optional(&self.db_pool).await?;
        let Some((payload, generation)) = row else {
            return Ok(true);
        };
        if payload
            .get(crate::services::push::preferences::RESTORE_METADATA_KEY)
            .is_none()
        {
            return Ok(false);
        }
        Ok(!crate::services::push::preferences::chat_snapshot_matches(
            &payload,
            auth_generation,
            generation,
        ))
    }

    /// Bulk-replace the full set of muted conversations for a DID.
    ///
    /// Runs inside a transaction: deletes all existing mute rows for the DID,
    /// then inserts the new set. Fails atomically without modifying DB if over quota
    /// or any conversation ID is invalid.
    /// Returns false if a newer mutation invalidated the fetched snapshot.
    pub async fn sync_muted_convos(
        &self,
        did: &str,
        convo_ids: &[String],
        expected_generation: i64,
    ) -> Result<bool> {
        self.sync_muted_convos_inner(did, convo_ids, expected_generation, None)
            .await
    }

    pub async fn sync_muted_convos_fenced(
        &self,
        did: &str,
        convo_ids: &[String],
        expected_generation: i64,
        expected_auth_generation: i64,
    ) -> Result<bool> {
        if expected_auth_generation <= 0 {
            return Ok(false);
        }
        self.sync_muted_convos_inner(
            did,
            convo_ids,
            expected_generation,
            Some(expected_auth_generation),
        )
        .await
    }

    async fn sync_muted_convos_inner(
        &self,
        did: &str,
        convo_ids: &[String],
        expected_generation: i64,
        expected_auth_generation: Option<i64>,
    ) -> Result<bool> {
        let mut deduped = std::collections::HashSet::new();
        for convo_id in convo_ids {
            if !is_valid_convo_id(convo_id) {
                anyhow::bail!("Invalid conversation ID format or length: {}", convo_id);
            }
            deduped.insert(convo_id.as_str());
        }

        if deduped.len() > MAX_CHAT_MUTES_PER_ACCOUNT {
            anyhow::bail!(
                "Mute count {} exceeds maximum allowed {}",
                deduped.len(),
                MAX_CHAT_MUTES_PER_ACCOUNT
            );
        }

        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, did).await?;
        if let Some(expected) = expected_auth_generation {
            let live: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM push_accounts WHERE account_did = $1 AND auth_generation = $2 AND auth_revoked_at IS NULL)")
                .bind(did).bind(expected).fetch_one(&mut *tx).await?;
            if !live {
                return Ok(false);
            }
        }
        let generation = sqlx::query_scalar::<_, i64>(
            "SELECT generation FROM chat_mute_sync_generations WHERE account_did = $1",
        )
        .bind(did)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(0);
        if generation != expected_generation {
            return Ok(false);
        }

        // Serialize quota cardinality with shared account advisory transaction lock across all writers
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('chat_muted_convos:' || $1))")
            .bind(did)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1")
            .bind(did)
            .execute(&mut *tx)
            .await?;

        for convo_id in deduped {
            sqlx::query(
                r#"
                INSERT INTO chat_muted_convos (account_did, convo_id, updated_at)
                VALUES ($1, $2, NOW())
                "#,
            )
            .bind(did)
            .bind(convo_id)
            .execute(&mut *tx)
            .await?;
        }

        bump_mute_generation(&mut tx, did).await?;
        if let Some(auth_generation) = expected_auth_generation {
            // Only this complete, fenced replacement can establish snapshot
            // completeness. A local one-conversation change cannot invent it.
            sqlx::query("UPDATE push_preferences SET preferences_json=jsonb_set(preferences_json,'{_catbirdRestore,chatMuteSnapshot}',jsonb_build_object('authGeneration',$2::bigint,'muteGeneration',mg.generation,'completedAt',FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::bigint)) FROM chat_mute_sync_generations mg WHERE push_preferences.account_did=$1 AND mg.account_did=$1 AND preferences_json->'_catbirdRestore'->>'source'='catbird_local' AND jsonb_typeof(preferences_json->'_catbirdRestore')='object'")
                .bind(did).bind(auth_generation).execute(&mut *tx).await?;
        }
        tx.commit().await?;

        Ok(true)
    }

    // MARK: - Notification Watermarks

    /// All (convo_id -> last_rev) watermarks for an account, fetched once per poll.
    pub async fn get_watermarks(
        &self,
        did: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        let rows = sqlx::query_as::<_, (String, String)>(
            "SELECT convo_id, last_rev FROM chat_notified_watermarks WHERE account_did = $1",
        )
        .bind(did)
        .fetch_all(&self.db_pool)
        .await?;

        Ok(rows.into_iter().collect())
    }

    /// Monotonically raise the watermark for (did, convo). Revs are TIDs, so
    /// lexicographic comparison is the ordering; a lower rev never overwrites.
    pub async fn bump_watermark(&self, did: &str, convo_id: &str, rev: &str) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO chat_notified_watermarks (account_did, convo_id, last_rev, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (account_did, convo_id)
            DO UPDATE SET last_rev = EXCLUDED.last_rev, updated_at = NOW()
            WHERE chat_notified_watermarks.last_rev < EXCLUDED.last_rev
            "#,
        )
        .bind(did)
        .bind(convo_id)
        .bind(rev)
        .execute(&self.db_pool)
        .await?;

        Ok(())
    }

    /// Monotonically raise the watermarks for (did, convo) pairs in a single batched query.
    /// Revs are TIDs, so lexicographic comparison is the ordering; a lower rev never overwrites.
    pub async fn bump_watermarks_batch(
        &self,
        did: &str,
        watermarks: &std::collections::HashMap<String, String>,
    ) -> Result<()> {
        if watermarks.is_empty() {
            return Ok(());
        }
        let (convo_ids, revs): (Vec<String>, Vec<String>) = watermarks
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unzip();

        sqlx::query(
            r#"
            INSERT INTO chat_notified_watermarks (account_did, convo_id, last_rev, updated_at)
            SELECT $1, u.convo_id, u.rev, NOW()
            FROM UNNEST($2::text[], $3::text[]) AS u(convo_id, rev)
            ON CONFLICT (account_did, convo_id)
            DO UPDATE SET last_rev = EXCLUDED.last_rev, updated_at = NOW()
            WHERE chat_notified_watermarks.last_rev < EXCLUDED.last_rev
            "#,
        )
        .bind(did)
        .bind(&convo_ids)
        .bind(&revs)
        .execute(&self.db_pool)
        .await?;

        Ok(())
    }
}

/// Called only under the push account advisory lock, in the writer transaction.
async fn bump_mute_generation(tx: &mut sqlx::Transaction<'_, Postgres>, did: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO chat_mute_sync_generations(account_did, generation) VALUES ($1, 1) ON CONFLICT(account_did) DO UPDATE SET generation = chat_mute_sync_generations.generation + 1",
    )
    .bind(did).execute(&mut **tx).await?;
    // Applying a known local mutation to an already complete current set keeps
    // that set complete. Advance its proof only from the exact prior mutation
    // generation; missing/stale proof remains missing/stale until a full sync.
    sqlx::query("UPDATE push_preferences pp SET preferences_json=jsonb_set(pp.preferences_json,'{_catbirdRestore,chatMuteSnapshot,muteGeneration}',to_jsonb(mg.generation)) FROM chat_mute_sync_generations mg,push_accounts pa WHERE pp.account_did=$1 AND mg.account_did=$1 AND pa.account_did=$1 AND pa.auth_revoked_at IS NULL AND pp.preferences_json->'_catbirdRestore'->'chatMuteSnapshot'->'authGeneration'=to_jsonb(pa.auth_generation) AND pp.preferences_json->'_catbirdRestore'->'chatMuteSnapshot'->'muteGeneration'=to_jsonb(mg.generation-1)")
        .bind(did).execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_valid_convo_id() {
        assert!(is_valid_convo_id("convo-1234_abcd.5678:xyz/abc"));
        assert!(is_valid_convo_id("3lsomerev22"));
        assert!(!is_valid_convo_id("")); // empty
        assert!(!is_valid_convo_id("has space")); // space
        assert!(!is_valid_convo_id("null\0byte")); // null byte
        assert!(!is_valid_convo_id("control\nchar")); // newline
        let long_id = "a".repeat(MAX_CONVO_ID_LEN + 1);
        assert!(!is_valid_convo_id(&long_id)); // oversized
        let exact_limit = "a".repeat(MAX_CONVO_ID_LEN);
        assert!(is_valid_convo_id(&exact_limit)); // exact limit
    }

    #[tokio::test]
    #[ignore = "requires running PostgreSQL (DATABASE_URL)"]
    async fn test_sql_chat_mute_quota_and_legacy_unmute() {
        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://localhost/test_nest_task3".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await
            .expect("DATABASE_URL connection must succeed when test is executed");

        let scheduler = ChatPollScheduler::new(pool.clone());
        let did = format!("did:plc:test_mute_quota_{}", uuid::Uuid::new_v4());

        // Clean up any stale data
        sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1")
            .bind(&did)
            .execute(&pool)
            .await
            .unwrap();

        // Seed an invalid legacy row directly in DB (e.g. spaces/punctuation that fails validation)
        let legacy_invalid_id = "legacy invalid convo id with spaces!";
        sqlx::query("INSERT INTO chat_muted_convos (account_did, convo_id) VALUES ($1, $2)")
            .bind(&did)
            .bind(legacy_invalid_id)
            .execute(&pool)
            .await
            .unwrap();

        assert!(scheduler
            .is_convo_muted(&did, legacy_invalid_id)
            .await
            .unwrap());

        // Unmute of legacy invalid row must SUCCEED
        scheduler
            .set_convo_muted(&did, legacy_invalid_id, false)
            .await
            .expect("Unmuting legacy invalid row must succeed");
        assert!(!scheduler
            .is_convo_muted(&did, legacy_invalid_id)
            .await
            .unwrap());

        // Muting an invalid row must FAIL
        let res = scheduler
            .set_convo_muted(&did, legacy_invalid_id, true)
            .await;
        assert!(res.is_err());

        // Test quota enforcement: insert up to 10 mutes in a loop for this test (or check boundary count)
        for i in 0..5 {
            let cid = format!("convo_test_{}", i);
            scheduler.set_convo_muted(&did, &cid, true).await.unwrap();
        }
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM chat_muted_convos WHERE account_did = $1")
                .bind(&did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 5);

        // Clean up
        sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1")
            .bind(&did)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires running PostgreSQL (DATABASE_URL)"]
    async fn test_sql_concurrent_chat_mute_advisory_lock_race() {
        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://localhost/test_nest_task3".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(10)
            .connect(&db_url)
            .await
            .expect("DATABASE_URL connection must succeed when test is executed");

        let scheduler = ChatPollScheduler::new(pool.clone());
        let did = format!("did:plc:test_mute_race_{}", uuid::Uuid::new_v4());

        // Clean up
        sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1")
            .bind(&did)
            .execute(&pool)
            .await
            .unwrap();

        // Seed MAX_CHAT_MUTES_PER_ACCOUNT - 1 rows (999) in batch
        let mut query_builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO chat_muted_convos (account_did, convo_id, updated_at) ",
        );
        let mutes: Vec<(String, String)> = (0..(MAX_CHAT_MUTES_PER_ACCOUNT - 1))
            .map(|i| (did.clone(), format!("seed_convo_{:04}", i)))
            .collect();
        query_builder.push_values(mutes, |mut b, (d, c)| {
            b.push_bind(d).push_bind(c).push("NOW()");
        });
        query_builder.build().execute(&pool).await.unwrap();

        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM chat_muted_convos WHERE account_did = $1")
                .bind(&did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count as usize, MAX_CHAT_MUTES_PER_ACCOUNT - 1);

        // Spawn 2 concurrent tasks trying to take the final slot with different convo IDs
        let s1 = scheduler.clone();
        let s2 = scheduler.clone();
        let did1 = did.clone();
        let did2 = did.clone();

        let t1 =
            tokio::spawn(async move { s1.set_convo_muted(&did1, "final_convo_1", true).await });
        let t2 =
            tokio::spawn(async move { s2.set_convo_muted(&did2, "final_convo_2", true).await });

        let (r1, r2) = tokio::join!(t1, t2);
        let res1 = r1.unwrap();
        let res2 = r2.unwrap();

        // Exactly one should succeed and one should fail with quota exceeded
        let successes = [res1.is_ok(), res2.is_ok()]
            .iter()
            .filter(|&&ok| ok)
            .count();
        let failures = [res1.is_err(), res2.is_err()]
            .iter()
            .filter(|&&err| err)
            .count();
        assert_eq!(
            successes, 1,
            "Exactly one writer should succeed into the final slot"
        );
        assert_eq!(failures, 1, "The second writer must fail on quota exceeded");

        let final_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM chat_muted_convos WHERE account_did = $1")
                .bind(&did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(final_count as usize, MAX_CHAT_MUTES_PER_ACCOUNT);

        // Clean up
        sqlx::query("DELETE FROM chat_muted_convos WHERE account_did = $1")
            .bind(&did)
            .execute(&pool)
            .await
            .unwrap();
    }
}
