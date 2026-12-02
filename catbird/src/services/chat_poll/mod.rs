//! Chat poll service — polls `chat.bsky.convo.getLog` on behalf of
//! enrolled accounts and enqueues push notifications for new messages.

pub mod activity;
pub mod mute_sync;
pub mod poller;
pub mod rate_budget;
pub mod scheduler;
pub mod types;

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use sqlx::{Pool, Postgres};

use crate::config::AppState;

use self::rate_budget::PdsRateBudget;
use self::scheduler::ChatPollScheduler;

/// Bounded per-batch concurrency for `poll_account`. Kept at half of `push_db`'s
/// `max_connections(16)` so chat polling never starves APNs delivery or HTTP handlers
/// while eliminating serial head-of-line blocking from slow third-party PDSs or primes.
pub const POLL_CONCURRENCY: usize = 8;

/// Global chat-poll ceiling across all PDS hosts (individual PDS hosts remain capped
/// at `DEFAULT_PER_HOST_REFILL_RATE = 4.0 req/s` and dynamically throttled by PDS
/// `RateLimit-Remaining` headers).
pub const GLOBAL_POLL_RATE_PER_SEC: f64 = 80.0;

/// Periodic backstop mute-sync cadence (1 hour). Live mute/unmute transitions arrive
/// in real time via `getLog` (`logMuteConvo`/`logUnmuteConvo`) and `updateMuteStatus`.
pub const MUTE_SYNC_INTERVAL_SECS: u64 = 3600;

/// Top-level chat poll service.
///
/// Owns the scheduler, rate budget, and DB pool. Call [`ChatPollService::spawn`]
/// to kick off the background poll loop and periodic mute sync.
#[derive(Clone)]
pub struct ChatPollService {
    scheduler: ChatPollScheduler,
    rate_budget: Arc<PdsRateBudget>,
    db_pool: Pool<Postgres>,
}

impl ChatPollService {
    pub fn new(db_pool: Pool<Postgres>) -> Self {
        Self {
            scheduler: ChatPollScheduler::new(db_pool.clone()),
            rate_budget: Arc::new(PdsRateBudget::new(GLOBAL_POLL_RATE_PER_SEC)),
            db_pool,
        }
    }

    /// Access the scheduler (e.g. for enrollment from HTTP handlers).
    pub fn scheduler(&self) -> &ChatPollScheduler {
        &self.scheduler
    }

    /// Spawn background tasks: the main poll loop and periodic mute sync.
    pub fn spawn(self, state: Arc<AppState>) {
        let poll_service = self.clone();
        let poll_state = state.clone();
        tokio::spawn(async move {
            poll_service.run_poll_loop(poll_state).await;
        });

        let mute_state = state;
        let mute_db = self.db_pool.clone();
        let mute_scheduler = self.scheduler.clone();
        let mute_budget = self.rate_budget.clone();
        tokio::spawn(async move {
            run_mute_sync_loop(mute_state, mute_db, mute_scheduler, mute_budget).await;
        });
    }

    /// Main poll loop: claim due accounts and poll them with bounded concurrency.
    async fn run_poll_loop(self, state: Arc<AppState>) {
        state.wait_for_session_index_readiness().await;
        let batch_size: i64 = 50;
        let max_idle_sleep = Duration::from_secs(2);

        tracing::info!(
            concurrency = POLL_CONCURRENCY,
            global_rate = GLOBAL_POLL_RATE_PER_SEC,
            "Chat poll loop started"
        );

        loop {
            match self.scheduler.claim_due_accounts(batch_size).await {
                Ok(rows) if rows.is_empty() => {
                    let sleep_for = self
                        .scheduler
                        .next_due_delay(max_idle_sleep)
                        .await
                        .unwrap_or(max_idle_sleep);
                    tokio::time::sleep(sleep_for).await;
                }
                Ok(rows) => {
                    let count = rows.len();
                    tracing::debug!(count = count, "Claimed chat poll accounts");

                    let state = &state;
                    let db_pool = &self.db_pool;
                    let scheduler = &self.scheduler;
                    let rate_budget = &self.rate_budget;

                    futures_util::stream::iter(rows)
                        .for_each_concurrent(Some(POLL_CONCURRENCY), |row| async move {
                            if let Err(err) =
                                poller::poll_account(state, db_pool, scheduler, rate_budget, &row)
                                    .await
                            {
                                tracing::warn!(
                                    did = %row.account_did,
                                    error = %err,
                                    "Chat poll failed for account"
                                );
                            }
                        })
                        .await;
                }
                Err(err) => {
                    tracing::error!(error = %err, "Chat poll claim failed");
                    tokio::time::sleep(max_idle_sleep).await;
                }
            }
        }
    }
}

/// Background mute sync backstop loop — runs every hour under the PDS rate budget.
async fn run_mute_sync_loop(
    state: Arc<AppState>,
    db_pool: Pool<Postgres>,
    scheduler: ChatPollScheduler,
    rate_budget: Arc<PdsRateBudget>,
) {
    state.wait_for_session_index_readiness().await;
    let interval = Duration::from_secs(MUTE_SYNC_INTERVAL_SECS);

    tracing::info!(
        interval_secs = MUTE_SYNC_INTERVAL_SECS,
        "Chat mute sync loop started"
    );

    loop {
        tokio::time::sleep(interval).await;

        if let Err(err) =
            mute_sync::sync_all_mutes_with_budget(&state, &db_pool, &scheduler, &rate_budget).await
        {
            tracing::error!(error = %err, "Chat mute sync cycle failed");
        }
    }
}
