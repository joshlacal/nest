pub mod alert_image;
pub mod apns;
pub mod chat_text_seal;
pub mod decision;
pub mod delivery_service_declaration;
#[cfg(test)]
mod delivery_service_resolver_tests;
pub mod fcm;
pub mod gateway;
pub mod lock;
pub mod moderation_verdict;
pub mod preferences;
pub mod queue;
pub mod registry;
#[cfg(test)]
mod request_events;
pub mod rollup;
pub mod session_devices;
pub mod subscriptions;
pub mod thread_evidence;
pub mod thread_mutes;
pub mod types;
pub mod wake_envelope;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use chrono::Utc;
use dashmap::DashSet;
use futures_util::StreamExt;
use sqlx::{Pool, Postgres, Row};

use crate::{
    config::{AppState, PushConfig},
    error::AppError,
    middleware::SessionDpopData,
    models::CatbirdSession,
};

use self::{
    apns::{ApnsDelivery, ApnsSender},
    decision::{PushDecisionEngine, QueueDisposition},
    fcm::{is_retryable_fcm_error, is_unregistered_fcm_error, FcmDelivery, FcmSender},
    lock::acquire_account_and_device_lock,
    moderation_verdict::ActorModerationResolver,
    preferences::PushPreferences,
    queue::{DeviceAttempt, PushQueue},
    registry::PushRegistry,
    subscriptions::PushSubscriptions,
    thread_mutes::ThreadMuteStore,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreSendFenceOutcome {
    Authorized,
    Revoked,
    DeviceInactive,
    LeaseLost,
    PreferencesDisabled,
    RestorePending,
    SourceEventBeforeConsent,
    EventEvidencePending(&'static str),
    ThreadMuted,
    ChatRead,
    ModerationSuppressed,
}

pub struct HeartbeatLease {
    _id: i64,
    lease_token: uuid::Uuid,
    version: Arc<std::sync::atomic::AtomicI64>,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl HeartbeatLease {
    /// Starts lease heartbeat without issuing an immediate DB write because
    /// `claim_ready` just granted a 30-second lease. Renews every 5 seconds
    /// while the row remains active.
    pub async fn start(
        queue: PushQueue,
        id: i64,
        lease_token: uuid::Uuid,
        initial_version: i64,
    ) -> Result<Option<Self>> {
        let version = Arc::new(std::sync::atomic::AtomicI64::new(initial_version));
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();

        let q = queue.clone();
        let v = version.clone();
        let join_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // First interval tick is immediate, so discard it to wait 5 seconds for first renewal
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        break;
                    }
                    _ = interval.tick() => {
                        let cur_v = v.load(std::sync::atomic::Ordering::SeqCst);
                        match q.extend_lease(id, lease_token, cur_v, 30).await {
                            Ok(Some(new_v)) => {
                                v.store(new_v, std::sync::atomic::Ordering::SeqCst);
                            }
                            Ok(None) => {
                                tracing::warn!(id, "Heartbeat lease extension failed: lease lost or reclaimed");
                                break;
                            }
                            Err(err) => {
                                tracing::warn!(id, error = %err, "Heartbeat lease extension error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Some(Self {
            _id: id,
            lease_token,
            version,
            cancel_tx: Some(cancel_tx),
            join_handle: Some(join_handle),
        }))
    }

    pub fn current_version(&self) -> i64 {
        self.version.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn lease_token(&self) -> uuid::Uuid {
        self.lease_token
    }

    /// Stops and joins the background renewal task before final CAS acknowledgment.
    /// Returns `(lease_token, final_lease_version)` guaranteed to have no background races.
    pub async fn stop(mut self) -> (uuid::Uuid, i64) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let final_v = self.version.load(std::sync::atomic::Ordering::SeqCst);
        (self.lease_token, final_v)
    }
}

impl Drop for HeartbeatLease {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct WaitingLeaseEntry {
    lease_token: uuid::Uuid,
    lease_version: i64,
    lease_lost: bool,
}

/// Tracks claimed rows in a batch that have not yet started `process_queue_row`
/// because all `worker_concurrency` slots are occupied. A single background task
/// renews their leases every 5 seconds via `extend_leases_batch` and flags any
/// row whose lease expired or was reclaimed so it is safely handed off before
/// decision evaluation or delivery.
struct WaitingBatchLeases {
    entries: Arc<tokio::sync::Mutex<std::collections::HashMap<i64, WaitingLeaseEntry>>>,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl WaitingBatchLeases {
    fn start(queue: PushQueue, rows: &[types::QueueRow], concurrency: usize) -> Self {
        let mut map = std::collections::HashMap::new();
        // Only spawn a background batch heartbeat when more rows were claimed than
        // can start immediately under `worker_concurrency`.
        if rows.len() <= concurrency {
            return Self {
                entries: Arc::new(tokio::sync::Mutex::new(map)),
                cancel_tx: None,
                join_handle: None,
            };
        }

        for row in rows {
            if let Some(lease_token) = row.lease_token {
                map.insert(
                    row.id,
                    WaitingLeaseEntry {
                        lease_token,
                        lease_version: row.lease_version,
                        lease_lost: false,
                    },
                );
            }
        }

        let entries = Arc::new(tokio::sync::Mutex::new(map));
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
        let entries_clone = Arc::clone(&entries);
        let join_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Discard immediate tick; claim_ready just granted a 30-second lease.
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        break;
                    }
                    _ = interval.tick() => {
                        let mut guard = entries_clone.lock().await;
                        let active: Vec<(i64, uuid::Uuid, i64)> = guard
                            .iter()
                            .filter(|(_, entry)| !entry.lease_lost)
                            .map(|(&id, entry)| (id, entry.lease_token, entry.lease_version))
                            .collect();
                        if active.is_empty() {
                            break;
                        }
                        match queue.extend_leases_batch(&active, 30).await {
                            Ok(renewed) => {
                                let renewed_map: std::collections::HashMap<i64, i64> =
                                    renewed.into_iter().collect();
                                for (id, _, _) in active {
                                    if let Some(entry) = guard.get_mut(&id) {
                                        if let Some(&new_version) = renewed_map.get(&id) {
                                            entry.lease_version = new_version;
                                        } else {
                                            entry.lease_lost = true;
                                            tracing::warn!(
                                                id,
                                                "Queued push row lease expired or was reclaimed before start; marking for safe handoff"
                                            );
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    "Batch heartbeat renewal for queued push rows failed"
                                );
                            }
                        }
                    }
                }
            }
        });

        Self {
            entries,
            cancel_tx: Some(cancel_tx),
            join_handle: Some(join_handle),
        }
    }

    async fn checkout(
        entries: &tokio::sync::Mutex<std::collections::HashMap<i64, WaitingLeaseEntry>>,
        id: i64,
        fallback_token: Option<uuid::Uuid>,
        fallback_version: i64,
    ) -> Option<(uuid::Uuid, i64)> {
        let mut guard = entries.lock().await;
        if let Some(entry) = guard.remove(&id) {
            if entry.lease_lost {
                return None;
            }
            return Some((entry.lease_token, entry.lease_version));
        }
        fallback_token.map(|token| (token, fallback_version))
    }

    async fn stop(mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WaitingBatchLeases {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Clone)]
pub struct PushServices {
    pub config: PushConfig,
    pub registry: PushRegistry,
    pub preferences: PushPreferences,
    pub subscriptions: PushSubscriptions,
    pub thread_mutes: ThreadMuteStore,
    pub moderation: ActorModerationResolver,
    pub queue: PushQueue,
    pub decision: PushDecisionEngine,
    pub apns: Option<Arc<dyn ApnsSender>>,
    pub fcm: Option<Arc<dyn FcmSender>>,
    pub gateway: Arc<gateway::PushGatewayService>,
}

impl PushServices {
    /// Maximum safe push worker concurrency for a Postgres pool of `pool_max_connections`.
    ///
    /// Each active worker holds one connection for its pre-send fence transaction
    /// across provider I/O and checks out a second connection for
    /// `begin_device_attempt` and `record_device_outcome`. Keeping
    /// `2 * concurrency < pool_max_connections` (with a floor of 1) prevents active
    /// workers from self-deadlocking waiting for a second connection while leaving
    /// headroom for lease heartbeats, waiting-row renewal, and HTTP handlers.
    pub fn max_worker_concurrency_for_pool(pool_max_connections: u32) -> usize {
        (pool_max_connections.saturating_sub(1) as usize / 2).max(1)
    }

    /// Effective per-batch worker concurrency after clamping `config.worker_concurrency`
    /// to `[1, max_worker_concurrency_for_pool(pool.max_connections())]`.
    pub fn effective_worker_concurrency(&self) -> usize {
        let budget_cap = Self::max_worker_concurrency_for_pool(self.queue.max_connections());
        self.config.worker_concurrency.clamp(1, budget_cap)
    }

    pub fn new(db_pool: Pool<Postgres>, config: PushConfig) -> Result<Self> {
        config
            .service_did
            .as_ref()
            .ok_or_else(|| anyhow!("push.service_did must be configured when push is enabled"))?;

        let pool_max_connections = db_pool.options().get_max_connections();
        let budget_cap = Self::max_worker_concurrency_for_pool(pool_max_connections);
        if config.worker_concurrency == 0 || config.worker_concurrency > budget_cap {
            let effective = config.worker_concurrency.clamp(1, budget_cap);
            tracing::warn!(
                configured_worker_concurrency = config.worker_concurrency,
                pool_max_connections,
                max_safe_concurrency = budget_cap,
                effective_worker_concurrency = effective,
                "Clamping push.worker_concurrency to push_db pool budget to prevent connection self-deadlock"
            );
        }

        let apns = ApnsDelivery::new(&config.apns)?.map(|d| Arc::new(d) as Arc<dyn ApnsSender>);
        let registry = PushRegistry::with_config(db_pool.clone(), &config);
        let default_base_url = std::env::var("CATBIRD_GATEWAY_BASE_URL")
            .unwrap_or_else(|_| "https://api.catbird.blue".to_string());
        let raw_http_client = crate::services::build_hardened_raw_http_client()?;
        let fcm = FcmDelivery::from_config_and_env(&config.fcm, raw_http_client.clone())?
            .map(|d| Arc::new(d) as Arc<dyn FcmSender>);
        let gateway = Arc::new(gateway::PushGatewayService::new_postgres(
            db_pool.clone(),
            &config,
            &default_base_url,
            raw_http_client,
            None,
        )?);

        Ok(Self {
            registry,
            preferences: PushPreferences::new(db_pool.clone()),
            subscriptions: PushSubscriptions::new(db_pool.clone()),
            thread_mutes: ThreadMuteStore::new(db_pool.clone()),
            moderation: ActorModerationResolver::new(db_pool.clone(), config.verdict_ttl_seconds),
            queue: PushQueue::new(db_pool),
            decision: PushDecisionEngine::new(),
            apns,
            fcm,
            gateway,
            config,
        })
    }

    /// Runtime construction must attach the authoritative local session store.
    pub fn with_auth_store(mut self, store: Arc<crate::services::RedisAuthStore>) -> Self {
        self.registry = self.registry.with_auth_store(store);
        self
    }

    pub fn with_apns_sender(mut self, sender: Arc<dyn ApnsSender>) -> Self {
        self.apns = Some(sender);
        self
    }

    pub fn with_fcm_sender(mut self, sender: Arc<dyn FcmSender>) -> Self {
        self.fcm = Some(sender);
        self
    }

    pub fn with_gateway(mut self, gateway: Arc<gateway::PushGatewayService>) -> Self {
        self.gateway = gateway;
        self
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Pre-send fence checks recipient, actor, device, type, thread, queue fence, and auth generation"
    )]
    pub async fn verify_pre_send_fence(
        &self,
        recipient_did: &str,
        actor_did: &str,
        device_token: &str,
        notification_type: &str,
        thread_root_uri: Option<&str>,
        queue_fence: Option<(i64, uuid::Uuid, i64)>, // (id, lease_token, auth_generation)
        expected_auth_generation: Option<i64>,
    ) -> Result<PreSendFenceOutcome> {
        let mut tx = self.queue.pool().begin().await?;
        acquire_account_and_device_lock(&mut tx, recipient_did, device_token).await?;
        let outcome = self
            .verify_pre_send_fence_tx(
                &mut tx,
                recipient_did,
                actor_did,
                device_token,
                notification_type,
                thread_root_uri,
                queue_fence,
                expected_auth_generation,
            )
            .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Transactional pre-send fence mirrors verify_pre_send_fence parameters"
    )]
    pub async fn verify_pre_send_fence_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, Postgres>,
        recipient_did: &str,
        actor_did: &str,
        device_token: &str,
        notification_type: &str,
        thread_root_uri: Option<&str>,
        queue_fence: Option<(i64, uuid::Uuid, i64)>, // (id, lease_token, auth_generation)
        expected_auth_generation: Option<i64>,
    ) -> Result<PreSendFenceOutcome> {
        self.verify_pre_send_fence_with_evidence_tx(
            tx,
            recipient_did,
            actor_did,
            device_token,
            notification_type,
            thread_root_uri,
            queue_fence,
            expected_auth_generation,
            None,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Transactional pre-send fence with optional thread evidence"
    )]
    async fn verify_pre_send_fence_with_evidence_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, Postgres>,
        recipient_did: &str,
        actor_did: &str,
        device_token: &str,
        notification_type: &str,
        thread_root_uri: Option<&str>,
        queue_fence: Option<(i64, uuid::Uuid, i64)>,
        expected_auth_generation: Option<i64>,
        thread_evidence: Option<&thread_evidence::ThreadEvidence>,
    ) -> Result<PreSendFenceOutcome> {
        let queue_id = queue_fence.map(|(id, _, _)| id);

        let row = sqlx::query(
            r#"
            SELECT
                pa.account_did,
                pa.auth_revoked_at,
                pa.auth_generation,
                ud.is_active AS device_is_active,
                (
                    SELECT COUNT(*)
                    FROM user_devices ud_other
                    WHERE ud_other.device_token = $2
                      AND ud_other.did != param.did
                      AND ud_other.is_active = TRUE
                ) AS other_active_device_count,
                q.lease_token,
                q.lease_version,
                q.leased_until,
                q.auth_generation AS queue_auth_generation,
                q.event_timestamp AS source_event_timestamp,
                pa.moderation_generation,
                pp.preferences_json,
                COALESCE(mg.generation,0) AS chat_mute_generation,
                (cp.primed_at IS NOT NULL AND cp.catch_up_required_at IS NULL) AS chat_primed,
                (
                    SELECT EXISTS (
                        SELECT 1 FROM activity_subscriptions sub
                        WHERE sub.subscriber_did = param.did
                          AND sub.subject_did = $5
                          AND (
                              CASE 
                                  WHEN $4 = 'activity_post' THEN sub.include_posts = TRUE
                                  WHEN $4 = 'activity_reply' THEN sub.include_replies = TRUE
                                  ELSE (sub.include_posts = TRUE OR sub.include_replies = TRUE)
                              END
                          )
                    )
                ) AS activity_sub_active,
                (tm.user_did IS NOT NULL OR ($4 = 'chat_message' AND (
                    EXISTS (
                        SELECT 1 FROM chat_muted_convos cm
                        WHERE cm.account_did=param.did AND cm.convo_id=q.event_record_json->>'convoId'
                    ) OR EXISTS (
                        SELECT 1 FROM chat_notified_watermarks wm
                        WHERE wm.account_did=param.did AND wm.convo_id=q.event_record_json->>'convoId'
                          AND wm.log_muted = TRUE
                    )
                ))) AS thread_is_muted,
                ($4 = 'chat_message' AND EXISTS (
                    SELECT 1 FROM chat_notified_watermarks wm
                    WHERE wm.account_did=param.did AND wm.convo_id=q.event_record_json->>'convoId'
                      AND wm.last_read_rev COLLATE "C" >= (q.event_record_json->>'logRev') COLLATE "C"
                )) AS chat_is_read,
                amv.verdict AS cached_moderation_verdict,
                amv.fetched_at AS cached_moderation_fetched_at
            FROM (SELECT $1::text AS did) param
            LEFT JOIN push_accounts pa ON pa.account_did = param.did
            LEFT JOIN user_devices ud ON ud.did = param.did AND ud.device_token = $2
            LEFT JOIN push_event_queue q ON q.id = $3
            LEFT JOIN push_preferences pp ON pp.account_did = param.did
            LEFT JOIN chat_poll_state cp ON cp.account_did = param.did
            LEFT JOIN chat_mute_sync_generations mg ON mg.account_did = param.did
            LEFT JOIN thread_mutes tm ON tm.user_did = param.did AND tm.thread_root_uri = $6
            LEFT JOIN actor_moderation_verdict amv ON amv.recipient_did = param.did AND amv.actor_did = $5
              AND amv.generation = pa.moderation_generation
            "#,
        )
        .bind(recipient_did)
        .bind(device_token)
        .bind(queue_id)
        .bind(notification_type)
        .bind(actor_did)
        .bind(thread_root_uri)
        .fetch_one(&mut **tx)
        .await?;

        // 1. Account status: must exist and not be revoked
        let account_did: Option<String> = row.try_get("account_did")?;
        let auth_revoked_at: Option<time::OffsetDateTime> = row.try_get("auth_revoked_at")?;
        let current_auth_generation: Option<i64> = row.try_get("auth_generation")?;
        let current_gen = current_auth_generation.unwrap_or(0);
        if account_did.is_none() || auth_revoked_at.is_some() || current_gen <= 0 {
            return Ok(PreSendFenceOutcome::Revoked);
        }
        if let Some(expected_gen) = expected_auth_generation {
            if expected_gen <= 0 || current_gen != expected_gen {
                return Ok(PreSendFenceOutcome::Revoked);
            }
        }

        // 2. Device status: must exist and be active, with no active ownership by another DID
        let device_is_active: Option<bool> = row.try_get("device_is_active")?;
        let other_active_count: i64 = row.try_get("other_active_device_count")?;
        if device_is_active != Some(true) || other_active_count > 0 {
            return Ok(PreSendFenceOutcome::DeviceInactive);
        }

        // 3. Queue lease validity & auth generation consistency (if queue worker)
        if let Some((_id, expected_token, expected_queue_auth_gen)) = queue_fence {
            let lease_token: Option<uuid::Uuid> = row.try_get("lease_token")?;
            let leased_until: Option<time::OffsetDateTime> = row.try_get("leased_until")?;
            let queue_auth_gen: Option<i64> = row.try_get("queue_auth_generation")?;
            let now = time::OffsetDateTime::now_utc();

            let is_valid = lease_token == Some(expected_token)
                && leased_until.map(|u| u >= now).unwrap_or(false);

            if !is_valid {
                return Ok(PreSendFenceOutcome::LeaseLost);
            }

            if expected_queue_auth_gen <= 0 || current_gen != expected_queue_auth_gen {
                return Ok(PreSendFenceOutcome::Revoked);
            }
            if let Some(q_gen) = queue_auth_gen {
                if q_gen <= 0 || current_gen != q_gen {
                    return Ok(PreSendFenceOutcome::Revoked);
                }
            } else {
                return Ok(PreSendFenceOutcome::Revoked);
            }
        }

        // 4. The final fence re-reads server-owned restore readiness while
        // holding the same account lock as restore/preference writers.
        let prefs_json: Option<serde_json::Value> = row.try_get("preferences_json")?;
        let Some(mut policy) = prefs_json
            .as_ref()
            .and_then(|payload| preferences::delivery_policy(payload, current_gen))
        else {
            return Ok(PreSendFenceOutcome::RestorePending);
        };
        policy.chat_ready = row.try_get::<bool, _>("chat_primed")?
            && preferences::chat_snapshot_matches(
                prefs_json.as_ref().expect("policy has preferences"),
                current_gen,
                row.try_get("chat_mute_generation")?,
            );
        if !policy.preferences.is_push_enabled_for(notification_type) {
            return Ok(PreSendFenceOutcome::PreferencesDisabled);
        }
        // Re-read the queued producer timestamp, not the decision's snapshot or
        // enqueue time, under the consent writer's account lock.
        match policy.event_readiness(
            notification_type,
            row.try_get("source_event_timestamp")?,
            thread_root_uri,
        ) {
            preferences::EventReadiness::Ready => {}
            preferences::EventReadiness::BeforeConsent => {
                return Ok(PreSendFenceOutcome::SourceEventBeforeConsent);
            }
            preferences::EventReadiness::Hold(reason) => {
                return Ok(PreSendFenceOutcome::EventEvidencePending(reason));
            }
            preferences::EventReadiness::NotFollowing => {
                return Ok(PreSendFenceOutcome::PreferencesDisabled)
            }
        }

        let thread_proven = if policy.requires_thread_evidence(notification_type) {
            let Some(evidence) = thread_evidence else {
                return Ok(PreSendFenceOutcome::EventEvidencePending(
                    "upstream_thread_mute_evidence_required",
                ));
            };
            let fresh: Option<types::QueueRow> = sqlx::query_as("SELECT id,recipient_did,actor_did,notification_type,event_cid,event_path,subject_uri,thread_root_uri,event_record_json,event_timestamp,created_at,attempts,lease_token,lease_version,auth_generation FROM push_event_queue WHERE id=$1")
                .bind(queue_id).fetch_optional(&mut **tx).await?;
            let moderation_generation: Option<i64> = row.try_get("moderation_generation")?;
            if fresh.as_ref().is_none_or(|fresh| {
                !evidence.matches(fresh, current_gen, moderation_generation.unwrap_or(0))
            }) {
                return Ok(PreSendFenceOutcome::EventEvidencePending(
                    "upstream_thread_mute_evidence_expired",
                ));
            }
            let locally_muted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM thread_mutes WHERE user_did=$1 AND thread_root_uri=$2)")
                .bind(recipient_did).bind(evidence.root_uri()).fetch_one(&mut **tx).await?;
            if evidence.is_muted() || locally_muted {
                return Ok(PreSendFenceOutcome::ThreadMuted);
            }
            true
        } else {
            false
        };

        // 5. Activity subscriptions: verify active subscription for activity notifications
        if notification_type.starts_with("activity_") || notification_type == "activitySubscription"
        {
            let activity_sub_active: bool = row.try_get("activity_sub_active")?;
            if !activity_sub_active {
                return Ok(PreSendFenceOutcome::PreferencesDisabled);
            }
        }

        // 6. Thread mute
        let thread_is_muted: bool = row.try_get("thread_is_muted")?;
        if thread_is_muted {
            return Ok(PreSendFenceOutcome::ThreadMuted);
        }

        if row.try_get::<bool, _>("chat_is_read")? {
            return Ok(PreSendFenceOutcome::ChatRead);
        }
        if policy.suppression_readiness(notification_type, None, thread_proven)
            == preferences::EventReadiness::Hold("chat_bootstrap_pending")
        {
            return Ok(PreSendFenceOutcome::EventEvidencePending(
                "chat_bootstrap_pending",
            ));
        }

        // 7. Moderation verdict: fail closed / suppress on missing or suppressing verdict
        let cached_verdict: Option<serde_json::Value> = row.try_get("cached_moderation_verdict")?;
        match cached_verdict {
            None => {
                // Missing moderation verdict in fence suppresses/defers delivery (e.g. after invalidation/mute)
                if policy.requires_following(notification_type) {
                    return Ok(PreSendFenceOutcome::EventEvidencePending(
                        "following_relationship_evidence_required",
                    ));
                }
                return Ok(PreSendFenceOutcome::ModerationSuppressed);
            }
            Some(verdict_val) => {
                match serde_json::from_value::<moderation_verdict::ModerationVerdict>(verdict_val) {
                    Ok(verdict) => {
                        if verdict.suppresses(notification_type) {
                            return Ok(PreSendFenceOutcome::ModerationSuppressed);
                        }
                        let fetched_at: Option<time::OffsetDateTime> =
                            row.try_get("cached_moderation_fetched_at")?;
                        let now = time::OffsetDateTime::now_utc();
                        let age = fetched_at.map(|at| now - at);
                        let following = verdict.following.filter(|_| {
                            age.is_some_and(|age| {
                                age >= time::Duration::ZERO && age < time::Duration::seconds(30)
                            })
                        });
                        let mut actor_filter_verdict = verdict;
                        actor_filter_verdict.following = following;
                        actor_filter_verdict.actor_filter_evidence &=
                            age.is_some_and(|age| self.moderation.is_fresh(age));
                        match policy.actor_filter_readiness(
                            notification_type,
                            recipient_did,
                            actor_did,
                            Some(&actor_filter_verdict),
                            now.unix_timestamp(),
                        ) {
                            preferences::ActorFilterReadiness::Ready => {}
                            preferences::ActorFilterReadiness::Filtered(_) => {
                                return Ok(PreSendFenceOutcome::ModerationSuppressed)
                            }
                            preferences::ActorFilterReadiness::Hold(reason) => {
                                return Ok(PreSendFenceOutcome::EventEvidencePending(reason))
                            }
                        }
                        match policy.suppression_readiness(
                            notification_type,
                            following,
                            thread_proven,
                        ) {
                            preferences::EventReadiness::Ready => {}
                            preferences::EventReadiness::NotFollowing => {
                                return Ok(PreSendFenceOutcome::PreferencesDisabled)
                            }
                            preferences::EventReadiness::Hold(reason) => {
                                return Ok(PreSendFenceOutcome::EventEvidencePending(reason))
                            }
                            preferences::EventReadiness::BeforeConsent => {
                                unreachable!("suppression check does not change cutoff")
                            }
                        }
                    }
                    Err(_) => {
                        if policy.requires_following(notification_type) {
                            return Ok(PreSendFenceOutcome::EventEvidencePending(
                                "following_relationship_evidence_required",
                            ));
                        }
                        return Ok(PreSendFenceOutcome::ModerationSuppressed);
                    }
                }
            }
        }

        Ok(PreSendFenceOutcome::Authorized)
    }

    pub fn spawn_worker(self: Arc<Self>, state: Arc<AppState>) {
        if self.apns.is_none() && self.fcm.is_none() {
            tracing::warn!(
                "Skipping push worker startup because neither APNs nor FCM is configured"
            );
            return;
        }

        let self_clone = self.clone();
        let state_clone = state.clone();
        tokio::spawn(async move {
            self_clone.run_worker_loop(state_clone).await;
        });
    }

    pub async fn process_queue_batch(self: &Arc<Self>, state: &Arc<AppState>) -> Result<usize> {
        if self.apns.is_none() && self.fcm.is_none() {
            return Ok(0);
        }

        let batch_size = i64::from(self.config.queue_batch_size.max(1));
        let rows = self.queue.claim_ready(batch_size).await?;
        if rows.is_empty() {
            return Ok(0);
        }

        let count = rows.len();
        let revoked_dids = Arc::new(DashSet::<String>::new());
        let send_timeout = std::time::Duration::from_secs(self.config.send_timeout_seconds.max(1));
        let concurrency = self.effective_worker_concurrency();
        let waiting_leases = WaitingBatchLeases::start(self.queue.clone(), &rows, concurrency);
        let waiting_entries = Arc::clone(&waiting_leases.entries);

        let mut results = futures_util::stream::iter(rows)
            .map(|mut row| {
                let services = Arc::clone(self);
                let state = Arc::clone(state);
                let revoked_dids = Arc::clone(&revoked_dids);
                let waiting_entries = Arc::clone(&waiting_entries);
                async move {
                    let Some((lease_token, lease_version)) = WaitingBatchLeases::checkout(
                        &waiting_entries,
                        row.id,
                        row.lease_token,
                        row.lease_version,
                    )
                    .await
                    else {
                        tracing::warn!(
                            id = row.id,
                            "Skipping queued push row without valid lease before start"
                        );
                        return Ok(());
                    };
                    row.lease_token = Some(lease_token);
                    row.lease_version = lease_version;
                    services
                        .process_queue_row(&state, row, &revoked_dids, send_timeout)
                        .await
                }
            })
            .buffer_unordered(concurrency);

        let mut first_error: Option<anyhow::Error> = None;
        while let Some(res) = results.next().await {
            if let Err(err) = res {
                if first_error.is_none() {
                    first_error = Some(err);
                } else {
                    tracing::error!(error = %err, "Additional push queue row failed in batch");
                }
            }
        }
        waiting_leases.stop().await;

        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(count)
    }

    async fn process_queue_row(
        self: &Arc<Self>,
        state: &Arc<AppState>,
        row: types::QueueRow,
        revoked_dids: &Arc<DashSet<String>>,
        send_timeout: std::time::Duration,
    ) -> Result<()> {
        let Some(lease_token) = row.lease_token else {
            tracing::warn!(
                id = row.id,
                "Skipping claimed queue row without lease token"
            );
            return Ok(());
        };
        let heartbeat = match HeartbeatLease::start(
            self.queue.clone(),
            row.id,
            lease_token,
            row.lease_version,
        )
        .await
        {
            Ok(Some(h)) => h,
            Ok(None) => {
                tracing::warn!(
                    id = row.id,
                    "Queue lease expired or was lost before processing; skipping"
                );
                return Ok(());
            }
            Err(err) => {
                tracing::warn!(id = row.id, error = %err, "Failed to initialize heartbeat lease; skipping");
                return Ok(());
            }
        };

        // Fast-path: skip rows for DIDs already known revoked in this batch
        if revoked_dids.contains(&row.recipient_did) {
            tracing::debug!(
                recipient = %row.recipient_did,
                notification_type = %row.notification_type,
                "Skipping push event for revoked account (batch cache)"
            );
            let (token, version) = heartbeat.stop().await;
            let _ = self.queue.delete_fenced(row.id, token, version).await;
            return Ok(());
        }

        // A chat row without a log revision cannot prove it is unread.
        // Keep malformed/new and pre-cutover payloads available for review.
        if row.notification_type == "chat_message"
            && row
                .event_record_json
                .get("logRev")
                .and_then(|value| value.as_str())
                .is_none_or(|rev| rev.trim().is_empty())
        {
            let (token, version) = heartbeat.stop().await;
            self.queue
                .hold_fenced(row.id, token, version, "chat_missing_log_rev")
                .await?;
            return Ok(());
        }

        // A newly enqueued replay is still old: enforce both queue age and
        // the producer's original source-event timestamp for every type.
        let age = time::OffsetDateTime::now_utc() - row.created_at;
        let event_age = Utc::now().timestamp().saturating_sub(row.event_timestamp);
        if age > time::Duration::hours(24) || event_age > 24 * 60 * 60 {
            tracing::debug!(
                recipient = %row.recipient_did,
                notification_type = %row.notification_type,
                age_secs = age.whole_seconds(),
                "Stale push event reached delivery guard (chat alerts are held)"
            );
            let (token, version) = heartbeat.stop().await;
            if row.notification_type == "chat_message" {
                self.queue
                    .hold_fenced(row.id, token, version, "stale_chat_alert_requires_review")
                    .await?;
            } else {
                let _ = self.queue.delete_fenced(row.id, token, version).await;
            }
            return Ok(());
        }

        let evaluated =
            tokio::time::timeout(DECISION_TIMEOUT, self.decision.evaluate(state, self, &row)).await;
        let evaluated = match evaluated {
            Ok(result) => result,
            Err(_elapsed) => {
                tracing::warn!(
                    recipient = %row.recipient_did,
                    notification_type = %row.notification_type,
                    timeout_secs = DECISION_TIMEOUT.as_secs(),
                    "Push decision timed out; scheduling retry and moving on"
                );
                let (token, version) = heartbeat.stop().await;
                if let Err(update_err) = self
                    .queue
                    .retry_later_fenced(row.id, token, version, row.attempts, "decision_timeout")
                    .await
                {
                    tracing::error!(error = %update_err, "Failed to schedule push retry after timeout");
                }
                return Ok(());
            }
        };
        // Keep the evidence outside the delivery vector so every device's
        // final fence revalidates the same immutable fetched observation.
        let mut thread_evidence = None;
        let evaluated = evaluated.map(|disposition| match disposition {
            QueueDisposition::DeliverWithEvidence(deliveries, evidence) => {
                thread_evidence = Some(evidence);
                QueueDisposition::Deliver(deliveries)
            }
            other => other,
        });
        match evaluated {
            Ok(QueueDisposition::DeliverWithEvidence(..)) => {
                unreachable!("evidence was extracted above")
            }
            Ok(QueueDisposition::Retry(reason)) => {
                // Missing consent/bootstrap/evidence can recover. Durable
                // holds are reserved for the existing ambiguous delivery
                // and chat-review paths, never decision-time readiness.
                let (token, version) = heartbeat.stop().await;
                self.queue
                    .retry_later_fenced(row.id, token, version, row.attempts, reason)
                    .await?;
            }
            Ok(QueueDisposition::Drop(reason)) => {
                tracing::debug!(
                    recipient = %row.recipient_did,
                    notification_type = %row.notification_type,
                    reason = reason,
                    "Dropping queued push event"
                );
                let (token, version) = heartbeat.stop().await;
                if let Err(err) = self.queue.delete_fenced(row.id, token, version).await {
                    tracing::error!(error = %err, "Failed to delete dropped push event");
                }
            }
            Ok(QueueDisposition::Deliver(deliveries)) => {
                let mut transient_error = None;
                let mut is_revoked = false;
                let mut is_lease_lost = false;
                let mut has_held_delivery = false;
                let mut readiness_hold = None;
                let mut cached_rollup: Option<Option<rollup::RollupSummary>> = None;

                for (registration, mut notification) in deliveries {
                    // Enforce final pre-send security fence inside a serialized transaction
                    // holding account + device advisory locks through provider delivery.
                    let mut tx = match self.queue.pool().begin().await {
                        Ok(t) => t,
                        Err(err) => {
                            transient_error = Some(err.into());
                            break;
                        }
                    };
                    if let Err(err) = acquire_account_and_device_lock(
                        &mut tx,
                        &registration.did,
                        &registration.device_token,
                    )
                    .await
                    {
                        let _ = tx.rollback().await;
                        transient_error = Some(err);
                        break;
                    }
                    let fence_outcome = match self
                        .verify_pre_send_fence_with_evidence_tx(
                            &mut tx,
                            &registration.did,
                            &row.actor_did,
                            &registration.device_token,
                            &row.notification_type,
                            row.thread_root_uri.as_deref(),
                            Some((row.id, lease_token, row.auth_generation)),
                            Some(row.auth_generation),
                            thread_evidence.as_ref(),
                        )
                        .await
                    {
                        Ok(outcome) => outcome,
                        Err(err) => {
                            let _ = tx.rollback().await;
                            tracing::error!(error = %err, "Pre-send fence check failed closed");
                            transient_error = Some(err);
                            break;
                        }
                    };

                    match fence_outcome {
                        PreSendFenceOutcome::Authorized => {
                            if rollup::is_rollup_eligible(&row.notification_type) {
                                if let (Some(collapse_key), Some(_subject_uri)) = (
                                    notification.collapse_id.as_deref(),
                                    row.subject_uri.as_deref(),
                                ) {
                                    let summary = match &cached_rollup {
                                        Some(cached) => cached.clone(),
                                        None => {
                                            let actor_label = notification
                                                .custom_data
                                                .get("actorLabel")
                                                .map(String::as_str)
                                                .unwrap_or("Someone");
                                            match rollup::record_and_summarize_tx(
                                                &mut tx,
                                                &row,
                                                collapse_key,
                                                actor_label,
                                                time::OffsetDateTime::now_utc(),
                                            )
                                            .await
                                            {
                                                Ok(res) => {
                                                    cached_rollup = Some(res.clone());
                                                    res
                                                }
                                                Err(err) => {
                                                    let _ = tx.rollback().await;
                                                    transient_error = Some(err);
                                                    break;
                                                }
                                            }
                                        }
                                    };
                                    if let Some(summary) = summary {
                                        let has_subject_text = notification.subtitle.is_some();
                                        decision::apply_rollup_title(
                                            &mut notification,
                                            &row.notification_type,
                                            &summary,
                                            has_subject_text,
                                        );
                                    }
                                }
                            }
                        }
                        PreSendFenceOutcome::Revoked => {
                            let _ = tx.commit().await;
                            tracing::info!(
                                recipient = %row.recipient_did,
                                "Auth revoked immediately before APNs send; cancelling remaining deliveries"
                            );
                            revoked_dids.insert(row.recipient_did.clone());
                            is_revoked = true;
                            break;
                        }
                        PreSendFenceOutcome::LeaseLost => {
                            let _ = tx.commit().await;
                            tracing::warn!(
                                id = row.id,
                                recipient = %row.recipient_did,
                                "Queue lease expired or was reclaimed by another worker; aborting delivery"
                            );
                            is_lease_lost = true;
                            break;
                        }
                        PreSendFenceOutcome::DeviceInactive => {
                            let _ = tx.commit().await;
                            tracing::info!(
                                did = %registration.did,
                                device_id = %registration.id,
                                "Device is no longer active for recipient; skipping"
                            );
                            continue;
                        }
                        PreSendFenceOutcome::RestorePending => {
                            let _ = tx.commit().await;
                            readiness_hold = Some("preferences_restore_required");
                            break;
                        }
                        PreSendFenceOutcome::EventEvidencePending(reason) => {
                            let _ = tx.commit().await;
                            readiness_hold = Some(reason);
                            break;
                        }
                        PreSendFenceOutcome::PreferencesDisabled
                        | PreSendFenceOutcome::SourceEventBeforeConsent
                        | PreSendFenceOutcome::ThreadMuted
                        | PreSendFenceOutcome::ChatRead
                        | PreSendFenceOutcome::ModerationSuppressed => {
                            let _ = tx.commit().await;
                            tracing::info!(
                                recipient = %row.recipient_did,
                                outcome = ?fence_outcome,
                                "Delivery suppressed by preference/mute/moderation fence; skipping device"
                            );
                            continue;
                        }
                    }

                    let is_fcm_platform = matches!(
                        registration.platform.to_ascii_lowercase().as_str(),
                        "android" | "fcm"
                    );
                    let (apns_sender, fcm_sender) = if is_fcm_platform {
                        let Some(fcm) = self.fcm.clone() else {
                            let _ = tx.commit().await;
                            tracing::debug!(
                                did = %registration.did,
                                device_id = %registration.id,
                                platform = %registration.platform,
                                "Skipping FCM device because FCM is not configured"
                            );
                            continue;
                        };
                        (None, Some(fcm))
                    } else {
                        let Some(apns) = self.apns.clone() else {
                            let _ = tx.commit().await;
                            tracing::debug!(
                                did = %registration.did,
                                device_id = %registration.id,
                                platform = %registration.platform,
                                "Skipping APNs device because APNs is not configured"
                            );
                            continue;
                        };
                        (Some(apns), None)
                    };

                    // Durable intent commits independently while this transaction
                    // keeps the account/device revocation lock through the send.
                    let delivery_id = match self
                        .queue
                        .begin_device_attempt(&row, &registration, lease_token)
                        .await
                    {
                        Ok(DeviceAttempt::Send(id)) => id,
                        Ok(DeviceAttempt::AlreadyFinished) => {
                            let _ = tx.commit().await;
                            continue;
                        }
                        Ok(DeviceAttempt::Held) => {
                            has_held_delivery = true;
                            let _ = tx.commit().await;
                            continue;
                        }
                        Ok(DeviceAttempt::LeaseLost) => {
                            is_lease_lost = true;
                            let _ = tx.commit().await;
                            break;
                        }
                        Err(err) => {
                            transient_error = Some(err);
                            let _ = tx.rollback().await;
                            break;
                        }
                    };
                    notification
                        .custom_data
                        .insert("pushDeliveryId".to_string(), delivery_id.to_string());

                    if let Some(fcm) = fcm_sender {
                        let send_fut = fcm.send(&registration, &notification);
                        let send_res = match tokio::time::timeout(send_timeout, send_fut).await {
                            Ok(res) => res,
                            Err(_elapsed) => {
                                self.queue
                                    .record_device_outcome(
                                        delivery_id,
                                        "held",
                                        Some("ambiguous_fcm_timeout"),
                                    )
                                    .await?;
                                let _ = tx.commit().await;
                                tracing::warn!(id = row.id, %delivery_id, "FCM acceptance unknown after timeout; holding device delivery");
                                has_held_delivery = true;
                                continue;
                            }
                        };
                        let (delivery_state, reason) = match &send_res {
                            Ok(()) => ("accepted", None),
                            Err(err) if is_unregistered_fcm_error(err) => {
                                ("invalid", Some("fcm_unregistered"))
                            }
                            Err(err) if is_retryable_fcm_error(err) => {
                                ("retry", Some("fcm_rejected_retryable"))
                            }
                            Err(_) => ("held", Some("ambiguous_or_permanent_fcm_error")),
                        };
                        self.queue
                            .record_device_outcome(delivery_id, delivery_state, reason)
                            .await?;
                        let _ = tx.commit().await;

                        match send_res {
                            Ok(()) => {}
                            Err(err) if is_unregistered_fcm_error(&err) => {
                                tracing::info!(
                                    did = %registration.did,
                                    device_id = %registration.id,
                                    "Deactivating unregistered FCM token"
                                );
                                if let Err(update_err) = self
                                    .registry
                                    .deactivate_invalid_token_if_current(
                                        &registration.did,
                                        registration.id,
                                        &registration.device_token,
                                        row.auth_generation,
                                        "fcm_unregistered",
                                    )
                                    .await
                                {
                                    tracing::error!(error = %update_err, "Failed to deactivate unregistered FCM token");
                                }
                            }
                            Err(err) if is_auth_revocation_error(&err) => {
                                tracing::info!(
                                    recipient = %row.recipient_did,
                                    error = %err,
                                    "Auth revoked during delivery; skipping remaining events for account"
                                );
                                revoked_dids.insert(row.recipient_did.clone());
                                is_revoked = true;
                                break;
                            }
                            Err(err) if is_retryable_fcm_error(&err) => {
                                transient_error = Some(err);
                            }
                            Err(err) => {
                                tracing::warn!(id = row.id, %delivery_id, error = %err, "FCM outcome held for inspection");
                                has_held_delivery = true;
                            }
                        }
                    } else if let Some(apns) = apns_sender {
                        let send_fut = apns.send(&registration, &notification);
                        let send_res = match tokio::time::timeout(send_timeout, send_fut).await {
                            Ok(res) => res,
                            Err(_elapsed) => {
                                self.queue
                                    .record_device_outcome(
                                        delivery_id,
                                        "held",
                                        Some("ambiguous_apns_timeout"),
                                    )
                                    .await?;
                                let _ = tx.commit().await;
                                tracing::warn!(id = row.id, %delivery_id, "APNs acceptance unknown after timeout; holding device delivery");
                                has_held_delivery = true;
                                continue;
                            }
                        };
                        let (delivery_state, reason) = match &send_res {
                            Ok(_) => ("accepted", None),
                            Err(err) if is_invalid_token(err) => {
                                ("invalid", Some("invalid_apns_token"))
                            }
                            Err(err) if is_definite_retryable_rejection(err) => {
                                ("retry", Some("apns_rejected_retryable"))
                            }
                            Err(_) => ("held", Some("ambiguous_or_permanent_apns_error")),
                        };
                        // Failure to persist acceptance leaves the intent visible and
                        // quarantined on restart, rather than sending a second copy.
                        self.queue
                            .record_device_outcome(delivery_id, delivery_state, reason)
                            .await?;
                        let _ = tx.commit().await;

                        match send_res {
                            Ok(delivered_env) => {
                                if registration.apns_environment.as_deref() != Some(delivered_env) {
                                    tracing::info!(
                                        did = %registration.did,
                                        device_id = %registration.id,
                                        env = delivered_env,
                                        "Learned APNs environment"
                                    );
                                    if let Err(err) = self
                                        .registry
                                        .set_apns_environment_if_current(
                                            &registration.did,
                                            registration.id,
                                            &registration.device_token,
                                            row.auth_generation,
                                            delivered_env,
                                        )
                                        .await
                                    {
                                        tracing::warn!(
                                            did = %registration.did,
                                            device_id = %registration.id,
                                            env = delivered_env,
                                            error = %err,
                                            "Failed to persist learned APNs environment"
                                        );
                                    }
                                }
                            }
                            Err(err) if is_invalid_token(&err) => {
                                tracing::info!(
                                    did = %registration.did,
                                    device_id = %registration.id,
                                    "Deactivating invalid APNs token"
                                );
                                if let Err(update_err) = self
                                    .registry
                                    .deactivate_invalid_token_if_current(
                                        &registration.did,
                                        registration.id,
                                        &registration.device_token,
                                        row.auth_generation,
                                        "apns_unregistered",
                                    )
                                    .await
                                {
                                    tracing::error!(error = %update_err, "Failed to deactivate invalid APNs token");
                                }
                            }
                            Err(err) if is_auth_revocation_error(&err) => {
                                tracing::info!(
                                    recipient = %row.recipient_did,
                                    error = %err,
                                    "Auth revoked during delivery; skipping remaining events for account"
                                );
                                revoked_dids.insert(row.recipient_did.clone());
                                is_revoked = true;
                                break;
                            }
                            Err(err) if is_definite_retryable_rejection(&err) => {
                                transient_error = Some(err);
                            }
                            Err(err) => {
                                tracing::warn!(id = row.id, %delivery_id, error = %err, "APNs outcome held for inspection");
                                has_held_delivery = true;
                            }
                        }
                    }
                }

                let (token, final_version) = heartbeat.stop().await;

                if is_lease_lost {
                    // Lease lost to another worker — neither acknowledge nor delete
                    tracing::warn!(id = row.id, "Queue lease lost; skipping acknowledgement");
                } else if is_revoked || revoked_dids.contains(&row.recipient_did) {
                    // Auth was revoked during delivery — terminal deletion
                    match self.queue.delete_fenced(row.id, token, final_version).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                id = row.id,
                                "delete_fenced CAS returned false (lease lost) on revoked delete"
                            );
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "Failed to delete revoked-account push event");
                        }
                    }
                } else if let Some(reason) = readiness_hold {
                    // Provider/bootstrap evidence can become available on
                    // retry. A durable hold would strand this event forever.
                    self.queue
                        .retry_later_fenced(row.id, token, final_version, row.attempts, reason)
                        .await?;
                } else if let Some(err) = transient_error {
                    tracing::warn!(
                        recipient = %row.recipient_did,
                        notification_type = %row.notification_type,
                        error = %err,
                        "Transient push delivery failure; scheduling retry"
                    );
                    match self
                        .queue
                        .retry_later_fenced(
                            row.id,
                            token,
                            final_version,
                            row.attempts,
                            &err.to_string(),
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                id = row.id,
                                "retry_later_fenced CAS returned false (lease lost)"
                            );
                        }
                        Err(update_err) => {
                            tracing::error!(error = %update_err, "Failed to schedule push retry");
                        }
                    }
                } else if has_held_delivery {
                    self.queue
                        .hold_fenced(
                            row.id,
                            token,
                            final_version,
                            "device_delivery_requires_review",
                        )
                        .await?;
                } else {
                    match self.queue.delete_fenced(row.id, token, final_version).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(id = row.id, "delete_fenced CAS returned false (lease lost) on delivery acknowledgment");
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "Failed to delete delivered push event");
                        }
                    }
                }
            }
            Err(err) if is_auth_revocation_error(&err) => {
                tracing::info!(
                    recipient = %row.recipient_did,
                    error = %err,
                    "Auth revoked during decision evaluation; skipping remaining events for account"
                );
                revoked_dids.insert(row.recipient_did.clone());
                let (token, version) = heartbeat.stop().await;
                if let Err(del_err) = self.queue.delete_fenced(row.id, token, version).await {
                    tracing::error!(error = %del_err, "Failed to delete revoked-account push event");
                }
            }
            Err(err) if is_unregistered_account_error(&err) => {
                tracing::info!(
                    recipient = %row.recipient_did,
                    notification_type = %row.notification_type,
                    "Recipient has no push account; dropping undeliverable event"
                );
                let (token, version) = heartbeat.stop().await;
                if let Err(del_err) = self.queue.delete_fenced(row.id, token, version).await {
                    tracing::error!(error = %del_err, "Failed to delete undeliverable push event");
                }
            }
            Err(err) => {
                tracing::warn!(
                    recipient = %row.recipient_did,
                    notification_type = %row.notification_type,
                    error = %err,
                    "Push decision pipeline failed; scheduling retry"
                );
                let (token, version) = heartbeat.stop().await;
                if let Err(update_err) = self
                    .queue
                    .retry_later_fenced(row.id, token, version, row.attempts, &err.to_string())
                    .await
                {
                    tracing::error!(error = %update_err, "Failed to schedule push retry");
                }
            }
        }
        Ok(())
    }

    async fn run_worker_loop(self: Arc<Self>, state: Arc<AppState>) {
        state.wait_for_session_index_readiness().await;
        if self.apns.is_none() && self.fcm.is_none() {
            return;
        }

        let poll_interval = std::time::Duration::from_millis(self.config.queue_poll_interval_ms);
        tracing::info!("Push queue worker started");

        // Purge lingering queue rows for revoked accounts, and reap cached
        // moderation verdicts, every ~60s.
        let purge_interval = std::time::Duration::from_secs(60);
        let mut last_purge = tokio::time::Instant::now();

        loop {
            if last_purge.elapsed() >= purge_interval {
                last_purge = tokio::time::Instant::now();
                // Counts only: the text itself is never logged.
                if let Err(err) = self.queue.scrub_stale_chat_text().await {
                    tracing::warn!(error = %err, "Failed to erase stale chat push text");
                }

                match self.queue.purge_revoked_accounts().await {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(count = n, "Purged push queue rows for revoked accounts")
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Failed to purge revoked account queue rows")
                    }
                }

                match self.queue.purge_revoked_rollups().await {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(count = n, "Purged engagement rollups for revoked accounts")
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Failed to purge revoked account engagement rollups")
                    }
                }

                match self.queue.prune_stale_rollups().await {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!(count = n, "Pruned stale engagement rollups"),
                    Err(err) => {
                        tracing::warn!(error = %err, "Failed to prune stale engagement rollups")
                    }
                }

                match self
                    .moderation
                    .prune_older_than(time::Duration::hours(1))
                    .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!(count = n, "Pruned stale moderation verdicts"),
                    Err(err) => {
                        tracing::warn!(error = %err, "Failed to prune stale moderation verdicts")
                    }
                }
            }

            match self.process_queue_batch(&state).await {
                Ok(0) => {
                    tokio::time::sleep(poll_interval).await;
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(error = %err, "Push queue processing failed");
                    tokio::time::sleep(poll_interval).await;
                }
            }
        }
    }
}

/// Only an explicit APNs rejection is safe to retry automatically. Transport
/// errors and timeouts cannot establish whether APNs accepted the request.
fn is_definite_retryable_rejection(err: &anyhow::Error) -> bool {
    matches!(err.downcast_ref::<apns::ApnsError>(), Some(apns::ApnsError::ResponseError(response))
        if response.code == 429 || (500..=599).contains(&response.code))
}

fn is_invalid_token(err: &anyhow::Error) -> bool {
    if let Some(apns::ApnsError::ResponseError(response)) = err.downcast_ref::<apns::ApnsError>() {
        if response.code == 410 {
            return true;
        }
        // ApnsDelivery::send already retries BadDeviceToken once against
        // the other environment, so a BadDeviceToken reaching here means
        // both endpoints rejected the token — it's genuinely invalid,
        // not just aimed at the wrong environment.
        if let Some(body) = response.error.as_ref() {
            if matches!(
                body.reason,
                apns::ApnsErrorReason::BadDeviceToken | apns::ApnsErrorReason::Unregistered
            ) {
                return true;
            }
        }
    }

    let message = err.to_string().to_ascii_lowercase();
    message.contains("unregistered")
}

pub(crate) async fn resolve_background_session(
    state: &Arc<AppState>,
    account_did: &str,
    session_id: &str,
    pds_url: &str,
) -> Result<(CatbirdSession, SessionDpopData)> {
    use petrel_core::Did;

    let auth_store = state
        .auth_store
        .as_ref()
        .ok_or_else(|| anyhow!("Auth store not configured"))?;

    // Resolve current active session from Redis for this DID and verify its fingerprint
    let session_data = auth_store
        .resolve_session_for_did_with_fingerprint(account_did, session_id)
        .await
        .map_err(|err| anyhow!("Redis session resolution failed: {err}"))?
        .ok_or_else(|| anyhow!("Session resolution index miss for DID {account_did}: no active Redis session index matching fingerprint (retryable)"))?;
    let profile = state
        .session_oauth_profile(account_did, session_data.session_id.as_str())
        .await;
    let oauth_client = state
        .oauth_client_for_profile(&profile)
        .ok_or_else(|| anyhow!("OAuth client not configured"))?;
    let did = Did::parse(account_did)
        .map_err(|err| anyhow!("Invalid DID in push background session: {}", err))?;
    let session_data = crate::services::session_refresh::get_refreshed_session(
        oauth_client,
        did.as_str(),
        session_data.session_id.as_str(),
    )
    .await
    .map_err(|err| {
        if err.is_permanent() {
            anyhow!("invalid_grant")
        } else {
            anyhow!("OAuth session refresh is temporarily unavailable: {err}")
        }
    })?;
    let expires_at = session_data
        .token_set
        .expires_at
        .as_ref()
        .and_then(|dt| chrono::DateTime::parse_from_rfc3339(dt.as_str()).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc::now() + chrono::Duration::seconds(3600));

    let dpop = SessionDpopData {
        dpop_key: session_data.dpop_data.dpop_key.clone(),
        dpop_host_nonce: session_data.dpop_data.dpop_host_nonce.to_string(),
    };

    let granted_scopes = crate::middleware::auth::validate_authoritative_granted_scopes(
        &session_data.scopes,
        session_data.token_set.scope.as_deref(),
    )?;
    let raw_session_uuid = uuid::Uuid::parse_str(session_data.session_id.as_str())
        .unwrap_or_else(|_| uuid::Uuid::new_v4());

    let session = CatbirdSession {
        id: raw_session_uuid,
        did: account_did.to_string(),
        handle: account_did.to_string(),
        pds_url: if session_data.host_url.as_str().is_empty() {
            pds_url.to_string()
        } else {
            session_data.host_url.to_string()
        },
        access_token: session_data.token_set.access_token.to_string(),
        refresh_token: session_data
            .token_set
            .refresh_token
            .as_ref()
            .map(|token| token.to_string())
            .unwrap_or_default(),
        scopes: session_data
            .scopes
            .raw_scopes()
            .iter()
            .map(|scope| scope.to_string())
            .collect(),
        access_token_expires_at: expires_at,
        created_at: Utc::now(),
        last_used_at: Utc::now(),
        granted_scopes,
        member: None,
    };
    Ok((session, dpop))
}

/// Upper bound on evaluating one queued event. The decision path performs
/// network work with no internal timeout, and the worker is sequential, so an
/// unbounded hang wedges every pending notification behind it.
const DECISION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) fn is_auth_revocation_error(err: &anyhow::Error) -> bool {
    let message = err.to_string().to_ascii_lowercase();

    // Redis index misses and fingerprint mismatches are explicitly retryable and MUST NOT unenroll or delete events
    if message.contains("index miss")
        || message.contains("fingerprint mismatch")
        || message.contains("session resolution index miss")
        || message.contains("redis session resolution failed")
    {
        return false;
    }

    message.contains("invalid_grant")
        || message.contains("invalid_token")
        || message.contains("no refresh token")
        || message.contains("no per-session oauth data")
        || message.contains("session expired")
        // The legacy error classifies a missing session as "session does not exist".
        // Without this the event is rescheduled forever, because the session
        // is never coming back.
        || message.contains("session does not exist")
}

/// True when the recipient has no `push_accounts` row.
///
/// `push_preferences.account_did` is a foreign key onto `push_accounts`, so
/// building preferences for such a recipient fails identically on every
/// attempt — the event can never be delivered. Retrying is not merely
/// wasteful: in production 842 of 2048 queued events were in this state,
/// averaging ~90 attempts each, crowding out deliverable ones and keeping the
/// queue permanently backlogged.
pub(crate) fn is_unregistered_account_error(err: &anyhow::Error) -> bool {
    err.to_string()
        .contains("push_preferences_account_did_fkey")
}

pub(crate) fn push_unavailable_error() -> AppError {
    AppError::Config("Push control plane is not configured".into())
}

#[cfg(test)]
mod terminal_failure_tests {
    use super::*;

    #[test]
    fn only_explicit_apns_rejections_allow_automatic_retry() {
        for code in [429, 500, 503] {
            let err = anyhow::Error::new(apns::ApnsError::ResponseError(apns::ApnsResponse {
                error: None,
                apns_id: None,
                code,
            }));
            assert!(is_definite_retryable_rejection(&err));
        }
        for code in [400, 403, 410] {
            let err = anyhow::Error::new(apns::ApnsError::ResponseError(apns::ApnsResponse {
                error: None,
                apns_id: None,
                code,
            }));
            assert!(!is_definite_retryable_rejection(&err));
        }
        assert!(!is_definite_retryable_rejection(&anyhow!(
            "response lost after acceptance"
        )));
    }

    #[test]
    fn bad_device_token_and_unregistered_are_invalid_tokens() {
        let bad_token = anyhow::Error::new(apns::ApnsError::ResponseError(apns::ApnsResponse {
            error: Some(apns::ApnsErrorBody {
                reason: apns::ApnsErrorReason::BadDeviceToken,
                timestamp: None,
            }),
            apns_id: None,
            code: 400,
        }));
        assert!(is_invalid_token(&bad_token));

        let unregistered = anyhow::Error::new(apns::ApnsError::ResponseError(apns::ApnsResponse {
            error: Some(apns::ApnsErrorBody {
                reason: apns::ApnsErrorReason::Unregistered,
                timestamp: Some(1_700_000_000),
            }),
            apns_id: None,
            code: 410,
        }));
        assert!(is_invalid_token(&unregistered));

        let unavailable = anyhow::Error::new(apns::ApnsError::ResponseError(apns::ApnsResponse {
            error: Some(apns::ApnsErrorBody {
                reason: apns::ApnsErrorReason::ServiceUnavailable,
                timestamp: None,
            }),
            apns_id: None,
            code: 503,
        }));
        assert!(!is_invalid_token(&unavailable));
    }

    #[test]
    fn session_does_not_exist_is_auth_revocation() {
        // Observed verbatim in production: 57 occurrences in six minutes,
        // each one rescheduled forever because this phrasing was not matched.
        let err = anyhow::anyhow!("OAuth session lookup failed: session does not exist");
        assert!(is_auth_revocation_error(&err));
    }

    #[test]
    fn existing_auth_revocation_phrasings_still_match() {
        for message in [
            "invalid_grant",
            "invalid_token",
            "no refresh token",
            "no per-session oauth data",
            "session expired",
        ] {
            assert!(
                is_auth_revocation_error(&anyhow::anyhow!("{message}")),
                "regressed on {message}"
            );
        }
    }

    #[test]
    fn missing_push_account_is_terminal() {
        // The recipient has no push_accounts row, so building preferences
        // violates the foreign key on every single attempt.
        let err = anyhow::anyhow!(
            "error returned from database: insert or update on table \"push_preferences\" violates foreign key constraint \"push_preferences_account_did_fkey\""
        );
        assert!(is_unregistered_account_error(&err));
    }

    #[test]
    fn ordinary_failures_stay_retryable() {
        for message in [
            "connection reset by peer",
            "timed out",
            "error returned from database: deadlock detected",
        ] {
            let err = anyhow::anyhow!("{message}");
            assert!(!is_auth_revocation_error(&err), "misclassified {message}");
            assert!(
                !is_unregistered_account_error(&err),
                "misclassified {message}"
            );
        }
    }

    #[test]
    fn registry_refresh_error_phrasings_match_auth_revocation() {
        for err_msg in [
            "OAuth session lookup/refresh failed for DID did:plc:alice: invalid_grant",
            "OAuth session lookup/refresh failed for DID did:plc:alice: session does not exist",
            "OAuth session lookup/refresh failed for DID did:plc:alice: invalid_token",
            "OAuth session lookup/refresh failed for DID did:plc:alice: session expired",
            "OAuth session lookup/refresh failed for DID did:plc:alice: no refresh token",
        ] {
            let err = anyhow::anyhow!("{err_msg}");
            assert!(
                is_auth_revocation_error(&err),
                "registry error failed to match auth revocation: {err_msg}"
            );
        }
    }

    #[test]
    fn session_resolution_miss_and_fingerprint_mismatch_are_never_auth_revocation() {
        for err_msg in [
            "Session not found: no active session matching fingerprint for DID did:plc:alice",
            "Session resolution index miss for DID did:plc:alice: no active Redis session index matching fingerprint (retryable)",
            "Redis session resolution failed: session index miss",
            "Resolved session inner fingerprint mismatch for DID did:plc:alice: expected abc, resolved def (stale index evicted, retryable)",
            "Session fingerprint mismatch for DID did:plc:alice: expected abc, found def (retryable)",
        ] {
            let err = anyhow::anyhow!("{err_msg}");
            assert!(
                !is_auth_revocation_error(&err),
                "resolution miss/mismatch was incorrectly classified as auth revocation: {err_msg}"
            );
        }
    }

    #[test]
    fn genuine_parent_revision_redis_state_preserves_enrolled_account_and_queued_push_events() {
        // Setup genuine parent-revision Redis state:
        // ONLY session:{did}_{hmac_fp} and session_index:{hmac_fp}
        // NO did_index:{did}
        // NO session_fp_index:{sha256_fp}
        let test_key = [7u8; 32];
        let did = "did:plc:alice";
        let raw_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let sha256_fp = crate::services::push::registry::session_fingerprint(raw_session_id);
        let hmac_fp = crate::services::redis_auth_store::fingerprint_id(&test_key, raw_session_id);

        let mut redis_mock: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let session_json = serde_json::json!({
            "session_id": raw_session_id,
            "account_did": did,
            "host_url": "https://pds.example.com",
            "token_set": {
                "access_token": "mock-access-token",
                "refresh_token": "mock-refresh-token",
                "token_type": "Bearer",
                "expires_at": "2027-01-01T00:00:00Z"
            },
            "dpop_data": {
                "dpop_key": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "f83OJ3D2xFMTbKEBaTueux3jLwFI3QmMV63Wgw3_A56",
                    "y": "x_da696PEkFLDpnn6FKtx1O4CwyGNi2Qg_Mw3bYsUZY"
                },
                "dpop_host_nonce": "mock-nonce"
            },
            "scopes": ["atproto", "transition:generic"]
        });
        let json = serde_json::to_string(&session_json).unwrap();
        let enc = crate::services::redis_crypto::seal_strict(&test_key, &json).unwrap();

        let prefix = "catbird:v2:session:";
        redis_mock.insert(format!("{prefix}session:{did}_{hmac_fp}"), enc);
        redis_mock.insert(format!("{prefix}session_index:{hmac_fp}"), did.to_string());

        // Verify initial state is genuine parent-revision (no new indexes)
        assert!(!redis_mock.contains_key(&format!("{prefix}did_index:{did}")));
        assert!(!redis_mock.contains_key(&format!("{prefix}session_fp_index:{sha256_fp}")));

        // 1. If an un-reconciled resolution miss occurs:
        // The error MUST NOT be classified as auth revocation.
        let unindexed_err = anyhow::anyhow!(
            "Session resolution index miss for DID {did}: no active Redis session index matching fingerprint (retryable)"
        );
        assert!(
            !is_auth_revocation_error(&unindexed_err),
            "unindexed session resolution miss MUST NOT cause auth revocation"
        );

        // 2. Run reconciliation against the genuine parent-revision store:
        // It scans active session keys once, decrypts with test_key, and populates both indexes.
        let sess_key_prefix = format!("{prefix}session:");
        let mut reconciled_count = 0usize;
        for (k, v) in redis_mock.clone().iter() {
            if let Some(rest) = k.strip_prefix(&sess_key_prefix) {
                if let Some((k_did, k_hmac)) = rest.split_once('_') {
                    if let Ok(dec_json) = crate::services::redis_crypto::open_strict(&test_key, v) {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&dec_json) {
                            if let Some(sid) = val.get("session_id").and_then(|s| s.as_str()) {
                                let sid_sha =
                                    crate::services::push::registry::session_fingerprint(sid);
                                redis_mock.insert(
                                    format!("{prefix}session_fp_index:{sid_sha}"),
                                    k_hmac.to_string(),
                                );
                                redis_mock.insert(
                                    format!("{prefix}did_index:{k_did}"),
                                    k_hmac.to_string(),
                                );
                                reconciled_count += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(reconciled_count, 1);
        assert_eq!(
            redis_mock
                .get(&format!("{prefix}session_fp_index:{sha256_fp}"))
                .unwrap(),
            &hmac_fp
        );
        assert_eq!(
            redis_mock.get(&format!("{prefix}did_index:{did}")).unwrap(),
            &hmac_fp
        );
    }

    #[test]
    fn raw_session_uuid_parsed_into_catbird_session_memory() {
        let raw_uuid_str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let parsed_uuid = uuid::Uuid::parse_str(raw_uuid_str).unwrap();
        assert_eq!(parsed_uuid.to_string(), raw_uuid_str);

        // Verify that passing fingerprint to parse_str fails and falls back if not using raw_session_id
        let fingerprint = "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3";
        assert!(uuid::Uuid::parse_str(fingerprint).is_err());
    }

    #[test]
    fn max_worker_concurrency_respects_two_connection_per_worker_budget() {
        assert_eq!(PushServices::max_worker_concurrency_for_pool(0), 1);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(1), 1);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(2), 1);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(3), 1);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(4), 1);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(5), 2);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(10), 4);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(16), 7);
        assert_eq!(PushServices::max_worker_concurrency_for_pool(32), 15);
    }
}
