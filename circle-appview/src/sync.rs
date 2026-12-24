use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

use crate::access::{
    extract_authority_did, resolve_pds_endpoint, resolve_space_host_endpoint, CredentialStore,
    SpaceLockManager,
};
use crate::auth::DidResolver;
use crate::commit::{compute_dagcbor_cid, LtHash, LTHASH_SIZE};
use crate::config::AppState;
use crate::error::AppError;
use crate::space_client::{SpaceClient, WriterUpdate};
use crate::story_halves::{follow_records, RecordChanges};
use crate::validator::{
    validate_record, InvalidRecord, RecordCandidate, ValidatedRecord, ValidationPolicy,
};

pub const MAX_PAGES_PER_SWEEP: usize = 50;
pub const MAX_REPOS_PER_SWEEP: usize = 100;
pub const MAX_BYTES_PER_SWEEP: usize = 10 * 1024 * 1024;
pub const MAX_TIME_PER_SWEEP_SECS: u64 = 30;
pub const MAX_CURSOR_LEN: usize = 512;
pub const MAX_PAGES_PER_REPO_SYNC: usize = 50;
pub const MAX_OPS_PER_REPO_SYNC: usize = 5_000;
pub const MAX_BYTES_PER_REPO_SYNC: usize = 10 * 1024 * 1024;
pub const MAX_TIME_PER_REPO_SYNC_SECS: u64 = 30;
pub const REGISTRATION_REAUTH_INTERVAL_SECS: u64 = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Incremental,
    FullRecovery,
}

#[derive(Debug, Clone)]
pub struct SyncResult {
    pub mode: SyncMode,
    pub commit_verified: bool,
    pub ops_applied: usize,
    pub records_accepted: usize,
    pub records_rejected: usize,
    pub latest_rev: String,
    pub bytes_processed: usize,
}

/// Where the revision sweep resumes a space's listWriters listing that its
/// budget cut short. Held in memory only: after a restart every space is listed
/// from the beginning.
///
/// listWriters ascends by spaceRev, so restarting a cut listing from the
/// beginning would always drop the most recently updated writers (and, in a
/// space larger than the budget, never reach them). A cut listing resumes after
/// the spaceRev of the last entry it finished with, which the exclusive cursor
/// accepts. Once a listing reaches its empty final page the space's next
/// listing starts from the beginning again, re-checking every writer,
/// including any whose sync failed.
#[derive(Default)]
pub struct ListingResumePoints {
    space_revs: std::sync::Mutex<HashMap<String, String>>,
}

impl ListingResumePoints {
    pub fn new() -> Self {
        Self::default()
    }

    /// The exclusive spaceRev cursor to resume `space_uri`'s listing from.
    pub fn get(&self, space_uri: &str) -> Option<String> {
        self.lock().get(space_uri).cloned()
    }

    fn set(&self, space_uri: &str, space_rev: String) {
        self.lock().insert(space_uri.to_string(), space_rev);
    }

    fn clear(&self, space_uri: &str) {
        self.lock().remove(space_uri);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.space_revs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SweepSummary {
    pub spaces_checked: usize,
    pub repos_checked: usize,
    pub repos_synced: usize,
    pub repos_failed: usize,
    /// Spaces whose credential exchange returned SpaceDeleted and were purged.
    pub spaces_purged: usize,
}

pub struct SyncEngine {
    lifecycle_state: Option<AppState>,
    db: sqlx::PgPool,
    space_client: Arc<SpaceClient>,
    credential_store: Arc<CredentialStore>,
    did_resolver: Arc<DidResolver>,
    space_locks: Arc<SpaceLockManager>,
    oauth_service: Option<Arc<crate::oauth::OAuthService>>,
    http_client: reqwest::Client,
    push_client: Option<Arc<crate::push::CirclePushClient>>,
    total_bytes_processed: Arc<std::sync::atomic::AtomicUsize>,
}

enum StagedMutation {
    UpsertRecord {
        valid: ValidatedRecord,
        cid: String,
    },
    /// A validated `blue.catbird.circle.key` record; indexed into `circle_keys` only.
    UpsertKey {
        valid: ValidatedRecord,
        cid: String,
    },
    DeleteRecord {
        uri: String,
    },
    Rejection {
        uri: String,
        reason: InvalidRecord,
        rev: String,
    },
}

const KEY_COLLECTION: &str = "blue.catbird.circle.key";
const ENVELOPE_COLLECTION: &str = "blue.catbird.circle.post";

/// Upsert of a validated record into `circle_records`.
///
/// `stale_key` (D13): an envelope at key version N ($11) is stale iff it is first indexed
/// more than 600 s after key N+1 was first indexed. The comparison is against the
/// superseding key N+1 only, so later rotations neither open nor close grace for N. A NULL
/// key version (plaintext records) is never stale. Re-ingesting an unchanged CID (a re-sync
/// or a full recovery) keeps the row's first-seen `indexed_at` and its `stale_key`; only a
/// real content change re-judges the record as first seen now. Returns the row's
/// `stale_key`, so a stale envelope reply creates no notification (or push).
const UPSERT_CIRCLE_RECORD_SQL: &str = r#"
    INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, indexed_at, created_at, parent_uri, root_uri, key_version, stale_key)
    VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8, $9, $10, $11, COALESCE((
        SELECT k.indexed_at < now() - INTERVAL '600 seconds'
        FROM circle_keys k WHERE k.space_uri = $3 AND k.key_version = $11 + 1
    ), false))
    ON CONFLICT (uri) DO UPDATE SET
        cid = EXCLUDED.cid,
        record_json = EXCLUDED.record_json,
        indexed_at = CASE WHEN circle_records.cid = EXCLUDED.cid
            THEN circle_records.indexed_at ELSE now() END,
        parent_uri = EXCLUDED.parent_uri,
        root_uri = EXCLUDED.root_uri,
        key_version = EXCLUDED.key_version,
        stale_key = CASE WHEN circle_records.cid = EXCLUDED.cid
            THEN circle_records.stale_key ELSE EXCLUDED.stale_key END,
        deleted_at = NULL
    RETURNING stale_key
"#;

/// Stage a validated record and fold it into the in-batch policy: a key record raises
/// the policy's latest key version (so its first envelopes in the same batch validate),
/// and a post or envelope becomes a known reply target.
fn stage_validated(
    policy: &mut ValidationPolicy,
    valid: ValidatedRecord,
    cid: String,
) -> StagedMutation {
    match valid.collection.as_str() {
        KEY_COLLECTION => {
            if let Some(kv) = valid.key_version {
                policy.latest_key_version = Some(
                    policy
                        .latest_key_version
                        .map_or(kv, |latest| latest.max(kv)),
                );
            }
            StagedMutation::UpsertKey { valid, cid }
        }
        "app.bsky.feed.post" | ENVELOPE_COLLECTION => {
            policy.add_post(valid.uri.clone(), cid.clone());
            StagedMutation::UpsertRecord { valid, cid }
        }
        _ => StagedMutation::UpsertRecord { valid, cid },
    }
}

/// Index a validated key record. A rewrite of an existing version by the owner is
/// legitimate (D8 rule 2) and replaces the stored row; `indexed_at` is the version's
/// first-seen time and is immutable, because D13 grace is measured from it and owners
/// re-wrap the current version weekly (a rewrite must not reopen grace for N-1 envelopes).
/// `created_at` follows the record only when the CID changes.
async fn upsert_key(
    conn: &mut sqlx::PgConnection,
    space_uri: &str,
    valid: &ValidatedRecord,
    cid: &str,
) -> Result<(), AppError> {
    let key_version = valid.key_version.ok_or_else(|| {
        AppError::Internal("validated key record is missing its key version".into())
    })?;
    sqlx::query(
        r#"
        INSERT INTO circle_keys (space_uri, key_version, uri, cid, owner_did, record_json, created_at, indexed_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, now())
        ON CONFLICT (space_uri, key_version) DO UPDATE SET
            uri = EXCLUDED.uri,
            cid = EXCLUDED.cid,
            record_json = EXCLUDED.record_json,
            created_at = CASE WHEN circle_keys.cid = EXCLUDED.cid
                THEN circle_keys.created_at ELSE EXCLUDED.created_at END,
            indexed_at = circle_keys.indexed_at
        "#,
    )
    .bind(space_uri)
    .bind(key_version)
    .bind(&valid.uri)
    .bind(cid)
    .bind(&valid.author_did)
    .bind(&valid.record_json)
    .bind(valid.created_at)
    .execute(conn)
    .await?;
    Ok(())
}

impl SyncEngine {
    pub fn new(state: &AppState) -> Self {
        Self {
            lifecycle_state: Some(state.clone()),
            db: state.db.clone(),
            space_client: state.space_client.clone(),
            credential_store: state.credential_store.clone(),
            did_resolver: state.did_resolver.clone(),
            space_locks: state.space_locks.clone(),
            oauth_service: Some(state.oauth_service.clone()),
            http_client: state.http_client.clone(),
            push_client: state.push_client.clone(),
            total_bytes_processed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn with_services(
        db: sqlx::PgPool,
        space_client: Arc<SpaceClient>,
        credential_store: Arc<CredentialStore>,
        did_resolver: Arc<DidResolver>,
        space_locks: Arc<SpaceLockManager>,
    ) -> Self {
        Self {
            lifecycle_state: None,
            db,
            space_client,
            credential_store,
            did_resolver,
            space_locks,
            oauth_service: None,
            http_client: reqwest::Client::new(),
            push_client: None,
            total_bytes_processed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn with_oauth_service(mut self, oauth_service: Arc<crate::oauth::OAuthService>) -> Self {
        self.oauth_service = Some(oauth_service);
        self
    }
    pub fn with_push_client(mut self, push_client: Arc<crate::push::CirclePushClient>) -> Self {
        self.push_client = Some(push_client);
        self
    }
    pub fn total_bytes_processed(&self) -> usize {
        self.total_bytes_processed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn record_bytes_processed(&self, bytes: usize) {
        self.total_bytes_processed
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }
    pub async fn sync_repo(
        &self,
        space_uri: &str,
        author_did: &str,
    ) -> Result<SyncResult, AppError> {
        self.sync_repo_with_expected_commit(space_uri, author_did, None, None)
            .await
    }

    pub async fn sync_repo_with_expected_hash(
        &self,
        space_uri: &str,
        author_did: &str,
        expected_authority_hash: Option<&[u8]>,
    ) -> Result<SyncResult, AppError> {
        self.sync_repo_with_expected_commit(space_uri, author_did, expected_authority_hash, None)
            .await
    }

    #[allow(clippy::type_complexity)]
    pub async fn sync_repo_with_expected_commit(
        &self,
        space_uri: &str,
        author_did: &str,
        expected_authority_hash: Option<&[u8]>,
        expected_authority_rev: Option<&str>,
    ) -> Result<SyncResult, AppError> {
        let circle_active: Option<(bool, String, String)> = sqlx::query_as(
            "SELECT app_access_granted, space_type, circle_id FROM circles WHERE space_uri = $1 AND deleted_at IS NULL",
        )
        .bind(space_uri)
        .fetch_optional(&self.db)
        .await
        .map_err(AppError::Database)?;

        let (space_type, circle_id) = match circle_active {
            Some((true, space_type, circle_id)) => (space_type, circle_id),
            _ => {
                return Err(AppError::Forbidden(
                    "Space is deleted or allowedApps revoked".into(),
                ));
            }
        };

        // Check writer membership before credential creation or repo-host calls.
        let mut initial_membership: Option<(i64,)> = sqlx::query_as(
            r#"
            SELECT meta.generation
            FROM circle_member_cache m
            JOIN circle_member_cache_meta meta ON meta.space_uri = m.space_uri
            WHERE m.space_uri = $1 AND m.member_did = $2 AND m.can_write = true
            "#,
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_optional(&self.db)
        .await
        .map_err(AppError::Database)?;

        let authority_did = extract_authority_did(space_uri)?;
        if let Some(state) = &self.lifecycle_state {
            crate::access::ensure_active_account(state, author_did).await?;
            crate::access::ensure_active_account(state, &authority_did).await?;
        } else {
            crate::identity_events::require_active_account(&self.db, author_did).await?;
            crate::identity_events::require_active_account(&self.db, &authority_did).await?;
        }
        // repoRemoved evicts the member cache. A later authenticated repoWrite
        // is the host's signal that the writer was re-added; refresh the PDS
        // member list before deciding that the writer is still unauthorized.
        if initial_membership.is_none()
            && author_did != authority_did
            && expected_authority_hash.is_some()
            && expected_authority_rev.is_some()
        {
            if let Some(state) = &self.lifecycle_state {
                crate::access::refresh_member_cache(state, space_uri).await?;
                initial_membership = sqlx::query_as(
                    r#"
                    SELECT meta.generation
                    FROM circle_member_cache m
                    JOIN circle_member_cache_meta meta ON meta.space_uri = m.space_uri
                    WHERE m.space_uri = $1 AND m.member_did = $2 AND m.can_write = true
                    "#,
                )
                .bind(space_uri)
                .bind(author_did)
                .fetch_optional(&self.db)
                .await
                .map_err(AppError::Database)?;
            }
        }
        let _initial_generation = match initial_membership {
            Some((gen,)) => Some(gen),
            None => {
                if author_did == authority_did {
                    None
                } else {
                    return Err(AppError::Forbidden(
                        "Author is not an active member of this Space under its allowedApps".into(),
                    ));
                }
            }
        };

        let _lock_guard = self.space_locks.acquire(space_uri).await;
        let notify_endpoint = self
            .lifecycle_state
            .as_ref()
            .map(|state| state.config.notify_endpoint());

        let cred = match self.credential_store.get(space_uri).await {
            Some(c) => c,
            None => {
                if let Some(oauth) = &self.oauth_service {
                    crate::access::ensure_space_credential_from_parts(
                        &self.db,
                        &self.space_client,
                        &self.credential_store,
                        &self.did_resolver,
                        oauth,
                        &self.http_client,
                        space_uri,
                        notify_endpoint,
                        Some(author_did),
                    )
                    .await?
                } else {
                    return Err(AppError::Forbidden(
                        "No active Space credential in store for Space".into(),
                    ));
                }
            }
        };

        let author_doc = self
            .did_resolver
            .resolve(author_did)
            .await
            .map_err(|e| match e {
                crate::error::AuthReason::SsrfBlocked => {
                    AppError::Unauthorized(crate::error::AuthReason::SsrfBlocked)
                }
                other => AppError::Internal(format!(
                    "Failed to resolve DID document for {author_did}: {other}"
                )),
            })?;
        let (repo_service_endpoint, _) = resolve_pds_endpoint(&author_doc, author_did)?;

        // Load active members and post-only known post URIs to build ValidationPolicy
        let active_member_rows: Vec<(String,)> = sqlx::query_as(
            r#"
            SELECT member_did
            FROM circle_member_cache
            WHERE space_uri = $1 AND can_write = true
            "#,
        )
        .bind(space_uri)
        .fetch_all(&self.db)
        .await?;

        let active_members_set: HashSet<String> =
            active_member_rows.into_iter().map(|(m,)| m).collect();

        let known_post_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT uri, cid FROM circle_records WHERE space_uri = $1 AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post') AND deleted_at IS NULL",
        )
        .bind(space_uri)
        .fetch_all(&self.db)
        .await?;

        let latest_key = latest_key_version(&self.db, space_uri).await?;
        let policy = ValidationPolicy::new(&authority_did, active_members_set)
            .with_space_uri(space_uri)
            .with_known_posts(known_post_rows)
            .with_space_type(space_type)
            .with_circle_id(circle_id)
            .with_latest_key_version(latest_key.map(|(version, _)| version));

        // Load previous sync state
        let existing_sync: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT last_rev, last_hash FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_optional(&self.db)
        .await?;

        let (last_rev, mut lthash) = match &existing_sync {
            Some((rev, hash_bytes)) if hash_bytes.len() == LTHASH_SIZE => (
                Some(rev.clone()),
                crate::commit::lthash_from_state(hash_bytes).unwrap_or_default(),
            ),
            _ => (None, LtHash::default()),
        };

        // Incremental sync with pagination and direct DAG-CBOR CID verification
        let mut ops_applied = 0;
        let mut records_accepted = 0;
        let mut records_rejected = 0;

        let mut staged_mutations = Vec::new();
        let mut published_uris = Vec::new();
        let mut deleted_uris = Vec::new();
        let mut current_policy = policy.clone();

        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut terminal_commit = None;
        let mut fetch_failed = false;
        let mut page_count = 0;
        let mut total_bytes = 0;
        let start_time = std::time::Instant::now();

        loop {
            if page_count >= MAX_PAGES_PER_REPO_SYNC
                || ops_applied >= MAX_OPS_PER_REPO_SYNC
                || total_bytes >= MAX_BYTES_PER_REPO_SYNC
                || start_time.elapsed().as_secs() >= MAX_TIME_PER_REPO_SYNC_SECS
            {
                fetch_failed = true;
                break;
            }
            page_count += 1;

            let page_res = self
                .space_client
                .list_repo_ops(
                    &repo_service_endpoint,
                    space_uri,
                    author_did,
                    last_rev.as_deref(),
                    cursor.as_deref(),
                    &cred.token,
                    &cred.signing_key,
                )
                .await;

            let page = match page_res {
                Ok(page) => page,
                Err(AppError::NotFound(reason)) if reason == "RepoNotFound" => {
                    // A never-written or garbage-collected empty repo has no
                    // commit or cursor. Mirror an empty recovery locally.
                    let mut tx = self.db.begin().await?;
                    let none = RecordChanges {
                        published: &[],
                        deleted: &[],
                        complete: true,
                    };
                    follow_records(&mut tx, space_uri, author_did, none).await?;
                    sqlx::query(
                        "DELETE FROM circle_likes \
                         WHERE uri IN (SELECT uri FROM circle_records WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL) \
                            OR post_uri IN (SELECT uri FROM circle_records WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL)",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query(
                        "DELETE FROM circle_notifications \
                         WHERE source_uri IN (SELECT uri FROM circle_records WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL) \
                            OR subject_uri IN (SELECT uri FROM circle_records WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL)",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query(
                        "UPDATE circle_records SET deleted_at = now() \
                         WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query(
                        "DELETE FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    return Ok(SyncResult {
                        mode: SyncMode::Incremental,
                        commit_verified: true,
                        ops_applied: 0,
                        records_accepted: 0,
                        records_rejected: 0,
                        latest_rev: String::new(),
                        bytes_processed: 0,
                    });
                }
                Err(e) => {
                    // A rejected credential is not retried by falling back to
                    // getRepo with it: evict it and fail this sync.
                    if crate::access::evict_rejected_credential(
                        &self.credential_store,
                        space_uri,
                        &cred.token,
                        &e,
                    )
                    .await
                    {
                        return Err(e);
                    }
                    fetch_failed = true;
                    break;
                }
            };

            // First of all, since a record that was deleted right after it was made
            // comes without a value, and stops the loop below. Whether this service
            // indexes a record makes no difference to a story.
            for op in &page.ops {
                let uri = format!("at://{author_did}/{}/{}", op.collection, op.rkey);
                match op.cid {
                    Some(_) => published_uris.push(uri),
                    None => deleted_uris.push(uri),
                }
            }

            for op in &page.ops {
                if ops_applied >= MAX_OPS_PER_REPO_SYNC {
                    fetch_failed = true;
                    break;
                }
                ops_applied += 1;

                let collection_str = op.collection.as_str();
                let rkey_str = op.rkey.as_str();
                let uri = format!("{space_uri}/{author_did}/{collection_str}/{rkey_str}");

                if let Some(cid) = &op.cid {
                    let cid_str = cid.as_str();
                    let data_val = match &op.value {
                        Some(val) => val,
                        None => {
                            // Missing operation value for CID - reject atomically without modifying LtHash or staging mutations (Finding 18 / Item 3)
                            fetch_failed = true;
                            break;
                        }
                    };

                    let computed_cid = match compute_dagcbor_cid(data_val) {
                        Ok(c) => c,
                        Err(_) => {
                            fetch_failed = true;
                            break;
                        }
                    };

                    if computed_cid != cid_str {
                        fetch_failed = true;
                        break;
                    }
                    let val_bytes = match crate::commit::encode_dagcbor(data_val) {
                        Ok(b) => b,
                        Err(_) => {
                            fetch_failed = true;
                            break;
                        }
                    };
                    total_bytes += val_bytes.len();
                    self.record_bytes_processed(val_bytes.len());

                    if let Some(prev) = &op.prev {
                        lthash.remove_entry(
                            &crate::commit::record_path(collection_str, rkey_str),
                            prev.as_str(),
                        );
                    }
                    lthash.add_entry(
                        &crate::commit::record_path(collection_str, rkey_str),
                        cid_str,
                    );

                    let candidate_val =
                        serde_json::to_value(data_val).unwrap_or(serde_json::Value::Null);

                    let candidate = RecordCandidate {
                        uri: uri.clone(),
                        author_did: author_did.to_string(),
                        collection: collection_str.to_string(),
                        rkey: rkey_str.to_string(),
                        value: candidate_val,
                    };

                    match validate_record(&candidate, &current_policy) {
                        Ok(valid) => {
                            records_accepted += 1;
                            staged_mutations.push(stage_validated(
                                &mut current_policy,
                                valid,
                                cid_str.to_string(),
                            ));
                        }
                        Err(invalid) => {
                            records_rejected += 1;
                            current_policy.remove_post(&uri);
                            staged_mutations.push(StagedMutation::Rejection {
                                uri,
                                reason: invalid,
                                rev: op.rev.to_string(),
                            });
                        }
                    }
                } else {
                    if let Some(prev) = &op.prev {
                        lthash.remove_entry(
                            &crate::commit::record_path(collection_str, rkey_str),
                            prev.as_str(),
                        );
                    }
                    current_policy.remove_post(&uri);
                    staged_mutations.push(StagedMutation::DeleteRecord { uri });
                }
            }

            if fetch_failed {
                break;
            }

            // Every page's commit has already passed its request-specific MAC.
            // The no-cursor page is authoritative for the accumulated set hash.
            terminal_commit = Some(page.commit);

            if let Some(next_cur) = page.cursor {
                let cur_str = next_cur.to_string();
                if cur_str.len() > MAX_CURSOR_LEN
                    || seen_cursors.len() >= MAX_PAGES_PER_REPO_SYNC
                    || !seen_cursors.insert(cur_str.clone())
                {
                    fetch_failed = true;
                    break;
                }
                cursor = Some(cur_str);
            } else {
                break;
            }
        }

        if fetch_failed {
            return self
                .full_recovery(
                    space_uri,
                    author_did,
                    &repo_service_endpoint,
                    &cred.token,
                    &cred.signing_key,
                    &policy,
                    expected_authority_hash,
                    expected_authority_rev,
                    &deleted_uris,
                )
                .await;
        }

        let Some(commit_to_verify) = terminal_commit else {
            return self
                .full_recovery(
                    space_uri,
                    author_did,
                    &repo_service_endpoint,
                    &cred.token,
                    &cred.signing_key,
                    &policy,
                    expected_authority_hash,
                    expected_authority_rev,
                    &deleted_uris,
                )
                .await;
        };

        let latest_rev = commit_to_verify.rev.to_string();
        let commit_verified = commit_to_verify.data.0.as_slice() == lthash.digest().as_slice()
            && commit_to_verify.space.as_str() == space_uri
            && commit_to_verify.repo.as_str() == author_did
            && expected_authority_hash
                .is_none_or(|data| commit_to_verify.data.0.as_slice() == data)
            && expected_authority_rev.is_none_or(|rev| commit_to_verify.rev.as_str() == rev);

        if !commit_verified {
            return self
                .full_recovery(
                    space_uri,
                    author_did,
                    &repo_service_endpoint,
                    &cred.token,
                    &cred.signing_key,
                    &policy,
                    expected_authority_hash,
                    expected_authority_rev,
                    &deleted_uris,
                )
                .await;
        }

        // Execute staged mutations in exact sequential order in a single transaction
        let mut tx = self.db.begin().await?;
        let changes = RecordChanges {
            published: &published_uris,
            deleted: &deleted_uris,
            // Without an earlier revision, these are all the changes ever.
            complete: last_rev.is_none(),
        };
        follow_records(&mut tx, space_uri, author_did, changes).await?;
        let mut new_notification_recipients: HashSet<String> = HashSet::new();

        for mutation in staged_mutations {
            match mutation {
                StagedMutation::UpsertRecord { valid, cid } => {
                    let existing_rec_cid: Option<String> = sqlx::query_as::<_, (String,)>(
                        "SELECT cid FROM circle_records WHERE uri = $1 AND deleted_at IS NULL",
                    )
                    .bind(&valid.uri)
                    .fetch_optional(&mut *tx)
                    .await?
                    .map(|(c,)| c);

                    let stale: bool = sqlx::query_scalar(UPSERT_CIRCLE_RECORD_SQL)
                        .bind(&valid.uri)
                        .bind(&cid)
                        .bind(space_uri)
                        .bind(&valid.author_did)
                        .bind(&valid.collection)
                        .bind(&valid.rkey)
                        .bind(&valid.record_json)
                        .bind(valid.created_at)
                        .bind(&valid.parent_uri)
                        .bind(&valid.root_uri)
                        .bind(valid.key_version)
                        .fetch_one(&mut *tx)
                        .await?;

                    if let Some(post_uri) = &valid.post_uri {
                        sqlx::query(
                            r#"
                            INSERT INTO circle_likes (uri, space_uri, post_uri, author_did, created_at)
                            VALUES ($1, $2, $3, $4, $5)
                            ON CONFLICT (uri) DO UPDATE SET
                                space_uri = EXCLUDED.space_uri,
                                post_uri = EXCLUDED.post_uri,
                                author_did = EXCLUDED.author_did,
                                created_at = EXCLUDED.created_at
                            "#,
                        )
                        .bind(&valid.uri)
                        .bind(space_uri)
                        .bind(post_uri)
                        .bind(&valid.author_did)
                        .bind(valid.created_at)
                        .execute(&mut *tx)
                        .await?;

                        // Create notification for like
                        let post_author: Option<(String,)> =
                            sqlx::query_as("SELECT author_did FROM circle_records WHERE uri = $1 AND deleted_at IS NULL")
                                .bind(post_uri)
                                .fetch_optional(&mut *tx)
                                .await?;

                        if let Some((recipient,)) = post_author {
                            let author_is_member: Option<(String,)> = sqlx::query_as(
                                "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_write = true",
                            )
                            .bind(space_uri)
                            .bind(&valid.author_did)
                            .fetch_optional(&mut *tx)
                            .await?;

                            let recipient_is_member: Option<(String,)> = sqlx::query_as(
                                "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_read = true",
                            )
                            .bind(space_uri)
                            .bind(&recipient)
                            .fetch_optional(&mut *tx)
                            .await?;

                            if recipient != valid.author_did
                                && author_is_member.is_some()
                                && recipient_is_member.is_some()
                            {
                                let existing_notif: Option<(Uuid, String, String, String, String, Option<String>)> = sqlx::query_as(
                                    "SELECT id, recipient_did, space_uri, actor_did, reason, subject_uri FROM circle_notifications WHERE source_uri = $1",
                                )
                                .bind(&valid.uri)
                                .fetch_optional(&mut *tx)
                                .await?;

                                let is_unchanged = if let Some(old_cid) = &existing_rec_cid {
                                    if old_cid == &cid {
                                        if let Some((_, rec, sp, act, rsn, subj)) = &existing_notif
                                        {
                                            rec == &recipient
                                                && sp == space_uri
                                                && act == &valid.author_did
                                                && rsn == "like"
                                                && subj.as_deref() == Some(post_uri)
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };

                                if !is_unchanged {
                                    sqlx::query(
                                        "DELETE FROM circle_notifications WHERE source_uri = $1",
                                    )
                                    .bind(&valid.uri)
                                    .execute(&mut *tx)
                                    .await?;

                                    sqlx::query(
                                        r#"
                                        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
                                        VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
                                        "#,
                                    )
                                    .bind(Uuid::new_v4())
                                    .bind(&recipient)
                                    .bind(space_uri)
                                    .bind(&valid.author_did)
                                    .bind(post_uri)
                                    .bind(&valid.uri)
                                    .execute(&mut *tx)
                                    .await?;
                                    new_notification_recipients.insert(recipient);
                                }
                            } else {
                                sqlx::query(
                                    "DELETE FROM circle_notifications WHERE source_uri = $1",
                                )
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;
                            }
                        } else {
                            sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;
                        }
                    } else if let (Some(parent_uri), false) = (&valid.parent_uri, stale) {
                        // Create notification for reply
                        let parent_author: Option<(String,)> =
                            sqlx::query_as("SELECT author_did FROM circle_records WHERE uri = $1 AND deleted_at IS NULL")
                                .bind(parent_uri)
                                .fetch_optional(&mut *tx)
                                .await?;

                        if let Some((recipient,)) = parent_author {
                            let author_is_member: Option<(String,)> = sqlx::query_as(
                                "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_write = true",
                            )
                            .bind(space_uri)
                            .bind(&valid.author_did)
                            .fetch_optional(&mut *tx)
                            .await?;

                            let recipient_is_member: Option<(String,)> = sqlx::query_as(
                                "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_read = true",
                            )
                            .bind(space_uri)
                            .bind(&recipient)
                            .fetch_optional(&mut *tx)
                            .await?;

                            if recipient != valid.author_did
                                && author_is_member.is_some()
                                && recipient_is_member.is_some()
                            {
                                let existing_notif: Option<(Uuid, String, String, String, String, Option<String>)> = sqlx::query_as(
                                    "SELECT id, recipient_did, space_uri, actor_did, reason, subject_uri FROM circle_notifications WHERE source_uri = $1",
                                )
                                .bind(&valid.uri)
                                .fetch_optional(&mut *tx)
                                .await?;

                                let is_unchanged = if let Some(old_cid) = &existing_rec_cid {
                                    if old_cid == &cid {
                                        if let Some((_, rec, sp, act, rsn, subj)) = &existing_notif
                                        {
                                            rec == &recipient
                                                && sp == space_uri
                                                && act == &valid.author_did
                                                && rsn == "reply"
                                                && subj.as_deref() == Some(&valid.uri)
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };

                                if !is_unchanged {
                                    sqlx::query(
                                        "DELETE FROM circle_notifications WHERE source_uri = $1",
                                    )
                                    .bind(&valid.uri)
                                    .execute(&mut *tx)
                                    .await?;

                                    sqlx::query(
                                        r#"
                                        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
                                        VALUES ($1, $2, $3, $4, 'reply', $5, $6, false, now())
                                        "#,
                                    )
                                    .bind(Uuid::new_v4())
                                    .bind(&recipient)
                                    .bind(space_uri)
                                    .bind(&valid.author_did)
                                    .bind(&valid.uri)
                                    .bind(&valid.uri)
                                    .execute(&mut *tx)
                                    .await?;
                                    new_notification_recipients.insert(recipient);
                                }
                            } else {
                                sqlx::query(
                                    "DELETE FROM circle_notifications WHERE source_uri = $1",
                                )
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;
                            }
                        } else {
                            sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;
                        }
                    } else {
                        sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                            .bind(&valid.uri)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
                StagedMutation::UpsertKey { valid, cid } => {
                    upsert_key(&mut tx, space_uri, &valid, &cid).await?;
                }
                StagedMutation::DeleteRecord { uri } => {
                    sqlx::query("UPDATE circle_records SET deleted_at = now() WHERE uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    // A deleted key record leaves circle_keys; latest_key_version is
                    // always computed from the remaining rows.
                    sqlx::query("DELETE FROM circle_keys WHERE uri = $1 AND space_uri = $2")
                        .bind(&uri)
                        .bind(space_uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_likes WHERE uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_likes WHERE post_uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1 OR subject_uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                }
                StagedMutation::Rejection { uri, reason, rev } => {
                    sqlx::query("UPDATE circle_records SET deleted_at = now() WHERE uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_likes WHERE uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_likes WHERE post_uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1 OR subject_uri = $1")
                        .bind(&uri)
                        .execute(&mut *tx)
                        .await?;
                    let uri_hash = crate::validator::compute_uri_hash(&uri);
                    sqlx::query(
                        r#"
                        INSERT INTO circle_rejections (space_uri, author_did, rev, uri_hash, reason_code, observed_at)
                        VALUES ($1, $2, $3, $4, $5, now())
                        ON CONFLICT (space_uri, author_did, rev, uri_hash) DO UPDATE SET
                            reason_code = EXCLUDED.reason_code,
                            observed_at = now()
                        "#,
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .bind(&rev)
                    .bind(&uri_hash)
                    .bind(reason.reason_code())
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }
        // Atomic CAS update on circle_repo_sync_state (Finding 3)
        if let Some((prev_rev, prev_hash)) = &existing_sync {
            let prev_hash_matches = prev_hash == lthash.state().as_slice()
                || (prev_hash.len() == 32 && prev_hash == lthash.digest().as_slice());
            if latest_rev.as_str() < prev_rev.as_str()
                || (latest_rev.as_str() == prev_rev.as_str() && !prev_hash_matches)
            {
                return Err(AppError::InvalidRequest(
                    "Non-monotonic revision: revision cannot rollback or equal existing with different hash".into(),
                ));
            }
            let cas_res = sqlx::query(
                r#"
                UPDATE circle_repo_sync_state
                SET last_rev = $1, last_hash = $2, last_synced_at = now()
                WHERE space_uri = $3 AND author_did = $4 AND last_rev = $5 AND last_hash = $6
                "#,
            )
            .bind(&latest_rev)
            .bind(lthash.state().as_slice())
            .bind(space_uri)
            .bind(author_did)
            .bind(prev_rev)
            .bind(prev_hash)
            .execute(&mut *tx)
            .await?;

            if cas_res.rows_affected() == 0 {
                return Err(AppError::InvalidRequest(
                    "CAS conflict: repository head state mismatch or modified concurrently".into(),
                ));
            }
        } else {
            let cas_res = sqlx::query(
                r#"
                INSERT INTO circle_repo_sync_state (space_uri, author_did, last_rev, last_hash, last_synced_at)
                VALUES ($1, $2, $3, $4, now())
                ON CONFLICT (space_uri, author_did) DO NOTHING
                "#,
            )
            .bind(space_uri)
            .bind(author_did)
            .bind(&latest_rev)
            .bind(lthash.state().as_slice())
            .execute(&mut *tx)
            .await?;

            if cas_res.rows_affected() == 0 {
                return Err(AppError::InvalidRequest(
                    "CAS conflict: repository head initial state already inserted".into(),
                ));
            }
        }

        // Recheck membership generation/state with row lock inside projection transaction immediately before commit (Finding 17 & 36)
        let _locked_gen: Option<(i64,)> = sqlx::query_as(
            "SELECT generation FROM circle_member_cache_meta WHERE space_uri = $1 FOR UPDATE",
        )
        .bind(space_uri)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        let is_still_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_write = true FOR KEY SHARE)",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        if !is_still_member && author_did != authority_did {
            return Err(AppError::Forbidden(
                "Author membership was revoked during projection transaction".into(),
            ));
        }
        let identities = vec![author_did.to_owned(), extract_authority_did(space_uri)?];
        let account_states: Vec<(bool,)> =
            sqlx::query_as("SELECT active FROM circle_account_status WHERE did=ANY($1) FOR SHARE")
                .bind(&identities)
                .fetch_all(&mut *tx)
                .await?;
        if account_states.iter().any(|(active,)| !active)
            || crate::moderation::any_restricted(&mut *tx, &identities).await?
        {
            return Err(AppError::Forbidden(
                "Account became unavailable during synchronization".into(),
            ));
        }
        tx.commit().await?;

        // Dispatch generic push notifications to distinct recipients after commit
        if let Some(push_client) = &self.push_client {
            for recipient in &new_notification_recipients {
                let is_valid_recipient: Option<(String,)> = sqlx::query_as(
                    r#"
                    SELECT m.member_did FROM circle_member_cache m
                    JOIN circles c ON c.space_uri = m.space_uri AND c.deleted_at IS NULL AND c.app_access_granted = true
                    JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri AND meta.access_epoch = c.access_epoch AND meta.app_access_granted = true
                    WHERE m.space_uri = $1 AND m.member_did = $2 AND m.can_read = true
                      AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
                      AND NOT EXISTS (SELECT 1 FROM circle_inactive_dids a WHERE a.did IN (m.member_did, c.authority_did))
                    "#,
                )
                .bind(space_uri)
                .bind(recipient)
                .fetch_optional(&self.db)
                .await
                .unwrap_or(None);

                if is_valid_recipient.is_some() {
                    if let Err(_e) = push_client.deliver_circle_activity(recipient).await {
                        tracing::warn!(
                            "Failed to deliver circle activity push notification: dispatch error"
                        );
                    }
                }
            }
        }
        Ok(SyncResult {
            mode: SyncMode::Incremental,
            commit_verified: true,
            ops_applied,
            records_accepted,
            records_rejected,
            latest_rev,
            bytes_processed: total_bytes,
        })
    }
    #[allow(clippy::too_many_arguments)]
    async fn full_recovery(
        &self,
        space_uri: &str,
        author_did: &str,
        service_endpoint: &str,
        space_credential: &str,
        credential_key: &p256::ecdsa::SigningKey,
        policy: &ValidationPolicy,
        expected_authority_hash: Option<&[u8]>,
        expected_authority_rev: Option<&str>,
        deleted_uris: &[String],
    ) -> Result<SyncResult, AppError> {
        let existing_sync: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT last_rev, last_hash FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_optional(&self.db)
        .await?;

        let star_bytes = match self
            .space_client
            .get_repo(
                service_endpoint,
                space_uri,
                author_did,
                None,
                space_credential,
                credential_key,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(e) => {
                crate::access::evict_rejected_credential(
                    &self.credential_store,
                    space_uri,
                    space_credential,
                    &e,
                )
                .await;
                return Err(e);
            }
        };
        self.record_bytes_processed(star_bytes.len());

        let snapshot = crate::space_star::parse_repo_star(&star_bytes, space_uri, author_did)?;
        let (commit, records, lthash) = (snapshot.commit, snapshot.records, snapshot.lthash);
        let latest_rev = commit.rev.to_string();
        if let Some((prev_rev, prev_hash)) = &existing_sync {
            let prev_hash_matches = prev_hash == lthash.state().as_slice()
                || (prev_hash.len() == 32 && prev_hash == lthash.digest().as_slice());
            if latest_rev.as_str() < prev_rev.as_str()
                || (latest_rev.as_str() == prev_rev.as_str() && !prev_hash_matches)
            {
                return Err(AppError::InvalidRequest(
                    "Non-monotonic revision in full recovery: revision cannot rollback or equal existing with different hash".into(),
                ));
            }
        }
        // Verify against expected authority hash and rev if provided
        if let Some(expected_hash) = expected_authority_hash {
            if commit.data.0.as_slice() != expected_hash {
                return Err(AppError::InvalidRequest(
                    "STAR commit hash does not match expected authority hash".into(),
                ));
            }
        }
        if let Some(expected_rev) = expected_authority_rev {
            if commit.rev.as_str() != expected_rev {
                return Err(AppError::InvalidRequest(
                    "STAR commit revision does not match expected authority revision".into(),
                ));
            }
        }

        let present_uris: Vec<String> = records
            .iter()
            .map(|(collection, rkey, _, _)| format!("at://{author_did}/{collection}/{rkey}"))
            .collect();
        let mut pending_records = records;
        let mut staged_valid_records = Vec::new();
        let mut staged_keys: Vec<(ValidatedRecord, String)> = Vec::new();
        let mut staged_rejections = Vec::new();
        let mut current_policy = policy.clone();

        // Exact query of other authors' active posts directly from DB (no substring matching)
        let other_authors_posts: Vec<(String, String)> = sqlx::query_as(
            "SELECT uri, cid FROM circle_records WHERE space_uri = $1 AND author_did != $2 AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post') AND deleted_at IS NULL",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_all(&self.db)
        .await?;

        current_policy.known_posts.clear();
        for (u, c) in other_authors_posts {
            current_policy.known_posts.insert(u, c);
        }
        let ops_applied = pending_records.len();
        let mut records_accepted = 0;
        let mut records_rejected = 0;

        // Multi-pass resolution for intra-repo dependencies (posts before replies/likes)
        let mut progress = true;
        while progress && !pending_records.is_empty() {
            progress = false;
            let mut remaining = Vec::new();
            for (collection_str, rkey_str, cid_str, value_json) in pending_records {
                let uri = format!("{space_uri}/{author_did}/{collection_str}/{rkey_str}");

                let candidate = RecordCandidate {
                    uri: uri.clone(),
                    author_did: author_did.to_string(),
                    collection: collection_str.clone(),
                    rkey: rkey_str.clone(),
                    value: value_json.clone(),
                };

                match validate_record(&candidate, &current_policy) {
                    Ok(valid) => {
                        records_accepted += 1;
                        match stage_validated(&mut current_policy, valid, cid_str) {
                            StagedMutation::UpsertKey { valid, cid } => {
                                staged_keys.push((valid, cid))
                            }
                            StagedMutation::UpsertRecord { valid, cid } => {
                                staged_valid_records.push((valid, cid))
                            }
                            StagedMutation::DeleteRecord { .. }
                            | StagedMutation::Rejection { .. } => {
                                unreachable!("stage_validated only stages upserts")
                            }
                        }
                        progress = true;
                    }
                    // Retried on the next pass: the parent, the key record an envelope
                    // needs, or the key version before this one may be later in this repo.
                    Err(
                        deferred @ (InvalidRecord::CrossSpaceReference
                        | InvalidRecord::KeyVersionAheadOfKeys { .. }
                        | InvalidRecord::KeyVersionNotMonotone { .. }),
                    ) => {
                        remaining.push((
                            (collection_str, rkey_str, cid_str, value_json),
                            uri,
                            deferred,
                        ));
                    }
                    Err(invalid) => {
                        records_rejected += 1;
                        staged_rejections.push((uri, invalid));
                    }
                }
            }
            if !progress {
                for (_rec, uri, err) in remaining {
                    records_rejected += 1;
                    staged_rejections.push((uri, err));
                }
                break;
            } else {
                pending_records = remaining.into_iter().map(|(r, _, _)| r).collect();
            }
        }

        let latest_rev = commit.rev.to_string();
        let mut recovered_uris: HashSet<String> = HashSet::new();
        let mut tx = self.db.begin().await?;
        let all = RecordChanges {
            published: &present_uris,
            deleted: deleted_uris,
            complete: true,
        };
        follow_records(&mut tx, space_uri, author_did, all).await?;
        let mut new_notification_recipients: HashSet<String> = HashSet::new();
        // Keys first, so envelopes see the newest key when their staleness is computed.
        for (valid, cid) in &staged_keys {
            upsert_key(&mut tx, space_uri, valid, cid).await?;
        }
        // Key records the owner no longer holds (deleted, or now invalid) leave circle_keys.
        let kept_key_uris: Vec<String> = staged_keys.iter().map(|(v, _)| v.uri.clone()).collect();
        sqlx::query(
            "DELETE FROM circle_keys WHERE space_uri = $1 AND owner_did = $2 AND NOT (uri = ANY($3))",
        )
        .bind(space_uri)
        .bind(author_did)
        .bind(&kept_key_uris)
        .execute(&mut *tx)
        .await?;
        for (valid, cid_str) in staged_valid_records {
            recovered_uris.insert(valid.uri.clone());

            let existing_rec_cid: Option<String> = sqlx::query_as::<_, (String,)>(
                "SELECT cid FROM circle_records WHERE uri = $1 AND deleted_at IS NULL",
            )
            .bind(&valid.uri)
            .fetch_optional(&mut *tx)
            .await?
            .map(|(c,)| c);

            let stale: bool = sqlx::query_scalar(UPSERT_CIRCLE_RECORD_SQL)
                .bind(&valid.uri)
                .bind(&cid_str)
                .bind(space_uri)
                .bind(&valid.author_did)
                .bind(&valid.collection)
                .bind(&valid.rkey)
                .bind(&valid.record_json)
                .bind(valid.created_at)
                .bind(&valid.parent_uri)
                .bind(&valid.root_uri)
                .bind(valid.key_version)
                .fetch_one(&mut *tx)
                .await?;

            if let Some(post_uri) = &valid.post_uri {
                sqlx::query(
                    r#"
                    INSERT INTO circle_likes (uri, space_uri, post_uri, author_did, created_at)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (uri) DO UPDATE SET
                        space_uri = EXCLUDED.space_uri,
                        post_uri = EXCLUDED.post_uri,
                        author_did = EXCLUDED.author_did,
                        created_at = EXCLUDED.created_at
                    "#,
                )
                .bind(&valid.uri)
                .bind(space_uri)
                .bind(post_uri)
                .bind(&valid.author_did)
                .bind(valid.created_at)
                .execute(&mut *tx)
                .await?;

                let post_author: Option<(String,)> = sqlx::query_as(
                    "SELECT author_did FROM circle_records WHERE uri = $1 AND deleted_at IS NULL",
                )
                .bind(post_uri)
                .fetch_optional(&mut *tx)
                .await?;

                if let Some((recipient,)) = post_author {
                    if recipient != valid.author_did {
                        let existing_notif: Option<(Uuid, String, String, String, String, Option<String>)> = sqlx::query_as(
                            "SELECT id, recipient_did, space_uri, actor_did, reason, subject_uri FROM circle_notifications WHERE source_uri = $1",
                        )
                        .bind(&valid.uri)
                        .fetch_optional(&mut *tx)
                        .await?;

                        let is_unchanged = if let Some(old_cid) = &existing_rec_cid {
                            if old_cid == &cid_str {
                                if let Some((_, rec, sp, act, rsn, subj)) = &existing_notif {
                                    rec == &recipient
                                        && sp == space_uri
                                        && act == &valid.author_did
                                        && rsn == "like"
                                        && subj.as_deref() == Some(post_uri)
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if !is_unchanged {
                            sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;

                            sqlx::query(
                                r#"
                                INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
                                VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
                                "#,
                            )
                            .bind(Uuid::new_v4())
                            .bind(&recipient)
                            .bind(space_uri)
                            .bind(&valid.author_did)
                            .bind(post_uri)
                            .bind(&valid.uri)
                            .execute(&mut *tx)
                            .await?;
                            new_notification_recipients.insert(recipient);
                        }
                    } else {
                        sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                            .bind(&valid.uri)
                            .execute(&mut *tx)
                            .await?;
                    }
                } else {
                    sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                        .bind(&valid.uri)
                        .execute(&mut *tx)
                        .await?;
                }
            } else if let (Some(parent_uri), false) = (&valid.parent_uri, stale) {
                let parent_author: Option<(String,)> = sqlx::query_as(
                    "SELECT author_did FROM circle_records WHERE uri = $1 AND deleted_at IS NULL",
                )
                .bind(parent_uri)
                .fetch_optional(&mut *tx)
                .await?;

                if let Some((recipient,)) = parent_author {
                    if recipient != valid.author_did {
                        let existing_notif: Option<(Uuid, String, String, String, String, Option<String>)> = sqlx::query_as(
                            "SELECT id, recipient_did, space_uri, actor_did, reason, subject_uri FROM circle_notifications WHERE source_uri = $1",
                        )
                        .bind(&valid.uri)
                        .fetch_optional(&mut *tx)
                        .await?;

                        let is_unchanged = if let Some(old_cid) = &existing_rec_cid {
                            if old_cid == &cid_str {
                                if let Some((_, rec, sp, act, rsn, subj)) = &existing_notif {
                                    rec == &recipient
                                        && sp == space_uri
                                        && act == &valid.author_did
                                        && rsn == "reply"
                                        && subj.as_deref() == Some(&valid.uri)
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if !is_unchanged {
                            sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                                .bind(&valid.uri)
                                .execute(&mut *tx)
                                .await?;

                            sqlx::query(
                                r#"
                                INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
                                VALUES ($1, $2, $3, $4, 'reply', $5, $6, false, now())
                                "#,
                            )
                            .bind(Uuid::new_v4())
                            .bind(&recipient)
                            .bind(space_uri)
                            .bind(&valid.author_did)
                            .bind(&valid.uri)
                            .bind(&valid.uri)
                            .execute(&mut *tx)
                            .await?;
                            new_notification_recipients.insert(recipient);
                        }
                    } else {
                        sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                            .bind(&valid.uri)
                            .execute(&mut *tx)
                            .await?;
                    }
                } else {
                    sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                        .bind(&valid.uri)
                        .execute(&mut *tx)
                        .await?;
                }
            } else {
                sqlx::query("DELETE FROM circle_notifications WHERE source_uri = $1")
                    .bind(&valid.uri)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        // Soft-delete author records that were deleted in the recovered repo
        let existing_records: Vec<(String,)> = sqlx::query_as(
            "SELECT uri FROM circle_records WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_all(&mut *tx)
        .await?;

        for (existing_uri,) in existing_records {
            if !recovered_uris.contains(&existing_uri) {
                sqlx::query("UPDATE circle_records SET deleted_at = now() WHERE uri = $1")
                    .bind(&existing_uri)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM circle_likes WHERE uri = $1")
                    .bind(&existing_uri)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM circle_likes WHERE post_uri = $1")
                    .bind(&existing_uri)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "DELETE FROM circle_notifications WHERE source_uri = $1 OR subject_uri = $1",
                )
                .bind(&existing_uri)
                .execute(&mut *tx)
                .await?;
            }
        }

        for (uri, reason) in staged_rejections {
            sqlx::query("UPDATE circle_records SET deleted_at = now() WHERE uri = $1")
                .bind(&uri)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM circle_likes WHERE uri = $1")
                .bind(&uri)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM circle_likes WHERE post_uri = $1")
                .bind(&uri)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM circle_notifications WHERE source_uri = $1 OR subject_uri = $1",
            )
            .bind(&uri)
            .execute(&mut *tx)
            .await?;
            let uri_hash = crate::validator::compute_uri_hash(&uri);
            sqlx::query(
                r#"
                INSERT INTO circle_rejections (space_uri, author_did, rev, uri_hash, reason_code, observed_at)
                VALUES ($1, $2, $3, $4, $5, now())
                ON CONFLICT (space_uri, author_did, rev, uri_hash) DO UPDATE SET
                    reason_code = EXCLUDED.reason_code,
                    observed_at = now()
                "#,
            )
            .bind(space_uri)
            .bind(author_did)
            .bind(&latest_rev)
            .bind(&uri_hash)
            .bind(reason.reason_code())
            .execute(&mut *tx)
            .await?;
        }
        // Recheck membership generation/state with row lock inside projection transaction immediately before commit (Finding 17 & 36)
        let _locked_gen: Option<(i64,)> = sqlx::query_as(
            "SELECT generation FROM circle_member_cache_meta WHERE space_uri = $1 FOR UPDATE",
        )
        .bind(space_uri)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        let is_still_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_write = true FOR KEY SHARE)",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;

        let authority_did = extract_authority_did(space_uri)?;
        if !is_still_member && author_did != authority_did {
            return Err(AppError::Forbidden(
                "Author membership was revoked during projection transaction".into(),
            ));
        }

        // Atomic CAS update on circle_repo_sync_state in full recovery (Finding 3 / Item 1)
        if let Some((prev_rev, prev_hash)) = &existing_sync {
            let cas_res = sqlx::query(
                r#"
                UPDATE circle_repo_sync_state
                SET last_rev = $1, last_hash = $2, last_synced_at = now()
                WHERE space_uri = $3 AND author_did = $4 AND last_rev = $5 AND last_hash = $6
                "#,
            )
            .bind(&latest_rev)
            .bind(lthash.state().as_slice())
            .bind(space_uri)
            .bind(author_did)
            .bind(prev_rev)
            .bind(prev_hash)
            .execute(&mut *tx)
            .await?;

            if cas_res.rows_affected() == 0 {
                return Err(AppError::InvalidRequest(
                    "CAS conflict in full recovery: repository head state mismatch or modified concurrently".into(),
                ));
            }
        } else {
            let cas_res = sqlx::query(
                r#"
                INSERT INTO circle_repo_sync_state (space_uri, author_did, last_rev, last_hash, last_synced_at)
                VALUES ($1, $2, $3, $4, now())
                ON CONFLICT (space_uri, author_did) DO NOTHING
                "#,
            )
            .bind(space_uri)
            .bind(author_did)
            .bind(&latest_rev)
            .bind(lthash.state().as_slice())
            .execute(&mut *tx)
            .await?;

            if cas_res.rows_affected() == 0 {
                return Err(AppError::InvalidRequest(
                    "CAS conflict in full recovery: repository head initial state already inserted"
                        .into(),
                ));
            }
        }
        let identities = vec![author_did.to_owned(), extract_authority_did(space_uri)?];
        let account_states: Vec<(bool,)> =
            sqlx::query_as("SELECT active FROM circle_account_status WHERE did=ANY($1) FOR SHARE")
                .bind(&identities)
                .fetch_all(&mut *tx)
                .await?;
        if account_states.iter().any(|(active,)| !active)
            || crate::moderation::any_restricted(&mut *tx, &identities).await?
        {
            return Err(AppError::Forbidden(
                "Account became unavailable during synchronization".into(),
            ));
        }
        tx.commit().await?;

        // Dispatch generic push notifications to distinct recipients after commit
        if let Some(push_client) = &self.push_client {
            for recipient in &new_notification_recipients {
                let is_valid_recipient: Option<(String,)> = sqlx::query_as(
                    r#"
                    SELECT m.member_did FROM circle_member_cache m
                    JOIN circles c ON c.space_uri = m.space_uri AND c.deleted_at IS NULL AND c.app_access_granted = true
                    JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri AND meta.access_epoch = c.access_epoch AND meta.app_access_granted = true
                    WHERE m.space_uri = $1 AND m.member_did = $2 AND m.can_read = true
                      AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
                      AND NOT EXISTS (SELECT 1 FROM circle_inactive_dids a WHERE a.did IN (m.member_did, c.authority_did))
                    "#,
                )
                .bind(space_uri)
                .bind(recipient)
                .fetch_optional(&self.db)
                .await
                .unwrap_or(None);

                if is_valid_recipient.is_some() {
                    if let Err(_e) = push_client.deliver_circle_activity(recipient).await {
                        tracing::warn!(
                            "Failed to deliver circle activity push notification: dispatch error"
                        );
                    }
                }
            }
        }
        Ok(SyncResult {
            mode: SyncMode::FullRecovery,
            commit_verified: true,
            ops_applied,
            records_accepted,
            records_rejected,
            latest_rev,
            bytes_processed: star_bytes.len(),
        })
    }
}

/// Stop syncing a repo removed from the writer set. Existing records remain as
/// Space history, matching the service's established member-removal semantics;
/// deleting sync state makes a later write perform a clean full sync. Membership
/// remains authoritative in the `listMembers` refresh. Stories are the exception:
/// they are the owner's records, so without that repo their halves go too.
pub async fn apply_repo_removed(
    pool: &sqlx::PgPool,
    space: &str,
    repo: &str,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    if extract_authority_did(space)? == repo {
        // Not destroy_for_space: this can come again long after the removal, when
        // the owner may be about to publish a new story.
        let none = RecordChanges {
            published: &[],
            deleted: &[],
            complete: true,
        };
        follow_records(&mut tx, space, repo, none).await?;
    }
    sqlx::query("DELETE FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2")
        .bind(space)
        .bind(repo)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn sweep_space(
    state: &AppState,
    space_uri: String,
    summary: &mut SweepSummary,
    sweep_start: std::time::Instant,
    total_bytes_processed: &mut usize,
    shutdown_rx: &mut Option<&mut tokio::sync::watch::Receiver<bool>>,
) -> Result<(), AppError> {
    let sync_engine = SyncEngine::new(state);
    summary.spaces_checked += 1;
    let cred = match crate::access::ensure_space_credential(state, &space_uri, None).await {
        Ok(c) => c,
        // ensure_space_credential has already purged and tombstoned the Circle.
        Err(e) if crate::access::is_space_deleted(&e) => {
            summary.spaces_purged += 1;
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(error = %e, space_uri = %space_uri, "Failed to ensure space credential for sweep");
            summary.repos_failed += 1;
            return Ok(());
        }
    };
    let authority_did = match extract_authority_did(&space_uri) {
        Ok(a) => a,
        Err(_) => return Ok(()),
    };

    let authority_doc = match state.did_resolver.resolve(&authority_did).await {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };

    let (service_endpoint, _) = match resolve_space_host_endpoint(&authority_doc, &authority_did) {
        Ok(ep) => ep,
        Err(_) => return Ok(()),
    };
    // A gap detected by authorizeSpaceSync or notifySpaceUpdate resumes at
    // the durable per-space revision. Ordinary budget resumes stay in memory.
    let (checkpoint_rev, pending_rev) = crate::notify::catchup_state(&state.db, &space_uri).await?;
    let mut cursor = if pending_rev.is_some() {
        checkpoint_rev
    } else {
        state.listing_resume.get(&space_uri)
    };
    let mut seen_cursors = HashSet::new();
    let mut page_count = 0;
    // The spaceRev of the last entry this pass finished with, and whether
    // the next listing of this space starts from the beginning.
    let mut last_processed: Option<String> = None;
    let mut start_over = false;
    let mut listing_complete = false;
    // Once an update fails, keep syncing later writers but do not advance
    // the durable Space checkpoint past the failed update.
    let mut checkpoint_blocked = false;

    loop {
        // Check shutdown between pages
        if let Some(rx) = shutdown_rx.as_deref_mut() {
            if *rx.borrow() {
                break;
            }
        }

        if page_count >= MAX_PAGES_PER_SWEEP
            || summary.repos_checked >= MAX_REPOS_PER_SWEEP
            || sweep_start.elapsed().as_secs() >= MAX_TIME_PER_SWEEP_SECS
            || *total_bytes_processed >= MAX_BYTES_PER_SWEEP
        {
            break;
        }
        page_count += 1;

        let list_writers_res = state
            .space_client
            .list_writers(
                &service_endpoint,
                &space_uri,
                cursor.as_deref(),
                &cred.token,
                &cred.signing_key,
            )
            .await;

        let repos_output = match list_writers_res {
            Ok(out) => out,
            Err(e) => {
                crate::access::evict_rejected_credential(
                    &state.credential_store,
                    &space_uri,
                    &cred.token,
                    &e,
                )
                .await;
                break;
            }
        };
        // listWriters pages through writer updates in ascending spaceRev.
        if repos_output.repos.is_empty() {
            start_over = true;
            listing_complete = true;
            break;
        }
        let mut credential_rejected = false;

        for repo in &repos_output.repos {
            // Cooperative shutdown check inside repo loop
            if let Some(rx) = shutdown_rx.as_deref_mut() {
                if *rx.borrow() {
                    tracing::info!("Cooperative shutdown observed during revision sweep repo loop");
                    break;
                }
            }

            if sweep_start.elapsed().as_secs() >= MAX_TIME_PER_SWEEP_SECS {
                tracing::info!("Sweep time budget reached in repo loop");
                break;
            }
            if summary.repos_checked >= MAX_REPOS_PER_SWEEP {
                tracing::info!("Sweep repo budget reached in repo loop");
                break;
            }
            if *total_bytes_processed >= MAX_BYTES_PER_SWEEP {
                tracing::info!("Sweep byte budget reached in repo loop");
                break;
            }

            let (applied, space_rev) = match repo {
                WriterUpdate::RepoRemoved(update) => (
                    apply_repo_removed(&state.db, &space_uri, &update.repo).await,
                    update.space_rev.as_str(),
                ),
                WriterUpdate::RepoWrite(update) => {
                    let db_sync: Option<(String, Vec<u8>)> = sqlx::query_as(
                        "SELECT last_rev, last_hash FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2",
                    )
                    .bind(&space_uri)
                    .bind(&update.repo)
                    .fetch_optional(&state.db)
                    .await
                    .unwrap_or(None);
                    let needs_sync = match db_sync {
                        Some((last_rev, last_hash)) if last_hash.len() == LTHASH_SIZE => {
                            let digest: [u8; 32] = Sha256::digest(&last_hash).into();
                            last_rev != update.repo_rev || &digest[..] != update.data.as_ref()
                        }
                        _ => true,
                    };
                    let applied = if needs_sync {
                        let result = sync_engine
                            .sync_repo_with_expected_commit(
                                &space_uri,
                                &update.repo,
                                Some(update.data.as_ref()),
                                Some(&update.repo_rev),
                            )
                            .await
                            .map(|_| ());
                        if result.is_ok() {
                            summary.repos_synced += 1;
                        }
                        *total_bytes_processed = sync_engine.total_bytes_processed();
                        result
                    } else {
                        Ok(())
                    };
                    (applied, update.space_rev.as_str())
                }
                WriterUpdate::Unknown => continue,
            };
            summary.repos_checked += 1;
            match applied {
                Ok(()) => {
                    if !checkpoint_blocked {
                        crate::notify::checkpoint(&state.db, &space_uri, space_rev).await?;
                    }
                    last_processed = Some(space_rev.to_owned());
                }
                Err(e) => {
                    summary.repos_failed += 1;
                    checkpoint_blocked = true;
                    if crate::access::is_credential_rejected(&e) {
                        crate::access::evict_rejected_credential(
                            &state.credential_store,
                            &space_uri,
                            &cred.token,
                            &e,
                        )
                        .await;
                        credential_rejected = true;
                        break;
                    }
                    // In-memory budget resume may pass this entry; durable
                    // catch-up remains at the last successful checkpoint.
                    last_processed = Some(space_rev.to_owned());
                }
            }
        }

        if credential_rejected {
            break;
        }

        if let Some(next_cursor) = repos_output.cursor {
            let next_cur_str = next_cursor.to_string();
            if next_cur_str.len() > MAX_CURSOR_LEN || seen_cursors.contains(&next_cur_str) {
                // A malformed or repeating listing is not resumed.
                start_over = true;
                break;
            }
            if seen_cursors.len() >= MAX_PAGES_PER_SWEEP {
                break;
            }
            seen_cursors.insert(next_cur_str.clone());
            cursor = Some(next_cur_str);
        } else {
            start_over = true;
            listing_complete = true;
            break;
        }
    }
    if listing_complete && !checkpoint_blocked {
        if let Some(space_rev) = pending_rev.as_deref() {
            crate::notify::checkpoint(&state.db, &space_uri, space_rev).await?;
        }
    }

    if start_over {
        state.listing_resume.clear(&space_uri);
    } else if let Some(space_rev) = last_processed {
        state.listing_resume.set(&space_uri, space_rev);
    }

    // Persist checkpoint after space is processed so an interrupted space resumes rather than skips
    sqlx::query(
            r#"
            INSERT INTO circle_sweep_checkpoint (checkpoint_key, last_space_uri, updated_at)
            VALUES ('revision_sweep', $1, now())
            ON CONFLICT (checkpoint_key) DO UPDATE SET last_space_uri = EXCLUDED.last_space_uri, updated_at = now()
            "#,
        )
        .bind(&space_uri)
        .execute(&state.db)
        .await
        .map_err(AppError::Database)?;
    Ok(())
}

/// The highest stored `blue.catbird.circle.key` version for a Space, with the time
/// that key row was (last) indexed.
pub async fn latest_key_version(
    pool: &sqlx::PgPool,
    space_uri: &str,
) -> Result<Option<(i64, chrono::DateTime<chrono::Utc>)>, AppError> {
    Ok(sqlx::query_as(
        "SELECT key_version, indexed_at FROM circle_keys WHERE space_uri = $1 ORDER BY key_version DESC LIMIT 1",
    )
    .bind(space_uri)
    .fetch_optional(pool)
    .await?)
}

pub async fn sweep_once(state: &AppState) -> Result<SweepSummary, AppError> {
    sweep_once_with_shutdown(state, None).await
}

pub async fn sweep_once_with_shutdown(
    state: &AppState,
    mut shutdown_rx: Option<&mut tokio::sync::watch::Receiver<bool>>,
) -> Result<SweepSummary, AppError> {
    let mut summary = SweepSummary::default();
    let sweep_start = std::time::Instant::now();
    let mut total_bytes_processed: usize = 0;

    // Persisted checkpoint progress for fair resume (Finding 7 / Item 5)
    let last_checkpoint: Option<(String,)> = sqlx::query_as(
        "SELECT last_space_uri FROM circle_sweep_checkpoint WHERE checkpoint_key = 'revision_sweep'",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(AppError::Database)?;
    let last_space_uri = last_checkpoint.map(|(s,)| s).unwrap_or_default();

    // Query active spaces in ordered sequence starting after checkpoint
    let mut active_spaces: Vec<(String,)> = sqlx::query_as(
        "SELECT space_uri FROM circles WHERE deleted_at IS NULL AND space_uri > $1 ORDER BY space_uri ASC",
    )
    .bind(&last_space_uri)
    .fetch_all(&state.db)
    .await?;

    // If reached end, wrap around to beginning
    if active_spaces.is_empty() {
        active_spaces = sqlx::query_as(
            "SELECT space_uri FROM circles WHERE deleted_at IS NULL ORDER BY space_uri ASC",
        )
        .fetch_all(&state.db)
        .await?;
    }

    for (space_uri,) in active_spaces {
        // Cooperative shutdown check
        if let Some(rx) = &mut shutdown_rx {
            if *rx.borrow() {
                tracing::info!("Cooperative shutdown observed during revision sweep");
                break;
            }
        }

        if sweep_start.elapsed().as_secs() >= MAX_TIME_PER_SWEEP_SECS {
            tracing::info!("Sweep time budget reached; checkpointing progress for fair resume");
            break;
        }
        if summary.repos_checked >= MAX_REPOS_PER_SWEEP {
            tracing::info!("Sweep repo budget reached; checkpointing progress for fair resume");
            break;
        }
        if total_bytes_processed >= MAX_BYTES_PER_SWEEP {
            tracing::info!("Sweep byte budget reached; checkpointing progress for fair resume");
            break;
        }

        sweep_space(
            state,
            space_uri,
            &mut summary,
            sweep_start,
            &mut total_bytes_processed,
            &mut shutdown_rx,
        )
        .await?;
    }

    Ok(summary)
}

async fn reauthorize_active_spaces_at(
    state: &AppState,
    now: chrono::DateTime<chrono::Utc>,
    period: std::time::Duration,
) -> Result<(), AppError> {
    let spaces: Vec<String> = sqlx::query_scalar(
        "SELECT space_uri FROM circles \
         WHERE deleted_at IS NULL AND app_access_granted = true \
         ORDER BY space_uri",
    )
    .fetch_all(&state.db)
    .await?;
    let renewal_horizon = chrono::Duration::from_std(period.saturating_mul(2))
        .map_err(|_| AppError::Internal("Registration renewal period is too large".into()))?;

    for space in spaces {
        state
            .credential_store
            .remove_expiring_within_at(&space, now, renewal_horizon)
            .await;
        if let Err(error) = crate::access::ensure_space_credential(state, &space, None).await {
            tracing::warn!(
                %error,
                space = %crate::access::space_fingerprint(&space),
                "scheduled notification reauthorization failed; next pass will retry"
            );
        }
    }
    Ok(())
}

/// Spawn and retain a production revision sweep task on a repeating interval.
/// Runs `sweep_once` on each tick, emits only content-free aggregate logs/errors,
/// and terminates gracefully when shutdown is signaled.
pub fn spawn_revision_sweep_task(
    state: AppState,
    interval_duration: std::time::Duration,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
) {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval_duration);
        // First tick completes immediately
        interval.tick().await;

        loop {
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("Revision sweep background task shutting down");
                        break;
                    }
                }
                _ = interval.tick() => {
                    if let Err(error) = reauthorize_active_spaces_at(
                        &state,
                        chrono::Utc::now(),
                        interval_duration,
                    )
                    .await
                    {
                        tracing::warn!(
                            %error,
                            "Scheduled notification reauthorization pass failed"
                        );
                    }
                    match sweep_once_with_shutdown(&state, Some(&mut shutdown_rx)).await {
                        Ok(summary) => {
                            tracing::info!(
                                spaces_checked = summary.spaces_checked,
                                 repos_checked = summary.repos_checked,
                                repos_synced = summary.repos_synced,
                                repos_failed = summary.repos_failed,
                                spaces_purged = summary.spaces_purged,
                                "Completed scheduled revision sweep"
                            );
                        }
                        Err(_) => {
                            tracing::warn!(error_code = "RevisionSweepFailed", "Scheduled revision sweep failed");
                        }
                    }
                }
            }
        }
    });
    (handle, shutdown_tx)
}

/// Upper bound on notification-triggered work running at once.
pub const MAX_CONCURRENT_NOTIFY_SYNCS: usize = 32;

static NOTIFY_SYNC_PERMITS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_NOTIFY_SYNCS)));

pub async fn wait_for_notify_syncs_idle() {
    while NOTIFY_SYNC_PERMITS.available_permits() < MAX_CONCURRENT_NOTIFY_SYNCS {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[derive(serde::Deserialize)]
struct NotifySpaceUpdateInput {
    space: String,
    token: String,
    update: serde_json::Value,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationExpired {
    space_rev: String,
}

async fn active_space(state: &AppState, space: &str) -> Result<(), AppError> {
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT app_access_granted FROM circles WHERE space_uri = $1 AND deleted_at IS NULL",
    )
    .bind(space)
    .fetch_optional(&state.db)
    .await?;
    if active == Some(true) {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Space is deleted or allowedApps revoked".into(),
        ))
    }
}

fn has_revision_gap(previous: Option<&str>, checkpoint: Option<&str>) -> bool {
    match (previous, checkpoint) {
        (None, None) => false,
        (Some(previous), Some(checkpoint)) => previous != checkpoint,
        _ => true,
    }
}

fn queue_catchup(state: AppState, space: String, reauthorize: bool) {
    match NOTIFY_SYNC_PERMITS.clone().try_acquire_owned() {
        Ok(permit) => {
            tokio::spawn(async move {
                let _permit = permit;
                if reauthorize {
                    state.credential_store.remove(&space).await;
                    if let Err(error) =
                        crate::access::ensure_space_credential(&state, &space, None).await
                    {
                        tracing::warn!(
                            %error,
                            space = %crate::access::space_fingerprint(&space),
                            "notification reauthorization failed; revision sweep will retry"
                        );
                        return;
                    }
                }
                let mut summary = SweepSummary::default();
                let mut total_bytes_processed = 0;
                let mut shutdown_rx = None;
                if let Err(error) = sweep_space(
                    &state,
                    space.clone(),
                    &mut summary,
                    std::time::Instant::now(),
                    &mut total_bytes_processed,
                    &mut shutdown_rx,
                )
                .await
                {
                    tracing::warn!(
                        %error,
                        space = %crate::access::space_fingerprint(&space),
                        "notification catch-up failed; revision sweep will retry"
                    );
                }
            });
        }
        Err(_) => tracing::warn!(
            space = %crate::access::space_fingerprint(&space),
            "notification queue full; durable revision gap left for sweep"
        ),
    }
}

pub async fn notify_space_update_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    body: bytes::Bytes,
) -> Result<axum::response::Response, AppError> {
    let input: NotifySpaceUpdateInput = serde_json::from_slice(&body)
        .map_err(|e| AppError::InvalidRequest(format!("Invalid notifySpaceUpdate body: {e}")))?;
    crate::notify::authenticate(
        &state.db,
        &state.oauth_service.session_encryption_key,
        &input.space,
        &input.token,
    )
    .await?;
    let update_type = input
        .update
        .get("$type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AppError::InvalidRequest("update.$type is required".into()))?;

    match update_type {
        "com.atproto.space.defs#repoWrite" => {
            active_space(&state, &input.space).await?;
            let update: crate::space_client::RepoWrite = serde_json::from_value(input.update)
                .map_err(|e| AppError::InvalidRequest(format!("Invalid repoWrite update: {e}")))?;
            if update.data.len() != 32 || update.repo_rev.is_empty() {
                return Err(AppError::InvalidRequest(
                    "repoWrite data must be 32 bytes and repoRev must be non-empty".into(),
                ));
            }
            let authority = extract_authority_did(&input.space)?;
            let is_writer: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_write = true)",
            )
            .bind(&input.space)
            .bind(&update.repo)
            .fetch_one(&state.db)
            .await?;
            if !is_writer && update.repo != authority {
                return Err(AppError::Forbidden(
                    "Repo author is not an active writer in this Space".into(),
                ));
            }
            let checkpoint = crate::notify::checkpoint_rev(&state.db, &input.space).await?;
            if has_revision_gap(update.prev_space_rev.as_deref(), checkpoint.as_deref()) {
                crate::notify::mark_pending(&state.db, &input.space, &update.space_rev).await?;
                queue_catchup(state, input.space, false);
            } else {
                match NOTIFY_SYNC_PERMITS.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let space = input.space;
                        tokio::spawn(async move {
                            let _permit = permit;
                            if SyncEngine::new(&state)
                                .sync_repo_with_expected_commit(
                                    &space,
                                    &update.repo,
                                    Some(update.data.as_ref()),
                                    Some(&update.repo_rev),
                                )
                                .await
                                .is_ok()
                            {
                                let _ =
                                    crate::notify::checkpoint(&state.db, &space, &update.space_rev)
                                        .await;
                            }
                        });
                    }
                    Err(_) => {
                        crate::notify::mark_pending(&state.db, &input.space, &update.space_rev)
                            .await?;
                    }
                }
            }
        }
        "com.atproto.space.defs#repoRemoved" => {
            active_space(&state, &input.space).await?;
            let update: crate::space_client::RepoRemoved = serde_json::from_value(input.update)
                .map_err(|e| {
                    AppError::InvalidRequest(format!("Invalid repoRemoved update: {e}"))
                })?;
            let checkpoint = crate::notify::checkpoint_rev(&state.db, &input.space).await?;
            if has_revision_gap(update.prev_space_rev.as_deref(), checkpoint.as_deref()) {
                crate::notify::mark_pending(&state.db, &input.space, &update.space_rev).await?;
                queue_catchup(state, input.space, false);
            } else {
                apply_repo_removed(&state.db, &input.space, &update.repo).await?;
                crate::notify::checkpoint(&state.db, &input.space, &update.space_rev).await?;
            }
        }
        "com.atproto.space.notifySpaceUpdate#spaceDeleted" => {
            state.credential_store.remove(&input.space).await;
            match crate::access::ensure_space_credential(&state, &input.space, None).await {
                Err(error) if crate::access::is_space_deleted(&error) => {}
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        "com.atproto.space.notifySpaceUpdate#registrationExpired" => {
            active_space(&state, &input.space).await?;
            let update: RegistrationExpired =
                serde_json::from_value(input.update).map_err(|e| {
                    AppError::InvalidRequest(format!("Invalid registrationExpired update: {e}"))
                })?;
            crate::notify::mark_pending(&state.db, &input.space, &update.space_rev).await?;
            queue_catchup(state, input.space, true);
        }
        other => {
            return Err(AppError::InvalidRequest(format!(
                "Unsupported notifySpaceUpdate update type: {other}"
            )))
        }
    }

    use axum::response::IntoResponse;
    Ok(axum::http::StatusCode::OK.into_response())
}
