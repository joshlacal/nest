use crate::story_halves::{StoryHalves, STORY_COLLECTION};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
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
use crate::validator::{
    to_space_form, validate_record, InvalidRecord, RecordCandidate, ValidatedRecord,
    ValidationPolicy,
};

// Bound both in-flight delivery requests and concurrent access rechecks per batch.
const MAX_CONCURRENT_ACTIVITY_PUSHES: usize = 4;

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
// Member repos are polled apart from the listWriters pass, on a small budget of
// their own, so a slow member server delays neither owners nor other Spaces for long.
pub const MAX_MEMBER_POLLS_PER_SPACE: usize = 20;
pub const MAX_MEMBER_POLLS_PER_SWEEP: usize = 100;
pub const MAX_MEMBER_POLL_TIME_SECS: u64 = 15;
pub const MEMBER_POLL_TIMEOUT_SECS: u64 = 5;
/// A poll can turn up replies and likes written long ago. They are indexed, but
/// only those younger than this notify anyone.
pub const MEMBER_POLL_NOTIFY_WINDOW_SECS: i64 = 24 * 60 * 60;
/// How long one sync may spend on other repos to find what replies and likes
/// answer. Well under [`MEMBER_POLL_TIMEOUT_SECS`], so that a slow server
/// leaves a poll the time to commit what it can.
const MAX_TARGET_READ_TIME_SECS: u64 = 3;
/// Why a sync committed nothing: it has other repos to read first.
const TARGET_NOT_INDEXED: &str = "TargetNotIndexed";

/// What one read of a repo does with a reply or like whose target isn't indexed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unindexed {
    /// Commit nothing and say which members' repos to read first.
    Hold,
    /// The target isn't there: reject the record for good.
    Reject,
    /// The target may still arrive: commit the rest, but keep the repo's sync
    /// state so that everything is read and judged again.
    ReadAgain,
}

// These are the three post references resolved by the reply and like validators.
const POST_REFERENCES: [&str; 3] = ["/reply/parent/uri", "/reply/root/uri", "/subject/uri"];

fn record_references(value: &serde_json::Value) -> impl Iterator<Item = &str> {
    POST_REFERENCES
        .into_iter()
        .filter_map(move |path| value.pointer(path)?.as_str())
}

// listRepoOps supplies data-model values. Inspect only the same three paths
// before validation, without serializing or cloning the whole page.
fn operation_references(value: &petrel_core::Value) -> impl Iterator<Item = &str> {
    POST_REFERENCES.into_iter().filter_map(move |path| {
        path[1..]
            .split('/')
            .try_fold(value, |item, field| item.as_object()?.get(field))?
            .as_str()
    })
}

/// Request only the active posts a page refers to. A reference may use either
/// its stored Space address or the standard AT URI returned by the AppView.
/// Once an address has been read or staged, its state in the policy wins over
/// the database, including a deletion or rejection on a previous page.
fn pending_post_uris<'a>(
    space_uri: &str,
    seen: &mut HashSet<String>,
    references: impl Iterator<Item = &'a str>,
) -> Vec<String> {
    let mut requested = Vec::new();
    for raw in references {
        // Postgres text cannot contain NUL. Leave malformed refs to the validator.
        if raw.contains('\0') {
            continue;
        }
        for uri in [to_space_form(raw, space_uri), raw.to_owned()] {
            if seen.insert(uri.clone()) {
                requested.push(uri);
            }
        }
    }
    requested
}

async fn load_referenced_posts(
    db: &sqlx::PgPool,
    policy: &mut ValidationPolicy,
    requested: Vec<String>,
    recovering_author: Option<&str>,
) -> Result<(), AppError> {
    if requested.is_empty() {
        return Ok(());
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT uri, cid FROM circle_records \
         WHERE space_uri = $1 AND uri = ANY($2) AND deleted_at IS NULL \
           AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post') \
           AND ($3::text IS NULL OR author_did <> $3)",
    )
    .bind(&policy.space_uri)
    .bind(requested)
    .bind(recovering_author)
    .fetch_all(db)
    .await?;
    policy.known_posts.extend(rows);
    Ok(())
}

/// The repos to read before `value` can be judged for good: those of the other
/// members it answers, where their records aren't indexed, and the owner's if
/// it is sealed with a key not yet seen.
fn add_unread_repos(
    wanted: &mut BTreeSet<String>,
    policy: &ValidationPolicy,
    author_did: &str,
    invalid: &InvalidRecord,
    value: &serde_json::Value,
) {
    match invalid {
        InvalidRecord::CrossSpaceReference => {}
        InvalidRecord::KeyVersionAheadOfKeys { .. } if author_did != policy.owner_did => {
            wanted.insert(policy.owner_did.clone());
            return;
        }
        _ => return,
    }
    for uri in record_references(value) {
        let uri = to_space_form(uri, &policy.space_uri);
        if policy.known_posts.contains_key(&uri) {
            continue;
        }
        let did = uri
            .strip_prefix(&policy.space_uri)
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|rest| rest.split('/').next());
        if let Some(did) = did.filter(|did| *did != author_did && policy.has_membership(did)) {
            wanted.insert(did.to_owned());
        }
    }
}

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
    /// Where the member poll resumes: the last Space polled, and the last
    /// member DID polled in each Space. Also lost on restart.
    member_space: std::sync::Mutex<String>,
    member_dids: std::sync::Mutex<HashMap<String, String>>,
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

    fn member_space(&self) -> std::sync::MutexGuard<'_, String> {
        self.member_space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn member_dids(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.member_dids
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
    /// Member repos read by the member poll, and those it could not read.
    pub members_polled: usize,
    pub members_failed: usize,
}

/// What sets a sync made by the member poll apart from other syncs.
#[derive(Default)]
struct MemberPoll {
    /// Push recipients and a Space each was notified in, sent once per poll.
    recipients: std::sync::Mutex<HashMap<String, String>>,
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
    story_halves: Option<StoryHalves>,
    member_poll: Option<MemberPoll>,
    /// Repos read in full because another repo's records answered theirs.
    read_as_targets: std::sync::Mutex<HashSet<(String, String)>>,
}

/// What one sync learned about story records, as the addresses that the half
/// store knows them by. Applied only after the sync has committed.
#[derive(Default)]
struct StoryChanges {
    seen: Vec<String>,
    deleted: Vec<String>,
}

/// The address of the story that the record at `uri` holds, if it is one.
fn story_address(space_uri: &str, author_did: &str, uri: &str) -> Option<String> {
    let rkey = uri.strip_prefix(&format!("{space_uri}/{author_did}/{STORY_COLLECTION}/"))?;
    Some(format!("at://{author_did}/{STORY_COLLECTION}/{rkey}"))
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
            story_halves: state.story_halves.clone(),
            member_poll: None,
            read_as_targets: Default::default(),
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
            story_halves: None,
            member_poll: None,
            read_as_targets: Default::default(),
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
    /// The records are committed, so a failure here doesn't fail the sync. The
    /// story check finds a deleted record again.
    async fn apply_story_changes(&self, space_uri: &str, author_did: &str, changes: StoryChanges) {
        for story in changes.seen {
            if let Err(error) =
                crate::story_halves::mark_published(&self.db, author_did, space_uri, &story).await
            {
                tracing::warn!(%error, "A story could not be marked as published");
            }
        }
        let Some(halves) = &self.story_halves else {
            return;
        };
        for story in changes.deleted {
            if let Err(error) = halves.destroy(author_did, space_uri, &story).await {
                tracing::warn!(%error, "A deleted story's half was not destroyed yet");
            }
        }
    }

    /// Whether a reply or like with this `createdAt` may notify anyone.
    fn announces(&self, created_at: chrono::DateTime<chrono::Utc>) -> bool {
        self.member_poll.is_none()
            || chrono::Utc::now() - created_at
                < chrono::Duration::seconds(MEMBER_POLL_NOTIFY_WINDOW_SECS)
    }

    fn check_targets(unindexed: Unindexed, wanted: &BTreeSet<String>) -> Result<(), AppError> {
        if unindexed == Unindexed::Hold && !wanted.is_empty() {
            return Err(AppError::Conflict(TARGET_NOT_INDEXED.into()));
        }
        Ok(())
    }

    /// An owner who moved away leaves a server without the repo, and we may
    /// have remembered that server from before the move. A destroyed story half
    /// doesn't come back, so ask again first.
    async fn confirm_repo_server(
        &self,
        space_uri: &str,
        author_did: &str,
        asked: &str,
    ) -> Result<(), AppError> {
        let at_stake: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM circle_story_halves \
             WHERE space_uri = $1 AND owner_did = $2 AND file_id IS NOT NULL)",
        )
        .bind(space_uri)
        .bind(author_did)
        .fetch_one(&self.db)
        .await?;
        if !at_stake {
            return Ok(());
        }
        self.did_resolver.invalidate_cached(author_did);
        let document = self.did_resolver.resolve(author_did).await;
        let (server, _) = resolve_pds_endpoint(
            &document.map_err(|_| AppError::Internal("The repo's server is unknown".into()))?,
            author_did,
        )?;
        if server != asked {
            return Err(AppError::Internal(
                "The repo's owner moved to another server".into(),
            ));
        }
        Ok(())
    }

    /// Send the generic activity push, after commit, to recipients who can
    /// still read the Space.
    async fn push_activity(&self, recipients: Vec<(String, String)>) {
        let Some(push_client) = &self.push_client else {
            return;
        };
        futures_util::stream::iter(recipients)
            .for_each_concurrent(
                MAX_CONCURRENT_ACTIVITY_PUSHES,
                |(recipient, space_uri)| async move {
                    self.push_if_still_eligible(push_client, &space_uri, &recipient)
                        .await;
                },
            )
            .await;
    }

    async fn push_if_still_eligible(
        &self,
        push_client: &crate::push::CirclePushClient,
        space_uri: &str,
        recipient: &str,
    ) {
        let is_valid_recipient: Option<(String,)> = sqlx::query_as(
            r#"
            SELECT $2::TEXT FROM circles c
            JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri AND meta.access_epoch = c.access_epoch AND meta.app_access_granted = true
            LEFT JOIN circle_member_cache m ON m.space_uri = c.space_uri AND m.member_did = $2 AND m.can_read = true
            WHERE c.space_uri = $1 AND c.deleted_at IS NULL AND c.app_access_granted = true
              AND (c.authority_did = $2 OR m.member_did IS NOT NULL)
              AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
              AND NOT EXISTS (SELECT 1 FROM circle_inactive_dids a WHERE a.did IN ($2, c.authority_did))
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

    /// Push now, or leave the recipients for the end of the member poll.
    async fn announce(&self, space_uri: &str, recipients: HashSet<String>) {
        let pairs = recipients
            .into_iter()
            .map(|recipient| (recipient, space_uri.to_string()));
        match &self.member_poll {
            Some(poll) => poll
                .recipients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(pairs),
            None => self.push_activity(pairs.collect()).await,
        }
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

    /// A rejected record is never read again, but what it answers may be in a
    /// repo that hasn't been read: a member's server need not tell the Space
    /// host, and polls go in batches. So read those repos first.
    pub async fn sync_repo_with_expected_commit(
        &self,
        space_uri: &str,
        author_did: &str,
        expected_authority_hash: Option<&[u8]>,
        expected_authority_rev: Option<&str>,
    ) -> Result<SyncResult, AppError> {
        // Repos to read before the one below them, `author_did` being lowest.
        let mut waiting: Vec<String> = Vec::new();
        // Those read at least once: asking for one again is going round.
        let mut started = HashSet::new();
        let mut complete = HashSet::new();
        // Shared by all of them, and set when the first is wanted.
        let mut deadline = None;
        loop {
            let target = waiting.last().cloned();
            let repo = target.as_deref().unwrap_or(author_did);
            started.insert(repo.to_owned());
            let (hash, rev) = match target {
                Some(_) => (None, None),
                None => (expected_authority_hash, expected_authority_rev),
            };
            let mut unindexed = Unindexed::Hold;
            let mut wanted = BTreeSet::new();
            let until = target.as_ref().and(deadline);
            let mut result = self
                .read_repo_until(until, space_uri, repo, hash, rev, unindexed, &mut wanted)
                .await;
            if result.is_err() && !wanted.is_empty() {
                let first: Vec<String> = wanted
                    .iter()
                    .filter(|did| !started.contains(*did))
                    .cloned()
                    .collect();
                if !first.is_empty() {
                    deadline.get_or_insert_with(|| {
                        tokio::time::Instant::now()
                            + std::time::Duration::from_secs(MAX_TARGET_READ_TIME_SECS)
                    });
                    // One already waiting further down is now needed sooner.
                    waiting.retain(|did| !first.contains(did));
                    waiting.extend(first);
                    continue;
                }
                // Members who answer each other, or a repo that couldn't be
                // read in time: try again another time.
                unindexed = if wanted.iter().all(|did| complete.contains(did)) {
                    Unindexed::Reject
                } else {
                    Unindexed::ReadAgain
                };
                result = self
                    .read_repo_until(until, space_uri, repo, hash, rev, unindexed, &mut wanted)
                    .await;
            }
            let Some(target) = target else {
                return result;
            };
            waiting.pop();
            match result {
                Ok(_) if unindexed != Unindexed::ReadAgain => {
                    self.read_as_targets
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert((space_uri.to_owned(), target.clone()));
                    complete.insert(target);
                }
                Ok(_) => {}
                Err(error) => tracing::debug!(%error, "An answered repo could not be read"),
            }
        }
    }

    /// [`Self::read_repo`], giving up at `deadline`: that of a repo read only
    /// for what another answers.
    #[allow(clippy::too_many_arguments)]
    async fn read_repo_until(
        &self,
        deadline: Option<tokio::time::Instant>,
        space_uri: &str,
        repo: &str,
        hash: Option<&[u8]>,
        rev: Option<&str>,
        unindexed: Unindexed,
        wanted: &mut BTreeSet<String>,
    ) -> Result<SyncResult, AppError> {
        let read = self.read_repo(space_uri, repo, hash, rev, unindexed, wanted);
        let Some(deadline) = deadline else {
            return read.await;
        };
        let too_long = || Err(AppError::Internal("Reading a repo took too long".into()));
        if tokio::time::Instant::now() >= deadline {
            return too_long();
        }
        tokio::time::timeout_at(deadline, read)
            .await
            .unwrap_or_else(|_| too_long())
    }

    #[allow(clippy::type_complexity)]
    async fn read_repo(
        &self,
        space_uri: &str,
        author_did: &str,
        expected_authority_hash: Option<&[u8]>,
        expected_authority_rev: Option<&str>,
        unindexed: Unindexed,
        wanted: &mut BTreeSet<String>,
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

        // Active writer membership applies to the entire sync.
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

        let latest_key = latest_key_version(&self.db, space_uri).await?;
        let policy = ValidationPolicy::new(&authority_did, active_members_set)
            .with_space_uri(space_uri)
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
        let mut current_policy = policy.clone();
        let mut seen_posts = HashSet::new();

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
                    self.confirm_repo_server(space_uri, author_did, &repo_service_endpoint)
                        .await?;
                    let mut tx = self.db.begin().await?;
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
                    let gone: Vec<String> = sqlx::query_scalar(
                        "UPDATE circle_records SET deleted_at = now() \
                         WHERE space_uri = $1 AND author_did = $2 AND deleted_at IS NULL \
                         RETURNING uri",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .fetch_all(&mut *tx)
                    .await?;
                    sqlx::query(
                        "DELETE FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2",
                    )
                    .bind(space_uri)
                    .bind(author_did)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    let deleted = gone
                        .iter()
                        .filter_map(|uri| story_address(space_uri, author_did, uri))
                        .collect();
                    let changes = StoryChanges {
                        seen: Vec::new(),
                        deleted,
                    };
                    self.apply_story_changes(space_uri, author_did, changes)
                        .await;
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

            let references = page
                .ops
                .iter()
                .take(MAX_OPS_PER_REPO_SYNC - ops_applied)
                .filter(|op| op.cid.is_some())
                .filter_map(|op| op.value.as_ref())
                .flat_map(operation_references);
            let requested = pending_post_uris(space_uri, &mut seen_posts, references);
            load_referenced_posts(&self.db, &mut current_policy, requested, None).await?;

            for op in &page.ops {
                if ops_applied >= MAX_OPS_PER_REPO_SYNC {
                    fetch_failed = true;
                    break;
                }
                ops_applied += 1;

                let collection_str = op.collection.as_str();
                let rkey_str = op.rkey.as_str();
                let uri = format!("{space_uri}/{author_did}/{collection_str}/{rkey_str}");
                seen_posts.insert(uri.clone());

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
                            add_unread_repos(
                                wanted,
                                &current_policy,
                                author_did,
                                &invalid,
                                &candidate.value,
                            );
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
                    unindexed,
                    wanted,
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
                    unindexed,
                    wanted,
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
                    unindexed,
                    wanted,
                )
                .await;
        }

        Self::check_targets(unindexed, wanted)?;

        // Execute staged mutations in exact sequential order in a single transaction
        let mut tx = self.db.begin().await?;
        let mut new_notification_recipients: HashSet<String> = HashSet::new();
        let mut stories = StoryChanges::default();

        for mutation in staged_mutations {
            match &mutation {
                StagedMutation::UpsertRecord { valid, .. } => stories
                    .seen
                    .extend(story_address(space_uri, author_did, &valid.uri)),
                StagedMutation::DeleteRecord { uri } => stories
                    .deleted
                    .extend(story_address(space_uri, author_did, uri)),
                StagedMutation::UpsertKey { .. } | StagedMutation::Rejection { .. } => {}
            }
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
                                && (author_is_member.is_some() || valid.author_did == authority_did)
                                && (recipient_is_member.is_some() || recipient == authority_did)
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

                                    if self.announces(valid.created_at) {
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
                                && (author_is_member.is_some() || valid.author_did == authority_did)
                                && (recipient_is_member.is_some() || recipient == authority_did)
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

                                    if self.announces(valid.created_at) {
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
        if unindexed == Unindexed::ReadAgain {
            // Not advanced, so that these records are read again.
        } else if let Some((prev_rev, prev_hash)) = &existing_sync {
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
        self.apply_story_changes(space_uri, author_did, stories)
            .await;

        self.announce(space_uri, new_notification_recipients).await;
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
        unindexed: Unindexed,
        wanted: &mut BTreeSet<String>,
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

        let mut pending_records = records;
        let mut staged_valid_records = Vec::new();
        let mut staged_keys: Vec<(ValidatedRecord, String)> = Vec::new();
        let mut staged_rejections = Vec::new();
        let mut current_policy = policy.clone();

        // Recover this author's posts from the snapshot, never from stale
        // projections of the same author still present in the database.
        let references = pending_records
            .iter()
            .flat_map(|(_, _, _, value)| record_references(value));
        let requested = pending_post_uris(space_uri, &mut HashSet::new(), references);
        load_referenced_posts(&self.db, &mut current_policy, requested, Some(author_did)).await?;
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
                for ((_, _, _, value), uri, err) in remaining {
                    add_unread_repos(wanted, &current_policy, author_did, &err, &value);
                    records_rejected += 1;
                    staged_rejections.push((uri, err));
                }
                break;
            } else {
                pending_records = remaining.into_iter().map(|(r, _, _)| r).collect();
            }
        }

        Self::check_targets(unindexed, wanted)?;

        let latest_rev = commit.rev.to_string();
        let mut recovered_uris: HashSet<String> = HashSet::new();
        let mut tx = self.db.begin().await?;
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
        let mut stories = StoryChanges::default();
        for (valid, cid_str) in staged_valid_records {
            recovered_uris.insert(valid.uri.clone());
            stories
                .seen
                .extend(story_address(space_uri, author_did, &valid.uri));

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

                            if self.announces(valid.created_at) {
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

                            if self.announces(valid.created_at) {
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
                // A rejected record is still in the repo, so it wasn't deleted.
                if staged_rejections
                    .iter()
                    .all(|(uri, _)| *uri != existing_uri)
                {
                    stories
                        .deleted
                        .extend(story_address(space_uri, author_did, &existing_uri));
                }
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
        if unindexed == Unindexed::ReadAgain {
            // Not advanced, so that these records are read again.
        } else if let Some((prev_rev, prev_hash)) = &existing_sync {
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
        self.apply_story_changes(space_uri, author_did, stories)
            .await;

        self.announce(space_uri, new_notification_recipients).await;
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
/// remains authoritative in the `listMembers` refresh.
pub async fn apply_repo_removed(
    pool: &sqlx::PgPool,
    space: &str,
    repo: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM circle_repo_sync_state WHERE space_uri = $1 AND author_did = $2")
        .bind(space)
        .bind(repo)
        .execute(pool)
        .await?;
    Ok(())
}

async fn sweep_space(
    state: &AppState,
    space_uri: String,
    summary: &mut SweepSummary,
    sweep_start: std::time::Instant,
    total_bytes_processed: &mut usize,
    shutdown_rx: &mut Option<&mut tokio::sync::watch::Receiver<bool>>,
    synced: &mut HashSet<(String, String)>,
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
                WriterUpdate::RepoRemoved(update) => {
                    synced.insert((space_uri.clone(), update.repo.clone()));
                    (
                        apply_repo_removed(&state.db, &space_uri, &update.repo).await,
                        update.space_rev.as_str(),
                    )
                }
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
                        // The member poll read further than the host has heard.
                        Some((ref last_rev, _)) if *last_rev > update.repo_rev => false,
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
                            synced.insert((space_uri.clone(), update.repo.clone()));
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

    let mut synced = HashSet::new();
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
            &mut synced,
        )
        .await?;
    }

    // After every Space's listing, so that no member server holds one up.
    poll_member_repos(state, &mut summary, &shutdown_rx, &synced).await?;

    Ok(summary)
}

fn shutting_down(shutdown_rx: &Option<&mut tokio::sync::watch::Receiver<bool>>) -> bool {
    shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

/// A member's server need not tell the Space host about a write, so listWriters
/// can miss replies and likes. Read the writing members' repos directly, a few
/// per sweep, resuming where the last poll stopped.
///
/// Only the periodic sweep does this, not a notification catch-up. No Space
/// checkpoint moves, because these reads say nothing about the listing.
async fn poll_member_repos(
    state: &AppState,
    summary: &mut SweepSummary,
    shutdown_rx: &Option<&mut tokio::sync::watch::Receiver<bool>>,
    synced: &HashSet<(String, String)>,
) -> Result<(), AppError> {
    let mut engine = SyncEngine::new(state);
    engine.member_poll = Some(MemberPoll::default());
    let start = std::time::Instant::now();
    let after = state.listing_resume.member_space().clone();
    let spaces: Vec<String> = sqlx::query_scalar(
        "SELECT space_uri FROM circles WHERE deleted_at IS NULL AND app_access_granted = true          ORDER BY (space_uri <= $1), space_uri",
    )
    .bind(&after)
    .fetch_all(&state.db)
    .await?;

    let spent = |summary: &SweepSummary| {
        shutting_down(shutdown_rx)
            || start.elapsed().as_secs() >= MAX_MEMBER_POLL_TIME_SECS
            || summary.members_polled + summary.members_failed >= MAX_MEMBER_POLLS_PER_SWEEP
            || engine.total_bytes_processed() >= MAX_BYTES_PER_SWEEP
    };
    for space in spaces {
        if spent(summary) {
            break;
        }
        // The listing pass obtains credentials. Without one, or after a host
        // rejected it, leave the Space until the next sweep.
        let Some(cred) = state.credential_store.get(&space).await else {
            continue;
        };
        let pending = members_to_poll(state, &space).await?;
        if pending.is_empty() {
            continue;
        }
        *state.listing_resume.member_space() = space.clone();

        for member in pending {
            if spent(summary) {
                break;
            }
            state
                .listing_resume
                .member_dids()
                .insert(space.clone(), member.clone());
            let repo = (space.clone(), member.clone());
            if synced.contains(&repo) {
                continue;
            }
            // Read a moment ago for what another member answered.
            let read = engine
                .read_as_targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&repo);
            if read {
                summary.members_polled += 1;
                continue;
            }
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(MEMBER_POLL_TIMEOUT_SECS),
                engine.sync_repo(&space, &member),
            )
            .await;
            match result {
                Ok(Ok(_)) => summary.members_polled += 1,
                Ok(Err(error)) => {
                    summary.members_failed += 1;
                    if crate::access::evict_rejected_credential(
                        &state.credential_store,
                        &space,
                        &cred.token,
                        &error,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(_) => summary.members_failed += 1,
            }
        }
    }

    let recipients = engine.member_poll.take().map(|poll| {
        poll.recipients
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    engine
        .push_activity(recipients.unwrap_or_default().into_iter().collect())
        .await;
    Ok(())
}

/// The next writing members of `space` to poll, in DID order from the cursor
/// and wrapping round. Empty also when the member list is stale and cannot be
/// refreshed, so that a removed member is not polled.
async fn members_to_poll(state: &AppState, space: &str) -> Result<Vec<String>, AppError> {
    let after = state
        .listing_resume
        .member_dids()
        .get(space)
        .cloned()
        .unwrap_or_default();
    let authority = extract_authority_did(space)?;
    let select = || {
        sqlx::query_scalar::<_, String>(
            "SELECT member_did FROM circle_member_cache              WHERE space_uri = $1 AND can_write = true AND member_did <> $2                AND member_did NOT IN (SELECT did FROM circle_inactive_dids)              ORDER BY (member_did <= $3), member_did LIMIT $4",
        )
        .bind(space)
        .bind(&authority)
        .bind(&after)
        .bind(MAX_MEMBER_POLLS_PER_SPACE as i64)
        .fetch_all(&state.db)
    };
    let members = select().await?;
    if members.is_empty() {
        return Ok(members);
    }
    let fresh: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM circle_member_cache_meta meta          JOIN circles c ON c.space_uri = meta.space_uri AND c.access_epoch = meta.access_epoch          WHERE meta.space_uri = $1 AND meta.app_access_granted = true            AND meta.last_refreshed_at > now() - INTERVAL '120 seconds')",
    )
    .bind(space)
    .fetch_one(&state.db)
    .await?;
    if fresh {
        return Ok(members);
    }
    let refreshed = tokio::time::timeout(
        std::time::Duration::from_secs(MEMBER_POLL_TIMEOUT_SECS),
        crate::access::refresh_member_cache_unless_backing_off(state, space),
    )
    .await;
    if !matches!(refreshed, Ok(Ok(_))) {
        return Ok(Vec::new());
    }
    Ok(select().await?)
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
                                members_polled = summary.members_polled,
                                members_failed = summary.members_failed,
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
                    &mut HashSet::new(),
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

#[cfg(test)]
mod push_tests;
