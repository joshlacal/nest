//! The service's half of a Circle story's key.
//!
//! A story opens only with two halves. Members receive one half inside the
//! encrypted story. This service holds the other, gives it to current members
//! while the story runs, and destroys it when the story ends or is deleted. The
//! service never sees the members' half, so it can't open a story either.
//!
//! Nightly database backups are kept for weeks, so a half never enters the
//! database. Each half is a small file in a private directory, and the database
//! row only names it. Once the file is gone, no backup brings the half back.
//!
//! The directory must never be backed up. The best place is a directory in
//! memory (tmpfs), since overwriting a file on an SSD may leave the old bytes
//! behind. A lost file ends its story early and does no other harm.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use futures_util::StreamExt;
use petrel_core::{Nsid, RecordKey};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::access::{
    check_member_access, ensure_space_credential_from_parts, evict_rejected_credential,
    extract_authority_did, is_space_deleted, resolve_pds_endpoint, ActiveSpaceCredential,
    CredentialStore,
};
use crate::config::AppState;
use crate::error::AppError;
use crate::validator::ENCRYPTED_SPACE_TYPE;

/// The collection of story records.
pub const STORY_COLLECTION: &str = "blue.catbird.circle.story";

/// Names the directory for the halves. Unset, no half can be stored.
pub const DIR_VAR: &str = "CIRCLE_STORY_HALVES_DIR";

/// How often ended and deleted halves are destroyed.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// How long the database may hold up each step of a sweep. It gives up a
/// statement itself first, so that none is left running.
const SWEEP_DB_TIMEOUT: Duration = Duration::from_secs(30);
const SWEEP_STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = '20s'";

/// How long a store may take once it makes its file. Slower ones fail.
const STORE_TIMEOUT: Duration = Duration::from_secs(60);

/// A file without a row may belong to a store that is still running. After this
/// long it doesn't.
const STORE_GRACE: Duration = Duration::from_secs(120);

/// The longest a story may last: 24 hours.
pub(crate) const MAX_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;

/// How far a story's start may lie ahead of this server's clock.
const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// Stories an owner can have at once, counting those deleted before their end.
/// Stores that run at the same time for different Circles can pass it by a few.
const MAX_RUNNING_PER_OWNER: i64 = 100;

/// How often the owners' servers are asked whether their stories still exist.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(120);

/// How long a shutdown waits for credentials that are being obtained, which may
/// renew a sign-in.
const RENEWALS_TIMEOUT: Duration = Duration::from_secs(20);

/// An owner has 10 minutes to publish a story after handing over its half. If
/// the owner's server still lacks it this long after that moment, the story was
/// deleted before we saw it. The minutes in between are to spare.
const UNPUBLISHED_FOR: Duration = Duration::from_secs(15 * 60);

// Shared with catbird-mls (src/circles/story.rs).
const CONTEXT_LABEL: &[u8] = b"catbird.circle.story.context.v1";
const COMMITMENT_LABEL: &[u8] = b"catbird.circle.story.service-half.v1";

/// 32 secret bytes, wiped from memory when dropped and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Half(Zeroizing<[u8; 32]>);

impl Half {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Half {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Half(..)")
    }
}

/// What the owner says about a story when handing over its half.
#[derive(Clone, Debug)]
pub struct StoryFacts {
    pub space_uri: String,
    /// Where the story's record will live: `at://<owner>/<collection>/<rkey>`.
    pub story_uri: String,
    /// UTC with milliseconds, as `2026-12-24T12:00:00.000Z`. No other spelling
    /// is accepted.
    pub created_at: String,
    /// Same form, at most a day after `created_at`.
    pub expires_at: String,
    /// Head of the owner's mailbox epoch that signs the story.
    pub author_epoch_head: [u8; 32],
    /// The commitment to the half that the owner signs in the story.
    pub commitment: [u8; 32],
}

/// Keeps halves until their stories end.
#[derive(Clone)]
pub struct StoryHalves {
    db: PgPool,
    files: Arc<Files>,
}

impl StoryHalves {
    /// Makes the directory if it's missing. Refuses one that another account
    /// owns or can use, or that can't be written to.
    pub fn new(db: PgPool, dir: impl Into<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            db,
            files: Arc::new(Files::open(dir.into())?),
        })
    }

    /// `None` when [`DIR_VAR`] is unset or empty.
    pub fn from_env(db: PgPool) -> anyhow::Result<Option<Self>> {
        Self::from_setting(db, std::env::var_os(DIR_VAR))
    }

    fn from_setting(db: PgPool, dir: Option<OsString>) -> anyhow::Result<Option<Self>> {
        match dir.filter(|dir| !dir.is_empty()) {
            None => Ok(None),
            Some(dir) => Self::new(db, dir)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{DIR_VAR}: {e}")),
        }
    }

    /// Takes a half from `caller`, the signed-in owner of the Circle, before the
    /// story is published. Sending the same half again is fine, and is what to do
    /// when an answer was lost. The owner should publish within 10 minutes,
    /// or send it again, since a half without a story is destroyed.
    ///
    /// The story itself isn't here yet, so only the half is checked against the
    /// commitment. Readers check that the owner signed that commitment.
    pub async fn store(
        &self,
        state: &AppState,
        caller: &str,
        story: &StoryFacts,
        half: &Half,
    ) -> Result<(), AppError> {
        let ends_at = validate(story, caller, Utc::now())?;
        check_member_access(state, &story.space_uri, caller).await?;

        let mut tx = self.db.begin().await?;
        // The lock makes stores for one Circle take turns, and makes a deletion
        // or revocation of the Circle wait for this store, or the other way round.
        let circle_id: String = sqlx::query_scalar(
            "SELECT circle_id FROM circles \
             WHERE space_uri = $1 AND authority_did = $2 AND space_type = $3 \
               AND deleted_at IS NULL AND app_access_granted \
             FOR NO KEY UPDATE",
        )
        .bind(&story.space_uri)
        .bind(caller)
        .bind(ENCRYPTED_SPACE_TYPE)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| invalid("Stories need an encrypted Circle"))?;
        let context = story_context(&circle_id, caller, story);
        if commitment(&context, half) != story.commitment {
            return Err(invalid("The half does not match the story"));
        }

        let used = || AppError::Conflict("This story address was used".into());
        let existing: Option<(String, DateTime<Utc>, Option<Uuid>)> = sqlx::query_as(
            "SELECT space_uri, ends_at, file_id FROM circle_story_halves WHERE story_uri = $1",
        )
        .bind(&story.story_uri)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((space, ends, file_id)) = existing {
            let file_id = file_id.ok_or_else(used)?;
            if (space.as_str(), ends) != (story.space_uri.as_str(), ends_at)
                || self.read(ends_at, file_id).await?.as_ref() != Some(half)
            {
                return Err(used());
            }
            // The owner's time to publish starts over, unless the half is gone
            // since the lines above.
            let renewed = sqlx::query(
                "UPDATE circle_story_halves SET stored_at = clock_timestamp() \
                 WHERE story_uri = $1 AND file_id = $2",
            )
            .bind(&story.story_uri)
            .bind(file_id)
            .execute(&mut *tx)
            .await?;
            if renewed.rows_affected() == 0 {
                return Err(used());
            }
            tx.commit().await?;
            return Ok(());
        }

        let running: i64 =
            sqlx::query_scalar("SELECT count(*) FROM circle_story_halves WHERE owner_did = $1")
                .bind(caller)
                .fetch_one(&mut *tx)
                .await?;
        if running >= MAX_RUNNING_PER_OWNER {
            return Err(AppError::TooManyRequests(
                "Too many stories are running".into(),
            ));
        }

        // If anything below fails, the sweep finds a file without a row.
        let write = async {
            let (files, file_id, copy) = (self.files.clone(), Uuid::new_v4(), half.clone());
            blocking(move || files.create(ends_at, file_id, &copy)).await?;
            let inserted = sqlx::query(
                "INSERT INTO circle_story_halves \
                     (story_uri, space_uri, owner_did, ends_at, file_id) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (story_uri) DO NOTHING",
            )
            .bind(&story.story_uri)
            .bind(&story.space_uri)
            .bind(caller)
            .bind(ends_at)
            .bind(file_id)
            .execute(&mut *tx)
            .await?;
            // Another Circle of the same owner took the address just now.
            if inserted.rows_affected() == 0 {
                return Err(used());
            }
            tx.commit().await?;
            Ok(())
        };
        // After STORE_GRACE the file may be gone, so success must come before.
        tokio::time::timeout(STORE_TIMEOUT, write)
            .await
            .unwrap_or_else(|_| {
                Err(AppError::Internal(
                    "Storing a story half took too long".into(),
                ))
            })
    }

    /// Gives the half to `caller`, a signed-in current member, while the story
    /// runs. A response that carries it must be marked `no-store`.
    pub async fn fetch(
        &self,
        state: &AppState,
        caller: &str,
        space_uri: &str,
        story_uri: &str,
    ) -> Result<Half, AppError> {
        check_member_access(state, space_uri, caller).await?;
        // One answer for never, deleted, ended and lost: the story is gone.
        let gone = || AppError::NotFound("Story not found".into());
        let (ends_at, file_id): (DateTime<Utc>, Uuid) = sqlx::query_as(
            "SELECT h.ends_at, h.file_id \
             FROM circle_story_halves h JOIN circles c USING (space_uri) \
             WHERE h.story_uri = $1 AND h.space_uri = $2 AND h.file_id IS NOT NULL \
               AND c.deleted_at IS NULL AND c.app_access_granted",
        )
        .bind(story_uri)
        .bind(space_uri)
        .fetch_optional(&self.db)
        .await?
        .ok_or_else(gone)?;
        let half = self.read(ends_at, file_id).await?.ok_or_else(gone)?;
        // The checks above can take a while, so the clock comes last.
        if ends_at <= Utc::now() {
            return Err(gone());
        }
        Ok(half)
    }

    /// Destroys a half at the request of `caller`, the signed-in owner, who
    /// deletes the story. It succeeds too when there is nothing to destroy, so
    /// call it only once [`Self::store`] has answered: a store that is still
    /// running can finish after this and keep its half. If the answer was lost,
    /// store the half again first. A half whose story was never published opens
    /// nothing, since nobody has the other half.
    pub async fn destroy(
        &self,
        caller: &str,
        space_uri: &str,
        story_uri: &str,
    ) -> Result<(), AppError> {
        let file: Option<(DateTime<Utc>, Uuid)> = sqlx::query_as(
            "WITH old AS ( \
                 SELECT story_uri, ends_at, file_id FROM circle_story_halves \
                 WHERE story_uri = $1 AND space_uri = $2 AND owner_did = $3 \
                   AND file_id IS NOT NULL FOR UPDATE \
             ) \
             UPDATE circle_story_halves h SET file_id = NULL FROM old \
             WHERE h.story_uri = old.story_uri RETURNING old.ends_at, old.file_id",
        )
        .bind(story_uri)
        .bind(space_uri)
        .bind(caller)
        .fetch_optional(&self.db)
        .await?;
        if let Some((ends_at, file_id)) = file {
            // On failure the next sweep tries again.
            let files = self.files.clone();
            blocking(move || wipe(&files.path(ends_at, file_id))).await?;
        }
        Ok(())
    }

    /// Which of these halves are still there. A lost file ends its story early.
    pub(crate) async fn held(
        &self,
        halves: Vec<(DateTime<Utc>, Uuid)>,
    ) -> Result<Vec<bool>, AppError> {
        let files = self.files.clone();
        blocking(move || {
            halves
                .into_iter()
                .map(|(ends_at, id)| files.path(ends_at, id).try_exists())
                .collect()
        })
        .await
    }

    /// `None` when the half was destroyed or lost.
    async fn read(&self, ends_at: DateTime<Utc>, file_id: Uuid) -> Result<Option<Half>, AppError> {
        let files = self.files.clone();
        blocking(move || read_half(&files.path(ends_at, file_id))).await
    }
}

/// Runs file work where waiting for the disk holds nothing else up.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, AppError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
        .map_err(|e| AppError::Internal(format!("Story half storage failed: {e}")))
}

// The functions below take halves out of reach by clearing or removing their
// rows, most of them inside the caller's transaction. The next sweep destroys
// the files. A cleared row stays until its story ends, so that a used address
// can't be used again. To avoid deadlocks, callers do this before they lock
// anything but the Circle's own row.
//
// Each is one statement that locks its rows in address order. Two of them that
// meet then wait for each other instead of deadlocking.

/// Every half of one Circle.
pub async fn destroy_for_space(db: &mut PgConnection, space_uri: &str) -> sqlx::Result<()> {
    sqlx::query(
        "WITH locked AS ( \
             SELECT story_uri FROM circle_story_halves \
             WHERE space_uri = $1 ORDER BY story_uri FOR UPDATE \
         ) \
         UPDATE circle_story_halves h SET file_id = NULL \
         FROM locked WHERE h.story_uri = locked.story_uri",
    )
    .bind(space_uri)
    .execute(db)
    .await?;
    Ok(())
}

/// Every row of an account that was deleted.
pub async fn delete_for_owner(db: &PgPool, owner: &str) -> sqlx::Result<()> {
    sqlx::query(
        "WITH locked AS ( \
             SELECT story_uri FROM circle_story_halves \
             WHERE owner_did = $1 ORDER BY story_uri FOR UPDATE \
         ) \
         DELETE FROM circle_story_halves h USING locked WHERE h.story_uri = locked.story_uri",
    )
    .bind(owner)
    .execute(db)
    .await?;
    Ok(())
}

/// Notes that a story's record was seen, so that its absence later means that
/// it was deleted.
pub(crate) async fn mark_published(
    db: &PgPool,
    owner: &str,
    space_uri: &str,
    story_uri: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE circle_story_halves SET published = true \
         WHERE story_uri = $1 AND space_uri = $2 AND owner_did = $3 AND NOT published",
    )
    .bind(story_uri)
    .bind(space_uri)
    .bind(owner)
    .execute(db)
    .await?;
    Ok(())
}

/// Destroys the halves of ended and deleted stories. Ended files go first and
/// need no database. A failure in one step doesn't keep the others from running.
pub async fn sweep(
    db: &PgPool,
    halves: Option<&StoryHalves>,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let ended = match halves.map(|halves| halves.files.clone()) {
        None => Ok(()),
        Some(files) => {
            blocking(move || files.wipe_where(|file| file.ends_ms <= now.timestamp_millis())).await
        }
    };
    // Rows that something else holds wait for the next sweep.
    let rows = in_time(async {
        let mut tx = db.begin().await?;
        sqlx::query(SWEEP_STATEMENT_TIMEOUT)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM circle_story_halves WHERE story_uri IN ( \
                 SELECT story_uri FROM circle_story_halves \
                 WHERE ends_at <= $1 FOR UPDATE SKIP LOCKED \
             )",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    })
    .await;
    let unused = match halves {
        None => Ok(()),
        Some(halves) => in_time(wipe_files_without_row(db, halves.files.clone())).await,
    };
    let failed: Vec<String> = [ended.map_err(Into::into), rows, unused]
        .into_iter()
        .filter_map(|step| step.err().map(|e| e.to_string()))
        .collect();
    anyhow::ensure!(failed.is_empty(), failed.join("; "));
    Ok(())
}

async fn in_time<T>(step: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    tokio::time::timeout(SWEEP_DB_TIMEOUT, step)
        .await
        .map_err(|_| anyhow::anyhow!("the database took too long"))?
}

/// Destroys files that no story of a live Circle names. With an empty or older
/// database that is every file, or every newer one: those stories end early.
async fn wipe_files_without_row(db: &PgPool, files: Arc<Files>) -> anyhow::Result<()> {
    let found = {
        let files = files.clone();
        blocking(move || files.list()).await?
    };
    let old: Vec<Uuid> = found
        .iter()
        .filter(|file| file.age > STORE_GRACE)
        .map(|file| file.id)
        .collect();
    if old.is_empty() {
        return Ok(());
    }
    let mut tx = db.begin().await?;
    sqlx::query(SWEEP_STATEMENT_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    let used: Vec<Uuid> = sqlx::query_scalar(
        "SELECT h.file_id FROM circle_story_halves h JOIN circles c USING (space_uri) \
         WHERE h.file_id = ANY($1) AND c.deleted_at IS NULL AND c.app_access_granted",
    )
    .bind(&old)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut unused: HashSet<Uuid> = old.into_iter().collect();
    for id in used {
        unused.remove(&id);
    }
    if !unused.is_empty() {
        blocking(move || files.wipe_where(|file| unused.contains(&file.id))).await?;
    }
    Ok(())
}

/// Runs [`sweep`] at once and then on a repeating interval, until shutdown.
pub fn spawn_sweep_task(
    db: PgPool,
    halves: Option<StoryHalves>,
    interval: Duration,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
) {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval);
        loop {
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("Story half sweep shutting down");
                        break;
                    }
                }
                _ = interval.tick() => {
                    if let Err(e) = sweep(&db, halves.as_ref(), Utc::now()).await {
                        tracing::error!(error = %e, "Some story halves were not destroyed yet");
                    }
                }
            }
        }
    });
    (handle, shutdown_tx)
}

struct RunningStory {
    story_uri: String,
    space_uri: String,
    owner: String,
    file_id: Uuid,
    published: bool,
}

/// Stories that a check doesn't reach within these wait for the next one.
#[derive(Clone, Copy, Debug)]
pub struct CheckLimits {
    /// How many owners' servers are asked at once.
    pub owners_at_once: usize,
    /// How long one owner may take.
    pub per_owner: Duration,
    /// How long the whole check may take.
    pub total: Duration,
}

impl Default for CheckLimits {
    fn default() -> Self {
        Self {
            owners_at_once: 32,
            per_owner: Duration::from_secs(30),
            total: Duration::from_secs(120),
        }
    }
}

/// Asks each owner's server whether the owner's stories still exist, and puts
/// the halves of deleted ones out of reach. Only that server's clear answer that
/// a record is missing counts. After any other answer, or none, the half stays
/// until a later check or the story's end.
///
/// Members and other owners must not be able to hold this up. So it uses neither
/// the credentials that their requests use nor the lock and the failures of those,
/// and the owners take turns.
pub struct StoryChecks {
    state: AppState,
    limits: CheckLimits,
    /// Used for checks only. A member can have the shared one thrown away.
    credentials: Arc<CredentialStore>,
    turns: Mutex<Turns>,
    /// Held for reading while a credential is obtained.
    renewals: Arc<RwLock<()>>,
}

impl StoryChecks {
    pub fn new(state: AppState) -> Self {
        Self::with_limits(state, CheckLimits::default())
    }

    pub fn with_limits(state: AppState, limits: CheckLimits) -> Self {
        Self {
            state,
            limits,
            credentials: Arc::default(),
            turns: Mutex::default(),
            renewals: Arc::default(),
        }
    }

    /// Checks all running stories once. Returns how many of them could not be checked.
    pub async fn run(&self) -> anyhow::Result<usize> {
        let mut owners: HashMap<String, Vec<RunningStory>> = HashMap::new();
        for story in in_time(running_stories(&self.state.db)).await? {
            owners.entry(story.owner.clone()).or_default().push(story);
        }
        let order = self.turns().order(&owners);
        let mut owners: Vec<_> = owners.into_iter().collect();
        owners.sort_by_key(|(owner, _)| order[owner]);
        let total: usize = owners.iter().map(|(_, stories)| stories.len()).sum();
        let answered = AtomicUsize::new(0);
        let checks = futures_util::stream::iter(owners).for_each_concurrent(
            self.limits.owners_at_once,
            |(owner, stories)| {
                let answered = &answered;
                async move {
                    self.turns().take(&owner);
                    let stories = self.check_owner(&stories, answered);
                    let _ = tokio::time::timeout(self.limits.per_owner, stories).await;
                }
            },
        );
        let _ = tokio::time::timeout(self.limits.total, checks).await;
        let unanswered = total - answered.into_inner();
        if unanswered > 0 {
            tracing::warn!(unanswered, "Some stories could not be checked");
        }
        Ok(unanswered)
    }

    fn turns(&self) -> MutexGuard<'_, Turns> {
        self.turns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn check_owner(&self, stories: &[RunningStory], answered: &AtomicUsize) {
        // Once is enough for a Circle whose credential can't be obtained.
        let mut unreadable = HashSet::new();
        for story in stories {
            if unreadable.contains(&story.space_uri) {
                continue;
            }
            let result = match self.credential(story).await {
                Ok(credential) => self.check_story(story, &credential).await,
                Err(error) => {
                    unreadable.insert(&story.space_uri);
                    Err(error)
                }
            };
            match result {
                Ok(()) => {
                    answered.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) => tracing::debug!(%error, "A story could not be checked"),
            }
        }
    }

    async fn check_story(
        &self,
        story: &RunningStory,
        credential: &ActiveSpaceCredential,
    ) -> anyhow::Result<()> {
        let (collection, rkey) = story
            .story_uri
            .strip_prefix("at://")
            .and_then(|rest| rest.strip_prefix(story.owner.as_str()))
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|rest| rest.split_once('/'))
            .ok_or_else(|| anyhow::anyhow!("the story has no valid address"))?;
        let server = self.server(&story.owner).await?;
        let found = self
            .state
            .space_client
            .get_record(
                &server,
                &story.space_uri,
                &story.owner,
                collection,
                rkey,
                &credential.token,
                &credential.signing_key,
            )
            .await;
        match found {
            Ok(_) => note_published(&self.state.db, story).await?,
            Err(AppError::NotFound(what)) if what == "RecordNotFound" || what == "RepoNotFound" => {
                // An owner who moved away leaves a server without the record. We
                // may have remembered that server from before the move.
                self.state.did_resolver.invalidate_cached(&story.owner);
                anyhow::ensure!(
                    self.server(&story.owner).await? == server,
                    "the owner moved to another server"
                );
                note_missing(&self.state.db, story).await?
            }
            Err(error) => {
                evict_rejected_credential(
                    &self.credentials,
                    &story.space_uri,
                    &credential.token,
                    &error,
                )
                .await;
                return Err(error.into());
            }
        }
        Ok(())
    }

    async fn server(&self, owner: &str) -> Result<String, AppError> {
        let document = self.state.did_resolver.resolve(owner).await;
        let (server, _) = resolve_pds_endpoint(&document.map_err(AppError::Unauthorized)?, owner)?;
        Ok(server)
    }

    /// The credential to read the story's Circle, obtained if there is none.
    async fn credential(&self, story: &RunningStory) -> anyhow::Result<ActiveSpaceCredential> {
        if let Some(credential) = self.credentials.get(&story.space_uri).await {
            return Ok(credential);
        }
        // The server that an owner left may say that the Circle was deleted.
        self.state.did_resolver.invalidate_cached(&story.owner);
        let renewal = self.renewals.clone().read_owned().await;
        let (state, credentials) = (self.state.clone(), self.credentials.clone());
        let (space, owner) = (story.space_uri.clone(), story.owner.clone());
        // In a task of its own: giving up while a sign-in is being renewed could
        // lose the new one.
        let result = tokio::spawn(async move {
            let _renewal = renewal;
            let result = ensure_space_credential_from_parts(
                &state.db,
                &state.space_client,
                &credentials,
                &state.did_resolver,
                &state.oauth_service,
                &state.http_client,
                &space,
                // Notifications are up to the syncs.
                None,
                Some(&owner),
            )
            .await;
            if result.as_ref().is_err_and(is_space_deleted) {
                state.credential_store.remove(&space).await;
            }
            result
        })
        .await?;
        Ok(result?)
    }

    /// Waits a while for credentials that are being obtained.
    async fn finish_renewals(&self) {
        if tokio::time::timeout(RENEWALS_TIMEOUT, self.renewals.write())
            .await
            .is_err()
        {
            tracing::warn!("A credential was still being obtained at shutdown");
        }
    }
}

/// The order in which owners are checked. One who was checked, or is new, goes to
/// the end, so none can keep another from ever being reached.
#[derive(Default)]
struct Turns {
    last: u64,
    owners: HashMap<String, u64>,
}

impl Turns {
    /// The places of these owners. All others are forgotten.
    fn order(&mut self, running: &HashMap<String, Vec<RunningStory>>) -> HashMap<String, u64> {
        self.owners.retain(|owner, _| running.contains_key(owner));
        for owner in running.keys() {
            if !self.owners.contains_key(owner) {
                self.take(owner);
            }
        }
        self.owners.clone()
    }

    fn take(&mut self, owner: &str) {
        self.last += 1;
        self.owners.insert(owner.to_owned(), self.last);
    }
}

async fn running_stories(db: &PgPool) -> anyhow::Result<Vec<RunningStory>> {
    let mut tx = db.begin().await?;
    sqlx::query(SWEEP_STATEMENT_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    // In random order, so that slow ones don't always keep the same ones waiting.
    let rows: Vec<(String, String, String, Uuid, bool)> = sqlx::query_as(
        "SELECT h.story_uri, h.space_uri, h.owner_did, h.file_id, h.published \
         FROM circle_story_halves h JOIN circles c USING (space_uri) \
         WHERE h.file_id IS NOT NULL AND h.ends_at > now() \
           AND c.deleted_at IS NULL AND c.app_access_granted \
         ORDER BY random()",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(
            |(story_uri, space_uri, owner, file_id, published)| RunningStory {
                story_uri,
                space_uri,
                owner,
                file_id,
                published,
            },
        )
        .collect())
}

async fn note_published(db: &PgPool, story: &RunningStory) -> sqlx::Result<()> {
    if story.published {
        return Ok(());
    }
    let mut tx = db.begin().await?;
    sqlx::query(SWEEP_STATEMENT_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE circle_story_halves SET published = true WHERE story_uri = $1 AND file_id = $2",
    )
    .bind(&story.story_uri)
    .bind(story.file_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// A story that was seen before the question was deleted. One that was never
/// seen may only be late, so it gets its time. If it was seen since the question,
/// the answer is out of date.
async fn note_missing(db: &PgPool, story: &RunningStory) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(SWEEP_STATEMENT_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE circle_story_halves SET file_id = NULL \
         WHERE story_uri = $1 AND file_id = $2 \
           AND ($3 OR (NOT published AND stored_at < now() - make_interval(secs => $4)))",
    )
    .bind(&story.story_uri)
    .bind(story.file_id)
    .bind(story.published)
    .bind(UNPUBLISHED_FOR.as_secs_f64())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Runs the checks at once and then on a repeating interval, until shutdown,
/// which also ends a check that is running.
pub fn spawn_check_task(
    checks: StoryChecks,
    interval: Duration,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
) {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let run = async {
            loop {
                interval.tick().await;
                if let Err(error) = checks.run().await {
                    tracing::error!(%error, "The stories could not be checked");
                }
            }
        };
        tokio::select! {
            // Also when the sender is gone.
            _ = shutdown_rx.wait_for(|stop| *stop) => {
                tracing::info!("Story check shutting down");
            }
            () = run => {}
        }
        checks.finish_renewals().await;
    });
    (handle, shutdown_tx)
}

/// The directory of halves. Each file is named `<end in Unix ms>.<id>.half`, so
/// that ended files can be found without the database.
struct Files {
    dir: PathBuf,
}

struct Found {
    path: PathBuf,
    ends_ms: i64,
    id: Uuid,
    /// Zero if the clock says that the file is from the future.
    age: Duration,
}

impl Files {
    fn open(dir: PathBuf) -> io::Result<Self> {
        if !dir.is_absolute() {
            return Err(io::Error::other("the path must be absolute"));
        }
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let meta = fs::metadata(&dir)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other(
                "must be a directory that only this service's account can use (mode 0700)",
            ));
        }
        // Writing a file shows that writing works, and which account we are.
        let probe = dir.join(format!("{}.probe", Uuid::new_v4()));
        let us = new_file(&probe)?.metadata()?.uid();
        fs::remove_file(&probe)?;
        if us != meta.uid() {
            return Err(io::Error::other("must belong to this service's account"));
        }
        Ok(Self { dir })
    }

    fn path(&self, ends_at: DateTime<Utc>, id: Uuid) -> PathBuf {
        self.dir
            .join(format!("{}.{id}.half", ends_at.timestamp_millis()))
    }

    fn create(&self, ends_at: DateTime<Utc>, id: Uuid, half: &Half) -> io::Result<()> {
        let mut file = new_file(&self.path(ends_at, id))?;
        file.write_all(half.expose())?;
        file.sync_all()?;
        self.sync()
    }

    /// The files that are ours. Others are left alone.
    fn list(&self) -> io::Result<Vec<Found>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let Some((ends_ms, id)) = parse_name(&path) else {
                continue;
            };
            // A file that goes away meanwhile is no error.
            let age = fs::symlink_metadata(&path)
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|time| time.elapsed().ok())
                .unwrap_or_default();
            found.push(Found {
                path,
                ends_ms,
                id,
                age,
            });
        }
        Ok(found)
    }

    /// Goes through every file even when one fails, and returns the last error.
    fn wipe_where(&self, pick: impl Fn(&Found) -> bool) -> io::Result<()> {
        let mut result = Ok(());
        let mut changed = false;
        for file in self.list()?.iter().filter(|file| pick(file)) {
            changed = true;
            result = wipe(&file.path).and(result);
        }
        if changed {
            result = self.sync().and(result);
        }
        result
    }

    /// Makes added and removed names survive a crash.
    fn sync(&self) -> io::Result<()> {
        File::open(&self.dir)?.sync_all()
    }
}

fn parse_name(path: &Path) -> Option<(i64, Uuid)> {
    let name = path.file_name()?.to_str()?.strip_suffix(".half")?;
    let (ends_ms, id) = name.split_once('.')?;
    Some((ends_ms.parse().ok()?, id.parse().ok()?))
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn read_half(path: &Path) -> io::Result<Option<Half>> {
    let mut file = match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let mut half = Half::new([0; 32]);
    file.read_exact(half.0.as_mut_slice())?;
    // Zeros mean that the file is being wiped.
    Ok(Some(half).filter(|half| half.expose() != &[0; 32]))
}

fn wipe(path: &Path) -> io::Result<()> {
    let overwritten = OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(&[0; 32])?;
            file.sync_all()
        });
    match fs::remove_file(path).and(overwritten) {
        // The owner's deletion and the sweep can meet.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn invalid(what: &str) -> AppError {
    AppError::InvalidRequest(what.into())
}

/// Checks what doesn't need the database and returns when the story ends.
fn validate(
    story: &StoryFacts,
    owner: &str,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, AppError> {
    if extract_authority_did(&story.space_uri)? != owner {
        return Err(AppError::Forbidden(
            "Only the Circle's owner can post a story".into(),
        ));
    }
    let names_one_record = story
        .story_uri
        .strip_prefix("at://")
        .and_then(|rest| rest.strip_prefix(owner))
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(collection, rkey)| {
            // The domain in a collection's name also has a lowercase twin. With
            // one spelling, it always names the record that the check asks about.
            let domain = collection.rsplit_once('.').map_or("", |(domain, _)| domain);
            Nsid::parse(collection).is_ok()
                && !domain.contains(|c: char| c.is_ascii_uppercase())
                && RecordKey::parse(rkey).is_ok()
        });
    if !names_one_record {
        return Err(invalid("The story must be a record of the Circle's owner"));
    }
    let (starts, ends) = (
        story_time(&story.created_at)?,
        story_time(&story.expires_at)?,
    );
    let (starts_ms, ends_ms) = (starts.timestamp_millis(), ends.timestamp_millis());
    if !(1..=MAX_LIFETIME_MS).contains(&(ends_ms - starts_ms)) {
        return Err(invalid("A story must end within a day of its start"));
    }
    if starts_ms > now.timestamp_millis() + MAX_CLOCK_SKEW_MS {
        return Err(invalid("The story starts in the future"));
    }
    if ends <= now {
        return Err(invalid("The story has ended"));
    }
    Ok(ends)
}

fn story_time(text: &str) -> Result<DateTime<Utc>, AppError> {
    parse_time(text).ok_or_else(|| invalid("Story times must be UTC with milliseconds"))
}

/// Accepts the one spelling that a moment has in a story.
pub(crate) fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        // Through milliseconds, so that a leap second can't keep its spelling.
        .and_then(|time| DateTime::from_timestamp_millis(time.timestamp_millis()))
        .filter(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true) == text)
}

/// Every field with its length in front, so no two lists read alike.
fn frame(label: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in std::iter::once(&label).chain(fields) {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn story_context(circle_id: &str, owner: &str, story: &StoryFacts) -> [u8; 32] {
    Sha256::digest(frame(
        CONTEXT_LABEL,
        &[
            circle_id.as_bytes(),
            story.space_uri.as_bytes(),
            story.story_uri.as_bytes(),
            owner.as_bytes(),
            story.created_at.as_bytes(),
            story.expires_at.as_bytes(),
            &story.author_epoch_head,
        ],
    ))
    .into()
}

fn commitment(context: &[u8; 32], half: &Half) -> [u8; 32] {
    let framed = Zeroizing::new(frame(COMMITMENT_LABEL, &[context, half.expose()]));
    Sha256::digest(framed.as_slice()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private directory, removed at the end of the test.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("story-halves-{}", Uuid::new_v4()));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn at(ms: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(ms).unwrap()
    }

    fn facts() -> StoryFacts {
        StoryFacts {
            space_uri: "at:space/did:plc:owner/blue.catbird.circle.encrypted/3kcircle".into(),
            story_uri: "at://did:plc:owner/example.test.story/3kstory2222aa".into(),
            created_at: "2026-12-24T12:00:00.000Z".into(),
            expires_at: "2026-12-25T12:00:00.000Z".into(),
            author_epoch_head: [7; 32],
            commitment: [0; 32],
        }
    }

    /// The same inputs and outputs as `golden_values` in catbird-mls
    /// (src/circles/story_tests.rs). The two must always agree.
    #[tokio::test]
    async fn halves_need_a_directory_that_can_be_used() {
        let dir = Dir::new();
        let with = |setting: Option<OsString>| {
            StoryHalves::from_setting(
                PgPool::connect_lazy("postgres://127.0.0.1/unused").unwrap(),
                setting,
            )
        };
        assert!(with(None).unwrap().is_none());
        assert!(with(Some(OsString::new())).unwrap().is_none());
        assert!(with(Some(dir.0.clone().into())).unwrap().is_some());
        let refused = with(Some(dir.0.join("missing/halves").into()));
        assert!(refused.err().unwrap().to_string().starts_with(DIR_VAR));
    }

    #[test]
    fn hashes_match_the_client_library() {
        let context = story_context("3kcircleid22a", "did:plc:owner", &facts());
        assert_eq!(
            hex(&context),
            "e20bdba5fd7def86a3301fa5785667f378a688443332e7e7a1bc654a40299e15"
        );
        assert_eq!(
            hex(&commitment(&context, &Half::new([9; 32]))),
            "a2164b33f16805264f727b6bac13961f20f31ad3c653307ed5ed78884a54ecd5"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn id(number: u128) -> Uuid {
        Uuid::from_u128(number)
    }

    #[test]
    fn a_half_is_kept_in_one_private_file() {
        let dir = Dir::new();
        let files = Files::open(dir.0.clone()).unwrap();
        let path = files.path(at(5), id(1));
        assert_eq!(read_half(&path).unwrap(), None);
        let half = Half::new([3; 32]);
        files.create(at(5), id(1), &half).unwrap();
        // A file is never replaced.
        assert!(files.create(at(5), id(1), &Half::new([4; 32])).is_err());

        // This process or the next one after a restart.
        let again = Files::open(dir.0.clone()).unwrap();
        assert_eq!(
            read_half(&again.path(at(5), id(1))).unwrap().as_ref(),
            Some(&half)
        );
        assert_eq!(dir.names(), [format!("5.{}.half", id(1))]);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_picked_file_is_overwritten_and_removed() {
        let dir = Dir::new();
        let files = Files::open(dir.0.clone()).unwrap();
        for (ends_ms, number) in [(10, 1), (11, 2), (-10, 3)] {
            let half = Half::new([7; 32]);
            files.create(at(ends_ms), id(number), &half).unwrap();
        }
        // A second name for the same file shows what is left of its bytes.
        let kept = Dir::new();
        fs::hard_link(files.path(at(10), id(1)), kept.0.join("copy")).unwrap();
        let others = [
            "notes.txt".to_owned(),
            "10.half".to_owned(),
            "x.half".to_owned(),
            format!("10.{}", id(4)),
            format!("x.{}.half", id(4)),
            "10.x.half".to_owned(),
        ];
        for other in &others {
            fs::write(dir.0.join(other), "not ours").unwrap();
        }

        files.wipe_where(|file| file.ends_ms <= 10).unwrap();
        let mut left = others.to_vec();
        left.push(format!("11.{}.half", id(2)));
        left.sort();
        assert_eq!(dir.names(), left);
        assert_eq!(fs::read(kept.0.join("copy")).unwrap(), [0; 32]);
        // Wiping again finds nothing, which is fine.
        wipe(&files.path(at(10), id(1))).unwrap();
    }

    #[test]
    fn one_stuck_file_does_not_save_the_others() {
        let dir = Dir::new();
        let files = Files::open(dir.0.clone()).unwrap();
        for number in 1..=8 {
            let half = Half::new([7; 32]);
            files.create(at(1), id(number), &half).unwrap();
        }
        // Neither writing to a directory nor removing it as a file works.
        let stuck = format!("1.{}.half", id(9));
        fs::create_dir(dir.0.join(&stuck)).unwrap();
        assert!(files.wipe_where(|_| true).is_err());
        assert_eq!(dir.names(), [stuck]);
    }

    #[test]
    fn only_a_wiped_or_missing_file_means_no_half() {
        let dir = Dir::new();
        let path = dir.0.join("half");
        fs::write(&path, [0; 32]).unwrap();
        assert_eq!(read_half(&path).unwrap(), None);
        fs::write(&path, [1; 31]).unwrap();
        assert!(read_half(&path).is_err());
        assert_eq!(read_half(&dir.0.join("gone")).unwrap(), None);
        // Failing to look isn't the same as the file being gone.
        assert!(read_half(&path.join("half")).is_err());
    }

    #[test]
    fn files_know_their_age() {
        let dir = Dir::new();
        let files = Files::open(dir.0.clone()).unwrap();
        files.create(at(1), id(1), &Half::new([7; 32])).unwrap();
        assert!(files.list().unwrap()[0].age < Duration::from_secs(60));
        let set = |time| {
            let file = OpenOptions::new()
                .write(true)
                .open(files.path(at(1), id(1)))
                .unwrap();
            file.set_modified(time).unwrap();
        };
        let now = std::time::SystemTime::now();
        set(now - Duration::from_secs(600));
        assert!(files.list().unwrap()[0].age >= Duration::from_secs(600));
        set(now + Duration::from_secs(600));
        assert_eq!(files.list().unwrap()[0].age, Duration::ZERO);
    }

    #[test]
    fn the_directory_must_be_private() {
        let dir = Dir::new();
        assert!(Files::open(dir.0.clone()).is_ok());
        assert!(dir.names().is_empty());

        let made = dir.0.join("made");
        assert!(Files::open(made.clone()).is_ok());
        let mode = fs::metadata(&made).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);

        assert!(Files::open("halves".into()).is_err());
        assert!(!Path::new("halves").exists());
        assert!(Files::open(dir.0.join("missing/halves")).is_err());
        fs::write(dir.0.join("file"), "").unwrap();
        fs::set_permissions(dir.0.join("file"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Files::open(dir.0.join("file")).is_err());
        for mode in [0o710, 0o701, 0o770, 0o755] {
            fs::set_permissions(&made, fs::Permissions::from_mode(mode)).unwrap();
            assert!(Files::open(made.clone()).is_err(), "{mode:o}");
        }
    }

    #[test]
    fn a_half_is_never_printed() {
        assert_eq!(format!("{:?}", Half::new([9; 32])), "Half(..)");
    }

    fn check(change: impl FnOnce(&mut StoryFacts), now: &str) -> Result<i64, AppError> {
        let mut story = facts();
        change(&mut story);
        let now = DateTime::parse_from_rfc3339(now).unwrap().to_utc();
        validate(&story, "did:plc:owner", now).map(|ends| ends.timestamp_millis())
    }

    #[test]
    fn a_story_runs_at_most_a_day() {
        let start = "2026-12-24T12:00:00.000Z";
        let end_ms = 1_798_200_000_000;
        assert_eq!(check(|_| {}, start).unwrap(), end_ms);
        let ends = |end: &str| check(|s| s.expires_at = end.into(), start);
        assert!(ends("2026-12-24T12:00:00.001Z").is_ok());
        for end in [
            "2026-12-25T12:00:00.001Z",
            "2026-12-24T12:00:00.000Z",
            "2026-12-24T11:59:59.999Z",
        ] {
            assert!(matches!(ends(end), Err(AppError::InvalidRequest(_))));
        }
        // It may start five minutes ahead, and is refused from the moment it ends.
        assert!(check(|_| {}, "2026-12-24T11:55:00.000Z").is_ok());
        assert!(check(|_| {}, "2026-12-24T11:54:59.999Z").is_err());
        assert!(check(|_| {}, "2026-12-25T11:59:59.999Z").is_ok());
        assert!(check(|_| {}, "2026-12-25T12:00:00.000Z").is_err());
    }

    #[test]
    fn times_have_one_spelling() {
        for time in [
            "2026-12-24T12:00:00Z",
            "2026-12-24T12:00:00.00Z",
            "2026-12-24T12:00:00.0000Z",
            "2026-12-24T12:00:00.0009Z",
            "2026-12-24T12:00:00.000+00:00",
            "2026-12-24t12:00:00.000z",
            "2026-12-24 12:00:00.000Z",
            "2026-12-24T11:59:60.000Z",
            "2026-02-30T12:00:00.000Z",
            "",
        ] {
            assert!(parse_time(time).is_none(), "{time}");
        }
    }

    #[test]
    fn a_story_belongs_to_its_circles_owner() {
        let now = "2026-12-24T12:00:00.000Z";
        for uri in [
            "at://did:plc:alice/example.test.story/3kstory",
            "at://did:plc:ownerx/example.test.story/3kstory",
            "at://did:plc:owner/example.test.story",
            "at://did:plc:owner/example.test.story/",
            "at://did:plc:owner/example.test.story/a/b",
            "at://did:plc:owner/story/3kstory",
            "at://did:plc:owner//3kstory",
            "at://did:plc:owner/Example.test.story/3kstory",
            "at://did:plc:owner/example.Test.story/3kstory",
            "did:plc:owner/example.test.story/3kstory",
        ] {
            assert!(
                matches!(
                    check(|s| s.story_uri = uri.into(), now),
                    Err(AppError::InvalidRequest(_))
                ),
                "{uri}"
            );
        }
        // The last part of a collection's name may have capitals.
        let capital = "at://did:plc:owner/example.test.oneStory/3kstory";
        assert!(check(|s| s.story_uri = capital.into(), now).is_ok());
        let other = "at:space/did:plc:alice/blue.catbird.circle.encrypted/3kcircle";
        assert!(matches!(
            check(|s| s.space_uri = other.into(), now),
            Err(AppError::Forbidden(_))
        ));
    }
}
