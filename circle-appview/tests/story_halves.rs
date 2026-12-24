//! The Circle service's half of a story's key: only the owner hands it over,
//! only members get it, and nothing brings it back once the story ends.
mod support;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use support::encrypted::{self as enc, pds};
use support::encrypted::{CIRCLE_ID, ENCRYPTED_TYPE};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::rand_core::OsRng;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use circle_appview::access::ActiveSpaceCredential;
use circle_appview::config::AppState;
use circle_appview::error::{AppError, AuthReason};
use circle_appview::purge;
use circle_appview::space_client::{
    MockRecord, MockSpaceHostTransport, SpaceAppAccess, SpaceConfig, SpacePolicy,
};
use circle_appview::story_halves::{self, destroy_for_space, Half, StoryFacts, StoryHalves};

const OWNER: &str = "did:plc:alice-story";
const BOB: &str = "did:plc:bob-story";
const EVE: &str = "did:plc:eve-story";
const SPACE: &str = "at:space/did:plc:alice-story/blue.catbird.circle.encrypted/st";
const ENCRYPTED_TYPE_KEY: &str = "blue.catbird.circle.key";
/// This service indexes no such records, as it won't index stories.
const STORY: &str = "example.test.story";
/// The same owner's other Circle.
const SPACE2: &str = "at:space/did:plc:alice-story/blue.catbird.circle.encrypted/st2";

struct Setup {
    pool: PgPool,
    state: AppState,
    mock: Arc<MockSpaceHostTransport>,
    halves: StoryHalves,
    dir: PathBuf,
    now: DateTime<Utc>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What the owner's server says of a Circle that this service may read.
fn space_config(space: &str) -> SpaceConfig {
    SpaceConfig {
        authority: OWNER.into(),
        space_type: ENCRYPTED_TYPE.into(),
        skey: space.rsplit('/').next().unwrap().into(),
        app_access: SpaceAppAccess::Open,
        read_policy: SpacePolicy::MemberList,
        write_policy: SpacePolicy::MemberList,
        user_policy: None,
        name: None,
        description: None,
    }
}

async fn setup(pool: PgPool) -> Setup {
    support::healthy_identity_fixture(&pool, &[OWNER, BOB, EVE]).await;
    let config = enc::config(
        "did:web:appview.catbird.blue",
        "did:web:appview.catbird.blue#atproto_circles",
    );
    let resolver = enc::did_resolver(&config);
    for (did, services) in [
        (
            OWNER,
            vec![enc::space_host(), pds("https://pds.alice.blue")],
        ),
        (BOB, vec![pds("https://pds.bob.blue")]),
        (EVE, vec![pds("https://pds.eve.blue")]),
    ] {
        enc::register_did_doc(&resolver, did, &SigningKey::random(&mut OsRng), services);
    }
    let mock = Arc::new(MockSpaceHostTransport::new());
    let credentials = enc::credential_store(&[SPACE, SPACE2]).await;
    let state = enc::app_state(&pool, config, resolver, credentials, &mock);
    for space in [SPACE, SPACE2] {
        let members = [OWNER, BOB];
        enc::insert_circle(
            &pool,
            space,
            CIRCLE_ID,
            OWNER,
            &members,
            Some(ENCRYPTED_TYPE),
        )
        .await;
        mock.set_space_members(space, members.map(str::to_owned).to_vec());
        mock.set_space_config(space, space_config(space));
    }

    let dir = std::env::temp_dir().join(format!("story-halves-{}", uuid::Uuid::new_v4()));
    let halves = StoryHalves::new(pool.clone(), &dir).unwrap();
    let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    Setup {
        pool,
        state,
        mock,
        halves,
        dir,
        now,
    }
}

fn hash(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in std::iter::once(label.as_bytes()).chain(fields.iter().copied()) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

fn story_uri(rkey: &str) -> String {
    format!("at://{OWNER}/{STORY}/{rkey}")
}

fn half(byte: u8) -> Half {
    Half::new([byte; 32])
}

impl Setup {
    fn story(&self, rkey: &str, half: &Half) -> StoryFacts {
        self.story_in(SPACE, CIRCLE_ID, rkey, half, self.ends_at())
    }

    /// It started an hour ago.
    fn story_in(
        &self,
        space: &str,
        circle_id: &str,
        rkey: &str,
        half: &Half,
        ends_at: DateTime<Utc>,
    ) -> StoryFacts {
        let time = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Millis, true);
        let created_at = time(self.now - Duration::hours(1));
        let expires_at = time(ends_at);
        let context = hash(
            "catbird.circle.story.context.v1",
            &[
                circle_id.as_bytes(),
                space.as_bytes(),
                story_uri(rkey).as_bytes(),
                OWNER.as_bytes(),
                created_at.as_bytes(),
                expires_at.as_bytes(),
                &[7; 32],
            ],
        );
        StoryFacts {
            space_uri: space.into(),
            story_uri: story_uri(rkey),
            created_at,
            expires_at,
            author_epoch_head: [7; 32],
            commitment: hash(
                "catbird.circle.story.service-half.v1",
                &[&context, half.expose()],
            ),
        }
    }

    fn ends_at(&self) -> DateTime<Utc> {
        self.now + Duration::hours(23)
    }

    async fn store(&self, rkey: &str, byte: u8) -> Result<(), AppError> {
        self.store_as(OWNER, &self.story(rkey, &half(byte)), byte)
            .await
    }

    async fn store_as(&self, caller: &str, story: &StoryFacts, byte: u8) -> Result<(), AppError> {
        self.halves
            .store(&self.state, caller, story, &half(byte))
            .await
    }

    async fn fetch(&self, caller: &str, rkey: &str) -> Result<Half, AppError> {
        self.halves
            .fetch(&self.state, caller, SPACE, &story_uri(rkey))
            .await
    }

    async fn sweep(&self, now: DateTime<Utc>) {
        story_halves::sweep(&self.pool, Some(&self.halves), now)
            .await
            .unwrap();
    }

    fn files(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }

    /// Makes every file look as old as that, for the sweep.
    fn make_files_older(&self, seconds: u64) {
        let time = std::time::SystemTime::now() - StdDuration::from_secs(seconds);
        for path in self.files() {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(time).unwrap();
        }
    }

    /// Makes every row look as if it was stored that long ago.
    async fn make_rows_older(&self, minutes: i32) {
        sqlx::query("UPDATE circle_story_halves SET stored_at = now() - make_interval(mins => $1)")
            .bind(minutes)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// What the owner's server says about a story's record.
    fn set_record(&self, rkey: &str, answer: MockRecord) {
        self.mock
            .set_record(&record_name(SPACE, OWNER, rkey), answer);
    }

    /// How often the owner's server was asked about a story's record.
    fn record_calls(&self, rkey: &str) -> usize {
        let name = record_name(SPACE, OWNER, rkey);
        let calls = self.mock.recorded_record_calls();
        calls.iter().filter(|call| **call == name).count()
    }

    /// Runs the regular check of the owners' servers.
    async fn check(&self) {
        story_halves::check_stories(&self.state, StdDuration::from_secs(30))
            .await
            .unwrap();
    }

    /// Stores stories whose records are missing, and has the server fail on
    /// every other one.
    async fn make_check_answers_for(&self, count: usize) {
        for n in 0..count {
            let rkey = format!("s{n}");
            self.store(&rkey, 1).await.unwrap();
            self.set_record(
                &rkey,
                MockRecord::Error(if n % 2 == 0 {
                    record_missing
                } else {
                    || AppError::Internal("broken".into())
                }),
            );
        }
        self.make_rows_older(16).await;
    }

    async fn wait_until_no_files(&self) {
        let gone = async {
            while !self.files().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(StdDuration::from_secs(10), gone)
            .await
            .expect("the files should be gone");
    }

    /// Waits until that many queries on this database wait for a lock.
    async fn wait_for_blocked(&self, count: i64) {
        let blocked = async {
            loop {
                let now: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock'",
                )
                .fetch_one(&self.pool)
                .await
                .unwrap();
                if now >= count {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(StdDuration::from_secs(10), blocked)
            .await
            .expect("the queries should wait");
    }

    /// Each row and whether its half can still be read.
    async fn rows(&self) -> Vec<(String, bool)> {
        sqlx::query_as(
            "SELECT story_uri, file_id IS NOT NULL FROM circle_story_halves ORDER BY story_uri",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

macro_rules! assert_err {
    ($result:expr, $error:ident) => {
        let result = $result;
        assert!(matches!(result, Err(AppError::$error(_))), "{result:?}");
    };
}

#[sqlx::test(migrations = "./migrations")]
async fn members_get_the_half_and_others_do_not(pool: PgPool) {
    let s = setup(pool).await;
    assert_err!(s.fetch(BOB, "a").await, NotFound);
    s.store("a", 1).await.unwrap();
    s.store("b", 2).await.unwrap();
    for reader in [OWNER, BOB] {
        assert_eq!(s.fetch(reader, "a").await.unwrap(), half(1));
        assert_eq!(s.fetch(reader, "b").await.unwrap(), half(2));
    }
    assert_err!(s.fetch(EVE, "a").await, AccessRemoved);
    // A story is found only through its own Circle.
    let uri = story_uri("a");
    let elsewhere = s.halves.fetch(&s.state, BOB, SPACE2, &uri).await;
    assert_err!(elsewhere, NotFound);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_member_who_leaves_gets_nothing(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    s.fetch(BOB, "a").await.unwrap();
    s.mock.set_space_members(SPACE, vec![OWNER.into()]);
    sqlx::query(
        "UPDATE circle_member_cache_meta SET last_refreshed_at = now() - interval '1 hour'",
    )
    .execute(&s.pool)
    .await
    .unwrap();
    assert_err!(s.fetch(BOB, "a").await, AccessRemoved);
    assert_eq!(s.fetch(OWNER, "a").await.unwrap(), half(1));
}

#[sqlx::test(migrations = "./migrations")]
async fn a_story_ends_on_time_even_while_its_file_exists(pool: PgPool) {
    let s = setup(pool).await;
    let ends_at = Utc::now() + Duration::seconds(4);
    let ends_at = DateTime::from_timestamp_millis(ends_at.timestamp_millis()).unwrap();
    let story = s.story_in(SPACE, CIRCLE_ID, "a", &half(1), ends_at);
    s.store_as(OWNER, &story, 1).await.unwrap();
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));
    tokio::time::sleep((ends_at - Utc::now()).to_std().unwrap_or_default()).await;
    assert_eq!(s.files().len(), 1);
    assert_err!(s.fetch(BOB, "a").await, NotFound);
    assert_err!(s.store_as(OWNER, &story, 1).await, InvalidRequest);
}

#[sqlx::test(migrations = "./migrations")]
async fn no_backup_brings_a_half_back(pool: PgPool) {
    let s = setup(pool).await;
    for (rkey, byte) in [("ended", 1), ("deleted", 2)] {
        s.store(rkey, byte).await.unwrap();
    }
    sqlx::query("CREATE TABLE backup AS SELECT * FROM circle_story_halves")
        .execute(&s.pool)
        .await
        .unwrap();
    let restore = "INSERT INTO circle_story_halves SELECT * FROM backup \
                   ON CONFLICT (story_uri) DO UPDATE SET file_id = EXCLUDED.file_id";

    // The owner's own deletion doesn't wait for a sweep.
    let uri = story_uri("deleted");
    s.halves.destroy(OWNER, SPACE, &uri).await.unwrap();
    assert_eq!(s.files().len(), 1);
    sqlx::query(restore).execute(&s.pool).await.unwrap();
    assert_err!(s.fetch(BOB, "deleted").await, NotFound);
    assert_err!(s.store("deleted", 2).await, Conflict);
    assert_eq!(s.fetch(BOB, "ended").await.unwrap(), half(1));

    s.sweep(s.ends_at()).await;
    assert!(s.files().is_empty());
    assert!(s.rows().await.is_empty());
    sqlx::query(restore).execute(&s.pool).await.unwrap();
    // To this service's real clock the story still runs, and yet the half is gone.
    assert_err!(s.fetch(BOB, "ended").await, NotFound);
    assert_err!(s.store("ended", 1).await, Conflict);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_sweep_takes_only_what_ended(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    s.sweep(s.ends_at() - Duration::milliseconds(1)).await;
    assert_eq!(s.rows().await.len(), 1);
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));
    s.sweep(s.ends_at()).await;
    assert!(s.rows().await.is_empty());
    assert!(s.files().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_sweep_without_a_directory_still_removes_rows(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    story_halves::sweep(&s.pool, None, s.ends_at())
        .await
        .unwrap();
    assert!(s.rows().await.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn ended_files_go_while_the_database_is_stuck(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    let mut lock = s.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE circle_story_halves IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let sweep = s.sweep(s.ends_at());
    let watch = async {
        s.wait_until_no_files().await;
        lock.rollback().await.unwrap();
    };
    tokio::join!(sweep, watch);
    assert!(s.rows().await.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_failing_database_is_reported_after_ended_files_went(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    let down = s.pool.clone();
    down.close().await;
    let swept = story_halves::sweep(&down, Some(&s.halves), s.ends_at()).await;
    assert!(swept.is_err());
    assert!(s.files().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_file_without_a_row_goes_after_a_while(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    s.store("b", 2).await.unwrap();
    // As if the store of b had failed before its row was saved.
    sqlx::query("DELETE FROM circle_story_halves WHERE story_uri = $1")
        .bind(story_uri("b"))
        .execute(&s.pool)
        .await
        .unwrap();
    for (age, left) in [(0, 2), (60, 2), (125, 1)] {
        s.make_files_older(age);
        s.sweep(s.now).await;
        assert_eq!(s.files().len(), left, "{age}");
    }
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));
}

#[sqlx::test(migrations = "./migrations")]
async fn the_sweep_task_runs_at_once_and_stops_when_told(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    sqlx::query("UPDATE circle_story_halves SET ends_at = now() - interval '1 second'")
        .execute(&s.pool)
        .await
        .unwrap();
    s.make_files_older(600);
    let hour = StdDuration::from_secs(3600);
    let (task, stop) = story_halves::spawn_sweep_task(s.pool.clone(), Some(s.halves.clone()), hour);
    s.wait_until_no_files().await;
    assert!(s.rows().await.is_empty());
    stop.send(true).unwrap();
    task.await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn only_the_owner_stores_and_only_a_matching_half(pool: PgPool) {
    let s = setup(pool).await;
    let story = s.story("a", &half(1));
    for caller in [BOB, EVE] {
        assert_err!(s.store_as(caller, &story, 1).await, Forbidden);
    }
    assert_err!(s.store_as(OWNER, &story, 2).await, InvalidRequest);
    // The commitment covers each of these.
    let changes: [fn(&mut StoryFacts); 3] = [
        |story| story.author_epoch_head[0] ^= 1,
        |story| story.story_uri.push('b'),
        |story| story.commitment[31] ^= 1,
    ];
    for change in changes {
        let mut changed = story.clone();
        change(&mut changed);
        assert_err!(s.store_as(OWNER, &changed, 1).await, InvalidRequest);
    }
    let other_circle = s.story_in(SPACE, "another circle", "a", &half(1), s.ends_at());
    assert_err!(s.store_as(OWNER, &other_circle, 1).await, InvalidRequest);
    assert!(s.rows().await.is_empty());
    assert!(s.files().is_empty());
    s.store_as(OWNER, &story, 1).await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn a_story_address_is_used_once(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    s.store("a", 1).await.unwrap();
    assert_err!(s.store("a", 2).await, Conflict);
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));

    // Nobody but the owner can delete a story, and no other Circle's owner.
    let uri = story_uri("a");
    s.halves.destroy(BOB, SPACE, &uri).await.unwrap();
    s.halves.destroy(OWNER, "other", &uri).await.unwrap();
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));

    s.halves.destroy(OWNER, SPACE, &uri).await.unwrap();
    s.halves.destroy(OWNER, SPACE, &uri).await.unwrap();
    assert_err!(s.fetch(BOB, "a").await, NotFound);
    assert_err!(s.store("a", 1).await, Conflict);
    assert_eq!(s.rows().await, [(uri, false)]);
}

#[sqlx::test(migrations = "./migrations")]
async fn stories_sent_at_once_leave_one_half(pool: PgPool) {
    let s = setup(pool).await;
    let results = futures_util::future::join_all((1..=8).map(|byte| s.store("a", byte))).await;
    let won: Vec<usize> = (0..8).filter(|i| results[*i].is_ok()).collect();
    assert_eq!(won.len(), 1, "{results:?}");
    for lost in results.into_iter().filter(|result| result.is_err()) {
        assert_err!(lost, Conflict);
    }
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(won[0] as u8 + 1));
    assert_eq!(s.files().len(), 1);

    // The same half eight times over is one story.
    for result in futures_util::future::join_all((0..8).map(|_| s.store("b", 1))).await {
        result.unwrap();
    }
    assert_eq!(s.files().len(), 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn two_circles_cannot_share_a_story_address(pool: PgPool) {
    let s = setup(pool).await;
    for rkey in ["a", "b", "c", "d"] {
        let there = s.story_in(SPACE2, CIRCLE_ID, rkey, &half(2), s.ends_at());
        let (one, two) = tokio::join!(s.store(rkey, 1), s.store_as(OWNER, &there, 2));
        assert_ne!(one.is_ok(), two.is_ok(), "{one:?} {two:?}");
        assert_err!(one.and(two), Conflict);
    }
    assert_eq!(s.rows().await.len(), 4);
}

#[sqlx::test(migrations = "./migrations")]
async fn an_owner_has_at_most_a_hundred_running_stories(pool: PgPool) {
    let s = setup(pool).await;
    sqlx::query(
        "INSERT INTO circle_story_halves (story_uri, space_uri, owner_did, ends_at) \
         SELECT 'filler-' || n, $1, $2, now() + interval '1 day' FROM generate_series(1, 99) n",
    )
    .bind(SPACE)
    .bind(OWNER)
    .execute(&s.pool)
    .await
    .unwrap();
    // One place is left, for whoever comes first.
    let results = futures_util::future::join_all(["a", "b", "c"].map(|r| s.store(r, 1))).await;
    let won = results.iter().position(|result| result.is_ok()).unwrap();
    for (i, result) in results.into_iter().enumerate() {
        if i != won {
            assert_err!(result, TooManyRequests);
        }
    }
    // A repeat adds nothing, so it still succeeds.
    s.store(["a", "b", "c"][won], 1).await.unwrap();
    // The owner's other Circle has no places of its own.
    let there = s.story_in(SPACE2, CIRCLE_ID, "e", &half(1), s.ends_at());
    assert_err!(s.store_as(OWNER, &there, 1).await, TooManyRequests);
    // Another owner has.
    sqlx::query("UPDATE circle_story_halves SET owner_did = $1 WHERE story_uri = 'filler-1'")
        .bind(BOB)
        .execute(&s.pool)
        .await
        .unwrap();
    s.store_as(OWNER, &there, 1).await.unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn only_encrypted_circles_have_stories(pool: PgPool) {
    let s = setup(pool).await;
    sqlx::query("UPDATE circles SET space_type = 'blue.catbird.circle' WHERE space_uri = $1")
        .bind(SPACE)
        .execute(&s.pool)
        .await
        .unwrap();
    assert_err!(s.store("a", 1).await, InvalidRequest);
}

/// The name under which the mock host knows a story's record.
fn record_name(space: &str, owner: &str, rkey: &str) -> String {
    format!("{space}/{owner}/{STORY}/{rkey}")
}

fn record_missing() -> AppError {
    AppError::NotFound("RecordNotFound".into())
}

fn repo_missing() -> AppError {
    AppError::NotFound("RepoNotFound".into())
}

/// The next check asks the owner's server, which has the record until told otherwise.
#[sqlx::test(migrations = "./migrations")]
async fn deleting_the_record_destroys_the_half(pool: PgPool) {
    let s = setup(pool).await;
    for (rkey, missing) in [
        ("a", record_missing as fn() -> AppError),
        ("b", repo_missing),
    ] {
        s.store(rkey, 1).await.unwrap();
        s.store("kept", 2).await.unwrap();
        s.set_record("kept", MockRecord::Present);
        s.set_record(rkey, MockRecord::Present);
        s.check().await;
        assert_eq!(s.fetch(BOB, rkey).await.unwrap(), half(1));

        s.set_record(rkey, MockRecord::Error(missing));
        s.check().await;
        assert_err!(s.fetch(BOB, rkey).await, NotFound);
        assert!(s.rows().await.contains(&(story_uri(rkey), false)));
        // The file itself goes with the next sweep that no store can be in the way of.
        s.make_files_older(600);
        s.sweep(s.now).await;
        assert_eq!(s.files().len(), 1);
        assert_eq!(s.fetch(BOB, "kept").await.unwrap(), half(2));
        // The address stays used.
        assert!(s.store(rkey, 1).await.is_err());
    }
}

/// Only the owner's server saying that the record is missing counts.
#[sqlx::test(migrations = "./migrations")]
async fn no_other_answer_destroys_a_half(pool: PgPool) {
    let s = setup(pool).await;
    s.store("seen", 1).await.unwrap();
    s.store("unseen", 2).await.unwrap();
    s.set_record("seen", MockRecord::Present);
    s.check().await;
    s.make_rows_older(60).await;
    let others: [fn() -> AppError; 8] = [
        || AppError::NotFound("SpaceNotFound".into()),
        || AppError::NotFound("404 Not Found".into()),
        || AppError::NotFound("a RecordNotFound page".into()),
        || AppError::Forbidden("RepoDeactivated".into()),
        || AppError::Forbidden("RepoTakendown".into()),
        || AppError::InvalidRequest("RecordNotFound".into()),
        || AppError::Internal("RecordNotFound".into()),
        || AppError::Unauthorized(AuthReason::InvalidSpaceMac),
    ];
    for (count, other) in others.into_iter().enumerate() {
        // A refused credential is dropped, so each round starts with a good one.
        s.set_record("seen", MockRecord::Error(other));
        s.set_record("unseen", MockRecord::Error(other));
        s.check().await;
        assert_eq!(s.fetch(BOB, "seen").await.unwrap(), half(1), "{count}");
        assert_eq!(s.fetch(BOB, "unseen").await.unwrap(), half(2), "{count}");
        assert!(s.record_calls("seen") >= count + 2, "{count}");
        assert!(s.record_calls("unseen") > count, "{count}");
    }
}

/// A story that was never seen may only be late, but not for long.
#[sqlx::test(migrations = "./migrations")]
async fn an_unseen_story_gets_time_to_be_published(pool: PgPool) {
    let s = setup(pool).await;
    s.store("never", 1).await.unwrap();
    s.store("late", 2).await.unwrap();
    s.set_record("never", MockRecord::Error(record_missing));
    s.set_record("late", MockRecord::Error(record_missing));
    s.make_rows_older(14).await;
    s.check().await;
    assert_eq!(s.fetch(BOB, "never").await.unwrap(), half(1));
    s.set_record("late", MockRecord::Present);
    s.check().await;
    s.make_rows_older(16).await;
    s.check().await;
    let state = |late| [("late", late), ("never", false)].map(|(rkey, x)| (story_uri(rkey), x));
    assert_eq!(s.rows().await, state(true));

    // Once it was seen, the wait is over for good.
    s.make_rows_older(0).await;
    s.set_record("late", MockRecord::Error(record_missing));
    s.check().await;
    assert_eq!(s.rows().await, state(false));
}

/// An owner who couldn't publish in time sends the half again.
#[sqlx::test(migrations = "./migrations")]
async fn sending_a_half_again_gives_the_owner_more_time(pool: PgPool) {
    let s = setup(pool).await;
    for rkey in ["a", "b"] {
        s.store(rkey, 1).await.unwrap();
        s.set_record(rkey, MockRecord::Error(record_missing));
    }
    s.make_rows_older(16).await;
    s.store("a", 1).await.unwrap();
    s.check().await;
    let expected = [("a", true), ("b", false)].map(|(rkey, left)| (story_uri(rkey), left));
    assert_eq!(s.rows().await, expected);
}

/// While the owner's server answers, others may write down something newer.
#[sqlx::test(migrations = "./migrations")]
async fn an_answer_that_is_out_of_date_changes_nothing(pool: PgPool) {
    let s = setup(pool).await;
    let changes = [
        // Another check saw the record.
        "published = true",
        // The row names another file, so it isn't the half that was asked about.
        "file_id = gen_random_uuid()",
        // The owner sent the half again.
        "stored_at = now()",
    ];
    for (rkey, change) in ["a", "b", "c"].into_iter().zip(changes) {
        s.store(rkey, 1).await.unwrap();
        s.set_record(rkey, MockRecord::Error(record_missing));
        sqlx::query("UPDATE circle_story_halves SET stored_at = now() - interval '1 hour'")
            .execute(&s.pool)
            .await
            .unwrap();
        // The answer waits behind a transaction that changes the row.
        let mut tx = s.pool.begin().await.unwrap();
        sqlx::query(&format!(
            "UPDATE circle_story_halves SET {change} WHERE story_uri = $1"
        ))
        .bind(story_uri(rkey))
        .execute(&mut *tx)
        .await
        .unwrap();
        let commit = async {
            s.wait_for_blocked(1).await;
            tx.commit().await.unwrap();
        };
        tokio::join!(s.check(), commit);
        assert!(
            s.rows().await.contains(&(story_uri(rkey), true)),
            "{change}"
        );
        sqlx::query("TRUNCATE circle_story_halves")
            .execute(&s.pool)
            .await
            .unwrap();
    }
}

/// Each owner's server is asked by itself, so one that never answers holds up
/// nobody else, and holds only one place.
#[sqlx::test(migrations = "./migrations")]
async fn a_server_that_hangs_is_only_its_owners_problem(pool: PgPool) {
    let s = setup(pool).await;
    // As if Bob ran a Circle too.
    let bobs = "at:space/did:plc:bob-story/blue.catbird.circle.encrypted/st";
    enc::insert_circle(&s.pool, bobs, CIRCLE_ID, BOB, &[BOB], Some(ENCRYPTED_TYPE)).await;
    let credential = s.state.credential_store.get(SPACE).await.unwrap();
    s.state
        .credential_store
        .insert(bobs.to_owned(), credential)
        .await;
    s.store("a", 1).await.unwrap();
    let there = s.story_in(SPACE2, CIRCLE_ID, "b", &half(2), s.ends_at());
    s.store_as(OWNER, &there, 2).await.unwrap();
    s.set_record("a", MockRecord::Hangs);
    s.mock
        .set_record(&record_name(SPACE2, OWNER, "b"), MockRecord::Hangs);
    sqlx::query(
        "INSERT INTO circle_story_halves \
         (story_uri, space_uri, owner_did, ends_at, file_id, published) \
         VALUES ($1, $2, $3, now() + interval '1 hour', gen_random_uuid(), true)",
    )
    .bind(format!("at://{BOB}/{STORY}/a"))
    .bind(bobs)
    .bind(BOB)
    .execute(&s.pool)
    .await
    .unwrap();
    s.mock.set_record(
        &record_name(bobs, BOB, "a"),
        MockRecord::Error(record_missing),
    );

    let state = s.state.clone();
    let long = StdDuration::from_secs(3600);
    let check = tokio::spawn(async move { story_halves::check_stories(&state, long).await });
    let bobs_is_gone = async {
        while s.rows().await.iter().all(|(_, left)| *left) {
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(StdDuration::from_secs(10), bobs_is_gone)
        .await
        .expect("Bob's server answered");
    assert!(!check.is_finished());
    let calls = s.mock.recorded_record_calls();
    let owners = calls.iter().filter(|call| call.contains(OWNER)).count();
    assert_eq!(owners, 1, "{calls:?}");
    check.abort();

    // The wait for an owner ends, and the others are asked again next time.
    let start = std::time::Instant::now();
    story_halves::check_stories(&s.state, StdDuration::from_millis(100))
        .await
        .unwrap();
    assert!(start.elapsed() < StdDuration::from_secs(10));
    assert_eq!(s.fetch(BOB, "a").await.unwrap(), half(1));
    s.mock
        .set_record(&record_name(SPACE2, OWNER, "b"), MockRecord::Present);
    s.set_record("a", MockRecord::Error(record_missing));
    s.make_rows_older(16).await;
    s.check().await;
    assert_err!(s.fetch(BOB, "a").await, NotFound);
}

/// A server that keeps failing on one story doesn't keep the check from the rest.
#[sqlx::test(migrations = "./migrations")]
async fn a_failed_answer_does_not_end_the_check(pool: PgPool) {
    let s = setup(pool).await;
    s.make_check_answers_for(8).await;
    s.check().await;
    let gone = s.rows().await.iter().filter(|(_, left)| !left).count();
    assert_eq!(gone, 4);
}

/// A Circle that this service may not read can't be asked, and one that is gone
/// has lost its halves already.
#[sqlx::test(migrations = "./migrations")]
async fn only_running_stories_of_circles_in_use_are_looked_at(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    let there = s.story_in(SPACE2, CIRCLE_ID, "b", &half(2), s.ends_at());
    s.store_as(OWNER, &there, 2).await.unwrap();
    s.set_record("a", MockRecord::Present);
    s.mock
        .set_record(&record_name(SPACE2, OWNER, "b"), MockRecord::Present);
    let mut asked = 0;
    for (change, expected) in [
        ("UPDATE circles SET app_access_granted = false", 0),
        ("UPDATE circles SET app_access_granted = true", 2),
        ("UPDATE circles SET deleted_at = now()", 0),
        ("UPDATE circles SET deleted_at = NULL", 2),
        ("UPDATE circle_story_halves SET ends_at = now()", 0),
        (
            "UPDATE circle_story_halves SET ends_at = now() + interval '1 hour'",
            2,
        ),
        ("UPDATE circle_story_halves SET file_id = NULL", 0),
    ] {
        sqlx::query(change).execute(&s.pool).await.unwrap();
        s.check().await;
        let calls = s.mock.recorded_record_calls().len();
        assert_eq!(calls - asked, expected, "{change}");
        asked = calls;
    }
}

/// The owner's own posts and what a sync knows stay as they are.
#[sqlx::test(migrations = "./migrations")]
async fn a_check_touches_nothing_but_stories(pool: PgPool) {
    let s = setup(pool).await;
    enc::serve_ops(
        &s.mock,
        SPACE,
        OWNER,
        &[(ENCRYPTED_TYPE_KEY, "1", enc::key_record(OWNER, 1))],
    );
    enc::sync(&s.state, SPACE, OWNER).await;
    let tables = "SELECT (SELECT json_agg(x)::text FROM circle_repo_sync_state x), \
                         (SELECT json_agg(x)::text FROM circle_keys x)";
    type Tables = (Option<String>, Option<String>);
    let before: Tables = sqlx::query_as(tables).fetch_one(&s.pool).await.unwrap();
    assert!(before.0.is_some() && before.1.is_some());
    s.store("a", 1).await.unwrap();
    for answer in [MockRecord::Present, MockRecord::Error(repo_missing)] {
        s.set_record("a", answer);
        s.check().await;
    }
    assert_eq!(s.rows().await, [(story_uri("a"), false)]);
    let after: Tables = sqlx::query_as(tables).fetch_one(&s.pool).await.unwrap();
    assert_eq!(after, before);
}

#[sqlx::test(migrations = "./migrations")]
async fn the_check_task_runs_regularly_and_stops_when_told(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    s.set_record("a", MockRecord::Present);
    let often = StdDuration::from_millis(20);
    let (task, stop) = story_halves::spawn_check_task(s.state.clone(), often);
    let calls = |count| {
        let s = &s;
        tokio::time::timeout(StdDuration::from_secs(10), async move {
            while s.record_calls("a") < count {
                tokio::time::sleep(StdDuration::from_millis(5)).await;
            }
        })
    };
    calls(3).await.expect("it checks again and again");
    // Even in the middle of a check.
    s.set_record("a", MockRecord::Hangs);
    let seen = s.record_calls("a");
    calls(seen + 1).await.expect("it is waiting for an answer");
    stop.send(true).unwrap();
    tokio::time::timeout(StdDuration::from_secs(5), task)
        .await
        .expect("it stops at once")
        .unwrap();
}

/// Changes that meet can't deadlock when all lock their rows in one order.
#[sqlx::test(migrations = "./migrations")]
async fn rows_are_locked_in_the_order_of_their_addresses(pool: PgPool) {
    let s = setup(pool).await;
    for change in 0..2 {
        // In no particular order, the database would come to b first.
        sqlx::query("TRUNCATE circle_story_halves")
            .execute(&s.pool)
            .await
            .unwrap();
        s.store("b", 1).await.unwrap();
        s.store("a", 1).await.unwrap();
        let mut a = s.pool.begin().await.unwrap();
        let lock = "SELECT 1 FROM circle_story_halves WHERE story_uri = $1 FOR UPDATE NOWAIT";
        sqlx::query(lock)
            .bind(story_uri("a"))
            .execute(&mut *a)
            .await
            .unwrap();
        let change = async {
            let mut db = s.pool.acquire().await.unwrap();
            match change {
                0 => destroy_for_space(&mut db, SPACE).await,
                _ => story_halves::delete_for_owner(&s.pool, OWNER).await,
            }
            .unwrap();
        };
        let watch = async {
            s.wait_for_blocked(1).await;
            // It waits for a, and has not touched b.
            let b = sqlx::query(lock)
                .bind(story_uri("b"))
                .execute(&s.pool)
                .await;
            a.rollback().await.unwrap();
            b.unwrap();
        };
        tokio::join!(change, watch);
    }
    assert!(s.rows().await.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_circle_that_is_gone_loses_its_halves_for_good(pool: PgPool) {
    let s = setup(pool).await;
    let there = s.story_in(SPACE2, CIRCLE_ID, "c", &half(3), s.ends_at());
    s.store_as(OWNER, &there, 3).await.unwrap();
    let credentials = &s.state.credential_store;
    for (rkey, deleted) in [("a", true), ("b", false)] {
        s.store(rkey, 1).await.unwrap();
        if deleted {
            purge::delete_space(&s.pool, credentials, SPACE)
                .await
                .unwrap();
        } else {
            purge::revoke_app_access(&s.pool, credentials, SPACE)
                .await
                .unwrap();
        }
        assert_err!(s.fetch(BOB, rkey).await, AccessRemoved);
        assert_err!(s.store(rkey, 1).await, AccessRemoved);

        // The Circle comes back, and its stories don't.
        sqlx::query("DELETE FROM circle_member_cache_meta WHERE space_uri = $1")
            .bind(SPACE)
            .execute(&s.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE circles SET deleted_at = NULL, app_access_granted = true, circle_id = $2 \
             WHERE space_uri = $1",
        )
        .bind(SPACE)
        .bind(CIRCLE_ID)
        .execute(&s.pool)
        .await
        .unwrap();
        credentials
            .insert(
                SPACE.into(),
                ActiveSpaceCredential {
                    token: "test.space.credential.jwt".into(),
                    signing_key: SigningKey::random(&mut OsRng),
                    expires_at: Utc::now() + Duration::hours(2),
                },
            )
            .await;
        assert_err!(s.fetch(BOB, rkey).await, NotFound);
        assert_err!(s.store(rkey, 1).await, Conflict);
    }
    assert_eq!(
        s.rows().await,
        [("a", false), ("b", false), ("c", true)].map(|(rkey, left)| (story_uri(rkey), left))
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn no_half_outlives_a_circle_that_goes_at_the_same_time(pool: PgPool) {
    let s = setup(pool).await;
    // The store waits for the Circle's row, and the revocation waits behind it.
    let mut lock = s.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM circles WHERE space_uri = $1 FOR UPDATE")
        .bind(SPACE)
        .execute(&mut *lock)
        .await
        .unwrap();
    let store = s.store("a", 1);
    let revoke = async {
        s.wait_for_blocked(1).await;
        purge::revoke_app_access(&s.pool, &s.state.credential_store, SPACE).await
    };
    let release = async {
        s.wait_for_blocked(2).await;
        lock.rollback().await.unwrap();
    };
    let (stored, revoked, ()) = tokio::join!(store, revoke, release);
    stored.unwrap();
    revoked.unwrap();
    assert_eq!(s.rows().await, [(story_uri("a"), false)]);
}

/// Restores and hand edits can leave a row behind in a Circle that is gone.
#[sqlx::test(migrations = "./migrations")]
async fn a_circle_that_is_gone_keeps_no_files(pool: PgPool) {
    let s = setup(pool).await;
    for change in ["deleted_at = now()", "app_access_granted = false"] {
        s.store("a", 1).await.unwrap();
        let set = |change: &str| format!("UPDATE circles SET {change} WHERE space_uri = '{SPACE}'");
        sqlx::query(&set(change)).execute(&s.pool).await.unwrap();
        s.make_files_older(125);
        s.sweep(s.now).await;
        assert!(s.files().is_empty(), "{change}");
        sqlx::query(&set("deleted_at = NULL, app_access_granted = true"))
            .execute(&s.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM circle_story_halves")
            .execute(&s.pool)
            .await
            .unwrap();
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_deleted_account_loses_its_halves(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    purge::purge_deleted_author(&s.pool, BOB).await.unwrap();
    assert_eq!(s.rows().await.len(), 1);
    purge::purge_deleted_author(&s.pool, OWNER).await.unwrap();
    assert!(s.rows().await.is_empty());
    s.make_files_older(600);
    s.sweep(s.now).await;
    assert!(s.files().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_lost_file_ends_its_story(pool: PgPool) {
    let s = setup(pool).await;
    s.store("a", 1).await.unwrap();
    for file in s.files() {
        std::fs::remove_file(file).unwrap();
    }
    assert_err!(s.fetch(BOB, "a").await, NotFound);
    assert_err!(s.store("a", 1).await, Conflict);
}
