//! Local-only failure injection for poller transaction and catch-up semantics.
use super::super::types::{LogMessage, LogMessageEvent, LogSender};
use super::*;

struct TestDb {
    admin: Pool<Postgres>,
    pool: Pool<Postgres>,
    name: String,
}

impl TestDb {
    async fn new() -> Self {
        let dsn = std::env::var("DATABASE_URL").expect("explicit disposable DATABASE_URL required");
        let mut url = url::Url::parse(&dsn).unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(url.port(), Some(55473), "dedicated task-7 PostgreSQL only");
        assert_eq!(url.username(), "lite_push_test");
        let admin = Pool::<Postgres>::connect(&dsn).await.unwrap();
        let name = format!("lite_poller_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        url.set_path(&name);
        let pool = Pool::<Postgres>::connect(url.as_str()).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        Self { admin, pool, name }
    }

    async fn account(&self) -> ChatPollRow {
        let did = "did:plc:localpollfixture";
        sqlx::query("INSERT INTO push_accounts (account_did, session_id, pds_url, auth_generation) VALUES ($1, 'fixture-session', 'https://pds.invalid', 1)")
            .bind(did).execute(&self.pool).await.unwrap();
        ChatPollScheduler::new(self.pool.clone())
            .enroll_account(did, "pds.invalid")
            .await
            .unwrap();
        sqlx::query("UPDATE chat_poll_state SET chat_cursor = 'before', primed_at = NOW(), last_successful_poll_at = NOW() WHERE account_did = $1")
            .bind(did).execute(&self.pool).await.unwrap();
        self.row().await
    }

    async fn row(&self) -> ChatPollRow {
        sqlx::query_as(
            "SELECT * FROM chat_poll_state WHERE account_did = 'did:plc:localpollfixture'",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn counts(&self) -> (i64, i64, i64) {
        sqlx::query_as("SELECT (SELECT COUNT(*) FROM push_event_queue), (SELECT COUNT(*) FROM push_event_receipts), (SELECT COUNT(*) FROM chat_notified_watermarks)")
            .fetch_one(&self.pool).await.unwrap()
    }

    async fn finish(self) {
        self.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&self.admin)
            .await
            .unwrap();
        self.admin.close().await;
    }
}

fn message(convo: &str, rev: &str, id: &str) -> LogMessageEvent {
    LogMessageEvent {
        convo_id: convo.into(),
        rev: rev.into(),
        message: LogMessage {
            id: id.into(),
            sender: LogSender {
                did: "did:plc:senderfixture".into(),
            },
            text: Some("fixture preview text".into()),
            embed: None,
            sent_at: chrono::Utc::now().to_rfc3339(),
        },
    }
}

fn page(logs: Vec<LogEntry>) -> GetLogResponse {
    GetLogResponse {
        cursor: "after".into(),
        logs,
    }
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_atomic_page_rolls_back_failed_outbox_and_replays_after_restart() {
    let db = TestDb::new().await;
    let row = db.account().await;
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION crash_before_queue_insert() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.event_cid = 'bad' THEN PERFORM pg_terminate_backend(pg_backend_pid()); END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER inject_failure BEFORE INSERT ON push_event_queue
            FOR EACH ROW EXECUTE FUNCTION crash_before_queue_insert();
    "#,
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let logs = page(vec![
        LogEntry::CreateMessage(message("convo", "3la", "good")),
        LogEntry::CreateMessage(message("convo", "3lb", "bad")),
    ]);
    assert!(persist_log_page(&db.pool, &row, &logs, 1).await.is_err());
    assert_eq!(db.counts().await, (0, 0, 0));
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("before"));
    sqlx::query("DROP TRIGGER inject_failure ON push_event_queue")
        .execute(&db.pool)
        .await
        .unwrap();
    // A restarted worker receives the same still-uncommitted source page.
    let restarted_row = db.row().await;
    persist_log_page(&db.pool, &restarted_row, &logs, 1)
        .await
        .unwrap();
    assert_eq!(db.counts().await, (2, 2, 1));
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("after"));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_duplicate_reordered_pages_keep_distinct_events_once() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let logs = page(vec![
        LogEntry::CreateMessage(message("convo", "3lb", "second")),
        LogEntry::CreateMessage(message("convo", "3la", "first")),
        LogEntry::CreateMessage(message("convo", "3la", "first")),
    ]);
    persist_log_page(&db.pool, &row, &logs, 1).await.unwrap();
    persist_log_page(&db.pool, &row, &logs, 1).await.unwrap(); // obsolete overlapping claim
    let restarted = db.row().await;
    persist_log_page(&db.pool, &restarted, &logs, 1)
        .await
        .unwrap(); // replayed upstream page
    assert_eq!(db.counts().await, (2, 2, 1));
    let records: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT event_record_json FROM push_event_queue")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    // Message text never reaches the database in the clear; the preview is sealed.
    assert!(records.iter().all(|r| r["messageText"] == ""));
    assert!(records
        .iter()
        .all(|r| !r.to_string().contains("fixture preview")));
    assert!(records.iter().all(|r| r["sealedText"].is_string()));
    assert!(records.iter().all(|r| r["logRev"].as_str().is_some()));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_read_mute_and_own_suppression_preserve_read_watermark() {
    let db = TestDb::new().await;
    let row = db.account().await;
    ChatPollScheduler::new(db.pool.clone())
        .set_convo_muted(&row.account_did, "muted", true)
        .await
        .unwrap();
    let mut own = message("own", "3la", "own");
    own.message.sender.did = row.account_did.clone();
    let logs = page(vec![
        LogEntry::CreateMessage(message("read", "3la", "read")),
        LogEntry::ReadMessage(message("read", "3lc", "read").into()),
        LogEntry::CreateMessage(message("muted", "3la", "muted")),
        LogEntry::CreateMessage(own),
        LogEntry::CreateMessage(message("visible", "3la", "visible")),
    ]);
    persist_log_page(&db.pool, &row, &logs, 1).await.unwrap();
    assert_eq!(db.counts().await, (1, 1, 4));
    let read: Option<String> = sqlx::query_scalar(
        "SELECT last_read_rev FROM chat_notified_watermarks WHERE convo_id = 'read'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(read.as_deref(), Some("3lc"));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_old_source_message_holds_entire_page_without_discard() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let mut old = message("convo", "3lb", "old");
    old.message.sent_at = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
    let logs = page(vec![
        LogEntry::CreateMessage(message("convo", "3la", "fresh")),
        LogEntry::CreateMessage(old),
    ]);
    persist_log_page(&db.pool, &row, &logs, 1).await.unwrap();
    assert_eq!(db.counts().await, (0, 0, 0));
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("before"));
    let reason: Option<String> = sqlx::query_scalar("SELECT catch_up_reason FROM chat_poll_state")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("source_message_older_than_24h"));
    assert!(ChatPollScheduler::new(db.pool.clone())
        .claim_due_accounts(10)
        .await
        .unwrap()
        .is_empty());
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_reopening_holds_stale_and_unattested_but_not_fresh_accounts() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    assert!(!scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    sqlx::query("UPDATE chat_poll_state SET last_successful_poll_at = NOW() - INTERVAL '2 days', next_poll_at = NOW()")
        .execute(&db.pool).await.unwrap();
    let claimed = scheduler.claim_due_accounts(1).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert!(scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("before"));
    sqlx::query("UPDATE chat_poll_state SET catch_up_required_at = NULL, catch_up_reason = NULL, last_successful_poll_at = NULL")
        .execute(&db.pool).await.unwrap();
    assert!(scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    let reason: Option<String> = sqlx::query_scalar("SELECT catch_up_reason FROM chat_poll_state")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("unattested_initialized_cursor"));
    sqlx::query("UPDATE chat_poll_state SET catch_up_required_at = NULL, catch_up_reason = NULL, primed_at = NULL")
        .execute(&db.pool).await.unwrap();
    assert!(!scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_prime_transactions_are_alert_free_and_fenced() {
    let db = TestDb::new().await;
    let row = db.account().await;
    sqlx::query("UPDATE chat_poll_state SET primed_at = NULL, last_successful_poll_at = NULL")
        .execute(&db.pool)
        .await
        .unwrap();
    let watermarks = HashMap::from([("convo".into(), "3lb".into())]);
    assert!(persist_prime_page(
        &db.pool,
        &row,
        Some("before"),
        "middle",
        &watermarks,
        false,
        1,
        &[]
    )
    .await
    .unwrap());
    assert!(!persist_prime_page(
        &db.pool,
        &row,
        Some("before"),
        "stale",
        &watermarks,
        true,
        1,
        &[]
    )
    .await
    .unwrap());
    assert!(persist_prime_page(
        &db.pool,
        &row,
        Some("middle"),
        "head",
        &watermarks,
        true,
        1,
        &[]
    )
    .await
    .unwrap());
    assert_eq!(db.counts().await, (0, 0, 1));
    let current = db.row().await;
    assert_eq!(current.chat_cursor.as_deref(), Some("head"));
    assert!(current.primed_at.is_some());
    assert!(!ChatPollScheduler::new(db.pool.clone())
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    db.finish().await;
}

#[test]
fn poller_rejects_oversized_page_without_accepting_truncated_progress() {
    let logs = page(
        (0..=MAX_PRIME_LOGS_PER_PAGE)
            .map(|_| LogEntry::Unknown)
            .collect(),
    );
    assert!(validate_log_page(&logs).is_err());
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_stale_auth_generation_cannot_advance_cursor_or_watermark() {
    let db = TestDb::new().await;
    let row = db.account().await;
    sqlx::query("UPDATE push_accounts SET auth_generation = 2")
        .execute(&db.pool)
        .await
        .unwrap();
    let logs = page(vec![LogEntry::CreateMessage(message(
        "convo", "3la", "first",
    ))]);
    assert!(persist_log_page(&db.pool, &row, &logs, 1).await.is_err());
    assert_eq!(db.counts().await, (0, 0, 0));
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("before"));
    persist_log_page(&db.pool, &row, &logs, 2).await.unwrap();
    assert_eq!(db.counts().await, (1, 1, 1));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL and Redis"]
async fn poller_live_getlog_priming_and_reopening_emit_no_push() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    let db = TestDb::new().await;
    let _ = db.account().await;
    sqlx::query("UPDATE chat_poll_state SET primed_at = NULL, chat_cursor = NULL, last_successful_poll_at = NULL")
        .execute(&db.pool).await.unwrap();
    let row = db.row().await;
    let pds = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/chat.bsky.convo.getLog"))
        .respond_with(|request: &Request| {
            let logs = if request.url.query().is_none() {
                serde_json::json!([{
                    "$type": "chat.bsky.convo.defs#logCreateMessage",
                    "convoId": "history", "rev": "3la",
                    "message": {"id": "old", "sender": {"did": "did:plc:senderfixture"},
                        "text": "old fixture", "sentAt": "2026-01-01T00:00:00Z"}
                }])
            } else {
                serde_json::json!([])
            };
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"cursor": "head", "logs": logs}))
        })
        .mount(&pds)
        .await;
    let redis_dsn = std::env::var("REDIS_URL").expect("explicit disposable REDIS_URL required");
    assert_eq!(redis_dsn, "redis://127.0.0.1:56383");
    let client = redis::Client::open(redis_dsn).unwrap();
    let mut subscriber = client.get_async_pubsub().await.unwrap();
    subscriber.subscribe("chat_push").await.unwrap();
    let redis = redis::aio::ConnectionManager::new(client).await.unwrap();
    let state = Arc::new(crate::config::AppState {
        config: Arc::new(crate::config::AppConfig::test_default()),
        http_client: reqwest::Client::new(),
        raw_http_client: crate::services::build_hardened_raw_http_client().unwrap(),
        redis,
        push_db: Some(db.pool.clone()),
        key_store: None,
        oauth_client: None,
        catmos_oauth_client: None,
        catmos_oauth_scopes: vec![],
        catmos_oauth_upgrade_scopes: vec![],
        trusted_proxies: vec![],
        auth_store: None,
        push: None,
        dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
        session_encryption_key: None,
        active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
        xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
        rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
        session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        session_index_readiness: Arc::new(tokio::sync::Notify::new()),
    });
    let session = crate::models::CatbirdSession {
        id: uuid::Uuid::new_v4(),
        did: row.account_did.clone(),
        handle: "fixture.test".into(),
        pds_url: pds.uri(),
        access_token: "mock".into(),
        refresh_token: "mock".into(),
        scopes: vec!["atproto".into()],
        granted_scopes: vec!["atproto".into()],
        access_token_expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        created_at: chrono::Utc::now(),
        last_used_at: chrono::Utc::now(),
        member: None,
    };
    let secret = p256::SecretKey::random(&mut rand::thread_rng());
    let crypto_key = jose_jwk::crypto::Key::from(secret);
    let dpop = crate::middleware::SessionDpopData {
        dpop_key: jose_jwk::Key::from(&crypto_key),
        dpop_host_nonce: String::new(),
    };
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    let budget = PdsRateBudget::new(20.0);
    poll_account_with_session(
        &state,
        &db.pool,
        &scheduler,
        &budget,
        &row,
        &session,
        &dpop,
        "fixture-session",
        1,
        std::time::Instant::now(),
    )
    .await
    .unwrap();
    assert_eq!(db.counts().await, (0, 0, 1));
    assert!(db.row().await.primed_at.is_some());
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("head"));
    assert_eq!(pds.received_requests().await.unwrap().len(), 2);
    sqlx::query("UPDATE chat_poll_state SET last_successful_poll_at = NOW() - INTERVAL '2 days'")
        .execute(&db.pool)
        .await
        .unwrap();
    let stale_row = db.row().await;
    poll_account_with_session(
        &state,
        &db.pool,
        &scheduler,
        &budget,
        &stale_row,
        &session,
        &dpop,
        "fixture-session",
        1,
        std::time::Instant::now(),
    )
    .await
    .unwrap();
    assert_eq!(
        pds.received_requests().await.unwrap().len(),
        2,
        "held cursor must not fetch more history"
    );
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("head"));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), subscriber.on_message().next())
            .await
            .is_err()
    );
    // Hold the fake listConvos response while a newer explicit mute commits.
    // The fetched empty snapshot must be discarded by the captured generation.
    let request_seen = Arc::new(tokio::sync::Notify::new());
    let notify_request = request_seen.clone();
    Mock::given(method("GET"))
        .and(path("/xrpc/chat.bsky.convo.listConvos"))
        .respond_with(move |_request: &Request| {
            notify_request.notify_one();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(500))
                .set_body_json(serde_json::json!({"convos": []}))
        })
        .mount(&pds)
        .await;
    let sync = super::super::mute_sync::sync_mutes_for_session(
        &state,
        &scheduler,
        &session,
        &dpop,
        &row.account_did,
        std::time::Instant::now(),
    );
    let newer_mute = async {
        tokio::time::timeout(Duration::from_secs(3), request_seen.notified())
            .await
            .expect("fake listConvos request must start");
        scheduler
            .set_convo_muted(&row.account_did, "newer-local-mute", true)
            .await
            .unwrap();
    };
    let (sync_result, ()) = tokio::join!(sync, newer_mute);
    sync_result.unwrap();
    assert!(scheduler
        .is_convo_muted(&row.account_did, "newer-local-mute")
        .await
        .unwrap());
    drop(state);
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_old_prime_response_cannot_initialize_new_enrollment() {
    let db = TestDb::new().await;
    let row = db.account().await;
    sqlx::query("UPDATE chat_poll_state SET primed_at = NULL, chat_cursor = NULL, last_successful_poll_at = NULL")
        .execute(&db.pool).await.unwrap();
    let old_row = db.row().await;
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    scheduler.unenroll_account(&row.account_did).await.unwrap();
    sqlx::query("UPDATE push_accounts SET auth_generation = 2")
        .execute(&db.pool)
        .await
        .unwrap();
    scheduler
        .enroll_account(&row.account_did, "new-pds.invalid")
        .await
        .unwrap();
    let watermarks = HashMap::from([("convo".into(), "3lb".into())]);
    assert!(persist_prime_page(
        &db.pool,
        &old_row,
        None,
        "old-head",
        &watermarks,
        true,
        1,
        &[]
    )
    .await
    .is_err());
    assert_eq!(db.counts().await, (0, 0, 0));
    assert!(db.row().await.chat_cursor.is_none());
    assert!(db.row().await.primed_at.is_none());
    assert!(persist_prime_page(
        &db.pool,
        &db.row().await,
        None,
        "new-head",
        &watermarks,
        true,
        2,
        &[]
    )
    .await
    .unwrap());
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("new-head"));
    db.finish().await;
}

#[test]
fn poller_supports_current_and_legacy_read_logs_with_system_messages() {
    for log_type in ["logReadMessage", "logReadConvo"] {
        let page: GetLogResponse = serde_json::from_value(serde_json::json!({
            "cursor": "head", "logs": [{
                "$type": format!("chat.bsky.convo.defs#{log_type}"),
                "convoId": "convo", "rev": "3lc",
                "message": {
                    "$type": "chat.bsky.convo.defs#systemMessageView",
                    "id": "system", "rev": "3lb", "sentAt": "2026-01-01T00:00:00Z",
                    "data": {"$type": "chat.bsky.convo.defs#systemMessageDataLockConvo",
                        "lockedBy": {"did": "did:plc:senderfixture"}}
                }
            }]
        }))
        .unwrap();
        assert_eq!(
            batch_read_maxima(&page.logs)
                .get("convo")
                .map(String::as_str),
            Some("3lc")
        );
    }
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_stale_mute_snapshot_cannot_overwrite_newer_mutation() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    let before_fetch = scheduler.mute_generation(&row.account_did).await.unwrap();
    scheduler
        .set_convo_muted(&row.account_did, "new-mute", true)
        .await
        .unwrap();
    assert!(!scheduler
        .sync_muted_convos(&row.account_did, &[], before_fetch)
        .await
        .unwrap());
    assert!(scheduler
        .is_convo_muted(&row.account_did, "new-mute")
        .await
        .unwrap());
    let current = scheduler.mute_generation(&row.account_did).await.unwrap();
    assert!(scheduler
        .sync_muted_convos(&row.account_did, &["new-mute".into()], current)
        .await
        .unwrap());
    // A newer complete snapshot also invalidates an older overlapping fetch.
    assert!(!scheduler
        .sync_muted_convos(&row.account_did, &[], current)
        .await
        .unwrap());
    let before_unmute = scheduler.mute_generation(&row.account_did).await.unwrap();
    scheduler
        .set_convo_muted(&row.account_did, "new-mute", false)
        .await
        .unwrap();
    assert!(!scheduler
        .sync_muted_convos(&row.account_did, &["new-mute".into()], before_unmute)
        .await
        .unwrap());
    assert!(!scheduler
        .is_convo_muted(&row.account_did, "new-mute")
        .await
        .unwrap());
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_empty_optional_cursor_primes_fresh_and_preserves_initialized_cursor() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let empty: GetLogResponse = serde_json::from_value(serde_json::json!({"logs": []})).unwrap();
    validate_log_page(&empty).unwrap();
    persist_log_page(&db.pool, &row, &empty, 1).await.unwrap();
    assert_eq!(db.row().await.chat_cursor.as_deref(), Some("before"));
    sqlx::query("UPDATE chat_poll_state SET primed_at = NULL, chat_cursor = NULL, last_successful_poll_at = NULL")
        .execute(&db.pool).await.unwrap();
    let fresh = db.row().await;
    assert!(persist_prime_page(
        &db.pool,
        &fresh,
        None,
        &empty.cursor,
        &HashMap::new(),
        true,
        1,
        &[]
    )
    .await
    .unwrap());
    assert!(db.row().await.chat_cursor.is_none());
    assert!(db.row().await.primed_at.is_some());
    assert!(!ChatPollScheduler::new(db.pool.clone())
        .hold_if_catch_up_required(&row.account_did)
        .await
        .unwrap());
    assert_eq!(db.counts().await, (0, 0, 0));
    let invalid: GetLogResponse =
        serde_json::from_value(serde_json::json!({"logs": [{"$type": "future.log"}]})).unwrap();
    assert!(validate_log_page(&invalid).is_err());
    db.finish().await;
}

fn mute_log(convo: &str, rev: &str, muted: bool) -> LogEntry {
    serde_json::from_value(serde_json::json!({
        "$type": if muted { "chat.bsky.convo.defs#logMuteConvo" } else { "chat.bsky.convo.defs#logUnmuteConvo" },
        "convoId": convo, "rev": rev
    })).unwrap()
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_source_mute_intervals_apply_in_order_and_survive_pages() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let first = page(vec![
        mute_log("convo", "3la", true),
        LogEntry::CreateMessage(message("convo", "3lb", "muted")),
        mute_log("convo", "3lc", false),
        LogEntry::CreateMessage(message("convo", "3ld", "after-unmute")),
        mute_log("other", "3la", true),
    ]);
    persist_log_page(&db.pool, &row, &first, 1).await.unwrap();
    assert_eq!(db.counts().await, (1, 1, 2));
    let second = GetLogResponse {
        cursor: "next".into(),
        logs: vec![LogEntry::CreateMessage(message(
            "other",
            "3lb",
            "still-muted-next-page",
        ))],
    };
    persist_log_page(&db.pool, &db.row().await, &second, 1)
        .await
        .unwrap();
    assert_eq!(db.counts().await, (1, 1, 2));
    let state: (String, bool) = sqlx::query_as(
        "SELECT last_mute_rev, log_muted FROM chat_notified_watermarks WHERE convo_id='other'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(state, ("3la".into(), true));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_old_log_unmute_cannot_clear_newer_log_or_explicit_mute() {
    let db = TestDb::new().await;
    let row = db.account().await;
    let first = page(vec![mute_log("convo", "3lc", true)]);
    persist_log_page(&db.pool, &row, &first, 1).await.unwrap();
    let old = page(vec![mute_log("convo", "3lb", false)]);
    persist_log_page(&db.pool, &db.row().await, &old, 1)
        .await
        .unwrap();
    let muted: bool =
        sqlx::query_scalar("SELECT log_muted FROM chat_notified_watermarks WHERE convo_id='convo'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(muted);
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    scheduler
        .set_convo_muted(&row.account_did, "convo", true)
        .await
        .unwrap();
    let newer = GetLogResponse {
        cursor: "next".into(),
        logs: vec![
            mute_log("convo", "3ld", false),
            LogEntry::CreateMessage(message("convo", "3le", "explicit-still-muted")),
        ],
    };
    persist_log_page(&db.pool, &db.row().await, &newer, 1)
        .await
        .unwrap();
    assert_eq!(db.counts().await, (0, 0, 1));
    assert!(scheduler
        .is_convo_muted(&row.account_did, "convo")
        .await
        .unwrap());
    let muted: bool =
        sqlx::query_scalar("SELECT log_muted FROM chat_notified_watermarks WHERE convo_id='convo'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!muted);
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_prime_seeds_source_mute_without_alerting() {
    let db = TestDb::new().await;
    let row = db.account().await;
    sqlx::query("UPDATE chat_poll_state SET primed_at=NULL, last_successful_poll_at=NULL")
        .execute(&db.pool)
        .await
        .unwrap();
    let mutes = batch_mute_changes(&[mute_log("convo", "3la", true)]);
    assert!(persist_prime_page(
        &db.pool,
        &row,
        Some("before"),
        "head",
        &HashMap::new(),
        true,
        1,
        &mutes
    )
    .await
    .unwrap());
    let logs = page(vec![LogEntry::CreateMessage(message(
        "convo",
        "3lb",
        "new-but-muted",
    ))]);
    persist_log_page(&db.pool, &db.row().await, &logs, 1)
        .await
        .unwrap();
    assert_eq!(db.counts().await, (0, 0, 1));
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn stale_auth_failure_cannot_unenroll_newer_sign_in() {
    let db = TestDb::new().await;
    let original = db.account().await;
    let successful_at: time::OffsetDateTime = sqlx::query_scalar(
        "SELECT last_successful_poll_at FROM chat_poll_state WHERE account_did=$1",
    )
    .bind(&original.account_did)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    // Session generation 1 starts its network request; a new registration
    // supersedes it before the old request reports a terminal auth error.
    sqlx::query("UPDATE push_accounts SET auth_generation=2 WHERE account_did=$1")
        .bind(&original.account_did)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(!scheduler
        .unenroll_account_if_auth_generation(&original.account_did, 1)
        .await
        .unwrap());
    assert!(!scheduler
        .unenroll_account_if_auth_generation(&original.account_did, 0)
        .await
        .unwrap());
    let retained = db.row().await;
    assert_eq!(retained.chat_cursor, original.chat_cursor);
    assert_eq!(retained.primed_at, original.primed_at);
    let retained_successful_at: time::OffsetDateTime = sqlx::query_scalar(
        "SELECT last_successful_poll_at FROM chat_poll_state WHERE account_did=$1",
    )
    .bind(&original.account_did)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(retained_successful_at, successful_at);
    assert!(scheduler
        .unenroll_account_if_auth_generation(&original.account_did, 2)
        .await
        .unwrap());
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_poll_state WHERE account_did=$1")
            .bind(&original.account_did)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        count, 0,
        "current terminal auth failure should still unenroll"
    );
    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_adaptive_tier_stays_hot_after_empty_poll_and_decays_after_window() {
    use super::super::types::{TIER_COLD, TIER_HOT, TIER_IDLE, TIER_WARM};

    let db = TestDb::new().await;
    let row = db.account().await;

    // 1. Incoming message promotes to TIER_HOT (5s) and records last_chat_activity_at.
    let incoming = page(vec![LogEntry::CreateMessage(message("convo", "3la", "m1"))]);
    persist_log_page(&db.pool, &row, &incoming, 1)
        .await
        .unwrap();
    let after_msg = db.row().await;
    assert_eq!(after_msg.poll_tier, TIER_HOT);
    assert!(after_msg.last_chat_activity_at.is_some());

    // 2. Subsequent empty page stays TIER_HOT while within the 10-minute hot window.
    let empty = GetLogResponse {
        cursor: "after2".into(),
        logs: vec![],
    };
    persist_log_page(&db.pool, &after_msg, &empty, 1)
        .await
        .unwrap();
    let after_empty_hot = db.row().await;
    assert_eq!(
        after_empty_hot.poll_tier, TIER_HOT,
        "empty poll inside 10m hot window must not drop back to WARM"
    );

    // 3. After 15 minutes with no chat (app activity still recent) -> TIER_WARM (15s).
    sqlx::query(
        "UPDATE chat_poll_state SET last_chat_activity_at = NOW() - INTERVAL '15 minutes', last_app_activity_at = NOW() - INTERVAL '30 minutes' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .execute(&db.pool)
    .await
    .unwrap();
    persist_log_page_with_multiplier(
        &db.pool,
        &db.row().await,
        &GetLogResponse {
            cursor: "after3".into(),
            logs: vec![],
        },
        1,
        2,
    )
    .await
    .unwrap();
    let after_warm = db.row().await;
    assert_eq!(after_warm.poll_tier, TIER_WARM);
    let warm_wait = (after_warm.next_poll_at - time::OffsetDateTime::now_utc()).whole_seconds();
    assert!(
        (20..=35).contains(&warm_wait),
        "2x PDS pressure multiplier should stretch 15s WARM interval to ~30s, got {warm_wait}s"
    );

    // 4. After 6 hours quiet -> TIER_IDLE (60s).
    sqlx::query(
        "UPDATE chat_poll_state SET last_chat_activity_at = NOW() - INTERVAL '6 hours', last_app_activity_at = NOW() - INTERVAL '6 hours' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .execute(&db.pool)
    .await
    .unwrap();
    persist_log_page(
        &db.pool,
        &db.row().await,
        &GetLogResponse {
            cursor: "after4".into(),
            logs: vec![],
        },
        1,
    )
    .await
    .unwrap();
    assert_eq!(db.row().await.poll_tier, TIER_IDLE);

    // 5. After 30 hours quiet -> TIER_COLD (300s).
    sqlx::query(
        "UPDATE chat_poll_state SET last_chat_activity_at = NOW() - INTERVAL '30 hours', last_app_activity_at = NOW() - INTERVAL '30 hours' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .execute(&db.pool)
    .await
    .unwrap();
    persist_log_page(
        &db.pool,
        &db.row().await,
        &GetLogResponse {
            cursor: "after5".into(),
            logs: vec![],
        },
        1,
    )
    .await
    .unwrap();
    assert_eq!(db.row().await.poll_tier, TIER_COLD);

    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_activity_bumps_promote_without_overriding_429_or_catchup_hold() {
    use super::super::types::{TIER_COLD, TIER_HOT, TIER_WARM};

    let db = TestDb::new().await;
    let row = db.account().await;
    let scheduler = ChatPollScheduler::new(db.pool.clone());

    // Push account to COLD with next_poll_at 5 minutes out.
    sqlx::query(
        "UPDATE chat_poll_state SET poll_tier = $2, next_poll_at = NOW() + INTERVAL '300 seconds' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .bind(TIER_COLD)
    .execute(&db.pool)
    .await
    .unwrap();

    // App activity wakes COLD -> WARM and pulls next_poll_at to <= 15s.
    assert_eq!(
        scheduler
            .record_app_activity(&row.account_did)
            .await
            .unwrap(),
        1
    );
    let warmed = db.row().await;
    assert_eq!(warmed.poll_tier, TIER_WARM);
    assert!((warmed.next_poll_at - time::OffsetDateTime::now_utc()).whole_seconds() <= 16);

    // Chat send promotes -> HOT and pulls next_poll_at to <= 5s.
    sqlx::query(
        "UPDATE chat_poll_state SET next_poll_at = NOW() + INTERVAL '120 seconds' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        scheduler
            .record_chat_activity(&row.account_did)
            .await
            .unwrap(),
        1
    );
    let hot = db.row().await;
    assert_eq!(hot.poll_tier, TIER_HOT);
    assert!((hot.next_poll_at - time::OffsetDateTime::now_utc()).whole_seconds() <= 6);

    // Active 429 backoff must NOT be shortened by activity bumps.
    scheduler
        .backoff_account_fenced(&row.account_did, 120, 1)
        .await
        .unwrap();
    scheduler
        .record_chat_activity(&row.account_did)
        .await
        .unwrap();
    let backed_off = db.row().await;
    assert!(
        (backed_off.next_poll_at - time::OffsetDateTime::now_utc()).whole_seconds() >= 90,
        "activity bump must not override an active 429 backoff window"
    );

    // Held catch-up account must not be modified by activity bumps.
    sqlx::query(
        "UPDATE chat_poll_state SET catch_up_required_at = NOW(), catch_up_reason = 'test_hold' WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        scheduler
            .record_chat_activity(&row.account_did)
            .await
            .unwrap(),
        0
    );

    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn poller_account_scoped_429_does_not_stall_peer_on_same_pds() {
    let db = TestDb::new().await;
    let scheduler = ChatPollScheduler::new(db.pool.clone());
    let shared_pds = "inkcap.us-east.host.bsky.network";

    for (did, session) in [("did:plc:alice429", "sess-a"), ("did:plc:bob429", "sess-b")] {
        sqlx::query(
            "INSERT INTO push_accounts (account_did, session_id, pds_url, auth_generation) VALUES ($1, $2, 'https://inkcap.us-east.host.bsky.network', 1)",
        )
        .bind(did)
        .bind(session)
        .execute(&db.pool)
        .await
        .unwrap();
        scheduler.enroll_account(did, shared_pds).await.unwrap();
        sqlx::query(
            "UPDATE chat_poll_state SET primed_at = NOW(), last_successful_poll_at = NOW(), next_poll_at = NOW() - INTERVAL '1 second' WHERE account_did = $1",
        )
        .bind(did)
        .execute(&db.pool)
        .await
        .unwrap();
    }

    // Account-scoped 429 backs off only Alice; Bob remains immediately claimable.
    scheduler
        .backoff_account_fenced("did:plc:alice429", 90, 1)
        .await
        .unwrap();

    let claimed = scheduler.claim_due_accounts(10).await.unwrap();
    let claimed_dids: Vec<&str> = claimed.iter().map(|r| r.account_did.as_str()).collect();
    assert_eq!(claimed_dids, vec!["did:plc:bob429"]);

    db.finish().await;
}

#[tokio::test]
#[ignore = "requires dedicated disposable LITE-001 PostgreSQL"]
async fn queued_chat_text_is_erased_on_hold_and_after_the_retention_window() {
    use crate::services::push::queue::{PushQueue, CHAT_TEXT_RETENTION_SECS};

    let db = TestDb::new().await;
    let row = db.account().await;
    let logs = page(vec![
        LogEntry::CreateMessage(message("convo", "3la", "held")),
        LogEntry::CreateMessage(message("convo", "3lb", "stale")),
        LogEntry::CreateMessage(message("convo", "3lc", "fresh")),
    ]);
    persist_log_page(&db.pool, &row, &logs, 1).await.unwrap();
    let queue = PushQueue::new(db.pool.clone());
    let text_of = |message_id: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT event_record_json->>'sealedText' FROM push_event_queue \
                 WHERE event_record_json->>'messageId' = $1",
            )
            .bind(message_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let opened = |sealed: Option<String>, message_id: &str| {
        sealed.and_then(|s| {
            crate::services::push::chat_text_seal::open_preview(
                &s,
                "did:plc:localpollfixture",
                message_id,
            )
            .map(|p| p.text)
        })
    };
    assert_eq!(
        opened(text_of("held").await, "held").as_deref(),
        Some("fixture preview text")
    );

    // Nothing is old enough yet.
    assert_eq!(queue.scrub_stale_chat_text().await.unwrap(), 0);

    // One row has waited past the window: only that row loses its text.
    sqlx::query(
        "UPDATE push_event_queue SET created_at = NOW() - make_interval(secs => $1) \
         WHERE event_record_json->>'messageId' = 'stale'",
    )
    .bind((CHAT_TEXT_RETENTION_SECS + 5) as f64)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(queue.scrub_stale_chat_text().await.unwrap(), 1);
    assert_eq!(queue.scrub_stale_chat_text().await.unwrap(), 0);
    assert_eq!(text_of("stale").await, None);
    assert_eq!(
        opened(text_of("fresh").await, "fresh").as_deref(),
        Some("fixture preview text")
    );

    // A held row keeps its routing and loses its text.
    let claimed = queue.claim_ready(10).await.unwrap();
    let held = claimed
        .iter()
        .find(|r| r.event_record_json["messageId"] == "held")
        .expect("the row is claimable");
    assert!(queue
        .hold_fenced(
            held.id,
            held.lease_token.unwrap(),
            held.lease_version,
            "stale_chat_alert_requires_review",
        )
        .await
        .unwrap());
    let record = queue.push_snapshot(held.id).await.unwrap().unwrap();
    assert!(record.get("sealedText").is_none());
    assert!(!record.to_string().contains("fixture preview"));
    assert_eq!(record["messageId"], "held");
    assert_eq!(record["convoId"], "convo");
    let reason: Option<String> =
        sqlx::query_scalar("SELECT delivery_hold_reason FROM push_event_queue WHERE id = $1")
            .bind(held.id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("stale_chat_alert_requires_review"));
    assert_eq!(
        opened(text_of("fresh").await, "fresh").as_deref(),
        Some("fixture preview text")
    );
    db.finish().await;
}
