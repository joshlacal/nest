mod support;

use chrono::{DateTime, Duration, Utc};
use circle_appview::{
    config::{AppState, Config},
    db,
    thread::{
        get_post_thread, ANCESTORS_CTE_SQL, BATCH_LIKES_SQL, BATCH_REPLY_COUNTS_SQL,
        REPLIES_CTE_SQL,
    },
};
use petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic;
use petrel_api::generated::app::bsky::feed::defs::{ThreadViewPostParent, ThreadViewPostReplies};
use petrel_core::{Did, Handle};
use serde_json::json;
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt;

const CIRCLE_AUDIENCE: &str = "did:web:circles.catbird.blue#atproto_circles";
const ALICE_DID: &str = "did:plc:alice-cte-owner";
const BOB_DID: &str = "did:plc:bob-cte-member";
const MEDIA_BASE: &str = "https://media.catbird.blue";
const SPACE_1: &str = "at:space/did:plc:alice-cte-owner/blue.catbird.circle/3l7ctespace1";
const SPACE_2: &str = "at:space/did:plc:alice-cte-owner/blue.catbird.circle/3l7ctespace2";

fn compute_record_cid(val: &serde_json::Value) -> String {
    circle_appview::commit::compute_dagcbor_cid(val).unwrap()
}

async fn setup_state(pool: &PgPool) -> AppState {
    support::healthy_identity_fixture(pool, &[ALICE_DID, BOB_DID]).await;
    db::run_migrations(pool)
        .await
        .expect("Migrations must succeed");

    let config = Config {
        host: "127.0.0.1".into(),
        port: 3002,
        database_url: "postgres://localhost/postgres".into(),
        service_did: CIRCLE_AUDIENCE.into(),
        plc_directory_url: "https://plc.directory".into(),
        identity_relay_url: Some(url::Url::parse("wss://relay.fixture.example.com/").unwrap()),
        public_appview_url: "https://public.api.bsky.app".into(),
        circle_media_base_url: url::Url::parse(MEDIA_BASE).unwrap(),
        appview_base_url: "http://127.0.0.1:3002".into(),
        oauth_key_id: None,
        oauth_signing_key_path: None,
        oauth_signing_key_hex: None,
        push_key_id: format!("{CIRCLE_AUDIENCE}#atproto_circles"),
        push_signing_key_path: None,
        push_signing_key_hex: None,
    };

    let state = AppState::new(config, pool.clone());

    for (did, handle, name) in [
        (ALICE_DID, "alice.test", "Alice Owner"),
        (BOB_DID, "bob.test", "Bob Member"),
    ] {
        state
            .profile_hydrator
            .set_cached_profile(
                did,
                ProfileViewBasic {
                    did: Did::parse(did).unwrap(),
                    handle: Handle::parse(handle).unwrap(),
                    display_name: Some(name.into()),
                    avatar: None,
                    banner: None,
                    associated: None,
                    viewer: None,
                    labels: None,
                    created_at: None,
                    pronouns: None,
                    status: None,
                    verification: None,
                    debug: None,
                    extra_data: None,
                },
            )
            .await;
    }

    sqlx::query(
        "INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at) VALUES ($1, '3l7cteaaaaaaa', $2, 'CTE Space 1', now())",
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(pool)
    .await
    .unwrap();

    for member in [ALICE_DID, BOB_DID] {
        sqlx::query(
            "INSERT INTO circle_member_cache (space_uri, member_did, cached_at) VALUES ($1, $2, now()) ON CONFLICT (space_uri, member_did) DO UPDATE SET cached_at = now()",
        )
        .bind(SPACE_1)
        .bind(member)
        .execute(pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO circle_member_cache_meta (space_uri, last_refreshed_at, member_count) VALUES ($1, now(), 2) ON CONFLICT (space_uri) DO UPDATE SET last_refreshed_at = now()",
    )
    .bind(SPACE_1)
    .execute(pool)
    .await
    .unwrap();

    state
}

#[allow(clippy::too_many_arguments)]
async fn insert_post(
    pool: &PgPool,
    space_uri: &str,
    uri: &str,
    author_did: &str,
    rkey: &str,
    text: &str,
    created_at: DateTime<Utc>,
    parent_uri: Option<&str>,
    root_uri: Option<&str>,
    deleted_at: Option<DateTime<Utc>>,
) -> String {
    let record_json = json!({
        "$type": "app.bsky.feed.post",
        "text": text,
        "createdAt": created_at.to_rfc3339(),
    });
    let cid = compute_record_cid(&record_json);
    sqlx::query(
        "INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri, deleted_at)
         VALUES ($1, $2, $3, $4, 'app.bsky.feed.post', $5, $6, $7, $7, $8, $9, $10)",
    )
    .bind(uri)
    .bind(&cid)
    .bind(space_uri)
    .bind(author_did)
    .bind(rkey)
    .bind(&record_json)
    .bind(created_at)
    .bind(parent_uri)
    .bind(root_uri)
    .bind(deleted_at)
    .execute(pool)
    .await
    .unwrap();
    cid
}

async fn insert_like(
    pool: &PgPool,
    space_uri: &str,
    like_uri: &str,
    author_did: &str,
    rkey: &str,
    post_uri: &str,
    post_cid: &str,
) {
    let like_json = json!({
        "$type": "app.bsky.feed.like",
        "subject": {"uri": post_uri, "cid": post_cid},
        "createdAt": Utc::now().to_rfc3339(),
    });
    let like_cid = compute_record_cid(&like_json);
    sqlx::query(
        "INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at)
         VALUES ($1, $2, $3, $4, 'app.bsky.feed.like', $5, $6, now(), now())",
    )
    .bind(like_uri)
    .bind(&like_cid)
    .bind(space_uri)
    .bind(author_did)
    .bind(rkey)
    .bind(&like_json)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO circle_likes (uri, space_uri, post_uri, author_did, created_at)
         VALUES ($1, $2, $3, $4, now())",
    )
    .bind(like_uri)
    .bind(space_uri)
    .bind(post_uri)
    .bind(author_did)
    .execute(pool)
    .await
    .unwrap();
}

/// Tracing layer that captures `sqlx::query` statements executed within a scoped block.
#[derive(Clone, Default)]
struct QueryCollector {
    statements: Arc<Mutex<Vec<String>>>,
}

impl QueryCollector {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.statements.lock().unwrap())
    }
}

struct SqlVisitor(Option<String>);

impl tracing::field::Visit for SqlVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "db.statement" {
            self.0 = Some(format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "db.statement" {
            self.0 = Some(value.to_string());
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for QueryCollector {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == "sqlx::query" {
            let mut visitor = SqlVisitor(None);
            event.record(&mut visitor);
            if let Some(stmt) = visitor.0 {
                self.statements.lock().unwrap().push(stmt);
            }
        }
    }
}

fn is_thread_query(sql: &str) -> bool {
    // Exclude check_member_access and require_active_accounts queries.
    !sql.contains("circle_account_status")
        && !sql.contains("moderation_account_labels")
        && !sql.contains("circle_identity_cursor")
        && !sql.contains("FROM circle_member_cache_meta")
        && !sql.contains(
            "SELECT deleted_at, app_access_granted, access_epoch, authority_did FROM circles",
        )
        && !sql.contains("SELECT member_did FROM circle_member_cache")
}

fn count_ancestors(mut parent: Option<&ThreadViewPostParent>) -> usize {
    let mut n = 0;
    while let Some(p) = parent {
        match p {
            ThreadViewPostParent::ThreadViewPost(tvp) => {
                n += 1;
                parent = tvp.parent.as_ref();
            }
            _ => break,
        }
    }
    n
}

fn count_reply_nodes_and_depth(replies: Option<&Vec<ThreadViewPostReplies>>) -> (usize, usize) {
    let Some(list) = replies else {
        return (0, 0);
    };
    let mut total = 0;
    let mut max_d = 0;
    for r in list {
        if let ThreadViewPostReplies::ThreadViewPost(tvp) = r {
            let (child_count, child_depth) = count_reply_nodes_and_depth(tvp.replies.as_ref());
            total += 1 + child_count;
            max_d = max_d.max(1 + child_depth);
        }
    }
    (total, max_d)
}

#[sqlx::test(migrations = "./migrations")]
async fn deep_ancestors_and_reply_levels_execute_bounded_constant_queries(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::hours(2);

    // Build 80 ancestors (a0 -> a1 -> ... -> a79) -> target -> 6 reply levels (r1 -> ... -> r6)
    let root_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7anc000");
    insert_post(
        &pool,
        SPACE_1,
        &root_uri,
        ALICE_DID,
        "3l7anc000",
        "Ancestor 0 (root)",
        base_time,
        None,
        None,
        None,
    )
    .await;

    let mut prev_uri = root_uri.clone();
    for i in 1..80 {
        let rkey = format!("3l7anc{i:03}");
        let uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{rkey}");
        insert_post(
            &pool,
            SPACE_1,
            &uri,
            ALICE_DID,
            &rkey,
            &format!("Ancestor {i}"),
            base_time + Duration::seconds(i),
            Some(&prev_uri),
            Some(&root_uri),
            None,
        )
        .await;
        prev_uri = uri;
    }

    let target_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7target0");
    let target_cid = insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        BOB_DID,
        "3l7target0",
        "Target post",
        base_time + Duration::seconds(80),
        Some(&prev_uri),
        Some(&root_uri),
        None,
    )
    .await;

    // Like on target post by Bob
    let like_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.like/3l7liketgt");
    insert_like(
        &pool,
        SPACE_1,
        &like_uri,
        BOB_DID,
        "3l7liketgt",
        &target_uri,
        &target_cid,
    )
    .await;

    // 6 reply levels below target
    let mut reply_parent = target_uri.clone();
    for d in 1..=6 {
        let rkey = format!("3l7rep{d:03}");
        let uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{rkey}");
        insert_post(
            &pool,
            SPACE_1,
            &uri,
            ALICE_DID,
            &rkey,
            &format!("Reply depth {d}"),
            base_time + Duration::seconds(80 + d),
            Some(&reply_parent),
            Some(&root_uri),
            None,
        )
        .await;
        reply_parent = uri;
    }

    let collector = QueryCollector::default();
    let subscriber = tracing_subscriber::registry().with(collector.clone());

    let out = {
        let _guard = tracing::subscriber::set_default(subscriber);
        get_post_thread(
            &state,
            BOB_DID,
            &format!("at://{BOB_DID}/app.bsky.feed.post/3l7target0"),
            SPACE_1,
            Some(6),
            Some(80),
            false,
        )
        .await
        .expect("get_post_thread must succeed")
    };

    let all_queries = collector.take();
    let thread_queries: Vec<&String> = all_queries.iter().filter(|q| is_thread_query(q)).collect();

    assert!(
        thread_queries.len() <= 6,
        "Expected at most 6 thread SQL queries for 80 ancestors + 6 reply levels, got {}: {:#?}",
        thread_queries.len(),
        thread_queries
    );
    for q in &thread_queries {
        assert!(
            !q.contains("REGEXP_REPLACE"),
            "Thread query must not contain REGEXP_REPLACE: {q}"
        );
    }

    assert_eq!(count_ancestors(out.thread.parent.as_ref()), 80);
    assert_eq!(
        count_reply_nodes_and_depth(out.thread.replies.as_ref()),
        (6, 6)
    );
    assert_eq!(out.thread.post.like_count, Some(1));
    assert_eq!(out.thread.post.reply_count, Some(1));
    assert!(out
        .thread
        .post
        .viewer
        .as_ref()
        .and_then(|v| v.like.as_ref())
        .is_some());
}

#[sqlx::test(migrations = "./migrations")]
async fn wide_reply_tree_respects_budget_across_ancestors_and_deterministic_ordering(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::hours(2);

    // 20 ancestors + 1 target = 21 nodes, leaving 479 budget for replies
    let root_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7wanc000");
    insert_post(
        &pool,
        SPACE_1,
        &root_uri,
        ALICE_DID,
        "3l7wanc000",
        "Wide Root",
        base_time,
        None,
        None,
        None,
    )
    .await;

    let mut prev = root_uri.clone();
    for i in 1..20 {
        let rkey = format!("3l7wanc{i:03}");
        let uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{rkey}");
        insert_post(
            &pool,
            SPACE_1,
            &uri,
            ALICE_DID,
            &rkey,
            &format!("Wide Anc {i}"),
            base_time + Duration::seconds(i),
            Some(&prev),
            Some(&root_uri),
            None,
        )
        .await;
        prev = uri;
    }

    let target_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7wtarget");
    insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        BOB_DID,
        "3l7wtarget",
        "Wide Target",
        base_time + Duration::seconds(20),
        Some(&prev),
        Some(&root_uri),
        None,
    )
    .await;

    // Insert 10 depth-1 replies with out-of-order timestamps + tie-breaking URIs,
    // and 60 depth-2 replies under each (600 depth-2 replies total > 479 budget)
    let tie_time = base_time + Duration::seconds(100);
    let mut depth1_uris = Vec::new();
    for i in (0..10).rev() {
        let rkey = format!("3l7wd1_{i:02}");
        let uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{rkey}");
        // First 3 share the exact same created_at to test URI tie-breaking
        let ts = if i < 3 {
            tie_time
        } else {
            tie_time + Duration::seconds(i as i64)
        };
        insert_post(
            &pool,
            SPACE_1,
            &uri,
            ALICE_DID,
            &rkey,
            &format!("D1 {i}"),
            ts,
            Some(&target_uri),
            Some(&root_uri),
            None,
        )
        .await;
        depth1_uris.push(uri);
    }

    for (p_idx, p_uri) in depth1_uris.iter().enumerate() {
        for j in 0..60 {
            let rkey = format!("3l7wd2_{p_idx:02}_{j:02}");
            let uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/{rkey}");
            insert_post(
                &pool,
                SPACE_1,
                &uri,
                BOB_DID,
                &rkey,
                &format!("D2 {p_idx}-{j}"),
                base_time + Duration::seconds(200 + (p_idx * 60 + j) as i64),
                Some(p_uri),
                Some(&root_uri),
                None,
            )
            .await;
        }
    }

    let out = get_post_thread(
        &state,
        BOB_DID,
        &format!("at://{BOB_DID}/app.bsky.feed.post/3l7wtarget"),
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("get_post_thread must succeed");

    let anc_count = count_ancestors(out.thread.parent.as_ref());
    let (reply_count, max_depth) = count_reply_nodes_and_depth(out.thread.replies.as_ref());
    assert_eq!(anc_count, 20);
    assert_eq!(
        1 + anc_count + reply_count,
        500,
        "Total nodes across root + ancestors + replies must be capped at 500"
    );
    assert_eq!(max_depth, 2);

    // Verify deterministic sibling ordering at depth 1 (created_at ASC, uri ASC)
    let d1_replies = out.thread.replies.as_ref().unwrap();
    assert_eq!(d1_replies.len(), 10);
    let d1_uris: Vec<&str> = d1_replies
        .iter()
        .map(|r| match r {
            ThreadViewPostReplies::ThreadViewPost(tvp) => tvp.post.uri.as_str(),
            _ => panic!("expected ThreadViewPost"),
        })
        .collect();
    let expected_d1: Vec<String> = (0..10)
        .map(|i| format!("at://{ALICE_DID}/app.bsky.feed.post/3l7wd1_{i:02}"))
        .collect();
    assert_eq!(
        d1_uris,
        expected_d1.iter().map(|s| s.as_str()).collect::<Vec<_>>()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn ancestor_cycle_terminates_safely_without_not_found_marker(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::minutes(10);

    let root_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7cycroot");
    let a_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7cycaaaa");
    let b_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7cycbbbb");
    let target_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7cyctgt0");

    insert_post(
        &pool,
        SPACE_1,
        &root_uri,
        ALICE_DID,
        "3l7cycroot",
        "Active Root",
        base_time,
        None,
        None,
        None,
    )
    .await;
    // Malformed cycle: A -> B -> A
    insert_post(
        &pool,
        SPACE_1,
        &a_uri,
        ALICE_DID,
        "3l7cycaaaa",
        "Cycle A",
        base_time + Duration::seconds(1),
        Some(&b_uri),
        Some(&root_uri),
        None,
    )
    .await;
    insert_post(
        &pool,
        SPACE_1,
        &b_uri,
        BOB_DID,
        "3l7cycbbbb",
        "Cycle B",
        base_time + Duration::seconds(2),
        Some(&a_uri),
        Some(&root_uri),
        None,
    )
    .await;
    insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        BOB_DID,
        "3l7cyctgt0",
        "Cycle Target",
        base_time + Duration::seconds(3),
        Some(&a_uri),
        Some(&root_uri),
        None,
    )
    .await;

    let out = get_post_thread(
        &state,
        BOB_DID,
        &format!("at://{BOB_DID}/app.bsky.feed.post/3l7cyctgt0"),
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("cycle must terminate safely");

    // Target -> A -> B -> None (cycle broken, no NotFoundPost)
    let p_a = match out.thread.parent {
        Some(ThreadViewPostParent::ThreadViewPost(tvp)) => tvp,
        other => panic!("Expected A as immediate parent, got {other:?}"),
    };
    assert_eq!(
        p_a.post.uri.as_str(),
        format!("at://{ALICE_DID}/app.bsky.feed.post/3l7cycaaaa")
    );
    let p_b = match p_a.parent {
        Some(ThreadViewPostParent::ThreadViewPost(tvp)) => tvp,
        other => panic!("Expected B as grandparent, got {other:?}"),
    };
    assert_eq!(
        p_b.post.uri.as_str(),
        format!("at://{BOB_DID}/app.bsky.feed.post/3l7cycbbbb")
    );
    assert!(
        p_b.parent.is_none(),
        "Cycle termination must not emit a bogus NotFoundPost"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn deleted_intermediate_ancestor_preserves_terminal_not_found_post(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::minutes(10);

    let root_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7nfroot0");
    let mid_deleted_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7nfmid00");
    let parent_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7nfpar00");
    let target_uri = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7nftgt00");

    insert_post(
        &pool,
        SPACE_1,
        &root_uri,
        ALICE_DID,
        "3l7nfroot0",
        "Active Root",
        base_time,
        None,
        None,
        None,
    )
    .await;
    insert_post(
        &pool,
        SPACE_1,
        &mid_deleted_uri,
        ALICE_DID,
        "3l7nfmid00",
        "Deleted Mid",
        base_time + Duration::seconds(1),
        Some(&root_uri),
        Some(&root_uri),
        Some(Utc::now()),
    )
    .await;
    insert_post(
        &pool,
        SPACE_1,
        &parent_uri,
        BOB_DID,
        "3l7nfpar00",
        "Active Parent",
        base_time + Duration::seconds(2),
        Some(&mid_deleted_uri),
        Some(&root_uri),
        None,
    )
    .await;
    insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        BOB_DID,
        "3l7nftgt00",
        "Target",
        base_time + Duration::seconds(3),
        Some(&parent_uri),
        Some(&root_uri),
        None,
    )
    .await;

    let out = get_post_thread(
        &state,
        BOB_DID,
        &format!("at://{BOB_DID}/app.bsky.feed.post/3l7nftgt00"),
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("get_post_thread must succeed");

    let parent_tvp = match out.thread.parent {
        Some(ThreadViewPostParent::ThreadViewPost(tvp)) => tvp,
        other => panic!("Expected active parent ThreadViewPost, got {other:?}"),
    };
    assert_eq!(
        parent_tvp.post.uri.as_str(),
        format!("at://{BOB_DID}/app.bsky.feed.post/3l7nfpar00")
    );
    match parent_tvp.parent {
        Some(ThreadViewPostParent::NotFoundPost(nfp)) => {
            assert!(nfp.not_found);
            assert_eq!(
                nfp.uri.as_str(),
                format!("at://{ALICE_DID}/app.bsky.feed.post/3l7nfmid00")
            );
        }
        other => panic!("Expected NotFoundPost for deleted intermediate ancestor, got {other:?}"),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn mixed_uri_formats_resolve_ancestors_replies_and_engagement(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::minutes(10);

    // Root stored as Space-scoped URI, referenced by standard AT-URI in parent_uri/root_uri
    let root_space = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7mixroot");
    let root_std = format!("at://{ALICE_DID}/app.bsky.feed.post/3l7mixroot");

    // Target stored as standard AT-URI, referenced by Space-scoped URI in reply's parent_uri
    let target_std = format!("at://{BOB_DID}/app.bsky.feed.post/3l7mixtgt0");
    let target_space = format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.post/3l7mixtgt0");

    // Reply stored as Space-scoped URI
    let reply_space = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7mixrep0");

    let root_cid = insert_post(
        &pool,
        SPACE_1,
        &root_space,
        ALICE_DID,
        "3l7mixroot",
        "Mixed Root",
        base_time,
        None,
        None,
        None,
    )
    .await;

    let target_cid = insert_post(
        &pool,
        SPACE_1,
        &target_std,
        BOB_DID,
        "3l7mixtgt0",
        "Mixed Target",
        base_time + Duration::seconds(1),
        Some(&root_std), // standard AT-URI pointing to space-scoped root
        Some(&root_std),
        None,
    )
    .await;

    insert_post(
        &pool,
        SPACE_1,
        &reply_space,
        ALICE_DID,
        "3l7mixrep0",
        "Mixed Reply",
        base_time + Duration::seconds(2),
        Some(&target_space), // space-scoped URI pointing to standard-form target
        Some(&root_space),
        None,
    )
    .await;

    // Likes on root and target
    insert_like(
        &pool,
        SPACE_1,
        &format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.like/3l7mixl1"),
        BOB_DID,
        "3l7mixl1",
        &root_space,
        &root_cid,
    )
    .await;
    insert_like(
        &pool,
        SPACE_1,
        &format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.like/3l7mixl2"),
        ALICE_DID,
        "3l7mixl2",
        &target_std,
        &target_cid,
    )
    .await;
    insert_like(
        &pool,
        SPACE_1,
        &format!("{SPACE_1}/{BOB_DID}/app.bsky.feed.like/3l7mixl3"),
        BOB_DID,
        "3l7mixl3",
        &target_std,
        &target_cid,
    )
    .await;

    let out = get_post_thread(
        &state,
        BOB_DID,
        &target_space,
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("mixed URI thread must resolve");

    // Target engagement: 2 likes (Alice + Bob), 1 reply, viewer (Bob) liked
    assert_eq!(out.thread.post.like_count, Some(2));
    assert_eq!(out.thread.post.reply_count, Some(1));
    assert!(out
        .thread
        .post
        .viewer
        .as_ref()
        .and_then(|v| v.like.as_ref())
        .is_some());

    // Parent (root) resolved across mixed URI forms
    let parent = match out.thread.parent {
        Some(ThreadViewPostParent::ThreadViewPost(tvp)) => tvp,
        other => panic!("Expected root ancestor, got {other:?}"),
    };
    assert_eq!(parent.post.uri.as_str(), root_std);
    assert_eq!(parent.post.like_count, Some(1));
    assert_eq!(parent.post.reply_count, Some(1));
    assert!(parent
        .post
        .viewer
        .as_ref()
        .and_then(|v| v.like.as_ref())
        .is_some());

    // Child reply resolved across mixed URI forms
    let replies = out.thread.replies.expect("Expected child reply");
    assert_eq!(replies.len(), 1);
    match &replies[0] {
        ThreadViewPostReplies::ThreadViewPost(tvp) => {
            assert_eq!(
                tvp.post.uri.as_str(),
                format!("at://{ALICE_DID}/app.bsky.feed.post/3l7mixrep0")
            );
        }
        other => panic!("Expected ThreadViewPost reply, got {other:?}"),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn explain_confirms_btree_index_scans_without_regexp_replace(pool: PgPool) {
    let _state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::hours(1);

    // Add a second Space so (space_uri, ...) composite indexes are clearly selective
    sqlx::query(
        "INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at) VALUES ($1, '3l7ctebbbbbbb', $2, 'CTE Space 2', now())",
    )
    .bind(SPACE_2)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // Seed 2,000 records across two spaces and 500 likes so PostgreSQL chooses index scans
    let dummy_json =
        json!({"$type": "app.bsky.feed.post", "text": "x", "createdAt": base_time.to_rfc3339()});
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $3 || '/app.bsky.feed.post/3l7idx' || LPAD(g::TEXT, 5, '0'),
            'bafyidx' || g::TEXT,
            CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END,
            $3,
            'app.bsky.feed.post',
            '3l7idx' || LPAD(g::TEXT, 5, '0'),
            $4,
            now() + (g || ' milliseconds')::INTERVAL,
            now(),
            CASE WHEN g > 2 THEN (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $3 || '/app.bsky.feed.post/3l7idx' || LPAD((g - 2)::TEXT, 5, '0') ELSE NULL END,
            CASE WHEN g > 2 THEN (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $3 || '/app.bsky.feed.post/3l7idx00001' ELSE NULL END
        FROM generate_series(1, 2000) AS g
        "#,
    )
    .bind(SPACE_1)
    .bind(SPACE_2)
    .bind(ALICE_DID)
    .bind(&dummy_json)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at)
        SELECT
            (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $3 || '/app.bsky.feed.like/3l7lidx' || LPAD(g::TEXT, 5, '0'),
            'bafylidx' || g::TEXT,
            CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END,
            $3,
            'app.bsky.feed.like',
            '3l7lidx' || LPAD(g::TEXT, 5, '0'),
            $4,
            now(),
            now()
        FROM generate_series(1, 500) AS g
        "#,
    )
    .bind(SPACE_1)
    .bind(SPACE_2)
    .bind(BOB_DID)
    .bind(&dummy_json)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_likes (uri, space_uri, post_uri, author_did, created_at)
        SELECT
            (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $3 || '/app.bsky.feed.like/3l7lidx' || LPAD(g::TEXT, 5, '0'),
            CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END,
            (CASE WHEN g % 2 = 0 THEN $1 ELSE $2 END) || '/' || $4 || '/app.bsky.feed.post/3l7idx' || LPAD(g::TEXT, 5, '0'),
            $3,
            now()
        FROM generate_series(1, 500) AS g
        "#,
    )
    .bind(SPACE_1)
    .bind(SPACE_2)
    .bind(BOB_DID)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("ANALYZE circle_records")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ANALYZE circle_likes")
        .execute(&pool)
        .await
        .unwrap();

    let sample_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7idx00100");
    let sample_std = format!("at://{ALICE_DID}/app.bsky.feed.post/3l7idx00100");
    let variants = vec![sample_uri.clone(), sample_std.clone()];
    let visited = vec![format!(
        "{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7idx00102"
    )];
    let collections = vec!["app.bsky.feed.post"];

    // 1. EXPLAIN ANCESTORS_CTE_SQL
    let anc_plan: String = sqlx::query_scalar::<_, String>(&format!("EXPLAIN {ANCESTORS_CTE_SQL}"))
        .bind(&variants)
        .bind(SPACE_1)
        .bind(BOB_DID)
        .bind(&collections)
        .bind(80_i64)
        .bind(&visited)
        .fetch_all(&pool)
        .await
        .unwrap()
        .join("\n");
    assert!(
        anc_plan.contains("circle_records_space_uri_idx"),
        "Expected circle_records_space_uri_idx in ancestor CTE plan:\n{anc_plan}"
    );
    assert!(!anc_plan.contains("REGEXP_REPLACE"));

    // 2. EXPLAIN REPLIES_CTE_SQL
    let rep_plan: String = sqlx::query_scalar::<_, String>(&format!("EXPLAIN {REPLIES_CTE_SQL}"))
        .bind(&variants)
        .bind(SPACE_1)
        .bind(BOB_DID)
        .bind(&collections)
        .bind(6_i32)
        .bind(499_i64)
        .fetch_all(&pool)
        .await
        .unwrap()
        .join("\n");
    assert!(
        rep_plan.contains("circle_records_space_parent_idx"),
        "Expected circle_records_space_parent_idx in replies CTE plan:\n{rep_plan}"
    );
    assert!(!rep_plan.contains("REGEXP_REPLACE"));

    // 3. EXPLAIN BATCH_LIKES_SQL
    let likes_plan: String = sqlx::query_scalar::<_, String>(&format!("EXPLAIN {BATCH_LIKES_SQL}"))
        .bind(SPACE_1)
        .bind(&variants)
        .bind(BOB_DID)
        .fetch_all(&pool)
        .await
        .unwrap()
        .join("\n");
    assert!(
        likes_plan.contains("circle_likes_space_post_author_idx"),
        "Expected circle_likes_space_post_author_idx in batched likes plan:\n{likes_plan}"
    );
    assert!(!likes_plan.contains("REGEXP_REPLACE"));

    // 4. EXPLAIN BATCH_REPLY_COUNTS_SQL
    let rc_plan: String =
        sqlx::query_scalar::<_, String>(&format!("EXPLAIN {BATCH_REPLY_COUNTS_SQL}"))
            .bind(SPACE_1)
            .bind(&variants)
            .bind(&collections)
            .fetch_all(&pool)
            .await
            .unwrap()
            .join("\n");
    assert!(
        rc_plan.contains("circle_records_space_parent_idx"),
        "Expected circle_records_space_parent_idx in batched reply counts plan:\n{rc_plan}"
    );
    assert!(!rc_plan.contains("REGEXP_REPLACE"));
}

fn find_plan_node<'a>(
    plan: &'a serde_json::Value,
    node_type: &str,
) -> Option<&'a serde_json::Value> {
    if plan.get("Node Type").and_then(|v| v.as_str()) == Some(node_type) {
        return Some(plan);
    }
    if let Some(plans) = plan.get("Plans").and_then(|v| v.as_array()) {
        for child in plans {
            if let Some(found) = find_plan_node(child, node_type) {
                return Some(found);
            }
        }
    }
    None
}

#[sqlx::test(migrations = "./migrations")]
async fn wide_two_level_reply_tree_bounds_recursive_work_and_response_size(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::hours(2);

    let target_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7wide2root");
    let target_std = format!("at://{ALICE_DID}/app.bsky.feed.post/3l7wide2root");
    insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        ALICE_DID,
        "3l7wide2root",
        "Wide 2-level root",
        base_time,
        None,
        None,
        None,
    )
    .await;

    // Seed an inactive author whose replies must be excluded during expansion
    let inactive_did = "did:plc:inactive-cte-author";
    sqlx::query(
        "INSERT INTO circle_account_status (did, active, status, pds_url, source_seq, relay_url)
         VALUES ($1, false, 'deactivated', 'https://pds.fixture.example.com', 1, 'wss://relay.fixture.example.com/')
         ON CONFLICT (did) DO UPDATE SET active = false, status = 'deactivated'",
    )
    .bind(inactive_did)
    .execute(&pool)
    .await
    .unwrap();
    let inactive_reply_uri = format!("{SPACE_1}/{inactive_did}/app.bsky.feed.post/3l7inact0000");
    insert_post(
        &pool,
        SPACE_1,
        &inactive_reply_uri,
        inactive_did,
        "3l7inact0000",
        "Inactive author reply",
        base_time + Duration::milliseconds(1),
        Some(&target_uri),
        Some(&target_uri),
        None,
    )
    .await;

    // Seed 499 active direct replies (depth 1) and 20 children each (9,980 depth-2 replies = 10,479 total)
    let dummy_json =
        json!({"$type": "app.bsky.feed.post", "text": "wide", "createdAt": base_time.to_rfc3339()});
    let dummy_cid = compute_record_cid(&dummy_json);
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            $1 || '/' || $2 || '/app.bsky.feed.post/3l7w1_' || LPAD(g::TEXT, 4, '0'),
            $6,
            $1,
            $2,
            'app.bsky.feed.post',
            '3l7w1_' || LPAD(g::TEXT, 4, '0'),
            $3,
            $4 + (g || ' milliseconds')::INTERVAL,
            $4 + (g || ' milliseconds')::INTERVAL,
            $5,
            $5
        FROM generate_series(1, 499) AS g
        "#,
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(&dummy_json)
    .bind(base_time + Duration::seconds(1))
    .bind(&target_uri)
    .bind(&dummy_cid)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            $1 || '/' || $2 || '/app.bsky.feed.post/3l7w2_' || LPAD(p::TEXT, 4, '0') || '_' || LPAD(c::TEXT, 2, '0'),
            $7,
            $1,
            $2,
            'app.bsky.feed.post',
            '3l7w2_' || LPAD(p::TEXT, 4, '0') || '_' || LPAD(c::TEXT, 2, '0'),
            $3,
            $4 + ((p * 20 + c) || ' milliseconds')::INTERVAL,
            $4 + ((p * 20 + c) || ' milliseconds')::INTERVAL,
            $1 || '/' || $5 || '/app.bsky.feed.post/3l7w1_' || LPAD(p::TEXT, 4, '0'),
            $6
        FROM generate_series(1, 499) AS p
        CROSS JOIN generate_series(1, 20) AS c
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(&dummy_json)
    .bind(base_time + Duration::seconds(10))
    .bind(BOB_DID)
    .bind(&target_uri)
    .bind(&dummy_cid)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("ANALYZE circle_records")
        .execute(&pool)
        .await
        .unwrap();

    // 1. Measure recursive work with EXPLAIN (ANALYZE, FORMAT JSON) on REPLIES_CTE_SQL
    let variants = vec![target_uri.clone(), target_std.clone()];
    let collections = vec!["app.bsky.feed.post"];
    let explain_json: serde_json::Value =
        sqlx::query_scalar(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {REPLIES_CTE_SQL}"))
            .bind(&variants)
            .bind(SPACE_1)
            .bind(BOB_DID)
            .bind(&collections)
            .bind(6_i32)
            .bind(499_i64)
            .fetch_one(&pool)
            .await
            .expect("EXPLAIN ANALYZE must succeed");

    let root_plan = &explain_json[0]["Plan"];
    let rec_union = find_plan_node(root_plan, "Recursive Union")
        .expect("Expected Recursive Union node in REPLIES_CTE_SQL plan");
    let materialized_rows = rec_union["Actual Rows"]
        .as_u64()
        .expect("Recursive Union must report Actual Rows");
    assert_eq!(
        materialized_rows, 499,
        "Recursive Union must stop once anchor fills 499-reply budget (not materialize all 10,479 rows); plan:\n{}",
        serde_json::to_string_pretty(&explain_json).unwrap()
    );

    // Verify the recursive branch itself materialized 0 rows
    let rec_plans = rec_union["Plans"]
        .as_array()
        .expect("Recursive Union must have anchor and recursive plans");
    assert_eq!(rec_plans.len(), 2);
    let recursive_branch_rows = rec_plans[1]["Actual Rows"]
        .as_u64()
        .expect("Recursive branch must report Actual Rows");
    assert_eq!(
        recursive_branch_rows, 0,
        "Recursive branch must emit 0 rows when anchor exhausts budget"
    );

    // 2. Verify end-to-end get_post_thread response size and deterministic sibling order
    let out = get_post_thread(
        &state,
        BOB_DID,
        &target_std,
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("get_post_thread must succeed");
    let (reply_count, max_depth) = count_reply_nodes_and_depth(out.thread.replies.as_ref());
    assert_eq!(reply_count, 499);
    assert_eq!(max_depth, 1);

    let d1_replies = out.thread.replies.as_ref().unwrap();
    assert_eq!(d1_replies.len(), 499);
    for (idx, item) in d1_replies.iter().enumerate() {
        let ThreadViewPostReplies::ThreadViewPost(tvp) = item else {
            panic!("expected ThreadViewPost");
        };
        let expected_uri = format!("at://{BOB_DID}/app.bsky.feed.post/3l7w1_{:04}", idx + 1);
        assert_eq!(tvp.post.uri.as_str(), expected_uri);
        assert!(tvp.replies.is_none());
    }

    // 3. Verify non-member / unauthorized user triggers zero recursive work
    let non_member_explain: serde_json::Value =
        sqlx::query_scalar(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {REPLIES_CTE_SQL}"))
            .bind(&variants)
            .bind(SPACE_1)
            .bind("did:plc:unauthorized-viewer")
            .bind(&collections)
            .bind(6_i32)
            .bind(499_i64)
            .fetch_one(&pool)
            .await
            .expect("EXPLAIN ANALYZE for non-member must succeed");
    let non_member_union = find_plan_node(&non_member_explain[0]["Plan"], "Recursive Union")
        .expect("Expected Recursive Union node");
    assert_eq!(
        non_member_union["Actual Rows"].as_u64().unwrap(),
        0,
        "Unauthorized viewer must materialize 0 rows in Recursive Union"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn partial_anchor_exhausts_budget_at_depth_two_without_expanding_depth_three(pool: PgPool) {
    let state = setup_state(&pool).await;
    let base_time = Utc::now() - Duration::hours(2);

    let target_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7w3root000");
    let target_std = format!("at://{ALICE_DID}/app.bsky.feed.post/3l7w3root000");
    insert_post(
        &pool,
        SPACE_1,
        &target_uri,
        ALICE_DID,
        "3l7w3root000",
        "3-level partial anchor root",
        base_time,
        None,
        None,
        None,
    )
    .await;

    // 50 direct replies (depth 1), 20 children each (1,000 depth-2), 5 grandchildren each (5,000 depth-3)
    let dummy_json = json!({"$type": "app.bsky.feed.post", "text": "wide3", "createdAt": base_time.to_rfc3339()});
    let dummy_cid = compute_record_cid(&dummy_json);
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            $1 || '/' || $2 || '/app.bsky.feed.post/3l7p1_' || LPAD(g::TEXT, 3, '0'),
            $6,
            $1,
            $2,
            'app.bsky.feed.post',
            '3l7p1_' || LPAD(g::TEXT, 3, '0'),
            $3,
            $4 + (g || ' milliseconds')::INTERVAL,
            $4 + (g || ' milliseconds')::INTERVAL,
            $5,
            $5
        FROM generate_series(1, 50) AS g
        "#,
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(&dummy_json)
    .bind(base_time + Duration::seconds(1))
    .bind(&target_uri)
    .bind(&dummy_cid)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            $1 || '/' || $2 || '/app.bsky.feed.post/3l7p2_' || LPAD(p::TEXT, 3, '0') || '_' || LPAD(c::TEXT, 2, '0'),
            $7,
            $1,
            $2,
            'app.bsky.feed.post',
            '3l7p2_' || LPAD(p::TEXT, 3, '0') || '_' || LPAD(c::TEXT, 2, '0'),
            $3,
            $4 + ((p * 20 + c) || ' milliseconds')::INTERVAL,
            $4 + ((p * 20 + c) || ' milliseconds')::INTERVAL,
            $1 || '/' || $5 || '/app.bsky.feed.post/3l7p1_' || LPAD(p::TEXT, 3, '0'),
            $6
        FROM generate_series(1, 50) AS p
        CROSS JOIN generate_series(1, 20) AS c
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(&dummy_json)
    .bind(base_time + Duration::seconds(10))
    .bind(BOB_DID)
    .bind(&target_uri)
    .bind(&dummy_cid)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at, indexed_at, parent_uri, root_uri)
        SELECT
            $1 || '/' || $2 || '/app.bsky.feed.post/3l7p3_' || LPAD(p::TEXT, 3, '0') || '_' || LPAD(c::TEXT, 2, '0') || '_' || LPAD(gc::TEXT, 2, '0'),
            $7,
            $1,
            $2,
            'app.bsky.feed.post',
            '3l7p3_' || LPAD(p::TEXT, 3, '0') || '_' || LPAD(c::TEXT, 2, '0') || '_' || LPAD(gc::TEXT, 2, '0'),
            $3,
            $4 + ((p * 100 + c * 5 + gc) || ' milliseconds')::INTERVAL,
            $4 + ((p * 100 + c * 5 + gc) || ' milliseconds')::INTERVAL,
            $1 || '/' || $5 || '/app.bsky.feed.post/3l7p2_' || LPAD(p::TEXT, 3, '0') || '_' || LPAD(c::TEXT, 2, '0'),
            $6
        FROM generate_series(1, 50) AS p
        CROSS JOIN generate_series(1, 20) AS c
        CROSS JOIN generate_series(1, 5) AS gc
        "#,
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(&dummy_json)
    .bind(base_time + Duration::seconds(100))
    .bind(ALICE_DID)
    .bind(&target_uri)
    .bind(&dummy_cid)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("ANALYZE circle_records")
        .execute(&pool)
        .await
        .unwrap();

    let variants = vec![target_uri.clone(), target_std.clone()];
    let collections = vec!["app.bsky.feed.post"];
    let explain_json: serde_json::Value =
        sqlx::query_scalar(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {REPLIES_CTE_SQL}"))
            .bind(&variants)
            .bind(SPACE_1)
            .bind(BOB_DID)
            .bind(&collections)
            .bind(6_i32)
            .bind(499_i64)
            .fetch_one(&pool)
            .await
            .expect("EXPLAIN ANALYZE must succeed");

    let rec_union = find_plan_node(&explain_json[0]["Plan"], "Recursive Union")
        .expect("Expected Recursive Union node");
    let materialized_rows = rec_union["Actual Rows"].as_u64().unwrap();
    assert_eq!(
        materialized_rows, 499,
        "Recursive Union must materialize exactly 499 rows (50 depth-1 + 449 depth-2) and never expand depth-3"
    );

    let out = get_post_thread(
        &state,
        BOB_DID,
        &target_std,
        SPACE_1,
        Some(6),
        Some(80),
        false,
    )
    .await
    .expect("get_post_thread must succeed");
    let (reply_count, max_depth) = count_reply_nodes_and_depth(out.thread.replies.as_ref());
    assert_eq!(reply_count, 499);
    assert_eq!(max_depth, 2);
}
