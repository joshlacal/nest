mod support;

use axum::http::{header::RETRY_AFTER, StatusCode};
use axum::response::IntoResponse;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use circle_appview::{
    access::{self, ActiveSpaceCredential},
    auth::{DidDocument, DidResolver, DidService, PublicKeyJwk, VerificationMethod},
    config::{AppState, Config},
    error::{AppError, DEFAULT_RETRY_AFTER_SECS},
    feed, notifications,
    space_client::{
        MockSpaceHostTransport, SpaceAppAccess, SpaceClient, SpaceClientDeps, SpaceConfig,
        SpacePolicy,
    },
};
use p256::elliptic_curve::rand_core::OsRng;
use p256::EncodedPoint;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

const SERVICE_DID: &str = "did:web:circles.catbird.blue#atproto_circles";
const VIEWER_DID: &str = "did:plc:viewer-batch-test";
const RELAY_URL: &str = "wss://relay.fixture.example.com/";

struct Fixture {
    state: AppState,
    mock: Arc<MockSpaceHostTransport>,
    pool: PgPool,
}

fn register_did_doc(
    resolver: &DidResolver,
    did: &str,
    key: &p256::ecdsa::SigningKey,
    services: Vec<DidService>,
) {
    let vk = key.verifying_key();
    let point = EncodedPoint::from(vk);
    let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());

    let p256_sec1 = vk.to_encoded_point(true);
    let mut multikey_bytes = vec![0x80, 0x24];
    multikey_bytes.extend_from_slice(p256_sec1.as_bytes());
    let multikey = multibase::encode(multibase::Base::Base58Btc, &multikey_bytes);

    resolver.insert_cached(
        did.into(),
        DidDocument {
            id: did.into(),
            verification_method: vec![VerificationMethod {
                id: format!("{did}#atproto"),
                r#type: "Multikey".into(),
                controller: did.into(),
                public_key_jwk: Some(PublicKeyJwk {
                    kty: "EC".into(),
                    crv: "P-256".into(),
                    x,
                    y: Some(y),
                    kid: None,
                }),
                public_key_multibase: Some(multikey),
            }],
            service: services,
        },
    );
}

async fn setup_fixture(pool: PgPool, authorities: &[String]) -> Fixture {
    let mut all_dids: Vec<&str> = vec![VIEWER_DID];
    all_dids.extend(authorities.iter().map(String::as_str));
    support::healthy_identity_fixture(&pool, &all_dids).await;

    let config = Config {
        host: "127.0.0.1".into(),
        port: 3002,
        database_url: "postgres://localhost/postgres".into(),
        service_did: SERVICE_DID.into(),
        plc_directory_url: "https://plc.directory".into(),
        identity_relay_url: Some(url::Url::parse(RELAY_URL).unwrap()),
        public_appview_url: "https://public.api.bsky.app".into(),
        circle_media_base_url: url::Url::parse("https://media.catbird.blue").unwrap(),
        appview_base_url: "http://127.0.0.1:3002".into(),
        oauth_key_id: None,
        oauth_signing_key_path: None,
        oauth_signing_key_hex: None,
        push_key_id: format!("{SERVICE_DID}#atproto_circles"),
        push_signing_key_path: None,
        push_signing_key_hex: None,
    };

    let mock = Arc::new(MockSpaceHostTransport::new());
    let space_client = Arc::new(SpaceClient::with_transport(mock.clone()));
    let did_resolver = Arc::new(DidResolver::new(
        config.plc_directory_url.clone(),
        reqwest::Client::new(),
    ));
    let oauth_service = Arc::new(circle_appview::oauth::OAuthService::new(
        pool.clone(),
        config.appview_base_url.clone(),
        p256::ecdsa::SigningKey::random(&mut OsRng),
        None,
    ));
    space_client.set_deps(SpaceClientDeps {
        http_client: reqwest::Client::new(),
        did_resolver: did_resolver.clone(),
        oauth_service: oauth_service.clone(),
    });

    let credential_store = Arc::new(access::CredentialStore::new());
    let profile_hydrator = Arc::new(circle_appview::hydration::ProfileHydrator::new(
        "http://127.0.0.1:1".into(),
        reqwest::Client::new(),
    ));

    register_did_doc(
        &did_resolver,
        VIEWER_DID,
        &p256::ecdsa::SigningKey::random(&mut OsRng),
        vec![],
    );
    for auth in authorities {
        register_did_doc(
            &did_resolver,
            auth,
            &p256::ecdsa::SigningKey::random(&mut OsRng),
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: "https://space-host.example.com".into(),
            }],
        );
    }

    let state = AppState {
        config: Arc::new(config),
        db: pool.clone(),
        http_client: reqwest::Client::new(),
        did_resolver,
        credential_store,
        space_client,
        space_locks: Arc::new(access::SpaceLockManager::new()),
        member_refresh: Default::default(),
        listing_resume: Default::default(),
        profile_hydrator,
        oauth_service,
        push_client: None,
        story_halves: None,
    };

    Fixture { state, mock, pool }
}

async fn seed_circle(
    f: &Fixture,
    idx: usize,
    authority_did: &str,
    members: &[&str],
    refreshed_secs_ago: i64,
) -> (String, String) {
    let suffix = (b'a' + (idx as u8 % 26)) as char;
    let tid = format!("3l7circleaaa{suffix}");
    let space_uri = format!("at:space/{authority_did}/blue.catbird.circle/{tid}");
    let refreshed_at = Utc::now() - Duration::seconds(refreshed_secs_ago);

    sqlx::query(
        "INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted, access_epoch) \
         VALUES ($1, $2, $3, $4, now(), true, 1)",
    )
    .bind(&space_uri)
    .bind(&tid)
    .bind(authority_did)
    .bind(format!("Circle {idx}"))
    .execute(&f.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO circle_member_cache_meta (space_uri, last_refreshed_at, member_count, access_epoch, app_access_granted) \
         VALUES ($1, $2, $3, 1, true)",
    )
    .bind(&space_uri)
    .bind(refreshed_at)
    .bind(members.len() as i32)
    .execute(&f.pool)
    .await
    .unwrap();

    for member in members {
        sqlx::query(
            "INSERT INTO circle_member_cache (space_uri, member_did, can_read, can_write, cached_at) \
             VALUES ($1, $2, true, true, $3)",
        )
        .bind(&space_uri)
        .bind(member)
        .bind(refreshed_at)
        .execute(&f.pool)
        .await
        .unwrap();
    }

    f.mock.set_space_config(
        &space_uri,
        SpaceConfig {
            authority: authority_did.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: tid.clone(),
            app_access: SpaceAppAccess::AllowList(vec![f.state.oauth_service.client_id.clone()]),
            read_policy: SpacePolicy::MemberList,
            write_policy: SpacePolicy::MemberList,
            user_policy: None,
            name: Some(format!("Circle {idx}")),
            description: None,
        },
    );
    f.mock.set_space_members(
        &space_uri,
        members.iter().map(|did| (*did).to_string()).collect(),
    );
    f.state
        .credential_store
        .insert(
            space_uri.clone(),
            ActiveSpaceCredential {
                token: format!("cred-{idx}"),
                signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    (space_uri, tid)
}

fn error_signature(res: Result<(), AppError>) -> Result<(), (u16, Option<String>)> {
    res.map_err(|err| {
        let resp = err.into_response();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        (resp.status().as_u16(), retry_after)
    })
}

fn error_variant_name(res: &Result<(), AppError>) -> &'static str {
    match res {
        Ok(()) => "Ok",
        Err(AppError::AccessRemoved(_)) => "AccessRemoved",
        Err(AppError::Forbidden(_)) => "Forbidden",
        Err(AppError::NotFound(_)) => "NotFound",
        Err(AppError::UnsupportedPds(_)) => "UnsupportedPds",
        Err(AppError::ServiceUnavailable { .. }) => "ServiceUnavailable",
        Err(AppError::UpstreamUnavailable(_)) => "UpstreamUnavailable",
        Err(AppError::Unauthorized(_)) => "Unauthorized",
        Err(AppError::InvalidRequest(_)) => "InvalidRequest",
        Err(AppError::Conflict(_)) => "Conflict",
        Err(AppError::TooManyRequests(_)) => "TooManyRequests",
        Err(AppError::Database(_)) => "Database",
        Err(AppError::Internal(_)) => "Internal",
    }
}

async fn db_xact_commits(pool: &PgPool) -> i64 {
    sqlx::query("SELECT pg_stat_force_next_flush(), pg_stat_clear_snapshot()")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query_scalar(
        "SELECT pg_stat_get_db_xact_commit(oid) FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn batched_access_parity_with_single_space_check(pool: PgPool) {
    let authorities: Vec<String> = (0..3).map(|i| format!("did:plc:auth-parity-{i}")).collect();
    let f = setup_fixture(pool, &authorities).await;

    let (space_ok, _) =
        seed_circle(&f, 0, &authorities[0], &[VIEWER_DID, &authorities[0]], 5).await;
    let (space_tombstoned, _) =
        seed_circle(&f, 1, &authorities[1], &[VIEWER_DID, &authorities[1]], 5).await;
    let (space_removed, _) = seed_circle(&f, 2, &authorities[2], &[&authorities[2]], 5).await;

    // 1. Authorized member
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "Ok");
    assert_eq!(error_variant_name(&batched), error_variant_name(&single));

    // 2. Authority owner omitted from member cache
    sqlx::query("DELETE FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2")
        .bind(&space_ok)
        .bind(&authorities[0])
        .execute(&f.pool)
        .await
        .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, &authorities[0]).await;
    let batched =
        access::check_members_access(&f.state, [space_ok.as_str()], &authorities[0]).await;
    assert_eq!(error_variant_name(&single), "Ok");
    assert_eq!(error_variant_name(&batched), "Ok");

    // 3. Removed member (not in member cache or PDS list -> AccessRemoved)
    let single = access::check_member_access(&f.state, &space_removed, VIEWER_DID).await;
    let batched = access::check_members_access(
        &f.state,
        [space_ok.as_str(), space_removed.as_str()],
        VIEWER_DID,
    )
    .await;
    assert_eq!(error_variant_name(&single), "AccessRemoved");
    assert_eq!(error_variant_name(&batched), "AccessRemoved");

    // 4. Tombstoned Circle -> AccessRemoved
    sqlx::query("UPDATE circles SET deleted_at = now() WHERE space_uri = $1")
        .bind(&space_tombstoned)
        .execute(&f.pool)
        .await
        .unwrap();
    let single = access::check_member_access(&f.state, &space_tombstoned, VIEWER_DID).await;
    let batched = access::check_members_access(
        &f.state,
        [space_ok.as_str(), space_tombstoned.as_str()],
        VIEWER_DID,
    )
    .await;
    assert_eq!(error_variant_name(&single), "AccessRemoved");
    assert_eq!(error_variant_name(&batched), "AccessRemoved");

    // 5. Missing Circle -> NotFound
    let missing = "at:space/did:plc:missing/blue.catbird.circle/3l7missing001";
    let single = access::check_member_access(&f.state, missing, VIEWER_DID).await;
    let batched =
        access::check_members_access(&f.state, [space_ok.as_str(), missing], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "NotFound");
    assert_eq!(error_variant_name(&batched), "NotFound");

    // 6. Inactive authority (suspended -> Forbidden, deleted -> AccessRemoved)
    sqlx::query(
        "UPDATE circle_account_status SET active = false, status = 'suspended' WHERE did = $1",
    )
    .bind(&authorities[0])
    .execute(&f.pool)
    .await
    .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "Forbidden");
    assert_eq!(error_variant_name(&batched), "Forbidden");

    sqlx::query(
        "UPDATE circle_account_status SET active = false, status = 'deleted' WHERE did = $1",
    )
    .bind(&authorities[0])
    .execute(&f.pool)
    .await
    .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "AccessRemoved");
    assert_eq!(error_variant_name(&batched), "AccessRemoved");

    // Restore authority, test inactive viewer (suspended -> Forbidden, moderated -> Forbidden)
    sqlx::query("UPDATE circle_account_status SET active = true, status = NULL WHERE did = $1")
        .bind(&authorities[0])
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE circle_account_status SET active = false, status = 'deactivated' WHERE did = $1",
    )
    .bind(VIEWER_DID)
    .execute(&f.pool)
    .await
    .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "Forbidden");
    assert_eq!(error_variant_name(&batched), "Forbidden");

    // Restore viewer, test operator moderation label on viewer -> Forbidden
    sqlx::query("UPDATE circle_account_status SET active = true, status = NULL WHERE did = $1")
        .bind(VIEWER_DID)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO moderation_account_labels (src, did, val, cts, exp, neg, updated_at) \
         VALUES ('did:plc:ozone', $1, '!takedown', now(), NULL, false, now())",
    )
    .bind(VIEWER_DID)
    .execute(&f.pool)
    .await
    .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "Forbidden");
    assert_eq!(error_variant_name(&batched), "Forbidden");

    // Clean label and test unhealthy relay -> 503 ServiceUnavailable with DEFAULT_RETRY_AFTER_SECS
    sqlx::query("DELETE FROM moderation_account_labels WHERE did = $1")
        .bind(VIEWER_DID)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE circle_identity_cursor SET caught_up = false WHERE relay_url = $1")
        .bind(RELAY_URL)
        .execute(&f.pool)
        .await
        .unwrap();
    let single = access::check_member_access(&f.state, &space_ok, VIEWER_DID).await;
    let batched = access::check_members_access(&f.state, [space_ok.as_str()], VIEWER_DID).await;
    assert_eq!(error_variant_name(&single), "ServiceUnavailable");
    assert_eq!(error_variant_name(&batched), "ServiceUnavailable");
    let expected_sig = Err((
        StatusCode::SERVICE_UNAVAILABLE.as_u16(),
        Some(DEFAULT_RETRY_AFTER_SECS.to_string()),
    ));
    assert_eq!(error_signature(single), expected_sig);
    assert_eq!(error_signature(batched), expected_sig);
}

#[sqlx::test(migrations = "./migrations")]
async fn fifteen_circles_warm_cache_hit_runs_at_most_five_sql_queries(pool: PgPool) {
    let authorities: Vec<String> = (0..15)
        .map(|i| format!("did:plc:auth-budget-{i:02}"))
        .collect();
    let f = setup_fixture(pool, &authorities).await;

    let mut spaces = Vec::with_capacity(15);
    for (i, auth) in authorities.iter().enumerate() {
        let (space_uri, _) = seed_circle(&f, i, auth, &[VIEWER_DID, auth], 5).await;
        spaces.push(space_uri);
    }

    // Use a single-connection pool against the same isolated test database so
    // prepared-statement warmup is deterministic across calls (no pool-connection
    // cold-prepare noise in pg_stat_database.xact_commit).
    let single_conn_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*f.pool.connect_options()).clone())
        .await
        .unwrap();
    let mut single_conn_state = f.state.clone();
    single_conn_state.db = single_conn_pool.clone();

    // Warm up the connection's prepared-statement cache once so sqlx's initial
    // Parse/Describe round-trips aren't double-counted as extra SQL queries.
    access::check_members_access(
        &single_conn_state,
        spaces.iter().map(String::as_str),
        VIEWER_DID,
    )
    .await
    .expect("warmup must authorize");
    circle_appview::identity_events::require_active_accounts(
        &single_conn_state.db,
        authorities.iter().map(String::as_str),
    )
    .await
    .expect("warmup authorities must pass");

    let _ = db_xact_commits(&single_conn_pool).await;
    let baseline_delta = {
        let a = db_xact_commits(&single_conn_pool).await;
        let b = db_xact_commits(&single_conn_pool).await;
        b - a
    };

    let before = db_xact_commits(&single_conn_pool).await;
    access::check_members_access(
        &single_conn_state,
        spaces.iter().map(String::as_str),
        VIEWER_DID,
    )
    .await
    .expect("15 warm Circles must authorize");
    circle_appview::identity_events::require_active_accounts(
        &single_conn_state.db,
        authorities.iter().map(String::as_str),
    )
    .await
    .expect("15 active authorities must pass");
    let after = db_xact_commits(&single_conn_pool).await;

    let query_count = (after - before) - baseline_delta;
    assert!(
        (1..=5).contains(&query_count),
        "expected between 1 and 5 SQL queries for 15-Circle post-hydration verification, got {query_count}"
    );
    assert_eq!(
        query_count, 4,
        "expected exactly 4 SQL queries (3 for check_members_access + 1 for require_active_accounts), got {query_count}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn soft_stale_circle_authorizes_immediately_and_refreshes_in_background(pool: PgPool) {
    let authorities = vec!["did:plc:auth-soft-stale".to_string()];
    let f = setup_fixture(pool, &authorities).await;
    // 60s old: past soft TTL (30s) and within hard TTL (120s).
    let (space_uri, _) =
        seed_circle(&f, 0, &authorities[0], &[VIEWER_DID, &authorities[0]], 60).await;

    let before: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    access::check_members_access(&f.state, [space_uri.as_str()], VIEWER_DID)
        .await
        .expect("soft-stale Circle must authorize immediately");

    // Wait briefly for the spawned background refresh to update last_refreshed_at.
    let mut refreshed = false;
    for _ in 0..40 {
        let after: chrono::DateTime<Utc> = sqlx::query_scalar(
            "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
        )
        .bind(&space_uri)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if after > before {
            refreshed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        refreshed,
        "soft-stale Circle must trigger a background member cache refresh"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn multi_circle_mixed_freshness_refreshes_only_stale_circle(pool: PgPool) {
    let authorities: Vec<String> = (0..15)
        .map(|i| format!("did:plc:auth-stale-{i:02}"))
        .collect();
    let f = setup_fixture(pool, &authorities).await;

    let mut spaces = Vec::with_capacity(15);
    for (i, auth) in authorities.iter().enumerate() {
        // Circle 7 is hard-stale (180s ago); all others are fresh (5s ago).
        let age = if i == 7 { 180 } else { 5 };
        let (space_uri, _) = seed_circle(&f, i, auth, &[VIEWER_DID, auth], age).await;
        spaces.push(space_uri);
    }

    let before_fresh: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(&spaces[0])
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let before_stale: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(&spaces[7])
    .fetch_one(&f.pool)
    .await
    .unwrap();

    access::check_members_access(&f.state, spaces.iter().map(String::as_str), VIEWER_DID)
        .await
        .expect("fresh Circles + refreshed stale Circle must authorize");

    let after_fresh: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(&spaces[0])
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let after_stale: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_refreshed_at FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(&spaces[7])
    .fetch_one(&f.pool)
    .await
    .unwrap();

    assert_eq!(
        after_fresh, before_fresh,
        "fresh Circle must not be refreshed against PDS"
    );
    assert!(
        after_stale > before_stale,
        "hard-stale Circle must be refreshed against PDS"
    );

    // If the stale Circle's PDS removes VIEWER_DID, batched check returns AccessRemoved.
    f.mock
        .set_space_members(&spaces[7], vec![authorities[7].clone()]);
    sqlx::query(
        "UPDATE circle_member_cache_meta SET last_refreshed_at = now() - INTERVAL '180 seconds' WHERE space_uri = $1",
    )
    .bind(&spaces[7])
    .execute(&f.pool)
    .await
    .unwrap();

    let denied =
        access::check_members_access(&f.state, spaces.iter().map(String::as_str), VIEWER_DID).await;
    assert_eq!(error_variant_name(&denied), "AccessRemoved");
}

#[sqlx::test(migrations = "./migrations")]
async fn feed_and_notifications_across_fifteen_circles_with_batched_engagement(pool: PgPool) {
    // 1. Seed 15 Circles with posts, likes (including viewer like + inactive liker),
    //    replies (including active + inactive + stale-key), key versions, and notifications.
    let authorities: Vec<String> = (0..15)
        .map(|i| format!("did:plc:auth-feed-{i:02}"))
        .collect();
    let f = setup_fixture(pool, &authorities).await;

    let inactive_did = "did:plc:inactive-engager";
    sqlx::query(
        "INSERT INTO circle_account_status (did, active, status, pds_url, source_seq, relay_url) \
         VALUES ($1, false, 'suspended', 'https://pds.fixture.example', 1, $2)",
    )
    .bind(inactive_did)
    .bind(RELAY_URL)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut spaces = Vec::with_capacity(15);
    for (i, auth) in authorities.iter().enumerate() {
        let (space_uri, _) = seed_circle(&f, i, auth, &[VIEWER_DID, auth], 5).await;

        // Key version for each Circle (1..=15)
        let key_ver = (i as i64) + 1;
        sqlx::query(
            "INSERT INTO circle_keys (space_uri, key_version, uri, cid, owner_did, record_json, created_at) \
             VALUES ($1, $2, $3, 'bafyreikeycid', $4, '{}'::jsonb, now())",
        )
        .bind(&space_uri)
        .bind(key_ver)
        .bind(format!("{space_uri}/{auth}/blue.catbird.circle.key/3l7key{i:04}"))
        .bind(auth)
        .execute(&f.pool)
        .await
        .unwrap();

        // Top-level post
        let post_uri = format!("{space_uri}/{auth}/app.bsky.feed.post/3l7post{i:04}");
        let post_time = Utc::now() - Duration::seconds((15 - i) as i64);
        sqlx::query(
            "INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, indexed_at, created_at) \
             VALUES ($1, 'bafyreipostcid1111111111111111111111111111111111111111111111', $2, $3, 'app.bsky.feed.post', $4, $5, $6, $6)",
        )
        .bind(&post_uri)
        .bind(&space_uri)
        .bind(auth)
        .bind(format!("3l7post{i:04}"))
        .bind(json!({"$type": "app.bsky.feed.post", "text": format!("Hello circle {i}"), "createdAt": post_time.to_rfc3339()}))
        .bind(post_time)
        .execute(&f.pool)
        .await
        .unwrap();

        // Viewer like + authority like + inactive liker (inactive must be excluded)
        for (liker, rkey) in [
            (VIEWER_DID, format!("3l7likev{i:03}")),
            (auth.as_str(), format!("3l7likea{i:03}")),
            (inactive_did, format!("3l7likei{i:03}")),
        ] {
            let like_uri = format!("{space_uri}/{liker}/app.bsky.feed.like/{rkey}");
            sqlx::query(
                "INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, indexed_at, created_at) \
                 VALUES ($1, 'bafyreilikecid1111111111111111111111111111111111111111111111', $2, $3, 'app.bsky.feed.like', $4, '{}'::jsonb, now(), now())",
            )
            .bind(&like_uri)
            .bind(&space_uri)
            .bind(liker)
            .bind(&rkey)
            .execute(&f.pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO circle_likes (uri, space_uri, post_uri, author_did, created_at) \
                 VALUES ($1, $2, $3, $4, now())",
            )
            .bind(&like_uri)
            .bind(&space_uri)
            .bind(&post_uri)
            .bind(liker)
            .execute(&f.pool)
            .await
            .unwrap();
        }

        // 1 active reply + 1 inactive reply + 1 stale-key reply (only active counts)
        for (replier, rkey, stale_key) in [
            (VIEWER_DID, format!("3l7repv{i:04}"), false),
            (inactive_did, format!("3l7repi{i:04}"), false),
            (auth.as_str(), format!("3l7reps{i:04}"), true),
        ] {
            let rep_uri = format!("{space_uri}/{replier}/app.bsky.feed.post/{rkey}");
            sqlx::query(
                "INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, indexed_at, created_at, parent_uri, root_uri, stale_key) \
                 VALUES ($1, 'bafyreirepcid11111111111111111111111111111111111111111111111', $2, $3, 'app.bsky.feed.post', $4, '{}'::jsonb, now(), now(), $5, $5, $6)",
            )
            .bind(&rep_uri)
            .bind(&space_uri)
            .bind(replier)
            .bind(&rkey)
            .bind(&post_uri)
            .bind(stale_key)
            .execute(&f.pool)
            .await
            .unwrap();
        }

        // Notification in each Circle
        let notif_source_uri = format!("{space_uri}/{auth}/app.bsky.feed.like/3l7likea{i:03}");
        sqlx::query(
            "INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, created_at) \
             VALUES ($1, $2, $3, $4, 'like', $5, $6, $7)",
        )
        .bind(Uuid::new_v4())
        .bind(VIEWER_DID)
        .bind(&space_uri)
        .bind(auth)
        .bind(&post_uri)
        .bind(&notif_source_uri)
        .bind(post_time)
        .execute(&f.pool)
        .await
        .unwrap();

        spaces.push(space_uri);
    }

    // 2. Call get_feed across all 15 Circles and verify ordering, counts, viewer like, and key versions.
    let feed_out = feed::get_feed(&f.state, VIEWER_DID, None, Some(50), None, false)
        .await
        .expect("get_feed across 15 Circles must succeed");
    assert_eq!(feed_out.feed.len(), 15);
    assert!(
        feed_out.cursor.is_none(),
        "single page covering all 15 posts must not return a next cursor"
    );
    let expected_uris: Vec<String> = feed_out
        .feed
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let post = &support::plain(item).post;
            let expected_rkey = format!("3l7post{:04}", 14 - idx);
            assert!(
                post.uri.as_str().ends_with(&expected_rkey),
                "item {idx} must be ordered newest-first (expected suffix {expected_rkey}, got {})",
                post.uri.as_str()
            );
            assert_eq!(
                post.like_count,
                Some(2),
                "item {idx} must count only active likes"
            );
            assert_eq!(
                post.reply_count,
                Some(1),
                "item {idx} must count only active non-stale replies"
            );
            assert!(
                post.viewer.as_ref().and_then(|v| v.like.as_ref()).is_some(),
                "item {idx} must include viewer like URI"
            );
            assert!(
                item.circle.latest_key_version.is_some(),
                "item {idx} must include batched latest_key_version"
            );
            post.uri.as_str().to_string()
        })
        .collect();

    // 3. Verify cursor pagination across 3 pages (6 + 6 + 3) preserves exact order and engagement.
    let mut paginated_uris = Vec::with_capacity(15);
    let mut cursor: Option<String> = None;
    let mut page_sizes = Vec::new();
    loop {
        let page = feed::get_feed(
            &f.state,
            VIEWER_DID,
            None,
            Some(6),
            cursor.as_deref(),
            false,
        )
        .await
        .expect("paginated get_feed must succeed");
        page_sizes.push(page.feed.len());
        for item in &page.feed {
            let post = &support::plain(item).post;
            assert_eq!(post.like_count, Some(2));
            assert_eq!(post.reply_count, Some(1));
            assert!(post.viewer.as_ref().and_then(|v| v.like.as_ref()).is_some());
            assert!(item.circle.latest_key_version.is_some());
            paginated_uris.push(post.uri.as_str().to_string());
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(page_sizes, vec![6, 6, 3]);
    assert_eq!(paginated_uris, expected_uris);

    // 4. Call list_notifications across all 15 Circles.
    let notif_out = notifications::list_notifications(&f.state, VIEWER_DID, Some(50), None)
        .await
        .expect("list_notifications across 15 Circles must succeed");
    assert_eq!(notif_out.notifications.len(), 15);

    // 5. Verify feed.rs uses summary_key_versions and makes zero per-row calls to summary_key_version.
    let feed_src = include_str!("../src/feed.rs");
    let get_feed_body = feed_src
        .split("pub async fn get_feed(")
        .nth(1)
        .expect("get_feed must exist in feed.rs");
    assert!(
        get_feed_body.contains("summary_key_versions("),
        "get_feed must call summary_key_versions"
    );
    assert!(
        !get_feed_body.contains("summary_key_version("),
        "get_feed must not call per-row summary_key_version"
    );
}
