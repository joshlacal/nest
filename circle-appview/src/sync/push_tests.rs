use super::{CredentialStore, DidResolver, SpaceClient, SpaceLockManager, SyncEngine};
use crate::push::{CirclePushClient, CirclePushPayload};
use axum::{routing::post, Json, Router};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};

const SPACE: &str = "at:space/did:web:owner.test/blue.catbird.circle.space/3l7privacyaaa";

async fn activity_fixture(
    db: &PgPool,
    url: String,
    count: usize,
) -> (SyncEngine, Vec<(String, String)>) {
    sqlx::query("INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at) VALUES ($1, '3l7privacyaaa', 'did:web:owner.test', 'Test Circle', now())")
        .bind(SPACE).execute(db).await.unwrap();
    sqlx::query("INSERT INTO circle_member_cache_meta (space_uri, member_count) VALUES ($1, $2)")
        .bind(SPACE)
        .bind(count as i32)
        .execute(db)
        .await
        .unwrap();
    let recipients: Vec<_> = (0..count)
        .map(|i| format!("did:web:reader{i}.test"))
        .collect();
    sqlx::query(
        "INSERT INTO circle_member_cache (space_uri, member_did) SELECT $1, unnest($2::text[])",
    )
    .bind(SPACE)
    .bind(&recipients)
    .execute(db)
    .await
    .unwrap();
    let http = reqwest::Client::new();
    let push = Arc::new(CirclePushClient::new(
        Some(url),
        "did:web:appview.test".into(),
        "did:web:appview.test#atproto_circles".into(),
        None,
        p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng),
        http.clone(),
    ));
    let engine = SyncEngine::with_services(
        db.clone(),
        Arc::new(SpaceClient::new()),
        Arc::new(CredentialStore::new()),
        Arc::new(DidResolver::new("https://directory.test".into(), http)),
        Arc::new(SpaceLockManager::new()),
    )
    .with_push_client(push);
    (
        engine,
        recipients
            .into_iter()
            .map(|did| (did, SPACE.to_string()))
            .collect(),
    )
}

#[sqlx::test(migrations = "./migrations")]
async fn push_overlaps_independent_recipients_and_checks_access_when_a_slot_opens(pool: PgPool) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let gate = Arc::new(Semaphore::new(0));
    let arrivals = gate.clone();
    let app = Router::new().route(
        "/push",
        post(move |Json(body): Json<CirclePushPayload>| {
            let gate = arrivals.clone();
            let tx = tx.clone();
            async move {
                tx.send(body.recipient_did).unwrap();
                gate.acquire().await.unwrap().forget();
                Json(serde_json::json!({"status":"ok","delivered":1}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/push", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let width = super::MAX_CONCURRENT_ACTIVITY_PUSHES;
    let (engine, recipients) = activity_fixture(&pool, url, width + 2).await;
    let revoked = recipients[width].0.clone();
    let last = recipients[width + 1].0.clone();
    let expected: std::collections::HashSet<_> = recipients[..width]
        .iter()
        .map(|(did, _)| did.clone())
        .collect();
    let dispatch = engine.push_activity(recipients);
    let observe = async {
        let mut started = std::collections::HashSet::new();
        for _ in 0..width {
            started.insert(rx.recv().await.unwrap());
        }
        assert_eq!(started, expected);
        // The queued member loses access while the initial HTTP requests are still in flight.
        sqlx::query("UPDATE circle_member_cache SET can_read = false WHERE space_uri = $1 AND member_did = $2")
            .bind(SPACE).bind(&revoked).execute(&pool).await.unwrap();
        gate.add_permits(width + 2);
        assert_eq!(rx.recv().await.unwrap(), last);
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(dispatch, observe)
    })
    .await
    .expect("push dispatch stalled behind an unrelated recipient");
    assert!(rx.try_recv().is_err());
    server.abort();
}
