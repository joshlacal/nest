mod support;
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use circle_appview::{
    access::ActiveSpaceCredential,
    auth::{DidDocument, PublicKeyJwk, VerificationMethod},
    config::{AppState, Config},
    db,
    purge::{deactivate_author, delete_space, remove_member},
    routes::create_router,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::Signature;
use p256::elliptic_curve::rand_core::OsRng;
use p256::EncodedPoint;
use petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic;
use petrel_catbird::generated::blue::catbird::circle::defs::NotificationReason;
use petrel_catbird::generated::blue::catbird::circle::list_notifications::Output as ListNotificationsOutput;
use petrel_catbird::generated::blue::catbird::circle::report_record::Output as ReportRecordOutput;
use petrel_core::Did;
use petrel_core::Handle;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use support::{fixture_commit, fixture_star};
use tower::ServiceExt;
use uuid::Uuid;

const CIRCLE_AUDIENCE: &str = "did:web:circles.catbird.blue#atproto_circles";
const ALICE_DID: &str = "did:plc:alice-privacy-owner";
const BOB_DID: &str = "did:plc:bob-privacy-member";
const DAVE_DID: &str = "did:plc:dave-privacy-unauthorized";
const MEDIA_BASE: &str = "https://media.catbird.blue";
const SPACE_1: &str = "at:space/did:plc:alice-privacy-owner/blue.catbird.circle/3l7privacy1";
const SPACE_2: &str = "at:space/did:plc:dave-privacy-unauthorized/blue.catbird.circle/3l7privacy2";

/// Exercises the retained media implementation directly, without enabling the
/// production route or claiming private-blob host qualification.
fn media_core_fixture_router(state: AppState) -> axum::Router {
    use axum::{
        extract::{Extension, State},
        middleware,
        routing::get,
    };
    async fn core(
        Extension(user): Extension<circle_appview::auth::AuthenticatedUser>,
        query: circle_appview::handlers::media::MediaQuery,
        State(state): State<AppState>,
    ) -> Result<axum::response::Response, circle_appview::error::AppError> {
        circle_appview::media::get_media(
            &state,
            user,
            query.space.as_str(),
            query.did.as_str(),
            &query.cid,
        )
        .await
    }
    axum::Router::new()
        .route("/xrpc/blue.catbird.circle.getMedia", get(core))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            circle_appview::auth::authenticate,
        ))
        .with_state(state)
}

fn url_encode(input: &str) -> String {
    let mut encoded = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    encoded
}

struct PrivacyTestSetup {
    app: axum::Router,
    state: AppState,
    mock_transport: Arc<circle_appview::space_client::MockSpaceHostTransport>,
    alice_key: p256::ecdsa::SigningKey,
    bob_key: p256::ecdsa::SigningKey,
    dave_key: p256::ecdsa::SigningKey,
}

fn register_did_doc(
    resolver: &circle_appview::auth::DidResolver,
    did: &str,
    key: &p256::ecdsa::SigningKey,
    pds_endpoint: Option<&str>,
) {
    let vk = key.verifying_key();
    let point = EncodedPoint::from(vk);
    let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());

    let p256_sec1 = vk.to_encoded_point(true);
    let mut p256_multikey_bytes = vec![0x80, 0x24];
    p256_multikey_bytes.extend_from_slice(p256_sec1.as_bytes());
    let p256_multikey = multibase::encode(multibase::Base::Base58Btc, &p256_multikey_bytes);

    let mut services = Vec::new();
    if let Some(endpoint) = pds_endpoint {
        services.push(circle_appview::auth::DidService {
            id: format!("{did}#atproto_pds"),
            r#type: "AtprotoPersonalDataServer".into(),
            service_endpoint: endpoint.into(),
        });
    }

    let did_doc = DidDocument {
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
            public_key_multibase: Some(p256_multikey),
        }],
        service: services,
    };
    resolver.insert_cached(did.into(), did_doc);
}

fn mint_jwt(did: &str, lxm: &str, signing_key: &p256::ecdsa::SigningKey) -> String {
    let now = Utc::now().timestamp();
    let jti = Uuid::new_v4().to_string();

    let header = json!({
        "typ": "JWT",
        "alg": "ES256",
        "kid": format!("{did}#atproto"),
    });

    let claims = json!({
        "iss": did,
        "aud": CIRCLE_AUDIENCE,
        "lxm": lxm,
        "jti": jti,
        "iat": now,
        "exp": now + 60,
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    format!("{signing_input}.{sig_b64}")
}

async fn grant_active_member(
    pool: &PgPool,
    space_uri: &str,
    member_did: &str,
    _duration: Duration,
) {
    sqlx::query(
        r#"
        INSERT INTO circle_member_cache (space_uri, member_did, cached_at)
        VALUES ($1, $2, now())
        ON CONFLICT (space_uri, member_did)
        DO UPDATE SET cached_at = now()
        "#,
    )
    .bind(space_uri)
    .bind(member_did)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_member_cache_meta (space_uri, last_refreshed_at, member_count)
        VALUES ($1, now(), 1)
        ON CONFLICT (space_uri)
        DO UPDATE SET last_refreshed_at = now()
        "#,
    )
    .bind(space_uri)
    .execute(pool)
    .await
    .unwrap();
}

async fn setup_privacy_test(pool: PgPool) -> PrivacyTestSetup {
    support::healthy_identity_fixture(&pool, &[ALICE_DID, BOB_DID, DAVE_DID]).await;
    db::run_migrations(&pool)
        .await
        .expect("Migrations must succeed");

    let alice_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    let bob_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    let dave_key = p256::ecdsa::SigningKey::random(&mut OsRng);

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

    let mock_transport = Arc::new(circle_appview::space_client::MockSpaceHostTransport::new());
    let space_client = Arc::new(circle_appview::space_client::SpaceClient::with_transport(
        mock_transport.clone(),
    ));
    let did_resolver = Arc::new(circle_appview::auth::DidResolver::new(
        "https://plc.directory".into(),
        reqwest::Client::new(),
    ));
    let credential_store = Arc::new(circle_appview::access::CredentialStore::new());
    let space_locks = Arc::new(circle_appview::access::SpaceLockManager::new());
    let profile_hydrator = Arc::new(circle_appview::hydration::ProfileHydrator::new(
        config.public_appview_url.clone(),
        reqwest::Client::new(),
    ));
    let oauth_signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    let oauth_service = Arc::new(circle_appview::oauth::OAuthService::new(
        pool.clone(),
        config.appview_base_url.clone(),
        oauth_signing_key,
        None,
    ));
    space_client.set_deps(circle_appview::space_client::SpaceClientDeps {
        http_client: reqwest::Client::new(),
        did_resolver: did_resolver.clone(),
        oauth_service: oauth_service.clone(),
    });

    mock_transport.set_space_members(SPACE_1, vec![ALICE_DID.to_string(), BOB_DID.to_string()]);
    mock_transport.set_space_config(
        SPACE_1,
        circle_appview::space_client::SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-1".to_string(),
            app_access: circle_appview::space_client::SpaceAppAccess::AllowList(vec![
                oauth_service.client_id.clone(),
                CIRCLE_AUDIENCE.to_string(),
            ]),
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Space 1".to_string()),
            description: Some("Test Space 1".to_string()),
        },
    );

    let state = AppState {
        config: Arc::new(config),
        db: pool.clone(),
        http_client: reqwest::Client::new(),
        did_resolver: did_resolver.clone(),
        credential_store,
        space_client,
        space_locks,
        member_refresh: Default::default(),
        listing_resume: Default::default(),
        profile_hydrator: profile_hydrator.clone(),
        oauth_service,
        push_client: None,
        story_halves: None,
    };
    let alice_session = circle_appview::oauth::UserOAuthSession {
        user_did: ALICE_DID.to_string(),
        access_token: "alice-valid-token".to_string(),
        refresh_token: None,
        token_endpoint: "https://pds.alice.test/oauth/token".to_string(),
        auth_server_iss: "https://pds.alice.test".to_string(),
        expires_at: Some(Utc::now() + Duration::hours(1)),
        scope: "blue.catbird.circle".to_string(),
        dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
    };
    state
        .oauth_service
        .store_session(alice_session)
        .await
        .unwrap();
    mock_transport.set_authority_signing_key(ALICE_DID, alice_key.clone());

    register_did_doc(
        &state.did_resolver,
        ALICE_DID,
        &alice_key,
        Some("https://pds.alice.test"),
    );
    register_did_doc(
        &state.did_resolver,
        BOB_DID,
        &bob_key,
        Some("https://pds.bob.test"),
    );
    register_did_doc(
        &state.did_resolver,
        DAVE_DID,
        &dave_key,
        Some("https://pds.dave.test"),
    );
    state
        .profile_hydrator
        .set_cached_profile(
            ALICE_DID,
            ProfileViewBasic {
                did: Did::parse(ALICE_DID).unwrap(),
                handle: Handle::parse("alice.test").unwrap(),
                display_name: Some(String::from("Alice Owner")),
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
    state
        .profile_hydrator
        .set_cached_profile(
            BOB_DID,
            ProfileViewBasic {
                did: Did::parse(BOB_DID).unwrap(),
                handle: Handle::parse("bob.test").unwrap(),
                display_name: Some(String::from("Bob Member")),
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

    let app = create_router(state.clone());
    PrivacyTestSetup {
        app,
        state,
        mock_transport,
        alice_key,
        bob_key,
        dave_key,
    }
}

fn circle_activity_payload() -> serde_json::Value {
    json!({
        "kind": "circle_activity"
    })
}

#[sqlx::test(migrations = "./migrations")]
async fn unauthorized_user_cannot_fetch_media_or_notifications(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    // Create private Circle owned by Alice with Bob as member
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Alice Private Circle', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    // Store active credential for SPACE_1 in state
    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "mock-space-token".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Seed private post with image blob
    let blob_cid = "bafkreifh3zkw4w2p3o2v3h";
    let post_uri = format!("{SPACE_1}/app.bsky.feed.post/3l7post1");
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyreipost1', $2, $3, 'app.bsky.feed.post', '3l7post1', $4, now())
        "#,
    )
    .bind(&post_uri)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Top secret circle photo",
        "createdAt": Utc::now().to_rfc3339(),
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{
                "alt": "private image",
                "image": { "$link": blob_cid }
            }]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();

    // Seed notification directed to Alice
    sqlx::query(
        r#"
        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
        VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(ALICE_DID)
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(&post_uri)
    .bind(format!("{SPACE_1}/app.bsky.feed.like/3l7like1"))
    .execute(&pool)
    .await
    .unwrap();

    // 1. Dave (unauthorized non-member) attempts getMedia
    let dave_media_jwt = mint_jwt(DAVE_DID, "blue.catbird.circle.getMedia", &setup.dave_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {dave_media_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Dave (unauthorized) attempts listNotifications
    let dave_notif_jwt = mint_jwt(
        DAVE_DID,
        "blue.catbird.circle.listNotifications",
        &setup.dave_key,
    );
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listNotifications")
        .header(header::AUTHORIZATION, format!("Bearer {dave_notif_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let notifs: ListNotificationsOutput = serde_json::from_slice(&body_bytes).unwrap();
    // Dave sees 0 notifications
    assert_eq!(notifs.notifications.len(), 0);

    // Alice (authorized) listNotifications -> sees 1 notification
    let alice_notif_jwt = mint_jwt(
        ALICE_DID,
        "blue.catbird.circle.listNotifications",
        &setup.alice_key,
    );
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listNotifications")
        .header(header::AUTHORIZATION, format!("Bearer {alice_notif_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let notifs: ListNotificationsOutput = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(notifs.notifications.len(), 1);
    assert_eq!(notifs.notifications[0].reason, NotificationReason::Like);
}

#[test]
fn generic_push_contains_no_circle_metadata() {
    let payload = circle_activity_payload();
    let json = serde_json::to_string(&payload).unwrap();
    assert_eq!(json, r#"{"kind":"circle_activity"}"#);
}

#[sqlx::test(migrations = "./migrations")]
async fn report_requires_same_space_subject_and_stays_private(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    // Create SPACE_1 and SPACE_2
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Space 1', now()), ($3, '3l7privacybbb', $2, 'Space 2', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(SPACE_2)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_2, ALICE_DID, Duration::hours(1)).await;

    let post_space1 = format!("{SPACE_1}/app.bsky.feed.post/3l7post1");
    let post_space2 = format!("{SPACE_2}/app.bsky.feed.post/3l7post2");
    let post_space1_std = format!("at://{BOB_DID}/app.bsky.feed.post/3l7post1");
    let post_space2_std = format!("at://{BOB_DID}/app.bsky.feed.post/3l7post2");
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES
            ($1, 'cid1', $2, $3, 'app.bsky.feed.post', '3l7post1', $4, now()),
            ($5, 'cid2', $6, $3, 'app.bsky.feed.post', '3l7post2', $4, now())
        "#,
    )
    .bind(&post_space1)
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(json!({"text": "Hello Space 1", "createdAt": Utc::now().to_rfc3339()}))
    .bind(&post_space2)
    .bind(SPACE_2)
    .execute(&pool)
    .await
    .unwrap();

    let report_lxm = "blue.catbird.circle.reportRecord";

    // 1. Dave (unauthorized, no lease in SPACE_1) tries to report post_space1 -> FORBIDDEN
    let dave_jwt = mint_jwt(DAVE_DID, report_lxm, &setup.dave_key);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.reportRecord")
        .header(header::AUTHORIZATION, format!("Bearer {dave_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "uri": post_space1_std,
                "reason": "spam",
                "details": "Spam in circle"
            }))
            .unwrap(),
        ))
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Alice reports post_space2 under SPACE_1 (cross-space mismatch) -> BAD_REQUEST
    let alice_jwt = mint_jwt(ALICE_DID, report_lxm, &setup.alice_key);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.reportRecord")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "uri": post_space2_std,
                "reason": "spam",
            }))
            .unwrap(),
        ))
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Alice reports post_space1 under SPACE_1 (valid same-space report) -> OK
    let alice_jwt = mint_jwt(ALICE_DID, report_lxm, &setup.alice_key);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.reportRecord")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "uri": post_space1_std,
                "reason": "spam",
                "details": "Private spam report"
            }))
            .unwrap(),
        ))
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let report_output: ReportRecordOutput = serde_json::from_slice(&body_bytes).unwrap();
    assert!(!report_output.id.is_empty());

    // 4. Verify report is stored in database
    let report_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_reports WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(report_count.0, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn member_removal_space_deletion_and_account_deactivation_purge_exact_scopes(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    // Create SPACE_1 with Alice and Bob
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Purge Scope Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Seed Alice's post, Bob's post, and notifications
    let alice_post = format!("{SPACE_1}/app.bsky.feed.post/3l7alicepost");
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'cidalice', $2, $3, 'app.bsky.feed.post', '3l7alicepost', $4, now())
        "#,
    )
    .bind(&alice_post)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({"text": "Alice published post", "createdAt": Utc::now().to_rfc3339()}))
    .execute(&pool)
    .await
    .unwrap();

    let bob_post = format!("{SPACE_1}/app.bsky.feed.post/3l7bobpost");
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'cidbob', $2, $3, 'app.bsky.feed.post', '3l7bobpost', $4, now())
        "#,
    )
    .bind(&bob_post)
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(json!({"text": "Bob published post", "createdAt": Utc::now().to_rfc3339()}))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
        VALUES ($1, $2, $3, $4, 'reply', $5, $6, false, now())
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(BOB_DID)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(&bob_post)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7alicereply"))
    .execute(&pool)
    .await
    .unwrap();

    // Insert notification where Bob is actor (Bob liked Alice's post)
    let bob_actor_notif_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
        VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
        "#,
    )
    .bind(bob_actor_notif_id)
    .bind(ALICE_DID)
    .bind(SPACE_1)
    .bind(BOB_DID)
    .bind(&alice_post)
    .bind(format!("{SPACE_1}/app.bsky.feed.like/3l7boblike"))
    .execute(&pool)
    .await
    .unwrap();

    // 1. Remove Bob from SPACE_1
    remove_member(&pool, SPACE_1, BOB_DID).await.unwrap();

    // Verify Bob's cache is deleted
    let bob_lease: Option<(String,)> = sqlx::query_as(
        "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2",
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(bob_lease.is_none());

    // Verify Bob's notifications in SPACE_1 are purged
    let bob_notif: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM circle_notifications WHERE space_uri = $1 AND recipient_did = $2",
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(bob_notif.is_none());

    // Verify Bob's published record is NOT deleted
    let bob_record: Option<(String,)> =
        sqlx::query_as("SELECT uri FROM circle_records WHERE uri = $1 AND deleted_at IS NULL")
            .bind(&bob_post)
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert!(bob_record.is_some());

    // 2. Deactivate Bob's account
    deactivate_author(&pool, BOB_DID).await.unwrap();

    // Verify Bob's record is now soft-deleted (deleted_at is NOT NULL)
    let bob_record_active: Option<(String,)> =
        sqlx::query_as("SELECT uri FROM circle_records WHERE uri = $1 AND deleted_at IS NULL")
            .bind(&bob_post)
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert!(bob_record_active.is_none());

    // Verify actor-sourced notifications where Bob is actor are also purged upon deactivation
    let bob_actor_notif: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM circle_notifications WHERE actor_did = $1")
            .bind(BOB_DID)
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert!(bob_actor_notif.is_none());
    // 3. Delete SPACE_1
    delete_space(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();

    // Verify Space rows cascaded
    let circle_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circles WHERE space_uri = $1 AND deleted_at IS NULL")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(circle_count.0, 0);

    // Verify credential was removed
    let cred = setup.state.credential_store.get(SPACE_1).await;
    assert!(cred.is_none());
}

#[sqlx::test(migrations = "./migrations")]
async fn media_streaming_enforces_20mib_cap_and_no_cache(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7privacyaaa', $2, 'Media Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    // Insert active accepted record referencing blob_cid
    let mock_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00]; // PNG header + bytes
    let blob_cid_owned = compute_raw_blob_cid(&mock_bytes);
    let blob_cid = blob_cid_owned.as_str();

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyrec1', $2, $3, 'app.bsky.feed.post', '3l7post1', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7post1"))
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with image",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [
                {
                    "alt": "test image",
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": blob_cid },
                        "mimeType": "image/png",
                        "size": 10
                    }
                },
                {
                    "alt": "oversize image",
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": "bafkreioversizeblobbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                        "mimeType": "image/jpeg",
                        "size": 22000000
                    }
                }
            ]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();
    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Set up mock transport response for blob
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{blob_cid}"),
        Some("image/png".to_string()),
        mock_bytes.clone(),
    );

    let oversize_cid = "bafkreioversizeblobbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let oversize_bytes = vec![0xFF, 0xD8, 0xFF, 0xE0]; // JPEG header (simulated oversize)
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{oversize_cid}"),
        Some("image/jpeg".to_string()),
        oversize_bytes,
    );
    // The release route remains disabled even for an authorized member.
    let token = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let request = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(blob_cid)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = setup.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(setup.mock_transport.recorded_blob_calls().is_empty());

    let app = media_core_fixture_router(setup.state.clone());

    // Bob requests Alice's blob in SPACE_1 -> 200 OK with no-cache and validated content-type
    let bob_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(body_bytes.as_ref(), &mock_bytes);

    // Test blob exceeding 20 MiB limit is rejected
    let oversize_cid = "bafkreioversizeblobbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let oversize_bytes = vec![0u8; 21 * 1024 * 1024]; // 21 MiB
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{oversize_cid}"),
        Some("image/jpeg".to_string()),
        oversize_bytes,
    );
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(oversize_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
}

/// getMedia reacquires a lapsed credential on demand, but a refused exchange is
/// not rerun for every image request: the second request answers 404 without a
/// delegation token or space-host call, and never reaches getBlob.
#[sqlx::test(migrations = "./migrations")]
async fn media_does_not_rerun_a_refused_credential_exchange_per_request(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7privacyaaa', $2, 'Media Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let mock_png_short = vec![0x89, 0x50, 0x4E, 0x47];
    let blob_cid_owned = compute_raw_blob_cid(&mock_png_short);
    let blob_cid = blob_cid_owned.as_str();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyrec1', $2, $3, 'app.bsky.feed.post', '3l7post1', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7post1"))
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with image",
        "createdAt": "2026-08-24T12:00:00.000Z",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{ "alt": "", "image": { "$type": "blob", "ref": { "$link": blob_cid }, "mimeType": "image/png", "size": 4 } }]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{blob_cid}"),
        Some("image/png".to_string()),
        mock_png_short,
    );
    // No credential is cached and the authority refuses the exchange.
    setup.mock_transport.set_credential_response(
        SPACE_1,
        Err(json!({
            "error": "AppNotAuthorized",
            "message": "Client AppView not permitted to read Space"
        })
        .to_string()),
    );

    let app = media_core_fixture_router(setup.state.clone());
    // A fresh service JWT per request: each jti is single-use.
    let media_request = || {
        let bob_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
        Request::builder()
            .uri(format!(
                "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
                url_encode(SPACE_1),
                url_encode(ALICE_DID),
                url_encode(blob_cid),
            ))
            .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
            .body(Body::empty())
            .unwrap()
    };

    for _ in 0..2 {
        let resp = app.clone().oneshot(media_request()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
    // Positive control: the first request did run the exchange.
    assert_eq!(
        setup.mock_transport.recorded_delegation_token_calls().len(),
        1
    );
    assert_eq!(setup.mock_transport.recorded_calls().len(), 1);
    assert!(setup.mock_transport.recorded_blob_calls().is_empty());

    // Once a credential is held (the sweep acquired one), media is served.
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
                expires_at: Utc::now() + Duration::minutes(10),
            },
        )
        .await;
    let resp = app.clone().oneshot(media_request()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(setup.mock_transport.recorded_blob_calls().len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn media_endpoint_resolution_rejects_wrong_id_and_suffix_id(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Media Res Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;
    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "active-cred-media-res".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    let blob_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let mock_transport = Arc::new(circle_appview::space_client::MockSpaceHostTransport::new());
    let space_client = Arc::new(circle_appview::space_client::SpaceClient::with_transport(
        mock_transport.clone(),
    ));

    // 1. Author DID doc with wrong service ID but right type ("#custom_pds", "AtprotoPersonalDataServer")
    let custom_pds_did = "did:plc:author-wrong-id";
    grant_active_member(&pool, SPACE_1, custom_pds_did, Duration::hours(1)).await;
    support::healthy_identity_fixture(&pool, &[custom_pds_did]).await;
    let wrong_id_doc = DidDocument {
        id: custom_pds_did.to_string(),
        verification_method: vec![],
        service: vec![circle_appview::auth::DidService {
            id: "#custom_pds".to_string(),
            r#type: "AtprotoPersonalDataServer".to_string(),
            service_endpoint: "https://pds.example.com".to_string(),
        }],
    };
    setup
        .state
        .did_resolver
        .insert_cached(custom_pds_did.to_string(), wrong_id_doc);
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyrec1', $2, $3, 'app.bsky.feed.post', '3l7post1', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7post1"))
    .bind(SPACE_1)
    .bind(custom_pds_did)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with image",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{ "image": { "ref": { "$link": blob_cid } } }]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();

    let custom_state = AppState::with_services(
        setup.state.config.as_ref().clone(),
        pool.clone(),
        setup.state.did_resolver.clone(),
        setup.state.credential_store.clone(),
        space_client.clone(),
        setup.state.space_locks.clone(),
    );
    let app = media_core_fixture_router(custom_state);

    let bob_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req1 = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(custom_pds_did),
            url_encode(blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(
        resp1.status(),
        StatusCode::NOT_FOUND,
        "Wrong service ID must be rejected"
    );

    // 2. Author DID doc with suffix ID ("#fake#atproto_pds")
    let suffix_did = "did:plc:author-suffix-id";
    grant_active_member(&pool, SPACE_1, suffix_did, Duration::hours(1)).await;
    support::healthy_identity_fixture(&pool, &[suffix_did]).await;
    let suffix_doc = DidDocument {
        id: suffix_did.to_string(),
        verification_method: vec![],
        service: vec![circle_appview::auth::DidService {
            id: "#fake#atproto_pds".to_string(),
            r#type: "AtprotoPersonalDataServer".to_string(),
            service_endpoint: "https://pds.example.com".to_string(),
        }],
    };
    setup
        .state
        .did_resolver
        .insert_cached(suffix_did.to_string(), suffix_doc);
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyrec2', $2, $3, 'app.bsky.feed.post', '3l7post2', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7post2"))
    .bind(SPACE_1)
    .bind(suffix_did)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with image",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{ "image": { "ref": { "$link": blob_cid } } }]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();

    let bob_jwt_2 = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req2 = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(suffix_did),
            url_encode(blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt_2}"))
        .body(Body::empty())
        .unwrap();

    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::NOT_FOUND,
        "Suffix service ID must be rejected"
    );
}

#[derive(Clone)]
struct TestLogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for TestLogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TestLogBuffer {
    type Writer = TestLogBuffer;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn tracing_and_logs_contain_no_private_identifiers(pool: PgPool) {
    let log_bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let buffer_writer = TestLogBuffer(log_bytes.clone());

    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer_writer)
        .with_max_level(tracing::Level::TRACE)
        .finish();

    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::info!("Starting privacy tracing test verification run");

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Seed Space 1 and Space 2
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7privacyaaa', $2, 'Logged Space 1', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7privacybbb', $2, 'Logged Space 2', now(), true)
        "#,
    )
    .bind(SPACE_2)
    .bind(DAVE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Grant active members/leases
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_2, DAVE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_2, BOB_DID, Duration::hours(1)).await;

    // 3. Store active credentials in credential store for both spaces
    let cred_key_1 = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred-1".into(),
                signing_key: cred_key_1,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    let cred_key_2 = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_2.to_string(),
            ActiveSpaceCredential {
                token: "space-cred-2".into(),
                signing_key: cred_key_2,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // 4. Define and seed real canary fixtures
    let canary_post_text = "Super secret private post text canary alpha";
    let canary_blob_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let canary_post_rkey = "3l7canaryrkey";
    let canary_post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{canary_post_rkey}");
    let canary_post_at_uri = format!("at://{ALICE_DID}/app.bsky.feed.post/{canary_post_rkey}");
    let canary_report_details = "Private confidential report details canary 9876";
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku', $2, $3, 'app.bsky.feed.post', $4, $5, now())
        "#,
    )
    .bind(&canary_post_uri)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(canary_post_rkey)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": canary_post_text,
        "createdAt": "2026-08-24T12:00:00Z",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{
                "image": {
                    "$type": "blob",
                    "ref": { "$link": canary_blob_cid },
                    "mimeType": "image/png",
                    "size": 10
                },
                "alt": "canary image alt text"
            }]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();
    // Keep the standard AT-URI representation available for report/thread traversal.
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        SELECT $1, cid, space_uri, author_did, collection, rkey, record_json, created_at
        FROM circle_records WHERE uri = $2
        "#,
    )
    .bind(&canary_post_at_uri)
    .bind(&canary_post_uri)
    .execute(&pool)
    .await
    .unwrap();

    // Seed notification in SPACE_1 for Bob from Alice
    sqlx::query(
        r#"
        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
        VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(BOB_DID)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(&canary_post_uri)
    .bind(format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.like/3l7canarylike"))
    .execute(&pool)
    .await
    .unwrap();
    // Mount mock blob response on Alice's PDS
    let mock_image_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{canary_blob_cid}"),
        Some("image/png".to_string()),
        mock_image_bytes,
    );

    // 5. Exercise all endpoints through setup.app

    // A. List Notifications with query parameters
    let bob_notif_jwt = mint_jwt(
        BOB_DID,
        "blue.catbird.circle.listNotifications",
        &setup.bob_key,
    );
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listNotifications?limit=10")
        .header(header::AUTHORIZATION, format!("Bearer {bob_notif_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let notif_output: ListNotificationsOutput = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(notif_output.notifications.len(), 1);

    if let Some(cursor_val) = notif_output.cursor {
        let req = Request::builder()
            .uri(format!(
                "/xrpc/blue.catbird.circle.listNotifications?limit=10&cursor={cursor_val}"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {bob_notif_jwt}"))
            .body(Body::empty())
            .unwrap();
        let resp = setup.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    // B. Update Preferences
    let alice_pref_jwt = mint_jwt(
        ALICE_DID,
        "blue.catbird.circle.updatePreferences",
        &setup.alice_key,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.updatePreferences")
        .header(header::AUTHORIZATION, format!("Bearer {alice_pref_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "muted": true
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    if status != StatusCode::OK {
        let b = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        panic!(
            "updatePreferences failed with {status}: {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(status, StatusCode::OK);
    // C. Report Record
    let bob_report_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.reportRecord", &setup.bob_key);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.reportRecord")
        .header(header::AUTHORIZATION, format!("Bearer {bob_report_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "uri": canary_post_at_uri,
                "reason": "spam",
                "details": canary_report_details
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // D. Get Media
    let bob_media_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(canary_blob_cid)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_media_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // E. Get Post Thread
    let bob_thread_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getPostThread", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getPostThread?space={}&uri={}",
            url_encode(SPACE_1),
            url_encode(&canary_post_at_uri)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_thread_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // F. Get Feed on Space 1 and Space 2
    let bob_feed_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getFeed", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getFeed?space={}",
            url_encode(SPACE_1)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_feed_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bob_feed_jwt_2 = mint_jwt(BOB_DID, "blue.catbird.circle.getFeed", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getFeed?space={}",
            url_encode(SPACE_2)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_feed_jwt_2}"))
        .body(Body::empty())
        .unwrap();
    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. Verify captured logs are non-empty, contain real trace logs, and zero private canaries
    let log_output = String::from_utf8_lossy(&log_bytes.lock().unwrap()).to_string();
    assert!(
        !log_output.is_empty(),
        "Tracing subscriber should have captured log events"
    );
    assert!(
        log_output.lines().count() >= 5,
        "Tracing should have captured multiple server log events; actual lines: {}",
        log_output.lines().count()
    );

    let forbidden_canaries = [
        ALICE_DID,
        BOB_DID,
        DAVE_DID,
        SPACE_1,
        SPACE_2,
        canary_post_text,
        canary_blob_cid,
        &canary_post_uri,
        canary_report_details,
        "canarycursorxyz",
        "space=at%3A%2F%2F",
        "did=did%3Aplc%3A",
        "cid=bafk",
    ];

    for canary in forbidden_canaries {
        assert!(
            !log_output.contains(canary),
            "Log output leaked private identifier or text: '{canary}'. Captured logs:\n{log_output}"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn notification_hydration_deduplicates_actor_dids(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Dedupe Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;

    // Insert 5 notifications all from BOB_DID to ALICE_DID
    for i in 0..5 {
        sqlx::query(
            r#"
            INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
            VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(ALICE_DID)
        .bind(SPACE_1)
        .bind(BOB_DID)
        .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7post{i}"))
        .bind(format!("{SPACE_1}/app.bsky.feed.like/3l7like{i}"))
        .execute(&pool)
        .await
        .unwrap();
    }

    let alice_jwt = mint_jwt(
        ALICE_DID,
        "blue.catbird.circle.listNotifications",
        &setup.alice_key,
    );
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listNotifications")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .body(Body::empty())
        .unwrap();

    let resp = setup.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let output: ListNotificationsOutput = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(output.notifications.len(), 5);
    for notif in output.notifications {
        assert_eq!(notif.actor.did.as_str(), BOB_DID);
    }
}

#[tokio::test]
async fn push_client_logs_only_static_content_on_push_failure() {
    use circle_appview::push::CirclePushClient;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_server = MockServer::start().await;
    let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);

    // Push service returns 502 (delivery failed). The AppView client must surface the
    // error and emit only static log lines — never the recipient DID.
    Mock::given(method("POST"))
        .and(path("/internal/circle/push"))
        .and(header("content-type", "application/json"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&mock_server)
        .await;

    let log_bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let buffer_writer = TestLogBuffer(log_bytes.clone());
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(buffer_writer)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    );

    let client = CirclePushClient::new(
        Some(format!("{}/internal/circle/push", mock_server.uri())),
        "did:web:circles.catbird.blue".to_string(),
        "did:web:circles.catbird.blue#atproto_circles".to_string(),
        Some("https://api.catbird.blue".to_string()),
        signing_key,
        reqwest::Client::new(),
    );

    let recipient = BOB_DID;
    let result = client.deliver_circle_activity(recipient).await;
    assert!(result.is_err(), "502 response must surface as an error");

    let output = String::from_utf8_lossy(&log_bytes.lock().unwrap()).to_string();
    assert!(
        !output.contains(recipient),
        "AppView push failure log leaked the recipient DID"
    );
    assert!(
        output.contains("Push endpoint returned error")
            || output.contains("Failed to dispatch push notification trigger"),
        "AppView must log a static failure message"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn sync_mutation_dispatches_generic_push_after_commit(pool: PgPool) {
    use circle_appview::push::CirclePushClient;
    use circle_appview::sync::SyncEngine;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let mock_server = MockServer::start().await;
    let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);

    let service_did = "did:web:circles.catbird.blue";
    let key_id = "did:web:circles.catbird.blue#atproto_circles";
    let audience = "https://api.catbird.blue";

    Mock::given(method("POST"))
        .and(path("/internal/circle/push"))
        .and(header("content-type", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "delivered": 1
        })))
        .mount(&mock_server)
        .await;

    let push_client = Arc::new(CirclePushClient::new(
        Some(format!("{}/internal/circle/push", mock_server.uri())),
        service_did.to_string(),
        key_id.to_string(),
        Some(audience.to_string()),
        signing_key,
        reqwest::Client::new(),
    ));

    let mut setup = setup_privacy_test(pool.clone()).await;
    setup.state.push_client = Some(push_client.clone());

    // Create space owned by Alice with Bob as active member
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacyaaa', $2, 'Push Test Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Alice creates post P1
    let post_rkey = "3l7postp1aaaa";
    let post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{post_rkey}");
    let post_val = json!({
        "$type": "app.bsky.feed.post",
        "text": "Alice post for reply test",
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let post_cid = circle_appview::commit::compute_dagcbor_cid(&post_val).unwrap();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, $2, $3, $4, 'app.bsky.feed.post', $5, $6, now())
        "#,
    )
    .bind(&post_uri)
    .bind(&post_cid)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(post_rkey)
    .bind(&post_val)
    .execute(&pool)
    .await
    .unwrap();

    let reply_rkey = "3l7bbbbbbbbbb";
    let reply_value = json!({
        "$type": "app.bsky.feed.post",
        "text": "Bob reply to Alice",
        "createdAt": "2026-08-24T12:01:00Z",
        "reply": {
            "root": { "uri": post_uri.clone(), "cid": post_cid.clone() },
            "parent": { "uri": post_uri.clone(), "cid": post_cid.clone() }
        }
    });
    let reply_cid = circle_appview::commit::compute_dagcbor_cid(&reply_value).unwrap();
    let rec_reply = circle_appview::commit::RepoRecord {
        collection: "app.bsky.feed.post".to_string(),
        rkey: reply_rkey.to_string(),
        cid: reply_cid,
        value: reply_value,
    };

    let mut lthash = circle_appview::commit::LtHash::default();
    lthash.add_entry(
        &circle_appview::commit::record_path(&rec_reply.collection, &rec_reply.rkey),
        &rec_reply.cid,
    );

    let commit_bob = fixture_commit(SPACE_1, BOB_DID, "3l7aaaaaaaaaa", lthash.state());
    let car_bob = fixture_star(&commit_bob, &[rec_reply]).unwrap();
    let bob_key = format!("{SPACE_1}:{BOB_DID}");
    setup
        .mock_transport
        .set_get_repo_response(&bob_key, car_bob);

    let sync_engine = SyncEngine::new(&setup.state);
    let sync_res = sync_engine
        .sync_repo_with_expected_hash(SPACE_1, BOB_DID, Some(commit_bob.data.0.as_slice()))
        .await
        .unwrap();
    assert_eq!(sync_res.records_accepted, 1);
    // Verify notification was created in DB for Alice
    let notif_count: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM circle_notifications WHERE recipient_did = $1 AND reason = 'reply'",
    )
    .bind(ALICE_DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(notif_count.0, 1);

    // Verify Wiremock received the push trigger for Alice
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(body["recipientDid"], ALICE_DID);

    // Privacy assertions: verify payload is content-free
    let body_str = String::from_utf8_lossy(&requests[0].body);
    assert!(
        !body_str.contains("Bob reply to Alice"),
        "Push payload leaked post text"
    );
    assert!(
        !body_str.contains("Push Test Space"),
        "Push payload leaked Circle name"
    );
    assert!(!body_str.contains(BOB_DID), "Push payload leaked actor DID");
    assert!(
        !body_str.contains(&post_uri),
        "Push payload leaked record URI"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn local_active_record_cid_authorization_before_media_request_with_uniform_404(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7privacymedia', $2, 'Media Auth Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Insert post referencing valid CIDv1
    let mock_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let authorized_blob_cid_owned = compute_raw_blob_cid(&mock_bytes);
    let authorized_blob_cid = authorized_blob_cid_owned.as_str();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', $2, $3, 'app.bsky.feed.post', '3l7authpost', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7authpost"))
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with authorized image",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [
                {
                    "alt": "auth img",
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": authorized_blob_cid },
                        "mimeType": "image/png",
                        "size": 10
                    }
                }
            ]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();

    // Set mock response for authorized blob
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{authorized_blob_cid}"),
        Some("image/png".to_string()),
        mock_bytes.clone(),
    );

    let app = media_core_fixture_router(setup.state.clone());
    let bob_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);

    // 1. Authorized blob -> 200 OK and streams
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(authorized_blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(body_bytes.as_ref(), mock_bytes.as_slice());

    // 2. Wildcard injection / malformed CID syntax -> 404 NOT_FOUND without hitting upstream
    let bob_jwt_wildcard = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req_wildcard = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid=%",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt_wildcard}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req_wildcard).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 3. Unauthorized / unreferenced valid CID -> 404 NOT_FOUND without hitting upstream mock
    let unauthorized_blob_cid = "bafkreifzjut3w2nh5xutk7f2vr4e67r4dvyw7ojee6xedzdetojuzjevte";
    let bob_jwt_unauth = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(unauthorized_blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt_unauth}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 4. Soft-deleted record blob -> 404 NOT_FOUND
    sqlx::query("UPDATE circle_records SET deleted_at = now() WHERE uri = $1")
        .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7authpost"))
        .execute(&pool)
        .await
        .unwrap();

    let bob_jwt_deleted = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
            url_encode(SPACE_1),
            url_encode(ALICE_DID),
            url_encode(authorized_blob_cid),
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_jwt_deleted}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 5. Verify upstream get_blob was invoked EXACTLY once (for the authorized request only)
    assert_eq!(
        setup.mock_transport.recorded_blob_calls().len(),
        1,
        "Zero upstream calls must be made for invalid, wildcard, unreferenced, or deleted CIDs"
    );
}
#[sqlx::test(migrations = "./migrations")]
async fn activity_push_targets_suppressed_when_author_loses_membership(pool: PgPool) {
    use circle_appview::sync::SyncEngine;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_server = MockServer::start().await;
    let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    let service_did = "did:web:circles.catbird.blue";
    let key_id = "did:web:circles.catbird.blue#atproto_circles";
    let audience = "https://api.catbird.blue";

    Mock::given(method("POST"))
        .and(path("/internal/circle/push"))
        .and(header("content-type", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "delivered": 1
        })))
        .mount(&mock_server)
        .await;
    let push_client = Arc::new(circle_appview::push::CirclePushClient::new(
        Some(format!("{}/internal/circle/push", mock_server.uri())),
        service_did.to_string(),
        key_id.to_string(),
        Some(audience.to_string()),
        signing_key,
        reqwest::Client::new(),
    ));

    let mut setup = setup_privacy_test(pool.clone()).await;
    setup.state.push_client = Some(push_client.clone());

    // Create space
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7pushsuppress', $2, 'Push Suppress Test', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    // Note: BOB_DID is NOT a member (or lost membership)

    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    // Alice post P1
    let post_rkey = "3l7postp1";
    let post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{post_rkey}");
    let post_val = json!({
        "$type": "app.bsky.feed.post",
        "text": "Alice post",
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let post_cid = circle_appview::commit::compute_dagcbor_cid(&post_val).unwrap();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, $2, $3, $4, 'app.bsky.feed.post', $5, $6, now())
        "#,
    )
    .bind(&post_uri)
    .bind(&post_cid)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(post_rkey)
    .bind(&post_val)
    .execute(&pool)
    .await
    .unwrap();

    // Bob (non-member) likes Alice's post
    let like_rkey = "3l7likebob";
    let like_val = json!({
        "$type": "app.bsky.feed.like",
        "subject": { "uri": post_uri, "cid": post_cid },
        "createdAt": "2026-08-24T12:05:00Z"
    });
    let rec_like = circle_appview::commit::RepoRecord {
        collection: "app.bsky.feed.like".to_string(),
        rkey: like_rkey.to_string(),
        cid: circle_appview::commit::compute_dagcbor_cid(&like_val).unwrap(),
        value: like_val,
    };

    let mut lthash = circle_appview::commit::LtHash::default();
    lthash.add_entry(
        &circle_appview::commit::record_path(&rec_like.collection, &rec_like.rkey),
        &rec_like.cid,
    );

    let commit_bob = fixture_commit(SPACE_1, BOB_DID, "3l7aaaaaaaaaa", lthash.state());
    let car_bob = fixture_star(&commit_bob, &[rec_like]).unwrap();
    let bob_key = format!("{SPACE_1}:{BOB_DID}");
    setup
        .mock_transport
        .set_get_repo_response(&bob_key, car_bob);

    let sync_engine = SyncEngine::new(&setup.state);
    let _ = sync_engine
        .sync_repo_with_expected_hash(SPACE_1, BOB_DID, Some(commit_bob.data.0.as_slice()))
        .await;

    // Verify NO push notification was dispatched because Bob is not a member of the space
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        0,
        "Non-member author must not trigger activity push notifications"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_revocation_invalidates_all_private_surfaces_immediately(pool: PgPool) {
    use circle_appview::purge::revoke_app_access;

    let setup = setup_privacy_test(pool.clone()).await;

    // Create active space with Alice as owner and Bob as member
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7appaccess', $2, 'AppAccess Revoke Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let cred_key = p256::ecdsa::SigningKey::random(&mut OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred-live".into(),
                signing_key: cred_key,
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    let post_rkey = "3l7post1";
    let post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{post_rkey}");
    let post_val = json!({
        "$type": "app.bsky.feed.post",
        "text": "Post for appAccess test",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{ "image": { "ref": { "$link": "bafkreieludigxrnirftld5ub3hflfbyjpannprcqqawq4r3rglmjdhqmx4" } } }]
        },
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let post_cid = circle_appview::commit::compute_dagcbor_cid(&post_val).unwrap();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, $2, $3, $4, 'app.bsky.feed.post', $5, $6, now())
        "#,
    )
    .bind(&post_uri)
    .bind(&post_cid)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(post_rkey)
    .bind(&post_val)
    .execute(&pool)
    .await
    .unwrap();

    // Insert notification
    sqlx::query(
        r#"
        INSERT INTO circle_notifications (id, recipient_did, space_uri, actor_did, reason, subject_uri, source_uri, is_read, created_at)
        VALUES ($1, $2, $3, $4, 'like', $5, $6, false, now())
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(BOB_DID)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(&post_uri)
    .bind(format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.like/3l7like1"))
    .execute(&pool)
    .await
    .unwrap();

    let app = create_router(setup.state.clone());

    // Perform revocation of appAccess
    revoke_app_access(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();

    // 1. Verify credential was removed from CredentialStore
    assert!(setup.state.credential_store.get(SPACE_1).await.is_none());

    // 2. Test getFeed immediately excludes the revoked space
    let bob_feed_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getFeed", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getFeed?space={}",
            url_encode(SPACE_1)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_feed_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 3. Test getPostThread immediately denies access
    let bob_thread_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getPostThread", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getPostThread?uri={}&space={}",
            url_encode(&post_uri),
            url_encode(SPACE_1)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_thread_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 4. Test getMedia immediately denies access
    let bob_media_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid=bafkreieludigxrnirftld5ub3hflfbyjpannprcqqawq4r3rglmjdhqmx4",
            url_encode(SPACE_1),
            url_encode(ALICE_DID)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_media_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 5. Test listCircles immediately excludes the space
    let bob_circles_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.listCircles", &setup.bob_key);
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listCircles")
        .header(header::AUTHORIZATION, format!("Bearer {bob_circles_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let circles_out: petrel_catbird::generated::blue::catbird::circle::list_circles::Output =
        serde_json::from_slice(&body).unwrap();
    assert!(circles_out
        .circles
        .iter()
        .all(|c| c.uri.as_str() != SPACE_1));

    // 6. Test listNotifications immediately excludes notifications from the revoked space
    let bob_notif_jwt = mint_jwt(
        BOB_DID,
        "blue.catbird.circle.listNotifications",
        &setup.bob_key,
    );
    let req = Request::builder()
        .uri("/xrpc/blue.catbird.circle.listNotifications")
        .header(header::AUTHORIZATION, format!("Bearer {bob_notif_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let notifs_out: petrel_catbird::generated::blue::catbird::circle::list_notifications::Output =
        serde_json::from_slice(&body).unwrap();
    assert!(notifs_out
        .notifications
        .iter()
        .all(|n| n.circle.uri.as_str() != SPACE_1));
}

#[sqlx::test(migrations = "./migrations")]
async fn member_removal_revokes_private_reads_immediately(pool: PgPool) {
    use circle_appview::purge::remove_member;

    let setup = setup_privacy_test(pool.clone()).await;

    // Create space
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7memberrevoke', $2, 'Member Revoke Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    let post_rkey = "3l7postmem";
    let post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/{post_rkey}");
    let post_val = json!({
        "$type": "app.bsky.feed.post",
        "text": "Post for member removal test",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [{ "image": { "ref": { "$link": "bafkreid2ubfjli7ia3lxhfrvwwmhgaescgoyrzzurfo5vtync5qiikld5q" } } }]
        },
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let post_cid = circle_appview::commit::compute_dagcbor_cid(&post_val).unwrap();
    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, $2, $3, $4, 'app.bsky.feed.post', $5, $6, now())
        "#,
    )
    .bind(&post_uri)
    .bind(&post_cid)
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(post_rkey)
    .bind(&post_val)
    .execute(&pool)
    .await
    .unwrap();

    let app = create_router(setup.state.clone());

    // Remove Bob from member list in DB and mock transport
    setup
        .mock_transport
        .set_space_members(SPACE_1, vec![ALICE_DID.to_string()]);
    remove_member(&pool, SPACE_1, BOB_DID).await.unwrap();

    // 1. getFeed immediately denies Bob
    let bob_feed_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getFeed", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getFeed?space={}",
            url_encode(SPACE_1)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_feed_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 2. getPostThread immediately denies Bob
    let bob_thread_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getPostThread", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getPostThread?uri={}&space={}",
            url_encode(&post_uri),
            url_encode(SPACE_1)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_thread_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 3. getMedia immediately denies Bob
    let bob_media_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
    let req = Request::builder()
        .uri(format!(
            "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid=bafkreid2ubfjli7ia3lxhfrvwwmhgaescgoyrzzurfo5vtync5qiikld5q",
            url_encode(SPACE_1),
            url_encode(ALICE_DID)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {bob_media_jwt}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);

    // 4. updatePreferences immediately denies Bob
    let bob_pref_jwt = mint_jwt(
        BOB_DID,
        "blue.catbird.circle.updatePreferences",
        &setup.bob_key,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.circle.updatePreferences")
        .header(header::AUTHORIZATION, format!("Bearer {bob_pref_jwt}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": SPACE_1,
                "muted": true
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_revocation_via_refresh_and_reactivation_lifecycle(pool: PgPool) {
    use circle_appview::access::{activate_circle, refresh_member_cache};
    use circle_appview::purge::revoke_app_access;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Initial activation of space
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7aaaaaaaabb', $2, 'Lifecycle Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    // Verify refresh succeeds and assigns synchronized epoch
    let members = refresh_member_cache(&setup.state, SPACE_1).await.unwrap();
    assert!(members.contains(&ALICE_DID.to_string()));

    let (circle_epoch, circle_app_access): (i64, bool) =
        sqlx::query_as("SELECT access_epoch, app_access_granted FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    let (meta_epoch, meta_app_access): (i64, bool) = sqlx::query_as(
        "SELECT access_epoch, app_access_granted FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(SPACE_1)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(circle_epoch, meta_epoch);
    assert!(circle_app_access);
    assert!(meta_app_access);

    // 2. Revoke appAccess
    revoke_app_access(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();

    let (revoked_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!revoked_access);
    assert!(deleted_at.is_some());
    let (name, circle_id, revoked_created_at): (String, String, chrono::DateTime<Utc>) =
        sqlx::query_as(
            "SELECT display_name, circle_id, created_at FROM circles WHERE space_uri = $1",
        )
        .bind(SPACE_1)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (name.as_str(), circle_id.as_str()),
        ("Circle", ""),
        "revocation must not retain the private Circle name or id"
    );
    assert_eq!(
        Some(revoked_created_at),
        deleted_at,
        "revocation must not retain the private Circle creation time"
    );

    // 3. refresh_member_cache must fail-closed and NOT resurrect app_access_granted
    let refresh_res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        refresh_res.is_err(),
        "refresh_member_cache must fail closed for revoked space"
    );

    let (meta_app_access_after,): (bool,) = sqlx::query_as(
        "SELECT app_access_granted FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(SPACE_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !meta_app_access_after,
        "refresh must not resurrect meta app_access_granted"
    );

    // 4. Re-activate circle (owner re-granted appAccess)
    let meta_val = json!({
        "$type": "blue.catbird.circle.metadata",
        "circleId": "3l7aaaaaaaabb",
        "name": "Lifecycle Space Re-activated",
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let meta_cid = circle_appview::commit::compute_dagcbor_cid(&meta_val).unwrap();
    let rec_meta = circle_appview::commit::RepoRecord {
        collection: "blue.catbird.circle.metadata".into(),
        rkey: "self".into(),
        cid: meta_cid,
        value: meta_val,
    };
    let mut lthash = circle_appview::commit::LtHash::default();
    lthash.add_entry(
        &circle_appview::commit::record_path(&rec_meta.collection, &rec_meta.rkey),
        &rec_meta.cid,
    );
    let commit = fixture_commit(SPACE_1, ALICE_DID, "3l7aaaaaaaaaa", lthash.state());
    let car_bytes = fixture_star(&commit, &[rec_meta]).unwrap();
    setup
        .mock_transport
        .set_get_repo_response(&format!("{SPACE_1}:{ALICE_DID}"), car_bytes);
    let reactivated = activate_circle(&setup.state, ALICE_DID, SPACE_1)
        .await
        .unwrap();
    assert_eq!(reactivated.name.as_str(), "Lifecycle Space Re-activated");

    let (restored_access, restored_deleted): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        restored_access,
        "Re-activation must restore app_access_granted = true"
    );
    assert!(
        restored_deleted.is_none(),
        "Re-activation must clear deleted_at"
    );
    let regranted_created_at = "2026-08-24T12:00:00Z"
        .parse::<chrono::DateTime<Utc>>()
        .unwrap();
    let (restored_created_at,): (chrono::DateTime<Utc>,) =
        sqlx::query_as("SELECT created_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        restored_created_at, regranted_created_at,
        "Re-activation must restore created_at (the listCircles sort key) from the metadata record"
    );

    // 5. Activating the already active Circle again keeps its created_at, so it
    // does not move in listCircles even if the metadata record says otherwise.
    let meta_val = json!({
        "$type": "blue.catbird.circle.metadata",
        "circleId": "3l7aaaaaaaabb",
        "name": "Lifecycle Space Re-activated",
        "createdAt": "2026-09-01T00:00:00Z"
    });
    let meta_cid = circle_appview::commit::compute_dagcbor_cid(&meta_val).unwrap();
    let rec_meta = circle_appview::commit::RepoRecord {
        collection: "blue.catbird.circle.metadata".into(),
        rkey: "self".into(),
        cid: meta_cid,
        value: meta_val,
    };
    let mut lthash = circle_appview::commit::LtHash::default();
    lthash.add_entry(
        &circle_appview::commit::record_path(&rec_meta.collection, &rec_meta.rkey),
        &rec_meta.cid,
    );
    let commit = fixture_commit(SPACE_1, ALICE_DID, "3l7aaaaaaaaab", lthash.state());
    let car_bytes = fixture_star(&commit, &[rec_meta]).unwrap();
    setup
        .mock_transport
        .set_get_repo_response(&format!("{SPACE_1}:{ALICE_DID}"), car_bytes);
    activate_circle(&setup.state, ALICE_DID, SPACE_1)
        .await
        .unwrap();
    let (active_created_at,): (chrono::DateTime<Utc>,) =
        sqlx::query_as("SELECT created_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        active_created_at, regranted_created_at,
        "Activating an active Circle must keep its created_at"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn get_space_transport_or_auth_error_does_not_purge_circle_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7aaaaaaaabb', $2, 'Active Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafytest', $3, 'app.bsky.feed.post', 'post1', '{"text":"hello"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/post1"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Mock get_space to return an upstream auth/network error
    setup
        .mock_transport
        .set_space_config_error(SPACE_1, "OAuth token expired / PDS unavailable".into());

    // 3. refresh_member_cache should fail with Forbidden (non-destructive denial)
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail when upstream is unavailable"
    );

    // 4. Circle data MUST NOT be purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        app_access,
        "Circle app_access_granted must remain true on transport/auth error"
    );
    assert!(
        deleted_at.is_none(),
        "Circle deleted_at must remain NULL on transport/auth error"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 1,
        "circle_records must NOT be purged on upstream error"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn circle_activation_generates_notifications_for_members(pool: PgPool) {
    use circle_appview::access::activate_circle;

    let setup = setup_privacy_test(pool.clone()).await;

    use circle_appview::sync::SyncEngine;

    // 1. Alice's repo has: metadata and a root post
    let meta_val = json!({
        "$type": "blue.catbird.circle.metadata",
        "circleId": "3l7aaaaaaaabb",
        "name": "Notification Activation Space",
        "createdAt": "2026-08-24T12:00:00Z"
    });
    let meta_cid = circle_appview::commit::compute_dagcbor_cid(&meta_val).unwrap();
    let rec_meta = circle_appview::commit::RepoRecord {
        collection: "blue.catbird.circle.metadata".into(),
        rkey: "self".into(),
        cid: meta_cid,
        value: meta_val,
    };

    let post_val = json!({
        "$type": "app.bsky.feed.post",
        "text": "Alice initial post during activation",
        "createdAt": "2026-08-24T12:01:00Z"
    });
    let post_cid = circle_appview::commit::compute_dagcbor_cid(&post_val).unwrap();
    let rec_post = circle_appview::commit::RepoRecord {
        collection: "app.bsky.feed.post".into(),
        rkey: "3l7alicepost".into(),
        cid: post_cid.clone(),
        value: post_val,
    };
    let alice_post_uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3l7alicepost");

    let mut lthash_alice = circle_appview::commit::LtHash::default();
    lthash_alice.add_entry(
        &circle_appview::commit::record_path(&rec_meta.collection, &rec_meta.rkey),
        &rec_meta.cid,
    );
    lthash_alice.add_entry(
        &circle_appview::commit::record_path(&rec_post.collection, &rec_post.rkey),
        &rec_post.cid,
    );

    let commit_alice = fixture_commit(SPACE_1, ALICE_DID, "3l7aaaaaaaaaa", lthash_alice.state());
    let car_alice = fixture_star(&commit_alice, &[rec_meta, rec_post]).unwrap();
    setup
        .mock_transport
        .set_get_repo_response(&format!("{SPACE_1}:{ALICE_DID}"), car_alice);

    // 2. Activate circle (runs refresh_member_cache then sync_repo for Alice)
    activate_circle(&setup.state, ALICE_DID, SPACE_1)
        .await
        .unwrap();

    // 3. Bob (member) writes a like on Alice's post
    let like_val = json!({
        "$type": "app.bsky.feed.like",
        "subject": { "uri": &alice_post_uri, "cid": &post_cid },
        "createdAt": "2026-08-24T12:05:00Z"
    });
    let like_cid = circle_appview::commit::compute_dagcbor_cid(&like_val).unwrap();
    let rec_like = circle_appview::commit::RepoRecord {
        collection: "app.bsky.feed.like".into(),
        rkey: "3l7boblike".into(),
        cid: like_cid,
        value: like_val,
    };

    let mut lthash_bob = circle_appview::commit::LtHash::default();
    lthash_bob.add_entry(
        &circle_appview::commit::record_path(&rec_like.collection, &rec_like.rkey),
        &rec_like.cid,
    );

    let commit_bob = fixture_commit(SPACE_1, BOB_DID, "3l7aaaaaaaaaa", lthash_bob.state());
    let car_bob = fixture_star(&commit_bob, &[rec_like]).unwrap();
    setup
        .mock_transport
        .set_get_repo_response(&format!("{SPACE_1}:{BOB_DID}"), car_bob);

    let sync_engine = SyncEngine::new(&setup.state);
    sync_engine.sync_repo(SPACE_1, BOB_DID).await.unwrap();

    // Assert that notifications were generated for Alice
    let notif_count: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM circle_notifications WHERE space_uri = $1 AND recipient_did = $2",
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(
        notif_count.0, 1,
        "Notifications must be generated for Alice when Bob likes her post"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_open_policy_grants_access_and_preserves_projected_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceAppAccess, SpaceConfig};

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7openpolicy', $2, 'Open Policy Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyopen', $3, 'app.bsky.feed.post', 'openpost', '{"text":"open text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/openpost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Mock get_space returning #open policy
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-open".to_string(),
            app_access: SpaceAppAccess::Open,
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Open Policy Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache should succeed
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_ok(),
        "refresh_member_cache must succeed under #open policy: {:?}",
        res.err()
    );

    // 4. Circle data MUST NOT be purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        app_access,
        "Circle app_access_granted must remain true under #open policy"
    );
    assert!(
        deleted_at.is_none(),
        "Circle deleted_at must remain NULL under #open policy"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 1,
        "circle_records must NOT be purged under #open policy"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_explicit_allow_list_omitting_client_revokes_and_purges_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceAppAccess, SpaceConfig};

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7allowomit', $2, 'AllowList Omit Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyomit', $3, 'app.bsky.feed.post', 'omitpost', '{"text":"omit text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/omitpost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Mock get_space returning #allowList that explicitly omits this AppView's client_id
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-omit".to_string(),
            app_access: SpaceAppAccess::AllowList(vec!["did:example:other-appview".to_string()]),
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("AllowList Omit Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache should fail with Forbidden
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail when allowList omits client_id"
    );

    // 4. Circle data MUST be revoked and purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        !app_access,
        "Circle app_access_granted must be set to false on explicit allowList omission"
    );
    assert!(
        deleted_at.is_some(),
        "Circle deleted_at must be populated on explicit allowList omission"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 0,
        "circle_records MUST be purged on explicit allowList revocation"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_unrecognized_variant_denies_without_purging_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceAppAccess, SpaceConfig};

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7unknownpolicy', $2, 'Unknown Policy Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyunknown', $3, 'app.bsky.feed.post', 'unknownpost', '{"text":"unknown text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/unknownpost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Mock get_space returning an unrecognized future union policy
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-unknown".to_string(),
            app_access: SpaceAppAccess::Unknown(Some("com.future.policy#customPolicy".to_string())),
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Unknown Policy Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache should fail with Forbidden (fail-closed denial)
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail closed on unrecognized policy"
    );

    // 4. Circle data MUST NOT be purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        app_access,
        "Circle app_access_granted must remain true on unrecognized policy"
    );
    assert!(
        deleted_at.is_none(),
        "Circle deleted_at must remain NULL on unrecognized policy"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 1,
        "circle_records must NOT be purged on unrecognized policy"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_malformed_allowed_apps_denies_without_purging_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceConfig, SpacePolicy};
    use serde_json::json;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7absentpolicy', $2, 'Absent Allowed Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyabsent', $3, 'app.bsky.feed.post', 'absentpost', '{"text":"absent text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/absentpost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Parse a memberspace policy whose allowedApps is not an array. (An absent
    // allowedApps means any app may read, so malformed is the fail-closed case.)
    let wire_json = json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": null
    });
    let parsed_access = SpacePolicy::parse_policy(&wire_json).app_access;

    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-absent".to_string(),
            app_access: parsed_access,
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Absent Allowed Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache must fail closed
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail closed on malformed allowedApps"
    );

    // 4. Circle data MUST NOT be purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        app_access,
        "Circle app_access_granted must remain true when allowedApps is malformed"
    );
    assert!(
        deleted_at.is_none(),
        "Circle deleted_at must remain NULL when allowedApps is malformed"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 1,
        "circle_records must NOT be purged when allowedApps is malformed"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_explicit_empty_allowed_array_revokes_and_purges_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceConfig, SpacePolicy};
    use serde_json::json;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7emptypolicy', $2, 'Empty Allowed Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyempty', $3, 'app.bsky.feed.post', 'emptypost', '{"text":"empty text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/emptypost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Parse wire json with genuine empty allowed array
    let wire_json = json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": []
    });
    let parsed_access = SpacePolicy::parse_policy(&wire_json).app_access;

    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-empty".to_string(),
            app_access: parsed_access,
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Empty Allowed Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache must fail with Forbidden and trigger purge
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail on explicit empty allowList"
    );

    // 4. Circle data MUST be revoked and purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        !app_access,
        "Circle app_access_granted must be set to false on explicit empty allowList"
    );
    assert!(
        deleted_at.is_some(),
        "Circle deleted_at must be populated on explicit empty allowList"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 0,
        "circle_records MUST be purged on explicit empty allowList"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn app_access_object_entry_allowed_array_denies_without_purging_data(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceConfig, SpacePolicy};
    use serde_json::json;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with a record
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7objectentrypolicy', $2, 'Object Entry Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafyobjectentry', $3, 'app.bsky.feed.post', 'objectentrypost', '{"text":"object entry text"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/objectentrypost"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. Parse wire json with object entries in allowed array
    let wire_json = json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": [{"unreadable": true}]
    });
    let parsed_access = SpacePolicy::parse_policy(&wire_json).app_access;

    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-objectentry".to_string(),
            app_access: parsed_access,
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Object Entry Space".to_string()),
            description: None,
        },
    );

    // 3. refresh_member_cache must fail closed
    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail closed on object-entry allowed array"
    );

    // 4. Circle data MUST NOT be purged
    let (app_access, deleted_at): (bool, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT app_access_granted, deleted_at FROM circles WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        app_access,
        "Circle app_access_granted must remain true when allowed array has unreadable entries"
    );
    assert!(
        deleted_at.is_none(),
        "Circle deleted_at must remain NULL when allowed array has unreadable entries"
    );

    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        record_count.0, 1,
        "circle_records must NOT be purged when allowed array has unreadable entries"
    );
}

#[test]
fn app_access_wire_parsing_discriminates_open_allowlist_and_unknown() {
    use circle_appview::space_client::{SpaceAppAccess, SpacePolicy};
    use serde_json::json;

    let client = "https://circles.catbird.blue/oauth/client-metadata.json";
    let access = |policy: serde_json::Value| SpacePolicy::parse_policy(&policy).app_access;

    // Case 1: allowedApps omitted means any app may read
    let parsed_open = access(json!({ "$type": "com.atproto.memberspace.policy" }));
    assert_eq!(parsed_open, SpaceAppAccess::Open);
    assert!(parsed_open.grants_access(client));
    assert!(!parsed_open.is_explicit_revocation(client));

    // Case 2: allowedApps naming this client
    let parsed_match = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": [client, "other-client"]
    }));
    assert_eq!(
        parsed_match,
        SpaceAppAccess::AllowList(vec![client.to_string(), "other-client".to_string()])
    );
    assert!(parsed_match.grants_access(client));
    assert!(!parsed_match.is_explicit_revocation(client));

    // Case 3: allowedApps omitting this client
    let parsed_omit = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": ["other-client-only"]
    }));
    assert_eq!(
        parsed_omit,
        SpaceAppAccess::AllowList(vec!["other-client-only".to_string()])
    );
    assert!(!parsed_omit.grants_access(client));
    assert!(parsed_omit.is_explicit_revocation(client));

    // Case 4: empty allowedApps (authoritative revocation)
    let parsed_empty = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": []
    }));
    assert_eq!(parsed_empty, SpaceAppAccess::AllowList(vec![]));
    assert!(!parsed_empty.grants_access(client));
    assert!(parsed_empty.is_explicit_revocation(client));

    // Cases 5-6: allowedApps that is not an array degrades to Unknown, not purge
    for malformed in [json!(null), json!(client), json!({ "allowed": [client] })] {
        let parsed = access(json!({
            "$type": "com.atproto.memberspace.policy",
            "allowedApps": malformed
        }));
        assert_eq!(
            parsed,
            SpaceAppAccess::Unknown(Some("allowedApps".to_string()))
        );
        assert!(!parsed.grants_access(client));
        assert!(!parsed.is_explicit_revocation(client));
    }

    // Case 7: allowedApps with no readable entries degrades to Unknown, not purge
    let parsed_objects = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": [{"bad": "entry"}, 123]
    }));
    assert_eq!(
        parsed_objects,
        SpaceAppAccess::Unknown(Some("allowedApps".to_string()))
    );
    assert!(!parsed_objects.grants_access(client));
    assert!(!parsed_objects.is_explicit_revocation(client));

    // Case 8: partially readable allowedApps containing this client
    let parsed_partial = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": [client, {"invalid": 123}, 456]
    }));
    assert_eq!(
        parsed_partial,
        SpaceAppAccess::AllowList(vec![client.to_string()])
    );
    assert!(parsed_partial.grants_access(client));
    assert!(!parsed_partial.is_explicit_revocation(client));

    // Case 9: partially readable allowedApps omitting this client
    let parsed_partial_omit = access(json!({
        "$type": "com.atproto.memberspace.policy",
        "allowedApps": ["other-client", {"invalid": 123}]
    }));
    assert_eq!(
        parsed_partial_omit,
        SpaceAppAccess::AllowList(vec!["other-client".to_string()])
    );
    assert!(!parsed_partial_omit.grants_access(client));
    assert!(parsed_partial_omit.is_explicit_revocation(client));

    // Case 10: an unknown policy $type denies without purging
    let parsed_unknown =
        access(json!({ "$type": "com.custom.future#policy", "allowedApps": [client] }));
    assert_eq!(
        parsed_unknown,
        SpaceAppAccess::Unknown(Some("com.custom.future#policy".to_string()))
    );
    assert!(!parsed_unknown.grants_access(client));
    assert!(!parsed_unknown.is_explicit_revocation(client));

    // Case 11: a policy without $type denies without purging
    let parsed_untyped = access(json!({ "allowedApps": [client] }));
    assert_eq!(parsed_untyped, SpaceAppAccess::Unknown(None));
    assert!(!parsed_untyped.grants_access(client));
    assert!(!parsed_untyped.is_explicit_revocation(client));
}

#[test]
fn space_policy_union_maps_to_supported_member_list_only() {
    use circle_appview::space_client::{SpaceAppAccess, SpacePolicy};
    use serde_json::json;

    // A memberspace with defaults is the only supported Circle policy.
    let member = SpacePolicy::parse_policy(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicRead": false,
        "publicWrite": false,
        "publishPolicy": true,
        "publishMembers": true
    }));
    assert_eq!(member.read_policy, SpacePolicy::MemberList);
    assert_eq!(member.write_policy, SpacePolicy::MemberList);
    assert!(member.read_policy.is_supported() && member.write_policy.is_supported());
    assert_eq!(member.app_access, SpaceAppAccess::Open);

    // Omitted booleans default to false.
    let defaults = SpacePolicy::parse_policy(&json!({ "$type": "com.atproto.memberspace.policy" }));
    assert_eq!(defaults.read_policy, SpacePolicy::MemberList);
    assert_eq!(defaults.write_policy, SpacePolicy::MemberList);

    // publicRead / publicWrite are public policies, which Circles refuse.
    let public_read = SpacePolicy::parse_policy(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicRead": true
    }));
    assert_eq!(public_read.read_policy, SpacePolicy::Public);
    assert_eq!(public_read.write_policy, SpacePolicy::MemberList);
    assert!(!public_read.read_policy.is_supported());
    let public_write = SpacePolicy::parse_policy(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicWrite": true
    }));
    assert_eq!(public_write.write_policy, SpacePolicy::Public);
    assert!(!public_write.write_policy.is_supported());

    // A non-boolean flag fails closed.
    let malformed = SpacePolicy::parse_policy(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicRead": "yes"
    }));
    assert!(matches!(
        malformed.read_policy,
        SpacePolicy::Unknown(Some(_))
    ));
    assert!(!malformed.read_policy.is_supported());

    // managedspace is a managing-app policy, which Circles refuse.
    let managed = SpacePolicy::parse_policy(&json!({
        "$type": "com.atproto.managedspace.policy",
        "managingApp": "did:web:example.com#forum"
    }));
    assert_eq!(managed.read_policy, SpacePolicy::ManagingApp);
    assert_eq!(managed.write_policy, SpacePolicy::ManagingApp);
    assert!(!managed.read_policy.is_supported());
    assert!(!managed.app_access.is_explicit_revocation("any-client"));

    // personalspace and unknown types are unrecognized and refused without purge.
    let personal =
        SpacePolicy::parse_policy(&json!({ "$type": "com.atproto.personalspace.policy" }));
    assert_eq!(
        personal.read_policy,
        SpacePolicy::Unknown(Some("com.atproto.personalspace.policy".to_string()))
    );
    assert!(!personal.read_policy.is_supported());
    assert!(!personal.app_access.is_explicit_revocation("any-client"));
}

#[sqlx::test(migrations = "./migrations")]
async fn revocation_durability_commits_state_flip_and_credentials_before_purge(pool: PgPool) {
    use circle_appview::purge::revoke_app_access;

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with records and in-memory credential
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7durable', $2, 'Durable Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_records (space_uri, uri, cid, author_did, collection, rkey, record_json, created_at, indexed_at)
        VALUES ($1, $2, 'bafydurable', $3, 'app.bsky.feed.post', 'postdurable', '{"text":"durable"}'::jsonb, now(), now())
        "#,
    )
    .bind(SPACE_1)
    .bind(format!("{SPACE_1}/app.bsky.feed.post/postdurable"))
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    let p256_key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            circle_appview::access::ActiveSpaceCredential {
                token: "dpop_token_123".into(),
                signing_key: p256_key,
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            },
        )
        .await;
    assert!(setup.state.credential_store.get(SPACE_1).await.is_some());

    // 2. Perform durable revocation
    revoke_app_access(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();

    // 3. Verify gate flag is false, deleted_at is set, epoch is bumped
    let (app_access, deleted_at, epoch): (bool, Option<chrono::DateTime<Utc>>, i64) =
        sqlx::query_as(
            "SELECT app_access_granted, deleted_at, access_epoch FROM circles WHERE space_uri = $1",
        )
        .bind(SPACE_1)
        .fetch_one(&pool)
        .await
        .unwrap();

    assert!(!app_access, "app_access_granted must be durably false");
    assert!(deleted_at.is_some(), "deleted_at must be populated");
    assert!(epoch >= 2, "access_epoch must be advanced");

    // 4. Verify credentials removed immediately
    assert!(
        setup.state.credential_store.get(SPACE_1).await.is_none(),
        "Credentials must be cleared from in-memory store"
    );

    // 5. Verify records purged
    let record_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_records WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(record_count.0, 0, "circle_records must be purged");
}

#[sqlx::test(migrations = "./migrations")]
async fn refresh_member_cache_explicit_revocation_failure_branch_is_durable_and_fails_closed(
    pool: PgPool,
) {
    use circle_appview::access::{refresh_member_cache, verify_member_access};
    use circle_appview::space_client::{SpaceAppAccess, SpaceConfig};

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup active circle with cached member and metadata
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted, access_epoch)
        VALUES ($1, '3l7revokefail', $2, 'Revoke Fail Space', now(), true, 1)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_member_cache (space_uri, member_did, cached_at)
        VALUES ($1, $2, now())
        "#,
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_member_cache_meta (space_uri, last_refreshed_at, member_count, access_epoch, app_access_granted, generation)
        VALUES ($1, now(), 1, 1, true, 1)
        "#,
    )
    .bind(SPACE_1)
    .execute(&pool)
    .await
    .unwrap();

    // Seed credential in store
    let p256_key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            circle_appview::access::ActiveSpaceCredential {
                token: "dpop_token_active".into(),
                signing_key: p256_key,
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            },
        )
        .await;

    // 2. Configure upstream space config with explicit revocation (empty allow list)
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-1".to_string(),
            app_access: SpaceAppAccess::AllowList(vec![]), // Explicitly revokes
            read_policy: circle_appview::space_client::SpacePolicy::MemberList,
            write_policy: circle_appview::space_client::SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Revoked Space".into()),
            description: None,
        },
    );

    // 3. Trigger refresh_member_cache -> must return Forbidden("Space appAccess revoked")
    let refresh_res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(refresh_res.is_err(), "Must fail when app access revoked");

    // 4. Verify in-memory credentials were removed
    assert!(
        setup.state.credential_store.get(SPACE_1).await.is_none(),
        "Credential store must be purged"
    );

    // 5. Verify database gate flag is durably false and access_epoch was bumped
    let (app_access_granted, deleted_at, access_epoch): (
        bool,
        Option<chrono::DateTime<chrono::Utc>>,
        i64,
    ) = sqlx::query_as(
        "SELECT app_access_granted, deleted_at, access_epoch FROM circles WHERE space_uri = $1",
    )
    .bind(SPACE_1)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(
        !app_access_granted,
        "app_access_granted must be durably false"
    );
    assert!(deleted_at.is_some(), "deleted_at must be populated");
    assert!(access_epoch > 1, "access_epoch must be bumped");

    // 6. Verify subsequent verify_member_access immediately denies and does NOT authorize from cache
    let access_res = verify_member_access(&setup.state, SPACE_1, BOB_DID).await;
    assert!(
        access_res.is_err(),
        "verify_member_access must immediately deny revoked circle, never serving from cache"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn delete_space_purges_member_cache_and_expired_tombstones_are_cleaned(pool: PgPool) {
    use circle_appview::purge::{delete_space, purge_expired_tombstones};

    let setup = setup_privacy_test(pool.clone()).await;

    // 1. Setup circle with member cache
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted)
        VALUES ($1, '3l7cascade', $2, 'Cascade Space', now(), true)
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO circle_member_cache (space_uri, member_did, cached_at)
        VALUES ($1, $2, now())
        "#,
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 2. delete_space
    delete_space(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();

    // 3. Verify circle_member_cache is purged
    let member_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM circle_member_cache WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        member_count.0, 0,
        "circle_member_cache must be purged in delete_space cascade"
    );

    // 3b. The tombstone keeps no private metadata, and a repeated delivery
    // neither restores it nor extends the retention window.
    let first: (String, String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT display_name, circle_id, deleted_at FROM circles WHERE space_uri = $1",
    )
    .bind(SPACE_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((first.0.as_str(), first.1.as_str()), ("Circle", ""));
    delete_space(&pool, &setup.state.credential_store, SPACE_1)
        .await
        .unwrap();
    let repeated: (String, String, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT display_name, circle_id, deleted_at FROM circles WHERE space_uri = $1",
    )
    .bind(SPACE_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(repeated, first);

    // 4. Manually backdate tombstone to 40 days ago
    sqlx::query("UPDATE circles SET deleted_at = now() - INTERVAL '40 days' WHERE space_uri = $1")
        .bind(SPACE_1)
        .execute(&pool)
        .await
        .unwrap();

    // 5. Purge tombstones older than 30 days
    let purged = purge_expired_tombstones(&pool, 30).await.unwrap();
    assert_eq!(purged, 1, "Must purge 1 expired tombstone");

    let remaining: (i64,) = sqlx::query_as("SELECT count(*) FROM circles WHERE space_uri = $1")
        .bind(SPACE_1)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining.0, 0, "Tombstone row must be completely removed");
}

#[sqlx::test(migrations = "./migrations")]
async fn write_only_member_does_not_gain_circles_read_authorization_from_cache(pool: PgPool) {
    use circle_appview::access::{
        check_member_access, refresh_member_cache, verify_member_access, MemberAccessOutcome,
    };
    use circle_appview::space_client::{SpaceConfig, SpaceMember, SpacePolicy};

    let setup = setup_privacy_test(pool.clone()).await;
    sqlx::query(
        "INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, app_access_granted) VALUES ($1, '3l7writeonly', $2, 'Write Only Member Space', now(), true)",
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Configure space config with MemberList policy
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-writeonly".to_string(),
            app_access: circle_appview::space_client::SpaceAppAccess::AllowList(vec![setup
                .state
                .oauth_service
                .client_id
                .clone()]),
            read_policy: SpacePolicy::MemberList,
            write_policy: SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Write Only Member Space".to_string()),
            description: None,
        },
    );

    // 2. Bob is write-only: read = false, write = true
    setup.mock_transport.set_space_members_detailed(
        SPACE_1,
        vec![
            SpaceMember {
                did: ALICE_DID.to_string(),
                read: true,
                write: true,
            },
            SpaceMember {
                did: BOB_DID.to_string(),
                read: false,
                write: true,
            },
        ],
    );

    // 3. refresh_member_cache returns only reading members
    let reading_members = refresh_member_cache(&setup.state, SPACE_1).await.unwrap();
    assert!(
        !reading_members.contains(&BOB_DID.to_string()),
        "refresh_member_cache must NOT return write-only member Bob in reading members list"
    );
    assert!(
        reading_members.contains(&ALICE_DID.to_string()),
        "refresh_member_cache must include Alice who has read=true"
    );

    // 4. Verify circle_member_cache database row stores can_read=false, can_write=true for Bob
    let bob_flags: (bool, bool) = sqlx::query_as(
        "SELECT can_read, can_write FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2",
    )
    .bind(SPACE_1)
    .bind(BOB_DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        bob_flags,
        (false, true),
        "Bob must have can_read=false and can_write=true in cache table"
    );

    // 5. verify_member_access must DENY Bob read access
    let access_outcome = verify_member_access(&setup.state, SPACE_1, BOB_DID)
        .await
        .unwrap();
    assert_eq!(
        access_outcome,
        MemberAccessOutcome::DeniedNotMember,
        "verify_member_access must deny read access to write-only member Bob"
    );

    // 6. check_member_access must fail with AccessRemoved for Bob
    let check_res = check_member_access(&setup.state, SPACE_1, BOB_DID).await;
    assert!(
        check_res.is_err(),
        "check_member_access must reject write-only member Bob"
    );

    // 7. Verify circle_member_cache_meta member_count only counts reading members (Alice, count = 1)
    let (member_count,): (i32,) =
        sqlx::query_as("SELECT member_count FROM circle_member_cache_meta WHERE space_uri = $1")
            .bind(SPACE_1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        member_count, 1,
        "member_count in meta must count only reading members"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn get_space_unrecognized_policy_fails_closed(pool: PgPool) {
    use circle_appview::access::refresh_member_cache;
    use circle_appview::space_client::{SpaceAppAccess, SpaceConfig, SpacePolicy};

    let setup = setup_privacy_test(pool.clone()).await;

    // Mock get_space returning unrecognized read_policy
    setup.mock_transport.set_space_config(
        SPACE_1,
        SpaceConfig {
            authority: ALICE_DID.to_string(),
            space_type: "blue.catbird.circle".to_string(),
            skey: "skey-badpolicy".to_string(),
            app_access: SpaceAppAccess::AllowList(vec![setup
                .state
                .oauth_service
                .client_id
                .clone()]),
            read_policy: SpacePolicy::Unknown(Some("custom.unknown.policy".to_string())),
            write_policy: SpacePolicy::MemberList,
            user_policy: None,
            name: Some("Bad Policy Space".to_string()),
            description: None,
        },
    );

    let res = refresh_member_cache(&setup.state, SPACE_1).await;
    assert!(
        res.is_err(),
        "refresh_member_cache must fail closed on unrecognized read policy"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn membership_expiring_during_profile_hydration_cannot_return_a_private_post(pool: PgPool) {
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let setup = setup_privacy_test(pool.clone()).await;
    sqlx::query("INSERT INTO circles(space_uri,circle_id,authority_did,display_name,created_at) VALUES($1,'3jzfcijpj2m2a',$2,'In-flight fixture',now())")
        .bind(SPACE_1).bind(ALICE_DID).execute(&pool).await.unwrap();
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::seconds(30)).await;
    let value = json!({"$type":"app.bsky.feed.post","text":"must not leave this request","createdAt":Utc::now().to_rfc3339()});
    let cid = circle_appview::commit::compute_dagcbor_cid(&value).unwrap();
    let uri = format!("{SPACE_1}/{ALICE_DID}/app.bsky.feed.post/3jzfcijpj2m2a");
    sqlx::query("INSERT INTO circle_records(uri,cid,space_uri,author_did,collection,rkey,record_json,created_at) VALUES($1,$2,$3,$4,'app.bsky.feed.post','3jzfcijpj2m2a',$5,now())")
        .bind(&uri).bind(cid).bind(SPACE_1).bind(ALICE_DID).bind(value).execute(&pool).await.unwrap();
    let profile_host = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ResponseTemplate::new(503).set_delay(std::time::Duration::from_secs(2)))
        .mount(&profile_host)
        .await;
    let mut state = setup.state.clone();
    state.profile_hydrator = Arc::new(circle_appview::hydration::ProfileHydrator::new(
        profile_host.uri(),
        reqwest::Client::new(),
    ));
    let request = tokio::spawn(async move {
        circle_appview::feed::get_feed(&state, BOB_DID, Some(SPACE_1), Some(20), None, false).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while profile_host.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("request reached profile hydration");
    setup
        .mock_transport
        .set_space_members(SPACE_1, vec![ALICE_DID.into()]);
    sqlx::query("UPDATE circle_member_cache_meta SET last_refreshed_at=now()-INTERVAL '121 seconds' WHERE space_uri=$1")
        .bind(SPACE_1).execute(&pool).await.unwrap();
    let result = request.await.unwrap();
    assert!(
        matches!(result, Err(circle_appview::AppError::AccessRemoved(_))),
        "expired in-flight authorization cannot publish the previously fetched post: {result:?}"
    );
}

fn compute_raw_blob_cid(data: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    let mut cid_bytes = Vec::with_capacity(4 + 32);
    cid_bytes.push(0x01); // CIDv1
    cid_bytes.push(0x55); // raw binary multicodec
    cid_bytes.push(0x12); // sha2-256
    cid_bytes.push(0x20); // 32-byte digest
    cid_bytes.extend_from_slice(&digest);
    multibase::encode(multibase::Base::Base32Lower, &cid_bytes)
}

#[sqlx::test(migrations = "./migrations")]
async fn b6_media_rejects_tampered_blob_cid_and_enforces_safe_mime_nosniff_and_csp(pool: PgPool) {
    let setup = setup_privacy_test(pool.clone()).await;

    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at)
        VALUES ($1, '3l7b6media', $2, 'B6 Media Space', now())
        "#,
    )
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .execute(&pool)
    .await
    .unwrap();
    grant_active_member(&pool, SPACE_1, ALICE_DID, Duration::hours(1)).await;
    grant_active_member(&pool, SPACE_1, BOB_DID, Duration::hours(1)).await;

    setup
        .state
        .credential_store
        .insert(
            SPACE_1.to_string(),
            ActiveSpaceCredential {
                token: "space-cred-b6".into(),
                signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
                expires_at: Utc::now() + Duration::hours(1),
            },
        )
        .await;

    let expected_png_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02];
    let tampered_cid = compute_raw_blob_cid(b"expected-authentic-blob-bytes");
    let html_bytes = b"<html><body><script>alert(1)</script></body></html>".to_vec();
    let html_cid = compute_raw_blob_cid(&html_bytes);
    let svg_bytes = b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>".to_vec();
    let svg_cid = compute_raw_blob_cid(&svg_bytes);
    let valid_png_cid = compute_raw_blob_cid(&expected_png_bytes);

    sqlx::query(
        r#"
        INSERT INTO circle_records (uri, cid, space_uri, author_did, collection, rkey, record_json, created_at)
        VALUES ($1, 'bafyrecb6', $2, $3, 'app.bsky.feed.post', '3l7b6post', $4, now())
        "#,
    )
    .bind(format!("{SPACE_1}/app.bsky.feed.post/3l7b6post"))
    .bind(SPACE_1)
    .bind(ALICE_DID)
    .bind(json!({
        "$type": "app.bsky.feed.post",
        "text": "Post with b6 test blobs",
        "embed": {
            "$type": "app.bsky.embed.images",
            "images": [
                { "alt": "tampered", "image": { "$type": "blob", "ref": { "$link": tampered_cid }, "mimeType": "image/png", "size": 10 } },
                { "alt": "html", "image": { "$type": "blob", "ref": { "$link": html_cid }, "mimeType": "text/html", "size": html_bytes.len() } },
                { "alt": "svg", "image": { "$type": "blob", "ref": { "$link": svg_cid }, "mimeType": "image/svg+xml", "size": svg_bytes.len() } },
                { "alt": "png", "image": { "$type": "blob", "ref": { "$link": valid_png_cid }, "mimeType": "image/png", "size": expected_png_bytes.len() } }
            ]
        }
    }))
    .execute(&pool)
    .await
    .unwrap();

    // 1. Upstream PDS returns bytes whose SHA-256 digest does NOT match `tampered_cid`
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{tampered_cid}"),
        Some("image/png".to_string()),
        b"tampered-substituted-blob-bytes".to_vec(),
    );
    // 2. Upstream PDS returns matching CID bytes with dangerous `text/html` and `image/svg+xml` MIME types
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{html_cid}"),
        Some("text/html; charset=utf-8".to_string()),
        html_bytes.clone(),
    );
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{svg_cid}"),
        Some("image/svg+xml".to_string()),
        svg_bytes.clone(),
    );
    // 3. Upstream PDS returns matching CID bytes with safe `image/png` MIME type
    setup.mock_transport.set_blob_response(
        &format!("{SPACE_1}:{ALICE_DID}:{valid_png_cid}"),
        Some("image/png".to_string()),
        expected_png_bytes.clone(),
    );

    let app = media_core_fixture_router(setup.state.clone());

    let fetch = |cid: &str| {
        let bob_jwt = mint_jwt(BOB_DID, "blue.catbird.circle.getMedia", &setup.bob_key);
        let req = Request::builder()
            .uri(format!(
                "/xrpc/blue.catbird.circle.getMedia?space={}&did={}&cid={}",
                url_encode(SPACE_1),
                url_encode(ALICE_DID),
                url_encode(cid),
            ))
            .header(header::AUTHORIZATION, format!("Bearer {bob_jwt}"))
            .body(Body::empty())
            .unwrap();
        let router = app.clone();
        async move { router.oneshot(req).await.unwrap() }
    };

    // Case 1: Tampered blob bytes MUST fail closed with 404 Not Found
    let tampered_resp = fetch(&tampered_cid).await;
    assert_eq!(
        tampered_resp.status(),
        StatusCode::NOT_FOUND,
        "Tampered blob whose SHA-256 does not match requested CID must be rejected"
    );

    // Case 2a: `text/html` MUST be rewritten to `application/octet-stream` + `attachment` + `nosniff` + `CSP`
    let html_resp = fetch(&html_cid).await;
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert_eq!(
        html_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        html_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap(),
        "attachment"
    );
    assert_eq!(
        html_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        html_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; sandbox"
    );

    // Case 2b: `image/svg+xml` MUST also fall back to `application/octet-stream` + `attachment`
    let svg_resp = fetch(&svg_cid).await;
    assert_eq!(svg_resp.status(), StatusCode::OK);
    assert_eq!(
        svg_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        svg_resp.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment"
    );
    assert_eq!(
        svg_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        svg_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; sandbox"
    );

    // Case 3: Safe `image/png` preserves `image/png` and still emits `nosniff` and `CSP`
    let png_resp = fetch(&valid_png_cid).await;
    assert_eq!(png_resp.status(), StatusCode::OK);
    assert_eq!(
        png_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        png_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        png_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        png_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store, private"
    );
    let body = to_bytes(png_resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(body.as_ref(), expected_png_bytes.as_slice());
}
