//! Circle stories through the real router: the four story routes, what a sync
//! does to a story's half, the listing, and the picture that `getMedia` serves.
mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Request, StatusCode},
};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::rand_core::OsRng;
use petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic;
use petrel_core::{Did, Handle};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use support::encrypted::{self as enc, cid_of, envelope, key_record, pds, register_did_doc};
use support::encrypted::{CIRCLE_ID, ENCRYPTED_TYPE, KEY, POST};
use tower::ServiceExt;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

use circle_appview::commit::RepoRecord;
use circle_appview::config::AppState;
use circle_appview::oauth::UserOAuthSession;
use circle_appview::routes::create_router;
use circle_appview::space_client::{
    MockSpaceHostTransport, SpaceAppAccess, SpaceConfig, SpacePolicy,
};
use circle_appview::story_halves::StoryHalves;
use circle_appview::sync::{SyncEngine, SyncMode, SyncResult};

const AUDIENCE: &str = "did:web:circles.catbird.blue#atproto_circles";
const OWNER: &str = "did:plc:alicestoriesaaaaaaaaaaaa";
const BOB: &str = "did:plc:bob-stories";
const EVE: &str = "did:plc:eve-stories";
/// Two Circles of the same owner, in listing order.
const SPACE: &str =
    "at:space/did:plc:alicestoriesaaaaaaaaaaaa/blue.catbird.circle.encrypted/circle-a";
const SPACE2: &str =
    "at:space/did:plc:alicestoriesaaaaaaaaaaaa/blue.catbird.circle.encrypted/circle-b";
const STORY: &str = "blue.catbird.circle.story";

const PUT: &str = "blue.catbird.circle.putStoryHalf";
const GET: &str = "blue.catbird.circle.getStoryHalf";
const END: &str = "blue.catbird.circle.endStory";
const LIST: &str = "blue.catbird.circle.listStories";
const MEDIA: &str = "blue.catbird.circle.getMedia";
const CAPABILITIES: &str = "blue.catbird.circle.getCapabilities";

struct Setup {
    pool: PgPool,
    app: axum::Router,
    state: AppState,
    mock: Arc<MockSpaceHostTransport>,
    keys: BTreeMap<&'static str, SigningKey>,
    dir: std::path::PathBuf,
    plc: MockServer,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn profile(did: &str) -> ProfileViewBasic {
    ProfileViewBasic {
        did: Did::parse(did).unwrap(),
        handle: Handle::parse("someone.test").unwrap(),
        display_name: None,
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
    }
}

/// Has the directory say where the owner's account lives now.
async fn serve_owner(plc: &MockServer, key: &SigningKey, pds_host: &str) {
    let services = vec![enc::space_host(), pds(pds_host)];
    let answer = ResponseTemplate::new(200).set_body_json(enc::did_doc(OWNER, key, services));
    plc.reset().await;
    Mock::given(path(format!("/{OWNER}")))
        .respond_with(answer)
        .mount(plc)
        .await;
}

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

async fn setup_with(pool: PgPool, stories: bool) -> Setup {
    std::env::set_var("SESSION_ENCRYPTION_KEY", "01".repeat(32));
    support::healthy_identity_fixture(&pool, &[OWNER, BOB, EVE]).await;
    let mut config = enc::config(AUDIENCE, &format!("{AUDIENCE}#atproto_circles"));
    let plc = MockServer::start().await;
    config.plc_directory_url = plc.uri();
    let resolver = enc::did_resolver(&config);
    let mut keys = BTreeMap::new();
    for (did, mut services, host) in [
        (OWNER, vec![enc::space_host()], "https://pds.alice.blue"),
        (BOB, vec![], "https://pds.bob.blue"),
        (EVE, vec![], "https://pds.eve.blue"),
    ] {
        services.push(pds(host));
        let key = SigningKey::random(&mut OsRng);
        register_did_doc(&resolver, did, &key, services);
        keys.insert(did, key);
    }
    serve_owner(&plc, &keys[OWNER], "https://pds.alice.blue").await;
    let mock = Arc::new(MockSpaceHostTransport::new());
    let credentials = enc::credential_store(&[SPACE, SPACE2]).await;
    let mut state = enc::app_state(&pool, config, resolver, credentials, &mock);
    let dir = std::env::temp_dir().join(format!("story-routes-{}", uuid::Uuid::new_v4()));
    if stories {
        state.story_halves = Some(StoryHalves::new(pool.clone(), &dir).unwrap());
    }
    let session = UserOAuthSession {
        user_did: OWNER.into(),
        access_token: "access token of the owner".into(),
        refresh_token: None,
        token_endpoint: "https://pds.fixture.example.com/oauth/token".into(),
        auth_server_iss: "https://pds.fixture.example.com".into(),
        expires_at: Some(Utc::now() + Duration::hours(1)),
        scope: "atproto".into(),
        dpop_key: SigningKey::random(&mut OsRng),
    };
    state.oauth_service.store_session(session).await.unwrap();
    for did in [OWNER, BOB, EVE] {
        state
            .profile_hydrator
            .set_cached_profile(did, profile(did))
            .await;
    }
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
    Setup {
        pool,
        app: create_router(state.clone()),
        state,
        mock,
        keys,
        dir,
        plc,
    }
}

async fn setup(pool: PgPool) -> Setup {
    setup_with(pool, true).await
}

/// One story as its owner's app would make it.
#[derive(Clone)]
struct Story {
    space: &'static str,
    rkey: String,
    half: [u8; 32],
    created_at: String,
    expires_at: String,
    picture: Vec<u8>,
}

fn millis(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn b64(bytes: &[u8]) -> Value {
    json!({ "$bytes": STANDARD_NO_PAD.encode(bytes) })
}

fn blob_cid(data: &[u8]) -> String {
    let mut bytes = vec![0x01, 0x55, 0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(data));
    multibase::encode(multibase::Base::Base32Lower, &bytes)
}

/// Every field with its length in front, as `catbird-mls` hashes them.
fn hash(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in std::iter::once(label.as_bytes()).chain(fields.iter().copied()) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

impl Story {
    /// `n` is 2..=7, which keeps the record key a TID.
    fn new(space: &'static str, n: u8) -> Self {
        let now = Utc::now() - Duration::seconds(60 - i64::from(n));
        Self {
            space,
            rkey: format!("3lstoryaaaaa{n}"),
            half: [n; 32],
            created_at: millis(now),
            expires_at: millis(now + Duration::hours(1)),
            picture: format!("ciphertext of picture {n} in {space}").into_bytes(),
        }
    }

    /// The address that is signed and that the routes take.
    fn address(&self) -> String {
        format!("at://{OWNER}/{STORY}/{}", self.rkey)
    }

    fn commitment(&self) -> [u8; 32] {
        let context = hash(
            "catbird.circle.story.context.v1",
            &[
                CIRCLE_ID.as_bytes(),
                self.space.as_bytes(),
                self.address().as_bytes(),
                OWNER.as_bytes(),
                self.created_at.as_bytes(),
                self.expires_at.as_bytes(),
                &[9; 32],
            ],
        );
        hash(
            "catbird.circle.story.service-half.v1",
            &[&context, &self.half],
        )
    }

    fn input(&self) -> Value {
        json!({
            "space": self.space,
            "story": self.address(),
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "authorEpochHead": b64(&[9; 32]),
            "serviceHalfCommitment": b64(&self.commitment()),
            "serviceHalf": b64(&self.half),
        })
    }

    fn record(&self) -> Value {
        json!({
            "$type": STORY,
            "circleId": CIRCLE_ID,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "sealed": {
                "authorEpoch": {
                    "epochNumber": 0,
                    "authPubkey": b64(&[1; 32]),
                    "encryptionPubkey": b64(&[2; 1216]),
                    "signingPubkey": b64(&[3; 32]),
                    "membersHash": b64(&[4; 32]),
                    "epochHead": b64(&[9; 32]),
                    "selfSig": b64(&[5; 64]),
                    "attestation": {"transportPubkey": b64(&[6; 32]), "sig": b64(&[7; 64])},
                },
                "serviceHalfCommitment": b64(&self.commitment()),
                "recipients": vec![b64(&[8; enc::WRAP_LEN]); 8],
                "ciphertext": b64(&[2; 100]),
                "sig": b64(&[5; 64]),
            },
            "picture": {
                "$type": "blob",
                "ref": {"$link": blob_cid(&self.picture)},
                "mimeType": "image/jpeg",
                "size": self.picture.len(),
            },
        })
    }
}

impl Setup {
    async fn send(&self, did: &str, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = request;
        let method = request.uri().path().trim_start_matches("/xrpc/").to_owned();
        let token = self.token(did, &method);
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), 32 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, body.to_vec())
    }

    fn token(&self, did: &str, lxm: &str) -> String {
        let now = Utc::now().timestamp();
        let header = json!({"typ": "JWT", "alg": "ES256", "kid": format!("{did}#atproto")});
        let claims = json!({
            "iss": did,
            "aud": AUDIENCE,
            "lxm": lxm,
            "jti": uuid::Uuid::new_v4().to_string(),
            "iat": now,
            "exp": now + 60,
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature: Signature = self.keys[did].sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    async fn query(
        &self,
        did: &str,
        method: &str,
        params: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Value) {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        let request = Request::builder()
            .uri(format!("/xrpc/{method}?{query}"))
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = self.send(did, request).await;
        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (status, headers, body)
    }

    async fn post(&self, did: &str, method: &str, input: &Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{method}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(input).unwrap()))
            .unwrap();
        let (status, _, body) = self.send(did, request).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn put(&self, story: &Story) {
        let (status, body) = self.post(OWNER, PUT, &story.input()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn end(&self, did: &str, story: &Story) -> (StatusCode, Value) {
        let input = json!({"space": story.space, "story": story.address()});
        self.post(did, END, &input).await
    }

    async fn half(&self, did: &str, story: &Story) -> (StatusCode, HeaderMap, Value) {
        let address = story.address();
        self.query(did, GET, &[("space", story.space), ("story", &address)])
            .await
    }

    async fn list(&self, did: &str, params: &[(&str, &str)]) -> Value {
        let (status, _, body) = self.query(did, LIST, params).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn listed(&self, did: &str) -> Vec<String> {
        addresses(&self.list(did, &[]).await)
    }

    async fn sync(&self, space: &str) -> SyncResult {
        SyncEngine::new(&self.state)
            .sync_repo(space, OWNER)
            .await
            .unwrap()
    }

    /// Puts the half and has the owner's repo, which holds these records, synced.
    async fn publish(&self, stories: &[&Story]) {
        for story in stories {
            self.put(story).await;
        }
        let space = stories[0].space;
        let records = repo(stories);
        let records: Vec<(&str, &str, Value)> = records
            .iter()
            .map(|(rkey, value)| (STORY, rkey.as_str(), value.clone()))
            .collect();
        enc::serve_ops(&self.mock, space, OWNER, &records);
        let result = self.sync(space).await;
        assert_eq!(result.records_accepted, stories.len());
        assert_eq!(result.records_rejected, 0);
    }

    /// Whether the half still has its file, and whether its record was seen.
    async fn row(&self, story: &Story) -> (bool, bool) {
        sqlx::query_as(
            "SELECT file_id IS NOT NULL, published FROM circle_story_halves WHERE story_uri = $1",
        )
        .bind(story.address())
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    fn files(&self) -> usize {
        std::fs::read_dir(&self.dir).unwrap().count()
    }

    async fn media(
        &self,
        did: &str,
        space: &str,
        author: &str,
        cid: &str,
    ) -> (StatusCode, Vec<u8>) {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("space", space), ("did", author), ("cid", cid)])
            .finish();
        let request = Request::builder()
            .uri(format!("/xrpc/{MEDIA}?{query}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = self.send(did, request).await;
        (status, body)
    }

    async fn leave(&self, member: &str) {
        for space in [SPACE, SPACE2] {
            self.mock.set_space_members(space, vec![OWNER.into()]);
        }
        sqlx::query("DELETE FROM circle_member_cache WHERE member_did = $1")
            .bind(member)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE circle_member_cache_meta SET last_refreshed_at = now() - interval '1 hour'",
        )
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Moves the end of a stored half into the past, as time would.
    async fn expire(&self, story: &Story) {
        sqlx::query(
            "UPDATE circle_story_halves SET ends_at = now() - interval '1 second' \
             WHERE story_uri = $1",
        )
        .bind(story.address())
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

fn repo(stories: &[&Story]) -> Vec<(String, Value)> {
    stories
        .iter()
        .map(|s| (s.rkey.clone(), s.record()))
        .collect()
}

fn addresses(page: &Value) -> Vec<String> {
    page["stories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["uri"].as_str().unwrap().to_owned())
        .collect()
}

#[sqlx::test(migrations = "./migrations")]
async fn without_a_directory_stories_are_off(pool: PgPool) {
    let s = setup_with(pool, false).await;
    let story = Story::new(SPACE, 2);
    let (status, _, body) = s.query(OWNER, CAPABILITIES, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["supportsStories"], false);

    for (status, body) in [
        s.post(OWNER, PUT, &story.input()).await,
        s.end(OWNER, &story).await,
        {
            let (status, _, body) = s.half(BOB, &story).await;
            (status, body)
        },
        {
            let (status, _, body) = s.query(BOB, LIST, &[]).await;
            (status, body)
        },
    ] {
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "UnsupportedPDS");
    }
    let (status, _) = s.media(BOB, SPACE, OWNER, &blob_cid(&story.picture)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_directory_turns_stories_on(pool: PgPool) {
    let s = setup(pool).await;
    let (_, _, body) = s.query(OWNER, CAPABILITIES, &[]).await;
    assert_eq!(body["supportsStories"], true);
    assert_eq!(body["supportsImages"], false);
}

#[sqlx::test(migrations = "./migrations")]
async fn only_the_owner_stores_a_half_and_resending_it_is_fine(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    for stranger in [BOB, EVE] {
        let (status, _) = s.post(stranger, PUT, &story.input()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    s.put(&story).await;
    s.put(&story).await;
    assert_eq!(s.files(), 1);

    let mut other_half = story.clone();
    other_half.half = [77; 32];
    let (status, body) = s.post(OWNER, PUT, &other_half.input()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // The same address in the owner's other Circle.
    let mut elsewhere = story.clone();
    elsewhere.space = SPACE2;
    let (status, _) = s.post(OWNER, PUT, &elsewhere.input()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let mut ended = Story::new(SPACE, 3);
    ended.created_at = millis(Utc::now() - Duration::hours(2));
    ended.expires_at = millis(Utc::now() - Duration::hours(1));
    let (status, _) = s.post(OWNER, PUT, &ended.input()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn only_the_owners_story_addresses_are_taken(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.put(&story).await;
    for address in [
        format!("at://{BOB}/{STORY}/{}", story.rkey),
        format!("at://{OWNER}/{POST}/{}", story.rkey),
        format!("at://{OWNER}/{STORY}/self"),
        format!("{SPACE}/{OWNER}/{STORY}/{}", story.rkey),
    ] {
        let mut input = story.input();
        input["story"] = json!(address);
        for (status, body) in [
            s.post(OWNER, PUT, &input).await,
            s.post(OWNER, END, &json!({"space": SPACE, "story": address}))
                .await,
        ] {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{address} {body}");
        }
        let (status, _, _) = s
            .query(BOB, GET, &[("space", SPACE), ("story", &address)])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address}");
    }
    assert_eq!(s.files(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn current_members_get_the_half_of_a_running_story(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.put(&story).await;

    for member in [OWNER, BOB] {
        let (status, headers, body) = s.half(member, &story).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store, private");
        assert_eq!(body["serviceHalf"], b64(&story.half));
        assert!(body["serverTime"].as_str().unwrap().ends_with('Z'));
    }
    let (status, _, _) = s.half(EVE, &story).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut elsewhere = story.clone();
    elsewhere.space = SPACE2;
    let (status, _, _) = s.half(BOB, &elsewhere).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    s.leave(BOB).await;
    let (status, _, body) = s.half(BOB, &story).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "AccessRemoved");

    s.expire(&story).await;
    let (status, _, _) = s.half(OWNER, &story).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn ending_a_story_takes_its_half_for_good(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.put(&story).await;

    for other in [BOB, EVE] {
        let (status, _) = s.end(other, &story).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let mut elsewhere = story.clone();
    elsewhere.space = SPACE2;
    let (status, _) = s.end(OWNER, &elsewhere).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.files(), 1, "another Circle's call leaves the half");

    for _ in 0..2 {
        let (status, _) = s.end(OWNER, &story).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(s.files(), 0);
    let (status, _, _) = s.half(BOB, &story).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = s.post(OWNER, PUT, &story.input()).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_story_is_listed_from_its_sync_until_it_ends(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.put(&story).await;
    assert_eq!(s.listed(BOB).await, Vec::<String>::new());
    assert_eq!(s.row(&story).await, (true, false));

    s.publish(&[&story]).await;
    assert_eq!(s.row(&story).await, (true, true));
    for member in [OWNER, BOB] {
        let page = s.list(member, &[]).await;
        assert_eq!(addresses(&page), vec![story.address()]);
        let entry = &page["stories"][0];
        assert_eq!(entry["record"], story.record());
        assert_eq!(entry["cid"], cid_of(&story.record()));
        assert_eq!(entry["author"]["did"], OWNER);
        assert_eq!(entry["circle"]["uri"], SPACE);
        assert_eq!(entry["circle"]["muted"], false);
        assert!(page["serverTime"].as_str().unwrap().ends_with('Z'));
        assert!(page.get("cursor").is_none());
    }
    assert_eq!(s.listed(EVE).await, Vec::<String>::new());
    let (status, _, _) = s.query(EVE, LIST, &[("space", SPACE)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        addresses(&s.list(BOB, &[("space", SPACE2)]).await),
        Vec::<String>::new()
    );

    let (status, _) = s
        .post(
            BOB,
            "blue.catbird.circle.updatePreferences",
            &json!({"space": SPACE, "muted": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        s.list(BOB, &[]).await["stories"][0]["circle"]["muted"],
        true
    );

    s.end(OWNER, &story).await;
    assert_eq!(s.listed(BOB).await, Vec::<String>::new());
}

#[sqlx::test(migrations = "./migrations")]
async fn ended_lost_and_closed_stories_are_not_listed(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.publish(&[&story]).await;
    assert_eq!(s.listed(BOB).await.len(), 1);

    s.leave(BOB).await;
    assert_eq!(s.listed(BOB).await, Vec::<String>::new());

    // A half whose file is gone, as after a restart with the directory in memory.
    for file in std::fs::read_dir(&s.dir).unwrap() {
        std::fs::rename(file.unwrap().path(), s.dir.with_extension("moved")).unwrap();
    }
    assert_eq!(s.listed(OWNER).await, Vec::<String>::new());
    std::fs::remove_file(s.dir.with_extension("moved")).unwrap();

    let second = Story::new(SPACE2, 3);
    s.publish(&[&second]).await;
    assert_eq!(s.listed(OWNER).await, vec![second.address()]);
    s.expire(&second).await;
    assert_eq!(s.listed(OWNER).await, Vec::<String>::new());
}

#[sqlx::test(migrations = "./migrations")]
async fn an_ended_story_still_syncs(pool: PgPool) {
    let s = setup(pool).await;
    let mut story = Story::new(SPACE, 2);
    story.created_at = "2026-01-01T00:00:00.000Z".into();
    story.expires_at = "2026-01-02T00:00:00.000Z".into();
    enc::serve_ops(
        &s.mock,
        SPACE,
        OWNER,
        &[(STORY, &story.rkey, story.record())],
    );
    let result = s.sync(SPACE).await;
    assert_eq!((result.records_accepted, result.records_rejected), (1, 0));
    assert_eq!(s.listed(BOB).await, Vec::<String>::new());
}

#[sqlx::test(migrations = "./migrations")]
async fn pages_go_oldest_first_within_each_circle(pool: PgPool) {
    let s = setup(pool).await;
    let (first, second) = (Story::new(SPACE, 2), Story::new(SPACE, 3));
    let other = Story::new(SPACE2, 4);
    // The repo lists the newer one first: the order comes from `createdAt`.
    s.publish(&[&second, &first]).await;
    s.publish(&[&other]).await;
    let all = vec![first.address(), second.address(), other.address()];
    assert_eq!(s.listed(BOB).await, all);

    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..3 {
        let mut params = vec![("limit", "1")];
        if let Some(cursor) = &cursor {
            params.push(("cursor", cursor));
        }
        let page = s.list(BOB, &params).await;
        seen.extend(addresses(&page));
        cursor = page["cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(seen, all);
    assert_eq!(cursor, None);

    for params in [
        vec![("limit", "0")],
        vec![("limit", "51")],
        vec![("cursor", "nonsense")],
    ] {
        let (status, _, _) = s.query(BOB, LIST, &params).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{params:?}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_page_always_moves_on_however_large_a_record_is(pool: PgPool) {
    let s = setup(pool).await;
    let (first, second) = (Story::new(SPACE, 2), Story::new(SPACE, 3));
    s.publish(&[&first, &second]).await;
    sqlx::query(
        "UPDATE circle_records SET record_json = record_json || \
         jsonb_build_object('padding', repeat('x', 9000000)) WHERE collection = $1",
    )
    .bind(STORY)
    .execute(&s.pool)
    .await
    .unwrap();

    let page = s.list(BOB, &[]).await;
    assert_eq!(addresses(&page), vec![first.address()]);
    let cursor = page["cursor"].as_str().unwrap();
    let page = s.list(BOB, &[("cursor", cursor)]).await;
    assert_eq!(addresses(&page), vec![second.address()]);
    assert!(page.get("cursor").is_none());
}

#[sqlx::test(migrations = "./migrations")]
async fn a_deleted_record_takes_its_half_with_it(pool: PgPool) {
    let s = setup(pool).await;
    let (kept, deleted) = (Story::new(SPACE, 2), Story::new(SPACE, 3));
    s.publish(&[&kept, &deleted]).await;

    let before = [
        (STORY, kept.rkey.as_str(), kept.record()),
        (STORY, deleted.rkey.as_str(), deleted.record()),
    ];
    enc::serve_delete_ops(
        &s.mock,
        SPACE,
        OWNER,
        &before,
        &before[1..],
        "3l7aaaaaaaaab",
    );
    assert_eq!(s.sync(SPACE).await.mode, SyncMode::Incremental);

    assert_eq!(s.row(&deleted).await, (false, true));
    assert_eq!(s.row(&kept).await, (true, true));
    assert_eq!(s.files(), 1);
    assert_eq!(s.listed(BOB).await, vec![kept.address()]);
    let (status, _, _) = s.half(BOB, &deleted).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_repo_that_is_gone_takes_its_halves_with_it(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.publish(&[&story]).await;
    s.mock
        .set_list_repo_ops_not_found(&format!("{SPACE}:{OWNER}"));
    s.sync(SPACE).await;
    assert_eq!(s.row(&story).await, (false, true));
    assert_eq!(s.files(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_server_that_the_owner_left_takes_no_half(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.publish(&[&story]).await;
    s.mock
        .set_list_repo_ops_not_found(&format!("{SPACE}:{OWNER}"));
    serve_owner(&s.plc, &s.keys[OWNER], "https://new.alice.blue").await;

    let synced = SyncEngine::new(&s.state).sync_repo(SPACE, OWNER).await;

    assert!(synced.is_err());
    assert_eq!(s.row(&story).await, (true, true));
    assert_eq!(s.listed(BOB).await, vec![story.address()]);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_full_recovery_takes_the_half_of_a_story_that_left_the_repo(pool: PgPool) {
    let s = setup(pool).await;
    let (kept, deleted) = (Story::new(SPACE, 2), Story::new(SPACE, 3));
    s.publish(&[&kept]).await;
    s.put(&deleted).await;
    // Both are indexed; then the repo holds only the first.
    let records = [
        (STORY, kept.rkey.as_str(), kept.record()),
        (STORY, deleted.rkey.as_str(), deleted.record()),
    ];
    sqlx::query("DELETE FROM circle_repo_sync_state")
        .execute(&s.pool)
        .await
        .unwrap();
    enc::serve_ops(&s.mock, SPACE, OWNER, &records);
    s.sync(SPACE).await;
    assert_eq!(s.row(&deleted).await, (true, true));

    let mut lthash = circle_appview::commit::LtHash::default();
    lthash.add_entry(&format!("{STORY}/{}", kept.rkey), &cid_of(&kept.record()));
    let state: [u8; 2048] = lthash.state().as_slice().try_into().unwrap();
    let commit = support::fixture_commit(SPACE, OWNER, "3l7aaaaaaaaab", &state);
    let remaining = RepoRecord {
        collection: STORY.into(),
        rkey: kept.rkey.clone(),
        cid: cid_of(&kept.record()),
        value: kept.record(),
    };
    // No listRepoOps answer makes the sync read the whole repo.
    s.mock.set_list_repo_ops_response(
        &format!("{SPACE}:{OWNER}"),
        petrel_api::generated::com::atproto::space::list_repo_ops::Output {
            commit: commit.clone(),
            cursor: None,
            ops: Vec::new(),
        },
    );
    s.mock.set_get_repo_response(
        &format!("{SPACE}:{OWNER}"),
        support::fixture_star(&commit, &[remaining]).unwrap(),
    );
    assert_eq!(s.sync(SPACE).await.mode, SyncMode::FullRecovery);

    assert_eq!(s.row(&deleted).await, (false, true));
    assert_eq!(s.row(&kept).await, (true, true));
    assert_eq!(s.files(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn members_get_the_picture_of_a_listed_story_and_nothing_else(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    let cid = blob_cid(&story.picture);
    s.mock.set_blob_response(
        &format!("{SPACE}:{OWNER}:{cid}"),
        Some("image/jpeg".into()),
        story.picture.clone(),
    );

    // An ordinary photo of a Circle post, whose refusal is the model for all others.
    let photo = b"ciphertext of an ordinary photo".to_vec();
    let mut post = envelope(1);
    post["attachments"] = json!([{
        "$type": "blob",
        "ref": {"$link": blob_cid(&photo)},
        "mimeType": "application/octet-stream",
        "size": photo.len(),
    }]);
    s.put(&story).await;
    enc::serve_ops(
        &s.mock,
        SPACE,
        OWNER,
        &[
            (KEY, "000001", key_record(OWNER, 1)),
            (POST, "3l7postaaaaa2", post),
            (STORY, &story.rkey, story.record()),
        ],
    );
    assert_eq!(s.sync(SPACE).await.records_accepted, 3);
    let refused = s.media(BOB, SPACE, OWNER, &blob_cid(&photo)).await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN);

    for member in [OWNER, BOB] {
        let (status, body) = s.media(member, SPACE, OWNER, &cid).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, story.picture);
    }
    for (did, space, author) in [(EVE, SPACE, OWNER), (BOB, SPACE2, OWNER), (BOB, SPACE, BOB)] {
        assert_eq!(s.media(did, space, author, &cid).await, refused);
    }

    s.leave(BOB).await;
    assert_eq!(s.media(BOB, SPACE, OWNER, &cid).await, refused);
    s.expire(&story).await;
    assert_eq!(s.media(OWNER, SPACE, OWNER, &cid).await, refused);
}

#[sqlx::test(migrations = "./migrations")]
async fn many_members_can_fetch_a_picture_at_once(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    let cid = blob_cid(&story.picture);
    s.mock.set_blob_response(
        &format!("{SPACE}:{OWNER}:{cid}"),
        Some("image/jpeg".into()),
        story.picture.clone(),
    );
    s.publish(&[&story]).await;
    s.mock.set_blob_delay(std::time::Duration::from_millis(500));
    let fetch = || s.media(BOB, SPACE, OWNER, &cid);

    let answers = tokio::join!(fetch(), fetch(), fetch(), fetch(), fetch(), fetch());

    for (status, _) in [
        answers.0, answers.1, answers.2, answers.3, answers.4, answers.5,
    ] {
        assert_eq!(status, StatusCode::OK);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn a_picture_that_could_not_be_transferred_is_not_reported_missing(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    let cid = blob_cid(&story.picture);
    s.publish(&[&story]).await;
    s.mock.fail_blob(&format!("{SPACE}:{OWNER}:{cid}"));

    let (status, _) = s.media(BOB, SPACE, OWNER, &cid).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[sqlx::test(migrations = "./migrations")]
async fn an_ended_story_has_no_picture_to_give(pool: PgPool) {
    let s = setup(pool).await;
    let story = Story::new(SPACE, 2);
    s.publish(&[&story]).await;
    s.end(OWNER, &story).await;
    let (status, _) = s.media(BOB, SPACE, OWNER, &blob_cid(&story.picture)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
