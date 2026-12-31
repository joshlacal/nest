//! Real Redis conversion and rollback checks with synthetic grants.
use catbird::services::{
    petrel_storage::RedisSessionSecrets,
    redis_crypto::{open_v2_with_metadata, seal_v2_with_metadata, EnvelopeMetadata},
    RedisAuthStore,
};
use petrel::crypto::{base64url, DpopSigner, SoftwareDpopSigner};
use petrel_core::Did;
use redis::AsyncCommands;
use serde_json::{json, Value};

fn grant(did: &Did, id: &str, profile: &str) -> Value {
    let scalar = [37; 32];
    let key = SoftwareDpopSigner::from_bytes(&scalar)
        .unwrap()
        .public_jwk();
    json!({
        "account_did":did.as_str(), "session_id":id, "host_url":"https://pds.example",
        "authserver_url":"https://auth.example/", "authserver_token_endpoint":"https://auth.example/token",
        "scopes":"atproto transition:generic","scope":"atproto transition:generic",
        "dpop_key":{"kty":"EC","crv":"P-256","x":key.x,"y":key.y,"d":base64url(&scalar)},
        "dpop_authserver_nonce":"as-fixture","dpop_host_nonce":"rs-fixture",
        "iss":"https://auth.example","sub":did.as_str(),"aud":"https://pds.example",
        "access_token":"test-access-one","refresh_token":"test-refresh-one","token_type":"DPoP",
        "expires_at":null,"oauth_profile":profile
    })
}

async fn install(store: &RedisAuthStore, did: &Did, id: &str, grant: &Value) -> (String, String) {
    let key = store.session_key(did.as_str(), id);
    let sealed = seal_v2_with_metadata(
        store.enc_key(),
        &grant.to_string(),
        &EnvelopeMetadata::new("session", &key, Some(did.as_str()), None),
    )
    .unwrap();
    let _: () = store
        .redis_connection()
        .set_ex(&key, &sealed, 240)
        .await
        .unwrap();
    (key, sealed)
}

#[tokio::test]
async fn petrel_storage_converts_and_mirrors_one_winning_rotation() {
    let (state, _server, _service, _redis) = super::setup_test_server().await;
    let old_store = state.auth_store.as_ref().unwrap();
    let did = Did::parse("did:plc:abcdefghijklmnopqrstuvwxyz").unwrap();
    for profile in ["catbird", "catmos"] {
        let id = uuid::Uuid::new_v4().to_string();
        let mut original = grant(&did, &id, profile);
        if profile == "catmos" {
            original["expires_at"] = "2031-10-21T17:18:19.123Z".into();
            original["authserver_revocation_endpoint"] = "https://auth.example/revoke".into();
        }
        let (v2, unchanged) = install(old_store, &did, &id, &original).await;
        let first = RedisSessionSecrets::new(old_store, &did, &id);
        let second = RedisSessionSecrets::new(old_store, &did, &id);
        let (a, b) = tokio::join!(first.load_or_convert(), second.load_or_convert());
        let a = a.unwrap().unwrap();
        let b = b.unwrap().unwrap();
        let record = a.get_session(&did).await.unwrap().unwrap();
        assert_eq!(
            **a.get_dpop_key(&record.dpop_key_id)
                .await
                .unwrap()
                .as_ref()
                .unwrap(),
            [37; 32]
        );
        assert_eq!(record.session.access_token(), "test-access-one");
        assert_eq!(
            old_store
                .redis_connection()
                .get::<_, String>(&v2)
                .await
                .unwrap(),
            unchanged
        );
        assert_eq!(
            record.account.expected_issuer.as_deref(),
            Some("https://auth.example")
        );

        let mut replacement = serde_json::to_value(&record).unwrap();
        replacement["session"]["expires_in"] = 900.into();
        replacement["session"]["access_token"] = "test-access-two".into();
        replacement["session"]["refresh_token"] = "test-refresh-two".into();
        let replacement = serde_json::from_value(replacement).unwrap();
        let (won, lost) = tokio::join!(
            a.compare_and_swap_session(&record, &replacement),
            b.compare_and_swap_session(&record, &replacement)
        );
        assert_ne!(won.unwrap(), lost.unwrap());
        let observed = old_store
            .read_session_local(did.as_str(), &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            observed.token_set.refresh_token.as_deref(),
            Some("test-refresh-two")
        );
        let ciphertext = old_store
            .redis_connection()
            .get::<_, String>(&v2)
            .await
            .unwrap();
        let (plain, _, _) =
            open_v2_with_metadata(old_store.enc_key(), &ciphertext, "session", &v2).unwrap();
        let mirrored: Value = serde_json::from_str(&plain).unwrap();
        for field in [
            "host_url",
            "authserver_url",
            "dpop_key",
            "authserver_revocation_endpoint",
            "dpop_host_nonce",
            "oauth_profile",
            "aud",
        ] {
            assert_eq!(original[field], mirrored[field], "rollback lost {field}");
        }
        // Simulate the previous binary refreshing after rollback. A later cutover
        // must import its current grant, even if an older v3 copy still exists.
        let mut rolled_back = mirrored;
        rolled_back["refresh_token"] = "test-refresh-three".into();
        install(old_store, &did, &id, &rolled_back).await;
        assert!(a.get_session(&did).await.is_err());
        let resumed = first.load_or_convert().await.unwrap().unwrap();
        assert_eq!(
            resumed
                .get_session(&did)
                .await
                .unwrap()
                .unwrap()
                .session
                .refresh_token(),
            Some("test-refresh-three")
        );
        let _: () = old_store
            .redis_connection()
            .set_ex(old_store.retired_key(&id), "logout", 60)
            .await
            .unwrap();
        assert!(resumed.get_session(&did).await.unwrap().is_none());
        assert!(resumed.save_session(&record).await.is_err());
    }
}

#[tokio::test]
async fn petrel_storage_flow_field_binding_and_one_use_state() {
    let (state, _server, _service, _redis) = super::setup_test_server().await;
    let store = state.auth_store.as_ref().unwrap();
    let route = uuid::Uuid::new_v4().to_string();
    let a = RedisSessionSecrets::flow_store(store, &route).unwrap();
    let b = RedisSessionSecrets::flow_store(store, &route).unwrap();
    let backend = a.secrets();
    backend
        .put(a.namespace(), "flow-state", b"fixture")
        .await
        .unwrap();
    let (one, two) = tokio::join!(
        backend.take(a.namespace(), "flow-state"),
        b.secrets().take(b.namespace(), "flow-state")
    );
    assert_ne!(one.unwrap().is_some(), two.unwrap().is_some());

    backend
        .put(a.namespace(), "first", b"field secret")
        .await
        .unwrap();
    let fp = store.fingerprint(&route);
    let key = format!("catbird:v3:flow:{fp}");
    let mut conn = store.redis_connection();
    let ciphertext: String = conn.hget(&key, "first").await.unwrap();
    let _: () = conn.hset(&key, "second", &ciphertext).await.unwrap();
    assert!(backend.get(a.namespace(), "second").await.is_err());
    let other_route = uuid::Uuid::new_v4().to_string();
    let other = RedisSessionSecrets::flow_store(store, &other_route).unwrap();
    let other_hash = format!("catbird:v3:flow:{}", store.fingerprint(&other_route));
    let _: () = conn.hset(&other_hash, "first", ciphertext).await.unwrap();
    assert!(other
        .secrets()
        .get(other.namespace(), "first")
        .await
        .is_err());
    backend.delete_namespace(a.namespace()).await.unwrap();
    assert!(!conn.exists::<_, bool>(key).await.unwrap());
}

#[tokio::test]
async fn petrel_storage_upgrades_legacy_v1_and_leaves_unconvertible_records_intact() {
    use aes_gcm::{
        aead::{rand_core::RngCore, Aead, KeyInit, OsRng},
        Aes256Gcm, Nonce,
    };
    use base64::Engine;

    let (state, _server, _service, _redis) = super::setup_test_server().await;
    let store = state.auth_store.as_ref().unwrap();
    let did = Did::parse("did:plc:legacyfixture").unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let original = grant(&did, &id, "catbird");

    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = Aes256Gcm::new_from_slice(store.enc_key())
        .unwrap()
        .encrypt(&Nonce::from(nonce), original.to_string().as_bytes())
        .unwrap();
    let mut envelope = nonce.to_vec();
    envelope.extend(encrypted);
    let v1 = base64::engine::general_purpose::STANDARD.encode(envelope);
    let key = store.session_key(did.as_str(), &id);
    let mut conn = store.redis_connection();
    let _: () = conn.set_ex(&key, v1, 60).await.unwrap();
    let backend = RedisSessionSecrets::new(store, &did, &id);
    backend.load_or_convert().await.unwrap().unwrap();
    let upgraded: String = conn.get(&key).await.unwrap();
    let (json, meta, v1) =
        open_v2_with_metadata(store.enc_key(), &upgraded, "session", &key).unwrap();
    assert!(!v1);
    assert_eq!(meta.did.as_deref(), Some(did.as_str()));
    assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), original);

    let mut invalid = original;
    invalid["token_type"] = "Bearer".into();
    let (_, raw) = install(store, &did, &id, &invalid).await;
    assert!(backend.load_or_convert().await.is_err());
    assert_eq!(conn.get::<_, String>(&key).await.unwrap(), raw);
}

#[tokio::test]
async fn petrel_storage_rollback_refreshes_at_the_same_single_use_provider() {
    use petrel::{
        oauth::{
            ClientAuth, OAuthClient, OAuthConfig, OAuthIdentity, OAuthIdentityError,
            OAuthIdentityResolver,
        },
        rt::BoxFuture,
    };
    use petrel_core::AtIdentifier;
    use std::sync::{Arc, Mutex};
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, Request, ResponseTemplate,
    };

    struct Identity(OAuthIdentity);
    impl OAuthIdentityResolver for Identity {
        fn resolve_identity<'a>(
            &'a self,
            _: &'a AtIdentifier,
            _: bool,
        ) -> BoxFuture<'a, Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async { Ok(self.0.clone()) })
        }
    }
    let provider = MockServer::start().await;
    let uri = super::ISSUER;
    let did = Did::parse(super::FIXED_TEST_DID).unwrap();
    super::setup_mock_oauth_provider(&provider, did.as_str(), "atproto transition:generic").await;
    // The HTTP server consumes each fixture refresh token once, regardless of which SDK sent it.
    let accepted = Arc::new(Mutex::new(Vec::new()));
    let calls = accepted.clone();
    let sub = did.to_string();
    Mock::given(method("POST")).and(path("/oauth/token")).respond_with(move |req:&Request| {
        let token=url::form_urlencoded::parse(&req.body).find(|(k,_)|k=="refresh_token").map(|(_,v)|v.into_owned());
        let mut values=calls.lock().unwrap();
        let previous=values.len();
        if token.as_deref()!=["test-refresh-one","test-refresh-two"].get(previous).copied() {
            return ResponseTemplate::new(400).set_body_json(json!({"error":"invalid_grant"}));
        }
        values.push(token.unwrap());
        ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(150)).set_body_json(json!({
            "token_type":"DPoP","access_token":format!("test-access-{}",previous+2),
            "refresh_token":if previous==0 {"test-refresh-two"} else {"test-refresh-three"},
            "expires_in":if previous==0 {1} else {3600},"sub":sub,"scope":"atproto transition:generic"
        }))
    }).with_priority(1).mount(&provider).await;

    let (state, server, _service, _redis) =
        super::setup_test_server_with_provider(Some(&provider)).await;
    let store = state.auth_store.as_ref().unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let mut original = grant(&did, &id, "catbird");
    for field in ["authserver_url", "host_url", "iss", "aud"] {
        original[field] = uri.into();
    }
    original["authserver_token_endpoint"] = format!("{uri}/oauth/token").into();
    install(store, &did, &id, &original).await;
    store.write_session_index(&id, did.as_str()).await.unwrap();

    let backend = RedisSessionSecrets::new(store, &did, &id);
    let storage = backend.load_or_convert().await.unwrap().unwrap();
    // The localhost public metadata ID is registered by definition. The old
    // gateway uses its configured confidential assertion on the rollback request.
    let cfg = OAuthConfig::new(
        "http://localhost",
        url::Url::parse("http://127.0.0.1/callback").unwrap(),
        "atproto transition:generic",
        ClientAuth::Public,
    )
    .unwrap()
    .with_loopback_development();
    let identity = Arc::new(Identity(OAuthIdentity {
        did: did.clone(),
        handle: None,
        pds: url::Url::parse(uri).unwrap(),
    }));
    let client = || {
        OAuthClient::new(
            super::petrel_fixture::transport(&provider),
            identity.clone(),
            storage.clone(),
            cfg.clone(),
        )
        .unwrap()
    };
    let a = client();
    let b = client();
    let (r1, r2) = tokio::join!(a.refresh(&did, false), b.refresh(&did, false));
    assert_eq!(r1.unwrap().refresh_token(), Some("test-refresh-two"));
    assert_eq!(r2.unwrap().refresh_token(), Some("test-refresh-two"));
    assert_eq!(accepted.lock().unwrap().len(), 1);
    // Wait for the actual one-second lifetime to expire, then use the gateway's
    // ordinary authenticated HTTP entry point against the same Redis and issuer.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let response = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {id}"))
        .await;
    response.assert_status_ok();
    assert_eq!(
        *accepted.lock().unwrap(),
        ["test-refresh-one", "test-refresh-two"]
    );
    let old = store
        .read_session_local(did.as_str(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        old.token_set.refresh_token.as_deref(),
        Some("test-refresh-three")
    );
}

fn permanent(error: petrel::oauth::OAuthError) -> bool {
    catbird::services::session_refresh::SessionReadError::Registry(Box::new(error)).is_permanent()
}

#[tokio::test]
async fn petrel_storage_retires_structurally_unconvertible_grants_as_permanent() {
    use catbird::services::petrel_storage::load_for_refresh;
    use petrel::oauth::OAuthError;

    let (state, _server, _service, _redis) = super::setup_test_server().await;
    let store = state.auth_store.as_ref().unwrap();
    let did = Did::parse("did:plc:unconvertiblefixture").unwrap();
    type Shape = (&'static str, fn(&mut Value));
    let shapes: [Shape; 7] = [
        ("issuer origin differs from the authorization server", |g| {
            g["iss"] = "https://other.example".into()
        }),
        ("issuer has a path", |g| {
            g["iss"] = "https://auth.example/tenant".into()
        }),
        ("host has a path", |g| {
            g["host_url"] = "https://pds.example/xrpc".into()
        }),
        ("grant lacks atproto", |g| {
            g["scopes"] = "transition:generic".into();
            g["scope"] = "transition:generic".into();
        }),
        ("DPoP key is not P-256", |g| {
            g["dpop_key"]["crv"] = "P-384".into()
        }),
        ("DPoP public coordinates do not match d", |g| {
            let x = g["dpop_key"]["x"].clone();
            g["dpop_key"]["x"] = g["dpop_key"]["y"].clone();
            g["dpop_key"]["y"] = x;
        }),
        ("token type is not DPoP", |g| {
            g["token_type"] = "Bearer".into()
        }),
    ];
    for (shape, mutate) in shapes {
        let id = uuid::Uuid::new_v4().to_string();
        let mut bad = grant(&did, &id, "catbird");
        mutate(&mut bad);
        let (key, raw) = install(store, &did, &id, &bad).await;
        let mut conn = store.redis_connection();

        // The read-only path still leaves the record in place (rollback, dry run).
        let plain = RedisSessionSecrets::new(store, &did, &id);
        assert!(plain.load_or_convert().await.is_err(), "{shape}");
        assert_eq!(conn.get::<_, String>(&key).await.unwrap(), raw, "{shape}");

        // The refresh path retires it and answers "sign in again".
        let error = load_for_refresh(store, &did, &id).await.err().unwrap();
        assert!(
            matches!(error, OAuthError::InvalidGrant),
            "{shape}: {error:?}"
        );
        assert!(permanent(error), "{shape}");
        assert!(
            conn.get::<_, Option<String>>(&key).await.unwrap().is_none(),
            "{shape}: grant not retired"
        );
        assert!(
            conn.exists::<_, bool>(store.retired_key(&id))
                .await
                .unwrap(),
            "{shape}: no retirement tombstone"
        );
    }
}

#[tokio::test]
async fn petrel_storage_keeps_transient_conversion_failures_temporary() {
    use catbird::services::petrel_storage::load_for_refresh;
    use petrel::oauth::OAuthError;
    use petrel::storage::StoreError;

    let (state, _server, _service, _redis) = super::setup_test_server().await;
    let store = state.auth_store.as_ref().unwrap();
    let did = Did::parse("did:plc:transientfixture").unwrap();
    let mut conn = store.redis_connection();

    // A v2 envelope that does not decrypt is not proof the grant is dead.
    let id = uuid::Uuid::new_v4().to_string();
    let key = store.session_key(did.as_str(), &id);
    let _: () = conn.set_ex(&key, "not-an-envelope", 60).await.unwrap();
    let error = load_for_refresh(store, &did, &id).await.err().unwrap();
    assert!(
        matches!(error, OAuthError::Store(StoreError::Corrupt(_))),
        "{error:?}"
    );
    assert!(!permanent(error));
    assert_eq!(
        conn.get::<_, String>(&key).await.unwrap(),
        "not-an-envelope"
    );

    // Conversion result -2: a refresh exchange is pending on the converted copy while the
    // previous binary rewrote the v2 grant. Retrying later must stay possible.
    let id = uuid::Uuid::new_v4().to_string();
    let original = grant(&did, &id, "catbird");
    install(store, &did, &id, &original).await;
    RedisSessionSecrets::new(store, &did, &id)
        .load_or_convert()
        .await
        .unwrap()
        .unwrap();
    let pattern = format!("*ps:{}", store.fingerprint(&id));
    let hashes: Vec<String> = redis::cmd("KEYS")
        .arg(&pattern)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(hashes.len(), 1, "{hashes:?}");
    let _: () = conn
        .hset(
            &hashes[0],
            format!("session.pending.{}", did.as_str()),
            "pending",
        )
        .await
        .unwrap();
    let mut rolled_back = original;
    rolled_back["refresh_token"] = "test-refresh-rolled-back".into();
    let (key, raw) = install(store, &did, &id, &rolled_back).await;
    let error = load_for_refresh(store, &did, &id).await.err().unwrap();
    assert!(matches!(error, OAuthError::Store(_)), "{error:?}");
    assert!(!permanent(error));
    assert_eq!(conn.get::<_, String>(&key).await.unwrap(), raw);
    assert!(!conn
        .exists::<_, bool>(store.retired_key(&id))
        .await
        .unwrap());
}

#[tokio::test]
async fn session_handle_legacy_fallback_account_switch_and_rename_against_disposable_redis() {
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    let pds = MockServer::start().await;
    let pds_uri = pds.uri();
    let issuer = super::ISSUER;

    let legacy_did = Did::parse("did:plc:legacyfallback1111111111").unwrap();
    let alice_did = Did::parse("did:plc:accountalice222222222222").unwrap();
    let bob_did = Did::parse("did:plc:accountbob3333333333333333").unwrap();

    // PDS describeRepo: must be called ONCE for the legacy session (then backfilled),
    // and NEVER for Alice or Bob who already have persisted handles.
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.describeRepo"))
        .and(query_param("repo", legacy_did.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "handle": "legacy-user.example.com"
        })))
        .expect(1)
        .mount(&pds)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.describeRepo"))
        .and(query_param("repo", alice_did.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "handle": "should-not-be-called.example.com"
        })))
        .expect(0)
        .mount(&pds)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.describeRepo"))
        .and(query_param("repo", bob_did.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "handle": "should-not-be-called.example.com"
        })))
        .expect(0)
        .mount(&pds)
        .await;

    // PDS updateHandle endpoint for account rename.
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.identity.updateHandle"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&pds)
        .await;

    let (state, server, _service, _redis) = super::setup_test_server().await;
    let store = state.auth_store.as_ref().unwrap();
    let mut conn = store.redis_connection();

    // 1. Seed a previously issued legacy v2 record (no `handle`, no `created_at`).
    let legacy_id = uuid::Uuid::new_v4().to_string();
    let mut legacy_grant = grant(&legacy_did, &legacy_id, "catbird");
    legacy_grant["host_url"] = pds_uri.clone().into();
    legacy_grant["aud"] = pds_uri.clone().into();
    legacy_grant["authserver_url"] = issuer.into();
    legacy_grant["iss"] = issuer.into();
    legacy_grant["authserver_token_endpoint"] = format!("{issuer}/oauth/token").into();
    legacy_grant["expires_at"] = "2035-01-01T00:00:00Z".into();
    let (legacy_key, _) = install(store, &legacy_did, &legacy_id, &legacy_grant).await;
    store
        .write_session_index(&legacy_id, legacy_did.as_str())
        .await
        .unwrap();
    let legacy_ttl_before: i64 = redis::cmd("PTTL")
        .arg(&legacy_key)
        .query_async(&mut conn)
        .await
        .unwrap();

    // First /auth/session resolves legacy handle via PDS and backfills it without
    // changing the v2 envelope or shortening session lifetime.
    let resp = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {legacy_id}"))
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["did"], legacy_did.as_str());
    assert_eq!(body["handle"], "legacy-user.example.com");

    let legacy_ttl_after: i64 = redis::cmd("PTTL")
        .arg(&legacy_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(
        legacy_ttl_after >= legacy_ttl_before - 5_000,
        "legacy read/backfill must not shorten session TTL: before={legacy_ttl_before}, after={legacy_ttl_after}"
    );
    let legacy_cipher: String = conn.get(&legacy_key).await.unwrap();
    let (legacy_plain, legacy_meta, legacy_is_v1) =
        open_v2_with_metadata(store.enc_key(), &legacy_cipher, "session", &legacy_key).unwrap();
    assert!(!legacy_is_v1, "envelope version must remain v2");
    assert_eq!(legacy_meta.did.as_deref(), Some(legacy_did.as_str()));
    let legacy_stored: Value = serde_json::from_str(&legacy_plain).unwrap();
    assert_eq!(legacy_stored["handle"], "legacy-user.example.com");

    // Second /auth/session uses the backfilled handle (describeRepo expect(1) enforces 0 new PDS calls).
    let resp2 = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {legacy_id}"))
        .await;
    resp2.assert_status_ok();
    assert_eq!(resp2.json::<Value>()["handle"], "legacy-user.example.com");

    // 2. Seed Account A (Alice) and Account B (Bob) with distinct handles and creation timestamps.
    let alice_id = uuid::Uuid::new_v4().to_string();
    let alice_created_at = "2026-01-15T12:34:56Z";
    let mut alice_grant = grant(&alice_did, &alice_id, "catbird");
    alice_grant["host_url"] = pds_uri.clone().into();
    alice_grant["aud"] = pds_uri.clone().into();
    alice_grant["authserver_url"] = issuer.into();
    alice_grant["iss"] = issuer.into();
    alice_grant["authserver_token_endpoint"] = format!("{issuer}/oauth/token").into();
    alice_grant["expires_at"] = "2035-01-01T00:00:00Z".into();
    alice_grant["handle"] = "alice.example.com".into();
    alice_grant["created_at"] = alice_created_at.into();
    let (alice_key, _) = install(store, &alice_did, &alice_id, &alice_grant).await;
    store
        .write_session_index(&alice_id, alice_did.as_str())
        .await
        .unwrap();

    let bob_id = uuid::Uuid::new_v4().to_string();
    let bob_created_at = "2026-02-20T16:30:00Z";
    let mut bob_grant = grant(&bob_did, &bob_id, "catbird");
    bob_grant["host_url"] = pds_uri.clone().into();
    bob_grant["aud"] = pds_uri.clone().into();
    bob_grant["authserver_url"] = issuer.into();
    bob_grant["iss"] = issuer.into();
    bob_grant["authserver_token_endpoint"] = format!("{issuer}/oauth/token").into();
    bob_grant["expires_at"] = "2035-01-01T00:00:00Z".into();
    bob_grant["handle"] = "bob.example.com".into();
    bob_grant["created_at"] = bob_created_at.into();
    install(store, &bob_did, &bob_id, &bob_grant).await;
    store
        .write_session_index(&bob_id, bob_did.as_str())
        .await
        .unwrap();

    // Account switching: Alice -> Bob -> Alice; verify complete isolation.
    let alice_resp = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {alice_id}"))
        .await;
    alice_resp.assert_status_ok();
    let alice_body: Value = alice_resp.json();
    assert_eq!(alice_body["did"], alice_did.as_str());
    assert_eq!(alice_body["handle"], "alice.example.com");
    assert_eq!(alice_body["created_at"], alice_created_at);

    let bob_resp = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {bob_id}"))
        .await;
    bob_resp.assert_status_ok();
    let bob_body: Value = bob_resp.json();
    assert_eq!(bob_body["did"], bob_did.as_str());
    assert_eq!(bob_body["handle"], "bob.example.com");
    assert_eq!(bob_body["created_at"], bob_created_at);

    let alice_again = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {alice_id}"))
        .await;
    alice_again.assert_status_ok();
    assert_eq!(alice_again.json::<Value>()["handle"], "alice.example.com");
    assert_eq!(alice_again.json::<Value>()["created_at"], alice_created_at);

    // 3. Account rename: Alice updates her handle via proxied com.atproto.identity.updateHandle.
    let alice_ttl_before_rename: i64 = redis::cmd("PTTL")
        .arg(&alice_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    let rename_resp = server
        .post("/xrpc/com.atproto.identity.updateHandle")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {alice_id}"))
        .json(&json!({ "handle": "alice-renamed.example.com" }))
        .await;
    rename_resp.assert_status_ok();

    let alice_ttl_after_rename: i64 = redis::cmd("PTTL")
        .arg(&alice_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(
        alice_ttl_after_rename >= alice_ttl_before_rename - 5_000,
        "handle rename must not shorten session TTL: before={alice_ttl_before_rename}, after={alice_ttl_after_rename}"
    );
    let renamed_cipher: String = conn.get(&alice_key).await.unwrap();
    let (renamed_plain, renamed_meta, renamed_is_v1) =
        open_v2_with_metadata(store.enc_key(), &renamed_cipher, "session", &alice_key).unwrap();
    assert!(
        !renamed_is_v1,
        "envelope version must remain v2 after handle rename"
    );
    assert_eq!(renamed_meta.did.as_deref(), Some(alice_did.as_str()));
    let renamed_stored: Value = serde_json::from_str(&renamed_plain).unwrap();
    assert_eq!(renamed_stored["handle"], "alice-renamed.example.com");
    assert_eq!(renamed_stored["created_at"], alice_created_at);
    assert_eq!(renamed_stored["oauth_profile"], "catbird");

    // /auth/session immediately reflects the renamed handle with 0 PDS describeRepo calls.
    let alice_after_rename = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {alice_id}"))
        .await;
    alice_after_rename.assert_status_ok();
    let alice_after_body: Value = alice_after_rename.json();
    assert_eq!(alice_after_body["handle"], "alice-renamed.example.com");
    assert_eq!(alice_after_body["created_at"], alice_created_at);

    // Switching back to Bob confirms Bob's handle and created_at are unaffected.
    let bob_after_rename = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {bob_id}"))
        .await;
    bob_after_rename.assert_status_ok();
    assert_eq!(
        bob_after_rename.json::<Value>()["handle"],
        "bob.example.com"
    );
    assert_eq!(
        bob_after_rename.json::<Value>()["created_at"],
        bob_created_at
    );

    // Direct update_session_handle with a shortened TTL strictly preserves remaining TTL (KEEPTTL).
    let _: i64 = redis::cmd("PEXPIRE")
        .arg(&alice_key)
        .arg(120_000)
        .query_async(&mut conn)
        .await
        .unwrap();
    let ttl_before_direct: i64 = redis::cmd("PTTL")
        .arg(&alice_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(store
        .update_session_handle(alice_did.as_str(), &alice_id, "alice-v3.example.com")
        .await
        .unwrap());
    let ttl_after_direct: i64 = redis::cmd("PTTL")
        .arg(&alice_key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(
        ttl_after_direct <= ttl_before_direct && ttl_after_direct >= ttl_before_direct - 5_000,
        "direct update_session_handle must keep remaining TTL without shortening: before={ttl_before_direct}, after={ttl_after_direct}"
    );
}

#[tokio::test]
async fn session_handle_and_created_at_survive_token_refresh_including_after_rename() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, Request, ResponseTemplate,
    };

    let provider = MockServer::start().await;
    let uri = super::ISSUER;
    let did = Did::parse(super::FIXED_TEST_DID).unwrap();
    super::setup_mock_oauth_provider(&provider, did.as_str(), "atproto transition:generic").await;

    let refresh_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refresh_count_clone = refresh_count.clone();
    let sub = did.to_string();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(move |_req: &Request| {
            let n = refresh_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(json!({
                "token_type": "DPoP",
                "access_token": format!("access-refreshed-{n}"),
                "refresh_token": format!("refresh-refreshed-{n}"),
                "expires_in": if n == 1 { 1 } else { 3600 },
                "sub": sub,
                "scope": "atproto transition:generic"
            }))
        })
        .with_priority(1)
        .mount(&provider)
        .await;

    let (state, server, _service, _redis) =
        super::setup_test_server_with_provider(Some(&provider)).await;
    let store = state.auth_store.as_ref().unwrap();
    let mut conn = store.redis_connection();

    let id = uuid::Uuid::new_v4().to_string();
    let created_at = "2026-01-15T12:34:56Z";
    let mut original = grant(&did, &id, "catbird");
    for field in ["authserver_url", "host_url", "iss", "aud"] {
        original[field] = uri.into();
    }
    original["authserver_token_endpoint"] = format!("{uri}/oauth/token").into();
    original["expires_at"] = "2020-01-01T00:00:00Z".into();
    original["handle"] = "alice.example.com".into();
    original["created_at"] = created_at.into();
    let (key, _) = install(store, &did, &id, &original).await;
    store.write_session_index(&id, did.as_str()).await.unwrap();

    let ttl_before: i64 = redis::cmd("PTTL")
        .arg(&key)
        .query_async(&mut conn)
        .await
        .unwrap();

    // First /auth/session triggers token refresh #1 (returns 1s expiry) and preserves handle + created_at.
    let resp1 = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {id}"))
        .await;
    resp1.assert_status_ok();
    let body1: Value = resp1.json();
    assert_eq!(body1["did"], did.as_str());
    assert_eq!(body1["handle"], "alice.example.com");
    assert_eq!(body1["created_at"], created_at);
    assert_eq!(refresh_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    let ttl_after: i64 = redis::cmd("PTTL")
        .arg(&key)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(
        ttl_after >= ttl_before - 5_000,
        "token refresh must not shorten session TTL: before={ttl_before}, after={ttl_after}"
    );
    let cipher1: String = conn.get(&key).await.unwrap();
    let (plain1, _, is_v1) =
        open_v2_with_metadata(store.enc_key(), &cipher1, "session", &key).unwrap();
    assert!(!is_v1, "envelope version must remain v2 after refresh");
    let stored1: Value = serde_json::from_str(&plain1).unwrap();
    assert_eq!(stored1["refresh_token"], "refresh-refreshed-1");
    assert_eq!(stored1["handle"], "alice.example.com");
    assert_eq!(stored1["created_at"], created_at);

    // Rename the saved handle while Petrel's v3 cache is warm, then wait for the 1s token
    // to expire and trigger token refresh #2; both v2 and v3 must stay in sync with the new handle.
    assert!(store
        .update_session_handle(did.as_str(), &id, "alice-renamed.example.com")
        .await
        .unwrap());
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let resp2 = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {id}"))
        .await;
    resp2.assert_status_ok();
    let body2: Value = resp2.json();
    assert_eq!(body2["handle"], "alice-renamed.example.com");
    assert_eq!(body2["created_at"], created_at);
    assert_eq!(refresh_count.load(std::sync::atomic::Ordering::SeqCst), 2);

    let cipher2: String = conn.get(&key).await.unwrap();
    let (plain2, _, is_v1_2) =
        open_v2_with_metadata(store.enc_key(), &cipher2, "session", &key).unwrap();
    assert!(
        !is_v1_2,
        "envelope version must remain v2 after second refresh"
    );
    let stored2: Value = serde_json::from_str(&plain2).unwrap();
    assert_eq!(stored2["refresh_token"], "refresh-refreshed-2");
    assert_eq!(stored2["handle"], "alice-renamed.example.com");
    assert_eq!(stored2["created_at"], created_at);
}

#[tokio::test]
async fn token_refresh_keeps_rotated_refresh_token_and_new_handle_when_update_session_handle_races_mirror_write(
) {
    use petrel::{
        oauth::{
            ClientAuth, OAuthClient, OAuthConfig, OAuthIdentity, OAuthIdentityError,
            OAuthIdentityResolver,
        },
        rt::BoxFuture,
    };
    use petrel_core::AtIdentifier;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, Request, ResponseTemplate,
    };

    struct Identity(OAuthIdentity);
    impl OAuthIdentityResolver for Identity {
        fn resolve_identity<'a>(
            &'a self,
            _: &'a AtIdentifier,
            _: bool,
        ) -> BoxFuture<'a, Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async { Ok(self.0.clone()) })
        }
    }

    let provider = MockServer::start().await;
    let uri = super::ISSUER;
    let did = Did::parse(super::FIXED_TEST_DID).unwrap();
    super::setup_mock_oauth_provider(&provider, did.as_str(), "atproto transition:generic").await;

    // Single-use refresh token endpoint: consumes `test-refresh-one` once and issues `test-refresh-two`.
    let accepted = Arc::new(Mutex::new(Vec::new()));
    let calls = accepted.clone();
    let sub = did.to_string();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(move |req: &Request| {
            let token = url::form_urlencoded::parse(&req.body)
                .find(|(k, _)| k == "refresh_token")
                .map(|(_, v)| v.into_owned());
            let mut values = calls.lock().unwrap();
            if values.is_empty() && token.as_deref() == Some("test-refresh-one") {
                values.push(token.unwrap());
                ResponseTemplate::new(200).set_body_json(json!({
                    "token_type": "DPoP",
                    "access_token": "test-access-two",
                    "refresh_token": "test-refresh-two",
                    "expires_in": 3600,
                    "sub": sub,
                    "scope": "atproto transition:generic"
                }))
            } else {
                ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"}))
            }
        })
        .with_priority(1)
        .mount(&provider)
        .await;

    let (state, server, _service, _redis) =
        super::setup_test_server_with_provider(Some(&provider)).await;
    let store = state.auth_store.clone().unwrap();
    let mut conn = store.redis_connection();

    let id = uuid::Uuid::new_v4().to_string();
    let created_at = "2026-01-15T12:34:56Z";
    let mut original = grant(&did, &id, "catbird");
    for field in ["authserver_url", "host_url", "iss", "aud"] {
        original[field] = uri.into();
    }
    original["authserver_token_endpoint"] = format!("{uri}/oauth/token").into();
    original["handle"] = "alice-initial.example.com".into();
    original["created_at"] = created_at.into();
    let (key, _) = install(&store, &did, &id, &original).await;
    store.write_session_index(&id, did.as_str()).await.unwrap();

    // Inject `update_session_handle` strictly between the mirror read (`mirror_update`)
    // and the mirror write (`WRITE_FIELD`) on the first attempt of `change()`.
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_calls_clone = hook_calls.clone();
    let store_for_hook = store.clone();
    let did_for_hook = did.as_str().to_owned();
    let id_for_hook = id.clone();

    let backend =
        RedisSessionSecrets::new(&store, &did, &id).with_before_mirror_write_hook(move || {
            let attempt = hook_calls_clone.fetch_add(1, Ordering::SeqCst);
            let store = store_for_hook.clone();
            let did = did_for_hook.clone();
            let id = id_for_hook.clone();
            Box::pin(async move {
                if attempt == 0 {
                    let updated = store
                        .update_session_handle(&did, &id, "alice-renamed-mid-refresh.example.com")
                        .await
                        .unwrap();
                    assert!(
                        updated,
                        "concurrent update_session_handle should succeed before WRITE_FIELD"
                    );
                }
            })
        });
    let storage = backend.load_or_convert().await.unwrap().unwrap();

    let cfg = OAuthConfig::new(
        "http://localhost",
        url::Url::parse("http://127.0.0.1/callback").unwrap(),
        "atproto transition:generic",
        ClientAuth::Public,
    )
    .unwrap()
    .with_loopback_development();
    let identity = Arc::new(Identity(OAuthIdentity {
        did: did.clone(),
        handle: None,
        pds: url::Url::parse(uri).unwrap(),
    }));
    let client = OAuthClient::new(
        super::petrel_fixture::transport(&provider),
        identity,
        storage.clone(),
        cfg,
    )
    .unwrap();

    let refreshed = client.refresh(&did, false).await.unwrap();
    assert_eq!(refreshed.refresh_token(), Some("test-refresh-two"));
    assert_eq!(refreshed.access_token(), "test-access-two");
    assert_eq!(*accepted.lock().unwrap(), ["test-refresh-one"]);
    assert_eq!(
        hook_calls.load(Ordering::SeqCst),
        2,
        "change() should retry mirror_update once after concurrent update_session_handle"
    );

    // Verify both the rotated refresh token and the new handle are kept in the v2 mirror.
    let cipher: String = conn.get(&key).await.unwrap();
    let (plain, _, is_v1) =
        open_v2_with_metadata(store.enc_key(), &cipher, "session", &key).unwrap();
    assert!(!is_v1, "envelope version must remain v2");
    let stored: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(stored["refresh_token"], "test-refresh-two");
    assert_eq!(stored["access_token"], "test-access-two");
    assert_eq!(stored["handle"], "alice-renamed-mid-refresh.example.com");
    assert_eq!(stored["created_at"], created_at);

    // Verify Petrel's v3 session record and `/auth/session` agree.
    let v3_record = storage.get_session(&did).await.unwrap().unwrap();
    assert_eq!(v3_record.session.refresh_token(), Some("test-refresh-two"));
    let resp = server
        .get("/auth/session")
        .add_header(http::header::AUTHORIZATION, format!("Bearer {id}"))
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["handle"], "alice-renamed-mid-refresh.example.com");
    assert_eq!(body["created_at"], created_at);

    // Verify that if the session field itself changes concurrently, CAS still returns Ok(false)
    // and does not overwrite the winning refresh.
    let current = storage.get_session(&did).await.unwrap().unwrap();
    let mut stale_replacement = serde_json::to_value(&current).unwrap();
    stale_replacement["session"]["refresh_token"] = "test-refresh-stale".into();
    let stale_replacement = serde_json::from_value(stale_replacement).unwrap();
    let mut winning_replacement = serde_json::to_value(&current).unwrap();
    winning_replacement["session"]["refresh_token"] = "test-refresh-three".into();
    let winning_replacement = serde_json::from_value(winning_replacement).unwrap();
    assert!(storage
        .compare_and_swap_session(&current, &winning_replacement)
        .await
        .unwrap());
    assert!(!storage
        .compare_and_swap_session(&current, &stale_replacement)
        .await
        .unwrap());
    assert_eq!(
        storage
            .get_session(&did)
            .await
            .unwrap()
            .unwrap()
            .session
            .refresh_token(),
        Some("test-refresh-three")
    );
}

#[tokio::test]
async fn get_session_does_not_persist_rejected_pds_handle_in_redis() {
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    for bad_handle in ["handle.invalid", "not a valid handle"] {
        let pds = MockServer::start().await;
        let pds_uri = pds.uri();
        let issuer = super::ISSUER;
        let did = Did::parse("did:plc:rejectedpds1111111111111").unwrap();

        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.describeRepo"))
            .and(query_param("repo", did.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "handle": bad_handle
            })))
            .expect(1)
            .mount(&pds)
            .await;

        let (state, server, _service, _redis) = super::setup_test_server().await;
        let store = state.auth_store.as_ref().unwrap();
        let mut conn = store.redis_connection();

        let id = uuid::Uuid::new_v4().to_string();
        let mut legacy_grant = grant(&did, &id, "catbird");
        legacy_grant["host_url"] = pds_uri.into();
        legacy_grant["aud"] = pds.uri().into();
        legacy_grant["authserver_url"] = issuer.into();
        legacy_grant["iss"] = issuer.into();
        legacy_grant["authserver_token_endpoint"] = format!("{issuer}/oauth/token").into();
        legacy_grant["expires_at"] = "2035-01-01T00:00:00Z".into();
        let (key, _) = install(store, &did, &id, &legacy_grant).await;
        store.write_session_index(&id, did.as_str()).await.unwrap();

        let resp = server
            .get("/auth/session")
            .add_header(http::header::AUTHORIZATION, format!("Bearer {id}"))
            .await;
        resp.assert_status_ok();
        let body: Value = resp.json();
        assert_eq!(
            body["handle"],
            did.as_str(),
            "rejected handle {bad_handle:?} must fall back to DID"
        );

        let cipher: String = conn.get(&key).await.unwrap();
        let (plain, _, _) =
            open_v2_with_metadata(store.enc_key(), &cipher, "session", &key).unwrap();
        let stored: Value = serde_json::from_str(&plain).unwrap();
        assert!(
            stored.get("handle").is_none(),
            "rejected handle {bad_handle:?} must not be stored in Redis: {stored}"
        );
    }
}
