//! A confidential Petrel client profile. Each gateway session gets its own
//! Petrel namespace, including simultaneous sessions belonging to the same DID.

use std::sync::{Arc, Mutex};
use anyhow::{anyhow, Context};
use bytes::Bytes;
use petrel::{
    identity::{CachePolicy, HickoryResolver, IdentityOptions, IdentityResolver},
    net::{HttpTransport, ReqwestTransport, SendOptions, SharedTransport, TransportError},
    oauth::{AuthorizationServerMetadata, ClientAuth, OAuthClient, OAuthConfig, OAuthError,
        OAuthIdentityAdapter, OAuthIdentityResolver, OAuthStartOptions, OAuthTarget},
    storage::{SessionStore, StoreError},
};
use petrel_core::{AtIdentifier, Did};
use url::Url;
use super::{KeyStore, RedisAuthStore};
use super::petrel_storage::{ClientSessionData, RedisSessionSecrets};

/// Retain Nest's issuer-origin policy in addition to Petrel's native transport
/// policy. A public issuer cannot delegate credentials to another origin.
struct GatewayTransport(SharedTransport);

impl HttpTransport for GatewayTransport {
    async fn send(&self, req: http::Request<Bytes>, opts: &SendOptions)
        -> Result<http::Response<Bytes>, TransportError> {
        let metadata = req.uri().path() == "/.well-known/oauth-authorization-server";
        let mut options = opts.clone();
        options.max_response_bytes = Some(options.max_response_bytes
            .unwrap_or(u64::MAX).min(super::MAX_OAUTH_RESPONSE_SIZE as u64));
        let res = self.0.send_dyn(req, &options).await?;
        if metadata && res.status().is_success() {
            let doc: AuthorizationServerMetadata = serde_json::from_slice(res.body())
                .map_err(|_| TransportError::PolicyViolation("invalid issuer metadata".into()))?;
            super::oauth_authorize::validate_oauth_server_endpoints(
                &doc.issuer,
                doc.authorization_endpoint.as_deref().unwrap_or_default(),
                doc.token_endpoint.as_deref().unwrap_or_default(),
                doc.pushed_authorization_request_endpoint.as_deref(),
                doc.revocation_endpoint.as_deref(),
            ).map_err(|_| TransportError::PolicyViolation("invalid issuer endpoints".into()))?;
        }
        Ok(res)
    }
}

pub struct GatewayOAuth {
    pub store: RedisAuthStore,
    pub redirect: Url,
    config: OAuthConfig,
    transport: SharedTransport,
    resolver: Arc<dyn OAuthIdentityResolver>,
    clients: Mutex<std::collections::VecDeque<(String, Arc<OAuthClient>)>>,
}

impl GatewayOAuth {
    pub fn new(store: RedisAuthStore, key_store: &KeyStore, client_id: &str, redirect: &str, scope: &str)
        -> anyhow::Result<Self> {
        Self::with_transport(store, key_store, client_id, redirect, scope,
            Arc::new(ReqwestTransport::new()?), IdentityOptions::default().plc_directory)
    }

    /// Supply a transport and PLC directory while retaining the gateway's endpoint policy.
    pub fn with_transport(store: RedisAuthStore, key_store: &KeyStore, client_id: &str,
        redirect: &str, scope: &str, transport: SharedTransport, plc_directory: Url)
        -> anyhow::Result<Self> {
        let redirect = Url::parse(redirect)?;
        let config = OAuthConfig::new(client_id, redirect.clone(), scope,
            ClientAuth::PrivateKeyJwt(Arc::new(key_store.active_key())))?;
        let transport: SharedTransport = Arc::new(GatewayTransport(transport));
        let options = IdentityOptions {cache_policy: CachePolicy::disabled(), plc_directory, ..Default::default()};
        let resolver = Arc::new(OAuthIdentityAdapter::new(IdentityResolver::new(
            transport.clone(), HickoryResolver::system()?, options)));
        Ok(Self {store, redirect, config, transport, resolver, clients: Mutex::new(Default::default())})
    }

    pub fn client(&self, storage: SessionStore) -> Result<OAuthClient, OAuthError> {
        OAuthClient::new(self.transport.clone(), self.resolver.clone(), storage, self.config.clone())
    }

    pub async fn start(&self, identifier: &str, scope: &str, route: &str) -> anyhow::Result<String> {
        let target = if identifier.starts_with("https://") || identifier.starts_with("http://") {
            super::validate_pds_url(identifier)?;
            OAuthTarget::Server(Url::parse(identifier)?)
        } else {
            OAuthTarget::Identifier(AtIdentifier::parse(identifier)?)
        };
        let storage = RedisSessionSecrets::flow_store(&self.store, route)?;
        let client = self.client(storage)?;
        let flow = client.start_authorization_with_options(target, OAuthStartOptions {
            scope: Some(scope), state_prefix: Some(route),
        }).await?;

        // The UI's login or upgrade state and Petrel's full, single-use state
        // must both match on callback, including after process restart.
        let key = flow_route_key(&self.store, &flow.state);
        let _: () = redis::cmd("SET").arg(key).arg(route).arg("EX").arg(600)
            .query_async(&mut self.store.redis_connection()).await?;
        Ok(flow.authorize_url.to_string())
    }

    pub async fn complete(&self, route: &str, wire_state: &str, code: &str, issuer: Option<&str>)
        -> anyhow::Result<ClientSessionData> {
        let storage = RedisSessionSecrets::flow_store(&self.store, route)?;
        let client = self.client(storage.clone())?;
        let mut callback = self.redirect.clone();
        {
            let mut query = callback.query_pairs_mut();
            query.append_pair("state", wire_state).append_pair("code", code);
            if let Some(issuer) = issuer { query.append_pair("iss", issuer); }
        }
        let session = client.complete_authorization(&callback).await?;
        let record = storage.get_session(&session.did).await?.context("missing new session")?;
        let key = storage.get_dpop_key(&record.dpop_key_id).await?.context("missing new session key")?;
        // The bearer given to the app is independent of the public authorization state.
        let id = uuid::Uuid::new_v4().to_string();
        let data = ClientSessionData::from_petrel(&record, &key, &id)?;
        if !route.starts_with("upg_") {
            self.store.upsert_session(data.clone()).await?;
        }
        // The cache expires after ten minutes even if the caller disconnects here.
        let _ = storage.secrets().delete_namespace(storage.namespace()).await;
        Ok(data)
    }

    pub async fn refreshed(&self, did: &Did, id: &str) -> Result<ClientSessionData, OAuthError> {
        let storage = RedisSessionSecrets::new(&self.store, did, id)
            .load_or_convert().await?.ok_or(OAuthError::MissingSession)?;
        let client = {
            let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            let key = storage.namespace().to_owned();
            if let Some(i) = clients.iter().position(|(k, _)| k == &key) {
                let pair = clients.remove(i).expect("cache entry present");
                let client = pair.1.clone();
                clients.push_back(pair);
                client
            } else {
                let client = Arc::new(self.client(storage)?);
                if clients.len() == 128 { clients.pop_front(); }
                clients.push_back((key, client.clone()));
                client
            }
        };
        match client.refresh(did, false).await {
            Err(OAuthError::InvalidGrant) => {
                self.store.delete_session(did, id).await
                    .map_err(|_| StoreError::Unavailable("session retirement".into()))?;
                return Err(OAuthError::InvalidGrant);
            }
            other => { other?; }
        }
        self.store.get_session(did, id).await
            .map_err(|_| StoreError::Unavailable("read current session".into()))?
            .ok_or(OAuthError::MissingSession)
    }

    pub async fn revoke(&self, did: &Did, id: &str) -> anyhow::Result<()> {
        let storage = RedisSessionSecrets::new(&self.store, did, id)
            .load_or_convert().await?.context("session missing")?;
        if self.client(storage)?.revoke_session(did).await? { Ok(()) }
        else { Err(anyhow!("authorization server did not confirm revocation")) }
    }
}

fn flow_route_key(store: &RedisAuthStore, state: &str) -> String {
    format!("{}petrel_flow_route:{}", store.key_prefix(), store.fingerprint(state))
}

pub async fn callback_route(store: &RedisAuthStore, state: &str) -> anyhow::Result<Option<String>> {
    let route = redis::cmd("GET").arg(flow_route_key(store, state))
        .query_async(&mut store.redis_connection()).await?;
    Ok(route)
}
