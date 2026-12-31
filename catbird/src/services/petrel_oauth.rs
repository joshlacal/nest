//! A confidential Petrel client profile. Each gateway session gets its own
//! Petrel namespace, including simultaneous sessions belonging to the same DID.

use super::petrel_storage::{ClientSessionData, RedisSessionSecrets};
use super::{KeyStore, RedisAuthStore};
use anyhow::{anyhow, Context};
use bytes::Bytes;
use dashmap::DashMap;
use petrel::{
    identity::{CachePolicy, HickoryResolver, IdentityOptions, IdentityResolver},
    net::{HttpTransport, ReqwestTransport, SendOptions, SharedTransport, TransportError},
    oauth::{
        AuthorizationServerMetadata, ClientAuth, MetadataError, OAuthClient, OAuthConfig,
        OAuthError, OAuthIdentityAdapter, OAuthIdentityResolver, OAuthProtocolError,
        OAuthStartOptions, OAuthTarget,
    },
    storage::{SessionStore, StoreError},
};
use petrel_core::{AtIdentifier, Did};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use url::Url;

/// Error returned by [`GatewayOAuth::start_checked`], distinguishing client input and
/// `invalid_scope` rejections from transient upstream timeouts, upstream transport failures,
/// and Redis storage outages.
#[derive(Debug, thiserror::Error)]
pub enum OAuthStartError {
    #[error("authorization server rejected requested scopes with invalid_scope")]
    InvalidScope(anyhow::Error),
    #[error("upstream OAuth server timed out")]
    UpstreamTimeout(anyhow::Error),
    #[error("upstream OAuth server transport failed")]
    UpstreamTransport(anyhow::Error),
    #[error("Redis OAuth flow state storage failed")]
    Redis(anyhow::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl OAuthStartError {
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::InvalidScope(e)
            | Self::UpstreamTimeout(e)
            | Self::UpstreamTransport(e)
            | Self::Redis(e)
            | Self::Other(e) => e,
        }
    }
}

fn classify_oauth_start_error(
    err: OAuthError,
    saw_invalid_scope: bool,
    saw_timeout: bool,
    saw_policy_violation: bool,
) -> OAuthStartError {
    if saw_invalid_scope {
        return OAuthStartError::InvalidScope(err.into());
    }
    match &err {
        OAuthError::Protocol(OAuthProtocolError::Transport(TransportError::Timeout)) => {
            OAuthStartError::UpstreamTimeout(err.into())
        }
        OAuthError::Protocol(OAuthProtocolError::Transport(TransportError::PolicyViolation(_))) => {
            OAuthStartError::Other(err.into())
        }
        OAuthError::Protocol(OAuthProtocolError::Transport(_)) => {
            OAuthStartError::UpstreamTransport(err.into())
        }
        OAuthError::Protocol(OAuthProtocolError::Metadata(meta)) | OAuthError::Metadata(meta) => {
            match meta {
                MetadataError::Transport(_) => {
                    if saw_timeout {
                        OAuthStartError::UpstreamTimeout(err.into())
                    } else if saw_policy_violation {
                        OAuthStartError::Other(err.into())
                    } else {
                        OAuthStartError::UpstreamTransport(err.into())
                    }
                }
                MetadataError::UnexpectedStatus { status, .. }
                    if *status >= 500 || *status == 429 =>
                {
                    OAuthStartError::UpstreamTransport(err.into())
                }
                _ => OAuthStartError::Other(err.into()),
            }
        }
        OAuthError::ServerStatus(status) if *status >= 500 || *status == 429 => {
            OAuthStartError::UpstreamTransport(err.into())
        }
        OAuthError::Store(StoreError::Unavailable(_)) => OAuthStartError::Redis(err.into()),
        _ => OAuthStartError::Other(err.into()),
    }
}

/// Error returned by [`GatewayOAuth::complete_initial_login`], distinguishing an older
/// PDS that silently stripped granular app permissions (leaving only `atproto` without
/// app access) so the handler can refuse to persist the session and retry with legacy scopes.
#[derive(Debug, thiserror::Error)]
pub enum OAuthCompleteError {
    #[error(
        "authorization server granted token lacking Bluesky app access (scope='{granted_scope}')"
    )]
    MissingAppAccess {
        did: String,
        pds_url: String,
        granted_scope: String,
    },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

fn is_par_form_request(req: &http::Request<Bytes>) -> bool {
    if req.method() != http::Method::POST {
        return false;
    }
    let is_form = req
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|ct| {
            ct.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return false;
    }
    let mut has_response_type = false;
    let mut has_scope = false;
    for (k, v) in url::form_urlencoded::parse(req.body()) {
        if k == "response_type" && v == "code" {
            has_response_type = true;
        } else if k == "scope" {
            has_scope = true;
        }
        if has_response_type && has_scope {
            return true;
        }
    }
    false
}

fn is_invalid_scope_oauth_error(res: &http::Response<Bytes>) -> bool {
    if !res.status().is_client_error() {
        return false;
    }
    #[derive(serde::Deserialize)]
    struct OAuthErrorBody {
        error: String,
    }
    serde_json::from_slice::<OAuthErrorBody>(res.body())
        .ok()
        .is_some_and(|body| body.error == "invalid_scope")
}

struct ParInvalidScopeDetector {
    inner: SharedTransport,
    saw_invalid_scope: Arc<AtomicBool>,
    saw_timeout: Arc<AtomicBool>,
    saw_policy_violation: Arc<AtomicBool>,
}

impl HttpTransport for ParInvalidScopeDetector {
    async fn send(
        &self,
        req: http::Request<Bytes>,
        opts: &SendOptions,
    ) -> Result<http::Response<Bytes>, TransportError> {
        let is_par = is_par_form_request(&req);
        let res = match self.inner.send_dyn(req, opts).await {
            Ok(res) => res,
            Err(err) => {
                match &err {
                    TransportError::Timeout => {
                        self.saw_timeout.store(true, Ordering::Release);
                    }
                    TransportError::PolicyViolation(_) => {
                        self.saw_policy_violation.store(true, Ordering::Release);
                    }
                    _ => {}
                }
                return Err(err);
            }
        };
        if is_par && is_invalid_scope_oauth_error(&res) {
            self.saw_invalid_scope.store(true, Ordering::Release);
        }
        Ok(res)
    }
}

/// Retain Nest's issuer-origin policy in addition to Petrel's native transport
/// policy. A public issuer cannot delegate credentials to another origin.
struct GatewayTransport(SharedTransport);

impl HttpTransport for GatewayTransport {
    async fn send(
        &self,
        req: http::Request<Bytes>,
        opts: &SendOptions,
    ) -> Result<http::Response<Bytes>, TransportError> {
        super::validate_pds_url(&req.uri().to_string())
            .map_err(|_| TransportError::PolicyViolation("invalid OAuth destination".into()))?;
        let metadata = req.uri().path() == "/.well-known/oauth-authorization-server";
        let mut options = opts.clone();
        options.max_response_bytes = Some(
            options
                .max_response_bytes
                .unwrap_or(u64::MAX)
                .min(super::MAX_OAUTH_RESPONSE_SIZE as u64),
        );
        let refresh = req.method() == http::Method::POST
            && req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"))
            && url::form_urlencoded::parse(req.body())
                .any(|(k, v)| k == "grant_type" && v == "refresh_token");
        let result = self.0.send_dyn(req, &options).await;
        if refresh {
            let outcome = match &result {
                Err(_) => "transport_failure",
                Ok(response) if response.status().is_success() => "success",
                Ok(response) => {
                    #[derive(serde::Deserialize)]
                    struct Rejection<'a> {
                        error: &'a str,
                    }
                    match serde_json::from_slice::<Rejection>(response.body())
                        .ok()
                        .map(|e| e.error)
                    {
                        Some("invalid_grant") => "invalid_grant",
                        Some("use_dpop_nonce") => "nonce_challenge",
                        _ => "server_error",
                    }
                }
            };
            crate::metrics::record_token_refresh(outcome == "success");
            crate::metrics::PETREL_REFRESH_OUTCOMES
                .with_label_values(&[outcome])
                .inc();
        }
        let res = result?;
        if metadata && res.status().is_success() {
            let doc: AuthorizationServerMetadata = serde_json::from_slice(res.body())
                .map_err(|_| TransportError::PolicyViolation("invalid issuer metadata".into()))?;
            super::oauth_authorize::validate_oauth_server_endpoints(
                &doc.issuer,
                doc.authorization_endpoint.as_deref().unwrap_or_default(),
                doc.token_endpoint.as_deref().unwrap_or_default(),
                doc.pushed_authorization_request_endpoint.as_deref(),
                doc.revocation_endpoint.as_deref(),
            )
            .map_err(|_| TransportError::PolicyViolation("invalid issuer endpoints".into()))?;
        }
        Ok(res)
    }
}

/// Longest account resolution may take before the Spaces probe is skipped.
const SPACES_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Default upper bound on cached per-session `OAuthClient` instances in `GatewayOAuth`.
pub const DEFAULT_MAX_CACHED_OAUTH_CLIENTS: usize = 4096;

pub struct GatewayOAuth {
    pub store: RedisAuthStore,
    pub redirect: Url,
    config: OAuthConfig,
    transport: SharedTransport,
    resolver: Arc<dyn OAuthIdentityResolver>,
    clients: DashMap<String, Arc<OAuthClient>>,
    max_clients: usize,
}

impl GatewayOAuth {
    pub fn new(
        store: RedisAuthStore,
        key_store: &KeyStore,
        client_id: &str,
        redirect: &str,
        scope: &str,
    ) -> anyhow::Result<Self> {
        Self::with_transport(
            store,
            key_store,
            client_id,
            redirect,
            scope,
            Arc::new(ReqwestTransport::new()?),
            IdentityOptions::default().plc_directory,
        )
    }

    /// Supply a transport and PLC directory while retaining the gateway's endpoint policy.
    pub fn with_transport(
        store: RedisAuthStore,
        key_store: &KeyStore,
        client_id: &str,
        redirect: &str,
        scope: &str,
        transport: SharedTransport,
        plc_directory: Url,
    ) -> anyhow::Result<Self> {
        let redirect = Url::parse(redirect)?;
        let config = OAuthConfig::new(
            client_id,
            redirect.clone(),
            scope,
            ClientAuth::PrivateKeyJwt(Arc::new(key_store.active_key())),
        )?;
        let transport: SharedTransport = Arc::new(GatewayTransport(transport));
        let options = IdentityOptions {
            cache_policy: CachePolicy::disabled(),
            plc_directory,
            ..Default::default()
        };
        let resolver = Arc::new(OAuthIdentityAdapter::new(IdentityResolver::new(
            transport.clone(),
            HickoryResolver::system()?,
            options,
        )));
        Ok(Self {
            store,
            redirect,
            config,
            transport,
            resolver,
            clients: DashMap::new(),
            max_clients: DEFAULT_MAX_CACHED_OAUTH_CLIENTS,
        })
    }

    /// Override the maximum number of cached per-session `OAuthClient` instances.
    pub fn with_max_clients(mut self, max_clients: usize) -> Self {
        self.max_clients = max_clients.max(1);
        self
    }

    /// Current number of cached per-session `OAuthClient` instances.
    pub fn cached_client_count(&self) -> usize {
        self.clients.len()
    }

    pub fn client(&self, storage: SessionStore) -> Result<OAuthClient, OAuthError> {
        self.client_with_transport(storage, self.transport.clone())
    }

    fn client_with_transport(
        &self,
        storage: SessionStore,
        transport: SharedTransport,
    ) -> Result<OAuthClient, OAuthError> {
        OAuthClient::new(
            transport,
            self.resolver.clone(),
            storage,
            self.config.clone(),
        )
    }

    /// Whether the server hosting `identifier`'s repository implements
    /// `com.atproto.space.*`. Never fails: a failed resolution or probe is a "no".
    ///
    /// For a handle or DID this resolves the account first (the repository host, not
    /// the authorization server: a bsky.social account signs in through the entryway).
    /// A server URL is probed as given.
    pub async fn account_supports_spaces(&self, identifier: &str) -> bool {
        let pds = async {
            if identifier.starts_with("https://") {
                return Url::parse(identifier).ok();
            }
            let id = AtIdentifier::parse(identifier).ok()?;
            self.resolver
                .resolve_identity(&id, false)
                .await
                .ok()
                .map(|identity| identity.pds)
        };
        let Ok(Some(pds)) = tokio::time::timeout(SPACES_RESOLVE_TIMEOUT, pds).await else {
            return false;
        };
        super::spaces_probe::pds_supports_spaces(&self.transport, pds.as_str()).await
    }

    pub async fn start(
        &self,
        identifier: &str,
        scope: &str,
        route: &str,
    ) -> anyhow::Result<String> {
        self.start_checked(identifier, scope, route)
            .await
            .map_err(OAuthStartError::into_anyhow)
    }

    pub async fn start_checked(
        &self,
        identifier: &str,
        scope: &str,
        route: &str,
    ) -> Result<String, OAuthStartError> {
        let target = if identifier.starts_with("https://") || identifier.starts_with("http://") {
            super::validate_pds_url(identifier).map_err(|e| OAuthStartError::Other(e.into()))?;
            OAuthTarget::Server(
                Url::parse(identifier).map_err(|e| OAuthStartError::Other(e.into()))?,
            )
        } else {
            OAuthTarget::Identifier(
                AtIdentifier::parse(identifier).map_err(|e| OAuthStartError::Other(e.into()))?,
            )
        };
        let storage = RedisSessionSecrets::flow_store(&self.store, route).map_err(|e| match e {
            StoreError::Unavailable(_) => OAuthStartError::Redis(e.into()),
            other => OAuthStartError::Other(other.into()),
        })?;
        let saw_invalid_scope = Arc::new(AtomicBool::new(false));
        let saw_timeout = Arc::new(AtomicBool::new(false));
        let saw_policy_violation = Arc::new(AtomicBool::new(false));
        let transport: SharedTransport = Arc::new(ParInvalidScopeDetector {
            inner: self.transport.clone(),
            saw_invalid_scope: saw_invalid_scope.clone(),
            saw_timeout: saw_timeout.clone(),
            saw_policy_violation: saw_policy_violation.clone(),
        });
        let client = self
            .client_with_transport(storage.clone(), transport)
            .map_err(|e| OAuthStartError::Other(e.into()))?;
        let flow = match client
            .start_authorization_with_options(
                target,
                OAuthStartOptions {
                    scope: Some(scope),
                    state_prefix: Some(route),
                },
            )
            .await
        {
            Ok(flow) => flow,
            Err(err) => {
                let _ = storage
                    .secrets()
                    .delete_namespace(storage.namespace())
                    .await;
                return Err(classify_oauth_start_error(
                    err,
                    saw_invalid_scope.load(Ordering::Acquire),
                    saw_timeout.load(Ordering::Acquire),
                    saw_policy_violation.load(Ordering::Acquire),
                ));
            }
        };

        // The UI's login or upgrade state and Petrel's full, single-use state
        // must both match on callback, including after process restart.
        let key = flow_route_key(&self.store, &flow.state);
        let _: () = redis::cmd("SET")
            .arg(key)
            .arg(route)
            .arg("EX")
            .arg(600)
            .query_async(&mut self.store.redis_connection())
            .await
            .map_err(|e| OAuthStartError::Redis(e.into()))?;
        Ok(flow.authorize_url.to_string())
    }

    pub async fn complete(
        &self,
        route: &str,
        wire_state: &str,
        code: &str,
        issuer: Option<&str>,
    ) -> anyhow::Result<ClientSessionData> {
        self.complete_initial_login(route, wire_state, code, issuer, None)
            .await
            .map_err(Into::into)
    }

    pub async fn complete_initial_login(
        &self,
        route: &str,
        wire_state: &str,
        code: &str,
        issuer: Option<&str>,
        requested_scopes: Option<Vec<String>>,
    ) -> Result<ClientSessionData, OAuthCompleteError> {
        let storage = RedisSessionSecrets::flow_store(&self.store, route)
            .map_err(|e| OAuthCompleteError::Other(e.into()))?;
        let client = self
            .client(storage.clone())
            .map_err(|e| OAuthCompleteError::Other(e.into()))?;
        let mut callback = self.redirect.clone();
        {
            let mut query = callback.query_pairs_mut();
            query
                .append_pair("state", wire_state)
                .append_pair("code", code);
            if let Some(issuer) = issuer {
                query.append_pair("iss", issuer);
            }
        }
        let session = client
            .complete_authorization(&callback)
            .await
            .map_err(|e| OAuthCompleteError::Other(e.into()))?;
        let record = storage
            .get_session(&session.did)
            .await
            .map_err(|e| OAuthCompleteError::Other(e.into()))?
            .context("missing new session")
            .map_err(OAuthCompleteError::Other)?;
        let key = storage
            .get_dpop_key(&record.dpop_key_id)
            .await
            .map_err(|e| OAuthCompleteError::Other(e.into()))?
            .context("missing new session key")
            .map_err(OAuthCompleteError::Other)?;
        // The bearer given to the app is independent of the public authorization state.
        let id = uuid::Uuid::new_v4().to_string();
        let mut data = ClientSessionData::from_petrel(&record, &key, &id)
            .map_err(|e| OAuthCompleteError::Other(e.into()))?;

        // Refuse to persist a broken session when granular sign-in scopes requested
        // Bluesky app access (`include:app.bsky.authFullApp?...`) and an older PDS
        // silently dropped unknown scopes, returning `atproto` without app access.
        if !route.starts_with("upg_") {
            if let Some(ref req_raw) = requested_scopes {
                let parsed_req: Vec<super::gateway_scope::Scope> = req_raw
                    .iter()
                    .filter_map(|s| super::gateway_scope::Scope::parse(s).ok())
                    .collect();
                if super::oauth_authorize::requested_scopes_expect_app_access(&parsed_req) {
                    let parsed_granted: Vec<super::gateway_scope::Scope> = data
                        .scopes
                        .raw_scopes()
                        .iter()
                        .filter_map(|s| super::oauth_upgrade::parse_server_scope(s.as_str()))
                        .collect();
                    if !super::oauth_authorize::granted_scopes_satisfy_app_access(
                        &parsed_req,
                        &parsed_granted,
                    ) {
                        let granted_scope = record.session.scope().to_string();
                        let did = data.account_did.as_str().to_string();
                        let pds_url = data.host_url.to_string();
                        let _ = client.revoke_session(&session.did).await;
                        let _ = discard_flow(&self.store, route, wire_state).await;
                        return Err(OAuthCompleteError::MissingAppAccess {
                            did,
                            pds_url,
                            granted_scope,
                        });
                    }
                }
            }
        }

        data.requested_scopes = requested_scopes;

        if !route.starts_with("upg_") {
            if let Err(error) = self.store.upsert_session(data.clone()).await {
                let _ = client.revoke_session(&session.did).await;
                let _ = discard_flow(&self.store, route, wire_state).await;
                return Err(OAuthCompleteError::Other(error.into()));
            }
        }
        // A disconnected callback or transient cleanup failure is bounded by both TTLs.
        let _ = discard_flow(&self.store, route, wire_state).await;
        Ok(data)
    }

    pub fn evict_session(&self, id: &str) {
        let key = format!("s{}", self.store.fingerprint(id));
        self.clients.remove(&key);
    }

    /// Look up or construct the cached per-session `OAuthClient` using sharded
    /// O(1) reads and bounded eviction without a global mutex.
    pub fn get_or_create_client(
        &self,
        storage: SessionStore,
    ) -> Result<Arc<OAuthClient>, OAuthError> {
        let namespace = storage.namespace();
        if let Some(existing) = self.clients.get(namespace) {
            return Ok(Arc::clone(existing.value()));
        }
        // Evict a small batch before inserting if at capacity, without holding any
        // DashMap shard guard across operations (avoids shard lock inversion).
        if self.clients.len() >= self.max_clients {
            let evict_count = (self.max_clients / 16).max(1);
            let keys_to_evict: Vec<String> = self
                .clients
                .iter()
                .take(evict_count)
                .map(|entry| entry.key().clone())
                .collect();
            for k in keys_to_evict {
                self.clients.remove(&k);
            }
        }
        let key = namespace.to_owned();
        let candidate = Arc::new(self.client(storage)?);
        let client = self.clients.entry(key).or_insert(candidate).value().clone();
        Ok(client)
    }

    pub(super) async fn refreshed(
        &self,
        did: &Did,
        id: &str,
    ) -> Result<ClientSessionData, OAuthError> {
        let (storage, observed_mirror) =
            match super::petrel_storage::load_for_refresh(&self.store, did, id).await {
                Err(error @ (OAuthError::InvalidGrant | OAuthError::RefreshPersistencePending)) => {
                    self.evict_session(id);
                    return Err(error);
                }
                other => other?.ok_or(OAuthError::MissingSession)?,
            };
        let client = self.get_or_create_client(storage)?;
        let session = match client.refresh(did, false).await {
            Err(OAuthError::InvalidGrant) => {
                self.evict_session(id);
                let retired = self
                    .store
                    .retire_session(did, id, &observed_mirror)
                    .await
                    .map_err(|_| StoreError::Unavailable("session retirement".into()))?;
                return Err(if retired {
                    OAuthError::InvalidGrant
                } else {
                    OAuthError::RefreshPersistencePending
                });
            }
            other => other?,
        };
        let mirror = self
            .store
            .get_session(did, id)
            .await
            .map_err(|_| StoreError::Unavailable("read current session".into()))?
            .ok_or(OAuthError::MissingSession)?;
        if mirror.token_set.access_token != session.access_token()
            || mirror.token_set.refresh_token.as_deref() != session.refresh_token()
        {
            return Err(OAuthError::RefreshPersistencePending);
        }
        Ok(mirror)
    }

    /// Discover the current revocation endpoint before using a receipt-owned
    /// grant. Read-only discovery is bound to the resource and original issuer.
    pub(super) async fn revocation_metadata(
        &self,
        record: &petrel::oauth::SessionRecord,
    ) -> anyhow::Result<AuthorizationServerMetadata> {
        use petrel::oauth::{ClientAuthenticationMethod, ProtectedResourceMetadata};
        let pds = &record.account.pds;
        let expected = record
            .account
            .expected_issuer
            .as_deref()
            .context("missing bound issuer")?;
        let resource: ProtectedResourceMetadata =
            self.metadata(pds, "oauth-protected-resource").await?;
        if resource.validate(pds)? != expected {
            return Err(anyhow!("authorization server changed"));
        }
        let doc: AuthorizationServerMetadata = self
            .metadata(expected, "oauth-authorization-server")
            .await?;
        let server = doc
            .clone()
            .validate(expected, ClientAuthenticationMethod::PrivateKeyJwt)?;
        server.validates_resource(pds)?;
        Ok(doc)
    }

    async fn metadata<T: serde::de::DeserializeOwned>(
        &self,
        origin: &str,
        name: &str,
    ) -> anyhow::Result<T> {
        super::validate_pds_url(origin)?;
        let request = http::Request::get(format!("{origin}/.well-known/{name}"))
            .header(http::header::ACCEPT, "application/json")
            .body(Bytes::new())?;
        let mut options = SendOptions::new();
        options.anonymous = true;
        let response = self.transport.send_dyn(request, &options).await?;
        if !response.status().is_success() {
            return Err(anyhow!(
                "OAuth metadata endpoint returned {}",
                response.status()
            ));
        }
        Ok(serde_json::from_slice(response.body())?)
    }

    pub async fn revoke(&self, did: &Did, id: &str) -> anyhow::Result<()> {
        let storage = RedisSessionSecrets::new(&self.store, did, id)
            .load_or_convert()
            .await?
            .context("session missing")?;
        if self.client(storage)?.revoke_session(did).await? {
            Ok(())
        } else {
            Err(anyhow!("authorization server did not confirm revocation"))
        }
    }
}

fn flow_route_key(store: &RedisAuthStore, state: &str) -> String {
    format!(
        "{}petrel_flow_route:{}",
        store.key_prefix(),
        store.fingerprint(state)
    )
}

pub async fn discard_flow(store: &RedisAuthStore, route: &str, state: &str) -> anyhow::Result<()> {
    let storage = RedisSessionSecrets::flow_store(store, route)?;
    storage
        .secrets()
        .delete_namespace(storage.namespace())
        .await?;
    let _: usize = redis::cmd("DEL")
        .arg(flow_route_key(store, state))
        .query_async(&mut store.redis_connection())
        .await?;
    Ok(())
}

pub async fn callback_route(store: &RedisAuthStore, state: &str) -> anyhow::Result<Option<String>> {
    let route = redis::cmd("GET")
        .arg(flow_route_key(store, state))
        .query_async(&mut store.redis_connection())
        .await?;
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_transport_refuses_disallowed_url_before_connecting() {
        let transport = GatewayTransport(Arc::new(ReqwestTransport::new().unwrap()));
        for url in ["http://10.0.0.1/resource", "http://example.com/oauth"] {
            let req = http::Request::get(url).body(Bytes::new()).unwrap();
            let err = transport.send(req, &SendOptions::new()).await.unwrap_err();
            assert!(matches!(err, TransportError::PolicyViolation(_)));
        }
    }

    #[test]
    fn par_invalid_scope_detector_matches_only_par_invalid_scope_errors() {
        let par_req = http::Request::post("https://pds.example/oauth/par")
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(Bytes::from_static(
                b"response_type=code&scope=atproto+include%3Aapp.bsky.authFullApp",
            ))
            .unwrap();
        assert!(is_par_form_request(&par_req));

        let token_req = http::Request::post("https://pds.example/oauth/token")
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(Bytes::from_static(
                b"grant_type=authorization_code&code=abc",
            ))
            .unwrap();
        assert!(!is_par_form_request(&token_req));

        let invalid_scope_resp = http::Response::builder()
            .status(http::StatusCode::BAD_REQUEST)
            .body(Bytes::from_static(
                br#"{"error":"invalid_scope","error_description":"Unknown scope"}"#,
            ))
            .unwrap();
        assert!(is_invalid_scope_oauth_error(&invalid_scope_resp));

        let nonce_resp = http::Response::builder()
            .status(http::StatusCode::BAD_REQUEST)
            .body(Bytes::from_static(br#"{"error":"use_dpop_nonce"}"#))
            .unwrap();
        assert!(!is_invalid_scope_oauth_error(&nonce_resp));

        let server_err = http::Response::builder()
            .status(http::StatusCode::INTERNAL_SERVER_ERROR)
            .body(Bytes::from_static(br#"{"error":"invalid_scope"}"#))
            .unwrap();
        assert!(!is_invalid_scope_oauth_error(&server_err));
    }

    #[test]
    fn classify_oauth_start_error_distinguishes_transient_and_client_failures() {
        use petrel::oauth::MetadataDocument;

        assert!(matches!(
            classify_oauth_start_error(OAuthError::ServerStatus(400), true, false, false),
            OAuthStartError::InvalidScope(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Protocol(OAuthProtocolError::Transport(TransportError::Timeout)),
                false,
                true,
                false
            ),
            OAuthStartError::UpstreamTimeout(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Protocol(OAuthProtocolError::Transport(TransportError::Connect(
                    "connection refused".into()
                ))),
                false,
                false,
                false
            ),
            OAuthStartError::UpstreamTransport(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Protocol(OAuthProtocolError::Transport(
                    TransportError::PolicyViolation("blocked".into())
                )),
                false,
                false,
                true
            ),
            OAuthStartError::Other(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Metadata(MetadataError::Transport(
                    MetadataDocument::AuthorizationServer
                )),
                false,
                true,
                false
            ),
            OAuthStartError::UpstreamTimeout(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Metadata(MetadataError::Transport(
                    MetadataDocument::AuthorizationServer
                )),
                false,
                false,
                true
            ),
            OAuthStartError::Other(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Metadata(MetadataError::Transport(
                    MetadataDocument::ProtectedResource
                )),
                false,
                false,
                false
            ),
            OAuthStartError::UpstreamTransport(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(
                OAuthError::Store(StoreError::Unavailable("redis down".into())),
                false,
                false,
                false
            ),
            OAuthStartError::Redis(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(OAuthError::ServerStatus(503), false, false, false),
            OAuthStartError::UpstreamTransport(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(OAuthError::ServerStatus(400), false, false, false),
            OAuthStartError::Other(_)
        ));
        assert!(matches!(
            classify_oauth_start_error(OAuthError::Identity, false, false, false),
            OAuthStartError::Other(_)
        ));
    }
}
