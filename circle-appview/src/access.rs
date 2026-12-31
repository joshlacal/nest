use crate::auth::{
    parse_verification_key, select_verification_method, DidDocument, JwtHeader, ParsedVerifyingKey,
};
use crate::config::AppState;
use crate::error::{AppError, AuthReason};
use crate::member_refresh::{
    MAX_CONCURRENT_REFRESHES, MEMBER_CACHE_HARD_TTL_SECS, MEMBER_CACHE_SOFT_TTL_SECS,
};
use crate::sync_primitives::{
    spawn as spawn_detached, AsyncMutex as Mutex, AsyncRwLock as RwLock, AtomicUsize, Ordering,
    OwnedMutexGuard,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use petrel_catbird::generated::blue::catbird::circle::defs::CircleSummary;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;

/// A space credential and the ephemeral P-256 key it is bound to (`cnf.kid`).
/// Every use is signed with that key (RFC 9421 HTTP message signature).
#[derive(Debug, Clone)]
pub struct ActiveSpaceCredential {
    pub token: String,
    pub signing_key: p256::ecdsa::SigningKey,
    /// The credential's own `exp`; nothing assumes a fixed lifetime.
    pub expires_at: DateTime<Utc>,
}

/// Request paths stop serving a credential within its normal renewal margin.
/// The scheduler separately renews every active Space before two scheduler
/// periods remain, keeping notification registration comfortably ahead of exp.
pub const CREDENTIAL_RENEWAL_MARGIN: chrono::Duration = chrono::Duration::minutes(5);

/// The renewal margin for a credential with `lifetime` left when it is stored:
/// [`CREDENTIAL_RENEWAL_MARGIN`], or half the lifetime when that is shorter.
pub fn renewal_margin(lifetime: chrono::Duration) -> chrono::Duration {
    std::cmp::min(CREDENTIAL_RENEWAL_MARGIN, lifetime / 2)
}

/// After an acquisition for a request fails, requests for that space do not run
/// the exchange again for this long (see [`ensure_space_credential_for_request`]).
pub const FAILED_ACQUISITION_RETRY_DELAY: chrono::Duration = chrono::Duration::seconds(60);

struct StoredCredential {
    cred: ActiveSpaceCredential,
    /// When [`CredentialStore::get`] stops serving it.
    renew_at: DateTime<Utc>,
}

#[derive(Default)]
pub struct CredentialStore {
    values: RwLock<HashMap<String, StoredCredential>>,
    /// Space URI -> when request-path acquisition may be tried again.
    failed_acquisitions: RwLock<HashMap<String, DateTime<Utc>>>,
}

impl CredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert(&self, space: String, cred: ActiveSpaceCredential) {
        self.insert_at(space, cred, Utc::now()).await
    }

    pub async fn insert_at(&self, space: String, cred: ActiveSpaceCredential, now: DateTime<Utc>) {
        if cred.expires_at <= now {
            return;
        }
        self.failed_acquisitions.write().await.remove(&space);

        // Credentials are stored as soon as they are issued, so the time left
        // now is their lifetime.
        let renew_at = cred.expires_at - renewal_margin(cred.expires_at - now);
        let mut lock = self.values.write().await;
        lock.retain(|_, v| v.cred.expires_at > now);

        if lock
            .get(&space)
            .is_some_and(|existing| cred.expires_at < existing.cred.expires_at)
        {
            return;
        }
        lock.insert(space, StoredCredential { cred, renew_at });
    }

    /// The cached credential for `space`, unless it is within its renewal
    /// margin ([`renewal_margin`]) of its expiry (the caller then acquires a
    /// fresh credential with a fresh key).
    pub async fn get(&self, space: &str) -> Option<ActiveSpaceCredential> {
        self.get_at(space, Utc::now()).await
    }

    pub async fn get_at(&self, space: &str, now: DateTime<Utc>) -> Option<ActiveSpaceCredential> {
        {
            let lock = self.values.read().await;
            let stored = lock.get(space)?;
            if stored.renew_at > now {
                return Some(stored.cred.clone());
            }
        }

        let mut lock = self.values.write().await;
        if lock
            .get(space)
            .is_some_and(|stored| stored.cred.expires_at <= now)
        {
            lock.remove(space);
        }
        None
    }

    pub async fn remove(&self, space: &str) {
        let mut lock = self.values.write().await;
        lock.remove(space);
    }
    pub(crate) async fn remove_expiring_within_at(
        &self,
        space: &str,
        now: DateTime<Utc>,
        within: chrono::Duration,
    ) -> bool {
        let mut lock = self.values.write().await;
        if lock
            .get(space)
            .is_some_and(|stored| stored.cred.expires_at < now + within)
        {
            lock.remove(space);
            true
        } else {
            false
        }
    }

    /// Remove the credential for `space` only if it is still `token`, so a
    /// replacement acquired concurrently is kept. Returns whether it was removed.
    pub async fn remove_if_token(&self, space: &str, token: &str) -> bool {
        let mut lock = self.values.write().await;
        if lock
            .get(space)
            .is_some_and(|stored| stored.cred.token == token)
        {
            lock.remove(space);
            return true;
        }
        false
    }

    /// Remember that acquiring a credential for `space` failed, so request
    /// handlers stop retrying it for [`FAILED_ACQUISITION_RETRY_DELAY`].
    pub async fn note_failed_acquisition(&self, space: &str) {
        let now = Utc::now();
        let mut lock = self.failed_acquisitions.write().await;
        lock.retain(|_, retry_at| *retry_at > now);
        lock.insert(space.to_string(), now + FAILED_ACQUISITION_RETRY_DELAY);
    }

    /// True while a failed acquisition for `space` is recent.
    pub async fn acquisition_failed_recently(&self, space: &str) -> bool {
        self.failed_acquisitions
            .read()
            .await
            .get(space)
            .is_some_and(|retry_at| *retry_at > Utc::now())
    }

    pub async fn count(&self) -> usize {
        let mut lock = self.values.write().await;
        let now = Utc::now();
        lock.retain(|_, v| v.cred.expires_at > now);
        lock.len()
    }
}

const DEFAULT_MAX_LOCK_ENTRIES: usize = 1000;

#[derive(Clone)]
struct SpaceLockEntry {
    mutex: Arc<Mutex<()>>,
    waiters: Arc<AtomicUsize>,
}

fn decrement_waiters(
    space: &str,
    locks: &Arc<RwLock<HashMap<String, SpaceLockEntry>>>,
    waiters: &Arc<AtomicUsize>,
) {
    let remaining = waiters.fetch_sub(1, Ordering::SeqCst);
    if remaining <= 1 {
        let locks = locks.clone();
        let space = space.to_string();
        let waiters = waiters.clone();
        spawn_detached(async move {
            let mut map = locks.write().await;
            if waiters.load(Ordering::SeqCst) == 0 {
                if let Some(entry) = map.get(&space) {
                    if Arc::ptr_eq(&entry.waiters, &waiters) {
                        map.remove(&space);
                    }
                }
            }
        });
    }
}

struct WaiterGuard {
    space: String,
    locks: Arc<RwLock<HashMap<String, SpaceLockEntry>>>,
    waiters: Arc<AtomicUsize>,
    active: bool,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.active {
            decrement_waiters(&self.space, &self.locks, &self.waiters);
        }
    }
}

pub struct SpaceLockGuard {
    guard: Option<OwnedMutexGuard<()>>,
    #[cfg(feature = "shuttle")]
    mutex: Arc<Mutex<()>>,
    space: String,
    locks: Arc<RwLock<HashMap<String, SpaceLockEntry>>>,
    waiters: Arc<AtomicUsize>,
}

#[cfg(feature = "shuttle")]
impl SpaceLockGuard {
    /// Exposes the underlying per-space mutex handle for Shuttle invariant
    /// assertions (verifying an evicted mutex is never still locked).
    pub fn mutex_handle(&self) -> Arc<Mutex<()>> {
        self.mutex.clone()
    }
}

impl Drop for SpaceLockGuard {
    fn drop(&mut self) {
        // Release the per-space mutex before decrementing waiters and spawning
        // map eviction so no caller can observe `waiters == 0` or evict the
        // entry while this guard still holds the underlying lock.
        drop(self.guard.take());
        decrement_waiters(&self.space, &self.locks, &self.waiters);
    }
}

#[derive(Clone)]
pub struct SpaceLockManager {
    locks: Arc<RwLock<HashMap<String, SpaceLockEntry>>>,
    max_capacity: usize,
}

impl Default for SpaceLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SpaceLockManager {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_LOCK_ENTRIES)
    }

    pub fn with_capacity(max_capacity: usize) -> Self {
        Self {
            locks: Arc::new(RwLock::new(HashMap::new())),
            max_capacity,
        }
    }

    pub async fn acquire(&self, space: &str) -> SpaceLockGuard {
        let (mutex, waiters) = {
            let mut map = self.locks.write().await;
            if map.len() >= self.max_capacity && !map.contains_key(space) {
                map.retain(|_, v| v.waiters.load(Ordering::SeqCst) > 0);
            }
            let entry = map
                .entry(space.to_string())
                .or_insert_with(|| SpaceLockEntry {
                    mutex: Arc::new(Mutex::new(())),
                    waiters: Arc::new(AtomicUsize::new(0)),
                });
            entry.waiters.fetch_add(1, Ordering::SeqCst);
            (entry.mutex.clone(), entry.waiters.clone())
        };
        let mut waiter_guard = WaiterGuard {
            space: space.to_string(),
            locks: self.locks.clone(),
            waiters: waiters.clone(),
            active: true,
        };
        #[cfg(feature = "shuttle")]
        let mutex_for_guard = mutex.clone();
        let guard = mutex.lock_owned().await;
        waiter_guard.active = false;
        SpaceLockGuard {
            guard: Some(guard),
            #[cfg(feature = "shuttle")]
            mutex: mutex_for_guard,
            space: space.to_string(),
            locks: self.locks.clone(),
            waiters,
        }
    }

    pub async fn waiter_count(&self, space: &str) -> usize {
        let map = self.locks.read().await;
        if let Some(entry) = map.get(space) {
            entry.waiters.load(Ordering::SeqCst)
        } else {
            0
        }
    }

    pub async fn lock_count(&self) -> usize {
        let map = self.locks.read().await;
        map.len()
    }

    pub async fn clean_idle(&self) {
        let mut map = self.locks.write().await;
        map.retain(|_, v| v.waiters.load(Ordering::SeqCst) > 0);
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DelegationTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
}

/// XRPC error a space host returns from authorizeSpaceSync once the space is
/// deleted. `parse_xrpc_error` maps it to `AppError::AccessRemoved(SPACE_DELETED)`.
pub const SPACE_DELETED: &str = "SpaceDeleted";

/// True when a host rejected the space credential itself: `CredentialRevoked`,
/// `BadSpaceSignature` or `BadSpaceAudience`. The same credential must not be
/// retried.
pub fn is_credential_rejected(err: &AppError) -> bool {
    matches!(
        err,
        AppError::Unauthorized(
            AuthReason::CredentialRevoked
                | AuthReason::BadSpaceSignature
                | AuthReason::BadSpaceAudience
        )
    )
}

/// Evict the credential `token` for `space_uri` when `err` rejects it. The next
/// operation reacquires one through [`ensure_space_credential`], which needs a
/// still-authorized OAuth session and the authority's consent; nothing retries
/// the rejected credential. Returns whether `err` was a credential rejection.
pub async fn evict_rejected_credential(
    credential_store: &CredentialStore,
    space_uri: &str,
    token: &str,
    err: &AppError,
) -> bool {
    if !is_credential_rejected(err) {
        return false;
    }
    if credential_store.remove_if_token(space_uri, token).await {
        tracing::warn!(
            error = %err,
            space = %space_fingerprint(space_uri),
            "Space credential rejected by host; evicted, a replacement is acquired on next use"
        );
    }
    true
}

/// True only for a space host's declared `SpaceDeleted`. Every other credential
/// failure (authorization, transport, 5xx) must leave Circle data in place.
pub fn is_space_deleted(err: &AppError) -> bool {
    matches!(err, AppError::AccessRemoved(code) if code == SPACE_DELETED)
}

/// A syncer that missed a `spaceDeleted` notification learns of the deletion at
/// its next credential exchange. Purge projections, member cache, credential,
/// and notification registration, then tombstone reads as `AccessRemoved`.
pub async fn purge_deleted_space(db: &PgPool, credential_store: &CredentialStore, space_uri: &str) {
    match crate::purge::delete_space(db, credential_store, space_uri).await {
        Ok(()) => tracing::info!(
            space = %space_fingerprint(space_uri),
            "Space host reported SpaceDeleted; purged Circle data"
        ),
        Err(e) => tracing::error!(
            error = %e,
            space = %space_fingerprint(space_uri),
            "Space host reported SpaceDeleted but the purge failed; it is retried at the next credential exchange"
        ),
    }
}

pub fn extract_authority_did(space_uri: &str) -> Result<String, AppError> {
    crate::space_uri::parse_lenient(space_uri)
        .map(|parsed| parsed.space_did().as_str().to_owned())
        .map_err(|e| AppError::InvalidRequest(format!("Invalid Space URI: {e}")))
}

/// Resolve a Space authority's space-host endpoint, and the service identifier
/// that addresses it as an audience.
///
/// Authority hosting and delegation/attestation audiences use the declared PDS.
/// The audience is always the fully qualified `{authority_did}#atproto_pds`.
pub fn resolve_space_host_endpoint(
    doc: &DidDocument,
    authority_did: &str,
) -> Result<(String, String), AppError> {
    if doc.id != authority_did {
        return Err(AppError::Unauthorized(AuthReason::IdMismatch));
    }

    resolve_pds_endpoint(doc, authority_did)
        .map(|(endpoint, _)| (endpoint, format!("{authority_did}#atproto_pds")))
}

pub fn resolve_pds_endpoint(
    doc: &DidDocument,
    author_did: &str,
) -> Result<(String, String), AppError> {
    if doc.id != author_did {
        return Err(AppError::Unauthorized(AuthReason::IdMismatch));
    }
    let expected_full_id = format!("{author_did}#atproto_pds");
    for service in &doc.service {
        if service.r#type == "AtprotoPersonalDataServer"
            && (service.id == "#atproto_pds" || service.id == expected_full_id)
        {
            return Ok((service.service_endpoint.clone(), service.id.clone()));
        }
    }

    Err(AppError::NotFound(
        "DID document does not declare an AtprotoPersonalDataServer (#atproto_pds) service".into(),
    ))
}

pub fn resolve_circles_appview_endpoint(
    doc: &DidDocument,
    appview_did: &str,
) -> Result<(String, String), AppError> {
    if doc.id != appview_did {
        return Err(AppError::Unauthorized(AuthReason::IdMismatch));
    }
    let expected_full_id = format!("{appview_did}#atproto_circles");
    for service in &doc.service {
        if service.id == "#atproto_circles" || service.id == expected_full_id {
            return Ok((service.service_endpoint.clone(), service.id.clone()));
        }
    }

    Err(AppError::NotFound(
        "AppView DID document does not declare an #atproto_circles service".into(),
    ))
}

pub fn parse_and_validate_delegation_token(
    token: &str,
    expected_user_did: &str,
    expected_space_uri: &str,
    expected_audience: &str,
    user_doc: &DidDocument,
) -> Result<DelegationTokenClaims, AppError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Unauthorized(AuthReason::InvalidJwtFormat));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| AppError::Unauthorized(AuthReason::InvalidHeaderEncoding))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppError::Unauthorized(AuthReason::InvalidHeaderJson))?;

    if header.kid.as_deref() != Some("#atproto") {
        return Err(AppError::Unauthorized(AuthReason::InvalidKid));
    }
    if header.typ.as_deref() != Some("atproto-delegation-token+jwt") {
        return Err(AppError::Unauthorized(AuthReason::InvalidTyp));
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| AppError::Unauthorized(AuthReason::InvalidClaimsEncoding))?;
    let claims: DelegationTokenClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppError::Unauthorized(AuthReason::InvalidClaimsJson))?;

    if claims.iss != expected_user_did {
        return Err(AppError::Unauthorized(AuthReason::ControllerMismatch));
    }
    if claims.sub != expected_space_uri {
        return Err(AppError::InvalidRequest(
            "Delegation token subject does not match requested Space URI".into(),
        ));
    }
    if claims.aud != expected_audience {
        return Err(AppError::Unauthorized(AuthReason::AudienceMismatch));
    }

    let now = Utc::now().timestamp();
    if claims.exp <= now {
        return Err(AppError::Unauthorized(AuthReason::Expired));
    }
    if claims.iat > now + 300 {
        return Err(AppError::Unauthorized(AuthReason::FutureIat));
    }
    if claims.jti.is_empty() {
        return Err(AppError::InvalidRequest(
            "Empty jti in delegation token claims".into(),
        ));
    }

    let vm = select_verification_method(user_doc, expected_user_did, header.kid.as_deref())
        .map_err(AppError::Unauthorized)?;
    let key = parse_verification_key(vm).map_err(AppError::Unauthorized)?;

    match (&key, header.alg.as_str()) {
        (ParsedVerifyingKey::P256(_), "ES256") => {}
        (ParsedVerifyingKey::Secp256k1(_), "ES256K") => {}
        _ => return Err(AppError::Unauthorized(AuthReason::AlgKeyMismatch)),
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| AppError::Unauthorized(AuthReason::InvalidSignatureFormat))?;

    key.verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| AppError::Unauthorized(AuthReason::BadSignature))?;

    Ok(claims)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberAccessOutcome {
    Authorized,
    DeniedNotMember,
    IndeterminateDenied,
}

/// Accounts first seen after relay bootstrap must be confirmed at their current PDS.
/// The optional relay is absent only in direct unit fixtures; HTTP routes require it.
pub async fn ensure_active_account(state: &AppState, did: &str) -> Result<(), AppError> {
    if let Some(relay) = &state.config.identity_relay_url {
        if !crate::identity_events::is_healthy(&state.db, relay.as_str()).await? {
            return Err(AppError::service_unavailable(
                "Account lifecycle synchronization is not ready",
                crate::error::DEFAULT_RETRY_AFTER_SECS,
            ));
        }
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM circle_account_status WHERE did=$1)")
                .bind(did)
                .fetch_one(&state.db)
                .await?;
        if !known {
            crate::identity_events::refresh_account(state, did, relay.as_str(), 0)
                .await
                .map_err(|_| AppError::Forbidden("Account status is not confirmed".into()))?;
        }
    }
    crate::identity_events::require_active_account(&state.db, did).await
}

fn check_account_row(
    active: Option<bool>,
    status: Option<&str>,
    restricted: bool,
) -> Result<(), AppError> {
    match (active, status, restricted) {
        (Some(false), Some("deleted"), _) => Err(AppError::AccessRemoved("Account deleted".into())),
        (Some(false), _, _) => Err(AppError::Forbidden(
            "Account temporarily unavailable".into(),
        )),
        (_, _, true) => Err(AppError::Forbidden("Account unavailable".into())),
        _ => Ok(()),
    }
}

async fn fetch_account_statuses(
    db: &PgPool,
    dids: &[String],
) -> Result<HashMap<String, (Option<bool>, Option<String>, bool)>, AppError> {
    let rows: Vec<(String, Option<bool>, Option<String>, bool)> = sqlx::query_as(
        "SELECT u.did, s.active, s.status, \
                EXISTS(SELECT 1 FROM moderation_account_labels l \
                        WHERE l.did = u.did AND NOT l.neg AND (l.exp IS NULL OR l.exp > $2)) AS restricted \
           FROM unnest($1::text[]) AS u(did) \
      LEFT JOIN circle_account_status s ON s.did = u.did",
    )
    .bind(dids)
    .bind(Utc::now())
    .fetch_all(db)
    .await
    .map_err(AppError::Database)?;
    Ok(rows
        .into_iter()
        .map(|(did, active, status, restricted)| (did, (active, status, restricted)))
        .collect())
}

/// Batched equivalent of [`ensure_active_account`]: verifies relay health once,
/// loads account lifecycle and moderation status for all distinct DIDs in one
/// query, refreshes only unknown DIDs against their PDS, and checks every DID
/// in input order.
pub fn ensure_active_accounts<'a, I>(
    state: &'a AppState,
    dids: I,
) -> impl std::future::Future<Output = Result<(), AppError>> + Send + 'a
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen = std::collections::HashSet::new();
    let ordered: Vec<String> = dids
        .into_iter()
        .filter(|did| seen.insert(*did))
        .map(str::to_owned)
        .collect();
    ensure_active_accounts_owned(state, ordered)
}

async fn ensure_active_accounts_owned(
    state: &AppState,
    ordered: Vec<String>,
) -> Result<(), AppError> {
    if ordered.is_empty() {
        return Ok(());
    }

    if let Some(relay) = &state.config.identity_relay_url {
        if !crate::identity_events::is_healthy(&state.db, relay.as_str()).await? {
            return Err(AppError::service_unavailable(
                "Account lifecycle synchronization is not ready",
                crate::error::DEFAULT_RETRY_AFTER_SECS,
            ));
        }
    }

    let mut statuses = fetch_account_statuses(&state.db, &ordered).await?;

    if let Some(relay) = &state.config.identity_relay_url {
        let mut unknown = Vec::new();
        for did in &ordered {
            let (active, status, restricted) = statuses
                .get(did)
                .map(|(a, s, r)| (*a, s.as_deref(), *r))
                .unwrap_or((None, None, false));
            if active.is_none() {
                unknown.push(did.clone());
            } else if unknown.is_empty() {
                // Fail fast on earlier known-inactive DIDs before hitting PDS
                // for later unknown DIDs, matching sequential order.
                check_account_row(active, status, restricted)?;
            }
        }
        if !unknown.is_empty() {
            let relay_str = relay.as_str();
            let results: Vec<Result<(), AppError>> = futures_util::stream::iter(unknown.clone())
                .map(|did| async move {
                    crate::identity_events::refresh_account(state, &did, relay_str, 0)
                        .await
                        .map_err(|_| AppError::Forbidden("Account status is not confirmed".into()))
                })
                .buffered(MAX_CONCURRENT_REFRESHES)
                .collect()
                .await;
            for result in results {
                result?;
            }
            let refreshed = fetch_account_statuses(&state.db, &unknown).await?;
            statuses.extend(refreshed);
        }
    }

    for did in &ordered {
        if let Some((active, status, restricted)) = statuses.get(did) {
            check_account_row(*active, status.as_deref(), *restricted)?;
        }
    }
    Ok(())
}

/// Verify service-auth subject is in the cached member list for the target Circle,
/// revalidating against the owner's PDS on cache miss, stale cache, or cached denial.
/// Returns explicit MemberAccessOutcome to distinguish authorized, removed, and indeterminate outcomes.
pub async fn verify_member_access(
    state: &AppState,
    space_uri: &str,
    user_did: &str,
) -> Result<MemberAccessOutcome, AppError> {
    // 1. Check if the circle exists, is not deleted, and allowedApps is granted
    let space_row: Option<(Option<DateTime<Utc>>, bool, i64, String)> = sqlx::query_as(
        "SELECT deleted_at, app_access_granted, access_epoch, authority_did FROM circles WHERE space_uri = $1",
    )
    .bind(space_uri)
    .fetch_optional(&state.db)
    .await
    .map_err(AppError::Database)?;

    let (circle_deleted, circle_app_access, circle_epoch, authority_did) = match space_row {
        None => return Err(AppError::NotFound("Circle not found".into())),
        Some((deleted_at, app_access, epoch, authority)) => {
            (deleted_at.is_some(), app_access, epoch, authority)
        }
    };

    // A tombstoned Circle (space deleted or allowedApps revoked) answers with the
    // declared AccessRemoved, which tells devices to purge their caches. NotFound
    // or Forbidden surface on the client as a network error and nothing is purged.
    if circle_deleted || !circle_app_access {
        return Err(AppError::AccessRemoved(
            "Circle deleted or allowedApps revoked".into(),
        ));
    }

    ensure_active_account(state, user_did).await?;
    ensure_active_account(state, &authority_did).await?;
    let is_authority = user_did == authority_did;
    // 2. Check cache freshness and matching access epoch metadata (TTL: 30 seconds)
    let cache_meta: Option<(DateTime<Utc>, i32, i64, bool)> = sqlx::query_as(
        "SELECT last_refreshed_at, member_count, access_epoch, app_access_granted FROM circle_member_cache_meta WHERE space_uri = $1",
    )
    .bind(space_uri)
    .fetch_optional(&state.db)
    .await
    .map_err(AppError::Database)?;

    // A list younger than the hard bound authorizes; past the soft bound it is
    // revalidated in the background so the next request sees fresh data.
    let now = Utc::now();
    let cache_age = cache_meta
        .as_ref()
        .filter(|(_, _, meta_epoch, meta_app_access)| {
            *meta_app_access && *meta_epoch == circle_epoch
        })
        .map(|(refreshed_at, _, _, _)| now.signed_duration_since(*refreshed_at).num_seconds());
    let is_fresh = cache_age.is_some_and(|age| age < MEMBER_CACHE_HARD_TTL_SECS);
    if cache_age
        .is_some_and(|age| (MEMBER_CACHE_SOFT_TTL_SECS..MEMBER_CACHE_HARD_TTL_SECS).contains(&age))
    {
        spawn_background_refreshes(state, vec![space_uri.to_string()]);
    }

    if is_fresh {
        if is_authority {
            return Ok(MemberAccessOutcome::Authorized);
        }
        let is_cached: Option<(String,)> = sqlx::query_as(
            "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND member_did = $2 AND can_read = true",
        )
        .bind(space_uri)
        .bind(user_did)
        .fetch_optional(&state.db)
        .await
        .map_err(AppError::Database)?;
        if is_cached.is_some() {
            return Ok(MemberAccessOutcome::Authorized);
        }
        // Cached denial or miss: revalidate against PDS
    }

    // Refresh member cache from owner's PDS, unless a refresh just failed: the
    // answer would be the same indeterminate denial, only slower.
    match refresh_member_cache_unless_backing_off(state, space_uri).await {
        Ok(members) => {
            if is_authority || members.iter().any(|m| m == user_did) {
                Ok(MemberAccessOutcome::Authorized)
            } else {
                Ok(MemberAccessOutcome::DeniedNotMember)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "Member cache refresh failed, denying access as indeterminate");
            Ok(MemberAccessOutcome::IndeterminateDenied)
        }
    }
}

/// Verify service-auth subject is in the cached member list for the target Circle,
/// revalidating against the owner's PDS on cache miss, stale cache, or cached denial.
/// An unreadable member list MUST deny — never default-allow, never serve from unvalidated cache.
pub async fn check_member_access(
    state: &AppState,
    space_uri: &str,
    user_did: &str,
) -> Result<(), AppError> {
    match verify_member_access(state, space_uri, user_did).await? {
        MemberAccessOutcome::Authorized => Ok(()),
        MemberAccessOutcome::DeniedNotMember => Err(AppError::AccessRemoved(
            "Not authorized: user is not on the Circle member list".into(),
        )),
        MemberAccessOutcome::IndeterminateDenied => Err(AppError::Forbidden(
            "Unable to establish membership: member list unreadable from upstream".into(),
        )),
    }
}

#[derive(sqlx::FromRow)]
struct SpaceAccessRow {
    space_uri: String,
    deleted_at: Option<DateTime<Utc>>,
    app_access_granted: bool,
    access_epoch: i64,
    authority_did: String,
    last_refreshed_at: Option<DateTime<Utc>>,
    meta_access_epoch: Option<i64>,
    meta_app_access_granted: Option<bool>,
    viewer_can_read: bool,
}

/// Batched equivalent of [`verify_member_access`]: verifies every distinct Space
/// in `space_uris` for `user_did` in constant database round-trips on warm cache
/// hits, triggers background refreshes for soft-stale Spaces, and runs bounded
/// concurrent PDS refreshes only for Spaces that are hard-stale, missing,
/// epoch-mismatched, or cache-denied.
pub fn verify_members_access<'a, I>(
    state: &'a AppState,
    space_uris: I,
    user_did: &'a str,
) -> impl std::future::Future<Output = Result<Vec<(String, MemberAccessOutcome)>, AppError>> + Send + 'a
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen = std::collections::HashSet::new();
    let ordered_spaces: Vec<String> = space_uris
        .into_iter()
        .filter(|space| seen.insert(*space))
        .map(str::to_owned)
        .collect();
    verify_members_access_owned(state, ordered_spaces, user_did)
}

async fn verify_members_access_owned(
    state: &AppState,
    ordered_spaces: Vec<String>,
    user_did: &str,
) -> Result<Vec<(String, MemberAccessOutcome)>, AppError> {
    if ordered_spaces.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Load Circle metadata, cache metadata, and viewer membership in one query.
    let rows: Vec<SpaceAccessRow> = sqlx::query_as(
        r#"
        SELECT
            c.space_uri,
            c.deleted_at,
            c.app_access_granted,
            c.access_epoch,
            c.authority_did,
            meta.last_refreshed_at,
            meta.access_epoch AS meta_access_epoch,
            meta.app_access_granted AS meta_app_access_granted,
            (m.member_did IS NOT NULL) AS viewer_can_read
        FROM circles c
        LEFT JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri
        LEFT JOIN circle_member_cache m
            ON m.space_uri = c.space_uri
           AND m.member_did = $2
           AND m.can_read = true
        WHERE c.space_uri = ANY($1)
        "#,
    )
    .bind(&ordered_spaces)
    .bind(user_did)
    .fetch_all(&state.db)
    .await
    .map_err(AppError::Database)?;

    let rows_by_space: HashMap<String, SpaceAccessRow> = rows
        .into_iter()
        .map(|row| (row.space_uri.clone(), row))
        .collect();

    for space_uri in &ordered_spaces {
        let Some(row) = rows_by_space.get(space_uri) else {
            return Err(AppError::NotFound("Circle not found".into()));
        };
        if row.deleted_at.is_some() || !row.app_access_granted {
            return Err(AppError::AccessRemoved(
                "Circle deleted or allowedApps revoked".into(),
            ));
        }
    }

    // 2. Verify relay health, viewer account, and all distinct authority accounts once.
    {
        let account_dids = std::iter::once(user_did).chain(
            ordered_spaces
                .iter()
                .map(|space_uri| rows_by_space[space_uri].authority_did.as_str()),
        );
        ensure_active_accounts(state, account_dids)
    }
    .await?;

    // 3. Evaluate cache freshness for each Space, schedule soft-stale background
    //    refreshes once, and collect hard-stale/missing/cache-denied Spaces.
    let now = Utc::now();
    let mut outcomes: HashMap<String, MemberAccessOutcome> =
        HashMap::with_capacity(ordered_spaces.len());
    let mut soft_stale = Vec::new();
    let mut needs_refresh = Vec::new();

    for space_uri in &ordered_spaces {
        let row = &rows_by_space[space_uri];
        let is_authority = user_did == row.authority_did;
        let cache_age = match (
            row.last_refreshed_at,
            row.meta_access_epoch,
            row.meta_app_access_granted,
        ) {
            (Some(refreshed_at), Some(meta_epoch), Some(true))
                if meta_epoch == row.access_epoch =>
            {
                Some(now.signed_duration_since(refreshed_at).num_seconds())
            }
            _ => None,
        };
        let is_fresh = cache_age.is_some_and(|age| age < MEMBER_CACHE_HARD_TTL_SECS);
        if cache_age.is_some_and(|age| {
            (MEMBER_CACHE_SOFT_TTL_SECS..MEMBER_CACHE_HARD_TTL_SECS).contains(&age)
        }) {
            soft_stale.push(space_uri.clone());
        }

        if is_fresh && (is_authority || row.viewer_can_read) {
            outcomes.insert(space_uri.clone(), MemberAccessOutcome::Authorized);
        } else {
            needs_refresh.push((space_uri.clone(), is_authority));
        }
    }

    if !soft_stale.is_empty() {
        spawn_background_refreshes(state, soft_stale);
    }

    if !needs_refresh.is_empty() {
        let refreshed: Vec<(String, MemberAccessOutcome)> =
            futures_util::stream::iter(needs_refresh)
                .map(|(space_uri, is_authority)| async move {
                    let outcome =
                        match refresh_member_cache_unless_backing_off(state, &space_uri).await {
                            Ok(members) => {
                                if is_authority || members.iter().any(|m| m == user_did) {
                                    MemberAccessOutcome::Authorized
                                } else {
                                    MemberAccessOutcome::DeniedNotMember
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    space = %space_fingerprint(&space_uri),
                                    "Member cache refresh failed, denying access as indeterminate"
                                );
                                MemberAccessOutcome::IndeterminateDenied
                            }
                        };
                    (space_uri, outcome)
                })
                .buffered(MAX_CONCURRENT_REFRESHES)
                .collect()
                .await;
        outcomes.extend(refreshed);
    }

    Ok(ordered_spaces
        .into_iter()
        .map(|space_uri| {
            let outcome = outcomes
                .remove(&space_uri)
                .unwrap_or(MemberAccessOutcome::IndeterminateDenied);
            (space_uri, outcome)
        })
        .collect())
}

/// Batched equivalent of [`check_member_access`]: verifies `user_did` has read
/// access to every distinct Space in `space_uris` with identical fail-closed
/// error mapping (`NotFound`, `AccessRemoved`, `Forbidden`, `ServiceUnavailable`).
pub fn check_members_access<'a, I>(
    state: &'a AppState,
    space_uris: I,
    user_did: &'a str,
) -> impl std::future::Future<Output = Result<(), AppError>> + Send + 'a
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen = std::collections::HashSet::new();
    let ordered_spaces: Vec<String> = space_uris
        .into_iter()
        .filter(|space| seen.insert(*space))
        .map(str::to_owned)
        .collect();
    async move {
        for (_, outcome) in verify_members_access_owned(state, ordered_spaces, user_did).await? {
            match outcome {
                MemberAccessOutcome::Authorized => {}
                MemberAccessOutcome::DeniedNotMember => {
                    return Err(AppError::AccessRemoved(
                        "Not authorized: user is not on the Circle member list".into(),
                    ));
                }
                MemberAccessOutcome::IndeterminateDenied => {
                    return Err(AppError::Forbidden(
                        "Unable to establish membership: member list unreadable from upstream"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Most Circles a former member's single listing request revalidates.
/// The rest wait for later requests (least recently checked first).
pub const MAX_FORMER_MEMBER_REVALIDATIONS_PER_REQUEST: i64 = 5;

/// Revalidates any candidate spaces for a user where the member cache is stale (> 30s).
/// For each stale space, attempts to refresh the member cache from the owner's PDS.
/// Unreadable spaces remain stale and thus excluded by the freshness gate (fail-closed).
///
/// Candidates are the user's own Circles, Circles whose cached member list
/// includes the user (whatever their read flag), and, capped per request,
/// Circles a refresh dropped the user from. The host sends no membership
/// notification, so this is how a re-added member's own listing finds a quiet
/// Circle again. A user who was never on a member list causes no refresh.
///
/// Spaces whose list is missing, past the hard bound or from an older access
/// epoch, and claimed former-member Circles, are refreshed before returning
/// (several at once, see [`MAX_CONCURRENT_REFRESHES`]); merely soft-stale ones
/// are refreshed in the background and keep being served meanwhile.
pub async fn revalidate_stale_member_spaces(
    state: &AppState,
    user_did: &str,
) -> Result<(), AppError> {
    let stale_rows: Vec<(String, bool)> = sqlx::query_as(
        r#"
        SELECT DISTINCT c.space_uri,
               (meta.last_refreshed_at IS NULL
                OR meta.last_refreshed_at <= now() - INTERVAL '120 seconds'
                OR meta.access_epoch <> c.access_epoch) AS must_block
        FROM circles c
        LEFT JOIN circle_member_cache m ON m.space_uri = c.space_uri AND m.member_did = $1
        LEFT JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri
        WHERE c.deleted_at IS NULL
          AND (c.authority_did = $1 OR m.member_did IS NOT NULL)
          AND (meta.last_refreshed_at IS NULL OR meta.last_refreshed_at <= now() - INTERVAL '30 seconds')
        "#,
    )
    .bind(user_did)
    .fetch_all(&state.db)
    .await
    .map_err(AppError::Database)?;

    // Claim the least recently checked former-member Circles, at most once
    // per 30 s each, so a Circle whose host keeps failing cannot hold the cap.
    let former_spaces: Vec<String> = sqlx::query_scalar(
        r#"
        WITH picked AS (
            SELECT f.space_uri
            FROM circle_former_members f
            JOIN circles c ON c.space_uri = f.space_uri
            LEFT JOIN circle_member_cache_meta meta ON meta.space_uri = f.space_uri
            WHERE f.member_did = $1
              AND c.deleted_at IS NULL
              AND (meta.last_refreshed_at IS NULL OR meta.last_refreshed_at <= now() - INTERVAL '30 seconds')
              AND (f.last_checked_at IS NULL OR f.last_checked_at <= now() - INTERVAL '30 seconds')
            ORDER BY f.last_checked_at ASC NULLS FIRST, f.space_uri ASC
            LIMIT $2
            FOR UPDATE OF f SKIP LOCKED
        )
        UPDATE circle_former_members f
        SET last_checked_at = now()
        FROM picked
        WHERE f.space_uri = picked.space_uri AND f.member_did = $1
        RETURNING f.space_uri
        "#,
    )
    .bind(user_did)
    .bind(MAX_FORMER_MEMBER_REVALIDATIONS_PER_REQUEST)
    .fetch_all(&state.db)
    .await
    .map_err(AppError::Database)?;

    let mut blocking = Vec::new();
    let mut background = Vec::new();
    for (space_uri, must_block) in stale_rows {
        if must_block {
            blocking.push(space_uri);
        } else {
            background.push(space_uri);
        }
    }
    // Former-member Circles are hidden until refreshed, so a re-added member's
    // own request waits for them (at most MAX_FORMER_MEMBER_REVALIDATIONS_PER_REQUEST).
    // The DB claim above already paces these (once per 30 s each), so they
    // skip the in-memory failure backoff.
    let mut blocking: Vec<(String, bool)> = blocking.into_iter().map(|s| (s, true)).collect();
    for space_uri in former_spaces {
        background.retain(|s| s != &space_uri);
        blocking.retain(|(s, _)| s != &space_uri);
        blocking.push((space_uri, false));
    }

    spawn_background_refreshes(state, background);
    // Errors are not fatal here: an unreadable Space stays past the hard bound
    // and the listing's freshness gate leaves it out (fail-closed).
    futures_util::stream::iter(blocking)
        .for_each_concurrent(
            MAX_CONCURRENT_REFRESHES,
            |(space_uri, respect_backoff)| async move {
                let _ = if respect_backoff {
                    refresh_member_cache_unless_backing_off(state, &space_uri).await
                } else {
                    refresh_member_cache(state, &space_uri).await
                };
            },
        )
        .await;

    Ok(())
}

/// Refreshes `space_uris` on a detached task, skipping any already refreshing
/// or backing off after a failure.
pub fn spawn_background_refreshes(state: &AppState, space_uris: Vec<String>) {
    let space_uris: Vec<String> = space_uris
        .into_iter()
        .filter(|s| !state.member_refresh.in_flight(s) && !state.member_refresh.backing_off(s))
        .collect();
    if space_uris.is_empty() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let state = &state;
        futures_util::stream::iter(space_uris)
            .for_each_concurrent(MAX_CONCURRENT_REFRESHES, |space_uri| async move {
                if let Err(e) = refresh_member_cache(state, &space_uri).await {
                    tracing::debug!(error = %e, space = %space_fingerprint(&space_uri), "background member refresh failed");
                }
            })
            .await;
    });
}

/// Request-driven refresh: fails fast while a recent refresh of this Space failed.
pub async fn refresh_member_cache_unless_backing_off(
    state: &AppState,
    space_uri: &str,
) -> Result<Vec<String>, AppError> {
    if state.member_refresh.backing_off(space_uri) {
        return Err(AppError::Forbidden(
            "Member list refresh failed recently; retrying later".into(),
        ));
    }
    refresh_member_cache(state, space_uri).await
}

/// Refreshes the member list cache from the owner's PDS. Concurrent callers
/// for one Space share a single upstream refresh (see [`crate::member_refresh`]).
pub async fn refresh_member_cache(
    state: &AppState,
    space_uri: &str,
) -> Result<Vec<String>, AppError> {
    state
        .member_refresh
        .run(space_uri, || {
            refresh_member_cache_uncoalesced(state, space_uri)
        })
        .await
}

/// Refreshes the member list cache by calling com.atproto.memberspace.listMembers on the owner's PDS.
async fn refresh_member_cache_uncoalesced(
    state: &AppState,
    space_uri: &str,
) -> Result<Vec<String>, AppError> {
    // 1. Verify allowedApps with get_space on the owner's PDS before updating any cache
    let space_config = match state.space_client.get_space(space_uri).await {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::warn!(error = %e, "get_space failed during refresh_member_cache, denying non-destructively");
            return Err(AppError::Forbidden(format!(
                "Unable to verify allowedApps: {e}"
            )));
        }
    };
    let expected_client_id = &state.oauth_service.client_id;
    if space_config
        .app_access
        .is_explicit_revocation(expected_client_id)
    {
        tracing::warn!(space_uri = %space_uri, "Space allowedApps explicitly omits client_id, revoking");
        let mut revoke_res =
            crate::purge::revoke_app_access(&state.db, &state.credential_store, space_uri).await;
        if revoke_res.is_err() {
            // Immediate retry for durability
            revoke_res =
                crate::purge::revoke_app_access(&state.db, &state.credential_store, space_uri)
                    .await;
        }
        // Guarantee in-memory credential removal regardless of DB outcome
        state.credential_store.remove(space_uri).await;

        if let Err(e) = revoke_res {
            tracing::error!(error = %e, space_uri = %space_uri, "Failed to revoke app access and purge circle data; writing durable invalidation marker");
            let _ = sqlx::query(
                "UPDATE circles SET app_access_granted = false, deleted_at = COALESCE(deleted_at, now()), access_epoch = access_epoch + 1, display_name = 'Circle', circle_id = '', created_at = COALESCE(deleted_at, now()) WHERE space_uri = $1",
            )
            .bind(space_uri)
            .execute(&state.db)
            .await;
            let _ = sqlx::query(
                "UPDATE circle_member_cache_meta SET app_access_granted = false, member_count = 0, last_refreshed_at = now() WHERE space_uri = $1",
            )
            .bind(space_uri)
            .execute(&state.db)
            .await;
        }
        return Err(AppError::Forbidden("Space allowedApps revoked".into()));
    } else if !space_config.app_access.grants_access(expected_client_id) {
        tracing::warn!(space_uri = %space_uri, "Space allowedApps policy does not grant access, denying without purge");
        return Err(AppError::Forbidden(
            "Space allowedApps policy denies access".into(),
        ));
    }

    // Fail closed if the policy is unrecognized or unsupported (only a
    // non-public memberspace is)
    if !space_config.read_policy.is_supported() || !space_config.write_policy.is_supported() {
        tracing::warn!(
            space_uri = %space_uri,
            read_policy = ?space_config.read_policy,
            write_policy = ?space_config.write_policy,
            "Space policy is unrecognized or unsupported, failing closed"
        );
        return Err(AppError::Forbidden(
            "Space policy is unrecognized or unsupported".into(),
        ));
    }
    // Check if the circle is deleted or allowedApps is not granted in the circles table
    let circle_row: Option<(bool, Option<DateTime<Utc>>, i64)> = sqlx::query_as(
        "SELECT app_access_granted, deleted_at, access_epoch FROM circles WHERE space_uri = $1",
    )
    .bind(space_uri)
    .fetch_optional(&state.db)
    .await
    .map_err(AppError::Database)?;

    let (app_access_granted, is_deleted, current_epoch) = match circle_row {
        Some((granted, deleted, epoch)) => (granted, deleted.is_some(), epoch),
        None => return Err(AppError::NotFound("Circle not found".into())),
    };

    if !app_access_granted || is_deleted {
        return Err(AppError::Forbidden(
            "Circle is inactive or allowedApps revoked".into(),
        ));
    }

    // Keep the Space's declared type current; it decides plaintext vs encrypted validation.
    sqlx::query(
        "UPDATE circles SET space_type = $2 WHERE space_uri = $1 AND space_type IS DISTINCT FROM $2",
    )
    .bind(space_uri)
    .bind(&space_config.space_type)
    .execute(&state.db)
    .await
    .map_err(AppError::Database)?;

    let members = state
        .space_client
        .list_members(space_uri)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, space_uri = %space_uri, "Failed to fetch member list from PDS during refresh");
            match e {
                AppError::Unauthorized(_) => e,
                _ => AppError::Forbidden(format!("Unable to fetch member list from PDS: {e}")),
            }
        })?;

    let mut tx = state.db.begin().await.map_err(AppError::Database)?;

    // Fetch existing cached members to detect membership mutations
    let existing_members: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT member_did, can_read, can_write FROM circle_member_cache WHERE space_uri = $1",
    )
    .bind(space_uri)
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    let listed_dids: Vec<String> = members.iter().map(|m| m.did.clone()).collect();
    let listed: std::collections::HashSet<&str> = listed_dids.iter().map(String::as_str).collect();
    let dropped_dids: Vec<String> = existing_members
        .iter()
        .filter(|(did, _, _)| !listed.contains(did.as_str()))
        .map(|(did, _, _)| did.clone())
        .collect();

    let existing_set: std::collections::HashSet<(String, bool, bool)> =
        existing_members.into_iter().collect();
    let new_set: std::collections::HashSet<(String, bool, bool)> = members
        .iter()
        .map(|m| (m.did.clone(), m.read, m.write))
        .collect();

    let membership_changed = existing_set != new_set;
    let target_epoch = if membership_changed {
        let (new_epoch,): (i64,) = sqlx::query_as(
            r#"
            UPDATE circles
            SET access_epoch = access_epoch + 1
            WHERE space_uri = $1
            RETURNING access_epoch
            "#,
        )
        .bind(space_uri)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::Database)?;
        new_epoch
    } else {
        current_epoch
    };

    // An unchanged list needs no rewrite; the meta row below still records
    // the successful refresh.
    if membership_changed {
        sqlx::query("DELETE FROM circle_member_cache WHERE space_uri = $1")
            .bind(space_uri)
            .execute(&mut *tx)
            .await
            .map_err(AppError::Database)?;

        let reads: Vec<bool> = members.iter().map(|m| m.read).collect();
        let writes: Vec<bool> = members.iter().map(|m| m.write).collect();
        sqlx::query(
            r#"
            INSERT INTO circle_member_cache (space_uri, member_did, can_read, can_write, cached_at)
            SELECT DISTINCT ON (u.did) $1, u.did, u.can_read, u.can_write, now()
            FROM unnest($2::text[], $3::bool[], $4::bool[]) WITH ORDINALITY AS u(did, can_read, can_write, ord)
            ORDER BY u.did, u.ord DESC
            ON CONFLICT (space_uri, member_did) DO UPDATE SET can_read = EXCLUDED.can_read, can_write = EXCLUDED.can_write, cached_at = now()
            "#,
        )
        .bind(space_uri)
        .bind(&listed_dids)
        .bind(&reads)
        .bind(&writes)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    }

    // Remember who was dropped so their own listings can find the Circle again
    // if they are re-added (see revalidate_stale_member_spaces); forget anyone
    // the host lists again.
    sqlx::query("DELETE FROM circle_former_members WHERE space_uri = $1 AND member_did = ANY($2)")
        .bind(space_uri)
        .bind(&listed_dids)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    if !dropped_dids.is_empty() {
        sqlx::query(
            r#"
            INSERT INTO circle_former_members (space_uri, member_did, removed_at)
            SELECT $1, dropped.did, now() FROM unnest($2::text[]) AS dropped(did)
            ON CONFLICT (space_uri, member_did) DO UPDATE SET removed_at = EXCLUDED.removed_at
            "#,
        )
        .bind(space_uri)
        .bind(&dropped_dids)
        .execute(&mut *tx)
        .await
        .map_err(AppError::Database)?;
    }

    let reading_members: Vec<String> = members
        .iter()
        .filter(|m| m.read)
        .map(|m| m.did.clone())
        .collect();
    sqlx::query(
        r#"
        INSERT INTO circle_member_cache_meta (space_uri, last_refreshed_at, member_count, access_epoch, app_access_granted, generation)
        VALUES ($1, now(), $2, $3, true, 1)
        ON CONFLICT (space_uri) DO UPDATE
        SET last_refreshed_at = now(), member_count = EXCLUDED.member_count, access_epoch = EXCLUDED.access_epoch, app_access_granted = true, generation = circle_member_cache_meta.generation + 1
        "#,
    )
    .bind(space_uri)
    .bind(reading_members.len() as i32)
    .bind(target_epoch)
    .execute(&mut *tx)
    .await
    .map_err(AppError::Database)?;

    tx.commit().await.map_err(AppError::Database)?;

    Ok(reading_members)
}

pub async fn get_cached_member_count(
    pool: &PgPool,
    space_uri: &str,
) -> Result<Option<i64>, AppError> {
    let row: Option<(i32,)> =
        sqlx::query_as("SELECT member_count FROM circle_member_cache_meta WHERE space_uri = $1")
            .bind(space_uri)
            .fetch_optional(pool)
            .await
            .map_err(AppError::Database)?;

    Ok(row.map(|(count,)| count as i64))
}
/// Computes an opaque, truncated SHA-256 fingerprint for a Space URI for safe operational logging.
pub fn space_fingerprint(space_uri: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(space_uri.as_bytes());
    let hex_part: String = hash[..6].iter().map(|b| format!("{:02x}", b)).collect();
    format!("space_{hex_part}")
}

/// Activation has already confirmed through the owner's getSpace that the Space
/// exists. A Nov-12 authority refuses a user its policy does not authorize with
/// `SpaceNotFound`, and checks `allowedApps` only after the user, so a
/// `SpaceNotFound` from the credential exchange here is a refusal. It keeps the
/// `Forbidden` answer that `AccountNotAuthorized` and `AppNotAuthorized` produce.
fn activation_credential_error(e: AppError) -> AppError {
    match e {
        AppError::NotFound(code) if code == "SpaceNotFound" => AppError::Forbidden(
            "Space credential refused (SpaceNotFound): the Space policy does not authorize this caller or app".into(),
        ),
        other => other,
    }
}

/// Activates a Circle by verifying Space on PDS and returning defs#circleSummary.
pub async fn activate_circle(
    state: &AppState,
    user_did: &str,
    space_uri: &str,
) -> Result<CircleSummary, AppError> {
    // Strict: a request param must already be in the `at:space/{did}/...` form.
    if !space_uri.starts_with(crate::feed::SPACE_URI_PREFIX) {
        return Err(AppError::InvalidRequest(
            "Invalid Space URI: expected at:space/{did}/{type}/{skey}".into(),
        ));
    }
    let authority_did = extract_authority_did(space_uri)?;

    ensure_active_account(state, user_did).await?;
    ensure_active_account(state, &authority_did).await?;
    let retired: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM circles WHERE space_uri=$1 AND deleted_at IS NOT NULL)",
    )
    .bind(space_uri)
    .fetch_one(&state.db)
    .await?;
    if retired {
        // Deliberate adoption cannot reuse a retired credential or projection.
        crate::purge::delete_space(&state.db, &state.credential_store, space_uri)
            .await
            .map_err(|e| AppError::Internal(format!("Unable to reset retired Circle: {e}")))?;
    }

    // 1. Independent verification via get_space on the owner's PDS
    let space_config = state.space_client.get_space(space_uri).await.map_err(|e| {
        tracing::warn!(error = %e, "get_space failed on PDS");
        e
    })?;

    // Verify allowedApps names this AppView's client_id
    let expected_client_id = &state.oauth_service.client_id;
    if !space_config.app_access.grants_access(expected_client_id) {
        return Err(AppError::Forbidden(
            "Space allowedApps does not authorize this Circle AppView client_id".into(),
        ));
    }

    // Verify the policy is supported (fail closed on malformed/unrecognized policy)
    if !space_config.read_policy.is_supported() || !space_config.write_policy.is_supported() {
        tracing::warn!(
            space_uri = %space_uri,
            read_policy = ?space_config.read_policy,
            write_policy = ?space_config.write_policy,
            "Space policy is unrecognized or unsupported during activation, failing closed"
        );
        return Err(AppError::Forbidden(
            "Space policy is unrecognized or unsupported".into(),
        ));
    }
    // 2. Authorize the caller against the PDS member list WITHOUT writing yet.
    // `circle_member_cache` has a foreign key onto `circles`, so the cache can
    // only be persisted after the circle row exists (step 4). Authorization
    // still happens first: no row is created for a caller who is not a member.
    let members = state
        .space_client
        .member_dids(space_uri)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "Failed to fetch member DIDs from PDS");
            match e {
                AppError::Unauthorized(_) => e,
                _ => AppError::Forbidden(format!("Unable to fetch member list from PDS: {e}")),
            }
        })?;
    if !members.iter().any(|m| m == user_did) && user_did != authority_did {
        return Err(AppError::Forbidden(
            "Caller is not a member or authority of this Space".into(),
        ));
    }

    let registration_existed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM circle_space_notify_tokens WHERE space_uri = $1)",
    )
    .bind(space_uri)
    .fetch_one(&state.db)
    .await?;
    let result: Result<CircleSummary, AppError> = async {
    // 3. Acquire a Space credential under the calling user's OAuth session first.
    let cred = ensure_space_credential(state, space_uri, Some(user_did)).await.map_err(|e| {
        tracing::warn!(error = %e, space_uri = %space_uri, "Failed to acquire space credential during activation");
        activation_credential_error(e)
    })?;

    // 4. Fetch and parse the authority's repo IN MEMORY to discover and validate
    // the blue.catbird.circle.metadata record before persisting the circles row.
    let authority_doc = state
        .did_resolver
        .resolve(&authority_did)
        .await
        .map_err(|e| match e {
            AuthReason::SsrfBlocked => AppError::Unauthorized(AuthReason::SsrfBlocked),
            other => AppError::Internal(format!(
                "Failed to resolve DID document for {authority_did}: {other}"
            )),
        })?;
    let (repo_service_endpoint, _) = resolve_pds_endpoint(&authority_doc, &authority_did)?;
    let car_bytes = match state
        .space_client
        .get_repo(
            &repo_service_endpoint,
            space_uri,
            &authority_did,
            None,
            &cred.token,
            &cred.signing_key,
        )
        .await
    {
        Ok(bytes) => bytes,
        Err(e) => {
            evict_rejected_credential(&state.credential_store, space_uri, &cred.token, &e).await;
            tracing::warn!(error = %e, space_uri = %space_uri, "Failed to fetch authority repo during activation");
            return Err(AppError::Internal(format!(
                "Could not read the Space: repo fetch failed ({e})"
            )));
        }
    };

    let snapshot = crate::space_star::parse_repo_star(&car_bytes, space_uri, &authority_did)?;
    let records = snapshot.records;

    let meta_records: Vec<_> = records
        .into_iter()
        .filter(|(col, _, _, _)| col == "blue.catbird.circle.metadata")
        .collect();

    if meta_records.is_empty() {
        return Err(AppError::InvalidRequest(
            "Space is not eligible: blue.catbird.circle.metadata record is absent".into(),
        ));
    }

    let mut parsed_meta = Vec::new();
    for (_col, _rkey, _cid, val) in meta_records {
        let circle_id = val
            .get("circleId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::InvalidRequest("Missing circleId in metadata record".into()))?
            .to_string();
        let name = val
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.chars().count() <= 64)
            .unwrap_or("Circle")
            .to_string();
        let created_at = val
            .get("createdAt")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<DateTime<Utc>>().ok())
            .unwrap_or_else(Utc::now);
        parsed_meta.push((circle_id, name, created_at));
    }
    parsed_meta.sort_by_key(|(_, _, created_at)| *created_at);
    let (circle_id, display_name, created_at) = parsed_meta.pop().unwrap();

    // 5. INSERT the circles parent row. Reviving a tombstone (revoked or
    // deleted, whose created_at was scrubbed) takes the metadata record's
    // createdAt, as for a new Circle; an active row keeps its created_at.
    sqlx::query(
        r#"
        INSERT INTO circles (space_uri, circle_id, authority_did, display_name, created_at, deleted_at, app_access_granted, app_access_revoked_at, access_epoch, space_type)
        VALUES ($1, $2, $3, $4, $5, NULL, true, NULL, 1, $6)
        ON CONFLICT (space_uri) DO UPDATE
        SET circle_id = EXCLUDED.circle_id,
            authority_did = EXCLUDED.authority_did,
            display_name = EXCLUDED.display_name,
            space_type = EXCLUDED.space_type,
            created_at = CASE WHEN circles.deleted_at IS NULL THEN circles.created_at ELSE EXCLUDED.created_at END,
            deleted_at = NULL,
            app_access_granted = true,
            app_access_revoked_at = NULL,
            access_epoch = circles.access_epoch + 1
        "#,
    )
    .bind(space_uri)
    .bind(&circle_id)
    .bind(&authority_did)
    .bind(&display_name)
    .bind(created_at)
    .bind(&space_config.space_type)
    .execute(&state.db)
    .await
    .map_err(AppError::Database)?;
    // 6. Now that the circle row exists, persist the member cache before syncing repo records
    // so notification triggers correctly detect active members.
    let members = refresh_member_cache(state, space_uri).await?;

    // 7. Sync the repo so children (circle_records, etc.) have their FK parent and notifications are generated.
    let sync_engine = crate::sync::SyncEngine::new(state);
    if let Err(e) = sync_engine.sync_repo(space_uri, &authority_did).await {
        tracing::warn!(error = %e, space_uri = %space_uri, "Space repo sync failed during activation");
    }

    let circle_tid =
        petrel_core::Tid::parse(&circle_id)
            .map_err(|e| AppError::Internal(format!("Invalid circle TID: {e}")))?;

    let space_ref =
        petrel_core::SpaceRef::parse(space_uri)
            .map_err(|e| AppError::Internal(format!("Invalid space URI: {e}")))?;

    let owner_did =
        petrel_core::Did::parse(&authority_did)
            .map_err(|e| AppError::Internal(format!("Invalid owner DID: {e}")))?;

        Ok(CircleSummary {
            circle_id: circle_tid,
            uri: space_ref,
            name: String::from(&display_name),
            owner: owner_did,
            member_count: Some(members.len() as i64),
            muted: Some(false),
            latest_key_version: crate::feed::summary_key_version(&state.db, space_uri).await?,
            extra_data: None,
        })
    }
    .await;
    if result.is_err() && !registration_existed {
        sqlx::query(
            "DELETE FROM circle_space_notify_tokens r \
             WHERE r.space_uri = $1 \
               AND NOT EXISTS ( \
                   SELECT 1 FROM circles c \
                   WHERE c.space_uri = r.space_uri AND c.deleted_at IS NULL \
               )",
        )
        .bind(space_uri)
        .execute(&state.db)
        .await?;
    }
    result
}
/// Ensure an active Space credential is available in the CredentialStore for the given space_uri.
///
/// If already cached and valid, returns it immediately.
/// Otherwise, selects an active OAuth session (preferred_user_did, or a space member with an active session,
/// or the space authority), obtains a delegation token from the user's PDS, signs a client attestation,
/// exchanges for a space credential with the Space host, and inserts it into the credential store.
pub async fn ensure_space_credential(
    state: &AppState,
    space_uri: &str,
    preferred_user_did: Option<&str>,
) -> Result<ActiveSpaceCredential, AppError> {
    if let Some(cred) = state.credential_store.get(space_uri).await {
        return Ok(cred);
    }

    let _lock_guard = state.space_locks.acquire(space_uri).await;
    let notify_endpoint = state.config.notify_endpoint();

    ensure_space_credential_from_parts(
        &state.db,
        &state.space_client,
        &state.credential_store,
        &state.did_resolver,
        &state.oauth_service,
        &state.http_client,
        space_uri,
        Some(notify_endpoint),
        preferred_user_did,
    )
    .await
}

/// [`ensure_space_credential`] for a request handler. A failed acquisition is
/// remembered for [`FAILED_ACQUISITION_RETRY_DELAY`]; until then requests for
/// that space fail at once instead of each minting a delegation token and
/// calling a space host that is refusing the exchange. The failure is noted
/// under the per-space lock, so requests queued behind it see it too.
pub async fn ensure_space_credential_for_request(
    state: &AppState,
    space_uri: &str,
    preferred_user_did: Option<&str>,
) -> Result<ActiveSpaceCredential, AppError> {
    let recently_failed =
        || AppError::NotFound("Space credential acquisition failed recently".into());
    if let Some(cred) = state.credential_store.get(space_uri).await {
        return Ok(cred);
    }
    if state
        .credential_store
        .acquisition_failed_recently(space_uri)
        .await
    {
        return Err(recently_failed());
    }

    let _lock_guard = state.space_locks.acquire(space_uri).await;
    let notify_endpoint = state.config.notify_endpoint();
    // Another request may have acquired, or failed to acquire, while this one waited.
    if state
        .credential_store
        .acquisition_failed_recently(space_uri)
        .await
    {
        return Err(recently_failed());
    }
    let result = ensure_space_credential_from_parts(
        &state.db,
        &state.space_client,
        &state.credential_store,
        &state.did_resolver,
        &state.oauth_service,
        &state.http_client,
        space_uri,
        Some(notify_endpoint),
        preferred_user_did,
    )
    .await;
    if result.is_err() {
        state
            .credential_store
            .note_failed_acquisition(space_uri)
            .await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub async fn ensure_space_credential_from_parts(
    db: &PgPool,
    space_client: &crate::space_client::SpaceClient,
    credential_store: &CredentialStore,
    did_resolver: &crate::auth::DidResolver,
    oauth_service: &crate::oauth::OAuthService,
    http_client: &reqwest::Client,
    space_uri: &str,
    notify_endpoint: Option<&str>,
    preferred_user_did: Option<&str>,
) -> Result<ActiveSpaceCredential, AppError> {
    // 1. Return early if credential store already holds an active, unexpired credential
    if let Some(cred) = credential_store.get(space_uri).await {
        return Ok(cred);
    }

    let authority_did = extract_authority_did(space_uri)?;

    // 2. Choose whose OAuth session to act under:
    // - preferred_user_did if we hold a session for them
    // - otherwise a member of that Space for whom we DO hold a session
    //   (intersect circle_member_cache with oauth_service.list_sessions()), any
    //   of them, so that one whose server fails isn't chosen every time
    // - otherwise the Space authority
    let mut acting_user_did: Option<String> = None;

    if let Some(preferred) = preferred_user_did {
        if oauth_service.get_session(preferred).await?.is_some() {
            acting_user_did = Some(preferred.to_string());
        }
    }

    if acting_user_did.is_none() {
        let member_rows: Vec<(String,)> = sqlx::query_as(
            "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 AND can_read = true \
             ORDER BY random()",
        )
        .bind(space_uri)
        .fetch_all(db)
        .await?;

        if !member_rows.is_empty() {
            let sessions = oauth_service.list_sessions().await?;
            for (member_did,) in member_rows {
                if sessions.iter().any(|s| s.user_did == member_did) {
                    acting_user_did = Some(member_did);
                    break;
                }
            }
        }
    }

    if acting_user_did.is_none() && oauth_service.get_session(&authority_did).await?.is_some() {
        acting_user_did = Some(authority_did.clone());
    }

    let user_did = match acting_user_did {
        Some(user_did) => user_did,
        None => {
            let authority_doc =
                did_resolver
                    .resolve(&authority_did)
                    .await
                    .map_err(|e| match e {
                        AuthReason::SsrfBlocked => AppError::Unauthorized(AuthReason::SsrfBlocked),
                        other => AppError::Internal(format!(
                            "Failed to resolve DID document for {authority_did}: {other}"
                        )),
                    })?;
            let (space_host_endpoint, _) =
                resolve_space_host_endpoint(&authority_doc, &authority_did)?;
            match space_client
                .probe_space_status(&space_host_endpoint, space_uri)
                .await
            {
                Err(error) if is_space_deleted(&error) => {
                    purge_deleted_space(db, credential_store, space_uri).await;
                    return Err(error);
                }
                Err(error) => return Err(error),
                Ok(()) => {
                    return Err(AppError::Unauthorized(
                        crate::error::AuthReason::MissingOAuthSession,
                    ))
                }
            }
        }
    };

    // 3. Obtain valid token and DPoP signing key for the chosen user
    let (access_token, dpop_key) = oauth_service
        .get_valid_token(&user_did, http_client)
        .await?;

    // 4. Resolve that user's PDS endpoint from their DID document
    let user_doc = did_resolver.resolve(&user_did).await.map_err(|e| match e {
        AuthReason::SsrfBlocked => AppError::Unauthorized(AuthReason::SsrfBlocked),
        other => AppError::Internal(format!(
            "Failed to resolve DID document for {user_did}: {other}"
        )),
    })?;
    let (user_pds_endpoint, _) = resolve_pds_endpoint(&user_doc, &user_did)?;

    // 5. Step 1: Mint delegation token from user's PDS
    let delegation_token = space_client
        .get_delegation_token(&user_pds_endpoint, space_uri, &access_token, &dpop_key)
        .await?;

    // 6. Resolve space host endpoint and authority DID document
    let authority_doc = did_resolver
        .resolve(&authority_did)
        .await
        .map_err(|e| match e {
            AuthReason::SsrfBlocked => AppError::Unauthorized(AuthReason::SsrfBlocked),
            other => AppError::Internal(format!(
                "Failed to resolve DID document for {authority_did}: {other}"
            )),
        })?;
    let (space_host_endpoint, space_host_service) =
        resolve_space_host_endpoint(&authority_doc, &authority_did)?;

    // 7. Sign the client attestation and authorize sync. Notification
    // registration is part of this exchange and reuses the persisted token on
    // every credential renewal.
    let client_attestation = oauth_service.sign_client_attestation(&space_host_service)?;
    let notify = match notify_endpoint {
        Some(endpoint) => Some(
            crate::notify::get_or_create_registration(
                db,
                &oauth_service.session_encryption_key,
                space_uri,
                endpoint,
            )
            .await?,
        ),
        None => None,
    };
    let exchanged = space_client
        .authorize_space_sync(
            &space_host_endpoint,
            space_uri,
            &delegation_token,
            &client_attestation,
            notify,
            &authority_did,
            &authority_doc,
        )
        .await;
    let exchanged = match exchanged {
        Ok(exchanged) => exchanged,
        Err(e) if is_space_deleted(&e) => {
            purge_deleted_space(db, credential_store, space_uri).await;
            return Err(e);
        }
        Err(e @ AppError::UnsupportedPds(_)) => {
            let profile = space_client
                .describe_space_host(&space_host_endpoint)
                .await
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unavailable".into());
            tracing::warn!(
                space_host = %space_host_endpoint,
                host_profile = %profile,
                "Refusing space host: credential is not bound to an HTTP signature key (cnf.kid)"
            );
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    // Without a registration, nobody waits for a sync up to this revision.
    if notify_endpoint.is_some() {
        crate::notify::note_authorized_revision(db, space_uri, exchanged.space_rev.as_deref())
            .await?;
    }

    let cred = ActiveSpaceCredential {
        token: exchanged.credential,
        signing_key: exchanged.signing_key,
        expires_at: exchanged.expires_at,
    };

    // 8. Store in CredentialStore
    credential_store
        .insert(space_uri.to_string(), cred.clone())
        .await;

    Ok(cred)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{DidDocument, DidResolver, DidService, PublicKeyJwk, VerificationMethod};
    use crate::oauth::{OAuthService, UserOAuthSession};
    use crate::space_client::{MockSpaceHostTransport, SpaceClient};
    use p256::elliptic_curve::rand_core::OsRng;
    use p256::EncodedPoint;
    use std::sync::Arc;
    fn setup_test_key() {
        std::env::set_var(
            "SESSION_ENCRYPTION_KEY",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
    }

    const TEST_SPACE_URI: &str =
        "at:space/did:plc:authority-space-owner/blue.catbird.circle/3k2space1";
    const TEST_USER_DID: &str = "did:plc:alice-member-user";
    const TEST_AUTHORITY_DID: &str = "did:plc:authority-space-owner";
    const TEST_SPACE_HOST: &str = "https://space-host.example.com";
    const TEST_USER_PDS: &str = "https://pds.alice.example.com";

    /// October 22 authority hosting and audience use the account PDS.
    #[test]
    fn authority_host_and_audience_require_the_qualified_pds_service() {
        let legacy = DidDocument {
            id: TEST_AUTHORITY_DID.into(),
            verification_method: vec![],
            service: vec![DidService {
                id: "#atproto_space_host".into(),
                r#type: "AtprotoSpaceHost".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        };
        assert!(resolve_space_host_endpoint(&legacy, TEST_AUTHORITY_DID).is_err());
        for id in [
            "#atproto_pds".to_string(),
            format!("{TEST_AUTHORITY_DID}#atproto_pds"),
        ] {
            let doc = DidDocument {
                id: TEST_AUTHORITY_DID.into(),
                verification_method: vec![],
                service: vec![DidService {
                    id,
                    r#type: "AtprotoPersonalDataServer".into(),
                    service_endpoint: TEST_SPACE_HOST.into(),
                }],
            };
            let (endpoint, service) =
                resolve_space_host_endpoint(&doc, TEST_AUTHORITY_DID).unwrap();
            assert_eq!(endpoint, TEST_SPACE_HOST);
            assert_eq!(service, format!("{TEST_AUTHORITY_DID}#atproto_pds"));
        }
    }

    fn credential(token: &str, expires_in: chrono::Duration) -> ActiveSpaceCredential {
        ActiveSpaceCredential {
            token: token.into(),
            signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
            expires_at: Utc::now() + expires_in,
        }
    }

    /// A 600 s credential is served until it is within the renewal margin of
    /// its own exp, then the caller acquires a fresh one. A credential shorter
    /// than twice the margin is served for the first half of its life.
    #[tokio::test]
    async fn credential_store_renews_within_the_margin_of_actual_expiry() {
        assert_eq!(
            renewal_margin(chrono::Duration::seconds(600)),
            CREDENTIAL_RENEWAL_MARGIN
        );
        assert_eq!(
            renewal_margin(chrono::Duration::seconds(30)),
            chrono::Duration::seconds(15)
        );

        let store = CredentialStore::new();
        let issued = Utc::now();
        let at = |secs: i64| issued + chrono::Duration::seconds(secs);
        let issued_for = |token: &str, secs: i64| ActiveSpaceCredential {
            token: token.into(),
            signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
            expires_at: at(secs),
        };

        store
            .insert_at("space-a".into(), issued_for("fresh", 600), issued)
            .await;
        assert_eq!(store.get_at("space-a", at(0)).await.unwrap().token, "fresh");
        assert!(store.get_at("space-a", at(299)).await.is_some());
        assert!(
            store.get_at("space-a", at(301)).await.is_none(),
            "within five minutes of exp"
        );

        // 55 s credential: the old fixed 60 s margin never served it.
        store
            .insert_at("space-b".into(), issued_for("short", 55), issued)
            .await;
        assert_eq!(store.get_at("space-b", at(0)).await.unwrap().token, "short");
        assert!(store.get_at("space-b", at(27)).await.is_some());
        assert!(store.get_at("space-b", at(28)).await.is_none());

        // Through the public API with the real clock.
        store
            .insert(
                "space-c".into(),
                credential("fresh", chrono::Duration::seconds(600)),
            )
            .await;
        assert_eq!(store.get("space-c").await.unwrap().token, "fresh");

        store
            .insert_at("space-d".into(), issued_for("scheduled", 600), issued)
            .await;
        let two_periods = chrono::Duration::seconds(480);
        assert!(
            !store
                .remove_expiring_within_at("space-d", issued, two_periods)
                .await,
            "exactly 600 seconds remain"
        );
        assert!(
            store
                .remove_expiring_within_at("space-d", at(121), two_periods)
                .await,
            "fewer than two 240-second periods remain"
        );
    }

    #[tokio::test]
    async fn rejected_credentials_are_evicted_and_others_kept() {
        let store = CredentialStore::new();
        for reason in [
            AuthReason::CredentialRevoked,
            AuthReason::BadSpaceSignature,
            AuthReason::BadSpaceAudience,
        ] {
            store
                .insert(
                    "space".into(),
                    credential("c1", chrono::Duration::seconds(600)),
                )
                .await;
            let err = AppError::Unauthorized(reason);
            assert!(evict_rejected_credential(&store, "space", "c1", &err).await);
            assert!(store.get("space").await.is_none(), "{reason:?} evicts");
        }

        // A transient failure keeps the credential.
        store
            .insert(
                "space".into(),
                credential("c1", chrono::Duration::seconds(600)),
            )
            .await;
        let transient = AppError::Internal("Space host getRepo returned status 502".into());
        assert!(!evict_rejected_credential(&store, "space", "c1", &transient).await);
        assert!(store.get("space").await.is_some());

        // A replacement acquired meanwhile is not evicted for the old token.
        store
            .insert(
                "space".into(),
                credential("c2", chrono::Duration::seconds(900)),
            )
            .await;
        let revoked = AppError::Unauthorized(AuthReason::CredentialRevoked);
        assert!(evict_rejected_credential(&store, "space", "c1", &revoked).await);
        assert_eq!(store.get("space").await.unwrap().token, "c2");
    }

    fn register_test_did_doc(
        resolver: &DidResolver,
        did: &str,
        signing_key: &p256::ecdsa::SigningKey,
        services: Vec<DidService>,
    ) {
        let ep = EncodedPoint::from(signing_key.verifying_key());
        let x = URL_SAFE_NO_PAD.encode(ep.x().expect("x"));
        let y = URL_SAFE_NO_PAD.encode(ep.y().expect("y"));
        let jwk = PublicKeyJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x,
            y: Some(y),
            kid: Some(format!("{did}#atproto")),
        };
        let vm = VerificationMethod {
            id: format!("{did}#atproto"),
            r#type: "JsonWebKey2020".into(),
            controller: did.into(),
            public_key_jwk: Some(jwk),
            public_key_multibase: None,
        };
        let doc = DidDocument {
            id: did.into(),
            verification_method: vec![vm],
            service: services,
        };
        resolver.insert_cached(did.into(), doc);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_success_populates_store(pool: PgPool) {
        setup_test_key();
        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_USER_PDS.into(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_authority_signing_key(TEST_AUTHORITY_DID, auth_key.clone());
        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());

        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        // Store active session for user
        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
            auth_server_iss: TEST_USER_PDS.into(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let http_client = reqwest::Client::new();
        let cred = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            Some(TEST_USER_DID),
        )
        .await
        .expect("ensure_space_credential should succeed");

        assert!(!cred.token.is_empty());
        assert!(cred.expires_at > Utc::now());

        // Credential store must now hold the credential
        let cached = credential_store.get(TEST_SPACE_URI).await;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().token, cred.token);

        // Mock transport must have recorded delegation token and credential exchange calls
        let dt_calls = mock_transport.recorded_delegation_token_calls();
        assert_eq!(dt_calls.len(), 1);
        assert_eq!(dt_calls[0].space_uri, TEST_SPACE_URI);

        let cred_calls = mock_transport.recorded_calls();
        assert_eq!(cred_calls.len(), 1);
        assert_eq!(cred_calls[0].request.space, TEST_SPACE_URI);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_cached_does_not_rerun_chain(pool: PgPool) {
        setup_test_key();
        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        // Pre-populate credential store with unexpired credential
        let existing_cred = ActiveSpaceCredential {
            token: "already_cached_token".into(),
            signing_key: p256::ecdsa::SigningKey::random(&mut OsRng),
            expires_at: Utc::now() + chrono::Duration::hours(2),
        };
        credential_store
            .insert(TEST_SPACE_URI.to_string(), existing_cred.clone())
            .await;

        let http_client = reqwest::Client::new();
        let cred = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            Some(TEST_USER_DID),
        )
        .await
        .expect("Cached credential should return without network calls");

        assert_eq!(cred.token, "already_cached_token");
        assert_eq!(mock_transport.recorded_delegation_token_calls().len(), 0);
        assert_eq!(mock_transport.recorded_calls().len(), 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_app_not_authorized_surfaced(pool: PgPool) {
        setup_test_key();
        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_USER_PDS.into(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        // Set AppNotAuthorized error response from authority
        mock_transport.set_credential_response(
            TEST_SPACE_URI,
            Err(serde_json::json!({
                "error": "AppNotAuthorized",
                "message": "Client AppView not permitted to read Space"
            })
            .to_string()),
        );

        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
            auth_server_iss: TEST_USER_PDS.into(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let http_client = reqwest::Client::new();
        let err = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            Some(TEST_USER_DID),
        )
        .await
        .expect_err("Must fail when AppNotAuthorized returned by authority");

        match err {
            AppError::Forbidden(msg) => {
                assert!(
                    msg.contains("AppNotAuthorized"),
                    "Error message must clearly identify AppNotAuthorized, got: {msg}"
                );
            }
            other => panic!(
                "Expected AppError::Forbidden for AppNotAuthorized, got: {:?}",
                other
            ),
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_no_session_probes_host_without_delegation(pool: PgPool) {
        setup_test_key();
        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_credential_response(
            TEST_SPACE_URI,
            Err(serde_json::json!({"error": "AuthRequired"}).to_string()),
        );
        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        let authority_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &authority_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        let err = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &reqwest::Client::new(),
            TEST_SPACE_URI,
            None,
            None,
        )
        .await
        .expect_err("host authorization is still required for a live Space");

        assert!(matches!(
            err,
            AppError::Unauthorized(AuthReason::MissingHeader)
        ));
        let calls = mock_transport.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].request.delegation_token.is_none());
        assert!(calls[0].request.client_attestation.is_none());
        assert!(calls[0].request.notify.is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_db_failure_propagates_database_error(pool: PgPool) {
        setup_test_key();
        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        // Close the pool to force a database error on member cache lookup
        pool.close().await;

        let http_client = reqwest::Client::new();
        let err = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            None,
        )
        .await
        .expect_err("DB failure must propagate as an error");

        match err {
            AppError::Database(_) => {}
            other => panic!(
                "Expected AppError::Database for DB failure, got: {:?}",
                other
            ),
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_did_resolver_failure_surfaces_as_internal(pool: PgPool) {
        setup_test_key();
        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        // Unmocked DID resolver pointing to unreachable endpoint to simulate PLC outage
        let did_resolver = Arc::new(DidResolver::new(
            "http://127.0.0.1:1".into(),
            reqwest::Client::new(),
        ));
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
            auth_server_iss: TEST_USER_PDS.into(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let http_client = reqwest::Client::new();
        let err = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            Some(TEST_USER_DID),
        )
        .await
        .expect_err("DID resolution outage must fail");

        match err {
            AppError::Internal(msg) => {
                assert!(
                    msg.contains("Failed to resolve DID document"),
                    "Error must indicate DID resolution failure as internal error, got: {msg}"
                );
            }
            other => panic!(
                "Expected AppError::Internal for DID resolution outage, got: {:?}",
                other
            ),
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_ensure_space_credential_concurrent_runs_chain_once(pool: PgPool) {
        setup_test_key();
        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_USER_PDS.into(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_authority_signing_key(TEST_AUTHORITY_DID, auth_key.clone());

        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
            auth_server_iss: TEST_USER_PDS.into(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let config = Arc::new(crate::config::Config {
            host: "127.0.0.1".into(),
            port: 3002,
            identity_relay_url: None,
            database_url: "postgres://localhost/postgres".into(),
            service_did: "did:web:circles.catbird.blue#atproto_circles".into(),
            plc_directory_url: "https://plc.directory".into(),
            public_appview_url: "https://public.api.bsky.app".into(),
            circle_media_base_url: url::Url::parse("https://media.catbird.blue").unwrap(),
            appview_base_url: "http://127.0.0.1:3002".into(),
            oauth_key_id: None,
            oauth_signing_key_path: None,
            oauth_signing_key_hex: None,
            push_key_id: "did:web:circles.catbird.blue#atproto_circles".into(),
            push_signing_key_path: None,
            push_signing_key_hex: None,
        });

        let http_client = reqwest::Client::new();
        let profile_hydrator = Arc::new(crate::hydration::ProfileHydrator::new(
            config.public_appview_url.clone(),
            http_client.clone(),
        ));

        let state = AppState {
            config,
            db: pool,
            http_client,
            did_resolver,
            credential_store: credential_store.clone(),
            space_client,
            space_locks: Arc::new(SpaceLockManager::new()),
            member_refresh: Default::default(),
            listing_resume: Default::default(),
            profile_hydrator,
            oauth_service,
            push_client: None,
            story_halves: None,
        };

        // Spawn 5 concurrent tasks requesting the same space credential
        let mut handles = Vec::new();
        for _ in 0..5 {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                ensure_space_credential(&state, TEST_SPACE_URI, Some(TEST_USER_DID)).await
            }));
        }

        for handle in handles {
            let res = handle.await.unwrap();
            assert!(
                res.is_ok(),
                "Concurrent ensure_space_credential must succeed: {:?}",
                res.err()
            );
        }

        // The chain must have run exactly once due to the per-space lock and double-checked caching
        assert_eq!(mock_transport.recorded_delegation_token_calls().len(), 1);
        assert_eq!(mock_transport.recorded_calls().len(), 1);
    }

    /// An AppState over `mock_transport` holding an OAuth session for
    /// TEST_USER_DID, for request-path acquisition tests.
    async fn request_path_state(
        pool: PgPool,
        mock_transport: Arc<MockSpaceHostTransport>,
    ) -> AppState {
        setup_test_key();
        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &p256::ecdsa::SigningKey::random(&mut OsRng),
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_USER_PDS.into(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &p256::ecdsa::SigningKey::random(&mut OsRng),
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            p256::ecdsa::SigningKey::random(&mut OsRng),
            None,
        ));
        oauth_service
            .store_session(UserOAuthSession {
                user_did: TEST_USER_DID.into(),
                access_token: "test_access_token".into(),
                refresh_token: None,
                token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
                auth_server_iss: TEST_USER_PDS.into(),
                expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
                scope: "atproto".into(),
                dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
            })
            .await
            .unwrap();
        let config = Arc::new(crate::config::Config {
            host: "127.0.0.1".into(),
            port: 3002,
            identity_relay_url: None,
            database_url: "postgres://localhost/postgres".into(),
            service_did: "did:web:circles.catbird.blue#atproto_circles".into(),
            plc_directory_url: "https://plc.directory".into(),
            public_appview_url: "https://public.api.bsky.app".into(),
            circle_media_base_url: url::Url::parse("https://media.catbird.blue").unwrap(),
            appview_base_url: "http://127.0.0.1:3002".into(),
            oauth_key_id: None,
            oauth_signing_key_path: None,
            oauth_signing_key_hex: None,
            push_key_id: "did:web:circles.catbird.blue#atproto_circles".into(),
            push_signing_key_path: None,
            push_signing_key_hex: None,
        });
        let http_client = reqwest::Client::new();
        AppState {
            profile_hydrator: Arc::new(crate::hydration::ProfileHydrator::new(
                config.public_appview_url.clone(),
                http_client.clone(),
            )),
            config,
            db: pool,
            http_client,
            did_resolver,
            credential_store: Arc::new(CredentialStore::new()),
            space_client: Arc::new(SpaceClient::with_transport(mock_transport)),
            space_locks: Arc::new(SpaceLockManager::new()),
            member_refresh: Default::default(),
            listing_resume: Default::default(),
            oauth_service,
            push_client: None,
            story_halves: None,
        }
    }

    /// A refused exchange is remembered: concurrent and later requests for the
    /// space do not each mint a delegation token and call the space host, and a
    /// credential acquired elsewhere (the sweep) is served again at once.
    #[sqlx::test(migrations = "./migrations")]
    async fn request_path_acquisition_failure_is_not_rerun_per_request(pool: PgPool) {
        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_credential_response(
            TEST_SPACE_URI,
            Err(serde_json::json!({
                "error": "AppNotAuthorized",
                "message": "Client AppView not permitted to read Space"
            })
            .to_string()),
        );
        let state = request_path_state(pool, mock_transport.clone()).await;

        let mut handles = Vec::new();
        for _ in 0..5 {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                ensure_space_credential_for_request(&state, TEST_SPACE_URI, Some(TEST_USER_DID))
                    .await
            }));
        }
        for handle in handles {
            assert!(handle.await.unwrap().is_err());
        }
        // Positive control: the chain did run, exactly once.
        assert_eq!(mock_transport.recorded_delegation_token_calls().len(), 1);
        assert_eq!(mock_transport.recorded_calls().len(), 1);

        assert!(
            ensure_space_credential_for_request(&state, TEST_SPACE_URI, Some(TEST_USER_DID))
                .await
                .is_err()
        );
        assert_eq!(mock_transport.recorded_delegation_token_calls().len(), 1);
        assert_eq!(mock_transport.recorded_calls().len(), 1);

        // Another space is unaffected by this space's failure.
        assert!(
            !state
                .credential_store
                .acquisition_failed_recently("at:space/did:plc:other/blue.catbird.circle/x")
                .await
        );

        state
            .credential_store
            .insert(
                TEST_SPACE_URI.into(),
                credential("from-sweep", chrono::Duration::seconds(600)),
            )
            .await;
        let served =
            ensure_space_credential_for_request(&state, TEST_SPACE_URI, Some(TEST_USER_DID))
                .await
                .expect("a stored credential is served");
        assert_eq!(served.token, "from-sweep");
        assert!(
            !state
                .credential_store
                .acquisition_failed_recently(TEST_SPACE_URI)
                .await,
            "a stored credential clears the failure"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_sync_lock_with_ensure_space_credential_from_parts_no_deadlock(pool: PgPool) {
        setup_test_key();
        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let did_resolver = Arc::new(DidResolver::new(
            "https://plc.directory".into(),
            reqwest::Client::new(),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_USER_PDS.into(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: TEST_SPACE_HOST.into(),
            }],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_authority_signing_key(TEST_AUTHORITY_DID, auth_key.clone());

        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let space_locks = Arc::new(SpaceLockManager::new());
        let oauth_service = Arc::new(OAuthService::new(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
        ));

        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{TEST_USER_PDS}/oauth/token"),
            auth_server_iss: TEST_USER_PDS.into(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        // Simulate SyncEngine holding the space lock
        let _sync_guard = space_locks.acquire(TEST_SPACE_URI).await;

        let http_client = reqwest::Client::new();
        let cred = ensure_space_credential_from_parts(
            &pool,
            &space_client,
            &credential_store,
            &did_resolver,
            &oauth_service,
            &http_client,
            TEST_SPACE_URI,
            None,
            Some(TEST_USER_DID),
        )
        .await
        .expect("ensure_space_credential_from_parts must succeed while caller holds space lock");

        assert!(!cred.token.is_empty());
    }

    async fn start_mock_pds_tls_server() -> (String, tokio::task::JoinHandle<()>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
                .unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        let rustls_cert = rustls::pki_types::CertificateDer::from(cert_der);
        let rustls_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
        );
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls_cert], rustls_key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pds_endpoint = format!("https://127.0.0.1:{port}");

        let handle = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let Ok(n) = tls_stream.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    if req_str.starts_with("GET /xrpc/com.atproto.space.getSpace") {
                        let req_line = req_str.lines().next().unwrap_or("");
                        let path_and_q = req_line.split_whitespace().nth(1).unwrap_or("");
                        let requested_space = path_and_q
                            .split_once('?')
                            .and_then(|(_, q)| {
                                url::form_urlencoded::parse(q.as_bytes())
                                    .find(|(k, _)| k == "space")
                                    .map(|(_, v)| v.into_owned())
                            })
                            .unwrap_or_else(|| TEST_SPACE_URI.to_string());
                        let body = serde_json::json!({
                            "space": requested_space,
                            "policy": {
                                "$type": "com.atproto.memberspace.policy",
                                "publicRead": false,
                                "publicWrite": false,
                                "allowedApps": ["https://circles.catbird.blue/oauth/client-metadata.json"],
                                "publishPolicy": false,
                                "publishMembers": false
                            }
                        }).to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls_stream.write_all(response.as_bytes()).await;
                    } else if req_str.starts_with("GET /xrpc/com.atproto.memberspace.listMembers") {
                        let body = serde_json::json!({
                            "members": [
                                { "did": TEST_USER_DID, "read": true, "write": true },
                                { "did": TEST_AUTHORITY_DID, "read": true, "write": true }
                            ]
                        })
                        .to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls_stream.write_all(response.as_bytes()).await;
                    }
                });
            }
        });

        (pds_endpoint, handle)
    }

    /// Activation fixture: a mock PDS and space host serving `space_uri`, whose authority
    /// repo holds the Circle metadata record (and an `app.bsky.feed.post` if `with_post`).
    /// Returns the state and the mock PDS endpoint.
    async fn activation_fixture(
        pool: &PgPool,
        space_uri: &str,
        with_post: bool,
    ) -> (AppState, String, tokio::task::JoinHandle<()>) {
        setup_test_key();
        use crate::commit::{LtHash, RepoRecord};
        use crate::test_support::{fixture_commit, fixture_star};

        let (pds_endpoint, _mock_pds_handle) = start_mock_pds_tls_server().await;

        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        let did_resolver = Arc::new(DidResolver::with_transport(
            "https://plc.directory".into(),
            http_client.clone(),
            Arc::new(crate::auth::DefaultDidWebTransport::with_loopback(true)),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: pds_endpoint.clone(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![
                DidService {
                    id: "#atproto_pds".into(),
                    r#type: "AtprotoPersonalDataServer".into(),
                    service_endpoint: pds_endpoint.clone(),
                },
                DidService {
                    id: "#atproto_space_host".into(),
                    r#type: "AtprotoSpaceHost".into(),
                    service_endpoint: TEST_SPACE_HOST.into(),
                },
            ],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_authority_signing_key(TEST_AUTHORITY_DID, auth_key.clone());

        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let oauth_service = Arc::new(OAuthService::with_transport(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
            Arc::new(crate::space_client::DefaultSpaceHostTransport::with_loopback(true)),
        ));

        space_client.set_deps(crate::space_client::SpaceClientDeps {
            http_client: http_client.clone(),
            did_resolver: did_resolver.clone(),
            oauth_service: oauth_service.clone(),
        });

        // Store active sessions for user and authority
        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_user_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{pds_endpoint}/oauth/token"),
            auth_server_iss: pds_endpoint.clone(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let auth_session = UserOAuthSession {
            user_did: TEST_AUTHORITY_DID.into(),
            access_token: "test_auth_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{pds_endpoint}/oauth/token"),
            auth_server_iss: pds_endpoint.clone(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(auth_session).await.unwrap();

        // Build valid CAR containing blue.catbird.circle.metadata and a post
        let meta_json = serde_json::json!({
            "$type": "blue.catbird.circle.metadata",
            "circleId": "3l7aaaaaaaaaa",
            "name": "My Test Circle",
            "createdAt": Utc::now().to_rfc3339()
        });
        let post_json = serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Hello world from circle space!",
            "createdAt": Utc::now().to_rfc3339()
        });

        let rec_meta = RepoRecord {
            collection: "blue.catbird.circle.metadata".into(),
            rkey: "self".into(),
            cid: crate::commit::compute_dagcbor_cid(&meta_json).unwrap(),
            value: meta_json,
        };
        let rec_post = RepoRecord {
            collection: "app.bsky.feed.post".into(),
            rkey: "3l7post222222".into(),
            cid: crate::commit::compute_dagcbor_cid(&post_json).unwrap(),
            value: post_json,
        };

        let mut lthash = LtHash::default();
        lthash.add_entry(
            &format!("{}/{}", rec_meta.collection, rec_meta.rkey),
            &rec_meta.cid,
        );
        let mut records = vec![rec_meta];
        if with_post {
            lthash.add_entry(
                &format!("{}/{}", rec_post.collection, rec_post.rkey),
                &rec_post.cid,
            );
            records.push(rec_post);
        }

        let commit = fixture_commit(
            space_uri,
            TEST_AUTHORITY_DID,
            "3l7rev234567a",
            lthash.state(),
        );

        let car_bytes = fixture_star(&commit, &records).unwrap();
        let key = format!("{space_uri}:{TEST_AUTHORITY_DID}");
        mock_transport.set_get_repo_response(&key, car_bytes.clone());
        mock_transport.set_get_repo_response(space_uri, car_bytes);

        let config = Arc::new(crate::config::Config {
            host: "127.0.0.1".into(),
            port: 3002,
            identity_relay_url: None,
            database_url: "postgres://localhost/postgres".into(),
            service_did: "did:web:circles.catbird.blue#atproto_circles".into(),
            plc_directory_url: "https://plc.directory".into(),
            public_appview_url: "https://public.api.bsky.app".into(),
            circle_media_base_url: url::Url::parse("https://media.catbird.blue").unwrap(),
            appview_base_url: "http://127.0.0.1:3002".into(),
            oauth_key_id: None,
            oauth_signing_key_path: None,
            oauth_signing_key_hex: None,
            push_key_id: "did:web:circles.catbird.blue#atproto_circles".into(),
            push_signing_key_path: None,
            push_signing_key_hex: None,
        });

        let profile_hydrator = Arc::new(crate::hydration::ProfileHydrator::new(
            config.public_appview_url.clone(),
            http_client.clone(),
        ));

        let state = AppState {
            config,
            db: pool.clone(),
            http_client,
            did_resolver,
            credential_store: credential_store.clone(),
            space_client,
            space_locks: Arc::new(SpaceLockManager::new()),
            member_refresh: Default::default(),
            listing_resume: Default::default(),
            profile_hydrator,
            oauth_service,
            push_client: None,
            story_halves: None,
        };

        (state, pds_endpoint, _mock_pds_handle)
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_activate_circle_success_creates_circle_and_synced_records(pool: PgPool) {
        let (state, _pds_endpoint, _mock_pds_handle) =
            activation_fixture(&pool, TEST_SPACE_URI, true).await;

        let summary = activate_circle(&state, TEST_USER_DID, TEST_SPACE_URI)
            .await
            .expect("activate_circle must succeed when metadata is present");

        assert_eq!(summary.circle_id.as_str(), "3l7aaaaaaaaaa");
        assert_eq!(summary.name.as_str(), "My Test Circle");
        assert_eq!(summary.owner.as_str(), TEST_AUTHORITY_DID);
        assert_eq!(summary.member_count, Some(2));

        // Verify circles row is in DB
        let circle_row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT circle_id, display_name, authority_did FROM circles WHERE space_uri = $1",
        )
        .bind(TEST_SPACE_URI)
        .fetch_optional(&pool)
        .await
        .unwrap();

        assert!(circle_row.is_some(), "circles row must exist");
        let (cid, name, auth) = circle_row.unwrap();
        assert_eq!(cid, "3l7aaaaaaaaaa");
        assert_eq!(name, "My Test Circle");
        assert_eq!(auth, TEST_AUTHORITY_DID);

        // Verify circle_records has the post record synced from repo
        let post_record: Option<(String,)> = sqlx::query_as(
            "SELECT rkey FROM circle_records WHERE space_uri = $1 AND collection = 'app.bsky.feed.post'",
        )
        .bind(TEST_SPACE_URI)
        .fetch_optional(&pool)
        .await
        .unwrap();

        assert!(
            post_record.is_some(),
            "Synced post record must exist in circle_records"
        );
        assert_eq!(post_record.unwrap().0, "3l7post222222");

        // Verify circle_member_cache has members
        let member_rows: Vec<(String,)> = sqlx::query_as(
            "SELECT member_did FROM circle_member_cache WHERE space_uri = $1 ORDER BY member_did",
        )
        .bind(TEST_SPACE_URI)
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(member_rows.len(), 2);

        // Activation included a stable endpoint and opaque token in
        // authorizeSpaceSync.
        let registration: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT endpoint, token FROM circle_space_notify_tokens WHERE space_uri = $1",
        )
        .bind(TEST_SPACE_URI)
        .fetch_optional(&pool)
        .await
        .unwrap();
        let (endpoint, token) = registration.expect("activation must configure notifications");
        assert_eq!(endpoint, state.config.appview_base_url);
        assert!(!crate::oauth::decrypt_secret(
            &state.oauth_service.session_encryption_key,
            TEST_SPACE_URI,
            &token,
        )
        .unwrap()
        .is_empty());
    }

    /// Activation persists the Space's declared type: an encrypted Space URI yields
    /// `circles.space_type = blue.catbird.circle.encrypted`.
    #[sqlx::test(migrations = "./migrations")]
    async fn test_activate_circle_persists_encrypted_space_type(pool: PgPool) {
        const ENCRYPTED_SPACE_URI: &str =
            "at:space/did:plc:authority-space-owner/blue.catbird.circle.encrypted/3k2space1";
        let (state, _pds_endpoint, _mock_pds_handle) =
            activation_fixture(&pool, ENCRYPTED_SPACE_URI, false).await;

        activate_circle(&state, TEST_USER_DID, ENCRYPTED_SPACE_URI)
            .await
            .expect("activate_circle must succeed for an encrypted Space");

        let space_type: String =
            sqlx::query_scalar("SELECT space_type FROM circles WHERE space_uri = $1")
                .bind(ENCRYPTED_SPACE_URI)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(space_type, crate::validator::ENCRYPTED_SPACE_TYPE);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn test_activate_circle_ineligible_when_metadata_absent_leaves_no_circle_row(
        pool: PgPool,
    ) {
        setup_test_key();
        use crate::commit::{LtHash, RepoRecord};
        use crate::test_support::{fixture_commit, fixture_star};

        let (pds_endpoint, _mock_pds_handle) = start_mock_pds_tls_server().await;

        let user_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let auth_key = p256::ecdsa::SigningKey::random(&mut OsRng);
        let oauth_key = p256::ecdsa::SigningKey::random(&mut OsRng);

        let http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        let did_resolver = Arc::new(DidResolver::with_transport(
            "https://plc.directory".into(),
            http_client.clone(),
            Arc::new(crate::auth::DefaultDidWebTransport::with_loopback(true)),
        ));
        register_test_did_doc(
            &did_resolver,
            TEST_USER_DID,
            &user_key,
            vec![DidService {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                service_endpoint: pds_endpoint.clone(),
            }],
        );
        register_test_did_doc(
            &did_resolver,
            TEST_AUTHORITY_DID,
            &auth_key,
            vec![
                DidService {
                    id: "#atproto_pds".into(),
                    r#type: "AtprotoPersonalDataServer".into(),
                    service_endpoint: pds_endpoint.clone(),
                },
                DidService {
                    id: "#atproto_space_host".into(),
                    r#type: "AtprotoSpaceHost".into(),
                    service_endpoint: TEST_SPACE_HOST.into(),
                },
            ],
        );

        let mock_transport = Arc::new(MockSpaceHostTransport::new());
        mock_transport.set_authority_signing_key(TEST_AUTHORITY_DID, auth_key.clone());

        let space_client = Arc::new(SpaceClient::with_transport(mock_transport.clone()));
        let credential_store = Arc::new(CredentialStore::new());
        let oauth_service = Arc::new(OAuthService::with_transport(
            pool.clone(),
            "https://circles.catbird.blue".into(),
            oauth_key,
            None,
            Arc::new(crate::space_client::DefaultSpaceHostTransport::with_loopback(true)),
        ));

        space_client.set_deps(crate::space_client::SpaceClientDeps {
            http_client: http_client.clone(),
            did_resolver: did_resolver.clone(),
            oauth_service: oauth_service.clone(),
        });

        // Store active sessions for user and authority
        let user_session = UserOAuthSession {
            user_did: TEST_USER_DID.into(),
            access_token: "test_user_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{pds_endpoint}/oauth/token"),
            auth_server_iss: pds_endpoint.clone(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(user_session).await.unwrap();

        let auth_session = UserOAuthSession {
            user_did: TEST_AUTHORITY_DID.into(),
            access_token: "test_auth_access_token".into(),
            refresh_token: None,
            token_endpoint: format!("{pds_endpoint}/oauth/token"),
            auth_server_iss: pds_endpoint.clone(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            scope: "atproto".into(),
            dpop_key: p256::ecdsa::SigningKey::random(&mut OsRng),
        };
        oauth_service.store_session(auth_session).await.unwrap();

        // Build valid CAR with ONLY a post record (NO metadata record)
        let post_json = serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Hello world with no metadata record",
            "createdAt": Utc::now().to_rfc3339()
        });

        let rec_post = RepoRecord {
            collection: "app.bsky.feed.post".into(),
            rkey: "3l7post222222".into(),
            cid: crate::commit::compute_dagcbor_cid(&post_json).unwrap(),
            value: post_json,
        };

        let mut lthash = LtHash::default();
        lthash.add_entry(
            &format!("{}/{}", rec_post.collection, rec_post.rkey),
            &rec_post.cid,
        );

        let commit = fixture_commit(
            TEST_SPACE_URI,
            TEST_AUTHORITY_DID,
            "3l7rev234567a",
            lthash.state(),
        );

        let car_bytes = fixture_star(&commit, &[rec_post]).unwrap();
        let key = format!("{TEST_SPACE_URI}:{TEST_AUTHORITY_DID}");
        mock_transport.set_get_repo_response(&key, car_bytes.clone());
        mock_transport.set_get_repo_response(TEST_SPACE_URI, car_bytes);

        let config = Arc::new(crate::config::Config {
            host: "127.0.0.1".into(),
            port: 3002,
            identity_relay_url: None,
            database_url: "postgres://localhost/postgres".into(),
            service_did: "did:web:circles.catbird.blue#atproto_circles".into(),
            plc_directory_url: "https://plc.directory".into(),
            public_appview_url: "https://public.api.bsky.app".into(),
            circle_media_base_url: url::Url::parse("https://media.catbird.blue").unwrap(),
            appview_base_url: "http://127.0.0.1:3002".into(),
            oauth_key_id: None,
            oauth_signing_key_path: None,
            oauth_signing_key_hex: None,
            push_key_id: "did:web:circles.catbird.blue#atproto_circles".into(),
            push_signing_key_path: None,
            push_signing_key_hex: None,
        });

        let profile_hydrator = Arc::new(crate::hydration::ProfileHydrator::new(
            config.public_appview_url.clone(),
            http_client.clone(),
        ));

        let state = AppState {
            config,
            db: pool.clone(),
            http_client,
            did_resolver,
            credential_store: credential_store.clone(),
            space_client,
            space_locks: Arc::new(SpaceLockManager::new()),
            member_refresh: Default::default(),
            listing_resume: Default::default(),
            profile_hydrator,
            oauth_service,
            push_client: None,
            story_halves: None,
        };

        let err = activate_circle(&state, TEST_USER_DID, TEST_SPACE_URI)
            .await
            .expect_err("activate_circle must fail when metadata is absent");

        match err {
            AppError::InvalidRequest(msg) => {
                assert!(
                    msg.contains(
                        "Space is not eligible: blue.catbird.circle.metadata record is absent"
                    ),
                    "Error message must indicate space ineligibility, got: {msg}"
                );
            }
            other => panic!("Expected AppError::InvalidRequest, got: {:?}", other),
        }

        // Verify NO circles row exists in DB
        let circle_row: Option<(String,)> =
            sqlx::query_as("SELECT circle_id FROM circles WHERE space_uri = $1")
                .bind(TEST_SPACE_URI)
                .fetch_optional(&pool)
                .await
                .unwrap();

        assert!(circle_row.is_none(), "NO circles row must exist in DB");
        let registration_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM circle_space_notify_tokens WHERE space_uri = $1)",
        )
        .bind(TEST_SPACE_URI)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !registration_exists,
            "a failed activation must remove its pre-created registration"
        );
    }

    #[test]
    fn activation_maps_credential_space_not_found_to_forbidden() {
        match activation_credential_error(AppError::NotFound("SpaceNotFound".into())) {
            AppError::Forbidden(msg) => assert!(msg.contains("SpaceNotFound"), "{msg}"),
            other => panic!("Expected Forbidden, got {other:?}"),
        }
        // Other refusals keep their existing mapping.
        assert!(matches!(
            activation_credential_error(AppError::Forbidden("AccountNotAuthorized".into())),
            AppError::Forbidden(msg) if msg == "AccountNotAuthorized"
        ));
        assert!(matches!(
            activation_credential_error(AppError::AccessRemoved("SpaceDeleted".into())),
            AppError::AccessRemoved(_)
        ));
        assert!(matches!(
            activation_credential_error(AppError::NotFound("NotFound".into())),
            AppError::NotFound(_)
        ));
    }
}
