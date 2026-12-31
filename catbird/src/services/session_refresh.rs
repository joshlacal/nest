//! Session reads that may refresh tokens, run so that a refresh always finishes.
//!
//! A refresh token is single-use. The authorization server consumes it the moment it accepts
//! the refresh and treats a second presentation as theft: it revokes the whole grant. So once
//! a refresh request has reached the server, the gateway must receive the answer and store the
//! new tokens. If it does not, the next refresh replays the consumed token and the account is
//! signed out everywhere this session is used.
//!
//! A refresh used to run inside the HTTP request that happened to need a fresh token. When the
//! client dropped that request (an app going to the background does), the server dropped the
//! request's future, and the refresh in flight with it: the authorization server had consumed
//! the old token, and nobody stored the new one. Seen in production on 2026-11-21
//! (`docs/DECISIONS.md` in the workspace repo).
//!
//! [`get_refreshed_session`] is the only place that asks the session registry to refresh. It
//! runs the read on its own task, so it finishes and stores its result whatever happens to the
//! caller. The same loss can happen when the process stops, so shutdown calls
//! [`finish_detached_work`] to let reads in flight end first.
//!
//! What this cannot cover: an answer the authorization server sent and the network lost, and a
//! session store that refuses the write. Both still leave a consumed token behind.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::services::petrel_storage::{ClientSessionData, OAuthTokenType};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use petrel_core::Did;
use tokio::sync::Notify;

use crate::config::GatewayOAuth;

/// Proactive refresh margin matching Petrel's maximum 60-second refresh window.
/// Tokens expiring within this window (or missing/unparseable expiry, or legacy v1)
/// fall through to the detached refresh path.
pub const PROACTIVE_REFRESH_MARGIN_SECS: i64 = 60;

/// Returns `true` when the decrypted session must fall through to the detached
/// Petrel refresh/conversion path rather than using the single-RTT read fast path.
pub fn session_needs_refresh(session: &ClientSessionData, is_v1: bool, now: DateTime<Utc>) -> bool {
    if is_v1
        || session.token_set.token_type != OAuthTokenType::DPoP
        || session.token_set.access_token.is_empty()
    {
        return true;
    }
    let Some(ref expires_at_dt) = session.token_set.expires_at else {
        return true;
    };
    let Ok(expires_at) = DateTime::parse_from_rfc3339(expires_at_dt.as_str()) else {
        return true;
    };
    let refresh_deadline = now + ChronoDuration::seconds(PROACTIVE_REFRESH_MARGIN_SECS);
    expires_at.with_timezone(&Utc) <= refresh_deadline
}

/// Why a session could not be read.
#[derive(Debug)]
pub enum SessionReadError {
    /// The registry's own answer: no such session, a refused refresh, or a server that could
    /// not be reached. Displays exactly as the registry error does, because callers classify
    /// permanent and transient failures from that text.
    Registry(Box<petrel::oauth::OAuthError>),
    /// The task running the read ended without an answer.
    TaskFailed(String),
}

impl SessionReadError {
    /// Whether signing in again is the only way forward. A read that did not finish, a store
    /// that could not be reached and a server that could not be asked are not: retrying can
    /// succeed, and answering "sign in again" for them signs a working account out.
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::Registry(error) => matches!(
                **error,
                petrel::oauth::OAuthError::MissingSession
                    | petrel::oauth::OAuthError::InvalidGrant
                    | petrel::oauth::OAuthError::ExpiredSession
            ),
            Self::TaskFailed(_) => false,
        }
    }
}

impl fmt::Display for SessionReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registry(error) => fmt::Display::fmt(error, f),
            Self::TaskFailed(why) => write!(f, "session read task did not finish: {why}"),
        }
    }
}

impl std::error::Error for SessionReadError {}

/// Detached work still running, and a wake-up for whoever waits for it to end.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static DETACHED_SPAWN_COUNT: AtomicU64 = AtomicU64::new(0);
static IDLE: Notify = Notify::const_new();

/// Total number of detached tasks spawned via [`run_detached`] in this process.
pub fn detached_spawn_count() -> u64 {
    DETACHED_SPAWN_COUNT.load(Ordering::Relaxed)
}

/// Counts one piece of detached work from the moment it is handed over until it ends,
/// finished or not.
struct InFlight;

impl InFlight {
    fn begin() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if IN_FLIGHT.fetch_sub(1, Ordering::SeqCst) == 1 {
            IDLE.notify_waiters();
        }
    }
}

/// Runs `work` on its own task and waits for its result.
///
/// Dropping the returned future stops the waiting, not the work: `work` still runs to its end.
pub async fn run_detached<T, F>(work: F) -> Result<T, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    DETACHED_SPAWN_COUNT.fetch_add(1, Ordering::Relaxed);
    let in_flight = InFlight::begin();
    tokio::spawn(async move {
        let _in_flight = in_flight;
        work.await
    })
    .await
    .map_err(|error| error.to_string())
}

/// Waits, for at most `limit`, until no detached work is running. Returns how much still is.
///
/// Called at shutdown, after the server has stopped taking requests: the runtime cancels
/// whatever is left when the process exits, and a refresh cancelled there is lost exactly as
/// one cancelled by a dropped request was.
pub async fn finish_detached_work(limit: Duration) -> usize {
    let wait = async {
        loop {
            let idle = IDLE.notified();
            tokio::pin!(idle);
            // Register before checking, so work that ends in between is not missed.
            idle.as_mut().enable();
            if IN_FLIGHT.load(Ordering::SeqCst) == 0 {
                return;
            }
            idle.await;
        }
    };
    let _ = tokio::time::timeout(limit, wait).await;
    IN_FLIGHT.load(Ordering::SeqCst)
}

/// Reads `session_id` for `did`, refreshing its tokens first when they are about to expire.
///
/// The read runs on its own task. A refresh that has started is finished and stored even if
/// the caller goes away before it does.
pub async fn get_refreshed_session(
    client: &Arc<GatewayOAuth>,
    did: &str,
    session_id: &str,
) -> Result<ClientSessionData, SessionReadError> {
    let client = Arc::clone(client);
    let did = did.to_owned();
    let session_id = session_id.to_owned();
    run_detached(async move {
        let did = Did::parse(did.as_str())
            .map_err(|error| SessionReadError::TaskFailed(format!("invalid DID: {error}")))?;
        client
            .refreshed(&did, &session_id)
            .await
            .map_err(|error| SessionReadError::Registry(Box::new(error)))
    })
    .await
    .unwrap_or_else(|why| Err(SessionReadError::TaskFailed(why)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    /// The in-flight count is process-wide; tests that read it must not overlap.
    static COUNTED: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// An authorization server that, like Swan and the reference PDS, consumes a refresh token
    /// the moment it accepts it and revokes the grant when a consumed token comes back.
    struct SingleUseTokenServer {
        current: Mutex<u32>,
        revoked: AtomicBool,
        answer_delay: Duration,
    }

    impl SingleUseTokenServer {
        fn new(answer_delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                current: Mutex::new(1),
                revoked: AtomicBool::new(false),
                answer_delay,
            })
        }

        async fn refresh(&self, presented: u32) -> Result<u32, &'static str> {
            let issued = {
                let mut current = self.current.lock().unwrap();
                if self.revoked.load(Ordering::SeqCst) {
                    return Err("invalid_grant");
                }
                if presented != *current {
                    self.revoked.store(true, Ordering::SeqCst);
                    return Err("invalid_grant");
                }
                *current += 1;
                *current
            };
            // The old token is consumed; the answer carrying the new one is still on its way.
            tokio::time::sleep(self.answer_delay).await;
            Ok(issued)
        }
    }

    /// The refresh token the gateway holds for one session.
    type HeldToken = Arc<Mutex<u32>>;

    /// What the session registry does: refresh at the server, then store the answer.
    async fn refresh_then_store(
        server: Arc<SingleUseTokenServer>,
        held: HeldToken,
    ) -> Result<u32, &'static str> {
        let presented = *held.lock().unwrap();
        let issued = server.refresh(presented).await?;
        *held.lock().unwrap() = issued;
        Ok(issued)
    }

    // The clock is paused in these tests and only moves when every task is waiting, so the
    // order of events below does not depend on how fast the machine is.
    const ANSWER_DELAY: Duration = Duration::from_millis(800);
    const CLIENT_GIVES_UP_AFTER: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn a_refresh_survives_the_request_that_started_it() {
        let _counted = COUNTED.lock().await;
        let server = SingleUseTokenServer::new(ANSWER_DELAY);
        let held: HeldToken = Arc::new(Mutex::new(1));

        // The client drops its request while the refresh is waiting for the server's answer.
        let request = run_detached(refresh_then_store(server.clone(), held.clone()));
        assert!(
            tokio::time::timeout(CLIENT_GIVES_UP_AFTER, request)
                .await
                .is_err(),
            "the request must be dropped before the server answers"
        );
        assert_eq!(*held.lock().unwrap(), 1, "the answer has not arrived yet");

        tokio::time::sleep(ANSWER_DELAY).await;
        assert_eq!(
            *held.lock().unwrap(),
            2,
            "the new refresh token must be stored although nobody waited for it"
        );

        // The next request refreshes with the stored token and the grant is intact.
        assert_eq!(
            refresh_then_store(server.clone(), held.clone()).await,
            Ok(3)
        );
        assert!(!server.revoked.load(Ordering::SeqCst));
    }

    /// The failure this module exists to prevent, reproduced without it: the production
    /// sequence of 2026-11-21 (request dropped at 01:05:00, grant revoked at 01:20:09).
    #[tokio::test(start_paused = true)]
    async fn awaited_inside_the_request_a_dropped_request_costs_the_grant() {
        let server = SingleUseTokenServer::new(ANSWER_DELAY);
        let held: HeldToken = Arc::new(Mutex::new(1));

        let request = refresh_then_store(server.clone(), held.clone());
        assert!(tokio::time::timeout(CLIENT_GIVES_UP_AFTER, request)
            .await
            .is_err());

        tokio::time::sleep(ANSWER_DELAY).await;
        assert_eq!(*server.current.lock().unwrap(), 2, "the server moved on");
        assert_eq!(
            *held.lock().unwrap(),
            1,
            "the gateway still holds the consumed token"
        );

        assert_eq!(
            refresh_then_store(server.clone(), held.clone()).await,
            Err("invalid_grant")
        );
        assert!(server.revoked.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_a_refresh_in_flight_but_not_forever() {
        let _counted = COUNTED.lock().await;
        assert_eq!(finish_detached_work(Duration::from_millis(1)).await, 0);

        let server = SingleUseTokenServer::new(ANSWER_DELAY);
        let held: HeldToken = Arc::new(Mutex::new(1));
        let request = run_detached(refresh_then_store(server.clone(), held.clone()));
        assert!(tokio::time::timeout(CLIENT_GIVES_UP_AFTER, request)
            .await
            .is_err());

        // Too short a wait reports what is still running and leaves it running.
        assert_eq!(finish_detached_work(Duration::from_millis(50)).await, 1);
        assert_eq!(*held.lock().unwrap(), 1);

        // A wait long enough returns as soon as the refresh has been stored.
        let before = tokio::time::Instant::now();
        assert_eq!(finish_detached_work(Duration::from_secs(30)).await, 0);
        assert!(before.elapsed() < Duration::from_secs(2));
        assert_eq!(*held.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn the_caller_gets_the_result_and_a_panic_is_an_error_not_a_crash() {
        let _counted = COUNTED.lock().await;
        assert_eq!(run_detached(async { 7 }).await, Ok(7));

        let failed = run_detached(async {
            if true {
                panic!("refresh blew up");
            }
            7
        })
        .await;
        assert!(failed.is_err());
        assert_eq!(
            finish_detached_work(Duration::from_secs(1)).await,
            0,
            "work that panicked is no longer counted as running"
        );
    }

    #[test]
    fn a_registry_error_displays_unchanged_and_only_real_refusals_are_permanent() {
        // Callers decide between "sign in again" and "try later" from this text.
        let inner = petrel::oauth::OAuthError::MissingSession;
        let expected = inner.to_string();
        let missing = SessionReadError::Registry(Box::new(inner));
        assert_eq!(missing.to_string(), expected);
        assert!(missing.is_permanent());

        let registry = |e| SessionReadError::Registry(Box::new(e));
        assert!(registry(petrel::oauth::OAuthError::InvalidGrant).is_permanent());
        assert!(!registry(petrel::oauth::OAuthError::RefreshPersistencePending).is_permanent());
        for transient in [
            petrel::storage::StoreError::Unavailable("Redis operation failed".into()),
            petrel::storage::StoreError::Corrupt("invalid v2 session envelope".into()),
        ] {
            assert!(!registry(transient.into()).is_permanent());
        }

        let unfinished = SessionReadError::TaskFailed("cancelled".into());
        assert!(unfinished.to_string().contains("did not finish"));
        assert!(!unfinished.is_permanent());
        for phrase in ["invalid_grant", "invalid_token", "no refresh token"] {
            assert!(!unfinished.to_string().contains(phrase));
        }
    }

    #[test]
    fn every_oauth_refresh_runs_in_the_detached_session_read() {
        let runtime = include_str!("petrel_oauth.rs");
        assert_eq!(runtime.matches(".refresh(did, false)").count(), 1);
        // Production callers may only reach refreshed through the counted,
        // detached read. Inspect that function independently of this test.
        let source = include_str!("session_refresh.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let detached = source.split_once("run_detached(async move {").unwrap().1;
        assert!(detached
            .split_once("})")
            .unwrap()
            .0
            .contains(".refreshed(&did, &session_id)"));
    }

    fn make_session(
        expires_at: Option<DateTime<Utc>>,
        token_type: OAuthTokenType,
        access_token: &str,
    ) -> ClientSessionData {
        use crate::services::petrel_storage::{DpopClientData, TokenSet};
        use petrel_oauth_scopes::ScopeSet;
        let did = Did::parse("did:plc:refreshmargincheck1234".to_string()).unwrap();
        let secret = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let dpop_key = jose_jwk::Key::from(&jose_jwk::crypto::Key::from(secret));
        ClientSessionData {
            account_did: did.clone(),
            session_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            host_url: url::Url::parse("https://pds.example.com").unwrap(),
            authserver_url: "https://pds.example.com".into(),
            authserver_token_endpoint: "https://pds.example.com/oauth/token".into(),
            authserver_revocation_endpoint: None,
            scopes: ScopeSet::parse("atproto").unwrap(),
            dpop_data: DpopClientData {
                dpop_key,
                dpop_authserver_nonce: String::new(),
                dpop_host_nonce: String::new(),
            },
            token_set: TokenSet {
                iss: "https://pds.example.com".into(),
                sub: did,
                aud: "https://pds.example.com".into(),
                scope: Some("atproto".into()),
                refresh_token: Some("rt-1".into()),
                access_token: access_token.into(),
                token_type,
                expires_at: expires_at.map(|dt| {
                    petrel_core::Datetime::parse(dt.to_rfc3339()).expect("valid rfc3339")
                }),
                member: None,
            },
            resolved_scopes: None,
            requested_scopes: None,
            handle: None,
            created_at: None,
        }
    }

    #[test]
    fn session_needs_refresh_respects_margin_and_conversion_guards() {
        let now = Utc::now();

        // Fresh v2 DPoP token well past the 60s proactive refresh margin -> fast path.
        let fresh = make_session(
            Some(now + ChronoDuration::seconds(PROACTIVE_REFRESH_MARGIN_SECS + 120)),
            OAuthTokenType::DPoP,
            "at-fresh",
        );
        assert!(!session_needs_refresh(&fresh, false, now));

        // Legacy v1 envelope always falls through for conversion.
        assert!(session_needs_refresh(&fresh, true, now));

        // At exact boundary (expires_at == now + margin) -> needs refresh.
        let boundary = make_session(
            Some(now + ChronoDuration::seconds(PROACTIVE_REFRESH_MARGIN_SECS)),
            OAuthTokenType::DPoP,
            "at-boundary",
        );
        assert!(session_needs_refresh(&boundary, false, now));

        // Inside margin (expires in 15s) -> needs refresh.
        let near_expiry = make_session(
            Some(now + ChronoDuration::seconds(15)),
            OAuthTokenType::DPoP,
            "at-near",
        );
        assert!(session_needs_refresh(&near_expiry, false, now));

        // Already expired -> needs refresh.
        let expired = make_session(
            Some(now - ChronoDuration::seconds(5)),
            OAuthTokenType::DPoP,
            "at-expired",
        );
        assert!(session_needs_refresh(&expired, false, now));

        // Missing expires_at -> needs refresh.
        let missing_expiry = make_session(None, OAuthTokenType::DPoP, "at-no-exp");
        assert!(session_needs_refresh(&missing_expiry, false, now));

        // Non-DPoP token or empty access_token -> falls through.
        let bearer_type = make_session(
            Some(now + ChronoDuration::hours(1)),
            OAuthTokenType::Bearer,
            "at-bearer",
        );
        assert!(session_needs_refresh(&bearer_type, false, now));

        let empty_token = make_session(
            Some(now + ChronoDuration::hours(1)),
            OAuthTokenType::DPoP,
            "",
        );
        assert!(session_needs_refresh(&empty_token, false, now));
    }
}
