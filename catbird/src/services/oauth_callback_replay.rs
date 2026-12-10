//! Lets a repeated OAuth callback request get the answer the first one earned.
//!
//! The provider sends the browser to `/auth/callback?code=…&state=…` once, but browsers do
//! not always ask for that URL once. Safari has been seen to send the request, drop it 150 ms
//! later and send it again, and to reload it after the answer arrived. The authorization code
//! and the flow state both work a single time, so the second request used to be refused and
//! the person was left on an error while the first request's sign-in went unused.
//!
//! One request per `(state, code)` pair does the work; see [`CallbackReplay::enter`]. When it
//! ends in a redirect that sets no cookie, the redirect target is kept for a minute, and a
//! later request carrying the same state and code is sent to the same place.
//!
//! Replaying is safe because the redirect is only given back to a caller that presents the
//! same authorization code, which the provider handed to one browser, and because the one-time
//! exchange code in the redirect is useless without the nonce the app keeps to itself. The
//! stored target is sealed with the session key and bound to its Redis key.

use std::time::Duration;

use redis::aio::ConnectionManager;

use crate::config::AppState;
use crate::services::redis_auth_store::fingerprint_id;
use crate::services::redis_crypto::{build_aad, open_strict_with_aad, seal_with_aad};

/// How long one request may hold the right to process a callback. Longer than a token
/// request to a slow provider; a holder that dies frees the callback when this runs out.
const CLAIM_TTL_SECONDS: u64 = 30;

/// How long a finished callback's redirect stays available to a repeated request. Outlives
/// the claim, so a repeated request never finds the claim gone and the result missing.
const RESULT_TTL_SECONDS: u64 = 60;

/// How long a repeated request waits for the first one to finish.
pub const WAIT_FOR_FIRST_REQUEST: Duration = Duration::from_secs(20);

/// Pause between looks at the first request's progress.
pub const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

const RESULT_RECORD_CLASS: &str = "oauth_callback_result";

/// What a callback request should do.
#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    /// This request processes the callback.
    First,
    /// Another request already finished it; send the browser to this target.
    Finished(String),
    /// Another request is processing it right now.
    InProgress,
}

/// The claim and stored result for one `(state, code)` pair.
#[derive(Clone)]
pub struct CallbackReplay {
    conn: ConnectionManager,
    enc_key: [u8; 32],
    claim_key: String,
    result_key: String,
}

impl CallbackReplay {
    /// `None` when there is no session key to seal the stored redirect with; the callback
    /// then runs as a plain single request.
    pub fn new(state: &AppState, wire_state: &str, code: &str) -> Option<Self> {
        let enc_key = state.session_encryption_key?;
        // Length-prefix the state so no (state, code) pair can collide with another.
        let fingerprint = fingerprint_id(
            &enc_key,
            &format!("{}:{}:{}", wire_state.len(), wire_state, code),
        );
        let prefix = &state.config.redis.key_prefix;
        Some(Self {
            conn: state.redis.clone(),
            enc_key,
            claim_key: format!("{prefix}oauth_callback_claim:{fingerprint}"),
            result_key: format!("{prefix}oauth_callback_result:{fingerprint}"),
        })
    }

    /// Decides this request's part. The result is read before the claim is tried, and a
    /// finished callback keeps its claim until it expires, so a request can only become
    /// [`Entry::First`] while no other request is working on or has finished the callback.
    pub async fn enter(&mut self) -> Result<Entry, redis::RedisError> {
        let sealed: Option<String> = redis::cmd("GET")
            .arg(&self.result_key)
            .query_async(&mut self.conn)
            .await?;
        if let Some(sealed) = sealed {
            match open_strict_with_aad(&self.enc_key, &sealed, &self.result_aad()) {
                Ok(location) => return Ok(Entry::Finished(location)),
                Err(error) => {
                    tracing::warn!(%error, "Stored OAuth callback result could not be opened; ignoring it");
                }
            }
        }
        let claimed: Option<String> = redis::cmd("SET")
            .arg(&self.claim_key)
            .arg("1")
            .arg("NX")
            .arg("EX")
            .arg(CLAIM_TTL_SECONDS)
            .query_async(&mut self.conn)
            .await?;
        Ok(if claimed.is_some() {
            Entry::First
        } else {
            Entry::InProgress
        })
    }

    /// Keeps the redirect target for repeated requests. The claim is left to expire.
    pub async fn record(&mut self, location: &str) {
        let sealed = match seal_with_aad(&self.enc_key, location.as_bytes(), &self.result_aad()) {
            Ok(sealed) => sealed,
            Err(error) => {
                tracing::warn!(%error, "Could not seal OAuth callback result; repeated requests will be refused");
                self.release().await;
                return;
            }
        };
        if let Err(error) = redis::cmd("SET")
            .arg(&self.result_key)
            .arg(sealed)
            .arg("EX")
            .arg(RESULT_TTL_SECONDS)
            .query_async::<_, ()>(&mut self.conn)
            .await
        {
            tracing::warn!(%error, "Could not store OAuth callback result; repeated requests will be refused");
            self.release().await;
        }
    }

    /// Gives the callback back after an outcome that must not be replayed, so a retry can run.
    pub async fn release(&mut self) {
        if let Err(error) = redis::cmd("DEL")
            .arg(&self.claim_key)
            .query_async::<_, ()>(&mut self.conn)
            .await
        {
            tracing::warn!(%error, "Could not release OAuth callback claim; it expires on its own");
        }
    }

    fn result_aad(&self) -> Vec<u8> {
        build_aad(RESULT_RECORD_CLASS, &self.result_key, None, None)
    }
}
