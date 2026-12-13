//! Coalesces and paces member-list refreshes against a Circle's host.
//!
//! Every Circle screen (listCircles, getFeed, listNotifications) used to
//! refresh each stale Circle serially and independently, so three concurrent
//! requests for one user refreshed the same Space three times. This module
//! gives each Space a single refresh in flight (later callers wait for it and
//! reuse its result) and remembers recent failures so an unreachable host is
//! not retried on every request.
//!
//! Authorization bound: a member list older than [`MEMBER_CACHE_SOFT_TTL_SECS`]
//! is revalidated in the background while it is still served; one older than
//! [`MEMBER_CACHE_HARD_TTL_SECS`] is never used to authorize a read. A removed
//! member therefore loses access at most `MEMBER_CACHE_HARD_TTL_SECS` after the
//! host drops them (sooner when the host sends notifySpaceUpdate or any request
//! triggers a background refresh after the soft bound).

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::AppError;
use crate::sync_primitives::{
    AsyncMutex as Mutex, AtomicU64, Clock, Ordering, StdMutex, SystemClock,
};

/// Age after which a cached member list is revalidated in the background.
pub const MEMBER_CACHE_SOFT_TTL_SECS: i64 = 30;
/// Age after which a cached member list no longer authorizes anything. Every
/// SQL freshness gate uses [`MEMBER_CACHE_HARD_TTL_SQL`], which must agree.
pub const MEMBER_CACHE_HARD_TTL_SECS: i64 = 120;
/// [`MEMBER_CACHE_HARD_TTL_SECS`] as written in the SQL freshness gates.
pub const MEMBER_CACHE_HARD_TTL_SQL: &str = "120 seconds";
/// How long request-driven refreshes skip a Space whose last refresh failed.
pub const REFRESH_FAILURE_BACKOFF: Duration = Duration::from_secs(30);
/// Most member-list refreshes one request runs at once.
pub const MAX_CONCURRENT_REFRESHES: usize = 6;
/// Tracked Spaces before idle entries are pruned.
const MAX_TRACKED_SPACES: usize = 4096;

#[derive(Default)]
struct Flight {
    /// Monotonic generation incremented on every successful refresh completion.
    /// Using a generation counter rather than `Instant` avoids false coalescing
    /// when a sequential caller arrives on the same monotonic clock tick, while
    /// still coalescing concurrent callers when a refresh finishes within one tick.
    completed_gen: u64,
    /// Reading members returned by the most recent successful refresh.
    last_success: Option<Vec<String>>,
}

#[derive(Default)]
struct FlightSlot {
    completed_gen: AtomicU64,
    mutex: Mutex<Flight>,
}

pub struct MemberRefreshCoordinator {
    flights: StdMutex<HashMap<String, Arc<FlightSlot>>>,
    failures: StdMutex<HashMap<String, Instant>>,
    max_tracked_spaces: usize,
    clock: Arc<dyn Clock>,
}

impl Default for MemberRefreshCoordinator {
    fn default() -> Self {
        Self::with_capacity_and_clock(MAX_TRACKED_SPACES, Arc::new(SystemClock))
    }
}

impl MemberRefreshCoordinator {
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self::with_capacity_and_clock(MAX_TRACKED_SPACES, clock)
    }

    pub fn with_capacity_and_clock(max_tracked_spaces: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            flights: StdMutex::new(HashMap::new()),
            failures: StdMutex::new(HashMap::new()),
            max_tracked_spaces: max_tracked_spaces.max(1),
            clock,
        }
    }

    fn flight(&self, space_uri: &str) -> Arc<FlightSlot> {
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if flights.len() >= self.max_tracked_spaces && !flights.contains_key(space_uri) {
            flights.retain(|_, flight| Arc::strong_count(flight) > 1);
        }
        flights.entry(space_uri.to_string()).or_default().clone()
    }

    /// Number of Spaces currently tracked in the flight table.
    pub fn tracked_spaces(&self) -> usize {
        self.flights.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// True while a refresh of `space_uri` failed within [`REFRESH_FAILURE_BACKOFF`].
    pub fn backing_off(&self, space_uri: &str) -> bool {
        let now = self.clock.now();
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.get(space_uri).is_some_and(|failed_at| {
            now.saturating_duration_since(*failed_at) < REFRESH_FAILURE_BACKOFF
        })
    }

    /// True while a refresh of `space_uri` is running.
    pub fn in_flight(&self, space_uri: &str) -> bool {
        let slot = {
            let flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
            flights.get(space_uri).cloned()
        };
        slot.is_some_and(|slot| slot.mutex.try_lock().is_err())
    }

    fn note_result(&self, space_uri: &str, ok: bool) {
        let now = self.clock.now();
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            failures.remove(space_uri);
        } else {
            failures.retain(|_, failed_at| {
                now.saturating_duration_since(*failed_at) < REFRESH_FAILURE_BACKOFF
            });
            failures.insert(space_uri.to_string(), now);
        }
    }

    /// Runs `refresh` for `space_uri` unless a refresh that finished after this
    /// call began already answered; concurrent callers wait for the one in
    /// flight and reuse its successful result. A failed refresh is not shared:
    /// the next waiter tries again (request-driven callers check
    /// [`Self::backing_off`] first).
    pub async fn run<F, Fut>(&self, space_uri: &str, refresh: F) -> Result<Vec<String>, AppError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<String>, AppError>>,
    {
        let slot = self.flight(space_uri);
        let seen_gen = slot.completed_gen.load(Ordering::SeqCst);
        let mut flight = slot.mutex.lock().await;
        if flight.completed_gen > seen_gen {
            if let Some(members) = &flight.last_success {
                return Ok(members.clone());
            }
        }
        let result = refresh().await;
        self.note_result(space_uri, result.is_ok());
        if let Ok(members) = &result {
            let next_gen = flight.completed_gen.wrapping_add(1);
            flight.completed_gen = next_gen;
            flight.last_success = Some(members.clone());
            slot.completed_gen.store(next_gen, Ordering::SeqCst);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn every_sql_freshness_gate_uses_the_hard_bound() {
        assert_eq!(
            MEMBER_CACHE_HARD_TTL_SQL,
            format!("{MEMBER_CACHE_HARD_TTL_SECS} seconds")
        );
        let gate = format!("last_refreshed_at > now() - INTERVAL '{MEMBER_CACHE_HARD_TTL_SQL}'");
        for (name, source) in [
            ("routes.rs", include_str!("routes.rs")),
            ("feed.rs", include_str!("feed.rs")),
            ("notifications.rs", include_str!("notifications.rs")),
            ("thread.rs", include_str!("thread.rs")),
            ("sync.rs", include_str!("sync.rs")),
        ] {
            assert!(source.contains(&gate), "{name} lost its freshness gate");
            assert!(
                !source.contains("last_refreshed_at > now() - INTERVAL '30 seconds'"),
                "{name} gates on the soft bound"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_refresh() {
        let coordinator = Arc::new(MemberRefreshCoordinator::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let coordinator = coordinator.clone();
            let calls = calls.clone();
            handles.push(tokio::spawn(async move {
                coordinator
                    .run("at:space/did:plc:a/c/1", || async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(vec!["did:plc:m".to_string()])
                    })
                    .await
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap().unwrap(), vec!["did:plc:m"]);
        }
        // The first caller refreshes; everyone queued behind it reuses that result.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_later_caller_refreshes_again_and_spaces_are_independent() {
        let coordinator = MemberRefreshCoordinator::default();
        let calls = AtomicUsize::new(0);
        let refresh = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        };
        coordinator.run("s1", refresh).await.unwrap();
        coordinator.run("s1", refresh).await.unwrap();
        coordinator.run("s2", refresh).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn failures_back_off_until_a_success() {
        let coordinator = MemberRefreshCoordinator::default();
        assert!(!coordinator.backing_off("s"));
        let _ = coordinator
            .run("s", || async { Err(AppError::Forbidden("down".into())) })
            .await;
        assert!(coordinator.backing_off("s"));
        assert!(!coordinator.backing_off("other"));
        coordinator
            .run("s", || async { Ok(Vec::new()) })
            .await
            .unwrap();
        assert!(!coordinator.backing_off("s"));
    }

    #[tokio::test]
    async fn same_tick_sequential_refreshes_do_not_coalesce_stale_members() {
        struct FrozenClock(Instant);
        impl Clock for FrozenClock {
            fn now(&self) -> Instant {
                self.0
            }
        }

        let coordinator =
            MemberRefreshCoordinator::with_clock(Arc::new(FrozenClock(Instant::now())));
        let calls = AtomicUsize::new(0);

        let first = coordinator
            .run("s1", || async {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()])
            })
            .await
            .unwrap();
        assert_eq!(first, vec!["did:plc:alice", "did:plc:bob"]);

        let second = coordinator
            .run("s1", || async {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec!["did:plc:alice".to_string()])
            })
            .await
            .unwrap();
        assert_eq!(second, vec!["did:plc:alice"]);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
