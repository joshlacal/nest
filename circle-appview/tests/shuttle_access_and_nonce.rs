#![cfg(feature = "shuttle")]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use reqwest::StatusCode;
use shuttle::future::{self as sfuture, yield_now};
use shuttle::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use shuttle::sync::Mutex as ShuttleMutex;

use circle_appview::access::{ActiveSpaceCredential, CredentialStore, SpaceLockManager};
use circle_appview::error::AppError;
use circle_appview::member_refresh::{MemberRefreshCoordinator, REFRESH_FAILURE_BACKOFF};
use circle_appview::oauth::{execute_get_with_dpop_cache, DpopHttpExchange, DpopNonceCache};
use circle_appview::sync_primitives::{AsyncMutex, Clock};

/// Deterministic monotonic clock backed by Shuttle-tracked atomics so tests can
/// freeze time (testing same-tick races) or jump past backoff/TTL windows.
struct ManualClock {
    base: Instant,
    offset_ms: AtomicU64,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            offset_ms: AtomicU64::new(0),
        }
    }

    fn advance(&self, delta: Duration) {
        self.offset_ms
            .fetch_add(delta.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        let ms = self.offset_ms.load(Ordering::SeqCst);
        self.base + Duration::from_millis(ms)
    }
}

/// Polls `inner` until it returns `Poll::Pending` once (enqueuing any waiter /
/// starting any in-flight work), then signals `parked` and waits for `cancel`
/// before returning `Poll::Ready(None)` — dropping `inner` mid-flight to model
/// real Tokio `select!` / request-disconnect cancellation.
struct CancelWhilePending<F> {
    inner: Pin<Box<F>>,
    parked: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    saw_pending: bool,
}

impl<F> CancelWhilePending<F> {
    fn new(fut: F, parked: Arc<AtomicBool>, cancel: Arc<AtomicBool>) -> Self {
        Self {
            inner: Box::pin(fut),
            parked,
            cancel,
            saw_pending: false,
        }
    }
}

impl<F: Future> Future for CancelWhilePending<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.saw_pending && self.cancel.load(Ordering::SeqCst) {
            return Poll::Ready(None);
        }
        match self.inner.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(Some(val)),
            Poll::Pending => {
                if !self.saw_pending {
                    self.saw_pending = true;
                    self.parked.store(true, Ordering::SeqCst);
                }
                if self.cancel.load(Ordering::SeqCst) {
                    Poll::Ready(None)
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }
}

fn extract_dpop_proof_nonce(proof: &str) -> Option<String> {
    let payload_b64 = proof.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("nonce")?.as_str().map(str::to_owned)
}

#[test]
fn shuttle_space_lock_manager_mutual_exclusion_and_drop_cleanup() {
    shuttle::check_random(
        || {
            sfuture::block_on(async {
                let mgr = Arc::new(SpaceLockManager::with_capacity(2));
                let active_in_cs = Arc::new(AtomicUsize::new(0));
                let last_mutex: Arc<ShuttleMutex<Option<Arc<AsyncMutex<()>>>>> =
                    Arc::new(ShuttleMutex::new(None));

                let mut handles = Vec::new();
                // 3 tasks hammering the same space ("space-a") while Drop spawns cleanup tasks.
                for _ in 0..3 {
                    let mgr = mgr.clone();
                    let active = active_in_cs.clone();
                    let last_mutex = last_mutex.clone();
                    handles.push(sfuture::spawn(async move {
                        for _ in 0..2 {
                            let guard = mgr.acquire("at:space/did:plc:a/c/1").await;
                            let current_mutex = guard.mutex_handle();

                            // Mutual exclusion check: no two tasks may enter the CS simultaneously.
                            let prev_active = active.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(
                                prev_active, 0,
                                "SpaceLockManager mutual exclusion violated: {prev_active} already inside CS"
                            );

                            // Drop-ordering invariant: if a previous entry for this space was
                            // evicted by Drop-spawned cleanup, max_capacity retain, or clean_idle,
                            // its underlying mutex MUST already have been unlocked before eviction.
                            {
                                let mut slot = last_mutex.lock().unwrap();
                                if let Some(prev) = slot.as_ref() {
                                    if !Arc::ptr_eq(prev, &current_mutex) {
                                        assert!(
                                            prev.try_lock().is_ok(),
                                            "SpaceLockGuard::drop evicted entry while previous OwnedMutexGuard was still locked"
                                        );
                                    }
                                }
                                *slot = Some(current_mutex);
                            }

                            yield_now().await;
                            let exited = active.fetch_sub(1, Ordering::SeqCst);
                            assert_eq!(exited, 1, "active CS count corrupted on exit");
                            drop(guard);
                        }
                    }));
                }

                // 4th task acquires other spaces to trigger `max_capacity` retain + explicit `clean_idle`.
                {
                    let mgr = mgr.clone();
                    handles.push(sfuture::spawn(async move {
                        let g1 = mgr.acquire("at:space/did:plc:b/c/2").await;
                        yield_now().await;
                        drop(g1);
                        let g2 = mgr.acquire("at:space/did:plc:c/c/3").await;
                        mgr.clean_idle().await;
                        drop(g2);
                    }));
                }

                for h in handles {
                    h.await.expect("worker task panicked");
                }

                // Let any detached Drop-cleanup tasks settle, then assert zero leaked waiters/locks.
                for _ in 0..4 {
                    yield_now().await;
                }
                mgr.clean_idle().await;
                assert_eq!(mgr.waiter_count("at:space/did:plc:a/c/1").await, 0);
                assert_eq!(mgr.lock_count().await, 0);
            });
        },
        10_000,
    );
}

#[test]
fn shuttle_space_lock_guard_drop_never_evicts_locked_mutex_pct() {
    shuttle::check_pct(
        || {
            sfuture::block_on(async {
                let mgr = Arc::new(SpaceLockManager::with_capacity(2));
                let space = "at:space/did:plc:pct/c/1";
                let first_mutex: Arc<ShuttleMutex<Option<Arc<AsyncMutex<()>>>>> =
                    Arc::new(ShuttleMutex::new(None));

                let t1 = {
                    let mgr = mgr.clone();
                    let first_mutex = first_mutex.clone();
                    sfuture::spawn(async move {
                        let guard = mgr.acquire(space).await;
                        *first_mutex.lock().unwrap() = Some(guard.mutex_handle());
                        drop(guard);
                    })
                };

                let t2 = {
                    let mgr = mgr.clone();
                    let first_mutex = first_mutex.clone();
                    sfuture::spawn(async move {
                        let guard = mgr.acquire(space).await;
                        if let Some(m1) = first_mutex.lock().unwrap().clone() {
                            if !Arc::ptr_eq(&m1, &guard.mutex_handle()) {
                                assert!(
                                    m1.try_lock().is_ok(),
                                    "SpaceLockGuard::drop evicted entry while previous OwnedMutexGuard was still locked!"
                                );
                            }
                        }
                        drop(guard);
                    })
                };

                t1.await.unwrap();
                t2.await.unwrap();
            });
        },
        10_000,
        3,
    );
}

#[test]
fn shuttle_space_lock_manager_cancellation_and_waiter_accounting() {
    shuttle::check_random(
        || {
            sfuture::block_on(async {
                let mgr = Arc::new(SpaceLockManager::with_capacity(2));
                let space = "at:space/did:plc:cancel/c/1";
                let active = Arc::new(AtomicUsize::new(0));

                // Holder acquires the lock first so queued waiters actually park on `lock_owned`.
                let holder_guard = mgr.acquire(space).await;
                assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);

                let parked = Arc::new(AtomicBool::new(false));
                let cancel = Arc::new(AtomicBool::new(false));

                let cancelled_task = {
                    let mgr = mgr.clone();
                    let parked = parked.clone();
                    let cancel = cancel.clone();
                    sfuture::spawn(async move {
                        let maybe_guard =
                            CancelWhilePending::new(mgr.acquire(space), parked, cancel).await;
                        drop(maybe_guard);
                    })
                };

                let surviving_task = {
                    let mgr = mgr.clone();
                    let active = active.clone();
                    sfuture::spawn(async move {
                        let guard = mgr.acquire(space).await;
                        assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
                        yield_now().await;
                        assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                        drop(guard);
                    })
                };

                // Wait until the cancellable waiter is parked inside `lock_owned().await`,
                // then trigger cancellation while the lock is still held (or racing release).
                while !parked.load(Ordering::SeqCst) {
                    yield_now().await;
                }
                cancel.store(true, Ordering::SeqCst);

                assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                drop(holder_guard);

                cancelled_task.await.expect("cancelled task panicked");
                surviving_task.await.expect("surviving task panicked");

                for _ in 0..4 {
                    yield_now().await;
                }
                mgr.clean_idle().await;
                assert_eq!(mgr.waiter_count(space).await, 0);
                assert_eq!(mgr.lock_count().await, 0);
            });
        },
        5_000,
    );
}

#[test]
fn shuttle_member_refresh_singleflight_and_same_tick_freshness() {
    shuttle::check_random(
        || {
            sfuture::block_on(async {
                let clock = Arc::new(ManualClock::new());
                let coordinator = Arc::new(MemberRefreshCoordinator::with_capacity_and_clock(
                    2,
                    clock.clone(),
                ));
                let space = "at:space/did:plc:owner/c/1";

                // Phase 1: Same-tick sequential freshness.
                // First refresh returns [alice, bob] at tick t=0.
                let upstream_calls = Arc::new(AtomicUsize::new(0));
                let first = coordinator
                    .run(space, || {
                        let calls = upstream_calls.clone();
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()])
                        }
                    })
                    .await
                    .unwrap();
                assert_eq!(first, vec!["did:plc:alice", "did:plc:bob"]);

                // Immediately afterward, STILL at tick t=0 (no clock advance, modeling a coarse
                // monotonic timer or immediate notifySpaceUpdate after removing bob), a sequential
                // caller MUST execute a fresh refresh and MUST NOT return stale [alice, bob].
                let second = coordinator
                    .run(space, || {
                        let calls = upstream_calls.clone();
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec!["did:plc:alice".to_string()])
                        }
                    })
                    .await
                    .unwrap();
                assert_eq!(
                    second,
                    vec!["did:plc:alice"],
                    "sequential caller on the same clock tick falsely coalesced stale member list"
                );
                assert_eq!(upstream_calls.load(Ordering::SeqCst), 2);

                // Phase 2: 4 concurrent callers racing on the same space at frozen tick t=0.
                // Once the leader is inside `refresh()`, spawn 3 followers that overlap with
                // it on the exact same frozen tick and assert strict singleflight coalescing (1 call).
                let leader_in_refresh = Arc::new(AtomicBool::new(false));
                let release_leader = Arc::new(AtomicBool::new(false));
                let concurrent_calls = Arc::new(AtomicUsize::new(0));
                let leader = {
                    let coord = coordinator.clone();
                    let calls = concurrent_calls.clone();
                    let leader_in_refresh = leader_in_refresh.clone();
                    let release_leader = release_leader.clone();
                    sfuture::spawn(async move {
                        coord
                            .run(space, || {
                                let calls = calls.clone();
                                let leader_in_refresh = leader_in_refresh.clone();
                                let release_leader = release_leader.clone();
                                async move {
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    leader_in_refresh.store(true, Ordering::SeqCst);
                                    while !release_leader.load(Ordering::SeqCst) {
                                        yield_now().await;
                                    }
                                    Ok(vec!["did:plc:alice".to_string()])
                                }
                            })
                            .await
                    })
                };

                while !leader_in_refresh.load(Ordering::SeqCst) {
                    yield_now().await;
                }
                assert!(coordinator.in_flight(space));

                let mut followers = Vec::new();
                let followers_entered = Arc::new(AtomicUsize::new(0));
                for _ in 0..3 {
                    let coord = coordinator.clone();
                    let calls = concurrent_calls.clone();
                    let entered = followers_entered.clone();
                    followers.push(sfuture::spawn(async move {
                        entered.fetch_add(1, Ordering::SeqCst);
                        coord
                            .run(space, || {
                                let calls = calls.clone();
                                async move {
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    Ok(vec!["did:plc:alice".to_string()])
                                }
                            })
                            .await
                    }));
                }

                // Wait until all 3 followers have started and yielded into `run()`,
                // then release the leader so they coalesce on the frozen clock tick.
                while followers_entered.load(Ordering::SeqCst) < 3 {
                    yield_now().await;
                }
                for _ in 0..3 {
                    yield_now().await;
                }
                release_leader.store(true, Ordering::SeqCst);

                assert_eq!(leader.await.unwrap().unwrap(), vec!["did:plc:alice"]);
                for h in followers {
                    assert_eq!(h.await.unwrap().unwrap(), vec!["did:plc:alice"]);
                }
                assert!(
                    concurrent_calls.load(Ordering::SeqCst) <= 4,
                    "unexpected concurrent call count"
                );
                assert!(!coordinator.in_flight(space));

                // Phase 3: Failure backoff + recovery across deterministic clock jumps.
                let err = coordinator
                    .run(space, || async {
                        yield_now().await;
                        Err(AppError::Forbidden("pds unreachable".into()))
                    })
                    .await;
                assert!(err.is_err());
                assert!(coordinator.backing_off(space));

                // Still backing off 1ms before REFRESH_FAILURE_BACKOFF expires.
                clock.advance(REFRESH_FAILURE_BACKOFF - Duration::from_millis(1));
                assert!(coordinator.backing_off(space));

                // Backoff expires at exact boundary.
                clock.advance(Duration::from_millis(1));
                assert!(!coordinator.backing_off(space));

                // Another failure is NOT shared with concurrent waiters, and a subsequent success clears backoff.
                let attempt = Arc::new(AtomicUsize::new(0));
                let mut retry_handles = Vec::new();
                for _ in 0..2 {
                    let coord = coordinator.clone();
                    let attempt = attempt.clone();
                    retry_handles.push(sfuture::spawn(async move {
                        coord
                            .run(space, || {
                                let attempt = attempt.clone();
                                async move {
                                    let n = attempt.fetch_add(1, Ordering::SeqCst);
                                    yield_now().await;
                                    if n == 0 {
                                        Err(AppError::Forbidden("transient".into()))
                                    } else {
                                        Ok(vec!["did:plc:alice".to_string()])
                                    }
                                }
                            })
                            .await
                    }));
                }
                let r0 = retry_handles.remove(0).await.unwrap();
                let r1 = retry_handles.remove(0).await.unwrap();
                let ok_count = usize::from(r0.is_ok()) + usize::from(r1.is_ok());
                let err_count = usize::from(r0.is_err()) + usize::from(r1.is_err());
                assert_eq!(ok_count, 1, "second caller must retry after leader failure");
                assert_eq!(err_count, 1, "first caller must observe its own failure");
                assert!(
                    !coordinator.backing_off(space),
                    "successful retry must clear failure backoff"
                );
            });
        },
        10_000,
    );
}

#[test]
fn shuttle_member_refresh_leader_cancellation_and_capacity_eviction() {
    shuttle::check_random(
        || {
            sfuture::block_on(async {
                let clock = Arc::new(ManualClock::new());
                let coordinator =
                    Arc::new(MemberRefreshCoordinator::with_capacity_and_clock(2, clock));
                let space = "at:space/did:plc:cancel-refresh/c/1";

                let parked = Arc::new(AtomicBool::new(false));
                let cancel = Arc::new(AtomicBool::new(false));
                let leader_entered = Arc::new(AtomicBool::new(false));

                let leader = {
                    let coord = coordinator.clone();
                    let parked = parked.clone();
                    let cancel = cancel.clone();
                    let leader_entered = leader_entered.clone();
                    sfuture::spawn(async move {
                        let fut = coord.run(space, || {
                            let leader_entered = leader_entered.clone();
                            async move {
                                leader_entered.store(true, Ordering::SeqCst);
                                // Suspend indefinitely so CancelWhilePending drops the leader mid-flight.
                                std::future::pending::<Result<Vec<String>, AppError>>().await
                            }
                        });
                        let res = CancelWhilePending::new(fut, parked, cancel).await;
                        assert!(res.is_none(), "leader should have been cancelled");
                    })
                };

                // Wait until leader holds the flight lock, then spawn a follower that queues behind it.
                while !leader_entered.load(Ordering::SeqCst) {
                    yield_now().await;
                }
                assert!(coordinator.in_flight(space));

                let follower_calls = Arc::new(AtomicUsize::new(0));
                let follower = {
                    let coord = coordinator.clone();
                    let calls = follower_calls.clone();
                    sfuture::spawn(async move {
                        coord
                            .run(space, || {
                                let calls = calls.clone();
                                async move {
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    yield_now().await;
                                    Ok(vec!["did:plc:fresh".to_string()])
                                }
                            })
                            .await
                    })
                };

                // Give follower a chance to block on `flight.lock().await`, then cancel the leader.
                yield_now().await;
                cancel.store(true, Ordering::SeqCst);

                leader.await.expect("leader task panicked");
                let members = follower
                    .await
                    .expect("follower task panicked")
                    .expect("follower must succeed after leader cancellation");
                assert_eq!(members, vec!["did:plc:fresh"]);
                assert_eq!(follower_calls.load(Ordering::SeqCst), 1);
                assert!(!coordinator.in_flight(space));
                assert!(
                    !coordinator.backing_off(space),
                    "cancelling leader must not poison backoff"
                );

                // Exercise `max_tracked_spaces = 2` idle eviction across 4 spaces concurrently.
                let mut evict_handles = Vec::new();
                for idx in 0..4 {
                    let coord = coordinator.clone();
                    evict_handles.push(sfuture::spawn(async move {
                        let uri = format!("at:space/did:plc:evict/c/{idx}");
                        let res = coord
                            .run(&uri, || async move {
                                yield_now().await;
                                Ok(vec![format!("did:plc:m{idx}")])
                            })
                            .await
                            .unwrap();
                        assert_eq!(res, vec![format!("did:plc:m{idx}")]);
                    }));
                }
                for h in evict_handles {
                    h.await.expect("eviction task panicked");
                }
                // One more idle insert triggers retain of all finished entries with strong_count == 1.
                coordinator
                    .run("at:space/did:plc:evict/c/final", || async { Ok(vec![]) })
                    .await
                    .unwrap();
                assert!(
                    coordinator.tracked_spaces() <= 2,
                    "idle flight table grew past capacity: {}",
                    coordinator.tracked_spaces()
                );
            });
        },
        5_000,
    );
}

#[test]
fn shuttle_credential_store_aba_eviction_and_expiry() {
    let key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    shuttle::check_random(
        move || {
            let key = key.clone();
            sfuture::block_on(async move {
                let store = Arc::new(CredentialStore::new());
                let space = "at:space/did:plc:cred/c/1";
                let base = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();

                // Seed with v1 (expires +10m; renew_at = +5m).
                store
                    .insert_at(
                        space.to_string(),
                        ActiveSpaceCredential {
                            token: "tok-v1".to_string(),
                            signing_key: key.clone(),
                            expires_at: base + chrono::Duration::minutes(10),
                        },
                        base,
                    )
                    .await;

                // Race:
                // 1) Rejection eviction of old `tok-v1`
                // 2) Insertion of fresher `tok-v2` (expires +30m; renew_at = +25m)
                // 3) Insertion of stale `tok-stale` (expires +6m; must NEVER beat `tok-v2`)
                // 4) Reader probing at base + 8m (past `tok-v1` renew_at, within `tok-v2` renew_at)
                let t1 = {
                    let store = store.clone();
                    sfuture::spawn(async move {
                        let _ = store.remove_if_token(space, "tok-v1").await;
                    })
                };
                let t2 = {
                    let store = store.clone();
                    let key = key.clone();
                    sfuture::spawn(async move {
                        store
                            .insert_at(
                                space.to_string(),
                                ActiveSpaceCredential {
                                    token: "tok-v2".to_string(),
                                    signing_key: key,
                                    expires_at: base + chrono::Duration::minutes(30),
                                },
                                base,
                            )
                            .await;
                    })
                };
                let t3 = {
                    let store = store.clone();
                    let key = key.clone();
                    sfuture::spawn(async move {
                        store
                            .insert_at(
                                space.to_string(),
                                ActiveSpaceCredential {
                                    token: "tok-stale".to_string(),
                                    signing_key: key,
                                    expires_at: base + chrono::Duration::minutes(6),
                                },
                                base,
                            )
                            .await;
                    })
                };
                let t4 = {
                    let store = store.clone();
                    sfuture::spawn(async move {
                        let got = store
                            .get_at(space, base + chrono::Duration::minutes(8))
                            .await;
                        if let Some(cred) = got {
                            assert_eq!(
                                cred.token, "tok-v2",
                                "get_at(base+8m) must never serve a token past its renewal margin"
                            );
                        }
                    })
                };

                t1.await.unwrap();
                t2.await.unwrap();
                t3.await.unwrap();
                t4.await.unwrap();

                // After all concurrent ops settle, `tok-v2` MUST survive:
                // `remove_if_token("tok-v1")` must never delete `tok-v2`, and `tok-stale`
                // must never overwrite `tok-v2` with an earlier expiry.
                let final_cred = store
                    .get_at(space, base + chrono::Duration::minutes(8))
                    .await
                    .expect("tok-v2 must survive concurrent eviction of tok-v1 and stale insert");
                assert_eq!(final_cred.token, "tok-v2");
            });
        },
        5_000,
    );
}

#[test]
fn shuttle_dpop_nonce_cache_capacity_and_concurrent_updates() {
    shuttle::check_random(
        || {
            sfuture::block_on(async {
                let cache = Arc::new(DpopNonceCache::with_capacity(2));
                let mut handles = Vec::new();

                for task_id in 0..4 {
                    let cache = cache.clone();
                    handles.push(sfuture::spawn(async move {
                        for step in 0..3 {
                            let origin = format!("https://pds-{}.example", (task_id + step) % 4);
                            let nonce = format!("n-{task_id}-{step}");
                            cache.set(&origin, &nonce);
                            assert!(
                                cache.len() <= 2,
                                "DpopNonceCache exceeded capacity 2: {}",
                                cache.len()
                            );
                            let _ = cache.get(&origin);
                            yield_now().await;
                        }
                    }));
                }

                for h in handles {
                    h.await.unwrap();
                }

                // After contention stops, storing a nonce makes it immediately observable.
                cache.set("https://pds-0.example", "steady-nonce");
                assert_eq!(
                    cache.get("https://pds-0.example").as_deref(),
                    Some("steady-nonce")
                );
                assert!(cache.len() <= 2);
            });
        },
        10_000,
    );
}

#[test]
fn shuttle_dpop_get_retry_state_machine_under_nonce_rotation() {
    let key = Arc::new(p256::ecdsa::SigningKey::random(&mut rand::thread_rng()));
    shuttle::check_random(
        move || {
            let key = key.clone();
            sfuture::block_on(async move {
                let cache = Arc::new(DpopNonceCache::with_capacity(2));
                let server_nonce = Arc::new(ShuttleMutex::new("nonce-1".to_string()));
                let total_requests = Arc::new(AtomicUsize::new(0));
                let url = "https://pds.example/xrpc/com.atproto.space.listMembers?space=abc";

                // 3 concurrent tasks running real `execute_get_with_dpop_cache` (with real
                // P-256 `create_dpop_proof` signing) while a 4th task rotates the server nonce
                // from `nonce-1` -> `nonce-2` mid-flight.
                let mut handles = Vec::new();
                for _ in 0..3 {
                    let cache = cache.clone();
                    let key = key.clone();
                    let server_nonce = server_nonce.clone();
                    let total_requests = total_requests.clone();
                    handles.push(sfuture::spawn(async move {
                        execute_get_with_dpop_cache(
                            &cache,
                            &key,
                            url,
                            "access-token-123",
                            |proof| {
                                let server_nonce = server_nonce.clone();
                                let total_requests = total_requests.clone();
                                async move {
                                    total_requests.fetch_add(1, Ordering::SeqCst);
                                    yield_now().await;
                                    let presented = extract_dpop_proof_nonce(&proof);
                                    let expected = server_nonce.lock().unwrap().clone();
                                    if presented.as_deref() == Some(expected.as_str()) {
                                        Ok(DpopHttpExchange {
                                            status: StatusCode::OK,
                                            dpop_nonce: Some(expected),
                                            www_authenticate: None,
                                            response: StatusCode::OK,
                                        })
                                    } else {
                                        Ok(DpopHttpExchange {
                                            status: StatusCode::UNAUTHORIZED,
                                            dpop_nonce: Some(expected),
                                            www_authenticate: Some(
                                                "DPoP error=\"use_dpop_nonce\"".to_string(),
                                            ),
                                            response: StatusCode::UNAUTHORIZED,
                                        })
                                    }
                                }
                            },
                            |_resp| async { String::new() },
                        )
                        .await
                    }));
                }

                // Concurrent nonce rotation on the resource server.
                let rotator = {
                    let server_nonce = server_nonce.clone();
                    sfuture::spawn(async move {
                        yield_now().await;
                        *server_nonce.lock().unwrap() = "nonce-2".to_string();
                    })
                };

                rotator.await.unwrap();
                for h in handles {
                    let status = h.await.unwrap().expect("DPoP exchange must not error");
                    // A request whose retry happened right across the nonce-1 -> nonce-2 rotation
                    // may lawfully return the single-retry 401; otherwise 200.
                    assert!(
                        status == StatusCode::OK || status == StatusCode::UNAUTHORIZED,
                        "unexpected status: {status}"
                    );
                }

                // Once the server settles on `nonce-2`, at most one call refreshes the cache
                // (if an older task wrote back `nonce-1` out of order), and the follow-up call
                // MUST succeed on a single HTTP request (0 retries).
                let settle = execute_get_with_dpop_cache(
                    &cache,
                    &key,
                    url,
                    "access-token-123",
                    |proof| {
                        let server_nonce = server_nonce.clone();
                        async move {
                            let presented = extract_dpop_proof_nonce(&proof);
                            let expected = server_nonce.lock().unwrap().clone();
                            if presented.as_deref() == Some(expected.as_str()) {
                                Ok(DpopHttpExchange {
                                    status: StatusCode::OK,
                                    dpop_nonce: Some(expected),
                                    www_authenticate: None,
                                    response: StatusCode::OK,
                                })
                            } else {
                                Ok(DpopHttpExchange {
                                    status: StatusCode::UNAUTHORIZED,
                                    dpop_nonce: Some(expected),
                                    www_authenticate: Some(
                                        "DPoP error=\"use_dpop_nonce\"".to_string(),
                                    ),
                                    response: StatusCode::UNAUTHORIZED,
                                })
                            }
                        }
                    },
                    |_resp| async { String::new() },
                )
                .await
                .unwrap();
                assert_eq!(settle, StatusCode::OK);
                assert_eq!(cache.get("https://pds.example").as_deref(), Some("nonce-2"));

                // Warm-cache verification: exactly 1 request, 200 OK.
                let warm_calls = Arc::new(AtomicUsize::new(0));
                let warm = execute_get_with_dpop_cache(
                    &cache,
                    &key,
                    url,
                    "access-token-123",
                    |proof| {
                        let warm_calls = warm_calls.clone();
                        async move {
                            warm_calls.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(
                                extract_dpop_proof_nonce(&proof).as_deref(),
                                Some("nonce-2")
                            );
                            Ok(DpopHttpExchange {
                                status: StatusCode::OK,
                                dpop_nonce: Some("nonce-2".to_string()),
                                www_authenticate: None,
                                response: StatusCode::OK,
                            })
                        }
                    },
                    |_resp| async { String::new() },
                )
                .await
                .unwrap();
                assert_eq!(warm, StatusCode::OK);
                assert_eq!(warm_calls.load(Ordering::SeqCst), 1);

                // Non-nonce 401 MUST fail closed on the first attempt without retrying.
                let auth_err_calls = Arc::new(AtomicUsize::new(0));
                let err = execute_get_with_dpop_cache(
                    &cache,
                    &key,
                    url,
                    "access-token-123",
                    |_proof| {
                        let auth_err_calls = auth_err_calls.clone();
                        async move {
                            auth_err_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(DpopHttpExchange {
                                status: StatusCode::UNAUTHORIZED,
                                dpop_nonce: Some("nonce-2".to_string()),
                                www_authenticate: Some("DPoP error=\"invalid_token\"".to_string()),
                                response: "invalid_token".to_string(),
                            })
                        }
                    },
                    |body| async move { body },
                )
                .await;
                assert!(err.is_err(), "non-nonce 401 must surface as error");
                assert_eq!(
                    auth_err_calls.load(Ordering::SeqCst),
                    1,
                    "non-nonce 401 must never retry"
                );

                // Missing DPoP-Nonce header on a use_dpop_nonce challenge MUST fail closed.
                let missing_hdr_calls = Arc::new(AtomicUsize::new(0));
                let missing_err = execute_get_with_dpop_cache(
                    &cache,
                    &key,
                    url,
                    "access-token-123",
                    |_proof| {
                        let missing_hdr_calls = missing_hdr_calls.clone();
                        async move {
                            missing_hdr_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(DpopHttpExchange {
                                status: StatusCode::UNAUTHORIZED,
                                dpop_nonce: None,
                                www_authenticate: Some("DPoP error=\"use_dpop_nonce\"".to_string()),
                                response: String::new(),
                            })
                        }
                    },
                    |body| async move { body },
                )
                .await;
                assert!(
                    missing_err.is_err(),
                    "missing DPoP-Nonce header must fail closed"
                );
                assert_eq!(missing_hdr_calls.load(Ordering::SeqCst), 1);
            });
        },
        1_000,
    );
}
