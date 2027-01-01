use parking_lot::Mutex;
use petrel_api::generated::app::bsky::actor::defs::{ProfileViewBasic, ProfileViewDetailed};
use petrel_core::Did;
use petrel_core::Handle;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, RwLock};

const CACHE_TTL: Duration = Duration::from_secs(300); // 5 minutes
const MAX_PROFILES_PER_BATCH: usize = 25;
pub const MAX_PROFILE_CACHE_CAPACITY: usize = 10_000;
pub const MAX_PROFILE_RESPONSE_BYTES: usize = 256 * 1024; // 256 KiB
const INVALID_FALLBACK_DID: &str = "did:web:invalid";

#[derive(Clone)]
pub struct CachedProfile {
    pub profile: ProfileViewBasic,
    pub cached_at: Instant,
}

#[derive(Default)]
struct ProfileCache {
    entries: HashMap<String, CachedProfile>,
    expiry_heap: BinaryHeap<Reverse<(Instant, String)>>,
}

impl ProfileCache {
    fn evict_expired(&mut self, now: Instant) {
        while let Some(Reverse((cached_at, _))) = self.expiry_heap.peek() {
            if now.saturating_duration_since(*cached_at) < CACHE_TTL {
                break;
            }
            let Some(Reverse((cached_at, did))) = self.expiry_heap.pop() else {
                break;
            };
            if let Some(current) = self.entries.get(&did) {
                if current.cached_at == cached_at {
                    self.entries.remove(&did);
                }
            }
        }
    }

    fn evict_oldest_live(&mut self) {
        while let Some(Reverse((cached_at, did))) = self.expiry_heap.pop() {
            if let Some(current) = self.entries.get(&did) {
                if current.cached_at == cached_at {
                    self.entries.remove(&did);
                    return;
                }
            }
        }
    }

    fn insert_entries(
        &mut self,
        entries: impl IntoIterator<Item = (String, ProfileViewBasic, Instant)>,
        now: Instant,
        capacity: usize,
    ) {
        if capacity == 0 {
            return;
        }
        self.evict_expired(now);
        for (did, profile, cached_at) in entries {
            if !self.entries.contains_key(&did) {
                while self.entries.len() >= capacity {
                    self.evict_oldest_live();
                    if self.expiry_heap.is_empty() {
                        break;
                    }
                }
            }
            self.entries
                .insert(did.clone(), CachedProfile { profile, cached_at });
            self.expiry_heap.push(Reverse((cached_at, did)));
        }

        // Compact stale heap entries if repeated overwrites accumulate them.
        let compaction_threshold = capacity.saturating_mul(4).max(1024);
        if self.expiry_heap.len() > compaction_threshold {
            self.expiry_heap = self
                .entries
                .iter()
                .map(|(did, entry)| Reverse((entry.cached_at, did.clone())))
                .collect();
        }
    }
}

type InFlightMap = HashMap<String, watch::Receiver<Option<ProfileViewBasic>>>;

struct InFlightDropGuard {
    in_flight: Arc<Mutex<InFlightMap>>,
    dids: Vec<String>,
    armed: bool,
}

impl InFlightDropGuard {
    fn new(in_flight: Arc<Mutex<InFlightMap>>, dids: Vec<String>) -> Self {
        Self {
            in_flight,
            dids,
            armed: true,
        }
    }

    fn cleanup_and_disarm(&mut self) {
        if self.armed {
            let mut in_flight = self.in_flight.lock();
            for did in &self.dids {
                in_flight.remove(did);
            }
            self.armed = false;
        }
    }
}

impl Drop for InFlightDropGuard {
    fn drop(&mut self) {
        self.cleanup_and_disarm();
    }
}

#[derive(Clone)]
pub struct ProfileHydrator {
    cache: Arc<RwLock<ProfileCache>>,
    in_flight: Arc<Mutex<InFlightMap>>,
    http_client: reqwest::Client,
    public_appview_url: String,
    capacity: usize,
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl ProfileHydrator {
    pub fn new(public_appview_url: String, http_client: reqwest::Client) -> Self {
        Self::with_capacity(public_appview_url, http_client, MAX_PROFILE_CACHE_CAPACITY)
    }

    pub fn with_capacity(
        public_appview_url: String,
        http_client: reqwest::Client,
        capacity: usize,
    ) -> Self {
        Self {
            cache: Arc::new(RwLock::new(ProfileCache::default())),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            http_client,
            public_appview_url: public_appview_url.trim_end_matches('/').to_string(),
            capacity,
            semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }

    fn fallback_profile_for_did(did: Did) -> ProfileViewBasic {
        ProfileViewBasic {
            did,
            handle: Handle::parse("handle.invalid").expect("static fallback handle is valid"),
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

    pub fn try_unavailable_profile(did: &str) -> Option<ProfileViewBasic> {
        let did_val = Did::parse(did).ok()?;
        Some(Self::fallback_profile_for_did(did_val))
    }

    pub fn unavailable_profile(did: &str) -> ProfileViewBasic {
        match Self::try_unavailable_profile(did) {
            Some(profile) => profile,
            None => {
                tracing::warn!("Invalid DID format for unavailable profile fallback");
                let fallback_did =
                    Did::parse(INVALID_FALLBACK_DID).expect("static fallback DID is valid");
                Self::fallback_profile_for_did(fallback_did)
            }
        }
    }

    fn detailed_to_basic(detailed: ProfileViewDetailed) -> ProfileViewBasic {
        ProfileViewBasic {
            did: detailed.did,
            handle: detailed.handle,
            display_name: detailed.display_name,
            avatar: detailed.avatar,
            banner: detailed.banner,
            associated: detailed.associated,
            viewer: None,
            labels: detailed.labels,
            created_at: detailed.created_at,
            pronouns: detailed.pronouns,
            status: detailed.status,
            verification: detailed.verification,
            debug: detailed.debug,
            extra_data: detailed.extra_data,
        }
    }

    async fn fetch_remote_profiles_batch(
        &self,
        dids: &[String],
    ) -> HashMap<String, ProfileViewBasic> {
        if dids.is_empty() {
            return HashMap::new();
        }

        let valid_dids: Vec<&str> = dids
            .iter()
            .filter(|did| Did::parse(did.as_str()).is_ok())
            .map(String::as_str)
            .collect();

        let mut fetched = HashMap::with_capacity(dids.len());

        if !valid_dids.is_empty() {
            let _permit = match self.semaphore.acquire().await {
                Ok(permit) => permit,
                Err(_) => {
                    return dids
                        .iter()
                        .map(|did| (did.clone(), Self::unavailable_profile(did)))
                        .collect();
                }
            };

            let url = format!(
                "{}/xrpc/app.bsky.actor.getProfiles",
                self.public_appview_url
            );
            let query_params: Vec<(&str, &str)> =
                valid_dids.iter().map(|&did| ("actors", did)).collect();

            let requested: HashSet<&str> = valid_dids.into_iter().collect();

            if let Ok(resp) = self.http_client.get(&url).query(&query_params).send().await {
                if resp.status().is_success() {
                    if let Ok(body) =
                        crate::auth::read_bounded_response_bytes(resp, MAX_PROFILE_RESPONSE_BYTES)
                            .await
                    {
                        if let Ok(output) = serde_json::from_slice::<
                            petrel_api::generated::app::bsky::actor::get_profiles::Output,
                        >(&body)
                        {
                            for detailed in output.profiles {
                                let returned_did = detailed.did.as_str().to_string();
                                if requested.contains(returned_did.as_str()) {
                                    fetched
                                        .entry(returned_did)
                                        .or_insert_with(|| Self::detailed_to_basic(detailed));
                                }
                            }
                        }
                    }
                }
            }
        }

        for did in dids {
            fetched
                .entry(did.clone())
                .or_insert_with(|| Self::unavailable_profile(did));
        }

        fetched
    }

    async fn insert_cached_entries(
        &self,
        entries: impl IntoIterator<Item = (String, ProfileViewBasic, Instant)>,
        now: Instant,
    ) {
        if self.capacity == 0 {
            return;
        }
        let mut cache = self.cache.write().await;
        cache.insert_entries(entries, now, self.capacity);
    }

    pub async fn get_profile(&self, did: &str) -> ProfileViewBasic {
        self.get_profiles(&[did])
            .await
            .remove(did)
            .unwrap_or_else(|| Self::unavailable_profile(did))
    }

    pub async fn get_profiles(&self, dids: &[&str]) -> HashMap<String, ProfileViewBasic> {
        let mut seen = HashSet::with_capacity(dids.len());
        let mut unique_dids = Vec::with_capacity(dids.len());
        for &did in dids {
            if seen.insert(did) {
                unique_dids.push(did.to_string());
            }
        }

        let mut results = HashMap::with_capacity(unique_dids.len());
        let mut uncached = Vec::new();

        // 1. Check in-memory cache
        {
            let cache = self.cache.read().await;
            let now = Instant::now();
            for did in &unique_dids {
                if Did::parse(did).is_err() {
                    results.insert(did.clone(), Self::unavailable_profile(did));
                    continue;
                }
                if let Some(cached) = cache.entries.get(did) {
                    if now.saturating_duration_since(cached.cached_at) < CACHE_TTL {
                        results.insert(did.clone(), cached.profile.clone());
                        continue;
                    }
                }
                uncached.push(did.clone());
            }
        }

        if uncached.is_empty() {
            return results;
        }

        // 2. Coalesce against already in-flight DIDs and claim newly missing DIDs
        let mut waiters: Vec<(String, watch::Receiver<Option<ProfileViewBasic>>)> =
            Vec::with_capacity(uncached.len());
        let mut claimed: Vec<(String, watch::Sender<Option<ProfileViewBasic>>)> = Vec::new();

        {
            let mut in_flight = self.in_flight.lock();
            for did in uncached {
                if let Some(rx) = in_flight.get(&did) {
                    waiters.push((did, rx.clone()));
                } else {
                    let (tx, rx) = watch::channel(None);
                    in_flight.insert(did.clone(), rx.clone());
                    waiters.push((did.clone(), rx));
                    claimed.push((did, tx));
                }
            }
        }

        // 3. Dispatch newly claimed DIDs in detached 25-actor batch tasks so cancelled callers
        // cannot stall other waiters sharing the same in-flight entries.
        let mut remaining = claimed.into_iter();
        loop {
            let chunk: Vec<(String, watch::Sender<Option<ProfileViewBasic>>)> =
                remaining.by_ref().take(MAX_PROFILES_PER_BATCH).collect();
            if chunk.is_empty() {
                break;
            }

            let this = self.clone();
            tokio::spawn(async move {
                let chunk_dids: Vec<String> = chunk.iter().map(|(did, _)| did.clone()).collect();
                let mut guard = InFlightDropGuard::new(this.in_flight.clone(), chunk_dids.clone());

                let fetched = this.fetch_remote_profiles_batch(&chunk_dids).await;
                let now = Instant::now();
                let cache_entries: Vec<(String, ProfileViewBasic, Instant)> = chunk_dids
                    .iter()
                    .map(|did| {
                        let profile = fetched
                            .get(did)
                            .cloned()
                            .unwrap_or_else(|| Self::unavailable_profile(did));
                        (did.clone(), profile, now)
                    })
                    .collect();

                this.insert_cached_entries(cache_entries, now).await;
                guard.cleanup_and_disarm();

                for (did, tx) in chunk {
                    let profile = fetched
                        .get(&did)
                        .cloned()
                        .unwrap_or_else(|| Self::unavailable_profile(&did));
                    let _ = tx.send(Some(profile));
                }
            });
        }

        // 4. Await all claimed and coalesced receivers
        for (did, mut rx) in waiters {
            let profile = match rx.wait_for(|value| value.is_some()).await {
                Ok(value) => value
                    .clone()
                    .unwrap_or_else(|| Self::unavailable_profile(&did)),
                Err(_) => Self::unavailable_profile(&did),
            };
            results.insert(did, profile);
        }

        results
    }

    pub async fn set_cached_profile(&self, did: &str, profile: ProfileViewBasic) {
        self.set_cached_profile_with_time(did, profile, Instant::now())
            .await;
    }

    pub async fn set_cached_profile_with_time(
        &self,
        did: &str,
        profile: ProfileViewBasic,
        cached_at: Instant,
    ) {
        let now = Instant::now();
        self.insert_cached_entries(std::iter::once((did.to_string(), profile, cached_at)), now)
            .await;
    }

    pub async fn cached_count(&self) -> usize {
        let cache = self.cache.read().await;
        cache.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{ProfileHydrator, INVALID_FALLBACK_DID, MAX_PROFILE_RESPONSE_BYTES};
    use axum::{
        body::Body,
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn fetch_remote_profiles_batch_rejects_oversized_chunked_response_without_buffering_full_body(
    ) {
        let bytes_streamed = Arc::new(AtomicUsize::new(0));
        let bytes_streamed_clone = bytes_streamed.clone();

        // Stream 8 MiB in 32 KiB chunks with no Content-Length header.
        let total_chunks = 256usize;
        let chunk_size = 32 * 1024usize;
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfiles",
            get(move || {
                let counter = bytes_streamed_clone.clone();
                async move {
                    let stream = futures_util::stream::unfold(0usize, move |sent| {
                        let counter = counter.clone();
                        async move {
                            if sent >= total_chunks {
                                return None;
                            }
                            let chunk = bytes::Bytes::from(vec![b'a'; chunk_size]);
                            counter.fetch_add(chunk.len(), Ordering::SeqCst);
                            // Yield so backpressure/cancellation propagates cleanly.
                            tokio::task::yield_now().await;
                            Some((Ok::<_, std::io::Error>(chunk), sent + 1))
                        }
                    });
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        Body::from_stream(stream),
                    )
                        .into_response()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let hydrator = ProfileHydrator::new(format!("http://{addr}"), reqwest::Client::new());
        let batch = hydrator
            .fetch_remote_profiles_batch(&["did:plc:oversized-test".to_string()])
            .await;
        let profile = batch
            .get("did:plc:oversized-test")
            .expect("fallback profile should be returned for oversized batch response");

        assert_eq!(profile.did.as_str(), "did:plc:oversized-test");
        assert_eq!(profile.handle.as_str(), "handle.invalid");
        let streamed = bytes_streamed.load(Ordering::SeqCst);
        let full_body_bytes = total_chunks * chunk_size;
        assert!(
            streamed < full_body_bytes,
            "client should abort oversized chunked response early (streamed {streamed} of {full_body_bytes}, cap={MAX_PROFILE_RESPONSE_BYTES})"
        );
    }

    #[tokio::test]
    async fn get_profiles_oversized_chunked_response_preserves_single_flight_cache_and_fallback() {
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_clone = req_count.clone();
        let bytes_streamed = Arc::new(AtomicUsize::new(0));
        let bytes_streamed_clone = bytes_streamed.clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_clone = gate.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let started_clone = started.clone();

        // Stream 8 MiB in 32 KiB chunks with no Content-Length header.
        let total_chunks = 256usize;
        let chunk_size = 32 * 1024usize;
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfiles",
            get(move || {
                let reqs = req_count_clone.clone();
                let counter = bytes_streamed_clone.clone();
                let gate = gate_clone.clone();
                let started = started_clone.clone();
                async move {
                    reqs.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    gate.notified().await;
                    let stream = futures_util::stream::unfold(0usize, move |sent| {
                        let counter = counter.clone();
                        async move {
                            if sent >= total_chunks {
                                return None;
                            }
                            let chunk = bytes::Bytes::from(vec![b'a'; chunk_size]);
                            counter.fetch_add(chunk.len(), Ordering::SeqCst);
                            tokio::task::yield_now().await;
                            Some((Ok::<_, std::io::Error>(chunk), sent + 1))
                        }
                    });
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        Body::from_stream(stream),
                    )
                        .into_response()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let hydrator = ProfileHydrator::new(format!("http://{addr}"), reqwest::Client::new());
        let h1 = hydrator.clone();
        let h2 = hydrator.clone();

        let t1 = tokio::spawn(async move {
            h1.get_profiles(&["did:plc:oversized-1", "did:plc:oversized-2"])
                .await
        });
        started.notified().await;

        let t2 = tokio::spawn(async move {
            h2.get_profiles(&["did:plc:oversized-1", "did:plc:oversized-2"])
                .await
        });
        tokio::task::yield_now().await;
        gate.notify_waiters();

        let (r1, r2) = tokio::join!(t1, t2);
        let r1 = r1.expect("first caller task should complete");
        let r2 = r2.expect("second caller task should complete");

        for map in [&r1, &r2] {
            assert_eq!(map.len(), 2);
            for did in ["did:plc:oversized-1", "did:plc:oversized-2"] {
                let profile = map
                    .get(did)
                    .expect("fallback profile should be present for each DID");
                assert_eq!(profile.did.as_str(), did);
                assert_eq!(profile.handle.as_str(), "handle.invalid");
            }
        }

        assert_eq!(
            req_count.load(Ordering::SeqCst),
            1,
            "concurrent callers for the same DIDs must coalesce into a single batch request"
        );
        let streamed = bytes_streamed.load(Ordering::SeqCst);
        let full_body_bytes = total_chunks * chunk_size;
        assert!(
            streamed < full_body_bytes,
            "batch hydration should abort oversized chunked response early (streamed {streamed} of {full_body_bytes}, cap={MAX_PROFILE_RESPONSE_BYTES})"
        );
        assert_eq!(
            hydrator.cached_count().await,
            2,
            "fallback profiles from oversized batch response should populate the cache"
        );

        // Subsequent call should be served directly from cache with no additional upstream request.
        let cached = hydrator
            .get_profiles(&["did:plc:oversized-1", "did:plc:oversized-2"])
            .await;
        assert_eq!(cached.len(), 2);
        assert_eq!(
            req_count.load(Ordering::SeqCst),
            1,
            "cached fallback profiles must avoid another upstream request"
        );
    }

    #[tokio::test]
    async fn get_profile_enforces_capacity_eviction_and_ttl_pruning() {
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfiles",
            get(|| async { StatusCode::NOT_FOUND }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let hydrator =
            ProfileHydrator::with_capacity(format!("http://{addr}"), reqwest::Client::new(), 2);

        for i in 1..=5 {
            let did = format!("did:plc:cap-test-{i}");
            let profile = hydrator.get_profile(&did).await;
            assert_eq!(profile.did.as_str(), did);
            assert!(
                hydrator.cached_count().await <= 2,
                "cache size must never exceed configured capacity of 2"
            );
        }
        assert_eq!(hydrator.cached_count().await, 2);

        // Seed an expired entry and verify get_profile prunes it on write.
        hydrator
            .set_cached_profile_with_time(
                "did:plc:expired-entry",
                ProfileHydrator::unavailable_profile("did:plc:expired-entry"),
                Instant::now() - Duration::from_secs(305),
            )
            .await;
        let _ = hydrator.get_profile("did:plc:fresh-entry").await;
        assert!(hydrator.cached_count().await <= 2);

        // Zero capacity must keep cache empty.
        let zero_cap =
            ProfileHydrator::with_capacity(format!("http://{addr}"), reqwest::Client::new(), 0);
        let _ = zero_cap.get_profile("did:plc:zero-cap").await;
        assert_eq!(zero_cap.cached_count().await, 0);
    }

    #[tokio::test]
    async fn get_profile_and_unavailable_profile_handle_invalid_dids_without_panicking() {
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_clone = req_count.clone();
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfiles",
            get(move || {
                let c = req_count_clone.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let hydrator = ProfileHydrator::new(format!("http://{addr}"), reqwest::Client::new());

        for bad_did in ["", "not-a-did", "http://evil.example/?x=1", "did:"] {
            assert!(ProfileHydrator::try_unavailable_profile(bad_did).is_none());

            let fallback = ProfileHydrator::unavailable_profile(bad_did);
            assert_eq!(fallback.did.as_str(), INVALID_FALLBACK_DID);
            assert_eq!(fallback.handle.as_str(), "handle.invalid");

            let fetched = hydrator.get_profile(bad_did).await;
            assert_eq!(fetched.did.as_str(), INVALID_FALLBACK_DID);
            assert_eq!(fetched.handle.as_str(), "handle.invalid");
        }

        assert_eq!(
            req_count.load(Ordering::SeqCst),
            0,
            "invalid DIDs must not trigger outbound HTTP requests"
        );
        assert_eq!(
            hydrator.cached_count().await,
            0,
            "invalid DIDs must not pollute the profile cache"
        );
    }
}
