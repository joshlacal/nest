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

    pub fn unavailable_profile(did: &str) -> ProfileViewBasic {
        let did_val = Did::parse(did).unwrap_or_else(|_| {
            panic!("Invalid DID format: {did}");
        });
        ProfileViewBasic {
            did: did_val,
            handle: Handle::parse("handle.invalid").unwrap(),
            display_name: None,
            avatar: None,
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

    fn detailed_to_basic(detailed: ProfileViewDetailed) -> ProfileViewBasic {
        ProfileViewBasic {
            did: detailed.did,
            handle: detailed.handle,
            display_name: detailed.display_name,
            avatar: detailed.avatar,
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
            dids.iter().map(|did| ("actors", did.as_str())).collect();

        let requested: HashSet<&str> = dids.iter().map(String::as_str).collect();
        let mut fetched = HashMap::with_capacity(dids.len());

        if let Ok(resp) = self.http_client.get(&url).query(&query_params).send().await {
            if resp.status().is_success() {
                if let Ok(output) = resp
                    .json::<petrel_api::generated::app::bsky::actor::get_profiles::Output>()
                    .await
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
