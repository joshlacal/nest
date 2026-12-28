use petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic;
use petrel_core::Did;
use petrel_core::Handle;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const CACHE_TTL: Duration = Duration::from_secs(300); // 5 minutes
pub const MAX_PROFILE_CACHE_CAPACITY: usize = 10_000;
pub const MAX_PROFILE_RESPONSE_BYTES: usize = 256 * 1024; // 256 KiB
const INVALID_FALLBACK_DID: &str = "did:web:invalid";
#[derive(Clone)]
pub struct CachedProfile {
    pub profile: ProfileViewBasic,
    pub cached_at: Instant,
}

#[derive(Clone)]
pub struct ProfileHydrator {
    cache: Arc<RwLock<HashMap<String, CachedProfile>>>,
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
            cache: Arc::new(RwLock::new(HashMap::new())),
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

    fn insert_cached_entry(
        cache: &mut HashMap<String, CachedProfile>,
        capacity: usize,
        did: String,
        profile: ProfileViewBasic,
        cached_at: Instant,
        now: Instant,
    ) {
        cache.retain(|_, v| now.duration_since(v.cached_at) < CACHE_TTL);
        if capacity == 0 {
            cache.clear();
            return;
        }
        while cache.len() >= capacity && !cache.contains_key(&did) {
            let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.cached_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&oldest_key);
        }
        cache.insert(did, CachedProfile { profile, cached_at });
    }

    async fn fetch_remote_profile(&self, did: &str) -> ProfileViewBasic {
        let Ok(valid_did) = Did::parse(did) else {
            return Self::unavailable_profile(did);
        };
        let _permit = match self.semaphore.acquire().await {
            Ok(permit) => permit,
            Err(_) => return Self::fallback_profile_for_did(valid_did),
        };
        let url = format!(
            "{}/xrpc/app.bsky.actor.getProfile?actor={}",
            self.public_appview_url,
            valid_did.as_str()
        );
        match self.http_client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = match crate::auth::read_bounded_response_bytes(
                    resp,
                    MAX_PROFILE_RESPONSE_BYTES,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(_) => return Self::fallback_profile_for_did(valid_did),
                };
                match serde_json::from_slice::<
                    petrel_api::generated::app::bsky::actor::get_profile::Output,
                >(&body)
                {
                    Ok(detailed) => {
                        // Verify requested DID matches returned DID exactly
                        if detailed.did.as_str() != valid_did.as_str() {
                            return Self::fallback_profile_for_did(valid_did);
                        }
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
                    Err(_) => Self::fallback_profile_for_did(valid_did),
                }
            }
            _ => Self::fallback_profile_for_did(valid_did),
        }
    }

    pub async fn get_profile(&self, did: &str) -> ProfileViewBasic {
        if Did::parse(did).is_err() {
            return Self::unavailable_profile(did);
        }

        // 1. Check in-memory cache
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.get(did) {
                if cached.cached_at.elapsed() < CACHE_TTL {
                    return cached.profile.clone();
                }
            }
        }

        // 2. Fetch from public AppView without leaking any private tokens or data
        let fetched_profile = self.fetch_remote_profile(did).await;

        // 3. Store in cache with TTL pruning and capacity eviction
        {
            let mut cache = self.cache.write().await;
            let now = Instant::now();
            Self::insert_cached_entry(
                &mut cache,
                self.capacity,
                did.to_string(),
                fetched_profile.clone(),
                now,
                now,
            );
        }

        fetched_profile
    }

    pub async fn get_profiles(&self, dids: &[&str]) -> HashMap<String, ProfileViewBasic> {
        let unique_dids: Vec<String> = dids
            .iter()
            .map(|d| d.to_string())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        let mut results = HashMap::with_capacity(unique_dids.len());
        let mut to_fetch = Vec::new();

        // 1. Check cache
        {
            let cache = self.cache.read().await;
            for did in &unique_dids {
                if Did::parse(did).is_err() {
                    results.insert(did.clone(), Self::unavailable_profile(did));
                    continue;
                }
                if let Some(cached) = cache.get(did) {
                    if cached.cached_at.elapsed() < CACHE_TTL {
                        results.insert(did.clone(), cached.profile.clone());
                        continue;
                    }
                }
                to_fetch.push(did.clone());
            }
        }

        if to_fetch.is_empty() {
            return results;
        }
        // 2. Fetch uncached with bounded concurrency 8 using shared service semaphore
        let mut handles = Vec::with_capacity(to_fetch.len());

        for did in to_fetch {
            let this = self.clone();
            handles.push(tokio::spawn(async move {
                let profile = this.fetch_remote_profile(&did).await;
                (did, profile)
            }));
        }
        let mut cache_entries = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok((did, profile)) = handle.await {
                results.insert(did.clone(), profile.clone());
                cache_entries.push((did, profile));
            }
        }

        // 3. Store newly fetched profiles in cache
        {
            let mut cache = self.cache.write().await;
            let now = Instant::now();
            for (did, profile) in cache_entries {
                Self::insert_cached_entry(&mut cache, self.capacity, did, profile, now, now);
            }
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
        let mut cache = self.cache.write().await;
        let now = Instant::now();
        Self::insert_cached_entry(
            &mut cache,
            self.capacity,
            did.to_string(),
            profile,
            cached_at,
            now,
        );
    }

    pub async fn cached_count(&self) -> usize {
        let cache = self.cache.read().await;
        cache.len()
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
    async fn fetch_remote_profile_rejects_oversized_chunked_response_without_buffering_full_body() {
        let bytes_streamed = Arc::new(AtomicUsize::new(0));
        let bytes_streamed_clone = bytes_streamed.clone();

        // Stream 8 MiB in 32 KiB chunks with no Content-Length header.
        let total_chunks = 256usize;
        let chunk_size = 32 * 1024usize;
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfile",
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
        let profile = hydrator
            .fetch_remote_profile("did:plc:oversized-test")
            .await;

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
    async fn get_profile_enforces_capacity_eviction_and_ttl_pruning() {
        let app = Router::new().route(
            "/xrpc/app.bsky.actor.getProfile",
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
            "/xrpc/app.bsky.actor.getProfile",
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
