//! Per-origin DPoP nonce cache (RFC 9449 §8).
//!
//! Caches the most recently observed `DPoP-Nonce` per RFC 6454 tuple origin
//! (`scheme://host[:port]`) with bounded capacity and single-entry eviction on
//! overflow.
//!
//! Locking backend selection:
//! - `feature = "shuttle"`: `shuttle::sync::Mutex<HashMap<String, String>>`
//!   (takes precedence so deterministic Shuttle schedule exploration always
//!   exercises Shuttle-scheduled locks).
//! - `feature = "dashmap"` (when `shuttle` is not enabled):
//!   `dashmap::DashMap<String, String>` for high-concurrency sharded locking.
//! - Default (neither feature enabled):
//!   `std::sync::Mutex<HashMap<String, String>>`.

/// Default maximum number of distinct origins tracked at once.
pub const DEFAULT_MAX_ORIGINS: usize = 4096;

#[cfg(all(feature = "dashmap", not(feature = "shuttle")))]
mod backend {
    use dashmap::DashMap;

    #[derive(Debug)]
    pub(super) struct Storage {
        entries: DashMap<String, String>,
        max_entries: usize,
    }

    impl Storage {
        pub(super) fn with_capacity(max_entries: usize) -> Self {
            Self {
                entries: DashMap::new(),
                max_entries: max_entries.max(1),
            }
        }

        pub(super) fn get(&self, origin: &str) -> Option<String> {
            self.entries.get(origin).map(|entry| entry.value().clone())
        }

        pub(super) fn set(&self, origin: String, nonce: String) {
            if !self.entries.contains_key(&origin) && self.entries.len() >= self.max_entries {
                // Bind the victim key before calling `remove`. In an `if let`,
                // temporaries in the scrutinee live until the end of the block,
                // so `self.entries.iter()`'s shard read guard would still be
                // held when `remove` requests a write lock on the same shard
                // (self-deadlock). Binding first drops the iterator here.
                let evict_key = self.entries.iter().next().map(|e| e.key().clone());
                if let Some(evict_key) = evict_key {
                    self.entries.remove(&evict_key);
                }
            }
            self.entries.insert(origin, nonce);
        }

        pub(super) fn len(&self) -> usize {
            self.entries.len()
        }
    }
}

#[cfg(any(feature = "shuttle", not(feature = "dashmap")))]
mod backend {
    use std::collections::HashMap;

    #[cfg(feature = "shuttle")]
    use shuttle::sync::Mutex;
    #[cfg(not(feature = "shuttle"))]
    use std::sync::Mutex;

    #[derive(Debug)]
    pub(super) struct Storage {
        entries: Mutex<HashMap<String, String>>,
        max_entries: usize,
    }

    impl Storage {
        pub(super) fn with_capacity(max_entries: usize) -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
                max_entries: max_entries.max(1),
            }
        }

        pub(super) fn get(&self, origin: &str) -> Option<String> {
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(origin)
                .cloned()
        }

        pub(super) fn set(&self, origin: String, nonce: String) {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if !entries.contains_key(&origin) && entries.len() >= self.max_entries {
                if let Some(evict_key) = entries.keys().next().cloned() {
                    entries.remove(&evict_key);
                }
            }
            entries.insert(origin, nonce);
        }

        pub(super) fn len(&self) -> usize {
            self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
        }
    }
}

/// Process-wide, concurrency-safe cache of the most recently observed
/// `DPoP-Nonce` per upstream origin.
#[derive(Debug)]
pub struct DpopNonceCache {
    storage: backend::Storage,
}

impl Default for DpopNonceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopNonceCache {
    /// Create a cache with the default capacity ([`DEFAULT_MAX_ORIGINS`]).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_ORIGINS)
    }

    /// Create a cache bounded to at most `max_entries` origins (minimum 1).
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            storage: backend::Storage::with_capacity(max_entries),
        }
    }

    /// Derive the RFC 6454 tuple origin (`scheme://host[:port]`) cache key for
    /// a request URL. Returns `None` if the URL does not parse or has an opaque
    /// (non-tuple) origin.
    pub fn origin_key(url: &str) -> Option<String> {
        let parsed = url::Url::parse(url).ok()?;
        let origin = parsed.origin();
        if origin.is_tuple() {
            Some(origin.ascii_serialization())
        } else {
            None
        }
    }

    /// Look up the cached nonce for `origin`, if any.
    pub fn get(&self, origin: &str) -> Option<String> {
        self.storage.get(origin)
    }

    /// Record the latest nonce advertised by `origin`.
    ///
    /// Ignores empty nonces. Always overwrites an existing origin's nonce
    /// (rotation), and evicts a single entry when inserting a new origin at
    /// capacity without clearing the rest of the cache.
    pub fn set(&self, origin: impl Into<String>, nonce: impl Into<String>) {
        let nonce = nonce.into();
        if nonce.is_empty() {
            return;
        }
        self.storage.set(origin.into(), nonce);
    }

    /// Number of origins currently stored in the cache.
    pub fn len(&self) -> usize {
        self.storage.len()
    }

    /// Returns `true` if the cache contains no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(all(test, not(feature = "shuttle")))]
mod tests {
    use super::*;

    #[test]
    fn origin_key_ignores_path_and_query() {
        let a = DpopNonceCache::origin_key("https://pds.example.com/xrpc/foo?x=1").unwrap();
        let b = DpopNonceCache::origin_key("https://pds.example.com/xrpc/bar").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn origin_key_distinguishes_scheme_and_port() {
        let https = DpopNonceCache::origin_key("https://pds.example.com/xrpc/foo").unwrap();
        let http = DpopNonceCache::origin_key("http://pds.example.com/xrpc/foo").unwrap();
        let alt_port = DpopNonceCache::origin_key("https://pds.example.com:8443/xrpc/foo").unwrap();
        assert_ne!(https, http);
        assert_ne!(https, alt_port);
    }

    #[test]
    fn origin_key_rejects_opaque_and_invalid_urls() {
        assert_eq!(DpopNonceCache::origin_key("not-a-url"), None);
        assert_eq!(DpopNonceCache::origin_key("data:text/plain,hello"), None);
        assert_eq!(DpopNonceCache::origin_key("file:///etc/passwd"), None);
    }

    #[test]
    fn get_set_roundtrip_and_overwrite() {
        let cache = DpopNonceCache::new();
        assert!(cache.is_empty());

        let origin = "https://pds.example.com";
        assert_eq!(cache.get(origin), None);

        cache.set(origin, "nonce-1");
        assert_eq!(cache.get(origin).as_deref(), Some("nonce-1"));
        assert_eq!(cache.len(), 1);

        // Rotation: newest nonce wins.
        cache.set(origin.to_string(), "nonce-2".to_string());
        assert_eq!(cache.get(origin).as_deref(), Some("nonce-2"));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn empty_nonce_is_not_stored_and_does_not_overwrite() {
        let cache = DpopNonceCache::new();
        cache.set("https://a.example.com", "");
        assert_eq!(cache.get("https://a.example.com"), None);
        assert!(cache.is_empty());

        cache.set("https://a.example.com", "nonce-1");
        cache.set("https://a.example.com", "");
        assert_eq!(
            cache.get("https://a.example.com").as_deref(),
            Some("nonce-1")
        );
    }

    #[test]
    fn single_entry_eviction_preserves_other_entries() {
        let cache = DpopNonceCache::with_capacity(3);
        cache.set("https://a.example.com", "n-a");
        cache.set("https://b.example.com", "n-b");
        cache.set("https://c.example.com", "n-c");
        assert_eq!(cache.len(), 3);

        // Adding a 4th origin evicts exactly 1 entry rather than clearing all.
        cache.set("https://d.example.com", "n-d");
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get("https://d.example.com").as_deref(), Some("n-d"));

        let surviving_old = [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com",
        ]
        .iter()
        .filter(|o| cache.get(o).is_some())
        .count();
        assert_eq!(surviving_old, 2);
    }

    #[test]
    fn bounded_size_evicts_under_pressure() {
        let cache = DpopNonceCache::with_capacity(16);
        for i in 0..40 {
            cache.set(format!("https://host{i}.example.com"), "n");
        }
        assert_eq!(cache.len(), 16);
    }
}
