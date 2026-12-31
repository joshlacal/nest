//! Per-origin DPoP nonce cache.
//!
//! Re-exports the canonical [`nest_security::DpopNonceCache`] backed by
//! `dashmap::DashMap` (via `nest-security`'s `dashmap` feature) for sharded
//! high-concurrency access across the XRPC proxy and chat poller.

pub use nest_security::DpopNonceCache;

#[cfg(test)]
mod tests {
    use super::*;
    use nest_security::DEFAULT_MAX_ORIGINS;

    #[test]
    fn bounded_size_evicts_under_pressure() {
        let cache = DpopNonceCache::new();
        for i in 0..(DEFAULT_MAX_ORIGINS + 10) {
            cache.set(format!("https://host{i}.example.com"), "n".to_string());
        }
        assert!(cache.len() <= DEFAULT_MAX_ORIGINS);
    }
}
