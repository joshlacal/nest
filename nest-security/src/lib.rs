//! Shared security primitives for `nest` services (`catbird` and `circle-appview`).
//!
//! Provides shared SSRF IP/hostname classification and a bounded, origin-scoped
//! [`DpopNonceCache`] parameterized by explicit service policies so each service
//! preserves its existing behavior while sharing one implementation (including
//! optional `dashmap` sharding and `shuttle` deterministic concurrency support).

#![forbid(unsafe_code)]

pub mod dpop_nonce_cache;
pub mod ssrf;

pub use dpop_nonce_cache::{
    DpopNonceCache, DpopNonceCachePolicy, EvictionPolicy, DEFAULT_MAX_ORIGINS,
};
pub use ssrf::{
    is_local_hostname, is_loopback_or_localhost, is_private_ip_with_policy,
    is_private_ipv4_with_policy, is_private_ipv6_with_policy, is_reserved_or_local_hostname,
    IpPolicy,
};
