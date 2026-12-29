//! Shared security primitives for `nest` services (`catbird` and `circle-appview`).
//!
//! Provides canonical SSRF IP/hostname classification and a bounded,
//! origin-scoped [`DpopNonceCache`] with optional `dashmap` sharding and
//! `shuttle` deterministic concurrency support.

#![forbid(unsafe_code)]

pub mod dpop_nonce_cache;
pub mod ssrf;

pub use dpop_nonce_cache::{DpopNonceCache, DEFAULT_MAX_ORIGINS};
pub use ssrf::{
    is_loopback_or_localhost, is_private_ip, is_private_ipv4, is_private_ipv6,
    is_reserved_or_local_hostname, is_true_localhost_hostname,
};
