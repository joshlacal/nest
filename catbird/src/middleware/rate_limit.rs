//! Rate Limiting Middleware
//!
//! Provides rate limiting to protect against abuse:
//! - Per-session rate limiting for XRPC proxy endpoints
//! - Per-IP rate limiting for authentication endpoints

use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use dashmap::DashMap;
use serde_json::json;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::metrics;

/// Rate limit configuration
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum requests allowed in the window
    pub max_requests: u32,
    /// Time window for rate limiting
    pub window: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 100,
            window: Duration::from_secs(60),
        }
    }
}

/// Default maximum number of distinct keys tracked in a [`RateLimiter`] map.
pub const DEFAULT_MAX_ENTRIES: usize = 50_000;

/// Interval between background cleanup sweeps for expired rate-limit entries.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Rate limit entry tracking requests for a key
#[derive(Debug, Clone)]
struct RateLimitEntry {
    count: u32,
    window_start: Instant,
    window: Duration,
}

/// In-memory rate limiter state
///
/// NOTE: This is per-instance only. For horizontal scaling behind a load balancer,
/// migrate to a Redis-backed sliding window or GCRA algorithm so rate limits
/// are shared across all Nest instances.
#[derive(Debug)]
pub struct RateLimiter {
    entries: DashMap<String, RateLimitEntry>,
    max_entries: usize,
    overflow_entry: Mutex<Option<RateLimitEntry>>,
    last_prune: Mutex<Option<Instant>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_ENTRIES)
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a rate limiter with an explicit maximum number of tracked keys.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: DashMap::new(),
            max_entries,
            overflow_entry: Mutex::new(None),
            last_prune: Mutex::new(None),
        }
    }

    /// Current number of tracked keys in the limiter map.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if no keys are currently tracked in the limiter map.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn check_entry(
        entry: &mut RateLimitEntry,
        now: Instant,
        config: &RateLimitConfig,
    ) -> Result<u32, u64> {
        if now.duration_since(entry.window_start) >= config.window {
            entry.count = 0;
            entry.window_start = now;
            entry.window = config.window;
        }
        if entry.count >= config.max_requests {
            let retry_after = config
                .window
                .as_secs()
                .saturating_sub(now.duration_since(entry.window_start).as_secs());
            return Err(retry_after.max(1));
        }
        entry.count += 1;
        Ok(config.max_requests - entry.count)
    }

    fn prune_if_due(&self, now: Instant, window: Duration) {
        let min_interval = (window / 2).min(Duration::from_secs(1));
        let should_prune = {
            let mut last = self
                .last_prune
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match *last {
                Some(prev) if now.duration_since(prev) < min_interval => false,
                _ => {
                    *last = Some(now);
                    true
                }
            }
        };
        if should_prune {
            self.entries
                .retain(|_, entry| now.duration_since(entry.window_start) < entry.window);
        }
    }

    /// Check if a request should be allowed for the given key
    /// Returns Ok(remaining) if allowed, Err(retry_after_secs) if rate limited
    pub async fn check(&self, key: &str, config: &RateLimitConfig) -> Result<u32, u64> {
        let now = Instant::now();
        if let Some(mut entry) = self.entries.get_mut(key) {
            return Self::check_entry(&mut entry, now, config);
        }

        if self.entries.len() >= self.max_entries {
            self.prune_if_due(now, config.window);
            if self.entries.len() >= self.max_entries {
                let mut guard = self
                    .overflow_entry
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let entry = guard.get_or_insert(RateLimitEntry {
                    count: 0,
                    window_start: now,
                    window: config.window,
                });
                return Self::check_entry(entry, now, config);
            }
        }

        let mut entry = self
            .entries
            .entry(key.to_string())
            .or_insert(RateLimitEntry {
                count: 0,
                window_start: now,
                window: config.window,
            });
        Self::check_entry(&mut entry, now, config)
    }

    /// Periodically clean up expired entries to prevent memory growth
    pub async fn cleanup(&self, max_age: Duration) {
        let now = Instant::now();
        self.entries.retain(|_, entry| {
            let age = now.duration_since(entry.window_start);
            age < max_age && age < entry.window
        });
        if let Ok(mut guard) = self.overflow_entry.lock() {
            if guard.as_ref().is_some_and(|e| {
                let age = now.duration_since(e.window_start);
                age >= max_age || age >= e.window
            }) {
                *guard = None;
            }
        }
    }
}

/// Byte rate limit configuration
#[derive(Debug, Clone)]
pub struct ByteRateLimitConfig {
    /// Maximum bytes allowed in the window
    pub max_bytes: u64,
    /// Time window for byte rate limiting
    pub window: Duration,
}

impl Default for ByteRateLimitConfig {
    fn default() -> Self {
        Self {
            max_bytes: 100 * 1024 * 1024, // 100 MB per window default
            window: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone)]
struct ByteRateLimitEntry {
    bytes: u64,
    window_start: Instant,
}

/// In-memory byte-rate limiter state for cumulative bandwidth tracking
#[derive(Debug, Default)]
pub struct ByteRateLimiter {
    entries: DashMap<String, ByteRateLimitEntry>,
    global_entry: Mutex<Option<ByteRateLimitEntry>>,
}

impl ByteRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check and record byte consumption for key. Returns Ok(()) if within budget, Err(retry_after) if exceeded.
    pub async fn check_and_record(
        &self,
        key: &str,
        bytes: u64,
        config: &ByteRateLimitConfig,
    ) -> Result<(), u64> {
        let now = Instant::now();

        if key == "global" {
            let mut guard = self
                .global_entry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = guard.get_or_insert(ByteRateLimitEntry {
                bytes: 0,
                window_start: now,
            });
            if now.duration_since(entry.window_start) >= config.window {
                entry.bytes = 0;
                entry.window_start = now;
            }
            if entry.bytes + bytes > config.max_bytes {
                let retry_after = config
                    .window
                    .as_secs()
                    .saturating_sub(now.duration_since(entry.window_start).as_secs());
                return Err(retry_after.max(1));
            }
            entry.bytes += bytes;
            return Ok(());
        }

        if let Some(mut entry) = self.entries.get_mut(key) {
            if now.duration_since(entry.window_start) >= config.window {
                entry.bytes = 0;
                entry.window_start = now;
            }
            if entry.bytes + bytes > config.max_bytes {
                let retry_after = config
                    .window
                    .as_secs()
                    .saturating_sub(now.duration_since(entry.window_start).as_secs());
                return Err(retry_after.max(1));
            }
            entry.bytes += bytes;
            return Ok(());
        }

        let mut entry = self
            .entries
            .entry(key.to_string())
            .or_insert(ByteRateLimitEntry {
                bytes: 0,
                window_start: now,
            });
        if now.duration_since(entry.window_start) >= config.window {
            entry.bytes = 0;
            entry.window_start = now;
        }
        if entry.bytes + bytes > config.max_bytes {
            let retry_after = config
                .window
                .as_secs()
                .saturating_sub(now.duration_since(entry.window_start).as_secs());
            return Err(retry_after.max(1));
        }
        entry.bytes += bytes;
        Ok(())
    }

    pub async fn cleanup(&self, max_age: Duration) {
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now.duration_since(entry.window_start) < max_age);
        if let Ok(mut guard) = self.global_entry.lock() {
            if guard
                .as_ref()
                .is_some_and(|e| now.duration_since(e.window_start) >= max_age)
            {
                *guard = None;
            }
        }
    }
}

/// Shared rate limiter state for the application
#[derive(Clone)]
pub struct RateLimitState {
    /// Rate limiter for session-based limits (XRPC proxy)
    pub session_limiter: Arc<RateLimiter>,
    /// Rate limiter for IP-based limits (auth endpoints)
    pub ip_limiter: Arc<RateLimiter>,
    /// Rate limiter for per-session byte consumption
    pub session_byte_limiter: Arc<ByteRateLimiter>,
    /// Rate limiter for global byte consumption
    pub global_byte_limiter: Arc<ByteRateLimiter>,
    /// Configuration for session-based rate limiting
    pub session_config: RateLimitConfig,
    /// Configuration for IP-based rate limiting
    pub ip_config: RateLimitConfig,
    /// Configuration for session byte-rate limiting (100MB/min)
    pub session_byte_config: ByteRateLimitConfig,
    /// Configuration for global byte-rate limiting (1GB/min)
    pub global_byte_config: ByteRateLimitConfig,
    /// Allowlist of trusted reverse proxy CIDRs. If empty, forwarding headers are ignored.
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl Default for RateLimitState {
    fn default() -> Self {
        Self {
            session_limiter: Arc::new(RateLimiter::new()),
            ip_limiter: Arc::new(RateLimiter::new()),
            session_byte_limiter: Arc::new(ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(ByteRateLimiter::new()),
            session_config: RateLimitConfig {
                max_requests: 1200,
                window: Duration::from_secs(60),
            },
            ip_config: RateLimitConfig {
                max_requests: 20,
                window: Duration::from_secs(60),
            },
            session_byte_config: ByteRateLimitConfig {
                max_bytes: 100 * 1024 * 1024, // 100 MB/min per session
                window: Duration::from_secs(60),
            },
            global_byte_config: ByteRateLimitConfig {
                max_bytes: 1024 * 1024 * 1024, // 1 GB/min global
                window: Duration::from_secs(60),
            },
            trusted_proxies: Vec::new(),
        }
    }
}

impl RateLimitState {
    /// Create a new rate limit state with custom configurations
    pub fn new(
        session_config: RateLimitConfig,
        ip_config: RateLimitConfig,
        trusted_proxies: Vec<ipnet::IpNet>,
    ) -> Self {
        Self {
            session_limiter: Arc::new(RateLimiter::new()),
            ip_limiter: Arc::new(RateLimiter::new()),
            session_byte_limiter: Arc::new(ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(ByteRateLimiter::new()),
            session_config,
            ip_config,
            session_byte_config: ByteRateLimitConfig {
                max_bytes: 100 * 1024 * 1024,
                window: Duration::from_secs(60),
            },
            global_byte_config: ByteRateLimitConfig {
                max_bytes: 1024 * 1024 * 1024,
                window: Duration::from_secs(60),
            },
            trusted_proxies,
        }
    }

    /// Create a rate limit state with default configurations and trusted proxy allowlist
    pub fn with_trusted_proxies(trusted_proxies: Vec<ipnet::IpNet>) -> Self {
        Self {
            trusted_proxies,
            ..Self::default()
        }
    }
    /// Check and record byte consumption for session and global limiters.
    /// Returns Ok(()) if within budget, Err(retry_after) if exceeded.
    pub async fn check_and_record_bytes(&self, session_id: &str, bytes: u64) -> Result<(), u64> {
        self.session_byte_limiter
            .check_and_record(session_id, bytes, &self.session_byte_config)
            .await?;
        self.global_byte_limiter
            .check_and_record("global", bytes, &self.global_byte_config)
            .await?;
        Ok(())
    }

    /// Start background cleanup task
    pub fn start_cleanup_task(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            loop {
                interval.tick().await;
                self.session_limiter.cleanup(Duration::from_secs(120)).await;
                self.ip_limiter.cleanup(Duration::from_secs(120)).await;
                self.session_byte_limiter
                    .cleanup(Duration::from_secs(120))
                    .await;
                self.global_byte_limiter
                    .cleanup(Duration::from_secs(120))
                    .await;
                tracing::debug!("Rate limiter cleanup completed");
            }
        });
    }
}

/// Response for rate limit exceeded
fn rate_limit_response(retry_after: u64) -> Response {
    let body = Json(json!({
        "error": "rate_limit_exceeded",
        "message": "Too many requests. Please slow down.",
        "retry_after": retry_after,
    }));

    (
        StatusCode::TOO_MANY_REQUESTS,
        [("Retry-After", retry_after.to_string())],
        body,
    )
        .into_response()
}

/// Extract client IP from request.
/// Only trusts forwarding headers (X-Forwarded-For, X-Real-IP) if the immediate
/// connection peer matches an explicit trusted-proxy CIDR in `trusted_proxies`.
pub fn extract_client_ip(req: &Request<Body>, trusted_proxies: &[ipnet::IpNet]) -> Option<IpAddr> {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let Some(peer) = peer_ip else {
        return None;
    };

    // If trusted_proxies is empty or peer is not in trusted_proxies, ignore forwarding headers
    let is_trusted_proxy = trusted_proxies.iter().any(|net| net.contains(&peer));
    if !is_trusted_proxy {
        return Some(peer);
    }

    // Trusted proxy: walk all X-Forwarded-For headers and comma-separated entries
    // from right to left, skipping trusted proxy hops and returning the rightmost
    // untrusted client IP. Stop immediately on any malformed/unparseable entry so
    // an earlier spoofed IP is never trusted past garbage input.
    'xff: for forwarded in req.headers().get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = forwarded.to_str() else {
            break;
        };
        for raw_entry in value.rsplit(',') {
            let candidate = raw_entry.trim();
            let Ok(ip) = candidate.parse::<IpAddr>() else {
                break 'xff;
            };
            if trusted_proxies.iter().any(|net| net.contains(&ip)) {
                continue;
            }
            return Some(ip);
        }
    }

    // Check X-Real-IP header
    if let Some(real_ip) = req.headers().get("x-real-ip") {
        if let Ok(value) = real_ip.to_str() {
            if let Ok(ip) = value.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }

    Some(peer)
}

/// Extract session fingerprint from request for rate limiting.
/// Hashes the raw token to prevent logging or exposing replayable credentials.
pub fn extract_session_for_rate_limit(req: &Request<Body>) -> Option<String> {
    use sha2::{Digest, Sha256};

    let raw_token = if let Some(auth_header) = req.headers().get("authorization") {
        auth_header
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("Bearer ").map(|t| t.to_string()))
    } else {
        let cookies = req
            .headers()
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join("; ");

        let mut token = None;
        for cookie in cookies.split(';') {
            let parts: Vec<&str> = cookie.trim().splitn(2, '=').collect();
            if parts.len() == 2 && parts[0] == "catbird_session" {
                token = Some(parts[1].to_string());
                break;
            }
        }
        token
    };

    raw_token.map(|t| {
        let hash = Sha256::digest(t.as_bytes());
        let mut hex_str = String::with_capacity(32);
        for byte in &hash[..16] {
            use std::fmt::Write;
            let _ = write!(&mut hex_str, "{:02x}", byte);
        }
        hex_str
    })
}

/// Per-session rate limiting middleware for XRPC proxy endpoints
/// Limits: 100 requests per minute per session
pub async fn session_rate_limit(
    State(rate_limit): State<Arc<RateLimitState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Extract session ID for rate limiting
    let key = match extract_session_for_rate_limit(&req) {
        Some(session_fp) => format!("session:{}", session_fp),
        None => {
            // No session - use IP as fallback
            match extract_client_ip(&req, &rate_limit.trusted_proxies) {
                Some(ip) => format!("ip:{}", ip),
                None => "unknown".to_string(),
            }
        }
    };

    match rate_limit
        .session_limiter
        .check(&key, &rate_limit.session_config)
        .await
    {
        Ok(remaining) => {
            tracing::trace!(key = %key, remaining = remaining, "Session rate limit check passed");
            next.run(req).await
        }
        Err(retry_after) => {
            tracing::warn!(key = %key, retry_after = retry_after, "Session rate limit exceeded");
            metrics::record_rate_limit_exceeded("xrpc");
            rate_limit_response(retry_after)
        }
    }
}

/// Per-IP rate limiting middleware for auth endpoints
/// Limits: 10 requests per minute per IP
pub async fn ip_rate_limit(
    State(rate_limit): State<Arc<RateLimitState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let key = match extract_client_ip(&req, &rate_limit.trusted_proxies) {
        Some(ip) => format!("auth:{}", ip),
        None => "auth:unknown".to_string(),
    };

    match rate_limit
        .ip_limiter
        .check(&key, &rate_limit.ip_config)
        .await
    {
        Ok(remaining) => {
            tracing::trace!(key = %key, remaining = remaining, "IP rate limit check passed");
            next.run(req).await
        }
        Err(retry_after) => {
            tracing::warn!(key = %key, retry_after = retry_after, "Auth rate limit exceeded");
            metrics::record_rate_limit_exceeded("auth");
            rate_limit_response(retry_after)
        }
    }
}

/// Pre-authentication ceiling for `blue.catbird.push.deliver`, per source IP.
///
/// The caller is a delivery service, not a person signing in: one service
/// sends every wake for its users from a handful of addresses. The gateway
/// already limits each verified service to 600 wakes a minute and each push
/// key to 30, so this ceiling only bounds the work an unverified caller can
/// cause (token parsing and DID resolution). It is set to twice the verified
/// budget so the per-service bucket, not this one, is what a legitimate
/// service runs into.
pub const PUSH_DELIVER_IP_LIMIT: RateLimitConfig = RateLimitConfig {
    max_requests: 1200,
    window: Duration::from_secs(60),
};

/// Per-IP rate limiting for `blue.catbird.push.deliver`.
///
/// Counted under its own `deliver:` keys so that wake traffic and sign-in
/// traffic from the same address can never exhaust each other's budget. The
/// refusal uses the XRPC `RateLimited` error the gateway returns for its own
/// per-service and per-key limits.
pub async fn push_deliver_ip_rate_limit(
    State(rate_limit): State<Arc<RateLimitState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let key = match extract_client_ip(&req, &rate_limit.trusted_proxies) {
        Some(ip) => format!("deliver:{}", ip),
        None => "deliver:unknown".to_string(),
    };

    match rate_limit
        .ip_limiter
        .check(&key, &PUSH_DELIVER_IP_LIMIT)
        .await
    {
        Ok(_) => next.run(req).await,
        Err(retry_after) => {
            tracing::warn!(key = %key, retry_after = retry_after, "Push deliver rate limit exceeded");
            metrics::record_rate_limit_exceeded("push_deliver");
            (
                StatusCode::TOO_MANY_REQUESTS,
                [("Retry-After", retry_after.to_string())],
                Json(json!({
                    "error": "RateLimited",
                    "message": "Push delivery rate limit exceeded",
                })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter_allows_within_limit() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            max_requests: 5,
            window: Duration::from_secs(60),
        };

        for i in 0..5 {
            let result = limiter.check("test", &config).await;
            assert!(result.is_ok(), "Request {} should be allowed", i);
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_blocks_over_limit() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            max_requests: 3,
            window: Duration::from_secs(60),
        };

        // Use up the limit
        for _ in 0..3 {
            let result = limiter.check("test", &config).await;
            assert!(result.is_ok());
        }

        // Should be blocked
        let result = limiter.check("test", &config).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_different_keys() {
        let limiter = RateLimiter::new();
        let config = RateLimitConfig {
            max_requests: 2,
            window: Duration::from_secs(60),
        };

        // Key A uses its limit
        for _ in 0..2 {
            assert!(limiter.check("key_a", &config).await.is_ok());
        }
        assert!(limiter.check("key_a", &config).await.is_err());

        // Key B should still work
        assert!(limiter.check("key_b", &config).await.is_ok());
    }

    #[test]
    fn test_extract_client_ip_with_untrusted_peer_ignores_forwarded_headers() {
        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.195, 10.0.0.1")
            .header("x-real-ip", "203.0.113.195")
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 50], 8080))))
            .body(Body::empty())
            .unwrap();

        // Default empty trusted_proxies: immediate peer IP is used, X-Forwarded-For ignored
        let ip = extract_client_ip(&req, &[]).unwrap();
        assert_eq!(ip, IpAddr::from([198, 51, 100, 50]));
    }

    #[test]
    fn test_extract_client_ip_with_trusted_peer_honors_forwarded_headers() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.195, 10.0.0.1")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();

        let ip = extract_client_ip(&req, &[trusted_net]).unwrap();
        assert_eq!(ip, IpAddr::from([203, 0, 113, 195]));
    }

    #[test]
    fn test_extract_session_for_rate_limit_hashes_bearer() {
        let raw_token = "550e8400-e29b-41d4-a716-446655440000";
        let req = Request::builder()
            .header("authorization", format!("Bearer {raw_token}"))
            .body(Body::empty())
            .unwrap();

        let fp = extract_session_for_rate_limit(&req).unwrap();
        assert_ne!(fp, raw_token);
        assert!(!fp.contains(raw_token));
        assert_eq!(fp.len(), 32); // 16 bytes in hex = 32 chars
    }

    #[test]
    fn test_extract_client_ip_with_conflicting_headers_and_trusted_peer() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        // Multiple IPs in X-Forwarded-For: walk right-to-left past trusted proxies
        // to the rightmost untrusted IP, taking precedence over X-Real-IP.
        let req = Request::builder()
            .header("x-forwarded-for", "198.51.100.1, 10.0.0.2, 10.0.0.3")
            .header("x-real-ip", "198.51.100.2")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();

        let ip = extract_client_ip(&req, &[trusted_net]).unwrap();
        assert_eq!(ip, IpAddr::from([198, 51, 100, 1]));
    }

    #[test]
    fn test_extract_client_ip_ignores_spoofed_leftmost_xff() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        // Attacker injects 198.51.100.1 on the left; trusted proxy appends real client 203.0.113.9
        let req = Request::builder()
            .header("x-forwarded-for", "198.51.100.1, 203.0.113.9, 10.0.0.2")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();

        let ip = extract_client_ip(&req, &[trusted_net]).unwrap();
        assert_eq!(ip, IpAddr::from([203, 0, 113, 9]));
    }

    #[test]
    fn test_extract_client_ip_multi_hop_and_multiple_xff_headers() {
        let trusted_net_a: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();
        let trusted_net_b: ipnet::IpNet = "172.16.0.0/12".parse().unwrap();
        // Multiple X-Forwarded-For headers in request order; rightmost untrusted IP across both wins
        let req = Request::builder()
            .header("x-forwarded-for", "198.51.100.1, 203.0.113.42")
            .header("x-forwarded-for", "172.16.0.5, 10.0.0.2")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();

        let ip = extract_client_ip(&req, &[trusted_net_a, trusted_net_b]).unwrap();
        assert_eq!(ip, IpAddr::from([203, 0, 113, 42]));
    }

    #[test]
    fn test_extract_client_ip_all_trusted_xff_falls_back_to_real_ip_then_peer() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();

        // All XFF hops are trusted -> fall back to X-Real-IP
        let req_with_real_ip = Request::builder()
            .header("x-forwarded-for", "10.0.0.2, 10.0.0.3")
            .header("x-real-ip", "203.0.113.77")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_client_ip(&req_with_real_ip, &[trusted_net]).unwrap(),
            IpAddr::from([203, 0, 113, 77])
        );

        // All XFF hops are trusted and no X-Real-IP -> fall back to peer
        let req_peer_only = Request::builder()
            .header("x-forwarded-for", "10.0.0.2, 10.0.0.3")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_client_ip(&req_peer_only, &[trusted_net]).unwrap(),
            IpAddr::from([10, 0, 0, 1])
        );
    }

    #[test]
    fn test_extract_client_ip_malformed_xff_does_not_trust_earlier_spoofed_ip() {
        let trusted_net: ipnet::IpNet = "10.0.0.0/8".parse().unwrap();

        // Malformed token right of spoofed IP: must stop walking left and fall back to peer
        let req = Request::builder()
            .header("x-forwarded-for", "198.51.100.1, not-an-ip, 10.0.0.2")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_client_ip(&req, &[trusted_net]).unwrap(),
            IpAddr::from([10, 0, 0, 1])
        );

        // Empty token right of spoofed IP: must stop walking left and fall back to X-Real-IP
        let req_empty = Request::builder()
            .header("x-forwarded-for", "198.51.100.1, , 10.0.0.2")
            .header("x-real-ip", "203.0.113.88")
            .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 8080))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            extract_client_ip(&req_empty, &[trusted_net]).unwrap(),
            IpAddr::from([203, 0, 113, 88])
        );
    }

    #[tokio::test]
    async fn test_rate_limiter_enforces_max_entries_and_overflow_bucket() {
        let limiter = RateLimiter::with_max_entries(2);
        let config = RateLimitConfig {
            max_requests: 2,
            window: Duration::from_secs(60),
        };

        // Fill up to capacity with two distinct keys
        assert!(limiter.check("ip:1", &config).await.is_ok());
        assert!(limiter.check("ip:2", &config).await.is_ok());
        assert_eq!(limiter.len(), 2);

        // Additional unique keys must not grow the map past max_entries and share overflow bucket
        assert!(limiter.check("ip:3", &config).await.is_ok());
        assert!(limiter.check("ip:4", &config).await.is_ok());
        assert_eq!(limiter.len(), 2);

        // Overflow bucket is now exhausted (max_requests = 2)
        assert!(limiter.check("ip:5", &config).await.is_err());
        assert_eq!(limiter.len(), 2);

        // Existing tracked keys still retain their own budgets
        assert!(limiter.check("ip:1", &config).await.is_ok());
        assert!(limiter.check("ip:1", &config).await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_prunes_expired_entries_at_capacity() {
        let limiter = RateLimiter::with_max_entries(2);
        let config = RateLimitConfig {
            max_requests: 2,
            window: Duration::from_millis(30),
        };

        assert!(limiter.check("ip:1", &config).await.is_ok());
        assert!(limiter.check("ip:2", &config).await.is_ok());
        assert_eq!(limiter.len(), 2);

        // Wait for entries to expire
        tokio::time::sleep(Duration::from_millis(45)).await;

        // Next unique key should prune expired entries and be inserted normally
        assert!(limiter.check("ip:3", &config).await.is_ok());
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn test_extract_client_ip_missing_connect_info_returns_none() {
        let req = Request::builder()
            .header("x-forwarded-for", "198.51.100.1")
            .body(Body::empty())
            .unwrap();

        let ip = extract_client_ip(&req, &[]);
        assert!(ip.is_none());
    }

    mod push_deliver {
        use super::*;
        use axum::{middleware::from_fn_with_state, routing::post, Router};
        use tower::ServiceExt;

        const DS_ADDR: &str = "203.0.113.7:443";

        /// One limiter state shared by a sign-in route and the deliver route,
        /// mounted the way `routes::atproto::create_router` mounts them.
        fn app(state: Arc<RateLimitState>) -> Router {
            Router::new()
                .route(
                    "/auth/login",
                    post(|| async { "login" })
                        .layer(from_fn_with_state(state.clone(), ip_rate_limit)),
                )
                .route(
                    "/xrpc/blue.catbird.push.deliver",
                    post(|| async { "wake" })
                        .layer(from_fn_with_state(state, push_deliver_ip_rate_limit)),
                )
        }

        async fn post_from(app: &Router, path: &str, addr: &str) -> Response {
            let mut req = Request::builder()
                .method("POST")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(addr.parse::<SocketAddr>().unwrap()));
            app.clone().oneshot(req).await.unwrap()
        }

        #[tokio::test]
        async fn a_delivery_service_is_not_held_to_the_sign_in_limit() {
            let state = Arc::new(RateLimitState::default());
            let sign_in_limit = state.ip_config.max_requests;
            let app = app(state);

            // Ten times the sign-in limit, all from the one address a
            // delivery service sends from.
            for n in 0..sign_in_limit * 10 {
                let resp = post_from(&app, "/xrpc/blue.catbird.push.deliver", DS_ADDR).await;
                assert_eq!(resp.status(), StatusCode::OK, "wake {n} was refused");
            }
        }

        #[tokio::test]
        async fn wakes_and_sign_ins_from_one_address_do_not_share_a_budget() {
            let state = Arc::new(RateLimitState::default());
            let sign_in_limit = state.ip_config.max_requests;
            let app = app(state);

            // Wake traffic does not spend the sign-in budget...
            for _ in 0..sign_in_limit * 3 {
                post_from(&app, "/xrpc/blue.catbird.push.deliver", DS_ADDR).await;
            }
            for n in 0..sign_in_limit {
                let resp = post_from(&app, "/auth/login", DS_ADDR).await;
                assert_eq!(resp.status(), StatusCode::OK, "sign-in {n} was refused");
            }
            let resp = post_from(&app, "/auth/login", DS_ADDR).await;
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

            // ...and an exhausted sign-in budget does not block wakes.
            let resp = post_from(&app, "/xrpc/blue.catbird.push.deliver", DS_ADDR).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[tokio::test]
        async fn the_deliver_ceiling_is_per_address_and_answers_with_rate_limited() {
            let app = app(Arc::new(RateLimitState::default()));

            for n in 0..PUSH_DELIVER_IP_LIMIT.max_requests {
                let resp = post_from(&app, "/xrpc/blue.catbird.push.deliver", DS_ADDR).await;
                assert_eq!(resp.status(), StatusCode::OK, "wake {n} was refused");
            }
            let resp = post_from(&app, "/xrpc/blue.catbird.push.deliver", DS_ADDR).await;
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(resp.headers().contains_key("retry-after"));
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"], "RateLimited");

            // Another address still has its own budget.
            let resp = post_from(&app, "/xrpc/blue.catbird.push.deliver", "198.51.100.9:443").await;
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }
}
