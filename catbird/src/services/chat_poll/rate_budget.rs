use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Minimum backoff duration after a 429 response (15 seconds).
pub const MIN_RETRY_AFTER_SECS: u64 = 15;

/// Maximum allowed backoff duration (1 hour / 3600 seconds) to prevent worker paralysis.
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// Default backoff duration when Retry-After and RateLimit-Reset are absent or unparseable.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 60;

/// Per-PDS host token bucket refill rate (4 req/s = 40% of a PDS's 3,000 req / 5 min
/// global-ip cap), leaving 60% headroom for interactive user XRPC proxy traffic.
pub const DEFAULT_PER_HOST_REFILL_RATE: f64 = 4.0;

/// Per-PDS host burst capacity.
pub const DEFAULT_PER_HOST_BURST: f64 = 20.0;

/// Fallback PDS window size when `RateLimit-Remaining` is present without `RateLimit-Limit`.
const DEFAULT_PDS_LIMIT: u64 = 3000;

/// Fallback pressure TTL when `RateLimit-Reset` is absent.
const PRESSURE_WINDOW_FALLBACK: Duration = Duration::from_secs(300);

/// Parsed ATProto / Bluesky rate-limit response headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RateLimitHeaders {
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    pub reset_epoch_secs: Option<u64>,
}

impl RateLimitHeaders {
    pub fn from_headers(headers: &reqwest::header::HeaderMap) -> Self {
        Self {
            limit: parse_u64_header(headers, "ratelimit-limit"),
            remaining: parse_u64_header(headers, "ratelimit-remaining"),
            reset_epoch_secs: parse_u64_header(headers, "ratelimit-reset"),
        }
    }
}

fn parse_u64_header(headers: &reqwest::header::HeaderMap, name: &str) -> Option<u64> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
}

/// Scope of an upstream HTTP 429 response on `chat.bsky.convo.getLog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitScope {
    /// The PDS's own `global-ip` limiter rejected the request (`RateLimit-Remaining == 0`
    /// or header absent). Back off all accounts on that PDS host.
    PdsHost,
    /// The PDS still had remaining IP quota (`RateLimit-Remaining > 0`), so the 429
    /// came from upstream `api.bsky.chat` for this DID. Back off only this account.
    AccountOnly,
}

/// Classify whether a 429 applies to the entire PDS host or only the polled account.
pub fn classify_429_scope(headers: &RateLimitHeaders) -> RateLimitScope {
    match headers.remaining {
        Some(rem) if rem > 0 => RateLimitScope::AccountOnly,
        _ => RateLimitScope::PdsHost,
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse and clamp a Retry-After header or string payload to [MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS].
/// Never panics on overflow or negative values.
pub fn parse_and_clamp_retry_after(raw: Option<&str>) -> u64 {
    parse_explicit_retry_after(raw).unwrap_or(DEFAULT_RETRY_AFTER_SECS)
}

fn parse_explicit_retry_after(raw: Option<&str>) -> Option<u64> {
    let raw_str = raw?;
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS));
    }
    if let Ok(signed) = trimmed.parse::<i64>() {
        if signed <= 0 {
            return Some(MIN_RETRY_AFTER_SECS);
        }
        return Some((signed as u64).clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS));
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(MAX_RETRY_AFTER_SECS);
    }
    None
}

/// Resolve the effective 429 backoff seconds:
/// 1. Prefer explicit `Retry-After` if valid.
/// 2. Otherwise fall back to `RateLimit-Reset - now` (clamped).
/// 3. Otherwise use `DEFAULT_RETRY_AFTER_SECS`.
pub fn resolve_retry_after_secs(
    retry_after_header: Option<&str>,
    rate_limit_headers: &RateLimitHeaders,
    now_secs: u64,
) -> u64 {
    if let Some(secs) = parse_explicit_retry_after(retry_after_header) {
        return secs;
    }
    if let Some(reset_secs) = rate_limit_headers.reset_epoch_secs {
        let delta = reset_secs.saturating_sub(now_secs);
        return delta.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS);
    }
    DEFAULT_RETRY_AFTER_SECS
}

struct HostPressure {
    multiplier: u32,
    paused_until: Option<Instant>,
    expires_at: Instant,
}

pub struct PdsRateBudget {
    buckets: Mutex<HashMap<String, TokenBucket>>,
    pressure: Mutex<HashMap<String, HostPressure>>,
    global_bucket: Mutex<TokenBucket>,
}

struct TokenBucket {
    tokens: f64,
    max_tokens: f64,
    refill_rate: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(max_tokens: f64, refill_rate: f64) -> Self {
        Self {
            tokens: max_tokens,
            max_tokens,
            refill_rate,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.max_tokens);
        self.last_refill = now;
    }

    fn backoff(&mut self, duration: Duration) {
        let max_duration = Duration::from_secs(MAX_RETRY_AFTER_SECS);
        let safe_duration = duration.min(max_duration);
        self.tokens = 0.0;
        let now = Instant::now();
        self.last_refill = now
            .checked_add(safe_duration)
            .unwrap_or_else(|| now + max_duration);
    }
}

impl PdsRateBudget {
    pub fn new(global_rate: f64) -> Self {
        let global_burst = global_rate.clamp(30.0, 100.0);
        Self {
            buckets: Mutex::new(HashMap::new()),
            pressure: Mutex::new(HashMap::new()),
            global_bucket: Mutex::new(TokenBucket::new(global_burst, global_rate)),
        }
    }

    /// Update per-PDS dynamic pacing from `RateLimit-*` response headers.
    ///
    /// Returns `true` when the PDS host is under headroom pressure (`<30%` remaining)
    /// and polling intervals are being stretched or paused.
    pub fn record_rate_limit_headers(&self, pds_host: &str, headers: &RateLimitHeaders) -> bool {
        let Some(remaining) = headers.remaining else {
            return false;
        };
        let limit = headers
            .limit
            .filter(|&l| l > 0)
            .unwrap_or(DEFAULT_PDS_LIMIT);
        let ratio = remaining as f64 / limit as f64;
        let now = Instant::now();
        let ttl = headers
            .reset_epoch_secs
            .map(|reset| {
                let delta = reset.saturating_sub(now_epoch_secs()).clamp(5, 300);
                Duration::from_secs(delta)
            })
            .unwrap_or(PRESSURE_WINDOW_FALLBACK);

        let mut pressure = self.pressure.lock().unwrap();
        if ratio >= 0.30 {
            pressure.remove(pds_host);
            return false;
        }

        let (multiplier, paused_until) = if ratio < 0.05 {
            (4, Some(now + ttl))
        } else if ratio < 0.15 {
            (4, None)
        } else {
            (2, None)
        };

        pressure.insert(
            pds_host.to_string(),
            HostPressure {
                multiplier,
                paused_until,
                expires_at: now + ttl,
            },
        );
        true
    }

    /// Current poll-interval multiplier (`1`, `2`, or `4`) for the given PDS host.
    pub fn interval_multiplier(&self, pds_host: &str) -> u32 {
        let now = Instant::now();
        let mut pressure = self.pressure.lock().unwrap();
        match pressure.get(pds_host) {
            Some(entry) if now < entry.expires_at => entry.multiplier,
            Some(_) => {
                pressure.remove(pds_host);
                1
            }
            None => 1,
        }
    }

    /// Returns `true` if the PDS host currently has an active headroom-pressure throttle.
    pub fn is_host_under_pressure(&self, pds_host: &str) -> bool {
        self.interval_multiplier(pds_host) > 1
    }

    /// Attempt to acquire a token for the given PDS host.
    ///
    /// Returns `true` if the host is not paused by low headroom and both the global
    /// budget and per-host bucket have capacity; `false` otherwise. When the global
    /// bucket has capacity but the per-host bucket is empty, the consumed global
    /// token is returned so it is not wasted.
    pub fn try_acquire(&self, pds_host: &str) -> bool {
        {
            let now = Instant::now();
            let mut pressure = self.pressure.lock().unwrap();
            if let Some(entry) = pressure.get(pds_host) {
                if now >= entry.expires_at {
                    pressure.remove(pds_host);
                } else if entry.paused_until.is_some_and(|until| now < until) {
                    return false;
                }
            }
        }
        {
            let mut global = self.global_bucket.lock().unwrap();
            if !global.try_consume() {
                return false;
            }
        }
        {
            let mut buckets = self.buckets.lock().unwrap();
            let bucket = buckets.entry(pds_host.to_string()).or_insert_with(|| {
                TokenBucket::new(DEFAULT_PER_HOST_BURST, DEFAULT_PER_HOST_REFILL_RATE)
            });
            if !bucket.try_consume() {
                // Return the global token we already consumed.
                let mut global = self.global_bucket.lock().unwrap();
                global.tokens = (global.tokens + 1.0).min(global.max_tokens);
                return false;
            }
        }
        true
    }

    /// Apply a back-off to the per-host bucket (e.g. after a PDS-scoped 429 response).
    /// The bucket tokens are zeroed and the refill clock is shifted forward by
    /// `duration`, effectively preventing any requests to that host until the
    /// duration has elapsed.
    pub fn backoff_host(&self, pds_host: &str, duration: Duration) {
        let max_duration = Duration::from_secs(MAX_RETRY_AFTER_SECS);
        let safe_duration = duration.min(max_duration);
        let mut buckets = self.buckets.lock().unwrap();
        let bucket = buckets.entry(pds_host.to_string()).or_insert_with(|| {
            TokenBucket::new(DEFAULT_PER_HOST_BURST, DEFAULT_PER_HOST_REFILL_RATE)
        });
        bucket.backoff(safe_duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_clamp_retry_after_boundaries() {
        assert_eq!(parse_and_clamp_retry_after(None), 60);
        assert_eq!(parse_and_clamp_retry_after(Some("")), 60);
        assert_eq!(parse_and_clamp_retry_after(Some("invalid")), 60);
        assert_eq!(parse_and_clamp_retry_after(Some("-5")), 15);
        assert_eq!(parse_and_clamp_retry_after(Some("0")), 15);
        // Boundary below 15
        assert_eq!(parse_and_clamp_retry_after(Some("14")), 15);
        // Exactly at min limit
        assert_eq!(parse_and_clamp_retry_after(Some("15")), 15);
        // Middle valid values
        assert_eq!(parse_and_clamp_retry_after(Some("30")), 30);
        assert_eq!(parse_and_clamp_retry_after(Some("120")), 120);
        assert_eq!(parse_and_clamp_retry_after(Some("3599")), 3599);
        // Exactly at max limit
        assert_eq!(parse_and_clamp_retry_after(Some("3600")), 3600);
        // Boundary above 3600
        assert_eq!(parse_and_clamp_retry_after(Some("3601")), 3600);
        // Extreme values near i64::MAX and u64::MAX
        assert_eq!(
            parse_and_clamp_retry_after(Some(&i64::MAX.to_string())),
            3600
        );
        assert_eq!(
            parse_and_clamp_retry_after(Some(&u64::MAX.to_string())),
            3600
        );
        assert_eq!(
            parse_and_clamp_retry_after(Some("999999999999999999999999999999")),
            3600
        );
    }

    #[test]
    fn test_parse_rate_limit_headers_and_429_scope_classification() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("ratelimit-limit", "3000".parse().unwrap());
        headers.insert("ratelimit-remaining", "2841".parse().unwrap());
        headers.insert("ratelimit-reset", "1799999999".parse().unwrap());

        let parsed = RateLimitHeaders::from_headers(&headers);
        assert_eq!(parsed.limit, Some(3000));
        assert_eq!(parsed.remaining, Some(2841));
        assert_eq!(parsed.reset_epoch_secs, Some(1799999999));
        assert_eq!(classify_429_scope(&parsed), RateLimitScope::AccountOnly);

        let exhausted = RateLimitHeaders {
            limit: Some(3000),
            remaining: Some(0),
            reset_epoch_secs: Some(1050),
        };
        assert_eq!(classify_429_scope(&exhausted), RateLimitScope::PdsHost);
        assert_eq!(
            resolve_retry_after_secs(None, &exhausted, 1000),
            50,
            "missing Retry-After falls back to ratelimit-reset delta"
        );
        assert_eq!(
            resolve_retry_after_secs(Some("25"), &exhausted, 1000),
            25,
            "explicit Retry-After wins over ratelimit-reset"
        );

        let absent = RateLimitHeaders::default();
        assert_eq!(classify_429_scope(&absent), RateLimitScope::PdsHost);
        assert_eq!(resolve_retry_after_secs(None, &absent, 1000), 60);
    }

    #[test]
    fn test_pds_pressure_multiplier_and_low_headroom_pause() {
        let budget = PdsRateBudget::new(80.0);
        let host = "inkcap.us-east.host.bsky.network";
        let future_reset = now_epoch_secs() + 120;

        assert_eq!(budget.interval_multiplier(host), 1);

        // Plenty of headroom (>=30%): 1x
        let throttled = budget.record_rate_limit_headers(
            host,
            &RateLimitHeaders {
                limit: Some(3000),
                remaining: Some(2000),
                reset_epoch_secs: Some(future_reset),
            },
        );
        assert!(!throttled);
        assert_eq!(budget.interval_multiplier(host), 1);

        // Moderate pressure (15%-30%): 2x
        let throttled = budget.record_rate_limit_headers(
            host,
            &RateLimitHeaders {
                limit: Some(3000),
                remaining: Some(700),
                reset_epoch_secs: Some(future_reset),
            },
        );
        assert!(throttled);
        assert_eq!(budget.interval_multiplier(host), 2);

        // High pressure (5%-15%): 4x
        let throttled = budget.record_rate_limit_headers(
            host,
            &RateLimitHeaders {
                limit: Some(3000),
                remaining: Some(300),
                reset_epoch_secs: Some(future_reset),
            },
        );
        assert!(throttled);
        assert_eq!(budget.interval_multiplier(host), 4);

        // Critical headroom (<5%): pauses polling until reset so interactive traffic never 429s
        let throttled = budget.record_rate_limit_headers(
            host,
            &RateLimitHeaders {
                limit: Some(3000),
                remaining: Some(100),
                reset_epoch_secs: Some(future_reset),
            },
        );
        assert!(throttled);
        assert_eq!(budget.interval_multiplier(host), 4);
        assert!(!budget.try_acquire(host));

        // Fresh window resets multiplier and allows polling again
        let throttled = budget.record_rate_limit_headers(
            host,
            &RateLimitHeaders {
                limit: Some(3000),
                remaining: Some(2950),
                reset_epoch_secs: Some(future_reset + 300),
            },
        );
        assert!(!throttled);
        assert_eq!(budget.interval_multiplier(host), 1);
    }

    #[test]
    fn test_per_host_budget_reserves_headroom_for_interactive_traffic() {
        assert_eq!(DEFAULT_PER_HOST_REFILL_RATE, 4.0);
        assert_eq!(DEFAULT_PER_HOST_BURST, 20.0);
    }

    #[test]
    fn test_backoff_never_panics_on_extreme_duration() {
        let mut bucket = TokenBucket::new(10.0, 1.0);
        // Must not panic on Duration::MAX
        bucket.backoff(Duration::MAX);
        assert_eq!(bucket.tokens, 0.0);
        assert!(!bucket.try_consume());

        let pds_budget = PdsRateBudget::new(20.0);
        pds_budget.backoff_host("test.pds", Duration::MAX);
        assert!(!pds_budget.try_acquire("test.pds"));
    }
}
