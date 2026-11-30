//! Prometheus Metrics for Catbird Gateway
//!
//! Provides HTTP request, proxy, auth, and rate limit metrics.

use lazy_static::lazy_static;
use prometheus::{
    self, CounterVec, Gauge, Histogram, HistogramOpts, HistogramVec, IntCounter, Opts, Registry,
    TextEncoder,
};

lazy_static! {
    pub static ref REGISTRY: Registry = Registry::new();

    // HTTP Request Metrics
    pub static ref HTTP_REQUESTS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_http_requests_total", "Total HTTP requests"),
        &["method", "path", "status"]
    ).unwrap();

    pub static ref HTTP_REQUEST_DURATION: HistogramVec = HistogramVec::new(
        HistogramOpts::new(
            "catbird_http_request_duration_seconds",
            "HTTP request duration in seconds"
        ).buckets(vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
        &["method", "path"]
    ).unwrap();

    // Proxy Metrics
    pub static ref PROXY_REQUESTS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_proxy_requests_total", "Total XRPC proxy requests"),
        &["lexicon", "status"]
    ).unwrap();

    pub static ref PROXY_DURATION: HistogramVec = HistogramVec::new(
        HistogramOpts::new(
            "catbird_proxy_duration_seconds",
            "XRPC proxy request duration in seconds"
        ).buckets(vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
        &["lexicon"]
    ).unwrap();

    // Auth Metrics
    pub static ref OAUTH_LOGINS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_oauth_logins_total", "Total OAuth login attempts"),
        &["status"]
    ).unwrap();

    pub static ref TOKEN_REFRESHES_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_token_refreshes_total", "Total token refresh attempts"),
        &["status"]
    ).unwrap();

    pub static ref PETREL_REFRESH_OUTCOMES: CounterVec = CounterVec::new(
        Opts::new("catbird_petrel_refresh_outcomes_total", "Refresh token HTTP exchanges by provider or transport outcome"),
        &["outcome"]
    ).unwrap();
    pub static ref PETREL_CONVERSIONS: CounterVec = CounterVec::new(
        Opts::new("catbird_petrel_session_conversions_total", "Lazy session conversions by outcome"),
        &["outcome"]
    ).unwrap();
    pub static ref PETREL_MIRROR_WRITES: IntCounter = IntCounter::new(
        "catbird_petrel_mirror_writes_total", "Committed token records mirrored atomically into v2 Redis grants"
    ).unwrap();
    pub static ref PETREL_CAS_CONFLICTS: CounterVec = CounterVec::new(
        Opts::new("catbird_petrel_cas_conflicts_total", "Petrel Redis compare-and-swap conflicts by record class"),
        &["class"]
    ).unwrap();
    pub static ref PETREL_REFRESH_LEASE_READS: IntCounter = IntCounter::new(
        "catbird_petrel_existing_refresh_lease_reads_total", "Refresh lease reads that encountered an existing Redis lease"
    ).unwrap();

    pub static ref ACTIVE_SESSIONS: Gauge = Gauge::new(
        "catbird_active_sessions",
        "Number of active sessions in Redis"
    ).unwrap();

    // Rate Limit Metrics
    pub static ref RATE_LIMIT_EXCEEDED_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_rate_limit_exceeded_total", "Total rate limit exceeded events"),
        &["endpoint"]
    ).unwrap();

    pub static ref CHAT_POLL_ENABLED_GAUGE: Gauge = Gauge::new(
        "catbird_chat_poll_enabled",
        "Whether chat polling subsystem is active and release gate is open (0 = disabled, 1 = enabled)"
    ).unwrap();

    pub static ref CHAT_POLL_REQUESTS_TOTAL: CounterVec = CounterVec::new(
        Opts::new("catbird_chat_poll_requests_total", "Total Bluesky chat getLog poll attempts by outcome"),
        &["outcome"]
    ).unwrap();

    pub static ref CHAT_POLL_DURATION: Histogram = Histogram::with_opts(
        HistogramOpts::new(
            "catbird_chat_poll_duration_seconds",
            "End-to-end duration of a single account chat poll cycle in seconds"
        ).buckets(vec![0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0])
    ).unwrap();

    pub static ref CHAT_POLL_PDS_PRESSURE_TOTAL: IntCounter = IntCounter::new(
        "catbird_chat_poll_pds_pressure_throttle_total",
        "Total chat poll responses where PDS RateLimit-Remaining triggered interval stretching or pause"
    ).unwrap();

    // Authenticated Push Gateway (D2) Metrics
    pub static ref PUSH_GATEWAY_DELIVERIES_TOTAL: IntCounter = IntCounter::new(
        "catbird_push_gateway_deliveries_total",
        "Total authenticated mls-ds push wakes dispatched by Nest Push Gateway"
    ).unwrap();

    pub static ref PUSH_GATEWAY_SPOOFED_CALLER_TOTAL: IntCounter = IntCounter::new(
        "catbird_push_gateway_spoofed_caller_total",
        "Total push wakes dropped silently due to caller_ds_did or app_id mismatch"
    ).unwrap();

    pub static ref PUSH_GATEWAY_UNKNOWN_KEY_TOTAL: IntCounter = IntCounter::new(
        "catbird_push_gateway_unknown_key_total",
        "Total push wakes targeting unknown push_key hashes"
    ).unwrap();

    pub static ref PUSH_GATEWAY_RATE_LIMITED_TOTAL: IntCounter = IntCounter::new(
        "catbird_push_gateway_rate_limited_total",
        "Total push wakes dropped by per-key or per-DS token buckets"
    ).unwrap();
}

/// Register all metrics with the registry
pub fn register_metrics() {
    REGISTRY
        .register(Box::new(HTTP_REQUESTS_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(HTTP_REQUEST_DURATION.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PROXY_REQUESTS_TOTAL.clone()))
        .unwrap();
    REGISTRY.register(Box::new(PROXY_DURATION.clone())).unwrap();
    REGISTRY
        .register(Box::new(OAUTH_LOGINS_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(TOKEN_REFRESHES_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PETREL_REFRESH_OUTCOMES.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PETREL_CONVERSIONS.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PETREL_MIRROR_WRITES.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PETREL_CAS_CONFLICTS.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PETREL_REFRESH_LEASE_READS.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(ACTIVE_SESSIONS.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(RATE_LIMIT_EXCEEDED_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(CHAT_POLL_ENABLED_GAUGE.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(CHAT_POLL_REQUESTS_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(CHAT_POLL_DURATION.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(CHAT_POLL_PDS_PRESSURE_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PUSH_GATEWAY_DELIVERIES_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PUSH_GATEWAY_SPOOFED_CALLER_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PUSH_GATEWAY_UNKNOWN_KEY_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(PUSH_GATEWAY_RATE_LIMITED_TOTAL.clone()))
        .unwrap();
}

/// Handler for /metrics endpoint - returns Prometheus text format
pub async fn metrics_handler() -> String {
    let encoder = TextEncoder::new();
    let metric_families = REGISTRY.gather();
    encoder
        .encode_to_string(&metric_families)
        .unwrap_or_default()
}

/// Record an HTTP request metric
pub fn record_http_request(method: &str, path: &str, status: u16, duration_secs: f64) {
    HTTP_REQUESTS_TOTAL
        .with_label_values(&[method, path, &status.to_string()])
        .inc();
    HTTP_REQUEST_DURATION
        .with_label_values(&[method, path])
        .observe(duration_secs);
}

/// Update the chat poll enabled gauge metric
pub fn set_chat_poll_enabled_metric(enabled: bool) {
    CHAT_POLL_ENABLED_GAUGE.set(if enabled { 1.0 } else { 0.0 });
}

/// Record a chat poll cycle outcome (`ok`, `local_budget`, `pds_429`, `account_429`, `auth_401`, `error`)
pub fn record_chat_poll_request(outcome: &str) {
    CHAT_POLL_REQUESTS_TOTAL.with_label_values(&[outcome]).inc();
}

/// Record a chat poll cycle duration in seconds
pub fn record_chat_poll_duration(duration_secs: f64) {
    CHAT_POLL_DURATION.observe(duration_secs);
}

/// Record that PDS rate-limit headers triggered dynamic chat poll pressure throttling
pub fn record_chat_poll_pds_pressure() {
    CHAT_POLL_PDS_PRESSURE_TOTAL.inc();
}

/// Record a proxy request metric
pub fn record_proxy_request(lexicon: &str, status: u16, duration_secs: f64) {
    PROXY_REQUESTS_TOTAL
        .with_label_values(&[lexicon, &status.to_string()])
        .inc();
    PROXY_DURATION
        .with_label_values(&[lexicon])
        .observe(duration_secs);
}

/// Record an OAuth login attempt
pub fn record_oauth_login(success: bool) {
    let status = if success { "success" } else { "failure" };
    OAUTH_LOGINS_TOTAL.with_label_values(&[status]).inc();
}

/// Record a token refresh attempt
pub fn record_token_refresh(success: bool) {
    let status = if success { "success" } else { "failure" };
    TOKEN_REFRESHES_TOTAL.with_label_values(&[status]).inc();
}

/// Update active sessions count
pub fn set_active_sessions(count: f64) {
    ACTIVE_SESSIONS.set(count);
}

/// Record rate limit exceeded event
pub fn record_rate_limit_exceeded(endpoint: &str) {
    RATE_LIMIT_EXCEEDED_TOTAL
        .with_label_values(&[endpoint])
        .inc();
}
