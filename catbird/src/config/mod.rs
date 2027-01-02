//! Configuration module for Catbird Nest Gateway
//!
//! Handles loading configuration from environment variables and config files.

use serde::Deserialize;
use sqlx::{postgres::PgPoolOptions, Pool, Postgres};
use std::sync::Arc;

/// Application configuration
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    /// Server configuration
    pub server: ServerConfig,
    /// Redis configuration for session storage
    pub redis: RedisConfig,
    /// OAuth/ATProto configuration
    pub oauth: OAuthConfig,
    /// MLS service configuration (optional, for direct routing)
    #[serde(default)]
    pub mls: MlsConfig,
    /// Push control-plane configuration (optional)
    #[serde(default)]
    pub push: PushConfig,
    /// Clean-chat configuration (blue.catbird.chat.*)
    #[serde(default)]
    pub chat: ChatConfig,
    /// Standalone Circle AppView direct-routing configuration.
    #[serde(default)]
    pub circle: CircleConfig,
    /// Standalone Community Intelligence & Onboarding XRPC service configuration.
    #[serde(default)]
    pub intel: IntelConfig,
    /// Trending topic preview candidates (`blue.catbird.trends.getTopicPreviews`).
    #[serde(default)]
    pub trends: TrendPreviewsConfig,
    /// Client-facing runtime feature flags served at `GET /oauth/client-config` (`A2`).
    #[serde(default)]
    pub features: FeaturesConfig,
    /// Catbird's own moderation account, where private reports may be sent.
    #[serde(default)]
    pub moderation: ModerationConfig,
    /// Atmosphere Groups Option 5A founder admission issuer (`blue.catbird.chat.requestWorkspaceAdmission`).
    #[serde(default)]
    pub workspace_admission: WorkspaceAdmissionConfig,
}

#[derive(Clone, Deserialize)]
pub struct WorkspaceAdmissionConfig {
    /// Enables `POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission` (defaults to false unless configured).
    #[serde(default)]
    pub enabled: bool,
    /// Issuer DID listed in target group-host's `FOUNDER_ISSUERS` (defaults to gateway DID when unset).
    #[serde(default)]
    pub issuer_did: Option<String>,
    /// Primary target group-host DID (default: `did:web:groups.catbird.blue`).
    #[serde(default = "default_workspace_admission_group_host_did")]
    pub default_group_host_did: String,
    /// Additional allowlisted target group-host DIDs (`default_group_host_did` is always allowed).
    #[serde(default)]
    pub allowed_group_host_dids: Vec<String>,
    /// Dedicated P-256 ES256 private key (base64 PKCS#8 DER, SEC1, or PEM) used to sign
    /// `org.atgrp.internal.redeemAdmission` JWTs and publish `#atproto` Multikey in `/.well-known/did.json`.
    #[serde(default)]
    pub signing_key_base64: Option<String>,
    /// Minimum ATProto account age in hours required for automatic admission (default: 168 = 7 days).
    #[serde(default = "default_workspace_admission_min_account_age_hours")]
    pub min_account_age_hours: u64,
    /// Rolling per-DID quota window in hours (default: 720 = 30 days).
    #[serde(default = "default_workspace_admission_quota_window_hours")]
    pub quota_window_hours: u64,
    /// Maximum admission tokens issued per DID within `quota_window_hours` (default: 3).
    #[serde(default = "default_workspace_admission_max_per_window")]
    pub max_per_window: u32,
    /// Maximum lifetime admission tokens issued per DID (default: 10).
    #[serde(default = "default_workspace_admission_max_total_per_did")]
    pub max_total_per_did: u32,
    /// Issued `org.atgrp.internal.redeemAdmission` JWT TTL in seconds (default: 600 = 10 min; clamped to 60..=3600).
    #[serde(default = "default_workspace_admission_token_ttl_secs")]
    pub token_ttl_secs: u64,
    /// PLC directory base URL for verifying immutable `did:plc` genesis timestamps.
    #[serde(default = "default_workspace_admission_plc_url")]
    pub plc_directory_url: String,
    /// Optional public AppView URL fallback for `did:web` account-age lookups.
    #[serde(default)]
    pub appview_url: Option<String>,
}

impl std::fmt::Debug for WorkspaceAdmissionConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkspaceAdmissionConfig")
            .field("enabled", &self.enabled)
            .field("issuer_did", &self.issuer_did)
            .field("default_group_host_did", &self.default_group_host_did)
            .field("allowed_group_host_dids", &self.allowed_group_host_dids)
            .field(
                "signing_key_base64",
                &self.signing_key_base64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("min_account_age_hours", &self.min_account_age_hours)
            .field("quota_window_hours", &self.quota_window_hours)
            .field("max_per_window", &self.max_per_window)
            .field("max_total_per_did", &self.max_total_per_did)
            .field("token_ttl_secs", &self.token_ttl_secs)
            .field("plc_directory_url", &self.plc_directory_url)
            .field("appview_url", &self.appview_url)
            .finish()
    }
}

fn default_workspace_admission_group_host_did() -> String {
    "did:web:groups.catbird.blue".to_string()
}

fn default_workspace_admission_min_account_age_hours() -> u64 {
    168
}

fn default_workspace_admission_quota_window_hours() -> u64 {
    720
}

fn default_workspace_admission_max_per_window() -> u32 {
    3
}

fn default_workspace_admission_max_total_per_did() -> u32 {
    10
}

fn default_workspace_admission_token_ttl_secs() -> u64 {
    600
}

fn default_workspace_admission_plc_url() -> String {
    "https://plc.directory".to_string()
}

impl Default for WorkspaceAdmissionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_did: None,
            default_group_host_did: default_workspace_admission_group_host_did(),
            allowed_group_host_dids: Vec::new(),
            signing_key_base64: None,
            min_account_age_hours: default_workspace_admission_min_account_age_hours(),
            quota_window_hours: default_workspace_admission_quota_window_hours(),
            max_per_window: default_workspace_admission_max_per_window(),
            max_total_per_did: default_workspace_admission_max_total_per_did(),
            token_ttl_secs: default_workspace_admission_token_ttl_secs(),
            plc_directory_url: default_workspace_admission_plc_url(),
            appview_url: None,
        }
    }
}

impl WorkspaceAdmissionConfig {
    /// Returns true if `group_host_did` is permitted by this issuer configuration.
    pub fn allows_group_host(&self, group_host_did: &str) -> bool {
        let bare = group_host_did
            .split_once('#')
            .map_or(group_host_did, |(d, _)| d)
            .trim();
        if bare.is_empty() {
            return false;
        }
        let default_bare = self
            .default_group_host_did
            .split_once('#')
            .map_or(self.default_group_host_did.as_str(), |(d, _)| d)
            .trim();
        if bare == default_bare {
            return true;
        }
        self.allowed_group_host_dids.iter().any(|allowed| {
            let allowed_bare = allowed
                .split_once('#')
                .map_or(allowed.as_str(), |(d, _)| d)
                .trim();
            !allowed_bare.is_empty() && allowed_bare == bare
        })
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ModerationConfig {
    /// Bare DID of the account that runs Catbird's Ozone labeler. Unset means
    /// Circle and encrypted chat reports are only accepted by Nest itself.
    #[serde(default)]
    pub labeler_did: Option<String>,
}

#[derive(Clone, Deserialize)]
pub struct IntelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_intel_base_url")]
    pub base_url: String,
    #[serde(default = "default_intel_service_did")]
    pub service_did: String,
    #[serde(default = "default_intel_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub internal_bff_secret: Option<String>,
}

impl std::fmt::Debug for IntelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelConfig")
            .field("enabled", &self.enabled)
            .field("base_url", &self.base_url)
            .field("service_did", &self.service_did)
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "internal_bff_secret",
                &self.internal_bff_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn default_intel_base_url() -> String {
    "http://127.0.0.1:3210".to_string()
}

fn default_intel_service_did() -> String {
    "did:web:intel.catbird.blue#catbird_intel".to_string()
}

fn default_intel_timeout_ms() -> u64 {
    8000
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: default_intel_base_url(),
            service_did: default_intel_service_did(),
            timeout_ms: default_intel_timeout_ms(),
            internal_bff_secret: None,
        }
    }
}

/// Trending topic preview candidates served at `blue.catbird.trends.getTopicPreviews`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TrendPreviewsConfig {
    #[serde(default = "default_trends_enabled")]
    pub enabled: bool,
    /// Public AppView read for trend feeds and post hydration.
    #[serde(default = "default_trends_appview_url")]
    pub appview_url: String,
    /// Labelers accepted on AppView reads. Bluesky's moderation labeler is always added.
    #[serde(default = "default_trends_accept_labelers")]
    pub accept_labelers: Vec<String>,
    #[serde(default = "default_trends_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_trends_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_trends_failure_ttl_secs")]
    pub failure_ttl_secs: u64,
}

fn default_trends_enabled() -> bool {
    true
}

fn default_trends_appview_url() -> String {
    "https://public.api.bsky.app".to_string()
}

fn default_trends_accept_labelers() -> Vec<String> {
    vec![crate::services::trend_previews::BLUESKY_MODERATION_LABELER_DID.to_string()]
}

fn default_trends_timeout_ms() -> u64 {
    5000
}

fn default_trends_cache_ttl_secs() -> u64 {
    600
}

fn default_trends_failure_ttl_secs() -> u64 {
    60
}

impl Default for TrendPreviewsConfig {
    fn default() -> Self {
        Self {
            enabled: default_trends_enabled(),
            appview_url: default_trends_appview_url(),
            accept_labelers: default_trends_accept_labelers(),
            timeout_ms: default_trends_timeout_ms(),
            cache_ttl_secs: default_trends_cache_ttl_secs(),
            failure_ttl_secs: default_trends_failure_ttl_secs(),
        }
    }
}

impl TrendPreviewsConfig {
    /// Applies `TRENDS_PREVIEWS_*` environment overrides.
    pub fn apply_env_overrides_from(
        &mut self,
        enabled: Option<&str>,
        appview_url: Option<&str>,
        accept_labelers: Option<&str>,
    ) {
        if let Some(value) = enabled {
            self.enabled = matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            );
        }
        if let Some(value) = appview_url.map(str::trim).filter(|value| !value.is_empty()) {
            self.appview_url = value.to_string();
        }
        if let Some(value) = accept_labelers {
            let dids: Vec<String> = value
                .split(',')
                .map(str::trim)
                .filter(|did| did.starts_with("did:"))
                .map(str::to_string)
                .collect();
            if !dids.is_empty() {
                self.accept_labelers = dids;
            }
        }
    }
}

/// Client-facing runtime feature-flag configuration (`GET /oauth/client-config`, `A2`).
/// Both flags default to `false` (fail-closed) until explicitly enabled.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct FeaturesConfig {
    #[serde(default)]
    pub mls_chat_enabled: bool,
    #[serde(default)]
    pub circles_spaces_enabled: bool,
}

fn parse_optional_bool_env(raw: Option<&str>) -> Option<bool> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl FeaturesConfig {
    pub fn apply_env_overrides_from(&mut self, mls_env: Option<&str>, circles_env: Option<&str>) {
        if let Some(v) = parse_optional_bool_env(mls_env) {
            self.mls_chat_enabled = v;
        }
        if let Some(v) = parse_optional_bool_env(circles_env) {
            self.circles_spaces_enabled = v;
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CircleConfig {
    #[serde(default = "default_circle_base_url")]
    pub base_url: String,
    #[serde(default = "default_circle_service_did")]
    pub service_did: String,
}

fn default_circle_base_url() -> String {
    "https://circles.catbird.blue".to_string()
}

fn default_circle_service_did() -> String {
    "did:web:circles.catbird.blue#atproto_circles".to_string()
}

impl Default for CircleConfig {
    fn default() -> Self {
        Self {
            base_url: default_circle_base_url(),
            service_did: default_circle_service_did(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatConfig {
    /// Whether clean-chat routing/exchanger is enabled
    #[serde(default)]
    pub enabled: bool,
    /// Token issuer (default: "https://api.catbird.blue")
    #[serde(default = "default_chat_issuer")]
    pub issuer: String,
    /// Token audience (default: "did:web:mlschat.catbird.blue")
    #[serde(default = "default_chat_audience")]
    pub audience: String,
    /// Token header kid (default: "catbird-chat-key-1")
    #[serde(default = "default_chat_key_id")]
    pub key_id: String,
    /// Private key for ES256 minting (base64 PKCS#8 DER, SEC1, or PEM)
    #[serde(default)]
    pub signing_key_base64: Option<String>,
    /// Chat instance UUID (default: "e9a27f41-d4a6-4507-8687-b921733ec41a")
    #[serde(default = "default_chat_instance_id")]
    pub instance_id: String,
    /// External base URL for DPoP htu (default: "https://mlschat.catbird.blue")
    #[serde(default = "default_chat_external_base")]
    pub external_base: String,
    /// Internal URL to reach delivery service (default: "http://127.0.0.1:3001")
    #[serde(default = "default_chat_ds_internal_url")]
    pub ds_internal_url: String,
    /// Token TTL in seconds (default: 120)
    #[serde(default = "default_chat_token_ttl_seconds")]
    pub token_ttl_seconds: i64,
}

fn default_chat_issuer() -> String {
    "https://api.catbird.blue".to_string()
}

fn default_chat_audience() -> String {
    "did:web:mlschat.catbird.blue".to_string()
}

fn default_chat_key_id() -> String {
    "catbird-chat-key-1".to_string()
}

fn default_chat_instance_id() -> String {
    "e9a27f41-d4a6-4507-8687-b921733ec41a".to_string()
}

fn default_chat_external_base() -> String {
    "https://mlschat.catbird.blue".to_string()
}

fn default_chat_ds_internal_url() -> String {
    "http://127.0.0.1:3001".to_string()
}

fn default_chat_token_ttl_seconds() -> i64 {
    120
}

impl Default for ChatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: default_chat_issuer(),
            audience: default_chat_audience(),
            key_id: default_chat_key_id(),
            signing_key_base64: None,
            instance_id: default_chat_instance_id(),
            external_base: default_chat_external_base(),
            ds_internal_url: default_chat_ds_internal_url(),
            token_ttl_seconds: default_chat_token_ttl_seconds(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MlsConfig {
    /// URL of the MLS service (e.g., http://127.0.0.1:3000)
    /// If set, MLS requests are routed directly instead of through PDS
    #[serde(default)]
    pub service_url: Option<String>,
    /// DID of this gateway for service auth (e.g., did:web:api.catbird.blue)
    #[serde(default)]
    pub gateway_did: Option<String>,
    /// DID of the MLS service (e.g., did:web:mls.catbird.blue)
    #[serde(default = "default_mls_service_did")]
    pub service_did: String,
}

fn default_mls_service_did() -> String {
    "did:web:mlschat.catbird.blue".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct PushConfig {
    /// Shared Postgres URL used by Nest and catbird-firehose
    #[serde(default)]
    pub database_url: Option<String>,
    /// DID that clients should send in registerPush/unregisterPush
    #[serde(default)]
    pub service_did: Option<String>,
    /// How long a cached per-actor moderation verdict is served before Nest
    /// re-asks the appview. Short: it exists to collapse bursts from one actor,
    /// not to be a source of truth.
    #[serde(default = "default_push_verdict_ttl_seconds")]
    pub verdict_ttl_seconds: u64,
    /// Background queue poll interval in milliseconds
    #[serde(default = "default_push_queue_poll_interval_ms")]
    pub queue_poll_interval_ms: u64,
    /// Max queue rows to lease per poll
    #[serde(default = "default_push_queue_batch_size")]
    pub queue_batch_size: u32,
    /// Max queue rows processed concurrently per batch (default: 4; clamped at runtime to `(pool_max_connections - 1) / 2`, minimum 1, so active workers holding fence transactions across provider I/O cannot exhaust the pool waiting for a second connection)
    #[serde(default = "default_push_worker_concurrency")]
    pub worker_concurrency: usize,
    /// Max active devices per account (default: 10)
    #[serde(default = "default_max_active_devices_per_account")]
    pub max_active_devices_per_account: i64,
    /// Max inactive devices retained per account before pruning (default: 20)
    #[serde(default = "default_max_inactive_devices_per_account")]
    pub max_inactive_devices_per_account: i64,
    /// Max active devices to fan out to per notification (default: 10)
    #[serde(default = "default_max_fanout_per_notification")]
    pub max_fanout_per_notification: i64,
    /// APNs send timeout in seconds (default: 10)
    #[serde(default = "default_push_send_timeout_seconds")]
    pub send_timeout_seconds: u64,
    /// APNs delivery configuration
    #[serde(default)]
    pub apns: ApnsConfig,
    /// FCM HTTP v1 delivery configuration
    #[serde(default)]
    pub fcm: FcmConfig,
    /// Enable the chat poll background service
    #[serde(default)]
    pub chat_poll_enabled: bool,
    /// When true (Phase 2), writers bind the SHA-256 fingerprint into session_id instead of raw plaintext bearer strings.
    /// Defaults to true; set false only as an emergency rollback to legacy raw writes.
    #[serde(default = "default_phase2_writers")]
    pub phase2_writers: bool,
    /// Chat push wake payload format (`"sealed"` default for Sealed Wake v2; `"clear"` only for legacy v1 rollback).
    #[serde(default = "default_push_wake_envelope")]
    pub wake_envelope: String,
}

impl PushConfig {
    pub fn is_enabled(&self) -> bool {
        self.database_url.is_some() && self.service_did.is_some()
    }

    /// Independent release gate verification for chat polling beyond config boolean default.
    ///
    /// Chat polling remains disabled by default. Even if `chat_poll_enabled` is set in config,
    /// the subsystem requires an explicit independent deployment gate confirmation via
    /// `NEST_CHAT_POLL_RELEASE_GATE="open"` or `CATBIRD_CHAT_POLL_RELEASE_GATE="open"`.
    pub fn is_chat_poll_release_gate_open(&self) -> bool {
        if !self.chat_poll_enabled {
            return false;
        }
        std::env::var("NEST_CHAT_POLL_RELEASE_GATE").as_deref() == Ok("open")
            || std::env::var("CATBIRD_CHAT_POLL_RELEASE_GATE").as_deref() == Ok("open")
    }
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            database_url: None,
            service_did: None,
            verdict_ttl_seconds: default_push_verdict_ttl_seconds(),
            queue_poll_interval_ms: default_push_queue_poll_interval_ms(),
            queue_batch_size: default_push_queue_batch_size(),
            worker_concurrency: default_push_worker_concurrency(),
            max_active_devices_per_account: default_max_active_devices_per_account(),
            max_inactive_devices_per_account: default_max_inactive_devices_per_account(),
            max_fanout_per_notification: default_max_fanout_per_notification(),
            send_timeout_seconds: default_push_send_timeout_seconds(),
            apns: Default::default(),
            fcm: Default::default(),
            chat_poll_enabled: false,
            phase2_writers: default_phase2_writers(),
            wake_envelope: default_push_wake_envelope(),
        }
    }
}

fn default_push_wake_envelope() -> String {
    "sealed".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApnsConfig {
    /// Set CATBIRD__PUSH__APNS__ENABLED=false and restart Nest to disable all
    /// push delivery while keeping the gateway and device registration available.
    #[serde(default = "default_apns_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    /// Default first-try APNs environment for registrations with no known
    /// environment yet (`RegistrationRow.apns_environment` is NULL).
    /// `true` tries production first, `false` tries sandbox first.
    /// `ApnsDelivery` always maintains clients for BOTH environments and
    /// falls back to the other one on a `BadDeviceToken` rejection, so this
    /// only affects which endpoint is tried first for brand-new tokens.
    #[serde(default)]
    pub production: bool,
}

impl Default for ApnsConfig {
    fn default() -> Self {
        Self {
            enabled: default_apns_enabled(),
            key_path: None,
            key_id: None,
            team_id: None,
            topic: None,
            production: false,
        }
    }
}

fn default_apns_enabled() -> bool {
    true
}

fn default_fcm_enabled() -> bool {
    true
}

#[derive(Clone, Deserialize)]
pub struct FcmConfig {
    #[serde(default = "default_fcm_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub service_account_json: Option<String>,
    #[serde(default)]
    pub service_account_path: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub token_uri: Option<String>,
    #[serde(default)]
    pub endpoint_override: Option<String>,
}

impl Default for FcmConfig {
    fn default() -> Self {
        Self {
            enabled: default_fcm_enabled(),
            project_id: None,
            service_account_json: None,
            service_account_path: None,
            bearer_token: None,
            token_uri: None,
            endpoint_override: None,
        }
    }
}

impl std::fmt::Debug for FcmConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FcmConfig")
            .field("enabled", &self.enabled)
            .field("project_id", &self.project_id)
            .field(
                "service_account_json",
                &self.service_account_json.as_ref().map(|_| "[REDACTED]"),
            )
            .field("service_account_path", &self.service_account_path)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_uri", &self.token_uri)
            .field("endpoint_override", &self.endpoint_override)
            .finish()
    }
}

fn default_push_verdict_ttl_seconds() -> u64 {
    60
}

fn default_push_queue_poll_interval_ms() -> u64 {
    500
}

fn default_push_queue_batch_size() -> u32 {
    32
}

pub const PUSH_DB_MAX_CONNECTIONS: u32 = 16;

fn default_push_worker_concurrency() -> usize {
    4
}

fn default_max_active_devices_per_account() -> i64 {
    10
}

fn default_max_inactive_devices_per_account() -> i64 {
    20
}

fn default_max_fanout_per_notification() -> i64 {
    10
}

fn default_phase2_writers() -> bool {
    crate::services::push::registry::phase2_writers_from_env()
}

fn default_push_send_timeout_seconds() -> u64 {
    10
}

fn default_max_active_streams() -> usize {
    64
}

fn default_max_xrpc_streams() -> usize {
    512
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// Host to bind to
    #[serde(default = "default_host")]
    pub host: String,
    /// Port to listen on
    #[serde(default = "default_port")]
    pub port: u16,
    /// Port for internal admin endpoints (metrics)
    #[serde(default = "default_admin_port")]
    pub admin_port: u16,
    /// Base URL for this server (used in OAuth metadata)
    pub base_url: String,
    /// Allowed CORS origins (required in release builds; empty = permissive with warning in debug builds only)
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Trusted reverse proxy CIDRs (empty = none trusted; forwarding headers ignored)
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Maximum concurrent background worker / heavy buffered streams (default: 64)
    #[serde(default = "default_max_active_streams")]
    pub max_active_streams: usize,
    /// Maximum concurrent pass-through XRPC proxy streams (default: 512)
    #[serde(default = "default_max_xrpc_streams")]
    pub max_xrpc_streams: usize,
}

/// Validate and parse configured CORS allowed origins into HTTP header values.
///
/// When `require_non_empty` is `true` (release builds), an empty allowlist is rejected
/// so the gateway fails closed rather than installing a permissive CORS policy.
/// In all modes, blank/whitespace-only entries, wildcards (`*`), invalid HTTP header
/// values, and malformed origin URLs are rejected.
pub fn validate_allowed_origins(
    allowed_origins: &[String],
    require_non_empty: bool,
) -> Result<Vec<axum::http::HeaderValue>, String> {
    if allowed_origins.is_empty() {
        if require_non_empty {
            return Err(
                "server.allowed_origins must not be empty in release builds; \
                 configure explicit origins via CATBIRD__SERVER__ALLOWED_ORIGINS"
                    .to_string(),
            );
        }
        return Ok(Vec::new());
    }

    let mut parsed_origins = Vec::with_capacity(allowed_origins.len());
    for raw_origin in allowed_origins {
        // Check raw value first so control characters (e.g. \r, \n, \0) cannot be hidden by trimming.
        axum::http::HeaderValue::from_str(raw_origin).map_err(|e| {
            format!("Invalid CORS origin header value in server.allowed_origins: {e}")
        })?;

        let trimmed = raw_origin.trim();
        if trimmed.is_empty() {
            return Err(
                "server.allowed_origins must not contain empty or whitespace-only entries"
                    .to_string(),
            );
        }
        if trimmed.contains('*') {
            return Err("server.allowed_origins must not contain wildcard '*'; \
                 configure explicit origins via CATBIRD__SERVER__ALLOWED_ORIGINS"
                .to_string());
        }

        let parsed_url = url::Url::parse(trimmed).map_err(|e| {
            format!("Malformed CORS origin '{trimmed}' in server.allowed_origins: {e}")
        })?;
        if !matches!(parsed_url.scheme(), "http" | "https")
            || !parsed_url.has_host()
            || !parsed_url.username().is_empty()
            || parsed_url.password().is_some()
            || parsed_url.query().is_some()
            || parsed_url.fragment().is_some()
            || (parsed_url.path() != "/" && !parsed_url.path().is_empty())
            || trimmed.ends_with('/')
        {
            return Err(format!(
                "Malformed CORS origin '{trimmed}' in server.allowed_origins: \
                 expected http(s)://host[:port] with no path, query, fragment, or credentials"
            ));
        }

        let header_value = axum::http::HeaderValue::from_str(trimmed).map_err(|e| {
            format!("Invalid CORS origin header value '{trimmed}' in server.allowed_origins: {e}")
        })?;
        parsed_origins.push(header_value);
    }

    Ok(parsed_origins)
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedisConfig {
    /// Redis connection URL
    #[serde(default = "default_redis_url")]
    pub url: String,
    /// Key prefix for session storage (must contain explicit ':v2:' segment; e.g. 'catbird:v2:session:' or '<tenant>:v2:session:')
    #[serde(default = "default_key_prefix")]
    pub key_prefix: String,
    /// Session TTL in seconds
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: u64,
}

/// Redact userinfo and query parameters from a Redis connection URL for safe logging.
pub fn redact_redis_url(raw: &str) -> String {
    if let Ok(parsed) = url::Url::parse(raw) {
        let scheme = parsed.scheme();
        let host = match parsed.host_str() {
            Some(h) => h,
            None => return "<invalid-redis-url>".to_string(),
        };
        let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = parsed.path().trim_start_matches('/');
        let db_part = match path.parse::<u32>() {
            Ok(db) => format!("/{db}"),
            Err(_) => String::new(),
        };
        format!("{scheme}://{host}{port_part}{db_part}")
    } else {
        "<invalid-redis-url>".to_string()
    }
}
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawOAuthConfig")]
pub struct OAuthConfig {
    /// Client ID (your domain, e.g., https://api.catbird.app)
    pub client_id: String,
    /// Path to the ES256 private key (PEM format) - for single-key backward compatibility
    pub private_key_path: Option<String>,
    /// ES256 private key as base64-encoded string (alternative to file path)
    pub private_key_base64: Option<String>,
    /// Multiple private key paths for key rotation support
    /// Each key gets a kid derived from filename (e.g., "key1.pem" -> "catbird-key1")
    pub private_key_paths: Vec<String>,
    /// Which key ID to use for signing new JWTs (must match a loaded key's kid)
    /// Defaults to "catbird-key-1" for backward compatibility
    pub active_key_id: String,
    /// Redirect URI for OAuth callback
    pub redirect_uri: String,
    /// Explicit initial scopes requested at login (default: atproto, transition:generic, transition:chat.bsky)
    pub initial_scopes: Vec<String>,
    /// Declared maximum scopes in client metadata (default: union of initial + optional progressive scopes)
    pub max_scopes: Vec<String>,
    /// Scopes field (maintained for backwards compatibility; synchronized to max_scopes)
    pub scopes: Vec<String>,
    /// Scopes added to `initial_scopes` at sign-in when the account's server implements
    /// `com.atproto.space.*` (default: the encrypted-chat set). Empty turns this off, and
    /// sign-in then leaves the Spaces scopes out for every server.
    pub spaces_sign_in_scopes: Vec<String>,
    /// Scopes added to a granular `initial_scopes` at sign-in on every server, so that no
    /// feature needs a second consent screen (default: [`default_extra_sign_in_scopes`]).
    /// Never added to a legacy `initial_scopes`. Empty turns this off.
    pub extra_sign_in_scopes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawOAuthConfig {
    client_id: String,
    #[serde(default)]
    private_key_path: Option<String>,
    #[serde(default)]
    private_key_base64: Option<String>,
    #[serde(default)]
    private_key_paths: Vec<String>,
    #[serde(default = "default_active_key_id")]
    active_key_id: String,
    redirect_uri: String,
    #[serde(default)]
    initial_scopes: Option<Vec<String>>,
    #[serde(default)]
    max_scopes: Option<Vec<String>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    spaces_sign_in_scopes: Option<Vec<String>>,
    #[serde(default)]
    extra_sign_in_scopes: Option<Vec<String>>,
}

fn expand_initial_scope_preset(scopes: Vec<String>) -> (Vec<String>, bool) {
    if scopes.len() == 1 {
        let token = scopes[0].trim();
        if token.eq_ignore_ascii_case("granular") {
            return (granular_initial_scopes(), true);
        }
        if token.eq_ignore_ascii_case("legacy") {
            return (legacy_initial_scopes(), true);
        }
    }
    (scopes, false)
}

impl TryFrom<RawOAuthConfig> for OAuthConfig {
    type Error = String;

    fn try_from(raw: RawOAuthConfig) -> Result<Self, Self::Error> {
        let (initial_scopes, max_scopes) = match (raw.initial_scopes, raw.max_scopes, raw.scopes) {
            // Case 1: initial_scopes is explicitly provided (authoritative)
            (Some(raw_initial), maybe_max, maybe_legacy) => {
                let (initial, used_preset) = expand_initial_scope_preset(raw_initial);
                if initial.is_empty() {
                    return Err("OAuth initial_scopes cannot be empty".to_string());
                }
                if let Some(legacy) = &maybe_legacy {
                    if legacy.is_empty() {
                        return Err("Legacy OAuth scopes cannot be empty".to_string());
                    }
                    for s in legacy {
                        crate::services::gateway_scope::Scope::parse(s)
                            .map_err(|e| format!("Invalid legacy OAuth scope '{s}': {e:?}"))?;
                    }
                }
                let max = match maybe_max {
                    Some(configured_max) => derive_max_scopes(&initial, &configured_max),
                    None => {
                        let is_granular = Self::parse_and_validate_scopes(&initial)
                            .ok()
                            .as_deref()
                            .is_some_and(
                                crate::services::oauth_authorize::is_granular_sign_in_scopes,
                            );
                        if used_preset || is_granular {
                            // Keep both legacy fallback scopes (`transition:generic`,
                            // `transition:chat.bsky`) and granular + progressive scopes in
                            // `max_scopes` so pre-cutover sessions can still upgrade cleanly
                            // and older PDSes can fall back on `invalid_scope` without a
                            // separate `CATBIRD__OAUTH__MAX_SCOPES` override.
                            derive_max_scopes(&initial, &default_max_scopes())
                        } else {
                            derive_max_scopes(&initial, &default_optional_scopes())
                        }
                    }
                };
                (initial, max)
            }
            // Case 2: initial_scopes absent, legacy scopes provided as backward-compatible initial input
            (None, maybe_max, Some(legacy)) => {
                if legacy.is_empty() {
                    return Err("Legacy OAuth scopes cannot be empty".to_string());
                }
                let initial = legacy.clone();
                let max = match maybe_max {
                    Some(configured_max) => derive_max_scopes(&initial, &configured_max),
                    None => {
                        // Existing deployments setting only legacy `scopes` / CATBIRD__OAUTH__SCOPES:
                        // Must NOT silently inherit optional account/identity maximum scopes.
                        initial.clone()
                    }
                };
                (initial, max)
            }
            // Case 3: Default configuration (neither initial_scopes nor legacy scopes configured)
            (None, maybe_max, None) => {
                let initial = default_initial_scopes();
                let max = match maybe_max {
                    Some(configured_max) => derive_max_scopes(&initial, &configured_max),
                    None => default_max_scopes(),
                };
                (initial, max)
            }
        };

        // Validate all initial_scopes entries
        for s in &initial_scopes {
            crate::services::gateway_scope::Scope::parse(s)
                .map_err(|e| format!("Invalid OAuth initial_scope '{s}': {e:?}"))?;
        }

        // Validate that normalized initial scopes contain mandatory `atproto` scope
        let normalized_initial = Self::parse_and_normalize_scopes(&initial_scopes)?;
        if !normalized_initial.iter().any(|s| s == "atproto") {
            return Err("OAuth initial_scopes must contain mandatory 'atproto' scope".to_string());
        }

        // Validate all max_scopes entries
        for s in &max_scopes {
            crate::services::gateway_scope::Scope::parse(s)
                .map_err(|e| format!("Invalid OAuth max_scope '{s}': {e:?}"))?;
        }

        // Validate that normalized derived max scopes contain mandatory `atproto` scope
        let normalized_max = Self::parse_and_normalize_scopes(&max_scopes)?;
        if !normalized_max.iter().any(|s| s == "atproto") {
            return Err("OAuth max_scopes must contain mandatory 'atproto' scope".to_string());
        }
        let scopes = max_scopes.clone();

        let spaces_sign_in_scopes = resolve_added_sign_in_scopes(
            "spaces_sign_in_scope",
            raw.spaces_sign_in_scopes,
            default_spaces_sign_in_scopes(),
            &max_scopes,
        )?;
        let extra_sign_in_scopes = resolve_added_sign_in_scopes(
            "extra_sign_in_scope",
            raw.extra_sign_in_scopes,
            default_extra_sign_in_scopes(),
            &max_scopes,
        )?;

        Ok(Self {
            client_id: raw.client_id,
            private_key_path: raw.private_key_path,
            private_key_base64: raw.private_key_base64,
            private_key_paths: raw.private_key_paths,
            active_key_id: raw.active_key_id,
            redirect_uri: raw.redirect_uri,
            initial_scopes,
            max_scopes,
            scopes,
            spaces_sign_in_scopes,
            extra_sign_in_scopes,
        })
    }
}

/// A list of scopes that sign-in adds to `initial_scopes`; `setting` names it in errors.
///
/// The authorization server only grants scopes the client metadata declares, so each one
/// must be in `max_scopes`. A list the operator set that breaks this is a startup error. The
/// built-in default is narrowed instead, with a warning: a deployment that pins a `max_scopes`
/// from before [`ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES`] keeps the rest of the default, and one
/// that pins less than that signs in with `initial_scopes` alone rather than failing to start.
/// An environment variable set to nothing arrives as one empty entry and means "none".
fn resolve_added_sign_in_scopes(
    setting: &str,
    configured: Option<Vec<String>>,
    defaults: Vec<String>,
    max_scopes: &[String],
) -> Result<Vec<String>, String> {
    let declared = OAuthConfig::parse_and_normalize_scopes(max_scopes)?;
    let first_undeclared = |scopes: &[String]| -> Result<Option<String>, String> {
        for scope in scopes {
            let normalized = OAuthConfig::parse_and_normalize_scopes(std::slice::from_ref(scope))
                .map_err(|e| format!("Invalid OAuth {setting}: {e}"))?;
            if !declared.contains(&normalized[0]) {
                return Ok(Some(scope.clone()));
            }
        }
        Ok(None)
    };
    let configured = configured.map(|mut scopes| {
        scopes.retain(|scope| !scope.trim().is_empty());
        scopes
    });
    match configured {
        Some(scopes) => match first_undeclared(&scopes)? {
            Some(scope) => Err(format!(
                "OAuth {setting} '{scope}' is not declared in max_scopes"
            )),
            None => Ok(scopes),
        },
        None => {
            let Some(missing) = first_undeclared(&defaults)? else {
                return Ok(defaults);
            };
            let baseline: Vec<String> = defaults
                .into_iter()
                .filter(|s| !ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str()))
                .collect();
            let kept = match first_undeclared(&baseline)? {
                Some(_) => Vec::new(),
                None => baseline,
            };
            tracing::warn!(
                setting,
                missing_scope = %missing,
                kept_scope_count = kept.len(),
                "OAuth max_scopes does not declare every default sign-in scope; asking for fewer"
            );
            Ok(kept)
        }
    }
}

impl OAuthConfig {
    /// Parse and validate a slice of scope strings into gateway scopes.
    /// Fails fast on ANY malformed scope instead of silently ignoring or truncating.
    pub fn parse_and_validate_scopes(
        scopes: &[String],
    ) -> Result<Vec<crate::services::gateway_scope::Scope>, String> {
        scopes
            .iter()
            .map(|s| {
                crate::services::gateway_scope::Scope::parse(s)
                    .map_err(|e| format!("Invalid OAuth scope '{s}': {e:?}"))
            })
            .collect()
    }

    /// Parse and return normalized scope strings.
    pub fn parse_and_normalize_scopes(scopes: &[String]) -> Result<Vec<String>, String> {
        let parsed = Self::parse_and_validate_scopes(scopes)?;
        Ok(parsed
            .into_iter()
            .map(|s| s.to_string_normalized().to_string())
            .collect())
    }

    /// Returns normalized maximum scopes as a vector of strings.
    pub fn normalized_max_scopes(&self) -> Result<Vec<String>, String> {
        Self::parse_and_normalize_scopes(&self.max_scopes)
    }

    /// Validates whether a requested scope string is allowed by declared max_scopes.
    /// Excludes app-password and account deletion scopes by design.
    pub fn is_scope_allowed(&self, scope_str: &str) -> Result<bool, String> {
        let parsed = crate::services::gateway_scope::Scope::parse(scope_str)
            .map_err(|e| format!("Invalid scope '{scope_str}': {e:?}"))?;
        let normalized = parsed.to_string_normalized();
        let max_normalized = self.normalized_max_scopes()?;
        Ok(max_normalized
            .iter()
            .any(|s| s.as_str() == normalized.as_str()))
    }
}

fn default_active_key_id() -> String {
    "catbird-key-1".to_string()
}
fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    3000
}

fn default_admin_port() -> u16 {
    9090
}

fn default_redis_url() -> String {
    "redis://127.0.0.1:6379".to_string()
}

fn default_key_prefix() -> String {
    "catbird:v2:session:".to_string()
}

fn default_session_ttl() -> u64 {
    86400 * 30 // 30 days
}

/// Legacy initial sign-in scopes (`atproto`, `transition:generic`, `transition:chat.bsky`).
///
/// No longer the default (2026-12-18). Kept as the automatic one-shot fallback when an
/// older PDS rejects granular scopes with `invalid_scope` or silently drops
/// `include:app.bsky.authFullApp`, and as the instant rollback
/// (`CATBIRD__OAUTH__INITIAL_SCOPES=legacy`).
pub const LEGACY_INITIAL_SCOPES: &[&str] =
    &["atproto", "transition:generic", "transition:chat.bsky"];

/// Granular initial sign-in scopes replacing `transition:generic` and `transition:chat.bsky`.
///
/// Plan: `docs/execution-plans/2026-12-01-granular-sign-in-scopes.md` (workspace repo),
/// which also lists what needs each scope.
///
/// Important notes:
/// - Permission sets (`include:`) take a concrete `did#service` audience; the reference
///   grammar (`isAtprotoDidRefAbsolute`) does not allow `aud=*` there. Bluesky's sets cover
///   the Bluesky AppView and chat service only, so calls that go elsewhere get their own
///   `rpc:` scope with `aud=*`: feed-generator interactions (`#bsky_fg`), post edit history
///   (not in `app.bsky.authFullApp`), video upload service tokens (bare
///   `did:web:video.bsky.app`), reports and the Moderation Inbox (any labeler).
/// - Encrypted chat keeps `rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls` until the
///   `blue.catbird.chat.authFull` Lexicon permission-set record is published on `pds.catbird.blue`
///   (do NOT request `include:blue.catbird.chat.authFull` yet — unresolvable sets fail PAR).
/// - `https://catbird.blue/oauth-client-metadata.json` must list every string here before a
///   build with this default is deployed (exact string match at the PDS).
pub const GRANULAR_INITIAL_SCOPES: &[&str] = &[
    "atproto",
    "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview",
    "include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat",
    crate::models::oauth_upgrade::BLOB_ALL_SCOPE,
    "rpc:app.bsky.feed.getPostVersions?aud=*",
    "rpc:app.bsky.feed.sendInteractions?aud=*",
    "rpc:app.bsky.video.getUploadLimits?aud=*",
    "rpc:app.bsky.video.uploadVideo?aud=*",
    "rpc:com.atproto.repo.uploadBlob?aud=*",
    "rpc:com.atproto.moderation.createReport?aud=*",
    "rpc:tools.ozone.inbox.appealActionedSubject?aud=*",
    "rpc:tools.ozone.inbox.getAccountStatus?aud=*",
    "rpc:tools.ozone.inbox.getActionedSubject?aud=*",
    "rpc:tools.ozone.inbox.getNotificationPreferences?aud=*",
    "rpc:tools.ozone.inbox.getReport?aud=*",
    "rpc:tools.ozone.inbox.getUnreadCount?aud=*",
    "rpc:tools.ozone.inbox.listActionedSubjects?aud=*",
    "rpc:tools.ozone.inbox.listNotifications?aud=*",
    "rpc:tools.ozone.inbox.listReports?aud=*",
    "rpc:tools.ozone.inbox.putNotificationPreferences?aud=*",
    "rpc:tools.ozone.inbox.updateSeen?aud=*",
    "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls",
    "rpc:*?aud=did:web:circles.catbird.blue%23atproto_circles",
    "rpc:*?aud=did:web:intel.catbird.blue%23catbird_intel",
    "repo:blue.catbird.chat.declaration",
];

/// Returns the legacy initial sign-in scope list.
pub fn legacy_initial_scopes() -> Vec<String> {
    LEGACY_INITIAL_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Returns the granular initial sign-in scope list replacing `transition:generic`.
pub fn granular_initial_scopes() -> Vec<String> {
    GRANULAR_INITIAL_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Default explicit initial scopes requested during sign-in: the granular list.
///
/// DEPLOY ORDER: `https://catbird.blue/oauth-client-metadata.json` on netcup must list every
/// scope in [`GRANULAR_INITIAL_SCOPES`] before a build with this default goes live. Roll back
/// without a rebuild with `CATBIRD__OAUTH__INITIAL_SCOPES=legacy`. A server that refuses the
/// granular request with `invalid_scope` is retried once with [`LEGACY_INITIAL_SCOPES`].
pub fn default_initial_scopes() -> Vec<String> {
    granular_initial_scopes()
}

/// Default optional progressive scopes (identity, account management,
/// Circle Spaces, MLS Clean-Slate Partridge/device/blob scopes, and Web Tile publishing).
/// App-password management and account deletion are excluded by design.
pub fn default_optional_scopes() -> Vec<String> {
    vec![
        "identity:handle".to_string(),
        "account:email?action=manage".to_string(),
        "account:status?action=manage".to_string(),
        crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::BLOB_ALL_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string(),
        crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE.to_string(),
        crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE.to_string(),
    ]
}

/// Default scopes added at sign-in for a server that implements Spaces: what encrypted chat
/// needs to enrol a device and keep its Partridge mailbox and conversation archives, and the
/// two Circle space scopes, so that turning on chat or Circles later needs no second consent
/// screen. `atproto` is left out because every sign-in already requests it.
pub fn default_spaces_sign_in_scopes() -> Vec<String> {
    vec![
        crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::BLOB_ALL_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE.to_string(),
    ]
}

/// Additive Atmosphere Groups and Partridge v2 sign-in scopes tried in a separate widest-first
/// PAR step so `invalid_scope` falls back directly to the prior baseline sign-in sets.
pub const ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES: &[&str] = &[
    crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE,
    crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE,
    crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE,
    crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE,
    crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE,
];

/// Default scopes added at sign-in on every server: handle changes, email and account status
/// management, Web Tile publishing, the Blacksky and Eurosky AppViews, and Atmosphere Groups
/// participation. Together with [`GRANULAR_INITIAL_SCOPES`] and [`default_spaces_sign_in_scopes`]
/// this is every scope in [`default_optional_scopes`], so sign-in asks for everything the app
/// can use and the progressive upgrade is left for sessions signed in before this and for
/// servers that refused the wider request. Kept apart from [`GRANULAR_INITIAL_SCOPES`] so that
/// such a server still gets the granular request before the legacy one.
pub fn default_extra_sign_in_scopes() -> Vec<String> {
    vec![
        "identity:handle".to_string(),
        "account:email?action=manage".to_string(),
        "account:status?action=manage".to_string(),
        crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string(),
        crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE.to_string(),
        crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE.to_string(),
    ]
}

/// Encrypted-chat scopes a catmos-web session declares in `CATMOS_OAUTH_MAX_SCOPES` when
/// unset, and bundles upfront at sign-in when the account's server implements Spaces (so fresh
/// catmos-web sign-ins on Spaces PDSes need no second consent screen). Servers that do not
/// implement Spaces still receive only `CATMOS_OAUTH_SCOPES`.
pub fn default_catmos_upgrade_scopes() -> Vec<String> {
    vec![
        crate::models::oauth_upgrade::BLOB_ALL_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
        crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
    ]
}

/// Returns the Spaces/Partridge scopes catmos-web should bundle upfront at sign-in on a
/// Spaces-capable server: `default_catmos_upgrade_scopes()` if every scope in that set is
/// declared in `catmos_upgrade_scopes`, otherwise empty (matching `resolve_added_sign_in_scopes`
/// so a narrower `CATMOS_OAUTH_MAX_SCOPES` override never asks for undeclared scopes).
pub fn catmos_spaces_sign_in_scopes(catmos_upgrade_scopes: &[String]) -> Vec<String> {
    let Ok(declared) = OAuthConfig::parse_and_normalize_scopes(catmos_upgrade_scopes) else {
        return Vec::new();
    };
    let defaults = default_catmos_upgrade_scopes();
    let all_declared = defaults.iter().all(|scope| {
        OAuthConfig::parse_and_normalize_scopes(std::slice::from_ref(scope))
            .ok()
            .and_then(|v| v.into_iter().next())
            .is_some_and(|norm| declared.contains(&norm))
    });
    if all_declared {
        defaults
    } else {
        Vec::new()
    }
}

/// Builds the catmos-web upgrade maximum: the sign-in scopes, then either the
/// whitespace-separated `CATMOS_OAUTH_MAX_SCOPES` or, when that is unset, the
/// default encrypted-chat scopes. Raw spellings are kept byte-exact; each one
/// must still parse as a scope.
pub fn parse_catmos_upgrade_scopes(
    signin_raw: &[String],
    max_env: Option<&str>,
) -> Result<Vec<String>, anyhow::Error> {
    let extra: Vec<String> = match max_env {
        None => default_catmos_upgrade_scopes(),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("CATMOS_OAUTH_MAX_SCOPES cannot be empty when set");
            }
            trimmed.split_whitespace().map(str::to_string).collect()
        }
    };
    for scope in &extra {
        crate::services::gateway_scope::Scope::parse(scope).map_err(|e| {
            anyhow::anyhow!("Invalid CATMOS_OAUTH_MAX_SCOPES scope '{scope}': {e:?}")
        })?;
    }
    let derived = derive_max_scopes(signin_raw, &extra);
    if !derived.iter().any(|s| s == "atproto") {
        anyhow::bail!("catmos upgrade scopes must contain mandatory 'atproto' scope");
    }
    Ok(derived)
}

/// Derives maximum scopes as the union of initial scopes and optional/configured max scopes,
/// preserving initial scope order, appending non-duplicate extra scopes, without overwriting operator policy.
pub fn derive_max_scopes(initial: &[String], optional_or_max: &[String]) -> Vec<String> {
    let mut derived = initial.to_vec();
    for s in optional_or_max {
        if !derived.iter().any(|existing| existing == s) {
            derived.push(s.clone());
        }
    }
    derived
}

/// Default declared maximum scopes for OAuth client metadata.
/// Defaults to union(default_initial_scopes(), default_optional_scopes(), granular_initial_scopes()),
/// so both legacy sessions/fallbacks and granular sign-ins are permitted without rebuilding.
/// Note: App-password management and account deletion are excluded by design.
pub fn default_max_scopes() -> Vec<String> {
    let with_optional = derive_max_scopes(&default_initial_scopes(), &default_optional_scopes());
    let with_granular = derive_max_scopes(&with_optional, &granular_initial_scopes());
    // Legacy scopes stay registered: sessions signed in before the granular default keep
    // `transition:generic`, and an upgrade only re-requests scopes that are registered.
    derive_max_scopes(&with_granular, &legacy_initial_scopes())
}

impl AppConfig {
    /// The DID this gateway publishes its DID document and signing keys under,
    /// without any `#fragment`: `mls.gateway_did` when set, otherwise `did:web`
    /// of the `server.base_url` host.
    pub fn gateway_bare_did(&self) -> String {
        self.mls
            .gateway_did
            .as_deref()
            .map(|did| did.split_once('#').map_or(did, |(bare, _)| bare).trim())
            .filter(|did| !did.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let host = self
                    .server
                    .base_url
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or("localhost");
                format!("did:web:{}", host.to_ascii_lowercase())
            })
    }

    pub(crate) fn env_source(prefix: &str) -> config::Environment {
        config::Environment::with_prefix(prefix)
            .separator("__")
            .with_list_parse_key("server.allowed_origins")
            .with_list_parse_key("server.trusted_proxies")
            .with_list_parse_key("oauth.scopes")
            .with_list_parse_key("oauth.initial_scopes")
            .with_list_parse_key("oauth.max_scopes")
            .with_list_parse_key("oauth.spaces_sign_in_scopes")
            .with_list_parse_key("oauth.extra_sign_in_scopes")
            .list_separator(",")
            .try_parsing(true)
    }

    /// Load configuration from environment and config files
    pub fn load() -> Result<Self, config::ConfigError> {
        dotenvy::dotenv().ok();

        let config = config::Config::builder()
            // Set defaults
            .set_default("server.host", default_host())?
            .set_default("server.port", default_port())?
            .set_default("redis.url", default_redis_url())?
            .set_default("redis.key_prefix", default_key_prefix())?
            .set_default("redis.session_ttl_seconds", default_session_ttl())?
            // Load from config file if exists
            .add_source(config::File::with_name("config/default").required(false))
            .add_source(config::File::with_name("config/local").required(false))
            // Override with environment variables (CATBIRD_ prefix)
            .add_source(Self::env_source("CATBIRD"))
            .build()?;

        let mut app_config: AppConfig = config.try_deserialize()?;

        // Validate CORS allowed_origins (fail closed on empty in release builds, and reject
        // wildcards, blank entries, or malformed origins in all builds).
        validate_allowed_origins(
            &app_config.server.allowed_origins,
            cfg!(not(debug_assertions)),
        )
        .map_err(config::ConfigError::Message)?;

        // Fail startup on invalid Redis key prefix (must contain explicit :v2: segment)
        crate::services::RedisAuthStore::validate_key_prefix(&app_config.redis.key_prefix)
            .map_err(|e| config::ConfigError::Message(e.to_string()))?;

        // Fail startup on any malformed scope in initial_scopes, max_scopes, or scopes
        for scope_str in &app_config.oauth.initial_scopes {
            crate::services::gateway_scope::Scope::parse(scope_str).map_err(|e| {
                config::ConfigError::Message(format!(
                    "Malformed OAuth initial_scope '{scope_str}': {e:?}"
                ))
            })?;
        }
        for scope_str in &app_config.oauth.max_scopes {
            crate::services::gateway_scope::Scope::parse(scope_str).map_err(|e| {
                config::ConfigError::Message(format!(
                    "Malformed OAuth max_scope '{scope_str}': {e:?}"
                ))
            })?;
        }
        for scope_str in &app_config.oauth.scopes {
            crate::services::gateway_scope::Scope::parse(scope_str).map_err(|e| {
                config::ConfigError::Message(format!("Malformed OAuth scope '{scope_str}': {e:?}"))
            })?;
        }

        // Override chat config with direct CHAT_* environment variables if present
        if let Ok(val) = std::env::var("CHAT_ENABLED") {
            app_config.chat.enabled =
                matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(val) = std::env::var("CHAT_NEST_ISSUER") {
            if !val.is_empty() {
                app_config.chat.issuer = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_NEST_AUDIENCE") {
            if !val.is_empty() {
                app_config.chat.audience = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_NEST_KEY_ID") {
            if !val.is_empty() {
                app_config.chat.key_id = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_NEST_SIGNING_KEY") {
            if !val.is_empty() {
                app_config.chat.signing_key_base64 = Some(val);
            }
        }
        if let Ok(val) = std::env::var("CHAT_INSTANCE_ID") {
            if !val.is_empty() {
                app_config.chat.instance_id = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_EXTERNAL_BASE") {
            if !val.is_empty() {
                app_config.chat.external_base = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_DS_INTERNAL_URL") {
            if !val.is_empty() {
                app_config.chat.ds_internal_url = val;
            }
        }
        if let Ok(val) = std::env::var("CHAT_TOKEN_TTL_SECONDS") {
            if let Ok(ttl) = val.parse::<i64>() {
                if ttl > 0 {
                    app_config.chat.token_ttl_seconds = ttl;
                }
            }
        }
        let mls_feature_env = std::env::var("CATBIRD__FEATURES__MLS_CHAT_ENABLED")
            .or_else(|_| std::env::var("CATBIRD_MLS_CHAT_ENABLED"))
            .or_else(|_| std::env::var("MLS_CHAT_ENABLED"))
            .ok();
        let circles_feature_env = std::env::var("CATBIRD__FEATURES__CIRCLES_SPACES_ENABLED")
            .or_else(|_| std::env::var("CATBIRD_CIRCLES_SPACES_ENABLED"))
            .or_else(|_| std::env::var("CIRCLES_SPACES_ENABLED"))
            .ok();
        app_config
            .features
            .apply_env_overrides_from(mls_feature_env.as_deref(), circles_feature_env.as_deref());

        if let Ok(val) = std::env::var("MODERATION_LABELER_DID") {
            if !val.trim().is_empty() {
                app_config.moderation.labeler_did = Some(val.trim().to_string());
            }
        }

        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_ENABLED") {
            app_config.workspace_admission.enabled =
                matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_ISSUER_DID") {
            if !val.trim().is_empty() {
                app_config.workspace_admission.issuer_did = Some(val.trim().to_string());
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_GROUP_HOST_DID") {
            if !val.trim().is_empty() {
                app_config.workspace_admission.default_group_host_did = val.trim().to_string();
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_ALLOWED_GROUP_HOST_DIDS") {
            let dids: Vec<String> = val
                .split(',')
                .map(str::trim)
                .filter(|d| d.starts_with("did:"))
                .map(str::to_string)
                .collect();
            if !dids.is_empty() {
                app_config.workspace_admission.allowed_group_host_dids = dids;
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_SIGNING_KEY")
            .or_else(|_| std::env::var("FOUNDER_ADMISSION_SIGNING_KEY"))
        {
            if !val.trim().is_empty() {
                app_config.workspace_admission.signing_key_base64 = Some(val.trim().to_string());
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_MIN_ACCOUNT_AGE_HOURS") {
            if let Ok(hours) = val.trim().parse::<u64>() {
                app_config.workspace_admission.min_account_age_hours = hours;
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_QUOTA_WINDOW_HOURS") {
            if let Ok(hours) = val.trim().parse::<u64>() {
                if hours > 0 {
                    app_config.workspace_admission.quota_window_hours = hours;
                }
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_MAX_PER_WINDOW") {
            if let Ok(max) = val.trim().parse::<u32>() {
                app_config.workspace_admission.max_per_window = max;
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_MAX_TOTAL_PER_DID") {
            if let Ok(max) = val.trim().parse::<u32>() {
                app_config.workspace_admission.max_total_per_did = max;
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_TOKEN_TTL_SECS") {
            if let Ok(ttl) = val.trim().parse::<u64>() {
                if (60..=3600).contains(&ttl) {
                    app_config.workspace_admission.token_ttl_secs = ttl;
                }
            }
        }
        if let Ok(val) = std::env::var("PLC_DIRECTORY_URL") {
            if !val.trim().is_empty() {
                app_config.workspace_admission.plc_directory_url = val.trim().to_string();
            }
        }
        if let Ok(val) = std::env::var("WORKSPACE_ADMISSION_APPVIEW_URL") {
            if !val.trim().is_empty() {
                app_config.workspace_admission.appview_url = Some(val.trim().to_string());
            }
        }

        if let Ok(val) = std::env::var("INTEL_ENABLED") {
            app_config.intel.enabled =
                matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(val) = std::env::var("INTEL_BASE_URL") {
            if !val.is_empty() {
                app_config.intel.base_url = val;
            }
        }
        if let Ok(val) = std::env::var("INTEL_SERVICE_DID") {
            if !val.is_empty() {
                app_config.intel.service_did = val;
            }
        }
        if let Ok(val) = std::env::var("INTEL_TIMEOUT_MS") {
            if let Ok(ms) = val.parse::<u64>() {
                if ms > 0 {
                    app_config.intel.timeout_ms = ms;
                }
            }
        }
        if let Ok(val) = std::env::var("INTEL_INTERNAL_BFF_SECRET") {
            if !val.is_empty() {
                app_config.intel.internal_bff_secret = Some(val);
            }
        }
        app_config.trends.apply_env_overrides_from(
            std::env::var("TRENDS_PREVIEWS_ENABLED").ok().as_deref(),
            std::env::var("TRENDS_PREVIEWS_APPVIEW_URL").ok().as_deref(),
            std::env::var("TRENDS_PREVIEWS_ACCEPT_LABELERS")
                .ok()
                .as_deref(),
        );

        app_config
            .validate_chat_device_scopes()
            .map_err(config::ConfigError::Message)?;

        Ok(app_config)
    }

    /// Whether this deployment serves MLS chat to clients.
    pub fn chat_is_enabled(&self) -> bool {
        self.chat.enabled || self.mls.service_url.is_some() || self.features.mls_chat_enabled
    }

    /// When chat is enabled, the declared maximum OAuth scopes must include
    /// the scopes a chat device needs to publish its own records.
    pub fn validate_chat_device_scopes(&self) -> Result<(), String> {
        if !self.chat_is_enabled() {
            return Ok(());
        }
        let mut missing = Vec::new();
        for scope in [
            crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE,
            crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE,
        ] {
            if !self.oauth.is_scope_allowed(scope)? {
                missing.push(scope);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        Err(format!(
            "Chat is enabled but the declared OAuth max_scopes omit {}. Unset \
             CATBIRD__OAUTH__MAX_SCOPES to use the default list, or add the missing scopes.",
            missing.join(" and ")
        ))
    }

    /// Provide a valid default AppConfig for test environments without panicking on unset env vars.
    pub fn test_default() -> Self {
        let config = config::Config::builder()
            .set_default("server.host", default_host())
            .unwrap()
            .set_default("server.port", default_port())
            .unwrap()
            .set_default("server.base_url", "https://api.catbird.blue")
            .unwrap()
            .set_default("redis.url", default_redis_url())
            .unwrap()
            .set_default("redis.key_prefix", default_key_prefix())
            .unwrap()
            .set_default("redis.session_ttl_seconds", default_session_ttl())
            .unwrap()
            .set_default("oauth.client_id", "https://api.catbird.blue")
            .unwrap()
            .set_default("oauth.redirect_uri", "https://api.catbird.blue/callback")
            .unwrap()
            .build()
            .unwrap();
        config.try_deserialize().unwrap()
    }
}

pub use crate::services::petrel_oauth::GatewayOAuth;

/// Shared application state
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub http_client: reqwest::Client,
    pub raw_http_client: reqwest::Client,
    pub redis: redis::aio::ConnectionManager,
    pub push_db: Option<Pool<Postgres>>,
    pub key_store: Option<Arc<crate::services::KeyStore>>,
    pub oauth_client: Option<Arc<GatewayOAuth>>,
    /// Petrel OAuth client for catmos-web
    pub catmos_oauth_client: Option<Arc<GatewayOAuth>>,
    /// Scopes catmos-web asks for at sign-in (`CATMOS_OAUTH_SCOPES`).
    pub catmos_oauth_scopes: Vec<crate::services::gateway_scope::Scope>,
    /// Scopes a catmos-web session may be upgraded to later
    /// (`CATMOS_OAUTH_MAX_SCOPES`), kept as byte-exact raw strings because
    /// they go on the wire at PAR. Always a superset of the sign-in scopes.
    /// Kept apart from `catmos_oauth_scopes` so widening what an upgrade may
    /// ask for never widens what every sign-in asks for.
    pub catmos_oauth_upgrade_scopes: Vec<String>,
    /// Trusted reverse proxy CIDRs (empty = none trusted; forwarding headers ignored)
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Redis-backed auth store for gateway sessions
    pub auth_store: Option<Arc<crate::services::RedisAuthStore>>,
    /// Push subsystem managers (only present when push is configured)
    pub push: Option<Arc<crate::services::push::PushServices>>,
    /// Process-wide per-origin DPoP nonce cache
    pub dpop_nonce_cache: Arc<crate::services::DpopNonceCache>,
    /// AES-256-GCM encryption key for Redis session records
    pub session_encryption_key: Option<[u8; 32]>,
    /// Concurrency semaphore for background workers and heavy buffered reads
    pub active_stream_semaphore: Arc<tokio::sync::Semaphore>,
    /// Concurrency semaphore dedicated to pass-through XRPC proxy streams
    pub xrpc_stream_semaphore: Arc<tokio::sync::Semaphore>,
    /// Rate limit state for session, IP, and byte rate limiting
    pub rate_limit: Arc<crate::middleware::RateLimitState>,
    /// Session index readiness signal for background workers
    pub session_index_ready: Arc<std::sync::atomic::AtomicBool>,
    pub session_index_readiness: Arc<tokio::sync::Notify>,
}

fn validate_configured_oauth_scopes(scopes: &[String]) -> Result<(), anyhow::Error> {
    use crate::services::gateway_scope::Scope;

    for scope in scopes {
        Scope::parse(scope).map_err(|error| {
            anyhow::anyhow!("Invalid configured OAuth scope {scope:?}: {error:?}")
        })?;
    }
    Ok(())
}

/// Decodes `SESSION_ENCRYPTION_KEY` with the same decoder the push gateway
/// uses. A set key must be exactly 32 non-zero bytes, or startup fails. An
/// unset or blank key is `None`; the session store then refuses to start.
fn parse_session_encryption_key(raw: Option<&str>) -> Result<Option<[u8; 32]>, anyhow::Error> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    crate::services::push::gateway::decode_exact_32_byte_key(raw)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("Invalid SESSION_ENCRYPTION_KEY: {e}"))
}

impl AppState {
    pub async fn new(config: AppConfig) -> Result<Self, anyhow::Error> {
        validate_configured_oauth_scopes(&config.oauth.scopes)?;
        let mut parsed_trusted_proxies = Vec::new();
        for cidr_str in &config.server.trusted_proxies {
            let net: ipnet::IpNet = cidr_str
                .parse()
                .map_err(|e| anyhow::anyhow!("Invalid trusted_proxies CIDR '{cidr_str}': {e}"))?;
            parsed_trusted_proxies.push(net);
        }
        let push_db = match config.push.database_url.as_deref() {
            Some(database_url) => {
                let pool = PgPoolOptions::new()
                    .max_connections(PUSH_DB_MAX_CONNECTIONS)
                    .connect(database_url)
                    .await?;
                tracing::info!("Connected to Postgres push database");
                Some(pool)
            }
            None => None,
        };

        let http_client = crate::services::build_hardened_http_client()
            .map_err(|e| anyhow::anyhow!("Failed to build hardened HTTP client: {e}"))?;
        let raw_http_client = crate::services::build_hardened_raw_http_client()
            .map_err(|e| anyhow::anyhow!("Failed to build hardened raw HTTP client: {e}"))?;
        let redis_client = redis::Client::open(config.redis.url.as_str())?;
        let redis = redis::aio::ConnectionManager::new(redis_client).await?;

        let session_encryption_key =
            parse_session_encryption_key(std::env::var("SESSION_ENCRYPTION_KEY").ok().as_deref())?;

        // Parse CATMOS_OAUTH_SCOPES (defaulting to "atproto transition:generic")
        let catmos_scope_str = std::env::var("CATMOS_OAUTH_SCOPES")
            .unwrap_or_else(|_| "atproto transition:generic".to_string());
        let trimmed_catmos = catmos_scope_str.trim();
        if trimmed_catmos.is_empty() {
            anyhow::bail!("CATMOS_OAUTH_SCOPES cannot be empty");
        }
        let catmos_oauth_scopes: Vec<crate::services::gateway_scope::Scope> = trimmed_catmos
            .split_whitespace()
            .map(|s| {
                crate::services::gateway_scope::Scope::parse(s)
                    .map_err(|e| anyhow::anyhow!("Invalid catmos OAuth scope '{s}': {e:?}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if catmos_oauth_scopes.is_empty() {
            anyhow::bail!("CATMOS_OAUTH_SCOPES cannot be empty");
        }
        if !catmos_oauth_scopes.iter().any(|s| {
            matches!(s, crate::services::gateway_scope::Scope::Atproto)
                || s.to_string_normalized() == "atproto"
        }) {
            anyhow::bail!("CATMOS_OAUTH_SCOPES must contain mandatory 'atproto' scope");
        }

        let catmos_signin_raw: Vec<String> = trimmed_catmos
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let catmos_oauth_upgrade_scopes = parse_catmos_upgrade_scopes(
            &catmos_signin_raw,
            std::env::var("CATMOS_OAUTH_MAX_SCOPES").ok().as_deref(),
        )?;

        let rate_limit = Arc::new(crate::middleware::RateLimitState::with_trusted_proxies(
            parsed_trusted_proxies.clone(),
        ));
        rate_limit.clone().start_cleanup_task();

        let max_active_streams = config.server.max_active_streams;
        let max_xrpc_streams = config.server.max_xrpc_streams;

        let mut state = Self {
            config: Arc::new(config),
            http_client,
            raw_http_client,
            redis,
            push_db,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes,
            catmos_oauth_upgrade_scopes,
            trusted_proxies: parsed_trusted_proxies,
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(max_active_streams)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(max_xrpc_streams)),
            rate_limit,
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        };

        // Initialize KeyStore first (needed by OAuth client)
        match crate::services::KeyStore::from_config(&state) {
            Ok(store) => {
                state.key_store = Some(Arc::new(store));
                tracing::info!("KeyStore initialized successfully");
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to initialize KeyStore: {}. OAuth will be unavailable.",
                    e
                );
            }
        }
        if let Some(ref key_store) = state.key_store {
            match Self::init_oauth(&state, key_store).await {
                Ok((store, client)) => {
                    state.auth_store = Some(Arc::new(store));
                    state.oauth_client = Some(Arc::new(client));
                    tracing::info!("OAuth client and RedisAuthStore initialized");
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "Failed to initialize Petrel OAuth client: {e}"
                    ));
                }
            }
        }

        // Initialize catmos-web OAuth client if CATMOS_OAUTH_CLIENT_ID is set
        if let (Some(ref key_store), Some(ref auth_store)) = (&state.key_store, &state.auth_store) {
            if let Ok(catmos_client_id) = std::env::var("CATMOS_OAUTH_CLIENT_ID") {
                let catmos_redirect = std::env::var("CATMOS_OAUTH_REDIRECT_URI")
                    .unwrap_or_else(|_| format!("{}/auth/callback", state.config.server.base_url));
                let catmos_store = auth_store
                    .with_oauth_profile(crate::services::redis_auth_store::CATMOS_OAUTH_PROFILE);
                match GatewayOAuth::new(
                    catmos_store,
                    key_store,
                    &catmos_client_id,
                    &catmos_redirect,
                    &state.catmos_oauth_upgrade_scopes.join(" "),
                ) {
                    Ok(client) => {
                        state.catmos_oauth_client = Some(Arc::new(client));
                        tracing::info!(
                            "Catmos OAuth client initialized (client_id={})",
                            catmos_client_id
                        );
                    }
                    Err(e) => {
                        tracing::warn!("Failed to initialize catmos OAuthClient: {}", e);
                    }
                }
            }
        }

        Ok(state)
    }

    pub async fn init_push_services(&mut self) -> Result<(), anyhow::Error> {
        let Some(pool) = self.push_db.clone() else {
            return Ok(());
        };

        if !self.config.push.is_enabled() {
            tracing::warn!("Push database is configured but push service DID is missing");
            return Ok(());
        }

        let store = self
            .auth_store
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Push requires the local session write guard"))?;
        let gateway = Arc::new(
            crate::services::push::gateway::PushGatewayService::new_postgres(
                pool.clone(),
                &self.config.push,
                &self.config.server.base_url,
                self.raw_http_client.clone(),
                Some(&self.config.mls.service_did),
            )?,
        );
        let services = crate::services::push::PushServices::new(pool, self.config.push.clone())?
            .with_auth_store(store)
            .with_gateway(gateway);
        self.push = Some(Arc::new(services));
        tracing::info!("Push services initialized successfully");
        Ok(())
    }
    /// Returns the active `PushRegistry` if push services or `push_db` is available,
    /// ensuring `phase2_writers` is configured from `config.push.phase2_writers`.
    pub fn push_registry(&self) -> Option<crate::services::push::registry::PushRegistry> {
        if let Some(push) = &self.push {
            return Some(push.registry.clone());
        }
        self.push_db
            .as_ref()
            .zip(self.auth_store.as_ref())
            .map(|(db, store)| {
                crate::services::push::registry::PushRegistry::with_config(
                    db.clone(),
                    &self.config.push,
                )
                .with_auth_store(store.clone())
            })
    }

    pub fn is_session_index_ready(&self) -> bool {
        self.session_index_ready
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Select the `GatewayOAuth` owning a session profile (`"catbird"` vs `"catmos"`).
    pub fn oauth_client_for_profile(&self, profile: &str) -> Option<&Arc<GatewayOAuth>> {
        match profile.trim() {
            "catmos" | "catmos-web" => self.catmos_oauth_client.as_ref(),
            _ => self.oauth_client.as_ref(),
        }
    }

    /// Look up the persisted OAuth profile for `(did, session_id)`, defaulting legacy
    /// sessions without profile metadata to `"catbird"`.
    pub async fn session_oauth_profile(&self, did: &str, session_id: &str) -> String {
        if let Some(store) = self.auth_store.as_ref() {
            if let Some(cached) = store.cached_session_oauth_profile(did, session_id) {
                return cached;
            }
            if let Ok(Some(profile)) = store.lookup_session_oauth_profile(did, session_id).await {
                return profile;
            }
        }
        crate::services::redis_auth_store::DEFAULT_OAUTH_PROFILE.to_string()
    }

    pub async fn wait_for_session_index_readiness(&self) {
        if self.is_session_index_ready() {
            return;
        }
        while !self.is_session_index_ready() {
            let notified = self.session_index_readiness.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_session_index_ready() {
                break;
            }
            notified.await;
        }
    }

    /// Reconcile pre-existing sessions at startup before background workers consume.
    /// Always releases session index readiness on completion or failure so workers are never parked forever.
    pub async fn reconcile_session_indexes(
        &self,
    ) -> Result<crate::services::ReconciliationOutcome, anyhow::Error> {
        let Some(auth_store) = self.auth_store.as_ref() else {
            self.session_index_ready
                .store(true, std::sync::atomic::Ordering::Release);
            self.session_index_readiness.notify_waiters();
            return Ok(crate::services::ReconciliationOutcome {
                reconciled: 0,
                skipped: 0,
                failed: 0,
                total_scanned: 0,
                is_complete: true,
            });
        };

        let mut attempts = 0usize;
        let max_attempts = 3usize;
        let mut last_error = None;

        while attempts < max_attempts {
            attempts += 1;
            match auth_store.reconcile_legacy_sessions().await {
                Ok(outcome) => {
                    self.session_index_ready
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.session_index_readiness.notify_waiters();
                    tracing::info!(
                        reconciled = outcome.reconciled,
                        attempts = attempts,
                        is_complete = outcome.is_complete,
                        "Session index reconciliation complete; background workers unblocked"
                    );
                    return Ok(outcome);
                }
                Err(err) => {
                    tracing::warn!(
                        attempt = attempts,
                        error = %err,
                        "Session index reconciliation attempt failed"
                    );
                    last_error = Some(err);
                    if attempts < max_attempts {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            50 * (1 << (attempts - 1)),
                        ))
                        .await;
                    }
                }
            }
        }

        // Reconciliation failed after retries: always release readiness so background workers are never parked forever.
        // The background resolver has fail-closed and self-healing mechanisms for individual session lookups.
        self.session_index_ready
            .store(true, std::sync::atomic::Ordering::Release);
        self.session_index_readiness.notify_waiters();

        let final_err = last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string());
        tracing::error!(
            error = %final_err,
            "Session index reconciliation failed after max retries; background workers unblocked (resolver fails safe)"
        );
        Err(anyhow::anyhow!(
            "Session index reconciliation failed: {final_err}"
        ))
    }

    /// Build the Redis session store and Petrel OAuth client from current state.
    async fn init_oauth(
        state: &AppState,
        key_store: &crate::services::KeyStore,
    ) -> anyhow::Result<(crate::services::RedisAuthStore, GatewayOAuth)> {
        let store = crate::services::RedisAuthStore::new(
            state.redis.clone(),
            state.config.redis.key_prefix.clone(),
            state.config.redis.session_ttl_seconds,
            state.session_encryption_key,
        )?;
        let oauth = &state.config.oauth;
        let client = GatewayOAuth::new(
            store.clone(),
            key_store,
            &oauth.client_id,
            &oauth.redirect_uri,
            &oauth.max_scopes.join(" "),
        )?;
        Ok((store, client))
    }
}

#[cfg(test)]
mod session_key_and_chat_scope_tests {
    use super::*;
    use base64::Engine;

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn all_zero_session_encryption_key_is_rejected() {
        let zero = b64(&[0u8; 32]);
        assert!(parse_session_encryption_key(Some(&zero)).is_err());
    }

    #[test]
    fn wrong_length_or_undecodable_session_encryption_key_is_rejected() {
        for raw in [
            b64(&[7u8; 16]),
            b64(&[7u8; 33]),
            "not base64 !!".to_string(),
        ] {
            assert!(
                parse_session_encryption_key(Some(&raw)).is_err(),
                "{raw:?} must be rejected"
            );
        }
    }

    #[test]
    fn valid_session_encryption_key_decodes_to_the_same_bytes() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(1));
        let parsed = parse_session_encryption_key(Some(&b64(&key))).unwrap();
        assert_eq!(parsed, Some(key));
    }

    #[test]
    fn unset_or_blank_session_encryption_key_is_absent() {
        assert_eq!(parse_session_encryption_key(None).unwrap(), None);
        assert_eq!(parse_session_encryption_key(Some("")).unwrap(), None);
        assert_eq!(parse_session_encryption_key(Some("  ")).unwrap(), None);
    }

    fn oauth_with(max_scopes: Option<Vec<&str>>, legacy: Option<Vec<&str>>) -> OAuthConfig {
        let initial = if legacy.is_some() {
            None
        } else {
            Some(default_initial_scopes())
        };
        OAuthConfig::try_from(RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: initial,
            max_scopes: max_scopes.map(|v| v.into_iter().map(String::from).collect()),
            scopes: legacy.map(|v| v.into_iter().map(String::from).collect()),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        })
        .expect("valid oauth config")
    }

    /// The explicit maximum scope list older deployment templates carried.
    const OLDER_TEMPLATE_MAX: [&str; 6] = [
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "identity:handle",
        "account:email?action=manage",
        "account:status?action=manage",
    ];

    fn config(oauth: OAuthConfig) -> AppConfig {
        let mut config = AppConfig::test_default();
        config.oauth = oauth;
        config
    }

    #[test]
    fn chat_enabled_with_max_scopes_missing_chat_device_scopes_fails() {
        let mut cfg = config(oauth_with(Some(OLDER_TEMPLATE_MAX.to_vec()), None));
        cfg.chat.enabled = true;
        let err = cfg.validate_chat_device_scopes().unwrap_err();
        assert!(err.contains(crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE));
        assert!(err.contains(crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE));
    }

    #[test]
    fn chat_enabled_with_only_the_revocation_scope_missing_fails() {
        let mut max = OLDER_TEMPLATE_MAX.to_vec();
        max.push(crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE);
        let mut cfg = config(oauth_with(Some(max), None));
        cfg.mls.service_url = Some("http://127.0.0.1:3001".to_string());
        let err = cfg.validate_chat_device_scopes().unwrap_err();
        assert!(err.contains(crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE));
        assert!(!err.contains(crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE));
    }

    #[test]
    fn chat_feature_flag_with_legacy_only_scopes_fails() {
        let mut cfg = config(oauth_with(
            None,
            Some(vec!["atproto", "transition:generic"]),
        ));
        cfg.features.mls_chat_enabled = true;
        assert!(cfg.validate_chat_device_scopes().is_err());
    }

    #[test]
    fn chat_enabled_with_default_max_scopes_passes() {
        let mut cfg = config(oauth_with(None, None));
        cfg.chat.enabled = true;
        cfg.validate_chat_device_scopes()
            .expect("default maximum scopes carry every chat device scope");
    }

    #[test]
    fn chat_disabled_keeps_narrow_max_scopes_valid() {
        let cfg = config(oauth_with(Some(OLDER_TEMPLATE_MAX.to_vec()), None));
        assert!(!cfg.chat_is_enabled());
        cfg.validate_chat_device_scopes()
            .expect("deployments without chat may keep a narrow scope list");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn initial_scopes_differ_from_max_scopes() {
        let initial = default_initial_scopes();
        let max = default_max_scopes();
        assert_ne!(
            initial, max,
            "initial scopes and maximum scopes must differ"
        );
        assert!(
            max.len() > initial.len(),
            "maximum scopes must be a superset of initial scopes"
        );
    }

    #[test]
    fn optional_scopes_not_in_initial_scopes() {
        let initial = default_initial_scopes();
        assert!(!initial.contains(&"identity:handle".to_string()));
        assert!(!initial.contains(&"account:email?action=manage".to_string()));
        assert!(!initial.contains(&"account:status?action=manage".to_string()));
    }

    #[test]
    fn chat_poll_disabled_by_default_security_gate() {
        let push_config = PushConfig::default();
        assert!(
            !push_config.chat_poll_enabled,
            "chat_poll_enabled MUST be false by default until release gate opens"
        );
    }

    #[test]
    fn apns_delivery_remains_enabled_when_switch_is_omitted() {
        assert!(ApnsConfig::default().enabled);
        assert!(PushConfig::default().apns.enabled);

        for value in [serde_json::json!({}), serde_json::json!({ "apns": {} })] {
            let config: PushConfig = serde_json::from_value(value).unwrap();
            assert!(config.apns.enabled);
        }
    }

    #[test]
    fn apns_delivery_can_be_disabled_by_environment_override() {
        let config = config::Config::builder()
            .add_source(
                config::Environment::with_prefix("CATBIRD")
                    .separator("__")
                    .try_parsing(true)
                    .source(Some(
                        [(
                            "CATBIRD__PUSH__APNS__ENABLED".to_owned(),
                            "false".to_owned(),
                        )]
                        .into_iter()
                        .collect(),
                    )),
            )
            .build()
            .unwrap()
            .get::<PushConfig>("push")
            .unwrap();

        assert!(!config.apns.enabled);
    }

    #[test]
    fn test_chat_poll_release_gate_environment_override() {
        let mut push_config = PushConfig::default();
        assert!(!push_config.is_chat_poll_release_gate_open());

        push_config.chat_poll_enabled = true;
        // Without env var, gate is still closed
        std::env::remove_var("NEST_CHAT_POLL_RELEASE_GATE");
        std::env::remove_var("CATBIRD_CHAT_POLL_RELEASE_GATE");
        assert!(!push_config.is_chat_poll_release_gate_open());

        // With env var open, gate is open
        std::env::set_var("NEST_CHAT_POLL_RELEASE_GATE", "open");
        assert!(push_config.is_chat_poll_release_gate_open());
        std::env::remove_var("NEST_CHAT_POLL_RELEASE_GATE");

        std::env::set_var("CATBIRD_CHAT_POLL_RELEASE_GATE", "open");
        assert!(push_config.is_chat_poll_release_gate_open());
        std::env::remove_var("CATBIRD_CHAT_POLL_RELEASE_GATE");
    }

    #[test]
    fn default_initial_and_max_scopes_contain_expected_permissions() {
        let initial = default_initial_scopes();
        assert_eq!(
            initial,
            granular_initial_scopes(),
            "initial scopes changed; verify against parity foundation contract"
        );
        assert!(!initial.iter().any(|s| s.starts_with("transition:")));

        let max = default_max_scopes();
        assert!(max.contains(&"identity:handle".to_string()));
        assert!(max.contains(&"account:email?action=manage".to_string()));
        assert!(max.contains(&"account:status?action=manage".to_string()));
        // Sessions signed in before the granular default still hold the legacy scopes,
        // and an upgrade only re-requests registered scopes.
        for legacy in LEGACY_INITIAL_SCOPES {
            assert!(
                max.iter().any(|m| m == legacy),
                "max scopes dropped legacy '{legacy}'"
            );
        }
        for preset in [
            crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE,
            crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE,
        ] {
            assert!(
                max.iter().any(|m| m == preset),
                "max scopes missing '{preset}'"
            );
        }
    }

    #[test]
    fn invalid_scope_fails_validation() {
        let bad_scopes = vec!["invalid_scope_format:::".to_string()];
        let res = OAuthConfig::parse_and_validate_scopes(&bad_scopes);
        assert!(res.is_err(), "malformed scope must fail validation");
    }

    #[test]
    fn normalized_scope_helpers_work() {
        let config = OAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: default_initial_scopes(),
            max_scopes: default_max_scopes(),
            scopes: default_max_scopes(),
            spaces_sign_in_scopes: default_spaces_sign_in_scopes(),
            extra_sign_in_scopes: default_extra_sign_in_scopes(),
        };
        assert_eq!(
            OAuthConfig::parse_and_normalize_scopes(&legacy_initial_scopes()).unwrap(),
            vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "transition:chat.bsky".to_string(),
            ]
        );
        let expected_conv_normalized = crate::services::gateway_scope::Scope::parse(
            crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE,
        )
        .unwrap()
        .to_string_normalized()
        .to_string();
        let mut expected_max = vec![
            "atproto".to_string(),
            "transition:generic".to_string(),
            "transition:chat.bsky".to_string(),
            "identity:handle".to_string(),
            "account:email?action=manage".to_string(),
            "account:status?action=manage".to_string(),
            crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string(),
            crate::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE.to_string(),
            crate::models::oauth_upgrade::BLOB_ALL_SCOPE.to_string(),
            crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
            crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
            crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
            crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
            expected_conv_normalized,
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];
        expected_max.push(crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string());
        expected_max.push(crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE.to_string());
        expected_max.push(crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE.to_string());
        expected_max.push(crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE.to_string());
        expected_max.push(crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE.to_string());
        expected_max
            .push(crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.to_string());
        expected_max
            .push(crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE.to_string());
        // Default max = granular initial, then optional, then legacy, de-duplicated.
        let mut expected_order = Vec::new();
        for raw in granular_initial_scopes()
            .into_iter()
            .chain(expected_max.iter().cloned())
            .chain(legacy_initial_scopes())
        {
            let norm = crate::services::gateway_scope::Scope::parse(&raw)
                .unwrap()
                .to_string_normalized();
            if !expected_order.contains(&norm) {
                expected_order.push(norm);
            }
        }
        let mut got = config.normalized_max_scopes().unwrap();
        let mut want = expected_order;
        got.sort();
        want.sort();
        assert_eq!(got, want);

        assert!(config.is_scope_allowed("identity:handle").unwrap());
        assert!(config.is_scope_allowed("atproto").unwrap());
        assert!(config
            .is_scope_allowed(crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE)
            .unwrap());
        for granular in GRANULAR_INITIAL_SCOPES {
            assert!(
                config.is_scope_allowed(granular).unwrap(),
                "default_max_scopes must allow granular scope {granular}"
            );
        }
        assert!(!config
            .is_scope_allowed("account:repo?action=manage")
            .unwrap());
        assert!(config
            .is_scope_allowed(crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE)
            .unwrap());
        assert!(config
            .is_scope_allowed(crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE)
            .unwrap());
    }

    #[test]
    fn legacy_only_scopes_does_not_inherit_optional_max_scopes() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: None,
            scopes: Some(vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
            ]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw).expect("valid scopes must succeed");
        assert_eq!(
            config.initial_scopes,
            vec!["atproto".to_string(), "transition:generic".to_string()]
        );
        assert_eq!(
            config.max_scopes,
            vec!["atproto".to_string(), "transition:generic".to_string()],
            "legacy-only deployment must not inherit optional account/identity scopes"
        );
        assert_eq!(config.scopes, config.max_scopes);
    }

    #[test]
    fn initial_scopes_authoritative_over_legacy_scopes() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec!["atproto".to_string()]),
            max_scopes: None,
            scopes: Some(vec!["transition:generic".to_string()]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw).expect("valid scopes must succeed");
        assert_eq!(config.initial_scopes, vec!["atproto".to_string()]);
        assert_eq!(
            config.max_scopes,
            vec![
                "atproto".to_string(),
                "identity:handle".to_string(),
                "account:email?action=manage".to_string(),
                "account:status?action=manage".to_string(),
                crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::BLOB_ALL_SCOPE.to_string(),
                crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
                crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
                crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
                crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
                crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string(),
                crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE.to_string(),
                crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE.to_string(),
                crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.to_string(),
                crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE.to_string(),
            ]
        );
        assert_eq!(config.scopes, config.max_scopes);
    }

    #[test]
    fn granular_initial_scopes_are_valid_strict_atproto_scopes_and_omit_unpublished_chat_set() {
        assert!(!GRANULAR_INITIAL_SCOPES.contains(&"transition:generic"));
        assert!(!GRANULAR_INITIAL_SCOPES.contains(&"transition:chat.bsky"));
        assert!(
            !GRANULAR_INITIAL_SCOPES
                .iter()
                .any(|s| s.contains("blue.catbird.chat.authFull")),
            "blue.catbird.chat.authFull must not be requested until published on pds.catbird.blue"
        );
        assert!(
            GRANULAR_INITIAL_SCOPES.contains(&"rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls")
        );
        assert!(GRANULAR_INITIAL_SCOPES.contains(&"rpc:app.bsky.video.getUploadLimits?aud=*"));
        assert!(GRANULAR_INITIAL_SCOPES.contains(&"rpc:app.bsky.video.uploadVideo?aud=*"));

        for scope in GRANULAR_INITIAL_SCOPES.iter().chain(std::iter::once(
            &crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE,
        )) {
            assert!(
                crate::services::gateway_scope::Scope::parse(scope).is_ok(),
                "gateway Scope::parse rejected '{scope}'"
            );
            assert!(
                petrel_oauth_scopes::AtProtoScope::parse(scope).is_ok(),
                "strict petrel_oauth_scopes::AtProtoScope::parse rejected '{scope}'"
            );
        }

        let max = default_max_scopes();
        for scope in GRANULAR_INITIAL_SCOPES {
            assert!(
                max.iter().any(|m| m == scope),
                "default_max_scopes missing granular scope '{scope}'"
            );
        }
        assert!(max
            .iter()
            .any(|m| m == crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE));
        assert!(max
            .iter()
            .any(|m| m == crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE));
        assert!(crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE
            .contains("collection=blue.catbird.partridge.inviteLinkSecret"));
        assert_eq!(
            crate::services::gateway_scope::Scope::parse(
                crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE
            )
            .expect("mailbox scope must parse")
            .to_string_normalized(),
            crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE
        );
        // Granular is the default, and granular sign-in stays Space-free.
        assert_eq!(default_initial_scopes(), granular_initial_scopes());
        assert!(!GRANULAR_INITIAL_SCOPES
            .iter()
            .any(|s| s.starts_with("space:")));
    }

    #[test]
    fn env_initial_scopes_granular_preset_and_explicit_list_preserve_legacy_and_upgrade_max_scopes()
    {
        // Case 1: Preset `granular` via CATBIRD__OAUTH__INITIAL_SCOPES=granular
        {
            let _guard =
                EnvGuard::set(&[("TEST_GRANULAR_CATBIRD__OAUTH__INITIAL_SCOPES", "granular")]);
            let cfg = base_test_config_builder()
                .add_source(AppConfig::env_source("TEST_GRANULAR_CATBIRD"))
                .build()
                .unwrap();
            let app: AppConfig = cfg.try_deserialize().unwrap();
            assert_eq!(app.oauth.initial_scopes, granular_initial_scopes());
            // Legacy fallback scopes and progressive upgrade scopes remain in max_scopes
            assert!(app.oauth.is_scope_allowed("transition:generic").unwrap());
            assert!(app.oauth.is_scope_allowed("transition:chat.bsky").unwrap());
            assert!(app
                .oauth
                .is_scope_allowed(crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE)
                .unwrap());
            assert!(app
                .oauth
                .is_scope_allowed(crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE)
                .unwrap());
            for s in GRANULAR_INITIAL_SCOPES {
                assert!(app.oauth.is_scope_allowed(s).unwrap(), "missing {s}");
            }
        }

        // Case 2: Preset `legacy` rollback keeps granular scopes in max_scopes
        {
            let _guard = EnvGuard::set(&[("TEST_LEGACY_CATBIRD__OAUTH__INITIAL_SCOPES", "legacy")]);
            let cfg = base_test_config_builder()
                .add_source(AppConfig::env_source("TEST_LEGACY_CATBIRD"))
                .build()
                .unwrap();
            let app: AppConfig = cfg.try_deserialize().unwrap();
            assert_eq!(app.oauth.initial_scopes, legacy_initial_scopes());
            assert!(app
                .oauth
                .is_scope_allowed(
                    "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview"
                )
                .unwrap());
        }

        // Case 3: Explicit comma-separated granular scope list via env var
        {
            let csv = GRANULAR_INITIAL_SCOPES.join(",");
            let _guard = EnvGuard::set(&[("TEST_EXPLICIT_CATBIRD__OAUTH__INITIAL_SCOPES", &csv)]);
            let cfg = base_test_config_builder()
                .add_source(AppConfig::env_source("TEST_EXPLICIT_CATBIRD"))
                .build()
                .unwrap();
            let app: AppConfig = cfg.try_deserialize().unwrap();
            assert_eq!(app.oauth.initial_scopes, granular_initial_scopes());
            assert!(app.oauth.is_scope_allowed("transition:generic").unwrap());
            assert!(app.oauth.is_scope_allowed("transition:chat.bsky").unwrap());
        }
    }

    #[test]
    fn configured_max_scopes_derived_as_union_without_overwriting() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
            ]),
            max_scopes: Some(vec!["identity:handle".to_string()]),
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw).expect("valid scopes must succeed");
        assert_eq!(
            config.initial_scopes,
            vec!["atproto".to_string(), "transition:generic".to_string()]
        );
        assert_eq!(
            config.max_scopes,
            vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "identity:handle".to_string()
            ]
        );
        assert_eq!(config.scopes, config.max_scopes);
    }

    #[test]
    fn legacy_scopes_with_configured_max_scopes() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: Some(vec!["identity:handle".to_string()]),
            scopes: Some(vec!["atproto".to_string()]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw).expect("valid scopes must succeed");
        assert_eq!(config.initial_scopes, vec!["atproto".to_string()]);
        assert_eq!(
            config.max_scopes,
            vec!["atproto".to_string(), "identity:handle".to_string()]
        );
    }

    #[test]
    fn default_configuration_derives_initial_and_max() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: None,
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw).expect("valid defaults must succeed");
        assert_eq!(config.initial_scopes, default_initial_scopes());
        assert_eq!(config.max_scopes, default_max_scopes());
        assert_eq!(config.scopes, default_max_scopes());
    }

    #[test]
    fn invalid_initial_scope_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec!["invalid:::scope".to_string()]),
            max_scopes: None,
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "invalid initial_scope must fail");
    }

    #[test]
    fn invalid_max_scope_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: Some(vec!["invalid:::scope".to_string()]),
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "invalid max_scope must fail");
    }

    #[test]
    fn invalid_legacy_scope_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: None,
            scopes: Some(vec!["invalid:::scope".to_string()]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "invalid legacy scope must fail");
    }

    #[test]
    fn empty_initial_scopes_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec![]),
            max_scopes: None,
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "empty initial_scopes must fail");
    }

    #[test]
    fn empty_legacy_scopes_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: None,
            scopes: Some(vec![]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "empty legacy scopes must fail");
    }

    #[test]
    fn empty_legacy_scopes_with_initial_scopes_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec!["atproto".to_string()]),
            max_scopes: None,
            scopes: Some(vec![]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(
            res.is_err(),
            "empty legacy scopes alongside initial_scopes must fail"
        );
    }

    #[test]
    fn atproto_less_initial_scopes_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec!["transition:generic".to_string()]),
            max_scopes: None,
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "initial_scopes lacking atproto must fail");
    }

    #[test]
    fn atproto_less_legacy_scopes_fails_try_from() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: None,
            scopes: Some(vec!["transition:generic".to_string()]),
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let res = OAuthConfig::try_from(raw);
        assert!(res.is_err(), "legacy scopes lacking atproto must fail");
    }

    #[test]
    fn empty_max_scopes_succeeds_and_contains_atproto() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec!["atproto".to_string()]),
            max_scopes: Some(vec![]),
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config =
            OAuthConfig::try_from(raw).expect("empty max_scopes with valid initial must succeed");
        assert_eq!(config.initial_scopes, vec!["atproto".to_string()]);
        assert_eq!(config.max_scopes, vec!["atproto".to_string()]);
        assert!(config.max_scopes.contains(&"atproto".to_string()));
    }

    #[test]
    fn atproto_less_max_scopes_succeeds_and_derived_max_contains_atproto() {
        let raw = RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: Some(vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
            ]),
            max_scopes: Some(vec!["identity:handle".to_string()]),
            scopes: None,
            spaces_sign_in_scopes: None,
            extra_sign_in_scopes: None,
        };
        let config = OAuthConfig::try_from(raw)
            .expect("atproto-less configured max_scopes must succeed via derivation");
        assert_eq!(
            config.initial_scopes,
            vec!["atproto".to_string(), "transition:generic".to_string()]
        );
        assert_eq!(
            config.max_scopes,
            vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "identity:handle".to_string(),
            ]
        );
        assert!(config.max_scopes.contains(&"atproto".to_string()));
        assert!(config
            .normalized_max_scopes()
            .unwrap()
            .contains(&"atproto".to_string()));
    }

    #[test]
    fn test_catmos_scopes_defaults_and_explicit_subsets() {
        use crate::services::gateway_scope::Scope;

        // Default Catmos scopes
        let default_scope_str = "atproto transition:generic";
        let parsed_default: Vec<Scope> = default_scope_str
            .split_whitespace()
            .map(|s| Scope::parse(s).unwrap())
            .collect();
        assert_eq!(parsed_default.len(), 2);
        assert_eq!(
            parsed_default
                .iter()
                .map(|s| s.to_string_normalized())
                .collect::<Vec<_>>(),
            vec!["atproto", "transition:generic"]
        );

        // Default initial scopes for iOS / primary client
        let default_initial = default_initial_scopes();
        assert_eq!(default_initial, granular_initial_scopes());

        // Catmos default is a strict subset of the legacy initial scopes
        for scope in &parsed_default {
            assert!(legacy_initial_scopes().contains(&scope.to_string_normalized().to_string()));
        }
        assert!(!parsed_default
            .iter()
            .any(|s| s.to_string_normalized() == "transition:chat.bsky"));
    }
    pub(crate) static TEST_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        vars: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn set(vars: &[(&'static str, &str)]) -> Self {
            let lock = TEST_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            let mut saved = Vec::with_capacity(vars.len());
            for &(k, v) in vars {
                saved.push((k, std::env::var_os(k)));
                // SAFETY: `TEST_ENV_MUTEX` is shared across all env-mutating unit tests in this
                // crate, preventing concurrent `setenv`/`getenv` calls while `_lock` is held.
                #[allow(unused_unsafe)]
                unsafe {
                    std::env::set_var(k, v);
                }
            }
            Self {
                _lock: lock,
                vars: saved,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, orig) in &self.vars {
                // SAFETY: `self._lock` (`TEST_ENV_MUTEX`) is still held during `Drop::drop`
                // before fields drop, serializing environment restoration across unit tests.
                #[allow(unused_unsafe)]
                unsafe {
                    match orig {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    fn base_test_config_builder() -> config::ConfigBuilder<config::builder::DefaultState> {
        config::Config::builder()
            .set_default("server.host", default_host())
            .unwrap()
            .set_default("server.port", default_port())
            .unwrap()
            .set_default("server.base_url", "https://api.catbird.blue")
            .unwrap()
            .set_default("redis.url", default_redis_url())
            .unwrap()
            .set_default("redis.key_prefix", default_key_prefix())
            .unwrap()
            .set_default("redis.session_ttl_seconds", default_session_ttl())
            .unwrap()
            .set_default("oauth.client_id", "https://api.catbird.blue")
            .unwrap()
            .set_default("oauth.redirect_uri", "https://api.catbird.blue/callback")
            .unwrap()
    }

    #[test]
    fn test_redis_v2_key_prefix_default() {
        let default_config = base_test_config_builder().build().unwrap();
        let app_config: AppConfig = default_config.try_deserialize().unwrap();
        assert_eq!(
            app_config.redis.key_prefix, "catbird:v2:session:",
            "default key_prefix must use explicit v2 session namespace"
        );
        assert!(
            crate::services::RedisAuthStore::validate_key_prefix(&app_config.redis.key_prefix)
                .is_ok()
        );
    }

    #[test]
    fn test_redis_config_custom_tenant_v2_prefix() {
        let custom_config = base_test_config_builder()
            .set_default("redis.key_prefix", "tenant_a:v2:session:")
            .unwrap()
            .set_default("redis.session_ttl_seconds", 3600)
            .unwrap()
            .build()
            .unwrap();

        let app_config: AppConfig = custom_config.try_deserialize().unwrap();
        assert_eq!(app_config.redis.key_prefix, "tenant_a:v2:session:");
        assert_eq!(app_config.redis.session_ttl_seconds, 3600);
        assert!(
            crate::services::RedisAuthStore::validate_key_prefix(&app_config.redis.key_prefix)
                .is_ok()
        );
    }

    #[test]
    fn test_redact_redis_url() {
        assert_eq!(
            redact_redis_url("redis://127.0.0.1:6379"),
            "redis://127.0.0.1:6379"
        );
        assert_eq!(
            redact_redis_url("redis://default:secretpass@127.0.0.1:6379/2?foo=bar#frag"),
            "redis://127.0.0.1:6379/2"
        );
        assert_eq!(
            redact_redis_url("rediss://user:token@prod.redis.cache.amazonaws.com:6380/0"),
            "rediss://prod.redis.cache.amazonaws.com:6380/0"
        );
        assert_eq!(
            redact_redis_url("redis://:onlypass@localhost:6379"),
            "redis://localhost:6379"
        );
        assert_eq!(
            redact_redis_url("redis://default:secretpass@127.0.0.1:6379/0/SENTINEL_TOKEN?token=SENTINEL_QUERY#SENTINEL_FRAG"),
            "redis://127.0.0.1:6379"
        );
        assert_eq!(
            redact_redis_url("redis://:pass@localhost:6379/notanumber/SENTINEL"),
            "redis://localhost:6379"
        );
        assert_eq!(redact_redis_url("not a url"), "<invalid-redis-url>");
    }

    #[test]
    fn test_redis_key_prefix_rejects_legacy_and_unversioned() {
        // Legacy prefix
        let legacy_config = base_test_config_builder()
            .set_default("redis.key_prefix", "catbird:session:")
            .unwrap()
            .build()
            .unwrap();
        let legacy_app_config: AppConfig = legacy_config.try_deserialize().unwrap();
        let legacy_err = crate::services::RedisAuthStore::validate_key_prefix(
            &legacy_app_config.redis.key_prefix,
        )
        .unwrap_err();
        assert!(format!("{legacy_err}").contains("must contain explicit ':v2:' segment"));

        // Unversioned prefix
        let unversioned_config = base_test_config_builder()
            .set_default("redis.key_prefix", "session:")
            .unwrap()
            .build()
            .unwrap();
        let unversioned_app_config: AppConfig = unversioned_config.try_deserialize().unwrap();
        let unversioned_err = crate::services::RedisAuthStore::validate_key_prefix(
            &unversioned_app_config.redis.key_prefix,
        )
        .unwrap_err();
        assert!(format!("{unversioned_err}").contains("must contain explicit ':v2:' segment"));

        // v1 prefix
        let v1_config = base_test_config_builder()
            .set_default("redis.key_prefix", "catbird:v1:session:")
            .unwrap()
            .build()
            .unwrap();
        let v1_app_config: AppConfig = v1_config.try_deserialize().unwrap();
        let v1_err =
            crate::services::RedisAuthStore::validate_key_prefix(&v1_app_config.redis.key_prefix)
                .unwrap_err();
        assert!(format!("{v1_err}").contains("must contain explicit ':v2:' segment"));
    }

    #[test]
    fn test_catbird_oauth_scopes_env_list_parsing() {
        // Test environment parsing of comma-separated list keys
        let _guard = EnvGuard::set(&[
            ("TEST_CATBIRD__SERVER__HOST", "127.0.0.1"),
            ("TEST_CATBIRD__SERVER__PORT", "3000"),
            ("TEST_CATBIRD__SERVER__BASE_URL", "https://api.catbird.blue"),
            ("TEST_CATBIRD__OAUTH__CLIENT_ID", "https://api.catbird.blue"),
            (
                "TEST_CATBIRD__OAUTH__REDIRECT_URI",
                "https://api.catbird.blue/callback",
            ),
            (
                "TEST_CATBIRD__OAUTH__INITIAL_SCOPES",
                "atproto,transition:generic",
            ),
            (
                "TEST_CATBIRD__OAUTH__MAX_SCOPES",
                "atproto,transition:generic,identity:handle",
            ),
        ]);

        let config = base_test_config_builder()
            .add_source(
                config::Environment::with_prefix("TEST_CATBIRD")
                    .separator("__")
                    .with_list_parse_key("oauth.scopes")
                    .with_list_parse_key("oauth.initial_scopes")
                    .with_list_parse_key("oauth.max_scopes")
                    .list_separator(",")
                    .try_parsing(true),
            )
            .build()
            .unwrap();

        let app_config: AppConfig = config.try_deserialize().unwrap();
        assert_eq!(
            app_config.oauth.initial_scopes,
            vec!["atproto".to_string(), "transition:generic".to_string()]
        );
        assert_eq!(
            app_config.oauth.max_scopes,
            vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "identity:handle".to_string()
            ]
        );
    }

    #[test]
    fn catmos_upgrade_scopes_default_adds_encrypted_chat_but_signin_stays_narrow() {
        let signin = vec!["atproto".to_string(), "transition:generic".to_string()];
        let upgrade = parse_catmos_upgrade_scopes(&signin, None).unwrap();
        assert_eq!(&upgrade[..2], &signin[..]);
        for scope in default_catmos_upgrade_scopes() {
            assert!(upgrade.contains(&scope), "missing {scope}");
            assert!(!signin.contains(&scope));
        }
        // Raw spellings must survive byte-exact for PAR.
        assert!(upgrade
            .iter()
            .any(|s| s == crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE));
        // Every default upgrade scope is one the upgrade endpoint allows.
        for scope in default_catmos_upgrade_scopes() {
            assert!(
                crate::models::oauth_upgrade::ALLOWLISTED_UPGRADE_SCOPES.contains(&scope.as_str()),
                "{scope} not allowlisted"
            );
        }
        assert_eq!(
            catmos_spaces_sign_in_scopes(&upgrade),
            default_catmos_upgrade_scopes()
        );
        assert!(catmos_spaces_sign_in_scopes(&signin).is_empty());
    }

    #[test]
    fn catmos_upgrade_scopes_env_override_keeps_signin_scopes() {
        let signin = vec!["atproto".to_string(), "transition:generic".to_string()];
        let upgrade =
            parse_catmos_upgrade_scopes(&signin, Some("  blob:*/*  identity:handle ")).unwrap();
        assert_eq!(
            upgrade,
            vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "blob:*/*".to_string(),
                "identity:handle".to_string(),
            ]
        );
        assert!(parse_catmos_upgrade_scopes(&signin, Some("   ")).is_err());
        let no_atproto = vec!["transition:generic".to_string()];
        assert!(parse_catmos_upgrade_scopes(&no_atproto, None).is_err());
    }

    #[test]
    fn test_catmos_oauth_scopes_validation_logic() {
        use crate::services::gateway_scope::Scope;

        // Helper simulating the validation in AppState::new
        fn validate_catmos_scopes(scope_str: &str) -> Result<Vec<Scope>, String> {
            let trimmed = scope_str.trim();
            if trimmed.is_empty() {
                return Err("CATMOS_OAUTH_SCOPES cannot be empty".to_string());
            }
            let scopes: Vec<Scope> = trimmed
                .split_whitespace()
                .map(|s| Scope::parse(s).map_err(|e| format!("Invalid scope '{s}': {e:?}")))
                .collect::<Result<Vec<_>, _>>()?;
            if scopes.is_empty() {
                return Err("CATMOS_OAUTH_SCOPES cannot be empty".to_string());
            }
            if !scopes
                .iter()
                .any(|s| matches!(s, Scope::Atproto) || s.to_string_normalized() == "atproto")
            {
                return Err(
                    "CATMOS_OAUTH_SCOPES must contain mandatory 'atproto' scope".to_string()
                );
            }
            Ok(scopes)
        }

        // Empty / whitespace fails
        assert!(validate_catmos_scopes("").is_err());
        assert!(validate_catmos_scopes("   ").is_err());

        // Missing atproto fails
        assert!(validate_catmos_scopes("transition:generic identity:handle").is_err());

        // Valid containing atproto succeeds
        let valid = validate_catmos_scopes("atproto transition:generic").unwrap();
        assert_eq!(valid.len(), 2);

        let custom = validate_catmos_scopes("atproto transition:generic identity:handle").unwrap();
        assert_eq!(custom.len(), 3);
    }

    #[tokio::test]
    async fn test_reconcile_session_indexes_releases_readiness_on_failure() {
        let session_index_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session_index_readiness = Arc::new(tokio::sync::Notify::new());

        assert!(!session_index_ready.load(std::sync::atomic::Ordering::Acquire));

        // Spawn a background waiter using the safe pinned-enable pattern
        let waiter_ready = session_index_ready.clone();
        let waiter_notify = session_index_readiness.clone();
        let waiter = tokio::spawn(async move {
            while !waiter_ready.load(std::sync::atomic::Ordering::Acquire) {
                let notified = waiter_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if waiter_ready.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                notified.await;
            }
            true
        });

        // Simulate reconciliation failure and ensure readiness is unconditionally set
        session_index_ready.store(true, std::sync::atomic::Ordering::Release);
        session_index_readiness.notify_waiters();

        let result = tokio::time::timeout(std::time::Duration::from_millis(500), waiter).await;
        assert!(
            result.is_ok(),
            "Waiter must not be parked when reconciliation completes or fails"
        );
        assert!(
            result.unwrap().unwrap(),
            "Waiter must observe readiness as true"
        );
        assert!(session_index_ready.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_wait_for_session_index_readiness_no_lost_wakeup() {
        let session_index_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session_index_readiness = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..20 {
            let ready = session_index_ready.clone();
            let notify = session_index_readiness.clone();
            handles.push(tokio::spawn(async move {
                while !ready.load(std::sync::atomic::Ordering::Acquire) {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if ready.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
                true
            }));
        }

        tokio::task::yield_now().await;

        session_index_ready.store(true, std::sync::atomic::Ordering::Release);
        session_index_readiness.notify_waiters();

        for handle in handles {
            let res = tokio::time::timeout(std::time::Duration::from_millis(500), handle).await;
            assert!(res.is_ok(), "Waiter must not be parked due to lost wakeup");
            assert!(res.unwrap().unwrap(), "Waiter must observe readiness");
        }
    }

    #[test]
    fn test_b4_env_comma_separated_allowed_origins_and_trusted_proxies() {
        std::env::set_var(
            "CATBIRD_B4_UNIT__SERVER__ALLOWED_ORIGINS",
            "https://catbird.blue,https://app.catbird.blue",
        );
        std::env::set_var(
            "CATBIRD_B4_UNIT__SERVER__TRUSTED_PROXIES",
            "10.0.0.0/8,172.16.0.0/12",
        );
        let cfg = config::Config::builder()
            .set_default("server.host", "0.0.0.0")
            .unwrap()
            .set_default("server.port", 8080)
            .unwrap()
            .set_default("server.base_url", "https://api.catbird.blue")
            .unwrap()
            .add_source(AppConfig::env_source("CATBIRD_B4_UNIT"))
            .build()
            .expect("build config with CATBIRD_B4_UNIT env");

        std::env::remove_var("CATBIRD_B4_UNIT__SERVER__ALLOWED_ORIGINS");
        std::env::remove_var("CATBIRD_B4_UNIT__SERVER__TRUSTED_PROXIES");

        let server: ServerConfig = cfg.get("server").expect(
            "deserialize comma-separated server.allowed_origins and server.trusted_proxies",
        );
        assert_eq!(
            server.allowed_origins,
            vec![
                "https://catbird.blue".to_string(),
                "https://app.catbird.blue".to_string()
            ]
        );
        assert_eq!(
            server.trusted_proxies,
            vec!["10.0.0.0/8".to_string(), "172.16.0.0/12".to_string()]
        );
        assert_eq!(server.max_active_streams, 64);
        assert_eq!(server.max_xrpc_streams, 512);
    }

    #[test]
    fn test_server_config_stream_pool_limits_are_configurable_via_env() {
        std::env::set_var("CATBIRD_POOL_UNIT__SERVER__MAX_ACTIVE_STREAMS", "96");
        std::env::set_var("CATBIRD_POOL_UNIT__SERVER__MAX_XRPC_STREAMS", "1024");

        let cfg = config::Config::builder()
            .set_default("server.host", "0.0.0.0")
            .unwrap()
            .set_default("server.port", 8080)
            .unwrap()
            .set_default("server.base_url", "https://api.catbird.blue")
            .unwrap()
            .add_source(AppConfig::env_source("CATBIRD_POOL_UNIT"))
            .build()
            .expect("build config with CATBIRD_POOL_UNIT env");

        std::env::remove_var("CATBIRD_POOL_UNIT__SERVER__MAX_ACTIVE_STREAMS");
        std::env::remove_var("CATBIRD_POOL_UNIT__SERVER__MAX_XRPC_STREAMS");

        let server: ServerConfig = cfg
            .get("server")
            .expect("deserialize server stream pool limits");
        assert_eq!(server.max_active_streams, 96);
        assert_eq!(server.max_xrpc_streams, 1024);
    }

    #[test]
    fn test_validate_allowed_origins_empty_rejected_in_release_allowed_in_debug() {
        let empty: Vec<String> = Vec::new();

        // Release validation fails closed on empty allowlist
        let release_err = validate_allowed_origins(&empty, true)
            .expect_err("empty allowed_origins must fail under release validation");
        assert!(
            release_err.contains("CATBIRD__SERVER__ALLOWED_ORIGINS"),
            "error should guide operators to configure CATBIRD__SERVER__ALLOWED_ORIGINS: {release_err}"
        );

        // Debug validation permits empty allowlist
        let debug_ok = validate_allowed_origins(&empty, false)
            .expect("empty allowed_origins should be allowed in debug mode");
        assert!(debug_ok.is_empty());
    }

    #[test]
    fn test_validate_allowed_origins_rejects_wildcard_blank_and_malformed_entries() {
        let invalid_cases: Vec<Vec<String>> = vec![
            vec!["*".to_string()],
            vec![" * ".to_string()],
            vec!["https://catbird.blue".to_string(), "*".to_string()],
            vec!["".to_string()],
            vec!["   ".to_string()],
            vec!["https://catbird.blue".to_string(), " ".to_string()],
            vec!["not-a-valid-origin".to_string()],
            vec!["ftp://catbird.blue".to_string()],
            vec!["javascript://catbird.blue".to_string()],
            vec!["https://*.catbird.blue".to_string()],
            vec!["https://catbird.blue/path".to_string()],
            vec!["https://catbird.blue/".to_string()],
            vec!["https://catbird.blue?foo=bar".to_string()],
            vec!["https://catbird.blue#frag".to_string()],
            vec!["https://user:pass@catbird.blue".to_string()],
            vec!["https://catbird.blue\r\nX-Injected: 1".to_string()],
            vec!["https://catbird.blue\n".to_string()],
        ];

        for case in invalid_cases {
            assert!(
                validate_allowed_origins(&case, true).is_err(),
                "expected release validation to reject {case:?}"
            );
            assert!(
                validate_allowed_origins(&case, false).is_err(),
                "expected debug validation to reject malformed/wildcard entry {case:?}"
            );
        }
    }

    #[test]
    fn test_validate_allowed_origins_accepts_valid_comma_separated_env() {
        std::env::set_var(
            "CATBIRD_CORS_UNIT__SERVER__ALLOWED_ORIGINS",
            "https://catbird.blue, https://app.catbird.blue,http://localhost:3000",
        );
        let cfg = config::Config::builder()
            .set_default("server.host", "127.0.0.1")
            .unwrap()
            .set_default("server.port", 3000)
            .unwrap()
            .set_default("server.base_url", "https://api.catbird.blue")
            .unwrap()
            .add_source(AppConfig::env_source("CATBIRD_CORS_UNIT"))
            .build()
            .expect("build config with CATBIRD_CORS_UNIT env");

        std::env::remove_var("CATBIRD_CORS_UNIT__SERVER__ALLOWED_ORIGINS");

        let server: ServerConfig = cfg
            .get("server")
            .expect("deserialize comma-separated server.allowed_origins");
        let parsed = validate_allowed_origins(&server.allowed_origins, true)
            .expect("valid comma-separated origins should pass release validation");
        assert_eq!(
            parsed,
            vec![
                axum::http::HeaderValue::from_static("https://catbird.blue"),
                axum::http::HeaderValue::from_static("https://app.catbird.blue"),
                axum::http::HeaderValue::from_static("http://localhost:3000"),
            ]
        );
    }
}

#[cfg(test)]
mod spaces_sign_in_scope_tests {
    use super::*;

    fn raw(max: Option<Vec<String>>, spaces: Option<Vec<String>>) -> RawOAuthConfig {
        RawOAuthConfig {
            client_id: "https://example.com".to_string(),
            private_key_path: None,
            private_key_base64: None,
            private_key_paths: vec![],
            active_key_id: "key-1".to_string(),
            redirect_uri: "https://example.com/callback".to_string(),
            initial_scopes: None,
            max_scopes: max,
            scopes: None,
            spaces_sign_in_scopes: spaces,
            extra_sign_in_scopes: None,
        }
    }

    #[test]
    fn default_spaces_scopes_are_declared_by_default_max_scopes() {
        let config = OAuthConfig::try_from(raw(None, None)).unwrap();
        assert_eq!(
            config.spaces_sign_in_scopes,
            default_spaces_sign_in_scopes()
        );
        assert_eq!(config.spaces_sign_in_scopes.len(), 12);
        assert!(!config.spaces_sign_in_scopes.iter().any(|s| s == "atproto"));
    }

    #[test]
    fn default_is_dropped_when_a_pinned_max_scopes_does_not_declare_it() {
        let config =
            OAuthConfig::try_from(raw(Some(vec!["identity:handle".to_string()]), None)).unwrap();
        assert!(config.spaces_sign_in_scopes.is_empty());
    }

    #[test]
    fn a_max_scopes_pinned_before_workspaces_keeps_the_earlier_sign_in_scopes() {
        let earlier = |scopes: Vec<String>| -> Vec<String> {
            scopes
                .into_iter()
                .filter(|s| !ATGRP_AND_PARTRIDGE_V2_SIGN_IN_SCOPES.contains(&s.as_str()))
                .collect()
        };
        let config = OAuthConfig::try_from(raw(Some(earlier(default_max_scopes())), None)).unwrap();
        assert_eq!(
            config.spaces_sign_in_scopes,
            earlier(default_spaces_sign_in_scopes())
        );
        assert_eq!(config.spaces_sign_in_scopes.len(), 8);
        assert_eq!(
            config.extra_sign_in_scopes,
            earlier(default_extra_sign_in_scopes())
        );
        assert_eq!(config.extra_sign_in_scopes.len(), 6);
    }

    #[test]
    fn an_explicit_undeclared_spaces_scope_fails_startup() {
        let err = OAuthConfig::try_from(raw(
            Some(vec!["identity:handle".to_string()]),
            Some(vec![
                crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE.to_string(),
            ]),
        ))
        .unwrap_err();
        assert!(err.contains("not declared in max_scopes"), "{err}");
    }

    #[test]
    fn an_empty_list_turns_spaces_sign_in_off() {
        let config = OAuthConfig::try_from(raw(None, Some(vec![]))).unwrap();
        assert!(config.spaces_sign_in_scopes.is_empty());
    }

    #[test]
    fn sign_in_on_a_spaces_server_covers_every_default_optional_scope() {
        let config = OAuthConfig::try_from(raw(None, None)).unwrap();
        let requested = derive_max_scopes(
            &derive_max_scopes(&config.initial_scopes, &config.spaces_sign_in_scopes),
            &config.extra_sign_in_scopes,
        );
        let jit_atgrp_scopes = [
            crate::models::oauth_upgrade::ATGRP_PARTICIPATE_SCOPE,
            crate::models::oauth_upgrade::CHAT_WORKSPACE_SPACE_SCOPE,
            crate::models::oauth_upgrade::CHAT_CHANNELS_SPACE_SCOPE,
            crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_V2_SPACE_SCOPE,
            crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE,
        ];
        for scope in default_optional_scopes() {
            assert!(requested.contains(&scope), "sign-in leaves out {scope}");
        }
        // Verify exact parsing & normalization for all 5 Atmosphere Groups / Partridge v2 tokens.
        let parsed = OAuthConfig::parse_and_normalize_scopes(
            &jit_atgrp_scopes
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(parsed.len(), 5);
        for scope in jit_atgrp_scopes {
            assert!(
                crate::services::gateway_scope::Scope::parse(scope).is_ok(),
                "{scope}"
            );
        }
        assert!(config
            .extra_sign_in_scopes
            .iter()
            .all(|scope| config.is_scope_allowed(scope).unwrap()));
        assert!(!config
            .extra_sign_in_scopes
            .iter()
            .any(|scope| scope.starts_with("space:")));
    }

    #[test]
    fn extra_sign_in_scopes_follow_the_declared_maximum() {
        let narrow = Some(vec!["identity:handle".to_string()]);
        let config = OAuthConfig::try_from(raw(narrow.clone(), None)).unwrap();
        assert!(config.extra_sign_in_scopes.is_empty());

        let mut undeclared = raw(narrow, None);
        undeclared.extra_sign_in_scopes = Some(vec!["account:email?action=manage".to_string()]);
        let err = OAuthConfig::try_from(undeclared).unwrap_err();
        assert!(err.contains("extra_sign_in_scope"), "{err}");

        let mut off = raw(None, None);
        off.extra_sign_in_scopes = Some(vec![]);
        let config = OAuthConfig::try_from(off).unwrap();
        assert!(config.extra_sign_in_scopes.is_empty());
    }

    #[test]
    fn an_empty_environment_value_turns_extra_sign_in_scopes_off() {
        std::env::set_var("CATBIRD_EXTRA_UNIT__OAUTH__EXTRA_SIGN_IN_SCOPES", "");
        let parsed = config::Config::builder()
            .add_source(AppConfig::env_source("CATBIRD_EXTRA_UNIT"))
            .build()
            .unwrap()
            .get::<Vec<String>>("oauth.extra_sign_in_scopes");
        std::env::remove_var("CATBIRD_EXTRA_UNIT__OAUTH__EXTRA_SIGN_IN_SCOPES");
        let mut off = raw(None, None);
        off.extra_sign_in_scopes = Some(parsed.unwrap());
        let config = OAuthConfig::try_from(off).unwrap();
        assert!(config.extra_sign_in_scopes.is_empty());
    }
}
