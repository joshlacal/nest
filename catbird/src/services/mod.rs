//! Services module
//!
//! Business logic and external service integrations.

pub mod account_cleanup_discovery;
pub mod account_cleanup_inventory;
mod atproto_client;
pub mod chat_poll;
mod crypto;
mod dpop_nonce_cache;
pub mod gateway_scope;
pub mod login_apply;
pub mod login_restore;
pub mod login_sync;
pub mod logout_cleanup;
mod mls_auth;
pub mod oauth_authorize;
pub mod oauth_callback_replay;
pub mod oauth_upgrade;
pub mod petrel_oauth;
pub mod petrel_storage;
pub mod proxy_response;
pub mod push;
pub(crate) mod redis_auth_store;
pub use redis_auth_store::{
    fingerprint_id, session_decrypt_count, SessionLookupError, VerifiedSessionLookup,
    SESSION_INDEX_TTL_SECONDS,
};
pub mod redis_crypto;
pub mod revocation;
pub mod service_auth;
pub mod session_refresh;
pub mod spaces_probe;
mod ssrf;
pub mod stream_permit;
pub mod trend_previews;

pub(crate) use atproto_client::is_valid_did_web_domain;
pub use atproto_client::{
    bounded_byte_stream, bounded_byte_stream_with_accounting, bounded_byte_stream_with_permit,
    filter_client_headers, is_valid_atproto_proxy_header, is_valid_atproto_proxy_header_with_extra,
    validate_atproto_proxy_headers, validated_atproto_proxy, validated_atproto_proxy_with_extra,
    AtProtoClient, ProxyResponse, ALLOWED_ATPROTO_PROXY_SERVICE_IDS, MAX_RESPONSE_SIZE,
    STREAM_THRESHOLD,
};
pub use crypto::KeyStore;
pub use dpop_nonce_cache::DpopNonceCache;
pub use mls_auth::{
    account_deletion_headers, calculate_ath, calculate_rfc7638_jkt, generate_dpop_proof,
    p256_jwk_thumbprint, p256_verifying_key_thumbprint, parse_p256_signing_key, proxy_body_limit,
    public_p256_jwk_from_signing_key, public_p256_jwk_from_verifying_key, verify_dpop_proof,
    DpopProofClaims, DpopProofHeader, MlsAuthService, PublicP256Jwk, ACCOUNT_DELETION_HEADERS,
    CHAT_ENDPOINTS, DELETE_ACCOUNT_DATA_NSID,
};
pub use oauth_upgrade::{
    is_allowed_upgrade_scope, is_valid_browser_nonce, validate_additional_scopes,
    OAuthUpgradeService, StagedCandidateSession, UpgradeCallbackResult, UpgradeError,
    UpgradeExchangeResult, UpgradeExchangeState, UpgradeFlowState, UpgradeReceipt,
    UpgradeStartResult, ALLOWED_UPGRADE_SCOPES, DEFAULT_UPGRADE_CALLBACK_URL,
    UPGRADE_CANDIDATE_TTL_SECONDS, UPGRADE_EXCHANGE_TTL_SECONDS, UPGRADE_FLOW_TTL_SECONDS,
    UPGRADE_RECEIPT_TTL_SECONDS,
};
pub use proxy_response::{
    build_filtered_proxy_response, initial_buffer_capacity, read_bounded_body,
    read_bounded_response, ALLOWED_PROXY_RESPONSE_HEADERS, INITIAL_BUFFER_CAP,
};
pub use push::PushServices;
pub use redis_auth_store::{ReconciliationOutcome, RedisAuthStore};
pub use redis_crypto::{build_aad, open_v2_with_metadata, seal_v2_with_metadata, EnvelopeMetadata};
pub use service_auth::{
    ServiceAuthProvider, CIRCLE_APPVIEW_SERVICE_REF, CIRCLE_ENDPOINTS, INTEL_APPVIEW_SERVICE_REF,
    INTEL_ENDPOINTS, MLS_APPVIEW_SERVICE_REF,
};
pub use ssrf::{
    build_hardened_http_client, build_hardened_raw_http_client, resolve_and_validate_public_url,
    validate_pds_url, SafeDnsResolver, MAX_OAUTH_RESPONSE_SIZE,
};
