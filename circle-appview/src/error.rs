use axum::{
    http::{header::RETRY_AFTER, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

/// Lower bound in seconds for `Retry-After` headers.
pub const MIN_RETRY_AFTER_SECS: u64 = 1;
/// Upper bound in seconds for `Retry-After` headers so upstream hosts cannot force extreme delays.
pub const MAX_RETRY_AFTER_SECS: u64 = 300;
/// Default `Retry-After` delay in seconds when no upstream value is provided.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 5;

/// Clamp a `Retry-After` delay in seconds to `[MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS]`.
pub fn clamp_retry_after_secs(secs: u64) -> u64 {
    secs.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS)
}

/// Parse an HTTP `Retry-After` header value (delta-seconds or RFC 2822 HTTP-date)
/// and clamp it to `[MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS]`.
pub fn parse_retry_after_header_value(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(clamp_retry_after_secs(secs));
    }
    // All ASCII digits that overflowed u64 represent an arbitrarily large delay.
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Some(MAX_RETRY_AFTER_SECS);
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(trimmed) {
        let delta = dt.signed_duration_since(chrono::Utc::now()).num_seconds();
        let secs = if delta <= 0 { 0 } else { delta as u64 };
        return Some(clamp_retry_after_secs(secs));
    }
    None
}

/// Rate limit error details carrying a client message and bounded retry delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitError {
    pub message: String,
    pub retry_after_secs: u64,
}

impl RateLimitError {
    pub fn new(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            message: message.into(),
            retry_after_secs: clamp_retry_after_secs(retry_after_secs),
        }
    }
}

impl From<String> for RateLimitError {
    fn from(message: String) -> Self {
        Self::new(message, DEFAULT_RETRY_AFTER_SECS)
    }
}

impl From<&str> for RateLimitError {
    fn from(message: &str) -> Self {
        Self::new(message, DEFAULT_RETRY_AFTER_SECS)
    }
}

impl std::fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Key for storing request ID in request extensions
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthReason {
    MissingHeader,
    InvalidHeader,
    InvalidJwtFormat,
    InvalidHeaderEncoding,
    InvalidClaimsEncoding,
    InvalidHeaderJson,
    InvalidClaimsJson,
    InvalidTyp,
    UnsupportedAlg,
    InvalidKid,
    MissingKid,
    NoVerificationMethod,
    MissingOAuthSession,
    InvalidKeyType,
    InvalidCurve,
    InvalidCoordinates,
    InvalidMultikey,
    InvalidSignatureFormat,
    BadSignature,
    Expired,
    FutureIat,
    MissingIat,
    MissingExp,
    LifetimeExceeded,
    AudienceMismatch,
    LxmMismatch,
    MissingLxm,
    MissingJti,
    ReplayedJti,
    DidResolutionFailed,
    DidDocumentInvalid,
    UnsupportedDidMethod,
    ControllerMismatch,
    IdMismatch,
    SsrfBlocked,
    AlgKeyMismatch,
    /// A repo or space host revoked the space credential (`CredentialRevoked`).
    CredentialRevoked,
    /// A host refused the request's HTTP message signature (`BadSpaceSignature`).
    BadSpaceSignature,
    /// A host refused the request's `Atproto-Space-Audience` (`BadSpaceAudience`).
    BadSpaceAudience,
    InvalidSpaceMac,
    InvalidToken,
}

impl std::fmt::Display for AuthReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::MissingHeader => "missing_header",
            Self::InvalidHeader => "invalid_header",
            Self::InvalidJwtFormat => "invalid_jwt_format",
            Self::InvalidHeaderEncoding => "invalid_header_encoding",
            Self::InvalidClaimsEncoding => "invalid_claims_encoding",
            Self::InvalidHeaderJson => "invalid_header_json",
            Self::InvalidClaimsJson => "invalid_claims_json",
            Self::InvalidTyp => "invalid_typ",
            Self::UnsupportedAlg => "unsupported_alg",
            Self::InvalidKid => "invalid_kid",
            Self::MissingKid => "missing_kid",
            Self::NoVerificationMethod => "no_verification_method",
            Self::MissingOAuthSession => "missing_oauth_session",
            Self::InvalidKeyType => "invalid_key_type",
            Self::InvalidCurve => "invalid_curve",
            Self::InvalidCoordinates => "invalid_coordinates",
            Self::InvalidMultikey => "invalid_multikey",
            Self::InvalidSignatureFormat => "invalid_signature_format",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::FutureIat => "future_iat",
            Self::MissingIat => "missing_iat",
            Self::MissingExp => "missing_exp",
            Self::LifetimeExceeded => "lifetime_exceeded",
            Self::AudienceMismatch => "audience_mismatch",
            Self::LxmMismatch => "lxm_mismatch",
            Self::MissingLxm => "missing_lxm",
            Self::MissingJti => "missing_jti",
            Self::ReplayedJti => "replayed_jti",
            Self::DidResolutionFailed => "did_resolution_failed",
            Self::DidDocumentInvalid => "did_document_invalid",
            Self::UnsupportedDidMethod => "unsupported_did_method",
            Self::ControllerMismatch => "controller_mismatch",
            Self::IdMismatch => "id_mismatch",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::AlgKeyMismatch => "alg_key_mismatch",
            Self::CredentialRevoked => "credential_revoked",
            Self::BadSpaceSignature => "bad_space_signature",
            Self::BadSpaceAudience => "bad_space_audience",
            Self::InvalidSpaceMac => "invalid_space_mac",
            Self::InvalidToken => "invalid_token",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Authentication required: {0}")]
    Unauthorized(AuthReason),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Access removed: {0}")]
    AccessRemoved(String),
    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Too many requests: {0}")]
    TooManyRequests(RateLimitError),

    /// The Circle's space host cannot serve Circles (declared `UnsupportedPDS`).
    #[error("Unsupported PDS: {0}")]
    UnsupportedPds(String),

    /// Retryable local service unavailability (e.g., identity relay sync not ready).
    #[error("Service temporarily unavailable: {message}")]
    ServiceUnavailable {
        message: String,
        retry_after_secs: u64,
    },

    /// Retryable upstream Space host failure (HTTP 5xx, DNS failure, or transport timeout).
    #[error("Upstream unavailable: {0}")]
    UpstreamUnavailable(String),

    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn service_unavailable(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::ServiceUnavailable {
            message: message.into(),
            retry_after_secs: clamp_retry_after_secs(retry_after_secs),
        }
    }

    pub fn too_many_requests_with_retry_after(
        message: impl Into<String>,
        retry_after_secs: u64,
    ) -> Self {
        Self::TooManyRequests(RateLimitError::new(message, retry_after_secs))
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let mut retry_after_secs: Option<u64> = None;

        let (status, error_code, client_message) = match &self {
            AppError::Unauthorized(reason) => {
                tracing::warn!(reason = %reason, "Authentication failed");
                (
                    StatusCode::UNAUTHORIZED,
                    "AuthRequired",
                    "Authentication required".to_string(),
                )
            }
            AppError::Forbidden(msg) => {
                tracing::warn!(error_code = "Forbidden", "Forbidden access attempt");
                (StatusCode::FORBIDDEN, "Forbidden", msg.clone())
            }
            AppError::AccessRemoved(msg) => {
                tracing::warn!(error_code = "AccessRemoved", "Access removed");
                (StatusCode::FORBIDDEN, "AccessRemoved", msg.clone())
            }
            AppError::NotFound(msg) => {
                tracing::info!(error_code = "NotFound", "Resource not found");
                (StatusCode::NOT_FOUND, "NotFound", msg.clone())
            }
            AppError::InvalidRequest(msg) => {
                tracing::info!(error_code = "InvalidRequest", "Invalid request");
                (StatusCode::BAD_REQUEST, "InvalidRequest", msg.clone())
            }
            AppError::Conflict(msg) => {
                tracing::info!(error_code = "Conflict", "Resource conflict");
                (StatusCode::CONFLICT, "Conflict", msg.clone())
            }
            AppError::TooManyRequests(err) => {
                let retry_after = clamp_retry_after_secs(err.retry_after_secs);
                retry_after_secs = Some(retry_after);
                tracing::warn!(
                    error_code = "TooManyRequests",
                    retry_after_secs = retry_after,
                    "Too many requests"
                );
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "TooManyRequests",
                    err.message.clone(),
                )
            }
            AppError::UnsupportedPds(msg) => {
                tracing::warn!(error_code = "UnsupportedPDS", "Unsupported space host");
                (StatusCode::BAD_REQUEST, "UnsupportedPDS", msg.clone())
            }
            AppError::ServiceUnavailable {
                message: _,
                retry_after_secs: retry_after,
            } => {
                let clamped = clamp_retry_after_secs(*retry_after);
                retry_after_secs = Some(clamped);
                tracing::warn!(
                    error_code = "TemporarilyUnavailable",
                    retry_after_secs = clamped,
                    "Service temporarily unavailable"
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TemporarilyUnavailable",
                    "Service is temporarily unavailable".to_string(),
                )
            }
            AppError::UpstreamUnavailable(_err) => {
                tracing::warn!(
                    error_code = "UpstreamUnavailable",
                    "Upstream space host unavailable"
                );
                (
                    StatusCode::BAD_GATEWAY,
                    "UpstreamUnavailable",
                    "Upstream space host is temporarily unavailable".to_string(),
                )
            }
            AppError::Database(_err) => {
                tracing::error!(
                    error_code = "DatabaseError",
                    "Database query error occurred"
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "A database error occurred".to_string(),
                )
            }
            AppError::Internal(_err) => {
                tracing::error!(
                    error_code = "InternalError",
                    "Internal server error occurred"
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "An internal server error occurred".to_string(),
                )
            }
        };

        let body = Json(ErrorBody {
            error: error_code,
            message: client_message,
        });

        if let Some(secs) = retry_after_secs {
            (status, [(RETRY_AFTER, secs.to_string())], body).into_response()
        } else {
            (status, body).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_error_response_redacts_database_and_internal_errors() {
        let internal_err = AppError::Internal(
            "Database connection string: postgres://user:SECRET_PASS@host/db".into(),
        );
        let response = internal_err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(!body_str.contains("SECRET_PASS"));
        assert!(body_str.contains("An internal server error occurred"));
    }

    #[tokio::test]
    async fn test_auth_reasons_render_uniform_unauthorized() {
        let err = AppError::Unauthorized(AuthReason::Expired);
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(body_str.contains("AuthRequired"));
        assert!(body_str.contains("Authentication required"));
    }

    #[tokio::test]
    async fn test_service_unavailable_returns_503_with_retry_after_and_redacts_details() {
        let err = AppError::service_unavailable(
            "relay postgres://admin:SECRET_PW@internal-db.local:5432/circle lagged",
            15,
        );
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(RETRY_AFTER)
                .expect("503 must include Retry-After"),
            "15"
        );

        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(json["error"], "TemporarilyUnavailable");
        assert_eq!(json["message"], "Service is temporarily unavailable");
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(!body_str.contains("SECRET_PW"));
        assert!(!body_str.contains("internal-db.local"));
    }

    #[tokio::test]
    async fn test_upstream_unavailable_returns_502_and_redacts_sensitive_details() {
        let err = AppError::UpstreamUnavailable(
            "DNS resolution failed for secret-space-host.internal:443: raw upstream body"
                .to_string(),
        );
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(response.headers().get(RETRY_AFTER).is_none());

        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(json["error"], "UpstreamUnavailable");
        assert_eq!(
            json["message"],
            "Upstream space host is temporarily unavailable"
        );
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(!body_str.contains("secret-space-host.internal"));
        assert!(!body_str.contains("raw upstream body"));
    }

    #[tokio::test]
    async fn test_too_many_requests_attaches_bounded_retry_after_header() {
        // Local 429 constructed via .into() gets default Retry-After.
        let local_err = AppError::TooManyRequests("Concurrency limit reached".into());
        let response = local_err.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(RETRY_AFTER)
                .expect("429 must include Retry-After"),
            &DEFAULT_RETRY_AFTER_SECS.to_string()
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(json["error"], "TooManyRequests");
        assert_eq!(json["message"], "Concurrency limit reached");

        // Clamping lower bound (0 -> MIN_RETRY_AFTER_SECS).
        let zero_err = AppError::TooManyRequests(RateLimitError {
            message: "Slow down".into(),
            retry_after_secs: 0,
        });
        let zero_resp = zero_err.into_response();
        assert_eq!(
            zero_resp.headers().get(RETRY_AFTER).unwrap(),
            &MIN_RETRY_AFTER_SECS.to_string()
        );

        // Clamping upper bound (u64::MAX -> MAX_RETRY_AFTER_SECS).
        let huge_err = AppError::too_many_requests_with_retry_after("Slow down", u64::MAX);
        let huge_resp = huge_err.into_response();
        assert_eq!(
            huge_resp.headers().get(RETRY_AFTER).unwrap(),
            &MAX_RETRY_AFTER_SECS.to_string()
        );
    }

    #[test]
    fn test_parse_retry_after_header_value_clamps_and_handles_invalid() {
        assert_eq!(parse_retry_after_header_value("42"), Some(42));
        assert_eq!(parse_retry_after_header_value(" 12 "), Some(12));
        assert_eq!(
            parse_retry_after_header_value("0"),
            Some(MIN_RETRY_AFTER_SECS)
        );
        assert_eq!(
            parse_retry_after_header_value("99999"),
            Some(MAX_RETRY_AFTER_SECS)
        );
        assert_eq!(
            parse_retry_after_header_value("999999999999999999999999999999"),
            Some(MAX_RETRY_AFTER_SECS)
        );
        assert_eq!(parse_retry_after_header_value(""), None);
        assert_eq!(parse_retry_after_header_value("   "), None);
        assert_eq!(parse_retry_after_header_value("-10"), None);
        assert_eq!(parse_retry_after_header_value("not-a-number"), None);
    }
}
