//! Shared stream-concurrency permit acquisition.
//!
//! Gateway proxy paths share global stream semaphores (`AppState::active_stream_semaphore`
//! for buffered/background streams and `AppState::xrpc_stream_semaphore` for foreground
//! pass-through XRPC streams). Exhausting either global semaphore indicates temporary
//! server load rather than a per-client rate-limit violation, so callers return HTTP 503
//! `TemporarilyUnavailable` with `Retry-After: 5` instead of HTTP 429 `rate_limit_exceeded`.
//!
//! Bounded upstream response reading lives in [`crate::services::proxy_response`],
//! which delegates semaphore acquisition here.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::{AppError, AppResult};

/// Default `Retry-After` header value (in seconds) returned when global stream
/// concurrency permits are exhausted.
pub const STREAM_PERMIT_RETRY_AFTER_SECS: u64 = 5;

/// Public error message returned when a global stream semaphore is exhausted.
pub const STREAM_PERMIT_EXHAUSTED_MESSAGE: &str =
    "Active stream concurrency limit reached. Please retry.";

/// Construct the canonical HTTP 503 error for global stream concurrency exhaustion.
pub fn stream_concurrency_exhausted_error() -> AppError {
    AppError::service_unavailable_with_retry(
        STREAM_PERMIT_EXHAUSTED_MESSAGE,
        STREAM_PERMIT_RETRY_AFTER_SECS,
    )
}

/// Try to acquire an owned permit from a global stream semaphore without blocking.
///
/// On exhaustion, logs a warning with `context` and returns HTTP 503
/// `TemporarilyUnavailable` with `Retry-After: 5`.
pub fn try_acquire_stream_permit(
    semaphore: &Arc<Semaphore>,
    context: &str,
) -> AppResult<OwnedSemaphorePermit> {
    semaphore.clone().try_acquire_owned().map_err(|_| {
        tracing::warn!(
            context = context,
            "[BFF-UPSTREAM-ERR] Stream concurrency limit reached"
        );
        stream_concurrency_exhausted_error()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn test_try_acquire_stream_permit_returns_503_with_retry_after_on_exhaustion() {
        let sem = Arc::new(Semaphore::new(0));
        let err = try_acquire_stream_permit(&sem, "unit_test").unwrap_err();
        let resp = err.into_response();

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );

        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["error"], "TemporarilyUnavailable");
        assert_eq!(json["message"], STREAM_PERMIT_EXHAUSTED_MESSAGE);
    }

    #[test]
    fn test_try_acquire_stream_permit_succeeds_when_available() {
        let sem = Arc::new(Semaphore::new(1));
        let permit = try_acquire_stream_permit(&sem, "unit_test").expect("permit should succeed");
        assert_eq!(sem.available_permits(), 0);
        drop(permit);
        assert_eq!(sem.available_permits(), 1);
    }
}
