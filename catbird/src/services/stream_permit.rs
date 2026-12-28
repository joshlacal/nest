//! Shared stream-concurrency permit acquisition and bounded upstream response reading.
//!
//! All gateway proxy paths share `AppState::active_stream_semaphore` (64 permits).
//! Exhausting the global semaphore indicates temporary server load rather than a
//! per-client rate-limit violation, so callers return HTTP 503 `TemporarilyUnavailable`
//! with `Retry-After: 5` instead of HTTP 429 `rate_limit_exceeded`.

use std::sync::Arc;

use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::{AppError, AppResult};
use crate::middleware::RateLimitState;
use crate::services::atproto_client::STREAM_THRESHOLD;

/// Default `Retry-After` header value (in seconds) returned when global stream
/// concurrency permits are exhausted.
pub const STREAM_PERMIT_RETRY_AFTER_SECS: u64 = 5;

/// Public error message returned when `active_stream_semaphore` is exhausted.
pub const STREAM_PERMIT_EXHAUSTED_MESSAGE: &str =
    "Active stream concurrency limit reached. Please retry.";

/// Construct the canonical HTTP 503 error for global stream concurrency exhaustion.
pub fn stream_concurrency_exhausted_error() -> AppError {
    AppError::service_unavailable_with_retry(
        STREAM_PERMIT_EXHAUSTED_MESSAGE,
        STREAM_PERMIT_RETRY_AFTER_SECS,
    )
}

/// Try to acquire an owned permit from `active_stream_semaphore` without blocking.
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
            "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached (64 max)"
        );
        stream_concurrency_exhausted_error()
    })
}

/// Read an upstream `reqwest::Response` body in chunks while enforcing:
/// - `max_bytes` upper bound (`AppError::ResponseTooLarge`),
/// - `STREAM_THRESHOLD` permit acquisition on `active_stream_semaphore` (HTTP 503 + `Retry-After: 5`),
/// - optional per-session byte rate limiting (`AppError::RateLimitExceeded`, HTTP 429), and
/// - propagation of mid-stream `reqwest::Error` failures through `AppError::HttpClient` (502/504).
#[allow(clippy::too_many_arguments)]
pub async fn read_bounded_response_body<F>(
    response: reqwest::Response,
    max_bytes: usize,
    initial_cap: usize,
    semaphore: &Arc<Semaphore>,
    rate_limit: &Arc<RateLimitState>,
    session_id: Option<&str>,
    initial_permit: Option<OwnedSemaphorePermit>,
    context: &str,
    too_large_message: F,
) -> AppResult<Bytes>
where
    F: Fn(usize) -> String,
{
    let mut held_permit = initial_permit;
    let mut stream = response.bytes_stream();
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result?;
        if body.len() + chunk.len() > max_bytes {
            return Err(AppError::ResponseTooLarge(too_large_message(max_bytes)));
        }
        if held_permit.is_none() && body.len() + chunk.len() > STREAM_THRESHOLD {
            held_permit = Some(try_acquire_stream_permit(semaphore, context)?);
        }
        if let Some(sess_id) = session_id {
            rate_limit
                .check_and_record_bytes(sess_id, chunk.len() as u64)
                .await
                .map_err(|retry_after| AppError::RateLimitExceeded { retry_after })?;
        }
        body.extend_from_slice(&chunk);
    }

    Ok(Bytes::from(body))
}

/// Read a full upstream proxy response (status, sanitized headers, bounded body)
/// using the shared stream-permit and byte-rate-limit enforcement rules.
#[allow(clippy::too_many_arguments)]
pub async fn read_bounded_proxy_response<FHeader, FStream>(
    response: reqwest::Response,
    max_bytes: usize,
    semaphore: &Arc<Semaphore>,
    rate_limit: &Arc<RateLimitState>,
    session_id: &str,
    context: &str,
    always_set_content_length: bool,
    header_too_large_message: FHeader,
    stream_too_large_message: FStream,
) -> AppResult<(u16, HeaderMap, Bytes)>
where
    FHeader: Fn(usize, usize) -> String,
    FStream: Fn(usize) -> String,
{
    let status = response.status().as_u16();
    let mut headers = response.headers().clone();

    let had_content_encoding = headers.remove(CONTENT_ENCODING).is_some();
    let content_length = if had_content_encoding {
        headers.remove(CONTENT_LENGTH);
        None
    } else {
        headers
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
    };

    if let Some(len) = content_length {
        if len > max_bytes {
            return Err(AppError::ResponseTooLarge(header_too_large_message(
                len, max_bytes,
            )));
        }
    }

    let initial_permit = if content_length.is_none()
        || had_content_encoding
        || content_length.is_some_and(|len| len > STREAM_THRESHOLD)
    {
        Some(try_acquire_stream_permit(semaphore, context)?)
    } else {
        None
    };

    let initial_cap = content_length.unwrap_or(0).min(256 * 1024);
    let body = read_bounded_response_body(
        response,
        max_bytes,
        initial_cap,
        semaphore,
        rate_limit,
        Some(session_id),
        initial_permit,
        context,
        stream_too_large_message,
    )
    .await?;

    if always_set_content_length || had_content_encoding || headers.contains_key(CONTENT_LENGTH) {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    }

    Ok((status, headers, body))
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

    #[tokio::test]
    async fn test_read_bounded_proxy_response_mid_stream_drop_maps_to_502() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                // Advertise Content-Length: 1024, send only 10 bytes, then drop the TCP socket.
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"a\":1234}",
                    )
                    .await;
                let _ = socket.flush().await;
            }
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/truncated"))
            .send()
            .await
            .unwrap();

        let sem = Arc::new(Semaphore::new(4));
        let rate_limit = Arc::new(RateLimitState::default());
        let err = read_bounded_proxy_response(
            response,
            1024 * 1024,
            &sem,
            &rate_limit,
            "session-test",
            "mls_test",
            false,
            |_, _| "too large".into(),
            |_| "too large".into(),
        )
        .await
        .expect_err("truncated body must fail");

        assert!(matches!(err, AppError::HttpClient(_)));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["error"], "UpstreamUnavailable");
    }

    #[tokio::test]
    async fn test_read_bounded_proxy_response_mid_stream_timeout_maps_to_504() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"a\":1",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(80))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/slow-body"))
            .send()
            .await
            .unwrap();

        let sem = Arc::new(Semaphore::new(4));
        let rate_limit = Arc::new(RateLimitState::default());
        let err = read_bounded_proxy_response(
            response,
            1024 * 1024,
            &sem,
            &rate_limit,
            "session-test",
            "mls_test",
            false,
            |_, _| "too large".into(),
            |_| "too large".into(),
        )
        .await
        .expect_err("stalled body must time out");
        server.abort();

        assert!(matches!(err, AppError::HttpClient(ref e) if e.is_timeout()));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["error"], "GatewayTimeout");
    }

    #[tokio::test]
    async fn test_read_bounded_proxy_response_preserves_429_for_session_byte_limit() {
        use crate::middleware::{
            ByteRateLimitConfig, ByteRateLimiter, RateLimitConfig, RateLimiter,
        };
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let body = vec![b'x'; 256];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.flush().await;
            }
        });

        let client = reqwest::Client::new();
        let response = client
            .get(format!("http://{addr}/bytes"))
            .send()
            .await
            .unwrap();

        let sem = Arc::new(Semaphore::new(4));
        let rate_limit = Arc::new(RateLimitState {
            session_limiter: Arc::new(RateLimiter::new()),
            ip_limiter: Arc::new(RateLimiter::new()),
            session_byte_limiter: Arc::new(ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(ByteRateLimiter::new()),
            session_config: RateLimitConfig::default(),
            ip_config: RateLimitConfig::default(),
            session_byte_config: ByteRateLimitConfig {
                max_bytes: 64,
                window: std::time::Duration::from_secs(60),
            },
            global_byte_config: ByteRateLimitConfig::default(),
            trusted_proxies: vec![],
        });

        let err = read_bounded_proxy_response(
            response,
            1024 * 1024,
            &sem,
            &rate_limit,
            "session-rate-limited",
            "proxy_test",
            true,
            |_, _| "too large".into(),
            |_| "too large".into(),
        )
        .await
        .expect_err("per-session byte limit must reject with 429");

        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(axum::http::header::RETRY_AFTER));
    }
}
