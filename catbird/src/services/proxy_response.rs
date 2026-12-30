//! Shared bounded HTTP response reader and Axum response header filter
//!
//! Centralizes memory-bounded upstream response reading (pre-allocation cap,
//! `Content-Encoding` stripping, stream concurrency permits, per-session byte
//! rate limiting, and decoded `Content-Length` rewriting) as well as the
//! allowlisted Axum response builder shared by XRPC proxy handlers.

use crate::error::{AppError, AppResult};
use crate::middleware::RateLimitState;
use crate::services::atproto_client::STREAM_THRESHOLD;
use crate::services::stream_permit::try_acquire_stream_permit;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Maximum initial `Vec` pre-allocation capacity when buffering upstream responses (64 KiB).
pub const INITIAL_BUFFER_CAP: usize = 64 * 1024;

/// Response headers allowed to pass through from upstream Intel and Circle services.
pub const ALLOWED_PROXY_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-disposition",
    "cache-control",
    "etag",
    "last-modified",
];

/// Compute the bounded initial `Vec` capacity for buffering a response body.
///
/// Caps pre-allocation at both `max_size` and [`INITIAL_BUFFER_CAP`] (64 KiB)
/// so an untrusted `Content-Length` header cannot force a large upfront allocation.
pub fn initial_buffer_capacity(content_length: Option<usize>, max_size: usize) -> usize {
    content_length
        .unwrap_or(0)
        .min(max_size)
        .min(INITIAL_BUFFER_CAP)
}

/// Read an upstream `reqwest::Response` body in chunks with size-limit enforcement,
/// stream concurrency permit acquisition, and optional per-session byte rate limiting.
///
/// Callers that inspect headers before choosing between streaming and buffering
/// (such as `AtProtoClient`) can invoke this directly after handling response headers.
#[allow(clippy::too_many_arguments)]
pub async fn read_bounded_body(
    response: reqwest::Response,
    max_size: usize,
    initial_content_length: Option<usize>,
    active_stream_semaphore: &Arc<Semaphore>,
    rate_limit: &RateLimitState,
    session_id: Option<&str>,
    permit: Option<OwnedSemaphorePermit>,
    too_large_message: &str,
) -> AppResult<bytes::Bytes> {
    let initial_cap = initial_buffer_capacity(initial_content_length, max_size);
    let mut held_permit = permit;
    let mut stream = response.bytes_stream();
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result?;
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_size {
            return Err(AppError::ResponseTooLarge(too_large_message.to_string()));
        }
        if held_permit.is_none() && next_len > STREAM_THRESHOLD {
            held_permit = Some(try_acquire_stream_permit(
                active_stream_semaphore,
                "proxy_response_body",
            )?);
        }
        if let Some(sess_id) = session_id {
            rate_limit
                .check_and_record_bytes(sess_id, chunk.len() as u64)
                .await
                .map_err(|retry_after| AppError::RateLimitExceeded { retry_after })?;
        }
        body.extend_from_slice(&chunk);
    }

    Ok(bytes::Bytes::from(body))
}

/// Read a full buffered upstream `reqwest::Response` with uniform memory,
/// concurrency, rate-limit, and header protections.
///
/// - Strips `Content-Encoding` (and ignores upstream `Content-Length` if encoded).
/// - Rejects declared `Content-Length > max_size` with `AppError::ResponseTooLarge` (`413`).
/// - Acquires an `active_stream_semaphore` permit when size is unknown, encoded,
///   or exceeds [`STREAM_THRESHOLD`], returning `503 TemporarilyUnavailable` (`Retry-After: 5`) if exhausted.
/// - Records per-session bytes through `rate_limit` when `session_id` is `Some`.
/// - Caps initial `Vec` pre-allocation at [`INITIAL_BUFFER_CAP`] (64 KiB).
/// - Unconditionally rewrites `Content-Length` to the exact decoded body length.
pub async fn read_bounded_response(
    response: reqwest::Response,
    max_size: usize,
    active_stream_semaphore: &Arc<Semaphore>,
    rate_limit: &RateLimitState,
    session_id: Option<&str>,
    too_large_message: impl Into<String>,
) -> AppResult<(u16, HeaderMap, bytes::Bytes)> {
    let status = response.status().as_u16();
    let mut headers = response.headers().clone();

    let had_content_encoding = headers.remove(CONTENT_ENCODING).is_some();
    let content_length = if had_content_encoding {
        headers.remove(CONTENT_LENGTH);
        None
    } else {
        headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
    };

    let too_large_message = too_large_message.into();
    if content_length.is_some_and(|len| len > max_size) {
        return Err(AppError::ResponseTooLarge(too_large_message));
    }

    let permit = if content_length.is_none()
        || had_content_encoding
        || content_length.is_some_and(|len| len > STREAM_THRESHOLD)
    {
        Some(try_acquire_stream_permit(
            active_stream_semaphore,
            "proxy_response",
        )?)
    } else {
        None
    };

    let body = read_bounded_body(
        response,
        max_size,
        content_length,
        active_stream_semaphore,
        rate_limit,
        session_id,
        permit,
        &too_large_message,
    )
    .await?;

    headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));

    Ok((status, headers, body))
}

/// Build an Axum [`Response`] from a buffered upstream proxy response,
/// forwarding only headers in [`ALLOWED_PROXY_RESPONSE_HEADERS`].
pub fn build_filtered_proxy_response(
    status: u16,
    headers: &HeaderMap,
    body: bytes::Bytes,
) -> Response {
    let mut response =
        Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY));
    for (name, value) in headers.iter() {
        if ALLOWED_PROXY_RESPONSE_HEADERS.contains(&name.as_str()) {
            if let Ok(value) = value.to_str() {
                response = response.header(name.as_str(), value);
            }
        }
    }
    response
        .body(Body::from(body))
        .expect("valid proxy response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::{ByteRateLimitConfig, ByteRateLimiter, RateLimitConfig, RateLimiter};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_rate_limit_with_session_budget(max_bytes: u64) -> RateLimitState {
        RateLimitState {
            session_limiter: Arc::new(RateLimiter::new()),
            ip_limiter: Arc::new(RateLimiter::new()),
            session_byte_limiter: Arc::new(ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(ByteRateLimiter::new()),
            session_config: RateLimitConfig::default(),
            ip_config: RateLimitConfig::default(),
            session_byte_config: ByteRateLimitConfig {
                max_bytes,
                window: Duration::from_secs(60),
            },
            global_byte_config: ByteRateLimitConfig {
                max_bytes: 1024 * 1024 * 1024,
                window: Duration::from_secs(60),
            },
            trusted_proxies: vec![],
        }
    }

    /// Spawn a one-shot raw HTTP/1.1 server that writes the exact raw response bytes.
    async fn spawn_raw_http_server(raw_response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&raw_response).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn test_initial_buffer_capacity_caps_at_64_kib() {
        assert_eq!(initial_buffer_capacity(None, 10 * 1024 * 1024), 0);
        assert_eq!(initial_buffer_capacity(Some(1024), 10 * 1024 * 1024), 1024);
        assert_eq!(
            initial_buffer_capacity(Some(256 * 1024), 10 * 1024 * 1024),
            INITIAL_BUFFER_CAP
        );
        assert_eq!(initial_buffer_capacity(Some(256 * 1024), 4096), 4096);
    }

    #[tokio::test]
    async fn test_read_bounded_response_strips_content_encoding_and_rewrites_content_length() {
        let body_bytes = b"{\"ok\":true,\"decoded\":123}";
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );
        let mut raw_bytes = raw.into_bytes();
        raw_bytes.extend_from_slice(body_bytes);

        let url = spawn_raw_http_server(raw_bytes).await;
        // Disable automatic gzip decoding so the upstream Content-Encoding header reaches our helper.
        let client = reqwest::Client::builder().no_gzip().build().unwrap();
        let resp = client.get(&url).send().await.unwrap();

        let semaphore = Arc::new(Semaphore::new(1));
        let rate_limit = RateLimitState::default();

        let (status, headers, body) = read_bounded_response(
            resp,
            1024 * 1024,
            &semaphore,
            &rate_limit,
            Some("sess-encoding"),
            "too large",
        )
        .await
        .unwrap();

        assert_eq!(status, 200);
        assert!(headers.get(CONTENT_ENCODING).is_none());
        assert_eq!(
            headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(body_bytes.len().to_string().as_str())
        );
        assert_eq!(body.as_ref(), body_bytes);
        // Permit is released after reading completes.
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn test_read_bounded_response_missing_content_length_sets_exact_length() {
        let payload = "hello chunked world";
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            payload.len(),
            payload
        );
        let url = spawn_raw_http_server(raw.into_bytes()).await;
        let resp = reqwest::Client::new().get(&url).send().await.unwrap();
        assert!(resp.headers().get(CONTENT_LENGTH).is_none());

        let semaphore = Arc::new(Semaphore::new(1));
        let rate_limit = RateLimitState::default();

        let (status, headers, body) = read_bounded_response(
            resp,
            1024,
            &semaphore,
            &rate_limit,
            Some("sess-chunked"),
            "too large",
        )
        .await
        .unwrap();

        assert_eq!(status, 200);
        assert_eq!(body.as_ref(), payload.as_bytes());
        assert_eq!(
            headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(payload.len().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn test_read_bounded_response_semaphore_exhaustion_on_missing_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec();
        let url = spawn_raw_http_server(raw).await;
        let resp = reqwest::Client::new().get(&url).send().await.unwrap();

        let semaphore = Arc::new(Semaphore::new(0));
        let rate_limit = RateLimitState::default();

        let err = read_bounded_response(
            resp,
            1024,
            &semaphore,
            &rate_limit,
            Some("sess-exhausted"),
            "too large",
        )
        .await
        .unwrap_err();

        assert!(matches!(
            err,
            AppError::ServiceUnavailableWithRetry { retry_after: 5, .. }
        ));
    }

    #[tokio::test]
    async fn test_read_bounded_response_semaphore_exhaustion_on_content_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".to_vec();
        let url = spawn_raw_http_server(raw).await;
        let client = reqwest::Client::builder().no_gzip().build().unwrap();
        let resp = client.get(&url).send().await.unwrap();

        let semaphore = Arc::new(Semaphore::new(0));
        let rate_limit = RateLimitState::default();

        let err = read_bounded_response(
            resp,
            1024,
            &semaphore,
            &rate_limit,
            Some("sess-encoded-exhausted"),
            "too large",
        )
        .await
        .unwrap_err();

        assert!(matches!(
            err,
            AppError::ServiceUnavailableWithRetry { retry_after: 5, .. }
        ));
    }

    #[tokio::test]
    async fn test_read_bounded_response_exceeding_stream_threshold_requires_permit() {
        let server = MockServer::start().await;
        let payload = vec![b'a'; STREAM_THRESHOLD + 128];

        Mock::given(method("GET"))
            .and(path("/large"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.clone()))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let rate_limit = RateLimitState::default();

        // With 0 permits available, payload > STREAM_THRESHOLD must fail with 503 retry_after: 5.
        let empty_sem = Arc::new(Semaphore::new(0));
        let resp = client
            .get(format!("{}/large", server.uri()))
            .send()
            .await
            .unwrap();
        let err = read_bounded_response(
            resp,
            STREAM_THRESHOLD * 2,
            &empty_sem,
            &rate_limit,
            Some("sess-large"),
            "too large",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::ServiceUnavailableWithRetry { retry_after: 5, .. }
        ));

        // With 1 permit available, payload > STREAM_THRESHOLD succeeds and sets Content-Length.
        let ok_sem = Arc::new(Semaphore::new(1));
        let resp = client
            .get(format!("{}/large", server.uri()))
            .send()
            .await
            .unwrap();
        let (status, headers, body) = read_bounded_response(
            resp,
            STREAM_THRESHOLD * 2,
            &ok_sem,
            &rate_limit,
            Some("sess-large"),
            "too large",
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.len(), payload.len());
        assert_eq!(
            headers.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(payload.len().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn test_read_bounded_body_acquires_permit_mid_stream_above_stream_threshold() {
        let server = MockServer::start().await;
        let payload = vec![b'b'; STREAM_THRESHOLD + 64];

        Mock::given(method("GET"))
            .and(path("/midstream"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload))
            .mount(&server)
            .await;

        let resp = reqwest::Client::new()
            .get(format!("{}/midstream", server.uri()))
            .send()
            .await
            .unwrap();
        let empty_sem = Arc::new(Semaphore::new(0));
        let rate_limit = RateLimitState::default();

        // Calling read_bounded_body directly without an upfront permit must fail with 503 once > STREAM_THRESHOLD.
        let err = read_bounded_body(
            resp,
            STREAM_THRESHOLD * 2,
            None,
            &empty_sem,
            &rate_limit,
            None,
            None,
            "too large",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::ServiceUnavailableWithRetry { retry_after: 5, .. }
        ));
    }

    #[tokio::test]
    async fn test_read_bounded_response_rejects_declared_and_streamed_oversized_payloads() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/too-big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 256]))
            .mount(&server)
            .await;

        let semaphore = Arc::new(Semaphore::new(2));
        let rate_limit = RateLimitState::default();

        // Declared Content-Length (256) exceeds limit (128).
        let resp = reqwest::Client::new()
            .get(format!("{}/too-big", server.uri()))
            .send()
            .await
            .unwrap();
        let err = read_bounded_response(
            resp,
            128,
            &semaphore,
            &rate_limit,
            Some("sess-big"),
            "Custom too large error",
        )
        .await
        .unwrap_err();
        match err {
            AppError::ResponseTooLarge(msg) => assert_eq!(msg, "Custom too large error"),
            other => panic!("expected ResponseTooLarge, got {other:?}"),
        }

        // Chunked response without Content-Length exceeding limit while reading.
        let oversized = "z".repeat(200);
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            oversized.len(),
            oversized
        );
        let url = spawn_raw_http_server(raw.into_bytes()).await;
        let resp = reqwest::Client::new().get(&url).send().await.unwrap();
        let err = read_bounded_response(
            resp,
            128,
            &semaphore,
            &rate_limit,
            Some("sess-big-chunked"),
            "Streamed too large error",
        )
        .await
        .unwrap_err();
        match err {
            AppError::ResponseTooLarge(msg) => assert_eq!(msg, "Streamed too large error"),
            other => panic!("expected ResponseTooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_read_bounded_response_enforces_byte_rate_limit_when_session_present() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bytes"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'k'; 100]))
            .mount(&server)
            .await;

        let semaphore = Arc::new(Semaphore::new(2));
        let rate_limit = test_rate_limit_with_session_budget(50);

        // With session_id = Some, 100 bytes exceeds the 50-byte session budget.
        let resp = reqwest::Client::new()
            .get(format!("{}/bytes", server.uri()))
            .send()
            .await
            .unwrap();
        let err = read_bounded_response(
            resp,
            1024,
            &semaphore,
            &rate_limit,
            Some("sess-limited"),
            "too large",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::RateLimitExceeded { .. }));

        // With session_id = None, per-session byte rate limiting is skipped.
        let resp = reqwest::Client::new()
            .get(format!("{}/bytes", server.uri()))
            .send()
            .await
            .unwrap();
        let (status, _, body) =
            read_bounded_response(resp, 1024, &semaphore, &rate_limit, None, "too large")
                .await
                .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.len(), 100);
    }

    #[test]
    fn test_build_filtered_proxy_response_allowlist_and_status_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("content-length", HeaderValue::from_static("13"));
        headers.insert(
            "content-disposition",
            HeaderValue::from_static("inline; filename=\"a.json\""),
        );
        headers.insert(
            "cache-control",
            HeaderValue::from_static("public, max-age=60"),
        );
        headers.insert("etag", HeaderValue::from_static("\"abc\""));
        headers.insert(
            "last-modified",
            HeaderValue::from_static("Tue, 15 Nov 1994 12:45:26 GMT"),
        );
        headers.insert("set-cookie", HeaderValue::from_static("secret=1"));
        headers.insert("x-internal-debug", HeaderValue::from_static("leak"));
        headers.insert("content-encoding", HeaderValue::from_static("gzip"));

        let resp = build_filtered_proxy_response(
            200,
            &headers,
            bytes::Bytes::from_static(b"{\"hello\":123}"),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        for allowed in ALLOWED_PROXY_RESPONSE_HEADERS {
            assert!(
                resp.headers().contains_key(*allowed),
                "expected allowlisted header {allowed}"
            );
        }
        assert!(!resp.headers().contains_key("set-cookie"));
        assert!(!resp.headers().contains_key("x-internal-debug"));
        assert!(!resp.headers().contains_key("content-encoding"));

        // Invalid status code falls back to 502 Bad Gateway.
        let fallback = build_filtered_proxy_response(0, &HeaderMap::new(), bytes::Bytes::new());
        assert_eq!(fallback.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn test_read_bounded_response_mid_stream_drop_maps_to_502() {
        use axum::response::IntoResponse;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"a\":1234}",
                    )
                    .await;
                let _ = socket.flush().await;
            }
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/truncated"))
            .send()
            .await
            .unwrap();

        let sem = Arc::new(Semaphore::new(4));
        let rate_limit = RateLimitState::default();
        let err = read_bounded_response(
            response,
            1024 * 1024,
            &sem,
            &rate_limit,
            Some("session-test"),
            "too large",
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
    async fn test_read_bounded_response_mid_stream_timeout_maps_to_504() {
        use axum::response::IntoResponse;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"a\":1",
                    )
                    .await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(80))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/slow-body"))
            .send()
            .await
            .unwrap();

        let sem = Arc::new(Semaphore::new(4));
        let rate_limit = RateLimitState::default();
        let err = read_bounded_response(
            response,
            1024 * 1024,
            &sem,
            &rate_limit,
            Some("session-test"),
            "too large",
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
}
