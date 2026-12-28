//! ATProto Client Service
//!
//! Handles communication with ATProto PDS servers, including:
//! - Request proxying with DPoP nonce retry
//! - DPoP proof generation via Petrel

use super::ssrf::validate_pds_url;
use crate::config::AppState;
use crate::error::{AppError, AppResult};
use crate::models::CatbirdSession;
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::Value;
use std::sync::Arc;

/// Maximum response size allowed (50MB)
pub const MAX_RESPONSE_SIZE: usize = 50 * 1024 * 1024;

/// Threshold above which responses are streamed instead of buffered (1MB)
pub const STREAM_THRESHOLD: usize = 1 * 1024 * 1024;

/// Response from proxy request - either buffered bytes or a streaming body
pub enum ProxyResponse {
    Buffered {
        status: u16,
        headers: HeaderMap,
        body: bytes::Bytes,
        bytes_transferred: usize,
    },
    /// Streaming response for larger payloads (passed through directly)
    Streaming {
        status: u16,
        headers: HeaderMap,
        body: reqwest::Response,
        max_bytes: usize,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        rate_limit: Option<Arc<crate::middleware::RateLimitState>>,
        session_id: Option<String>,
        bytes_transferred: usize,
    },
}

impl ProxyResponse {
    /// Get the status code
    pub fn status(&self) -> u16 {
        match self {
            ProxyResponse::Buffered { status, .. } => *status,
            ProxyResponse::Streaming { status, .. } => *status,
        }
    }

    /// Get the response headers
    pub fn headers(&self) -> &HeaderMap {
        match self {
            ProxyResponse::Buffered { headers, .. } => headers,
            ProxyResponse::Streaming { headers, .. } => headers,
        }
    }

    /// Total bytes transferred / consumed across all attempts (including any prior nonce challenge)
    pub fn bytes_transferred(&self) -> usize {
        match self {
            ProxyResponse::Buffered {
                bytes_transferred, ..
            } => *bytes_transferred,
            ProxyResponse::Streaming {
                bytes_transferred, ..
            } => *bytes_transferred,
        }
    }
}

impl std::fmt::Debug for ProxyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyResponse::Buffered {
                status,
                headers,
                body,
                bytes_transferred,
            } => f
                .debug_struct("ProxyResponse::Buffered")
                .field("status", status)
                .field("headers", headers)
                .field("body_len", &body.len())
                .field("bytes_transferred", bytes_transferred)
                .finish(),
            ProxyResponse::Streaming {
                status,
                headers,
                max_bytes,
                bytes_transferred,
                ..
            } => f
                .debug_struct("ProxyResponse::Streaming")
                .field("status", status)
                .field("headers", headers)
                .field("max_bytes", max_bytes)
                .field("bytes_transferred", bytes_transferred)
                .finish(),
        }
    }
}

/// ATProto client for making authenticated requests to PDS
pub struct AtProtoClient {
    state: Arc<AppState>,
}

impl AtProtoClient {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// Proxy a raw request to the PDS in pass-through streaming mode.
    ///
    /// Uses `state.raw_http_client` (automatic decompression disabled, SSRF-hardened),
    /// forwards validated client `Accept-Encoding` headers upstream, preserves
    /// `Content-Encoding` and `Content-Length`, streams all non-401 responses directly
    /// without buffering in RAM, and acquires permits from the dedicated
    /// `xrpc_stream_semaphore` pool.
    ///
    /// HTTP 401 responses are read up to `challenge_limit`, decompressed if encoded
    /// (`gzip`, `deflate`, `br`/`brotli`, `identity`), checked for `use_dpop_nonce`,
    /// and retried once with the returned `DPoP-Nonce`.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request_passthrough(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        path: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
    ) -> AppResult<ProxyResponse> {
        self.proxy_request_passthrough_with_limit(
            session,
            method,
            path,
            query_string,
            body,
            content_type,
            client_headers,
            request_id,
            session_dpop,
            MAX_RESPONSE_SIZE,
        )
        .await
    }

    /// Pass-through streaming PDS proxy with an explicit maximum wire-byte limit.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request_passthrough_with_limit(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        path: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
        max_bytes: usize,
    ) -> AppResult<ProxyResponse> {
        if let Some(ch) = client_headers {
            let mut extra_service_ids = Vec::new();
            if let Some((_, frag)) = self.state.config.mls.service_did.split_once('#') {
                extra_service_ids.push(frag);
            }
            if let Some((_, frag)) = self.state.config.circle.service_did.split_once('#') {
                extra_service_ids.push(frag);
            }
            validate_atproto_proxy_headers(ch, &extra_service_ids)?;
        }

        // SSRF protection & endpoint origin binding: validate PDS URL and target URL
        validate_pds_url(&session.pds_url)?;
        let pds_parsed = url::Url::parse(&session.pds_url)
            .map_err(|e| AppError::BadRequest(format!("Invalid PDS URL: {e}")))?;

        let base = session.pds_url.trim_end_matches('/');
        let url = if let Some(qs) = query_string {
            format!("{}{}?{}", base, path, qs)
        } else {
            format!("{}{}", base, path)
        };

        validate_pds_url(&url)?;
        let target_parsed = url::Url::parse(&url)
            .map_err(|e| AppError::BadRequest(format!("Invalid target URL: {e}")))?;
        if pds_parsed.origin() != target_parsed.origin() {
            return Err(AppError::BadRequest(
                "Request destination origin does not match session PDS origin".into(),
            ));
        }

        let origin = crate::services::DpopNonceCache::origin_key(&url);
        let cached_nonce = origin
            .as_deref()
            .and_then(|o| self.state.dpop_nonce_cache.get(o));

        let body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
        let safe_url = sanitize_url_for_logging(&url);
        tracing::debug!(
            request_id = %request_id,
            url = %safe_url,
            method = %method,
            body_size = body_size,
            has_cached_nonce = cached_nonce.is_some(),
            passthrough = true,
            "[BFF-UPSTREAM] First attempt"
        );

        let mut headers = self
            .build_auth_headers_for_request(
                session,
                method.as_str(),
                &url,
                cached_nonce,
                session_dpop,
            )
            .await?;

        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        }

        if let Some(ch) = client_headers {
            filter_client_headers(ch, &mut headers);
        }

        let mut request = self
            .state
            .raw_http_client
            .request(method.clone(), &url)
            .headers(headers);
        if let Some(b) = body.clone() {
            request = request.body(b);
        }

        let start = std::time::Instant::now();
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let clean_err = e.without_url();
                let safe_url = sanitize_url_for_logging(&url);
                tracing::error!(
                    request_id = %request_id,
                    attempt = 1,
                    url = %safe_url,
                    error = %clean_err,
                    is_builder = clean_err.is_builder(),
                    is_request = clean_err.is_request(),
                    is_connect = clean_err.is_connect(),
                    is_body = clean_err.is_body(),
                    passthrough = true,
                    "[BFF-UPSTREAM-ERR] Request failed"
                );
                return Err(clean_err.into());
            }
        };

        let status = response.status().as_u16();
        let mut response_headers = response.headers().clone();

        self.record_nonce_from_headers(origin.as_deref(), &response_headers);

        let content_length = response_headers
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        // Check if we got a DPoP nonce error (401 with use_dpop_nonce)
        if status == 401 {
            let challenge_limit = max_bytes.min(STREAM_THRESHOLD);
            if challenge_limit == 0 {
                return Err(AppError::ResponseTooLarge(format!(
                    "Cumulative response size exceeded maximum allowed limit of {max_bytes} bytes"
                )));
            }
            if let Some(len) = content_length {
                if len > challenge_limit {
                    return Err(AppError::ResponseTooLarge(format!(
                        "401 response size {len} bytes exceeds maximum allowed {challenge_limit} bytes"
                    )));
                }
            }
            let permit = self
                .state
                .xrpc_stream_semaphore
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    tracing::warn!(
                        request_id = %request_id,
                        max_xrpc_streams = self.state.config.server.max_xrpc_streams,
                        "[BFF-UPSTREAM-ERR] XRPC stream concurrency limit reached while reading 401"
                    );
                    AppError::RateLimitExceeded { retry_after: 5 }
                })?;

            let raw_error_body = self
                .read_response_with_limit(
                    response,
                    challenge_limit,
                    request_id,
                    Some(&session.id.to_string()),
                    Some(permit),
                )
                .await?;

            let content_encoding = response_headers
                .get(reqwest::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok());

            let decoded_for_check = match crate::services::chat_poll::poller::decompress_bounded(
                &raw_error_body,
                content_encoding,
                challenge_limit,
            ) {
                Ok(decoded) => Some(decoded),
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("exceeded limit") || msg.contains("exceeds limit") {
                        return Err(AppError::ResponseTooLarge(format!(
                            "Decompressed 401 response exceeded maximum allowed {challenge_limit} bytes"
                        )));
                    }
                    tracing::debug!(
                        request_id = %request_id,
                        content_encoding = ?content_encoding,
                        error = %err,
                        "[BFF-DPOP-RETRY] Could not decode 401 response body for DPoP check"
                    );
                    None
                }
            };

            if let Some(decoded) = decoded_for_check {
                if let Ok(error_json) = serde_json::from_slice::<Value>(&decoded) {
                    if error_json.get("error").and_then(|e| e.as_str()) == Some("use_dpop_nonce") {
                        if let Some(nonce_value) = response_headers.get("dpop-nonce") {
                            if let Ok(nonce) = nonce_value.to_str() {
                                let initial_bytes = raw_error_body.len();
                                let remaining_budget = max_bytes.saturating_sub(initial_bytes);
                                if remaining_budget == 0 {
                                    return Err(AppError::ResponseTooLarge(format!(
                                        "Cumulative response size exceeded maximum allowed limit of {max_bytes} bytes across attempts"
                                    )));
                                }
                                let retry_body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
                                tracing::info!(
                                    request_id = %request_id,
                                    retry_body_size = retry_body_size,
                                    original_body_size = body_size,
                                    initial_consumed_bytes = initial_bytes,
                                    remaining_budget = remaining_budget,
                                    body_preserved = (retry_body_size == body_size),
                                    passthrough = true,
                                    "[BFF-DPOP-RETRY] Received nonce challenge, retrying"
                                );

                                let mut retry_response = self
                                    .do_proxy_request_passthrough(
                                        session,
                                        method,
                                        &url,
                                        body,
                                        content_type,
                                        Some(nonce.to_string()),
                                        client_headers,
                                        request_id,
                                        2,
                                        session_dpop,
                                        origin.as_deref(),
                                        remaining_budget,
                                    )
                                    .await?;

                                match &mut retry_response {
                                    ProxyResponse::Buffered {
                                        bytes_transferred, ..
                                    } => {
                                        *bytes_transferred =
                                            bytes_transferred.saturating_add(initial_bytes);
                                    }
                                    ProxyResponse::Streaming {
                                        bytes_transferred, ..
                                    } => {
                                        *bytes_transferred =
                                            bytes_transferred.saturating_add(initial_bytes);
                                    }
                                }

                                return Ok(retry_response);
                            }
                        }
                        tracing::warn!(
                            request_id = %request_id,
                            "[BFF-DPOP-RETRY] Got use_dpop_nonce error but no DPoP-Nonce header in response"
                        );
                    }
                }
            }

            let initial_bytes = raw_error_body.len();
            response_headers.insert(
                reqwest::header::CONTENT_LENGTH,
                HeaderValue::from(initial_bytes),
            );
            return Ok(ProxyResponse::Buffered {
                status,
                headers: response_headers,
                body: raw_error_body,
                bytes_transferred: initial_bytes,
            });
        }

        self.finalize_passthrough_stream(
            session,
            response,
            status,
            response_headers,
            content_length,
            max_bytes,
            request_id,
            1,
            start,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_proxy_request_passthrough(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        url: &str,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        nonce: Option<String>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        attempt: u8,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
        origin: Option<&str>,
        max_bytes: usize,
    ) -> AppResult<ProxyResponse> {
        let has_nonce = nonce.is_some();
        let mut headers = self
            .build_auth_headers_for_request(session, method.as_str(), url, nonce, session_dpop)
            .await?;

        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        }

        if let Some(ch) = client_headers {
            filter_client_headers(ch, &mut headers);
        }

        let body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
        let safe_url = sanitize_url_for_logging(url);
        tracing::debug!(
            request_id = %request_id,
            attempt = attempt,
            url = %safe_url,
            method = %method,
            body_size = body_size,
            has_nonce = has_nonce,
            passthrough = true,
            "[BFF-UPSTREAM-SEND] Sending to PDS"
        );

        let mut request = self
            .state
            .raw_http_client
            .request(method, url)
            .headers(headers);
        if let Some(b) = body {
            request = request.body(b);
        }

        let start = std::time::Instant::now();
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let clean_err = e.without_url();
                let safe_url = sanitize_url_for_logging(url);
                tracing::error!(
                    request_id = %request_id,
                    attempt = attempt,
                    url = %safe_url,
                    error = %clean_err,
                    is_builder = clean_err.is_builder(),
                    is_request = clean_err.is_request(),
                    is_connect = clean_err.is_connect(),
                    is_body = clean_err.is_body(),
                    passthrough = true,
                    "[BFF-UPSTREAM-ERR] Request failed"
                );
                return Err(clean_err.into());
            }
        };

        let status = response.status().as_u16();
        let response_headers = response.headers().clone();

        self.record_nonce_from_headers(origin, &response_headers);

        let content_length = response_headers
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        self.finalize_passthrough_stream(
            session,
            response,
            status,
            response_headers,
            content_length,
            max_bytes,
            request_id,
            attempt,
            start,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_passthrough_stream(
        &self,
        session: &CatbirdSession,
        response: reqwest::Response,
        status: u16,
        response_headers: HeaderMap,
        content_length: Option<usize>,
        max_bytes: usize,
        request_id: &str,
        attempt: u8,
        start: std::time::Instant,
    ) -> AppResult<ProxyResponse> {
        if let Some(len) = content_length {
            if len > max_bytes {
                tracing::warn!(
                    request_id = %request_id,
                    content_length = len,
                    max_size = max_bytes,
                    passthrough = true,
                    "[BFF-UPSTREAM-ERR] Response too large"
                );
                return Err(AppError::ResponseTooLarge(format!(
                    "Response size {} bytes exceeds maximum allowed {} bytes",
                    len, max_bytes
                )));
            }
        }

        let permit = match self.state.xrpc_stream_semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!(
                    request_id = %request_id,
                    max_xrpc_streams = self.state.config.server.max_xrpc_streams,
                    "[BFF-UPSTREAM-ERR] XRPC stream concurrency limit reached"
                );
                return Err(AppError::RateLimitExceeded { retry_after: 5 });
            }
        };

        let elapsed_ms = start.elapsed().as_millis();
        tracing::debug!(
            request_id = %request_id,
            attempt = attempt,
            status = status,
            elapsed_ms = elapsed_ms,
            content_length = ?content_length,
            max_bytes = max_bytes,
            streaming = true,
            passthrough = true,
            "[BFF-UPSTREAM-RECV] Response from PDS (pass-through streaming)"
        );

        Ok(ProxyResponse::Streaming {
            status,
            headers: response_headers,
            body: response,
            max_bytes,
            permit: Some(permit),
            rate_limit: Some(self.state.rate_limit.clone()),
            session_id: Some(session.id.to_string()),
            bytes_transferred: 0,
        })
    }

    /// Proxy a raw request to the PDS, preserving method and body
    /// Handles DPoP nonce retry automatically
    ///
    /// Returns a ProxyResponse which can be either buffered (for small JSON responses
    /// that may need processing) or streaming (for large responses like blobs).
    pub async fn proxy_request(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        path: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
    ) -> AppResult<ProxyResponse> {
        self.proxy_request_with_limit(
            session,
            method,
            path,
            query_string,
            body,
            content_type,
            client_headers,
            request_id,
            session_dpop,
            MAX_RESPONSE_SIZE,
        )
        .await
    }

    /// Proxy a raw request to the PDS with an explicit maximum response size limit.
    /// Handles DPoP nonce retry automatically with remaining cumulative budget.
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_request_with_limit(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        path: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
        max_bytes: usize,
    ) -> AppResult<ProxyResponse> {
        if let Some(ch) = client_headers {
            let mut extra_service_ids = Vec::new();
            if let Some((_, frag)) = self.state.config.mls.service_did.split_once('#') {
                extra_service_ids.push(frag);
            }
            if let Some((_, frag)) = self.state.config.circle.service_did.split_once('#') {
                extra_service_ids.push(frag);
            }
            validate_atproto_proxy_headers(ch, &extra_service_ids)?;
        }

        // SSRF protection & endpoint origin binding: validate PDS URL and target URL
        validate_pds_url(&session.pds_url)?;
        let pds_parsed = url::Url::parse(&session.pds_url)
            .map_err(|e| AppError::BadRequest(format!("Invalid PDS URL: {e}")))?;

        let base = session.pds_url.trim_end_matches('/');
        let url = if let Some(qs) = query_string {
            format!("{}{}?{}", base, path, qs)
        } else {
            format!("{}{}", base, path)
        };

        validate_pds_url(&url)?;
        let target_parsed = url::Url::parse(&url)
            .map_err(|e| AppError::BadRequest(format!("Invalid target URL: {e}")))?;
        if pds_parsed.origin() != target_parsed.origin() {
            return Err(AppError::BadRequest(
                "Request destination origin does not match session PDS origin".into(),
            ));
        }

        // Per-origin DPoP nonce cache: if we've already seen a nonce for
        // this origin (from any prior request, on any code path that
        // shares this cache), supply it on attempt 1 instead of always
        // paying a guaranteed `use_dpop_nonce` 401 round trip.
        let origin = crate::services::DpopNonceCache::origin_key(&url);
        let cached_nonce = origin
            .as_deref()
            .and_then(|o| self.state.dpop_nonce_cache.get(o));

        let body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
        let safe_url = sanitize_url_for_logging(&url);
        tracing::debug!(
            request_id = %request_id,
            url = %safe_url,
            method = %method,
            body_size = body_size,
            has_cached_nonce = cached_nonce.is_some(),
            "[BFF-UPSTREAM] First attempt"
        );

        // First attempt, with the cached nonce if we have one
        let mut headers = self
            .build_auth_headers_for_request(
                session,
                method.as_str(),
                &url,
                cached_nonce,
                session_dpop,
            )
            .await?;

        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        }

        if let Some(ch) = client_headers {
            filter_client_headers(ch, &mut headers);
        }
        // Let reqwest manage Accept-Encoding so compressed upstream bodies are always
        // decompressed and metered against decompressed byte limits inside Nest.
        headers.remove(reqwest::header::ACCEPT_ENCODING);

        let mut request = self
            .state
            .http_client
            .request(method.clone(), &url)
            .headers(headers);
        if let Some(b) = body.clone() {
            request = request.body(b);
        }

        let start = std::time::Instant::now();
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let clean_err = e.without_url();
                let safe_url = sanitize_url_for_logging(&url);
                tracing::error!(
                    request_id = %request_id,
                    attempt = 1,
                    url = %safe_url,
                    error = %clean_err,
                    is_builder = clean_err.is_builder(),
                    is_request = clean_err.is_request(),
                    is_connect = clean_err.is_connect(),
                    is_body = clean_err.is_body(),
                    "[BFF-UPSTREAM-ERR] Request failed"
                );
                return Err(clean_err.into());
            }
        };

        let status = response.status().as_u16();
        let mut response_headers = response.headers().clone();

        self.record_nonce_from_headers(origin.as_deref(), &response_headers);

        let had_content_encoding = response_headers
            .remove(reqwest::header::CONTENT_ENCODING)
            .is_some();
        let content_length = if had_content_encoding {
            response_headers.remove(reqwest::header::CONTENT_LENGTH);
            None
        } else {
            response_headers
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
        };

        // Check if we got a DPoP nonce error (401 with use_dpop_nonce)
        if status == 401 {
            let challenge_limit = max_bytes.min(STREAM_THRESHOLD);
            if challenge_limit == 0 {
                return Err(AppError::ResponseTooLarge(format!(
                    "Cumulative response size exceeded maximum allowed limit of {max_bytes} bytes"
                )));
            }
            let permit = if content_length.is_none() || had_content_encoding {
                Some(self.state.active_stream_semaphore.clone().try_acquire_owned().map_err(|_| {
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached while buffering 401 (64 max)"
                    );
                    AppError::RateLimitExceeded { retry_after: 5 }
                })?)
            } else {
                None
            };
            let error_body = self
                .read_response_with_limit(
                    response,
                    challenge_limit,
                    request_id,
                    Some(&session.id.to_string()),
                    permit,
                )
                .await?;
            if let Ok(error_json) = serde_json::from_slice::<Value>(&error_body) {
                if error_json.get("error").and_then(|e| e.as_str()) == Some("use_dpop_nonce") {
                    if let Some(nonce_value) = response_headers.get("dpop-nonce") {
                        if let Ok(nonce) = nonce_value.to_str() {
                            let initial_bytes = error_body.len();
                            let remaining_budget = max_bytes.saturating_sub(initial_bytes);
                            if remaining_budget == 0 {
                                return Err(AppError::ResponseTooLarge(format!(
                                    "Cumulative response size exceeded maximum allowed limit of {max_bytes} bytes across attempts"
                                )));
                            }
                            let retry_body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
                            tracing::info!(
                                request_id = %request_id,
                                retry_body_size = retry_body_size,
                                original_body_size = body_size,
                                initial_consumed_bytes = initial_bytes,
                                remaining_budget = remaining_budget,
                                body_preserved = (retry_body_size == body_size),
                                "[BFF-DPOP-RETRY] Received nonce challenge, retrying"
                            );

                            // Retry with the nonce - use streaming-aware version with remaining cumulative budget.
                            let mut retry_response = self
                                .do_proxy_request(
                                    session,
                                    method,
                                    &url,
                                    body,
                                    content_type,
                                    Some(nonce.to_string()),
                                    client_headers,
                                    request_id,
                                    2,
                                    session_dpop,
                                    origin.as_deref(),
                                    remaining_budget,
                                )
                                .await?;

                            match &mut retry_response {
                                ProxyResponse::Buffered {
                                    bytes_transferred, ..
                                } => {
                                    *bytes_transferred =
                                        bytes_transferred.saturating_add(initial_bytes);
                                }
                                ProxyResponse::Streaming {
                                    bytes_transferred, ..
                                } => {
                                    *bytes_transferred =
                                        bytes_transferred.saturating_add(initial_bytes);
                                }
                            }

                            return Ok(retry_response);
                        }
                    }
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-DPOP-RETRY] Got use_dpop_nonce error but no DPoP-Nonce header in response"
                    );
                }
            }

            let initial_bytes = error_body.len();
            response_headers.insert(
                reqwest::header::CONTENT_LENGTH,
                HeaderValue::from(initial_bytes),
            );
            return Ok(ProxyResponse::Buffered {
                status,
                headers: response_headers,
                body: error_body,
                bytes_transferred: initial_bytes,
            });
        }

        // For non-401 responses on attempt 1: apply size limits and streaming/buffering decision
        if let Some(len) = content_length {
            if len > max_bytes {
                tracing::warn!(
                    request_id = %request_id,
                    content_length = len,
                    max_size = max_bytes,
                    "[BFF-UPSTREAM-ERR] Response too large"
                );
                return Err(AppError::ResponseTooLarge(format!(
                    "Response size {} bytes exceeds maximum allowed {} bytes",
                    len, max_bytes
                )));
            }
        }

        let response_content_type = response_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let is_json = response_content_type.contains("application/json");
        let should_stream = content_length
            .map(|l| l > STREAM_THRESHOLD)
            .unwrap_or(false)
            || !is_json;

        if should_stream {
            let elapsed_ms = start.elapsed().as_millis();
            tracing::debug!(
                request_id = %request_id,
                attempt = 1,
                status = status,
                elapsed_ms = elapsed_ms,
                content_length = ?content_length,
                max_bytes = max_bytes,
                streaming = true,
                "[BFF-UPSTREAM-RECV] Response from PDS (streaming)"
            );

            let permit = match self
                .state
                .active_stream_semaphore
                .clone()
                .try_acquire_owned()
            {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached (64 max)"
                    );
                    return Err(AppError::RateLimitExceeded { retry_after: 5 });
                }
            };

            response_headers.remove(reqwest::header::CONTENT_LENGTH);
            Ok(ProxyResponse::Streaming {
                status,
                headers: response_headers,
                body: response,
                max_bytes,
                permit: Some(permit),
                rate_limit: Some(self.state.rate_limit.clone()),
                session_id: Some(session.id.to_string()),
                bytes_transferred: 0,
            })
        } else {
            let permit = if content_length.is_none() || had_content_encoding {
                Some(self.state.active_stream_semaphore.clone().try_acquire_owned().map_err(|_| {
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached while buffering unknown-length JSON response (64 max)"
                    );
                    AppError::RateLimitExceeded { retry_after: 5 }
                })?)
            } else {
                None
            };

            let body = self
                .read_response_with_limit(
                    response,
                    max_bytes,
                    request_id,
                    Some(&session.id.to_string()),
                    permit,
                )
                .await?;
            let elapsed_ms = start.elapsed().as_millis();

            tracing::debug!(
                request_id = %request_id,
                attempt = 1,
                status = status,
                elapsed_ms = elapsed_ms,
                body_size = body.len(),
                "[BFF-UPSTREAM-RECV] Response from PDS (buffered)"
            );

            let body_len = body.len();
            response_headers.insert(reqwest::header::CONTENT_LENGTH, HeaderValue::from(body_len));
            Ok(ProxyResponse::Buffered {
                status,
                headers: response_headers,
                body,
                bytes_transferred: body_len,
            })
        }
    }

    /// Internal helper to perform the actual proxy request with streaming support
    ///
    /// Decides whether to buffer or stream based on content-length and content-type:
    /// - Responses > max_bytes: Rejected with error
    /// - Responses > STREAM_THRESHOLD (1MB) or non-JSON: Streamed directly
    /// - Small JSON responses: Buffered for potential processing
    #[allow(clippy::too_many_arguments)]
    async fn do_proxy_request(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        url: &str,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        nonce: Option<String>,
        client_headers: Option<&HeaderMap>,
        request_id: &str,
        attempt: u8,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
        origin: Option<&str>,
        max_bytes: usize,
    ) -> AppResult<ProxyResponse> {
        let has_nonce = nonce.is_some();
        let mut headers = self
            .build_auth_headers_for_request(session, method.as_str(), url, nonce, session_dpop)
            .await?;

        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        }

        // Forward all safe client headers using positive allowlist
        if let Some(ch) = client_headers {
            filter_client_headers(ch, &mut headers);
        }
        headers.remove(reqwest::header::ACCEPT_ENCODING);

        let body_size = body.as_ref().map(|b| b.len()).unwrap_or(0);
        let safe_url = sanitize_url_for_logging(url);
        tracing::debug!(
            request_id = %request_id,
            attempt = attempt,
            url = %safe_url,
            method = %method,
            body_size = body_size,
            has_nonce = has_nonce,
            "[BFF-UPSTREAM-SEND] Sending to PDS"
        );

        let mut request = self.state.http_client.request(method, url).headers(headers);

        if let Some(b) = body {
            request = request.body(b);
        }

        let start = std::time::Instant::now();
        let response = match request.send().await {
            Ok(r) => r,
            Err(e) => {
                let clean_err = e.without_url();
                let safe_url = sanitize_url_for_logging(url);
                tracing::error!(
                    request_id = %request_id,
                    attempt = attempt,
                    url = %safe_url,
                    error = %clean_err,
                    is_builder = clean_err.is_builder(),
                    is_request = clean_err.is_request(),
                    is_connect = clean_err.is_connect(),
                    is_body = clean_err.is_body(),
                    "[BFF-UPSTREAM-ERR] Request failed"
                );
                return Err(clean_err.into());
            }
        };

        let status = response.status().as_u16();
        let mut response_headers = response.headers().clone();

        self.record_nonce_from_headers(origin, &response_headers);

        let had_content_encoding = response_headers
            .remove(reqwest::header::CONTENT_ENCODING)
            .is_some();
        // Check Content-Length for size limits (ignoring upstream Content-Length if Content-Encoding was present)
        let content_length = if had_content_encoding {
            response_headers.remove(reqwest::header::CONTENT_LENGTH);
            None
        } else {
            response_headers
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
        };

        // Reject responses that are too large
        if let Some(len) = content_length {
            if len > max_bytes {
                tracing::warn!(
                    request_id = %request_id,
                    content_length = len,
                    max_size = max_bytes,
                    "[BFF-UPSTREAM-ERR] Response too large"
                );
                return Err(AppError::ResponseTooLarge(format!(
                    "Response size {} bytes exceeds maximum allowed {} bytes",
                    len, max_bytes
                )));
            }
        }

        // Determine if we should stream or buffer
        let response_content_type = response_headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let is_json = response_content_type.contains("application/json");
        let should_stream = content_length
            .map(|l| l > STREAM_THRESHOLD)
            .unwrap_or(false)
            || !is_json;

        if should_stream {
            let elapsed_ms = start.elapsed().as_millis();
            tracing::debug!(
                request_id = %request_id,
                attempt = attempt,
                status = status,
                elapsed_ms = elapsed_ms,
                content_length = ?content_length,
                max_bytes = max_bytes,
                streaming = true,
                "[BFF-UPSTREAM-RECV] Response from PDS (streaming)"
            );

            let permit = match self
                .state
                .active_stream_semaphore
                .clone()
                .try_acquire_owned()
            {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached (64 max)"
                    );
                    return Err(AppError::RateLimitExceeded { retry_after: 5 });
                }
            };

            response_headers.remove(reqwest::header::CONTENT_LENGTH);
            Ok(ProxyResponse::Streaming {
                status,
                headers: response_headers,
                body: response,
                max_bytes,
                permit: Some(permit),
                rate_limit: Some(self.state.rate_limit.clone()),
                session_id: Some(session.id.to_string()),
                bytes_transferred: 0,
            })
        } else {
            // Buffer small JSON responses. If content_length is unknown (None) or was encoded, acquire semaphore permit before buffering.
            let permit = if content_length.is_none() || had_content_encoding {
                Some(self.state.active_stream_semaphore.clone().try_acquire_owned().map_err(|_| {
                    tracing::warn!(
                        request_id = %request_id,
                        "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached while buffering unknown-length JSON response (64 max)"
                    );
                    AppError::RateLimitExceeded { retry_after: 5 }
                })?)
            } else {
                None
            };

            let body = self
                .read_response_with_limit(
                    response,
                    max_bytes,
                    request_id,
                    Some(&session.id.to_string()),
                    permit,
                )
                .await?;
            let elapsed_ms = start.elapsed().as_millis();

            tracing::debug!(
                request_id = %request_id,
                attempt = attempt,
                status = status,
                elapsed_ms = elapsed_ms,
                body_size = body.len(),
                "[BFF-UPSTREAM-RECV] Response from PDS (buffered)"
            );

            // Log error response metadata (never raw bodies)
            if status >= 400 && status != 401 {
                tracing::warn!(
                    request_id = %request_id,
                    attempt = attempt,
                    status = status,
                    "[BFF-UPSTREAM-ERR] PDS error response"
                );
            }

            let body_len = body.len();
            response_headers.insert(reqwest::header::CONTENT_LENGTH, HeaderValue::from(body_len));
            Ok(ProxyResponse::Buffered {
                status,
                headers: response_headers,
                body,
                bytes_transferred: body_len,
            })
        }
    }

    /// Read response body with size limit protection
    ///
    /// Reads the response body in chunks and enforces a maximum size limit
    /// to prevent memory exhaustion from untrusted responses.
    async fn read_response_with_limit(
        &self,
        response: reqwest::Response,
        max_size: usize,
        request_id: &str,
        session_id: Option<&str>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> AppResult<bytes::Bytes> {
        let initial_cap = response
            .content_length()
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(0)
            .min(max_size)
            .min(64 * 1024);
        let mut held_permit = permit;
        let mut stream = response.bytes_stream();
        let mut body = Vec::with_capacity(initial_cap);

        while let Some(chunk_result) = stream.next().await {
            let chunk = chunk_result?;
            if body.len() + chunk.len() > max_size {
                tracing::warn!(
                    request_id = %request_id,
                    current_size = body.len(),
                    chunk_size = chunk.len(),
                    max_size = max_size,
                    "[BFF-UPSTREAM-ERR] Response exceeded size limit while reading"
                );
                return Err(AppError::ResponseTooLarge(format!(
                    "Response exceeded maximum size of {} bytes while reading",
                    max_size
                )));
            }
            if held_permit.is_none() && body.len() + chunk.len() > STREAM_THRESHOLD {
                held_permit = Some(
                    self.state
                        .active_stream_semaphore
                        .clone()
                        .try_acquire_owned()
                        .map_err(|_| {
                            tracing::warn!(
                                request_id = %request_id,
                                "[BFF-UPSTREAM-ERR] Active stream concurrency limit reached while reading response > 1 MiB (64 max)"
                            );
                            AppError::RateLimitExceeded { retry_after: 5 }
                        })?,
                );
            }
            if let Some(sess_id) = session_id {
                self.state
                    .rate_limit
                    .check_and_record_bytes(sess_id, chunk.len() as u64)
                    .await
                    .map_err(|retry_after| AppError::RateLimitExceeded { retry_after })?;
            }
            body.extend_from_slice(&chunk);
        }

        Ok(bytes::Bytes::from(body))
    }

    /// Update the shared per-origin DPoP nonce cache from a response's
    /// `DPoP-Nonce` header, if present.
    pub(crate) fn record_nonce_from_headers(&self, origin: Option<&str>, headers: &HeaderMap) {
        let Some(origin) = origin else {
            return;
        };
        if let Some(value) = headers.get("dpop-nonce") {
            if let Ok(nonce) = value.to_str() {
                self.state
                    .dpop_nonce_cache
                    .set(origin.to_string(), nonce.to_string());
            }
        }
    }

    /// Build authentication headers with DPoP for a specific request
    pub async fn build_auth_headers_for_request(
        &self,
        session: &CatbirdSession,
        method: &str,
        url: &str,
        nonce: Option<String>,
        session_dpop: Option<&crate::middleware::SessionDpopData>,
    ) -> AppResult<HeaderMap> {
        let mut headers = HeaderMap::new();

        let dpop_data = session_dpop
            .ok_or_else(|| AppError::Internal("Missing session DPoP data for request".into()))?;

        let jose_jwk::Key::Ec(ec) = &dpop_data.dpop_key else {
            return Err(AppError::Crypto("Invalid session DPoP key type".into()));
        };
        let key = p256::SecretKey::try_from(ec)
            .map_err(|_| AppError::Crypto("Invalid session DPoP private key".into()))?;
        let key_bytes: [u8; 32] = key.to_bytes().into();
        static DPOP_SIGNER_CACHE: std::sync::LazyLock<
            dashmap::DashMap<[u8; 32], Arc<petrel::crypto::SoftwareDpopSigner>>,
        > = std::sync::LazyLock::new(dashmap::DashMap::new);
        let cache_key: [u8; 32] = {
            use sha2::Digest as _;
            sha2::Sha256::digest(key_bytes).into()
        };
        let signer = if let Some(cached) = DPOP_SIGNER_CACHE.get(&cache_key) {
            Arc::clone(cached.value())
        } else {
            let built = Arc::new(
                petrel::crypto::SoftwareDpopSigner::from_bytes(&key_bytes)
                    .map_err(|e| AppError::Crypto(e.to_string()))?,
            );
            if DPOP_SIGNER_CACHE.len() >= 16_384 {
                DPOP_SIGNER_CACHE.clear();
            }
            DPOP_SIGNER_CACHE.insert(cache_key, Arc::clone(&built));
            built
        };
        let method = http::Method::from_bytes(method.as_bytes())
            .map_err(|_| AppError::Internal("Invalid proxy method".into()))?;
        let target =
            url::Url::parse(url).map_err(|_| AppError::Internal("Invalid proxy target".into()))?;
        let now = chrono::Utc::now()
            .timestamp()
            .try_into()
            .map_err(|_| AppError::Internal("Invalid system time".into()))?;
        let dpop_proof = petrel::oauth::dpop_proof(
            signer.as_ref(),
            &method,
            &target,
            now,
            Some(&session.access_token),
            nonce.as_deref(),
        )
        .await
        .map_err(|e| AppError::Crypto(format!("DPoP proof failed: {e}")))?;

        let auth_value = format!("DPoP {}", session.access_token);
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&auth_value).map_err(|e| AppError::Internal(e.to_string()))?,
        );
        headers.insert(
            "DPoP",
            HeaderValue::from_str(dpop_proof.as_ref())
                .map_err(|e| AppError::Internal(e.to_string()))?,
        );

        Ok(headers)
    }
}

/// Redacts query parameters from URLs for privacy-safe tracing.
/// Strips the query string and fragment so logs never carry parameter values
/// (actor identifiers, cursors, search terms) or bearer fragments.
pub fn sanitize_url_for_logging(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    &url[..end]
}

/// Filter client headers before forwarding to upstream PDS using a strict positive allowlist.
/// Safe service IDs allowed on client-supplied `atproto-proxy` headers (`<did>#<service_id>`).
pub const ALLOWED_ATPROTO_PROXY_SERVICE_IDS: &[&str] = &[
    "bsky_appview",
    "bsky_chat",
    "bsky_fg",
    "bsky_notif",
    "atproto_labeler",
    "atproto_circles",
    "atproto_notif",
];

fn is_valid_did_web_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    if domain.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let lower = domain.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Validates a client-supplied `atproto-proxy` header value against `<valid-did>#<allowed-service-id>`.
pub fn is_valid_atproto_proxy_header_with_extra(value: &str, extra_service_ids: &[&str]) -> bool {
    if value.is_empty() || value.len() > 320 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some((did_part, service_id)) = value.split_once('#') else {
        return false;
    };
    if service_id.is_empty()
        || service_id.len() > 64
        || !service_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let service_allowed = ALLOWED_ATPROTO_PROXY_SERVICE_IDS.contains(&service_id)
        || extra_service_ids.contains(&service_id);
    if !service_allowed {
        return false;
    }

    if let Some(plc_id) = did_part.strip_prefix("did:plc:") {
        plc_id.len() == 24
            && plc_id
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    } else if let Some(web_rest) = did_part.strip_prefix("did:web:") {
        let mut parts = web_rest.split(':');
        if !is_valid_did_web_domain(parts.next().unwrap_or_default()) {
            return false;
        }
        parts.all(|segment| {
            !segment.is_empty()
                && segment.len() <= 63
                && !segment.contains("..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    } else {
        false
    }
}

/// Validates a client-supplied `atproto-proxy` header value against the default service-ID allowlist.
pub fn is_valid_atproto_proxy_header(value: &str) -> bool {
    is_valid_atproto_proxy_header_with_extra(value, &[])
}

/// Normalizes one raw `atproto-proxy` header value, collapsing identical comma-joined duplicates.
pub fn normalize_atproto_proxy_value_with_extra(
    raw: &str,
    extra_service_ids: &[&str],
) -> Option<String> {
    if raw.is_empty() || raw.len() > 1024 {
        return None;
    }
    let mut chosen: Option<&str> = None;
    for part in raw.split(',') {
        let part = part.trim();
        if !is_valid_atproto_proxy_header_with_extra(part, extra_service_ids) {
            return None;
        }
        match chosen {
            None => chosen = Some(part),
            Some(prev) if prev == part => {}
            Some(_) => return None,
        }
    }
    chosen.map(str::to_owned)
}

/// Validates all `atproto-proxy` headers on an incoming client `HeaderMap`, returning the
/// single normalized target when present.
pub fn validated_atproto_proxy_with_extra(
    headers: &HeaderMap,
    extra_service_ids: &[&str],
) -> AppResult<Option<String>> {
    let mut chosen: Option<String> = None;
    for value in headers.get_all("atproto-proxy") {
        let val_str = value
            .to_str()
            .map_err(|_| AppError::BadRequest("Invalid atproto-proxy header encoding".into()))?;
        if val_str.split(',').any(|part| {
            part.trim()
                .split_once('#')
                .is_some_and(|(_, frag)| frag == "atproto_mls")
        }) {
            return Err(AppError::AtprotoResponse {
                status: axum::http::StatusCode::FORBIDDEN,
                error: "Forbidden".into(),
                message: "atproto_mls proxy target is retired; connect directly to home mls-ds"
                    .into(),
            });
        }
        let normalized = normalize_atproto_proxy_value_with_extra(val_str, extra_service_ids)
            .ok_or_else(|| {
                AppError::BadRequest("Invalid or untrusted atproto-proxy header".into())
            })?;
        match &chosen {
            None => chosen = Some(normalized),
            Some(prev) if *prev == normalized => {}
            Some(_) => {
                return Err(AppError::BadRequest(
                    "Conflicting atproto-proxy headers".into(),
                ));
            }
        }
    }
    Ok(chosen)
}

pub fn validated_atproto_proxy(headers: &HeaderMap) -> AppResult<Option<String>> {
    validated_atproto_proxy_with_extra(headers, &[])
}

/// Validates all `atproto-proxy` headers on an incoming client `HeaderMap`.
pub fn validate_atproto_proxy_headers(
    headers: &HeaderMap,
    extra_service_ids: &[&str],
) -> AppResult<()> {
    validated_atproto_proxy_with_extra(headers, extra_service_ids).map(|_| ())
}

/// Allows documented AT Protocol and application headers:
/// - accept
/// - accept-encoding
/// - accept-language
/// - content-type
/// - atproto-proxy (normalized to one allowlisted target)
/// - atproto-accept-labelers
/// - accept-signature (per-request HPKE key share; required for authenticated Space reads)
/// - atproto-space-credential (signed capability delegation; required for cross-PDS Space reads/writes)
/// - x-atproto-bsky-topics (the viewer's saved interest tags; read by AppView suggestion and feed
///   endpoints and by Catbird's feed generator), at most `MAX_TOPICS_HEADER_LEN` bytes
/// All other headers (e.g. host, forwarded, x-forwarded-*, sec-*, cookie, authorization, dpop, hop-by-hop) are dropped.
/// Longest `x-atproto-bsky-topics` value forwarded upstream; longer values are dropped.
pub const MAX_TOPICS_HEADER_LEN: usize = 2048;

/// Longest `accept-encoding` header value accepted from clients.
pub const MAX_ACCEPT_ENCODING_LEN: usize = 128;

fn is_valid_qvalue(raw: &str) -> bool {
    let Some(val) = raw
        .trim()
        .strip_prefix("q=")
        .or_else(|| raw.trim().strip_prefix("Q="))
    else {
        return false;
    };
    if val == "1" || val == "0" {
        return true;
    }
    if let Some(frac) = val.strip_prefix("0.") {
        !frac.is_empty() && frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit())
    } else if let Some(frac) = val.strip_prefix("1.") {
        !frac.is_empty() && frac.len() <= 3 && frac.bytes().all(|b| b == b'0')
    } else {
        false
    }
}

/// Validates and normalizes a client-supplied `Accept-Encoding` header value.
///
/// Retains only encodings supported by both clients and the gateway's bounded
/// 401 DPoP challenge decoder (`gzip`, `deflate`, `br`, `identity`) with optional
/// RFC 9110 `q` weights, dropping unsupported codings, wildcards, and malformed
/// or oversized values.
pub fn sanitize_accept_encoding(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > MAX_ACCEPT_ENCODING_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
    {
        return None;
    }

    let mut accepted = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        if !matches!(coding.as_str(), "gzip" | "deflate" | "br" | "identity") {
            continue;
        }
        let mut q_param: Option<String> = None;
        let mut valid_params = true;
        for param in parts {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if q_param.is_none() && is_valid_qvalue(param) {
                q_param = Some(param.to_ascii_lowercase());
            } else {
                valid_params = false;
                break;
            }
        }
        if !valid_params {
            continue;
        }
        match q_param {
            Some(q) => accepted.push(format!("{coding};{q}")),
            None => accepted.push(coding),
        }
    }

    if accepted.is_empty() {
        None
    } else {
        Some(accepted.join(", "))
    }
}

pub fn filter_client_headers(client_headers: &HeaderMap, out_headers: &mut HeaderMap) {
    let mut raw_accept_encodings = Vec::new();
    for (name, value) in client_headers.iter() {
        let name_str = name.as_str();
        if name_str == "accept-encoding" {
            if let Ok(val_str) = value.to_str() {
                raw_accept_encodings.push(val_str);
            }
            continue;
        }
        if matches!(
            name_str,
            "accept"
                | "accept-language"
                | "content-type"
                | "atproto-accept-labelers"
                | "accept-signature"
                | "atproto-space-credential"
                | "atproto-space-audience"
                | "signature-input"
                | "signature"
                | "x-atproto-bsky-topics"
        ) {
            if name_str == "content-type" && out_headers.contains_key(CONTENT_TYPE) {
                continue;
            }
            if name_str == "x-atproto-bsky-topics" && value.len() > MAX_TOPICS_HEADER_LEN {
                continue;
            }
            out_headers.insert(name.clone(), value.clone());
        }
    }
    if !raw_accept_encodings.is_empty() {
        let joined = raw_accept_encodings.join(", ");
        if let Some(sanitized) = sanitize_accept_encoding(&joined) {
            if let Ok(val) = HeaderValue::from_str(&sanitized) {
                out_headers.insert(reqwest::header::ACCEPT_ENCODING, val);
            }
        }
    }
    if let Ok(Some(target)) = validated_atproto_proxy(client_headers) {
        if let Ok(value) = HeaderValue::from_str(&target) {
            out_headers.insert(
                reqwest::header::HeaderName::from_static("atproto-proxy"),
                value,
            );
        }
    }
}

/// Wraps a byte stream with cumulative size enforcement up to `max_bytes` and optional held semaphore permit.
/// Aborts the stream with an error if total transferred bytes exceed the limit.
pub fn bounded_byte_stream_with_accounting<S, E>(
    stream: S,
    max_bytes: usize,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    rate_limit: Option<Arc<crate::middleware::RateLimitState>>,
    session_id: Option<String>,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send + 'static
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    let total_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _permit = permit;
    Box::pin(stream.then(move |chunk_res| {
        let _ = &_permit;
        let total_bytes = total_bytes.clone();
        let rate_limit = rate_limit.clone();
        let session_id = session_id.clone();
        async move {
            match chunk_res {
                Ok(chunk) => {
                    let prev =
                        total_bytes.fetch_add(chunk.len(), std::sync::atomic::Ordering::Relaxed);
                    let current = prev + chunk.len();
                    if current > max_bytes {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("Response exceeded maximum allowed size of {max_bytes} bytes"),
                        ));
                    }
                    if let (Some(rl), Some(sess)) = (rate_limit, session_id) {
                        if let Err(retry_after) =
                            rl.check_and_record_bytes(&sess, chunk.len() as u64).await
                        {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!("Rate limit exceeded: retry after {retry_after}s"),
                            ));
                        }
                    }
                    Ok(chunk)
                }
                Err(e) => Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("Upstream stream error: {e}"),
                )),
            }
        }
    }))
}

/// Wraps a byte stream with cumulative size enforcement up to `max_bytes` and optional held semaphore permit.
/// Aborts the stream with an error if total transferred bytes exceed the limit.
pub fn bounded_byte_stream_with_permit<S, E>(
    stream: S,
    max_bytes: usize,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send + 'static
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    bounded_byte_stream_with_accounting(stream, max_bytes, permit, None, None)
}

/// Wraps a byte stream with cumulative size enforcement up to `max_bytes`.
/// Aborts the stream with an error if total transferred bytes exceed the limit.
pub fn bounded_byte_stream<S, E>(
    stream: S,
    max_bytes: usize,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Unpin + Send + 'static
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    bounded_byte_stream_with_permit(stream, max_bytes, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    #[test]
    fn test_filter_client_headers_strips_cookie_and_gateway_auth() {
        let mut client_headers = HeaderMap::new();
        client_headers.insert(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static(
                "catbird_session=550e8400-e29b-41d4-a716-446655440000; other=1",
            ),
        );
        client_headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer nest-secret-bearer"),
        );
        client_headers.insert(
            HeaderName::from_static("dpop"),
            HeaderValue::from_static("inbound-dpop-proof"),
        );
        client_headers.insert(
            HeaderName::from_static("host"),
            HeaderValue::from_static("nest.catbird.blue"),
        );
        client_headers.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("1234"),
        );
        client_headers.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("application/json"),
        );

        let mut out_headers = HeaderMap::new();
        out_headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("DPoP pds-access-token"),
        );

        filter_client_headers(&client_headers, &mut out_headers);

        assert!(!out_headers.contains_key("cookie"));
        assert_eq!(
            out_headers.get("authorization").unwrap(),
            "DPoP pds-access-token"
        );
        assert!(!out_headers.contains_key("dpop"));
        assert!(!out_headers.contains_key("host"));
        assert!(!out_headers.contains_key("content-length"));
        assert_eq!(out_headers.get("accept").unwrap(), "application/json");
    }

    #[test]
    fn test_filter_client_headers_positive_allowlist_drops_forwarded_and_sec_headers() {
        let mut client_headers = HeaderMap::new();
        client_headers.insert(
            HeaderName::from_static("forwarded"),
            HeaderValue::from_static("for=192.0.2.60;proto=http;by=203.0.113.43"),
        );
        client_headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("192.0.2.60, 203.0.113.43"),
        );
        client_headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("https"),
        );
        client_headers.insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        );
        client_headers.insert(
            HeaderName::from_static("sec-fetch-mode"),
            HeaderValue::from_static("cors"),
        );
        client_headers.insert(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("session=stolen; Secure"),
        );
        client_headers.insert(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static("nest=secret"),
        );
        client_headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer nest-secret"),
        );
        client_headers.insert(
            HeaderName::from_static("dpop"),
            HeaderValue::from_static("inbound-proof"),
        );
        client_headers.insert(
            HeaderName::from_static("x-custom-header"),
            HeaderValue::from_static("untrusted"),
        );

        // Allowlisted Spaces HTTP Message Signature request.
        let accept_signature = r#"mac=("atproto-space-commit";sf);keyid="did:key:ephemeral";tag="atproto-space-commit""#;
        let space_cred = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0cHJvdG8tc3BhY2UtY3JlZCsganMifQ.eyJzdWIiOiJkaWQ6cGxjOmFsaWNlIn0.c2ln";
        client_headers.insert(
            HeaderName::from_static("accept-signature"),
            HeaderValue::from_str(accept_signature).unwrap(),
        );
        client_headers.insert(
            HeaderName::from_static("atproto-space-credential"),
            HeaderValue::from_str(space_cred).unwrap(),
        );
        client_headers.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("application/json"),
        );
        client_headers.insert(
            HeaderName::from_static("accept-language"),
            HeaderValue::from_static("en-US,en;q=0.9"),
        );
        client_headers.insert(
            HeaderName::from_static("accept-encoding"),
            HeaderValue::from_static("gzip, deflate, br"),
        );
        client_headers.insert(
            HeaderName::from_static("atproto-proxy"),
            HeaderValue::from_static("did:web:api.bsky.chat#bsky_chat"),
        );
        client_headers.insert(
            HeaderName::from_static("atproto-accept-labelers"),
            HeaderValue::from_static("did:plc:ar7c404540u662fuut8jh7tr;redact"),
        );
        client_headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );

        let mut out_headers = HeaderMap::new();
        out_headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("DPoP pds-token"),
        );

        filter_client_headers(&client_headers, &mut out_headers);

        assert!(!out_headers.contains_key("forwarded"));
        assert!(!out_headers.contains_key("x-forwarded-for"));
        assert!(!out_headers.contains_key("x-forwarded-proto"));
        assert!(!out_headers.contains_key("sec-fetch-site"));
        assert!(!out_headers.contains_key("sec-fetch-mode"));
        assert!(!out_headers.contains_key("set-cookie"));
        assert!(!out_headers.contains_key("cookie"));
        assert!(!out_headers.contains_key("dpop"));
        assert!(!out_headers.contains_key("x-custom-header"));
        assert_eq!(out_headers.get("authorization").unwrap(), "DPoP pds-token");
        assert_eq!(
            out_headers.get("accept-signature").unwrap(),
            accept_signature
        );
        assert_eq!(
            out_headers.get("atproto-space-credential").unwrap(),
            space_cred
        );
        assert_eq!(out_headers.get("accept").unwrap(), "application/json");
        assert_eq!(
            out_headers.get("accept-language").unwrap(),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            out_headers.get("accept-encoding").unwrap(),
            "gzip, deflate, br"
        );
        assert_eq!(
            out_headers.get("atproto-proxy").unwrap(),
            "did:web:api.bsky.chat#bsky_chat"
        );
        assert_eq!(
            out_headers.get("atproto-accept-labelers").unwrap(),
            "did:plc:ar7c404540u662fuut8jh7tr;redact"
        );
        assert_eq!(out_headers.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn test_filter_client_headers_forwards_bounded_topics_header_only() {
        let mut client_headers = HeaderMap::new();
        client_headers.insert(
            HeaderName::from_static("x-atproto-bsky-topics"),
            HeaderValue::from_static("art,dev,music;2026-12-01T10:00:00.000Z"),
        );
        client_headers.insert(
            HeaderName::from_static("x-bsky-topics"),
            HeaderValue::from_static("legacy"),
        );
        client_headers.insert(
            HeaderName::from_static("x-atproto-bsky-geo-ip"),
            HeaderValue::from_static("203.0.113.7"),
        );
        let mut out_headers = HeaderMap::new();
        filter_client_headers(&client_headers, &mut out_headers);
        assert_eq!(
            out_headers.get("x-atproto-bsky-topics").unwrap(),
            "art,dev,music;2026-12-01T10:00:00.000Z"
        );
        assert!(!out_headers.contains_key("x-bsky-topics"));
        assert!(!out_headers.contains_key("x-atproto-bsky-geo-ip"));

        let mut oversized = HeaderMap::new();
        oversized.insert(
            HeaderName::from_static("x-atproto-bsky-topics"),
            HeaderValue::from_str(&"a,".repeat(MAX_TOPICS_HEADER_LEN)).unwrap(),
        );
        let mut out_headers = HeaderMap::new();
        filter_client_headers(&oversized, &mut out_headers);
        assert!(!out_headers.contains_key("x-atproto-bsky-topics"));
    }

    #[test]
    fn test_filter_client_headers_drops_invalid_or_untrusted_atproto_proxy() {
        let invalid_values = [
            "did:web:evil.example#svc",
            "did:web:api.bsky.app",
            "did:plc:short#bsky_appview",
            "did:plc:INVALIDUPPERCASE23456723#bsky_appview",
            "did:web:localhost#bsky_appview",
            "did:web:evil.example/../../etc#bsky_appview",
            "did:web:api.bsky.app#bsky_appview#extra",
        ];

        for bad in invalid_values {
            let mut client_headers = HeaderMap::new();
            client_headers.insert(
                HeaderName::from_static("atproto-proxy"),
                HeaderValue::from_str(bad).unwrap(),
            );
            let mut out_headers = HeaderMap::new();
            filter_client_headers(&client_headers, &mut out_headers);
            assert!(
                !out_headers.contains_key("atproto-proxy"),
                "Invalid/untrusted atproto-proxy header '{}' must be dropped",
                bad
            );
        }

        let valid_values = [
            "did:web:api.bsky.app#bsky_appview",
            "did:web:api.bsky.chat#bsky_chat",
            "did:plc:z72i7hdynmk6r22z27h6tvur#atproto_labeler",
            "did:web:circles.catbird.blue#atproto_circles",
        ];
        for good in valid_values {
            let mut client_headers = HeaderMap::new();
            client_headers.insert(
                HeaderName::from_static("atproto-proxy"),
                HeaderValue::from_str(good).unwrap(),
            );
            let mut out_headers = HeaderMap::new();
            filter_client_headers(&client_headers, &mut out_headers);
            assert_eq!(
                out_headers.get("atproto-proxy").unwrap(),
                good,
                "Valid allowlisted atproto-proxy header '{}' must pass",
                good
            );
        }
    }

    #[tokio::test]
    async fn test_bounded_byte_stream_enforces_limit() {
        let chunks = vec![
            Ok::<_, String>(bytes::Bytes::from(vec![0u8; 100])),
            Ok(bytes::Bytes::from(vec![0u8; 100])),
            Ok(bytes::Bytes::from(vec![0u8; 100])),
        ];
        let input_stream = stream::iter(chunks);
        let mut bounded = bounded_byte_stream(input_stream, 250);

        let first = bounded.next().await.unwrap();
        assert!(first.is_ok());
        assert_eq!(first.unwrap().len(), 100);

        let second = bounded.next().await.unwrap();
        assert!(second.is_ok());
        assert_eq!(second.unwrap().len(), 100);

        // Third chunk exceeds 250 bytes total limit (300 > 250)
        let third = bounded.next().await.unwrap();
        assert!(third.is_err());
        let err_msg = third.unwrap_err().to_string();
        assert!(err_msg.contains("Response exceeded maximum allowed size"));
    }

    #[tokio::test]
    async fn test_bounded_byte_stream_with_permit_releases_semaphore() {
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();
        assert_eq!(sem.available_permits(), 0);

        let chunks = vec![Ok::<_, String>(bytes::Bytes::from(vec![0u8; 100]))];
        let input_stream = stream::iter(chunks);
        let mut bounded = bounded_byte_stream_with_permit(input_stream, 250, Some(permit));

        let chunk = bounded.next().await.unwrap();
        assert!(chunk.is_ok());

        drop(bounded);
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    async fn test_byte_rate_limiter_enforces_budget() {
        use crate::middleware::{ByteRateLimitConfig, ByteRateLimiter};
        use std::time::Duration;

        let limiter = ByteRateLimiter::new();
        let config = ByteRateLimitConfig {
            max_bytes: 500,
            window: Duration::from_secs(60),
        };

        // First 300 bytes ok
        assert!(limiter
            .check_and_record("sess_1", 300, &config)
            .await
            .is_ok());
        // Next 150 bytes ok (450 total <= 500)
        assert!(limiter
            .check_and_record("sess_1", 150, &config)
            .await
            .is_ok());
        // Next 100 bytes exceeds budget (550 > 500)
        let err = limiter
            .check_and_record("sess_1", 100, &config)
            .await
            .unwrap_err();
        assert!(err >= 1);

        // Independent session has its own budget
        assert!(limiter
            .check_and_record("sess_2", 400, &config)
            .await
            .is_ok());
    }
    #[tokio::test]
    async fn test_bounded_byte_stream_with_accounting_enforces_session_and_global_rate_limits() {
        use crate::middleware::{ByteRateLimitConfig, RateLimitConfig, RateLimitState};
        use std::time::Duration;

        let rl = Arc::new(RateLimitState {
            session_limiter: Arc::new(crate::middleware::RateLimiter::new()),
            ip_limiter: Arc::new(crate::middleware::RateLimiter::new()),
            session_byte_limiter: Arc::new(crate::middleware::ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(crate::middleware::ByteRateLimiter::new()),
            session_config: RateLimitConfig::default(),
            ip_config: RateLimitConfig::default(),
            session_byte_config: ByteRateLimitConfig {
                max_bytes: 250, // 250 bytes session limit
                window: Duration::from_secs(60),
            },
            global_byte_config: ByteRateLimitConfig {
                max_bytes: 1000,
                window: Duration::from_secs(60),
            },
            trusted_proxies: Vec::new(),
        });

        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();

        let chunks = vec![
            Ok::<_, String>(bytes::Bytes::from(vec![0u8; 100])),
            Ok(bytes::Bytes::from(vec![0u8; 100])),
            Ok(bytes::Bytes::from(vec![0u8; 100])), // 300 total > 250 session limit
        ];
        let input_stream = stream::iter(chunks);
        let mut bounded = bounded_byte_stream_with_accounting(
            input_stream,
            1000,
            Some(permit),
            Some(rl.clone()),
            Some("session_abc".to_string()),
        );

        let first = bounded.next().await.unwrap();
        assert!(first.is_ok());
        assert_eq!(first.unwrap().len(), 100);

        let second = bounded.next().await.unwrap();
        assert!(second.is_ok());
        assert_eq!(second.unwrap().len(), 100);

        // Third chunk exceeds 250 byte rate limit budget
        let third = bounded.next().await.unwrap();
        assert!(third.is_err());
        let err = third.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("Rate limit exceeded"));

        // Drop stream releases semaphore permit
        drop(bounded);
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_proxy_request_with_limit_bounds_dpop_challenge_and_tracks_cumulative_bytes() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        let error_body = serde_json::json!({
            "error": "use_dpop_nonce",
            "message": "Use DPoP nonce"
        });
        let error_body_bytes = serde_json::to_vec(&error_body).unwrap();
        let error_len = error_body_bytes.len();

        let success_body = serde_json::json!({
            "convos": []
        });
        let success_body_bytes = serde_json::to_vec(&success_body).unwrap();
        let success_len = success_body_bytes.len();

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.listConvos"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("dpop-nonce", "fresh-nonce-test-123")
                    .set_body_json(error_body),
            )
            .up_to_n_times(1)
            .mount(&pds)
            .await;

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.listConvos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(success_body))
            .mount(&pds)
            .await;

        let config = crate::config::AppConfig::test_default();
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str())
            .unwrap_or_else(|_| redis::Client::open("redis://localhost").unwrap());
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .expect("REDIS_URL connection must succeed when test is executed");

        let state = Arc::new(crate::config::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            raw_http_client: crate::services::build_hardened_raw_http_client()
                .expect("hardened raw client"),
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = crate::models::CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:test_dpop_challenge_user".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = AtProtoClient::new(state.clone());
        let response = client
            .proxy_request_with_limit(
                &session,
                reqwest::Method::GET,
                "/xrpc/chat.bsky.convo.listConvos",
                None,
                None,
                None,
                None,
                "test_dpop_req",
                Some(&dpop_data),
                10000,
            )
            .await
            .unwrap();

        assert_eq!(response.status(), 200);
        let total_transferred = response.bytes_transferred();
        assert_eq!(
            total_transferred,
            error_len + success_len,
            "ProxyResponse bytes_transferred must be cumulative across 401 challenge and retry attempt"
        );
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_proxy_request_with_limit_rejects_when_dpop_challenge_exceeds_budget() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        let large_error_body = serde_json::json!({
            "error": "use_dpop_nonce",
            "padding": "a".repeat(400)
        });

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.listConvos"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("dpop-nonce", "fresh-nonce-test-456")
                    .set_body_json(large_error_body),
            )
            .mount(&pds)
            .await;

        let config = crate::config::AppConfig::test_default();
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str())
            .unwrap_or_else(|_| redis::Client::open("redis://localhost").unwrap());
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .expect("REDIS_URL connection must succeed when test is executed");

        let state = Arc::new(crate::config::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            raw_http_client: crate::services::build_hardened_raw_http_client()
                .expect("hardened raw client"),
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = crate::models::CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:test_dpop_budget_user".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = AtProtoClient::new(state.clone());
        // Limit is only 200 bytes, while the 401 challenge body is > 400 bytes.
        // Bounding by min(max_bytes, STREAM_THRESHOLD) must abort with ResponseTooLarge before buffering 1MB.
        let res = client
            .proxy_request_with_limit(
                &session,
                reqwest::Method::GET,
                "/xrpc/chat.bsky.convo.listConvos",
                None,
                None,
                None,
                None,
                "test_dpop_req_exceeded",
                Some(&dpop_data),
                200,
            )
            .await;

        assert!(res.is_err());
        match res.unwrap_err() {
            AppError::ResponseTooLarge(msg) => {
                assert!(
                    msg.contains("exceeded maximum size")
                        || msg.contains("exceeds maximum allowed")
                );
            }
            other => panic!("Expected ResponseTooLarge, got {:?}", other),
        }
    }
}

#[cfg(test)]
mod url_logging_tests {
    use super::sanitize_url_for_logging;

    #[test]
    fn strips_query_and_fragment() {
        assert_eq!(
            sanitize_url_for_logging("https://pds.example/xrpc/a.b?actor=did:plc:x&q=s"),
            "https://pds.example/xrpc/a.b"
        );
        assert_eq!(
            sanitize_url_for_logging("https://catbird.blue/oauth/callback#session_id=secret"),
            "https://catbird.blue/oauth/callback"
        );
        assert_eq!(
            sanitize_url_for_logging("https://x.example/p"),
            "https://x.example/p"
        );
    }
}

#[cfg(test)]
mod passthrough_tests {
    use super::*;
    use chrono::Utc;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Starts a minimal in-process Redis RESP responder so tests that only need
    /// an `AppState` (without touching Redis) can run without an external daemon.
    async fn fake_redis_connection_manager() -> redis::aio::ConnectionManager {
        use tokio::io::AsyncBufReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (reader, mut writer) = socket.into_split();
                    let mut buf_reader = tokio::io::BufReader::new(reader);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match buf_reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let trimmed = line.trim();
                                if let Some(rest) = trimmed.strip_prefix('*') {
                                    let count: usize = rest.parse().unwrap_or(0);
                                    let mut cmd_name = String::new();
                                    for i in 0..count {
                                        let mut len_line = String::new();
                                        if buf_reader.read_line(&mut len_line).await.unwrap_or(0)
                                            == 0
                                        {
                                            return;
                                        }
                                        let mut arg_line = String::new();
                                        if buf_reader.read_line(&mut arg_line).await.unwrap_or(0)
                                            == 0
                                        {
                                            return;
                                        }
                                        if i == 0 {
                                            cmd_name = arg_line.trim().to_ascii_uppercase();
                                        }
                                    }
                                    let reply: &[u8] = if cmd_name == "PING" {
                                        b"+PONG\r\n"
                                    } else {
                                        b"+OK\r\n"
                                    };
                                    if writer.write_all(reply).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        let client = redis::Client::open(format!("redis://{addr}")).unwrap();
        redis::aio::ConnectionManager::new(client).await.unwrap()
    }

    async fn build_test_state(
        active_permits: usize,
        xrpc_permits: usize,
    ) -> Arc<crate::config::AppState> {
        let mut config = crate::config::AppConfig::test_default();
        config.server.max_active_streams = active_permits;
        config.server.max_xrpc_streams = xrpc_permits;
        let redis = fake_redis_connection_manager().await;
        Arc::new(crate::config::AppState {
            config: Arc::new(config),
            http_client: crate::services::build_hardened_http_client().unwrap(),
            raw_http_client: crate::services::build_hardened_raw_http_client().unwrap(),
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(active_permits)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(xrpc_permits)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        })
    }

    fn test_session_and_dpop(
        pds_url: String,
    ) -> (CatbirdSession, crate::middleware::SessionDpopData) {
        let session = CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
            handle: "alice.test".to_string(),
            pds_url,
            access_token: "mock-access-token".to_string(),
            refresh_token: "mock-refresh-token".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
        };
        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };
        (session, dpop_data)
    }

    fn gzip_bytes(input: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    fn brotli_bytes(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut reader = std::io::Cursor::new(input);
        brotli::BrotliCompress(
            &mut reader,
            &mut out,
            &brotli::enc::BrotliEncoderParams::default(),
        )
        .unwrap();
        out
    }

    #[test]
    fn test_sanitize_accept_encoding_validates_and_filters() {
        assert_eq!(
            sanitize_accept_encoding("gzip, deflate, br"),
            Some("gzip, deflate, br".to_string())
        );
        assert_eq!(
            sanitize_accept_encoding("BR;q=1.0, gzip;q=0.8, zstd, *;q=0.1"),
            Some("br;q=1.0, gzip;q=0.8".to_string())
        );
        assert_eq!(sanitize_accept_encoding("zstd, compress"), None);
        assert_eq!(sanitize_accept_encoding("gzip;q=1.5"), None);
        assert_eq!(sanitize_accept_encoding(""), None);
        assert_eq!(
            sanitize_accept_encoding(&"gzip, ".repeat(40)),
            None,
            "oversized Accept-Encoding must be dropped"
        );

        let mut client_headers = HeaderMap::new();
        client_headers.insert(
            HeaderName::from_static("accept-encoding"),
            HeaderValue::from_static("zstd, br;q=1.0, gzip;q=0.5"),
        );
        let mut out_headers = HeaderMap::new();
        filter_client_headers(&client_headers, &mut out_headers);
        assert_eq!(
            out_headers.get("accept-encoding").unwrap(),
            "br;q=1.0, gzip;q=0.5"
        );
    }

    #[tokio::test]
    async fn test_passthrough_streams_gzip_and_brotli_json_with_content_encoding_intact() {
        let pds = MockServer::start().await;
        let payload = serde_json::to_vec(&serde_json::json!({
            "feed": [{"post": {"uri": "at://did:plc:abc/app.bsky.feed.post/1"}}],
            "cursor": "next-page"
        }))
        .unwrap();
        let gz_payload = gzip_bytes(&payload);
        let br_payload = brotli_bytes(&payload);

        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getTimeline"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(gz_payload.clone()),
            )
            .mount(&pds)
            .await;

        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("content-encoding", "br")
                    .set_body_bytes(br_payload.clone()),
            )
            .mount(&pds)
            .await;

        let state = build_test_state(0, 8).await;
        let (session, dpop_data) = test_session_and_dpop(pds.uri());

        // 1. Gzip JSON via proxy_xrpc streams without gateway decompression
        let mut gz_headers = HeaderMap::new();
        gz_headers.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        let gz_resp = crate::handlers::atproto::proxy_xrpc(
            axum::extract::State(state.clone()),
            axum::Extension(session.clone()),
            None,
            Some(axum::Extension(dpop_data.clone())),
            axum::http::Method::GET,
            axum::extract::Path("app.bsky.feed.getTimeline".to_string()),
            axum::extract::RawQuery(None),
            gz_headers,
            axum::body::Body::empty(),
        )
        .await
        .expect("gzip pass-through must succeed even when active_stream_semaphore is 0");
        assert_eq!(gz_resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            gz_resp
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            gz_resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(gz_payload.len().to_string().as_str())
        );
        let gz_wire = axum::body::to_bytes(gz_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(gz_wire.as_ref(), gz_payload.as_slice());

        // 2. Brotli JSON via proxy_xrpc streams without gateway decompression
        let mut br_headers = HeaderMap::new();
        br_headers.insert("accept-encoding", HeaderValue::from_static("br, gzip"));
        let br_resp = crate::handlers::atproto::proxy_xrpc(
            axum::extract::State(state.clone()),
            axum::Extension(session),
            None,
            Some(axum::Extension(dpop_data)),
            axum::http::Method::GET,
            axum::extract::Path("app.bsky.feed.getAuthorFeed".to_string()),
            axum::extract::RawQuery(None),
            br_headers,
            axum::body::Body::empty(),
        )
        .await
        .expect("brotli pass-through must succeed");
        assert_eq!(br_resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            br_resp
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("br")
        );
        let br_wire = axum::body::to_bytes(br_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(br_wire.as_ref(), br_payload.as_slice());

        // Verify upstream PDS received the client's validated Accept-Encoding headers
        let received = pds.received_requests().await.unwrap();
        assert_eq!(received.len(), 2);
        assert_eq!(
            received[0]
                .headers
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip, br")
        );
        assert_eq!(
            received[1]
                .headers
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("br, gzip")
        );

        // Permits are returned once streams finish
        assert_eq!(state.xrpc_stream_semaphore.available_permits(), 8);
    }

    #[tokio::test]
    async fn test_passthrough_compressed_401_use_dpop_nonce_retries_once_and_streams_200() {
        for (encoding, compress) in [
            ("gzip", gzip_bytes as fn(&[u8]) -> Vec<u8>),
            ("br", brotli_bytes as fn(&[u8]) -> Vec<u8>),
        ] {
            let pds = MockServer::start().await;
            let challenge_json = serde_json::to_vec(&serde_json::json!({
                "error": "use_dpop_nonce",
                "message": "Authorization server requires nonce in DPoP proof"
            }))
            .unwrap();
            let compressed_challenge = compress(&challenge_json);

            let ok_json = serde_json::to_vec(&serde_json::json!({
                "feed": [{"id": 1}]
            }))
            .unwrap();
            let compressed_ok = compress(&ok_json);

            Mock::given(method("GET"))
                .and(path("/xrpc/app.bsky.feed.getTimeline"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("dpop-nonce", format!("nonce-for-{encoding}"))
                        .insert_header("content-type", "application/json")
                        .insert_header("content-encoding", encoding)
                        .set_body_bytes(compressed_challenge.clone()),
                )
                .up_to_n_times(1)
                .expect(1)
                .mount(&pds)
                .await;

            Mock::given(method("GET"))
                .and(path("/xrpc/app.bsky.feed.getTimeline"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/json")
                        .insert_header("content-encoding", encoding)
                        .set_body_bytes(compressed_ok.clone()),
                )
                .expect(1)
                .mount(&pds)
                .await;

            // Even with only 1 XRPC permit and 0 background permits, 401 retry must not deadlock
            let state = build_test_state(0, 1).await;
            let (session, dpop_data) = test_session_and_dpop(pds.uri());

            let mut req_headers = HeaderMap::new();
            req_headers.insert("accept-encoding", HeaderValue::from_str(encoding).unwrap());

            let client = AtProtoClient::new(state.clone());
            let proxy_resp = client
                .proxy_request_passthrough(
                    &session,
                    reqwest::Method::GET,
                    "/xrpc/app.bsky.feed.getTimeline",
                    None,
                    None,
                    None,
                    Some(&req_headers),
                    "req-dpop-compressed",
                    Some(&dpop_data),
                )
                .await
                .expect("compressed 401 use_dpop_nonce must retry and succeed");

            assert_eq!(proxy_resp.status(), 200);
            assert_eq!(
                proxy_resp.bytes_transferred(),
                compressed_challenge.len(),
                "bytes_transferred must include 401 challenge wire bytes"
            );
            match proxy_resp {
                ProxyResponse::Streaming {
                    headers,
                    body,
                    permit,
                    ..
                } => {
                    assert_eq!(
                        headers
                            .get("content-encoding")
                            .and_then(|v| v.to_str().ok()),
                        Some(encoding)
                    );
                    let wire = body.bytes().await.unwrap();
                    assert_eq!(wire.as_ref(), compressed_ok.as_slice());
                    drop(permit);
                }
                ProxyResponse::Buffered { .. } => {
                    panic!("retried 200 pass-through response must be Streaming, not Buffered");
                }
            }
            assert_eq!(state.xrpc_stream_semaphore.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn test_passthrough_enforces_max_bytes_on_wire_stream_and_isolates_pools() {
        let pds = MockServer::start().await;
        let wire_payload = vec![b'x'; 2048];

        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getTimeline"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_bytes(wire_payload.clone()),
            )
            .mount(&pds)
            .await;

        let state = build_test_state(0, 2).await;
        let (session, dpop_data) = test_session_and_dpop(pds.uri());
        let client = AtProtoClient::new(state.clone());

        // 1. Response exceeding max_bytes via Content-Length is rejected immediately
        let err = client
            .proxy_request_passthrough_with_limit(
                &session,
                reqwest::Method::GET,
                "/xrpc/app.bsky.feed.getTimeline",
                None,
                None,
                None,
                None,
                "req-too-large",
                Some(&dpop_data),
                1024,
            )
            .await
            .expect_err("wire payload exceeding max_bytes must be rejected");
        assert!(matches!(err, AppError::ResponseTooLarge(_)));

        // 2. Mid-stream enforcement via bounded_byte_stream_with_accounting terminates before exceeding limit
        let resp = client
            .proxy_request_passthrough_with_limit(
                &session,
                reqwest::Method::GET,
                "/xrpc/app.bsky.feed.getTimeline",
                None,
                None,
                None,
                None,
                "req-stream-cap",
                Some(&dpop_data),
                4096,
            )
            .await
            .unwrap();
        match resp {
            ProxyResponse::Streaming {
                body,
                permit,
                rate_limit,
                session_id,
                ..
            } => {
                let mut stream = bounded_byte_stream_with_accounting(
                    body.bytes_stream(),
                    1024,
                    permit,
                    rate_limit,
                    session_id,
                );
                let mut saw_size_error = false;
                let mut total_ok_bytes = 0usize;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(chunk) => total_ok_bytes += chunk.len(),
                        Err(e) => {
                            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
                            saw_size_error = true;
                            break;
                        }
                    }
                }
                assert!(
                    saw_size_error,
                    "stream must terminate when wire bytes exceed max_bytes"
                );
                assert!(
                    total_ok_bytes <= 1024,
                    "stream must never yield more than max_bytes wire bytes"
                );
            }
            ProxyResponse::Buffered { .. } => panic!("expected Streaming response"),
        }

        // 3. Exhausting xrpc_stream_semaphore returns 429 even when active_stream_semaphore has permits
        let exhausted_xrpc_state = build_test_state(64, 0).await;
        let exhausted_client = AtProtoClient::new(exhausted_xrpc_state);
        let rate_err = exhausted_client
            .proxy_request_passthrough(
                &session,
                reqwest::Method::GET,
                "/xrpc/app.bsky.feed.getTimeline",
                None,
                None,
                None,
                None,
                "req-xrpc-exhausted",
                Some(&dpop_data),
            )
            .await
            .expect_err("exhausted xrpc_stream_semaphore must fail closed with 429");
        assert!(matches!(rate_err, AppError::RateLimitExceeded { .. }));
    }
}
