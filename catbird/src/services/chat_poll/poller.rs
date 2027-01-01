//! Chat poller — polls `chat.bsky.convo.getLog` for each claimed account,
//! processes new-message events, and enqueues push notifications.

use anyhow::{anyhow, Result};
use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value;
use sqlx::{Pool, Postgres};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::config::AppState;
use crate::services::push::{is_auth_revocation_error, resolve_background_session};

/// Maximum number of log entries to process per prime pass page.
pub const MAX_PRIME_LOGS_PER_PAGE: usize = 1000;

enum PrimeStepResult {
    Superseded,
    LocalBudgetExhausted,
    PdsRateLimited {
        retry_after: u64,
        scope: RateLimitScope,
    },
    Non200 {
        status: u16,
        body: Vec<u8>,
    },
    Success {
        next_nonce: Option<String>,
        new_cursor: String,
        page_done: bool,
    },
}
use super::rate_budget::{
    classify_429_scope, now_epoch_secs, resolve_retry_after_secs, PdsRateBudget, RateLimitHeaders,
    RateLimitScope,
};
use super::scheduler::ChatPollScheduler;
use super::types::{
    compute_poll_tier, tier_interval_secs, ChatPollRow, ChatPushEvent, GetLogResponse, LogEntry,
    TIER_COLD,
};

/// Outcome of a single getLog page fetch operation.
#[derive(Debug, PartialEq, Eq)]
pub enum FetchLogOutcome {
    /// Successful fetch with HTTP status, response body bytes, and optional next DPoP nonce.
    Success {
        status: u16,
        body: Vec<u8>,
        next_nonce: Option<String>,
    },
    /// Upstream PDS or chat service returned HTTP 429 with resolved retry-after and scope.
    PdsRateLimited {
        retry_after: u64,
        scope: RateLimitScope,
        next_nonce: Option<String>,
    },
    /// Local/Nest rate budget permit could not be acquired for this PDS host.
    LocalBudgetExhausted,
}

/// Maximum execution time allowed for the prime pass loop before yielding.
pub const MAX_PRIME_PASS_DURATION: Duration = Duration::from_secs(15);

/// Polls a single account's chat log and returns new messages that need push notifications.
pub async fn poll_account(
    state: &Arc<AppState>,
    db_pool: &Pool<Postgres>,
    scheduler: &ChatPollScheduler,
    rate_budget: &PdsRateBudget,
    row: &ChatPollRow,
) -> Result<()> {
    if scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await?
    {
        tracing::warn!(did = %row.account_did, "Chat cursor held for catch-up review; history retained");
        return Ok(());
    }

    // Resolve session + DPoP data for this account and capture auth_generation before network.
    // Accounts that logged out, had auth revoked, or never registered a push account can
    // still have an orphaned `chat_poll_state` row; unenroll them atomically instead of
    // spinning with a WARN every 30s.
    let Some((session_id, pds_url, auth_generation)) =
        lookup_push_account(db_pool, &row.account_did).await?
    else {
        let unenrolled = scheduler
            .unenroll_account_if_no_active_push_account(&row.account_did)
            .await?;
        tracing::debug!(
            did = %row.account_did,
            unenrolled,
            "Skipping chat poll: no active push account for DID"
        );
        return Ok(());
    };
    let (session, dpop) = match resolve_background_session(
        state,
        &row.account_did,
        &session_id,
        &pds_url,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) if is_auth_revocation_error(&err) => {
            let unenrolled = scheduler
                .unenroll_account_if_auth_generation(&row.account_did, auth_generation)
                .await?;
            tracing::info!(
                did = %row.account_did,
                unenrolled,
                "Chat poll authentication failed; unenrollment fenced to captured session generation"
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    poll_account_with_session(
        state,
        db_pool,
        scheduler,
        rate_budget,
        row,
        &session,
        &dpop,
        &session_id,
        auth_generation,
        std::time::Instant::now(),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Poll step threads scheduler, rate budget, session, DPoP, and fencing state"
)]
pub(crate) async fn poll_account_with_session(
    state: &Arc<AppState>,
    db_pool: &Pool<Postgres>,
    scheduler: &ChatPollScheduler,
    rate_budget: &PdsRateBudget,
    row: &ChatPollRow,
    session: &crate::models::CatbirdSession,
    dpop: &crate::middleware::SessionDpopData,
    _session_id: &str,
    auth_generation: i64,
    prime_start: std::time::Instant,
) -> Result<()> {
    if scheduler
        .hold_if_catch_up_required(&row.account_did)
        .await?
    {
        return Ok(());
    }

    // Fetches update the per-origin cache on each DPoP challenge or response.
    // A migrated grant can seed the first request after a restart.
    let mut dpop_nonce = crate::services::DpopNonceCache::origin_key(&session.pds_url)
        .and_then(|origin| state.dpop_nonce_cache.get(&origin))
        .or_else(|| (!dpop.dpop_host_nonce.is_empty()).then(|| dpop.dpop_host_nonce.clone()));

    // PRIME PASS: first poll for this account. Fast-forward the cursor to
    // "now" WITHOUT notifying — enrolling must never replay backlog.
    if row.primed_at.is_none() {
        let mut cursor: Option<String> = row.chat_cursor.clone();
        let mut done = false;

        for _page in 0..100 {
            let elapsed = prime_start.elapsed();
            if elapsed >= MAX_PRIME_PASS_DURATION {
                tracing::debug!(
                    did = %row.account_did,
                    elapsed = ?elapsed,
                    "Prime pass time slice elapsed; yielding to reschedule without blocking later DIDs"
                );
                scheduler
                    .reschedule_fenced(&row.account_did, 5, auth_generation)
                    .await?;
                return Ok(());
            }

            let remaining_time = MAX_PRIME_PASS_DURATION - elapsed;

            let page_fut = async {
                let outcome = fetch_log_page(
                    state,
                    session,
                    dpop,
                    cursor.as_deref(),
                    dpop_nonce.as_deref(),
                    rate_budget,
                    &row.pds_host,
                )
                .await?;

                let res: Result<PrimeStepResult> = match outcome {
                    FetchLogOutcome::LocalBudgetExhausted => {
                        Ok(PrimeStepResult::LocalBudgetExhausted)
                    }
                    FetchLogOutcome::PdsRateLimited {
                        retry_after, scope, ..
                    } => Ok(PrimeStepResult::PdsRateLimited { retry_after, scope }),
                    FetchLogOutcome::Success {
                        status,
                        body,
                        next_nonce,
                    } => {
                        if status != 200 {
                            return Ok(PrimeStepResult::Non200 { status, body });
                        }

                        let page: GetLogResponse = serde_json::from_slice(&body)?;

                        validate_log_page(&page)?;
                        let mut dirty: HashMap<String, String> = HashMap::new();
                        for entry in &page.logs {
                            match entry {
                                LogEntry::CreateMessage(event) => {
                                    raise_watermark(&mut dirty, &event.convo_id, &event.rev);
                                }
                                LogEntry::ReadMessage(event)
                                | LogEntry::MuteConvo(event)
                                | LogEntry::UnmuteConvo(event) => {
                                    raise_watermark(&mut dirty, &event.convo_id, &event.rev);
                                }
                                _ => {}
                            }
                        }

                        let log_mutes = batch_mute_changes(&page.logs);
                        let page_done =
                            page.logs.is_empty() || Some(&page.cursor) == cursor.as_ref();
                        let new_cursor = if page.cursor.is_empty() {
                            cursor.clone().unwrap_or_default()
                        } else {
                            page.cursor
                        };
                        if !persist_prime_page(
                            db_pool,
                            row,
                            cursor.as_deref(),
                            &new_cursor,
                            &dirty,
                            page_done,
                            auth_generation,
                            &log_mutes,
                        )
                        .await?
                        {
                            return Ok(PrimeStepResult::Superseded);
                        }

                        Ok(PrimeStepResult::Success {
                            next_nonce,
                            new_cursor,
                            page_done,
                        })
                    }
                };
                res
            };

            let step = match tokio::time::timeout(remaining_time, page_fut).await {
                Ok(res) => res?,
                Err(_) => {
                    tracing::debug!(
                        did = %row.account_did,
                        elapsed = ?prime_start.elapsed(),
                        "Prime pass timed out against remaining time slice; yielding to reschedule"
                    );
                    scheduler
                        .reschedule_fenced(&row.account_did, 5, auth_generation)
                        .await?;
                    return Ok(());
                }
            };

            match step {
                PrimeStepResult::Superseded => return Ok(()),
                PrimeStepResult::LocalBudgetExhausted => {
                    tracing::debug!(
                        did = %row.account_did,
                        pds = %row.pds_host,
                        "Prime pass paused: local PDS rate budget exhausted"
                    );
                    scheduler
                        .reschedule_fenced(&row.account_did, 10, auth_generation)
                        .await?;
                    return Ok(());
                }
                PrimeStepResult::PdsRateLimited { retry_after, scope } => {
                    match scope {
                        RateLimitScope::PdsHost => {
                            crate::metrics::record_chat_poll_request("pds_429");
                            tracing::warn!(
                                did = %row.account_did,
                                pds = %row.pds_host,
                                retry_after = retry_after,
                                "Prime pass got PDS-scoped 429; backing off PDS host"
                            );
                            rate_budget
                                .backoff_host(&row.pds_host, Duration::from_secs(retry_after));
                            scheduler
                                .backoff_pds_host(&row.pds_host, retry_after as i64)
                                .await?;
                        }
                        RateLimitScope::AccountOnly => {
                            crate::metrics::record_chat_poll_request("account_429");
                            tracing::warn!(
                                did = %row.account_did,
                                pds = %row.pds_host,
                                retry_after = retry_after,
                                "Prime pass got account-scoped 429 (PDS quota remaining); backing off account only"
                            );
                            scheduler
                                .backoff_account_fenced(
                                    &row.account_did,
                                    retry_after as i64,
                                    auth_generation,
                                )
                                .await?;
                        }
                    }
                    return Ok(());
                }
                PrimeStepResult::Non200 { status, body } => {
                    tracing::warn!(
                        did = %row.account_did,
                        status,
                        error_code = ?xrpc_error_code(&body),
                        body_bytes = body.len(),
                        "Prime pass got non-200; will resume next cycle"
                    );
                    scheduler
                        .reschedule_fenced(&row.account_did, 120, auth_generation)
                        .await?;
                    return Ok(());
                }
                PrimeStepResult::Success {
                    next_nonce,
                    new_cursor,
                    page_done,
                } => {
                    dpop_nonce = next_nonce;

                    cursor = (!new_cursor.is_empty()).then_some(new_cursor);
                    if page_done {
                        done = true;
                        break;
                    }
                }
            }
        }
        if done {
            tracing::info!(did = %row.account_did, "Chat poll primed (cursor fast-forwarded, watermarks seeded, no notifications)");
        }
        // If the page cap was exhausted without finishing, progress (cursor
        // + watermarks) is already persisted per-page above; the next claim
        // resumes from `row.chat_cursor` since `primed_at` is still NULL.

        return Ok(());
    }

    // Reuse the bounded complete listConvos snapshot before a reset account's
    // first alerting poll. Priming above stays silent; do not wait 600 seconds
    // for the periodic sync or treat an unsynced empty table as authoritative.
    if scheduler
        .needs_initial_mute_sync(&row.account_did, auth_generation)
        .await?
    {
        super::mute_sync::sync_mutes_for_account(state, db_pool, scheduler, &row.account_did)
            .await?;
        if scheduler
            .needs_initial_mute_sync(&row.account_did, auth_generation)
            .await?
        {
            anyhow::bail!("Chat bootstrap mute snapshot remains unverified");
        }
    }

    let poll_started = std::time::Instant::now();
    let outcome = fetch_log_page(
        state,
        session,
        dpop,
        row.chat_cursor.as_deref(),
        dpop_nonce.as_deref(),
        rate_budget,
        &row.pds_host,
    )
    .await?;
    crate::metrics::record_chat_poll_duration(poll_started.elapsed().as_secs_f64());

    let (status, body) = match outcome {
        FetchLogOutcome::LocalBudgetExhausted => {
            crate::metrics::record_chat_poll_request("local_budget");
            tracing::debug!(
                did = %row.account_did,
                pds = %row.pds_host,
                "Chat poll skipped: local PDS rate budget exhausted"
            );
            scheduler
                .reschedule_fenced(&row.account_did, 5, auth_generation)
                .await?;
            return Ok(());
        }
        FetchLogOutcome::PdsRateLimited {
            retry_after, scope, ..
        } => {
            match scope {
                RateLimitScope::PdsHost => {
                    crate::metrics::record_chat_poll_request("pds_429");
                    tracing::warn!(
                        did = %row.account_did,
                        pds = %row.pds_host,
                        retry_after = retry_after,
                        "Chat poll got PDS-scoped 429; backing off PDS host"
                    );
                    rate_budget.backoff_host(&row.pds_host, Duration::from_secs(retry_after));
                    scheduler
                        .backoff_pds_host(&row.pds_host, retry_after as i64)
                        .await?;
                }
                RateLimitScope::AccountOnly => {
                    crate::metrics::record_chat_poll_request("account_429");
                    tracing::warn!(
                        did = %row.account_did,
                        pds = %row.pds_host,
                        retry_after = retry_after,
                        "Chat poll got account-scoped 429 (PDS quota remaining); backing off account only"
                    );
                    scheduler
                        .backoff_account_fenced(
                            &row.account_did,
                            retry_after as i64,
                            auth_generation,
                        )
                        .await?;
                }
            }
            return Ok(());
        }
        FetchLogOutcome::Success { status, body, .. } => (status, body),
    };

    // Handle auth errors
    if status == 401 {
        crate::metrics::record_chat_poll_request("auth_401");
        tracing::warn!(
            did = %row.account_did,
            "Chat poll got 401; will retry on next cycle"
        );
        scheduler
            .reschedule_fenced(&row.account_did, 120, auth_generation)
            .await?;
        return Ok(());
    }

    if status != 200 {
        crate::metrics::record_chat_poll_request("error");
        tracing::warn!(
            did = %row.account_did,
            status = status,
            error_code = ?xrpc_error_code(&body),
            body_bytes = body.len(),
            "Chat poll unexpected status"
        );
        scheduler
            .reschedule_fenced(&row.account_did, 30, auth_generation)
            .await?;
        return Ok(());
    }

    // Parse the response
    let log_response: GetLogResponse = serde_json::from_slice(&body)?;
    let multiplier = rate_budget.interval_multiplier(&row.pds_host);

    persist_log_page_with_multiplier(db_pool, row, &log_response, auth_generation, multiplier)
        .await?;
    crate::metrics::record_chat_poll_request("ok");

    Ok(())
}

/// Maximum decompressed response size allowed for getLog (5MB).
pub const MAX_GET_LOG_BODY_SIZE: usize = 5 * 1024 * 1024;

/// Single HTTP attempt against `chat.bsky.convo.getLog` with the given DPoP
/// nonce (or none, for a cycle's very first attempt). Returns the raw
/// status, response headers (needed to read `retry-after` / `DPoP-Nonce`),
/// and buffered body.
/// Decompresses encoded body bytes with a bounded decoded counter, rejecting
/// unsupported encodings and preventing decompression bombs.
pub fn decompress_bounded(
    data: &[u8],
    encoding: Option<&str>,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>> {
    let encoding = encoding.unwrap_or("identity").trim().to_ascii_lowercase();
    match encoding.as_str() {
        "identity" | "" => {
            if data.len() > max_decoded_bytes {
                anyhow::bail!(
                    "Decompressed body size {} exceeds limit {}",
                    data.len(),
                    max_decoded_bytes
                );
            }
            Ok(data.to_vec())
        }
        "gzip" => {
            use flate2::read::GzDecoder;
            use std::io::Read;
            let mut decoder = GzDecoder::new(data);
            let mut decoded = Vec::new();
            let mut buffer = [0u8; 8192];
            let mut total_decoded = 0;
            loop {
                let n = decoder
                    .read(&mut buffer)
                    .map_err(|e| anyhow!("Gzip decompression failed: {e}"))?;
                if n == 0 {
                    break;
                }
                total_decoded += n;
                if total_decoded > max_decoded_bytes {
                    anyhow::bail!(
                        "Decompressed gzip body size exceeded limit of {max_decoded_bytes} bytes"
                    );
                }
                decoded.extend_from_slice(&buffer[..n]);
            }
            Ok(decoded)
        }
        "deflate" => {
            use flate2::read::ZlibDecoder;
            use std::io::Read;
            let mut decoder = ZlibDecoder::new(data);
            let mut decoded = Vec::new();
            let mut buffer = [0u8; 8192];
            let mut total_decoded = 0;
            loop {
                let n = decoder
                    .read(&mut buffer)
                    .map_err(|e| anyhow!("Deflate decompression failed: {e}"))?;
                if n == 0 {
                    break;
                }
                total_decoded += n;
                if total_decoded > max_decoded_bytes {
                    anyhow::bail!(
                        "Decompressed deflate body size exceeded limit of {max_decoded_bytes} bytes"
                    );
                }
                decoded.extend_from_slice(&buffer[..n]);
            }
            Ok(decoded)
        }
        "br" | "brotli" => {
            use std::io::Read;
            let mut decoder = brotli::Decompressor::new(data, 4096);
            let mut decoded = Vec::new();
            let mut buffer = [0u8; 8192];
            let mut total_decoded = 0;
            loop {
                let n = decoder
                    .read(&mut buffer)
                    .map_err(|e| anyhow!("Brotli decompression failed: {e}"))?;
                if n == 0 {
                    break;
                }
                total_decoded += n;
                if total_decoded > max_decoded_bytes {
                    anyhow::bail!(
                        "Decompressed brotli body size exceeded limit of {max_decoded_bytes} bytes"
                    );
                }
                decoded.extend_from_slice(&buffer[..n]);
            }
            Ok(decoded)
        }
        other => {
            anyhow::bail!("Unsupported Content-Encoding: {other}");
        }
    }
}

/// Single HTTP attempt against `chat.bsky.convo.getLog` with the given DPoP
/// nonce (or none, for a cycle's very first attempt). Returns the raw
/// status, response headers (needed to read `retry-after` / `DPoP-Nonce`),
/// decoded body, and raw encoded wire byte count.
async fn send_get_log_request(
    client: &crate::services::AtProtoClient,
    state: &Arc<AppState>,
    session: &crate::models::CatbirdSession,
    dpop: &crate::middleware::SessionDpopData,
    url: &str,
    nonce: Option<String>,
    max_bytes: usize,
) -> Result<(u16, HeaderMap, bytes::Bytes, usize)> {
    crate::services::validate_pds_url(&session.pds_url)?;
    crate::services::validate_pds_url(url)?;

    let mut headers = client
        .build_auth_headers_for_request(session, "GET", url, nonce, Some(dpop))
        .await
        .map_err(|e| anyhow!("Failed to build auth headers: {}", e))?;
    headers.insert(
        "atproto-proxy",
        HeaderValue::from_static("did:web:api.bsky.chat#bsky_chat"),
    );

    let response = state
        .raw_http_client
        .get(url)
        .headers(headers)
        .send()
        .await?;
    let status = response.status().as_u16();
    let response_headers = response.headers().clone();

    // Check Content-Length header early on raw wire response
    if let Some(content_length) = response_headers
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if content_length > max_bytes {
            anyhow::bail!(
                "getLog response Content-Length {} exceeds limit {}",
                content_length,
                max_bytes
            );
        }
    }

    // Check Content-Encoding early and reject unsupported encodings
    let content_encoding = response_headers
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Some(enc) = &content_encoding {
        let norm = enc.trim().to_ascii_lowercase();
        if !matches!(
            norm.as_str(),
            "" | "identity" | "gzip" | "deflate" | "br" | "brotli"
        ) {
            anyhow::bail!("Unsupported Content-Encoding: {enc}");
        }
    }

    // Acquire stream permit for bounded concurrent memory — MUST fail closed on exhaustion
    let permit = match state.active_stream_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            tracing::warn!("Active stream concurrency limit reached (64 max) in getLog");
            anyhow::bail!("Active stream concurrency limit reached (64 max)");
        }
    };

    // Route through Task 1 bounded byte stream with live chunk byte accounting for encoded wire bytes
    let stream = crate::services::bounded_byte_stream_with_accounting(
        response.bytes_stream(),
        max_bytes,
        Some(permit),
        Some(state.rate_limit.clone()),
        Some(session.id.to_string()),
    );
    let mut stream = std::pin::pin!(stream);
    let mut encoded_body = Vec::new();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| anyhow!("getLog stream error: {}", e))?;
        encoded_body.extend_from_slice(&chunk);
    }
    let encoded_wire_bytes = encoded_body.len();

    // Manually decode through a second bounded decoded counter
    let decoded_body = decompress_bounded(&encoded_body, content_encoding.as_deref(), max_bytes)?;

    Ok((
        status,
        response_headers,
        bytes::Bytes::from(decoded_body),
        encoded_wire_bytes,
    ))
}

/// One getLog page. Returns FetchLogOutcome.
///
/// Auth headers + chat proxy header are rebuilt per call (DPoP nonces are
/// single-use). On a `use_dpop_nonce` 401 the fresh nonce advertised in the
/// `DPoP-Nonce` response header is captured and the request retried once —
/// this mirrors `AtProtoClient::proxy_request`'s nonce-retry pattern.
/// Permits are charged once per physical request immediately before sending.
/// Both attempt 1 and the DPoP retry share ONE cumulative 5MB body budget.
async fn fetch_log_page(
    state: &Arc<AppState>,
    session: &crate::models::CatbirdSession,
    dpop: &crate::middleware::SessionDpopData,
    cursor: Option<&str>,
    nonce_hint: Option<&str>,
    rate_budget: &PdsRateBudget,
    pds_host: &str,
) -> Result<FetchLogOutcome> {
    // Acquire permit immediately before attempt 1
    if !rate_budget.try_acquire(pds_host) {
        tracing::debug!(
            pds = %pds_host,
            "Chat poll attempt skipped: PDS rate budget exhausted"
        );
        return Ok(FetchLogOutcome::LocalBudgetExhausted);
    }

    let base = session.pds_url.trim_end_matches('/');
    let url = match cursor {
        Some(c) => format!(
            "{}/xrpc/chat.bsky.convo.getLog?cursor={}",
            base,
            urlencoding::encode(c)
        ),
        None => format!("{}/xrpc/chat.bsky.convo.getLog", base),
    };

    let client = crate::services::AtProtoClient::new(state.clone());
    let origin = crate::services::DpopNonceCache::origin_key(&url);

    let (status, headers, body, initial_encoded_bytes) = send_get_log_request(
        &client,
        state,
        session,
        dpop,
        &url,
        nonce_hint.map(str::to_string),
        MAX_GET_LOG_BODY_SIZE,
    )
    .await?;

    client.record_nonce_from_headers(origin.as_deref(), &headers);
    let initial_rl_headers = RateLimitHeaders::from_headers(&headers);
    if rate_budget.record_rate_limit_headers(pds_host, &initial_rl_headers) {
        crate::metrics::record_chat_poll_pds_pressure();
    }

    if status == 401 {
        let is_use_dpop_nonce = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .as_deref()
            == Some("use_dpop_nonce");

        if is_use_dpop_nonce {
            if let Some(fresh_nonce) = headers
                .get("dpop-nonce")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
            {
                // Charge permit immediately before physical retry attempt
                if !rate_budget.try_acquire(pds_host) {
                    tracing::debug!(
                        pds = %pds_host,
                        "Chat poll nonce retry skipped: PDS rate budget exhausted"
                    );
                    return Ok(FetchLogOutcome::LocalBudgetExhausted);
                }

                // Enforce single cumulative budget across attempt 1 and DPoP retry
                let initial_used = std::cmp::max(initial_encoded_bytes, body.len());
                let remaining_budget = MAX_GET_LOG_BODY_SIZE.saturating_sub(initial_used);
                if remaining_budget == 0 {
                    anyhow::bail!(
                        "Cumulative getLog response size exceeded maximum allowed limit of {} bytes across attempts",
                        MAX_GET_LOG_BODY_SIZE
                    );
                }

                let (status, headers, retry_body, _retry_encoded_bytes) = send_get_log_request(
                    &client,
                    state,
                    session,
                    dpop,
                    &url,
                    Some(fresh_nonce.clone()),
                    remaining_budget,
                )
                .await?;
                client.record_nonce_from_headers(origin.as_deref(), &headers);
                let retry_rl_headers = RateLimitHeaders::from_headers(&headers);
                if rate_budget.record_rate_limit_headers(pds_host, &retry_rl_headers) {
                    crate::metrics::record_chat_poll_pds_pressure();
                }

                if status == 429 {
                    let retry_after = resolve_retry_after_secs(
                        headers.get("retry-after").and_then(|v| v.to_str().ok()),
                        &retry_rl_headers,
                        now_epoch_secs(),
                    );
                    let scope = classify_429_scope(&retry_rl_headers);
                    return Ok(FetchLogOutcome::PdsRateLimited {
                        retry_after,
                        scope,
                        next_nonce: Some(fresh_nonce),
                    });
                }
                return Ok(FetchLogOutcome::Success {
                    status,
                    body: retry_body.to_vec(),
                    next_nonce: Some(fresh_nonce),
                });
            }
            tracing::warn!(
                did = %session.did,
                "Chat poll getLog got use_dpop_nonce error but no DPoP-Nonce header in response"
            );
        }
    }

    if status == 429 {
        let retry_after = resolve_retry_after_secs(
            headers.get("retry-after").and_then(|v| v.to_str().ok()),
            &initial_rl_headers,
            now_epoch_secs(),
        );
        let scope = classify_429_scope(&initial_rl_headers);
        return Ok(FetchLogOutcome::PdsRateLimited {
            retry_after,
            scope,
            next_nonce: nonce_hint.map(str::to_string),
        });
    }

    Ok(FetchLogOutcome::Success {
        status,
        body: body.to_vec(),
        next_nonce: nonce_hint.map(str::to_string),
    })
}

/// Whether a CreateMessage at `rev` should trigger a push, given the
/// account+convo watermark. Revs are TIDs — lexicographic order is time order.
fn should_notify(rev: &str, watermark: Option<&str>) -> bool {
    match watermark {
        Some(wm) => rev > wm,
        None => true,
    }
}

/// Monotonically raise the watermark for `convo_id` in `dirty` to `rev` (a
/// lower rev never overwrites). Revs are TIDs — lexicographic order is time
/// order.
fn raise_watermark(dirty: &mut HashMap<String, String>, convo_id: &str, rev: &str) {
    let entry = dirty.entry(convo_id.to_string()).or_default();
    if rev > entry.as_str() {
        *entry = rev.to_string();
    }
}

/// Effective watermark for `convo_id`: max(persisted, raised-this-poll).
fn effective_watermark(
    persisted: &HashMap<String, String>,
    dirty: &HashMap<String, String>,
    convo_id: &str,
) -> Option<String> {
    match (persisted.get(convo_id), dirty.get(convo_id)) {
        (Some(a), Some(b)) => Some(std::cmp::max(a.as_str(), b.as_str()).to_string()),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    }
}

/// Per-convo maximum rev among ReadMessage entries in a single getLog page.
///
/// Used to seed the in-memory watermark BEFORE any CreateMessage in the same
/// page is evaluated: a page ordered [Create, ..., Read(higher rev)] for the
/// same convo must suppress the create rather than notify for a message the
/// same batch shows was already read (a single forward pass gets this wrong
/// because it would evaluate the create before reaching the later read).
fn batch_read_maxima(logs: &[LogEntry]) -> HashMap<String, String> {
    let mut maxima = HashMap::new();
    for entry in logs {
        if let LogEntry::ReadMessage(event) = entry {
            raise_watermark(&mut maxima, &event.convo_id, &event.rev);
        }
    }
    maxima
}

/// Look up session_id, pds_url, and auth_generation from push_accounts for a given DID.
async fn lookup_push_account(
    db_pool: &Pool<Postgres>,
    did: &str,
) -> Result<Option<(String, String, i64)>> {
    let Some(row) = sqlx::query_as::<_, (String, String, i64)>(
        "SELECT COALESCE(session_fingerprint, encode(sha256(session_id::bytea), 'hex')) AS session_id, pds_url, auth_generation FROM push_accounts WHERE account_did = $1 AND auth_revoked_at IS NULL",
    )
    .bind(did)
    .fetch_optional(db_pool)
    .await?
    else {
        return Ok(None);
    };
    if row.2 <= 0 {
        return Err(anyhow!(
            "Invalid non-positive auth_generation for DID {}",
            did
        ));
    }

    Ok(Some(row))
}

/// Compatibility insertion for callers outside the poller. The poller calls
/// the same queue helper inside its page transaction so an outbox insertion
/// failure can never advance either the watermark or cursor.
pub async fn enqueue_push(
    db_pool: &Pool<Postgres>,
    event: &ChatPushEvent,
    delay_secs: i64,
) -> Result<()> {
    let mut tx = db_pool.begin().await?;
    crate::services::push::lock::acquire_account_lock(&mut tx, &event.recipient_did).await?;
    crate::services::push::queue::enqueue_chat_tx(&mut tx, event, delay_secs).await?;
    tx.commit().await?;
    Ok(())
}

/// Reject an oversized page rather than advancing past unprocessed entries.
fn validate_log_page(page: &GetLogResponse) -> Result<()> {
    if page.logs.len() > MAX_PRIME_LOGS_PER_PAGE {
        anyhow::bail!(
            "Chat log page exceeds the {} entry limit",
            MAX_PRIME_LOGS_PER_PAGE
        );
    }
    if page.cursor.is_empty() && !page.logs.is_empty() {
        anyhow::bail!("Nonempty chat log page has no cursor");
    }
    Ok(())
}

/// Priming also commits cursor and watermarks together. On overlap only the
/// transaction extending the expected cursor may commit, and reaching the end
/// marks successful priming in that same transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "Atomic prime-page commit takes cursor, watermarks, mute events, and auth fence"
)]
async fn persist_prime_page(
    db_pool: &Pool<Postgres>,
    row: &ChatPollRow,
    expected_cursor: Option<&str>,
    cursor: &str,
    watermarks: &HashMap<String, String>,
    done: bool,
    auth_generation: i64,
    log_mutes: &[(String, String, bool)],
) -> Result<bool> {
    let mut tx = db_pool.begin().await?;
    crate::services::push::lock::acquire_account_lock(&mut tx, &row.account_did).await?;
    let current: Option<(Option<String>, Option<time::OffsetDateTime>)> = sqlx::query_as(
        "SELECT chat_cursor, primed_at FROM chat_poll_state WHERE account_did = $1 FOR UPDATE",
    )
    .bind(&row.account_did)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((stored_cursor, primed_at)) = current else {
        return Ok(false);
    };
    if stored_cursor.as_deref() != expected_cursor || primed_at.is_some() {
        return Ok(false);
    }
    verify_page_authorization(&mut tx, &row.account_did, auth_generation).await?;
    for (convo, rev, muted) in log_mutes {
        persist_log_mute(&mut tx, &row.account_did, convo, rev, *muted).await?;
    }
    let (convos, revs): (Vec<_>, Vec<_>) = watermarks.iter().unzip();
    sqlx::query(
        r#"INSERT INTO chat_notified_watermarks (account_did, convo_id, last_rev, updated_at)
            SELECT $1, u.convo_id, u.rev, NOW() FROM UNNEST($2::text[], $3::text[]) AS u(convo_id, rev)
            ON CONFLICT (account_did, convo_id) DO UPDATE
            SET last_rev = GREATEST(chat_notified_watermarks.last_rev, EXCLUDED.last_rev), updated_at = NOW()"#,
    )
    .bind(&row.account_did).bind(convos).bind(revs).execute(&mut *tx).await?;
    sqlx::query(
        r#"UPDATE chat_poll_state SET chat_cursor = $2, last_poll_at = NOW(),
            primed_at = CASE WHEN $3 THEN NOW() ELSE NULL END,
            last_successful_poll_at = CASE WHEN $3 THEN NOW() ELSE last_successful_poll_at END,
            next_poll_at = NOW() + INTERVAL '5 seconds' WHERE account_did = $1"#,
    )
    .bind(&row.account_did)
    .bind((!cursor.is_empty()).then_some(cursor))
    .bind(done)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Latest source mute state remains separate from explicit/cached preferences.
/// A source unmute may clear only this veto, never a newer explicit mute.
async fn persist_log_mute(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    did: &str,
    convo_id: &str,
    rev: &str,
    muted: bool,
) -> Result<()> {
    sqlx::query(
        r#"INSERT INTO chat_notified_watermarks
            (account_did, convo_id, last_rev, last_mute_rev, log_muted, updated_at)
            VALUES ($1, $2, $3, $3, $4, NOW())
            ON CONFLICT (account_did, convo_id) DO UPDATE
            SET last_rev = GREATEST(chat_notified_watermarks.last_rev, EXCLUDED.last_rev),
                last_mute_rev = EXCLUDED.last_mute_rev,
                log_muted = EXCLUDED.log_muted, updated_at = NOW()
            WHERE chat_notified_watermarks.last_mute_rev IS NULL
               OR chat_notified_watermarks.last_mute_rev < EXCLUDED.last_mute_rev"#,
    )
    .bind(did)
    .bind(convo_id)
    .bind(rev)
    .bind(muted)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn batch_mute_changes(logs: &[LogEntry]) -> Vec<(String, String, bool)> {
    let mut changes: Vec<_> = logs
        .iter()
        .filter_map(|entry| match entry {
            LogEntry::MuteConvo(event) => Some((event.convo_id.clone(), event.rev.clone(), true)),
            LogEntry::UnmuteConvo(event) => {
                Some((event.convo_id.clone(), event.rev.clone(), false))
            }
            _ => None,
        })
        .collect();
    changes.sort_by(|a, b| a.1.cmp(&b.1));
    changes
}

/// The caller holds the push account advisory lock. An old network response
/// must not advance a new session/enrollment after logout and re-registration.
async fn verify_page_authorization(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    did: &str,
    auth_generation: i64,
) -> Result<()> {
    let current_generation: Option<i64> = sqlx::query_scalar(
        "SELECT auth_generation FROM push_accounts WHERE account_did = $1 AND auth_revoked_at IS NULL",
    )
    .bind(did)
    .fetch_optional(&mut **tx)
    .await?;
    if current_generation != Some(auth_generation) || auth_generation <= 0 {
        anyhow::bail!("Chat poll authorization changed before page commit");
    }
    Ok(())
}

/// Atomically commit one fetched page. A row lock plus expected-cursor check
/// fences an overlapping/expired claim; the fetched page must still extend
/// the stored cursor. Queue identities, watermarks and cursor all commit or
/// all roll back. Redis is no longer an independent delivery path.
#[cfg(test)]
async fn persist_log_page(
    db_pool: &Pool<Postgres>,
    row: &ChatPollRow,
    page: &GetLogResponse,
    auth_generation: i64,
) -> Result<()> {
    persist_log_page_with_multiplier(db_pool, row, page, auth_generation, 1).await
}

#[derive(sqlx::FromRow)]
struct LockedPollState {
    chat_cursor: Option<String>,
    catch_up_required_at: Option<time::OffsetDateTime>,
    last_chat_activity_at: Option<time::OffsetDateTime>,
    last_app_activity_at: Option<time::OffsetDateTime>,
}

async fn persist_log_page_with_multiplier(
    db_pool: &Pool<Postgres>,
    row: &ChatPollRow,
    page: &GetLogResponse,
    auth_generation: i64,
    interval_multiplier: u32,
) -> Result<()> {
    validate_log_page(page)?;
    let mut tx = db_pool.begin().await?;
    crate::services::push::lock::acquire_account_lock(&mut tx, &row.account_did).await?;
    let current: Option<LockedPollState> = sqlx::query_as(
        "SELECT chat_cursor, catch_up_required_at, last_chat_activity_at, last_app_activity_at FROM chat_poll_state WHERE account_did = $1 FOR UPDATE",
    )
    .bind(&row.account_did)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(LockedPollState {
        chat_cursor: cursor,
        catch_up_required_at: hold,
        last_chat_activity_at: stored_chat_activity_at,
        last_app_activity_at: stored_app_activity_at,
    }) = current
    else {
        return Ok(());
    };
    if cursor != row.chat_cursor || hold.is_some() {
        return Ok(());
    }

    verify_page_authorization(&mut tx, &row.account_did, auth_generation).await?;
    sqlx::query("SAVEPOINT event_page")
        .execute(&mut *tx)
        .await?;

    let watermarks: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT convo_id, last_rev FROM chat_notified_watermarks WHERE account_did = $1",
    )
    .bind(&row.account_did)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let reads = batch_read_maxima(&page.logs);
    let mut dirty = reads.clone();
    let mut had_chat_activity = false;
    let mut events: Vec<_> = page
        .logs
        .iter()
        .filter_map(|entry| match entry {
            LogEntry::CreateMessage(event) => Some((event.rev.as_str(), entry)),
            LogEntry::MuteConvo(event) | LogEntry::UnmuteConvo(event) => {
                Some((event.rev.as_str(), entry))
            }
            _ => None,
        })
        .collect();
    // Process source mutations alongside creates so a mute interval suppresses
    // its own messages without a later unmute replaying them.
    events.sort_by(|a, b| a.0.cmp(b.0));

    for (_, entry) in events {
        let event = match entry {
            LogEntry::MuteConvo(event) | LogEntry::UnmuteConvo(event) => {
                persist_log_mute(
                    &mut tx,
                    &row.account_did,
                    &event.convo_id,
                    &event.rev,
                    matches!(entry, LogEntry::MuteConvo(_)),
                )
                .await?;
                raise_watermark(&mut dirty, &event.convo_id, &event.rev);
                continue;
            }
            LogEntry::CreateMessage(event) => event,
            _ => unreachable!("only creates and mute mutations were selected"),
        };
        let wm = effective_watermark(&watermarks, &dirty, &event.convo_id);
        if !should_notify(&event.rev, wm.as_deref()) {
            continue;
        }
        let own = event.message.sender.did == row.account_did;
        let muted: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat_muted_convos WHERE account_did = $1 AND convo_id = $2) OR EXISTS(SELECT 1 FROM chat_notified_watermarks WHERE account_did = $1 AND convo_id = $2 AND log_muted)",
        )
        .bind(&row.account_did)
        .bind(&event.convo_id)
        .fetch_one(&mut *tx)
        .await?;
        // Any new message in either direction (including messages sent from another client)
        // means an active conversation is underway, while pushes only fire for !own && !muted.
        had_chat_activity = true;
        if !own && !muted {
            let sent_at = chrono::DateTime::parse_from_rfc3339(&event.message.sent_at)?;
            // A fresh successful poll time alone cannot prove that every source
            // message is recent. Preserve the entire page for catch-up review.
            if sent_at < chrono::Utc::now() - chrono::Duration::hours(24) {
                sqlx::query("ROLLBACK TO SAVEPOINT event_page")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE chat_poll_state SET catch_up_required_at = COALESCE(catch_up_required_at, NOW()), catch_up_reason = COALESCE(catch_up_reason, 'source_message_older_than_24h') WHERE account_did = $1 AND chat_cursor IS NOT DISTINCT FROM $2",
                )
                .bind(&row.account_did)
                .bind(&row.chat_cursor)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Ok(());
            }
            let push_event = ChatPushEvent {
                recipient_did: row.account_did.clone(),
                sender_did: event.message.sender.did.clone(),
                convo_id: event.convo_id.clone(),
                message_id: event.message.id.clone(),
                message_text: super::types::chat_push_preview(event.message.text.as_deref()),
                image_url: event
                    .message
                    .embed
                    .as_ref()
                    .and_then(crate::services::push::alert_image::from_shared_post),
                sent_at: event.message.sent_at.clone(),
                auth_generation,
                log_rev: Some(event.rev.clone()),
            };
            crate::services::push::queue::enqueue_chat_tx(&mut tx, &push_event, 0).await?;
        }
        raise_watermark(&mut dirty, &event.convo_id, &event.rev);
    }

    for (convo, rev) in dirty {
        sqlx::query(
            r#"
            INSERT INTO chat_notified_watermarks (account_did, convo_id, last_rev, last_read_rev, updated_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (account_did, convo_id) DO UPDATE
            SET last_rev = GREATEST(chat_notified_watermarks.last_rev, EXCLUDED.last_rev),
                last_read_rev = GREATEST(chat_notified_watermarks.last_read_rev, EXCLUDED.last_read_rev),
                updated_at = NOW()
            "#,
        )
        .bind(&row.account_did)
        .bind(&convo)
        .bind(&rev)
        .bind(reads.get(&convo))
        .execute(&mut *tx)
        .await?;
    }
    let new_tier = compute_poll_tier(
        time::OffsetDateTime::now_utc(),
        stored_chat_activity_at,
        stored_app_activity_at,
        had_chat_activity,
    );
    let effective_interval = (tier_interval_secs(new_tier) * i64::from(interval_multiplier.max(1)))
        .min(tier_interval_secs(TIER_COLD));
    sqlx::query(
        r#"UPDATE chat_poll_state SET chat_cursor = $2, poll_tier = $3,
            next_poll_at = NOW() + make_interval(secs => $4), last_poll_at = NOW(),
            last_successful_poll_at = NOW(),
            last_chat_activity_at = CASE WHEN $5 THEN NOW() ELSE last_chat_activity_at END
            WHERE account_did = $1"#,
    )
    .bind(&row.account_did)
    .bind(if page.cursor.is_empty() {
        row.chat_cursor.as_deref()
    } else {
        Some(page.cursor.as_str())
    })
    .bind(new_tier)
    .bind(effective_interval)
    .bind(had_chat_activity)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::types::{LogMessage, LogMessageEvent, LogSender};
    use super::*;

    #[test]
    fn notify_when_no_watermark() {
        assert!(should_notify("3lsomerev22", None));
    }

    #[test]
    fn suppress_at_or_below_watermark() {
        assert!(!should_notify("3laaa", Some("3laaa"))); // equal → already handled
        assert!(!should_notify("3laaa", Some("3lbbb"))); // older than watermark
    }

    #[test]
    fn notify_above_watermark() {
        assert!(should_notify("3lccc", Some("3lbbb")));
    }

    fn log_message_event(
        convo_id: &str,
        rev: &str,
        sender_did: &str,
        message_id: &str,
    ) -> LogMessageEvent {
        LogMessageEvent {
            convo_id: convo_id.to_string(),
            rev: rev.to_string(),
            message: LogMessage {
                id: message_id.to_string(),
                sender: LogSender {
                    did: sender_did.to_string(),
                },
                text: Some("hello".to_string()),
                embed: None,
                sent_at: "2026-07-06T00:00:00Z".to_string(),
            },
        }
    }

    #[test]
    fn batch_read_maxima_tracks_per_convo_max_rev() {
        let logs = vec![
            LogEntry::ReadMessage(
                log_message_event("convo1", "3laaa", "did:plc:self", "r1").into(),
            ),
            LogEntry::ReadMessage(
                log_message_event("convo1", "3lccc", "did:plc:self", "r2").into(),
            ),
            LogEntry::ReadMessage(
                log_message_event("convo2", "3lbbb", "did:plc:self", "r3").into(),
            ),
            LogEntry::CreateMessage(log_message_event("convo1", "3lzzz", "did:plc:other", "m1")),
        ];

        let maxima = batch_read_maxima(&logs);

        assert_eq!(maxima.get("convo1").map(String::as_str), Some("3lccc"));
        assert_eq!(maxima.get("convo2").map(String::as_str), Some("3lbbb"));
    }

    #[test]
    fn same_batch_read_after_create_suppresses_notification() {
        // A page ordered [Create(rev=3laaa), Read(rev=3lbbb)] for the same
        // convo — the read arrives later in the page but covers the create.
        // Finding 3: a naive single forward pass would notify for the
        // create before ever seeing the read. The fix seeds the watermark
        // from ALL same-batch reads (batch_read_maxima) before evaluating
        // any create.
        let logs = vec![
            LogEntry::CreateMessage(log_message_event("convo1", "3laaa", "did:plc:other", "m1")),
            LogEntry::ReadMessage(
                log_message_event("convo1", "3lbbb", "did:plc:self", "r1").into(),
            ),
        ];

        let persisted: HashMap<String, String> = HashMap::new();
        let dirty = batch_read_maxima(&logs);

        let wm = effective_watermark(&persisted, &dirty, "convo1");
        assert!(!should_notify("3laaa", wm.as_deref()));
    }

    #[tokio::test]
    async fn test_get_log_bounded_chunks_rejection() {
        use futures_util::stream;
        let limit = 1000;
        let chunks = vec![
            Ok::<_, std::io::Error>(bytes::Bytes::from(vec![0u8; 600])),
            Ok(bytes::Bytes::from(vec![0u8; 600])),
        ];
        let mut stream = stream::iter(chunks);
        let mut body = Vec::new();
        let mut exceeded = false;
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.unwrap();
            if body.len() + chunk.len() > limit {
                exceeded = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        assert!(exceeded);
        assert_eq!(body.len(), 600); // stopped before full allocation
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_active_stream_semaphore_fail_closed_on_exhaustion() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        let payload = serde_json::json!({
            "logs": []
        });

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload))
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
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(0)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = crate::models::CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:test_semaphore_exhaustion".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = crate::services::AtProtoClient::new(state.clone());
        let url = format!("{}/xrpc/chat.bsky.convo.getLog", pds.uri());

        let res = send_get_log_request(
            &client,
            &state,
            &session,
            &dpop_data,
            &url,
            None,
            MAX_GET_LOG_BODY_SIZE,
        )
        .await;

        assert!(
            res.is_err(),
            "getLog must fail when active stream semaphore is exhausted"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("Active stream concurrency limit reached (64 max)"),
            "Error message must indicate stream semaphore exhaustion, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_send_get_log_routes_through_task1_byte_accounting() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        let payload = serde_json::json!({
            "logs": [
                {
                    "$type": "chat.bsky.convo.defs#logCreateMessage",
                    "convoId": "convo1",
                    "rev": "3laaa",
                    "message": {
                        "id": "msg1",
                        "sender": { "did": "did:plc:sender" },
                        "text": "a".repeat(400),
                        "sentAt": "2026-07-06T00:00:00Z"
                    }
                }
            ]
        });

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(payload))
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

        // Rate limit state configured with only 250 bytes budget
        let rate_limit = Arc::new(crate::middleware::RateLimitState {
            session_limiter: Arc::new(crate::middleware::RateLimiter::new()),
            ip_limiter: Arc::new(crate::middleware::RateLimiter::new()),
            session_byte_limiter: Arc::new(crate::middleware::ByteRateLimiter::new()),
            global_byte_limiter: Arc::new(crate::middleware::ByteRateLimiter::new()),
            session_config: crate::middleware::RateLimitConfig::default(),
            ip_config: crate::middleware::RateLimitConfig::default(),
            session_byte_config: crate::middleware::ByteRateLimitConfig {
                max_bytes: 250,
                window: Duration::from_secs(60),
            },
            global_byte_config: crate::middleware::ByteRateLimitConfig {
                max_bytes: 1000,
                window: Duration::from_secs(60),
            },
            trusted_proxies: Vec::new(),
        });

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
            rate_limit,
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = crate::models::CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:test_get_log_accounting".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = crate::services::AtProtoClient::new(state.clone());
        let url = format!("{}/xrpc/chat.bsky.convo.getLog", pds.uri());

        // The >400 byte response body must exceed the 250 byte rate limit budget live during stream reading
        let res = send_get_log_request(
            &client,
            &state,
            &session,
            &dpop_data,
            &url,
            None,
            MAX_GET_LOG_BODY_SIZE,
        )
        .await;

        assert!(
            res.is_err(),
            "getLog must fail when rate limit budget is exceeded"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(
            err_msg.contains("Rate limit exceeded") || err_msg.contains("PermissionDenied"),
            "Error should reflect rate limit rejection: {}",
            err_msg
        );
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_send_get_log_enforces_content_length_ceiling() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 6_000_000]))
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
            did: "did:plc:test_get_log_content_len".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = crate::services::AtProtoClient::new(state.clone());
        let url = format!("{}/xrpc/chat.bsky.convo.getLog", pds.uri());

        let res = send_get_log_request(
            &client,
            &state,
            &session,
            &dpop_data,
            &url,
            None,
            MAX_GET_LOG_BODY_SIZE,
        )
        .await;

        assert!(
            res.is_err(),
            "getLog must reject Content-Length > MAX_GET_LOG_BODY_SIZE"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("Content-Length 6000000 exceeds limit"));
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_fetch_log_page_real_nonce_retry_and_cumulative_budget() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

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

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        // Scenario 1: Normal successful retry under cumulative budget
        {
            let pds = MockServer::start().await;

            // Attempt 1: 401 with use_dpop_nonce
            Mock::given(method("GET"))
                .and(path("/xrpc/chat.bsky.convo.getLog"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("dpop-nonce", "fresh-getlog-nonce-xyz")
                        .set_body_json(serde_json::json!({
                            "error": "use_dpop_nonce",
                            "message": "Use DPoP nonce"
                        })),
                )
                .up_to_n_times(1)
                .mount(&pds)
                .await;

            // Attempt 2: 200 OK
            Mock::given(method("GET"))
                .and(path("/xrpc/chat.bsky.convo.getLog"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "logs": [],
                    "cursor": "cursor_after_retry"
                })))
                .mount(&pds)
                .await;

            let session = crate::models::CatbirdSession {
                id: Uuid::new_v4(),
                did: "did:plc:test_getlog_retry_user".to_string(),
                handle: "user.test".to_string(),
                pds_url: pds.uri(),
                access_token: "mock_token".to_string(),
                refresh_token: "mock_refresh".to_string(),
                scopes: vec!["atproto".to_string()],
                access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
                created_at: Utc::now(),
                last_used_at: Utc::now(),
                granted_scopes: vec!["atproto".to_string()],
                member: None,
            };

            let rate_budget = PdsRateBudget::new(100.0);
            let pds_host = "127.0.0.1";

            let outcome = fetch_log_page(
                &state,
                &session,
                &dpop_data,
                None,
                None,
                &rate_budget,
                pds_host,
            )
            .await
            .unwrap();

            match outcome {
                FetchLogOutcome::Success {
                    status, next_nonce, ..
                } => {
                    assert_eq!(status, 200);
                    assert_eq!(next_nonce, Some("fresh-getlog-nonce-xyz".to_string()));
                }
                other => panic!("Expected FetchLogOutcome::Success, got {:?}", other),
            }
        }

        // Scenario 2: Attempt 1 challenge body consumes entire 5MB budget -> cumulative bail before retry
        {
            let pds = MockServer::start().await;
            let template = "{\"error\":\"use_dpop_nonce\",\"p\":\"\"}";
            let padding_len = MAX_GET_LOG_BODY_SIZE.saturating_sub(template.len());
            let full_budget_body = format!(
                "{{\"error\":\"use_dpop_nonce\",\"p\":\"{}\"}}",
                "e".repeat(padding_len)
            )
            .into_bytes();
            assert_eq!(full_budget_body.len(), MAX_GET_LOG_BODY_SIZE);

            Mock::given(method("GET"))
                .and(path("/xrpc/chat.bsky.convo.getLog"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("dpop-nonce", "fresh-nonce-full-budget")
                        .set_body_bytes(full_budget_body),
                )
                .up_to_n_times(1)
                .mount(&pds)
                .await;

            let session = crate::models::CatbirdSession {
                id: Uuid::new_v4(),
                did: "did:plc:test_getlog_exhaust_user".to_string(),
                handle: "user.test".to_string(),
                pds_url: pds.uri(),
                access_token: "mock_token".to_string(),
                refresh_token: "mock_refresh".to_string(),
                scopes: vec!["atproto".to_string()],
                access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
                created_at: Utc::now(),
                last_used_at: Utc::now(),
                granted_scopes: vec!["atproto".to_string()],
                member: None,
            };

            let rate_budget = PdsRateBudget::new(100.0);
            let pds_host = "127.0.0.1";

            let err = fetch_log_page(
                &state,
                &session,
                &dpop_data,
                None,
                None,
                &rate_budget,
                pds_host,
            )
            .await
            .unwrap_err();

            let err_msg = err.to_string();
            assert!(
                err_msg.contains("Cumulative getLog response size exceeded maximum allowed limit"),
                "Expected cumulative limit bail on 5MB challenge body, got: {err_msg}"
            );
        }

        // Scenario 3: Attempt 1 consumes 3MB, leaving 2MB remaining budget. Attempt 2 response is 3MB (> 2MB remaining, but <= 5MB full constant).
        // Proves that retry receives the reduced remaining_budget and fails closed.
        {
            let pds = MockServer::start().await;
            let attempt1_bytes: usize = 3 * 1024 * 1024;
            let attempt2_bytes: usize = 3 * 1024 * 1024;
            let template = "{\"error\":\"use_dpop_nonce\",\"p\":\"\"}";
            let padding_len = attempt1_bytes.saturating_sub(template.len());
            let attempt1_body = format!(
                "{{\"error\":\"use_dpop_nonce\",\"p\":\"{}\"}}",
                "a".repeat(padding_len)
            )
            .into_bytes();
            assert_eq!(attempt1_body.len(), attempt1_bytes);

            // Attempt 1: 401 with 3MB body
            Mock::given(method("GET"))
                .and(path("/xrpc/chat.bsky.convo.getLog"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("dpop-nonce", "fresh-nonce-split-budget")
                        .set_body_bytes(attempt1_body.clone()),
                )
                .up_to_n_times(1)
                .mount(&pds)
                .await;

            // Attempt 2: 200 OK with 3MB body (header indicates 3MB, which exceeds remaining budget)
            Mock::given(method("GET"))
                .and(path("/xrpc/chat.bsky.convo.getLog"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-length", attempt2_bytes.to_string())
                        .set_body_bytes(vec![b'b'; attempt2_bytes]),
                )
                .mount(&pds)
                .await;

            let session = crate::models::CatbirdSession {
                id: Uuid::new_v4(),
                did: "did:plc:test_getlog_split_user".to_string(),
                handle: "user.test".to_string(),
                pds_url: pds.uri(),
                access_token: "mock_token".to_string(),
                refresh_token: "mock_refresh".to_string(),
                scopes: vec!["atproto".to_string()],
                access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
                created_at: Utc::now(),
                last_used_at: Utc::now(),
                granted_scopes: vec!["atproto".to_string()],
                member: None,
            };

            let rate_budget = PdsRateBudget::new(100.0);
            let pds_host = "127.0.0.1";

            let err = fetch_log_page(
                &state,
                &session,
                &dpop_data,
                None,
                None,
                &rate_budget,
                pds_host,
            )
            .await
            .unwrap_err();

            let err_msg = err.to_string();
            let expected_remaining = MAX_GET_LOG_BODY_SIZE.saturating_sub(attempt1_body.len());
            assert!(
                err_msg.contains(&format!("exceeds limit {}", expected_remaining)),
                "Expected retry to fail with limit of remaining budget ({expected_remaining}), got: {err_msg}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires running PostgreSQL and Redis (DATABASE_URL and REDIS_URL)"]
    async fn test_prime_pass_enforces_timeout_deadline_and_reschedules_current_item() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(500))
                    .set_body_json(serde_json::json!({
                        "cursor": "next_cursor_xyz",
                        "logs": []
                    })),
            )
            .mount(&pds)
            .await;

        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://localhost/test_nest_task3".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await
            .expect("DATABASE_URL connection must succeed when test is executed");

        let scheduler = ChatPollScheduler::new(pool.clone());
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
            push_db: Some(pool.clone()),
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

        let test_did = format!("did:plc:prime_timeout_{}", uuid::Uuid::new_v4());
        let pds_host = pds.uri().replace("http://", "").replace("https://", "");
        scheduler
            .enroll_account(&test_did, &pds_host)
            .await
            .unwrap();

        let row = ChatPollRow {
            account_did: test_did.clone(),
            chat_cursor: None,
            next_poll_at: time::OffsetDateTime::now_utc(),
            last_poll_at: None,
            poll_tier: 1,
            foreground_lease_until: None,
            pds_host: pds_host.clone(),
            last_429_at: None,
            last_retry_after_secs: None,
            last_notified_message_id: None,
            primed_at: None,
            last_chat_activity_at: None,
            last_app_activity_at: None,
        };

        let session = crate::models::CatbirdSession {
            id: uuid::Uuid::new_v4(),
            did: test_did.clone(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_at: chrono::Utc::now(),
            last_used_at: chrono::Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let session_id = format!("sess_{}", uuid::Uuid::new_v4());
        let rate_budget = PdsRateBudget::new(20.0);
        // Start time configured so only 50ms remains of the 15s prime pass slice
        let prime_start =
            std::time::Instant::now() - (MAX_PRIME_PASS_DURATION - Duration::from_millis(50));

        let res = poll_account_with_session(
            &state,
            &pool,
            &scheduler,
            &rate_budget,
            &row,
            &session,
            &dpop_data,
            &session_id,
            1,
            prime_start,
        )
        .await;

        assert!(
            res.is_ok(),
            "Prime pass timeout must yield cleanly with Ok(()) without panicking or erroring"
        );

        // Verify account primed_at remains NULL in DB
        let primed_at: (Option<time::OffsetDateTime>,) =
            sqlx::query_as("SELECT primed_at FROM chat_poll_state WHERE account_did = $1")
                .bind(&test_did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            primed_at.0.is_none(),
            "Account must not be marked primed when timed out"
        );

        // Clean up
        let _ = scheduler.unenroll_account(&test_did).await;
    }

    #[test]
    fn test_decompress_bounded_gzip_success() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let raw = b"{\"logs\":[{\"createMessage\":{\"convoId\":\"c1\",\"rev\":\"r1\"}}]}";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_bounded(&compressed, Some("gzip"), 1024).unwrap();
        assert_eq!(decompressed, raw);
    }

    #[test]
    fn test_decompress_bounded_brotli_success() {
        let raw = b"{\"logs\":[{\"createMessage\":{\"convoId\":\"c2\",\"rev\":\"r2\"}}]}";
        let mut compressed = Vec::new();
        let mut reader = &raw[..];
        brotli::BrotliCompress(
            &mut reader,
            &mut compressed,
            &brotli::enc::BrotliEncoderParams::default(),
        )
        .unwrap();

        let decompressed = decompress_bounded(&compressed, Some("br"), 1024).unwrap();
        assert_eq!(decompressed, raw);
    }

    #[test]
    fn test_decompress_bounded_deflate_success() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let raw = b"{\"logs\":[{\"createMessage\":{\"convoId\":\"c3\",\"rev\":\"r3\"}}]}";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_bounded(&compressed, Some("deflate"), 1024).unwrap();
        assert_eq!(decompressed, raw);
    }

    #[test]
    fn test_decompress_bounded_rejects_unsupported_encoding() {
        let raw = b"dummy content";
        let res = decompress_bounded(raw, Some("zstd"), 1024);
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("Unsupported Content-Encoding: zstd"));
    }

    #[test]
    fn test_decompress_bounded_decompression_bomb_protection() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        // 100KB of zeros compresses to ~100 bytes
        let bomb = vec![0u8; 100 * 1024];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&bomb).unwrap();
        let compressed = encoder.finish().unwrap();

        // Budget of only 1KB must reject before completing decompression
        let res = decompress_bounded(&compressed, Some("gzip"), 1024);
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("exceeded limit of 1024 bytes"));
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_send_get_log_gzip_wire_counting_and_manual_decompression() {
        use chrono::Utc;
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let raw_json = serde_json::json!({
            "logs": [],
            "cursor": "cursor_gzip_test"
        });
        let raw_bytes = serde_json::to_vec(&raw_json).unwrap();

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw_bytes).unwrap();
        let compressed_bytes = encoder.finish().unwrap();

        let pds = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(compressed_bytes.clone()),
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
            did: "did:plc:test_gzip_wire".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = crate::services::AtProtoClient::new(state.clone());
        let url = format!("{}/xrpc/chat.bsky.convo.getLog", pds.uri());

        let (status, headers, body, encoded_bytes) = send_get_log_request(
            &client,
            &state,
            &session,
            &dpop_data,
            &url,
            None,
            MAX_GET_LOG_BODY_SIZE,
        )
        .await
        .unwrap();

        assert_eq!(status, 200);
        assert_eq!(encoded_bytes, compressed_bytes.len());
        assert_eq!(headers.get("content-encoding").unwrap(), "gzip");
        assert_eq!(body.as_ref(), raw_bytes.as_slice());
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_send_get_log_rejects_unsupported_content_encoding() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "zstd")
                    .set_body_bytes(vec![1, 2, 3, 4]),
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
            did: "did:plc:test_zstd_reject".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let client = crate::services::AtProtoClient::new(state.clone());
        let url = format!("{}/xrpc/chat.bsky.convo.getLog", pds.uri());

        let res = send_get_log_request(
            &client,
            &state,
            &session,
            &dpop_data,
            &url,
            None,
            MAX_GET_LOG_BODY_SIZE,
        )
        .await;

        assert!(
            res.is_err(),
            "Must reject unsupported content-encoding zstd"
        );
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("Unsupported Content-Encoding: zstd"));
    }

    #[tokio::test]
    #[ignore = "requires running PostgreSQL and Redis (DATABASE_URL and REDIS_URL)"]
    async fn test_prime_pass_bounds_logs_item_count_and_batches_watermarks() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;
        // Generate 1500 log items (exceeding MAX_PRIME_LOGS_PER_PAGE of 1000)
        let logs = (0..1500)
            .map(|i| {
                serde_json::json!({
                    "$type": "chat.bsky.convo.defs#logCreateMessage",
                    "convoId": format!("convo_{i}"),
                    "rev": format!("3lrev_{i:04}"),
                    "message": {
                        "id": format!("msg_{i}"),
                        "sender": { "did": "did:plc:sender" },
                        "text": "hello",
                        "sentAt": "2026-08-30T00:00:00Z"
                    }
                })
            })
            .collect::<Vec<_>>();

        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "cursor": "cursor_page_1",
                "logs": logs
            })))
            .mount(&pds)
            .await;

        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://localhost/test_nest_task3".to_string());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await
            .expect("DATABASE_URL connection must succeed when test is executed");

        let scheduler = ChatPollScheduler::new(pool.clone());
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
            push_db: Some(pool.clone()),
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

        let test_did = format!("did:plc:prime_bound_{}", uuid::Uuid::new_v4());
        let pds_host = pds.uri().replace("http://", "").replace("https://", "");
        scheduler
            .enroll_account(&test_did, &pds_host)
            .await
            .unwrap();

        let row = ChatPollRow {
            account_did: test_did.clone(),
            chat_cursor: None,
            next_poll_at: time::OffsetDateTime::now_utc(),
            last_poll_at: None,
            poll_tier: 1,
            foreground_lease_until: None,
            pds_host: pds_host.clone(),
            last_429_at: None,
            last_retry_after_secs: None,
            last_notified_message_id: None,
            primed_at: None,
            last_chat_activity_at: None,
            last_app_activity_at: None,
        };

        let session = crate::models::CatbirdSession {
            id: uuid::Uuid::new_v4(),
            did: test_did.clone(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            created_at: chrono::Utc::now(),
            last_used_at: chrono::Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let session_id = format!("sess_{}", uuid::Uuid::new_v4());
        let rate_budget = PdsRateBudget::new(20.0);

        let result = poll_account_with_session(
            &state,
            &pool,
            &scheduler,
            &rate_budget,
            &row,
            &session,
            &dpop_data,
            &session_id,
            1,
            std::time::Instant::now(),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("entry limit"));

        // Oversized pages retain the old cursor and every unprocessed event.
        let count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM chat_notified_watermarks WHERE account_did = $1")
                .bind(&test_did)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            count.0, 0,
            "No watermark may advance past a rejected oversized page"
        );

        // Clean up
        let _ = scheduler.unenroll_account(&test_did).await;
    }

    #[tokio::test]
    #[ignore = "requires running Redis (REDIS_URL)"]
    async fn test_fetch_log_page_parses_rate_limit_pressure_and_429_scopes() {
        use chrono::Utc;
        use uuid::Uuid;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;
        let reset_future = (now_epoch_secs() + 45).to_string();

        // 1. 200 OK with low RateLimit-Remaining (500/3000 = 16.7%) -> 2x pressure multiplier
        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .and(query_param("cursor", "c_pressure"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ratelimit-limit", "3000")
                    .insert_header("ratelimit-remaining", "500")
                    .insert_header("ratelimit-reset", reset_future.as_str())
                    .set_body_json(serde_json::json!({ "cursor": "c2", "logs": [] })),
            )
            .mount(&pds)
            .await;

        // 2. 429 with RateLimit-Remaining > 0 -> AccountOnly (upstream api.bsky.chat throttle)
        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .and(query_param("cursor", "c_acct_429"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("ratelimit-limit", "3000")
                    .insert_header("ratelimit-remaining", "2800")
                    .insert_header("retry-after", "20")
                    .set_body_json(serde_json::json!({ "error": "RateLimitExceeded" })),
            )
            .mount(&pds)
            .await;

        // 3. 429 with RateLimit-Remaining == 0 and no Retry-After -> PdsHost using RateLimit-Reset
        Mock::given(method("GET"))
            .and(path("/xrpc/chat.bsky.convo.getLog"))
            .and(query_param("cursor", "c_pds_429"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("ratelimit-limit", "3000")
                    .insert_header("ratelimit-remaining", "0")
                    .insert_header("ratelimit-reset", reset_future.as_str())
                    .set_body_json(serde_json::json!({ "error": "RateLimitExceeded" })),
            )
            .mount(&pds)
            .await;

        let config = crate::config::AppConfig::test_default();
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .expect("REDIS_URL connection must succeed");

        let state = Arc::new(crate::config::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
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
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = crate::models::CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:rl_scope_test".to_string(),
            handle: "user.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock_token".to_string(),
            refresh_token: "mock_refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
            member: None,
        };
        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key: jose_jwk::Key::from(&crypto_key),
            dpop_host_nonce: String::new(),
        };

        let host = "rl-scope.pds.invalid";
        let budget = PdsRateBudget::new(80.0);

        let res1 = fetch_log_page(
            &state,
            &session,
            &dpop_data,
            Some("c_pressure"),
            None,
            &budget,
            host,
        )
        .await
        .unwrap();
        assert!(matches!(res1, FetchLogOutcome::Success { status: 200, .. }));
        assert_eq!(budget.interval_multiplier(host), 2);

        let res2 = fetch_log_page(
            &state,
            &session,
            &dpop_data,
            Some("c_acct_429"),
            None,
            &budget,
            host,
        )
        .await
        .unwrap();
        assert_eq!(
            res2,
            FetchLogOutcome::PdsRateLimited {
                retry_after: 20,
                scope: RateLimitScope::AccountOnly,
                next_nonce: None,
            }
        );

        let res3 = fetch_log_page(
            &state,
            &session,
            &dpop_data,
            Some("c_pds_429"),
            None,
            &budget,
            host,
        )
        .await
        .unwrap();
        match res3 {
            FetchLogOutcome::PdsRateLimited {
                retry_after, scope, ..
            } => {
                assert_eq!(scope, RateLimitScope::PdsHost);
                assert!(
                    (35..=46).contains(&retry_after),
                    "expected retry_after derived from RateLimit-Reset (~45s), got {retry_after}s"
                );
            }
            other => panic!("expected PdsHost PdsRateLimited, got {other:?}"),
        }
    }
}

#[cfg(test)]
#[path = "reliability_tests.rs"]
mod reliability_tests;

/// The XRPC `error` code from an upstream error body, if any. Error bodies are not
/// logged verbatim: a `getLog` response can contain message text.
pub(super) fn xrpc_error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = value.get("error")?.as_str()?;
    let valid = !code.is_empty()
        && code.len() <= 64
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    valid.then(|| code.to_string())
}

#[cfg(test)]
mod xrpc_error_code_tests {
    use super::xrpc_error_code;

    #[test]
    fn extracts_only_well_formed_error_codes() {
        assert_eq!(
            xrpc_error_code(br#"{"error":"InvalidToken","message":"secret detail"}"#),
            Some("InvalidToken".to_string())
        );
        assert_eq!(xrpc_error_code(br#"{"logs":[{"text":"hello"}]}"#), None);
        assert_eq!(xrpc_error_code(br#"{"error":"has spaces in it"}"#), None);
        assert_eq!(xrpc_error_code(b"<html>bad gateway</html>"), None);
    }
}
