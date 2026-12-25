use crate::access;
use crate::auth::AuthenticatedUser;
use crate::config::AppState;
use crate::error::AppError;
use axum::{
    body::Body,
    http::{header, HeaderValue},
    response::Response,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const MAX_CONCURRENT_MEDIA_TRANSFERS: usize = 16;
pub const MAX_MEDIA_BLOB_BYTES: usize = 20 * 1024 * 1024; // 20 MiB
pub const MAX_AGGREGATE_MEDIA_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

const ALLOWED_MEDIA_MIME_TYPES: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "image/avif",
];

fn sanitize_media_content_type(raw: Option<&str>) -> (&'static str, bool) {
    if let Some(ct) = raw {
        if !ct.bytes().any(|b| b.is_ascii_control()) {
            let media_type = ct.split(';').next().unwrap_or("").trim();
            for &allowed in ALLOWED_MEDIA_MIME_TYPES {
                if media_type.eq_ignore_ascii_case(allowed) {
                    return (allowed, false);
                }
            }
        }
    }
    ("application/octet-stream", true)
}

static MEDIA_CONCURRENCY_SEMAPHORE: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_MEDIA_TRANSFERS)));
static ACTIVE_MEDIA_BYTES: AtomicUsize = AtomicUsize::new(0);

pub struct MediaByteGuard(pub usize);
impl Drop for MediaByteGuard {
    fn drop(&mut self) {
        if self.0 > 0 {
            ACTIVE_MEDIA_BYTES.fetch_sub(self.0, Ordering::SeqCst);
        }
    }
}

pub fn active_media_bytes() -> usize {
    ACTIVE_MEDIA_BYTES.load(Ordering::SeqCst)
}

pub fn active_media_available_permits() -> usize {
    MEDIA_CONCURRENCY_SEMAPHORE.available_permits()
}

struct GuardedMediaStream {
    data: Option<bytes::Bytes>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _byte_guard: MediaByteGuard,
}

impl n0_future::Stream for GuardedMediaStream {
    type Item = Result<bytes::Bytes, std::convert::Infallible>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if let Some(data) = self.data.take() {
            std::task::Poll::Ready(Some(Ok(data)))
        } else {
            std::task::Poll::Ready(None)
        }
    }
}

pub async fn get_media(
    state: &AppState,
    user: AuthenticatedUser,
    space: &str,
    did: &str,
    cid: &str,
) -> Result<Response, AppError> {
    // 1. Require verified member access in the Space for the requesting user
    access::check_member_access(state, space, &user.did).await?;

    // 2. Validate author DID is a verified member in the Space (or Space authority)
    access::check_member_access(state, space, did).await?;

    // 3. Validate CID syntax strictly (fail-closed before database or network)
    let parsed_cid = cid::Cid::try_from(cid).map_err(|_| AppError::NotFound("Not Found".into()))?;
    if parsed_cid.version() != cid::Version::V1
        || parsed_cid.hash().code() != 0x12
        || parsed_cid.hash().digest().len() != 32
    {
        return Err(AppError::NotFound("Not Found".into()));
    }

    // 4. Local active-accepted-record CID authorization before any Space media request.
    // Must match either exact record CID or an exact blob reference in record_json.
    // If unauthorized, unknown, or removed, return uniform 404 without hitting upstream.
    let record: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
        r#"
        SELECT jsonb_path_query_first(record_json, '$.** ? (@.ref."$link" == $cid).size', jsonb_build_object('cid', $3))
        FROM circle_records
        WHERE space_uri = $1
          AND author_did = $2
          AND deleted_at IS NULL
          AND NOT stale_key
          AND (
            cid = $3
            OR jsonb_path_exists(record_json, '$.**."$link" ? (@ == $cid)', jsonb_build_object('cid', $3))
          )
        LIMIT 1
        "#,
    )
    .bind(space)
    .bind(did)
    .bind(cid)
    .fetch_optional(&state.db)
    .await
    .map_err(AppError::Database)?;

    let Some((declared_size,)) = record else {
        return Err(AppError::NotFound("Not Found".into()));
    };
    // What the record says the blob weighs, so that small ones don't each hold
    // the room of the largest. The fetch is cut off there.
    let max_bytes = declared_size
        .and_then(|size| size.as_u64())
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| *size > 0)
        .map_or(MAX_MEDIA_BLOB_BYTES, |size| size.min(MAX_MEDIA_BLOB_BYTES));

    // Blobs of an encrypted Circle are ciphertext: never let an upstream media type
    // make a client treat them as renderable content.
    let space_type: Option<String> =
        sqlx::query_scalar("SELECT space_type FROM circles WHERE space_uri = $1")
            .bind(space)
            .fetch_optional(&state.db)
            .await
            .map_err(AppError::Database)?;
    let encrypted_space = space_type.as_deref() == Some(crate::validator::ENCRYPTED_SPACE_TYPE);

    // 5. Obtain an active Space credential before taking a media slot, so a slow
    // or failing exchange never holds one. Credentials last 600 s by default, so
    // a lapsed one is reacquired here (fresh key, actual exp) through a
    // still-authorized session, the requesting member's first, rather than
    // waiting for the next revision sweep. A failed acquisition is not retried
    // from this path for a minute.
    let credential = access::ensure_space_credential_for_request(state, space, Some(&user.did))
        .await
        .map_err(|_| AppError::NotFound("Not Found".into()))?;

    // 6. Enforce aggregate concurrent media transfer limit before upstream request
    let permit = MEDIA_CONCURRENCY_SEMAPHORE
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            AppError::TooManyRequests("Aggregate concurrent media transfer limit reached".into())
        })?;

    // Pre-reserve the blob's byte budget before fetching to bound peak resident memory
    let prev_bytes = ACTIVE_MEDIA_BYTES.fetch_add(max_bytes, Ordering::SeqCst);
    if prev_bytes + max_bytes > MAX_AGGREGATE_MEDIA_BYTES {
        ACTIVE_MEDIA_BYTES.fetch_sub(max_bytes, Ordering::SeqCst);
        return Err(AppError::TooManyRequests(
            "Aggregate active media byte budget exceeded".into(),
        ));
    }
    let mut byte_guard = MediaByteGuard(max_bytes);

    // 7. Resolve exact author #atproto_pds endpoint
    let author_doc = match state.did_resolver.resolve(did).await {
        Ok(doc) => doc,
        Err(_) => return Err(AppError::NotFound("Not Found".into())),
    };

    let (pds_endpoint, _) = match crate::access::resolve_pds_endpoint(&author_doc, did) {
        Ok(ep) => ep,
        Err(_) => return Err(AppError::NotFound("Not Found".into())),
    };

    // 8. Fetch blob via SpaceClient with the active Space credential, signed for
    // the blob owner's DID (the repo-read audience)
    let (content_type, bytes) = match state
        .space_client
        .get_blob(
            &pds_endpoint,
            space,
            did,
            cid,
            &credential.token,
            &credential.signing_key,
            max_bytes,
        )
        .await
    {
        Ok(res) => res,
        Err(e) => {
            crate::access::evict_rejected_credential(
                &state.credential_store,
                space,
                &credential.token,
                &e,
            )
            .await;
            // The caller may try a failed transfer again; anything else is
            // the same 404 as a blob that isn't there.
            return Err(match e {
                AppError::Internal(_) => AppError::Internal("Media transfer failed".into()),
                _ => AppError::NotFound("Not Found".into()),
            });
        }
    };

    // 9. Layered enforcement: per-response streaming cap and release unused byte budget
    if bytes.len() > max_bytes {
        return Err(AppError::InvalidRequest(
            "Media blob size exceeds maximum permitted size".into(),
        ));
    }

    // 10. Verify SHA-256 multihash of fetched bytes matches the requested CID before serving
    let actual_digest = Sha256::digest(&bytes);
    if &actual_digest[..] != parsed_cid.hash().digest() {
        return Err(AppError::NotFound("Not Found".into()));
    }

    let byte_len = bytes.len();
    let unused = max_bytes.saturating_sub(byte_len);
    if unused > 0 {
        ACTIVE_MEDIA_BYTES.fetch_sub(unused, Ordering::SeqCst);
        byte_guard.0 = byte_len;
    }

    let (safe_content_type, force_attachment) = if encrypted_space {
        ("application/octet-stream", true)
    } else {
        sanitize_media_content_type(content_type.as_deref())
    };
    let header_val = HeaderValue::from_static(safe_content_type);

    let stream = GuardedMediaStream {
        data: Some(bytes::Bytes::from(bytes)),
        _permit: permit,
        _byte_guard: byte_guard,
    };

    let mut builder = Response::builder()
        .header(header::CONTENT_TYPE, header_val)
        .header(header::CONTENT_LENGTH, byte_len)
        .header(header::CACHE_CONTROL, "no-store, private")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        );
    if force_attachment {
        builder = builder.header(header::CONTENT_DISPOSITION, "attachment");
    }

    let response = builder
        .body(Body::from_stream(stream))
        .map_err(|e| AppError::Internal(format!("Failed to build response: {e}")))?;

    Ok(response)
}
