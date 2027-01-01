//! First-party Catbird Moderation Service intake (`did:web:api.catbird.blue#atproto_labeler`).
//!
//! Handles `POST /xrpc/com.atproto.moderation.createReport` with dual authentication and
//! privacy-preserving routing:
//! - **PDS `ServiceJWT` (`Authorization: Bearer <compact_jwt>`):** Direct ATProto XRPC / PDS
//!   `atproto-proxy: did:web:api.catbird.blue#atproto_labeler` reports are verified against the
//!   reporter's `#atproto` DID document key and stored directly in `catbird_moderation_reports`.
//! - **Nest gateway session (`Bearer <session_uuid>` / `catbird_session` cookie):**
//!   - When `atproto-proxy` targets Catbird's own `<gateway_did>#atproto_labeler` (e.g.
//!     `did:web:api.catbird.blue#atproto_labeler`), the report is stored directly in
//!     `catbird_moderation_reports` and never forwarded to an external PDS or labeler.
//!   - When `atproto-proxy` is omitted or targets a public third-party labeler (such as Bluesky's
//!     `did:plc:ar7c4by46qjdydhdevvrndac#atproto_labeler`), a defense-in-depth leak guard refuses
//!     any payload carrying private Catbird Circle URIs or Catbird encrypted-chat report markers,
//!     and transparently delegates public Bluesky reports/appeals to [`crate::handlers::atproto::proxy_xrpc`].

use std::sync::{Arc, OnceLock};

use axum::{
    body::{Body, Bytes},
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use dashmap::DashMap;
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Row};

use crate::{
    config::AppState,
    error::{AppError, AppResult},
    middleware::{authenticate_session_headers, RequestId, SessionDpopData},
    models::CatbirdSession,
    services::{
        push::gateway::{
            authenticate_pds_service_jwt_with_resolver, HttpMlsDsIdentityResolver,
            MlsDsIdentityResolver,
        },
        validated_atproto_proxy_with_extra,
    },
};

const CREATE_REPORT_NSID: &str = "com.atproto.moderation.createReport";
const MAX_REASON_TYPE_BYTES: usize = 256;
const MAX_REASON_BYTES: usize = 20_000;
const MAX_SUBJECT_TYPE_BYTES: usize = 256;
const MAX_URI_BYTES: usize = 2048;
const MAX_ID_FIELD_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub struct ParsedModerationReport {
    pub reason_type: String,
    pub reason: Option<String>,
    pub subject: Value,
    pub subject_type: String,
    pub subject_did: Option<String>,
    pub subject_uri: Option<String>,
    pub subject_cid: Option<String>,
    pub convo_id: Option<String>,
    pub message_id: Option<String>,
    pub mod_tool: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct StoredModerationReport {
    pub id: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReportOutput {
    pub id: i64,
    pub reason_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub subject: Value,
    pub reported_by: String,
    pub created_at: String,
}

#[async_trait::async_trait]
pub trait ModerationReportStore: Send + Sync {
    async fn insert_report(
        &self,
        reported_by: &str,
        auth_mode: &'static str,
        report: &ParsedModerationReport,
    ) -> AppResult<StoredModerationReport>;
}

pub struct PostgresModerationReportStore {
    pool: PgPool,
}

impl PostgresModerationReportStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl ModerationReportStore for PostgresModerationReportStore {
    async fn insert_report(
        &self,
        reported_by: &str,
        auth_mode: &'static str,
        report: &ParsedModerationReport,
    ) -> AppResult<StoredModerationReport> {
        let row = sqlx::query(
            r#"
            INSERT INTO catbird_moderation_reports (
                reported_by,
                reason_type,
                reason,
                subject,
                subject_type,
                subject_did,
                subject_uri,
                subject_cid,
                convo_id,
                message_id,
                mod_tool,
                auth_mode
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id, created_at
            "#,
        )
        .bind(reported_by)
        .bind(&report.reason_type)
        .bind(report.reason.as_deref())
        .bind(&report.subject)
        .bind(&report.subject_type)
        .bind(report.subject_did.as_deref())
        .bind(report.subject_uri.as_deref())
        .bind(report.subject_cid.as_deref())
        .bind(report.convo_id.as_deref())
        .bind(report.message_id.as_deref())
        .bind(report.mod_tool.as_ref())
        .bind(auth_mode)
        .fetch_one(&self.pool)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "Failed to persist Catbird moderation report");
            AppError::Internal("Moderation report intake unavailable".into())
        })?;

        let id: i64 = row.try_get("id").map_err(|err| {
            tracing::error!(error = %err, "Failed reading moderation report id");
            AppError::Internal("Moderation report intake unavailable".into())
        })?;
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(|err| {
            tracing::error!(error = %err, "Failed reading moderation report created_at");
            AppError::Internal("Moderation report intake unavailable".into())
        })?;

        Ok(StoredModerationReport { id, created_at })
    }
}

fn bearer_looks_like_compact_jwt(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())?;
    if token.contains('.') {
        Some(raw)
    } else {
        None
    }
}

pub(crate) fn configured_gateway_bare_dids(state: &AppState) -> Vec<String> {
    let mut out = Vec::with_capacity(3);
    let mut push_bare = |raw: &str| {
        let bare = raw.trim().split_once('#').map_or(raw.trim(), |(d, _)| d);
        if !bare.is_empty() && !out.iter().any(|existing| existing == bare) {
            out.push(bare.to_string());
        }
    };
    if let Ok(parsed) = url::Url::parse(&state.config.server.base_url) {
        if let Some(host) = parsed.host_str() {
            push_bare(&format!("did:web:{}", host.to_ascii_lowercase()));
        }
    }
    if let Some(did) = state.config.mls.gateway_did.as_deref() {
        push_bare(did);
    }
    if let Some(did) = state.config.push.service_did.as_deref() {
        push_bare(did);
    }
    out
}

pub(crate) fn proxy_targets_catbird_labeler(state: &AppState, normalized_proxy: &str) -> bool {
    let Some((did_part, "atproto_labeler")) = normalized_proxy.split_once('#') else {
        return false;
    };
    configured_gateway_bare_dids(state)
        .iter()
        .any(|gw_did| gw_did == did_part)
}

/// Whether the target is Catbird's own Ozone labeler, which may receive private reports.
fn proxy_targets_catbird_ozone(state: &AppState, normalized_proxy: &str) -> bool {
    match (
        state.config.moderation.labeler_did.as_deref(),
        normalized_proxy.split_once('#'),
    ) {
        (Some(ours), Some((did, "atproto_labeler"))) => !ours.is_empty() && did == ours,
        _ => false,
    }
}

fn is_valid_did_string(did: &str) -> bool {
    !did.is_empty()
        && did.len() <= MAX_ID_FIELD_BYTES
        && !did.contains('#')
        && (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && petrel_core::Did::parse(did).is_ok()
}

fn extract_did_from_at_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("at://")?;
    let authority = rest.split(['/', '?']).next()?;
    if is_valid_did_string(authority) {
        Some(authority.to_string())
    } else {
        None
    }
}

pub fn parse_and_validate_create_report_input(
    raw_body: &[u8],
) -> AppResult<ParsedModerationReport> {
    let value: Value = serde_json::from_slice(raw_body)
        .map_err(|_| AppError::BadRequest("Invalid createReport JSON body".into()))?;
    let Some(obj) = value.as_object() else {
        return Err(AppError::BadRequest(
            "createReport body must be a JSON object".into(),
        ));
    };

    const ALLOWED_TOP_KEYS: &[&str] = &["$type", "reasonType", "reason", "subject", "modTool"];
    if obj
        .keys()
        .any(|key| !ALLOWED_TOP_KEYS.contains(&key.as_str()))
    {
        return Err(AppError::BadRequest(
            "Unexpected field in createReport request".into(),
        ));
    }

    let reason_type = obj
        .get("reasonType")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_REASON_TYPE_BYTES
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .ok_or_else(|| AppError::BadRequest("Invalid or missing createReport reasonType".into()))?
        .to_string();

    let reason = match obj.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.len() > MAX_REASON_BYTES {
                return Err(AppError::BadRequest(
                    "createReport reason exceeds maximum length".into(),
                ));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(AppError::BadRequest(
                "createReport reason must be a string".into(),
            ));
        }
    };

    let mod_tool = match obj.get("modTool") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let Some(mt_obj) = v.as_object() else {
                return Err(AppError::BadRequest(
                    "createReport modTool must be an object".into(),
                ));
            };
            let name_ok = mt_obj
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| !n.trim().is_empty() && n.len() <= MAX_ID_FIELD_BYTES);
            if !name_ok {
                return Err(AppError::BadRequest(
                    "createReport modTool.name is required".into(),
                ));
            }
            if let Some(meta) = mt_obj.get("meta") {
                if !meta.is_null() && !meta.is_object() {
                    return Err(AppError::BadRequest(
                        "createReport modTool.meta must be an object".into(),
                    ));
                }
            }
            Some(v.clone())
        }
    };

    let subject_val = obj
        .get("subject")
        .ok_or_else(|| AppError::BadRequest("Missing createReport subject".into()))?;
    let Some(subject_obj) = subject_val.as_object() else {
        return Err(AppError::BadRequest(
            "createReport subject must be a JSON object".into(),
        ));
    };
    if subject_obj.len() > 16 {
        return Err(AppError::BadRequest(
            "createReport subject contains too many fields".into(),
        ));
    }
    let subject_type = subject_obj
        .get("$type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_SUBJECT_TYPE_BYTES
                && s.contains('.')
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .ok_or_else(|| AppError::BadRequest("Missing or invalid subject.$type".into()))?
        .to_string();

    let mut subject_did: Option<String> = None;
    let mut subject_uri: Option<String> = None;
    let mut subject_cid: Option<String> = None;
    let mut convo_id: Option<String> = None;
    let mut message_id: Option<String> = None;

    match subject_type.as_str() {
        "com.atproto.admin.defs#repoRef" => {
            let did = subject_obj
                .get("did")
                .and_then(Value::as_str)
                .filter(|d| is_valid_did_string(d))
                .ok_or_else(|| AppError::BadRequest("Invalid repoRef.did".into()))?;
            subject_did = Some(did.to_string());
        }
        "com.atproto.repo.strongRef" => {
            let uri = subject_obj
                .get("uri")
                .and_then(Value::as_str)
                .filter(|u| {
                    u.starts_with("at://")
                        && u.len() <= MAX_URI_BYTES
                        && !u.chars().any(|c| c.is_control() || c.is_whitespace())
                })
                .ok_or_else(|| AppError::BadRequest("Invalid strongRef.uri".into()))?;
            let cid = subject_obj
                .get("cid")
                .and_then(Value::as_str)
                .filter(|c| {
                    !c.is_empty()
                        && c.len() <= MAX_ID_FIELD_BYTES
                        && !c.chars().any(|ch| ch.is_control() || ch.is_whitespace())
                })
                .ok_or_else(|| AppError::BadRequest("Invalid strongRef.cid".into()))?;
            subject_did = extract_did_from_at_uri(uri);
            subject_uri = Some(uri.to_string());
            subject_cid = Some(cid.to_string());
        }
        "chat.bsky.convo.defs#messageRef" => {
            let did = subject_obj
                .get("did")
                .and_then(Value::as_str)
                .filter(|d| is_valid_did_string(d))
                .ok_or_else(|| AppError::BadRequest("Invalid messageRef.did".into()))?;
            let convo = subject_obj
                .get("convoId")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= MAX_ID_FIELD_BYTES
                        && !s.chars().any(|c| c.is_control())
                })
                .ok_or_else(|| AppError::BadRequest("Invalid messageRef.convoId".into()))?;
            let msg = subject_obj
                .get("messageId")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= MAX_ID_FIELD_BYTES
                        && !s.chars().any(|c| c.is_control())
                })
                .ok_or_else(|| AppError::BadRequest("Invalid messageRef.messageId".into()))?;
            subject_did = Some(did.to_string());
            convo_id = Some(convo.to_string());
            message_id = Some(msg.to_string());
        }
        "chat.bsky.convo.defs#convoRef" => {
            let did = subject_obj
                .get("did")
                .and_then(Value::as_str)
                .filter(|d| is_valid_did_string(d))
                .ok_or_else(|| AppError::BadRequest("Invalid convoRef.did".into()))?;
            let convo = subject_obj
                .get("convoId")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= MAX_ID_FIELD_BYTES
                        && !s.chars().any(|c| c.is_control())
                })
                .ok_or_else(|| AppError::BadRequest("Invalid convoRef.convoId".into()))?;
            subject_did = Some(did.to_string());
            convo_id = Some(convo.to_string());
        }
        _ => {
            if let Some(d) = subject_obj
                .get("did")
                .and_then(Value::as_str)
                .filter(|d| is_valid_did_string(d))
            {
                subject_did = Some(d.to_string());
            }
            if let Some(u) = subject_obj
                .get("uri")
                .and_then(Value::as_str)
                .filter(|u| u.len() <= MAX_URI_BYTES && !u.chars().any(|c| c.is_control()))
            {
                if subject_did.is_none() {
                    subject_did = extract_did_from_at_uri(u);
                }
                subject_uri = Some(u.to_string());
            }
            if let Some(c) = subject_obj
                .get("cid")
                .and_then(Value::as_str)
                .filter(|c| c.len() <= MAX_ID_FIELD_BYTES && !c.chars().any(|ch| ch.is_control()))
            {
                subject_cid = Some(c.to_string());
            }
            if let Some(cid) = subject_obj
                .get("convoId")
                .and_then(Value::as_str)
                .filter(|c| c.len() <= MAX_ID_FIELD_BYTES && !c.chars().any(|ch| ch.is_control()))
            {
                convo_id = Some(cid.to_string());
            }
            if let Some(mid) = subject_obj
                .get("messageId")
                .and_then(Value::as_str)
                .filter(|m| m.len() <= MAX_ID_FIELD_BYTES && !m.chars().any(|ch| ch.is_control()))
            {
                message_id = Some(mid.to_string());
            }
        }
    }

    Ok(ParsedModerationReport {
        reason_type,
        reason,
        subject: subject_val.clone(),
        subject_type,
        subject_did,
        subject_uri,
        subject_cid,
        convo_id,
        message_id,
        mod_tool,
    })
}

/// Defense-in-depth leak guard: detects private Catbird Circle / Partridge / MLS chat identifiers
/// so a report missing `atproto-proxy: did:web:api.catbird.blue#atproto_labeler` can never leak
/// private Circle URIs or MLS chat metadata to a third-party labeler.
pub fn is_private_catbird_moderation_payload(raw_body: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(raw_body) else {
        return false;
    };
    if let Some(reason) = val.get("reason").and_then(Value::as_str) {
        if reason.starts_with("Catbird Circle report")
            || reason.starts_with("Catbird encrypted chat report")
        {
            return true;
        }
    }
    if let Some(subject) = val.get("subject").and_then(Value::as_object) {
        if let Some(t) = subject.get("$type").and_then(Value::as_str) {
            if t.starts_with("blue.catbird.circle.")
                || t.starts_with("blue.catbird.chat.")
                || t.starts_with("blue.catbird.mlsChat.")
                || t.starts_with("blue.catbird.partridge.")
            {
                return true;
            }
        }
        if let Some(uri) = subject.get("uri").and_then(Value::as_str) {
            if uri.contains("/blue.catbird.circle.")
                || uri.contains("/blue.catbird.chat.")
                || uri.contains("/blue.catbird.mlsChat.")
                || uri.contains("/blue.catbird.partridge.")
                || uri.contains("?space=")
            {
                return true;
            }
        }
    }
    false
}

struct FallbackModerationJwtVerifier {
    resolver: HttpMlsDsIdentityResolver,
    jti_replay_cache: DashMap<(String, String), i64>,
}

static FALLBACK_VERIFIER: OnceLock<FallbackModerationJwtVerifier> = OnceLock::new();

fn fallback_verifier(state: &AppState) -> &'static FallbackModerationJwtVerifier {
    FALLBACK_VERIFIER.get_or_init(|| {
        let plc_url = std::env::var("PLC_DIRECTORY_URL")
            .unwrap_or_else(|_| "https://plc.directory".to_string());
        FallbackModerationJwtVerifier {
            resolver: HttpMlsDsIdentityResolver::new(state.raw_http_client.clone(), plc_url),
            jti_replay_cache: DashMap::new(),
        }
    })
}

async fn authenticate_moderation_jwt_for_state(
    state: &AppState,
    raw_auth: &str,
    override_resolver: Option<&dyn MlsDsIdentityResolver>,
    override_replay_cache: Option<&DashMap<(String, String), i64>>,
) -> AppResult<String> {
    let allowed = configured_gateway_bare_dids(state);
    let allowed_refs: Vec<&str> = allowed.iter().map(String::as_str).collect();
    let default_gw = allowed.first().map(String::as_str);

    if let (Some(resolver), Some(cache)) = (override_resolver, override_replay_cache) {
        return authenticate_pds_service_jwt_with_resolver(
            resolver,
            cache,
            Some(raw_auth),
            CREATE_REPORT_NSID,
            &["atproto_labeler", "atproto_gateway"],
            "moderation_report",
            false,
            default_gw,
            &allowed_refs,
        )
        .await;
    }

    if let Some(push) = state.push.as_ref() {
        return push
            .gateway
            .authenticate_moderation_service_jwt(Some(raw_auth), &allowed_refs)
            .await;
    }

    let fb = fallback_verifier(state);
    authenticate_pds_service_jwt_with_resolver(
        &fb.resolver,
        &fb.jti_replay_cache,
        Some(raw_auth),
        CREATE_REPORT_NSID,
        &["atproto_labeler", "atproto_gateway"],
        "moderation_report",
        false,
        default_gw,
        &allowed_refs,
    )
    .await
}

async fn store_and_render_report(
    store: &dyn ModerationReportStore,
    reported_by: String,
    auth_mode: &'static str,
    raw_body: &[u8],
) -> AppResult<Response> {
    let parsed = parse_and_validate_create_report_input(raw_body)?;
    let stored = store
        .insert_report(&reported_by, auth_mode, &parsed)
        .await?;
    tracing::debug!(
        report_id = stored.id,
        subject_type = %parsed.subject_type,
        auth_mode = auth_mode,
        "Stored first-party Catbird moderation report"
    );
    let out = CreateReportOutput {
        id: stored.id,
        reason_type: parsed.reason_type,
        reason: parsed.reason,
        subject: parsed.subject,
        reported_by,
        created_at: stored
            .created_at
            .to_rfc3339_opts(SecondsFormat::Millis, true),
    };
    Ok((StatusCode::OK, Json(out)).into_response())
}

/// Production Axum handler for `POST /xrpc/com.atproto.moderation.createReport`.
pub async fn create_report(
    State(state): State<Arc<AppState>>,
    req_extensions: Option<Extension<RequestId>>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Response> {
    let store = state.push_db.as_ref().cloned().map(|pool| {
        Arc::new(PostgresModerationReportStore::new(pool)) as Arc<dyn ModerationReportStore>
    });
    create_report_with_components(
        state,
        req_extensions,
        raw_query,
        headers,
        body,
        store,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_report_with_components(
    state: Arc<AppState>,
    req_extensions: Option<Extension<RequestId>>,
    raw_query: Option<String>,
    headers: HeaderMap,
    body: Bytes,
    store: Option<Arc<dyn ModerationReportStore>>,
    override_session: Option<(CatbirdSession, SessionDpopData)>,
    override_resolver: Option<&dyn MlsDsIdentityResolver>,
    override_replay_cache: Option<&DashMap<(String, String), i64>>,
) -> AppResult<Response> {
    if let Some(raw_auth) = bearer_looks_like_compact_jwt(&headers) {
        let caller_did = authenticate_moderation_jwt_for_state(
            &state,
            raw_auth,
            override_resolver,
            override_replay_cache,
        )
        .await?;
        if let Err(retry_after) = state
            .rate_limit
            .session_limiter
            .check(
                &format!("service_jwt:{caller_did}"),
                &state.rate_limit.session_config,
            )
            .await
        {
            return Err(AppError::RateLimitExceeded { retry_after });
        }
        if let Some(proxy_target) = validated_atproto_proxy_with_extra(&headers, &[])? {
            if !proxy_targets_catbird_labeler(&state, &proxy_target) {
                return Err(AppError::BadRequest(
                    "ServiceJWT createReport cannot proxy to third-party labeler".into(),
                ));
            }
        }
        let store = store.ok_or_else(|| {
            AppError::ServiceUnavailable("Moderation report store is not configured".into())
        })?;
        return store_and_render_report(store.as_ref(), caller_did, "service_jwt", &body).await;
    }

    let (session, dpop_data) = match override_session {
        Some(pair) => pair,
        None => authenticate_session_headers(&state, &headers).await?,
    };
    if let Err(retry_after) = state
        .rate_limit
        .session_limiter
        .check(&session.id.to_string(), &state.rate_limit.session_config)
        .await
    {
        return Err(AppError::RateLimitExceeded { retry_after });
    }

    let normalized_proxy = validated_atproto_proxy_with_extra(&headers, &[])?;
    if let Some(ref target) = normalized_proxy {
        if proxy_targets_catbird_labeler(&state, target) {
            let store = store.ok_or_else(|| {
                AppError::ServiceUnavailable("Moderation report store is not configured".into())
            })?;
            return store_and_render_report(
                store.as_ref(),
                session.did.clone(),
                "gateway_session",
                &body,
            )
            .await;
        }
    }

    let for_our_ozone = normalized_proxy
        .as_deref()
        .is_some_and(|target| proxy_targets_catbird_ozone(&state, target));
    if !for_our_ozone && is_private_catbird_moderation_payload(&body) {
        return Err(AppError::BadRequest(
            "Private Catbird Circle and encrypted chat reports must target Catbird moderation"
                .into(),
        ));
    }

    crate::handlers::atproto::proxy_xrpc(
        State(state),
        Extension(session),
        req_extensions,
        Some(Extension(dpop_data)),
        Method::POST,
        Path(CREATE_REPORT_NSID.to_string()),
        RawQuery(raw_query),
        headers,
        Body::from(body),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::services::{
        build_hardened_http_client, build_hardened_raw_http_client, DpopNonceCache,
    };
    use axum::body::to_bytes;
    use axum::http::HeaderValue;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey};
    use petrel::crypto::{
        ATProtoJWTVerificationKey as SpaceVerifyingKey, ATProtoKeyCurve, PublicKey,
    };
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Mutex;
    use uuid::Uuid;

    #[derive(Default)]
    struct InMemoryReportStore {
        next_id: AtomicI64,
        rows: Mutex<Vec<(i64, String, &'static str, ParsedModerationReport)>>,
    }

    #[async_trait::async_trait]
    impl ModerationReportStore for InMemoryReportStore {
        async fn insert_report(
            &self,
            reported_by: &str,
            auth_mode: &'static str,
            report: &ParsedModerationReport,
        ) -> AppResult<StoredModerationReport> {
            let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
            self.rows.lock().unwrap().push((
                id,
                reported_by.to_string(),
                auth_mode,
                report.clone(),
            ));
            Ok(StoredModerationReport {
                id,
                created_at: Utc::now(),
            })
        }
    }

    struct StaticKeyResolver {
        keys: HashMap<String, SpaceVerifyingKey>,
    }

    #[async_trait::async_trait]
    impl MlsDsIdentityResolver for StaticKeyResolver {
        async fn resolve_user_mls_service_did(&self, _account_did: &str) -> anyhow::Result<String> {
            anyhow::bail!("unused in moderation tests")
        }

        async fn resolve_ds_atproto_key(
            &self,
            caller_ds_did: &str,
            _force_refresh: bool,
        ) -> anyhow::Result<SpaceVerifyingKey> {
            self.keys
                .get(caller_ds_did)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown DID"))
        }
    }

    fn p256_verifying_key(secret: &p256::SecretKey) -> SpaceVerifyingKey {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let encoded = secret.public_key().to_encoded_point(true);
        SpaceVerifyingKey::from_public_key(
            &PublicKey::from_sec1(ATProtoKeyCurve::P256, encoded.as_bytes()).unwrap(),
        )
    }

    fn mint_service_jwt(secret: &p256::SecretKey, claims: &Value) -> String {
        let header_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({"alg": "ES256", "typ": "JWT"})).unwrap());
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let signing_key = SigningKey::from(secret);
        let sig: P256Signature = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{sig_b64}")
    }

    const OZONE_DID: &str = "did:plc:ozoneaaa2222bbbb3333cccc";

    async fn build_test_state(pds_url: &str) -> (Arc<AppState>, CatbirdSession, SessionDpopData) {
        let mut config = AppConfig::test_default();
        config.server.base_url = "https://api.catbird.blue".to_string();
        config.mls.gateway_did = Some("did:web:api.catbird.blue".to_string());
        config.moderation.labeler_did = Some(OZONE_DID.to_string());

        let http_client = build_hardened_http_client().unwrap();
        let raw_http_client = build_hardened_raw_http_client().unwrap();
        let redis_client = redis::Client::open(config.redis.url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();

        let state = Arc::new(AppState {
            config: Arc::new(config),
            http_client,
            raw_http_client,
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
            dpop_nonce_cache: Arc::new(DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
            xrpc_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(512)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:reporteraaaa2222bbbb3333".into(),
            handle: "reporter.test".into(),
            pds_url: pds_url.to_string(),
            access_token: "mock-access".into(),
            refresh_token: "mock-refresh".into(),
            scopes: vec!["atproto".into()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".into()],
            member: None,
        };
        let sk = p256::SecretKey::random(&mut rand::thread_rng());
        let ck = jose_jwk::crypto::Key::from(sk);
        let dpop = SessionDpopData {
            dpop_key: jose_jwk::Key::from(&ck),
            dpop_host_nonce: String::new(),
        };
        (state, session, dpop)
    }

    #[tokio::test]
    async fn gateway_session_circle_and_mls_chat_reports_stay_local_and_never_hit_pds() {
        let pds = wiremock::MockServer::start().await;
        let (state, session, dpop) = build_test_state(&pds.uri()).await;
        let store = Arc::new(InMemoryReportStore::default());

        let mut headers = HeaderMap::new();
        headers.insert(
            "atproto-proxy",
            HeaderValue::from_static("did:web:api.catbird.blue#atproto_labeler"),
        );

        // 1. Circle post strongRef report
        let circle_body = serde_json::to_vec(&json!({
            "reasonType": "com.atproto.moderation.defs#reasonSpam",
            "reason": "Catbird Circle report. Circle: 0195f1a0-0000-7000-8000-000000000001",
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at://did:plc:authorbbbb2222cccc333344/blue.catbird.circle.post/3lxyz123",
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            }
        }))
        .unwrap();

        let resp1 = create_report_with_components(
            state.clone(),
            None,
            None,
            headers.clone(),
            Bytes::from(circle_body),
            Some(store.clone()),
            Some((session.clone(), dpop.clone())),
            None,
            None,
        )
        .await
        .expect("circle report intake succeeds");
        assert_eq!(resp1.status(), StatusCode::OK);
        let json1: Value =
            serde_json::from_slice(&to_bytes(resp1.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(json1["id"], 1);
        assert_eq!(json1["reportedBy"], session.did);
        assert_eq!(json1["subject"]["$type"], "com.atproto.repo.strongRef");

        // 2. Encrypted MLS chat messageRef open-union report
        let chat_body = serde_json::to_vec(&json!({
            "reasonType": "com.atproto.moderation.defs#reasonRude",
            "reason": "Catbird encrypted chat report",
            "subject": {
                "$type": "chat.bsky.convo.defs#messageRef",
                "did": "did:plc:sendercccc2222dddd333344",
                "convoId": "convo-uuid-1234",
                "messageId": "msg-seq-42"
            }
        }))
        .unwrap();

        let resp2 = create_report_with_components(
            state,
            None,
            None,
            headers,
            Bytes::from(chat_body),
            Some(store.clone()),
            Some((session, dpop)),
            None,
            None,
        )
        .await
        .expect("mls chat report intake succeeds");
        assert_eq!(resp2.status(), StatusCode::OK);
        let json2: Value =
            serde_json::from_slice(&to_bytes(resp2.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(json2["id"], 2);
        assert_eq!(json2["subject"]["$type"], "chat.bsky.convo.defs#messageRef");
        assert_eq!(json2["subject"]["convoId"], "convo-uuid-1234");
        assert_eq!(json2["subject"]["messageId"], "msg-seq-42");

        // Zero upstream PDS calls were made
        assert!(pds.received_requests().await.unwrap().is_empty());

        let rows = store.rows.lock().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].3.subject_did.as_deref(),
            Some("did:plc:authorbbbb2222cccc333344")
        );
        assert_eq!(rows[0].2, "gateway_session");
        assert_eq!(
            rows[1].3.subject_did.as_deref(),
            Some("did:plc:sendercccc2222dddd333344")
        );
        assert_eq!(rows[1].3.convo_id.as_deref(), Some("convo-uuid-1234"));
        assert_eq!(rows[1].3.message_id.as_deref(), Some("msg-seq-42"));
    }

    #[tokio::test]
    async fn pds_service_jwt_report_authenticates_and_prevents_replay() {
        let (state, _session, _dpop) = build_test_state("https://pds.example").await;
        let store = Arc::new(InMemoryReportStore::default());
        let caller_did = "did:plc:extcaller2222bbbb3333444";
        let sk = p256::SecretKey::random(&mut rand::thread_rng());
        let mut keys = HashMap::new();
        keys.insert(caller_did.to_string(), p256_verifying_key(&sk));
        let resolver = StaticKeyResolver { keys };
        let replay_cache: DashMap<(String, String), i64> = DashMap::new();

        let now = Utc::now().timestamp();
        let jwt = mint_service_jwt(
            &sk,
            &json!({
                "iss": caller_did,
                "aud": "did:web:api.catbird.blue",
                "lxm": "com.atproto.moderation.createReport",
                "iat": now,
                "exp": now + 60,
                "jti": "nonce-report-001"
            }),
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
        );

        let body = Bytes::from(
            serde_json::to_vec(&json!({
                "reasonType": "com.atproto.moderation.defs#reasonOther",
                "subject": {
                    "$type": "com.atproto.admin.defs#repoRef",
                    "did": "did:plc:targetdddd2222eeee333344"
                }
            }))
            .unwrap(),
        );

        let resp = create_report_with_components(
            state.clone(),
            None,
            None,
            headers.clone(),
            body.clone(),
            Some(store.clone()),
            None,
            Some(&resolver),
            Some(&replay_cache),
        )
        .await
        .expect("valid ServiceJWT report succeeds");
        assert_eq!(resp.status(), StatusCode::OK);
        let payload: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(payload["reportedBy"], caller_did);
        assert!(payload.get("reason").is_none());

        // Replaying the same ServiceJWT must be rejected with 401
        let replay_err = create_report_with_components(
            state,
            None,
            None,
            headers,
            body,
            Some(store),
            None,
            Some(&resolver),
            Some(&replay_cache),
        )
        .await
        .expect_err("replayed ServiceJWT must fail");
        match replay_err {
            AppError::AtprotoResponse { status, .. } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }
            other => panic!("expected 401 AtprotoResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn leak_guard_blocks_private_circle_and_chat_reports_to_third_party_labelers() {
        let pds = wiremock::MockServer::start().await;
        let (state, session, dpop) = build_test_state(&pds.uri()).await;
        let store = Arc::new(InMemoryReportStore::default());

        let mut bsky_headers = HeaderMap::new();
        bsky_headers.insert(
            "atproto-proxy",
            HeaderValue::from_static("did:plc:ar7c4by46qjdydhdevvrndac#atproto_labeler"),
        );

        let leaked_circle_body = Bytes::from(
            serde_json::to_vec(&json!({
                "reasonType": "com.atproto.moderation.defs#reasonSpam",
                "reason": "Catbird Circle report. Circle: secret-space",
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:authorbbbb2222cccc333344/blue.catbird.circle.post/3lxyz123",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
                }
            }))
            .unwrap(),
        );

        let err = create_report_with_components(
            state,
            None,
            None,
            bsky_headers,
            leaked_circle_body,
            Some(store),
            Some((session, dpop)),
            None,
            None,
        )
        .await
        .expect_err("private Circle report aimed at Bluesky labeler must be refused");
        assert!(matches!(err, AppError::BadRequest(_)));
        assert!(pds.received_requests().await.unwrap().is_empty());

        let partridge_subject = serde_json::to_vec(&json!({
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at://did:plc:authorbbbb2222cccc333344/blue.catbird.partridge.mailboxKeys/self",
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            }
        }))
        .unwrap();
        assert!(is_private_catbird_moderation_payload(&partridge_subject));
    }

    #[tokio::test]
    async fn private_reports_reach_the_configured_catbird_labeler() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let target = format!("{OZONE_DID}#atproto_labeler");
        let pds = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.moderation.createReport"))
            .and(header("atproto-proxy", target.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 7 })))
            .expect(2)
            .mount(&pds)
            .await;

        let circle = json!({
            "reasonType": "com.atproto.moderation.defs#reasonSpam",
            "reason": "Catbird Circle report. Circle: a-circle",
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at://did:plc:authorbbbb2222cccc333344/blue.catbird.circle.post/3lxyz123",
                "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
            }
        });
        let chat = json!({
            "reasonType": "com.atproto.moderation.defs#reasonSpam",
            "reason": "Catbird encrypted chat report",
            "subject": {
                "$type": "chat.bsky.convo.defs#messageRef",
                "did": "did:plc:authorbbbb2222cccc333344",
                "convoId": "convo-1",
                "messageId": "message-1"
            }
        });

        for report in [circle, chat] {
            let body = Bytes::from(serde_json::to_vec(&report).unwrap());
            assert!(is_private_catbird_moderation_payload(&body));

            let (state, session, dpop) = build_test_state(&pds.uri()).await;
            let store = Arc::new(InMemoryReportStore::default());
            let mut headers = HeaderMap::new();
            headers.insert("atproto-proxy", HeaderValue::from_str(&target).unwrap());
            headers.insert("content-type", HeaderValue::from_static("application/json"));

            let resp = create_report_with_components(
                state,
                None,
                None,
                headers,
                body,
                Some(store.clone()),
                Some((session, dpop)),
                None,
                None,
            )
            .await
            .expect("a private report for the configured labeler is forwarded");
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(store.rows.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn public_bluesky_post_report_delegates_through_pds_proxy() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let pds = wiremock::MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.moderation.createReport"))
            .and(header(
                "atproto-proxy",
                "did:plc:ar7c4by46qjdydhdevvrndac#atproto_labeler",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": 98765,
                "reasonType": "com.atproto.moderation.defs#reasonSpam",
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:authorbbbb2222cccc333344/app.bsky.feed.post/3lpublic99",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
                },
                "reportedBy": "did:plc:reporteraaaa2222bbbb3333",
                "createdAt": "2026-12-13T14:00:00.000Z"
            })))
            .expect(1)
            .mount(&pds)
            .await;

        let (state, session, dpop) = build_test_state(&pds.uri()).await;
        let store = Arc::new(InMemoryReportStore::default());

        let mut bsky_headers = HeaderMap::new();
        bsky_headers.insert(
            "atproto-proxy",
            HeaderValue::from_static("did:plc:ar7c4by46qjdydhdevvrndac#atproto_labeler"),
        );
        bsky_headers.insert("content-type", HeaderValue::from_static("application/json"));

        let public_body = Bytes::from(
            serde_json::to_vec(&json!({
                "reasonType": "com.atproto.moderation.defs#reasonSpam",
                "reason": "Public spam post",
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:authorbbbb2222cccc333344/app.bsky.feed.post/3lpublic99",
                    "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
                }
            }))
            .unwrap(),
        );

        let resp = create_report_with_components(
            state,
            None,
            None,
            bsky_headers,
            public_body,
            Some(store.clone()),
            Some((session, dpop)),
            None,
            None,
        )
        .await
        .expect("public Bluesky report forwards via proxy_xrpc");
        assert_eq!(resp.status(), StatusCode::OK);
        let payload: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(payload["id"], 98765);
        assert!(store.rows.lock().unwrap().is_empty());
    }
}
