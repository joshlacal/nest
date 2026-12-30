use axum::{
    extract::{Extension, State},
    middleware,
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use petrel_catbird::generated::blue::catbird::circle::{
    activate_circle::{Input as ActivateCircle, Output as ActivateCircleOutput},
    defs::CircleSummary,
    get_capabilities::Output as GetCapabilitiesOutput,
    list_circles::{Output as ListCirclesOutput, Parameters as ListCircles},
};
use petrel_core::Did;
use petrel_core::SpaceRef;
use petrel_core::Tid;
use serde::{Deserialize, Serialize};

use crate::access;
use crate::auth::{self, AuthenticatedUser};
use crate::config::AppState;
use crate::error::AppError;
use crate::CIRCLE_PROTOCOL_REVISION;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

pub fn create_router(state: AppState) -> Router {
    // Unauthenticated public endpoints
    let public_routes = Router::new()
        .route("/_health", get(health_check))
        .route("/xrpc/_health", get(health_check))
        .route("/.well-known/did.json", get(did_document_handler))
        .route("/did.json", get(did_document_handler))
        .route(
            "/oauth/client-metadata.json",
            get(crate::oauth::client_metadata_handler),
        )
        .route(
            "/.well-known/oauth-client-metadata.json",
            get(crate::oauth::client_metadata_handler),
        )
        .route("/oauth/jwks.json", get(crate::oauth::jwks_handler))
        .route("/.well-known/jwks.json", get(crate::oauth::jwks_handler))
        .route("/oauth/start", get(crate::oauth::oauth_start_handler))
        .route("/oauth/callback", get(crate::oauth::oauth_callback_handler))
        .route(
            "/xrpc/blue.catbird.circle.getCapabilities",
            get(get_capabilities),
        )
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(crate::notify::confirm_registration_handler),
        )
        .route(
            "/xrpc/com.atproto.space.notifySpaceUpdate",
            post(crate::sync::notify_space_update_handler),
        );

    // Authenticated XRPC endpoints
    let authenticated_routes = Router::new()
        .route(
            "/xrpc/blue.catbird.circle.getFeed",
            get(crate::handlers::feed::get_feed_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.getPostThread",
            get(crate::handlers::thread::get_post_thread_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.getKeys",
            get(crate::handlers::keys::get_keys_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.listCircles",
            get(list_circles_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.listNotifications",
            get(crate::handlers::notifications::list_notifications_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.getMedia",
            get(crate::handlers::media::get_media_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.updatePreferences",
            post(crate::handlers::moderation::update_preferences_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.reportRecord",
            post(crate::handlers::moderation::report_record_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.activateCircle",
            post(activate_circle_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.putStoryHalf",
            post(crate::handlers::stories::put_story_half_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.getStoryHalf",
            get(crate::handlers::stories::get_story_half_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.endStory",
            post(crate::handlers::stories::end_story_handler),
        )
        .route(
            "/xrpc/blue.catbird.circle.listStories",
            get(crate::handlers::stories::list_stories_handler),
        )
        // Innermost: runs after `authenticate` has set the caller's DID.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_not_operator_restricted,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_lifecycle_ready,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ));

    Router::new()
        .merge(public_routes)
        .merge(authenticated_routes)
        .layer(middleware::from_fn(request_id_middleware))
        .with_state(state)
}

pub async fn request_id_middleware(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    req.extensions_mut()
        .insert(crate::error::RequestId(id.clone()));

    let span = tracing::info_span!(
        "http_request",
        request_id = %id,
        method = %req.method(),
        uri = %req.uri().path(),
    );
    use tracing::Instrument;
    let mut response = next.run(req).instrument(span).await;

    if let Ok(header_value) = id.parse() {
        response.headers_mut().insert("x-request-id", header_value);
    }
    response
}

async fn health_check() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn did_document_handler(State(state): State<AppState>) -> Json<crate::auth::DidDocument> {
    Json(state.did_document())
}

async fn lifecycle_ready(state: &AppState) -> bool {
    let Some(relay) = &state.config.identity_relay_url else {
        return false;
    };
    crate::identity_events::is_healthy(&state.db, relay.as_str())
        .await
        .unwrap_or(false)
}

async fn require_lifecycle_ready(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !lifecycle_ready(&state).await {
        tracing::warn!("Circle request denied: account lifecycle synchronization is unavailable");
        return AppError::service_unavailable(
            "Circle account lifecycle synchronization is not ready",
            crate::error::DEFAULT_RETRY_AFTER_SECS,
        )
        .into_response();
    }
    next.run(request).await
}

/// Refuse every authenticated call from an account the operator took down in
/// Ozone. Fails closed: a database error refuses the request.
async fn require_not_operator_restricted(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(did) = request
        .extensions()
        .get::<AuthenticatedUser>()
        .map(|user| user.did.clone())
    else {
        // `authenticate` always runs first; a missing caller is a wiring bug.
        return AppError::Internal("caller identity missing".into()).into_response();
    };
    match crate::moderation::is_account_restricted(&state.db, &did).await {
        Ok(false) => next.run(request).await,
        Ok(true) => AppError::Forbidden("Account unavailable".into()).into_response(),
        Err(error) => AppError::Database(error).into_response(),
    }
}

async fn get_capabilities(State(state): State<AppState>) -> Json<GetCapabilitiesOutput> {
    Json(GetCapabilitiesOutput {
        enabled: lifecycle_ready(&state).await,
        protocol_revision: CIRCLE_PROTOCOL_REVISION.into(),
        supports_images: crate::SUPPORTS_IMAGES,
        supports_encrypted_posts: Some(true),
        supports_stories: Some(state.story_halves.is_some()),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircleListCursor {
    pub created_at: DateTime<Utc>,
    pub space_uri: String,
}

pub fn encode_circle_cursor(cursor: &CircleListCursor) -> String {
    let json_bytes = serde_json::to_vec(cursor).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(json_bytes)
}

pub fn decode_circle_cursor(cursor_str: &str) -> Result<CircleListCursor, AppError> {
    let decoded_bytes = URL_SAFE_NO_PAD
        .decode(cursor_str)
        .map_err(|_| AppError::InvalidRequest("Invalid cursor encoding".into()))?;
    let cursor: CircleListCursor = serde_json::from_slice(&decoded_bytes)
        .map_err(|_| AppError::InvalidRequest("Invalid cursor payload".into()))?;
    Ok(cursor)
}

#[allow(clippy::type_complexity)]
async fn list_circles_handler(
    Extension(user): Extension<AuthenticatedUser>,
    crate::xrpc_query::XrpcQuery(query): crate::xrpc_query::XrpcQuery<ListCircles>,
    State(state): State<AppState>,
) -> Result<Json<ListCirclesOutput>, AppError> {
    tracing::debug!("Handling listCircles request");
    access::ensure_active_account(&state, &user.did).await?;
    access::revalidate_stale_member_spaces(&state, &user.did).await?;
    let limit = query.limit;
    if !(1..=100).contains(&limit) {
        return Err(AppError::InvalidRequest(
            "Limit must be between 1 and 100".into(),
        ));
    }

    let cursor = match query.cursor.as_deref() {
        Some(c) if !c.trim().is_empty() => Some(decode_circle_cursor(c)?),
        _ => None,
    };

    let (cursor_created_at, cursor_space_uri) = match &cursor {
        Some(c) => (Some(c.created_at), Some(c.space_uri.clone())),
        None => (None, None),
    };

    let fetch_limit = limit + 1;

    let rows: Vec<(
        String,
        String,
        String,
        String,
        DateTime<Utc>,
        bool,
        Option<i32>,
    )> = sqlx::query_as(
        r#"
        SELECT
            c.space_uri,
            c.circle_id,
            c.authority_did,
            c.display_name,
            c.created_at,
            COALESCE(pref.muted, false) AS muted,
            meta.member_count
        FROM circles c
        LEFT JOIN circle_member_cache m ON m.space_uri = c.space_uri AND m.member_did = $1 AND m.can_read = true
        LEFT JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri
        LEFT JOIN circle_preferences pref ON pref.space_uri = c.space_uri AND pref.member_did = $1
        WHERE c.deleted_at IS NULL AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids) AND c.app_access_granted = true
          -- The same predicate verify_member_access authorizes on without
          -- contacting the host: a member list within the hard freshness bound
          -- for the current access epoch that grants this app, and the caller
          -- is the owner or a reading member. Owner and authority account
          -- status is the circle_inactive_dids filter above.
          AND meta.app_access_granted = true
          AND meta.access_epoch = c.access_epoch
          AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
          AND (c.authority_did = $1 OR m.member_did IS NOT NULL)
          AND (
              $2::timestamptz IS NULL
              OR c.created_at < $2
              OR (c.created_at = $2 AND c.space_uri < $3)
          )
        ORDER BY c.created_at DESC, c.space_uri DESC
        LIMIT $4
        "#,
    )
    .bind(&user.did)
    .bind(cursor_created_at)
    .bind(cursor_space_uri)
    .bind(fetch_limit)
    .fetch_all(&state.db)
    .await
    .map_err(AppError::Database)?;

    let has_more = rows.len() > limit as usize;
    let result_rows = if has_more {
        &rows[..limit as usize]
    } else {
        &rows[..]
    };

    let next_cursor = if has_more {
        result_rows.last().map(|r| {
            encode_circle_cursor(&CircleListCursor {
                created_at: r.4,
                space_uri: r.0.clone(),
            })
        })
    } else {
        None
    };

    // The query above already applied the authorization predicate, so rows are
    // not re-verified one by one (that cost ~11 queries and possibly a host
    // round trip per Circle). Key versions come from one batched query.
    let listed_spaces: Vec<String> = result_rows.iter().map(|r| r.0.clone()).collect();
    let key_versions = crate::feed::summary_key_versions(&state.db, &listed_spaces).await?;
    let mut circles = Vec::with_capacity(result_rows.len());
    for (space_uri, circle_id, authority_did, display_name, _created_at, muted, member_count) in
        result_rows
    {
        let circle_tid = Tid::parse(circle_id)
            .map_err(|e| AppError::Internal(format!("Invalid circle TID: {e}")))?;
        let uri = SpaceRef::parse(space_uri)
            .map_err(|e| AppError::Internal(format!("Invalid space ref: {e}")))?;
        let owner = Did::parse(authority_did)
            .map_err(|e| AppError::Internal(format!("Invalid owner DID: {e}")))?;

        circles.push(CircleSummary {
            circle_id: circle_tid,
            member_count: member_count.map(|c| c as i64),
            muted: Some(*muted),
            name: String::from(display_name),
            owner,
            uri,
            latest_key_version: key_versions.get(space_uri.as_str()).copied(),
            extra_data: None,
        });
    }

    Ok(Json(ListCirclesOutput {
        circles,
        cursor: next_cursor,
    }))
}

async fn activate_circle_handler(
    Extension(user): Extension<AuthenticatedUser>,
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<ActivateCircleOutput>, AppError> {
    let input: ActivateCircle = crate::handlers::moderation::decode_space_body(body)?;
    tracing::debug!("Handling activateCircle request");

    let summary = access::activate_circle(&state, &user.did, input.space.as_str()).await?;

    Ok(Json(ActivateCircleOutput { circle: summary }))
}
