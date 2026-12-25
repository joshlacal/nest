//! Circle stories: the key half routes, the listing of running stories, and the
//! one blob that `getMedia` serves while images are off.
//!
//! A story has two spellings. Its signed address is
//! `at://<owner>/blue.catbird.circle.story/<rkey>`, which the routes and the half
//! store use; `circle_records` holds it under its Space URI.
//!
//! Request bodies carry a half, so they are never logged.

use axum::{
    extract::{Extension, State},
    http::header,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, SecondsFormat, Utc};
use petrel_catbird::generated::blue::catbird::circle::{
    defs::CircleSummary,
    end_story::{Input as EndStory, Output as EndStoryOutput},
    get_story_half::{Output as GetStoryHalfOutput, Parameters as GetStoryHalf},
    list_stories::Parameters as ListStories,
    put_story_half::{Input as PutStoryHalf, Output as PutStoryHalfOutput},
};
use petrel_core::{Bytes, Did, SpaceRef, Tid};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::access;
use crate::auth::AuthenticatedUser;
use crate::config::AppState;
use crate::error::AppError;
use crate::handlers::moderation::decode_space_body;
use crate::hydration::ProfileHydrator;
use crate::story_halves::{Half, StoryFacts, StoryHalves, STORY_COLLECTION};
use crate::validator::ENCRYPTED_SPACE_TYPE;
use crate::xrpc_query::XrpcQuery;

/// Cap on the serialized entries of one `listStories` page, under the gateway's
/// 10 MiB limit. A story for 512 recipients is about 0.8 MB.
const MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAGE_STORIES: i64 = 50;

/// Every story route answers this way while no directory is configured.
fn halves(state: &AppState) -> Result<&StoryHalves, AppError> {
    state
        .story_halves
        .as_ref()
        .ok_or_else(|| AppError::UnsupportedPds("Circle stories are not available".into()))
}

/// Accepts only the address of a story in the repo of the Space's owner.
fn require_story_address(owner: &str, story: &str) -> Result<(), AppError> {
    story
        .strip_prefix("at://")
        .and_then(|rest| rest.strip_prefix(owner))
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.strip_prefix(STORY_COLLECTION))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|rkey| Tid::parse(*rkey).is_ok())
        .map(drop)
        .ok_or_else(|| {
            AppError::InvalidRequest("Not the address of a story by the Circle's owner".into())
        })
}

/// For the routes that only the owner may call.
fn require_own_story(caller: &str, space: &str, story: &str) -> Result<(), AppError> {
    if access::extract_authority_did(space)? != caller {
        return Err(AppError::Forbidden(
            "Only the Circle's owner can manage its stories".into(),
        ));
    }
    require_story_address(caller, story)
}

fn thirty_two(value: &Bytes, field: &str) -> Result<[u8; 32], AppError> {
    value
        .0
        .as_slice()
        .try_into()
        .map_err(|_| AppError::InvalidRequest(format!("{field} must be 32 bytes")))
}

fn millis(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub async fn put_story_half_handler(
    Extension(user): Extension<AuthenticatedUser>,
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<PutStoryHalfOutput>, AppError> {
    let halves = halves(&state)?;
    let input: PutStoryHalf = decode_space_body(body)?;
    tracing::debug!("Handling putStoryHalf request");
    let bytes = Zeroizing::new(input.service_half.0);
    let half = Half::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| AppError::InvalidRequest("serviceHalf must be 32 bytes".into()))?,
    );
    let story = StoryFacts {
        space_uri: input.space.as_str().to_owned(),
        story_uri: input.story.as_str().to_owned(),
        // The spelling as sent: it is part of what the owner signs.
        created_at: input.created_at.as_str().to_owned(),
        expires_at: input.expires_at.as_str().to_owned(),
        author_epoch_head: thirty_two(&input.author_epoch_head, "authorEpochHead")?,
        commitment: thirty_two(&input.service_half_commitment, "serviceHalfCommitment")?,
    };
    require_own_story(&user.did, &story.space_uri, &story.story_uri)?;
    halves.store(&state, &user.did, &story, &half).await?;
    Ok(Json(PutStoryHalfOutput::new()))
}

pub async fn get_story_half_handler(
    Extension(user): Extension<AuthenticatedUser>,
    XrpcQuery(query): XrpcQuery<GetStoryHalf>,
    State(state): State<AppState>,
) -> Result<Response, AppError> {
    let halves = halves(&state)?;
    tracing::debug!("Handling getStoryHalf request");
    let (space, story) = (query.space.as_str(), query.story.as_str());
    require_story_address(&access::extract_authority_did(space)?, story)?;
    let half = halves.fetch(&state, &user.did, space, story).await?;
    let output = GetStoryHalfOutput::new(
        Bytes(half.expose().to_vec()),
        crate::datetime::from_utc(Utc::now())
            .ok_or_else(|| AppError::Internal("server time is out of range".into()))?,
    );
    Ok(([(header::CACHE_CONTROL, "no-store, private")], Json(output)).into_response())
}

pub async fn end_story_handler(
    Extension(user): Extension<AuthenticatedUser>,
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<EndStoryOutput>, AppError> {
    let halves = halves(&state)?;
    let input: EndStory = decode_space_body(body)?;
    tracing::debug!("Handling endStory request");
    let (space, story) = (input.space.as_str(), input.story.as_str());
    require_own_story(&user.did, space, story)?;
    halves.destroy(&user.did, space, story).await?;
    Ok(Json(EndStoryOutput::new()))
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    space: String,
    created_at: DateTime<Utc>,
    uri: String,
}

impl Cursor {
    fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).unwrap_or_default())
    }

    fn decode(text: &str) -> Result<Self, AppError> {
        URL_SAFE_NO_PAD
            .decode(text)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| AppError::InvalidRequest("Invalid cursor".into()))
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    uri: String,
    cid: String,
    space_uri: String,
    author_did: String,
    rkey: String,
    record_json: serde_json::Value,
    created_at: DateTime<Utc>,
    circle_id: String,
    display_name: String,
    muted: bool,
    member_count: Option<i32>,
    ends_at: DateTime<Utc>,
    file_id: Uuid,
}

/// Running stories that the caller ($1) may see, with the authorization that
/// `listCircles` applies. A story is running while its record is indexed, its
/// half is there and its end lies ahead of $3.
const LIST_SQL: &str = r#"
    SELECT r.uri, r.cid, r.space_uri, r.author_did, r.rkey, r.record_json, r.created_at,
           c.circle_id, c.display_name, COALESCE(pref.muted, false) AS muted,
           meta.member_count, h.ends_at, h.file_id
    FROM circle_records r
    JOIN circles c ON c.space_uri = r.space_uri AND c.authority_did = r.author_did
    JOIN circle_story_halves h ON h.space_uri = r.space_uri
        AND h.story_uri = 'at://' || r.author_did || '/' || r.collection || '/' || r.rkey
    LEFT JOIN circle_member_cache m ON m.space_uri = c.space_uri AND m.member_did = $1 AND m.can_read = true
    LEFT JOIN circle_member_cache_meta meta ON meta.space_uri = c.space_uri
    LEFT JOIN circle_preferences pref ON pref.space_uri = c.space_uri AND pref.member_did = $1
    WHERE r.collection = $2 AND r.deleted_at IS NULL
      AND h.file_id IS NOT NULL AND h.ends_at > $3
      AND c.space_type = $4
      AND c.deleted_at IS NULL AND c.app_access_granted = true
      AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids)
      AND meta.app_access_granted = true
      AND meta.access_epoch = c.access_epoch
      AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
      AND (c.authority_did = $1 OR m.member_did IS NOT NULL)
      AND ($5::text IS NULL OR r.space_uri = $5)
      AND ($6::text IS NULL OR (r.space_uri, r.created_at, r.uri) > ($6, $7, $8))
    ORDER BY r.space_uri, r.created_at, r.uri
    LIMIT $9
"#;

pub async fn list_stories_handler(
    Extension(user): Extension<AuthenticatedUser>,
    XrpcQuery(query): XrpcQuery<ListStories>,
    State(state): State<AppState>,
) -> Result<Response, AppError> {
    let halves = halves(&state)?;
    tracing::debug!("Handling listStories request");
    if !(1..=MAX_PAGE_STORIES).contains(&query.limit) {
        return Err(AppError::InvalidRequest(
            "Limit must be between 1 and 50".into(),
        ));
    }
    let cursor = query.cursor.as_deref().map(Cursor::decode).transpose()?;
    let space = query.space.as_ref().map(SpaceRef::as_str);
    access::ensure_active_account(&state, &user.did).await?;
    match space {
        Some(space) => access::check_member_access(&state, space, &user.did).await?,
        None => access::revalidate_stale_member_spaces(&state, &user.did).await?,
    }

    // One moment decides what has ended, and the caller is told which.
    let now = Utc::now();
    let mut rows: Vec<Row> = sqlx::query_as(LIST_SQL)
        .bind(&user.did)
        .bind(STORY_COLLECTION)
        .bind(now)
        .bind(ENCRYPTED_SPACE_TYPE)
        .bind(space)
        .bind(cursor.as_ref().map(|c| c.space.as_str()))
        .bind(cursor.as_ref().map(|c| c.created_at))
        .bind(cursor.as_ref().map(|c| c.uri.as_str()))
        .bind(query.limit + 1)
        .fetch_all(&state.db)
        .await?;
    let mut has_more = rows.len() as i64 > query.limit;
    rows.truncate(query.limit as usize);

    let held = halves
        .held(rows.iter().map(|r| (r.ends_at, r.file_id)).collect())
        .await?;
    let spaces: Vec<String> = rows.iter().map(|r| r.space_uri.clone()).collect();
    let key_versions = crate::feed::summary_key_versions(&state.db, &spaces).await?;
    let authors: Vec<&str> = rows
        .iter()
        .map(|r| r.author_did.as_str())
        .collect::<Vec<_>>();
    let profiles = state.profile_hydrator.get_profiles(&authors).await;

    let mut entries: Vec<String> = Vec::new();
    let mut page_bytes = 0;
    let mut last = None;
    let mut shown: Vec<&Row> = Vec::new();
    for (row, held) in rows.iter().zip(held) {
        if held {
            let author = profiles
                .get(&row.author_did)
                .cloned()
                .unwrap_or_else(|| ProfileHydrator::unavailable_profile(&row.author_did));
            let entry = entry(row, author, key_versions.get(&row.space_uri).copied())?;
            // The first one always goes in, so that a page makes progress.
            if !entries.is_empty() && page_bytes + entry.len() > MAX_PAGE_BYTES {
                has_more = true;
                break;
            }
            page_bytes += entry.len() + 1;
            entries.push(entry);
            shown.push(row);
        }
        last = Some(row);
    }

    // Loading profiles takes a while, so access is checked once more.
    let mut checked = std::collections::HashSet::new();
    for row in &shown {
        if checked.insert(row.space_uri.as_str()) {
            access::check_member_access(&state, &row.space_uri, &user.did).await?;
        }
    }
    crate::identity_events::require_active_accounts(
        &state.db,
        shown.iter().map(|r| r.author_did.as_str()),
    )
    .await?;

    let cursor = match last.filter(|_| has_more) {
        Some(row) => {
            let next = Cursor {
                space: row.space_uri.clone(),
                created_at: row.created_at,
                uri: row.uri.clone(),
            };
            format!(r#","cursor":"{}""#, next.encode())
        }
        None => String::new(),
    };
    let body = format!(
        r#"{{"stories":[{}]{cursor},"serverTime":"{}"}}"#,
        entries.join(","),
        millis(now)
    );
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

/// One `storyView`, built by hand so that `record` is the stored JSON as it
/// stands: a typed encoder could add or drop members of the signed object.
fn entry(
    row: &Row,
    author: petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic,
    latest_key_version: Option<i64>,
) -> Result<String, AppError> {
    let internal = |what: &str| AppError::Internal(format!("Invalid stored {what}"));
    let circle = CircleSummary {
        circle_id: Tid::parse(&row.circle_id).map_err(|_| internal("circle id"))?,
        uri: SpaceRef::parse(&row.space_uri).map_err(|_| internal("space"))?,
        name: row.display_name.clone(),
        owner: Did::parse(&row.author_did).map_err(|_| internal("owner"))?,
        member_count: row.member_count.map(i64::from),
        muted: Some(row.muted),
        latest_key_version,
        extra_data: None,
    };
    serde_json::to_string(&serde_json::json!({
        "uri": format!("at://{}/{STORY_COLLECTION}/{}", row.author_did, row.rkey),
        "cid": row.cid,
        "author": author,
        "circle": circle,
        "record": row.record_json,
    }))
    .map_err(|e| AppError::Internal(format!("Failed to encode a story: {e}")))
}

/// Whether `cid` is the picture of a story that is listed for `caller` now.
/// Every other case is `false`, so that `getMedia` answers it as it would for an
/// ordinary picture.
pub(crate) async fn is_story_picture(
    state: &AppState,
    caller: &str,
    space: &str,
    author: &str,
    cid: &str,
) -> Result<bool, AppError> {
    let Some(halves) = &state.story_halves else {
        return Ok(false);
    };
    // The database is asked first: most requests end here.
    let found: Vec<(DateTime<Utc>, Uuid)> = sqlx::query_as(
        r#"
        SELECT h.ends_at, h.file_id
        FROM circle_records r
        JOIN circles c ON c.space_uri = r.space_uri AND c.authority_did = r.author_did
        JOIN circle_story_halves h ON h.space_uri = r.space_uri
            AND h.story_uri = 'at://' || r.author_did || '/' || r.collection || '/' || r.rkey
        WHERE r.space_uri = $1 AND r.author_did = $2 AND r.collection = $3
          AND r.deleted_at IS NULL
          AND r.record_json -> 'picture' -> 'ref' ->> '$link' = $4
          AND c.space_type = $5 AND c.deleted_at IS NULL AND c.app_access_granted
          AND h.file_id IS NOT NULL AND h.ends_at > now()
        "#,
    )
    .bind(space)
    .bind(author)
    .bind(STORY_COLLECTION)
    .bind(cid)
    .bind(ENCRYPTED_SPACE_TYPE)
    .fetch_all(&state.db)
    .await?;
    if found.is_empty() || !halves.held(found).await?.contains(&true) {
        return Ok(false);
    }
    Ok(access::check_member_access(state, space, caller)
        .await
        .is_ok())
}
