//! `GET /xrpc/blue.catbird.trends.getTopicPreviews`
//!
//! Returns moderated preview candidate posts for up to 25 trend feeds at once.
//! See [`crate::services::trend_previews`].

use std::sync::{Arc, OnceLock};

use axum::{
    extract::{RawQuery, State},
    http::{header, HeaderValue},
    response::IntoResponse,
    Extension, Json,
};

use crate::config::AppState;
use crate::error::{AppError, AppResult};
use crate::models::CatbirdSession;
use crate::services::trend_previews::{
    classify_feed_uri, TrendPreviewService, MAX_FEEDS_PER_REQUEST,
};

static SERVICE: OnceLock<TrendPreviewService> = OnceLock::new();

fn service(state: &AppState) -> &'static TrendPreviewService {
    SERVICE.get_or_init(|| {
        TrendPreviewService::new(
            state.http_client.clone(),
            state.config.trends.clone(),
            state.config.intel.clone(),
        )
    })
}

/// Parses `feeds` (repeated, or comma-separated) into unique trend feed URIs.
pub(crate) fn parse_feeds(query: Option<&str>) -> AppResult<Vec<String>> {
    let mut feeds: Vec<String> = Vec::new();
    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if key != "feeds" {
            continue;
        }
        for feed in value
            .split(',')
            .map(str::trim)
            .filter(|feed| !feed.is_empty())
        {
            if classify_feed_uri(feed).is_none() {
                return Err(AppError::BadRequest(
                    "feeds must be Bluesky or Catbird trend feeds".to_string(),
                ));
            }
            if !feeds.iter().any(|existing| existing == feed) {
                feeds.push(feed.to_string());
            }
            if feeds.len() > MAX_FEEDS_PER_REQUEST {
                return Err(AppError::BadRequest(format!(
                    "at most {MAX_FEEDS_PER_REQUEST} feeds per request"
                )));
            }
        }
    }
    if feeds.is_empty() {
        return Err(AppError::BadRequest("feeds is required".to_string()));
    }
    Ok(feeds)
}

pub async fn get_topic_previews(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<CatbirdSession>,
    RawQuery(query): RawQuery,
) -> AppResult<impl IntoResponse> {
    if !state.config.trends.enabled {
        return Err(AppError::NotFound("Method not implemented".to_string()));
    }
    let feeds = parse_feeds(query.as_deref())?;
    let output = service(&state).previews(&feeds, &session.did).await;
    Ok((
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60"),
        )],
        Json(output),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSKY: &str = "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.generator/t1";
    const INTEL: &str = "at://did:web:intel.catbird.blue/app.bsky.feed.generator/trend-9";

    #[test]
    fn parses_repeated_and_comma_separated_feeds_without_duplicates() {
        let query = format!(
            "feeds={}&feeds={},{}&other=1",
            urlencoding::encode(BSKY),
            urlencoding::encode(INTEL),
            urlencoding::encode(BSKY)
        );
        assert_eq!(parse_feeds(Some(&query)).unwrap(), [BSKY, INTEL]);
    }

    #[test]
    fn rejects_missing_foreign_and_too_many_feeds() {
        assert!(parse_feeds(None).is_err());
        assert!(parse_feeds(Some("feeds=")).is_err());
        let foreign = format!(
            "feeds={}",
            urlencoding::encode("at://did:plc:x/app.bsky.feed.generator/whats-hot")
        );
        assert!(parse_feeds(Some(&foreign)).is_err());
        let many = (0..=MAX_FEEDS_PER_REQUEST)
            .map(|i| {
                format!(
                    "feeds={}",
                    urlencoding::encode(&format!(
                        "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.generator/t{i}"
                    ))
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        assert!(parse_feeds(Some(&many)).is_err());
    }
}
