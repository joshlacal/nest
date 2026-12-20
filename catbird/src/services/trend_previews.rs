//! Trending topic preview candidates (`blue.catbird.trends.getTopicPreviews`).
//!
//! Clients used to download a whole trend feed per topic to find three preview
//! images. This service does that work once per trend for every viewer:
//!
//! - Bluesky trends: the public AppView's `app.bsky.feed.getFeed` for the
//!   `trending.bsky.app` generator feed.
//! - Localized trends: Catbird Intel's unauthenticated `getFeedSkeleton` for the
//!   `trend-<id>` feed (the strict logged-out eligibility path), hydrated through
//!   the public AppView's `app.bsky.feed.getPosts`.
//!
//! Every AppView read accepts the configured labelers and fails closed unless the
//! response confirms that Bluesky's moderation labeler was applied. A post is kept
//! only when it, its author and its record carry no labels at all, it is not a
//! reply, quote or repost, and its author has no Catbird Intel spam label. Posts
//! with an image, video thumbnail or link card come first; posts without media
//! follow so the client can still show who is talking.
//!
//! The response holds post URIs only. Clients hydrate them with the viewer's own
//! session and labelers, so blocks, mutes, muted words and subscribed labelers
//! still apply per viewer.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{IntelConfig, TrendPreviewsConfig};

/// Bluesky's trending topic feed generator account (`trending.bsky.app`).
pub const BLUESKY_TRENDING_DID: &str = "did:plc:qrz3lhbyuxbeilrc6nekdqme";
/// Catbird Intel's localized trend feed generator account.
pub const CATBIRD_INTEL_DID: &str = "did:web:intel.catbird.blue";
/// Bluesky's own moderation labeler. Every AppView read must confirm it applied.
pub const BLUESKY_MODERATION_LABELER_DID: &str = "did:plc:ar7c4by46qjdydhdevvrndac";

/// Most feeds one request may ask for.
pub const MAX_FEEDS_PER_REQUEST: usize = 25;
/// Most candidate posts returned per feed.
pub const MAX_CANDIDATES_PER_FEED: usize = 8;
/// Posts read from each trend feed.
const FEED_SCAN_LIMIT: usize = 30;
/// `app.bsky.feed.getPosts` accepts at most 25 URIs.
const GET_POSTS_BATCH: usize = 25;
/// Feeds loaded at once for one request.
const FEED_LOAD_CONCURRENCY: usize = 6;
/// Cached feeds kept before stale entries are swept.
const MAX_CACHED_FEEDS: usize = 512;
const MAX_APPVIEW_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_INTEL_BODY_BYTES: usize = 256 * 1024;
const INTEL_SPAM_LABELS_LEXICON: &str = "blue.catbird.intel.getSpamLabels";
/// `getSpamLabels` returns at most this many labels. A full page may be truncated.
const INTEL_SPAM_LABELS_PAGE_LIMIT: usize = 100;

const TRUSTED_CATBIRD_LABELER_DIDS: [&str; 3] = [
    "did:web:labeler.catbird.blue",
    "did:web:intel.catbird.blue",
    "did:web:catbird.blue",
];

/// Which upstream serves a trend feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendFeedSource {
    Bluesky,
    CatbirdIntel,
}

/// Classifies a feed URI. Only the two trend generators are accepted, never
/// arbitrary feeds.
pub fn classify_feed_uri(uri: &str) -> Option<TrendFeedSource> {
    let rest = uri.strip_prefix("at://")?;
    let mut parts = rest.split('/');
    let did = parts.next()?;
    let collection = parts.next()?;
    let rkey = parts.next()?;
    if parts.next().is_some() || collection != "app.bsky.feed.generator" {
        return None;
    }
    match did {
        BLUESKY_TRENDING_DID if is_record_key(rkey) => Some(TrendFeedSource::Bluesky),
        CATBIRD_INTEL_DID => {
            let id = rkey.strip_prefix("trend-")?;
            let valid = !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            valid.then_some(TrendFeedSource::CatbirdIntel)
        }
        _ => None,
    }
}

fn is_record_key(rkey: &str) -> bool {
    !rkey.is_empty()
        && rkey.len() <= 512
        && rkey != "."
        && rkey != ".."
        && rkey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'~'))
}

/// One candidate post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicPreviewPost {
    pub uri: String,
    pub cid: String,
    pub author: String,
    /// `image`, `video`, `external` or `none`.
    pub media: &'static str,
}

/// Outcome for one feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopicPreview {
    pub feed: String,
    /// `ok` when the posts were checked, `unavailable` when an upstream or a
    /// moderation check could not be completed. Clients keep their own path then.
    pub status: &'static str,
    pub posts: Vec<TopicPreviewPost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTopicPreviewsOutput {
    pub previews: Vec<TopicPreview>,
}

#[derive(Debug)]
enum LoadError {
    Upstream(&'static str),
}

struct CachedPreview {
    posts: Option<Vec<TopicPreviewPost>>,
    expires_at: Instant,
}

type Slot = Arc<tokio::sync::Mutex<Option<CachedPreview>>>;

/// Process-wide preview cache with one loader per feed at a time.
pub struct TrendPreviewService {
    http: reqwest::Client,
    config: TrendPreviewsConfig,
    intel: IntelConfig,
    slots: DashMap<String, Slot>,
}

impl TrendPreviewService {
    pub fn new(http: reqwest::Client, config: TrendPreviewsConfig, intel: IntelConfig) -> Self {
        Self {
            http,
            config,
            intel,
            slots: DashMap::new(),
        }
    }

    /// Previews for `feeds`, in request order. Each feed must already be
    /// classified by [`classify_feed_uri`].
    pub async fn previews(&self, feeds: &[String], viewer_did: &str) -> GetTopicPreviewsOutput {
        let previews = futures_util::stream::iter(feeds.iter().cloned())
            .map(|feed| async move {
                let posts = self.cached_or_load(&feed, viewer_did).await;
                match posts {
                    Some(posts) => TopicPreview {
                        feed,
                        status: "ok",
                        posts,
                    },
                    None => TopicPreview {
                        feed,
                        status: "unavailable",
                        posts: Vec::new(),
                    },
                }
            })
            .buffered(FEED_LOAD_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        GetTopicPreviewsOutput { previews }
    }

    async fn cached_or_load(&self, feed: &str, viewer_did: &str) -> Option<Vec<TopicPreviewPost>> {
        let Some(slot) = self.slot_for(feed) else {
            // Every cached feed is mid-load; serve this one without caching it.
            return match self.load(feed, viewer_did).await {
                Ok(posts) => Some(posts),
                Err(LoadError::Upstream(reason)) => {
                    tracing::warn!(feed = %feed, reason, "Trend preview load failed");
                    None
                }
            };
        };
        let mut guard = slot.lock().await;
        let now = Instant::now();
        if let Some(cached) = guard.as_ref() {
            if cached.expires_at > now {
                return cached.posts.clone();
            }
        }
        let loaded = self.load(feed, viewer_did).await;
        let (posts, ttl) = match loaded {
            Ok(posts) => (Some(posts), self.config.cache_ttl_secs),
            Err(LoadError::Upstream(reason)) => {
                tracing::warn!(feed = %feed, reason, "Trend preview load failed");
                (None, self.config.failure_ttl_secs)
            }
        };
        *guard = Some(CachedPreview {
            posts: posts.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl.max(1)),
        });
        posts
    }

    /// The cache slot for `feed`, making room when the cache is full. Returns
    /// `None` only when every slot is held by an in-flight load.
    fn slot_for(&self, feed: &str) -> Option<Slot> {
        if let Some(slot) = self.slots.get(feed) {
            return Some(slot.clone());
        }
        if self.slots.len() >= MAX_CACHED_FEEDS {
            self.evict_to_make_room();
        }
        if self.slots.len() >= MAX_CACHED_FEEDS && !self.slots.contains_key(feed) {
            return None;
        }
        Some(
            self.slots
                .entry(feed.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
                .clone(),
        )
    }

    /// Drops expired and empty entries, then the soonest-expiring idle entries,
    /// until the cache is below `MAX_CACHED_FEEDS`. Entries held by a loader stay.
    fn evict_to_make_room(&self) {
        let now = Instant::now();
        self.slots.retain(|_, slot| match slot.try_lock() {
            Ok(guard) => guard.as_ref().is_some_and(|cached| cached.expires_at > now),
            Err(_) => true,
        });
        if self.slots.len() < MAX_CACHED_FEEDS {
            return;
        }
        let mut idle: Vec<(Instant, String)> = self
            .slots
            .iter()
            .filter_map(|entry| {
                let guard = entry.value().try_lock().ok()?;
                let expires_at = guard.as_ref()?.expires_at;
                Some((expires_at, entry.key().clone()))
            })
            .collect();
        idle.sort();
        let excess = self.slots.len() + 1 - MAX_CACHED_FEEDS;
        for (_, key) in idle.into_iter().take(excess) {
            self.slots
                .remove_if(&key, |_, slot| slot.try_lock().is_ok());
        }
    }

    async fn load(&self, feed: &str, viewer_did: &str) -> Result<Vec<TopicPreviewPost>, LoadError> {
        let posts = match classify_feed_uri(feed) {
            Some(TrendFeedSource::Bluesky) => self.bluesky_feed_posts(feed).await?,
            Some(TrendFeedSource::CatbirdIntel) => self.intel_feed_posts(feed).await?,
            None => return Err(LoadError::Upstream("unsupported feed")),
        };
        let mut candidates: Vec<TopicPreviewPost> = Vec::new();
        let mut seen = HashSet::new();
        for post in &posts {
            if let Some(candidate) = moderated_candidate(post) {
                if seen.insert(candidate.uri.clone()) {
                    candidates.push(candidate);
                }
            }
        }
        let spam_authors = self
            .spam_labeled_authors(
                candidates.iter().map(|post| post.author.as_str()),
                viewer_did,
            )
            .await?;
        candidates.retain(|post| !spam_authors.contains(&post.author));
        Ok(order_candidates(candidates))
    }

    async fn bluesky_feed_posts(&self, feed: &str) -> Result<Vec<Value>, LoadError> {
        let url = self.appview_url("app.bsky.feed.getFeed")?;
        let limit = FEED_SCAN_LIMIT.to_string();
        let body = self
            .appview_get(url, &[("feed", feed), ("limit", limit.as_str())])
            .await?;
        let items = body
            .get("feed")
            .and_then(Value::as_array)
            .ok_or(LoadError::Upstream("getFeed response has no feed"))?;
        Ok(items
            .iter()
            // Reposts and pins are dropped: the reposter is not part of the post view.
            .filter(|item| item.get("reason").is_none())
            .filter_map(|item| item.get("post").cloned())
            .collect())
    }

    async fn intel_feed_posts(&self, feed: &str) -> Result<Vec<Value>, LoadError> {
        if !self.intel.enabled {
            return Err(LoadError::Upstream("intel disabled"));
        }
        let mut url = reqwest::Url::parse(&format!(
            "{}/xrpc/app.bsky.feed.getFeedSkeleton",
            self.intel.base_url.trim_end_matches('/')
        ))
        .map_err(|_| LoadError::Upstream("invalid intel base url"))?;
        url.query_pairs_mut()
            .append_pair("feed", feed)
            .append_pair("limit", &FEED_SCAN_LIMIT.to_string());
        // Deliberately unauthenticated: Intel then applies its logged-out eligibility.
        let request = self.http.get(url).timeout(self.request_timeout());
        let response = request
            .send()
            .await
            .map_err(|_| LoadError::Upstream("intel skeleton request failed"))?;
        if !response.status().is_success() {
            return Err(LoadError::Upstream("intel skeleton status"));
        }
        let body = read_json_capped(response, MAX_INTEL_BODY_BYTES)
            .await
            .ok_or(LoadError::Upstream("intel skeleton body"))?;
        let uris: Vec<String> = body
            .get("feed")
            .and_then(Value::as_array)
            .ok_or(LoadError::Upstream("intel skeleton has no feed"))?
            .iter()
            .filter(|item| item.get("reason").is_none())
            .filter_map(|item| item.get("post").and_then(Value::as_str))
            .filter(|uri| is_post_uri(uri))
            .take(FEED_SCAN_LIMIT)
            .map(str::to_string)
            .collect();
        self.hydrate_posts(&uris).await
    }

    /// Hydrates skeleton URIs in skeleton order through the public AppView.
    async fn hydrate_posts(&self, uris: &[String]) -> Result<Vec<Value>, LoadError> {
        let mut by_uri: HashMap<String, Value> = HashMap::new();
        for chunk in uris.chunks(GET_POSTS_BATCH) {
            let url = self.appview_url("app.bsky.feed.getPosts")?;
            let query: Vec<(&str, &str)> = chunk.iter().map(|uri| ("uris", uri.as_str())).collect();
            let body = self.appview_get(url, &query).await?;
            let posts = body
                .get("posts")
                .and_then(Value::as_array)
                .ok_or(LoadError::Upstream("getPosts response has no posts"))?;
            for post in posts {
                if let Some(uri) = post.get("uri").and_then(Value::as_str) {
                    by_uri.insert(uri.to_string(), post.clone());
                }
            }
        }
        Ok(uris.iter().filter_map(|uri| by_uri.remove(uri)).collect())
    }

    fn appview_url(&self, lexicon: &str) -> Result<reqwest::Url, LoadError> {
        reqwest::Url::parse(&format!(
            "{}/xrpc/{lexicon}",
            self.config.appview_url.trim_end_matches('/')
        ))
        .map_err(|_| LoadError::Upstream("invalid appview url"))
    }

    fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.clamp(100, 15_000))
    }

    /// GET from the public AppView with the configured labelers, failing closed
    /// unless the response confirms Bluesky's moderation labeler was applied.
    async fn appview_get(
        &self,
        mut url: reqwest::Url,
        query: &[(&str, &str)],
    ) -> Result<Value, LoadError> {
        {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        let response = self
            .http
            .get(url)
            .header("atproto-accept-labelers", self.accept_labelers_header())
            .header("accept", "application/json")
            .timeout(self.request_timeout())
            .send()
            .await
            .map_err(|_| LoadError::Upstream("appview request failed"))?;
        if !response.status().is_success() {
            return Err(LoadError::Upstream("appview status"));
        }
        let applied = response
            .headers()
            .get("atproto-content-labelers")
            .and_then(|value| value.to_str().ok())
            .map(applied_labeler_dids)
            .unwrap_or_default();
        if !applied.contains(BLUESKY_MODERATION_LABELER_DID) {
            return Err(LoadError::Upstream("appview did not apply moderation"));
        }
        read_json_capped(response, MAX_APPVIEW_BODY_BYTES)
            .await
            .ok_or(LoadError::Upstream("appview body"))
    }

    fn accept_labelers_header(&self) -> String {
        let mut labelers: Vec<&str> = vec![BLUESKY_MODERATION_LABELER_DID];
        for did in &self.config.accept_labelers {
            if did != BLUESKY_MODERATION_LABELER_DID && !labelers.contains(&did.as_str()) {
                labelers.push(did);
            }
        }
        labelers
            .iter()
            .map(|did| {
                if *did == BLUESKY_MODERATION_LABELER_DID {
                    format!("{did};redact")
                } else {
                    (*did).to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Authors carrying an active Catbird spam label. Fails closed when Intel is
    /// enabled and the lookup cannot be completed.
    async fn spam_labeled_authors<'a>(
        &self,
        authors: impl Iterator<Item = &'a str>,
        viewer_did: &str,
    ) -> Result<HashSet<String>, LoadError> {
        let mut dids: Vec<&str> = Vec::new();
        for did in authors {
            if !dids.contains(&did) {
                dids.push(did);
            }
        }
        if dids.is_empty() || !self.intel.enabled {
            return Ok(HashSet::new());
        }
        let mut url = reqwest::Url::parse(&format!(
            "{}/xrpc/{INTEL_SPAM_LABELS_LEXICON}",
            self.intel.base_url.trim_end_matches('/')
        ))
        .map_err(|_| LoadError::Upstream("invalid intel base url"))?;
        url.query_pairs_mut().append_pair("dids", &dids.join(","));
        let mut request = self.http.get(url).timeout(self.request_timeout());
        match crate::services::service_auth::mint_internal_bff_token_for_intel(
            &self.intel,
            viewer_did,
            INTEL_SPAM_LABELS_LEXICON,
        ) {
            Ok(Some(token)) => request = request.bearer_auth(token),
            Ok(None) => {}
            Err(_) => return Err(LoadError::Upstream("intel token")),
        }
        let response = request
            .send()
            .await
            .map_err(|_| LoadError::Upstream("intel spam label request failed"))?;
        if !response.status().is_success() {
            return Err(LoadError::Upstream("intel spam label status"));
        }
        let body = read_json_capped(response, MAX_INTEL_BODY_BYTES)
            .await
            .ok_or(LoadError::Upstream("intel spam label body"))?;
        let labels = body
            .get("labels")
            .and_then(Value::as_array)
            .ok_or(LoadError::Upstream("intel spam labels missing"))?;
        if labels.len() >= INTEL_SPAM_LABELS_PAGE_LIMIT {
            return Err(LoadError::Upstream("intel spam labels truncated"));
        }
        let now = chrono::Utc::now();
        Ok(labels
            .iter()
            .filter(|label| is_active_catbird_label(label, now))
            .filter_map(|label| label.get("uri").and_then(Value::as_str))
            .filter_map(label_subject_author_did)
            .map(str::to_string)
            .collect())
    }
}

/// The author DID an account-level label applies to: the bare DID, or the
/// account's `app.bsky.actor.profile/self` record. Labels on other records
/// say nothing about the author.
fn label_subject_author_did(subject: &str) -> Option<&str> {
    if subject.starts_with("did:") {
        return Some(subject);
    }
    let did = subject
        .strip_prefix("at://")?
        .strip_suffix("/app.bsky.actor.profile/self")?;
    (did.starts_with("did:") && !did.contains('/')).then_some(did)
}

fn is_active_catbird_label(label: &Value, now: chrono::DateTime<chrono::Utc>) -> bool {
    let trusted = label
        .get("src")
        .and_then(Value::as_str)
        .is_some_and(|src| TRUSTED_CATBIRD_LABELER_DIDS.contains(&src));
    if !trusted || label.get("neg").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    match label.get("exp").and_then(Value::as_str) {
        None => true,
        // An unreadable expiry is treated as active.
        Some(exp) => chrono::DateTime::parse_from_rfc3339(exp)
            .map(|exp| exp.with_timezone(&chrono::Utc) > now)
            .unwrap_or(true),
    }
}

/// Labeler DIDs in an `atproto-content-labelers` header.
fn applied_labeler_dids(header: &str) -> HashSet<String> {
    header
        .split(',')
        .filter_map(|entry| entry.split(';').next())
        .map(|did| did.trim().to_string())
        .filter(|did| !did.is_empty())
        .collect()
}

fn is_post_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("at://") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(did), Some(collection), Some(rkey), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    did.starts_with("did:") && collection == "app.bsky.feed.post" && is_record_key(rkey)
}

async fn read_json_capped(response: reqwest::Response, cap: usize) -> Option<Value> {
    if response
        .content_length()
        .is_some_and(|length| length > cap as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.ok()?;
        if body.len().saturating_add(bytes.len()) > cap {
            return None;
        }
        body.extend_from_slice(&bytes);
    }
    serde_json::from_slice(&body).ok()
}

fn has_labels(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Array(labels)) => !labels.is_empty(),
        // Self-labels: `{ "$type": "com.atproto.label.defs#selfLabels", "values": [...] }`.
        Some(Value::Object(object)) => match object.get("values") {
            Some(Value::Array(values)) => !values.is_empty(),
            // Unknown label shapes block.
            _ => true,
        },
        Some(_) => true,
    }
}

/// The media kind of a post's own embed, or `None` when the embed is not allowed
/// in a preview (quotes, unknown types, galleries holding anything but images).
fn embed_media(embed: Option<&Value>) -> Option<&'static str> {
    let Some(embed) = embed else {
        return Some("none");
    };
    match embed.get("$type").and_then(Value::as_str)? {
        "app.bsky.embed.images#view" => {
            let images = embed.get("images")?.as_array()?;
            let usable = !images.is_empty()
                && images
                    .iter()
                    .all(|image| image.get("thumb").and_then(Value::as_str).is_some());
            Some(if usable { "image" } else { "none" })
        }
        "app.bsky.embed.gallery#view" => {
            let items = embed.get("items")?.as_array()?;
            let all_images = items.iter().all(|item| {
                item.get("$type").and_then(Value::as_str)
                    == Some("app.bsky.embed.gallery#viewImage")
            });
            if !all_images {
                return None;
            }
            Some(if items.is_empty() { "none" } else { "image" })
        }
        "app.bsky.embed.video#view" => Some(
            if embed.get("thumbnail").and_then(Value::as_str).is_some() {
                "video"
            } else {
                "none"
            },
        ),
        "app.bsky.embed.external#view" => {
            let external = embed.get("external")?;
            Some(if external.get("thumb").and_then(Value::as_str).is_some() {
                "external"
            } else {
                "none"
            })
        }
        _ => None,
    }
}

/// A post view that passes the server's strict checks, as a candidate.
fn moderated_candidate(post: &Value) -> Option<TopicPreviewPost> {
    let uri = post.get("uri").and_then(Value::as_str)?;
    let cid = post.get("cid").and_then(Value::as_str)?;
    if !is_post_uri(uri) || cid.is_empty() {
        return None;
    }
    let author = post.get("author")?;
    let author_did = author.get("did").and_then(Value::as_str)?;
    if !author_did.starts_with("did:") || !uri[5..].starts_with(&format!("{author_did}/")) {
        return None;
    }
    if has_labels(post.get("labels")) || has_labels(author.get("labels")) {
        return None;
    }
    let record = post.get("record")?;
    if record.get("$type").and_then(Value::as_str) != Some("app.bsky.feed.post")
        || has_labels(record.get("labels"))
        || record.get("reply").is_some()
    {
        return None;
    }
    let media = embed_media(post.get("embed"))?;
    Some(TopicPreviewPost {
        uri: uri.to_string(),
        cid: cid.to_string(),
        author: author_did.to_string(),
        media,
    })
}

/// Media posts first (one per author while others remain), then posts without
/// media, keeping feed order within each group.
fn order_candidates(candidates: Vec<TopicPreviewPost>) -> Vec<TopicPreviewPost> {
    let (media, plain): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|post| post.media != "none");
    let mut ordered = Vec::with_capacity(MAX_CANDIDATES_PER_FEED);
    let mut authors = HashSet::new();
    let mut repeats = Vec::new();
    for post in media {
        if authors.insert(post.author.clone()) {
            ordered.push(post);
        } else {
            repeats.push(post);
        }
    }
    ordered.extend(repeats);
    ordered.extend(plain);
    ordered.truncate(MAX_CANDIDATES_PER_FEED);
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const BSKY_FEED: &str =
        "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.generator/trending-1234";
    const INTEL_FEED: &str = "at://did:web:intel.catbird.blue/app.bsky.feed.generator/trend-abc_12";

    fn post(did: &str, rkey: &str, embed: Option<Value>) -> Value {
        let mut post = json!({
            "uri": format!("at://{did}/app.bsky.feed.post/{rkey}"),
            "cid": format!("bafy{rkey}"),
            "author": {"did": did, "handle": "someone.test", "labels": []},
            "record": {"$type": "app.bsky.feed.post", "text": "hello", "createdAt": "2026-12-20T00:00:00Z"},
            "labels": [],
            "indexedAt": "2026-12-20T00:00:00Z"
        });
        if let Some(embed) = embed {
            post["embed"] = embed;
        }
        post
    }

    fn image_embed() -> Value {
        json!({"$type": "app.bsky.embed.images#view", "images": [{"thumb": "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:a/bafk@jpeg", "fullsize": "https://cdn.bsky.app/x", "alt": ""}]})
    }

    fn config(appview: &str) -> TrendPreviewsConfig {
        TrendPreviewsConfig {
            enabled: true,
            appview_url: appview.to_string(),
            accept_labelers: vec![BLUESKY_MODERATION_LABELER_DID.to_string()],
            timeout_ms: 5_000,
            cache_ttl_secs: 600,
            failure_ttl_secs: 60,
        }
    }

    fn intel(base: &str) -> IntelConfig {
        IntelConfig {
            enabled: true,
            base_url: base.to_string(),
            ..Default::default()
        }
    }

    fn client() -> reqwest::Client {
        crate::services::build_hardened_http_client().unwrap()
    }

    fn moderated() -> ResponseTemplate {
        ResponseTemplate::new(200).insert_header(
            "atproto-content-labelers",
            "did:plc:ar7c4by46qjdydhdevvrndac;redact",
        )
    }

    #[test]
    fn classifies_only_trend_generators() {
        assert_eq!(classify_feed_uri(BSKY_FEED), Some(TrendFeedSource::Bluesky));
        assert_eq!(
            classify_feed_uri(INTEL_FEED),
            Some(TrendFeedSource::CatbirdIntel)
        );
        for rejected in [
            "at://did:plc:someoneelse/app.bsky.feed.generator/whats-hot",
            "at://did:web:intel.catbird.blue/app.bsky.feed.generator/discover",
            "at://did:web:intel.catbird.blue/app.bsky.feed.generator/trend-",
            "at://did:web:intel.catbird.blue/app.bsky.feed.generator/trend-a/b",
            "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.post/abc",
            "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.generator/..",
            "at://did:plc:qrz3lhbyuxbeilrc6nekdqme/app.bsky.feed.generator/a b",
            "https://bsky.app/profile/trending.bsky.app/feed/x",
        ] {
            assert_eq!(classify_feed_uri(rejected), None, "{rejected}");
        }
    }

    #[test]
    fn strict_moderation_drops_labeled_replies_quotes_and_unknown_embeds() {
        let did = "did:plc:author";
        assert_eq!(
            moderated_candidate(&post(did, "a1", Some(image_embed()))).map(|p| p.media),
            Some("image")
        );
        assert_eq!(
            moderated_candidate(&post(did, "a2", None)).map(|p| p.media),
            Some("none")
        );

        let mut labeled = post(did, "b", Some(image_embed()));
        labeled["labels"] = json!([{"src": "did:plc:ar7c4by46qjdydhdevvrndac", "val": "porn"}]);
        assert!(moderated_candidate(&labeled).is_none());

        let mut labeled_author = post(did, "c", Some(image_embed()));
        labeled_author["author"]["labels"] = json!([{"src": did, "val": "!no-unauthenticated"}]);
        assert!(moderated_candidate(&labeled_author).is_none());

        let mut self_labeled = post(did, "d", Some(image_embed()));
        self_labeled["record"]["labels"] = json!({"$type": "com.atproto.label.defs#selfLabels", "values": [{"val": "graphic-media"}]});
        assert!(moderated_candidate(&self_labeled).is_none());

        let mut empty_self_labels = post(did, "d2", Some(image_embed()));
        empty_self_labels["record"]["labels"] =
            json!({"$type": "com.atproto.label.defs#selfLabels", "values": []});
        assert!(moderated_candidate(&empty_self_labels).is_some());

        let mut reply = post(did, "e", Some(image_embed()));
        reply["record"]["reply"] = json!({"root": {}, "parent": {}});
        assert!(moderated_candidate(&reply).is_none());

        let quote = post(
            did,
            "f",
            Some(
                json!({"$type": "app.bsky.embed.recordWithMedia#view", "media": image_embed(), "record": {}}),
            ),
        );
        assert!(moderated_candidate(&quote).is_none());
        let plain_quote = post(
            did,
            "g",
            Some(json!({"$type": "app.bsky.embed.record#view"})),
        );
        assert!(moderated_candidate(&plain_quote).is_none());
        let unknown = post(did, "h", Some(json!({"$type": "app.example.embed#view"})));
        assert!(moderated_candidate(&unknown).is_none());

        let mismatched_author = {
            let mut value = post(did, "i", Some(image_embed()));
            value["author"]["did"] = json!("did:plc:other");
            value
        };
        assert!(moderated_candidate(&mismatched_author).is_none());

        let video = post(
            did,
            "j",
            Some(
                json!({"$type": "app.bsky.embed.video#view", "thumbnail": "https://video.bsky.app/t.jpg"}),
            ),
        );
        assert_eq!(moderated_candidate(&video).map(|p| p.media), Some("video"));
        let card = post(
            did,
            "k",
            Some(
                json!({"$type": "app.bsky.embed.external#view", "external": {"uri": "https://example.com", "thumb": "https://cdn.bsky.app/t"}}),
            ),
        );
        assert_eq!(
            moderated_candidate(&card).map(|p| p.media),
            Some("external")
        );
    }

    #[test]
    fn orders_media_first_and_spreads_authors() {
        let make = |author: &str, rkey: &str, media: &'static str| TopicPreviewPost {
            uri: format!("at://{author}/app.bsky.feed.post/{rkey}"),
            cid: "c".into(),
            author: author.into(),
            media,
        };
        let ordered = order_candidates(vec![
            make("did:plc:a", "1", "none"),
            make("did:plc:b", "2", "image"),
            make("did:plc:b", "3", "image"),
            make("did:plc:c", "4", "video"),
        ]);
        let rkeys: Vec<_> = ordered
            .iter()
            .map(|p| p.uri.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(rkeys, ["2", "4", "3", "1"]);
    }

    #[tokio::test]
    async fn bluesky_trend_reads_public_feed_with_labelers_and_drops_spam_authors() {
        let appview = MockServer::start().await;
        let intel_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeed"))
            .and(query_param("feed", BSKY_FEED))
            .and(query_param("limit", "30"))
            .and(header(
                "atproto-accept-labelers",
                "did:plc:ar7c4by46qjdydhdevvrndac;redact",
            ))
            .respond_with(moderated().set_body_json(json!({
                "feed": [
                    {"post": post("did:plc:text", "t1", None)},
                    {"post": post("did:plc:good", "p1", Some(image_embed()))},
                    {"post": post("did:plc:spam", "s1", Some(image_embed()))},
                    {"post": post("did:plc:repost", "r1", Some(image_embed())), "reason": {"$type": "app.bsky.feed.defs#reasonRepost"}}
                ]
            })))
            .expect(1)
            .mount(&appview)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .and(query_param("dids", "did:plc:text,did:plc:good,did:plc:spam"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "labels": [
                    {"src": "did:web:intel.catbird.blue", "uri": "did:plc:spam", "val": "spam", "cts": "2026-12-01T00:00:00Z"},
                    {"src": "did:plc:untrusted", "uri": "did:plc:good", "val": "spam", "cts": "2026-12-01T00:00:00Z"},
                    {"src": "did:web:intel.catbird.blue", "uri": "did:plc:text", "val": "spam", "cts": "2026-12-01T00:00:00Z", "exp": "2020-01-01T00:00:00Z"}
                ]
            })))
            .expect(1)
            .mount(&intel_server)
            .await;

        let service =
            TrendPreviewService::new(client(), config(&appview.uri()), intel(&intel_server.uri()));
        let feeds = vec![BSKY_FEED.to_string()];
        let output = service.previews(&feeds, "did:plc:viewer").await;
        assert_eq!(output.previews.len(), 1);
        let preview = &output.previews[0];
        assert_eq!(preview.status, "ok");
        let uris: Vec<_> = preview.posts.iter().map(|p| p.uri.as_str()).collect();
        assert_eq!(
            uris,
            [
                "at://did:plc:good/app.bsky.feed.post/p1",
                "at://did:plc:text/app.bsky.feed.post/t1"
            ]
        );

        // A second request is served from the cache (each mock expects one call).
        let again = service.previews(&feeds, "did:plc:viewer").await;
        assert_eq!(again, output);
    }

    #[tokio::test]
    async fn appview_without_moderation_header_is_unavailable() {
        let appview = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "feed": [{"post": post("did:plc:good", "p1", Some(image_embed()))}]
            })))
            .mount(&appview)
            .await;
        let disabled_intel = IntelConfig {
            enabled: false,
            ..Default::default()
        };
        let service = TrendPreviewService::new(client(), config(&appview.uri()), disabled_intel);
        let output = service
            .previews(&[BSKY_FEED.to_string()], "did:plc:viewer")
            .await;
        assert_eq!(output.previews[0].status, "unavailable");
        assert!(output.previews[0].posts.is_empty());
    }

    #[tokio::test]
    async fn spam_label_failure_fails_closed() {
        let appview = MockServer::start().await;
        let intel_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeed"))
            .respond_with(moderated().set_body_json(json!({
                "feed": [{"post": post("did:plc:good", "p1", Some(image_embed()))}]
            })))
            .mount(&appview)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&intel_server)
            .await;
        let service =
            TrendPreviewService::new(client(), config(&appview.uri()), intel(&intel_server.uri()));
        let output = service
            .previews(&[BSKY_FEED.to_string()], "did:plc:viewer")
            .await;
        assert_eq!(output.previews[0].status, "unavailable");
    }

    #[tokio::test]
    async fn localized_trend_hydrates_unauthenticated_skeleton_in_order() {
        let appview = MockServer::start().await;
        let intel_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeedSkeleton"))
            .and(query_param("feed", INTEL_FEED))
            .and(query_param("limit", "30"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "feed": [
                    {"post": "at://did:plc:one/app.bsky.feed.post/a"},
                    {"post": "at://did:plc:two/app.bsky.feed.post/b"},
                    {"post": "at://did:plc:gone/app.bsky.feed.post/c"},
                    {"post": "not-a-uri"}
                ]
            })))
            .expect(1)
            .mount(&intel_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"labels": []})))
            .mount(&intel_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getPosts"))
            .and(query_param("uris", "at://did:plc:one/app.bsky.feed.post/a"))
            .and(query_param(
                "uris",
                "at://did:plc:gone/app.bsky.feed.post/c",
            ))
            .respond_with(moderated().set_body_json(json!({
                "posts": [
                    post("did:plc:two", "b", Some(image_embed())),
                    post("did:plc:one", "a", Some(image_embed()))
                ]
            })))
            .expect(1)
            .mount(&appview)
            .await;
        let service =
            TrendPreviewService::new(client(), config(&appview.uri()), intel(&intel_server.uri()));
        let output = service
            .previews(&[INTEL_FEED.to_string()], "did:plc:viewer")
            .await;
        let preview = &output.previews[0];
        assert_eq!(preview.status, "ok");
        let uris: Vec<_> = preview.posts.iter().map(|p| p.uri.as_str()).collect();
        assert_eq!(
            uris,
            [
                "at://did:plc:one/app.bsky.feed.post/a",
                "at://did:plc:two/app.bsky.feed.post/b"
            ]
        );
    }

    #[tokio::test]
    async fn truncated_spam_label_page_fails_closed() {
        let appview = MockServer::start().await;
        let intel_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeed"))
            .respond_with(moderated().set_body_json(json!({
                "feed": [{"post": post("did:plc:good", "p1", Some(image_embed()))}]
            })))
            .mount(&appview)
            .await;
        let labels: Vec<Value> = (0..INTEL_SPAM_LABELS_PAGE_LIMIT)
            .map(|i| json!({"src": "did:web:intel.catbird.blue", "uri": format!("did:plc:x{i}"), "val": "spam"}))
            .collect();
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"labels": labels})))
            .mount(&intel_server)
            .await;
        let service =
            TrendPreviewService::new(client(), config(&appview.uri()), intel(&intel_server.uri()));
        let output = service
            .previews(&[BSKY_FEED.to_string()], "did:plc:viewer")
            .await;
        assert_eq!(output.previews[0].status, "unavailable");
    }

    #[test]
    fn spam_label_subjects_resolve_to_author_dids() {
        assert_eq!(
            label_subject_author_did("did:plc:spam"),
            Some("did:plc:spam")
        );
        assert_eq!(
            label_subject_author_did("at://did:plc:spam/app.bsky.actor.profile/self"),
            Some("did:plc:spam")
        );
        assert_eq!(
            label_subject_author_did("at://did:plc:spam/app.bsky.feed.post/abc"),
            None
        );
        assert_eq!(
            label_subject_author_did("at://did:plc:spam/x/app.bsky.actor.profile/self"),
            None
        );
        assert_eq!(label_subject_author_did("https://example.com"), None);
    }

    #[tokio::test]
    async fn profile_targeted_spam_label_drops_author() {
        let appview = MockServer::start().await;
        let intel_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getFeed"))
            .respond_with(moderated().set_body_json(json!({
                "feed": [
                    {"post": post("did:plc:good", "p1", Some(image_embed()))},
                    {"post": post("did:plc:funnel", "f1", Some(image_embed()))}
                ]
            })))
            .mount(&appview)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "labels": [{
                    "src": "did:web:intel.catbird.blue",
                    "uri": "at://did:plc:funnel/app.bsky.actor.profile/self",
                    "val": "automated-funnel",
                    "cts": "2026-12-01T00:00:00Z"
                }]
            })))
            .mount(&intel_server)
            .await;
        let service =
            TrendPreviewService::new(client(), config(&appview.uri()), intel(&intel_server.uri()));
        let output = service
            .previews(&[BSKY_FEED.to_string()], "did:plc:viewer")
            .await;
        let uris: Vec<_> = output.previews[0]
            .posts
            .iter()
            .map(|p| p.uri.as_str())
            .collect();
        assert_eq!(uris, ["at://did:plc:good/app.bsky.feed.post/p1"]);
    }

    #[tokio::test]
    async fn cache_stays_within_capacity() {
        let service = TrendPreviewService::new(
            client(),
            config("http://127.0.0.1:1"),
            IntelConfig::default(),
        );
        let far = Instant::now() + Duration::from_secs(600);
        for i in 0..MAX_CACHED_FEEDS {
            let slot = service.slot_for(&format!("feed-{i}")).expect("room");
            *slot.lock().await = Some(CachedPreview {
                posts: Some(Vec::new()),
                expires_at: far + Duration::from_secs(i as u64),
            });
        }
        assert_eq!(service.slots.len(), MAX_CACHED_FEEDS);

        let slot = service.slot_for("feed-new").expect("room after eviction");
        assert!(slot.lock().await.is_none());
        assert_eq!(service.slots.len(), MAX_CACHED_FEEDS);
        assert!(
            !service.slots.contains_key("feed-0"),
            "soonest-expiring entry is evicted"
        );
        assert!(service.slots.contains_key("feed-1"));

        // With every slot held by a loader, a new feed is served uncached.
        let mut guards = Vec::new();
        for entry in service.slots.iter() {
            guards.push(entry.value().clone().lock_owned().await);
        }
        assert!(service.slot_for("feed-other").is_none());
        assert_eq!(service.slots.len(), MAX_CACHED_FEEDS);
        drop(guards);
    }

    #[test]
    fn accept_labelers_header_always_includes_bluesky_moderation() {
        let mut cfg = config("http://127.0.0.1:1");
        cfg.accept_labelers = vec!["did:plc:custom".into()];
        let service = TrendPreviewService::new(client(), cfg, IntelConfig::default());
        assert_eq!(
            service.accept_labelers_header(),
            "did:plc:ar7c4by46qjdydhdevvrndac;redact, did:plc:custom"
        );
        assert!(
            applied_labeler_dids("did:plc:ar7c4by46qjdydhdevvrndac;redact, did:plc:custom")
                .contains(BLUESKY_MODERATION_LABELER_DID)
        );
    }
}
