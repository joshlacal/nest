use std::{collections::HashSet, sync::Arc};

use anyhow::{anyhow, Result};
use futures_util::StreamExt;
use serde_json::Value;
use sqlx::{Pool, Postgres, Row};
use time::{Duration, OffsetDateTime};

use crate::config::AppState;

/// Per-actor moderation state as reported by the appview's viewer state.
///
/// `#[serde(default)]` is load-bearing, not decoration: these values are cached
/// as JSONB, so without it adding a field would make every pre-existing cached
/// row fail to deserialize at once, deferring every notification until the 24h
/// staleness guard dropped it. A schema change must not be able to cause an
/// outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
pub struct ModerationVerdict {
    pub muted: bool,
    pub muted_by_list: bool,
    pub blocking: bool,
    pub blocked_by: bool,
    pub blocking_by_list: bool,
    pub muted_only_reposts: bool,
    pub muted_only_quoteposts: bool,
    /// None is an old/unqualified cache entry. The provider field is an AT-URI;
    /// this minimal projection records only the verified relationship result.
    pub following: Option<bool>,
    /// True only for verdicts fetched after Catbird actor-label evidence was added.
    pub actor_filter_evidence: bool,
    pub declared_bot: bool,
    pub suspected_spam: bool,
    /// True when the actor carries an active trusted `follow-spam` label,
    /// which suppresses follow pushes without suppressing replies/mentions/likes.
    pub suspected_follow_spam: bool,
    /// Earliest relevant label expiry. Evidence must be refreshed at this time.
    pub actor_filter_refresh_at: Option<i64>,
}

fn valid_follow_record_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("at://") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(authority), Some(collection), Some(rkey), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    petrel_core::Did::parse(authority).is_ok()
        && collection == "app.bsky.graph.follow"
        && !rkey.is_empty()
        && rkey.len() <= 512
        && rkey
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte))
}

impl ModerationVerdict {
    /// Parse `app.bsky.actor.defs#viewerState`.
    /// Requires that `viewer` is present and is a JSON Object. Fails closed (returns Err) on non-object / missing viewer.
    /// Absent optional booleans in valid object default to false.
    /// `mutedByList`/`blockingByList` are OBJECTS in the lexicon (listViewBasic):
    /// presence of the object means true, absence means false.
    pub fn try_from_viewer_json(viewer: Option<&serde_json::Value>) -> Result<Self> {
        let Some(viewer_val) = viewer else {
            return Err(anyhow!("viewerState is missing"));
        };
        let Some(viewer) = viewer_val.as_object() else {
            return Err(anyhow!("viewerState is not a JSON object"));
        };

        let mut muted = false;
        if let Some(val) = viewer.get("muted") {
            match val {
                Value::Bool(b) => muted = *b,
                _ => {
                    return Err(anyhow!(
                        "viewerState.muted must be a boolean, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut muted_by_list = false;
        if let Some(val) = viewer.get("mutedByList") {
            match val {
                Value::Object(_) => muted_by_list = true,
                _ => {
                    return Err(anyhow!(
                        "viewerState.mutedByList must be an object, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut blocking = false;
        if let Some(val) = viewer.get("blocking") {
            match val {
                Value::String(s) => {
                    if s.trim().is_empty() {
                        return Err(anyhow!("viewerState.blocking must not be an empty string"));
                    }
                    blocking = true;
                }
                _ => {
                    return Err(anyhow!(
                        "viewerState.blocking must be a non-empty string, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut blocked_by = false;
        if let Some(val) = viewer.get("blockedBy") {
            match val {
                Value::Bool(b) => blocked_by = *b,
                _ => {
                    return Err(anyhow!(
                        "viewerState.blockedBy must be a boolean, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut blocking_by_list = false;
        if let Some(val) = viewer.get("blockingByList") {
            match val {
                Value::Object(_) => blocking_by_list = true,
                _ => {
                    return Err(anyhow!(
                        "viewerState.blockingByList must be an object, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut muted_only_reposts = false;
        if let Some(val) = viewer.get("mutedOnlyReposts") {
            match val {
                Value::Bool(b) => muted_only_reposts = *b,
                _ => {
                    return Err(anyhow!(
                        "viewerState.mutedOnlyReposts must be a boolean, got {:?}",
                        val
                    ))
                }
            }
        }

        let mut muted_only_quoteposts = false;
        if let Some(val) = viewer.get("mutedOnlyQuoteposts") {
            match val {
                Value::Bool(b) => muted_only_quoteposts = *b,
                _ => {
                    return Err(anyhow!(
                        "viewerState.mutedOnlyQuoteposts must be a boolean, got {:?}",
                        val
                    ))
                }
            }
        }
        let following = match viewer.get("following") {
            None => false,
            Some(Value::String(uri)) if valid_follow_record_uri(uri) => true,
            Some(_) => {
                return Err(anyhow!(
                    "viewerState.following must be an app.bsky.graph.follow AT-URI"
                ))
            }
        };
        Ok(Self {
            muted,
            muted_by_list,
            blocking,
            blocked_by,
            blocking_by_list,
            muted_only_reposts,
            muted_only_quoteposts,
            following: Some(following),
            ..Self::default()
        })
    }

    /// Parse `app.bsky.actor.defs#viewerState`. Defaults to `Self::default()` when missing or malformed.
    pub fn from_viewer_json(viewer: Option<&serde_json::Value>) -> Self {
        Self::try_from_viewer_json(viewer).unwrap_or_default()
    }
    /// True when NO push may be delivered for this actor.
    /// muted || muted_by_list || blocking || blocked_by || blocking_by_list.
    /// NOTE: muted_only_reposts / muted_only_quoteposts are NOT blanket suppression;
    /// they are consulted per notification_type by the caller.
    pub fn suppresses_all(&self) -> bool {
        self.muted
            || self.muted_by_list
            || self.blocking
            || self.blocked_by
            || self.blocking_by_list
    }

    /// True when this verdict suppresses the given push `notification_type`.
    ///
    /// Wraps `suppresses_all()`, then applies the scoped mutes. `mutedOnly*`
    /// mutes never appeared in `getMutes` ("Mutes scoped to specific kinds of
    /// content ... are not included"), so the mirror could not honour them at
    /// all and delivered these regardless — this is new suppression, not a
    /// port. `via_repost` counts as a repost notification: it is the same actor
    /// reposting, just surfaced through another repost, so a repost-scoped mute
    /// covers it. There is no `via_quote` type to pair with quoteposts.
    pub fn actor_filter_evidence_current(&self, now: i64) -> bool {
        self.actor_filter_evidence
            && self
                .actor_filter_refresh_at
                .is_none_or(|refresh_at| now < refresh_at)
    }

    pub fn is_suspected_spam_for(&self, notification_type: &str) -> bool {
        self.suspected_spam || (notification_type == "follow" && self.suspected_follow_spam)
    }

    pub fn suppresses(&self, notification_type: &str) -> bool {
        if self.suppresses_all() {
            return true;
        }

        match notification_type {
            "repost" | "via_repost" => self.muted_only_reposts,
            "quote" => self.muted_only_quoteposts,
            _ => false,
        }
    }
}

/// How current the returned verdict is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Live,
    Cached,
    Stale,
}

#[derive(Debug, Clone)]
pub struct ActorModeration {
    pub verdict: ModerationVerdict,
    /// displayName, else "@handle", else None. From the same response.
    pub display_label: Option<String>,
    /// Allowlisted Bluesky CDN avatar URL, omitted when the profile has labels.
    pub avatar_url: Option<String>,
    pub freshness: Freshness,
}

/// Oldest cached verdict that may decide a push when the appview is
/// unreachable. Past this the event is deferred instead, which is what the
/// replaced mirror effectively guaranteed by failing closed once its own state
/// went stale.
const STALE_VERDICT_CEILING: Duration = Duration::minutes(15);

#[derive(Clone)]
pub struct ActorModerationResolver {
    db_pool: Pool<Postgres>,
    ttl: Duration,
}

impl ActorModerationResolver {
    pub fn new(db_pool: Pool<Postgres>, ttl_seconds: u64) -> Self {
        Self {
            db_pool,
            ttl: Duration::seconds(ttl_seconds as i64),
        }
    }

    pub(super) fn is_fresh(&self, age: Duration) -> bool {
        age >= Duration::ZERO && age < self.ttl
    }

    /// Resolve moderation state of `actor_did` as seen by `recipient_did`.
    ///
    /// 1. Cached row younger than `ttl` -> return it, `Freshness::Cached`.
    /// 2. Else fetch `app.bsky.actor.getProfile?actor=<actor_did>` authenticated
    ///    as the recipient, persist, return `Freshness::Live`.
    /// 3. Fetch failed but a cached row exists within `STALE_VERDICT_CEILING`
    ///    -> return it, `Freshness::Stale`, and warn.
    /// 4. Otherwise `Err`. The caller defers; it MUST NOT deliver.
    ///
    /// Auth revoked (`is_auth_revocation_error`) MUST propagate as Err, not be swallowed:
    /// the caller already handles revocation.
    pub async fn resolve(
        &self,
        state: &Arc<AppState>,
        recipient_did: &str,
        actor_did: &str,
    ) -> Result<ActorModeration> {
        self.resolve_for_notification(state, recipient_did, actor_did, false, false)
            .await
    }

    pub async fn resolve_for_notification(
        &self,
        state: &Arc<AppState>,
        recipient_did: &str,
        actor_did: &str,
        require_following: bool,
        require_actor_filter_evidence: bool,
    ) -> Result<ActorModeration> {
        let cached_row = sqlx::query(
            r#"
            SELECT verdict, display_label, avatar_url, fetched_at
            FROM actor_moderation_verdict
            WHERE recipient_did = $1 AND actor_did = $2
            "#,
        )
        .bind(recipient_did)
        .bind(actor_did)
        .fetch_optional(&self.db_pool)
        .await?;

        // A cached row that will not parse is treated as absent, never as an
        // error. Propagating here would be unrecoverable: the only code that
        // overwrites the row lives past this point, so a bad row would defer
        // every notification for this pair until the 24h guard dropped it.
        let cached = match cached_row {
            Some(row) => match Self::decode_cached(&row) {
                Ok(decoded) => Some(decoded),
                Err(err) => {
                    tracing::warn!(
                        recipient = %recipient_did,
                        actor = %actor_did,
                        error = %err,
                        "Discarding unreadable cached moderation verdict; refetching"
                    );
                    None
                }
            },
            None => None,
        };

        if let Some((verdict, display_label, avatar_url, fetched_at)) = &cached {
            let age = OffsetDateTime::now_utc() - *fetched_at;
            if self.is_fresh(age)
                && (!require_following
                    || (verdict.following.is_some() && age < Duration::seconds(30)))
                && (!require_actor_filter_evidence
                    || verdict
                        .actor_filter_evidence_current(OffsetDateTime::now_utc().unix_timestamp()))
            {
                return Ok(ActorModeration {
                    verdict: *verdict,
                    display_label: display_label.clone(),
                    avatar_url: avatar_url.clone(),
                    freshness: Freshness::Cached,
                });
            }
        }

        match self
            .fetch_and_persist_live(state, recipient_did, actor_did)
            .await
        {
            Ok(live) => Ok(live),
            Err(err) => {
                if super::is_auth_revocation_error(&err) {
                    return Err(err);
                }

                // Serving a stale verdict is the availability trade, but its age
                // must be bounded. The mirror this replaced could only ever
                // decide on state younger than its sync interval and failed
                // closed past that; an unbounded fallback would let a block
                // added long after the cached answer leak during an outage.
                match cached {
                    Some((verdict, display_label, avatar_url, fetched_at))
                        if !require_following
                            && !require_actor_filter_evidence
                            && OffsetDateTime::now_utc() - fetched_at <= STALE_VERDICT_CEILING =>
                    {
                        tracing::warn!(
                            recipient = %recipient_did,
                            actor = %actor_did,
                            error = %err,
                            "Live moderation fetch failed; using stale cached verdict"
                        );
                        Ok(ActorModeration {
                            verdict,
                            display_label,
                            avatar_url,
                            freshness: Freshness::Stale,
                        })
                    }
                    _ => Err(err),
                }
            }
        }
    }

    fn decode_cached(
        row: &sqlx::postgres::PgRow,
    ) -> Result<(
        ModerationVerdict,
        Option<String>,
        Option<String>,
        OffsetDateTime,
    )> {
        let verdict: ModerationVerdict = serde_json::from_value(row.try_get("verdict")?)?;
        let avatar_url = row
            .try_get::<Option<String>, _>("avatar_url")?
            .as_deref()
            .and_then(super::alert_image::allowed);
        Ok((
            verdict,
            row.try_get("display_label")?,
            avatar_url,
            row.try_get("fetched_at")?,
        ))
    }

    /// Drop every cached verdict for a recipient, so the next push decision
    /// re-asks the appview.
    ///
    /// Called when the recipient performs a moderation action through Nest. The
    /// cache is keyed per actor, but a list mute/block changes the verdict for
    /// every member of that list at once and the members are deliberately never
    /// enumerated — so the whole recipient is invalidated rather than guessing
    /// which actors were affected. Without this, muting someone right after
    /// their notification arrived would leave their freshly-cached "not muted"
    /// verdict serving for the rest of the TTL, and a second notification would
    /// still be delivered.
    pub async fn invalidate_recipient(&self, recipient_did: &str) -> Result<()> {
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, recipient_did).await?;
        sqlx::query(
            "UPDATE push_accounts SET moderation_generation = moderation_generation + 1 WHERE account_did = $1"
        )
        .bind(recipient_did)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM actor_moderation_verdict WHERE recipient_did = $1")
            .bind(recipient_did)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Delete cached verdicts older than `max_age`, returning the row count.
    ///
    /// The cache grows with distinct (recipient, actor) pairs, which is bounded
    /// only by who interacts with each user — so it needs an actual reaper, not
    /// just a TTL on reads.
    pub async fn prune_older_than(&self, max_age: Duration) -> Result<u64> {
        let cutoff = OffsetDateTime::now_utc() - max_age;
        let result = sqlx::query("DELETE FROM actor_moderation_verdict WHERE fetched_at < $1")
            .bind(cutoff)
            .execute(&self.db_pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn fetch_and_persist_live(
        &self,
        state: &Arc<AppState>,
        recipient_did: &str,
        actor_did: &str,
    ) -> Result<ActorModeration> {
        let account = sqlx::query(
            r#"
            SELECT COALESCE(session_fingerprint, encode(sha256(session_id::bytea), 'hex')) AS session_id, pds_url, auth_revoked_at, moderation_generation, auth_generation
            FROM push_accounts
            WHERE account_did = $1
            "#,
        )
        .bind(recipient_did)
        .fetch_optional(&self.db_pool)
        .await?;

        let Some(account) = account else {
            return Err(anyhow!(
                "No push account found for recipient {recipient_did}"
            ));
        };

        if account
            .try_get::<Option<OffsetDateTime>, _>("auth_revoked_at")?
            .is_some()
        {
            return Err(anyhow!(
                "Session expired: auth revoked for push account {recipient_did}"
            ));
        }

        let session_id = account.try_get::<String, _>("session_id")?;
        let pds_url = account.try_get::<String, _>("pds_url")?;
        let captured_gen: i64 = account.try_get("moderation_generation").unwrap_or(1);
        let captured_auth_gen: i64 = account.try_get("auth_generation")?;

        let (session, dpop) =
            match super::resolve_background_session(state, recipient_did, &session_id, &pds_url)
                .await
            {
                Ok(res) => res,
                Err(err) if super::is_auth_revocation_error(&err) => {
                    tracing::warn!(
                        user_did = %recipient_did,
                        error = %err,
                        "Auth revoked for push account; marking revoked in push_accounts"
                    );
                    let registry = state.push_registry().unwrap_or_else(|| {
                        super::registry::PushRegistry::with_config(
                            self.db_pool.clone(),
                            &state.config.push,
                        )
                    });
                    let _ = registry
                        .mark_auth_revoked_if_session(recipient_did, &session_id)
                        .await;
                    return Err(err);
                }
                Err(err) => return Err(err),
            };

        let client = crate::services::AtProtoClient::new(state.clone());
        let query = format!("actor={}", urlencoding::encode(actor_did));
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::HeaderName::from_static("atproto-accept-labelers"),
            reqwest::header::HeaderValue::from_static(
                "did:plc:ar7c4by46qjdydhdevvrndac;redact, did:web:intel.catbird.blue",
            ),
        );
        let response = client
            .proxy_request(
                &session,
                reqwest::Method::GET,
                "/xrpc/app.bsky.actor.getProfile",
                Some(&query),
                None,
                None,
                Some(&headers),
                "push-moderation",
                Some(&dpop),
            )
            .await?;

        let body = match response {
            crate::services::ProxyResponse::Buffered { status, body, .. } => {
                if !(200..300).contains(&status) {
                    return Err(anyhow!("app.bsky.actor.getProfile returned HTTP {status}"));
                }
                body
            }
            crate::services::ProxyResponse::Streaming { .. } => {
                return Err(anyhow!(
                    "Unexpected streaming response for app.bsky.actor.getProfile"
                ));
            }
        };

        let profile: serde_json::Value = serde_json::from_slice(&body)?;

        // No `viewer` means the response was not evaluated against this
        // recipient — an unauthenticated-equivalent answer. Every actor would
        // parse as unmoderated, so accepting it would fail OPEN for the whole
        // account and then stick for the cache TTL. Treat it as a fetch failure
        // so the caller falls back to a cached verdict or defers.
        let Some(viewer) = profile.get("viewer") else {
            return Err(anyhow!(
                "app.bsky.actor.getProfile returned no viewer state for {recipient_did}; \
                 cannot evaluate moderation"
            ));
        };
        let mut verdict = ModerationVerdict::try_from_viewer_json(Some(viewer))
            .map_err(|err| anyhow!("app.bsky.actor.getProfile returned malformed viewer state for {recipient_did}: {err}"))?;
        if profile.get("did").and_then(Value::as_str) == Some(actor_did) {
            let intel_fetch = fetch_intel_spam_labels(state, recipient_did, actor_did).await;
            let (intel_labels, intel_failed_open) = match &intel_fetch {
                IntelSpamLabelsFetch::Ok(labels) => (labels.as_slice(), false),
                IntelSpamLabelsFetch::Disabled => (&[][..], false),
                IntelSpamLabelsFetch::FailedOpen => (&[][..], true),
            };
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let evidence = actor_filter_evidence_from_profile_and_intel(
                &profile,
                intel_labels,
                actor_did,
                now,
            )?;
            verdict.actor_filter_evidence = true;
            verdict.declared_bot = evidence.declared_bot;
            verdict.suspected_spam = evidence.suspected_spam;
            verdict.suspected_follow_spam = evidence.suspected_follow_spam;
            verdict.actor_filter_refresh_at = if intel_failed_open {
                let retry_at = now.saturating_add(INTEL_SPAM_LABELS_FAIL_OPEN_REFRESH_SECS);
                Some(
                    evidence
                        .refresh_at
                        .map_or(retry_at, |exp| exp.min(retry_at)),
                )
            } else {
                evidence.refresh_at
            };
        } else {
            // Existing moderation behavior remains independent, but a following
            // proof must identify the exact actor requested by this event.
            verdict.following = None;
        }
        if let Some(uri) = viewer.get("following").and_then(Value::as_str) {
            let owner = uri
                .strip_prefix("at://")
                .and_then(|rest| rest.split('/').next());
            if owner != Some(recipient_did) {
                return Err(anyhow!(
                    "viewerState.following does not belong to authenticated recipient"
                ));
            }
        }
        let display_label = actor_label_from_profile_json(&profile);
        let avatar_url = actor_avatar_from_profile_json(&profile);

        let verdict_json = serde_json::to_value(verdict)?;

        // Write must be serialized with invalidation: hold the account lock and
        // discard the result if a newer moderation_generation was installed while
        // this fetch was in flight (i.e., a mute/block landed mid-fetch).
        let mut tx = self.db_pool.begin().await?;
        crate::services::push::lock::acquire_account_lock(&mut tx, recipient_did).await?;
        let store = state
            .auth_store
            .as_deref()
            .ok_or_else(|| anyhow!("Session store unavailable"))?;
        store
            .validate_live_session_local(recipient_did, &session.id.to_string())
            .await?;
        let current_gen: Option<i64> = sqlx::query_scalar(
            "SELECT moderation_generation FROM push_accounts WHERE account_did = $1 AND auth_generation = $2 AND auth_revoked_at IS NULL",
        )
        .bind(recipient_did)
        .bind(captured_auth_gen)
        .fetch_optional(&mut *tx)
        .await?;
        if current_gen != Some(captured_gen) {
            tx.commit().await?;
            tracing::warn!(
                recipient = %recipient_did,
                actor = %actor_did,
                captured_gen,
                current_gen = ?current_gen,
                "Discarding moderation fetch that began before an invalidation"
            );
            // Return the (possibly fresh) verdict for this call, but do NOT persist it:
            // the caller may still use it, but the cache stays clean.
            return Ok(ActorModeration {
                verdict,
                display_label,
                avatar_url,
                freshness: Freshness::Live,
            });
        }
        sqlx::query(
            r#"
            INSERT INTO actor_moderation_verdict (recipient_did, actor_did, verdict, display_label, avatar_url, fetched_at, generation)
            VALUES ($1, $2, $3, $4, $5, NOW(), $6)
            ON CONFLICT (recipient_did, actor_did)
            DO UPDATE
            SET verdict = EXCLUDED.verdict,
                display_label = EXCLUDED.display_label,
                avatar_url = EXCLUDED.avatar_url,
                fetched_at = NOW(),
                generation = EXCLUDED.generation
            "#,
        )
        .bind(recipient_did)
        .bind(actor_did)
        .bind(verdict_json)
        .bind(&display_label)
        .bind(&avatar_url)
        .bind(captured_gen)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(ActorModeration {
            verdict,
            display_label,
            avatar_url,
            freshness: Freshness::Live,
        })
    }
}

const CATBIRD_INTEL_LABELER_DID: &str = "did:web:intel.catbird.blue";
const TRUSTED_CATBIRD_LABELER_DIDS: [&str; 3] = [
    "did:web:labeler.catbird.blue",
    CATBIRD_INTEL_LABELER_DID,
    "did:web:catbird.blue",
];
const FOLLOW_ONLY_SPAM_LABEL_VALUE: &str = "follow-spam";
const CATBIRD_SPAM_LABEL_VALUES: [&str; 8] = [
    "automated-funnel",
    "spam",
    "cloaked-reply",
    "mention-spam",
    "solicitation-funnel",
    "compromised-account",
    "catbird-spam",
    FOLLOW_ONLY_SPAM_LABEL_VALUE,
];
const INTEL_GET_SPAM_LABELS_LEXICON: &str = "blue.catbird.intel.getSpamLabels";
const INTEL_SPAM_LABELS_MAX_TIMEOUT_MS: u64 = 750;
const INTEL_SPAM_LABELS_MAX_BODY_BYTES: usize = 64 * 1024;
const INTEL_SPAM_LABELS_FAIL_OPEN_REFRESH_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
enum IntelSpamLabelsFetch {
    Disabled,
    Ok(Vec<Value>),
    FailedOpen,
}

async fn fetch_intel_spam_labels(
    state: &Arc<AppState>,
    recipient_did: &str,
    actor_did: &str,
) -> IntelSpamLabelsFetch {
    fetch_intel_spam_labels_with_client(
        &state.http_client,
        &state.config.intel,
        recipient_did,
        actor_did,
    )
    .await
}

async fn fetch_intel_spam_labels_with_client(
    http_client: &reqwest::Client,
    intel: &crate::config::IntelConfig,
    recipient_did: &str,
    actor_did: &str,
) -> IntelSpamLabelsFetch {
    if !intel.enabled {
        return IntelSpamLabelsFetch::Disabled;
    }

    let url = format!(
        "{}/xrpc/{INTEL_GET_SPAM_LABELS_LEXICON}?dids={}",
        intel.base_url.trim_end_matches('/'),
        urlencoding::encode(actor_did)
    );
    let timeout = std::time::Duration::from_millis(
        intel.timeout_ms.clamp(1, INTEL_SPAM_LABELS_MAX_TIMEOUT_MS),
    );
    let mut request = http_client.get(&url).timeout(timeout);
    match crate::services::service_auth::mint_internal_bff_token_for_intel(
        intel,
        recipient_did,
        INTEL_GET_SPAM_LABELS_LEXICON,
    ) {
        Ok(Some(token)) => {
            request = request.bearer_auth(token);
        }
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(
                actor = %actor_did,
                error = %err,
                "Failed to mint internal BFF token for Catbird Intel spam label lookup; failing open"
            );
            return IntelSpamLabelsFetch::FailedOpen;
        }
    }

    let fetch_future = async {
        let response = match request.send().await {
            Ok(response) => response,
            Err(err) => {
                tracing::warn!(
                    actor = %actor_did,
                    error = %err,
                    "Catbird Intel spam label lookup failed; failing open"
                );
                return IntelSpamLabelsFetch::FailedOpen;
            }
        };

        if !response.status().is_success() {
            tracing::warn!(
                actor = %actor_did,
                status = response.status().as_u16(),
                "Catbird Intel spam label lookup returned non-success status; failing open"
            );
            return IntelSpamLabelsFetch::FailedOpen;
        }

        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(bytes) => {
                    if body.len().saturating_add(bytes.len()) > INTEL_SPAM_LABELS_MAX_BODY_BYTES {
                        tracing::warn!(
                            actor = %actor_did,
                            limit = INTEL_SPAM_LABELS_MAX_BODY_BYTES,
                            "Catbird Intel spam label response exceeded size cap; failing open"
                        );
                        return IntelSpamLabelsFetch::FailedOpen;
                    }
                    body.extend_from_slice(&bytes);
                }
                Err(err) => {
                    tracing::warn!(
                        actor = %actor_did,
                        error = %err,
                        "Failed reading Catbird Intel spam label response body; failing open"
                    );
                    return IntelSpamLabelsFetch::FailedOpen;
                }
            }
        }

        let payload: Value = match serde_json::from_slice(&body) {
            Ok(payload) => payload,
            Err(err) => {
                tracing::warn!(
                    actor = %actor_did,
                    error = %err,
                    "Failed parsing Catbird Intel spam label response JSON; failing open"
                );
                return IntelSpamLabelsFetch::FailedOpen;
            }
        };

        match payload.get("labels") {
            Some(Value::Array(labels)) => IntelSpamLabelsFetch::Ok(labels.clone()),
            _ => {
                tracing::warn!(
                    actor = %actor_did,
                    "Catbird Intel spam label response missing 'labels' array; failing open"
                );
                IntelSpamLabelsFetch::FailedOpen
            }
        }
    };

    match tokio::time::timeout(timeout, fetch_future).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!(
                actor = %actor_did,
                timeout_ms = timeout.as_millis() as u64,
                "Catbird Intel spam label lookup timed out; failing open"
            );
            IntelSpamLabelsFetch::FailedOpen
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ActorFilterEvidence {
    declared_bot: bool,
    suspected_spam: bool,
    suspected_follow_spam: bool,
    refresh_at: Option<i64>,
}

#[cfg(test)]
fn actor_filter_evidence_from_profile(
    profile: &Value,
    actor_did: &str,
    now: i64,
) -> Result<ActorFilterEvidence> {
    actor_filter_evidence_from_profile_and_intel(profile, &[], actor_did, now)
}

fn actor_filter_evidence_from_profile_and_intel(
    profile: &Value,
    intel_labels: &[Value],
    actor_did: &str,
    now: i64,
) -> Result<ActorFilterEvidence> {
    let profile_labels = match profile.get("labels") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(labels)) => labels.as_slice(),
        Some(_) => return Err(anyhow!("profile labels must be an array")),
    };
    let profile_uri = format!("at://{actor_did}/app.bsky.actor.profile/self");
    let mut relevant = Vec::new();
    let mut refresh_at = None;

    for (label, allow_declared_bot) in profile_labels
        .iter()
        .map(|label| (label, true))
        .chain(intel_labels.iter().map(|label| (label, false)))
    {
        let Some(label) = label.as_object() else {
            continue;
        };
        let (Some(src), Some(uri), Some(raw_value)) = (
            label.get("src").and_then(Value::as_str),
            label.get("uri").and_then(Value::as_str),
            label.get("val").and_then(Value::as_str),
        ) else {
            continue;
        };
        if uri != actor_did && uri != profile_uri {
            continue;
        }
        let negated = match label.get("neg") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => continue,
        };
        let expires_at = match label.get("exp") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                let Ok(value) = chrono::DateTime::parse_from_rfc3339(value) else {
                    continue;
                };
                Some(value.timestamp())
            }
            Some(_) => continue,
        };
        if expires_at.is_some_and(|expires_at| expires_at <= now) {
            continue;
        }

        let is_declared_bot = allow_declared_bot && src == actor_did && raw_value == "bot";
        let is_trusted_spam_label = TRUSTED_CATBIRD_LABELER_DIDS.contains(&src)
            && CATBIRD_SPAM_LABEL_VALUES.contains(&raw_value);
        let is_follow_only_spam =
            is_trusted_spam_label && raw_value == FOLLOW_ONLY_SPAM_LABEL_VALUE;
        let is_general_spam = is_trusted_spam_label && !is_follow_only_spam;
        if !is_declared_bot && !is_trusted_spam_label {
            continue;
        }
        if let Some(expires_at) = expires_at {
            refresh_at =
                Some(refresh_at.map_or(expires_at, |current: i64| current.min(expires_at)));
        }
        relevant.push((
            (src, uri, raw_value),
            negated,
            is_declared_bot,
            is_general_spam,
            is_follow_only_spam,
        ));
    }

    let negated: HashSet<_> = relevant
        .iter()
        .filter(|(_, negated, _, _, _)| *negated)
        .map(|(key, _, _, _, _)| *key)
        .collect();
    Ok(ActorFilterEvidence {
        declared_bot: relevant.iter().any(|(key, is_negated, is_bot, _, _)| {
            !is_negated && *is_bot && !negated.contains(key)
        }),
        suspected_spam: relevant
            .iter()
            .any(|(key, is_negated, _, is_general_spam, _)| {
                !is_negated && *is_general_spam && !negated.contains(key)
            }),
        suspected_follow_spam: relevant
            .iter()
            .any(|(key, is_negated, _, _, is_follow_spam)| {
                !is_negated && *is_follow_spam && !negated.contains(key)
            }),
        refresh_at,
    })
}

fn profile_has_labels(profile: &serde_json::Value) -> bool {
    match profile.get("labels") {
        None | Some(Value::Null) => false,
        Some(Value::Array(labels)) => !labels.is_empty(),
        Some(_) => true,
    }
}

pub(crate) fn actor_avatar_from_profile_json(profile: &serde_json::Value) -> Option<String> {
    if profile_has_labels(profile) {
        return None;
    }
    profile
        .get("avatar")
        .and_then(Value::as_str)
        .and_then(super::alert_image::allowed)
}

fn actor_label_from_profile_json(profile: &serde_json::Value) -> Option<String> {
    profile
        .get("displayName")
        .and_then(serde_json::Value::as_str)
        .and_then(clean_profile_label)
        .or_else(|| {
            profile
                .get("handle")
                .and_then(serde_json::Value::as_str)
                .and_then(clean_profile_label)
                .map(|handle| {
                    if handle.starts_with('@') {
                        handle
                    } else {
                        format!("@{handle}")
                    }
                })
        })
}

fn clean_profile_label(value: &str) -> Option<String> {
    let cleaned = super::decision::truncate(value, 80);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn following_proof_distinguishes_verified_absence_from_legacy_cache() {
        let legacy: ModerationVerdict = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(legacy.following, None);
        assert_eq!(
            ModerationVerdict::try_from_viewer_json(Some(&serde_json::json!({})))
                .unwrap()
                .following,
            Some(false)
        );
        assert_eq!(ModerationVerdict::try_from_viewer_json(Some(&serde_json::json!({"following":"at://did:plc:recipient/app.bsky.graph.follow/3abc"}))).unwrap().following,Some(true));
        for value in [
            serde_json::json!(true),
            serde_json::json!(null),
            serde_json::json!(""),
            serde_json::json!("at://did:plc:recipient/app.bsky.feed.post/3abc"),
            serde_json::json!("at://did:plc:recipient/app.bsky.graph.follow/3abc?x=1"),
        ] {
            assert!(ModerationVerdict::try_from_viewer_json(Some(
                &serde_json::json!({"following":value})
            ))
            .is_err());
        }
    }
    use serde_json::json;
    #[test]
    fn test_try_from_viewer_json_malformed_non_object_fails() {
        // Non-object viewer values must fail closed rather than returning an all-false default
        assert!(ModerationVerdict::try_from_viewer_json(None).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!("string"))).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!(12345))).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!(true))).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!(false))).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!([{"muted": true}]))).is_err());
        assert!(ModerationVerdict::try_from_viewer_json(Some(&json!(null))).is_err());
    }

    #[test]
    fn test_try_from_viewer_json_valid_empty_object_accepted() {
        // Valid object with absent optional booleans must succeed with defaults
        let empty_obj = json!({});
        let verdict = ModerationVerdict::try_from_viewer_json(Some(&empty_obj))
            .expect("empty object is valid viewerState");
        assert_eq!(
            verdict,
            ModerationVerdict {
                following: Some(false),
                ..ModerationVerdict::default()
            }
        );
        assert!(!verdict.suppresses_all());
    }
    #[test]
    fn test_malformed_profile_viewer_fails_closed() {
        let malformed_profile = json!({
            "did": "did:plc:actor",
            "handle": "actor.bsky.social",
            "viewer": "not-an-object"
        });
        let viewer = malformed_profile.get("viewer");
        let result = ModerationVerdict::try_from_viewer_json(viewer);
        assert!(result.is_err());
    }

    #[test]
    fn test_muted_by_list() {
        let viewer = json!({
            "mutedByList": {
                "uri": "at://did:plc:123/app.bsky.graph.list/456",
                "name": "Spam List"
            }
        });
        let verdict = ModerationVerdict::from_viewer_json(Some(&viewer));
        assert!(verdict.muted_by_list);
        assert!(verdict.suppresses_all());
        assert!(verdict.suppresses("repost"));
        assert!(verdict.suppresses("like"));
    }

    #[test]
    fn test_blocking_by_list() {
        let viewer = json!({
            "blockingByList": {
                "uri": "at://did:plc:123/app.bsky.graph.list/789",
                "name": "Block List"
            }
        });
        let verdict = ModerationVerdict::from_viewer_json(Some(&viewer));
        assert!(verdict.blocking_by_list);
        assert!(verdict.suppresses_all());
        assert!(verdict.suppresses("repost"));
        assert!(verdict.suppresses("like"));
    }

    #[test]
    fn test_muted_boolean() {
        let viewer_muted_true = json!({ "muted": true });
        let verdict_muted = ModerationVerdict::from_viewer_json(Some(&viewer_muted_true));
        assert!(verdict_muted.muted);
        assert!(verdict_muted.suppresses_all());

        let viewer_muted_false = json!({ "muted": false });
        let verdict_unmuted = ModerationVerdict::from_viewer_json(Some(&viewer_muted_false));
        assert!(!verdict_unmuted.muted);
        assert!(!verdict_unmuted.suppresses_all());
    }

    #[test]
    fn test_blocking_and_blocked_by() {
        let viewer_blocking = json!({ "blocking": "at://did:plc:123/app.bsky.graph.block/456" });
        let verdict_blocking = ModerationVerdict::from_viewer_json(Some(&viewer_blocking));
        assert!(verdict_blocking.blocking);
        assert!(verdict_blocking.suppresses_all());

        let viewer_blocked_by = json!({ "blockedBy": true });
        let verdict_blocked_by = ModerationVerdict::from_viewer_json(Some(&viewer_blocked_by));
        assert!(verdict_blocked_by.blocked_by);
        assert!(verdict_blocked_by.suppresses_all());
    }

    #[test]
    fn test_muted_only_reposts() {
        let viewer = json!({ "mutedOnlyReposts": true });
        let verdict = ModerationVerdict::from_viewer_json(Some(&viewer));
        assert!(verdict.muted_only_reposts);
        assert!(!verdict.suppresses_all());
        assert!(verdict.suppresses("repost"));
        assert!(!verdict.suppresses("like"));
        assert!(!verdict.suppresses("reply"));
        assert!(!verdict.suppresses("quote"));
        // `via_repost` is the same actor reposting, surfaced through another
        // repost, so a repost-scoped mute must cover it too.
        assert!(verdict.suppresses("via_repost"));
        assert!(!verdict.suppresses("via_like"));
    }

    #[test]
    fn test_muted_only_quoteposts() {
        let viewer = json!({ "mutedOnlyQuoteposts": true });
        let verdict = ModerationVerdict::from_viewer_json(Some(&viewer));
        assert!(verdict.muted_only_quoteposts);
        assert!(!verdict.suppresses_all());
        assert!(verdict.suppresses("quote"));
        assert!(!verdict.suppresses("like"));
        assert!(!verdict.suppresses("reply"));
        assert!(!verdict.suppresses("repost"));
    }

    #[test]
    fn blocking_is_read_from_its_at_uri_shape() {
        // `blocking` is an at-uri in the lexicon, not a boolean. Reading it as
        // a bool would silently mean "not blocking" for every blocked actor.
        let viewer = json!({ "blocking": "at://did:plc:me/app.bsky.graph.block/3abc" });
        assert!(ModerationVerdict::from_viewer_json(Some(&viewer)).suppresses_all());

        let empty = json!({ "blocking": "" });
        assert!(!ModerationVerdict::from_viewer_json(Some(&empty)).suppresses_all());
    }

    #[test]
    fn cached_verdict_survives_added_fields() {
        // Cached rows are JSONB. A verdict written before a new field existed
        // must still deserialize, or every cached pair would defer at once.
        let legacy = json!({ "muted": true, "blocking": false });
        let verdict: ModerationVerdict = serde_json::from_value(legacy).expect("must deserialize");
        assert!(verdict.muted);
        assert!(!verdict.blocking_by_list);
    }

    #[test]
    fn test_actor_label_parsing() {
        let profile_display = json!({
            "displayName": " Alice Bob ",
            "handle": "alice.bsky.social"
        });
        assert_eq!(
            actor_label_from_profile_json(&profile_display),
            Some("Alice Bob".to_string())
        );

        let profile_handle_only = json!({
            "displayName": "   ",
            "handle": "alice.bsky.social"
        });
        assert_eq!(
            actor_label_from_profile_json(&profile_handle_only),
            Some("@alice.bsky.social".to_string())
        );

        let profile_handle_with_at = json!({
            "handle": "@alice.bsky.social"
        });
        assert_eq!(
            actor_label_from_profile_json(&profile_handle_with_at),
            Some("@alice.bsky.social".to_string())
        );

        let profile_empty = json!({});
        assert_eq!(actor_label_from_profile_json(&profile_empty), None);
    }

    #[test]
    fn test_clean_profile_label_truncates_at_80_graphemes_with_ellipsis() {
        use unicode_segmentation::UnicodeSegmentation;

        assert_eq!(
            clean_profile_label("  Alice\n\t  Bob  "),
            Some("Alice Bob".to_string())
        );
        assert_eq!(clean_profile_label("  \n\t  "), None);

        let exact_80 = "a".repeat(80);
        assert_eq!(clean_profile_label(&exact_80), Some(exact_80));

        let long_words = format!("{} tailword", "word ".repeat(16).trim_end());
        let cleaned_words = clean_profile_label(&long_words).expect("non-empty label");
        assert!(cleaned_words.graphemes(true).count() <= 80);
        assert!(cleaned_words.ends_with('\u{2026}'));
        assert!(!cleaned_words.ends_with(" \u{2026}"));

        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        let emoji_name = family.repeat(90);
        let cleaned_emoji = clean_profile_label(&emoji_name).expect("non-empty emoji label");
        assert_eq!(cleaned_emoji.graphemes(true).count(), 80);
        assert_eq!(cleaned_emoji, format!("{}\u{2026}", family.repeat(79)));
    }

    #[test]
    fn actor_filter_labels_require_exact_identity_trust_target_and_active_positive() {
        let actor = "did:web:bot.example";
        let now = 1_700_000_000;
        let profile = json!({
            "labels": [
                {"src":actor,"uri":actor,"val":"bot"},
                {"src":"did:web:intel.catbird.blue","uri":format!("at://{actor}/app.bsky.actor.profile/self"),"val":"automated-funnel"},
                {"src":"did:web:intel.catbird.blue","uri":actor,"val":"spam","exp":"2027-01-15T08:00:00Z"},
                {"src":"did:web:intel.catbird.blue","uri":actor,"val":"spam","neg":true,"exp":"2027-01-15T08:00:00Z"},
                {"src":"did:web:evil.example","uri":actor,"val":"catbird-spam"},
                {"src":actor,"uri":"did:web:other.example","val":"bot"}
            ]
        });
        let evidence = actor_filter_evidence_from_profile(&profile, actor, now).unwrap();
        assert!(evidence.declared_bot);
        assert!(evidence.suspected_spam, "automated-funnel remains active");
        assert!(evidence.refresh_at.is_some());

        let negated = json!({"labels":[
            {"src":actor,"uri":actor,"val":"bot"},
            {"src":actor,"uri":actor,"val":"bot","neg":true}
        ]});
        assert!(
            !actor_filter_evidence_from_profile(&negated, actor, now)
                .unwrap()
                .declared_bot
        );
    }

    #[test]
    fn actor_filter_labels_ignore_expired_or_inexact_bot_claims() {
        let actor = "did:web:bot.example";
        let profile = json!({"labels":[
            {"src":actor,"uri":actor,"val":"bot","exp":"2020-01-01T00:00:00Z"},
            {"src":"did:web:other.example","uri":actor,"val":"bot"},
            {"src":actor,"uri":actor,"val":"Bot"},
            {"src":"did:web:intel.catbird.blue","uri":"at://did:web:other.example/app.bsky.actor.profile/self","val":"spam"}
        ]});
        assert_eq!(
            actor_filter_evidence_from_profile(&profile, actor, 1_800_000_000).unwrap(),
            ActorFilterEvidence::default()
        );
    }

    #[test]
    fn test_actor_avatar_parsing_respects_labels_and_cdn_allowlist() {
        let clean = json!({
            "avatar": "https://cdn.bsky.app/img/avatar/plain/did:plc:a/bafy@jpeg",
            "labels": []
        });
        assert_eq!(
            actor_avatar_from_profile_json(&clean).as_deref(),
            Some("https://cdn.bsky.app/img/avatar/plain/did:plc:a/bafy@jpeg")
        );

        let labeled = json!({
            "avatar": "https://cdn.bsky.app/img/avatar/plain/did:plc:a/bafy@jpeg",
            "labels": [{ "val": "porn" }]
        });
        assert_eq!(actor_avatar_from_profile_json(&labeled), None);

        let off_cdn = json!({
            "avatar": "https://evil.example/avatar.jpg",
            "labels": []
        });
        assert_eq!(actor_avatar_from_profile_json(&off_cdn), None);
    }

    #[test]
    fn follow_spam_label_routes_to_follow_only_flag_and_preserves_general_spam() {
        let actor = "did:plc:followspammer123";
        let now = 1_700_000_000;
        let profile = json!({ "did": actor, "labels": [] });
        let follow_only = vec![json!({
            "ver": 1,
            "src": "did:web:intel.catbird.blue",
            "uri": actor,
            "val": "follow-spam",
            "cts": "2026-12-15T00:00:00Z",
            "exp": "2027-01-15T08:00:00Z"
        })];

        let evidence =
            actor_filter_evidence_from_profile_and_intel(&profile, &follow_only, actor, now)
                .unwrap();
        assert!(!evidence.declared_bot);
        assert!(!evidence.suspected_spam);
        assert!(evidence.suspected_follow_spam);
        assert!(evidence.refresh_at.is_some());

        let verdict = ModerationVerdict {
            actor_filter_evidence: true,
            suspected_spam: evidence.suspected_spam,
            suspected_follow_spam: evidence.suspected_follow_spam,
            actor_filter_refresh_at: evidence.refresh_at,
            ..ModerationVerdict::default()
        };
        assert!(verdict.is_suspected_spam_for("follow"));
        assert!(!verdict.is_suspected_spam_for("reply"));
        assert!(!verdict.is_suspected_spam_for("mention"));
        assert!(!verdict.is_suspected_spam_for("like"));

        // Combining follow-spam with another Catbird spam label suppresses all types.
        let combined = vec![
            follow_only[0].clone(),
            json!({
                "ver": 1,
                "src": "did:web:intel.catbird.blue",
                "uri": actor,
                "val": "solicitation-funnel",
                "cts": "2026-12-15T00:00:00Z"
            }),
        ];
        let combined_evidence =
            actor_filter_evidence_from_profile_and_intel(&profile, &combined, actor, now).unwrap();
        assert!(combined_evidence.suspected_spam);
        assert!(combined_evidence.suspected_follow_spam);

        let combined_verdict = ModerationVerdict {
            actor_filter_evidence: true,
            suspected_spam: combined_evidence.suspected_spam,
            suspected_follow_spam: combined_evidence.suspected_follow_spam,
            ..ModerationVerdict::default()
        };
        assert!(combined_verdict.is_suspected_spam_for("follow"));
        assert!(combined_verdict.is_suspected_spam_for("reply"));
    }

    #[test]
    fn intel_labels_merge_with_profile_and_cannot_forge_declared_bot() {
        let actor = "did:plc:mergedactor123";
        let now = 1_700_000_000;
        let profile = json!({
            "did": actor,
            "labels": [
                { "src": actor, "uri": actor, "val": "bot" }
            ]
        });
        let intel = vec![
            json!({
                "ver": 1,
                "src": "did:web:intel.catbird.blue",
                "uri": actor,
                "val": "automated-funnel",
                "cts": "2026-12-15T00:00:00Z",
                "exp": "2027-02-01T00:00:00Z"
            }),
            // Untrusted source or other DID must be ignored.
            json!({
                "ver": 1,
                "src": "did:web:evil.example",
                "uri": actor,
                "val": "follow-spam"
            }),
            json!({
                "ver": 1,
                "src": "did:web:intel.catbird.blue",
                "uri": "did:plc:someoneelse",
                "val": "follow-spam"
            }),
        ];
        let evidence =
            actor_filter_evidence_from_profile_and_intel(&profile, &intel, actor, now).unwrap();
        assert!(evidence.declared_bot);
        assert!(evidence.suspected_spam);
        assert!(!evidence.suspected_follow_spam);
        assert!(evidence.refresh_at.is_some());

        // Intel labels alone must never set declared_bot.
        let empty_profile = json!({ "did": actor, "labels": [] });
        let forged_bot = vec![json!({
            "src": actor,
            "uri": actor,
            "val": "bot"
        })];
        let forged =
            actor_filter_evidence_from_profile_and_intel(&empty_profile, &forged_bot, actor, now)
                .unwrap();
        assert!(!forged.declared_bot);
        assert!(!forged.suspected_spam);
        assert!(!forged.suspected_follow_spam);
    }

    #[test]
    fn legacy_cached_verdict_defaults_suspected_follow_spam_to_false() {
        let legacy = json!({
            "actor_filter_evidence": true,
            "suspected_spam": false
        });
        let verdict: ModerationVerdict = serde_json::from_value(legacy).unwrap();
        assert!(!verdict.suspected_follow_spam);
        assert!(!verdict.is_suspected_spam_for("follow"));
    }

    #[tokio::test]
    async fn fetch_intel_spam_labels_uses_bff_auth_and_fails_open() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let http_client = crate::services::build_hardened_http_client().unwrap();
        let recipient = "did:plc:recipient123";
        let actor = "did:plc:spammer456";

        // 1. Disabled config performs no network calls.
        let disabled_cfg = crate::config::IntelConfig {
            enabled: false,
            ..Default::default()
        };
        assert_eq!(
            fetch_intel_spam_labels_with_client(&http_client, &disabled_cfg, recipient, actor)
                .await,
            IntelSpamLabelsFetch::Disabled
        );

        // 2. Happy path with BFF secret sends signed `bff.` bearer token and parses labels.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .and(query_param("dids", actor))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "labels": [
                    {
                        "ver": 1,
                        "src": "did:web:intel.catbird.blue",
                        "uri": actor,
                        "val": "follow-spam",
                        "cts": "2026-12-15T00:00:00Z",
                        "exp": "2027-01-01T00:00:00Z"
                    }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cfg = crate::config::IntelConfig {
            enabled: true,
            base_url: server.uri(),
            service_did: "did:web:intel.catbird.blue#catbird_intel".to_string(),
            timeout_ms: 25_000,
            internal_bff_secret: Some("ab".repeat(32)),
        };
        let fetched =
            fetch_intel_spam_labels_with_client(&http_client, &cfg, recipient, actor).await;
        match fetched {
            IntelSpamLabelsFetch::Ok(labels) => {
                assert_eq!(labels.len(), 1);
                assert_eq!(labels[0]["val"], "follow-spam");
            }
            other => panic!("expected Ok(labels), got {other:?}"),
        }

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let auth = reqs[0]
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .expect("authorization header must be attached when internal_bff_secret is set");
        let token = auth.strip_prefix("Bearer ").expect("Bearer prefix");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "bff");
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(payload["iss"], recipient);
        assert_eq!(payload["aud"], "did:web:intel.catbird.blue#catbird_intel");
        assert_eq!(payload["lxm"], "blue.catbird.intel.getSpamLabels");

        // 3. HTTP 500 fails open.
        let err_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&err_server)
            .await;
        let err_cfg = crate::config::IntelConfig {
            base_url: err_server.uri(),
            ..cfg.clone()
        };
        assert_eq!(
            fetch_intel_spam_labels_with_client(&http_client, &err_cfg, recipient, actor).await,
            IntelSpamLabelsFetch::FailedOpen
        );

        // 4. Slow upstream times out cleanly and fails open.
        let slow_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(300))
                    .set_body_json(json!({ "labels": [] })),
            )
            .mount(&slow_server)
            .await;
        let slow_cfg = crate::config::IntelConfig {
            base_url: slow_server.uri(),
            timeout_ms: 50,
            ..cfg.clone()
        };
        let started = std::time::Instant::now();
        assert_eq!(
            fetch_intel_spam_labels_with_client(&http_client, &slow_cfg, recipient, actor).await,
            IntelSpamLabelsFetch::FailedOpen
        );
        assert!(
            started.elapsed() < std::time::Duration::from_millis(250),
            "timeout must bound slow upstream promptly"
        );

        // 5. Malformed JSON fails open.
        let bad_json_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/blue.catbird.intel.getSpamLabels"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&bad_json_server)
            .await;
        let bad_json_cfg = crate::config::IntelConfig {
            base_url: bad_json_server.uri(),
            ..cfg
        };
        assert_eq!(
            fetch_intel_spam_labels_with_client(&http_client, &bad_json_cfg, recipient, actor)
                .await,
            IntelSpamLabelsFetch::FailedOpen
        );
    }
}
