use crate::access;
use crate::config::AppState;
use crate::error::AppError;
use crate::feed::{build_post_view, normalize_uri_to_standard_aturi};
use crate::hydration::ProfileHydrator;
use chrono::{DateTime, Utc};
use petrel_api::generated::app::bsky::actor::defs::ProfileViewBasic;
use petrel_api::generated::app::bsky::feed::defs::NotFoundPost;
use petrel_api::generated::app::bsky::feed::defs::PostView;
use petrel_api::generated::app::bsky::feed::defs::ThreadViewPost;
use petrel_api::generated::app::bsky::feed::defs::ThreadViewPostParent;
use petrel_api::generated::app::bsky::feed::defs::ThreadViewPostReplies;
use petrel_catbird::generated::blue::catbird::circle::defs::CircleSummary;
use petrel_catbird::generated::blue::catbird::circle::get_post_thread::Output as GetPostThreadOutput;
use petrel_core::AtUri;
use petrel_core::Did;
use petrel_core::SpaceRef;
use petrel_core::Tid;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};

const MAX_THREAD_NODES: usize = 500;

/// Recursive CTE that walks `parent_uri` upwards from the target post's immediate parent,
/// bounded by `parent_height` / remaining node budget and guarded against cycles.
#[doc(hidden)]
pub const ANCESTORS_CTE_SQL: &str = r#"
WITH RECURSIVE ancestors AS (
    SELECT
        r.uri,
        r.cid,
        r.space_uri,
        r.author_did,
        r.record_json,
        r.indexed_at,
        r.parent_uri,
        r.root_uri,
        r.collection,
        1::INT AS depth,
        $6::TEXT[] || ARRAY[
            r.uri,
            CASE
                WHEN LEFT(r.uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.uri FROM LENGTH($2) + 2)
                WHEN LEFT(r.uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.uri FROM 6)
                ELSE r.uri
            END
        ] AS visited
    FROM circle_records r
    WHERE r.space_uri = $2
      AND r.uri = ANY($1)
      AND r.collection = ANY($4)
      AND r.deleted_at IS NULL
      AND NOT r.stale_key
      AND r.author_did NOT IN (SELECT did FROM circle_inactive_dids)
      AND NOT (r.uri = ANY($6::TEXT[]))

    UNION ALL

    SELECT
        r.uri,
        r.cid,
        r.space_uri,
        r.author_did,
        r.record_json,
        r.indexed_at,
        r.parent_uri,
        r.root_uri,
        r.collection,
        a.depth + 1 AS depth,
        a.visited || ARRAY[
            r.uri,
            CASE
                WHEN LEFT(r.uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.uri FROM LENGTH($2) + 2)
                WHEN LEFT(r.uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.uri FROM 6)
                ELSE r.uri
            END
        ] AS visited
    FROM ancestors a
    JOIN circle_records r
      ON r.space_uri = $2
     AND r.uri = ANY(ARRAY[
         a.parent_uri,
         CASE
             WHEN LEFT(a.parent_uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(a.parent_uri FROM LENGTH($2) + 2)
             WHEN LEFT(a.parent_uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(a.parent_uri FROM 6)
             ELSE a.parent_uri
         END
     ])
     AND r.collection = ANY($4)
     AND r.deleted_at IS NULL
     AND NOT r.stale_key
     AND r.author_did NOT IN (SELECT did FROM circle_inactive_dids)
     AND NOT (r.uri = ANY(a.visited))
    WHERE a.depth < $5
      AND a.parent_uri IS NOT NULL
)
SELECT
    a.uri,
    a.cid,
    a.space_uri,
    a.author_did,
    a.record_json,
    a.indexed_at,
    a.parent_uri,
    a.root_uri,
    a.collection
FROM ancestors a
JOIN circles c
  ON c.space_uri = a.space_uri
 AND c.deleted_at IS NULL
 AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids)
LEFT JOIN circle_member_cache m
  ON m.space_uri = a.space_uri
 AND m.member_did = $3
 AND m.can_read = true
WHERE c.authority_did = $3 OR m.member_did IS NOT NULL
ORDER BY a.depth ASC
LIMIT $5
"#;

/// Recursive CTE that traverses replies downwards up to `max_depth` and `budget`,
/// enforcing the remaining reply budget during expansion while preserving deterministic
/// `(depth ASC, created_at ASC, uri ASC)` ordering, cycle safety, and active membership checks.
#[doc(hidden)]
pub const REPLIES_CTE_SQL: &str = r#"
WITH RECURSIVE auth AS (
    SELECT 1
    FROM circles c
    LEFT JOIN circle_member_cache m
      ON m.space_uri = c.space_uri
     AND m.member_did = $3
     AND m.can_read = true
    JOIN circle_member_cache_meta meta
      ON meta.space_uri = c.space_uri
     AND meta.app_access_granted = true
     AND meta.access_epoch = c.access_epoch
     AND meta.last_refreshed_at > now() - INTERVAL '120 seconds'
    WHERE c.space_uri = $2
      AND c.deleted_at IS NULL
      AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids)
      AND c.app_access_granted = true
      AND (c.authority_did = $3 OR m.member_did IS NOT NULL)
),
reply_tree AS (
    SELECT
        base.uri,
        base.cid,
        base.space_uri,
        base.author_did,
        base.record_json,
        base.indexed_at,
        base.created_at,
        base.parent_uri,
        base.root_uri,
        base.collection,
        base.depth,
        base.path,
        ($6::BIGINT - COUNT(*) OVER ()) AS remaining_budget
    FROM (
        SELECT
            r.uri,
            r.cid,
            r.space_uri,
            r.author_did,
            r.record_json,
            r.indexed_at,
            r.created_at,
            r.parent_uri,
            r.root_uri,
            r.collection,
            1::INT AS depth,
            $1::TEXT[] || ARRAY[
                r.uri,
                CASE
                    WHEN LEFT(r.uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.uri FROM LENGTH($2) + 2)
                    WHEN LEFT(r.uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.uri FROM 6)
                    ELSE r.uri
                END
            ] AS path
        FROM circle_records r
        WHERE EXISTS (SELECT 1 FROM auth)
          AND r.space_uri = $2
          AND r.parent_uri = ANY($1)
          AND r.collection = ANY($4)
          AND r.deleted_at IS NULL
          AND NOT r.stale_key
          AND r.author_did NOT IN (SELECT did FROM circle_inactive_dids)
          AND NOT (r.uri = ANY($1::TEXT[]))
        ORDER BY r.created_at ASC, r.uri ASC
        LIMIT $6
    ) base

    UNION ALL

    SELECT
        sub.uri,
        sub.cid,
        sub.space_uri,
        sub.author_did,
        sub.record_json,
        sub.indexed_at,
        sub.created_at,
        sub.parent_uri,
        sub.root_uri,
        sub.collection,
        sub.depth,
        sub.path,
        (sub.prev_remaining - COUNT(*) OVER ()) AS remaining_budget
    FROM (
        SELECT
            r.uri,
            r.cid,
            r.space_uri,
            r.author_did,
            r.record_json,
            r.indexed_at,
            r.created_at,
            r.parent_uri,
            r.root_uri,
            r.collection,
            t.depth + 1 AS depth,
            t.path || ARRAY[
                r.uri,
                CASE
                    WHEN LEFT(r.uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.uri FROM LENGTH($2) + 2)
                    WHEN LEFT(r.uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.uri FROM 6)
                    ELSE r.uri
                END
            ] AS path,
            t.remaining_budget AS prev_remaining,
            ROW_NUMBER() OVER (ORDER BY r.created_at ASC, r.uri ASC) AS rn
        FROM reply_tree t
        JOIN circle_records r
          ON r.space_uri = $2
         AND r.parent_uri = ANY(ARRAY[
             t.uri,
             CASE
                 WHEN LEFT(t.uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(t.uri FROM LENGTH($2) + 2)
                 WHEN LEFT(t.uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(t.uri FROM 6)
                 ELSE t.uri
             END
         ])
         AND r.collection = ANY($4)
         AND r.deleted_at IS NULL
         AND NOT r.stale_key
         AND r.author_did NOT IN (SELECT did FROM circle_inactive_dids)
         AND NOT (r.uri = ANY(t.path))
        WHERE t.depth < $5
          AND t.remaining_budget > 0
    ) sub
    WHERE sub.rn <= sub.prev_remaining
)
SELECT
    rt.uri,
    rt.cid,
    rt.space_uri,
    rt.author_did,
    rt.record_json,
    rt.indexed_at,
    rt.created_at,
    rt.parent_uri,
    rt.root_uri,
    rt.collection,
    rt.depth
FROM reply_tree rt
ORDER BY rt.depth ASC, rt.created_at ASC, rt.uri ASC
LIMIT $6
"#;

/// Batched like counts and viewer like URI lookup across all collected thread nodes.
#[doc(hidden)]
pub const BATCH_LIKES_SQL: &str = r#"
SELECT
    l.post_uri,
    COUNT(*)::BIGINT AS like_count,
    MAX(CASE WHEN l.author_did = $3 THEN l.uri END) AS viewer_like_uri
FROM circle_likes l
JOIN circle_records lr
  ON lr.space_uri = l.space_uri
 AND lr.uri = l.uri
 AND lr.deleted_at IS NULL
 AND lr.author_did NOT IN (SELECT did FROM circle_inactive_dids)
WHERE l.space_uri = $1
  AND l.post_uri = ANY($2)
GROUP BY l.post_uri
"#;

/// Batched active reply counts across all collected thread nodes.
#[doc(hidden)]
pub const BATCH_REPLY_COUNTS_SQL: &str = r#"
SELECT
    rep.parent_uri,
    COUNT(*)::BIGINT AS reply_count
FROM circle_records rep
WHERE rep.space_uri = $1
  AND rep.parent_uri = ANY($2)
  AND rep.collection = ANY($3)
  AND rep.deleted_at IS NULL
  AND NOT rep.stale_key
  AND rep.author_did NOT IN (SELECT did FROM circle_inactive_dids)
  AND (
      rep.root_uri IS NULL
      OR EXISTS (
          SELECT 1 FROM circle_records root
          WHERE root.space_uri = $1
            AND root.uri = ANY(ARRAY[
                rep.root_uri,
                CASE
                    WHEN LEFT(rep.root_uri, LENGTH($1) + 1) = $1 || '/' THEN 'at://' || SUBSTRING(rep.root_uri FROM LENGTH($1) + 2)
                    WHEN LEFT(rep.root_uri, 5) = 'at://' THEN $1 || '/' || SUBSTRING(rep.root_uri FROM 6)
                    ELSE rep.root_uri
                END
            ])
            AND root.deleted_at IS NULL
            AND NOT root.stale_key
            AND root.author_did NOT IN (SELECT did FROM circle_inactive_dids)
            AND root.collection = ANY($3)
      )
  )
GROUP BY rep.parent_uri
"#;

#[derive(Debug, Clone)]
struct ThreadNodeRow {
    uri: String,
    cid: String,
    author_did: String,
    record_json: serde_json::Value,
    indexed_at: DateTime<Utc>,
    parent_uri: Option<String>,
    collection: String,
}

#[derive(Debug, Clone)]
struct RawThreadNode {
    uri: String,
    cid: String,
    author_did: String,
    record_json: serde_json::Value,
    indexed_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    like_count: i64,
    reply_count: i64,
    viewer_like_uri: Option<String>,
    collection: String,
    replies: Vec<RawThreadNode>,
}

#[derive(Debug, Default, Clone)]
struct EngagementStats {
    like_count: i64,
    reply_count: i64,
    viewer_like_uri: Option<String>,
}

/// Returns all URI representations (original, standard `at://`, and Space-scoped `at:space/...`)
/// for `uri` within `space_uri`, deduplicated.
fn uri_variants(uri: &str, space_uri: &str) -> Vec<String> {
    let mut variants = Vec::with_capacity(2);
    variants.push(uri.to_string());
    let std_uri = normalize_uri_to_standard_aturi(uri);
    if std_uri != uri {
        variants.push(std_uri.clone());
    }
    if let Some(rest) = std_uri.strip_prefix("at://") {
        let space_scoped = format!("{space_uri}/{rest}");
        if space_scoped != uri && space_scoped != std_uri {
            variants.push(space_scoped);
        }
    }
    variants
}

/// `build_post_view` for a thread node. An encrypted-Circle envelope node never carries a
/// synthesized `embed` (its media rides inside the ciphertext), whatever its stored record
/// contains and whether or not plaintext image embeds are supported.
#[allow(clippy::too_many_arguments)]
fn build_thread_post_view(
    collection: &str,
    uri: &str,
    cid: &str,
    author_did: &str,
    record_json: &serde_json::Value,
    indexed_at: DateTime<Utc>,
    like_count: i64,
    reply_count: i64,
    viewer_like_uri: Option<&str>,
    space_uri: &str,
    author_profile: ProfileViewBasic,
    media_base_url: &url::Url,
) -> Result<PostView, AppError> {
    let mut view = build_post_view(
        uri,
        cid,
        author_did,
        record_json,
        indexed_at,
        like_count,
        reply_count,
        viewer_like_uri,
        space_uri,
        author_profile,
        media_base_url,
    )?;
    if collection == "blue.catbird.circle.post" {
        view.embed = None;
    }
    Ok(view)
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub async fn get_post_thread(
    state: &AppState,
    user_did: &str,
    post_uri: &str,
    space_uri: &str,
    depth: Option<i64>,
    parent_height: Option<i64>,
    include_encrypted: bool,
) -> Result<GetPostThreadOutput, AppError> {
    let depth = depth.unwrap_or(6).clamp(0, 100) as usize;
    let parent_height = parent_height.unwrap_or(80).clamp(0, 100) as usize;

    // 1. Verify space exists and active member access
    access::check_member_access(state, space_uri, user_did).await?;

    // Query 1: Circle metadata + latest key version folded into a single query
    let circle_row: Option<(String, String, String, Option<bool>, Option<i64>)> = sqlx::query_as(
        r#"
        SELECT
            c.circle_id,
            c.display_name,
            c.authority_did,
            pref.muted,
            (
                SELECT k.key_version
                FROM circle_keys k
                WHERE k.space_uri = c.space_uri
                ORDER BY k.key_version DESC
                LIMIT 1
            ) AS latest_key_version
        FROM circles c
        LEFT JOIN circle_preferences pref
          ON pref.space_uri = c.space_uri
         AND pref.member_did = $2
        WHERE c.space_uri = $1
          AND c.deleted_at IS NULL
          AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids)
          AND c.app_access_granted = true
        "#,
    )
    .bind(space_uri)
    .bind(user_did)
    .fetch_optional(&state.db)
    .await?;

    let (circle_id, circle_name, circle_owner, circle_muted, latest_key_version) = match circle_row
    {
        None => return Err(AppError::NotFound("Space not found".into())),
        Some((c_id, name, owner, muted, key_ver)) => {
            (c_id, name, owner, muted.unwrap_or(false), key_ver)
        }
    };

    let circle_tid = Tid::parse(&circle_id)
        .map_err(|e| AppError::Internal(format!("Invalid circle TID '{circle_id}': {e}")))?;
    let circle_space_ref = SpaceRef::parse(space_uri)
        .map_err(|e| AppError::Internal(format!("Invalid Space URI '{space_uri}': {e}")))?;
    let circle_owner_did = Did::parse(&circle_owner).map_err(|e| {
        AppError::Internal(format!("Invalid circle owner DID '{circle_owner}': {e}"))
    })?;

    let circle_summary = CircleSummary {
        circle_id: circle_tid,
        uri: circle_space_ref,
        name: String::from(&circle_name),
        owner: circle_owner_did,
        member_count: None,
        muted: Some(circle_muted),
        latest_key_version,
        extra_data: None,
    };

    // Query 2: Fetch target post along with root/parent active checks
    let post_uri_variants = uri_variants(post_uri, space_uri);

    let root_row: Option<(
        String,            // uri
        String,            // cid
        String,            // space_uri
        String,            // author_did
        serde_json::Value, // record_json
        DateTime<Utc>,     // indexed_at
        Option<String>,    // parent_uri
        Option<String>,    // root_uri
        String,            // collection
        bool,              // root_is_active
        bool,              // parent_is_active
    )> = sqlx::query_as(
        r#"
        SELECT
            r.uri,
            r.cid,
            r.space_uri,
            r.author_did,
            r.record_json,
            r.indexed_at,
            r.parent_uri,
            r.root_uri,
            r.collection,
            (
                r.root_uri IS NULL
                OR EXISTS (
                    SELECT 1 FROM circle_records root
                    WHERE root.space_uri = $2
                      AND root.uri = ANY(ARRAY[
                          r.root_uri,
                          CASE
                              WHEN LEFT(r.root_uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.root_uri FROM LENGTH($2) + 2)
                              WHEN LEFT(r.root_uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.root_uri FROM 6)
                              ELSE r.root_uri
                          END
                      ])
                      AND root.deleted_at IS NULL
                      AND NOT root.stale_key
                      AND root.collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post')
                )
            ) AS root_is_active,
            (
                r.parent_uri IS NULL
                OR EXISTS (
                    SELECT 1 FROM circle_records p
                    WHERE p.space_uri = $2
                      AND p.uri = ANY(ARRAY[
                          r.parent_uri,
                          CASE
                              WHEN LEFT(r.parent_uri, LENGTH($2) + 1) = $2 || '/' THEN 'at://' || SUBSTRING(r.parent_uri FROM LENGTH($2) + 2)
                              WHEN LEFT(r.parent_uri, 5) = 'at://' THEN $2 || '/' || SUBSTRING(r.parent_uri FROM 6)
                              ELSE r.parent_uri
                          END
                      ])
                      AND p.deleted_at IS NULL
                      AND NOT p.stale_key
                      AND p.collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post')
                )
            ) AS parent_is_active
        FROM circle_records r
        JOIN circles c
          ON c.space_uri = r.space_uri
         AND c.deleted_at IS NULL
         AND c.authority_did NOT IN (SELECT did FROM circle_inactive_dids)
        LEFT JOIN circle_member_cache m
          ON m.space_uri = r.space_uri
         AND m.member_did = $3
         AND m.can_read = true
        WHERE r.space_uri = $2
          AND (c.authority_did = $3 OR m.member_did IS NOT NULL)
          AND r.uri = ANY($1)
          AND r.collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post')
          AND r.deleted_at IS NULL
          AND NOT r.stale_key
          AND r.author_did NOT IN (SELECT did FROM circle_inactive_dids)
        "#,
    )
    .bind(&post_uri_variants)
    .bind(space_uri)
    .bind(user_did)
    .fetch_optional(&state.db)
    .await?;

    let root_data = match root_row {
        Some(row) => row,
        None => {
            let post_exists: Option<(Option<DateTime<Utc>>, Option<String>, Option<String>)> =
                sqlx::query_as(
                    "SELECT deleted_at, parent_uri, root_uri FROM circle_records WHERE space_uri = $2 AND uri = ANY($1) AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post')",
                )
                .bind(&post_uri_variants)
                .bind(space_uri)
                .fetch_optional(&state.db)
                .await?;

            if let Some((Some(_), parent_u, root_u)) = post_exists {
                let context_uri = parent_u.or(root_u);
                let has_active_context = if let Some(ref ctx_u) = context_uri {
                    let ctx_variants = uri_variants(ctx_u, space_uri);
                    let active: Option<(i32,)> = sqlx::query_as(
                        "SELECT 1 FROM circle_records WHERE space_uri = $2 AND uri = ANY($1) AND deleted_at IS NULL AND NOT stale_key AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post')",
                    )
                    .bind(&ctx_variants)
                    .bind(space_uri)
                    .fetch_optional(&state.db)
                    .await?;
                    active.is_some()
                } else {
                    false
                };

                if has_active_context {
                    return Err(AppError::NotFound("Post record was deleted".into()));
                }
            }

            return Err(AppError::NotFound(
                "Post record not found in this Space".into(),
            ));
        }
    };

    // `includeEncrypted` absent/false omits encrypted nodes. The validator keeps envelopes
    // and plaintext posts in separate Space types (an encrypted Space holds only
    // envelopes, a plaintext Space none), so an envelope anchor means every node of this
    // thread is encrypted: omit the thread as not found; plaintext threads are unaffected.
    if !include_encrypted && root_data.8 == crate::feed::ENCRYPTED_POST_COLLECTION {
        return Err(AppError::NotFound(
            "Post record not found in this Space".into(),
        ));
    }

    // If the requested post is a reply, verify that its root and parent posts exist and are not deleted
    if !root_data.9 {
        return Err(AppError::NotFound(
            "Root post was deleted or does not exist".into(),
        ));
    }
    if !root_data.10 {
        return Err(AppError::NotFound(
            "Parent post was deleted or does not exist".into(),
        ));
    }

    let allowed_collections: Vec<&str> = if include_encrypted {
        vec!["app.bsky.feed.post", crate::feed::ENCRYPTED_POST_COLLECTION]
    } else {
        vec!["app.bsky.feed.post"]
    };

    let mut remaining_budget: usize = MAX_THREAD_NODES.saturating_sub(1);
    let db_root_uri = root_data.0.clone();

    // Query 3: Walk parent_uri chain upwards in a single bounded recursive CTE
    let max_ancestors = parent_height.min(remaining_budget);
    let mut ancestors: Vec<ThreadNodeRow> = Vec::new();
    let mut terminal_not_found: Option<String> = None;

    if max_ancestors > 0 {
        if let Some(ref immediate_parent_uri) = root_data.6 {
            let initial_parent_variants = uri_variants(immediate_parent_uri, space_uri);
            let initial_visited = uri_variants(&db_root_uri, space_uri);

            let ancestor_rows: Vec<(
                String,            // uri
                String,            // cid
                String,            // space_uri
                String,            // author_did
                serde_json::Value, // record_json
                DateTime<Utc>,     // indexed_at
                Option<String>,    // parent_uri
                Option<String>,    // root_uri
                String,            // collection
            )> = sqlx::query_as(ANCESTORS_CTE_SQL)
                .bind(&initial_parent_variants)
                .bind(space_uri)
                .bind(user_did)
                .bind(&allowed_collections)
                .bind(max_ancestors as i64)
                .bind(&initial_visited)
                .fetch_all(&state.db)
                .await?;

            ancestors.reserve(ancestor_rows.len());
            for row in ancestor_rows {
                ancestors.push(ThreadNodeRow {
                    uri: row.0,
                    cid: row.1,
                    author_did: row.3,
                    record_json: row.4,
                    indexed_at: row.5,
                    parent_uri: row.6,
                    collection: row.8,
                });
            }

            remaining_budget = remaining_budget.saturating_sub(ancestors.len());

            if ancestors.len() < max_ancestors {
                let mut visited_std: HashSet<String> = HashSet::with_capacity(ancestors.len() + 1);
                visited_std.insert(normalize_uri_to_standard_aturi(&db_root_uri));
                for anc in &ancestors {
                    visited_std.insert(normalize_uri_to_standard_aturi(&anc.uri));
                }

                let next_parent_uri = ancestors
                    .last()
                    .map(|a| a.parent_uri.as_deref())
                    .unwrap_or(Some(immediate_parent_uri.as_str()));

                if let Some(p_uri) = next_parent_uri {
                    // Only mark as NotFoundPost when termination wasn't caused by a cycle.
                    if !visited_std.contains(&normalize_uri_to_standard_aturi(p_uri)) {
                        terminal_not_found = Some(p_uri.to_string());
                    }
                }
            }
        }
    }

    // Query 4: Fetch reply subtree in a single bounded recursive CTE
    let reply_rows = if depth > 0 && remaining_budget > 0 {
        fetch_thread_replies_cte(
            &state.db,
            user_did,
            &db_root_uri,
            space_uri,
            &allowed_collections,
            depth,
            remaining_budget,
        )
        .await?
    } else {
        Vec::new()
    };

    // Queries 5 & 6: Batched engagement lookups across all collected thread nodes
    let mut node_uris: Vec<&str> = Vec::with_capacity(1 + ancestors.len() + reply_rows.len());
    node_uris.push(&db_root_uri);
    for anc in &ancestors {
        node_uris.push(&anc.uri);
    }
    for rep in &reply_rows {
        node_uris.push(&rep.uri);
    }

    let engagement = fetch_batched_engagement(
        &state.db,
        space_uri,
        user_did,
        &allowed_collections,
        &node_uris,
    )
    .await?;

    let raw_replies = assemble_reply_tree(reply_rows, &engagement);

    // 5. Collect all DIDs across root, ancestors, and replies for deduplicated bounded hydration
    let mut all_dids = HashSet::new();
    all_dids.insert(root_data.3.clone());
    for anc in &ancestors {
        all_dids.insert(anc.author_did.clone());
    }
    fn collect_reply_dids(nodes: &[RawThreadNode], dids: &mut HashSet<String>) {
        for node in nodes {
            dids.insert(node.author_did.clone());
            collect_reply_dids(&node.replies, dids);
        }
    }
    collect_reply_dids(&raw_replies, &mut all_dids);

    let did_slices: Vec<&str> = all_dids.iter().map(|s| s.as_str()).collect();
    let profiles = state.profile_hydrator.get_profiles(&did_slices).await;

    // 6. Build views
    let root_profile = profiles
        .get(&root_data.3)
        .cloned()
        .unwrap_or_else(|| ProfileHydrator::unavailable_profile(&root_data.3));

    let root_std_uri = normalize_uri_to_standard_aturi(&root_data.0);
    let root_eng = engagement.get(&root_std_uri);

    let root_post_view = build_thread_post_view(
        &root_data.8,
        &root_data.0,
        &root_data.1,
        &root_data.3,
        &root_data.4,
        root_data.5,
        root_eng.map(|e| e.like_count).unwrap_or(0),
        root_eng.map(|e| e.reply_count).unwrap_or(0),
        root_eng.and_then(|e| e.viewer_like_uri.as_deref()),
        space_uri,
        root_profile,
        &state.config.circle_media_base_url,
    )?;

    // Fold ancestors from oldest to immediate parent
    let mut parent_thread: Option<ThreadViewPostParent> = match terminal_not_found {
        Some(p_uri) => {
            let std_p = normalize_uri_to_standard_aturi(&p_uri);
            Some(ThreadViewPostParent::NotFoundPost(Box::new(NotFoundPost {
                not_found: true,
                uri: AtUri::parse(std_p)
                    .map_err(|e| AppError::Internal(format!("Invalid parent post URI: {e}")))?,
                extra_data: None,
            })))
        }
        None => None,
    };

    for anc in ancestors.iter().rev() {
        let anc_profile = profiles
            .get(&anc.author_did)
            .cloned()
            .unwrap_or_else(|| ProfileHydrator::unavailable_profile(&anc.author_did));

        let anc_std_uri = normalize_uri_to_standard_aturi(&anc.uri);
        let anc_eng = engagement.get(&anc_std_uri);

        let anc_post_view = build_thread_post_view(
            &anc.collection,
            &anc.uri,
            &anc.cid,
            &anc.author_did,
            &anc.record_json,
            anc.indexed_at,
            anc_eng.map(|e| e.like_count).unwrap_or(0),
            anc_eng.map(|e| e.reply_count).unwrap_or(0),
            anc_eng.and_then(|e| e.viewer_like_uri.as_deref()),
            space_uri,
            anc_profile,
            &state.config.circle_media_base_url,
        )?;

        let tvp = ThreadViewPost {
            post: Box::new(anc_post_view),
            parent: parent_thread,
            replies: None,
            thread_context: None,
            extra_data: None,
        };

        parent_thread = Some(ThreadViewPostParent::ThreadViewPost(Box::new(tvp)));
    }

    fn assemble_replies(
        nodes: Vec<RawThreadNode>,
        profiles: &HashMap<String, ProfileViewBasic>,
        space_uri: &str,
        media_base_url: &url::Url,
    ) -> Result<Vec<ThreadViewPostReplies>, AppError> {
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            let profile = profiles
                .get(&node.author_did)
                .cloned()
                .unwrap_or_else(|| ProfileHydrator::unavailable_profile(&node.author_did));

            let post_view = build_thread_post_view(
                &node.collection,
                &node.uri,
                &node.cid,
                &node.author_did,
                &node.record_json,
                node.indexed_at,
                node.like_count,
                node.reply_count,
                node.viewer_like_uri.as_deref(),
                space_uri,
                profile,
                media_base_url,
            )?;

            let child_replies = if node.replies.is_empty() {
                None
            } else {
                Some(assemble_replies(
                    node.replies,
                    profiles,
                    space_uri,
                    media_base_url,
                )?)
            };

            let tvp = ThreadViewPost {
                post: Box::new(post_view),
                parent: None,
                replies: child_replies,
                thread_context: None,
                extra_data: None,
            };

            out.push(ThreadViewPostReplies::ThreadViewPost(Box::new(tvp)));
        }
        Ok(out)
    }

    let replies_views = if raw_replies.is_empty() {
        None
    } else {
        Some(assemble_replies(
            raw_replies,
            &profiles,
            space_uri,
            &state.config.circle_media_base_url,
        )?)
    };

    let main_thread_view = ThreadViewPost {
        post: Box::new(root_post_view),
        parent: parent_thread,
        replies: replies_views,
        thread_context: None,
        extra_data: None,
    };

    access::check_member_access(state, space_uri, user_did).await?;
    crate::identity_events::require_active_accounts(&state.db, all_dids.iter().map(|d| d.as_str()))
        .await?;
    Ok(GetPostThreadOutput {
        thread: main_thread_view,
        circle: circle_summary,
    })
}

#[derive(Debug, Clone)]
struct ReplyRow {
    uri: String,
    cid: String,
    author_did: String,
    record_json: serde_json::Value,
    indexed_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    parent_uri: Option<String>,
    collection: String,
    depth: usize,
}

#[allow(clippy::type_complexity)]
async fn fetch_thread_replies_cte(
    pool: &PgPool,
    user_did: &str,
    root_uri: &str,
    space_uri: &str,
    allowed_collections: &[&str],
    max_depth: usize,
    budget: usize,
) -> Result<Vec<ReplyRow>, AppError> {
    if max_depth == 0 || budget == 0 {
        return Ok(Vec::new());
    }

    let root_variants = uri_variants(root_uri, space_uri);

    let rows: Vec<(
        String,            // uri
        String,            // cid
        String,            // space_uri
        String,            // author_did
        serde_json::Value, // record_json
        DateTime<Utc>,     // indexed_at
        DateTime<Utc>,     // created_at
        Option<String>,    // parent_uri
        Option<String>,    // root_uri
        String,            // collection
        i32,               // depth
    )> = sqlx::query_as(REPLIES_CTE_SQL)
        .bind(&root_variants)
        .bind(space_uri)
        .bind(user_did)
        .bind(allowed_collections)
        .bind(max_depth as i32)
        .bind(budget as i64)
        .fetch_all(pool)
        .await?;

    let mut seen_uris = HashSet::with_capacity(rows.len());
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if seen_uris.insert(row.0.clone()) {
            out.push(ReplyRow {
                uri: row.0,
                cid: row.1,
                author_did: row.3,
                record_json: row.4,
                indexed_at: row.5,
                created_at: row.6,
                parent_uri: row.7,
                collection: row.9,
                depth: row.10.max(1) as usize,
            });
        }
    }

    Ok(out)
}

async fn fetch_batched_engagement(
    pool: &PgPool,
    space_uri: &str,
    user_did: &str,
    allowed_collections: &[&str],
    node_uris: &[&str],
) -> Result<HashMap<String, EngagementStats>, AppError> {
    if node_uris.is_empty() {
        return Ok(HashMap::new());
    }

    let mut variant_set = HashSet::with_capacity(node_uris.len() * 2);
    let mut all_variants = Vec::with_capacity(node_uris.len() * 2);
    for uri in node_uris {
        for v in uri_variants(uri, space_uri) {
            if variant_set.insert(v.clone()) {
                all_variants.push(v);
            }
        }
    }

    let mut stats: HashMap<String, EngagementStats> = HashMap::with_capacity(node_uris.len());

    // Query 5: Batched like counts and viewer like URI
    let like_rows: Vec<(String, i64, Option<String>)> = sqlx::query_as(BATCH_LIKES_SQL)
        .bind(space_uri)
        .bind(&all_variants)
        .bind(user_did)
        .fetch_all(pool)
        .await?;

    for (post_uri, like_count, viewer_like_uri) in like_rows {
        let std_uri = normalize_uri_to_standard_aturi(&post_uri);
        let entry = stats.entry(std_uri).or_default();
        entry.like_count += like_count;
        if entry.viewer_like_uri.is_none() {
            entry.viewer_like_uri = viewer_like_uri;
        }
    }

    // Query 6: Batched reply counts
    let reply_count_rows: Vec<(String, i64)> = sqlx::query_as(BATCH_REPLY_COUNTS_SQL)
        .bind(space_uri)
        .bind(&all_variants)
        .bind(allowed_collections)
        .fetch_all(pool)
        .await?;

    for (parent_uri, reply_count) in reply_count_rows {
        let std_uri = normalize_uri_to_standard_aturi(&parent_uri);
        let entry = stats.entry(std_uri).or_default();
        entry.reply_count += reply_count;
    }

    Ok(stats)
}

fn assemble_reply_tree(
    rows: Vec<ReplyRow>,
    engagement: &HashMap<String, EngagementStats>,
) -> Vec<RawThreadNode> {
    if rows.is_empty() {
        return Vec::new();
    }

    let max_depth = rows.iter().map(|r| r.depth).max().unwrap_or(0);
    let mut levels: Vec<Vec<(String, RawThreadNode)>> = vec![Vec::new(); max_depth];

    for row in rows {
        let std_uri = normalize_uri_to_standard_aturi(&row.uri);
        let eng = engagement.get(&std_uri);
        let parent_std = row
            .parent_uri
            .as_deref()
            .map(normalize_uri_to_standard_aturi)
            .unwrap_or_default();

        let node = RawThreadNode {
            uri: row.uri,
            cid: row.cid,
            author_did: row.author_did,
            record_json: row.record_json,
            indexed_at: row.indexed_at,
            created_at: row.created_at,
            like_count: eng.map(|e| e.like_count).unwrap_or(0),
            reply_count: eng.map(|e| e.reply_count).unwrap_or(0),
            viewer_like_uri: eng.and_then(|e| e.viewer_like_uri.clone()),
            collection: row.collection,
            replies: Vec::new(),
        };

        if let Some(level) = levels.get_mut(row.depth - 1) {
            level.push((parent_std, node));
        }
    }

    // Attach children to parents from deepest level up, preserving deterministic
    // sibling ordering (created_at ASC, uri ASC).
    for d in (1..levels.len()).rev() {
        let child_level = std::mem::take(&mut levels[d]);
        let mut children_by_parent: HashMap<String, Vec<RawThreadNode>> = HashMap::new();
        for (parent_std, node) in child_level {
            children_by_parent.entry(parent_std).or_default().push(node);
        }

        for (_parent_std, parent_node) in &mut levels[d - 1] {
            let p_std = normalize_uri_to_standard_aturi(&parent_node.uri);
            if let Some(mut children) = children_by_parent.remove(&p_std) {
                children.sort_by(|a, b| {
                    a.created_at
                        .cmp(&b.created_at)
                        .then_with(|| a.uri.cmp(&b.uri))
                });
                parent_node.replies.extend(children);
            }
        }
    }

    let mut top_level: Vec<RawThreadNode> = levels
        .into_iter()
        .next()
        .unwrap_or_default()
        .into_iter()
        .map(|(_, node)| node)
        .collect();
    top_level.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.uri.cmp(&b.uri))
    });
    top_level
}
