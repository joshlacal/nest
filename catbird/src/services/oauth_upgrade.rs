//! Progressive OAuth Upgrade Service
//!
//! Implements storage and business logic for progressive OAuth scope upgrades:
//! - Initiation: `/auth/upgrade` (validates allowlisted scopes, 43-char browser nonce, stores encrypted flow)
//! - Callback: Server-side exchange, DID validation, monotonic scope check, staged candidate session
//! - Candidate Exchange: `/auth/upgrade/exchange` (composite key atomic GETDEL)
//! - Commit: `/auth/upgrade/commit` (Lua-driven atomic idempotent candidate activation + old session retirement)
//!
//! Fixed wire decisions per parity foundation contract:
//! - Allowlisted upgrade scopes: `identity:handle`, `account:email?action=manage`, `account:status?action=manage`
//! - Fixed callback: `https://catbird.blue/oauth/permission-callback`
//! - No public upgrade_id; exchange uses candidate_session_id (fresh UUID), did, granted_scopes
//! - Candidate remains absent from ordinary session/index until commit
//! - Old session remains active until commit
//! - One pending upgrade per old UUID
//! - Commit is idempotent for same candidate and rejects competing candidates

use super::gateway_scope::Scope;
use crate::services::petrel_storage::ClientSessionData;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;

use sha2::Digest;

use super::redis_auth_store::{fingerprint_id, RedisAuthStore};
use super::redis_crypto::{open_v2_with_metadata, seal_v2_with_metadata, EnvelopeMetadata};
/// Fixed server-side callback URL for progressive OAuth scope upgrades
pub const DEFAULT_UPGRADE_CALLBACK_URL: &str = "https://catbird.blue/oauth/permission-callback";

/// Default canonical origin for progressive OAuth scope upgrades (Catbird native default)
pub const DEFAULT_UPGRADE_CANONICAL_ORIGIN: &str = "https://catbird.blue";

fn default_upgrade_redirect_to() -> String {
    DEFAULT_UPGRADE_CALLBACK_URL.to_string()
}

fn default_upgrade_canonical_origin() -> String {
    DEFAULT_UPGRADE_CANONICAL_ORIGIN.to_string()
}

/// Supported allowlisted progressive upgrade scopes
pub const ALLOWED_UPGRADE_SCOPES: &[&str] = &[
    "identity:handle",
    "account:email?action=manage",
    "account:status?action=manage",
    crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE,
    crate::models::oauth_upgrade::CIRCLE_ENCRYPTED_SPACE_SCOPE,
    crate::models::oauth_upgrade::BLOB_ALL_SCOPE,
    crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE,
    crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REPO_SCOPE,
    crate::models::oauth_upgrade::MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE,
    crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE,
    crate::models::oauth_upgrade::PARTRIDGE_CONVERSATION_SPACE_SCOPE,
    crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE,
    crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE,
    crate::models::oauth_upgrade::EUROSKY_APPVIEW_SCOPE,
];

const BSKY_AUTH_FULL_APP_NSID: &str = "app.bsky.authFullApp";
const BSKY_AUTH_FULL_CHAT_NSID: &str = "chat.bsky.authFullChatClient";

/// Core RPC methods that any valid expansion of `app.bsky.authFullApp` grants.
const BSKY_AUTH_FULL_APP_CORE_RPC_METHODS: &[&str] = &[
    "app.bsky.actor.getPreferences",
    "app.bsky.actor.getProfile",
    "app.bsky.feed.getAuthorFeed",
    "app.bsky.feed.getPostThread",
    "app.bsky.feed.getTimeline",
    "app.bsky.notification.listNotifications",
];

/// Core repository collections that any valid expansion of `app.bsky.authFullApp` grants.
const BSKY_AUTH_FULL_APP_CORE_REPO_COLLECTIONS: &[&str] = &[
    "app.bsky.actor.profile",
    "app.bsky.feed.like",
    "app.bsky.feed.post",
    "app.bsky.feed.repost",
    "app.bsky.graph.block",
    "app.bsky.graph.follow",
    "app.bsky.graph.list",
    "app.bsky.notification.declaration",
];

/// Core RPC methods that any valid expansion of `chat.bsky.authFullChatClient` grants.
const BSKY_AUTH_FULL_CHAT_CORE_RPC_METHODS: &[&str] = &[
    "chat.bsky.convo.getLog",
    "chat.bsky.convo.getMessages",
    "chat.bsky.convo.listConvos",
    "chat.bsky.convo.sendMessage",
];

/// Core repository collections that any valid expansion of `chat.bsky.authFullChatClient` grants.
const BSKY_AUTH_FULL_CHAT_CORE_REPO_COLLECTIONS: &[&str] = &["chat.bsky.actor.declaration"];

fn known_permission_set_core_anchors(
    nsid: &str,
) -> Option<(&'static [&'static str], &'static [&'static str])> {
    match nsid {
        BSKY_AUTH_FULL_APP_NSID => Some((
            BSKY_AUTH_FULL_APP_CORE_RPC_METHODS,
            BSKY_AUTH_FULL_APP_CORE_REPO_COLLECTIONS,
        )),
        BSKY_AUTH_FULL_CHAT_NSID => Some((
            BSKY_AUTH_FULL_CHAT_CORE_RPC_METHODS,
            BSKY_AUTH_FULL_CHAT_CORE_REPO_COLLECTIONS,
        )),
        _ => None,
    }
}

fn rpc_anchor_scope(method: &str, aud: &str) -> Option<Scope> {
    let wire = petrel_oauth_scopes::RpcPermission::new(&[method], aud)
        .ok()?
        .wire_scope_string()
        .ok()?;
    Scope::parse(&wire).ok()
}

fn repo_anchor_scope(collection: &str) -> Option<Scope> {
    petrel_oauth_scopes::RepoPermission::new(&[collection], &["create", "update", "delete"])
        .ok()
        .map(|repo| Scope::Standard(petrel_oauth_scopes::AtProtoScope::Repo(repo)))
}

/// Returns `true` when `granted` contains the expanded concrete `rpc:` and `repo:` scopes
/// corresponding to a recognized Lexicon permission set (`include:<nsid>?aud=...`).
pub(crate) fn include_scope_covered_by_grants(
    inc: &petrel_oauth_scopes::IncludeScope,
    granted: &[Scope],
) -> bool {
    let Some(nsid) = inc.parameters().single("nsid") else {
        return false;
    };
    let Some((core_rpcs, core_repos)) = known_permission_set_core_anchors(nsid) else {
        return false;
    };
    let repos_covered = core_repos.iter().all(|collection| {
        repo_anchor_scope(collection)
            .is_some_and(|anchor| granted.iter().any(|g| g.grants(&anchor)))
    });
    if !repos_covered {
        return false;
    }
    if let Some(aud) = inc.parameters().single("aud") {
        let rpcs_covered = core_rpcs.iter().all(|method| {
            rpc_anchor_scope(method, aud)
                .is_some_and(|anchor| granted.iter().any(|g| g.grants(&anchor)))
        });
        if !rpcs_covered {
            return false;
        }
    }
    true
}

/// Returns `true` when `grant` is a legitimate concrete permission produced by expanding a
/// recognized requested `include:<nsid>?aud=...` permission set within its namespace authority.
pub(crate) fn include_scope_allows_expanded_grant(requested: &Scope, grant: &Scope) -> bool {
    let Scope::Standard(petrel_oauth_scopes::AtProtoScope::Include(inc)) = requested else {
        return false;
    };
    let Some(nsid) = inc.parameters().single("nsid") else {
        return false;
    };
    if known_permission_set_core_anchors(nsid).is_none() {
        return false;
    }
    match grant {
        Scope::Rpc(rpc) => {
            let Some(expected_aud) = inc.parameters().single("aud") else {
                return false;
            };
            !rpc.audiences().is_empty()
                && rpc.audiences().iter().all(|aud| aud == expected_aud)
                && !rpc.methods().is_empty()
                && rpc
                    .methods()
                    .iter()
                    .all(|method| petrel_oauth_scopes::is_parent_authority_of(nsid, method))
        }
        Scope::Standard(petrel_oauth_scopes::AtProtoScope::Repo(repo)) => {
            let collections = repo.parameters().multiple("collection");
            !collections.is_empty()
                && collections
                    .iter()
                    .all(|col| petrel_oauth_scopes::is_parent_authority_of(nsid, col))
        }
        _ => false,
    }
}

fn scope_covered_by_grants(req: &Scope, parsed_granted: &[Scope], account_did: &str) -> bool {
    if parsed_granted.iter().any(|g| {
        g == req || g.grants(req) || space_scope_matches_lexicon_expansion(req, g, account_did)
    }) {
        return true;
    }
    if let Scope::Standard(petrel_oauth_scopes::AtProtoScope::Include(inc)) = req {
        return include_scope_covered_by_grants(inc, parsed_granted);
    }
    false
}

/// Plans the exact scope strings to send in an upgrade PAR.
///
/// Re-requests remembered sign-in / prior-upgrade scopes (still present in
/// `registered_max_scopes` and covered by the current grant) before scanning
/// `current_scopes`, so servers that expand `include:<nsid>?aud=...` into
/// concrete `rpc:`/`repo:` scopes do not lose Bluesky app/chat access on the
/// first permission upgrade.
pub(crate) fn plan_upgrade_requested_scopes(
    current_scopes: &[String],
    remembered_requested_scopes: Option<&[String]>,
    registered_max_scopes: &[String],
    additional_scopes: &[String],
    old_did: &str,
) -> Result<Vec<String>, UpgradeError> {
    if current_scopes.is_empty() {
        return Err(UpgradeError::ScopeDowngrade(
            "current scopes empty: must contain atproto".into(),
        ));
    }

    let parsed_current = current_scopes
        .iter()
        .map(|scope| {
            Scope::parse(scope)
                .map(with_reference_space_action_default)
                .map_err(|_| {
                    UpgradeError::DisallowedScope(format!("invalid current scope: {scope}"))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !parsed_current
        .iter()
        .any(|scope| matches!(scope, Scope::Atproto))
    {
        return Err(UpgradeError::ScopeDowngrade(
            "current scopes missing required atproto scope".into(),
        ));
    }

    let registered = registered_max_scopes
        .iter()
        .map(|raw| {
            Scope::parse(raw)
                .map(|parsed| (raw.trim().to_string(), parsed))
                .map_err(|_| {
                    UpgradeError::DisallowedScope(format!(
                        "invalid registered maximum scope: {raw}"
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !registered
        .iter()
        .any(|(_, scope)| matches!(scope, Scope::Atproto))
    {
        return Err(UpgradeError::ScopeDowngrade(
            "registered maximum scopes missing required atproto scope".into(),
        ));
    }

    let registered_entry = |grant: &Scope| {
        registered
            .iter()
            .find(|(_, requested)| registered_scope_covers_grant(requested, grant, old_did))
    };

    let mut requested_scopes = Vec::new();
    let mut selected_parsed = Vec::new();

    if let Some(remembered) = remembered_requested_scopes {
        for raw_rem in remembered {
            let Ok(parsed_rem) = Scope::parse(raw_rem) else {
                continue;
            };
            if let Some((reg_raw, reg_parsed)) = registered_entry(&parsed_rem) {
                if scope_covered_by_grants(reg_parsed, &parsed_current, old_did)
                    && !requested_scopes.contains(reg_raw)
                {
                    requested_scopes.push(reg_raw.clone());
                    selected_parsed.push(reg_parsed.clone());
                }
            }
        }
    }

    for parsed in &parsed_current {
        let already_represented = selected_parsed.iter().any(|r| {
            r == parsed
                || r.grants(parsed)
                || space_scope_matches_lexicon_expansion(r, parsed, old_did)
                || include_scope_allows_expanded_grant(r, parsed)
        });
        if already_represented {
            continue;
        }
        if let Some((reg_raw, reg_parsed)) = registered_entry(parsed) {
            if !requested_scopes.contains(reg_raw) {
                requested_scopes.push(reg_raw.clone());
                selected_parsed.push(reg_parsed.clone());
            }
        }
    }

    for scope in additional_scopes {
        let parsed =
            Scope::parse(scope).map_err(|_| UpgradeError::DisallowedScope(scope.clone()))?;
        let (reg_raw, reg_parsed) = registered_entry(&parsed).ok_or_else(|| {
            UpgradeError::DisallowedScope(format!(
                "scope is absent from current client registration: {scope}"
            ))
        })?;
        if !requested_scopes.contains(reg_raw) {
            requested_scopes.push(reg_raw.clone());
            selected_parsed.push(reg_parsed.clone());
        }
    }

    Ok(requested_scopes)
}

/// Verifies bidirectional scope coverage on an upgrade callback, accepting both
/// verbatim `include:<nsid>?aud=...` grants and expanded concrete `rpc:`/`repo:`
/// grants from recognized Bluesky permission sets.
pub(crate) fn verify_upgrade_scope_coverage(
    parsed_requested: &[Scope],
    parsed_granted: &[Scope],
    old_did: &str,
) -> Result<(), UpgradeError> {
    if !parsed_granted.iter().any(|s| matches!(s, Scope::Atproto)) {
        return Err(UpgradeError::ScopeDowngrade(
            "missing required atproto scope in granted scopes".into(),
        ));
    }

    for req in parsed_requested {
        if !scope_covered_by_grants(req, parsed_granted, old_did) {
            return Err(UpgradeError::ScopeDowngrade(format!(
                "requested scope '{}' not granted",
                req.to_string_normalized()
            )));
        }
    }

    for grant in parsed_granted {
        let allowed = parsed_requested.iter().any(|r| {
            r == grant
                || r.grants(grant)
                || space_scope_matches_lexicon_expansion(r, grant, old_did)
                || include_scope_allows_expanded_grant(r, grant)
        });
        if !allowed {
            return Err(UpgradeError::ScopeDowngrade(format!(
                "unexpected scope '{}' granted beyond requested target",
                grant.to_string_normalized()
            )));
        }
    }

    Ok(())
}

fn known_space_lexicon_collections(space_nsid: &str) -> Option<&'static [&'static str]> {
    match space_nsid {
        "blue.catbird.partridge.mailbox" => Some(&[
            "blue.catbird.partridge.attachmentManifest",
            "blue.catbird.partridge.circleOwnerState",
            "blue.catbird.partridge.device",
            "blue.catbird.partridge.epoch",
            "blue.catbird.partridge.epochMember",
            "blue.catbird.partridge.inviteLinkSecret",
            "blue.catbird.partridge.otcSession",
            "blue.catbird.partridge.ownerBatch",
            "blue.catbird.partridge.readState",
            "blue.catbird.partridge.virtualDevice",
        ]),
        "blue.catbird.partridge.conversation" => Some(&[
            "blue.catbird.partridge.attachmentManifest",
            "blue.catbird.partridge.authorRedaction",
            "blue.catbird.partridge.batch",
            "blue.catbird.partridge.mek",
        ]),
        "blue.catbird.circle" => Some(&[
            "app.bsky.feed.like",
            "app.bsky.feed.post",
            "app.bsky.graph.listitem",
            "blue.catbird.circle.metadata",
            "blue.catbird.circle.report",
        ]),
        "blue.catbird.circle.encrypted" => Some(&[
            "app.bsky.feed.like",
            "blue.catbird.circle.key",
            "blue.catbird.circle.metadata",
            "blue.catbird.circle.post",
        ]),
        _ => None,
    }
}

/// Recognizes when an ATProto OAuth AS (`Swan` / `atproto#5187`) expands a bare-collection
/// `space:<nsid>` request into explicit `recordCollections` (`expandSpaceCollections`) and/or
/// resolves `authority=self` to `authority=<account_did>` (`resolveSpaceSelfAuthority`).
fn space_scope_matches_lexicon_expansion(
    requested: &Scope,
    granted: &Scope,
    account_did: &str,
) -> bool {
    let (Scope::Space(req_sp), Scope::Space(grant_sp)) = (requested, granted) else {
        return false;
    };
    if req_sp.space_type == "*" || req_sp.space_type != grant_sp.space_type {
        return false;
    }
    if req_sp.skey != grant_sp.skey || req_sp.manage != grant_sp.manage {
        return false;
    }

    let authority_ok = req_sp.authority == grant_sp.authority
        || (req_sp.authority == "self" && grant_sp.authority == account_did);
    if !authority_ok {
        return false;
    }

    // Actions must match (either identical, or bare manage-only request expanded with empty/matching actions).
    if req_sp.actions != grant_sp.actions {
        return false;
    }

    if req_sp.collections == grant_sp.collections {
        return true;
    }
    if !req_sp.collections.is_empty() || grant_sp.collections.is_empty() {
        return false;
    }

    let Some(expected_cols) = known_space_lexicon_collections(&req_sp.space_type) else {
        return false;
    };
    if grant_sp.collections.len() != expected_cols.len() {
        return false;
    }
    grant_sp
        .collections
        .iter()
        .all(|c| expected_cols.contains(&c.as_str()))
}

/// Reads a `space:` scope the way the reference authorization server writes it.
///
/// The reference `oauth-scopes` package gives a `space:` scope the default actions (read,
/// create, update, delete) whenever `action` is absent, and its formatter leaves `action`
/// out when the actions are exactly that default set. So a server that was asked for
/// `space:x?action=create&action=delete&action=read&action=update&manage=create` writes
/// the grant back as `space:x?manage=create`. The registered request grammar applies the default only
/// when `manage` is absent as well, and would read that grant as carrying no actions.
/// This restores the reference meaning on a scope a server wrote.
pub fn with_reference_space_action_default(scope: Scope) -> Scope {
    scope.with_server_defaults()
}

/// Parses a scope string an authorization server wrote. `None` when it is not a scope.
pub fn parse_server_scope(raw: &str) -> Option<Scope> {
    Scope::parse(raw)
        .ok()
        .map(with_reference_space_action_default)
}

/// The spelling the gateway reports to its clients for a scope a server granted: the
/// normalized form with a `space:` scope's default actions written out, so a client that
/// compares scope strings sees the actions it asked for. A string that is not a scope is
/// returned unchanged.
pub fn server_scope_spelling(raw: &str) -> String {
    parse_server_scope(raw)
        .map(|scope| scope.to_string_normalized().to_string())
        .unwrap_or_else(|| raw.to_string())
}

fn registered_scope_covers_grant(registered: &Scope, granted: &Scope, account_did: &str) -> bool {
    registered == granted
        || (registered.grants(granted) && granted.grants(registered))
        || space_scope_matches_lexicon_expansion(registered, granted, account_did)
}

/// TTL for pending upgrade flow state (10 minutes)
pub const UPGRADE_FLOW_TTL_SECONDS: u64 = 600;

/// TTL for staged candidate session before commit (10 minutes)
pub const UPGRADE_CANDIDATE_TTL_SECONDS: u64 = 600;

/// TTL for one-time candidate exchange code (5 minutes)
pub const UPGRADE_EXCHANGE_TTL_SECONDS: u64 = 300;

/// TTL for committed upgrade receipt (24 hours)
pub const UPGRADE_RECEIPT_TTL_SECONDS: u64 = 86400;

/// Default TTL for retired session tombstones (centralized 90 days)
pub use super::redis_auth_store::RETIRED_TOMBSTONE_TTL_SECONDS;

/// Normal session index TTL (30 days)
pub const SESSION_INDEX_TTL_SECONDS: u64 = 86400 * 30;

/// Lua script for atomic idempotent upgrade commit:
/// - Checks if receipt already exists for this candidate (idempotent replay)
/// - Checks if old session was already retired by a different winning candidate or logout
/// - Verifies candidate exists in staged storage
/// - Verifies old session blob exists, matches expected version digest, and old index maps to candidate DID
/// - Promotes candidate into active hashed session storage and index
/// - Retires old session from session storage and index
/// - Records retired winner as candidate HMAC fingerprint on hashed retired tombstone key
/// - Records encrypted commit receipt
/// - Cleans up candidate and pending upgrade keys
const LUA_COMMIT_SCRIPT: &str = r#"
-- KEYS:
-- 1: candidate_key (hashed)
-- 2: receipt_key (hashed)
-- 3: retired_key (hashed)
-- 4: new_session_key (hashed)
-- 5: new_session_index_key (hashed)
-- 6: old_session_key (hashed)
-- 7: old_session_index_key (hashed)
-- 8: pending_upgrade_key (hashed)
-- 9: new_fp_index_key (hashed)
-- 10: old_fp_index_key (hashed)
-- 11: did_index_key
-- 12: account_erasure_key
-- ARGV:
-- 1: candidate_fingerprint (HMAC fingerprint of candidate_session_id)
-- 2: old_fingerprint (HMAC fingerprint of old_session_id)
-- 3: did
-- 4: encrypted_session_data
-- 5: encrypted_receipt
-- 6: session_ttl
-- 7: session_index_ttl
-- 8: retired_ttl
-- 9: receipt_ttl
-- 10: originating_flow_state_fp (HMAC fingerprint of originating state)
-- 11: expected_old_session_blob (exact sealed session CAS)

if KEYS[12] and redis.call('EXISTS', KEYS[12]) == 1 then
    return {4, "account_cleanup_pending"}
end

local existing_receipt = redis.call('GET', KEYS[2])
if existing_receipt then
    return {1, existing_receipt}
end

local winner = redis.call('GET', KEYS[3])
if winner then
    if winner == "logout" then
        return {4, "old_session_inactive"}
    elseif winner ~= ARGV[1] then
        return {2, "conflict"}
    end
end

local candidate = redis.call('GET', KEYS[1])
if not candidate then
    return {3, "candidate_not_found"}
end

local old_session = redis.call('GET', KEYS[6])
if not old_session then
    return {4, "old_session_inactive"}
end

if not ARGV[11] or ARGV[11] == '' or old_session ~= ARGV[11] then
    return {4, "old_session_conflict"}
end

local old_index_did = redis.call('GET', KEYS[7])
if not old_index_did or old_index_did ~= ARGV[3] then
    return {4, "old_session_inactive"}
end

redis.call('SETEX', KEYS[4], tonumber(ARGV[6]), ARGV[4])
redis.call('SETEX', KEYS[5], tonumber(ARGV[7]), ARGV[3])
redis.call('SETEX', KEYS[9], tonumber(ARGV[6]), ARGV[1])
if KEYS[11] and KEYS[11] ~= '' then
    redis.call('SETEX', KEYS[11], tonumber(ARGV[6]), ARGV[1])
end
redis.call('DEL', KEYS[6])
if KEYS[13] then redis.call('DEL', KEYS[13]) end
redis.call('DEL', KEYS[7])
redis.call('DEL', KEYS[10])
redis.call('SETEX', KEYS[3], tonumber(ARGV[8]), ARGV[1])
redis.call('SETEX', KEYS[2], tonumber(ARGV[9]), ARGV[5])
redis.call('DEL', KEYS[1])
if ARGV[10] and ARGV[10] ~= '' then
    local current_pending = redis.call('GET', KEYS[8])
    if current_pending == ARGV[10] then
        redis.call('DEL', KEYS[8])
    end
end

return {0, ARGV[5]}
"#;

/// An idempotent receipt remains usable only while its exact candidate session
/// is live. Receipt existence alone is not authorization after logout.
const LUA_RECEIPT_LIVE_SCRIPT: &str = r#"
if redis.call('EXISTS', KEYS[2]) == 1 or redis.call('EXISTS', KEYS[3]) == 1 then
    return 0
end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if redis.call('GET', KEYS[4]) ~= ARGV[2] then return 0 end
if redis.call('GET', KEYS[5]) ~= ARGV[3] then return 0 end
return 1
"#;

/// Lua script for atomic upgrade start:
/// - Checks if retired tombstone exists (returns 2 for inactive/logged-out old session)
/// - Checks if live pending upgrade exists (returns 1 if pending upgrade exists, cleans up stale pointer)
/// - Claims new flow and records pending pointer
const LUA_START_SCRIPT: &str = r#"
-- KEYS:
-- 1: pending_upgrade_key (hashed)
-- 2: new_flow_key (hashed)
-- 3: retired_key (hashed)

-- ARGV:
-- 1: new_state_fp
-- 2: encrypted_flow_data
-- 3: flow_ttl
-- 4: flow_key_prefix

if redis.call('EXISTS', KEYS[3]) == 1 or (KEYS[4] and redis.call('EXISTS', KEYS[4]) == 1) then
    return 2
end
if KEYS[5] and redis.call('GET', KEYS[5]) ~= ARGV[5] then
    return 2
end

-- A start from the session's own bearer supersedes the session's unfinished flow: the
-- user closed that consent sheet, so its callback never arrived. Deleting the old flow
-- makes any late callback for it fail closed. A flow whose callback already ran has
-- consumed its flow key, so its staged candidate is unaffected.
local hmac_state = redis.call('GET', KEYS[1])
if hmac_state then
    redis.call('DEL', ARGV[4] .. hmac_state)
    redis.call('DEL', KEYS[1])
end

redis.call('SETEX', KEYS[2], tonumber(ARGV[3]), ARGV[2])
redis.call('SETEX', KEYS[1], tonumber(ARGV[3]), ARGV[1])
return 0
"#;

/// A finished provider callback cannot recreate a candidate after logout.
const LUA_STAGE_CANDIDATE_SCRIPT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 or redis.call('EXISTS', KEYS[2]) == 1 then
    return 1
end
if redis.call('GET', KEYS[3]) ~= ARGV[1] then
    return 1
end
redis.call('SETEX', KEYS[4], tonumber(ARGV[3]), ARGV[2])
redis.call('SETEX', KEYS[5], tonumber(ARGV[5]), ARGV[4])
return 0
"#;

/// Lua script for atomic compare-and-delete:
/// - Deletes target key if and only if its current value equals expected value
const LUA_CAD_SCRIPT: &str = r#"
-- KEYS:
-- 1: target_key

-- ARGV:
-- 1: expected_value

if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"#;

const LUA_CONSUME_CALLBACK_SCRIPT: &str = r#"
-- KEYS:
-- 1: flow_key (hashed)
-- 2: pending_upgrade_key (hashed)

-- ARGV:
-- 1: state_fp

if redis.call('GET', KEYS[2]) == ARGV[1] then
    local flow_data = redis.call('GET', KEYS[1])
    if flow_data then
        redis.call('DEL', KEYS[1])
        redis.call('DEL', KEYS[2])
        return flow_data
    end
end
return nil
"#;

/// Errors arising from progressive OAuth upgrade operations.
#[derive(Debug, Error)]
pub enum UpgradeError {
    #[error("Missing encryption key: required for progressive OAuth upgrade")]
    MissingEncryptionKey,

    #[error("Invalid browser_nonce: must be exactly 43 base64url characters")]
    InvalidBrowserNonce,

    #[error("Disallowed or invalid upgrade scope: {0}")]
    DisallowedScope(String),

    #[error("Empty additional scopes requested")]
    EmptyAdditionalScopes,

    #[error("Invalid session ID UUID")]
    InvalidSessionId,

    #[error("Invalid upgrade state or flow expired")]
    InvalidFlowState,

    #[error("Flow DID mismatch: expected {expected}, got {actual}")]
    DidMismatch { expected: String, actual: String },

    #[error("Scope downgrade: {0}")]
    ScopeDowngrade(String),

    #[error("Upgrade already pending for session")]
    PendingUpgradeExists,

    #[error("Invalid exchange parameters or code not found")]
    ExchangeNotFound,

    #[error("Staged candidate session not found or expired")]
    CandidateNotFound,

    #[error("Commit rejected: competing candidate already won upgrade lineage")]
    CompetingCandidateWon,

    #[error("Commit rejected: old session is inactive or logged out")]
    OldSessionInactive,

    #[error("Redis error: {0}")]
    Redis(#[from] redis::RedisError),

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Internal upgrade error: {0}")]
    Internal(String),
}

/// Pending progressive upgrade flow state stored in Redis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeFlowState {
    pub state: String,
    pub old_session_id: String,
    pub old_did: String,
    pub requested_scopes: Vec<String>,
    pub browser_nonce: String,
    pub created_at: u64,
    pub expected_old_session_blob: String,
    #[serde(default = "crate::services::redis_auth_store::default_oauth_profile")]
    pub oauth_profile: String,
    #[serde(default = "default_upgrade_redirect_to")]
    pub redirect_to: String,
    #[serde(default = "default_upgrade_canonical_origin")]
    pub canonical_origin: String,
}

/// Inactive candidate session staged in Redis prior to commit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedCandidateSession {
    #[serde(default)]
    pub version: u8,
    pub candidate_session_id: String,
    pub old_session_id: String,
    pub did: String,
    pub flow_state: String,
    pub granted_scopes: Vec<String>,
    pub session_data_json: String,
    pub created_at: u64,
    pub expected_old_session_blob: String,
    #[serde(default = "crate::services::redis_auth_store::default_oauth_profile")]
    pub oauth_profile: String,
}

/// Exchange state stored under a composite key (old_session_id:code:browser_nonce).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeExchangeState {
    pub candidate_session_id: String,
    pub old_session_id: String,
    pub did: String,
    pub granted_scopes: Vec<String>,
    pub created_at: u64,
}

/// Authoritative commit receipt recorded for idempotent commit lookups.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeReceipt {
    pub status: String,
    pub candidate_session_id: String,
    pub old_session_id: String,
    pub did: String,
    pub granted_scopes: Vec<String>,
    pub committed_at: u64,
    #[serde(default = "crate::services::redis_auth_store::default_oauth_profile")]
    pub oauth_profile: String,
}

/// Result returned from initiating an upgrade flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeStartResult {
    pub state: String,
    pub requested_scopes: Vec<String>,
    pub callback_url: String,
    #[serde(default = "crate::services::redis_auth_store::default_oauth_profile")]
    pub oauth_profile: String,
}

/// Result returned from processing the server-side OAuth callback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeCallbackResult {
    pub exchange_code: String,
    pub candidate_session_id: String,
    pub did: String,
    pub granted_scopes: Vec<String>,
}

/// Result returned from candidate exchange.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeExchangeResult {
    pub candidate_session_id: String,
    pub did: String,
    pub granted_scopes: Vec<String>,
}

/// Check if a single scope string belongs to the allowlist.
pub fn is_allowed_upgrade_scope(scope: &str) -> bool {
    ALLOWED_UPGRADE_SCOPES.contains(&scope)
}

/// Validate that requested additional scopes are non-empty, allowlisted, and free of injection.
pub fn validate_additional_scopes(scopes: &[String]) -> Result<(), UpgradeError> {
    if scopes.is_empty() {
        return Err(UpgradeError::EmptyAdditionalScopes);
    }
    for scope in scopes {
        let trimmed = scope.trim();
        // Exact membership in the const allowlist is the gate; no wildcard or
        // separator characters can smuggle past it, so no substring checks.
        if trimmed.is_empty() || trimmed.contains(' ') || !is_allowed_upgrade_scope(trimmed) {
            return Err(UpgradeError::DisallowedScope(scope.clone()));
        }
    }
    Ok(())
}

/// Validate that a browser challenge nonce is exactly 43 base64url characters.
pub fn is_valid_browser_nonce(nonce: &str) -> bool {
    if nonce.len() != 43 {
        return false;
    }
    nonce
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Compute SHA-256 hex digest of a byte slice.
pub fn compute_sha256_hex(data: &[u8]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in result {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

/// Generate a 32-byte cryptographically secure random exchange code encoded as 43-character base64url (no padding).
pub fn generate_exchange_code() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn current_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Progressive OAuth Upgrade Service.
#[derive(Clone)]
pub struct OAuthUpgradeService {
    redis: redis::aio::ConnectionManager,
    key_prefix: String,
    session_ttl: u64,
    encryption_key: [u8; 32],
    callback_url: String,
}

impl OAuthUpgradeService {
    /// Create a new `OAuthUpgradeService` with explicit settings.
    pub fn new(
        redis: redis::aio::ConnectionManager,
        key_prefix: String,
        session_ttl: u64,
        encryption_key: [u8; 32],
        callback_url: Option<String>,
    ) -> Self {
        Self {
            redis,
            key_prefix,
            session_ttl,
            encryption_key,
            callback_url: callback_url.unwrap_or_else(|| DEFAULT_UPGRADE_CALLBACK_URL.to_string()),
        }
    }

    /// Construct service from an existing `RedisAuthStore`.
    pub fn from_auth_store(store: &RedisAuthStore, callback_url: Option<String>) -> Self {
        Self::new(
            store.redis_connection(),
            store.key_prefix().to_string(),
            store.session_ttl(),
            store.encryption_key(),
            callback_url,
        )
    }

    /// Compute HMAC-SHA256 fingerprint for bearer IDs.
    pub fn fingerprint(&self, id: &str) -> String {
        fingerprint_id(&self.encryption_key, id)
    }

    // Key schema helpers (HMAC-SHA256 fingerprinted for bearer values under v2 prefix)
    pub fn flow_key(&self, state: &str) -> String {
        format!(
            "{}upgrade_flow:{}",
            self.key_prefix,
            self.fingerprint(state)
        )
    }

    pub fn pending_upgrade_key(&self, old_session_id: &str) -> String {
        format!(
            "{}upgrade_pending:{}",
            self.key_prefix,
            self.fingerprint(old_session_id)
        )
    }

    pub fn candidate_key(&self, candidate_session_id: &str) -> String {
        format!(
            "{}upgrade_candidate:{}",
            self.key_prefix,
            self.fingerprint(candidate_session_id)
        )
    }

    pub fn exchange_key(
        &self,
        old_session_id: &str,
        code: &str,
        browser_nonce: &str,
        canonical_origin: &str,
    ) -> String {
        format!(
            "{}upgrade_exchange:{}:{}:{}:{}",
            self.key_prefix,
            self.fingerprint(old_session_id),
            self.fingerprint(code),
            self.fingerprint(browser_nonce),
            self.fingerprint(canonical_origin)
        )
    }

    pub fn receipt_key(&self, candidate_session_id: &str) -> String {
        format!(
            "{}upgrade_receipt:{}",
            self.key_prefix,
            self.fingerprint(candidate_session_id)
        )
    }

    pub fn retired_key(&self, old_session_id: &str) -> String {
        format!(
            "{}upgrade_retired:{}",
            self.key_prefix,
            self.fingerprint(old_session_id)
        )
    }

    pub fn session_key(&self, did: &str, session_id: &str) -> String {
        format!(
            "{}session:{}_{}",
            self.key_prefix,
            did,
            self.fingerprint(session_id)
        )
    }

    pub fn session_index_key(&self, session_id: &str) -> String {
        format!(
            "{}session_index:{}",
            self.key_prefix,
            self.fingerprint(session_id)
        )
    }
    pub fn session_fp_index_key(&self, session_id: &str) -> String {
        let sha256_fp = crate::services::push::registry::session_fingerprint(session_id);
        format!("{}session_fp_index:{}", self.key_prefix, sha256_fp)
    }
    pub fn did_index_key(&self, did: &str) -> String {
        format!("{}did_index:{}", self.key_prefix, did)
    }

    fn enc_key(&self) -> &[u8; 32] {
        &self.encryption_key
    }

    /// Start a progressive OAuth upgrade flow using the default Catbird callback target and origin.
    ///
    /// Current grants retired from the current client registration are not
    /// carried into PAR. They are removed by the replacement session at commit;
    /// unrelated grants still declared in `registered_max_scopes` are retained.
    pub async fn start_upgrade_flow(
        &self,
        old_session_id: &str,
        old_did: &str,
        current_scopes: &[String],
        registered_max_scopes: &[String],
        additional_scopes: &[String],
        browser_nonce: &str,
    ) -> Result<UpgradeStartResult, UpgradeError> {
        self.start_upgrade_flow_with_redirect(
            old_session_id,
            old_did,
            current_scopes,
            registered_max_scopes,
            additional_scopes,
            browser_nonce,
            &self.callback_url,
            DEFAULT_UPGRADE_CANONICAL_ORIGIN,
        )
        .await
    }

    /// Start a progressive OAuth upgrade flow bound to a validated per-flow redirect target and canonical origin.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicitly passes per-flow redirect_to and canonical_origin alongside upgrade flow parameters"
    )]
    pub async fn start_upgrade_flow_with_redirect(
        &self,
        old_session_id: &str,
        old_did: &str,
        current_scopes: &[String],
        registered_max_scopes: &[String],
        additional_scopes: &[String],
        browser_nonce: &str,
        redirect_to: &str,
        canonical_origin: &str,
    ) -> Result<UpgradeStartResult, UpgradeError> {
        if !is_valid_browser_nonce(browser_nonce) {
            return Err(UpgradeError::InvalidBrowserNonce);
        }

        validate_additional_scopes(additional_scopes)?;

        if Uuid::parse_str(old_session_id).is_err() {
            return Err(UpgradeError::InvalidSessionId);
        }
        // Validate current_scopes, registered_max_scopes, and additional_scopes
        // before touching Redis so error precedence stays deterministic.
        let _ = plan_upgrade_requested_scopes(
            current_scopes,
            None,
            registered_max_scopes,
            additional_scopes,
            old_did,
        )?;

        let mut conn = self.redis.clone();

        // Query old active session blob to capture its exact encrypted value for CAS
        let old_session_k = self.session_key(old_did, old_session_id);
        let old_sess_blob: Option<String> = conn.get(&old_session_k).await?;
        let Some(old_sess_str) = old_sess_blob else {
            return Err(UpgradeError::OldSessionInactive);
        };
        if old_sess_str.trim().is_empty() {
            return Err(UpgradeError::OldSessionInactive);
        }

        let (oauth_profile, remembered_requested_scopes) =
            open_v2_with_metadata(self.enc_key(), &old_sess_str, "session", &old_session_k)
                .map(|(old_json, _, _)| {
                    (
                crate::services::redis_auth_store::extract_oauth_profile_from_session_json(
                    &old_json,
                ),
                crate::services::redis_auth_store::extract_requested_scopes_from_session_json(
                    &old_json,
                ),
            )
                })
                .unwrap_or_else(|_| {
                    (
                        crate::services::redis_auth_store::default_oauth_profile(),
                        None,
                    )
                });

        let requested_scopes = plan_upgrade_requested_scopes(
            current_scopes,
            remembered_requested_scopes.as_deref(),
            registered_max_scopes,
            additional_scopes,
            old_did,
        )?;

        // Generate cryptographically random OAuth state for the upgrade flow
        let state = format!("upg_{}", Uuid::new_v4().simple());
        let flow_state = UpgradeFlowState {
            state: state.clone(),
            old_session_id: old_session_id.to_string(),
            old_did: old_did.to_string(),
            requested_scopes: requested_scopes.clone(),
            browser_nonce: browser_nonce.to_string(),
            created_at: current_timestamp_secs(),
            expected_old_session_blob: old_sess_str,
            oauth_profile: oauth_profile.clone(),
            redirect_to: redirect_to.to_string(),
            canonical_origin: canonical_origin.to_string(),
        };

        let json = serde_json::to_string(&flow_state)?;
        let flow_k = self.flow_key(&state);
        let flow_meta = EnvelopeMetadata::new(
            "upgrade_flow",
            &flow_k,
            Some(&flow_state.old_did),
            Some(&self.fingerprint(&flow_state.old_session_id)),
        );
        let encrypted = seal_v2_with_metadata(self.enc_key(), &json, &flow_meta)
            .map_err(|e| UpgradeError::Internal(format!("Failed to seal flow: {e}")))?;
        // Atomically claim/store flow + pending pointer via Lua script
        let state_fp = self.fingerprint(&state);
        let pending_key = self.pending_upgrade_key(old_session_id);
        let retired_k = self.retired_key(old_session_id);
        let flow_key_prefix = format!("{}upgrade_flow:", self.key_prefix);

        let script = redis::Script::new(LUA_START_SCRIPT);
        let res: i32 = script
            .key(&pending_key)
            .key(&flow_k)
            .key(&retired_k)
            .key(format!("{}account_erasure:{}", self.key_prefix, old_did))
            .key(&old_session_k)
            .arg(&state_fp)
            .arg(&encrypted)
            .arg(UPGRADE_FLOW_TTL_SECONDS)
            .arg(&flow_key_prefix)
            .arg(&flow_state.expected_old_session_blob)
            .invoke_async(&mut conn)
            .await?;

        if res == 1 {
            return Err(UpgradeError::PendingUpgradeExists);
        } else if res == 2 {
            return Err(UpgradeError::OldSessionInactive);
        } else if res != 0 {
            return Err(UpgradeError::Internal(format!(
                "Unexpected Lua start flow response status: {res}"
            )));
        }

        Ok(UpgradeStartResult {
            state,
            requested_scopes,
            callback_url: redirect_to.to_string(),
            oauth_profile,
        })
    }

    /// Read the OAuth client profile and redirect target bound to a pending upgrade flow without consuming it.
    pub async fn peek_flow_metadata(&self, state: &str) -> Option<(String, String)> {
        let mut conn = self.redis.clone();
        let flow_k = self.flow_key(state);
        let encrypted = conn.get::<_, Option<String>>(&flow_k).await.ok()??;
        let (json, _, _) =
            open_v2_with_metadata(self.enc_key(), &encrypted, "upgrade_flow", &flow_k).ok()?;
        let flow = serde_json::from_str::<UpgradeFlowState>(&json).ok()?;
        Some((flow.oauth_profile, flow.redirect_to))
    }

    /// Read the OAuth client profile bound to a pending upgrade flow without consuming it.
    pub async fn peek_flow_oauth_profile(&self, state: &str) -> String {
        self.peek_flow_metadata(state)
            .await
            .map(|(profile, _)| profile)
            .unwrap_or_else(crate::services::redis_auth_store::default_oauth_profile)
    }

    /// Clean up a cancelled or denied upgrade flow without touching the active session.
    pub async fn cancel_or_deny_flow(&self, state: &str) -> Result<Option<String>, UpgradeError> {
        let mut conn = self.redis.clone();
        let flow_k = self.flow_key(state);
        let raw: Option<String> = conn.get_del(&flow_k).await?;

        let Some(encrypted) = raw else {
            return Ok(None);
        };

        let (json, metadata, _) =
            open_v2_with_metadata(self.enc_key(), &encrypted, "upgrade_flow", &flow_k)
                .map_err(|e| UpgradeError::Internal(format!("Failed to open flow: {e}")))?;
        let flow: UpgradeFlowState = serde_json::from_str(&json)?;
        if let Some(meta_did) = metadata.did {
            if meta_did != flow.old_did {
                return Err(UpgradeError::Internal(
                    "Flow DID mismatch with envelope metadata".into(),
                ));
            }
        }
        if let Some(meta_lineage) = metadata.lineage {
            let expected_lineage_fp = self.fingerprint(&flow.old_session_id);
            if meta_lineage != expected_lineage_fp {
                return Err(UpgradeError::Internal(
                    "Flow lineage mismatch with envelope metadata".into(),
                ));
            }
        }
        // Clean up pending pointer safely only if it still points to this consumed state via atomic CAD
        let state_fp = self.fingerprint(state);
        let pending_k = self.pending_upgrade_key(&flow.old_session_id);
        let script = redis::Script::new(LUA_CAD_SCRIPT);
        let _: Result<i32, _> = script
            .key(&pending_k)
            .arg(&state_fp)
            .invoke_async(&mut conn)
            .await;
        Ok(Some(flow.old_session_id))
    }

    /// Process server-side OAuth callback after successful authorization from PDS.
    ///
    /// Consumes flow state atomically with pending pointer verification, verifies DID and granted scopes,
    /// agreement, rewrites candidate session_id to fresh candidate UUID, and stages candidate.
    pub async fn complete_callback(
        &self,
        state: &str,
        session_data: ClientSessionData,
        granted_scopes: Vec<String>,
    ) -> Result<UpgradeCallbackResult, UpgradeError> {
        let mut conn = self.redis.clone();
        let flow_k = self.flow_key(state);

        // Read flow state
        let raw: Option<String> = conn.get(&flow_k).await?;
        let Some(encrypted) = raw else {
            return Err(UpgradeError::InvalidFlowState);
        };

        let (json, metadata, _) =
            open_v2_with_metadata(self.enc_key(), &encrypted, "upgrade_flow", &flow_k)
                .map_err(|e| UpgradeError::Internal(format!("Failed to open flow: {e}")))?;
        let flow: UpgradeFlowState = serde_json::from_str(&json)?;
        if flow.expected_old_session_blob.is_empty() {
            return Err(UpgradeError::InvalidFlowState);
        }
        if let Some(meta_did) = metadata.did {
            if meta_did != flow.old_did {
                return Err(UpgradeError::Internal(
                    "Flow DID mismatch with envelope metadata".into(),
                ));
            }
        }
        if let Some(meta_lineage) = metadata.lineage {
            let expected_lineage_fp = self.fingerprint(&flow.old_session_id);
            if meta_lineage != expected_lineage_fp {
                return Err(UpgradeError::Internal(
                    "Flow lineage mismatch with envelope metadata".into(),
                ));
            }
        }

        let state_fp = self.fingerprint(state);
        let pending_k = self.pending_upgrade_key(&flow.old_session_id);
        let script = redis::Script::new(LUA_CONSUME_CALLBACK_SCRIPT);
        let consumed: Option<String> = script
            .key(&flow_k)
            .key(&pending_k)
            .arg(&state_fp)
            .invoke_async(&mut conn)
            .await?;

        if consumed.is_none() {
            return Err(UpgradeError::InvalidFlowState);
        }

        // Exact DID verification
        if session_data.account_did.as_str() != flow.old_did {
            return Err(UpgradeError::DidMismatch {
                expected: flow.old_did,
                actual: session_data.account_did.as_str().to_string(),
            });
        }

        // Parse and validate granted scopes
        let mut parsed_granted = Vec::new();
        for s in &granted_scopes {
            let parsed = parse_server_scope(s).ok_or_else(|| {
                UpgradeError::ScopeDowngrade(format!("invalid or unparseable granted scope: {s}"))
            })?;
            parsed_granted.push(parsed);
        }

        // Parse requested scopes from flow
        let mut parsed_requested = Vec::new();
        for s in &flow.requested_scopes {
            let parsed = Scope::parse(s).map_err(|_| {
                UpgradeError::ScopeDowngrade(format!("invalid or unparseable requested scope: {s}"))
            })?;
            parsed_requested.push(parsed);
        }

        // Exact/semantic scope verification: every requested scope must be covered by granted
        // scopes, and no unexpected grant beyond the requested target is accepted. Accepts both
        // verbatim `include:<nsid>?aud=...` and expanded concrete scopes from recognized Bluesky
        // permission sets, plus Swan / atproto#5187 Space expansions.
        verify_upgrade_scope_coverage(&parsed_requested, &parsed_granted, &flow.old_did)?;

        // Require session_data.scopes agrees with the passed grants. The session's scopes
        // are the server's own writing too, so they are read the same way.
        let mut session_scopes = Vec::new();
        for spelling in session_data.scopes.raw_scopes() {
            let parsed = parse_server_scope(spelling.as_str()).ok_or_else(|| {
                UpgradeError::ScopeDowngrade(format!(
                    "invalid or unparseable session scope: {spelling}"
                ))
            })?;
            session_scopes.push(parsed);
        }
        for grant in &parsed_granted {
            let in_session = session_scopes.iter().any(|s| {
                s.to_string_normalized() == grant.to_string_normalized() || s.grants(grant)
            });
            if !in_session {
                return Err(UpgradeError::ScopeDowngrade(format!(
                    "session_data.scopes missing granted scope '{}'",
                    grant.to_string_normalized()
                )));
            }
        }
        for s in &session_scopes {
            let in_granted = parsed_granted
                .iter()
                .any(|g| g.to_string_normalized() == s.to_string_normalized() || g.grants(s));
            if !in_granted {
                return Err(UpgradeError::ScopeDowngrade(format!(
                    "session_data.scopes contains ungranted scope '{}'",
                    s.to_string_normalized()
                )));
            }
        }

        // Generate fresh candidate session UUID independent of old session
        let candidate_session_id = Uuid::new_v4().to_string();

        // Rewrite staged ClientSessionData.session_id to candidate UUID before serialization
        // so token refresh persists under candidate session ID, and carry the exact requested
        // scopes and handle forward so subsequent upgrades preserve permission sets (`include:*`)
        // and resolved handles.
        let mut session_data = session_data;
        session_data.session_id = candidate_session_id.clone();
        session_data.requested_scopes = Some(flow.requested_scopes.clone());
        let has_resolved_handle = session_data
            .handle
            .as_deref()
            .map(str::trim)
            .is_some_and(|h| !h.is_empty() && h != flow.old_did);
        if !has_resolved_handle {
            let old_session_k = self.session_key(&flow.old_did, &flow.old_session_id);
            if let Ok((old_json, _, _)) = open_v2_with_metadata(
                self.enc_key(),
                &flow.expected_old_session_blob,
                "session",
                &old_session_k,
            ) {
                if let Some(old_handle) =
                    crate::services::redis_auth_store::extract_handle_from_session_json(&old_json)
                {
                    if old_handle != flow.old_did {
                        session_data.handle = Some(old_handle);
                    }
                }
            }
        }
        session_data.created_at.get_or_insert_with(chrono::Utc::now);

        // Generate 32 random bytes encoded as 43-char base64url for one-time exchange code
        let exchange_code = generate_exchange_code();

        let staged_candidate = StagedCandidateSession {
            version: 3,
            candidate_session_id: candidate_session_id.clone(),
            old_session_id: flow.old_session_id.clone(),
            did: flow.old_did.clone(),
            flow_state: self.fingerprint(&flow.state),
            granted_scopes: granted_scopes.clone(),
            session_data_json:
                crate::services::redis_auth_store::serialize_session_with_oauth_profile(
                    &session_data,
                    &flow.oauth_profile,
                )?,
            created_at: current_timestamp_secs(),
            expected_old_session_blob: flow.expected_old_session_blob,
            oauth_profile: flow.oauth_profile,
        };
        let staged_json = serde_json::to_string(&staged_candidate)?;
        let cand_key = self.candidate_key(&candidate_session_id);
        let cand_meta = EnvelopeMetadata::new(
            "upgrade_candidate",
            &cand_key,
            Some(&flow.old_did),
            Some(&self.fingerprint(&flow.old_session_id)),
        );
        let staged_encrypted = seal_v2_with_metadata(self.enc_key(), &staged_json, &cand_meta)
            .map_err(|e| UpgradeError::Internal(format!("Failed to seal candidate: {e}")))?;
        // Save exchange state under composite key
        let exchange_state = UpgradeExchangeState {
            candidate_session_id: candidate_session_id.clone(),
            old_session_id: flow.old_session_id,
            did: flow.old_did.clone(),
            granted_scopes: granted_scopes.clone(),
            created_at: current_timestamp_secs(),
        };

        let exchange_json = serde_json::to_string(&exchange_state)?;
        let ex_key = self.exchange_key(
            &exchange_state.old_session_id,
            &exchange_code,
            &flow.browser_nonce,
            &flow.canonical_origin,
        );
        let ex_meta = EnvelopeMetadata::new(
            "upgrade_exchange",
            &ex_key,
            Some(&exchange_state.did),
            Some(&self.fingerprint(&exchange_state.old_session_id)),
        );
        let exchange_encrypted = seal_v2_with_metadata(self.enc_key(), &exchange_json, &ex_meta)
            .map_err(|e| UpgradeError::Internal(format!("Failed to seal exchange: {e}")))?;
        // The callback can finish after logout. Stage both secret-bearing keys
        // atomically only while its original session and account remain live.
        let staged: i32 = redis::Script::new(LUA_STAGE_CANDIDATE_SCRIPT)
            .key(self.retired_key(&exchange_state.old_session_id))
            .key(format!(
                "{}account_erasure:{}",
                self.key_prefix, exchange_state.did
            ))
            .key(self.session_key(&exchange_state.did, &exchange_state.old_session_id))
            .key(&cand_key)
            .key(&ex_key)
            .arg(&staged_candidate.expected_old_session_blob)
            .arg(staged_encrypted)
            .arg(UPGRADE_CANDIDATE_TTL_SECONDS)
            .arg(exchange_encrypted)
            .arg(UPGRADE_EXCHANGE_TTL_SECONDS)
            .invoke_async(&mut conn)
            .await?;
        if staged != 0 {
            return Err(UpgradeError::OldSessionInactive);
        }
        Ok(UpgradeCallbackResult {
            exchange_code,
            candidate_session_id,
            did: flow.old_did,
            granted_scopes,
        })
    }

    /// Exchange code + browser nonce + canonical origin for candidate session info (`POST /auth/upgrade/exchange`).
    ///
    /// Uses composite key lookup so wrong bearer/nonce/origin cannot consume legitimate records.
    pub async fn exchange_candidate(
        &self,
        old_session_id: &str,
        exchange_code: &str,
        browser_nonce: &str,
        canonical_origin: &str,
    ) -> Result<UpgradeExchangeResult, UpgradeError> {
        let mut conn = self.redis.clone();
        let ex_key = self.exchange_key(
            old_session_id,
            exchange_code,
            browser_nonce,
            canonical_origin,
        );

        let raw: Option<String> = conn.get_del(&ex_key).await?;
        let Some(encrypted) = raw else {
            return Err(UpgradeError::ExchangeNotFound);
        };

        let (json, metadata, _) =
            open_v2_with_metadata(self.enc_key(), &encrypted, "upgrade_exchange", &ex_key)
                .map_err(|e| UpgradeError::Internal(format!("Failed to open exchange: {e}")))?;
        let state: UpgradeExchangeState = serde_json::from_str(&json)?;
        if state.old_session_id != old_session_id {
            return Err(UpgradeError::ExchangeNotFound);
        }
        if let Some(meta_lineage) = metadata.lineage {
            let expected_lineage_fp = self.fingerprint(&state.old_session_id);
            if meta_lineage != expected_lineage_fp {
                return Err(UpgradeError::ExchangeNotFound);
            }
        }
        Ok(UpgradeExchangeResult {
            candidate_session_id: state.candidate_session_id,
            did: state.did,
            granted_scopes: state.granted_scopes,
        })
    }
    /// Commit the candidate session (`POST /auth/upgrade/commit`).
    ///
    /// Atomically activates candidate session into ordinary session storage & index,
    /// retires old session, and records an idempotent receipt.
    pub async fn commit_upgrade(
        &self,
        candidate_session_id: &str,
    ) -> Result<UpgradeReceipt, UpgradeError> {
        let mut conn = self.redis.clone();
        // Fast path: check if this candidate was already committed (idempotency)
        if let Some(receipt) = self.get_receipt(candidate_session_id).await? {
            return Ok(receipt);
        }

        // Fetch staged candidate
        let cand_k = self.candidate_key(candidate_session_id);
        let cand_raw: Option<String> = conn.get(&cand_k).await?;
        let cand_encrypted = match cand_raw {
            Some(c) => c,
            None => {
                // If candidate fetch misses after initial receipt check (e.g. concurrent identical commit won the race),
                // atomically re-read receipt and return committed receipt if present before CandidateNotFound.
                if let Some(receipt) = self.get_receipt(candidate_session_id).await? {
                    return Ok(receipt);
                }
                return Err(UpgradeError::CandidateNotFound);
            }
        };

        let (cand_json, cand_meta, _) = open_v2_with_metadata(
            self.enc_key(),
            &cand_encrypted,
            "upgrade_candidate",
            &cand_k,
        )
        .map_err(|e| UpgradeError::Internal(format!("Candidate decryption failed: {e}")))?;
        let candidate: StagedCandidateSession = serde_json::from_str(&cand_json)?;
        if candidate.version != 3 {
            return Err(UpgradeError::CandidateNotFound);
        }
        if candidate.expected_old_session_blob.is_empty() {
            return Err(UpgradeError::OldSessionInactive);
        }
        if let Some(meta_did) = cand_meta.did {
            if meta_did != candidate.did {
                return Err(UpgradeError::Internal(
                    "Candidate DID mismatch with envelope metadata".into(),
                ));
            }
        }
        if let Some(meta_lineage) = cand_meta.lineage {
            let expected_cand_lineage_fp = self.fingerprint(&candidate.old_session_id);
            if meta_lineage != expected_cand_lineage_fp {
                return Err(UpgradeError::Internal(
                    "Candidate lineage mismatch with envelope metadata".into(),
                ));
            }
        }
        let receipt = UpgradeReceipt {
            status: "committed".to_string(),
            candidate_session_id: candidate_session_id.to_string(),
            old_session_id: candidate.old_session_id.clone(),
            did: candidate.did.clone(),
            granted_scopes: candidate.granted_scopes.clone(),
            committed_at: current_timestamp_secs(),
            oauth_profile: candidate.oauth_profile.clone(),
        };
        let receipt_json = serde_json::to_string(&receipt)?;
        let receipt_k = self.receipt_key(candidate_session_id);
        let receipt_meta = EnvelopeMetadata::new(
            "upgrade_receipt",
            &receipt_k,
            Some(&receipt.did),
            Some(&self.fingerprint(&receipt.old_session_id)),
        );
        let encrypted_receipt = seal_v2_with_metadata(self.enc_key(), &receipt_json, &receipt_meta)
            .map_err(|e| UpgradeError::Internal(format!("Receipt encryption failed: {e}")))?;

        let new_session_k = self.session_key(&candidate.did, candidate_session_id);
        let session_meta =
            EnvelopeMetadata::new("session", &new_session_k, Some(&candidate.did), None);
        let encrypted_session =
            seal_v2_with_metadata(self.enc_key(), &candidate.session_data_json, &session_meta)
                .map_err(|e| UpgradeError::Internal(format!("Session encryption failed: {e}")))?;
        let retired_k = self.retired_key(&candidate.old_session_id);
        let new_index_k = self.session_index_key(candidate_session_id);
        let old_session_k = self.session_key(&candidate.did, &candidate.old_session_id);
        let old_index_k = self.session_index_key(&candidate.old_session_id);
        let pending_k = self.pending_upgrade_key(&candidate.old_session_id);
        let receipt_k = self.receipt_key(candidate_session_id);
        let new_fp_index_k = self.session_fp_index_key(candidate_session_id);
        let old_fp_index_k = self.session_fp_index_key(&candidate.old_session_id);
        let did_index_k = self.did_index_key(&candidate.did);

        let cand_fp = self.fingerprint(candidate_session_id);
        let old_fp = self.fingerprint(&candidate.old_session_id);

        let retired_ttl = self
            .session_ttl
            .max(SESSION_INDEX_TTL_SECONDS)
            .max(RETIRED_TOMBSTONE_TTL_SECONDS);

        let script = redis::Script::new(LUA_COMMIT_SCRIPT);
        let script_res: (i32, String) = script
            .key(&cand_k)
            .key(&receipt_k)
            .key(&retired_k)
            .key(&new_session_k)
            .key(&new_index_k)
            .key(&old_session_k)
            .key(&old_index_k)
            .key(&pending_k)
            .key(&new_fp_index_k)
            .key(&old_fp_index_k)
            .key(&did_index_k)
            .key(format!(
                "{}account_erasure:{}",
                self.key_prefix, candidate.did
            ))
            .key(format!(
                "{}ps:{old_fp}",
                super::petrel_storage::v3_prefix(&self.key_prefix)
            ))
            .arg(&cand_fp)
            .arg(&old_fp)
            .arg(&candidate.did)
            .arg(&encrypted_session)
            .arg(&encrypted_receipt)
            .arg(self.session_ttl)
            .arg(SESSION_INDEX_TTL_SECONDS)
            .arg(retired_ttl)
            .arg(UPGRADE_RECEIPT_TTL_SECONDS)
            .arg(&candidate.flow_state)
            .arg(&candidate.expected_old_session_blob)
            .invoke_async(&mut conn)
            .await?;

        match script_res.0 {
            0 | 1 => self
                .get_receipt(candidate_session_id)
                .await?
                .ok_or(UpgradeError::OldSessionInactive),
            2 => Err(UpgradeError::CompetingCandidateWon),
            3 => {
                if let Some(receipt) = self.get_receipt(candidate_session_id).await? {
                    Ok(receipt)
                } else {
                    Err(UpgradeError::CandidateNotFound)
                }
            }
            4 => Err(UpgradeError::OldSessionInactive),
            _ => Err(UpgradeError::Internal(format!(
                "Unexpected Lua commit response status: {}",
                script_res.0
            ))),
        }
    }

    /// Read receipt for an already-committed candidate.
    pub async fn get_receipt(
        &self,
        candidate_session_id: &str,
    ) -> Result<Option<UpgradeReceipt>, UpgradeError> {
        let mut conn = self.redis.clone();
        let receipt_k = self.receipt_key(candidate_session_id);

        let data: Option<String> = conn.get(&receipt_k).await?;
        if let Some(encrypted) = data {
            let (json, metadata, _) =
                open_v2_with_metadata(self.enc_key(), &encrypted, "upgrade_receipt", &receipt_k)
                    .map_err(|e| {
                        UpgradeError::Internal(format!("Receipt decryption failed: {e}"))
                    })?;
            let receipt: UpgradeReceipt = serde_json::from_str(&json)?;
            if metadata.did.as_deref() != Some(receipt.did.as_str())
                || metadata.lineage.as_deref()
                    != Some(self.fingerprint(&receipt.old_session_id).as_str())
            {
                return Err(UpgradeError::OldSessionInactive);
            }
            if receipt.candidate_session_id != candidate_session_id || receipt.status != "committed"
            {
                return Err(UpgradeError::OldSessionInactive);
            }
            let session_key = self.session_key(&receipt.did, candidate_session_id);
            let session_blob: Option<String> = conn.get(&session_key).await?;
            let Some(session_blob) = session_blob else {
                return Err(UpgradeError::OldSessionInactive);
            };
            let (session_json, session_metadata, _) =
                open_v2_with_metadata(self.enc_key(), &session_blob, "session", &session_key)
                    .map_err(|_| UpgradeError::OldSessionInactive)?;
            let session: ClientSessionData = serde_json::from_str(&session_json)
                .map_err(|_| UpgradeError::OldSessionInactive)?;
            if session.account_did.as_str() != receipt.did
                || session.session_id.as_str() != candidate_session_id
                || session_metadata
                    .did
                    .as_deref()
                    .is_some_and(|did| did != receipt.did)
                || session_metadata.lineage.is_some()
            {
                return Err(UpgradeError::OldSessionInactive);
            }
            let live: i32 = redis::Script::new(LUA_RECEIPT_LIVE_SCRIPT)
                .key(&receipt_k)
                .key(format!(
                    "{}account_erasure:{}",
                    self.key_prefix, receipt.did
                ))
                .key(self.retired_key(candidate_session_id))
                .key(&session_key)
                .key(self.session_index_key(candidate_session_id))
                .arg(&encrypted)
                .arg(&session_blob)
                .arg(&receipt.did)
                .invoke_async(&mut conn)
                .await?;
            if live != 1 {
                return Err(UpgradeError::OldSessionInactive);
            }
            return Ok(Some(receipt));
        }
        Ok(None)
    }
    /// Check if a session has an active pending upgrade.
    pub async fn is_pending_upgrade(&self, old_session_id: &str) -> Result<bool, UpgradeError> {
        let mut conn = self.redis.clone();
        let pending_k = self.pending_upgrade_key(old_session_id);

        let state_fp: Option<String> = conn.get(&pending_k).await?;
        if let Some(state_fp_val) = state_fp {
            let flow_k = format!("{}upgrade_flow:{}", self.key_prefix, state_fp_val);
            let exists: bool = conn.exists(&flow_k).await?;
            if exists {
                return Ok(true);
            } else {
                let script = redis::Script::new(LUA_CAD_SCRIPT);
                let _: Result<i32, _> = script
                    .key(&pending_k)
                    .arg(&state_fp_val)
                    .invoke_async(&mut conn)
                    .await;
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::redis_crypto::{open_strict, seal_strict, V2_PREFIX};
    const TEST_KEY: [u8; 32] = [0x42u8; 32];

    #[test]
    fn test_no_raw_bearer_in_upgrade_keys() {
        let key_prefix = "catbird:v2:";
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let code = "random_exchange_code_43_chars_base64url_xyz";
        let nonce = "random_browser_nonce_43_chars_base64url_abc";
        let state = "raw_oauth_state_string_upg_1234567890";
        let did = "did:plc:ragtjsm2j2vknq6z";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);
        let fp_code = fingerprint_id(&TEST_KEY, code);
        let fp_nonce = fingerprint_id(&TEST_KEY, nonce);
        let fp_state = fingerprint_id(&TEST_KEY, state);

        let flow_key = format!("{}upgrade_flow:{}", key_prefix, fp_state);
        let pending_key = format!("{}upgrade_pending:{}", key_prefix, fp_old);
        let candidate_key = format!("{}upgrade_candidate:{}", key_prefix, fp_cand);
        let exchange_key = format!(
            "{}upgrade_exchange:{}:{}:{}",
            key_prefix, fp_old, fp_code, fp_nonce
        );
        let receipt_key = format!("{}upgrade_receipt:{}", key_prefix, fp_cand);
        let retired_key = format!("{}upgrade_retired:{}", key_prefix, fp_old);
        let session_key = format!("{}session:{}_{}", key_prefix, did, fp_cand);
        let session_index_key = format!("{}session_index:{}", key_prefix, fp_cand);

        // Verify none of the generated keys contain the raw bearer tokens or raw state
        assert!(!flow_key.contains(state));
        assert!(!pending_key.contains(old_session_id));
        assert!(!candidate_key.contains(candidate_id));
        assert!(!exchange_key.contains(old_session_id));
        assert!(!exchange_key.contains(code));
        assert!(!exchange_key.contains(nonce));
        assert!(!receipt_key.contains(candidate_id));
        assert!(!retired_key.contains(old_session_id));
        assert!(!session_key.contains(candidate_id));
        assert!(!session_index_key.contains(candidate_id));

        // Verify they all contain their respective fingerprints
        assert!(flow_key.contains(&fp_state));
        assert!(pending_key.contains(&fp_old));
        assert!(candidate_key.contains(&fp_cand));
        assert!(exchange_key.contains(&fp_old));
        assert!(exchange_key.contains(&fp_code));
        assert!(exchange_key.contains(&fp_nonce));
        assert!(receipt_key.contains(&fp_cand));
        assert!(retired_key.contains(&fp_old));
        assert!(session_key.contains(&fp_cand));
        assert!(session_index_key.contains(&fp_cand));
    }

    struct CommitSim {
        store: std::collections::HashMap<String, String>,
    }

    impl CommitSim {
        #[expect(
            clippy::too_many_arguments,
            reason = "Test simulator mirrors the 14 Redis KEYS/ARGV parameters of the Lua commit script"
        )]
        fn commit(
            &mut self,
            cand_k: &str,
            receipt_k: &str,
            ret_k_hashed: &str,
            new_sess_k: &str,
            new_idx_k: &str,
            old_sess_k_hashed: &str,
            old_idx_k_hashed: &str,
            pending_k_hashed: &str,
            cand_fp: &str,
            did: &str,
            enc_session: &str,
            encrypted_receipt: &str,
            flow_state: &str,
            expected_old_blob: &str,
        ) -> (i32, String) {
            if let Some(existing) = self.store.get(receipt_k).cloned() {
                return (1, existing);
            }

            if let Some(w) = self.store.get(ret_k_hashed) {
                if w != cand_fp {
                    if w == "logout" {
                        return (4, "old_session_inactive".into());
                    } else {
                        return (2, "conflict".into());
                    }
                }
            }

            if !self.store.contains_key(cand_k) {
                return (3, "candidate_not_found".into());
            }

            let Some(old_sess_data) = self.store.get(old_sess_k_hashed) else {
                return (4, "old_session_inactive".into());
            };

            // Check old session exact sealed blob match (CAS) - mandatory nonempty, no empty bypass
            if expected_old_blob.is_empty() || old_sess_data != expected_old_blob {
                return (4, "old_session_conflict".into());
            }

            if self.store.get(old_idx_k_hashed).map(|s| s.as_str()) != Some(did) {
                return (4, "old_session_inactive".into());
            }

            // Promote candidate to hashed keys
            self.store
                .insert(new_sess_k.to_string(), enc_session.to_string());
            self.store.insert(new_idx_k.to_string(), did.to_string());

            // Delete old session keys
            self.store.remove(old_sess_k_hashed);
            self.store.remove(old_idx_k_hashed);

            // Set tombstone (HMAC fingerprint ONLY) and receipt
            self.store
                .insert(ret_k_hashed.to_string(), cand_fp.to_string());
            self.store
                .insert(receipt_k.to_string(), encrypted_receipt.to_string());
            self.store.remove(cand_k);

            if let Some(cur) = self.store.get(pending_k_hashed) {
                if cur == flow_state {
                    self.store.remove(pending_k_hashed);
                }
            }

            (0, encrypted_receipt.to_string())
        }
    }

    #[test]
    fn test_lua_commit_simulation() {
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let flow_state = "upg_state_123";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);

        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let new_sess_k = format!("catbird:v2:session:{}_{}", did, fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:{}_{}", did, fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        let old_blob = "sealed_old_blob";
        sim.store.insert(cand_k.clone(), "candidate_blob".into());
        sim.store.insert(old_sess_k_hashed.clone(), old_blob.into());
        sim.store.insert(old_idx_k_hashed.clone(), did.into());
        sim.store
            .insert(pending_k_hashed.clone(), flow_state.into());

        let sealed_receipt = seal_strict(&TEST_KEY, r#"{"status":"committed"}"#).unwrap();

        // Perform commit
        let (status, resp) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_encrypted_blob",
            &sealed_receipt,
            flow_state,
            old_blob,
        );

        assert_eq!(status, 0);
        assert_eq!(resp, sealed_receipt);

        // Verify candidate promoted to hashed keys
        assert_eq!(
            sim.store.get(&new_sess_k).map(|s| s.as_str()),
            Some("new_encrypted_blob")
        );
        assert_eq!(sim.store.get(&new_idx_k).map(|s| s.as_str()), Some(did));

        // Verify old session and candidate deleted
        assert!(!sim.store.contains_key(&old_sess_k_hashed));
        assert!(!sim.store.contains_key(&old_idx_k_hashed));
        assert!(!sim.store.contains_key(&cand_k));

        // Verify retired tombstone set (HMAC fingerprint ONLY) and receipt stored
        assert_eq!(
            sim.store.get(&ret_k_hashed).map(|s| s.as_str()),
            Some(fp_cand.as_str())
        );
        assert_eq!(
            sim.store.get(&receipt_k).map(|s| s.as_str()),
            Some(sealed_receipt.as_str())
        );

        // Idempotent replay
        let (status2, resp2) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_encrypted_blob",
            &sealed_receipt,
            flow_state,
            old_blob,
        );
        assert_eq!(status2, 1);
        assert_eq!(resp2, sealed_receipt);
    }

    #[test]
    fn test_old_session_version_conflict_rejects_commit() {
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let flow_state = "upg_state_conflict";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);

        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let new_sess_k = format!("catbird:v2:session:{}_{}", did, fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:{}_{}", did, fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        let original_blob = "original_encrypted_old_blob";
        let refreshed_blob = "refreshed_encrypted_old_blob";

        sim.store.insert(cand_k.clone(), "candidate_blob".into());
        sim.store
            .insert(old_sess_k_hashed.clone(), refreshed_blob.into());
        sim.store.insert(old_idx_k_hashed.clone(), did.into());

        let (status, resp) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_encrypted_session",
            "receipt",
            flow_state,
            original_blob, // Expects original sealed blob, but Redis has refreshed blob
        );
        assert_eq!(status, 4);
        assert_eq!(resp, "old_session_conflict");

        // Candidate must NOT be promoted
        assert!(!sim.store.contains_key(&new_sess_k));
        // Old refreshed session must NOT be deleted
        assert_eq!(
            sim.store.get(&old_sess_k_hashed).map(|s| s.as_str()),
            Some(refreshed_blob)
        );
    }

    #[test]
    fn test_logout_prevents_upgrade_commit() {
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);

        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let new_sess_k = format!("catbird:v2:session:{}_{}", did, fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:{}_{}", did, fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        // Old session was logged out: tombstone is "logout"
        sim.store.insert(ret_k_hashed.clone(), "logout".to_string());
        sim.store
            .insert(cand_k.clone(), "candidate_blob".to_string());
        sim.store
            .insert(old_sess_k_hashed.clone(), "old_blob".to_string());
        sim.store.insert(old_idx_k_hashed.clone(), did.into());

        let (status, resp) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_session",
            "receipt",
            "flow_state",
            "old_blob",
        );

        assert_eq!(status, 4);
        assert_eq!(resp, "old_session_inactive");
    }

    #[test]
    fn test_callback_consumption_with_authoritative_pending_pointer() {
        struct CallbackSim {
            store: std::collections::HashMap<String, String>,
        }

        impl CallbackSim {
            fn consume(
                &mut self,
                flow_k: &str,
                hmac_pending_k: &str,
                state_fp: &str,
            ) -> Option<String> {
                if self.store.get(hmac_pending_k).map(|s| s.as_str()) != Some(state_fp) {
                    return None;
                }

                let flow_data = self.store.remove(flow_k)?;
                self.store.remove(hmac_pending_k);
                Some(flow_data)
            }
        }

        let prefix = "catbird:v2:upgrade_flow:";
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let hmac_pending_k = format!("catbird:v2:upgrade_pending:{}", fp_old);

        let valid_state = "valid_state_123";
        let fp_valid_state = fingerprint_id(&TEST_KEY, valid_state);
        let flow_k = format!("{}{}", prefix, fp_valid_state);

        // Case 1: Valid matching state fingerprint consumes flow and deletes pending pointer
        let mut sim = CallbackSim {
            store: std::collections::HashMap::new(),
        };
        sim.store
            .insert(flow_k.clone(), "encrypted_flow_data".into());
        sim.store
            .insert(hmac_pending_k.clone(), fp_valid_state.clone());

        let res = sim.consume(&flow_k, &hmac_pending_k, &fp_valid_state);
        assert_eq!(res.as_deref(), Some("encrypted_flow_data"));
        assert!(!sim.store.contains_key(&flow_k));
        assert!(!sim.store.contains_key(&hmac_pending_k));

        // Case 2: Mismatched state fingerprint is rejected and does not consume flow
        let mut sim = CallbackSim {
            store: std::collections::HashMap::new(),
        };
        sim.store
            .insert(flow_k.clone(), "encrypted_flow_data".into());
        sim.store.insert(hmac_pending_k.clone(), fp_valid_state);

        let res2 = sim.consume(&flow_k, &hmac_pending_k, "wrong_state_fp");
        assert_eq!(res2, None);
        assert!(sim.store.contains_key(&flow_k));
    }

    #[test]
    fn test_start_upgrade_flow_simulation() {
        struct StartSim {
            store: std::collections::HashMap<String, String>,
        }

        impl StartSim {
            fn start(
                &mut self,
                hmac_pending_k: &str,
                new_flow_k: &str,
                ret_k_hashed: &str,
                new_state_fp: &str,
                new_flow_blob: &str,
                prefix: &str,
            ) -> i32 {
                if self.store.contains_key(ret_k_hashed) {
                    return 2;
                }

                if let Some(hmac_state) = self.store.get(hmac_pending_k).cloned() {
                    let hmac_flow_k = format!("{}{}", prefix, hmac_state);
                    if self.store.contains_key(&hmac_flow_k) {
                        return 1;
                    } else {
                        self.store.remove(hmac_pending_k);
                        self.store.remove(&hmac_flow_k);
                    }
                }

                self.store
                    .insert(new_flow_k.to_string(), new_flow_blob.to_string());
                self.store
                    .insert(hmac_pending_k.to_string(), new_state_fp.to_string());
                0
            }
        }

        let prefix = "catbird:v2:upgrade_flow:";
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let hmac_pending_k = format!("catbird:v2:upgrade_pending:{}", fp_old);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);

        let new_state = "new_flow_state_xyz";
        let fp_new_state = fingerprint_id(&TEST_KEY, new_state);
        let new_flow_k = format!("{}{}", prefix, fp_new_state);

        let live_state = "live_state_123";
        let fp_live_state = fingerprint_id(&TEST_KEY, live_state);

        // Case 1: Live pending flow exists -> returns 1
        let mut sim = StartSim {
            store: std::collections::HashMap::new(),
        };
        sim.store
            .insert(hmac_pending_k.clone(), fp_live_state.clone());
        sim.store
            .insert(format!("{}{}", prefix, fp_live_state), "flow_blob".into());

        let res1 = sim.start(
            &hmac_pending_k,
            &new_flow_k,
            &ret_k_hashed,
            &fp_new_state,
            "new_blob",
            prefix,
        );
        assert_eq!(res1, 1);

        // Case 2: Retired session -> returns 2
        let mut sim2 = StartSim {
            store: std::collections::HashMap::new(),
        };
        sim2.store.insert(ret_k_hashed.clone(), "winner_fp".into());
        let res2 = sim2.start(
            &hmac_pending_k,
            &new_flow_k,
            &ret_k_hashed,
            &fp_new_state,
            "new_blob",
            prefix,
        );
        assert_eq!(res2, 2);

        // Case 3: Clean state -> claims flow and records pending pointer
        let mut sim3 = StartSim {
            store: std::collections::HashMap::new(),
        };
        let res3 = sim3.start(
            &hmac_pending_k,
            &new_flow_k,
            &ret_k_hashed,
            &fp_new_state,
            "new_blob",
            prefix,
        );
        assert_eq!(res3, 0);
        assert_eq!(
            sim3.store.get(&hmac_pending_k).map(|s| s.as_str()),
            Some(fp_new_state.as_str())
        );
        assert_eq!(
            sim3.store.get(&new_flow_k).map(|s| s.as_str()),
            Some("new_blob")
        );
    }

    #[test]
    fn test_validate_additional_scopes() {
        let valid = vec![
            "identity:handle".to_string(),
            "account:email?action=manage".to_string(),
        ];
        assert!(validate_additional_scopes(&valid).is_ok());

        let empty: Vec<String> = vec![];
        assert!(matches!(
            validate_additional_scopes(&empty),
            Err(UpgradeError::EmptyAdditionalScopes)
        ));

        let disallowed = vec!["admin:delete".to_string()];
        assert!(matches!(
            validate_additional_scopes(&disallowed),
            Err(UpgradeError::DisallowedScope(_))
        ));

        let injected = vec!["identity:handle\r\nSET bad 1".to_string()];
        assert!(matches!(
            validate_additional_scopes(&injected),
            Err(UpgradeError::DisallowedScope(_))
        ));
    }

    #[test]
    fn test_browser_nonce_validation() {
        assert!(is_valid_browser_nonce(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1"
        ));
        assert!(!is_valid_browser_nonce("short"));
        assert!(!is_valid_browser_nonce(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1234"
        )); // 44 chars
        assert!(!is_valid_browser_nonce(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP!"
        )); // invalid char
    }

    #[test]
    fn test_generate_exchange_code_format() {
        let code = generate_exchange_code();
        assert_eq!(code.len(), 43);
        assert!(is_valid_browser_nonce(&code));
    }

    #[test]
    fn test_refresh_between_start_and_commit_conflict() {
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let flow_state = "upg_state_refresh_conflict";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);

        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let new_sess_k = format!("catbird:v2:session:{}_{}", did, fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:{}_{}", did, fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        // Step 1: Start flow captures initial encrypted old session blob v1
        let old_blob_v1 = "initial_sealed_old_session_blob_v1";
        sim.store
            .insert(old_sess_k_hashed.clone(), old_blob_v1.into());
        sim.store.insert(old_idx_k_hashed.clone(), did.into());

        // Candidate staged with expected_old_session_blob = old_blob_v1
        sim.store
            .insert(cand_k.clone(), "staged_candidate_session_blob".into());
        sim.store
            .insert(pending_k_hashed.clone(), flow_state.into());

        // Step 2: Between start and commit, an access token refresh updates the old session in Redis to v2
        let old_blob_v2 = "refreshed_sealed_old_session_blob_v2";
        sim.store
            .insert(old_sess_k_hashed.clone(), old_blob_v2.into());

        let sealed_receipt = seal_strict(&TEST_KEY, r#"{"status":"committed"}"#).unwrap();

        // Step 3: Commit executes with exact CAS expecting v1
        let (status, resp) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_upgraded_session_blob",
            &sealed_receipt,
            flow_state,
            old_blob_v1, // Expects v1 from start
        );

        // Step 4: CAS mismatch must strictly reject commit with status 4 conflict
        assert_eq!(status, 4);
        assert_eq!(resp, "old_session_conflict");

        // Candidate was not promoted to active session
        assert!(!sim.store.contains_key(&new_sess_k));
        // Old refreshed session remains active and untouched
        assert_eq!(
            sim.store.get(&old_sess_k_hashed).map(|s| s.as_str()),
            Some(old_blob_v2)
        );
        // Tombstone was not set
        assert!(!sim.store.contains_key(&ret_k_hashed));
    }

    #[test]
    fn test_steady_state_command_shapes_avoid_raw_keys() {
        let prefix = "catbird:v2:";
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let exchange_code = "sample_exchange_code_43_chars_base64url_xxx";
        let browser_nonce = "sample_browser_nonce_43_chars_base64url_yyy";
        let state = "sample_raw_oauth_state_43_chars_base64url_zzz";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);
        let fp_code = fingerprint_id(&TEST_KEY, exchange_code);
        let fp_nonce = fingerprint_id(&TEST_KEY, browser_nonce);
        let fp_state = fingerprint_id(&TEST_KEY, state);

        // 1. Flow key shape
        let steady_flow_key = format!("{}upgrade_flow:{}", prefix, fp_state);
        assert!(!steady_flow_key.contains(state));
        assert!(steady_flow_key.contains(&fp_state));

        // 2. Exchange key shape
        let steady_ex_key = format!(
            "{}upgrade_exchange:{}:{}:{}",
            prefix, fp_old, fp_code, fp_nonce
        );
        assert!(!steady_ex_key.contains(old_session_id));
        assert!(!steady_ex_key.contains(exchange_code));
        assert!(!steady_ex_key.contains(browser_nonce));
        assert!(steady_ex_key.contains(&fp_old));
        assert!(steady_ex_key.contains(&fp_code));
        assert!(steady_ex_key.contains(&fp_nonce));

        // 3. Receipt key shape
        let steady_receipt_key = format!("{}upgrade_receipt:{}", prefix, fp_cand);
        assert!(!steady_receipt_key.contains(candidate_id));
        assert!(steady_receipt_key.contains(&fp_cand));

        // 4. Candidate key shape
        let steady_cand_key = format!("{}upgrade_candidate:{}", prefix, fp_cand);
        assert!(!steady_cand_key.contains(candidate_id));
        assert!(steady_cand_key.contains(&fp_cand));

        // 5. Pending key shape
        let steady_pending_key = format!("{}upgrade_pending:{}", prefix, fp_old);
        assert!(!steady_pending_key.contains(old_session_id));
        assert!(steady_pending_key.contains(&fp_old));

        // 6. Retired key shape
        let steady_retired_key = format!("{}upgrade_retired:{}", prefix, fp_old);
        assert!(!steady_retired_key.contains(old_session_id));
        assert!(steady_retired_key.contains(&fp_old));

        // Centralized 90-day tombstone TTL verification
        assert_eq!(RETIRED_TOMBSTONE_TTL_SECONDS, 86400 * 90);
    }

    #[test]
    fn test_concurrent_identical_commit_both_receive_success_and_no_winner_secret() {
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let competing_candidate_id = "7ca7b810-9dad-11d1-80b4-00c04fd430c9";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let flow_state = "upg_state_concurrent";

        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let fp_cand = fingerprint_id(&TEST_KEY, candidate_id);
        let fp_competing = fingerprint_id(&TEST_KEY, competing_candidate_id);

        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let new_sess_k = format!("catbird:v2:session:{}_{}", did, fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:{}_{}", did, fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        let old_blob = "sealed_old_session_blob";
        let candidate_blob = "sealed_candidate_blob";
        let receipt_json = format!(
            r#"{{"status":"committed","candidate_session_id":"{}","old_session_id":"{}","did":"{}","granted_scopes":["identity:handle"],"committed_at":1700000000}}"#,
            candidate_id, old_session_id, did
        );
        let sealed_receipt = seal_strict(&TEST_KEY, &receipt_json).unwrap();

        // 1. Initial Redis state: candidate staged, old session active
        sim.store.insert(cand_k.clone(), candidate_blob.into());
        sim.store.insert(old_sess_k_hashed.clone(), old_blob.into());
        sim.store.insert(old_idx_k_hashed.clone(), did.into());
        sim.store
            .insert(pending_k_hashed.clone(), flow_state.into());

        // Step A: Caller 1 and Caller 2 check receipt initially -> neither sees a receipt
        assert!(!sim.store.contains_key(&receipt_k));

        // Step B: Caller 1 fetches candidate successfully
        let caller1_cand = sim.store.get(&cand_k).cloned();
        assert_eq!(caller1_cand, Some(candidate_blob.into()));

        // Step C: Caller 1 performs commit via Lua script -> succeeds
        let (status1, resp1) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            did,
            "new_sealed_session",
            &sealed_receipt,
            flow_state,
            old_blob,
        );
        assert_eq!(status1, 0);
        assert_eq!(resp1, sealed_receipt);

        // Step D: Caller 2 (which missed initial receipt check) now attempts candidate fetch:
        // Candidate key was deleted by Caller 1's commit!
        let caller2_cand_fetch = sim.store.get(&cand_k);
        assert!(caller2_cand_fetch.is_none());

        // Step E: Caller 2 performs receipt fetch:
        // Finds the receipt committed by Caller 1
        let caller2_receipt_fetch = sim.store.get(&receipt_k);
        assert!(caller2_receipt_fetch.is_some());
        let caller2_resp = caller2_receipt_fetch.unwrap().clone();
        assert_eq!(caller2_resp, sealed_receipt);

        // Both Caller 1 and Caller 2 decrypt and obtain identical committed receipts
        let r1_json = open_strict(&TEST_KEY, &resp1).unwrap();
        let r2_json = open_strict(&TEST_KEY, &caller2_resp).unwrap();
        assert_eq!(r1_json, r2_json);
        assert!(r1_json.contains(r#""status":"committed""#));

        // Step F: Verify competing candidate (Caller 3 with different candidate ID) running commit is rejected
        let cand_k_competing = format!("catbird:v2:upgrade_candidate:{}", fp_competing);
        let receipt_k_competing = format!("catbird:v2:upgrade_receipt:{}", fp_competing);
        let new_sess_k_competing = format!("catbird:v2:session:{}_{}", did, fp_competing);
        let new_idx_k_competing = format!("catbird:v2:session_index:{}", fp_competing);

        sim.store
            .insert(cand_k_competing.clone(), "competing_cand_blob".into());

        let (status_competing, resp_competing) = sim.commit(
            &cand_k_competing,
            &receipt_k_competing,
            &ret_k_hashed,
            &new_sess_k_competing,
            &new_idx_k_competing,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_competing,
            did,
            "competing_sealed_session",
            "competing_receipt",
            flow_state,
            old_blob,
        );

        // Competing candidate is strictly rejected with conflict status 2
        assert_eq!(status_competing, 2);
        // And response is generic "conflict" string - no winner candidate ID or secret is leaked!
        assert_eq!(resp_competing, "conflict");
        assert!(!resp_competing.contains(candidate_id));
        assert!(!resp_competing.contains(&fp_cand));

        // Verify retirement tombstone uses centralized 90-day TTL constant
        assert_eq!(RETIRED_TOMBSTONE_TTL_SECONDS, 86400 * 90);
    }

    #[test]
    fn test_legacy_record_without_expected_old_session_blob_rejected() {
        // Legacy UpgradeFlowState JSON missing expected_old_session_blob must fail deserialization
        let legacy_flow_json = r#"{
            "state": "upg_test_123",
            "old_session_id": "550e8400-e29b-41d4-a716-446655440000",
            "old_did": "did:plc:ragtjsm2j2vknq6z",
            "requested_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1",
            "created_at": 1700000000
        }"#;
        let res = serde_json::from_str::<UpgradeFlowState>(legacy_flow_json);
        assert!(
            res.is_err(),
            "Legacy flow missing expected_old_session_blob must be rejected"
        );

        // Legacy UpgradeFlowState with old_session_version alias must also fail deserialization
        let alias_flow_json = r#"{
            "state": "upg_test_123",
            "old_session_id": "550e8400-e29b-41d4-a716-446655440000",
            "old_did": "did:plc:ragtjsm2j2vknq6z",
            "requested_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1",
            "created_at": 1700000000,
            "old_session_version": "v1"
        }"#;
        let res_alias = serde_json::from_str::<UpgradeFlowState>(alias_flow_json);
        assert!(
            res_alias.is_err(),
            "Alias old_session_version must not deserialize"
        );

        // Legacy StagedCandidateSession missing expected_old_session_blob must fail deserialization
        let legacy_cand_json = r#"{
            "candidate_session_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "old_session_id": "550e8400-e29b-41d4-a716-446655440000",
            "did": "did:plc:ragtjsm2j2vknq6z",
            "flow_state": "flow_state_fp",
            "granted_scopes": ["identity:handle"],
            "session_data_json": "{}",
            "created_at": 1700000000
        }"#;
        let res_cand = serde_json::from_str::<StagedCandidateSession>(legacy_cand_json);
        assert!(
            res_cand.is_err(),
            "Legacy candidate missing expected_old_session_blob must be rejected"
        );

        // Commit simulation strictly rejects empty expected_old_session_blob
        let mut sim = CommitSim {
            store: std::collections::HashMap::new(),
        };
        let fp_old = fingerprint_id(&TEST_KEY, "550e8400-e29b-41d4-a716-446655440000");
        let fp_cand = fingerprint_id(&TEST_KEY, "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
        let cand_k = format!("catbird:v2:upgrade_candidate:{}", fp_cand);
        let receipt_k = format!("catbird:v2:upgrade_receipt:{}", fp_cand);
        let ret_k_hashed = format!("catbird:v2:upgrade_retired:{}", fp_old);
        let new_sess_k = format!("catbird:v2:session:did:plc:123_{}", fp_cand);
        let new_idx_k = format!("catbird:v2:session_index:{}", fp_cand);
        let old_sess_k_hashed = format!("catbird:v2:session:did:plc:123_{}", fp_old);
        let old_idx_k_hashed = format!("catbird:v2:session_index:{}", fp_old);
        let pending_k_hashed = format!("catbird:v2:upgrade_pending:{}", fp_old);

        sim.store.insert(cand_k.clone(), "candidate_blob".into());
        sim.store
            .insert(old_sess_k_hashed.clone(), "sealed_old_blob".into());
        sim.store
            .insert(old_idx_k_hashed.clone(), "did:plc:123".into());

        let (status, resp) = sim.commit(
            &cand_k,
            &receipt_k,
            &ret_k_hashed,
            &new_sess_k,
            &new_idx_k,
            &old_sess_k_hashed,
            &old_idx_k_hashed,
            &pending_k_hashed,
            &fp_cand,
            "did:plc:123",
            "new_encrypted_blob",
            "sealed_receipt",
            "flow_state",
            "", // empty expected_old_blob
        );
        assert_eq!(status, 4);
        assert_eq!(resp, "old_session_conflict");
    }

    #[test]
    fn test_stale_cleanup_race_prevention() {
        struct CadSim {
            store: std::collections::HashMap<String, String>,
        }
        impl CadSim {
            fn cad(&mut self, key: &str, expected_val: &str) -> i32 {
                if self.store.get(key).map(|s| s.as_str()) == Some(expected_val) {
                    self.store.remove(key);
                    1
                } else {
                    0
                }
            }
        }

        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let fp_old = fingerprint_id(&TEST_KEY, old_session_id);
        let pending_k = format!("catbird:v2:upgrade_pending:{}", fp_old);

        let state1 = "state_flow_1";
        let fp_state1 = fingerprint_id(&TEST_KEY, state1);
        let state2 = "state_flow_2";
        let fp_state2 = fingerprint_id(&TEST_KEY, state2);

        let mut sim = CadSim {
            store: std::collections::HashMap::new(),
        };

        // Flow 1 was started, pending pointer set to fp_state1
        sim.store.insert(pending_k.clone(), fp_state1.clone());

        // Concurrently, Flow 2 starts and overwrites pending pointer with fp_state2
        sim.store.insert(pending_k.clone(), fp_state2.clone());

        // A stale cleanup for Flow 1 (which checked its expired flow_k and attempts CAD with fp_state1)
        let deleted = sim.cad(&pending_k, &fp_state1);
        assert_eq!(
            deleted, 0,
            "Stale cleanup must NOT delete newer pending pointer"
        );

        // Newer pointer fp_state2 remains intact in pending_k
        assert_eq!(
            sim.store.get(&pending_k).map(|s| s.as_str()),
            Some(fp_state2.as_str())
        );

        // Cleanup with matching fp_state2 succeeds
        let deleted2 = sim.cad(&pending_k, &fp_state2);
        assert_eq!(deleted2, 1, "Matching CAD must delete the pointer");
        assert!(!sim.store.contains_key(&pending_k));
    }

    #[test]
    fn test_no_raw_state_in_flow_keys_and_staged_candidate() {
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let candidate_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let did = "did:plc:ragtjsm2j2vknq6z";
        let raw_state = "upg_test_raw_oauth_state_1234567890";
        let fp_state = fingerprint_id(&TEST_KEY, raw_state);

        // StagedCandidateSession.flow_state must store the HMAC fingerprint of state, not raw state
        let staged = StagedCandidateSession {
            version: 3,
            candidate_session_id: candidate_id.to_string(),
            old_session_id: old_session_id.to_string(),
            did: did.to_string(),
            flow_state: fp_state.clone(),
            granted_scopes: vec!["identity:handle".to_string()],
            session_data_json: "{}".to_string(),
            created_at: 1700000000,
            expected_old_session_blob: "sealed_old_blob".to_string(),
            oauth_profile: "catbird".to_string(),
        };

        assert_eq!(staged.flow_state, fp_state);
        assert_ne!(staged.flow_state, raw_state);
        assert!(!staged.flow_state.contains(raw_state));
    }
    #[test]
    fn test_no_raw_session_bearer_in_envelope_lineage_metadata() {
        let old_session_id = "550e8400-e29b-41d4-a716-446655440000";
        let old_did = "did:plc:ragtjsm2j2vknq6z";
        let state = "oauth_upgrade_state_12345";
        let flow_key = format!(
            "catbird:v2:upgrade_flow:{}",
            fingerprint_id(&TEST_KEY, state)
        );
        let lineage_fp = fingerprint_id(&TEST_KEY, old_session_id);

        // Construct envelope metadata as OAuthUpgradeService does
        let meta =
            EnvelopeMetadata::new("upgrade_flow", &flow_key, Some(old_did), Some(&lineage_fp));

        let flow_state = UpgradeFlowState {
            state: state.to_string(),
            old_session_id: old_session_id.to_string(),
            old_did: old_did.to_string(),
            requested_scopes: vec!["identity:handle".to_string()],
            browser_nonce: "test_nonce".to_string(),
            created_at: 1700000000,
            expected_old_session_blob: "old_blob".to_string(),
            oauth_profile: "catbird".to_string(),
            redirect_to: DEFAULT_UPGRADE_CALLBACK_URL.to_string(),
            canonical_origin: DEFAULT_UPGRADE_CANONICAL_ORIGIN.to_string(),
        };
        let flow_json = serde_json::to_string(&flow_state).unwrap();
        let sealed = seal_v2_with_metadata(&TEST_KEY, &flow_json, &meta).unwrap();

        // Inspect clear v2 header
        let rest = &sealed[V2_PREFIX.len()..];
        let (header_b64, _) = rest.split_once(':').unwrap();
        let header_bytes = base64::engine::general_purpose::STANDARD
            .decode(header_b64)
            .unwrap();
        let header_str = String::from_utf8(header_bytes).unwrap();

        // The clear header must NEVER contain the raw session ID bearer UUID
        assert!(
            !header_str.contains(old_session_id),
            "Clear envelope metadata header must not leak raw session ID bearer"
        );
        // The clear header MUST contain the HMAC fingerprint
        assert!(
            header_str.contains(&lineage_fp),
            "Clear envelope metadata header must contain HMAC-SHA256 fingerprint"
        );

        // Decrypt and verify inner lineage comparison
        let (decrypted_json, decrypted_meta, _) =
            open_v2_with_metadata(&TEST_KEY, &sealed, "upgrade_flow", &flow_key).unwrap();
        let decrypted_flow: UpgradeFlowState = serde_json::from_str(&decrypted_json).unwrap();
        assert_eq!(decrypted_flow.old_session_id, old_session_id);
        let computed_lineage_fp = fingerprint_id(&TEST_KEY, &decrypted_flow.old_session_id);
        assert_eq!(
            decrypted_meta.lineage.as_deref(),
            Some(computed_lineage_fp.as_str())
        );
    }

    #[test]
    fn test_inflight_upgrade_flow_state_defaults_redirect_and_origin() {
        let inflight_json = r#"{
            "state": "upg_inflight_123",
            "old_session_id": "550e8400-e29b-41d4-a716-446655440000",
            "old_did": "did:plc:ragtjsm2j2vknq6z",
            "requested_scopes": ["atproto", "identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1",
            "created_at": 1700000000,
            "expected_old_session_blob": "sealed_old_blob",
            "oauth_profile": "catbird"
        }"#;
        let flow: UpgradeFlowState =
            serde_json::from_str(inflight_json).expect("in-flight flow should deserialize");
        assert_eq!(flow.redirect_to, DEFAULT_UPGRADE_CALLBACK_URL);
        assert_eq!(flow.canonical_origin, DEFAULT_UPGRADE_CANONICAL_ORIGIN);
    }
}

#[cfg(test)]
mod disposable_fence_tests {
    use super::*;
    use crate::services::petrel_storage::DpopClientData;
    use crate::services::petrel_storage::{OAuthTokenType, TokenSet};
    use std::collections::BTreeSet;

    const KEY: [u8; 32] = [0x24; 32];
    const DID: &str = "did:plc:syntheticupgrade";

    struct Fixture {
        service: OAuthUpgradeService,
        keys: BTreeSet<String>,
    }
    impl Fixture {
        async fn new() -> Self {
            assert_eq!(std::env::var("LITE_PUSH_DISPOSABLE").as_deref(), Ok("1"));
            let address = std::env::var("TASK7_ACCOUNT_CLEANUP_FIXTURE_REDIS_URL")
                .expect("explicit task7 disposable Redis URL");
            let url = url::Url::parse(&address).unwrap();
            assert_eq!(url.scheme(), "redis");
            assert_eq!(url.host_str(), Some("127.0.0.1"));
            assert_ne!(url.port().expect("explicit fixture port"), 6379);
            let connection =
                redis::aio::ConnectionManager::new(redis::Client::open(address).unwrap())
                    .await
                    .unwrap();
            Self {
                service: OAuthUpgradeService::new(
                    connection,
                    format!("task7:v2:upgrade_fixture_{}:", Uuid::new_v4().simple()),
                    600,
                    KEY,
                    None,
                ),
                keys: BTreeSet::new(),
            }
        }
        fn fence(&self) -> String {
            format!("{}account_erasure:{DID}", self.service.key_prefix)
        }
        async fn put(&mut self, key: &str, value: &str) {
            redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("EX")
                .arg(600)
                .query_async::<_, ()>(&mut self.service.redis.clone())
                .await
                .unwrap();
            self.keys.insert(key.to_owned());
        }
        async fn absent(&self, keys: &[String]) {
            let count: usize = redis::cmd("EXISTS")
                .arg(keys)
                .query_async(&mut self.service.redis.clone())
                .await
                .unwrap();
            assert_eq!(count, 0, "a fenced operation wrote state");
        }
        async fn finish(self) {
            let keys: Vec<_> = self.keys.into_iter().collect();
            if !keys.is_empty() {
                redis::cmd("DEL")
                    .arg(keys)
                    .query_async::<_, usize>(&mut self.service.redis.clone())
                    .await
                    .unwrap();
            }
        }
        async fn seed_candidate(&mut self, old: &str, candidate: &str) {
            let old_key = self.service.session_key(DID, old);
            let old_index = self.service.session_index_key(old);
            self.put(&old_key, "synthetic-old-session-cas").await;
            self.put(&old_index, DID).await;
            let staged = StagedCandidateSession {
                version: 3,
                candidate_session_id: candidate.into(),
                old_session_id: old.into(),
                did: DID.into(),
                flow_state: self.service.fingerprint("synthetic-flow"),
                granted_scopes: vec!["atproto".into()],
                session_data_json: serde_json::to_string(&grant(candidate)).unwrap(),
                created_at: current_timestamp_secs(),
                expected_old_session_blob: "synthetic-old-session-cas".into(),
                oauth_profile: crate::services::redis_auth_store::default_oauth_profile(),
            };
            let candidate_key = self.service.candidate_key(candidate);
            let sealed = seal_v2_with_metadata(
                &KEY,
                &serde_json::to_string(&staged).unwrap(),
                &EnvelopeMetadata::new(
                    "upgrade_candidate",
                    &candidate_key,
                    Some(DID),
                    Some(&self.service.fingerprint(old)),
                ),
            )
            .unwrap();
            self.put(&candidate_key, &sealed).await;
            for key in [
                self.service.receipt_key(candidate),
                self.service.retired_key(old),
                self.service.retired_key(candidate),
                self.service.session_key(DID, candidate),
                self.service.session_index_key(candidate),
                self.service.session_fp_index_key(candidate),
                self.service.session_fp_index_key(old),
                self.service.did_index_key(DID),
                self.service.pending_upgrade_key(old),
                self.fence(),
            ] {
                self.keys.insert(key);
            }
        }
    }

    fn grant(bearer: &str) -> ClientSessionData {
        let did = petrel_core::Did::parse(DID.to_string()).unwrap();
        let dpop_key: jose_jwk::Key = serde_json::from_value(serde_json::json!({
            "kty":"EC", "crv":"P-256", "x":"f83OJ3D2xFMTbKEBaGizdGlIUKEWx5q15odEB00stfg",
            "y":"x_daaqundbgUvJV358vRBgULGnpH7aRFZZDYyEiNg2g", "d":"jpsQnnGQmL-YxOmH1UmOBHg10OJ45DBTWh0n52qxzMQ"
        })).unwrap();
        ClientSessionData {
            account_did: did.clone(),
            session_id: bearer.to_owned(),
            host_url: url::Url::parse("http://127.0.0.1:9").unwrap().to_owned(),
            authserver_url: "http://127.0.0.1:9".into(),
            authserver_token_endpoint: "".into(),
            authserver_revocation_endpoint: None,
            scopes: petrel_oauth_scopes::ScopeSet::parse("atproto").unwrap(),
            dpop_data: DpopClientData {
                dpop_key,
                dpop_authserver_nonce: "".into(),
                dpop_host_nonce: "".into(),
            },
            token_set: TokenSet {
                iss: "http://127.0.0.1:9".into(),
                sub: did,
                aud: "http://127.0.0.1:9".into(),
                scope: Some("atproto".into()),
                refresh_token: Some("synthetic-fixture-refresh".into()),
                access_token: "synthetic-fixture-access".into(),
                token_type: OAuthTokenType::DPoP,
                expires_at: None,
                member: None,
            },
            resolved_scopes: None,
            requested_scopes: None,
            handle: None,
            created_at: None,
        }
    }

    #[tokio::test]
    #[ignore = "requires explicit disposable Redis fixture"]
    async fn disposable_upgrade_start_and_stage_reject_logout_races() {
        let mut fixture = Fixture::new().await;
        let old = Uuid::new_v4().to_string();
        let candidate = Uuid::new_v4().to_string();
        let old_key = fixture.service.session_key(DID, &old);
        let retired = fixture.service.retired_key(&old);
        let fence = fixture.fence();
        let pending = fixture.service.pending_upgrade_key(&old);
        let flow = fixture.service.flow_key("synthetic-flow");
        let candidate_key = fixture.service.candidate_key(&candidate);
        let exchange = fixture.service.exchange_key(
            &old,
            "synthetic-code",
            "synthetic-nonce",
            DEFAULT_UPGRADE_CANONICAL_ORIGIN,
        );
        for key in [&retired, &fence, &pending, &flow, &candidate_key, &exchange] {
            fixture.keys.insert(key.clone());
        }
        fixture.put(&old_key, "captured-old").await;
        let captured: String = redis::cmd("GET")
            .arg(&old_key)
            .query_async(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        // Logout wins after the callback read, before the candidate write.
        redis::pipe()
            .atomic()
            .cmd("SET")
            .arg(&retired)
            .arg("logout")
            .arg("EX")
            .arg(600)
            .ignore()
            .cmd("DEL")
            .arg(&old_key)
            .ignore()
            .query_async::<_, ()>(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        let stage: i32 = redis::Script::new(LUA_STAGE_CANDIDATE_SCRIPT)
            .key(&retired)
            .key(&fence)
            .key(&old_key)
            .key(&candidate_key)
            .key(&exchange)
            .arg(&captured)
            .arg("candidate-secret")
            .arg(600)
            .arg("exchange-secret")
            .arg(300)
            .invoke_async(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        assert_eq!(stage, 1);
        fixture
            .absent(&[candidate_key.clone(), exchange.clone()])
            .await;
        let started: i32 = redis::Script::new(LUA_START_SCRIPT)
            .key(&pending)
            .key(&flow)
            .key(&retired)
            .key(&fence)
            .key(&old_key)
            .arg(fixture.service.fingerprint("synthetic-flow"))
            .arg("flow-secret")
            .arg(600)
            .arg(format!("{}upgrade_flow:", fixture.service.key_prefix))
            .arg(&captured)
            .invoke_async(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        assert_eq!(started, 2);
        fixture.absent(&[pending, flow]).await;
        // Even a replacement old-key value cannot validate the captured blob.
        redis::cmd("DEL")
            .arg(&retired)
            .query_async::<_, usize>(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        fixture.put(&old_key, "newer-blob").await;
        let changed: i32 = redis::Script::new(LUA_STAGE_CANDIDATE_SCRIPT)
            .key(&retired)
            .key(&fence)
            .key(&old_key)
            .key(&candidate_key)
            .key(&exchange)
            .arg(&captured)
            .arg("candidate-secret")
            .arg(600)
            .arg("exchange-secret")
            .arg(300)
            .invoke_async(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        assert_eq!(changed, 1);
        fixture.absent(&[candidate_key, exchange]).await;
        fixture.finish().await;
    }

    #[tokio::test]
    #[ignore = "requires explicit disposable Redis fixture"]
    async fn disposable_upgrade_commit_lua_rejects_erasure_fence() {
        let mut fixture = Fixture::new().await;
        let old = Uuid::new_v4().to_string();
        let candidate = Uuid::new_v4().to_string();
        fixture.seed_candidate(&old, &candidate).await;
        fixture
            .put(&fixture.fence(), "synthetic-cleanup-receipt")
            .await;
        assert!(matches!(
            fixture.service.commit_upgrade(&candidate).await,
            Err(UpgradeError::OldSessionInactive)
        ));
        fixture
            .absent(&[
                fixture.service.session_key(DID, &candidate),
                fixture.service.session_index_key(&candidate),
                fixture.service.receipt_key(&candidate),
            ])
            .await;
        let old_still_there: bool = redis::cmd("EXISTS")
            .arg(fixture.service.session_key(DID, &old))
            .query_async(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        assert!(
            old_still_there,
            "rejected commit must leave existing data unchanged"
        );
        fixture.finish().await;
    }

    #[tokio::test]
    #[ignore = "requires explicit disposable Redis fixture"]
    async fn disposable_upgrade_receipt_fast_path_checks_live_candidate() {
        let mut fixture = Fixture::new().await;
        let old = Uuid::new_v4().to_string();
        let candidate = Uuid::new_v4().to_string();
        fixture.seed_candidate(&old, &candidate).await;
        let first = fixture.service.commit_upgrade(&candidate).await.unwrap();
        let retry = fixture.service.commit_upgrade(&candidate).await.unwrap();
        assert_eq!(first, retry, "live candidate keeps legitimate idempotency");
        let fence = fixture.fence();
        fixture.put(&fence, "synthetic-cleanup-receipt").await;
        assert!(matches!(
            fixture.service.commit_upgrade(&candidate).await,
            Err(UpgradeError::OldSessionInactive)
        ));
        redis::cmd("DEL")
            .arg(&fence)
            .query_async::<_, usize>(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        let candidate_retired = fixture.service.retired_key(&candidate);
        fixture.put(&candidate_retired, "logout").await;
        assert!(matches!(
            fixture.service.get_receipt(&candidate).await,
            Err(UpgradeError::OldSessionInactive)
        ));
        assert!(matches!(
            fixture.service.commit_upgrade(&candidate).await,
            Err(UpgradeError::OldSessionInactive)
        ));
        // Removing the tombstone cannot make a missing candidate session active.
        redis::cmd("DEL")
            .arg(&candidate_retired)
            .arg(fixture.service.session_key(DID, &candidate))
            .query_async::<_, usize>(&mut fixture.service.redis.clone())
            .await
            .unwrap();
        assert!(matches!(
            fixture.service.commit_upgrade(&candidate).await,
            Err(UpgradeError::OldSessionInactive)
        ));
        fixture.finish().await;
    }
}

#[cfg(test)]
mod reference_space_default_tests {
    use super::*;

    const DID: &str = "did:plc:6u6rzv6fk3ga37kgs3tybgdk";
    const COLLECTIONS: &str =
        "collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch";

    fn requested() -> Scope {
        let raw = format!(
            "space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&{COLLECTIONS}&manage=create&manage=delete"
        );
        Scope::parse(&raw).expect("requested scope")
    }

    /// What the reference server (and Swan) writes back for `requested()`: the account DID
    /// as authority, and no `action` because the actions are the default set.
    fn server_written(did: &str) -> String {
        format!("space:blue.catbird.partridge.mailbox?authority={did}&{COLLECTIONS}&manage=create&manage=delete")
    }

    #[test]
    fn a_server_written_grant_without_action_carries_the_default_actions() {
        let granted = parse_server_scope(&server_written(DID)).expect("granted scope");
        assert!(space_scope_matches_lexicon_expansion(
            &requested(),
            &granted,
            DID
        ));
        assert!(registered_scope_covers_grant(&requested(), &granted, DID));
    }

    #[test]
    fn the_library_reading_alone_does_not_match() {
        // Pins the reason the helper exists: without it the grant reads as manage-only.
        let granted = Scope::parse(&server_written(DID)).expect("granted scope");
        assert!(!space_scope_matches_lexicon_expansion(
            &requested(),
            &granted,
            DID
        ));
    }

    #[test]
    fn a_grant_for_another_account_still_does_not_match() {
        let granted = parse_server_scope(&server_written("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"))
            .expect("granted scope");
        assert!(!space_scope_matches_lexicon_expansion(
            &requested(),
            &granted,
            DID
        ));
    }

    #[test]
    fn stated_actions_are_left_as_stated() {
        let raw = format!("space:blue.catbird.partridge.mailbox?action=read_self&authority={DID}&{COLLECTIONS}&manage=create");
        let granted = parse_server_scope(&raw).expect("granted scope");
        assert!(!space_scope_matches_lexicon_expansion(
            &requested(),
            &granted,
            DID
        ));
        assert_eq!(
            server_scope_spelling(&raw),
            Scope::parse(&raw)
                .unwrap()
                .to_string_normalized()
                .to_string()
        );
    }

    #[test]
    fn the_reported_spelling_writes_the_default_actions_out() {
        let spelling = server_scope_spelling(&server_written(DID));
        for action in [
            "action=create",
            "action=delete",
            "action=read",
            "action=update",
        ] {
            assert!(spelling.contains(action), "{spelling} lacks {action}");
        }
        assert!(spelling.contains(&format!("authority={DID}")));
        assert!(spelling.contains("manage=create&manage=delete"));
        // Idempotent, and scopes outside the family are untouched.
        assert_eq!(server_scope_spelling(&spelling), spelling);
        assert_eq!(
            server_scope_spelling("transition:generic"),
            "transition:generic"
        );
        assert_eq!(server_scope_spelling("not a scope"), "not a scope");
    }
}

#[cfg(test)]
mod granular_permission_set_upgrade_tests {
    use super::*;

    const DID: &str = "did:plc:6u6rzv6fk3ga37kgs3tybgdk";
    const APP_INCLUDE: &str =
        "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview";
    const CHAT_INCLUDE: &str =
        "include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat";

    fn expanded_bsky_app_scopes_split() -> Vec<String> {
        let mut scopes = Vec::new();
        for method in BSKY_AUTH_FULL_APP_CORE_RPC_METHODS {
            scopes.push(format!(
                "rpc:{method}?aud=did:web:api.bsky.app%23bsky_appview"
            ));
        }
        // Include an extra non-anchor app.bsky.* method (simulating future additions to the set).
        scopes.push(
            "rpc:app.bsky.draft.getDrafts?aud=did:web:api.bsky.app%23bsky_appview".to_string(),
        );
        for col in BSKY_AUTH_FULL_APP_CORE_REPO_COLLECTIONS {
            scopes.push(format!(
                "repo:{col}?action=create&action=update&action=delete"
            ));
        }
        scopes.push("repo:app.bsky.graph.verification".to_string());
        scopes
    }

    fn expanded_bsky_chat_scopes_combined() -> Vec<String> {
        vec![
            "rpc?aud=did:web:api.bsky.chat%23bsky_chat&lxm=chat.bsky.convo.getLog&lxm=chat.bsky.convo.getMessages&lxm=chat.bsky.convo.listConvos&lxm=chat.bsky.convo.sendMessage&lxm=chat.bsky.group.createGroup".to_string(),
            "repo:chat.bsky.actor.declaration".to_string(),
        ]
    }

    fn parse_all(raw: &[String]) -> Vec<Scope> {
        raw.iter()
            .map(|s| parse_server_scope(s).unwrap_or_else(|| panic!("invalid scope: {s}")))
            .collect()
    }

    #[test]
    fn upgrade_preserves_include_sets_when_token_is_verbatim() {
        let remembered = crate::config::granular_initial_scopes();
        let current = remembered.clone();
        let max_scopes = crate::config::default_max_scopes();
        let additional = vec![
            crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];

        let planned = plan_upgrade_requested_scopes(
            &current,
            Some(&remembered),
            &max_scopes,
            &additional,
            DID,
        )
        .expect("plan upgrade");

        assert!(planned.contains(&APP_INCLUDE.to_string()));
        assert!(planned.contains(&CHAT_INCLUDE.to_string()));
        assert!(planned.contains(&crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()));
        assert!(
            planned.contains(&crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string())
        );

        // Verbatim callback grants pass coverage check
        let parsed_req: Vec<Scope> = planned.iter().map(|s| Scope::parse(s).unwrap()).collect();
        let parsed_granted = parse_all(&planned);
        verify_upgrade_scope_coverage(&parsed_req, &parsed_granted, DID)
            .expect("verbatim include grants must pass coverage");
    }

    /// Clean-slate Partridge mailbox scope must include `inviteLinkSecret`; a narrower grant
    /// omitting `inviteLinkSecret` or using retired `blue.catbird.labyrinth.*` never satisfies it.
    #[test]
    fn partridge_mailbox_scope_upgrades_cleanly_and_rejects_narrower_grants() {
        const MAILBOX: &str = crate::models::oauth_upgrade::PARTRIDGE_MAILBOX_SPACE_SCOPE;
        let without_invite_links =
            MAILBOX.replace("&collection=blue.catbird.partridge.inviteLinkSecret", "");
        let max_scopes = crate::config::default_max_scopes();
        let base = crate::config::default_initial_scopes();

        for held in [&[][..], &[MAILBOX][..]] {
            let mut current = base.clone();
            current.extend(held.iter().map(|s| s.to_string()));
            let planned = plan_upgrade_requested_scopes(
                &current,
                Some(&current),
                &max_scopes,
                &[MAILBOX.to_string()],
                DID,
            )
            .unwrap_or_else(|e| panic!("plan held={held:?}: {e:?}"));

            assert_eq!(
                planned.iter().filter(|s| s.as_str() == MAILBOX).count(),
                1,
                "held={held:?} planned={planned:?}"
            );

            let parsed_req: Vec<Scope> = planned.iter().map(|s| Scope::parse(s).unwrap()).collect();
            verify_upgrade_scope_coverage(&parsed_req, &parse_all(&planned), DID)
                .unwrap_or_else(|e| panic!("verify held={held:?}: {e:?}"));
        }

        // A grant omitting `inviteLinkSecret` never satisfies the Partridge mailbox scope.
        let mut requested = base.clone();
        requested.push(MAILBOX.to_string());
        let mut granted = base.clone();
        granted.push(without_invite_links);
        let parsed_req: Vec<Scope> = requested.iter().map(|s| Scope::parse(s).unwrap()).collect();
        assert!(verify_upgrade_scope_coverage(&parsed_req, &parse_all(&granted), DID).is_err());
    }

    #[test]
    fn upgrade_preserves_include_sets_when_server_expands_into_concrete_scopes() {
        let remembered = crate::config::granular_initial_scopes();
        let max_scopes = crate::config::default_max_scopes();

        // Simulate a server that expanded both `include:` sets in the access token's `scope`.
        let mut expanded_current = vec![
            "atproto".to_string(),
            "blob:*/*".to_string(),
            "rpc:com.atproto.moderation.createReport?aud=*".to_string(),
            "rpc:app.bsky.video.getUploadLimits?aud=*".to_string(),
            "rpc:app.bsky.video.uploadVideo?aud=*".to_string(),
            "rpc:com.atproto.repo.uploadBlob?aud=*".to_string(),
            "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls".to_string(),
            "rpc:*?aud=did:web:circles.catbird.blue%23atproto_circles".to_string(),
            "rpc:*?aud=did:web:intel.catbird.blue%23catbird_intel".to_string(),
            "repo:blue.catbird.chat.declaration".to_string(),
        ];
        expanded_current.extend(expanded_bsky_app_scopes_split());
        expanded_current.extend(expanded_bsky_chat_scopes_combined());

        let additional = vec![crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()];
        let planned = plan_upgrade_requested_scopes(
            &expanded_current,
            Some(&remembered),
            &max_scopes,
            &additional,
            DID,
        )
        .expect("plan upgrade on expanded token");

        // Must re-request both `include:*` scopes verbatim and must NOT drop Bluesky access.
        assert!(planned.contains(&APP_INCLUDE.to_string()));
        assert!(planned.contains(&CHAT_INCLUDE.to_string()));
        assert!(planned.contains(&"rpc:app.bsky.video.getUploadLimits?aud=*".to_string()));
        assert!(planned.contains(&"rpc:app.bsky.video.uploadVideo?aud=*".to_string()));
        assert!(planned.contains(&crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()));
        // Expanded individual `app.bsky.feed.post` etc. should not be duplicated outside the set.
        assert!(!planned
            .iter()
            .any(|s| s.starts_with("repo:app.bsky.feed.post")));

        // Callback receives expanded grants again + the new Circle space scope -> must pass!
        let mut expanded_callback = expanded_current.clone();
        expanded_callback.push(crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string());
        let parsed_req: Vec<Scope> = planned.iter().map(|s| Scope::parse(s).unwrap()).collect();
        let parsed_granted = parse_all(&expanded_callback);
        verify_upgrade_scope_coverage(&parsed_req, &parsed_granted, DID)
            .expect("expanded include grants must pass coverage");
    }

    #[test]
    fn upgrade_callback_rejects_dropped_or_out_of_authority_expansions() {
        let planned = [
            "atproto".to_string(),
            APP_INCLUDE.to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];
        let parsed_req: Vec<Scope> = planned.iter().map(|s| Scope::parse(s).unwrap()).collect();

        // 1. Server dropped `include:app.bsky.authFullApp` entirely -> ScopeDowngrade
        let dropped = parse_all(&[
            "atproto".to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ]);
        assert!(matches!(
            verify_upgrade_scope_coverage(&parsed_req, &dropped, DID),
            Err(UpgradeError::ScopeDowngrade(_))
        ));

        // 2. Server granted expanded app RPC with wrong audience (`aud=*`) -> ScopeDowngrade
        let mut wrong_aud = vec![
            "atproto".to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];
        wrong_aud.extend(expanded_bsky_app_scopes_split());
        wrong_aud.push("rpc:app.bsky.feed.getTimeline?aud=*".to_string());
        assert!(matches!(
            verify_upgrade_scope_coverage(&parsed_req, &parse_all(&wrong_aud), DID),
            Err(UpgradeError::ScopeDowngrade(_))
        ));

        // 3. Server granted out-of-namespace scope (`com.atproto.*`) -> ScopeDowngrade
        let mut out_of_ns = vec![
            "atproto".to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];
        out_of_ns.extend(expanded_bsky_app_scopes_split());
        out_of_ns.push(
            "rpc:com.atproto.server.deleteAccount?aud=did:web:api.bsky.app%23bsky_appview"
                .to_string(),
        );
        assert!(matches!(
            verify_upgrade_scope_coverage(&parsed_req, &parse_all(&out_of_ns), DID),
            Err(UpgradeError::ScopeDowngrade(_))
        ));

        // 4. Server granted wildcard `rpc:*` masquerading as permission-set expansion -> ScopeDowngrade
        let mut wildcard_rpc = vec![
            "atproto".to_string(),
            crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string(),
        ];
        wildcard_rpc.extend(expanded_bsky_app_scopes_split());
        wildcard_rpc.push("rpc:*?aud=did:web:api.bsky.app%23bsky_appview".to_string());
        assert!(matches!(
            verify_upgrade_scope_coverage(&parsed_req, &parse_all(&wildcard_rpc), DID),
            Err(UpgradeError::ScopeDowngrade(_))
        ));
    }

    #[test]
    fn upgrade_does_not_escalate_remembered_scope_not_held_in_current_grant() {
        let remembered = vec![
            "atproto".to_string(),
            APP_INCLUDE.to_string(),
            "identity:handle".to_string(),
        ];
        // Current session only holds `atproto` + `APP_INCLUDE`, NOT `identity:handle`.
        let current = vec!["atproto".to_string(), APP_INCLUDE.to_string()];
        let max_scopes = crate::config::default_max_scopes();
        let additional = vec![crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string()];

        let planned = plan_upgrade_requested_scopes(
            &current,
            Some(&remembered),
            &max_scopes,
            &additional,
            DID,
        )
        .expect("plan upgrade");

        assert!(planned.contains(&APP_INCLUDE.to_string()));
        assert!(!planned.contains(&"identity:handle".to_string()));
        assert!(
            planned.contains(&crate::models::oauth_upgrade::WEB_TILE_MASL_REPO_SCOPE.to_string())
        );
    }

    #[test]
    fn legacy_session_upgrade_keeps_transition_scopes_under_granular_default() {
        // A session signed in before the granular default holds the legacy scopes and
        // remembers no requested scopes. Its upgrade must re-request them, or the
        // upgraded session would lose Bluesky access.
        let current = crate::config::legacy_initial_scopes();
        let max_scopes = crate::config::default_max_scopes();
        let additional = vec![crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()];

        let planned = plan_upgrade_requested_scopes(&current, None, &max_scopes, &additional, DID)
            .expect("plan upgrade");

        assert!(planned.contains(&"transition:generic".to_string()));
        assert!(planned.contains(&"transition:chat.bsky".to_string()));
        assert!(planned.contains(&crate::models::oauth_upgrade::CIRCLE_SPACE_SCOPE.to_string()));
    }

    #[test]
    fn granular_session_can_add_an_appview_preset() {
        let remembered = crate::config::granular_initial_scopes();
        let current = remembered.clone();
        let max_scopes = crate::config::default_max_scopes();
        let additional = vec![crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string()];
        validate_additional_scopes(&additional).expect("preset is allowlisted");

        let planned = plan_upgrade_requested_scopes(
            &current,
            Some(&remembered),
            &max_scopes,
            &additional,
            DID,
        )
        .expect("plan upgrade");

        assert!(planned.contains(&APP_INCLUDE.to_string()));
        assert!(planned.contains(&CHAT_INCLUDE.to_string()));
        assert!(planned.contains(&crate::models::oauth_upgrade::BLACKSKY_APPVIEW_SCOPE.to_string()));
        let requested = parse_all(&planned);
        verify_upgrade_scope_coverage(&requested, &requested, DID)
            .expect("verbatim grant covers the request");
    }
}
