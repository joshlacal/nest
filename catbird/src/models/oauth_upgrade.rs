//! Progressive OAuth upgrade wire DTOs and types
//!
//! Defines request/response models and status enums for the progressive OAuth
//! scope upgrade flow (`/auth/upgrade`, `/auth/upgrade/exchange`, `/auth/upgrade/commit`).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum number of additional scopes allowed in a single upgrade request
pub const MAX_ADDITIONAL_SCOPES: usize = 16;

/// Maximum length of an individual scope string.
/// Non-allowlisted scopes remain capped at 512 bytes; longer allowlisted parameterized `space:`
/// scopes (such as `PARTRIDGE_MAILBOX_SPACE_SCOPE`, ~582 chars) pass through via explicit
/// `ALLOWLISTED_UPGRADE_SCOPES` membership.
pub const MAX_SCOPE_LEN: usize = 512;

/// Circle Space scope, in normalized form (params sorted, defaults omitted).
/// Grants record read_self/create/update/delete on any collection in
/// `blue.catbird.circle` spaces under any authority, plus space
/// create/update/delete management. Requested just-in-time when the user
/// first creates or writes to a Circle.
pub const CIRCLE_SPACE_SCOPE: &str = "space:blue.catbird.circle?action=create&action=delete&action=read_self&action=update&authority=*&collection=*&manage=create&manage=delete&manage=update";

/// Encrypted Circle Space scope (`blue.catbird.circle.encrypted`), in normalized form.
pub const CIRCLE_ENCRYPTED_SPACE_SCOPE: &str = "space:blue.catbird.circle.encrypted?action=create&action=delete&action=read_self&action=update&authority=*&collection=*&manage=create&manage=delete&manage=update";

/// Wildcard blob upload/fetch scope required for encrypted media & Space avatars.
pub const BLOB_ALL_SCOPE: &str = "blob:*/*";

/// Repository write/read scope for Partridge `mailboxKeys` records.
pub const PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE: &str = "repo:blue.catbird.partridge.mailboxKeys";

/// Create-only repository scope for MLS `device` key-material records (`blue.catbird.chat.device`).
pub const MLS_CHAT_DEVICE_REPO_SCOPE: &str = "repo:blue.catbird.chat.device?action=create";

/// Create-only repository scope for signed MLS `deviceRevocation` tombstones (`blue.catbird.chat.deviceRevocation`, `B4`).
pub const MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE: &str =
    "repo:blue.catbird.chat.deviceRevocation?action=create";

/// Partridge personal mailbox Space scope: record read/create/update/delete on the exact
/// mailbox collections plus Space create/delete management (self authority).
pub const PARTRIDGE_MAILBOX_SPACE_SCOPE: &str = "space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.inviteLinkSecret&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.virtualDevice&manage=create&manage=delete";

/// Partridge conversation Space scope: record read/create/update/delete on the exact
/// conversation collections across any Space authority (`authority=*`).
pub const PARTRIDGE_CONVERSATION_SPACE_SCOPE: &str = "space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.mek";

/// Create-only repository scope for Web Tile (`ing.dasl.masl`) publishing.
pub const WEB_TILE_MASL_REPO_SCOPE: &str = "repo:ing.dasl.masl?action=create";

/// Bluesky app permissions for the Blacksky AppView, requested when a granular session
/// switches to that AppView preset (`include:` audiences must be a concrete `did#service`).
pub const BLACKSKY_APPVIEW_SCOPE: &str =
    "include:app.bsky.authFullApp?aud=did:web:api.blacksky.community%23bsky_appview";

/// Bluesky app permissions for the Eurosky AppView preset.
pub const EUROSKY_APPVIEW_SCOPE: &str =
    "include:app.bsky.authFullApp?aud=did:web:api.eurosky.network%23bsky_appview";

/// Atmosphere Groups (`org.atgrp`) participation permission set. Requested at sign-in, and
/// through `/auth/upgrade` for sessions older than that or whose server refused it.
pub const ATGRP_PARTICIPATE_SCOPE: &str = "include:org.atgrp.authParticipate";

/// Read-only Atmosphere Groups workspace Space scope (self `skey`, any authority).
pub const CHAT_WORKSPACE_SPACE_SCOPE: &str =
    "space:blue.catbird.chat.workspace?action=read&authority=*&skey=self";

/// Read-only Atmosphere Groups channels Space scope (any authority).
pub const CHAT_CHANNELS_SPACE_SCOPE: &str =
    "space:blue.catbird.chat.channels?action=read&authority=*";

/// Partridge v2 personal mailbox Space scope adding `blue.catbird.partridge.channelKeyring`
/// (legacy `PARTRIDGE_MAILBOX_SPACE_SCOPE` remains allowlisted for backwards compatibility).
pub const PARTRIDGE_MAILBOX_V2_SPACE_SCOPE: &str = "space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.channelKeyring&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.inviteLinkSecret&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.virtualDevice&manage=create&manage=delete";

/// Partridge v2 conversation Space scope adding `blue.catbird.partridge.eraLink`
/// (legacy `PARTRIDGE_CONVERSATION_SPACE_SCOPE` remains allowlisted for backwards compatibility).
pub const PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE: &str = "space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.eraLink&collection=blue.catbird.partridge.mek";

/// Minimum length of browser nonce
pub const MIN_BROWSER_NONCE_LEN: usize = 16;

/// Maximum length of browser nonce
pub const MAX_BROWSER_NONCE_LEN: usize = 256;

/// Maximum length of authorization code
pub const MAX_CODE_LEN: usize = 512;

/// Fixed server-side callback URL for progressive OAuth upgrade flows
pub const FIXED_UPGRADE_CALLBACK_URL: &str = "https://catbird.blue/oauth/permission-callback";

/// Supported allowlisted progressive upgrade scopes per binding contract
pub const ALLOWLISTED_UPGRADE_SCOPES: &[&str] = &[
    "identity:handle",
    "account:email?action=manage",
    "account:status?action=manage",
    CIRCLE_SPACE_SCOPE,
    CIRCLE_ENCRYPTED_SPACE_SCOPE,
    BLOB_ALL_SCOPE,
    PARTRIDGE_MAILBOX_KEYS_REPO_SCOPE,
    MLS_CHAT_DEVICE_REPO_SCOPE,
    MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE,
    PARTRIDGE_MAILBOX_SPACE_SCOPE,
    PARTRIDGE_CONVERSATION_SPACE_SCOPE,
    WEB_TILE_MASL_REPO_SCOPE,
    BLACKSKY_APPVIEW_SCOPE,
    EUROSKY_APPVIEW_SCOPE,
    ATGRP_PARTICIPATE_SCOPE,
    CHAT_WORKSPACE_SPACE_SCOPE,
    CHAT_CHANNELS_SPACE_SCOPE,
    PARTRIDGE_MAILBOX_V2_SPACE_SCOPE,
    PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE,
];

/// Request payload for initiating progressive OAuth upgrade (`POST /auth/upgrade`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeStartRequest {
    /// Additional scopes requested for upgrade (must be allowlisted).
    pub additional_scopes: Vec<String>,
    /// Cryptographically random browser challenge nonce.
    pub browser_nonce: String,
    /// Optional client callback URL to redirect to after upgrade consent.
    #[serde(default)]
    pub redirect_to: Option<String>,
}

impl UpgradeStartRequest {
    /// Check whether all requested additional scopes and browser nonce are structurally bounded.
    pub fn is_structurally_valid(&self) -> bool {
        if self.additional_scopes.is_empty() || self.additional_scopes.len() > MAX_ADDITIONAL_SCOPES
        {
            return false;
        }
        if self.browser_nonce.len() < MIN_BROWSER_NONCE_LEN
            || self.browser_nonce.len() > MAX_BROWSER_NONCE_LEN
        {
            return false;
        }
        self.additional_scopes.iter().all(|s| {
            !s.is_empty()
                && (s.len() <= MAX_SCOPE_LEN || ALLOWLISTED_UPGRADE_SCOPES.contains(&s.as_str()))
        })
    }

    /// Check if all requested additional scopes belong to the allowlisted scope set.
    pub fn has_only_allowlisted_scopes(&self) -> bool {
        self.additional_scopes
            .iter()
            .all(|scope| ALLOWLISTED_UPGRADE_SCOPES.contains(&scope.as_str()))
    }
}

/// Response payload from initiating progressive OAuth upgrade (`POST /auth/upgrade`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeStartResponse {
    /// Authorization URL to open in browser for user consent.
    pub authorization_url: String,
}

/// Request payload for exchanging authorization code for candidate session (`POST /auth/upgrade/exchange`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeExchangeRequest {
    /// One-time authorization code returned via browser callback redirect.
    pub code: String,
    /// Browser challenge nonce supplied at upgrade start.
    pub browser_nonce: String,
}

impl UpgradeExchangeRequest {
    /// Check whether code and browser nonce are structurally bounded.
    pub fn is_structurally_valid(&self) -> bool {
        if self.code.is_empty() || self.code.len() > MAX_CODE_LEN {
            return false;
        }
        if self.browser_nonce.len() < MIN_BROWSER_NONCE_LEN
            || self.browser_nonce.len() > MAX_BROWSER_NONCE_LEN
        {
            return false;
        }
        true
    }
}

/// Response payload for upgrade exchange (`POST /auth/upgrade/exchange`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeExchangeResponse {
    /// Candidate session UUID (inactive until commit).
    pub candidate_session_id: Uuid,
    /// Decentralized identifier of the upgrading account.
    pub did: String,
    /// Authoritative granted scopes returned by PDS/OAuth server.
    pub granted_scopes: Vec<String>,
}

/// Fixed status enum for upgrade commit operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UpgradeCommitStatus {
    Committed,
}

impl std::fmt::Display for UpgradeCommitStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Committed => write!(f, "committed"),
        }
    }
}

/// Response payload for upgrade commit (`POST /auth/upgrade/commit`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeCommitResponse {
    /// Fixed commit status (`committed`).
    pub status: UpgradeCommitStatus,
    /// Active session UUID (promoted from candidate session).
    pub session_id: Uuid,
    /// Decentralized identifier of the upgraded account.
    pub did: String,
    /// Authoritative granted scopes for the active session.
    pub granted_scopes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_start_request_serde_and_validation() {
        let json_str = r#"{
            "additional_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
        }"#;

        let req: UpgradeStartRequest =
            serde_json::from_str(json_str).expect("deserialize valid request");
        assert_eq!(req.additional_scopes, vec!["identity:handle"]);
        assert!(req.redirect_to.is_none());
        assert!(req.is_structurally_valid());
        assert!(req.has_only_allowlisted_scopes());

        // Optional redirect_to deserializes when present
        let with_redirect_json = r#"{
            "additional_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
            "redirect_to": "https://catmos.catbird.blue/oauth/callback"
        }"#;
        let req_with_redirect: UpgradeStartRequest =
            serde_json::from_str(with_redirect_json).expect("deserialize request with redirect_to");
        assert_eq!(
            req_with_redirect.redirect_to.as_deref(),
            Some("https://catmos.catbird.blue/oauth/callback")
        );

        // Explicit null redirect_to deserializes to None
        let with_null_redirect_json = r#"{
            "additional_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
            "redirect_to": null
        }"#;
        let req_null_redirect: UpgradeStartRequest = serde_json::from_str(with_null_redirect_json)
            .expect("deserialize request with null redirect_to");
        assert!(req_null_redirect.redirect_to.is_none());

        // Unknown fields rejected
        let invalid_json = r#"{
            "additional_scopes": ["identity:handle"],
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
            "extra_field": "disallowed"
        }"#;
        assert!(serde_json::from_str::<UpgradeStartRequest>(invalid_json).is_err());
    }

    #[test]
    fn upgrade_start_request_non_allowlisted_scope() {
        let req = UpgradeStartRequest {
            additional_scopes: vec!["admin:all".to_string()],
            browser_nonce: "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF".to_string(),
            redirect_to: None,
        };
        assert!(req.is_structurally_valid());
        assert!(!req.has_only_allowlisted_scopes());
    }

    #[test]
    fn upgrade_start_request_accepts_exact_partridge_space_scopes_only() {
        let nonce = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF".to_string();
        assert!(PARTRIDGE_MAILBOX_SPACE_SCOPE
            .contains("collection=blue.catbird.partridge.inviteLinkSecret"));
        let req = UpgradeStartRequest {
            additional_scopes: vec![
                PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
                PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
            ],
            browser_nonce: nonce.clone(),
            redirect_to: None,
        };
        assert!(req.is_structurally_valid());
        assert!(req.has_only_allowlisted_scopes());

        let without_invite_links = PARTRIDGE_MAILBOX_SPACE_SCOPE
            .replace("&collection=blue.catbird.partridge.inviteLinkSecret", "");
        let legacy_mailbox = PARTRIDGE_MAILBOX_SPACE_SCOPE.replace("partridge", "labyrinth");
        let legacy_conv = PARTRIDGE_CONVERSATION_SPACE_SCOPE.replace("partridge", "labyrinth");
        for retired in [
            without_invite_links.as_str(),
            legacy_mailbox.as_str(),
            legacy_conv.as_str(),
            "repo:blue.catbird.labyrinth.mailboxKeys",
            "space:blue.catbird.partridge.mailbox?manage=create&manage=delete",
            "space:blue.catbird.partridge.conversation?authority=*",
            "space:blue.catbird.labyrinth.mailbox?manage=create&manage=delete",
            "space:blue.catbird.labyrinth.conversation?authority=*",
        ] {
            let req = UpgradeStartRequest {
                additional_scopes: vec![retired.to_string()],
                browser_nonce: nonce.clone(),
                redirect_to: None,
            };
            assert!(!req.has_only_allowlisted_scopes(), "{retired}");
        }
    }

    #[test]
    fn upgrade_start_response_serde() {
        let resp = UpgradeStartResponse {
            authorization_url: "https://pds.example.com/oauth/authorize?par=123".to_string(),
        };
        let json_val = serde_json::to_value(&resp).expect("serialize");
        assert_eq!(
            json_val["authorization_url"],
            "https://pds.example.com/oauth/authorize?par=123"
        );
    }

    #[test]
    fn upgrade_exchange_request_serde() {
        let json_str = r#"{
            "code": "auth_code_12345",
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
        }"#;
        let req: UpgradeExchangeRequest =
            serde_json::from_str(json_str).expect("deserialize exchange request");
        assert_eq!(req.code, "auth_code_12345");
        assert!(req.is_structurally_valid());

        // Unknown fields rejected
        let invalid_json = r#"{
            "code": "auth_code_12345",
            "browser_nonce": "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF",
            "did": "did:plc:injected"
        }"#;
        assert!(serde_json::from_str::<UpgradeExchangeRequest>(invalid_json).is_err());
    }

    #[test]
    fn upgrade_exchange_response_serde() {
        let candidate_id = Uuid::new_v4();
        let resp = UpgradeExchangeResponse {
            candidate_session_id: candidate_id,
            did: "did:plc:testuser123".to_string(),
            granted_scopes: vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "identity:handle".to_string(),
            ],
        };

        let json_val = serde_json::to_value(&resp).expect("serialize exchange response");
        assert_eq!(json_val["candidate_session_id"], candidate_id.to_string());
        assert_eq!(json_val["did"], "did:plc:testuser123");
        assert_eq!(json_val["granted_scopes"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn upgrade_commit_status_serde() {
        let status = UpgradeCommitStatus::Committed;
        let json_val = serde_json::to_value(status).expect("serialize status");
        assert_eq!(json_val, "committed");
    }

    #[test]
    fn upgrade_commit_response_serde() {
        let session_id = Uuid::new_v4();
        let resp = UpgradeCommitResponse {
            status: UpgradeCommitStatus::Committed,
            session_id,
            did: "did:plc:testuser123".to_string(),
            granted_scopes: vec![
                "atproto".to_string(),
                "transition:generic".to_string(),
                "identity:handle".to_string(),
            ],
        };

        let json_val = serde_json::to_value(&resp).expect("serialize commit response");
        assert_eq!(json_val["status"], "committed");
        assert_eq!(json_val["session_id"], session_id.to_string());
        assert_eq!(json_val["did"], "did:plc:testuser123");
        assert_eq!(json_val["granted_scopes"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn max_scope_len_is_512_and_rejects_oversized_non_allowlisted_scopes() {
        assert_eq!(MAX_SCOPE_LEN, 512);
        let nonce = "a".repeat(43);

        let exact_512 = UpgradeStartRequest {
            additional_scopes: vec!["s".repeat(MAX_SCOPE_LEN)],
            browser_nonce: nonce.clone(),
            redirect_to: None,
        };
        assert!(exact_512.is_structurally_valid());

        let over_512 = UpgradeStartRequest {
            additional_scopes: vec!["s".repeat(MAX_SCOPE_LEN + 1)],
            browser_nonce: nonce.clone(),
            redirect_to: None,
        };
        assert!(!over_512.is_structurally_valid());

        assert!(PARTRIDGE_MAILBOX_SPACE_SCOPE.len() > MAX_SCOPE_LEN);
        let arbitrary_mailbox_len = UpgradeStartRequest {
            additional_scopes: vec!["s".repeat(PARTRIDGE_MAILBOX_SPACE_SCOPE.len())],
            browser_nonce: nonce.clone(),
            redirect_to: None,
        };
        assert!(!arbitrary_mailbox_len.is_structurally_valid());

        let allowlisted_mailbox = UpgradeStartRequest {
            additional_scopes: vec![
                PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
                CIRCLE_ENCRYPTED_SPACE_SCOPE.to_string(),
                MLS_CHAT_DEVICE_REPO_SCOPE.to_string(),
                MLS_CHAT_DEVICE_REVOCATION_REPO_SCOPE.to_string(),
            ],
            browser_nonce: nonce.clone(),
            redirect_to: None,
        };
        assert!(allowlisted_mailbox.is_structurally_valid());
        assert!(allowlisted_mailbox.has_only_allowlisted_scopes());

        for bare_retired in [
            "repo:blue.catbird.chat.device",
            "repo:blue.catbird.chat.deviceRevocation",
        ] {
            let bare_req = UpgradeStartRequest {
                additional_scopes: vec![bare_retired.to_string()],
                browser_nonce: nonce.clone(),
                redirect_to: None,
            };
            assert!(!bare_req.has_only_allowlisted_scopes(), "{bare_retired}");
        }
    }

    #[test]
    fn upgrade_start_request_accepts_atmosphere_groups_and_partridge_v2_scopes() {
        let nonce = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF".to_string();
        assert_eq!(PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.len(), 631);
        assert!(PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.len() > MAX_SCOPE_LEN);
        assert!(PARTRIDGE_MAILBOX_V2_SPACE_SCOPE
            .contains("collection=blue.catbird.partridge.channelKeyring"));
        assert!(PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE
            .contains("collection=blue.catbird.partridge.eraLink"));

        let req = UpgradeStartRequest {
            additional_scopes: vec![
                ATGRP_PARTICIPATE_SCOPE.to_string(),
                CHAT_WORKSPACE_SPACE_SCOPE.to_string(),
                CHAT_CHANNELS_SPACE_SCOPE.to_string(),
                PARTRIDGE_MAILBOX_V2_SPACE_SCOPE.to_string(),
                PARTRIDGE_CONVERSATION_V2_SPACE_SCOPE.to_string(),
                PARTRIDGE_MAILBOX_SPACE_SCOPE.to_string(),
                PARTRIDGE_CONVERSATION_SPACE_SCOPE.to_string(),
            ],
            browser_nonce: nonce,
            redirect_to: None,
        };
        assert!(req.is_structurally_valid());
        assert!(req.has_only_allowlisted_scopes());
    }
}
