//! Enforce Nest’s confidential client endpoint policy and choose per-request scopes.

use crate::services::gateway_scope::Scope;
use crate::services::petrel_oauth::OAuthStartError;
use crate::{config::GatewayOAuth, services::validate_pds_url};
use anyhow::{anyhow, Result};
use petrel_oauth_scopes::AtProtoScope;
use url::Url;

const BSKY_AUTH_FULL_APP_NSID: &str = "app.bsky.authFullApp";

/// Returns `true` when `scopes` is a granular sign-in scope list (i.e. it does NOT ask
/// for `transition:generic` and asks for at least one granular permission family).
pub fn is_granular_sign_in_scopes(scopes: &[Scope]) -> bool {
    let has_transition_generic = scopes
        .iter()
        .any(|s| matches!(s, Scope::Standard(AtProtoScope::TransitionGeneric)));
    if has_transition_generic {
        return false;
    }
    scopes.iter().any(|s| {
        matches!(
            s,
            Scope::Rpc(_)
                | Scope::Space(_)
                | Scope::Standard(
                    AtProtoScope::Include(_)
                        | AtProtoScope::Repo(_)
                        | AtProtoScope::Blob(_)
                        | AtProtoScope::Rpc(_)
                        | AtProtoScope::Space(_)
                )
        )
    })
}

fn is_bsky_app_include(scope: &Scope) -> bool {
    matches!(
        scope,
        Scope::Standard(AtProtoScope::Include(inc))
            if inc.parameters().single("nsid") == Some(BSKY_AUTH_FULL_APP_NSID)
    )
}

/// Returns `true` when a granular sign-in request asked for Bluesky app access
/// (`include:app.bsky.authFullApp?...`) without `transition:generic`.
pub fn requested_scopes_expect_app_access(scopes: &[Scope]) -> bool {
    is_granular_sign_in_scopes(scopes) && scopes.iter().any(is_bsky_app_include)
}

/// Returns `true` when a token's granted scopes provide Bluesky app access:
/// - `transition:generic`, OR
/// - verbatim `include:app.bsky.authFullApp?...` (with matching `aud` when specified), OR
/// - expanded concrete Bluesky app permissions (both non-video `app.bsky.*` RPC for the
///   expected audience or `*`, and `app.bsky.*` repo scopes).
///
/// Deliberately rejects tokens where an older PDS silently dropped `include:*` and kept
/// only `atproto` (or `atproto` plus non-app scopes like `blob:*/*` or `app.bsky.video.*`).
pub fn granted_scopes_have_app_access(granted: &[Scope]) -> bool {
    granted_scopes_have_app_access_for_aud(granted, None)
}

/// Checks that `granted` provides Bluesky app access matching the audience of the requested
/// `include:app.bsky.authFullApp?...` scope (if one was requested).
pub fn granted_scopes_satisfy_app_access(requested: &[Scope], granted: &[Scope]) -> bool {
    let expected_aud = requested.iter().find_map(|s| match s {
        Scope::Standard(AtProtoScope::Include(inc))
            if inc.parameters().single("nsid") == Some(BSKY_AUTH_FULL_APP_NSID) =>
        {
            inc.parameters().single("aud")
        }
        _ => None,
    });
    granted_scopes_have_app_access_for_aud(granted, expected_aud)
}

fn granted_scopes_have_app_access_for_aud(granted: &[Scope], expected_aud: Option<&str>) -> bool {
    if granted.iter().any(|s| match s {
        Scope::Standard(AtProtoScope::TransitionGeneric) => true,
        Scope::Standard(AtProtoScope::Include(inc))
            if inc.parameters().single("nsid") == Some(BSKY_AUTH_FULL_APP_NSID) =>
        {
            expected_aud.is_none_or(|aud| inc.parameters().single("aud") == Some(aud))
        }
        _ => false,
    }) {
        return true;
    }

    let has_app_rpc = granted.iter().any(|s| match s {
        Scope::Rpc(rpc) => {
            let aud_ok = expected_aud
                .is_none_or(|aud| rpc.audiences().contains(aud) || rpc.audiences().contains("*"));
            aud_ok
                && rpc
                    .methods()
                    .iter()
                    .any(|m| m.starts_with("app.bsky.") && !m.starts_with("app.bsky.video."))
        }
        _ => false,
    });
    let has_app_repo = granted.iter().any(|s| match s {
        Scope::Standard(AtProtoScope::Repo(repo)) => repo
            .parameters()
            .multiple("collection")
            .iter()
            .any(|c| c == "*" || c.starts_with("app.bsky.")),
        _ => false,
    });
    has_app_rpc && has_app_repo
}

/// Validates that an OAuth server's discovered endpoints are valid public HTTPS URLs
/// and strictly bound to the issuer's origin to prevent SSRF and proof exfiltration.
pub fn validate_oauth_server_endpoints(
    issuer: &str,
    auth_endpoint: &str,
    token_endpoint: &str,
    par_endpoint: Option<&str>,
    revocation_endpoint: Option<&str>,
) -> Result<()> {
    validate_pds_url(issuer).map_err(|e| anyhow!("Invalid OAuth issuer URL: {e}"))?;
    validate_pds_url(auth_endpoint)
        .map_err(|e| anyhow!("Invalid OAuth authorization endpoint: {e}"))?;
    validate_pds_url(token_endpoint).map_err(|e| anyhow!("Invalid OAuth token endpoint: {e}"))?;

    let issuer_url = Url::parse(issuer).map_err(|e| anyhow!("Failed to parse issuer URL: {e}"))?;
    let auth_url =
        Url::parse(auth_endpoint).map_err(|e| anyhow!("Failed to parse auth endpoint: {e}"))?;
    let token_url =
        Url::parse(token_endpoint).map_err(|e| anyhow!("Failed to parse token endpoint: {e}"))?;

    if auth_url.origin() != issuer_url.origin() {
        return Err(anyhow!(
            "OAuth authorization endpoint origin ({}) does not match issuer origin ({})",
            auth_url.origin().ascii_serialization(),
            issuer_url.origin().ascii_serialization()
        ));
    }

    if token_url.origin() != issuer_url.origin() {
        return Err(anyhow!(
            "OAuth token endpoint origin ({}) does not match issuer origin ({})",
            token_url.origin().ascii_serialization(),
            issuer_url.origin().ascii_serialization()
        ));
    }

    if let Some(par) = par_endpoint {
        validate_pds_url(par).map_err(|e| anyhow!("Invalid OAuth PAR endpoint: {e}"))?;
        let par_url = Url::parse(par).map_err(|e| anyhow!("Failed to parse PAR endpoint: {e}"))?;
        if par_url.origin() != issuer_url.origin() {
            return Err(anyhow!(
                "OAuth PAR endpoint origin ({}) does not match issuer origin ({})",
                par_url.origin().ascii_serialization(),
                issuer_url.origin().ascii_serialization()
            ));
        }
    }

    if let Some(rev) = revocation_endpoint {
        validate_pds_url(rev).map_err(|e| anyhow!("Invalid OAuth revocation endpoint: {e}"))?;
        let rev_url =
            Url::parse(rev).map_err(|e| anyhow!("Failed to parse revocation endpoint: {e}"))?;
        if rev_url.origin() != issuer_url.origin() {
            return Err(anyhow!(
                "OAuth revocation endpoint origin ({}) does not match issuer origin ({})",
                rev_url.origin().ascii_serialization(),
                issuer_url.origin().ascii_serialization()
            ));
        }
    }

    Ok(())
}

pub async fn start_auth_with_scopes(
    client: &GatewayOAuth,
    identifier: &str,
    scopes: &[Scope],
    route: &str,
    redirect: Option<Url>,
) -> Result<String> {
    start_auth_with_raw_scopes(client, identifier, scopes, &[], route, redirect).await
}

pub async fn start_auth_with_raw_scopes(
    client: &GatewayOAuth,
    identifier: &str,
    scopes: &[Scope],
    raw: &[String],
    route: &str,
    redirect: Option<Url>,
) -> Result<String> {
    start_auth_with_raw_scopes_checked(client, identifier, scopes, raw, route, redirect)
        .await
        .map_err(|err| match err {
            OAuthStartError::InvalidScope(e) | OAuthStartError::Other(e) => e,
        })
}

pub async fn start_auth_with_raw_scopes_checked(
    client: &GatewayOAuth,
    identifier: &str,
    scopes: &[Scope],
    raw: &[String],
    route: &str,
    redirect: Option<Url>,
) -> Result<String, OAuthStartError> {
    if redirect.as_ref().is_some_and(|url| url != &client.redirect) {
        return Err(OAuthStartError::Other(anyhow!(
            "callback must match configured OAuth profile"
        )));
    }
    if scopes.is_empty() {
        return Err(OAuthStartError::Other(anyhow!(
            "empty authorization scope set"
        )));
    }
    let scope = if raw.is_empty() {
        scopes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        raw.join(" ")
    };
    client.start_checked(identifier, &scope, route).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_oauth_server_endpoints_success() {
        let res = validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://bsky.social/oauth/authorize",
            "https://bsky.social/oauth/token",
            Some("https://bsky.social/oauth/par"),
            Some("https://bsky.social/oauth/revoke"),
        );
        assert!(res.is_ok());
    }

    #[test]
    fn test_validate_oauth_server_endpoints_rejects_private_or_invalid_endpoints() {
        // Private IP in issuer
        assert!(validate_oauth_server_endpoints(
            "https://10.0.0.1",
            "https://10.0.0.1/oauth/authorize",
            "https://10.0.0.1/oauth/token",
            None,
            None,
        )
        .is_err());

        // Private IP in auth endpoint
        assert!(validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://192.168.1.1/oauth/authorize",
            "https://bsky.social/oauth/token",
            None,
            None,
        )
        .is_err());

        // HTTP endpoint
        assert!(validate_oauth_server_endpoints(
            "http://bsky.social",
            "http://bsky.social/oauth/authorize",
            "http://bsky.social/oauth/token",
            None,
            None,
        )
        .is_err());

        // Private IP in revocation endpoint
        assert!(validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://bsky.social/oauth/authorize",
            "https://bsky.social/oauth/token",
            None,
            Some("https://127.0.0.1/oauth/revoke"),
        )
        .is_err());
    }

    #[test]
    fn test_validate_oauth_server_endpoints_rejects_origin_mismatch() {
        // Mismatched token endpoint origin
        let err = validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://bsky.social/oauth/authorize",
            "https://evil.attacker.com/oauth/token",
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match issuer origin"));

        // Mismatched PAR endpoint origin
        let err = validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://bsky.social/oauth/authorize",
            "https://bsky.social/oauth/token",
            Some("https://evil.attacker.com/oauth/par"),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match issuer origin"));

        // Mismatched revocation endpoint origin
        let err = validate_oauth_server_endpoints(
            "https://bsky.social",
            "https://bsky.social/oauth/authorize",
            "https://bsky.social/oauth/token",
            None,
            Some("https://evil.attacker.com/oauth/revoke"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match issuer origin"));
    }

    fn parse_scopes(raw: &[&str]) -> Vec<Scope> {
        raw.iter().map(|s| Scope::parse(s).unwrap()).collect()
    }

    #[test]
    fn granular_detection_distinguishes_legacy_and_granular_lists() {
        let legacy = parse_scopes(crate::config::LEGACY_INITIAL_SCOPES);
        assert!(!is_granular_sign_in_scopes(&legacy));
        assert!(!requested_scopes_expect_app_access(&legacy));

        let granular = parse_scopes(crate::config::GRANULAR_INITIAL_SCOPES);
        assert!(is_granular_sign_in_scopes(&granular));
        assert!(requested_scopes_expect_app_access(&granular));

        let atproto_only = parse_scopes(&["atproto"]);
        assert!(!is_granular_sign_in_scopes(&atproto_only));
        assert!(!requested_scopes_expect_app_access(&atproto_only));

        // Granular without Bluesky app include (e.g. narrow chat client) does not expect app access
        let chat_only = parse_scopes(&[
            "atproto",
            "rpc:*?aud=did:web:chat.catbird.blue%23atproto_mls",
        ]);
        assert!(is_granular_sign_in_scopes(&chat_only));
        assert!(!requested_scopes_expect_app_access(&chat_only));
    }

    #[test]
    fn granted_app_access_guard_rejects_stripped_tokens_and_accepts_valid_forms() {
        // Older PDS dropped everything unknown and returned only `atproto`
        assert!(!granted_scopes_have_app_access(&parse_scopes(&["atproto"])));
        // Older PDS dropped `include:` but kept `blob:` / `rpc:app.bsky.video.*`
        assert!(!granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "blob:*/*",
            "rpc:app.bsky.video.getUploadLimits?aud=*",
            "rpc:app.bsky.video.uploadVideo?aud=*",
            "rpc:com.atproto.moderation.createReport?aud=*",
        ])));
        // Only chat set without Bluesky app access
        assert!(!granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "include:chat.bsky.authFullChatClient?aud=did:web:api.bsky.chat%23bsky_chat",
        ])));
        // Only RPC without repo (partial expansion)
        assert!(!granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
        ])));

        // Legacy grant satisfies app access
        assert!(granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "transition:generic",
        ])));
        // Verbatim `include:app.bsky.authFullApp?...` satisfies app access
        assert!(granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview",
        ])));
        // Expanded concrete `app.bsky.*` rpc + repo scopes satisfy app access
        assert!(granted_scopes_have_app_access(&parse_scopes(&[
            "atproto",
            "rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=app.bsky.actor.getProfile&lxm=app.bsky.feed.getTimeline",
            "repo?action=create&action=update&action=delete&collection=app.bsky.feed.post&collection=app.bsky.actor.profile",
        ])));

        // Audience mismatch on verbatim or expanded app scopes is rejected when expected aud is known
        let requested = parse_scopes(crate::config::GRANULAR_INITIAL_SCOPES);
        assert!(granted_scopes_satisfy_app_access(
            &requested,
            &parse_scopes(&[
                "atproto",
                "include:app.bsky.authFullApp?aud=did:web:api.bsky.app%23bsky_appview",
            ])
        ));
        assert!(!granted_scopes_satisfy_app_access(
            &requested,
            &parse_scopes(&[
                "atproto",
                "include:app.bsky.authFullApp?aud=did:web:wrong.example%23appview",
            ])
        ));
        assert!(!granted_scopes_satisfy_app_access(
            &requested,
            &parse_scopes(&[
                "atproto",
                "rpc:app.bsky.feed.getTimeline?aud=did:web:wrong.example%23appview",
                "repo:app.bsky.feed.post",
            ])
        ));
    }
}
