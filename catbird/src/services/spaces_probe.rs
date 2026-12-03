//! Does an account's server implement `com.atproto.space.*`?
//!
//! Sign-in asks for the Spaces scopes only where the answer is yes, so every other server
//! receives the same authorization request it always has.
//!
//! The probe is one unauthenticated `GET com.atproto.space.getSpace` with no parameters. A
//! server that implements the method validates the parameters before it looks at
//! credentials and answers `400 InvalidRequest`. A server that does not implement it never
//! gets that far: it answers `401 AuthMissing` (bsky.social hosts, which hand unknown methods
//! to an authenticated proxy), `404`, or `501 MethodNotImplemented`. Observed 2026-11-19:
//! spaces-alpha.host.bsky.network and swan.place answer 400, bsky.social and its hosts 401.
//!
//! Anything other than that exact `400 InvalidRequest` counts as "no", including a timeout
//! or an unreadable body. A wrong "no" costs one account a later permission prompt; a wrong
//! "yes" would change the sign-in request for a server that never asked for it.

use std::time::Duration;

use bytes::Bytes;
use petrel::net::{SendOptions, SharedTransport};

/// Longest the probe may hold up a sign-in.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Largest probe response body read. A real XRPC error is far smaller.
const MAX_PROBE_BODY_BYTES: u64 = 4096;

const PROBE_METHOD: &str = "com.atproto.space.getSpace";

/// Whether a probe response is the parameter-validation error of an implemented method.
pub fn response_shows_spaces_support(status: u16, body: &[u8]) -> bool {
    if status != 400 {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("error")?.as_str().map(|e| e == "InvalidRequest"))
        .unwrap_or(false)
}

/// Whether the server at `pds_url` implements Spaces. Never fails: every error is a "no".
///
/// The request goes through the gateway's OAuth transport, so it gets the same destination
/// policy as authorization-server discovery, and carries no credentials.
pub async fn pds_supports_spaces(transport: &SharedTransport, pds_url: &str) -> bool {
    if crate::services::validate_pds_url(pds_url).is_err() {
        return false;
    }
    let url = format!("{}/xrpc/{PROBE_METHOD}", pds_url.trim_end_matches('/'));
    let Ok(request) = http::Request::get(url).body(Bytes::new()) else {
        return false;
    };
    let mut options = SendOptions::new();
    options.timeout = Some(PROBE_TIMEOUT);
    options.max_response_bytes = Some(MAX_PROBE_BODY_BYTES);
    options.anonymous = true;
    match tokio::time::timeout(PROBE_TIMEOUT, transport.send_dyn(request, &options)).await {
        Ok(Ok(response)) => {
            response_shows_spaces_support(response.status().as_u16(), response.body())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::response_shows_spaces_support as supports;

    #[test]
    fn a_parameter_error_from_the_method_means_spaces_is_implemented() {
        // spaces-alpha.host.bsky.network
        assert!(supports(
            400,
            br#"{"error":"InvalidRequest","message":"Invalid com.atproto.space.getSpace params: Missing required key \"space\""}"#
        ));
        // swan.place
        assert!(supports(400, br#"{"error":"InvalidRequest"}"#));
    }

    #[test]
    fn servers_without_spaces_are_not_mistaken_for_ones_with_it() {
        // bsky.social hosts: unknown methods reach an authenticated proxy.
        assert!(!supports(
            401,
            br#"{"error":"AuthMissing","message":"Authentication Required"}"#
        ));
        assert!(!supports(
            501,
            br#"{"error":"MethodNotImplemented","message":"Method Not Implemented"}"#
        ));
        assert!(!supports(404, br#"{"error":"XRPCNotSupported"}"#));
        assert!(!supports(404, b"Not Found"));
    }

    /// Checks the documented answers against the real servers, through the production
    /// HTTP client. Needs the network: `cargo test --lib spaces_probe -- --ignored`.
    #[tokio::test]
    #[ignore = "live network"]
    async fn live_servers_answer_as_documented() {
        let transport: petrel::net::SharedTransport =
            std::sync::Arc::new(petrel::net::ReqwestTransport::new().unwrap());
        for (host, expected) in [
            ("https://spaces-alpha.host.bsky.network", true),
            ("https://swan.place", true),
            ("https://bsky.social", false),
            ("https://inkcap.us-east.host.bsky.network", false),
        ] {
            assert_eq!(
                super::pds_supports_spaces(&transport, host).await,
                expected,
                "{host}"
            );
        }
    }

    #[test]
    fn anything_ambiguous_is_a_no() {
        assert!(!supports(200, br#"{"error":"InvalidRequest"}"#));
        assert!(!supports(400, br#"{"error":"MethodNotImplemented"}"#));
        assert!(!supports(400, br#"{"message":"bad request"}"#));
        assert!(!supports(400, b"<html>Bad Request</html>"));
        assert!(!supports(400, b""));
        assert!(!supports(403, br#"{"error":"InvalidRequest"}"#));
        assert!(!supports(500, br#"{"error":"InvalidRequest"}"#));
    }
}
