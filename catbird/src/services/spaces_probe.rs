//! Does an account's server implement `com.atproto.space.*`?
//!
//! Sign-in asks for the Spaces scopes only where the answer is yes, so every other server
//! receives the same authorization request it always has.
//!
//! The probe is one unauthenticated `GET com.atproto.space.getSpace` with no parameters. A
//! server that implements the method validates the parameters before it looks at
//! credentials and answers `400 InvalidRequest`. A server that does not implement it never
//! gets that far: it answers `401 AuthMissing` (servers that hand unknown methods to an
//! authenticated proxy), `404`, or `501 MethodNotImplemented`. Bluesky's hosts
//! (`*.host.bsky.network`) and swan.place answer 400.
//!
//! `https://bsky.social` itself is the entryway those hosts share: it stores no accounts and
//! answers every unknown method with 401. A sign-in that names only the entryway (an email
//! sign-in or a new account) says nothing about the host, so it gets the answer for the hosts.
//!
//! Anything other than that exact `400 InvalidRequest` counts as "no", including a timeout
//! or an unreadable body. A wrong "no" costs one account a later permission prompt; a wrong
//! "yes" costs one refused request, after which sign-in asks again without these scopes.

use std::time::Duration;

use bytes::Bytes;
use petrel::net::{SendOptions, SharedTransport};

/// Longest the probe may hold up a sign-in.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Largest probe response body read. A real XRPC error is far smaller.
const MAX_PROBE_BODY_BYTES: u64 = 4096;

const PROBE_METHOD: &str = "com.atproto.space.getSpace";

/// The sign-in server in front of Bluesky's own hosts, all of which implement Spaces.
const BLUESKY_ENTRYWAY_HOST: &str = "bsky.social";

fn is_bluesky_entryway(pds_url: &str) -> bool {
    url::Url::parse(pds_url).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some(BLUESKY_ENTRYWAY_HOST)
            && url.port().is_none()
    })
}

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
    if is_bluesky_entryway(pds_url) {
        return true;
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
        // *.host.bsky.network
        assert!(supports(
            400,
            br#"{"error":"InvalidRequest","message":"Invalid com.atproto.space.getSpace params: Missing required key \"space\""}"#
        ));
        // swan.place
        assert!(supports(400, br#"{"error":"InvalidRequest"}"#));
    }

    #[test]
    fn servers_without_spaces_are_not_mistaken_for_ones_with_it() {
        // Servers that hand unknown methods to an authenticated proxy.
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

    /// Stands in for the gateway transport: records each request and its options, and
    /// answers with a fixed response or error. No network.
    struct ScriptedTransport {
        answer: Result<(u16, &'static [u8]), petrel::net::TransportError>,
        seen: std::sync::Mutex<Vec<(http::Request<bytes::Bytes>, petrel::net::SendOptions)>>,
    }

    impl petrel::net::HttpTransport for ScriptedTransport {
        async fn send(
            &self,
            request: http::Request<bytes::Bytes>,
            options: &petrel::net::SendOptions,
        ) -> Result<http::Response<bytes::Bytes>, petrel::net::TransportError> {
            self.seen.lock().unwrap().push((request, options.clone()));
            match &self.answer {
                Ok((status, body)) => Ok(http::Response::builder()
                    .status(*status)
                    .body(bytes::Bytes::from_static(body))
                    .unwrap()),
                Err(error) => Err(error.clone()),
            }
        }
    }

    async fn probe(
        pds: &str,
        answer: Result<(u16, &'static [u8]), petrel::net::TransportError>,
    ) -> (
        bool,
        Vec<(http::Request<bytes::Bytes>, petrel::net::SendOptions)>,
    ) {
        let fake = std::sync::Arc::new(ScriptedTransport {
            answer,
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let transport: petrel::net::SharedTransport = fake.clone();
        let result = super::pds_supports_spaces(&transport, pds).await;
        let seen = std::mem::take(&mut *fake.seen.lock().unwrap());
        (result, seen)
    }

    #[tokio::test]
    async fn the_probe_sends_one_anonymous_bounded_get_to_the_method() {
        let (yes, seen) = probe(
            "https://swan.place/",
            Ok((400, br#"{"error":"InvalidRequest"}"#)),
        )
        .await;
        assert!(yes);
        assert_eq!(seen.len(), 1);
        let (request, options) = &seen[0];
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(
            request.uri().to_string(),
            "https://swan.place/xrpc/com.atproto.space.getSpace"
        );
        assert!(
            request.headers().is_empty(),
            "the probe carries no credentials"
        );
        assert!(request.body().is_empty());
        assert!(options.anonymous);
        assert_eq!(options.timeout, Some(super::PROBE_TIMEOUT));
        assert_eq!(
            options.max_response_bytes,
            Some(super::MAX_PROBE_BODY_BYTES)
        );
    }

    #[tokio::test]
    async fn every_other_answer_or_failure_is_a_no() {
        for answer in [
            Ok((401, &br#"{"error":"AuthMissing"}"#[..])),
            Ok((501, &br#"{"error":"MethodNotImplemented"}"#[..])),
            Ok((400, &b"<html>Bad Request</html>"[..])),
            Err(petrel::net::TransportError::Timeout),
            Err(petrel::net::TransportError::PolicyViolation(
                "private range".into(),
            )),
            Err(petrel::net::TransportError::ResponseTooLarge { limit: 4096 }),
        ] {
            let label = format!("{answer:?}");
            let (yes, seen) = probe("https://pds.example.com", answer).await;
            assert!(!yes, "{label}");
            assert_eq!(seen.len(), 1, "{label}");
        }
    }

    #[tokio::test]
    async fn the_bluesky_entryway_answers_for_its_hosts_without_a_request() {
        for entryway in ["https://bsky.social", "https://bsky.social/"] {
            let (yes, seen) = probe(entryway, Ok((401, br#"{"error":"AuthMissing"}"#))).await;
            assert!(yes, "{entryway}");
            assert!(seen.is_empty(), "{entryway}");
        }
        for other in [
            "https://bsky.social.example.com",
            "https://alice.bsky.social",
            "https://bsky.social:8443",
        ] {
            let (yes, _) = probe(other, Ok((401, br#"{"error":"AuthMissing"}"#))).await;
            assert!(!yes, "{other}");
        }
    }

    #[tokio::test]
    async fn a_url_the_gateway_would_refuse_is_never_requested() {
        for pds in ["ftp://swan.place", "not a url", "https://"] {
            let (yes, seen) = probe(pds, Ok((400, br#"{"error":"InvalidRequest"}"#))).await;
            assert!(!yes, "{pds}");
            assert!(seen.is_empty(), "{pds}");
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
