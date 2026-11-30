//! Response construction for requests routed directly to the MLS service.

use axum::{
    body::{Body, Bytes},
    http::StatusCode,
    response::Response,
};

/// Copy only response metadata approved for forwarding to the client.
pub(super) fn build_response(
    status: u16,
    response_headers: &reqwest::header::HeaderMap,
    response_body: Bytes,
) -> Response {
    let mut response =
        Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY));
    for (name, value) in response_headers.iter() {
        let name_str = name.as_str();
        if name_str == "content-length" {
            response = response.header(name_str, response_body.len().to_string());
        } else if matches!(
            name_str,
            "content-type"
                | "cache-control"
                | "etag"
                | "last-modified"
                | "retry-after"
                | "atproto-space-mac"
                | "atproto-space-commit"
                | "atproto-space-record"
                | "signature-input"
                | "signature"
                | "vary"
                | "access-control-expose-headers"
        ) {
            if let Ok(v) = reqwest::header::HeaderValue::to_str(value) {
                response = response.header(name_str, v);
            }
        }
    }

    response.body(Body::from(response_body)).unwrap()
}

#[cfg(test)]
#[path = "mls_proxy_response_tests.rs"]
mod tests;
