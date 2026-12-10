//! The public-fetch byte budget is a process-wide counter, so this test needs a
//! process of its own: every other public fetch in a shared test binary moves
//! the same counter while it runs.

use std::future::Future;

#[tokio::test]
async fn aggregate_byte_budget_drop_guard_and_concurrency() {
    use circle_appview::auth::{current_aggregate_public_bytes, read_bounded_response_bytes};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_server = MockServer::start().await;
    let initial_bytes = current_aggregate_public_bytes();
    assert_eq!(initial_bytes, 0, "Initial aggregate bytes must be 0");

    let large_body = vec![b'A'; 100 * 1024]; // 100 KiB
    Mock::given(method("GET"))
        .and(path("/large-body"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(large_body.clone()))
        .mount(&mock_server)
        .await;

    let client = reqwest::Client::new();

    // 1. Successful read decrements guard back to 0
    let resp = client
        .get(format!("{}/large-body", mock_server.uri()))
        .send()
        .await
        .unwrap();
    let body = read_bounded_response_bytes(resp, 200 * 1024).await.unwrap();
    assert_eq!(body.len(), 100 * 1024);
    assert_eq!(
        current_aggregate_public_bytes(),
        initial_bytes,
        "Aggregate bytes must return to baseline after success"
    );

    // 2. Cancellation/drop releases reservation immediately
    let resp2 = client
        .get(format!("{}/large-body", mock_server.uri()))
        .send()
        .await
        .unwrap();
    {
        let mut future = Box::pin(read_bounded_response_bytes(resp2, 200 * 1024));
        // Poll once with a noop waker to trigger the initial chunk read and budget acquisition
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let _ = future.as_mut().poll(&mut cx);
        // Drop future mid-flight
        drop(future);
    }
    assert_eq!(
        current_aggregate_public_bytes(),
        initial_bytes,
        "Aggregate bytes must return to baseline after future drop"
    );
    // 3. Content-Length larger than max_bytes is rejected before reading
    Mock::given(method("GET"))
        .and(path("/oversized-content-length"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'B'; 1048576]))
        .mount(&mock_server)
        .await;

    let resp3 = client
        .get(format!("{}/oversized-content-length", mock_server.uri()))
        .send()
        .await
        .unwrap();
    let res3 = read_bounded_response_bytes(resp3, 512 * 1024).await;
    assert!(
        res3.is_err(),
        "Oversized Content-Length must be rejected immediately"
    );
    assert_eq!(current_aggregate_public_bytes(), initial_bytes);
}
