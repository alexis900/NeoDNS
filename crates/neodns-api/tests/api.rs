//! HTTP integration tests. They need PostgreSQL:
//!
//! ```text
//! TEST_DATABASE_URL=postgres://neodns:neodns@localhost:5432/neodns \
//!   cargo test -p neodns-api -- --ignored
//! ```

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{ALL, harness};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn health_answers() {
    let harness = harness(ALL).await;
    let (status, body) = harness.call("GET", "/healthz", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["status"], "ok");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn anonymous_requests_are_rejected() {
    let harness = harness(ALL).await;
    let request = Request::builder()
        .uri("/v1/zones")
        .body(Body::empty())
        .unwrap();
    let response = harness.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
