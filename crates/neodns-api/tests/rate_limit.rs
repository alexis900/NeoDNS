//! Login and API rate limiting.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::harness_with;
use neodns_api::{ApiConfig, RateLimitConfig};
use tower::ServiceExt;
use uuid::Uuid;

fn config(login_per_minute: u32, api_per_minute: u32) -> ApiConfig {
    ApiConfig {
        rate_limit: RateLimitConfig {
            enabled: true,
            login_per_minute,
            api_per_minute,
            trust_forwarded_for: true,
        },
        ..ApiConfig::default()
    }
}

async fn get(app: &Router, path: &str, client: &str) -> axum::http::Response<Body> {
    let request = Request::builder()
        .uri(path)
        .header("x-forwarded-for", client)
        .body(Body::empty())
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn login_attempts_are_limited_per_client() {
    let harness = harness_with(
        Uuid::now_v7(),
        "homelab",
        &["neodns.zone.read"],
        config(2, 100),
    )
    .await;

    // Login is not configured in this harness, so the first requests fail with
    // 503 but still consume the budget.
    for _ in 0..2 {
        let response = get(&harness.app, "/v1/auth/login", "203.0.113.1").await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let limited = get(&harness.app, "/v1/auth/login", "203.0.113.1").await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key("retry-after"));

    let other = get(&harness.app, "/v1/auth/login", "203.0.113.2").await;
    assert_eq!(other.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn api_requests_are_limited_but_health_stays_available() {
    let harness = harness_with(
        Uuid::now_v7(),
        "homelab",
        &["neodns.zone.read"],
        config(100, 2),
    )
    .await;

    for _ in 0..2 {
        let response = get(&harness.app, "/v1/auth/session", "198.51.100.7").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = get(&harness.app, "/v1/auth/session", "198.51.100.7").await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key("retry-after"));

    let health = get(&harness.app, "/healthz", "198.51.100.7").await;
    assert_eq!(health.status(), StatusCode::OK);

    let other = get(&harness.app, "/v1/auth/session", "198.51.100.8").await;
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);
}
