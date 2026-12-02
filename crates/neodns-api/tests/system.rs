//! System and audit tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, harness};
use serde_json::json;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn audit_events_are_tenant_scoped() {
    let owner = harness(ALL).await;
    let intruder = harness(ALL).await;
    let (status, _) = owner
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "audited.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, events) = owner.call("GET", "/v1/audit?limit=20", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        events
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["action"] == "zone.created")
    );
    let (status, events) = intruder
        .call("GET", "/v1/audit?limit=20", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(events.unwrap().as_array().unwrap().is_empty());
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn changelog_exposes_the_running_version() {
    let admin = harness(ALL).await;
    let (status, body) = admin.call("GET", "/v1/system/changelog", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let body = body.expect("changelog");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        body["markdown"]
            .as_str()
            .unwrap()
            .contains(&format!("## [{}]", env!("CARGO_PKG_VERSION")))
    );
}
