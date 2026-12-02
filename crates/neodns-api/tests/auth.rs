//! Authentication and authorization tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, harness, harness_for_org};
use serde_json::json;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn reader_cannot_write_and_csrf_is_required() {
    let owner = harness(ALL).await;
    let reader = harness_for_org(
        owner.organization_id,
        &["neodns.zone.read", "neodns.record.read"],
    )
    .await;
    let (status, zone) = owner
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "roles.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let zone_id = zone.unwrap()["id"].as_str().unwrap().to_owned();

    let (status, _) = reader
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({ "name": "www", "type": "A", "value": "192.0.2.1" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reader
        .call(
            "PUT",
            &format!("/v1/zones/{zone_id}"),
            true,
            Some(json!({ "name": "stolen.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reader
        .call("DELETE", &format!("/v1/zones/{zone_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reader.call("GET", "/v1/audit", false, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let writer = harness(ALL).await;
    let (status, _) = writer
        .call(
            "POST",
            "/v1/zones",
            false,
            Some(json!({ "name": "csrf.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = writer
        .call(
            "POST",
            "/v1/zones",
            false,
            Some(json!({ "name": "csrf.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.unwrap()["detail"], "invalid CSRF token");
}
