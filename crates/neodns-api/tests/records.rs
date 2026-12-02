//! Record endpoint tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, control_harness, harness};
use serde_json::json;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn record_types_come_from_the_catalogue_and_extended_types_are_accepted() {
    let admin = control_harness(ALL).await;
    let (status, types) = admin.call("GET", "/v1/record-types", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let types = types.expect("record types");
    let codes: Vec<_> = types
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"CAA"));
    assert!(codes.contains(&"TLSA"));
    assert_eq!(
        types.as_array().unwrap()[0],
        json!({
            "code": "A",
            "description": "IPv4 address",
            "uses_priority": false,
            "uses_weight": false,
            "uses_port": false,
            "enabled": true
        })
    );

    let (status, zone) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "types.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let zone_id = zone.unwrap()["id"].as_str().unwrap().to_owned();
    let (status, record) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({
                "name": "@",
                "type": "CAA",
                "value": "0 issue letsencrypt.org"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(record.unwrap()["value"], "0 issue \"letsencrypt.org\"");

    let (status, hidden) = admin
        .call(
            "PUT",
            "/v1/record-types/CAA",
            true,
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hidden.unwrap()["enabled"], false);
    let (_, hidden) = admin.call("GET", "/v1/record-types", false, None).await;
    assert!(
        !hidden
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "CAA")
    );
    let (_, all) = admin
        .call("GET", "/v1/record-types?include_disabled=true", false, None)
        .await;
    assert!(
        all.unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "CAA" && item["enabled"] == false)
    );
    let (status, _) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({
                "name": "hidden",
                "type": "CAA",
                "value": "0 issue letsencrypt.org"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let non_control = harness(ALL).await;
    let (status, _) = non_control
        .call(
            "PUT",
            "/v1/record-types/CAA",
            true,
            Some(json!({ "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = admin
        .call(
            "PUT",
            "/v1/record-types/CAA",
            true,
            Some(json!({ "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}
