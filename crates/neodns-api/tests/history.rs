//! Record history, restore and pagination tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, harness};
use serde_json::json;
use uuid::Uuid;

async fn create_zone(harness: &common::Harness, name: &str) -> String {
    let (status, zone) = harness
        .call("POST", "/v1/zones", true, Some(json!({ "name": name })))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{zone:?}");
    zone.expect("zone")["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn record_history_diffs_and_restores_deleted_records() {
    let tenant = harness(ALL).await;
    let zone_name = format!("history-{}.arpa", Uuid::now_v7().simple());
    let zone_id = create_zone(&tenant, &zone_name).await;

    let (status, record) = tenant
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({ "name": "www", "type": "A", "value": "192.0.2.1" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{record:?}");
    let record_id = record.expect("record")["id"].as_str().unwrap().to_owned();

    let (status, _) = tenant
        .call(
            "PUT",
            &format!("/v1/records/{record_id}"),
            true,
            Some(json!({ "name": "www", "value": "192.0.2.2" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = tenant
        .call("DELETE", &format!("/v1/records/{record_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, history) = tenant
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/history?limit=20"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{history:?}");
    let history = history.expect("history");
    let revisions = history.as_array().unwrap();
    assert_eq!(revisions.len(), 3, "{history:?}");
    assert_eq!(revisions[0]["action"], "deleted");
    assert_eq!(revisions[1]["action"], "updated");
    assert_eq!(revisions[2]["action"], "created");
    let updated_changes = revisions[1]["changes"].as_array().unwrap();
    assert!(updated_changes.iter().any(|change| {
        change["field"] == "value"
            && change["before"] == "192.0.2.1"
            && change["after"] == "192.0.2.2"
    }));

    // Restore the original value: the deleted record is recreated with its id.
    let created_revision = revisions[2]["id"].as_i64().unwrap();
    let (status, restored) = tenant
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/history/{created_revision}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored:?}");
    let restored = restored.expect("restored record");
    assert_eq!(restored["id"], record_id);
    assert_eq!(restored["value"], "192.0.2.1");

    let (status, history) = tenant
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/history?record_id={record_id}&limit=20"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let history = history.expect("filtered history");
    let revisions = history.as_array().unwrap();
    assert_eq!(revisions.len(), 4);
    assert_eq!(revisions[0]["action"], "restored");
    assert_eq!(revisions[0]["record"]["value"], "192.0.2.1");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn history_and_restore_are_tenant_scoped() {
    let owner = harness(ALL).await;
    let intruder = harness(ALL).await;
    let zone_name = format!("scope-{}.arpa", Uuid::now_v7().simple());
    let zone_id = create_zone(&owner, &zone_name).await;
    let (status, record) = owner
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({ "name": "a", "type": "A", "value": "192.0.2.10" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let record_id = record.expect("record")["id"].as_str().unwrap().to_owned();
    let (_, history) = owner
        .call("GET", &format!("/v1/zones/{zone_id}/history"), false, None)
        .await;
    let revision_id = history.expect("history")[0]["id"].as_i64().unwrap();

    let (status, body) = intruder
        .call("GET", &format!("/v1/zones/{zone_id}/history"), false, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body:?}");
    let (status, _) = intruder
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/history/{revision_id}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = intruder
        .call("DELETE", &format!("/v1/records/{record_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn zones_and_records_support_pagination_and_search() {
    let tenant = harness(ALL).await;
    let prefix = format!("pag-{}", Uuid::now_v7().simple());
    let first = create_zone(&tenant, &format!("{prefix}-a.arpa")).await;
    let second = create_zone(&tenant, &format!("{prefix}-b.arpa")).await;

    let (status, zones) = tenant
        .call(
            "GET",
            &format!("/v1/zones?search={prefix}&limit=1"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let zones = zones.expect("zones");
    assert_eq!(zones.as_array().unwrap().len(), 1);
    assert_eq!(zones[0]["id"], first);

    let (_, zones) = tenant
        .call(
            "GET",
            &format!("/v1/zones?search={prefix}&limit=1&offset=1"),
            false,
            None,
        )
        .await;
    let zones = zones.expect("zones page 2");
    assert_eq!(zones.as_array().unwrap().len(), 1);
    assert_eq!(zones[0]["id"], second);

    for (name, value) in [("one", "192.0.2.20"), ("two", "192.0.2.21")] {
        let (status, _) = tenant
            .call(
                "POST",
                &format!("/v1/zones/{first}/records"),
                true,
                Some(json!({ "name": name, "type": "A", "value": value })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, records) = tenant
        .call(
            "GET",
            &format!("/v1/zones/{first}/records?search=one"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let records = records.expect("records");
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert_eq!(records[0]["name"], "one");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn audit_events_support_offset_pagination() {
    let tenant = harness(ALL).await;
    let name = format!("audit-{}.arpa", Uuid::now_v7().simple());
    create_zone(&tenant, &name).await;
    create_zone(&tenant, &format!("{name}-2")).await;

    let (status, all) = tenant.call("GET", "/v1/audit?limit=50", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let all = all.expect("audit");
    let (status, page) = tenant
        .call("GET", "/v1/audit?limit=1&offset=1", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let page = page.expect("audit page");
    assert_eq!(page.as_array().unwrap().len(), 1);
    assert_eq!(page[0], all.as_array().unwrap()[1]);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn restore_cannot_recreate_a_disabled_record_type() {
    let admin = common::control_harness(ALL).await;
    let zone_name = format!("disabled-type-{}.arpa", Uuid::now_v7().simple());
    let zone_id = create_zone(&admin, &zone_name).await;
    let (status, record) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({ "name": "txt", "type": "TXT", "value": "hello" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{record:?}");
    let record_id = record.expect("record")["id"].as_str().unwrap().to_owned();
    let (_, history) = admin
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/history?record_id={record_id}"),
            false,
            None,
        )
        .await;
    let revision_id = history.expect("history")[0]["id"].as_i64().unwrap();
    let (status, _) = admin
        .call(
            "PUT",
            "/v1/record-types/TXT",
            true,
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = admin
        .call("DELETE", &format!("/v1/records/{record_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/history/{revision_id}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");

    // Restore the shared catalogue for the rest of the suite.
    let (status, _) = admin
        .call(
            "PUT",
            "/v1/record-types/TXT",
            true,
            Some(json!({ "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn list_limits_and_search_are_clamped() {
    let tenant = harness(ALL).await;
    let organization_id = tenant.organization_id;
    for index in 0..201 {
        sqlx::query(
            "INSERT INTO zones (
                id, organization_id, organization_slug, name, description,
                default_ttl, soa_serial, created_by
             ) VALUES ($1, $2, 'homelab', $3, '', 300, 1, $2)",
        )
        .bind(Uuid::now_v7())
        .bind(organization_id)
        .bind(format!("limit-{index}-{}.arpa", Uuid::now_v7().simple()))
        .execute(&tenant.pool)
        .await
        .unwrap();
    }
    let (status, zones) = tenant
        .call("GET", "/v1/zones?limit=1000", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(zones.expect("zones").as_array().unwrap().len(), 200);

    let long_search = "x".repeat(5000);
    let (status, zones) = tenant
        .call(
            "GET",
            &format!("/v1/zones?search={long_search}"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(zones.expect("zones").as_array().unwrap().is_empty());

    let (status, zones) = tenant
        .call("GET", "/v1/zones?offset=99999999", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(zones.expect("zones").as_array().unwrap().is_empty());
}
