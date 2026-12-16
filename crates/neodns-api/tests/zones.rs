//! Zone endpoint tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, harness};
use neodns_core::{Actor, NewZone};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn zone_and_record_crud() {
    let harness = harness(ALL).await;
    let (status, zone) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({
                "name": "Home.Arpa.",
                "description": "lab",
                "default_ttl": 300
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{zone:?}");
    let zone = zone.expect("zone body");
    assert_eq!(zone["name"], "home.arpa");
    let zone_id = zone["id"].as_str().expect("zone id").to_owned();

    let (status, zones) = harness
        .call("GET", "/v1/zones?search=home", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(zones.unwrap().as_array().unwrap().len(), 1);

    let (status, record) = harness
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({
                "name": "WWW",
                "type": "A",
                "ttl": 60,
                "value": "192.0.2.10"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{record:?}");
    let record = record.expect("record body");
    assert_eq!(record["name"], "www");
    assert_eq!(record["type"], "A");
    let record_id = record["id"].as_str().expect("record id").to_owned();

    let (status, records) = harness
        .call("GET", &format!("/v1/zones/{zone_id}/records"), false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(records.unwrap().as_array().unwrap().len(), 1);

    let (status, updated) = harness
        .call(
            "PUT",
            &format!("/v1/records/{record_id}"),
            true,
            Some(json!({
                "name": "www",
                "ttl": 120,
                "value": "192.0.2.11"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated:?}");
    assert_eq!(updated.unwrap()["value"], "192.0.2.11");

    let (status, _) = harness
        .call("DELETE", &format!("/v1/records/{record_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = harness
        .call("DELETE", &format!("/v1/zones/{zone_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cname_conflicts_are_rejected() {
    let harness = harness(ALL).await;
    let (_, zone) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "cname.arpa" })),
        )
        .await;
    let zone_id = zone.unwrap()["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/zones/{zone_id}/records");
    let (status, _) = harness
        .call(
            "POST",
            &path,
            true,
            Some(json!({ "name": "www", "type": "CNAME", "value": "target.example" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = harness
        .call(
            "POST",
            &path,
            true,
            Some(json!({ "name": "www", "type": "A", "value": "192.0.2.1" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = harness
        .call(
            "POST",
            &path,
            true,
            Some(json!({ "name": "@", "type": "CNAME", "value": "target.example" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cross_tenant_reads_and_writes_are_denied() {
    let owner = harness(ALL).await;
    let intruder = harness(ALL).await;
    let actor = Actor {
        id: owner.organization_id,
        email: None,
    };
    let zone = neodns_core::ZoneService::new(owner.pool.clone())
        .create(
            owner.organization_id,
            "homelab",
            &actor,
            NewZone {
                name: "private.arpa".to_owned(),
                description: String::new(),
                default_ttl: 300,
                options: neodns_core::ZoneOptions::default(),
            },
        )
        .await
        .expect("zone");
    let record = neodns_core::RecordService::new(owner.pool.clone())
        .create(
            owner.organization_id,
            "homelab",
            zone.id,
            &actor,
            neodns_core::NewRecord {
                name: "secret".to_owned(),
                record_type: neodns_core::RecordType::A,
                ttl: None,
                value: "192.0.2.50".to_owned(),
                priority: None,
                weight: None,
                port: None,
            },
        )
        .await
        .expect("record");

    let (status, _) = intruder
        .call("GET", &format!("/v1/zones/{}", zone.id), false, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, list) = intruder.call("GET", "/v1/zones", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list.unwrap().as_array().unwrap().is_empty());
    let (status, _) = intruder
        .call(
            "GET",
            &format!("/v1/zones/{}/records", zone.id),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = intruder
        .call("GET", &format!("/v1/records/{}", record.id), false, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = intruder
        .call(
            "PUT",
            &format!("/v1/zones/{}", zone.id),
            true,
            Some(json!({ "name": "stolen.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = intruder
        .call("DELETE", &format!("/v1/records/{}", record.id), true, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let _ = intruder.organization_id;
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn zone_soa_serial_increases_on_every_mutation() {
    let admin = harness(ALL).await;
    let (status, zone) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "serial.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let zone_id = zone.unwrap()["id"].as_str().unwrap().to_owned();
    let first: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert!((0..=4_294_967_295).contains(&first));

    let (status, record) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/records"),
            true,
            Some(json!({ "name": "www", "type": "A", "value": "192.0.2.10" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let record = record.unwrap();
    let record_id = record["id"].as_str().unwrap().to_owned();
    let second: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert_eq!(second, (first + 1) % 4_294_967_296);

    let (status, _) = admin
        .call(
            "PUT",
            &format!("/v1/records/{record_id}"),
            true,
            Some(json!({ "name": "www", "type": "A", "value": "192.0.2.11" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let third: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert_eq!(third, (second + 1) % 4_294_967_296);

    let (status, _) = admin
        .call(
            "PUT",
            &format!("/v1/zones/{zone_id}"),
            true,
            Some(json!({
                "name": "serial.arpa",
                "description": "changed",
                "default_ttl": 600
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let fourth: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert_eq!(fourth, (third + 1) % 4_294_967_296);

    let (status, _) = admin
        .call("DELETE", &format!("/v1/records/{record_id}"), true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let fifth: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert_eq!(fifth, (fourth + 1) % 4_294_967_296);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn zone_soa_ns_options_are_validated_and_warned() {
    let harness = harness(ALL).await;
    let suffix = Uuid::now_v7().simple().to_string();
    let zone_name = format!("soa-{suffix}.arpa");
    let ns1 = format!("ns1.soa-{suffix}.arpa");
    let ns2 = format!("ns2.soa-{suffix}.arpa");
    let (status, zone) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({
                "name": zone_name,
                "default_ttl": 300,
                "primary_ns": ns1.to_uppercase(),
                "admin_email": format!("Hostmaster@soa-{suffix}.arpa"),
                "soa_refresh": 1800,
                "soa_retry": 300,
                "soa_expire": 1_209_600,
                "soa_minimum": 120,
                "ns": [ns1, ns2]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{zone:?}");
    let zone = zone.expect("zone");
    assert_eq!(zone["primary_ns"], ns1);
    assert_eq!(zone["admin_email"], format!("hostmaster.soa-{suffix}.arpa"));
    assert_eq!(zone["soa_refresh"], 1800);
    assert_eq!(zone["soa_retry"], 300);
    assert_eq!(zone["soa_expire"], 1_209_600);
    assert_eq!(zone["soa_minimum"], 120);
    assert_eq!(zone["ns"], json!([ns1, ns2]));
    let zone_id = zone["id"].as_str().unwrap().to_owned();

    for (name, value) in [("ns1", "192.0.2.10"), ("ns2", "192.0.2.11")] {
        let (status, _) = harness
            .call(
                "POST",
                &format!("/v1/zones/{zone_id}/records"),
                true,
                Some(json!({ "name": name, "type": "A", "value": value })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, warnings) = harness
        .call("GET", &format!("/v1/zones/{zone_id}/warnings"), false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(warnings.expect("warnings"), json!([]));

    let warn_name = format!("warn-{suffix}.arpa");
    let (status, warning_zone) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({
                "name": warn_name,
                "ns": [
                    format!("ns1.warn-{suffix}.arpa"),
                    format!("ns1.warn-{suffix}.arpa"),
                    "ns.external.example"
                ]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let warning_zone_id = warning_zone.unwrap()["id"].as_str().unwrap().to_owned();
    let (status, warnings) = harness
        .call(
            "GET",
            &format!("/v1/zones/{warning_zone_id}/warnings"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let warnings = warnings.expect("warnings");
    let codes: Vec<&str> = warnings
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| warning["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"ns_duplicate"));
    assert!(codes.contains(&"ns_no_glue"));
    assert!(codes.contains(&"ns_external"));

    for body in [
        json!({ "name": format!("bad1-{suffix}.arpa"), "ns": [] }),
        json!({ "name": format!("bad2-{suffix}.arpa"), "admin_email": "a.b@example.com" }),
        json!({ "name": format!("bad3-{suffix}.arpa"), "soa_retry": 600, "soa_expire": 600 }),
        json!({ "name": format!("bad4-{suffix}.arpa"), "soa_refresh": 0 }),
        json!({ "name": format!("bad5-{suffix}.arpa"), "soa_minimum": 604_801 }),
    ] {
        let (status, _) = harness.call("POST", "/v1/zones", true, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, snapshot, _) =
        common::snapshot_call(harness.app.clone(), Some("test-snapshot-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    let snapshot = snapshot.expect("snapshot");
    let snapshot_zone = snapshot["zones"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == zone_name)
        .expect("snapshot zone");
    assert_eq!(snapshot_zone["primary_ns"], ns1);
    assert_eq!(snapshot_zone["soa_refresh"], 1800);
    assert_eq!(snapshot_zone["ns"], json!([ns1, ns2]));
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn zone_config_history_diffs_and_restores() {
    let admin = harness(ALL).await;
    let suffix = Uuid::now_v7().simple().to_string();
    let zone_name = format!("history-{suffix}.arpa");
    let (status, zone) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": zone_name, "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{zone:?}");
    let zone_id = zone.unwrap()["id"].as_str().unwrap().to_owned();
    let initial_serial: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();

    let primary_ns = format!("ns1.history-{suffix}.arpa");
    let second_ns = format!("ns2.history-{suffix}.arpa");
    let (status, updated) = admin
        .call(
            "PUT",
            &format!("/v1/zones/{zone_id}"),
            true,
            Some(json!({
                "name": zone_name,
                "description": "updated",
                "default_ttl": 600,
                "enabled": true,
                "primary_ns": primary_ns,
                "admin_email": format!("hostmaster@history-{suffix}.arpa"),
                "soa_refresh": 1800,
                "soa_retry": 300,
                "soa_expire": 1_209_600,
                "soa_minimum": 120,
                "ns": [primary_ns, second_ns]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated:?}");
    assert_eq!(updated.expect("updated")["primary_ns"], primary_ns);

    let (status, history) = admin
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/config-history"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let history = history.expect("history");
    let history = history.as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["action"], "updated");
    assert_eq!(history[1]["action"], "created");
    let changed: Vec<&str> = history[0]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| change["field"].as_str().unwrap())
        .collect();
    for field in ["default_ttl", "primary_ns", "ns", "soa_refresh"] {
        assert!(changed.contains(&field), "missing change {field}");
    }
    let initial_revision = history[1]["id"].as_i64().unwrap();

    let (status, restored) = admin
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/config-history/{initial_revision}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored:?}");
    let restored = restored.expect("restored zone");
    assert_eq!(restored["default_ttl"], 300);
    assert_eq!(restored["description"], "");
    assert_eq!(restored["primary_ns"], serde_json::Value::Null);
    assert_eq!(restored["ns"], serde_json::Value::Null);
    let restored_serial: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE id = $1")
        .bind(Uuid::parse_str(&zone_id).unwrap())
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    assert_eq!(restored_serial, (initial_serial + 2) % 4_294_967_296);

    let (status, history) = admin
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/config-history"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let history = history.expect("history after restore");
    let history = history.as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0]["action"], "restored");
    assert_eq!(history[0]["restored_from"], initial_revision);

    let reader = common::harness_for_org(admin.organization_id, &["neodns.zone.read"]).await;
    let (status, _) = reader
        .call(
            "GET",
            &format!("/v1/zones/{zone_id}/config-history"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = reader
        .call(
            "POST",
            &format!("/v1/zones/{zone_id}/config-history/{initial_revision}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
