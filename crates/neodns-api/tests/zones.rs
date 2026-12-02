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
