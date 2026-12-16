//! Snapshot, publication, heartbeat and services tests.

mod common;

use axum::http::StatusCode;
use common::{
    ALL, control_harness, harness, harness_for_org, publication_call, service_post_json,
    snapshot_call,
};
use neodns_core::{Actor, NewZone};
use serde_json::{Value, json};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn snapshot_requires_service_token_and_is_engine_neutral() {
    let first = harness(ALL).await;
    let second = harness(ALL).await;
    let actor = Actor {
        id: first.organization_id,
        email: None,
    };
    let zones = neodns_core::ZoneService::new(first.pool.clone());
    zones
        .create(
            first.organization_id,
            "homelab",
            &actor,
            NewZone {
                name: "alpha.arpa".to_owned(),
                description: String::new(),
                default_ttl: 300,
                options: neodns_core::ZoneOptions::default(),
            },
        )
        .await
        .expect("first zone");
    zones
        .create(
            second.organization_id,
            "homelab",
            &actor,
            NewZone {
                name: "beta.arpa".to_owned(),
                description: String::new(),
                default_ttl: 600,
                options: neodns_core::ZoneOptions::default(),
            },
        )
        .await
        .expect("second zone");

    let (status, _, _) = snapshot_call(first.app.clone(), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = snapshot_call(first.app.clone(), Some("wrong-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body, etag) =
        snapshot_call(first.app.clone(), Some("test-snapshot-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    let body = body.expect("snapshot body");
    let names: Vec<&str> = body["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| zone["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"alpha.arpa"));
    assert!(names.contains(&"beta.arpa"));
    assert!(body["version"].as_str().unwrap().len() >= 32);
    assert!(etag.is_some());

    let (status, body, _) = snapshot_call(
        first.app.clone(),
        Some("test-snapshot-token"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_none());
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn services_status_requires_admin_and_reports_snapshot() {
    let admin = harness(ALL).await;
    let (status, body) = admin.call("GET", "/v1/services", false, None).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let body = body.expect("services body");
    assert_eq!(body["snapshot"]["configured"], true);
    assert!(body["snapshot"]["version"].as_str().unwrap().len() >= 32);
    assert_eq!(
        body["snapshot"]["endpoint"],
        "http://localhost:8081/v1/dns/snapshot"
    );

    let reader = harness(&["neodns.zone.read"]).await;
    let (status, _) = reader.call("GET", "/v1/services", false, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn publication_reports_drive_services_status() {
    let admin = harness(ALL).await;
    let (status, _) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "published.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, snapshot, _) =
        snapshot_call(admin.app.clone(), Some("test-snapshot-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    let snapshot = snapshot.expect("snapshot");
    let version = snapshot["version"].as_str().unwrap().to_owned();
    let zones: Vec<Value> = snapshot["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| json!({ "zone_id": zone["id"], "state": "applied" }))
        .collect();
    assert!(!zones.is_empty());

    let body = json!({ "engine": "bind", "version": version, "zones": zones });
    assert_eq!(
        publication_call(admin.app.clone(), "test-snapshot-token", body.clone()).await,
        StatusCode::NO_CONTENT
    );
    let (_, services) = admin.call("GET", "/v1/services", false, None).await;
    let services = services.expect("services");
    assert_eq!(services["publication"]["state"], "applied");
    assert_eq!(services["publication"]["drift"], false);
    assert_eq!(services["publication"]["applied_version"], version);

    let failed = json!({
        "engine": "bind",
        "version": version,
        "zones": snapshot["zones"].as_array().unwrap().iter().map(|zone| json!({
            "zone_id": zone["id"],
            "state": "failed",
            "error": "rndc reconfig failed"
        })).collect::<Vec<_>>(),
    });
    assert_eq!(
        publication_call(admin.app.clone(), "test-snapshot-token", failed).await,
        StatusCode::NO_CONTENT
    );
    let (_, services) = admin.call("GET", "/v1/services", false, None).await;
    let services = services.expect("services");
    assert_eq!(services["publication"]["state"], "failed");
    assert_eq!(services["publication"]["drift"], true);
    assert_eq!(
        services["publication"]["last_error"],
        "rndc reconfig failed"
    );

    assert_eq!(
        publication_call(admin.app.clone(), "wrong-token", body).await,
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn publication_reports_are_idempotent_and_reject_stale_versions() {
    let admin = harness(ALL).await;
    let (status, _) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "idempotent.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, snapshot, _) =
        snapshot_call(admin.app.clone(), Some("test-snapshot-token"), None).await;
    let snapshot = snapshot.expect("snapshot");
    let version = snapshot["version"].as_str().unwrap().to_owned();
    let zones: Vec<Value> = snapshot["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| json!({ "zone_id": zone["id"], "state": "applied" }))
        .collect();
    let body = json!({ "engine": "bind", "version": version, "zones": zones });

    assert_eq!(
        publication_call(admin.app.clone(), "test-snapshot-token", body.clone()).await,
        StatusCode::NO_CONTENT
    );
    let first_applied: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT applied_at FROM dns_publications WHERE engine = 'bind' AND version = $1 LIMIT 1",
    )
    .bind(&version)
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        publication_call(admin.app.clone(), "test-snapshot-token", body.clone()).await,
        StatusCode::NO_CONTENT
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dns_publication_events WHERE engine = 'bind' AND version = $1",
    )
    .bind(&version)
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        i64::try_from(snapshot["zones"].as_array().unwrap().len()).unwrap()
    );
    let second_applied: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT applied_at FROM dns_publications WHERE engine = 'bind' AND version = $1 LIMIT 1",
    )
    .bind(&version)
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    assert_eq!(first_applied, second_applied);

    let stale = json!({
        "engine": "bind",
        "version": "stale-version",
        "zones": body["zones"].clone(),
    });
    assert_eq!(
        publication_call(admin.app.clone(), "test-snapshot-token", stale).await,
        StatusCode::CONFLICT
    );

    let mut partial = body["zones"].as_array().unwrap().clone();
    partial.push(json!({ "zone_id": Uuid::now_v7(), "state": "applied" }));
    assert_eq!(
        publication_call(
            admin.app.clone(),
            "test-snapshot-token",
            json!({ "engine": "bind", "version": version, "zones": partial }),
        )
        .await,
        StatusCode::NO_CONTENT
    );
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn heartbeat_and_retry_drive_agent_refresh() {
    let admin = control_harness(ALL).await;
    let body = json!({ "engine": "bind", "agent_version": "test" });

    let (status, _) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "wrong",
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.unwrap()["refresh_requested"], false);

    let (status, _) = admin
        .call("POST", "/v1/dns/publications/retry", true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = response.unwrap();
    assert_eq!(response["refresh_requested"], true);
    let sequence = response["refresh_request_seq"].as_i64().unwrap();

    // Without ACK the request is still pending.
    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.unwrap()["refresh_request_seq"], sequence);

    let ack = json!({
        "engine": "bind",
        "agent_version": "test",
        "ack_refresh_seq": sequence,
    });
    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        ack,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.unwrap()["refresh_requested"], false);

    let (_, services) = admin.call("GET", "/v1/services", false, None).await;
    let services = services.expect("services");
    assert_eq!(services["agent"]["engine"], "bind");
    assert_eq!(services["agent"]["agent_version"], "test");
    assert_eq!(services["agent"]["stale"], false);

    sqlx::query(
        "UPDATE dns_agents SET last_seen_at = now() - interval '10 minutes' WHERE engine = 'bind'",
    )
    .execute(&admin.pool)
    .await
    .expect("age the heartbeat");
    let (_, services) = admin.call("GET", "/v1/services", false, None).await;
    assert_eq!(services.expect("services")["agent"]["stale"], true);

    let reader = harness(&["neodns.zone.read"]).await;
    let (status, _) = reader
        .call("POST", "/v1/dns/publications/retry", true, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn heartbeat_detects_a_restored_store() {
    let admin = control_harness(ALL).await;
    let floor: i64 =
        sqlx::query_scalar("SELECT max_confirmed_sequence FROM dns_agents WHERE engine = 'bind'")
            .fetch_optional(&admin.pool)
            .await
            .unwrap()
            .unwrap_or(0);
    let base = u64::try_from(floor).unwrap() + 1000;
    let heartbeat = |sequence: u64, release: &'static str| {
        json!({
            "engine": "bind",
            "agent_version": "test",
            "confirmed_sequence": sequence,
            "confirmed_release": release,
        })
    };
    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        heartbeat(base, "release-5"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = response.unwrap();
    assert_eq!(response["restore_detected"], false);
    assert_eq!(response["required_sequence"], base);

    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        heartbeat(base - 1, "release-4"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = response.unwrap();
    assert_eq!(response["restore_detected"], true);
    assert_eq!(response["required_sequence"], base);

    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        heartbeat(base, "other-release"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.unwrap()["restore_detected"], true);

    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        heartbeat(base + 1, "release-6"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = response.unwrap();
    assert_eq!(response["restore_detected"], false);
    assert_eq!(response["required_sequence"], base + 1);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn heartbeat_floor_stays_consistent_under_concurrency() {
    let admin = control_harness(ALL).await;
    let floor: i64 =
        sqlx::query_scalar("SELECT max_confirmed_sequence FROM dns_agents WHERE engine = 'bind'")
            .fetch_optional(&admin.pool)
            .await
            .unwrap()
            .unwrap_or(0);
    let base = u64::try_from(floor).unwrap() + 10_000;
    let call = |sequence: u64, release: &'static str| {
        service_post_json(
            admin.app.clone(),
            "/v1/dns/heartbeat",
            "test-snapshot-token",
            json!({
                "engine": "bind",
                "agent_version": "test",
                "confirmed_sequence": sequence,
                "confirmed_release": release,
            }),
        )
    };

    let newer = tokio::spawn(call(base + 10, "newer"));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let (old_status, old_body) = call(base + 5, "older").await;
    let (new_status, new_body) = newer.await.unwrap();
    assert_eq!(new_status, StatusCode::OK);
    assert_eq!(old_status, StatusCode::OK);
    assert_eq!(new_body.unwrap()["restore_detected"], false);
    assert_eq!(old_body.unwrap()["restore_detected"], true);

    let state: (i64, Option<String>) = sqlx::query_as(
        "SELECT max_confirmed_sequence, max_confirmed_release
           FROM dns_agents WHERE engine = 'bind'",
    )
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    assert_eq!(state.0, i64::try_from(base + 10).unwrap());
    assert_eq!(state.1.as_deref(), Some("newer"));

    let (status, body) = call(base + 10, "other").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["restore_detected"], true);
    let state: (i64, Option<String>) = sqlx::query_as(
        "SELECT max_confirmed_sequence, max_confirmed_release
           FROM dns_agents WHERE engine = 'bind'",
    )
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    assert_eq!(state.1.as_deref(), Some("newer"));

    let (status, body) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({ "engine": "bind", "agent_version": "test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["restore_detected"], true);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn concurrent_heartbeats_consume_a_refresh_only_once() {
    let admin = control_harness(ALL).await;
    let (status, _) = admin
        .call("POST", "/v1/dns/publications/retry", true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let body = json!({ "engine": "bind", "agent_version": "test" });
    let first = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        body.clone(),
    );
    let second = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        body.clone(),
    );
    let ((status_a, response_a), (status_b, response_b)) = tokio::join!(first, second);
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(status_b, StatusCode::OK);
    let sequences: Vec<i64> = [response_a, response_b]
        .into_iter()
        .flatten()
        .filter_map(|response| response["refresh_request_seq"].as_i64())
        .collect();
    assert!(!sequences.is_empty());
    assert!(sequences.iter().all(|sequence| *sequence == sequences[0]));

    let ack = json!({
        "engine": "bind",
        "agent_version": "test",
        "ack_refresh_seq": sequences[0],
    });
    let (status, response) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        ack,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response.unwrap()["refresh_requested"], false);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn services_sections_follow_permissions() {
    let services_only = harness(&["neodns.services.read"]).await;
    let (status, body) = services_only.call("GET", "/v1/services", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let body = body.expect("services");
    assert!(body["publication"].is_null());
    assert!(body["agent"].is_null());

    let publication = harness(&["neodns.services.read", "neodns.publication.read"]).await;
    let (status, body) = publication.call("GET", "/v1/services", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let body = body.expect("services");
    assert!(!body["publication"].is_null());
    // Installation-wide heartbeat and BIND topology are control-only.
    assert!(body["agent"].is_null());
    assert!(body["bind"].is_null());

    let (status, _) = publication
        .call("POST", "/v1/dns/publications/retry", true, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn services_publication_is_scoped_to_the_session_organization() {
    let alpha = harness(ALL).await;
    let beta = harness_for_org(Uuid::now_v7(), ALL).await;
    let (status, _) = alpha
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "alpha.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = beta
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "beta.arpa", "default_ttl": 300 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, snapshot, _) =
        snapshot_call(alpha.app.clone(), Some("test-snapshot-token"), None).await;
    let snapshot = snapshot.expect("snapshot");
    let version = snapshot["version"].as_str().unwrap().to_owned();
    let zones: Vec<Value> = snapshot["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| json!({ "zone_id": zone["id"], "state": "applied" }))
        .collect();
    assert_eq!(
        publication_call(
            alpha.app.clone(),
            "test-snapshot-token",
            json!({ "engine": "bind", "version": version, "zones": zones }),
        )
        .await,
        StatusCode::NO_CONTENT
    );

    let viewer = harness_for_org(
        alpha.organization_id,
        &["neodns.services.read", "neodns.publication.read"],
    )
    .await;
    let (status, services) = viewer.call("GET", "/v1/services", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let services = services.expect("services");
    assert_eq!(services["snapshot"]["zones"], 1);
    assert_eq!(services["publication"]["total_zones"], 1);
    let names: Vec<_> = services["publication"]["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|zone| zone["zone_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["alpha.arpa"]);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn freeze_stops_snapshot_delivery_until_resumed() {
    let admin = control_harness(ALL).await;
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/engine/freeze",
            true,
            Some(json!({ "reason": "maintenance window" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) = snapshot_call(admin.app.clone(), Some("test-snapshot-token"), None).await;
    assert_eq!(status, StatusCode::LOCKED);

    let (status, body) = admin
        .call("GET", "/v1/dns/engine/status", false, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let body = body.expect("status");
    assert_eq!(body["frozen"], true);
    assert_eq!(body["freeze_reason"], "maintenance window");

    let (status, _) = admin
        .call("POST", "/v1/dns/engine/resume", true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = snapshot_call(admin.app.clone(), Some("test-snapshot-token"), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn engine_controls_require_the_control_organization() {
    let tenant = harness(ALL).await;
    let (status, _) = tenant
        .call(
            "POST",
            "/v1/dns/engine/freeze",
            true,
            Some(json!({ "reason": "no" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = tenant
        .call("POST", "/v1/dns/engine/resume", true, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = tenant
        .call("GET", "/v1/dns/engine/status", false, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let reader = control_harness(&["neodns.publication.read"]).await;
    let (status, _) = reader
        .call(
            "POST",
            "/v1/dns/engine/freeze",
            true,
            Some(json!({ "reason": "no" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reader
        .call("GET", "/v1/dns/engine/status", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn engine_status_compares_served_and_desired_serials() {
    let admin = control_harness(ALL).await;
    let name = format!("status-{}.arpa", Uuid::now_v7().simple());
    let (status, _) = admin
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": name.clone() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{name}");
    let desired: i64 = sqlx::query_scalar("SELECT soa_serial FROM zones WHERE name = $1")
        .bind(&name)
        .fetch_one(&admin.pool)
        .await
        .unwrap();
    let (status, _) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({
            "engine": "bind",
            "agent_version": "test",
            "status": {
                "collected_at": "2026-12-02T00:00:00Z",
                "version": "BIND 9.20.0",
                "raw": "server is up and running",
                "uptime_seconds": 93784,
                "last_reload_at": "2026-12-02T12:34:56Z",
                "zones": [{ "name": name, "serial": desired }]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = admin
        .call("GET", "/v1/dns/engine/status", false, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let body = body.expect("status");
    assert_eq!(body["version"], "BIND 9.20.0");
    assert_eq!(body["uptime_seconds"], 93784);
    assert_eq!(body["last_reload_at"], "2026-12-02T12:34:56Z");
    let zone = body["zones"]
        .as_array()
        .unwrap()
        .iter()
        .find(|zone| zone["name"] == name)
        .expect("zone status");
    assert_eq!(zone["desired_serial"], desired);
    assert_eq!(zone["served_serial"], desired);
    assert_eq!(zone["in_sync"], true);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn disabled_zones_are_removed_from_the_snapshot() {
    let tenant = harness(ALL).await;
    // A previous test may have frozen the shared engine after a rollback.
    sqlx::query("UPDATE dns_agents SET frozen_at = NULL, freeze_reason = NULL")
        .execute(&tenant.pool)
        .await
        .unwrap();
    let name = format!("disabled-{}.arpa", Uuid::now_v7().simple());
    let (status, _) = tenant
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": name.clone() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = tenant
        .call(
            "PUT",
            &format!("/v1/zones/{}", tenant_zone_id(&tenant, &name).await),
            true,
            Some(json!({ "name": name.clone(), "enabled": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, snapshot, _) =
        snapshot_call(tenant.app.clone(), Some("test-snapshot-token"), None).await;
    let snapshot = snapshot.expect("snapshot");
    assert!(
        snapshot["zones"]
            .as_array()
            .unwrap()
            .iter()
            .all(|zone| zone["name"] != name)
    );

    let (status, _) = tenant
        .call(
            "PUT",
            &format!("/v1/zones/{}", tenant_zone_id(&tenant, &name).await),
            true,
            Some(json!({ "name": name.clone(), "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, snapshot, _) =
        snapshot_call(tenant.app.clone(), Some("test-snapshot-token"), None).await;
    assert!(
        snapshot.expect("snapshot")["zones"]
            .as_array()
            .unwrap()
            .iter()
            .any(|zone| zone["name"] == name)
    );
}

async fn tenant_zone_id(harness: &common::Harness, name: &str) -> Uuid {
    let (status, zones) = harness.call("GET", "/v1/zones", false, None).await;
    assert_eq!(status, StatusCode::OK);
    zones
        .expect("zones")
        .as_array()
        .unwrap()
        .iter()
        .find(|zone| zone["name"] == name)
        .and_then(|zone| zone["id"].as_str())
        .and_then(|id| id.parse().ok())
        .expect("zone id")
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn commands_are_delivered_and_reported() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_agent_commands")
        .execute(&admin.pool)
        .await
        .unwrap();
    let (status, body) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "rollback" })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    let id = body.expect("command id")["id"].as_str().unwrap().to_owned();
    Uuid::parse_str(&id).expect("uuid");

    // A rollback freezes publication first so the next sync cannot overwrite it.
    let (status, body) = admin
        .call("GET", "/v1/dns/engine/status", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["frozen"], true);

    let (status, heartbeat) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({ "engine": "bind", "agent_version": "test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{heartbeat:?}");
    let command = heartbeat.expect("heartbeat")["command"].clone();
    assert_eq!(command["id"], id);
    assert_eq!(command["kind"], "rollback");

    let (status, _) = service_post_json(
        admin.app.clone(),
        &format!("/v1/dns/commands/{id}/result"),
        "test-snapshot-token",
        json!({ "engine": "bind", "success": true, "result": "rollback published" }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = admin
        .call("GET", "/v1/dns/commands?limit=10", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let record = body
        .expect("commands")
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["id"] == id)
        .expect("command record")
        .clone();
    assert_eq!(record["state"], "done");
    assert_eq!(record["result"], "rollback published");

    let (status, heartbeat) = service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({ "engine": "bind" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(heartbeat.expect("heartbeat")["command"].is_null());

    // Leave the shared test engine usable for the next test.
    let (status, _) = admin
        .call("POST", "/v1/dns/engine/resume", true, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn command_validation_and_permissions() {
    let admin = control_harness(ALL).await;
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "notify", "payload": { "zone": "-bad" } })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "evil" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "rollback", "payload": { "release": "../x" } })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "reload", "payload": { "zone": "Example.ARPA." } })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "reload", "payload": { "zone": "../x" } })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let reader = control_harness(&["neodns.publication.read"]).await;
    let (status, _) = reader
        .call(
            "POST",
            "/v1/dns/commands",
            true,
            Some(json!({ "kind": "reload" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = reader.call("GET", "/v1/dns/commands", false, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn engine_controls_require_csrf() {
    let admin = control_harness(ALL).await;
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/engine/freeze",
            false,
            Some(json!({ "reason": "no csrf" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = admin
        .call(
            "POST",
            "/v1/dns/commands",
            false,
            Some(json!({ "kind": "reload" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = admin
        .call("POST", "/v1/dns/engine/resume", false, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn command_results_require_the_service_token() {
    let admin = control_harness(ALL).await;
    let (status, _) = service_post_json(
        admin.app.clone(),
        "/v1/dns/commands/00000000-0000-0000-0000-000000000000/result",
        "wrong-token",
        json!({ "engine": "bind", "success": true, "result": "x" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
