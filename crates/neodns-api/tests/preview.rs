//! Publication preview tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, control_harness, harness};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_renders_the_plan_without_writing() {
    let harness = control_harness(ALL).await;
    let (status, _) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "preview.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = harness
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": "ignored.arpa" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, before_settings) = harness.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let proposed_recursion = !before_settings
        .as_ref()
        .and_then(|settings| settings["recursion"].as_bool())
        .unwrap_or(false);
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&harness.pool)
        .await
        .unwrap();
    let (status, body) = harness
        .call(
            "POST",
            "/v1/dns/preview",
            true,
            Some(json!({
                "settings": {
                    "forwarders": ["192.0.2.53"],
                    "recursion": proposed_recursion,
                    "dnssec_validation": false,
                    "listen_addresses": ["192.0.2.10"],
                    "allow_transfer": ["192.0.2.0/24"]
                },
                "bind": {
                    "bind_zones_dir": "/srv/zones",
                    "bind_directory": "/var/cache/bind",
                    "primary_ns": "ns1.preview.arpa",
                    "admin_email": "hostmaster.preview.arpa",
                    "allow_query": ["192.0.2.0/24"]
                },
                "include_zone_files": false
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let body = body.expect("preview body");
    assert_eq!(body["changed"], true);
    assert_eq!(body["settings"]["recursion"], proposed_recursion);
    assert_eq!(body["settings"]["allow_query"], json!(["192.0.2.0/24"]));
    let zones = body["zones"].as_array().unwrap();
    assert!(zones.iter().any(|zone| zone["name"] == "preview.arpa"));
    assert!(zones.iter().any(|zone| zone["name"] == "ignored.arpa"));
    assert!(
        body["named_conf"]
            .as_str()
            .unwrap()
            .contains("forwarders { 192.0.2.53; };")
    );
    assert!(body["diff"].as_array().unwrap().iter().any(
        |line| line["kind"] == "added" && line["text"].as_str().unwrap().contains("forwarders")
    ));
    assert!(body["zone_files"].is_null());
    let preview_zone = zones
        .iter()
        .find(|zone| zone["name"] == "preview.arpa")
        .expect("preview zone");
    assert_eq!(preview_zone["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(body["checks"].as_array().unwrap().len(), 5);

    // The preview must not persist settings or write audit events.
    let (status, after_settings) = harness.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_settings, before_settings);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&harness.pool)
        .await
        .unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_rejects_an_invalid_proposal() {
    let harness = control_harness(ALL).await;
    let (status, _) = harness
        .call(
            "POST",
            "/v1/dns/preview",
            true,
            Some(json!({
                "settings": { "forwarders": ["1.1.1.1; }; zone \"x\""] }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_requires_the_control_organization() {
    let harness = harness(ALL).await;
    let (status, _) = harness
        .call("POST", "/v1/dns/preview", true, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_requires_settings_read() {
    let harness = control_harness(&["neodns.zone.read"]).await;
    let (status, _) = harness
        .call("POST", "/v1/dns/preview", true, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_rejects_unsafe_bind_options() {
    let harness = control_harness(ALL).await;
    for bind in [
        json!({ "primary_ns": "ns; zone \"x\"" }),
        json!({ "admin_email": "hostmaster; zone \"x\"" }),
        json!({ "release": "../escape" }),
        json!({ "allow_query": ["any; }; zone \"x\""] }),
        json!({ "port": 0 }),
        json!({ "bind_zones_dir": "/srv/\"escape" }),
    ] {
        let (status, body) = harness
            .call(
                "POST",
                "/v1/dns/preview",
                true,
                Some(json!({ "bind": bind })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_can_request_agent_validation() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_agent_commands")
        .execute(&admin.pool)
        .await
        .unwrap();
    let (status, body) = admin
        .call(
            "POST",
            "/v1/dns/preview",
            true,
            Some(json!({ "validate_with_agent": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let command_id = body.expect("preview")["validation_command_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, heartbeat) = common::service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({ "engine": "bind" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{heartbeat:?}");
    let command = heartbeat.expect("heartbeat")["command"].clone();
    assert_eq!(command["id"], command_id);
    assert_eq!(command["kind"], "validate");

    let (status, _) = common::service_post_json(
        admin.app.clone(),
        &format!("/v1/dns/commands/{command_id}/result"),
        "test-snapshot-token",
        json!({
            "engine": "bind",
            "success": true,
            "result": "named-checkconf accepted 1 zone"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, command) = admin
        .call(
            "GET",
            &format!("/v1/dns/commands/{command_id}"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{command:?}");
    let command = command.expect("command");
    assert_eq!(command["state"], "done");
    assert_eq!(command["result"], "named-checkconf accepted 1 zone");
    assert!(command.get("payload").is_none());
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn preview_validation_uses_the_proposed_settings() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_agent_commands")
        .execute(&admin.pool)
        .await
        .unwrap();
    let (status, body) = admin
        .call(
            "POST",
            "/v1/dns/preview",
            true,
            Some(json!({
                "settings": {
                    "allow_query": ["192.0.2.0/24"],
                    "listen_on_v6": true,
                    "port": 5353
                },
                "validate_with_agent": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let id = body.expect("preview")["validation_command_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM dns_agent_commands WHERE id = $1")
            .bind(Uuid::parse_str(&id).unwrap())
            .fetch_one(&admin.pool)
            .await
            .unwrap();
    assert_eq!(
        payload["snapshot"]["settings"]["allow_query"],
        json!(["192.0.2.0/24"])
    );
    assert_eq!(payload["snapshot"]["settings"]["listen_on_v6"], true);
    assert_eq!(payload["snapshot"]["settings"]["port"], 5353);
}
