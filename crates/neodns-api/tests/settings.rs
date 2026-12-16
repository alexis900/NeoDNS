//! Engine and installation settings tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, control_harness, harness, harness_with};
use neodns_api::{ApiConfig, ControlOrganization};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn dns_settings_default_blank_and_validate_forwarders() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_settings WHERE engine = 'bind'")
        .execute(&admin.pool)
        .await
        .expect("clear settings");
    let (status, settings) = admin.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::OK);
    let settings = settings.expect("settings");
    assert_eq!(settings["engine"], "bind");
    assert_eq!(settings["forwarders"].as_array().unwrap().len(), 0);
    assert_eq!(settings["recursion"], false);
    assert_eq!(settings["dnssec_validation"], true);
    assert_eq!(settings["allow_query"], json!(["any"]));
    assert_eq!(settings["listen_on_v6"], false);
    assert_eq!(settings["port"], 53);
    assert_eq!(settings["bind_options"]["options"], json!({}));
    assert_eq!(settings["bind_options"]["views"], json!({}));

    let (status, updated) = admin
        .call(
            "PUT",
            "/v1/settings/dns",
            true,
            Some(json!({
                "forwarders": ["8.8.8.8"],
                "recursion": true,
                "dnssec_validation": true,
                "listen_addresses": [],
                "allow_transfer": [],
                "allow_query": ["192.0.2.0/24"],
                "listen_on_v6": true,
                "port": 5353
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let updated = updated.expect("updated settings");
    assert_eq!(updated["forwarders"][0], "8.8.8.8");
    assert_eq!(updated["allow_query"][0], "192.0.2.0/24");
    assert_eq!(updated["listen_on_v6"], true);
    assert_eq!(updated["port"], 5353);

    for body in [
        json!({
            "forwarders": [],
            "allow_query": ["any; }; zone \"x\""],
            "port": 53
        }),
        json!({
            "forwarders": [],
            "allow_query": ["any"],
            "port": 0
        }),
    ] {
        let (status, _) = admin
            .call("PUT", "/v1/settings/dns", true, Some(body))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _) = admin
        .call(
            "PUT",
            "/v1/settings/dns",
            true,
            Some(json!({
                "forwarders": ["not-an-ip"],
                "recursion": true,
                "dnssec_validation": true,
                "listen_addresses": [],
                "allow_transfer": []
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let reader = harness(&["neodns.settings.read"]).await;
    let (status, _) = reader
        .call(
            "PUT",
            "/v1/settings/dns",
            true,
            Some(json!({
                "forwarders": [],
                "recursion": false,
                "dnssec_validation": true,
                "listen_addresses": [],
                "allow_transfer": []
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for body in [
        json!({ "bind_options": { "unknown": {} } }),
        json!({ "bind_options": { "options": { "unsupported": true } } }),
    ] {
        let (status, _) = admin
            .call("PUT", "/v1/settings/dns", true, Some(body))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (status, updated) = admin
        .call(
            "PUT",
            "/v1/settings/dns",
            true,
            Some(json!({
                "forwarders": [],
                "recursion": false,
                "dnssec_validation": true,
                "listen_addresses": [],
                "allow_transfer": [],
                "bind_options": { "views": {} }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        updated.expect("updated")["bind_options"]["views"],
        json!({})
    );
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn installation_settings_are_limited_to_the_control_organization() {
    let control_id = Uuid::now_v7();
    let config = ApiConfig {
        snapshot_token: Some("test-snapshot-token".to_owned()),
        control_organization: Some(ControlOrganization { id: control_id }),
        ..ApiConfig::default()
    };
    let control = harness_with(control_id, "homelab", ALL, config.clone()).await;
    let (status, _) = control.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::OK);

    let other = harness_with(Uuid::now_v7(), "other", ALL, config).await;
    let (status, _) = other.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = other
        .call("GET", "/v1/settings/dns/revisions", false, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = other
        .call("GET", "/v1/settings/dns/capabilities", false, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = other
        .call(
            "PUT",
            "/v1/settings/dns",
            true,
            Some(json!({
                "forwarders": [],
                "recursion": false,
                "dnssec_validation": true,
                "listen_addresses": [],
                "allow_transfer": ["0.0.0.0/0"]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = other
        .call("POST", "/v1/dns/publications/retry", true, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn global_operations_fail_closed_without_a_control_organization() {
    let config = ApiConfig {
        snapshot_token: Some("test-snapshot-token".to_owned()),
        control_organization: None,
        ..ApiConfig::default()
    };
    let session = harness_with(Uuid::now_v7(), "homelab", ALL, config).await;
    for (method, path, csrf) in [
        ("GET", "/v1/settings/dns", false),
        ("POST", "/v1/dns/publications/retry", true),
    ] {
        let (status, _) = session.call(method, path, csrf, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
}
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn control_organization_is_matched_by_id_not_slug() {
    let config = ApiConfig {
        snapshot_token: Some("test-snapshot-token".to_owned()),
        control_organization: Some(ControlOrganization { id: Uuid::now_v7() }),
        ..ApiConfig::default()
    };
    let impostor = harness_with(Uuid::now_v7(), "homelab", ALL, config).await;
    let (status, _) = impostor.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn settings_revisions_are_listed_diffed_and_restored() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_settings_revisions")
        .execute(&admin.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM dns_settings WHERE engine = 'bind'")
        .execute(&admin.pool)
        .await
        .unwrap();

    let first = json!({
        "forwarders": ["8.8.8.8"],
        "recursion": true,
        "dnssec_validation": true,
        "listen_addresses": [],
        "allow_transfer": [],
        "allow_query": ["192.0.2.0/24"],
        "listen_on_v6": true,
        "port": 5353
    });
    let second = json!({
        "forwarders": [],
        "recursion": false,
        "dnssec_validation": true,
        "listen_addresses": [],
        "allow_transfer": [],
        "allow_query": ["any"],
        "listen_on_v6": false,
        "port": 53
    });
    for body in [&first, &second] {
        let (status, _) = admin
            .call("PUT", "/v1/settings/dns", true, Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, list) = admin
        .call("GET", "/v1/settings/dns/revisions", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let list = list.expect("revisions");
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["action"], "updated");
    assert_eq!(list[1]["action"], "created");
    let created_id = list[1]["id"].as_i64().unwrap();
    assert_eq!(list[1]["config_hash"].as_str().unwrap().len(), 64);

    let (status, detail) = admin
        .call(
            "GET",
            &format!("/v1/settings/dns/revisions/{created_id}"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let detail = detail.expect("revision detail");
    let changes = detail["changes"].as_array().unwrap();
    for (field, before, after) in [
        ("allow_query", json!(["any"]), json!(["192.0.2.0/24"])),
        ("listen_on_v6", json!(false), json!(true)),
        ("port", json!(53), json!(5353)),
        ("recursion", json!(false), json!(true)),
    ] {
        let change = changes
            .iter()
            .find(|change| change["field"] == field)
            .unwrap_or_else(|| panic!("missing change for {field}"));
        assert_eq!(change["before"], before);
        assert_eq!(change["after"], after);
    }

    let (status, restored) = admin
        .call(
            "POST",
            &format!("/v1/settings/dns/revisions/{created_id}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let restored = restored.expect("restored settings");
    assert_eq!(restored["allow_query"], json!(["192.0.2.0/24"]));
    assert_eq!(restored["listen_on_v6"], true);
    assert_eq!(restored["port"], 5353);
    assert_eq!(restored["recursion"], true);

    let (status, list) = admin
        .call("GET", "/v1/settings/dns/revisions", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let list = list.expect("revisions after restore");
    assert_eq!(list.as_array().unwrap().len(), 3);
    assert_eq!(list[0]["action"], "restored");
    assert_eq!(list[0]["restored_from"], created_id);

    let (status, current) = admin.call("GET", "/v1/settings/dns", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        current.expect("current")["allow_query"],
        json!(["192.0.2.0/24"])
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'dns.settings.restored' AND resource_id = 'bind'",
    )
    .fetch_one(&admin.pool)
    .await
    .unwrap();
    assert!(audited >= 1);

    let config = ApiConfig {
        snapshot_token: Some("test-snapshot-token".to_owned()),
        control_organization: Some(ControlOrganization {
            id: admin.organization_id,
        }),
        ..ApiConfig::default()
    };
    let reader = harness_with(
        admin.organization_id,
        "homelab",
        &["neodns.settings.read"],
        config,
    )
    .await;
    let (status, _) = reader
        .call("GET", "/v1/settings/dns/revisions", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = reader
        .call(
            "GET",
            &format!("/v1/settings/dns/revisions/{created_id}"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = reader
        .call(
            "POST",
            &format!("/v1/settings/dns/revisions/{created_id}/restore"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = admin
        .call("GET", "/v1/settings/dns/revisions/999999999", false, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn settings_capabilities_come_from_the_agent_or_minimum_matrix() {
    let admin = control_harness(ALL).await;
    sqlx::query("DELETE FROM dns_agents WHERE engine = 'bind'")
        .execute(&admin.pool)
        .await
        .unwrap();

    let (status, capabilities) = admin
        .call("GET", "/v1/settings/dns/capabilities", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let capabilities = capabilities.expect("minimum capabilities");
    assert_eq!(capabilities["source"], "minimum");
    assert_eq!(capabilities["settings_schema_version"], 1);
    assert_eq!(capabilities["sections"].as_array().unwrap().len(), 6);
    assert_eq!(capabilities["engine_version"], serde_json::Value::Null);

    let (status, _) = common::service_post_json(
        admin.app.clone(),
        "/v1/dns/heartbeat",
        "test-snapshot-token",
        json!({
            "engine": "bind",
            "agent_version": "0.6.0",
            "capabilities": {
                "engine_version": "BIND 9.20.30",
                "settings_schema_version": 1,
                "sections": ["options", "unknown", "views"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, capabilities) = admin
        .call("GET", "/v1/settings/dns/capabilities", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let capabilities = capabilities.expect("agent capabilities");
    assert_eq!(capabilities["source"], "agent");
    assert_eq!(capabilities["agent_version"], "0.6.0");
    assert_eq!(capabilities["engine_version"], "BIND 9.20.30");
    assert_eq!(capabilities["sections"], json!(["options", "views"]));

    let config = ApiConfig {
        snapshot_token: Some("test-snapshot-token".to_owned()),
        control_organization: Some(ControlOrganization {
            id: admin.organization_id,
        }),
        ..ApiConfig::default()
    };
    let reader = harness_with(
        admin.organization_id,
        "homelab",
        &["neodns.settings.read"],
        config,
    )
    .await;
    let (status, _) = reader
        .call("GET", "/v1/settings/dns/capabilities", false, None)
        .await;
    assert_eq!(status, StatusCode::OK);
}
