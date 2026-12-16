//! Engine and installation settings tests.

mod common;

use axum::http::StatusCode;
use common::{ALL, control_harness, harness, harness_with};
use neodns_api::{ApiConfig, ControlOrganization};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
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
