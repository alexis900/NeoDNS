//! HTTP integration tests. They need PostgreSQL:
//!
//! ```text
//! TEST_DATABASE_URL=postgres://neodns:neodns@localhost:5432/neodns \
//!   cargo test -p neodns-api -- --ignored
//! ```

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use neodns_api::{ApiConfig, AppState, ControlOrganization, router};
use neodns_auth::{Principal, SecretCipher, SessionService, SessionSettings, TokenBundle};
use neodns_core::{Actor, NewZone};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to an empty PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("cannot connect to TEST_DATABASE_URL");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("cannot migrate test database");
    pool
}

fn principal_in(organization_id: Uuid, organization_slug: &str, permissions: &[&str]) -> Principal {
    Principal {
        subject_id: Uuid::now_v7(),
        organization_id,
        organization_slug: organization_slug.to_owned(),
        display_name: Some("Test User".to_owned()),
        email: Some("test@example.com".to_owned()),
        permissions: permissions
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        aal: 2,
        amr: vec!["pwd".to_owned(), "totp".to_owned()],
    }
}

fn tokens() -> TokenBundle {
    TokenBundle {
        access_token: "access".to_owned(),
        refresh_token: None,
        id_token: None,
        access_expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        aal: Some(2),
        amr: vec!["pwd".to_owned(), "totp".to_owned()],
    }
}

struct Harness {
    app: Router,
    cookie: String,
    csrf: String,
    organization_id: Uuid,
    pool: PgPool,
}

async fn harness(permissions: &[&str]) -> Harness {
    harness_for_org(Uuid::now_v7(), permissions).await
}

async fn control_harness(permissions: &[&str]) -> Harness {
    let organization_id = Uuid::now_v7();
    harness_with(
        organization_id,
        "homelab",
        permissions,
        ApiConfig {
            snapshot_token: Some("test-snapshot-token".to_owned()),
            control_organization: Some(ControlOrganization {
                id: organization_id,
            }),
            ..ApiConfig::default()
        },
    )
    .await
}

async fn harness_for_org(organization_id: Uuid, permissions: &[&str]) -> Harness {
    harness_with(
        organization_id,
        "homelab",
        permissions,
        ApiConfig {
            snapshot_token: Some("test-snapshot-token".to_owned()),
            ..ApiConfig::default()
        },
    )
    .await
}

async fn harness_with(
    organization_id: Uuid,
    organization_slug: &str,
    permissions: &[&str],
    config: ApiConfig,
) -> Harness {
    let pool = pool().await;
    let sessions = Arc::new(SessionService::new(
        pool.clone(),
        SecretCipher::new(&[9_u8; 32]).expect("key"),
        None,
        SessionSettings {
            ttl: chrono::Duration::hours(1),
        },
    ));
    let principal = principal_in(organization_id, organization_slug, permissions);
    let session = sessions
        .create(&principal, &tokens())
        .await
        .expect("cannot create session");
    let state = AppState::new(pool.clone(), config, sessions, None);
    Harness {
        app: router(state),
        cookie: format!("neodns_session={}", session.session_token),
        csrf: session.csrf_token,
        organization_id,
        pool,
    }
}

impl Harness {
    async fn call(
        &self,
        method: &str,
        path: &str,
        csrf: bool,
        body: Option<Value>,
    ) -> (StatusCode, Option<Value>) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("cookie", &self.cookie);
        if csrf {
            request = request.header("x-csrf-token", &self.csrf);
        }
        let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
        let request = request
            .header("content-type", "application/json")
            .body(body)
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = if bytes.is_empty() {
            None
        } else {
            serde_json::from_slice(&bytes).ok()
        };
        (status, value)
    }
}

const ALL: &[&str] = &[
    "neodns.zone.read",
    "neodns.zone.write",
    "neodns.record.read",
    "neodns.record.write",
    "neodns.settings.read",
    "neodns.settings.write",
    "neodns.services.read",
    "neodns.publication.read",
    "neodns.publication.retry",
    "neodns.admin",
];

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn health_answers() {
    let harness = harness(ALL).await;
    let (status, body) = harness.call("GET", "/healthz", false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["status"], "ok");
}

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

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn anonymous_requests_are_rejected() {
    let harness = harness(ALL).await;
    let request = Request::builder()
        .uri("/v1/zones")
        .body(Body::empty())
        .unwrap();
    let response = harness.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

async fn snapshot_call(
    app: Router,
    token: Option<&str>,
    if_none_match: Option<&str>,
) -> (StatusCode, Option<Value>, Option<String>) {
    let mut request = Request::builder().uri("/v1/dns/snapshot");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(etag) = if_none_match {
        request = request.header("if-none-match", etag);
    }
    let response = app
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let value = if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    (status, value, etag)
}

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

async fn publication_call(app: Router, token: &str, body: Value) -> StatusCode {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dns/publications")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    response.status()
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

async fn service_post_json(
    app: Router,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Option<Value>) {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let value = if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    (status, value)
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
                "allow_transfer": []
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated.unwrap()["forwarders"][0], "8.8.8.8");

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
