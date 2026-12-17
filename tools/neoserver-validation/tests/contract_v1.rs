//! Contract-v1 validation for NeoDNS against a simulated NeoServer.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch};
use axum::{Json, Router};
use neodns_neoserver_validation::ZoneConsumer;
use neosdk::{SdkError, SecretString};
use serde_json::{Value, json};

const TOKEN: &str = "delegated-token";

#[derive(Clone, Default)]
struct MockState {
    last_headers: Arc<Mutex<BTreeMap<String, String>>>,
}

fn capture(headers: &HeaderMap, state: &MockState) {
    let map = headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.to_owned()))
        })
        .collect();
    *state.last_headers.lock().expect("headers") = map;
}

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {TOKEN}").as_str())
}

fn versioned(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            ("content-type", "application/json"),
            ("x-neoserver-api-version", "v1"),
        ],
        Json(body).to_string(),
    )
        .into_response()
}

fn problem(status: u16, kind: &str) -> Response {
    (
        StatusCode::from_u16(status).expect("status"),
        [("content-type", "application/problem+json")],
        json!({
            "type": kind,
            "title": "Request failed",
            "status": status
        })
        .to_string(),
    )
        .into_response()
}

fn zone(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "organization_id": "01900000-0000-7000-8000-000000000010",
        "organization_slug": "homelab",
        "name": name,
        "description": "validation zone",
        "default_ttl": 300,
        "enabled": true,
        "primary_ns": null,
        "admin_email": null,
        "soa_refresh": null,
        "soa_retry": null,
        "soa_expire": null,
        "soa_minimum": null,
        "ns": null,
        "created_by": "01900000-0000-7000-8000-000000000011",
        "created_at": "2026-12-17T10:00:00Z",
        "updated_at": "2026-12-17T10:00:00Z"
    })
}

async fn capabilities(State(state): State<MockState>, headers: HeaderMap) -> Response {
    capture(&headers, &state);
    if !authorized(&headers) {
        return problem(401, "urn:test:unauthorized");
    }
    versioned(
        StatusCode::OK,
        json!({
            "api_version": "v1",
            "supported_versions": ["v1"],
            "capabilities": [{"name": "zones", "version": 2}],
            "limits": {"default_page_size": 25, "max_page_size": 100}
        }),
    )
}

async fn zones(
    State(state): State<MockState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    capture(&headers, &state);
    if !authorized(&headers) {
        return problem(401, "urn:test:unauthorized");
    }
    let query = uri.query().unwrap_or_default();
    let body = if query.contains("cursor=zone-page-2") {
        json!({
            "items": [zone("01900000-0000-7000-8000-000000000002", "second.arpa.")],
            "next_cursor": null
        })
    } else {
        json!({
            "items": [zone("01900000-0000-7000-8000-000000000001", "example.arpa.")],
            "next_cursor": "zone-page-2"
        })
    };
    let mut response = versioned(StatusCode::OK, body);
    response
        .headers_mut()
        .insert(header::ETAG, "\"zones-1\"".parse().expect("etag"));
    response
}

async fn update_zone(
    State(state): State<MockState>,
    Path(_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    capture(&headers, &state);
    if !authorized(&headers) {
        return problem(401, "urn:test:unauthorized");
    }
    if headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        != Some("\"zones-1\"")
    {
        return problem(412, "urn:test:precondition-failed");
    }
    if headers.get("idempotency-key").is_none() || body["enabled"] != false {
        return problem(400, "urn:test:invalid-request");
    }
    let mut response = versioned(StatusCode::OK, json!({"updated": true}));
    response
        .headers_mut()
        .insert(header::ETAG, "\"zones-2\"".parse().expect("etag"));
    response
}

async fn start() -> (MockState, String) {
    let state = MockState::default();
    let app = Router::new()
        .route("/api/capabilities", get(capabilities))
        .route("/api/zones", get(zones))
        .route("/api/zones/{id}", patch(update_zone))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, format!("http://{address}/api"))
}

#[tokio::test]
async fn neodns_consumes_zones_cursor_etag_and_idempotent_patch() {
    let (state, base_url) = start().await;
    let consumer = ZoneConsumer::new(&base_url, SecretString::new(TOKEN), true).expect("consumer");

    let first = consumer.fetch_zones(None, 1).await.expect("first zones");
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].name, "example.arpa.");
    let cursor = first.next_cursor.expect("next cursor");

    let second = consumer
        .fetch_zones(Some(cursor), 1)
        .await
        .expect("second zones");
    assert_eq!(second.items[0].name, "second.arpa.");
    assert!(!second.has_next());

    let (snapshot, etag) = consumer
        .fetch_zones_with_etag(1)
        .await
        .expect("zones with etag");
    assert_eq!(snapshot.items[0].name, "example.arpa.");
    let etag = etag.expect("etag");
    assert_eq!(etag, "\"zones-1\"");

    consumer
        .disable_zone(
            "01900000-0000-7000-8000-000000000001",
            &etag,
            "zone-disable-1",
        )
        .await
        .expect("disable zone");
    let headers = state.last_headers.lock().expect("headers").clone();
    assert_eq!(
        headers.get("if-match").map(String::as_str),
        Some("\"zones-1\"")
    );
    assert_eq!(
        headers.get("idempotency-key").map(String::as_str),
        Some("zone-disable-1")
    );
    assert_eq!(
        headers.get("x-neoserver-api-version").map(String::as_str),
        Some("v1")
    );

    let error = consumer
        .disable_zone(
            "01900000-0000-7000-8000-000000000001",
            "\"stale\"",
            "zone-disable-2",
        )
        .await
        .expect_err("stale etag");
    match error {
        SdkError::Api(problem) => {
            assert_eq!(problem.status, 412);
            assert_eq!(problem.kind, "urn:test:precondition-failed");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}
