//! Shared helpers for the HTTP integration tests.

#![allow(dead_code)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use neodns_api::{ApiConfig, AppState, ControlOrganization, router};
use neodns_auth::{Principal, SecretCipher, SessionService, SessionSettings, TokenBundle};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

pub async fn pool() -> PgPool {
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
    neodns_core::audit::ensure_chain(&pool)
        .await
        .expect("cannot ensure the audit chain");
    pool
}

pub fn principal_in(
    organization_id: Uuid,
    organization_slug: &str,
    permissions: &[&str],
) -> Principal {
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

pub fn tokens() -> TokenBundle {
    TokenBundle {
        access_token: "access".to_owned(),
        refresh_token: None,
        id_token: None,
        access_expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        aal: Some(2),
        amr: vec!["pwd".to_owned(), "totp".to_owned()],
    }
}

pub struct Harness {
    pub app: Router,
    pub cookie: String,
    pub csrf: String,
    pub organization_id: Uuid,
    pub pool: PgPool,
}

pub async fn harness(permissions: &[&str]) -> Harness {
    harness_for_org(Uuid::now_v7(), permissions).await
}

pub async fn control_harness(permissions: &[&str]) -> Harness {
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

pub async fn harness_for_org(organization_id: Uuid, permissions: &[&str]) -> Harness {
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

pub async fn harness_with(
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
            revalidate_after: chrono::Duration::zero(),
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
    pub async fn call(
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

pub const ALL: &[&str] = &[
    "neodns.zone.read",
    "neodns.zone.write",
    "neodns.record.read",
    "neodns.record.write",
    "neodns.settings.read",
    "neodns.settings.write",
    "neodns.services.read",
    "neodns.publication.read",
    "neodns.publication.retry",
    "neodns.publication.control",
    "neodns.admin",
];

pub async fn snapshot_call(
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

pub async fn publication_call(app: Router, token: &str, body: Value) -> StatusCode {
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

pub async fn service_post_json(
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
