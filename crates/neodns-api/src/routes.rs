//! Route table and cross-cutting HTTP layers.

use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::HeaderValue;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post, put};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;
use crate::{
    auth, preview, publications, rate_limit, records, services, settings, snapshot, system, zones,
};

/// Builds the complete router.
#[allow(clippy::too_many_lines)]
pub fn router(state: AppState) -> Router {
    let body_limit = state.config.body_limit;
    Router::new()
        .route("/v1/auth/login", get(auth::login))
        .route("/v1/auth/callback", get(auth::callback))
        .route("/v1/auth/session", get(auth::session))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/record-types", get(records::list_record_types))
        .route("/v1/record-types/{code}", put(records::update_record_type))
        .route("/v1/zones", get(zones::list_zones).post(zones::create_zone))
        .route(
            "/v1/zones/{zone_id}",
            get(zones::get_zone)
                .put(zones::update_zone)
                .delete(zones::delete_zone),
        )
        .route(
            "/v1/zones/{zone_id}/records",
            get(records::list_records).post(records::create_record),
        )
        .route("/v1/zones/{zone_id}/history", get(records::history))
        .route("/v1/zones/{zone_id}/warnings", get(zones::zone_warnings))
        .route(
            "/v1/zones/{zone_id}/config-history",
            get(zones::zone_config_history),
        )
        .route(
            "/v1/zones/{zone_id}/config-history/{revision_id}/restore",
            post(zones::restore_zone_config),
        )
        .route(
            "/v1/zones/{zone_id}/history/{revision_id}/restore",
            post(records::restore),
        )
        .route(
            "/v1/records/{record_id}",
            get(records::get_record)
                .put(records::update_record)
                .delete(records::delete_record),
        )
        .route("/v1/system/info", get(system::info))
        .route("/v1/system/changelog", get(system::changelog))
        .route("/v1/audit", get(system::audit))
        .route("/v1/dns/snapshot", get(snapshot::snapshot))
        .route("/v1/dns/engine/status", get(publications::engine_status))
        .route("/v1/dns/engine/freeze", post(publications::freeze))
        .route("/v1/dns/engine/resume", post(publications::resume))
        .route(
            "/v1/dns/commands",
            get(publications::list_commands).post(publications::enqueue_command),
        )
        .route("/v1/dns/commands/{id}", get(publications::get_command))
        .route(
            "/v1/dns/commands/{id}/result",
            post(publications::command_result),
        )
        .route("/v1/dns/publications", post(publications::report))
        .route("/v1/dns/publications/retry", post(publications::retry))
        .route("/v1/dns/heartbeat", post(publications::heartbeat))
        .route("/v1/services", get(services::services))
        .route(
            "/v1/settings/dns",
            get(settings::get_settings).put(settings::update_settings),
        )
        .route(
            "/v1/settings/dns/capabilities",
            get(settings::get_settings_capabilities),
        )
        .route(
            "/v1/settings/dns/revisions",
            get(settings::list_settings_revisions),
        )
        .route(
            "/v1/settings/dns/revisions/{id}",
            get(settings::get_settings_revision),
        )
        .route(
            "/v1/settings/dns/revisions/{id}/restore",
            post(settings::restore_settings_revision),
        )
        .route("/v1/dns/preview", post(preview::preview))
        .route("/healthz", get(system::health))
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!(
                    "http",
                    method = %request.method(),
                    path = %request.uri().path()
                )
            },
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit::enforce,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    if path.starts_with("/v1/") {
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    response
}
