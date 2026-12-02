//! Engine-neutral DNS snapshot endpoint.

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::dto::SnapshotDto;
use crate::error::{ApiError, Problem};
use crate::service_auth;
use crate::state::AppState;

/// Returns the complete DNS snapshot for a DNS engine.
///
/// This endpoint is for service-to-service consumption, not for the console. It
/// requires the deployment's snapshot token and is intentionally not scoped to a
/// user session. Consumers apply the snapshot and reconcile by `version`/ETag.
#[utoipa::path(
    get,
    path = "/v1/dns/snapshot",
    tag = "dns",
    responses(
        (status = 200, body = SnapshotDto),
        (status = 304, description = "Snapshot unchanged"),
        (status = 401, body = Problem),
        (status = 423, body = Problem),
        (status = 503, body = Problem)
    )
)]
pub async fn snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    service_auth::authorize(&state, &headers)?;

    let engine = state.config.dns_engine.as_str();
    if state.publications.is_frozen(engine).await? {
        let problem = Problem {
            kind: "https://neodns.local/problems/423".to_owned(),
            title: StatusCode::LOCKED
                .canonical_reason()
                .unwrap_or("locked")
                .to_owned(),
            status: 423,
            detail: "publication is frozen by an operator".to_owned(),
        };
        return Ok((StatusCode::LOCKED, Json(problem)).into_response());
    }
    let snapshot = state.snapshots.load_for_engine(engine).await?;
    let etag = format!("\"{}\"", snapshot.version);
    let unchanged = headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == etag || value == "*");
    if unchanged {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        insert_headers(&mut response, &etag)?;
        return Ok(response);
    }

    let mut response = Json(SnapshotDto::from(snapshot)).into_response();
    insert_headers(&mut response, &etag)?;
    Ok(response)
}

fn insert_headers(response: &mut Response, etag: &str) -> Result<(), ApiError> {
    let value = HeaderValue::from_str(etag).map_err(|error| {
        tracing::error!(error = %error, "cannot build snapshot ETag");
        ApiError::Internal
    })?;
    response.headers_mut().insert(ETAG, value);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(())
}
