//! Engine-neutral DNS snapshot endpoint.

use axum::Json;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq as _;

use crate::dto::SnapshotDto;
use crate::error::{ApiError, Problem};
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
        (status = 503, body = Problem)
    )
)]
pub async fn snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let expected = state
        .config
        .snapshot_token
        .as_deref()
        .ok_or(ApiError::SnapshotUnavailable)?;
    let provided = bearer(&headers).ok_or(ApiError::Unauthenticated)?;
    if provided.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Err(ApiError::Unauthenticated);
    }

    let snapshot = state.snapshots.load().await?;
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

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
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
