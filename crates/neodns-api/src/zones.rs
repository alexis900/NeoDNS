//! Zone endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use neodns_core::{Actor, NewZone, Permission, ZoneUpdate};
use uuid::Uuid;

use crate::auth::CurrentSession;
use crate::dto::{CreateZoneRequest, UpdateZoneRequest, ZoneDto, ZoneQuery};
use crate::error::{ApiError, Problem};
use crate::state::AppState;

/// Lists the zones of the session's organization.
#[utoipa::path(
    get,
    path = "/v1/zones",
    tag = "zones",
    params(ZoneQuery),
    responses(
        (status = 200, body = Vec<ZoneDto>),
        (status = 401, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn list_zones(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Query(query): Query<ZoneQuery>,
) -> Result<Json<Vec<ZoneDto>>, ApiError> {
    session.principal.require(Permission::ZoneRead)?;
    let zones = state
        .zones
        .list(
            session.principal.organization_id,
            query.search.as_deref(),
            query.limit.unwrap_or(100),
            query.offset.unwrap_or(0),
        )
        .await?;
    Ok(Json(zones.into_iter().map(ZoneDto::from).collect()))
}

/// Reads one zone.
#[utoipa::path(
    get,
    path = "/v1/zones/{zone_id}",
    tag = "zones",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    responses(
        (status = 200, body = ZoneDto),
        (status = 404, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn get_zone(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
) -> Result<Json<ZoneDto>, ApiError> {
    session.principal.require(Permission::ZoneRead)?;
    let zone = state
        .zones
        .get(session.principal.organization_id, zone_id)
        .await?;
    Ok(Json(zone.into()))
}

/// Creates a zone in the session's organization.
#[utoipa::path(
    post,
    path = "/v1/zones",
    tag = "zones",
    request_body = CreateZoneRequest,
    responses(
        (status = 201, body = ZoneDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem),
        (status = 409, body = Problem)
    )
)]
pub async fn create_zone(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Json(body): Json<CreateZoneRequest>,
) -> Result<(StatusCode, Json<ZoneDto>), ApiError> {
    session.principal.require(Permission::ZoneWrite)?;
    let zone = state
        .zones
        .create(
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor(&session),
            NewZone {
                name: body.name,
                description: body.description,
                default_ttl: body.default_ttl,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(zone.into())))
}

/// Replaces the mutable fields of a zone.
#[utoipa::path(
    put,
    path = "/v1/zones/{zone_id}",
    tag = "zones",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    request_body = UpdateZoneRequest,
    responses(
        (status = 200, body = ZoneDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem),
        (status = 404, body = Problem),
        (status = 409, body = Problem)
    )
)]
pub async fn update_zone(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
    Json(body): Json<UpdateZoneRequest>,
) -> Result<Json<ZoneDto>, ApiError> {
    session.principal.require(Permission::ZoneWrite)?;
    let zone = state
        .zones
        .update(
            session.principal.organization_id,
            &session.principal.organization_slug,
            zone_id,
            &actor(&session),
            ZoneUpdate {
                name: body.name,
                description: body.description,
                default_ttl: body.default_ttl,
                enabled: body.enabled,
            },
        )
        .await?;
    Ok(Json(zone.into()))
}

/// Deletes a zone and all of its records.
#[utoipa::path(
    delete,
    path = "/v1/zones/{zone_id}",
    tag = "zones",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    responses(
        (status = 204),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn delete_zone(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    session.principal.require(Permission::ZoneWrite)?;
    state
        .zones
        .delete(
            session.principal.organization_id,
            &session.principal.organization_slug,
            zone_id,
            &actor(&session),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn actor(session: &neodns_auth::AuthenticatedSession) -> Actor {
    Actor {
        id: session.principal.subject_id,
        email: session.principal.email.clone(),
    }
}
