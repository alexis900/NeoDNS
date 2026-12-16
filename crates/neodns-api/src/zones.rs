//! Zone endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use neodns_core::{
    Actor, NewZone, Permission, ZoneConfigChange, ZoneOptions, ZoneUpdate, zone_config_changes,
};
use uuid::Uuid;

use crate::auth::CurrentSession;
use crate::dto::{
    CreateZoneRequest, UpdateZoneRequest, ZoneConfigChangeDto, ZoneConfigHistoryQuery,
    ZoneConfigRevisionDto, ZoneDto, ZoneQuery, ZoneWarningDto,
};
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
                options: ZoneOptions {
                    primary_ns: body.primary_ns,
                    admin_email: body.admin_email,
                    soa_refresh: body.soa_refresh,
                    soa_retry: body.soa_retry,
                    soa_expire: body.soa_expire,
                    soa_minimum: body.soa_minimum,
                    ns: body.ns,
                },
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
                options: ZoneOptions {
                    primary_ns: body.primary_ns,
                    admin_email: body.admin_email,
                    soa_refresh: body.soa_refresh,
                    soa_retry: body.soa_retry,
                    soa_expire: body.soa_expire,
                    soa_minimum: body.soa_minimum,
                    ns: body.ns,
                },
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

/// Returns non-blocking glue and delegation warnings for one zone.
#[utoipa::path(
    get,
    path = "/v1/zones/{zone_id}/warnings",
    tag = "zones",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    responses(
        (status = 200, body = Vec<ZoneWarningDto>),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn zone_warnings(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
) -> Result<Json<Vec<ZoneWarningDto>>, ApiError> {
    session.principal.require(Permission::ZoneRead)?;
    let warnings = state
        .zones
        .warnings(session.principal.organization_id, zone_id)
        .await?;
    Ok(Json(
        warnings
            .into_iter()
            .map(|warning| ZoneWarningDto {
                code: warning.code,
                subject: warning.subject,
                message: warning.message,
            })
            .collect(),
    ))
}

/// Lists the configuration revisions of one zone, newest first.
#[utoipa::path(
    get,
    path = "/v1/zones/{zone_id}/config-history",
    tag = "zones",
    params(
        ("zone_id" = Uuid, Path, description = "Zone id"),
        ZoneConfigHistoryQuery
    ),
    responses(
        (status = 200, body = Vec<ZoneConfigRevisionDto>),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn zone_config_history(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
    Query(query): Query<ZoneConfigHistoryQuery>,
) -> Result<Json<Vec<ZoneConfigRevisionDto>>, ApiError> {
    session.principal.require(Permission::ZoneRead)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let mut revisions = state
        .zones
        .config_history(
            session.principal.organization_id,
            zone_id,
            limit + 1,
            query.offset.unwrap_or(0),
        )
        .await?;
    let extra = if i64::try_from(revisions.len()).unwrap_or(i64::MAX) > limit {
        revisions.pop()
    } else {
        None
    };
    let mut out = Vec::with_capacity(revisions.len());
    for (index, revision) in revisions.iter().enumerate() {
        let older = if index + 1 < revisions.len() {
            Some(&revisions[index + 1])
        } else {
            extra.as_ref()
        };
        let changes = zone_config_changes(older.map(|older| &older.config), &revision.config)
            .into_iter()
            .map(ZoneConfigChangeDto::from)
            .collect();
        out.push(ZoneConfigRevisionDto {
            id: revision.id,
            zone_id: revision.zone_id,
            action: revision.action.clone(),
            restored_from: revision.restored_from,
            config_hash: revision.config_hash.clone(),
            actor_id: revision.actor_id,
            actor_email: revision.actor_email.clone(),
            created_at: revision.created_at,
            changes,
        });
    }
    Ok(Json(out))
}

/// Restores one zone configuration revision as a new revision.
#[utoipa::path(
    post,
    path = "/v1/zones/{zone_id}/config-history/{revision_id}/restore",
    tag = "zones",
    params(
        ("zone_id" = Uuid, Path, description = "Zone id"),
        ("revision_id" = i64, Path, description = "Revision row id")
    ),
    responses(
        (status = 200, body = ZoneDto),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn restore_zone_config(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path((zone_id, revision_id)): Path<(Uuid, i64)>,
) -> Result<Json<ZoneDto>, ApiError> {
    session.principal.require(Permission::ZoneWrite)?;
    let zone = state
        .zones
        .restore_config(
            session.principal.organization_id,
            &session.principal.organization_slug,
            zone_id,
            revision_id,
            &actor(&session),
        )
        .await?;
    Ok(Json(zone.into()))
}

impl From<ZoneConfigChange> for ZoneConfigChangeDto {
    fn from(change: ZoneConfigChange) -> Self {
        Self {
            field: change.field,
            before: change.before,
            after: change.after,
        }
    }
}
