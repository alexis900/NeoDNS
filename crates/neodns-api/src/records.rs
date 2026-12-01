//! Record endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use neodns_core::{NewRecord, Permission, RecordUpdate};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::CurrentSession;
use crate::dto::{
    CreateRecordRequest, RecordDto, RecordTypeDto, UpdateRecordRequest, UpdateRecordTypeRequest,
    parse_record_type,
};
use crate::error::{ApiError, Problem};
use crate::state::AppState;
use crate::zones::actor;

/// Query for the record type catalogue.
#[derive(Debug, Default, Deserialize)]
pub struct RecordTypeQuery {
    /// Include disabled types. Requires `neodns.admin` and the control
    /// organization.
    #[serde(default)]
    pub include_disabled: bool,
}

/// Lists the enabled record types from the catalogue.
#[utoipa::path(
    get,
    path = "/v1/record-types",
    tag = "records",
    params(("include_disabled" = Option<bool>, Query, description = "Include disabled types (control organization only)")),
    responses(
        (status = 200, body = Vec<RecordTypeDto>),
        (status = 403, body = Problem)
    )
)]
pub async fn list_record_types(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Query(query): Query<RecordTypeQuery>,
) -> Result<Json<Vec<RecordTypeDto>>, ApiError> {
    // The catalogue is metadata: any authenticated user needs it to render the
    // editor, including users whose permissions only include record.write.
    let types = if query.include_disabled {
        session.principal.require(Permission::Admin)?;
        crate::settings::require_control_organization(&state, &session)?;
        state.records.all_types().await?
    } else {
        state.records.types().await?
    };
    Ok(Json(types.into_iter().map(RecordTypeDto::from).collect()))
}

/// Enables or disables one record type.
#[utoipa::path(
    put,
    path = "/v1/record-types/{code}",
    tag = "records",
    params(("code" = String, Path, description = "Record type code")),
    request_body = UpdateRecordTypeRequest,
    responses(
        (status = 200, body = RecordTypeDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn update_record_type(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(code): Path<String>,
    Json(body): Json<UpdateRecordTypeRequest>,
) -> Result<Json<RecordTypeDto>, ApiError> {
    session.principal.require(Permission::Admin)?;
    crate::settings::require_control_organization(&state, &session)?;
    let kind = parse_record_type(&code)?;
    let info = state
        .records
        .set_type_enabled(
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor(&session),
            kind,
            body.enabled,
        )
        .await?;
    Ok(Json(RecordTypeDto::from(info)))
}

/// Lists the records of a zone.
#[utoipa::path(
    get,
    path = "/v1/zones/{zone_id}/records",
    tag = "records",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    responses(
        (status = 200, body = Vec<RecordDto>),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn list_records(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
) -> Result<Json<Vec<RecordDto>>, ApiError> {
    session.principal.require(Permission::RecordRead)?;
    let records = state
        .records
        .list(session.principal.organization_id, zone_id)
        .await?;
    Ok(Json(records.into_iter().map(RecordDto::from).collect()))
}

/// Reads one record.
#[utoipa::path(
    get,
    path = "/v1/records/{record_id}",
    tag = "records",
    params(("record_id" = Uuid, Path, description = "Record id")),
    responses(
        (status = 200, body = RecordDto),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn get_record(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(record_id): Path<Uuid>,
) -> Result<Json<RecordDto>, ApiError> {
    session.principal.require(Permission::RecordRead)?;
    let record = state
        .records
        .get(session.principal.organization_id, record_id)
        .await?;
    Ok(Json(record.into()))
}

/// Creates a record inside a zone of the session's organization.
#[utoipa::path(
    post,
    path = "/v1/zones/{zone_id}/records",
    tag = "records",
    params(("zone_id" = Uuid, Path, description = "Zone id")),
    request_body = CreateRecordRequest,
    responses(
        (status = 201, body = RecordDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem),
        (status = 404, body = Problem),
        (status = 409, body = Problem)
    )
)]
pub async fn create_record(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(zone_id): Path<Uuid>,
    Json(body): Json<CreateRecordRequest>,
) -> Result<(StatusCode, Json<RecordDto>), ApiError> {
    session.principal.require(Permission::RecordWrite)?;
    let record_type = parse_record_type(&body.record_type)?;
    let record = state
        .records
        .create(
            session.principal.organization_id,
            &session.principal.organization_slug,
            zone_id,
            &actor(&session),
            NewRecord {
                name: body.name,
                record_type,
                ttl: body.ttl,
                value: body.value,
                priority: body.priority,
                weight: body.weight,
                port: body.port,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(record.into())))
}

/// Replaces the mutable fields of a record.
#[utoipa::path(
    put,
    path = "/v1/records/{record_id}",
    tag = "records",
    params(("record_id" = Uuid, Path, description = "Record id")),
    request_body = UpdateRecordRequest,
    responses(
        (status = 200, body = RecordDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem),
        (status = 404, body = Problem),
        (status = 409, body = Problem)
    )
)]
pub async fn update_record(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(record_id): Path<Uuid>,
    Json(body): Json<UpdateRecordRequest>,
) -> Result<Json<RecordDto>, ApiError> {
    session.principal.require(Permission::RecordWrite)?;
    let record = state
        .records
        .update(
            session.principal.organization_id,
            &session.principal.organization_slug,
            record_id,
            &actor(&session),
            RecordUpdate {
                name: body.name,
                ttl: body.ttl,
                value: body.value,
                priority: body.priority,
                weight: body.weight,
                port: body.port,
            },
        )
        .await?;
    Ok(Json(record.into()))
}

/// Deletes a record.
#[utoipa::path(
    delete,
    path = "/v1/records/{record_id}",
    tag = "records",
    params(("record_id" = Uuid, Path, description = "Record id")),
    responses(
        (status = 204),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn delete_record(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(record_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    session.principal.require(Permission::RecordWrite)?;
    state
        .records
        .delete(
            session.principal.organization_id,
            &session.principal.organization_slug,
            record_id,
            &actor(&session),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
