//! Engine settings for the DNS agent.

use axum::Json;
use axum::extract::{Path, Query, State};
use neodns_auth::AuthenticatedSession;
use neodns_core::{Actor, AgentCapabilities, Permission, settings_changes};

use crate::auth::CurrentSession;
use crate::dto::{
    SettingsCapabilitiesDto, SettingsChangeDto, SettingsDto, SettingsRevisionDto,
    SettingsRevisionQuery, SettingsRevisionSummaryDto, SettingsUpdateRequest,
};
use crate::error::{ApiError, Problem};
use crate::state::AppState;

/// Installation-wide engine settings and retries belong to the deployment's
/// control organization, not to any organization that happens to hold the
/// permission.
pub(crate) fn require_control_organization(
    state: &AppState,
    session: &AuthenticatedSession,
) -> Result<(), ApiError> {
    // No control organization means no organization may run global operations.
    // This is the fail-closed counterpart of an unrestricted OIDC login.
    let Some(control) = state.config.control_organization.as_ref() else {
        return Err(ApiError::ControlOrganization);
    };
    if session.principal.organization_id != control.id {
        return Err(ApiError::ControlOrganization);
    }
    Ok(())
}

/// Returns the settings published to the configured DNS engine.
#[utoipa::path(
    get,
    path = "/v1/settings/dns",
    tag = "settings",
    responses(
        (status = 200, body = SettingsDto),
        (status = 403, body = Problem)
    )
)]
pub async fn get_settings(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<Json<SettingsDto>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    require_control_organization(&state, &session)?;
    let settings = state.settings.load(&state.config.dns_engine).await?;
    Ok(Json(settings.into()))
}

/// Replaces the settings published to the configured DNS engine.
#[utoipa::path(
    put,
    path = "/v1/settings/dns",
    tag = "settings",
    request_body = SettingsUpdateRequest,
    responses(
        (status = 200, body = SettingsDto),
        (status = 403, body = Problem),
        (status = 400, body = Problem)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Json(body): Json<SettingsUpdateRequest>,
) -> Result<Json<SettingsDto>, ApiError> {
    session.principal.require(Permission::SettingsWrite)?;
    require_control_organization(&state, &session)?;
    let actor = Actor {
        id: session.principal.subject_id,
        email: session.principal.email.clone(),
    };
    let settings = state
        .settings
        .update(
            &state.config.dns_engine,
            &body.into(),
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor,
        )
        .await?;
    Ok(Json(settings.into()))
}

/// Lists the engine settings revisions, newest first.
#[utoipa::path(
    get,
    path = "/v1/settings/dns/revisions",
    tag = "settings",
    params(SettingsRevisionQuery),
    responses(
        (status = 200, body = Vec<SettingsRevisionSummaryDto>),
        (status = 403, body = Problem)
    )
)]
pub async fn list_settings_revisions(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Query(query): Query<SettingsRevisionQuery>,
) -> Result<Json<Vec<SettingsRevisionSummaryDto>>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    require_control_organization(&state, &session)?;
    let revisions = state
        .settings
        .revisions(
            &state.config.dns_engine,
            query.limit.unwrap_or(50),
            query.offset.unwrap_or(0),
        )
        .await?;
    Ok(Json(
        revisions
            .into_iter()
            .map(SettingsRevisionSummaryDto::from)
            .collect(),
    ))
}

/// Returns one settings revision and the diff against the current settings.
#[utoipa::path(
    get,
    path = "/v1/settings/dns/revisions/{id}",
    tag = "settings",
    params(("id" = i64, Path, description = "Revision row id")),
    responses(
        (status = 200, body = SettingsRevisionDto),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn get_settings_revision(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(id): Path<i64>,
) -> Result<Json<SettingsRevisionDto>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    require_control_organization(&state, &session)?;
    let revision = state
        .settings
        .revision(&state.config.dns_engine, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let current = state.settings.load(&state.config.dns_engine).await?;
    let changes = settings_changes(&current, &revision.config)
        .into_iter()
        .map(SettingsChangeDto::from)
        .collect();
    Ok(Json(SettingsRevisionDto {
        id: revision.id,
        engine: revision.engine,
        action: revision.action,
        restored_from: revision.restored_from,
        config: revision.config.into(),
        config_hash: revision.config_hash,
        actor_id: revision.actor_id,
        actor_email: revision.actor_email,
        created_at: revision.created_at,
        changes,
    }))
}

/// Restores one settings revision as a new revision.
#[utoipa::path(
    post,
    path = "/v1/settings/dns/revisions/{id}/restore",
    tag = "settings",
    params(("id" = i64, Path, description = "Revision row id")),
    responses(
        (status = 200, body = SettingsDto),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn restore_settings_revision(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Path(id): Path<i64>,
) -> Result<Json<SettingsDto>, ApiError> {
    session.principal.require(Permission::SettingsWrite)?;
    require_control_organization(&state, &session)?;
    let actor = Actor {
        id: session.principal.subject_id,
        email: session.principal.email.clone(),
    };
    let settings = state
        .settings
        .restore(
            &state.config.dns_engine,
            id,
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor,
        )
        .await?;
    Ok(Json(settings.into()))
}

/// Returns the option sections and schema supported by the engine agent.
#[utoipa::path(
    get,
    path = "/v1/settings/dns/capabilities",
    tag = "settings",
    responses(
        (status = 200, body = SettingsCapabilitiesDto),
        (status = 403, body = Problem)
    )
)]
pub async fn get_settings_capabilities(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<Json<SettingsCapabilitiesDto>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    require_control_organization(&state, &session)?;
    let engine_state = state
        .publications
        .engine_state(&state.config.dns_engine)
        .await?;
    let (source, agent_version, engine_version, settings_schema_version, sections) =
        if let Some(engine_state) = engine_state {
            let agent_version = engine_state.agent_version.clone();
            let status_version = engine_state
                .status
                .as_ref()
                .and_then(|status| status.version.clone());
            if let Some(capabilities) = engine_state.capabilities {
                let capabilities = capabilities.sanitized();
                (
                    "agent".to_owned(),
                    agent_version,
                    capabilities.engine_version.or(status_version),
                    capabilities.settings_schema_version,
                    capabilities.sections,
                )
            } else {
                let minimum = AgentCapabilities::minimum();
                (
                    "minimum".to_owned(),
                    agent_version,
                    status_version.or(minimum.engine_version),
                    minimum.settings_schema_version,
                    minimum.sections,
                )
            }
        } else {
            let minimum = AgentCapabilities::minimum();
            (
                "minimum".to_owned(),
                None,
                minimum.engine_version,
                minimum.settings_schema_version,
                minimum.sections,
            )
        };
    Ok(Json(SettingsCapabilitiesDto {
        source,
        agent_version,
        engine_version,
        settings_schema_version,
        sections,
    }))
}
