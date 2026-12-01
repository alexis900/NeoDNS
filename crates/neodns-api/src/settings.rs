//! Engine settings for the DNS agent.

use axum::Json;
use axum::extract::State;
use neodns_auth::AuthenticatedSession;
use neodns_core::{Actor, Permission};

use crate::auth::CurrentSession;
use crate::dto::{SettingsDto, SettingsUpdateRequest};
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
