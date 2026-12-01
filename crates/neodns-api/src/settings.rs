//! Engine settings for the DNS agent.

use axum::Json;
use axum::extract::State;
use neodns_core::{Actor, Permission};

use crate::auth::CurrentSession;
use crate::dto::{SettingsDto, SettingsUpdateRequest};
use crate::error::{ApiError, Problem};
use crate::state::AppState;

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
