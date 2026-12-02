//! Health, metadata and audit endpoints.

use axum::Json;
use axum::extract::{Query, State};
use neodns_core::Permission;
use serde::Serialize;

use crate::auth::CurrentSession;
use crate::dto::{AuditDto, AuditQuery};

const CHANGELOG: &str = include_str!("../../../CHANGELOG.md");
use crate::error::{ApiError, Problem};
use crate::state::AppState;

/// Liveness and database readiness.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "system",
    responses((status = 200, body = HealthDto), (status = 503))
)]
pub async fn health(State(state): State<AppState>) -> Result<Json<HealthDto>, ApiError> {
    let ready = match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => true,
        Err(error) => {
            tracing::error!(error = %error, "database health check failed");
            false
        }
    };
    if !ready {
        return Err(ApiError::Internal);
    }
    Ok(Json(HealthDto {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    }))
}

/// Health response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HealthDto {
    /// `ok` when the database answers.
    pub status: &'static str,
    /// Server version.
    pub version: &'static str,
}

/// Public application metadata used by the console.
#[utoipa::path(
    get,
    path = "/v1/system/info",
    tag = "system",
    responses((status = 200, body = InfoDto))
)]
pub async fn info(State(state): State<AppState>) -> Json<InfoDto> {
    Json(InfoDto {
        name: "NeoDNS",
        version: env!("CARGO_PKG_VERSION"),
        issuer: state.config.oidc_issuer.clone(),
    })
}

/// Application metadata.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct InfoDto {
    /// Product name.
    pub name: &'static str,
    /// Version.
    pub version: &'static str,
    /// NeoID issuer, for account links.
    pub issuer: String,
}

/// Changelog for the running version.
#[utoipa::path(
    get,
    path = "/v1/system/changelog",
    tag = "system",
    responses((status = 200, body = ChangelogDto))
)]
pub async fn changelog() -> Json<ChangelogDto> {
    let version = env!("CARGO_PKG_VERSION");
    Json(ChangelogDto {
        version,
        markdown: current_section(version),
    })
}

/// Changelog response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ChangelogDto {
    /// Running version.
    pub version: &'static str,
    /// Markdown for this version.
    pub markdown: String,
}

fn current_section(version: &str) -> String {
    let header = format!("## [{version}]");
    let mut section = Vec::new();
    let mut in_section = false;
    for line in CHANGELOG.lines() {
        if line.starts_with(&header) {
            in_section = true;
            section.push(line);
            continue;
        }
        if in_section {
            if line.starts_with("## [") {
                break;
            }
            section.push(line);
        }
    }
    if section.is_empty() {
        format!("## [{version}]\n\nNo changelog entry for this version.")
    } else {
        section.join("\n").trim().to_owned()
    }
}

/// Lists recent audit events of the session's organization.
#[utoipa::path(
    get,
    path = "/v1/audit",
    tag = "system",
    params(AuditQuery),
    responses(
        (status = 200, body = Vec<AuditDto>),
        (status = 403, body = Problem)
    )
)]
pub async fn audit(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Vec<AuditDto>>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    let events = state
        .audit
        .recent(
            session.principal.organization_id,
            query.limit.unwrap_or(50),
            query.offset.unwrap_or(0),
        )
        .await?;
    Ok(Json(events.into_iter().map(AuditDto::from).collect()))
}
