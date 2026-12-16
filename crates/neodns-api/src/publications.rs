//! Publication reports from DNS engine agents.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use neodns_core::{
    Actor, AgentCapabilities, EngineState, EngineStatusReport, EngineZoneStatus, Permission,
    PublicationReport, PublicationState, PublicationZone,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::CurrentSession;
use crate::error::{ApiError, Problem};
use crate::service_auth;
use crate::state::AppState;

/// Report body sent by an engine agent.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PublicationReportRequest {
    /// Engine key, for example `bind`.
    pub engine: String,
    /// Snapshot version that was applied.
    pub version: String,
    /// Per-zone result.
    pub zones: Vec<PublicationZoneRequest>,
}

/// Per-zone result.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PublicationZoneRequest {
    /// Zone id.
    pub zone_id: Uuid,
    /// `pending`, `applied` or `failed`.
    pub state: String,
    /// Failure detail.
    #[serde(default)]
    pub error: Option<String>,
}

/// Aggregated publication status returned by `/v1/services`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PublicationStatusDto {
    /// Engine key.
    pub engine: String,
    /// Last applied version.
    pub applied_version: Option<String>,
    /// Last successful publication.
    pub applied_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Zones in the current snapshot.
    pub total_zones: usize,
    /// Zones applied at the current version.
    pub applied_zones: usize,
    /// Zones with no current publication.
    pub pending_zones: usize,
    /// Zones reported as failed.
    pub failed_zones: usize,
    /// Whether the engine is behind the snapshot.
    pub drift: bool,
    /// `pending`, `applied` or `failed`.
    pub state: String,
    /// Last failure message.
    pub last_error: Option<String>,
    /// Per-zone status.
    pub zones: Vec<crate::services::ZonePublicationDto>,
}

impl From<neodns_core::PublicationSummary> for PublicationStatusDto {
    fn from(summary: neodns_core::PublicationSummary) -> Self {
        Self {
            engine: summary.engine,
            applied_version: summary.applied_version,
            applied_at: summary.applied_at,
            total_zones: summary.total_zones,
            applied_zones: summary.applied_zones,
            pending_zones: summary.pending_zones,
            failed_zones: summary.failed_zones,
            drift: summary.drift,
            state: summary.state.as_str().to_owned(),
            last_error: summary.last_error,
            zones: Vec::new(),
        }
    }
}

/// Records a heartbeat and returns whether a refresh was requested.
#[utoipa::path(
    post,
    path = "/v1/dns/heartbeat",
    tag = "dns",
    request_body = HeartbeatRequest,
    responses(
        (status = 200, body = HeartbeatResponse),
        (status = 401, body = Problem),
        (status = 503, body = Problem)
    )
)]
pub async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, ApiError> {
    service_auth::authorize(&state, &headers)?;
    if body.engine != state.config.dns_engine {
        return Err(ApiError::Validation(format!(
            "unknown engine {:?}; expected {:?}",
            body.engine, state.config.dns_engine
        )));
    }
    let status = body.status.map(EngineStatusReport::from);
    let capabilities = body.capabilities.map(AgentCapabilities::from);
    let (refresh_request_seq, restore_detected, required_sequence) = state
        .publications
        .heartbeat(
            &body.engine,
            body.agent_version.as_deref(),
            body.ack_refresh_seq,
            body.confirmed_sequence,
            body.confirmed_release.as_deref(),
            status.as_ref(),
            capabilities.as_ref(),
        )
        .await?;
    let command = state
        .publications
        .claim_command(&state.config.dns_engine)
        .await?;
    Ok(Json(HeartbeatResponse {
        refresh_requested: refresh_request_seq.is_some(),
        refresh_request_seq,
        restore_detected,
        required_sequence,
        command: command.map(|command| AgentCommandDto {
            id: command.id,
            kind: command.kind,
            payload: command.payload,
        }),
    }))
}

/// Requests the agent to reapply the snapshot on its next heartbeat.
#[utoipa::path(
    post,
    path = "/v1/dns/publications/retry",
    tag = "dns",
    responses(
        (status = 204),
        (status = 403, body = Problem)
    )
)]
pub async fn retry(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<StatusCode, ApiError> {
    session.principal.require(Permission::PublicationRetry)?;
    crate::settings::require_control_organization(&state, &session)?;
    state
        .publications
        .request_refresh(&state.config.dns_engine)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Heartbeat body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct HeartbeatRequest {
    /// Engine key.
    pub engine: String,
    /// Agent version.
    #[serde(default)]
    pub agent_version: Option<String>,
    /// Sequence delivered by a previous heartbeat and already applied.
    #[serde(default)]
    pub ack_refresh_seq: Option<i64>,
    /// Confirmed release sequence currently stored on the agent.
    #[serde(default)]
    pub confirmed_sequence: Option<u64>,
    /// Confirmed release name currently stored on the agent.
    #[serde(default)]
    pub confirmed_release: Option<String>,
    /// BIND status reported by the agent.
    #[serde(default)]
    pub status: Option<EngineStatusRequest>,
    /// Engine capabilities reported by the agent.
    #[serde(default)]
    pub capabilities: Option<AgentCapabilitiesRequest>,
}

/// Agent capabilities sent with the heartbeat.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentCapabilitiesRequest {
    /// Engine version reported by the agent, when known.
    #[serde(default)]
    pub engine_version: Option<String>,
    /// Settings schema version understood by the agent.
    #[serde(default)]
    pub settings_schema_version: u32,
    /// Option sections understood by the agent.
    #[serde(default)]
    pub sections: Vec<String>,
}

impl From<AgentCapabilitiesRequest> for AgentCapabilities {
    fn from(request: AgentCapabilitiesRequest) -> Self {
        Self {
            engine_version: request.engine_version,
            settings_schema_version: request.settings_schema_version,
            sections: request.sections,
        }
        .sanitized()
    }
}

/// BIND status sent by the agent.
#[derive(Debug, Deserialize, ToSchema)]
pub struct EngineStatusRequest {
    /// Collection time.
    pub collected_at: chrono::DateTime<chrono::Utc>,
    /// Engine version.
    #[serde(default)]
    pub version: Option<String>,
    /// Raw `rndc status` output.
    #[serde(default)]
    pub raw: Option<String>,
    /// Uptime parsed from `rndc status`, in seconds.
    #[serde(default)]
    pub uptime_seconds: Option<u64>,
    /// Last reconfiguration reported by BIND.
    #[serde(default)]
    pub last_reload_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Serial served per zone.
    #[serde(default)]
    pub zones: Vec<EngineZoneStatusRequest>,
}

/// Serial served for one zone.
#[derive(Debug, Deserialize, ToSchema)]
pub struct EngineZoneStatusRequest {
    /// Absolute zone name.
    pub name: String,
    /// Serial reported by the engine.
    #[serde(default)]
    pub serial: Option<u32>,
}

impl From<EngineStatusRequest> for EngineStatusReport {
    fn from(request: EngineStatusRequest) -> Self {
        Self {
            collected_at: request.collected_at,
            version: request
                .version
                .map(|value| value.chars().take(200).collect()),
            raw: request.raw.map(|value| value.chars().take(4000).collect()),
            uptime_seconds: request.uptime_seconds,
            last_reload_at: request.last_reload_at,
            zones: request
                .zones
                .into_iter()
                .take(5000)
                .map(|zone| EngineZoneStatus {
                    name: zone.name.chars().take(253).collect(),
                    serial: zone.serial,
                })
                .collect(),
        }
    }
}

/// Heartbeat response.
#[derive(Debug, Serialize, ToSchema)]
pub struct HeartbeatResponse {
    /// Whether the agent must clear its ETag and fetch the snapshot again.
    pub refresh_requested: bool,
    /// Sequence to acknowledge after a successful reapplication.
    pub refresh_request_seq: Option<i64>,
    /// The server floor is ahead of the agent: the store was restored.
    pub restore_detected: bool,
    /// Minimum confirmed sequence the server has observed.
    pub required_sequence: u64,
    /// One-shot command claimed for this agent.
    pub command: Option<AgentCommandDto>,
}

/// Command delivered to the agent.
#[derive(Debug, Serialize, ToSchema)]
pub struct AgentCommandDto {
    /// Command id.
    pub id: Uuid,
    /// `rollback`, `reload` or `notify`.
    pub kind: String,
    /// Command payload.
    pub payload: serde_json::Value,
}

/// Records the result of applying a snapshot.
#[utoipa::path(
    post,
    path = "/v1/dns/publications",
    tag = "dns",
    request_body = PublicationReportRequest,
    responses(
        (status = 204),
        (status = 400, body = Problem),
        (status = 401, body = Problem),
        (status = 503, body = Problem)
    )
)]
pub async fn report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PublicationReportRequest>,
) -> Result<StatusCode, ApiError> {
    service_auth::authorize(&state, &headers)?;
    if body.engine != state.config.dns_engine {
        return Err(ApiError::Validation(format!(
            "unknown engine {:?}; expected {:?}",
            body.engine, state.config.dns_engine
        )));
    }
    let zones = body
        .zones
        .into_iter()
        .map(|zone| {
            let state = PublicationState::parse(&zone.state).ok_or_else(|| {
                ApiError::Validation(format!("invalid publication state {:?}", zone.state))
            })?;
            Ok(PublicationZone {
                zone_id: zone.zone_id,
                state,
                error: zone.error,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let snapshot = state
        .snapshots
        .load_for_engine(&state.config.dns_engine)
        .await?;
    state
        .publications
        .record(
            &PublicationReport {
                engine: body.engine,
                version: body.version,
                zones,
            },
            &snapshot.version,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Body for freezing publication.
#[derive(Debug, Deserialize, ToSchema)]
pub struct FreezeRequest {
    /// Operator-visible reason.
    pub reason: String,
}

/// Zone state: desired serial against the serial served by the engine.
#[derive(Debug, Serialize, ToSchema)]
pub struct EngineZoneStatusDto {
    /// Absolute zone name.
    pub name: String,
    /// Serial stored in NeoDNS.
    pub desired_serial: u32,
    /// Serial served by the engine, when reported.
    pub served_serial: Option<u32>,
    /// Whether the engine serves the desired serial.
    pub in_sync: bool,
}

/// Engine status returned to the console.
#[derive(Debug, Serialize, ToSchema)]
pub struct EngineStatusDto {
    /// Engine key.
    pub engine: String,
    /// Agent version.
    pub agent_version: Option<String>,
    /// Last heartbeat.
    pub last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the status was received.
    pub status_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Engine version.
    pub version: Option<String>,
    /// Raw `rndc status` output.
    pub raw: Option<String>,
    /// Uptime in seconds.
    pub uptime_seconds: Option<u64>,
    /// Last reconfiguration reported by BIND.
    pub last_reload_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether publications are frozen.
    pub frozen: bool,
    /// Freeze reason.
    pub freeze_reason: Option<String>,
    /// Freeze time.
    pub frozen_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Per-zone serial comparison.
    pub zones: Vec<EngineZoneStatusDto>,
}

/// `GET /v1/dns/engine/status`: real state reported by the agent.
#[utoipa::path(
    get,
    path = "/v1/dns/engine/status",
    tag = "dns",
    responses(
        (status = 200, body = EngineStatusDto),
        (status = 403, body = Problem)
    )
)]
pub async fn engine_status(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<Json<EngineStatusDto>, ApiError> {
    session.principal.require(Permission::PublicationRead)?;
    crate::settings::require_control_organization(&state, &session)?;
    let engine_state = state
        .publications
        .engine_state(&state.config.dns_engine)
        .await?;
    Ok(Json(
        engine_status_dto(&state, engine_state.as_ref()).await?,
    ))
}

async fn engine_status_dto(
    state: &AppState,
    engine_state: Option<&EngineState>,
) -> Result<EngineStatusDto, ApiError> {
    let snapshot = state.snapshots.load().await?;
    let status = engine_state.and_then(|value| value.status.as_ref());
    let served: std::collections::HashMap<&str, Option<u32>> = status
        .map(|status| {
            status
                .zones
                .iter()
                .map(|zone| (zone.name.as_str(), zone.serial))
                .collect()
        })
        .unwrap_or_default();
    let zones = snapshot
        .zones
        .iter()
        .map(|zone| {
            let served_serial = served.get(zone.name.as_str()).copied().flatten();
            EngineZoneStatusDto {
                name: zone.name.clone(),
                desired_serial: zone.soa_serial,
                served_serial,
                in_sync: served_serial == Some(zone.soa_serial),
            }
        })
        .collect();
    Ok(EngineStatusDto {
        engine: state.config.dns_engine.clone(),
        agent_version: engine_state.and_then(|value| value.agent_version.clone()),
        last_seen_at: engine_state.map(|value| value.last_seen_at),
        status_updated_at: engine_state.and_then(|value| value.status_updated_at),
        version: status.and_then(|value| value.version.clone()),
        raw: status.and_then(|value| value.raw.clone()),
        uptime_seconds: status.and_then(|value| value.uptime_seconds),
        last_reload_at: status.and_then(|value| value.last_reload_at),
        frozen: engine_state.is_some_and(|value| value.frozen_at.is_some()),
        freeze_reason: engine_state.and_then(|value| value.freeze_reason.clone()),
        frozen_at: engine_state.and_then(|value| value.frozen_at),
        zones,
    })
}

/// `POST /v1/dns/engine/freeze`: stops snapshot delivery until resumed.
#[utoipa::path(
    post,
    path = "/v1/dns/engine/freeze",
    tag = "dns",
    request_body = FreezeRequest,
    responses(
        (status = 204),
        (status = 400, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn freeze(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Json(body): Json<FreezeRequest>,
) -> Result<StatusCode, ApiError> {
    session.principal.require(Permission::PublicationControl)?;
    crate::settings::require_control_organization(&state, &session)?;
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::Validation(
            "reason must be between 1 and 500 characters".to_owned(),
        ));
    }
    state
        .publications
        .freeze(
            &state.config.dns_engine,
            reason,
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor(&session),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/dns/engine/resume`: allows snapshot delivery again.
#[utoipa::path(
    post,
    path = "/v1/dns/engine/resume",
    tag = "dns",
    responses(
        (status = 204),
        (status = 403, body = Problem)
    )
)]
pub async fn resume(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<StatusCode, ApiError> {
    session.principal.require(Permission::PublicationControl)?;
    crate::settings::require_control_organization(&state, &session)?;
    state
        .publications
        .resume(
            &state.config.dns_engine,
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor(&session),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn actor(session: &neodns_auth::AuthenticatedSession) -> Actor {
    Actor {
        id: session.principal.subject_id,
        email: session.principal.email.clone(),
    }
}

/// Body for enqueuing an agent command.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CommandRequest {
    /// `rollback`, `reload` or `notify`.
    pub kind: String,
    /// Command payload. `rollback` accepts an optional `release`;
    /// `notify` requires `zone`.
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// Command accepted for delivery.
#[derive(Debug, Serialize, ToSchema)]
pub struct CommandAcceptedDto {
    /// Command id.
    pub id: Uuid,
}

/// Command lifecycle returned by the list endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct CommandRecordDto {
    /// Command id.
    pub id: Uuid,
    /// Command kind.
    pub kind: String,
    /// Command payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    /// `pending`, `running`, `done` or `failed`.
    pub state: String,
    /// Creation time.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Claim time.
    pub claimed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Completion time.
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Result detail.
    pub result: Option<String>,
}

impl From<neodns_core::AgentCommandRecord> for CommandRecordDto {
    fn from(record: neodns_core::AgentCommandRecord) -> Self {
        let payload = (record.kind != "validate").then_some(record.payload);
        Self {
            id: record.id,
            kind: record.kind,
            payload,
            state: record.state,
            created_at: record.created_at,
            claimed_at: record.claimed_at,
            completed_at: record.completed_at,
            result: record.result,
        }
    }
}

/// Query for the command list.
#[derive(Debug, Deserialize)]
pub struct CommandQuery {
    /// Maximum number of commands.
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `POST /v1/dns/commands`: queues rollback, reload or notify for the agent.
#[utoipa::path(
    post,
    path = "/v1/dns/commands",
    tag = "dns",
    request_body = CommandRequest,
    responses(
        (status = 202, body = CommandAcceptedDto),
        (status = 400, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn enqueue_command(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Json(body): Json<CommandRequest>,
) -> Result<(StatusCode, Json<CommandAcceptedDto>), ApiError> {
    session.principal.require(Permission::PublicationControl)?;
    crate::settings::require_control_organization(&state, &session)?;
    let engine = state.config.dns_engine.as_str();
    let payload = validate_command(&body.kind, &body.payload)?;
    if body.kind == "rollback" {
        // A rollback is emergency-only: freeze first so the next sync cannot
        // republish the current database state over the restored release.
        state
            .publications
            .freeze(
                engine,
                "rollback requested",
                session.principal.organization_id,
                &session.principal.organization_slug,
                &actor(&session),
            )
            .await?;
    }
    let id = state
        .publications
        .enqueue_command(
            engine,
            &body.kind,
            payload,
            session.principal.organization_id,
            &session.principal.organization_slug,
            &actor(&session),
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(CommandAcceptedDto { id })))
}

fn validate_command(
    kind: &str,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    match kind {
        "rollback" => {
            let release = payload
                .get("release")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if let Some(release) = release {
                let valid = release.len() <= 128
                    && release
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
                if !valid {
                    return Err(ApiError::Validation(
                        "release must be a plain release directory name".to_owned(),
                    ));
                }
                Ok(serde_json::json!({ "release": release }))
            } else {
                Ok(serde_json::json!({}))
            }
        }
        "reload" => {
            let zone = payload
                .get("zone")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match zone {
                Some(zone) => {
                    let zone = neodns_core::normalize_zone_name(zone)?;
                    Ok(serde_json::json!({ "zone": zone }))
                }
                None => Ok(serde_json::json!({})),
            }
        }
        "validate" => {
            if payload.get("snapshot").is_none() || payload.get("bind").is_none() {
                return Err(ApiError::Validation(
                    "validate requires a snapshot and bind options".to_owned(),
                ));
            }
            let encoded = serde_json::to_vec(payload).map_err(|error| {
                tracing::error!(error = %error, "cannot encode the validation payload");
                ApiError::Internal
            })?;
            if encoded.len() > 512 * 1024 {
                return Err(ApiError::Validation(
                    "validation payload is too large".to_owned(),
                ));
            }
            Ok(payload.clone())
        }
        "notify" => {
            let zone = payload
                .get("zone")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ApiError::Validation("notify requires a zone".to_owned()))?;
            let zone = neodns_core::normalize_zone_name(zone)?;
            Ok(serde_json::json!({ "zone": zone }))
        }
        other => Err(ApiError::Validation(format!(
            "unsupported agent command {other:?}"
        ))),
    }
}

/// `GET /v1/dns/commands`: recent commands and their results.
#[utoipa::path(
    get,
    path = "/v1/dns/commands",
    tag = "dns",
    params(("limit" = Option<i64>, Query, description = "Maximum number of commands")),
    responses(
        (status = 200, body = Vec<CommandRecordDto>),
        (status = 403, body = Problem)
    )
)]
pub async fn list_commands(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    axum::extract::Query(query): axum::extract::Query<CommandQuery>,
) -> Result<Json<Vec<CommandRecordDto>>, ApiError> {
    session.principal.require(Permission::PublicationRead)?;
    crate::settings::require_control_organization(&state, &session)?;
    let commands = state
        .publications
        .commands(&state.config.dns_engine, query.limit.unwrap_or(50))
        .await?;
    Ok(Json(
        commands.into_iter().map(CommandRecordDto::from).collect(),
    ))
}

/// `GET /v1/dns/commands/{id}`: command state and result.
#[utoipa::path(
    get,
    path = "/v1/dns/commands/{id}",
    tag = "dns",
    params(("id" = Uuid, Path, description = "Command id")),
    responses(
        (status = 200, body = CommandRecordDto),
        (status = 403, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn get_command(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<CommandRecordDto>, ApiError> {
    session.principal.require(Permission::PublicationRead)?;
    crate::settings::require_control_organization(&state, &session)?;
    let command = state
        .publications
        .command(&state.config.dns_engine, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(CommandRecordDto::from(command)))
}

/// Result body sent by the agent.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CommandResultRequest {
    /// Engine key.
    pub engine: String,
    /// Whether the command succeeded.
    pub success: bool,
    /// Human-readable result.
    #[serde(default)]
    pub result: String,
}

/// `POST /v1/dns/commands/{id}/result`: agent reports a command result.
#[utoipa::path(
    post,
    path = "/v1/dns/commands/{id}/result",
    tag = "dns",
    params(("id" = Uuid, Path, description = "Command id")),
    request_body = CommandResultRequest,
    responses(
        (status = 204),
        (status = 400, body = Problem),
        (status = 401, body = Problem),
        (status = 404, body = Problem)
    )
)]
pub async fn command_result(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<CommandResultRequest>,
) -> Result<StatusCode, ApiError> {
    service_auth::authorize(&state, &headers)?;
    if body.engine != state.config.dns_engine {
        return Err(ApiError::Validation(format!(
            "unknown engine {:?}; expected {:?}",
            body.engine, state.config.dns_engine
        )));
    }
    state
        .publications
        .finish_command(&body.engine, id, body.success, &body.result)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_status_input_is_capped() {
        let request = EngineStatusRequest {
            collected_at: chrono::Utc::now(),
            version: Some("v".repeat(500)),
            raw: Some("r".repeat(5000)),
            uptime_seconds: Some(1),
            last_reload_at: None,
            zones: (0..6000)
                .map(|index| EngineZoneStatusRequest {
                    name: format!("{index}.example"),
                    serial: Some(1),
                })
                .collect(),
        };
        let report = EngineStatusReport::from(request);
        assert_eq!(report.version.unwrap().chars().count(), 200);
        assert_eq!(report.raw.unwrap().chars().count(), 4000);
        assert_eq!(report.zones.len(), 5000);
        assert_eq!(report.zones[0].name, "0.example");
    }

    #[test]
    fn validate_payload_size_is_capped() {
        let good = serde_json::json!({ "snapshot": { "zones": [] }, "bind": {} });
        assert!(validate_command("validate", &good).is_ok());
        let huge = serde_json::json!({
            "snapshot": { "padding": "x".repeat(600 * 1024) },
            "bind": {}
        });
        assert!(validate_command("validate", &huge).is_err());
    }
}
