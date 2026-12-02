//! Publication reports from DNS engine agents.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use neodns_core::{Permission, PublicationReport, PublicationState, PublicationZone};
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
    let (refresh_request_seq, restore_detected, required_sequence) = state
        .publications
        .heartbeat(
            &body.engine,
            body.agent_version.as_deref(),
            body.ack_refresh_seq,
            body.confirmed_sequence,
            body.confirmed_release.as_deref(),
        )
        .await?;
    Ok(Json(HeartbeatResponse {
        refresh_requested: refresh_request_seq.is_some(),
        refresh_request_seq,
        restore_detected,
        required_sequence,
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
