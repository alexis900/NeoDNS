//! Service status for the console.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use chrono::Utc;
use neodns_core::{Permission, PublicationState, ZonePublication};
use serde::Serialize;
use tokio::net::TcpStream;

use crate::auth::CurrentSession;
use crate::error::{ApiError, Problem};
use crate::publications::PublicationStatusDto;
use crate::state::AppState;

/// Snapshot and BIND service status.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ServicesDto {
    /// NeoDNS version.
    pub version: &'static str,
    /// Public console URL.
    pub public_url: String,
    /// Engine-neutral snapshot status.
    pub snapshot: SnapshotStatusDto,
    /// BIND test target, when configured.
    pub bind: Option<BindStatusDto>,
    /// Latest publication report, when the session may read it.
    pub publication: Option<PublicationStatusDto>,
    /// Agent heartbeat, when it has ever reported.
    pub agent: Option<AgentStatusDto>,
}

/// Snapshot status.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SnapshotStatusDto {
    /// Whether a service token is configured.
    pub configured: bool,
    /// Current content version.
    pub version: String,
    /// Number of zones.
    pub zones: usize,
    /// Number of records.
    pub records: usize,
    /// Service endpoint.
    pub endpoint: String,
}

/// BIND reachability.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BindStatusDto {
    /// Configured address.
    pub address: String,
    /// Whether the TCP port accepted a connection within one second.
    pub reachable: bool,
}

/// Agent heartbeat status.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AgentStatusDto {
    /// Engine key.
    pub engine: String,
    /// Agent version.
    pub agent_version: Option<String>,
    /// Last heartbeat.
    pub last_seen_at: chrono::DateTime<Utc>,
    /// Whether the heartbeat is older than the configured threshold.
    pub stale: bool,
    /// Whether a refresh is pending.
    pub refresh_requested: bool,
}

/// Per-zone publication status.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ZonePublicationDto {
    /// Zone id.
    pub zone_id: uuid::Uuid,
    /// Zone name.
    pub zone_name: String,
    /// `pending`, `applied` or `failed`.
    pub state: String,
    /// Reported version.
    pub version: String,
    /// Last successful apply.
    pub applied_at: Option<chrono::DateTime<Utc>>,
    /// Last error.
    pub error: Option<String>,
    /// Last report.
    pub updated_at: chrono::DateTime<Utc>,
}

impl From<ZonePublication> for ZonePublicationDto {
    fn from(zone: ZonePublication) -> Self {
        Self {
            zone_id: zone.zone_id,
            zone_name: zone.zone_name,
            state: zone.state.as_str().to_owned(),
            version: zone.version,
            applied_at: zone.applied_at,
            error: zone.error,
            updated_at: zone.updated_at,
        }
    }
}

/// Returns the DNS services status visible to an administrator.
#[utoipa::path(
    get,
    path = "/v1/services",
    tag = "system",
    responses(
        (status = 200, body = ServicesDto),
        (status = 403, body = Problem)
    )
)]
pub async fn services(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<Json<ServicesDto>, ApiError> {
    session.principal.require(Permission::ServicesRead)?;
    let snapshot = state
        .snapshots
        .load_for_engine(&state.config.dns_engine)
        .await?;
    let organization_zones: Vec<_> = snapshot
        .zones
        .iter()
        .filter(|zone| zone.organization_id == session.principal.organization_id)
        .collect();
    let records = organization_zones
        .iter()
        .map(|zone| zone.records.len())
        .sum();
    // Heartbeat and BIND topology are installation-wide. Only the control
    // organization sees them; every other organization sees its own zones and
    // publications.
    let is_control = crate::settings::require_control_organization(&state, &session).is_ok();
    let (publication, agent) = if session.principal.has(Permission::PublicationRead) {
        let summary = state
            .publications
            .summary(
                &state.config.dns_engine,
                session.principal.organization_id,
                &snapshot.version,
                organization_zones.len(),
            )
            .await?;
        let mut zones = state
            .publications
            .zones(&state.config.dns_engine, session.principal.organization_id)
            .await?;
        for zone in &organization_zones {
            if !zones.iter().any(|row| row.zone_id == zone.id) {
                zones.push(ZonePublication {
                    zone_id: zone.id,
                    zone_name: zone.name.clone(),
                    state: PublicationState::Pending,
                    version: snapshot.version.clone(),
                    applied_at: None,
                    error: None,
                    updated_at: Utc::now(),
                });
            }
        }
        zones.sort_by(|left, right| left.zone_name.cmp(&right.zone_name));
        let mut publication = PublicationStatusDto::from(summary);
        publication.zones = zones.into_iter().map(ZonePublicationDto::from).collect();
        let agent = if is_control {
            state
                .publications
                .agent(&state.config.dns_engine)
                .await?
                .map(|agent| agent_status(agent, state.config.agent_stale_seconds))
        } else {
            None
        };
        (Some(publication), agent)
    } else {
        (None, None)
    };
    let bind = bind_status(state.config.dns_bind_address.as_deref(), is_control).await;
    Ok(Json(ServicesDto {
        version: env!("CARGO_PKG_VERSION"),
        public_url: state.config.public_url.clone(),
        snapshot: SnapshotStatusDto {
            configured: state.config.snapshot_token.is_some(),
            version: snapshot.version,
            zones: organization_zones.len(),
            records,
            endpoint: format!(
                "{}/v1/dns/snapshot",
                state.config.public_url.trim_end_matches('/')
            ),
        },
        bind,
        publication,
        agent,
    }))
}

fn agent_status(agent: neodns_core::AgentStatus, stale_seconds: i64) -> AgentStatusDto {
    let heartbeat_stale = Utc::now()
        .signed_duration_since(agent.last_seen_at)
        .num_seconds()
        > stale_seconds;
    AgentStatusDto {
        engine: agent.engine,
        agent_version: agent.agent_version,
        last_seen_at: agent.last_seen_at,
        stale: heartbeat_stale,
        refresh_requested: agent.refresh_requested,
    }
}

async fn bind_status(address: Option<&str>, is_control: bool) -> Option<BindStatusDto> {
    if !is_control {
        return None;
    }
    let address = address?;
    let reachable = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(address))
        .await
        .is_ok_and(|result| result.is_ok());
    Some(BindStatusDto {
        address: address.to_owned(),
        reachable,
    })
}
