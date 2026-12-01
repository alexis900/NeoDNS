//! Service status for the console.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use neodns_core::Permission;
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
    /// Latest publication report for the configured engine.
    pub publication: PublicationStatusDto,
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
    session.principal.require(Permission::Admin)?;
    let snapshot = state.snapshots.load().await?;
    let records = snapshot.zones.iter().map(|zone| zone.records.len()).sum();
    let publication = state
        .publications
        .summary(
            &state.config.dns_engine,
            &snapshot.version,
            snapshot.zones.len(),
        )
        .await?;
    let bind = match state.config.dns_bind_address.as_deref() {
        Some(address) => {
            let reachable =
                tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(address))
                    .await
                    .is_ok_and(|result| result.is_ok());
            Some(BindStatusDto {
                address: address.to_owned(),
                reachable,
            })
        }
        None => None,
    };
    Ok(Json(ServicesDto {
        version: env!("CARGO_PKG_VERSION"),
        public_url: state.config.public_url.clone(),
        snapshot: SnapshotStatusDto {
            configured: state.config.snapshot_token.is_some(),
            version: snapshot.version,
            zones: snapshot.zones.len(),
            records,
            endpoint: format!(
                "{}/v1/dns/snapshot",
                state.config.public_url.trim_end_matches('/')
            ),
        },
        bind,
        publication: publication.into(),
    }))
}
