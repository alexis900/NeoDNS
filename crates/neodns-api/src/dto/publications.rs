//! Snapshot and publication response bodies.

use chrono::{DateTime, Utc};
use neodns_core::{Snapshot, SnapshotRecord, SnapshotZone};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::settings::SettingsDto;

/// Engine-neutral snapshot response.
#[derive(Debug, Serialize, ToSchema)]
pub struct SnapshotDto {
    /// Content hash used as ETag.
    pub version: String,
    /// Generation timestamp.
    pub generated_at: DateTime<Utc>,
    /// Zones and records.
    pub zones: Vec<SnapshotZoneDto>,
    /// Engine settings, when the snapshot targets a concrete engine.
    pub settings: Option<SettingsDto>,
}

/// One zone in a snapshot.
#[derive(Debug, Serialize, ToSchema)]
pub struct SnapshotZoneDto {
    /// Zone id.
    pub id: Uuid,
    /// Owning organization id.
    pub organization_id: Uuid,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Absolute zone name.
    pub name: String,
    /// Default TTL.
    pub default_ttl: u32,
    /// Persistent SOA serial.
    pub soa_serial: u32,
    /// Records.
    pub records: Vec<SnapshotRecordDto>,
}

/// One record in a snapshot.
#[derive(Debug, Serialize, ToSchema)]
pub struct SnapshotRecordDto {
    /// Record id.
    pub id: Uuid,
    /// Relative owner name.
    pub name: String,
    /// Record type.
    #[serde(rename = "type")]
    pub record_type: String,
    /// Per-record TTL.
    pub ttl: Option<u32>,
    /// rdata.
    pub value: String,
    /// MX/SRV priority.
    pub priority: Option<u16>,
    /// SRV weight.
    pub weight: Option<u16>,
    /// SRV port.
    pub port: Option<u16>,
}

impl From<Snapshot> for SnapshotDto {
    fn from(snapshot: Snapshot) -> Self {
        Self {
            version: snapshot.version,
            generated_at: snapshot.generated_at,
            zones: snapshot
                .zones
                .into_iter()
                .map(SnapshotZoneDto::from)
                .collect(),
            settings: snapshot.settings.map(SettingsDto::from),
        }
    }
}

impl From<SnapshotZone> for SnapshotZoneDto {
    fn from(zone: SnapshotZone) -> Self {
        Self {
            id: zone.id,
            organization_id: zone.organization_id,
            organization_slug: zone.organization_slug,
            name: zone.name,
            default_ttl: zone.default_ttl,
            soa_serial: zone.soa_serial,
            records: zone
                .records
                .into_iter()
                .map(SnapshotRecordDto::from)
                .collect(),
        }
    }
}

impl From<SnapshotRecord> for SnapshotRecordDto {
    fn from(record: SnapshotRecord) -> Self {
        Self {
            id: record.id,
            name: record.name,
            record_type: record.record_type.as_str().to_owned(),
            ttl: record.ttl,
            value: record.value,
            priority: record.priority,
            weight: record.weight,
            port: record.port,
        }
    }
}
