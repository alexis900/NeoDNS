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
    /// Per-zone SOA primary NS, when set.
    pub primary_ns: Option<String>,
    /// Per-zone SOA RNAME, when set.
    pub admin_email: Option<String>,
    /// SOA refresh timer, when set.
    pub soa_refresh: Option<u32>,
    /// SOA retry timer, when set.
    pub soa_retry: Option<u32>,
    /// SOA expire timer, when set.
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL, when set.
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list, when set.
    pub ns: Option<Vec<String>>,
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
            primary_ns: zone.primary_ns,
            admin_email: zone.admin_email,
            soa_refresh: zone.soa_refresh,
            soa_retry: zone.soa_retry,
            soa_expire: zone.soa_expire,
            soa_minimum: zone.soa_minimum,
            ns: zone.ns,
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
