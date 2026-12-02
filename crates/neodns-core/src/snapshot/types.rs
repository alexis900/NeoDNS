//! Snapshot value types shared by every engine adapter.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dns::RecordType;
use crate::settings::EngineSettings;

/// Complete DNS snapshot for one installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Content hash of the zones and engine settings, used as ETag.
    pub version: String,
    /// Time the snapshot was generated.
    pub generated_at: DateTime<Utc>,
    /// Zones with their records.
    pub zones: Vec<SnapshotZone>,
    /// Engine settings, when the snapshot is generated for a concrete engine.
    #[serde(default)]
    pub settings: Option<EngineSettings>,
}

/// One zone in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotZone {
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
    /// Persistent SOA serial, incremented on every zone mutation.
    pub soa_serial: u32,
    /// Records, ordered by name, type and value.
    pub records: Vec<SnapshotRecord>,
}

/// One record in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Record id.
    pub id: Uuid,
    /// Relative owner name, `@` for the apex.
    pub name: String,
    /// Record type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// Per-record TTL, `None` inherits the zone default.
    pub ttl: Option<u32>,
    /// Normalized rdata.
    pub value: String,
    /// MX/SRV priority.
    pub priority: Option<u16>,
    /// SRV weight.
    pub weight: Option<u16>,
    /// SRV port.
    pub port: Option<u16>,
}
