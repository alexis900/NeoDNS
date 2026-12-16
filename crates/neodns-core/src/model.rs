//! Persisted entities and write inputs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::dns::RecordType;

/// A DNS zone owned by one organization.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Zone {
    /// Zone id.
    pub id: Uuid,
    /// Owning organization id, derived from the NeoID token.
    pub organization_id: Uuid,
    /// Owning organization slug, for display and audit.
    pub organization_slug: String,
    /// Normalized absolute zone name.
    pub name: String,
    /// Free-form description.
    pub description: String,
    /// TTL used by records that do not override it, in seconds.
    pub default_ttl: i32,
    /// Whether the zone is published. Disabled zones stay in the database.
    pub enabled: bool,
    /// Per-zone SOA primary NS; `None` inherits the installation value.
    pub primary_ns: Option<String>,
    /// Per-zone SOA RNAME; `None` inherits the installation value.
    pub admin_email: Option<String>,
    /// SOA refresh timer in seconds.
    pub soa_refresh: Option<i32>,
    /// SOA retry timer in seconds.
    pub soa_retry: Option<i32>,
    /// SOA expire timer in seconds.
    pub soa_expire: Option<i32>,
    /// SOA minimum / negative TTL in seconds.
    pub soa_minimum: Option<i32>,
    /// Explicit apex NS list; `None` inherits the installation NS.
    pub ns: Option<Vec<String>>,
    /// NeoID subject that created the zone.
    pub created_by: Uuid,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// A DNS record inside a zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// Record id.
    pub id: Uuid,
    /// Parent zone.
    pub zone_id: Uuid,
    /// Owning organization id (denormalized for isolation checks).
    pub organization_id: Uuid,
    /// Relative owner name, `@` for apex.
    pub name: String,
    /// Record type.
    pub record_type: RecordType,
    /// Per-record TTL, `None` inherits the zone default.
    pub ttl: Option<i32>,
    /// Normalized rdata.
    pub value: String,
    /// MX/SRV priority.
    pub priority: Option<i32>,
    /// SRV weight.
    pub weight: Option<i32>,
    /// SRV port.
    pub port: Option<i32>,
    /// NeoID subject that created the record.
    pub created_by: Uuid,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Catalogue entry for a supported record type.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordTypeInfo {
    /// Wire code, for example `CAA`.
    pub code: String,
    /// Human-readable description.
    pub description: String,
    /// Whether the editor must collect a priority.
    pub uses_priority: bool,
    /// Whether the editor must collect a weight.
    pub uses_weight: bool,
    /// Whether the editor must collect a port.
    pub uses_port: bool,
    /// Whether the type is currently enabled for new records.
    pub enabled: bool,
}

/// Per-zone SOA, NS and glue options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ZoneOptions {
    /// SOA primary NS; `None` inherits the installation value.
    pub primary_ns: Option<String>,
    /// SOA RNAME; `None` inherits the installation value.
    pub admin_email: Option<String>,
    /// SOA refresh timer in seconds.
    pub soa_refresh: Option<u32>,
    /// SOA retry timer in seconds.
    pub soa_retry: Option<u32>,
    /// SOA expire timer in seconds.
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL in seconds.
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list; `None` inherits the installation NS.
    pub ns: Option<Vec<String>>,
}

/// Snapshot of all mutable zone configuration fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneConfig {
    /// Normalized zone name.
    pub name: String,
    /// Free-form description.
    pub description: String,
    /// Default TTL in seconds.
    pub default_ttl: u32,
    /// Whether the zone is published.
    pub enabled: bool,
    /// SOA primary NS.
    pub primary_ns: Option<String>,
    /// SOA RNAME.
    pub admin_email: Option<String>,
    /// SOA refresh timer.
    pub soa_refresh: Option<u32>,
    /// SOA retry timer.
    pub soa_retry: Option<u32>,
    /// SOA expire timer.
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL.
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list.
    pub ns: Option<Vec<String>>,
}

impl From<&Zone> for ZoneConfig {
    fn from(zone: &Zone) -> Self {
        Self {
            name: zone.name.clone(),
            description: zone.description.clone(),
            default_ttl: u32::try_from(zone.default_ttl).unwrap_or(0),
            enabled: zone.enabled,
            primary_ns: zone.primary_ns.clone(),
            admin_email: zone.admin_email.clone(),
            soa_refresh: zone.soa_refresh.and_then(|value| u32::try_from(value).ok()),
            soa_retry: zone.soa_retry.and_then(|value| u32::try_from(value).ok()),
            soa_expire: zone.soa_expire.and_then(|value| u32::try_from(value).ok()),
            soa_minimum: zone.soa_minimum.and_then(|value| u32::try_from(value).ok()),
            ns: zone.ns.clone(),
        }
    }
}

/// One immutable zone configuration revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneConfigRevision {
    /// Revision row id.
    pub id: i64,
    /// Zone id.
    pub zone_id: Uuid,
    /// `created`, `updated` or `restored`.
    pub action: String,
    /// Source revision for a restore.
    pub restored_from: Option<i64>,
    /// Full zone configuration snapshot.
    pub config: ZoneConfig,
    /// SHA-256 of the canonical config.
    pub config_hash: String,
    /// Actor subject.
    pub actor_id: Option<Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision was created.
    pub created_at: DateTime<Utc>,
}

/// One changed zone configuration field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneConfigChange {
    /// Field name.
    pub field: String,
    /// Value before the change, formatted for display.
    pub before: Option<String>,
    /// Value after the change, formatted for display.
    pub after: Option<String>,
}

/// Input for creating a zone.
#[derive(Debug, Clone)]
pub struct NewZone {
    /// Zone name (normalized by the service).
    pub name: String,
    /// Optional description.
    pub description: String,
    /// Default TTL in seconds.
    pub default_ttl: u32,
    /// Per-zone SOA/NS options.
    pub options: ZoneOptions,
}

/// Input for updating a zone.
#[derive(Debug, Clone)]
pub struct ZoneUpdate {
    /// Zone name (normalized by the service).
    pub name: String,
    /// Optional description.
    pub description: String,
    /// Default TTL in seconds.
    pub default_ttl: u32,
    /// Whether the zone is published.
    pub enabled: bool,
    /// Per-zone SOA/NS options.
    pub options: ZoneOptions,
}

/// One immutable record revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordRevision {
    /// Revision row id.
    pub id: i64,
    /// Record id, kept after deletion.
    pub record_id: Uuid,
    /// Monotonic revision per record.
    pub revision: i32,
    /// `created`, `updated`, `deleted` or `restored`.
    pub action: String,
    /// Full record state at that revision.
    pub record: Record,
    /// Actor subject.
    pub actor_id: Option<Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision happened.
    pub occurred_at: DateTime<Utc>,
}

/// Input for creating a record.
#[derive(Debug, Clone)]
pub struct NewRecord {
    /// Relative owner name.
    pub name: String,
    /// Record type.
    pub record_type: RecordType,
    /// Optional TTL.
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

/// Input for updating a record. The record type is immutable in 0.2.
#[derive(Debug, Clone)]
pub struct RecordUpdate {
    /// Relative owner name.
    pub name: String,
    /// Optional TTL.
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

/// Authenticated actor derived from the server-side session.
#[derive(Debug, Clone)]
pub struct Actor {
    /// NeoID subject id.
    pub id: Uuid,
    /// Optional email, for audit display.
    pub email: Option<String>,
}
