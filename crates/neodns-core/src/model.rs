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

/// Input for creating a zone.
#[derive(Debug, Clone)]
pub struct NewZone {
    /// Zone name (normalized by the service).
    pub name: String,
    /// Optional description.
    pub description: String,
    /// Default TTL in seconds.
    pub default_ttl: u32,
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

/// Input for updating a record. The record type is immutable in 0.1.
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
