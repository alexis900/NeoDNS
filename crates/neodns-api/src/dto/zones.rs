//! Zone request and response bodies.

use chrono::{DateTime, Utc};
use neodns_core::Zone;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Zone representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneDto {
    /// Zone id.
    pub id: Uuid,
    /// Absolute zone name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Default TTL in seconds.
    pub default_ttl: u32,
    /// Whether the zone is published.
    pub enabled: bool,
    /// Per-zone SOA primary NS; null inherits the installation value.
    pub primary_ns: Option<String>,
    /// Per-zone SOA RNAME; null inherits the installation value.
    pub admin_email: Option<String>,
    /// SOA refresh timer in seconds.
    pub soa_refresh: Option<u32>,
    /// SOA retry timer in seconds.
    pub soa_retry: Option<u32>,
    /// SOA expire timer in seconds.
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL in seconds.
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list; null inherits the installation NS.
    pub ns: Option<Vec<String>>,
    /// Organization slug.
    pub organization: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

impl From<Zone> for ZoneDto {
    fn from(zone: Zone) -> Self {
        Self {
            id: zone.id,
            name: zone.name,
            description: zone.description,
            default_ttl: u32::try_from(zone.default_ttl).unwrap_or(0),
            enabled: zone.enabled,
            primary_ns: zone.primary_ns,
            admin_email: zone.admin_email,
            soa_refresh: zone.soa_refresh.and_then(|value| u32::try_from(value).ok()),
            soa_retry: zone.soa_retry.and_then(|value| u32::try_from(value).ok()),
            soa_expire: zone.soa_expire.and_then(|value| u32::try_from(value).ok()),
            soa_minimum: zone.soa_minimum.and_then(|value| u32::try_from(value).ok()),
            ns: zone.ns,
            organization: zone.organization_slug,
            created_at: zone.created_at,
            updated_at: zone.updated_at,
        }
    }
}

/// Zone creation body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateZoneRequest {
    /// Absolute zone name, for example `example.arpa`.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Default TTL in seconds.
    #[serde(default = "default_ttl")]
    pub default_ttl: u32,
    /// Per-zone SOA primary NS; omit to inherit.
    #[serde(default)]
    pub primary_ns: Option<String>,
    /// Per-zone SOA RNAME; omit to inherit.
    #[serde(default)]
    pub admin_email: Option<String>,
    /// SOA refresh timer; omit to inherit.
    #[serde(default)]
    pub soa_refresh: Option<u32>,
    /// SOA retry timer; omit to inherit.
    #[serde(default)]
    pub soa_retry: Option<u32>,
    /// SOA expire timer; omit to inherit.
    #[serde(default)]
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL; omit to inherit.
    #[serde(default)]
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list; omit to inherit.
    #[serde(default)]
    pub ns: Option<Vec<String>>,
}

/// Zone update body. The name can change; records follow automatically.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateZoneRequest {
    /// Absolute zone name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Default TTL in seconds.
    #[serde(default = "default_ttl")]
    pub default_ttl: u32,
    /// Whether the zone is published.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Per-zone SOA primary NS; omit to inherit.
    #[serde(default)]
    pub primary_ns: Option<String>,
    /// Per-zone SOA RNAME; omit to inherit.
    #[serde(default)]
    pub admin_email: Option<String>,
    /// SOA refresh timer; omit to inherit.
    #[serde(default)]
    pub soa_refresh: Option<u32>,
    /// SOA retry timer; omit to inherit.
    #[serde(default)]
    pub soa_retry: Option<u32>,
    /// SOA expire timer; omit to inherit.
    #[serde(default)]
    pub soa_expire: Option<u32>,
    /// SOA minimum / negative TTL; omit to inherit.
    #[serde(default)]
    pub soa_minimum: Option<u32>,
    /// Explicit apex NS list; omit to inherit.
    #[serde(default)]
    pub ns: Option<Vec<String>>,
}

fn default_ttl() -> u32 {
    3600
}

fn default_enabled() -> bool {
    true
}

/// Query parameters for zone listing.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ZoneQuery {
    /// Case-insensitive substring filter.
    pub search: Option<String>,
    /// Maximum number of zones (1-200).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
}

/// One zone warning.
#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneWarningDto {
    /// Stable warning code.
    pub code: String,
    /// Name or record that triggered the warning.
    pub subject: String,
    /// Human-readable detail.
    pub message: String,
}

/// One changed zone configuration field.
#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneConfigChangeDto {
    /// Field name.
    pub field: String,
    /// Value before the change.
    pub before: Option<String>,
    /// Value after the change.
    pub after: Option<String>,
}

/// One zone configuration revision with its diff.
#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneConfigRevisionDto {
    /// Revision row id.
    pub id: i64,
    /// Zone id.
    pub zone_id: Uuid,
    /// `created`, `updated` or `restored`.
    pub action: String,
    /// Source revision for a restore.
    pub restored_from: Option<i64>,
    /// SHA-256 of the canonical config.
    pub config_hash: String,
    /// Actor subject.
    pub actor_id: Option<Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision was created.
    pub created_at: DateTime<Utc>,
    /// Fields changed by this revision.
    pub changes: Vec<ZoneConfigChangeDto>,
}

/// Query parameters for zone configuration history.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ZoneConfigHistoryQuery {
    /// Maximum number of revisions (1-200).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
}
