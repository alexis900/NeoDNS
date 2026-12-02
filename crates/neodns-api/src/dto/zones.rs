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
