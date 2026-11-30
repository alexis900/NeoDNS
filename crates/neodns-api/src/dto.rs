//! Request and response bodies.

use chrono::{DateTime, Utc};
use neodns_auth::Principal;
use neodns_core::{AuditEvent, Record, RecordType, Zone};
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
            organization: zone.organization_slug,
            created_at: zone.created_at,
            updated_at: zone.updated_at,
        }
    }
}

/// Zone creation body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateZoneRequest {
    /// Absolute zone name, for example `home.arpa`.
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
}

fn default_ttl() -> u32 {
    3600
}

/// Record representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecordDto {
    /// Record id.
    pub id: Uuid,
    /// Parent zone id.
    pub zone_id: Uuid,
    /// Relative owner name, `@` for apex.
    pub name: String,
    /// Record type.
    #[serde(rename = "type")]
    pub record_type: String,
    /// TTL in seconds, `null` inherits the zone default.
    pub ttl: Option<u32>,
    /// rdata.
    pub value: String,
    /// MX/SRV priority.
    pub priority: Option<u16>,
    /// SRV weight.
    pub weight: Option<u16>,
    /// SRV port.
    pub port: Option<u16>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

impl From<Record> for RecordDto {
    fn from(record: Record) -> Self {
        Self {
            id: record.id,
            zone_id: record.zone_id,
            name: record.name,
            record_type: record.record_type.as_str().to_owned(),
            ttl: record.ttl.and_then(|value| u32::try_from(value).ok()),
            value: record.value,
            priority: record.priority.and_then(|value| u16::try_from(value).ok()),
            weight: record.weight.and_then(|value| u16::try_from(value).ok()),
            port: record.port.and_then(|value| u16::try_from(value).ok()),
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// Record creation body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRecordRequest {
    /// Relative owner name; empty or `@` means the zone apex.
    #[serde(default)]
    pub name: String,
    /// One of A, AAAA, CNAME, MX, NS, SRV, TXT.
    #[serde(rename = "type")]
    pub record_type: String,
    /// Optional TTL.
    #[serde(default)]
    pub ttl: Option<u32>,
    /// rdata.
    pub value: String,
    /// MX/SRV priority.
    #[serde(default)]
    pub priority: Option<u16>,
    /// SRV weight.
    #[serde(default)]
    pub weight: Option<u16>,
    /// SRV port.
    #[serde(default)]
    pub port: Option<u16>,
}

/// Record update body. The type is immutable in 0.1.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRecordRequest {
    /// Relative owner name.
    #[serde(default)]
    pub name: String,
    /// Optional TTL.
    #[serde(default)]
    pub ttl: Option<u32>,
    /// rdata.
    pub value: String,
    /// MX/SRV priority.
    #[serde(default)]
    pub priority: Option<u16>,
    /// SRV weight.
    #[serde(default)]
    pub weight: Option<u16>,
    /// SRV port.
    #[serde(default)]
    pub port: Option<u16>,
}

/// Parses a wire record type.
pub fn parse_record_type(value: &str) -> Result<RecordType, crate::error::ApiError> {
    RecordType::parse(value).ok_or_else(|| {
        crate::error::ApiError::Validation(format!(
            "unsupported record type {value:?}; expected A, AAAA, CNAME, MX, NS, SRV or TXT"
        ))
    })
}

/// Session representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionDto {
    /// Always true on success.
    pub authenticated: bool,
    /// NeoID subject.
    pub subject_id: Uuid,
    /// Active organization id.
    pub organization_id: Uuid,
    /// Active organization slug.
    pub organization: String,
    /// Display name.
    pub display_name: Option<String>,
    /// Email.
    pub email: Option<String>,
    /// Effective NeoDNS permissions.
    pub permissions: Vec<String>,
    /// Assurance level.
    pub aal: i16,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Absolute session expiry.
    pub expires_at: DateTime<Utc>,
}

impl SessionDto {
    /// Builds the DTO from a principal.
    #[must_use]
    pub fn from_principal(principal: &Principal, expires_at: DateTime<Utc>) -> Self {
        Self {
            authenticated: true,
            subject_id: principal.subject_id,
            organization_id: principal.organization_id,
            organization: principal.organization_slug.clone(),
            display_name: principal.display_name.clone(),
            email: principal.email.clone(),
            permissions: principal.permissions.clone(),
            aal: principal.aal,
            amr: principal.amr.clone(),
            expires_at,
        }
    }
}

/// Logout response.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogoutDto {
    /// RP-initiated logout URL at NeoID, when available.
    pub logout_url: Option<String>,
}

/// Query parameters for zone listing.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ZoneQuery {
    /// Case-insensitive substring filter.
    pub search: Option<String>,
}

/// Query parameters for the audit view.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Maximum number of events (1-200).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Audit event representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditDto {
    /// Event timestamp.
    pub occurred_at: DateTime<Utc>,
    /// Action key.
    pub action: String,
    /// Resource kind.
    pub resource_type: String,
    /// Resource id.
    pub resource_id: Option<String>,
    /// Actor subject.
    pub actor_id: Option<Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// Structured details.
    pub details: serde_json::Value,
}

impl From<AuditEvent> for AuditDto {
    fn from(event: AuditEvent) -> Self {
        Self {
            occurred_at: event.occurred_at,
            action: event.action,
            resource_type: event.resource_type,
            resource_id: event.resource_id,
            actor_id: event.actor_id,
            actor_email: event.actor_email,
            details: event.details,
        }
    }
}
