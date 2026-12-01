//! Request and response bodies.

use chrono::{DateTime, Utc};
use neodns_auth::Principal;
use neodns_core::{
    AuditEvent, EngineSettings, Record, RecordType, RecordTypeInfo, SettingsUpdate, Snapshot,
    SnapshotRecord, SnapshotZone, Zone,
};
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

/// Record type catalogue entry.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize, ToSchema)]
pub struct RecordTypeDto {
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
    /// Whether the type is enabled for new records.
    pub enabled: bool,
}

impl From<RecordTypeInfo> for RecordTypeDto {
    fn from(info: RecordTypeInfo) -> Self {
        Self {
            code: info.code,
            description: info.description,
            uses_priority: info.uses_priority,
            uses_weight: info.uses_weight,
            uses_port: info.uses_port,
            enabled: info.enabled,
        }
    }
}

/// Record type visibility update.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRecordTypeRequest {
    /// Whether new records of this type may be created.
    pub enabled: bool,
}

/// Record creation body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRecordRequest {
    /// Relative owner name; empty or `@` means the zone apex.
    #[serde(default)]
    pub name: String,
    /// One of the enabled types returned by `GET /v1/record-types`.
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

/// Record update body. The type is immutable in 0.2.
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
        let expected = RecordType::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        crate::error::ApiError::Validation(format!(
            "unsupported record type {value:?}; expected one of {expected}"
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

/// Engine settings published to the agent.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SettingsDto {
    /// Engine key.
    pub engine: String,
    /// Upstream resolvers.
    pub forwarders: Vec<String>,
    /// Whether recursion is enabled.
    pub recursion: bool,
    /// Whether DNSSEC validation is enabled.
    pub dnssec_validation: bool,
    /// Listen addresses.
    pub listen_addresses: Vec<String>,
    /// Transfer ACL.
    pub allow_transfer: Vec<String>,
    /// Last change.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Settings update body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SettingsUpdateRequest {
    /// Upstream resolvers, IP or `IP:port`.
    #[serde(default)]
    pub forwarders: Vec<String>,
    /// Whether recursion is enabled.
    #[serde(default)]
    pub recursion: bool,
    /// Whether DNSSEC validation is enabled.
    #[serde(default = "default_true")]
    pub dnssec_validation: bool,
    /// Listen addresses.
    #[serde(default)]
    pub listen_addresses: Vec<String>,
    /// Transfer ACL, IP or CIDR.
    #[serde(default)]
    pub allow_transfer: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl From<EngineSettings> for SettingsDto {
    fn from(settings: EngineSettings) -> Self {
        Self {
            engine: settings.engine,
            forwarders: settings.forwarders,
            recursion: settings.recursion,
            dnssec_validation: settings.dnssec_validation,
            listen_addresses: settings.listen_addresses,
            allow_transfer: settings.allow_transfer,
            updated_at: settings.updated_at,
        }
    }
}

impl From<SettingsUpdateRequest> for SettingsUpdate {
    fn from(request: SettingsUpdateRequest) -> Self {
        Self {
            forwarders: request.forwarders,
            recursion: request.recursion,
            dnssec_validation: request.dnssec_validation,
            listen_addresses: request.listen_addresses,
            allow_transfer: request.allow_transfer,
        }
    }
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
