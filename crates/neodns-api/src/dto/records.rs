//! Record request and response bodies.

use chrono::{DateTime, Utc};
use neodns_core::{Record, RecordType, RecordTypeInfo};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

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

/// Query parameters for record listing.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct RecordQuery {
    /// Case-insensitive filter on name or value.
    pub search: Option<String>,
    /// Maximum number of records (1-200).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
}

/// One field change in a record revision.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecordChangeDto {
    /// Field name.
    pub field: String,
    /// Value before the change.
    pub before: Option<String>,
    /// Value after the change.
    pub after: Option<String>,
}

/// Record revision with the diff against the previous revision.
#[derive(Debug, Serialize, ToSchema)]
pub struct RecordRevisionDto {
    /// Revision row id.
    pub id: i64,
    /// Record id, stable across updates and deletion.
    pub record_id: Uuid,
    /// Monotonic revision per record.
    pub revision: i32,
    /// `created`, `updated`, `deleted` or `restored`.
    pub action: String,
    /// Record state at this revision.
    pub record: RecordDto,
    /// Actor email.
    pub actor_email: Option<String>,
    /// Revision timestamp.
    pub occurred_at: DateTime<Utc>,
    /// Changes against the previous revision.
    pub changes: Vec<RecordChangeDto>,
}

/// Query for the record history.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct HistoryQuery {
    /// Restrict to one record.
    pub record_id: Option<Uuid>,
    /// Maximum number of revisions (1-200).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
}
