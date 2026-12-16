//! NeoDNS domain model, validation and persistence.
//!
//! The crate owns the `zones`, `records` and `audit_events` tables. Tenant
//! isolation is structural: every read and write takes an `organization_id`
//! and filters by it. There is no method that accepts a tenant from a request
//! body.

pub mod audit;
pub mod dns;
pub mod error;
pub mod model;
pub mod permissions;
pub mod publications;
pub mod records;
pub mod settings;
pub mod snapshot;
pub mod zones;

pub use audit::{AuditEvent, AuditLog, AuditVerification, ensure_chain, verify};
pub use dns::{
    RecordData, RecordType, ValidatedRecord, normalize_record_name, normalize_zone_name,
    validate_record,
};
pub use error::{DomainError, Result};
pub use model::{
    Actor, NewRecord, NewZone, Record, RecordRevision, RecordTypeInfo, RecordUpdate, Zone,
    ZoneConfig, ZoneConfigChange, ZoneConfigRevision, ZoneOptions, ZoneUpdate,
};
pub use permissions::{Permission, has_permission, role_permissions};
pub use publications::{
    AgentCapabilities, AgentCommand, AgentCommandRecord, AgentStatus, EngineState,
    EngineStatusReport, EngineZoneStatus, PublicationReport, PublicationService, PublicationState,
    PublicationSummary, PublicationZone, ZonePublication,
};
pub use records::RecordService;
pub use settings::{
    BIND_SECTIONS, BindDnssecSection, BindLoggingSection, BindOptions, BindOptionsSection,
    BindSecuritySection, BindStatisticsSection, BindViewsSection, DEFAULT_PORT, DEFAULT_SOA_EXPIRE,
    DEFAULT_SOA_MINIMUM, DEFAULT_SOA_REFRESH, DEFAULT_SOA_RETRY, EngineSettings,
    SETTINGS_SCHEMA_VERSION, SettingsChange, SettingsRevision, SettingsService, SettingsUpdate,
    settings_changes,
};
pub use snapshot::{Snapshot, SnapshotRecord, SnapshotService, SnapshotZone, snapshot_version};
pub use zones::{ZoneService, ZoneWarning, zone_config_changes, zone_warnings};
