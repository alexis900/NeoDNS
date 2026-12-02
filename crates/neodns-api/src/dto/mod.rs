//! Request and response bodies, grouped by domain.

mod auth;
mod publications;
mod records;
mod settings;
mod system;
mod zones;

pub use auth::{LogoutDto, SessionDto};
pub use publications::{SnapshotDto, SnapshotRecordDto, SnapshotZoneDto};
pub use records::{
    CreateRecordRequest, RecordDto, RecordTypeDto, UpdateRecordRequest, UpdateRecordTypeRequest,
    parse_record_type,
};
pub use settings::{SettingsDto, SettingsUpdateRequest};
pub use system::{AuditDto, AuditQuery};
pub use zones::{CreateZoneRequest, UpdateZoneRequest, ZoneDto, ZoneQuery};
