//! Request and response bodies, grouped by domain.

mod auth;
mod preview;
mod publications;
mod records;
mod settings;
mod system;
mod zones;

pub use auth::{LogoutDto, SessionDto};
pub use preview::{
    DiffLineDto, PreviewBind, PreviewCheckDto, PreviewDto, PreviewRequest, PreviewZoneDto,
    PreviewZoneFileDto,
};
pub use publications::{SnapshotDto, SnapshotRecordDto, SnapshotZoneDto};
pub use records::{
    CreateRecordRequest, HistoryQuery, RecordChangeDto, RecordDto, RecordQuery, RecordRevisionDto,
    RecordTypeDto, UpdateRecordRequest, UpdateRecordTypeRequest, parse_record_type,
};
pub use settings::{
    BindDnssecSectionDto, BindLoggingSectionDto, BindOptionsDto, BindOptionsSectionDto,
    BindSecuritySectionDto, BindStatisticsSectionDto, BindViewsSectionDto, SettingsCapabilitiesDto,
    SettingsChangeDto, SettingsDto, SettingsRevisionDto, SettingsRevisionQuery,
    SettingsRevisionSummaryDto, SettingsUpdateRequest,
};
pub use system::{AuditDto, AuditQuery};
pub use zones::{
    CreateZoneRequest, UpdateZoneRequest, ZoneConfigChangeDto, ZoneConfigHistoryQuery,
    ZoneConfigRevisionDto, ZoneDto, ZoneQuery, ZoneWarningDto,
};
