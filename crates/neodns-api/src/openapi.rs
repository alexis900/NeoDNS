//! OpenAPI contract.

use utoipa::OpenApi;

/// Generated OpenAPI document. Regenerate with `neodns-server openapi`.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "NeoDNS API",
        version = env!("CARGO_PKG_VERSION"),
        description = "DNS zone and record management for the Neo ecosystem. \
            Authentication uses an HttpOnly session cookie created by the NeoID \
            authorization code flow with PKCE. Mutating requests also require the \
            `X-CSRF-Token` header whose value is the readable `neodns_csrf` cookie. \
            Organization isolation is always derived from the session; no endpoint \
            accepts an organization id."
    ),
    paths(
        crate::auth::login,
        crate::auth::callback,
        crate::auth::session,
        crate::auth::logout,
        crate::zones::list_zones,
        crate::zones::get_zone,
        crate::zones::create_zone,
        crate::zones::update_zone,
        crate::zones::delete_zone,
        crate::records::list_record_types,
        crate::records::update_record_type,
        crate::records::list_records,
        crate::records::get_record,
        crate::records::create_record,
        crate::records::update_record,
        crate::records::delete_record,
        crate::records::history,
        crate::records::restore,
        crate::system::health,
        crate::system::info,
        crate::system::changelog,
        crate::system::audit,
        crate::snapshot::snapshot,
        crate::services::services,
        crate::publications::report,
        crate::publications::heartbeat,
        crate::publications::retry,
        crate::publications::engine_status,
        crate::publications::freeze,
        crate::publications::resume,
        crate::publications::enqueue_command,
        crate::publications::list_commands,
        crate::publications::get_command,
        crate::publications::command_result,
        crate::settings::get_settings,
        crate::settings::update_settings,
        crate::settings::list_settings_revisions,
        crate::settings::get_settings_revision,
        crate::settings::restore_settings_revision,
        crate::settings::get_settings_capabilities,
        crate::preview::preview
    ),
    components(schemas(
        crate::dto::ZoneDto,
        crate::dto::CreateZoneRequest,
        crate::dto::UpdateZoneRequest,
        crate::dto::RecordDto,
        crate::dto::RecordTypeDto,
        crate::dto::UpdateRecordTypeRequest,
        crate::dto::CreateRecordRequest,
        crate::dto::UpdateRecordRequest,
        crate::dto::RecordRevisionDto,
        crate::dto::RecordChangeDto,
        crate::dto::SessionDto,
        crate::dto::LogoutDto,
        crate::dto::AuditDto,
        crate::error::Problem,
        crate::system::HealthDto,
        crate::system::InfoDto,
        crate::system::ChangelogDto,
        crate::dto::SnapshotDto,
        crate::dto::SnapshotZoneDto,
        crate::dto::SnapshotRecordDto,
        crate::dto::SettingsDto,
        crate::dto::SettingsUpdateRequest,
        crate::dto::SettingsRevisionSummaryDto,
        crate::dto::SettingsRevisionDto,
        crate::dto::SettingsChangeDto,
        crate::dto::SettingsCapabilitiesDto,
        crate::dto::BindOptionsDto,
        crate::dto::BindOptionsSectionDto,
        crate::dto::BindSecuritySectionDto,
        crate::dto::BindLoggingSectionDto,
        crate::dto::BindStatisticsSectionDto,
        crate::dto::BindDnssecSectionDto,
        crate::dto::BindViewsSectionDto,
        crate::publications::AgentCapabilitiesRequest,
        crate::dto::PreviewRequest,
        crate::dto::PreviewBind,
        crate::dto::PreviewDto,
        crate::dto::PreviewZoneDto,
        crate::dto::PreviewZoneFileDto,
        crate::dto::DiffLineDto,
        crate::dto::PreviewCheckDto,
        crate::services::ServicesDto,
        crate::services::SnapshotStatusDto,
        crate::services::BindStatusDto,
        crate::services::AgentStatusDto,
        crate::services::ZonePublicationDto,
        crate::publications::PublicationReportRequest,
        crate::publications::PublicationZoneRequest,
        crate::publications::PublicationStatusDto,
        crate::publications::HeartbeatRequest,
        crate::publications::HeartbeatResponse,
        crate::publications::EngineStatusRequest,
        crate::publications::EngineZoneStatusRequest,
        crate::publications::EngineStatusDto,
        crate::publications::EngineZoneStatusDto,
        crate::publications::FreezeRequest,
        crate::publications::AgentCommandDto,
        crate::publications::CommandRequest,
        crate::publications::CommandAcceptedDto,
        crate::publications::CommandRecordDto,
        crate::publications::CommandResultRequest
    ))
)]
pub struct ApiDoc;

/// Renders the contract as pretty JSON.
pub fn json() -> Result<String, serde_json::Error> {
    ApiDoc::openapi().to_pretty_json()
}
