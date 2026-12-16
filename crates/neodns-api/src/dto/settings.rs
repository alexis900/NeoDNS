//! Engine settings request and response bodies.

use chrono::{DateTime, Utc};
use neodns_core::{
    BindDnssecSection, BindLoggingSection, BindOptions, BindOptionsSection, BindSecuritySection,
    BindStatisticsSection, BindViewsSection, EngineSettings, SettingsChange, SettingsRevision,
    SettingsUpdate,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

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
    /// Query ACL entries. Empty means queries are denied.
    pub allow_query: Vec<String>,
    /// Whether BIND listens on IPv6.
    pub listen_on_v6: bool,
    /// UDP/TCP listening port.
    pub port: u16,
    /// Structured options split into stable sections.
    pub bind_options: BindOptionsDto,
    /// Last change.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Settings update body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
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
    /// Query ACL. Omit for `any`; send `[]` to deny all queries.
    #[serde(default)]
    pub allow_query: Option<Vec<String>>,
    /// Whether BIND listens on IPv6.
    #[serde(default)]
    pub listen_on_v6: bool,
    /// UDP/TCP listening port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Structured options split into stable sections.
    #[serde(default)]
    pub bind_options: BindOptionsDto,
}

/// Structured engine options split into stable sections.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindOptionsDto {
    /// General options.
    #[serde(default)]
    pub options: BindOptionsSectionDto,
    /// Security and ACL options.
    #[serde(default)]
    pub security: BindSecuritySectionDto,
    /// Logging channels and categories.
    #[serde(default)]
    pub logging: BindLoggingSectionDto,
    /// Statistics and metrics.
    #[serde(default)]
    pub statistics: BindStatisticsSectionDto,
    /// DNSSEC policy and signing.
    #[serde(default)]
    pub dnssec: BindDnssecSectionDto,
    /// Views and split-horizon policies.
    #[serde(default)]
    pub views: BindViewsSectionDto,
}

/// General engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindOptionsSectionDto {}

/// Security engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindSecuritySectionDto {}

/// Logging engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindLoggingSectionDto {}

/// Statistics engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindStatisticsSectionDto {}

/// DNSSEC engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindDnssecSectionDto {}

/// Views engine options section.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindViewsSectionDto {}

impl From<BindOptions> for BindOptionsDto {
    fn from(options: BindOptions) -> Self {
        Self {
            options: BindOptionsSectionDto::from(options.options),
            security: BindSecuritySectionDto::from(options.security),
            logging: BindLoggingSectionDto::from(options.logging),
            statistics: BindStatisticsSectionDto::from(options.statistics),
            dnssec: BindDnssecSectionDto::from(options.dnssec),
            views: BindViewsSectionDto::from(options.views),
        }
    }
}

impl From<BindOptionsDto> for BindOptions {
    fn from(options: BindOptionsDto) -> Self {
        Self {
            options: BindOptionsSection::from(options.options),
            security: BindSecuritySection::from(options.security),
            logging: BindLoggingSection::from(options.logging),
            statistics: BindStatisticsSection::from(options.statistics),
            dnssec: BindDnssecSection::from(options.dnssec),
            views: BindViewsSection::from(options.views),
        }
    }
}

impl From<BindOptionsSection> for BindOptionsSectionDto {
    fn from(_: BindOptionsSection) -> Self {
        Self {}
    }
}
impl From<BindOptionsSectionDto> for BindOptionsSection {
    fn from(_: BindOptionsSectionDto) -> Self {
        Self {}
    }
}
impl From<BindSecuritySection> for BindSecuritySectionDto {
    fn from(_: BindSecuritySection) -> Self {
        Self {}
    }
}
impl From<BindSecuritySectionDto> for BindSecuritySection {
    fn from(_: BindSecuritySectionDto) -> Self {
        Self {}
    }
}
impl From<BindLoggingSection> for BindLoggingSectionDto {
    fn from(_: BindLoggingSection) -> Self {
        Self {}
    }
}
impl From<BindLoggingSectionDto> for BindLoggingSection {
    fn from(_: BindLoggingSectionDto) -> Self {
        Self {}
    }
}
impl From<BindStatisticsSection> for BindStatisticsSectionDto {
    fn from(_: BindStatisticsSection) -> Self {
        Self {}
    }
}
impl From<BindStatisticsSectionDto> for BindStatisticsSection {
    fn from(_: BindStatisticsSectionDto) -> Self {
        Self {}
    }
}
impl From<BindDnssecSection> for BindDnssecSectionDto {
    fn from(_: BindDnssecSection) -> Self {
        Self {}
    }
}
impl From<BindDnssecSectionDto> for BindDnssecSection {
    fn from(_: BindDnssecSectionDto) -> Self {
        Self {}
    }
}
impl From<BindViewsSection> for BindViewsSectionDto {
    fn from(_: BindViewsSection) -> Self {
        Self {}
    }
}
impl From<BindViewsSectionDto> for BindViewsSection {
    fn from(_: BindViewsSectionDto) -> Self {
        Self {}
    }
}

fn default_true() -> bool {
    true
}

fn default_port() -> u16 {
    neodns_core::DEFAULT_PORT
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
            allow_query: settings.allow_query,
            listen_on_v6: settings.listen_on_v6,
            port: settings.port,
            bind_options: settings.bind_options.into(),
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
            allow_query: request.allow_query,
            listen_on_v6: request.listen_on_v6,
            port: request.port,
            bind_options: request.bind_options.into(),
        }
    }
}

/// One settings revision summary.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsRevisionSummaryDto {
    /// Revision row id.
    pub id: i64,
    /// Engine key.
    pub engine: String,
    /// `created`, `updated` or `restored`.
    pub action: String,
    /// Source revision for a restore.
    pub restored_from: Option<i64>,
    /// SHA-256 of the canonical config.
    pub config_hash: String,
    /// Actor subject.
    pub actor_id: Option<uuid::Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision was created.
    pub created_at: DateTime<Utc>,
}

impl From<SettingsRevision> for SettingsRevisionSummaryDto {
    fn from(revision: SettingsRevision) -> Self {
        Self {
            id: revision.id,
            engine: revision.engine,
            action: revision.action,
            restored_from: revision.restored_from,
            config_hash: revision.config_hash,
            actor_id: revision.actor_id,
            actor_email: revision.actor_email,
            created_at: revision.created_at,
        }
    }
}

/// One changed setting.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsChangeDto {
    /// Field name.
    pub field: String,
    /// Value before the change.
    pub before: serde_json::Value,
    /// Value after the change.
    pub after: serde_json::Value,
}

impl From<SettingsChange> for SettingsChangeDto {
    fn from(change: SettingsChange) -> Self {
        Self {
            field: change.field,
            before: change.before,
            after: change.after,
        }
    }
}

/// Full settings revision with the diff against the current settings.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsRevisionDto {
    /// Revision row id.
    pub id: i64,
    /// Engine key.
    pub engine: String,
    /// `created`, `updated` or `restored`.
    pub action: String,
    /// Source revision for a restore.
    pub restored_from: Option<i64>,
    /// Full settings snapshot.
    pub config: SettingsDto,
    /// SHA-256 of the canonical config.
    pub config_hash: String,
    /// Actor subject.
    pub actor_id: Option<uuid::Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision was created.
    pub created_at: DateTime<Utc>,
    /// Changes that restoring this revision would apply.
    pub changes: Vec<SettingsChangeDto>,
}

/// Query for the settings revision list.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct SettingsRevisionQuery {
    /// Maximum number of revisions (1-200).
    pub limit: Option<i64>,
    /// Offset for pagination.
    pub offset: Option<i64>,
}

/// Capabilities of the engine agent, or the static minimum matrix.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsCapabilitiesDto {
    /// `agent` when capabilities came from the agent, `minimum` otherwise.
    pub source: String,
    /// Agent version, when it has reported a heartbeat.
    pub agent_version: Option<String>,
    /// Engine version, when known.
    pub engine_version: Option<String>,
    /// Settings schema version understood by the engine.
    pub settings_schema_version: u32,
    /// Option sections supported by the engine.
    pub sections: Vec<String>,
}
