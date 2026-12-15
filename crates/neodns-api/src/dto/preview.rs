//! Publication preview request and response bodies.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::SettingsUpdateRequest;

/// BIND paths and options used to render the preview.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PreviewBind {
    /// Directory where BIND reads releases, without a trailing slash.
    #[serde(default = "default_bind_zones_dir")]
    pub bind_zones_dir: String,
    /// BIND working directory.
    #[serde(default = "default_bind_directory")]
    pub bind_directory: String,
    /// Primary NS used in synthetic SOA/NS records.
    #[serde(default = "default_primary_ns")]
    pub primary_ns: String,
    /// Admin mailbox used in synthetic SOA records.
    #[serde(default = "default_admin_email")]
    pub admin_email: String,
    /// Deprecated: `allow-query` ACL entries. Use `settings.allow_query`.
    #[serde(default)]
    pub allow_query: Option<Vec<String>>,
    /// Deprecated: whether BIND listens on IPv6. Use `settings.listen_on_v6`.
    #[serde(default)]
    pub listen_on_v6: Option<bool>,
    /// Deprecated: listening port. Use `settings.port`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Release name used in zone file paths. It does not create a release.
    #[serde(default = "default_release")]
    pub release: String,
}

impl Default for PreviewBind {
    fn default() -> Self {
        Self {
            bind_zones_dir: default_bind_zones_dir(),
            bind_directory: default_bind_directory(),
            primary_ns: default_primary_ns(),
            admin_email: default_admin_email(),
            allow_query: None,
            listen_on_v6: None,
            port: None,
            release: default_release(),
        }
    }
}

fn default_bind_zones_dir() -> String {
    "/var/cache/bind/zones".to_owned()
}

fn default_bind_directory() -> String {
    "/var/cache/bind".to_owned()
}

fn default_primary_ns() -> String {
    "ns1.example.arpa".to_owned()
}

fn default_admin_email() -> String {
    "hostmaster.example.arpa".to_owned()
}

fn default_release() -> String {
    "preview".to_owned()
}

/// Preview body.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct PreviewRequest {
    /// Proposed engine settings. Omit to preview the current ones.
    #[serde(default)]
    pub settings: Option<SettingsUpdateRequest>,
    /// Paths and options of the target agent.
    #[serde(default)]
    pub bind: PreviewBind,
    /// Include the full rendered zone files. Capped to a safe number of zones.
    #[serde(default)]
    pub include_zone_files: bool,
    /// Queue `named-checkconf`/`named-checkzone` on the agent for this plan.
    #[serde(default)]
    pub validate_with_agent: bool,
}

/// One zone in the preview.
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewZoneDto {
    /// Zone id.
    pub id: uuid::Uuid,
    /// Absolute zone name.
    pub name: String,
    /// Records in the zone.
    pub records: usize,
    /// SHA-256 of the rendered zone file.
    pub sha256: String,
}

/// One rendered zone file.
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewZoneFileDto {
    /// Absolute zone name.
    pub name: String,
    /// Rendered BIND zone file.
    pub content: String,
}

/// One line of the `named.conf` diff.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiffLineDto {
    /// `equal`, `added` or `removed`.
    pub kind: String,
    /// Line content.
    pub text: String,
}

/// A semantic check performed without invoking BIND.
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewCheckDto {
    /// Stable check name.
    pub name: String,
    /// `ok`, `warning` or `error`.
    pub status: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Full publication plan for one engine.
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewDto {
    /// Whether the effective settings differ from the stored ones.
    pub changed: bool,
    /// Effective (normalized) settings.
    pub settings: super::SettingsDto,
    /// Zones that would be published.
    pub zones: Vec<PreviewZoneDto>,
    /// Rendered BIND catalog.
    pub named_conf: String,
    /// Catalog rendered with the stored settings.
    pub current_named_conf: String,
    /// Line diff between the current and the proposed catalog.
    pub diff: Vec<DiffLineDto>,
    /// Semantic checks.
    pub checks: Vec<PreviewCheckDto>,
    /// Rendered zone files, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_files: Option<Vec<PreviewZoneFileDto>>,
    /// Command id to poll for agent-side validation, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_command_id: Option<uuid::Uuid>,
}
