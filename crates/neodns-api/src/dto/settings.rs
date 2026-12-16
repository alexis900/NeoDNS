//! Engine settings request and response bodies.

use chrono::{DateTime, Utc};
use neodns_core::{EngineSettings, SettingsUpdate};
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
    /// Query ACL. Omit for `any`; send `[]` to deny all queries.
    #[serde(default)]
    pub allow_query: Option<Vec<String>>,
    /// Whether BIND listens on IPv6.
    #[serde(default)]
    pub listen_on_v6: bool,
    /// UDP/TCP listening port.
    #[serde(default = "default_port")]
    pub port: u16,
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
        }
    }
}
