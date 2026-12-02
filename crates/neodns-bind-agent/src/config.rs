//! Agent configuration and serde defaults.

use serde::Deserialize;

const DEFAULT_INTERVAL: u64 = 30;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Config {
    pub(crate) agent: AgentConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct AgentConfig {
    pub(crate) url: String,
    pub(crate) snapshot_token_file: String,
    pub(crate) zones_dir: String,
    /// Path where BIND sees `zones_dir`. Defaults to `zones_dir`; it is only
    /// different when the agent and BIND mount the same volume at other paths.
    #[serde(default)]
    pub(crate) bind_zones_dir: Option<String>,
    pub(crate) primary_ns: String,
    pub(crate) admin_email: String,
    #[serde(default = "default_bind_directory")]
    pub(crate) bind_directory: String,
    #[serde(default)]
    pub(crate) listen_on_v6: bool,
    #[serde(default = "default_allow_query")]
    pub(crate) allow_query: Vec<String>,
    #[serde(default = "default_rndc")]
    pub(crate) rndc_binary: String,
    #[serde(default = "default_checkzone")]
    pub(crate) checkzone_binary: String,
    #[serde(default = "default_checkconf")]
    pub(crate) checkconf_binary: String,
    #[serde(default = "default_rndc_server")]
    pub(crate) rndc_server: String,
    #[serde(default = "default_rndc_port")]
    pub(crate) rndc_port: u16,
    pub(crate) rndc_key_file: String,
    /// Ed25519 private key for release manifests. It must live outside
    /// `zones_dir`; release recovery rejects unsigned or tampered manifests.
    pub(crate) manifest_key_file: String,
    /// Public key used as the signature trust anchor. It must match the
    /// private key and lives outside `zones_dir`.
    pub(crate) manifest_public_key_file: String,
    /// Monotonic anchor outside the publication store.
    #[serde(default = "default_state_anchor")]
    pub(crate) state_anchor_file: String,
    #[serde(default = "default_content_verification")]
    pub(crate) content_verification: String,
    #[serde(default = "default_dig")]
    pub(crate) dig_binary: String,
    #[serde(default = "default_dns_server")]
    pub(crate) dns_server: String,
    #[serde(default = "default_dns_port")]
    pub(crate) dns_port: u16,
    #[serde(default = "default_status_timeout")]
    pub(crate) status_timeout_seconds: u64,
    #[serde(default = "default_command_timeout")]
    pub(crate) command_timeout_seconds: u64,
    /// Accept plain HTTP. Only for local development.
    #[serde(default)]
    pub(crate) allow_insecure_http: bool,
    #[serde(default = "default_interval")]
    pub(crate) interval_seconds: u64,
    /// Seconds between engine status collections.
    #[serde(default = "default_status_interval")]
    pub(crate) status_interval_seconds: u64,
    #[serde(default)]
    pub(crate) once: bool,
    #[serde(default = "default_engine")]
    pub(crate) engine: String,
}

pub(crate) fn default_bind_directory() -> String {
    "/var/cache/bind".to_owned()
}

pub(crate) fn default_allow_query() -> Vec<String> {
    vec!["any".to_owned()]
}

pub(crate) fn default_rndc() -> String {
    "rndc".to_owned()
}

pub(crate) fn default_checkzone() -> String {
    "/usr/bin/named-checkzone".to_owned()
}

pub(crate) fn default_checkconf() -> String {
    "/usr/bin/named-checkconf".to_owned()
}

pub(crate) fn default_state_anchor() -> String {
    "/var/lib/neodns/state.anchor".to_owned()
}

pub(crate) fn default_content_verification() -> String {
    "rndc".to_owned()
}

pub(crate) fn default_dig() -> String {
    "/usr/bin/dig".to_owned()
}

pub(crate) fn default_dns_server() -> String {
    "127.0.0.1".to_owned()
}

pub(crate) fn default_dns_port() -> u16 {
    53
}

pub(crate) fn default_status_timeout() -> u64 {
    5
}

pub(crate) fn default_command_timeout() -> u64 {
    30
}

pub(crate) fn default_rndc_server() -> String {
    "127.0.0.1".to_owned()
}

pub(crate) fn default_rndc_port() -> u16 {
    953
}

pub(crate) fn default_interval() -> u64 {
    DEFAULT_INTERVAL
}

fn default_status_interval() -> u64 {
    300
}

pub(crate) fn default_engine() -> String {
    "bind".to_owned()
}

impl AgentConfig {
    pub(crate) fn bind_zones_dir(&self) -> &str {
        self.bind_zones_dir.as_deref().unwrap_or(&self.zones_dir)
    }
}
