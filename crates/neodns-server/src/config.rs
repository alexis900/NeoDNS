//! Server configuration.

use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use neodns_api::{ApiConfig, ControlOrganization, RateLimitConfig};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

/// Complete server configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// HTTP listener.
    #[serde(default)]
    pub server: ServerConfig,
    /// PostgreSQL.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// NeoID OpenID Connect client.
    #[serde(default)]
    pub oidc: OidcConfig,
    /// Installation-wide administration. It is independent from `oidc`.
    #[serde(default)]
    pub control: ControlConfig,
    /// Local sessions.
    #[serde(default)]
    pub sessions: SessionConfig,
    /// Login and API rate limits.
    #[serde(default)]
    pub rate_limit: RateLimitSettings,
    /// DNS publishing service credentials.
    #[serde(default)]
    pub dns: DnsConfig,
    /// Logging.
    #[serde(default)]
    pub logging: LoggingConfig,
}

/// Listener configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// Address to bind, for example `0.0.0.0:8081`.
    pub bind: String,
    /// Public base URL of the console.
    pub public_url: String,
    /// Add `Secure` to cookies.
    pub cookie_secure: bool,
    /// Where the console lives after login.
    pub post_login_redirect: String,
    /// Maximum request body, in bytes.
    pub body_limit: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8081".to_owned(),
            public_url: "http://localhost:8081".to_owned(),
            cookie_secure: false,
            post_login_redirect: "/".to_owned(),
            body_limit: 256 * 1024,
        }
    }
}

/// Database configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    /// PostgreSQL connection string.
    pub url: String,
    /// Pool size.
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "postgres://neodns:neodns@localhost:5432/neodns".to_owned(),
            max_connections: 10,
        }
    }
}

/// NeoID client configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    /// Issuer URL.
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret, when the client is confidential.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// File containing the client secret.
    #[serde(default)]
    pub client_secret_file: Option<String>,
    /// Exact redirect URI.
    pub redirect_uri: String,
    /// Post-logout redirect URI.
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    /// Organization slug pinned for every login.
    #[serde(default)]
    pub organization: Option<String>,
    /// Stable organization id pinned for every login. It is the authorization
    /// source of truth when present; `organization` is only sent to NeoID.
    #[serde(default)]
    pub organization_id: Option<String>,
    /// Scopes requested at authorization time.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional end-session endpoint override.
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    /// Optional revocation endpoint override.
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: None,
            client_secret_file: None,
            redirect_uri: String::new(),
            post_logout_redirect_uri: None,
            organization: Some("homelab".to_owned()),
            organization_id: None,
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "offline_access".to_owned(),
                "neoid.permissions".to_owned(),
                "neodns.zone.read".to_owned(),
                "neodns.zone.write".to_owned(),
                "neodns.record.read".to_owned(),
                "neodns.record.write".to_owned(),
                "neodns.settings.read".to_owned(),
                "neodns.settings.write".to_owned(),
                "neodns.services.read".to_owned(),
                "neodns.publication.read".to_owned(),
                "neodns.publication.retry".to_owned(),
                "neodns.publication.control".to_owned(),
                "neodns.admin".to_owned(),
            ],
            end_session_endpoint: None,
            revocation_endpoint: None,
        }
    }
}

/// Organization that owns installation-wide operations.
///
/// Authorization uses `organization_id`; `organization` is an optional
/// human-readable slug that is cross-checked when present. A slug alone is
/// rejected because it is mutable and must not grant administrative access.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ControlConfig {
    /// Stable organization UUID.
    #[serde(default)]
    pub organization_id: Option<String>,
    /// Optional organization slug for readability.
    #[serde(default)]
    pub organization: Option<String>,
}

/// DNS snapshot service credentials.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DnsConfig {
    /// Bearer token for `GET /v1/dns/snapshot`.
    #[serde(default)]
    pub snapshot_token: Option<String>,
    /// File containing the token.
    #[serde(default)]
    pub snapshot_token_file: Option<String>,
    /// Optional BIND test address shown in the console, for example `192.0.2.53:5354`.
    #[serde(default)]
    pub bind_address: Option<String>,
    /// Engine key used for publication status.
    #[serde(default = "default_engine")]
    pub engine: String,
    /// Seconds without a heartbeat before the agent is stale.
    #[serde(default = "default_stale_seconds")]
    pub agent_stale_seconds: i64,
}

fn default_stale_seconds() -> i64 {
    120
}

fn default_engine() -> String {
    "bind".to_owned()
}

/// Session configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct SessionConfig {
    /// Base64 32-byte encryption key.
    #[serde(default)]
    pub key: Option<String>,
    /// File containing the key.
    #[serde(default)]
    pub key_file: Option<String>,
    /// Absolute lifetime in hours.
    pub ttl_hours: i64,
    /// Seconds between UserInfo revalidations. `0` disables them.
    #[serde(default = "default_revalidate_seconds")]
    pub revalidate_seconds: i64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            key: None,
            key_file: None,
            ttl_hours: 12,
            revalidate_seconds: default_revalidate_seconds(),
        }
    }
}

fn default_revalidate_seconds() -> i64 {
    30
}

/// Login and API rate limits.
#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitSettings {
    /// Whether the limiter is active.
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
    /// Login and callback requests allowed per client and minute.
    #[serde(default = "default_login_rate_limit")]
    pub login_per_minute: u32,
    /// Remaining `/v1/` requests allowed per client and minute.
    #[serde(default = "default_api_rate_limit")]
    pub api_per_minute: u32,
    /// Trust the last `X-Forwarded-For` entry. Required behind a TLS proxy.
    #[serde(default)]
    pub trust_forwarded_for: bool,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: default_rate_limit_enabled(),
            login_per_minute: default_login_rate_limit(),
            api_per_minute: default_api_rate_limit(),
            trust_forwarded_for: false,
        }
    }
}

fn default_rate_limit_enabled() -> bool {
    true
}

fn default_login_rate_limit() -> u32 {
    20
}

fn default_api_rate_limit() -> u32 {
    600
}

/// Logging configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct LoggingConfig {
    /// `tracing-subscriber` filter.
    pub filter: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            filter: "neodns=info,tower_http=info".to_owned(),
        }
    }
}

impl Config {
    /// Loads a TOML file, applies `NEO_DNS_*` overrides and validates.
    pub fn load(path: &str) -> Result<Self> {
        let mut config = if Path::new(path).exists() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read configuration at {path}"))?;
            toml::from_str(&raw).with_context(|| format!("invalid TOML at {path}"))?
        } else {
            Self {
                server: ServerConfig::default(),
                database: DatabaseConfig::default(),
                oidc: OidcConfig::default(),
                control: ControlConfig::default(),
                sessions: SessionConfig::default(),
                rate_limit: RateLimitSettings::default(),
                dns: DnsConfig::default(),
                logging: LoggingConfig::default(),
            }
        };
        config.apply_environment()?;
        config.validate()?;
        Ok(config)
    }

    fn apply_environment(&mut self) -> Result<()> {
        if let Ok(bind) = std::env::var("NEO_DNS_BIND") {
            self.server.bind = bind;
        }
        if let Ok(url) = std::env::var("NEO_DNS_PUBLIC_URL") {
            self.server.public_url = url;
        }
        if let Ok(value) = std::env::var("NEO_DNS_COOKIE_SECURE") {
            self.server.cookie_secure = matches!(value.as_str(), "1" | "true" | "yes");
        }
        if let Some(url) = secret_from_env("NEO_DNS_DATABASE_URL")? {
            self.database.url = url;
        }
        if let Some(value) = secret_from_env("NEO_DNS_OIDC_CLIENT_SECRET")? {
            self.oidc.client_secret = Some(value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_OIDC_ORGANIZATION") {
            self.oidc.organization = non_empty(&value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_OIDC_ORGANIZATION_ID") {
            self.oidc.organization_id = non_empty(&value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_CONTROL_ORGANIZATION") {
            self.control.organization = non_empty(&value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_CONTROL_ORGANIZATION_ID") {
            self.control.organization_id = non_empty(&value);
        }
        if let Some(value) = secret_from_env("NEO_DNS_SESSION_KEY")? {
            self.sessions.key = Some(value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_SESSION_REVALIDATE_SECONDS")
            && let Ok(seconds) = value.trim().parse::<i64>()
        {
            self.sessions.revalidate_seconds = seconds;
        }
        if let Ok(value) = std::env::var("NEO_DNS_RATE_LIMIT_ENABLED") {
            self.rate_limit.enabled = matches!(value.as_str(), "1" | "true" | "yes");
        }
        if let Ok(value) = std::env::var("NEO_DNS_LOGIN_RATE_LIMIT")
            && let Ok(limit) = value.trim().parse::<u32>()
        {
            self.rate_limit.login_per_minute = limit;
        }
        if let Ok(value) = std::env::var("NEO_DNS_API_RATE_LIMIT")
            && let Ok(limit) = value.trim().parse::<u32>()
        {
            self.rate_limit.api_per_minute = limit;
        }
        if let Ok(value) = std::env::var("NEO_DNS_TRUST_FORWARDED_FOR") {
            self.rate_limit.trust_forwarded_for = matches!(value.as_str(), "1" | "true" | "yes");
        }
        if let Some(value) = secret_from_env("NEO_DNS_SNAPSHOT_TOKEN")? {
            self.dns.snapshot_token = Some(value);
        }
        if let Ok(value) = std::env::var("NEO_DNS_BIND_ADDRESS") {
            self.dns.bind_address = Some(value);
        }
        if let Ok(filter) = std::env::var("RUST_LOG") {
            self.logging.filter = filter;
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.oidc.issuer.is_empty() || self.oidc.client_id.is_empty() {
            anyhow::bail!("oidc.issuer and oidc.client_id are required");
        }
        if self.oidc.redirect_uri.is_empty() {
            anyhow::bail!("oidc.redirect_uri is required and must match NeoID exactly");
        }
        if self.oidc.scopes.is_empty() {
            anyhow::bail!("oidc.scopes cannot be empty");
        }
        if !self
            .oidc
            .scopes
            .iter()
            .any(|scope| scope == "neoid.permissions")
        {
            anyhow::bail!("oidc.scopes must include neoid.permissions");
        }
        if !self.oidc.scopes.iter().any(|scope| scope == "openid") {
            anyhow::bail!("oidc.scopes must include openid");
        }
        let issuer = Url::parse(&self.oidc.issuer).context("oidc.issuer is not a URL")?;
        let redirect =
            Url::parse(&self.oidc.redirect_uri).context("oidc.redirect_uri is not a URL")?;
        if !(1..=720).contains(&self.sessions.ttl_hours) {
            anyhow::bail!("sessions.ttl_hours must be between 1 and 720");
        }
        if !(0..=3600).contains(&self.sessions.revalidate_seconds) {
            anyhow::bail!("sessions.revalidate_seconds must be between 0 and 3600");
        }
        if self.rate_limit.enabled
            && (self.rate_limit.login_per_minute == 0 || self.rate_limit.api_per_minute == 0)
        {
            anyhow::bail!("rate_limit budgets must be positive when the limiter is enabled");
        }
        let production = std::env::var("NEO_DNS_ENV")
            .map(|value| value.eq_ignore_ascii_case("production"))
            .unwrap_or(false);
        if production {
            self.validate_production(&issuer, &redirect)?;
        }
        let _ = self.session_key()?;
        let _ = self.snapshot_token()?;
        self.validate_organization_consistency()
    }

    fn validate_production(&self, issuer: &Url, redirect: &Url) -> Result<()> {
        if issuer.scheme() != "https" || redirect.scheme() != "https" {
            anyhow::bail!("production requires HTTPS issuer and redirect URI");
        }
        if !self.server.cookie_secure {
            anyhow::bail!("production requires server.cookie_secure = true");
        }
        if Url::parse(&self.server.public_url)
            .map(|url| url.scheme() != "https")
            .unwrap_or(true)
        {
            anyhow::bail!("production requires an HTTPS public_url");
        }
        if self.oidc.organization.as_deref().unwrap_or("").is_empty() {
            anyhow::bail!("production requires oidc.organization");
        }
        if self.oidc_organization_id()?.is_none() {
            anyhow::bail!(
                "production requires oidc.organization_id so login restrictions use a stable id"
            );
        }
        if self.control_organization()?.is_none() {
            anyhow::bail!(
                "production requires control.organization_id; global operations fail closed without it"
            );
        }
        if self.client_secret()?.is_none() {
            anyhow::bail!(
                "production requires a confidential client (oidc.client_secret or client_secret_file)"
            );
        }
        if self.snapshot_token()?.is_none() {
            anyhow::bail!("production requires dns.snapshot_token or dns.snapshot_token_file");
        }
        if !self.rate_limit.enabled {
            anyhow::bail!("production requires rate_limit.enabled = true");
        }
        if self.sessions.revalidate_seconds == 0 {
            anyhow::bail!(
                "production requires sessions.revalidate_seconds > 0 so revocation is not deferred"
            );
        }
        Ok(())
    }

    fn validate_organization_consistency(&self) -> Result<()> {
        let control = self.control_organization()?;
        let oidc_id = self.oidc_organization_id()?;
        if let (Some(control), Some(oidc_id)) = (&control, oidc_id)
            && control.id != oidc_id
        {
            anyhow::bail!(
                "control.organization_id and oidc.organization_id are different; the control organization could never sign in"
            );
        }
        if let (Some(_), Some(oidc_slug)) = (&control, self.oidc.organization.as_deref())
            && self
                .control
                .organization
                .as_deref()
                .is_some_and(|slug| slug != oidc_slug)
        {
            anyhow::bail!(
                "control.organization and oidc.organization are different; the control organization could never sign in"
            );
        }
        Ok(())
    }

    /// Resolves the control organization, requiring a stable id.
    ///
    /// A slug without an id is rejected instead of being used for
    /// authorization. `None` means no organization may run global operations.
    pub fn control_organization(&self) -> Result<Option<ControlOrganization>> {
        let id = self
            .control
            .organization_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let slug = self
            .control
            .organization
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        match (id, slug) {
            (None, None) => Ok(None),
            (None, Some(_)) => anyhow::bail!(
                "control.organization requires control.organization_id; a slug is not accepted for authorization"
            ),
            (Some(id), _) => Ok(Some(ControlOrganization {
                id: Uuid::parse_str(id).context("control.organization_id is not a UUID")?,
            })),
        }
    }

    /// Parsed OIDC organization id, when configured.
    pub fn oidc_organization_id(&self) -> Result<Option<Uuid>> {
        self.oidc
            .organization_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| Uuid::parse_str(value).context("oidc.organization_id is not a UUID"))
            .transpose()
    }

    /// Resolves the DNS snapshot service token.
    pub fn snapshot_token(&self) -> Result<Option<String>> {
        if let Some(value) = &self.dns.snapshot_token {
            return Ok(Some(value.trim().to_owned()).filter(|value| !value.is_empty()));
        }
        if let Some(path) = &self.dns.snapshot_token_file {
            let value = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read snapshot token at {path}"))?
                .trim()
                .to_owned();
            if value.is_empty() {
                anyhow::bail!("snapshot token file {path} is empty");
            }
            return Ok(Some(value));
        }
        Ok(None)
    }

    /// Decodes the 32-byte session key from the configured value or file.
    pub fn session_key(&self) -> Result<Vec<u8>> {
        let encoded = if let Some(value) = &self.sessions.key {
            value.trim().to_owned()
        } else if let Some(path) = &self.sessions.key_file {
            std::fs::read_to_string(path)
                .with_context(|| format!("cannot read session key at {path}"))?
                .trim()
                .to_owned()
        } else {
            anyhow::bail!("sessions.key or sessions.key_file is required");
        };
        let key = STANDARD
            .decode(&encoded)
            .or_else(|_| URL_SAFE_NO_PAD.decode(&encoded))
            .context("session key is not valid base64")?;
        if key.len() != 32 {
            anyhow::bail!("session key must decode to exactly 32 bytes");
        }
        Ok(key)
    }

    /// Builds the HTTP-facing configuration.
    pub fn api_config(&self) -> Result<ApiConfig> {
        Ok(ApiConfig {
            public_url: self.server.public_url.clone(),
            oidc_issuer: self.oidc.issuer.clone(),
            snapshot_token: self.snapshot_token()?,
            dns_bind_address: self.dns.bind_address.clone(),
            dns_engine: if self.dns.engine.trim().is_empty() {
                "bind".to_owned()
            } else {
                self.dns.engine.trim().to_owned()
            },
            agent_stale_seconds: self.dns.agent_stale_seconds.max(30),
            control_organization: self.control_organization()?,
            cookie_secure: self.server.cookie_secure,
            session_cookie: "neodns_session".to_owned(),
            csrf_cookie: "neodns_csrf".to_owned(),
            login_cookie: "neodns_login".to_owned(),
            post_login_redirect: self.server.post_login_redirect.clone(),
            session_ttl_seconds: self.sessions.ttl_hours * 3600,
            body_limit: self.server.body_limit,
            rate_limit: RateLimitConfig {
                enabled: self.rate_limit.enabled,
                login_per_minute: self.rate_limit.login_per_minute,
                api_per_minute: self.rate_limit.api_per_minute,
                trust_forwarded_for: self.rate_limit.trust_forwarded_for,
            },
        })
    }

    /// Effective client secret, reading `client_secret_file` when needed.
    pub fn client_secret(&self) -> Result<Option<String>> {
        if let Some(value) = &self.oidc.client_secret {
            return Ok(Some(value.clone()));
        }
        if let Some(path) = &self.oidc.client_secret_file {
            let value = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read client secret at {path}"))?
                .trim()
                .to_owned();
            if value.is_empty() {
                anyhow::bail!("client secret file {path} is empty");
            }
            return Ok(Some(value));
        }
        Ok(None)
    }
}

fn non_empty(value: &str) -> Option<String> {
    Some(value.trim().to_owned()).filter(|value| !value.is_empty())
}

fn secret_from_env(name: &str) -> Result<Option<String>> {
    if let Ok(path_var) = std::env::var(format!("{name}_FILE")) {
        return std::fs::read_to_string(&path_var)
            .with_context(|| format!("cannot read {name}_FILE at {path_var}"))
            .map(|value| Some(value.trim().to_owned()));
    }
    Ok(std::env::var(name).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let organization_id = Uuid::now_v7();
        Config {
            server: ServerConfig::default(),
            database: DatabaseConfig::default(),
            oidc: OidcConfig {
                issuer: "https://id.example".to_owned(),
                client_id: "neodns".to_owned(),
                redirect_uri: "https://neodns.example/v1/auth/callback".to_owned(),
                organization: Some("homelab".to_owned()),
                organization_id: Some(organization_id.to_string()),
                ..OidcConfig::default()
            },
            control: ControlConfig {
                organization_id: Some(organization_id.to_string()),
                organization: Some("homelab".to_owned()),
            },
            sessions: SessionConfig {
                key: Some(STANDARD.encode([7_u8; 32])),
                key_file: None,
                ttl_hours: 12,
                revalidate_seconds: 30,
            },
            rate_limit: RateLimitSettings::default(),
            dns: DnsConfig::default(),
            logging: LoggingConfig::default(),
        }
    }

    #[test]
    fn control_organization_requires_a_stable_id() {
        let mut config = config();
        config.control.organization_id = None;
        let error = config.control_organization().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires control.organization_id")
        );
    }

    #[test]
    fn control_organization_resolves_by_id() {
        let config = config();
        let control = config.control_organization().unwrap().unwrap();
        assert_eq!(
            control.id,
            Uuid::parse_str(&config.control.organization_id.clone().unwrap()).unwrap()
        );
    }

    #[test]
    fn absent_control_organization_is_allowed_but_global_operations_stay_closed() {
        let mut config = config();
        config.control = ControlConfig::default();
        assert!(config.control_organization().unwrap().is_none());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn contradictory_control_and_oidc_organization_ids_are_rejected() {
        let mut config = config();
        config.oidc.organization_id = Some(Uuid::now_v7().to_string());
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("different"));
    }

    #[test]
    fn contradictory_control_and_oidc_slugs_are_rejected() {
        let mut config = config();
        config.oidc.organization = Some("other".to_owned());
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("different"));
    }

    #[test]
    fn an_invalid_control_id_is_rejected() {
        let mut config = config();
        config.control.organization_id = Some("not-a-uuid".to_owned());
        assert!(config.control_organization().is_err());
    }
}
