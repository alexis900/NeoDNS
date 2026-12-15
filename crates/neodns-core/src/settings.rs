//! Engine settings published with the snapshot.
//!
//! Settings are engine-neutral data: forwarders, recursion, DNSSEC validation,
//! listen/transfer/query ACLs and the listening port. The agent adapter decides
//! how to render them.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};

use crate::audit::{self, AuditEvent};
use crate::error::{DomainError, Result};
use crate::model::Actor;

const MAX_FORWARDERS: usize = 10;
const MAX_LISTEN: usize = 10;
const MAX_TRANSFER: usize = 20;
const MAX_ALLOW_QUERY: usize = 50;

/// Default UDP/TCP port used by BIND.
pub const DEFAULT_PORT: u16 = 53;
/// Version of the engine settings schema written into snapshots.
pub const SETTINGS_SCHEMA_VERSION: u32 = 1;

/// Engine settings. Defaults are safe for an authoritative-only server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSettings {
    /// Engine key.
    pub engine: String,
    /// Upstream resolvers, `ip` or `ip:port`.
    pub forwarders: Vec<String>,
    /// Whether recursion is enabled.
    pub recursion: bool,
    /// Whether DNSSEC validation is enabled.
    pub dnssec_validation: bool,
    /// Listen addresses, empty means the engine default.
    pub listen_addresses: Vec<String>,
    /// Transfer ACL, `ip` or CIDR. Empty means transfers are denied.
    pub allow_transfer: Vec<String>,
    /// Query ACL entries. Empty means queries are denied.
    #[serde(default)]
    pub allow_query: Vec<String>,
    /// Whether the engine listens on IPv6.
    #[serde(default)]
    pub listen_on_v6: bool,
    /// UDP/TCP listening port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Schema version of these settings. Absent in pre-0.6 snapshots.
    #[serde(default)]
    pub schema_version: Option<u32>,
    /// Last change, absent for defaults.
    pub updated_at: Option<DateTime<Utc>>,
}

impl EngineSettings {
    /// Defaults for an engine that has never been configured.
    #[must_use]
    pub fn defaults(engine: &str) -> Self {
        Self {
            engine: engine.to_owned(),
            forwarders: Vec::new(),
            recursion: false,
            dnssec_validation: true,
            listen_addresses: Vec::new(),
            allow_transfer: Vec::new(),
            allow_query: vec!["any".to_owned()],
            listen_on_v6: false,
            port: DEFAULT_PORT,
            // No row yet: the agent keeps using its local fallback until an
            // operator saves the new options from the console.
            schema_version: None,
            updated_at: None,
        }
    }
}

/// Input for updating settings.
#[derive(Debug, Clone, Deserialize)]
pub struct SettingsUpdate {
    /// Upstream resolvers.
    #[serde(default)]
    pub forwarders: Vec<String>,
    /// Recursion.
    #[serde(default)]
    pub recursion: bool,
    /// DNSSEC validation.
    #[serde(default = "default_true")]
    pub dnssec_validation: bool,
    /// Listen addresses.
    #[serde(default)]
    pub listen_addresses: Vec<String>,
    /// Transfer ACL.
    #[serde(default)]
    pub allow_transfer: Vec<String>,
    /// Query ACL. `None` keeps the backward-compatible default (`any`);
    /// `Some([])` explicitly denies all queries.
    #[serde(default)]
    pub allow_query: Option<Vec<String>>,
    /// Whether the engine listens on IPv6.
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
    DEFAULT_PORT
}

/// Reads and writes engine settings.
#[derive(Debug, Clone)]
pub struct SettingsService {
    pool: PgPool,
}

impl SettingsService {
    /// Creates the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Loads settings, falling back to safe defaults.
    pub async fn load(&self, engine: &str) -> Result<EngineSettings> {
        let row = sqlx::query(
            "SELECT engine, forwarders, recursion, dnssec_validation,
                    listen_addresses, allow_transfer, allow_query,
                    listen_on_v6, port, options_configured, updated_at
               FROM dns_settings
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        row.map_or_else(
            || Ok(EngineSettings::defaults(engine)),
            |row| {
                let options_configured: bool = row.try_get("options_configured")?;
                Ok(EngineSettings {
                    engine: row.try_get("engine")?,
                    forwarders: row.try_get("forwarders")?,
                    recursion: row.try_get("recursion")?,
                    dnssec_validation: row.try_get("dnssec_validation")?,
                    listen_addresses: row.try_get("listen_addresses")?,
                    allow_transfer: row.try_get("allow_transfer")?,
                    allow_query: row.try_get("allow_query")?,
                    listen_on_v6: row.try_get("listen_on_v6")?,
                    port: row
                        .try_get::<i32, _>("port")
                        .ok()
                        .and_then(|value| u16::try_from(value).ok())
                        .unwrap_or(DEFAULT_PORT),
                    schema_version: options_configured.then_some(SETTINGS_SCHEMA_VERSION),
                    updated_at: row.try_get("updated_at")?,
                })
            },
        )
    }

    /// Validates settings without storing them.
    ///
    /// Returns the normalized values that a publication would use. Preview
    /// relies on this so it can show the effective configuration without
    /// writing to the database or emitting an audit event.
    pub fn validate(engine: &str, input: &SettingsUpdate) -> Result<EngineSettings> {
        if input.port == 0 {
            return Err(DomainError::validation("port must be between 1 and 65535"));
        }
        let allow_query = match &input.allow_query {
            Some(values) => normalize_allow_query(values)?,
            None => vec!["any".to_owned()],
        };
        Ok(EngineSettings {
            engine: engine.to_owned(),
            forwarders: normalize_list(&input.forwarders, MAX_FORWARDERS, "forwarder", true)?,
            recursion: input.recursion,
            dnssec_validation: input.dnssec_validation,
            listen_addresses: normalize_list(
                &input.listen_addresses,
                MAX_LISTEN,
                "listen address",
                false,
            )?,
            allow_transfer: normalize_list(
                &input.allow_transfer,
                MAX_TRANSFER,
                "transfer ACL",
                false,
            )?,
            allow_query,
            listen_on_v6: input.listen_on_v6,
            port: input.port,
            schema_version: Some(SETTINGS_SCHEMA_VERSION),
            updated_at: None,
        })
    }

    /// Validates and stores settings, writing one audit event.
    pub async fn update(
        &self,
        engine: &str,
        input: &SettingsUpdate,
        organization_id: uuid::Uuid,
        organization_slug: &str,
        actor: &Actor,
    ) -> Result<EngineSettings> {
        let validated = Self::validate(engine, input)?;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "INSERT INTO dns_settings (
                engine, forwarders, recursion, dnssec_validation,
                listen_addresses, allow_transfer, allow_query,
                listen_on_v6, port, options_configured, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, now(), now())
             ON CONFLICT (engine) DO UPDATE
                SET forwarders = EXCLUDED.forwarders,
                    recursion = EXCLUDED.recursion,
                    dnssec_validation = EXCLUDED.dnssec_validation,
                    listen_addresses = EXCLUDED.listen_addresses,
                    allow_transfer = EXCLUDED.allow_transfer,
                    allow_query = EXCLUDED.allow_query,
                    listen_on_v6 = EXCLUDED.listen_on_v6,
                    port = EXCLUDED.port,
                    options_configured = true,
                    updated_at = now()
             RETURNING engine, forwarders, recursion, dnssec_validation,
                       listen_addresses, allow_transfer, allow_query,
                       listen_on_v6, port, updated_at",
        )
        .bind(engine)
        .bind(&validated.forwarders)
        .bind(validated.recursion)
        .bind(validated.dnssec_validation)
        .bind(&validated.listen_addresses)
        .bind(&validated.allow_transfer)
        .bind(&validated.allow_query)
        .bind(validated.listen_on_v6)
        .bind(i32::from(validated.port))
        .fetch_one(&mut *tx)
        .await?;
        let settings = EngineSettings {
            engine: row.try_get("engine")?,
            forwarders: row.try_get("forwarders")?,
            recursion: row.try_get("recursion")?,
            dnssec_validation: row.try_get("dnssec_validation")?,
            listen_addresses: row.try_get("listen_addresses")?,
            allow_transfer: row.try_get("allow_transfer")?,
            allow_query: row.try_get("allow_query")?,
            listen_on_v6: row.try_get("listen_on_v6")?,
            port: row
                .try_get::<i32, _>("port")
                .ok()
                .and_then(|value| u16::try_from(value).ok())
                .unwrap_or(DEFAULT_PORT),
            schema_version: Some(SETTINGS_SCHEMA_VERSION),
            updated_at: row.try_get("updated_at")?,
        };
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "dns.settings.updated",
                "dns_settings",
                Some(engine.to_owned()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "forwarders": settings.forwarders,
                "recursion": settings.recursion,
                "dnssec_validation": settings.dnssec_validation,
                "listen_addresses": settings.listen_addresses,
                "allow_transfer": settings.allow_transfer,
                "allow_query": settings.allow_query,
                "listen_on_v6": settings.listen_on_v6,
                "port": settings.port,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(settings)
    }
}

fn normalize_list(
    values: &[String],
    limit: usize,
    label: &str,
    allow_port: bool,
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if out.len() >= limit {
            return Err(DomainError::validation(format!(
                "too many {label} entries (max {limit})"
            )));
        }
        let valid = if allow_port {
            valid_endpoint(value)
        } else {
            valid_network(value)
        };
        if !valid {
            return Err(DomainError::validation(format!(
                "invalid {label} {value:?}"
            )));
        }
        if !out.iter().any(|existing| existing == value) {
            out.push(value.to_owned());
        }
    }
    Ok(out)
}

fn normalize_allow_query(values: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if out.len() >= MAX_ALLOW_QUERY {
            return Err(DomainError::validation(format!(
                "too many allow_query entries (max {MAX_ALLOW_QUERY})"
            )));
        }
        if !valid_acl_entry(value) {
            return Err(DomainError::validation(format!(
                "invalid allow_query entry {value:?}"
            )));
        }
        if !out.iter().any(|existing| existing == value) {
            out.push(value.to_owned());
        }
    }
    Ok(out)
}

fn valid_acl_entry(value: &str) -> bool {
    let value = value.strip_prefix('!').unwrap_or(value);
    if matches!(value, "any" | "none" | "localhost" | "localnets") {
        return true;
    }
    valid_network(value)
}

fn valid_endpoint(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    value.parse::<std::net::SocketAddr>().is_ok()
}

fn valid_network(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update() -> SettingsUpdate {
        SettingsUpdate {
            forwarders: Vec::new(),
            recursion: false,
            dnssec_validation: true,
            listen_addresses: Vec::new(),
            allow_transfer: Vec::new(),
            allow_query: Some(vec!["any".to_owned()]),
            listen_on_v6: false,
            port: DEFAULT_PORT,
        }
    }

    #[test]
    fn validates_forwarders_and_networks() {
        assert!(valid_endpoint("1.1.1.1"));
        assert!(valid_endpoint("2606:4700:4700::1111"));
        assert!(valid_endpoint("1.1.1.1:53"));
        assert!(!valid_endpoint("dns.example"));
        assert!(valid_network("10.0.0.0/8"));
        assert!(valid_network("2001:db8::/32"));
        assert!(!valid_network("10.0.0.0/99"));
    }

    #[test]
    fn validates_allow_query_and_port() {
        let mut input = update();
        input.allow_query = Some(vec![
            "any".to_owned(),
            "!192.0.2.0/24".to_owned(),
            "2001:db8::/32".to_owned(),
        ]);
        input.listen_on_v6 = true;
        input.port = 5353;
        let settings = SettingsService::validate("bind", &input).unwrap();
        assert_eq!(settings.allow_query.len(), 3);
        assert!(settings.listen_on_v6);
        assert_eq!(settings.port, 5353);
        assert_eq!(settings.schema_version, Some(SETTINGS_SCHEMA_VERSION));

        input.port = 0;
        assert!(SettingsService::validate("bind", &input).is_err());

        input.port = DEFAULT_PORT;
        input.allow_query = Some(vec!["any; }; zone \"x\"".to_owned()]);
        assert!(SettingsService::validate("bind", &input).is_err());
    }

    #[test]
    fn omitted_allow_query_keeps_the_backward_compatible_default() {
        let mut input = update();
        input.allow_query = None;
        let settings = SettingsService::validate("bind", &input).unwrap();
        assert_eq!(settings.allow_query, vec!["any"]);
    }

    #[test]
    fn empty_allow_query_denies_all_queries() {
        let mut input = update();
        input.allow_query = Some(Vec::new());
        let settings = SettingsService::validate("bind", &input).unwrap();
        assert!(settings.allow_query.is_empty());
    }

    #[test]
    fn deduplicates_and_limits() {
        let values = vec!["1.1.1.1".to_owned(), "1.1.1.1".to_owned(), " ".to_owned()];
        let out = normalize_list(&values, 3, "forwarder", true).unwrap();
        assert_eq!(out, vec!["1.1.1.1"]);
        let many: Vec<String> = (1..=5).map(|i| format!("192.0.2.{i}")).collect();
        assert!(normalize_list(&many, 3, "forwarder", true).is_err());
    }
}
