//! Engine settings published with the snapshot.
//!
//! Settings are engine-neutral data: forwarders, recursion, DNSSEC validation
//! and listen/transfer ACLs. The agent adapter decides how to render them.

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
}

fn default_true() -> bool {
    true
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
                    listen_addresses, allow_transfer, updated_at
               FROM dns_settings
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        row.map_or_else(
            || Ok(EngineSettings::defaults(engine)),
            |row| {
                Ok(EngineSettings {
                    engine: row.try_get("engine")?,
                    forwarders: row.try_get("forwarders")?,
                    recursion: row.try_get("recursion")?,
                    dnssec_validation: row.try_get("dnssec_validation")?,
                    listen_addresses: row.try_get("listen_addresses")?,
                    allow_transfer: row.try_get("allow_transfer")?,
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
                listen_addresses, allow_transfer, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, now(), now())
             ON CONFLICT (engine) DO UPDATE
                SET forwarders = EXCLUDED.forwarders,
                    recursion = EXCLUDED.recursion,
                    dnssec_validation = EXCLUDED.dnssec_validation,
                    listen_addresses = EXCLUDED.listen_addresses,
                    allow_transfer = EXCLUDED.allow_transfer,
                    updated_at = now()
             RETURNING engine, forwarders, recursion, dnssec_validation,
                       listen_addresses, allow_transfer, updated_at",
        )
        .bind(engine)
        .bind(&validated.forwarders)
        .bind(validated.recursion)
        .bind(validated.dnssec_validation)
        .bind(&validated.listen_addresses)
        .bind(&validated.allow_transfer)
        .fetch_one(&mut *tx)
        .await?;
        let settings = EngineSettings {
            engine: row.try_get("engine")?,
            forwarders: row.try_get("forwarders")?,
            recursion: row.try_get("recursion")?,
            dnssec_validation: row.try_get("dnssec_validation")?,
            listen_addresses: row.try_get("listen_addresses")?,
            allow_transfer: row.try_get("allow_transfer")?,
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
    fn deduplicates_and_limits() {
        let values = vec!["1.1.1.1".to_owned(), "1.1.1.1".to_owned(), " ".to_owned()];
        let out = normalize_list(&values, 3, "forwarder", true).unwrap();
        assert_eq!(out, vec!["1.1.1.1"]);
        let many: Vec<String> = (1..=5).map(|i| format!("192.0.2.{i}")).collect();
        assert!(normalize_list(&many, 3, "forwarder", true).is_err());
    }
}
