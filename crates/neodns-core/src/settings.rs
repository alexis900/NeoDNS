//! Engine settings published with the snapshot.
//!
//! Settings are engine-neutral data: forwarders, recursion, DNSSEC validation,
//! listen/transfer/query ACLs and the listening port. The agent adapter decides
//! how to render them.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::audit::{self, AuditEvent};
use crate::error::{DomainError, Result};
use crate::model::Actor;

const MAX_FORWARDERS: usize = 10;
const MAX_LISTEN: usize = 10;
const MAX_TRANSFER: usize = 20;
const MAX_ALLOW_QUERY: usize = 50;

/// Default UDP/TCP port used by BIND.
pub const DEFAULT_PORT: u16 = 53;
/// Default SOA refresh timer in seconds.
pub const DEFAULT_SOA_REFRESH: u32 = 3600;
/// Default SOA retry timer in seconds.
pub const DEFAULT_SOA_RETRY: u32 = 600;
/// Default SOA expire timer in seconds.
pub const DEFAULT_SOA_EXPIRE: u32 = 86_400;
/// Default SOA minimum / negative TTL in seconds.
pub const DEFAULT_SOA_MINIMUM: u32 = 300;
/// Version of the engine settings schema written into snapshots.
pub const SETTINGS_SCHEMA_VERSION: u32 = 1;
/// Stable sections of the engine options model.
pub const BIND_SECTIONS: [&str; 6] = [
    "options",
    "security",
    "logging",
    "statistics",
    "dnssec",
    "views",
];

/// Structured engine options, split into stable sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindOptions {
    /// General options.
    #[serde(default)]
    pub options: BindOptionsSection,
    /// Security and ACL options.
    #[serde(default)]
    pub security: BindSecuritySection,
    /// Logging channels and categories.
    #[serde(default)]
    pub logging: BindLoggingSection,
    /// Statistics and metrics.
    #[serde(default)]
    pub statistics: BindStatisticsSection,
    /// DNSSEC policy and signing.
    #[serde(default)]
    pub dnssec: BindDnssecSection,
    /// Views and split-horizon policies.
    #[serde(default)]
    pub views: BindViewsSection,
}

/// General engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindOptionsSection {}

/// Security engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindSecuritySection {}

/// Logging engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindLoggingSection {}

/// Statistics engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindStatisticsSection {}

/// DNSSEC engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindDnssecSection {}

/// Views engine options section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BindViewsSection {}

/// Engine settings. Defaults are safe for an authoritative-only server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Structured options, split into stable sections.
    #[serde(default)]
    pub bind_options: BindOptions,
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
            bind_options: BindOptions::default(),
            updated_at: None,
        }
    }
}

/// Input for updating settings.
/// One immutable engine settings revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsRevision {
    /// Revision row id.
    pub id: i64,
    /// Engine key.
    pub engine: String,
    /// `created`, `updated` or `restored`.
    pub action: String,
    /// Source revision for a restore.
    pub restored_from: Option<i64>,
    /// Full settings snapshot.
    pub config: EngineSettings,
    /// SHA-256 of the canonical config.
    pub config_hash: String,
    /// Actor subject.
    pub actor_id: Option<uuid::Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// When the revision was created.
    pub created_at: DateTime<Utc>,
}

/// One changed engine setting between two revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsChange {
    /// Field name.
    pub field: String,
    /// Value before the change.
    pub before: serde_json::Value,
    /// Value after the change.
    pub after: serde_json::Value,
}

/// Input for updating settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Structured options, split into stable sections.
    #[serde(default)]
    pub bind_options: BindOptions,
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
                    listen_on_v6, port, bind_options, options_configured, updated_at
               FROM dns_settings
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => settings_from_row(&row),
            None => Ok(EngineSettings::defaults(engine)),
        }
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
            bind_options: input.bind_options.clone(),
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
        let action = if settings_revisions_exist(&mut tx, engine).await? {
            "updated"
        } else {
            "created"
        };
        let settings = write_settings(
            &mut tx,
            engine,
            &validated,
            action,
            None,
            organization_id,
            organization_slug,
            actor,
        )
        .await?;
        tx.commit().await?;
        Ok(settings)
    }

    /// Restores one settings revision as a new revision.
    pub async fn restore(
        &self,
        engine: &str,
        revision_id: i64,
        organization_id: uuid::Uuid,
        organization_slug: &str,
        actor: &Actor,
    ) -> Result<EngineSettings> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT config
               FROM dns_settings_revisions
              WHERE id = $1 AND engine = $2
              FOR UPDATE",
        )
        .bind(revision_id)
        .bind(engine)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        let config: serde_json::Value = row.try_get("config")?;
        let previous: EngineSettings = serde_json::from_value(config)
            .map_err(|_| DomainError::validation("stored settings revision is invalid"))?;
        let update = SettingsUpdate {
            forwarders: previous.forwarders,
            recursion: previous.recursion,
            dnssec_validation: previous.dnssec_validation,
            listen_addresses: previous.listen_addresses,
            allow_transfer: previous.allow_transfer,
            allow_query: Some(previous.allow_query),
            listen_on_v6: previous.listen_on_v6,
            port: previous.port,
            bind_options: previous.bind_options,
        };
        let validated = Self::validate(engine, &update)?;
        let settings = write_settings(
            &mut tx,
            engine,
            &validated,
            "restored",
            Some(revision_id),
            organization_id,
            organization_slug,
            actor,
        )
        .await?;
        tx.commit().await?;
        Ok(settings)
    }

    /// Lists settings revisions, newest first.
    pub async fn revisions(
        &self,
        engine: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<SettingsRevision>> {
        let rows = sqlx::query(
            "SELECT id, engine, action, restored_from, config, config_hash,
                    actor_id, actor_email, created_at
               FROM dns_settings_revisions
              WHERE engine = $1
              ORDER BY created_at DESC, id DESC
              LIMIT $2 OFFSET $3",
        )
        .bind(engine)
        .bind(limit.clamp(1, 200))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(revision_from_row).collect()
    }

    /// Loads one settings revision.
    pub async fn revision(
        &self,
        engine: &str,
        revision_id: i64,
    ) -> Result<Option<SettingsRevision>> {
        let row = sqlx::query(
            "SELECT id, engine, action, restored_from, config, config_hash,
                    actor_id, actor_email, created_at
               FROM dns_settings_revisions
              WHERE id = $1 AND engine = $2",
        )
        .bind(revision_id)
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(revision_from_row).transpose()
    }
}

async fn settings_revisions_exist(
    tx: &mut Transaction<'_, Postgres>,
    engine: &str,
) -> Result<bool> {
    let exists = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM dns_settings_revisions WHERE engine = $1)",
    )
    .bind(engine)
    .fetch_one(&mut **tx)
    .await?;
    Ok(exists)
}

#[allow(clippy::too_many_arguments)]
async fn write_settings(
    tx: &mut Transaction<'_, Postgres>,
    engine: &str,
    settings: &EngineSettings,
    action: &str,
    restored_from: Option<i64>,
    organization_id: uuid::Uuid,
    organization_slug: &str,
    actor: &Actor,
) -> Result<EngineSettings> {
    let row = sqlx::query(
        "INSERT INTO dns_settings (
            engine, forwarders, recursion, dnssec_validation,
            listen_addresses, allow_transfer, allow_query,
            listen_on_v6, port, bind_options, options_configured, created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, now(), now())
         ON CONFLICT (engine) DO UPDATE
            SET forwarders = EXCLUDED.forwarders,
                recursion = EXCLUDED.recursion,
                dnssec_validation = EXCLUDED.dnssec_validation,
                listen_addresses = EXCLUDED.listen_addresses,
                allow_transfer = EXCLUDED.allow_transfer,
                allow_query = EXCLUDED.allow_query,
                listen_on_v6 = EXCLUDED.listen_on_v6,
                port = EXCLUDED.port,
                bind_options = EXCLUDED.bind_options,
                options_configured = true,
                updated_at = now()
         RETURNING engine, forwarders, recursion, dnssec_validation,
                   listen_addresses, allow_transfer, allow_query,
                   listen_on_v6, port, bind_options, options_configured, updated_at",
    )
    .bind(engine)
    .bind(&settings.forwarders)
    .bind(settings.recursion)
    .bind(settings.dnssec_validation)
    .bind(&settings.listen_addresses)
    .bind(&settings.allow_transfer)
    .bind(&settings.allow_query)
    .bind(settings.listen_on_v6)
    .bind(i32::from(settings.port))
    .bind(bind_options_json(settings)?)
    .fetch_one(&mut **tx)
    .await?;
    let stored = settings_from_row(&row)?;
    insert_revision(tx, engine, action, restored_from, &stored, actor).await?;

    let audit_action = if action == "restored" {
        "dns.settings.restored"
    } else {
        "dns.settings.updated"
    };
    let details = match restored_from {
        Some(revision_id) => json!({
            "forwarders": stored.forwarders,
            "recursion": stored.recursion,
            "dnssec_validation": stored.dnssec_validation,
            "listen_addresses": stored.listen_addresses,
            "allow_transfer": stored.allow_transfer,
            "allow_query": stored.allow_query,
            "listen_on_v6": stored.listen_on_v6,
            "port": stored.port,
            "bind_options": stored.bind_options,
            "revision_id": revision_id,
        }),
        None => json!({
            "forwarders": stored.forwarders,
            "recursion": stored.recursion,
            "dnssec_validation": stored.dnssec_validation,
            "listen_addresses": stored.listen_addresses,
            "allow_transfer": stored.allow_transfer,
            "allow_query": stored.allow_query,
            "listen_on_v6": stored.listen_on_v6,
            "port": stored.port,
            "bind_options": stored.bind_options,
        }),
    };
    audit::insert(
        tx,
        &AuditEvent::now(
            organization_id,
            organization_slug,
            audit_action,
            "dns_settings",
            Some(engine.to_owned()),
        )
        .with_actor(actor.id, actor.email.clone())
        .with_details(details),
    )
    .await?;
    Ok(stored)
}

async fn insert_revision(
    tx: &mut Transaction<'_, Postgres>,
    engine: &str,
    action: &str,
    restored_from: Option<i64>,
    settings: &EngineSettings,
    actor: &Actor,
) -> Result<()> {
    let (config, config_hash) = revision_json(settings)?;
    sqlx::query(
        "INSERT INTO dns_settings_revisions (
            engine, action, restored_from, config, config_hash, actor_id, actor_email
         ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(engine)
    .bind(action)
    .bind(restored_from)
    .bind(config)
    .bind(config_hash)
    .bind(actor.id)
    .bind(&actor.email)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn revision_json(settings: &EngineSettings) -> Result<(serde_json::Value, String)> {
    let mut canonical = settings.clone();
    canonical.updated_at = None;
    canonical.schema_version = Some(SETTINGS_SCHEMA_VERSION);
    let config = serde_json::to_value(&canonical)
        .map_err(|error| DomainError::validation(format!("cannot serialize settings: {error}")))?;
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|error| DomainError::validation(format!("cannot serialize settings: {error}")))?;
    Ok((config, hex::encode(Sha256::digest(bytes))))
}

fn settings_from_row(row: &sqlx::postgres::PgRow) -> Result<EngineSettings> {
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
        bind_options: parse_bind_options(row.try_get("bind_options")?)?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn bind_options_json(settings: &EngineSettings) -> Result<serde_json::Value> {
    serde_json::to_value(&settings.bind_options)
        .map_err(|error| DomainError::validation(format!("cannot serialize bind options: {error}")))
}

fn parse_bind_options(value: serde_json::Value) -> Result<BindOptions> {
    serde_json::from_value(value).map_err(|error| {
        DomainError::validation(format!("stored bind options are invalid: {error}"))
    })
}

fn revision_from_row(row: &sqlx::postgres::PgRow) -> Result<SettingsRevision> {
    let config: serde_json::Value = row.try_get("config")?;
    let config: EngineSettings = serde_json::from_value(config)
        .map_err(|_| DomainError::validation("stored settings revision is invalid"))?;
    Ok(SettingsRevision {
        id: row.try_get("id")?,
        engine: row.try_get("engine")?,
        action: row.try_get("action")?,
        restored_from: row.try_get("restored_from")?,
        config,
        config_hash: row.try_get("config_hash")?,
        actor_id: row.try_get("actor_id")?,
        actor_email: row.try_get("actor_email")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Returns the fields that differ between two engine settings snapshots.
#[must_use]
pub fn settings_changes(before: &EngineSettings, after: &EngineSettings) -> Vec<SettingsChange> {
    let fields = [
        (
            "forwarders",
            json!(&before.forwarders),
            json!(&after.forwarders),
        ),
        ("recursion", json!(before.recursion), json!(after.recursion)),
        (
            "dnssec_validation",
            json!(before.dnssec_validation),
            json!(after.dnssec_validation),
        ),
        (
            "listen_addresses",
            json!(&before.listen_addresses),
            json!(&after.listen_addresses),
        ),
        (
            "allow_transfer",
            json!(&before.allow_transfer),
            json!(&after.allow_transfer),
        ),
        (
            "allow_query",
            json!(&before.allow_query),
            json!(&after.allow_query),
        ),
        (
            "listen_on_v6",
            json!(before.listen_on_v6),
            json!(after.listen_on_v6),
        ),
        ("port", json!(before.port), json!(after.port)),
        (
            "bind_options",
            json!(&before.bind_options),
            json!(&after.bind_options),
        ),
    ];
    let mut changes = Vec::new();
    for (field, before, after) in fields {
        if before != after {
            changes.push(SettingsChange {
                field: field.to_owned(),
                before,
                after,
            });
        }
    }
    changes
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
            bind_options: BindOptions::default(),
        }
    }

    #[test]
    fn bind_options_reject_unknown_fields_and_keep_stable_sections() {
        let options: BindOptions = serde_json::from_value(serde_json::json!({})).unwrap();
        let value = serde_json::to_value(&options).unwrap();
        for section in BIND_SECTIONS {
            assert_eq!(value[section], serde_json::json!({}));
        }
        assert!(serde_json::from_value::<BindOptions>(serde_json::json!({"unknown": {}})).is_err());
        assert!(
            serde_json::from_value::<BindOptions>(
                serde_json::json!({"options": {"unsupported": true}})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<BindOptions>(
                serde_json::json!({"views": {"unsupported": true}})
            )
            .is_err()
        );
    }

    #[test]
    fn settings_changes_reports_only_changed_fields() {
        let before = EngineSettings::defaults("bind");
        assert!(settings_changes(&before, &before).is_empty());

        let mut after = before.clone();
        after.allow_query = vec!["192.0.2.0/24".to_owned()];
        after.listen_on_v6 = true;
        after.port = 5353;
        let changes = settings_changes(&before, &after);
        assert_eq!(changes.len(), 3);
        assert!(changes.iter().any(|change| change.field == "allow_query"));
        assert!(changes.iter().any(|change| change.field == "listen_on_v6"));
        assert!(changes.iter().any(|change| change.field == "port"));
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
