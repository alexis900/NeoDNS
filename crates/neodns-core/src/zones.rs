//! Zone service.

use std::collections::HashSet;

use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::dns::{RecordType, normalize_zone_name, validate_ttl};
use crate::error::{DomainError, Result};
use crate::model::{
    Actor, NewZone, Zone, ZoneConfig, ZoneConfigChange, ZoneConfigRevision, ZoneOptions, ZoneUpdate,
};
use crate::settings::{DEFAULT_SOA_EXPIRE, DEFAULT_SOA_RETRY};

const MAX_DESCRIPTION: usize = 500;
const MAX_NS: usize = 50;
const MAX_TIMER: u32 = 2_147_483_647;

/// One non-blocking zone warning.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZoneWarning {
    /// Stable warning code.
    pub code: String,
    /// Name or record that triggered the warning.
    pub subject: String,
    /// Human-readable detail.
    pub message: String,
}

/// CRUD operations over zones, always scoped to one organization.
#[derive(Debug, Clone)]
pub struct ZoneService {
    pool: PgPool,
}

impl ZoneService {
    /// Creates the service over a connection pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Lists zones of one organization.
    pub async fn list(
        &self,
        organization_id: Uuid,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Zone>> {
        let term: Option<String> = search
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(200).collect());
        let zones = sqlx::query_as::<_, Zone>(
            "SELECT id, organization_id, organization_slug, name, description,
                    default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                    soa_retry, soa_expire, soa_minimum, ns,
                    created_by, created_at, updated_at
               FROM zones
              WHERE organization_id = $1
                AND ($2::text IS NULL OR name ILIKE '%' || $2 || '%')
              ORDER BY lower(name)
              LIMIT $3 OFFSET $4",
        )
        .bind(organization_id)
        .bind(term.as_deref())
        .bind(limit.clamp(1, 200))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        Ok(zones)
    }

    /// Reads one zone of one organization.
    pub async fn get(&self, organization_id: Uuid, zone_id: Uuid) -> Result<Zone> {
        sqlx::query_as::<_, Zone>(
            "SELECT id, organization_id, organization_slug, name, description,
                    default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                    soa_retry, soa_expire, soa_minimum, ns,
                    created_by, created_at, updated_at
               FROM zones
              WHERE id = $1 AND organization_id = $2",
        )
        .bind(zone_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(DomainError::NotFound)
    }

    /// Creates a zone.
    pub async fn create(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        actor: &Actor,
        input: NewZone,
    ) -> Result<Zone> {
        let name = normalize_zone_name(&input.name)?;
        validate_ttl(Some(input.default_ttl))?;
        let description = validate_description(&input.description)?;
        let options = normalize_zone_options(&input.options)?;
        let mut tx = self.pool.begin().await?;
        let zone = sqlx::query_as::<_, Zone>(
            "INSERT INTO zones (
                id, organization_id, organization_slug, name, description,
                default_ttl, soa_serial, primary_ns, admin_email, soa_refresh,
                soa_retry, soa_expire, soa_minimum, ns,
                created_by, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                (EXTRACT(EPOCH FROM now())::bigint % 4294967296),
                $7, $8, $9, $10, $11, $12, $13,
                $14, now(), now()
             )
             RETURNING id, organization_id, organization_slug, name, description,
                       default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                       soa_retry, soa_expire, soa_minimum, ns,
                       created_by, created_at, updated_at",
        )
        .bind(Uuid::now_v7())
        .bind(organization_id)
        .bind(organization_slug)
        .bind(&name)
        .bind(&description)
        .bind(i32::try_from(input.default_ttl).unwrap_or(i32::MAX))
        .bind(&options.primary_ns)
        .bind(&options.admin_email)
        .bind(to_i32(options.soa_refresh))
        .bind(to_i32(options.soa_retry))
        .bind(to_i32(options.soa_expire))
        .bind(to_i32(options.soa_minimum))
        .bind(&options.ns)
        .bind(actor.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| duplicate(error, format!("zone {name} already exists")))?;
        insert_zone_revision(&mut tx, &zone, "created", None, actor).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "zone.created",
                "zone",
                Some(zone.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "name": zone.name,
                "primary_ns": zone.primary_ns,
                "admin_email": zone.admin_email,
                "ns": zone.ns,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(zone)
    }

    /// Replaces the mutable fields of a zone.
    pub async fn update(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        zone_id: Uuid,
        actor: &Actor,
        input: ZoneUpdate,
    ) -> Result<Zone> {
        let name = normalize_zone_name(&input.name)?;
        validate_ttl(Some(input.default_ttl))?;
        let description = validate_description(&input.description)?;
        let options = normalize_zone_options(&input.options)?;
        let mut tx = self.pool.begin().await?;
        let previous = lock_zone(&mut tx, organization_id, zone_id).await?;
        ensure_record_names_fit(&mut tx, zone_id, organization_id, &name).await?;
        let has_revisions: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM zone_config_revisions
                 WHERE zone_id = $1 AND organization_id = $2
             )",
        )
        .bind(zone_id)
        .bind(organization_id)
        .fetch_one(&mut *tx)
        .await?;
        if !has_revisions {
            insert_zone_revision(&mut tx, &previous, "created", None, actor).await?;
        }
        let zone = update_zone_row(
            &mut tx,
            organization_id,
            zone_id,
            &name,
            &description,
            input.default_ttl,
            input.enabled,
            &options,
        )
        .await?;
        insert_zone_revision(&mut tx, &zone, "updated", None, actor).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "zone.updated",
                "zone",
                Some(zone.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "name": zone.name,
                "default_ttl": zone.default_ttl,
                "enabled": zone.enabled,
                "primary_ns": zone.primary_ns,
                "admin_email": zone.admin_email,
                "ns": zone.ns,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(zone)
    }

    /// Deletes a zone and, by cascade, its records and configuration history.
    pub async fn delete(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        zone_id: Uuid,
        actor: &Actor,
    ) -> Result<Zone> {
        let mut tx = self.pool.begin().await?;
        let zone = sqlx::query_as::<_, Zone>(
            "DELETE FROM zones
              WHERE id = $1 AND organization_id = $2
          RETURNING id, organization_id, organization_slug, name, description,
                    default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                    soa_retry, soa_expire, soa_minimum, ns,
                    created_by, created_at, updated_at",
        )
        .bind(zone_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "zone.deleted",
                "zone",
                Some(zone.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({ "name": zone.name })),
        )
        .await?;
        tx.commit().await?;
        Ok(zone)
    }

    /// Lists the configuration revisions of one zone, newest first.
    pub async fn config_history(
        &self,
        organization_id: Uuid,
        zone_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ZoneConfigRevision>> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM zones WHERE id = $1 AND organization_id = $2)",
        )
        .bind(zone_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await?;
        if !exists {
            return Err(DomainError::NotFound);
        }
        let rows = sqlx::query(
            "SELECT id, zone_id, action, restored_from, config, config_hash,
                    actor_id, actor_email, created_at
               FROM zone_config_revisions
              WHERE zone_id = $1 AND organization_id = $2
              ORDER BY created_at DESC, id DESC
              LIMIT $3 OFFSET $4",
        )
        .bind(zone_id)
        .bind(organization_id)
        .bind(limit.clamp(1, 201))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(revision_from_row).collect()
    }

    /// Restores one zone configuration revision as a new revision.
    pub async fn restore_config(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        zone_id: Uuid,
        revision_id: i64,
        actor: &Actor,
    ) -> Result<Zone> {
        let mut tx = self.pool.begin().await?;
        let _current = lock_zone(&mut tx, organization_id, zone_id).await?;
        let row = sqlx::query(
            "SELECT config
               FROM zone_config_revisions
              WHERE id = $1 AND zone_id = $2 AND organization_id = $3",
        )
        .bind(revision_id)
        .bind(zone_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        let config_value: serde_json::Value = row.try_get("config")?;
        let config: ZoneConfig = serde_json::from_value(config_value)
            .map_err(|_| DomainError::validation("stored zone revision is invalid"))?;
        let name = normalize_zone_name(&config.name)?;
        validate_ttl(Some(config.default_ttl))?;
        let description = validate_description(&config.description)?;
        let options = normalize_zone_options(&ZoneOptions {
            primary_ns: config.primary_ns,
            admin_email: config.admin_email,
            soa_refresh: config.soa_refresh,
            soa_retry: config.soa_retry,
            soa_expire: config.soa_expire,
            soa_minimum: config.soa_minimum,
            ns: config.ns,
        })?;
        ensure_record_names_fit(&mut tx, zone_id, organization_id, &name).await?;
        let zone = update_zone_row(
            &mut tx,
            organization_id,
            zone_id,
            &name,
            &description,
            config.default_ttl,
            config.enabled,
            &options,
        )
        .await?;
        insert_zone_revision(&mut tx, &zone, "restored", Some(revision_id), actor).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "zone.config.restored",
                "zone",
                Some(zone.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "name": zone.name,
                "revision_id": revision_id,
                "primary_ns": zone.primary_ns,
                "admin_email": zone.admin_email,
                "ns": zone.ns,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(zone)
    }

    /// Returns non-blocking glue/delegation warnings for one zone.
    pub async fn warnings(&self, organization_id: Uuid, zone_id: Uuid) -> Result<Vec<ZoneWarning>> {
        let zone = self.get(organization_id, zone_id).await?;
        let rows = sqlx::query(
            "SELECT name, type, value
               FROM records
              WHERE zone_id = $1 AND organization_id = $2",
        )
        .bind(zone_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let type_name: String = row.try_get("type")?;
            let record_type = RecordType::parse(&type_name)
                .ok_or_else(|| DomainError::validation("stored record type is not supported"))?;
            records.push((
                row.try_get::<String, _>("name")?,
                record_type,
                row.try_get::<String, _>("value")?,
            ));
        }
        Ok(zone_warnings(
            &zone.name,
            zone.ns.as_deref(),
            records
                .iter()
                .map(|(name, kind, value)| (name.as_str(), *kind, value.as_str())),
        ))
    }

    /// Timestamp used by tests and callers that need server time.
    #[must_use]
    pub fn now() -> chrono::DateTime<Utc> {
        Utc::now()
    }
}

fn to_i32(value: Option<u32>) -> Option<i32> {
    value.and_then(|value| i32::try_from(value).ok())
}

fn validate_description(input: &str) -> Result<String> {
    let description = input.trim();
    if description.chars().count() > MAX_DESCRIPTION {
        return Err(DomainError::validation(format!(
            "description is limited to {MAX_DESCRIPTION} characters"
        )));
    }
    Ok(description.to_owned())
}

fn normalize_zone_options(input: &ZoneOptions) -> Result<ZoneOptions> {
    let primary_ns = match input.primary_ns.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => Some(normalize_zone_name(value)?),
        _ => None,
    };
    let admin_email = normalize_admin_email(input.admin_email.as_deref())?;
    for (label, value, limit) in [
        ("soa_refresh", input.soa_refresh, MAX_TIMER),
        ("soa_retry", input.soa_retry, MAX_TIMER),
        ("soa_expire", input.soa_expire, MAX_TIMER),
        ("soa_minimum", input.soa_minimum, 604_800),
    ] {
        if let Some(value) = value
            && value > limit
        {
            return Err(DomainError::validation(format!(
                "{label} cannot exceed {limit} seconds"
            )));
        }
    }
    let retry = input.soa_retry.unwrap_or(DEFAULT_SOA_RETRY);
    let expire = input.soa_expire.unwrap_or(DEFAULT_SOA_EXPIRE);
    if expire <= retry {
        return Err(DomainError::validation(
            "soa_expire must be greater than soa_retry",
        ));
    }
    if input.soa_refresh == Some(0) || input.soa_retry == Some(0) || input.soa_expire == Some(0) {
        return Err(DomainError::validation(
            "SOA refresh, retry and expire must be greater than zero",
        ));
    }
    let ns = match &input.ns {
        None => None,
        Some(values) => {
            let mut out = Vec::new();
            for value in values {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                if out.len() >= MAX_NS {
                    return Err(DomainError::validation(format!(
                        "too many NS entries (max {MAX_NS})"
                    )));
                }
                out.push(normalize_zone_name(value)?);
            }
            if out.is_empty() {
                return Err(DomainError::validation(
                    "ns must contain at least one name server or be omitted to inherit",
                ));
            }
            Some(out)
        }
    };
    Ok(ZoneOptions {
        primary_ns,
        admin_email,
        soa_refresh: input.soa_refresh,
        soa_retry: input.soa_retry,
        soa_expire: input.soa_expire,
        soa_minimum: input.soa_minimum,
        ns,
    })
}

fn normalize_admin_email(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let value = value.trim_end_matches('.').to_ascii_lowercase();
    let candidate = if let Some((local, domain)) = value.split_once('@') {
        if local.is_empty() || local.contains('.') || domain.is_empty() || domain.contains('@') {
            return Err(DomainError::validation(
                "admin_email must be a DNS name or user@domain without dots in the local part",
            ));
        }
        format!("{local}.{domain}")
    } else {
        value
    };
    normalize_zone_name(&candidate).map(Some)
}

async fn lock_zone(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    zone_id: Uuid,
) -> Result<Zone> {
    sqlx::query_as::<_, Zone>(
        "SELECT id, organization_id, organization_slug, name, description,
                default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                soa_retry, soa_expire, soa_minimum, ns,
                created_by, created_at, updated_at
           FROM zones
          WHERE id = $1 AND organization_id = $2
          FOR UPDATE",
    )
    .bind(zone_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(DomainError::NotFound)
}

async fn ensure_record_names_fit(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: Uuid,
    organization_id: Uuid,
    name: &str,
) -> Result<()> {
    let overflowing: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM records
             WHERE zone_id = $1 AND organization_id = $2
               AND name <> '@'
               AND length(name) + length($3) + 1 > 253
         )",
    )
    .bind(zone_id)
    .bind(organization_id)
    .bind(name)
    .fetch_one(&mut **tx)
    .await?;
    if overflowing {
        return Err(DomainError::validation(
            "the new zone name would push an existing record past 253 characters",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn update_zone_row(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    zone_id: Uuid,
    name: &str,
    description: &str,
    default_ttl: u32,
    enabled: bool,
    options: &ZoneOptions,
) -> Result<Zone> {
    sqlx::query_as::<_, Zone>(
        "UPDATE zones
            SET name = $3,
                description = $4,
                default_ttl = $5,
                enabled = $6,
                primary_ns = $7,
                admin_email = $8,
                soa_refresh = $9,
                soa_retry = $10,
                soa_expire = $11,
                soa_minimum = $12,
                ns = $13,
                soa_serial = (soa_serial + 1) % 4294967296,
                updated_at = now()
          WHERE id = $1 AND organization_id = $2
      RETURNING id, organization_id, organization_slug, name, description,
                default_ttl, enabled, primary_ns, admin_email, soa_refresh,
                soa_retry, soa_expire, soa_minimum, ns,
                created_by, created_at, updated_at",
    )
    .bind(zone_id)
    .bind(organization_id)
    .bind(name)
    .bind(description)
    .bind(i32::try_from(default_ttl).unwrap_or(i32::MAX))
    .bind(enabled)
    .bind(&options.primary_ns)
    .bind(&options.admin_email)
    .bind(to_i32(options.soa_refresh))
    .bind(to_i32(options.soa_retry))
    .bind(to_i32(options.soa_expire))
    .bind(to_i32(options.soa_minimum))
    .bind(&options.ns)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| duplicate(error, format!("zone {name} already exists")))?
    .ok_or(DomainError::NotFound)
}

async fn insert_zone_revision(
    tx: &mut Transaction<'_, Postgres>,
    zone: &Zone,
    action: &str,
    restored_from: Option<i64>,
    actor: &Actor,
) -> Result<()> {
    let config = ZoneConfig::from(zone);
    let config_json = serde_json::to_value(&config).map_err(|error| {
        DomainError::validation(format!("cannot serialize zone config: {error}"))
    })?;
    let bytes = serde_json::to_vec(&config).map_err(|error| {
        DomainError::validation(format!("cannot serialize zone config: {error}"))
    })?;
    let hash = hex::encode(Sha256::digest(bytes));
    sqlx::query(
        "INSERT INTO zone_config_revisions (
            zone_id, organization_id, action, restored_from, config, config_hash,
            actor_id, actor_email
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(zone.id)
    .bind(zone.organization_id)
    .bind(action)
    .bind(restored_from)
    .bind(config_json)
    .bind(hash)
    .bind(actor.id)
    .bind(&actor.email)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn revision_from_row(row: &sqlx::postgres::PgRow) -> Result<ZoneConfigRevision> {
    let config_value: serde_json::Value = row.try_get("config")?;
    let config: ZoneConfig = serde_json::from_value(config_value)
        .map_err(|_| DomainError::validation("stored zone revision is invalid"))?;
    Ok(ZoneConfigRevision {
        id: row.try_get("id")?,
        zone_id: row.try_get("zone_id")?,
        action: row.try_get("action")?,
        restored_from: row.try_get("restored_from")?,
        config,
        config_hash: row.try_get("config_hash")?,
        actor_id: row.try_get("actor_id")?,
        actor_email: row.try_get("actor_email")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Returns the fields that differ between two zone configurations.
#[must_use]
pub fn zone_config_changes(
    before: Option<&ZoneConfig>,
    after: &ZoneConfig,
) -> Vec<ZoneConfigChange> {
    let mut changes = Vec::new();
    let string_field =
        |field: &str, before: Option<String>, after: Option<String>| -> Option<ZoneConfigChange> {
            (before != after).then(|| ZoneConfigChange {
                field: field.to_owned(),
                before,
                after,
            })
        };
    let before_config = before;
    if let Some(change) = string_field(
        "name",
        before_config.map(|config| config.name.clone()),
        Some(after.name.clone()),
    ) {
        changes.push(change);
    }
    if let Some(change) = string_field(
        "description",
        before_config.map(|config| config.description.clone()),
        Some(after.description.clone()),
    ) {
        changes.push(change);
    }
    if let Some(change) = string_field(
        "default_ttl",
        before_config.map(|config| config.default_ttl.to_string()),
        Some(after.default_ttl.to_string()),
    ) {
        changes.push(change);
    }
    if let Some(change) = string_field(
        "enabled",
        before_config.map(|config| config.enabled.to_string()),
        Some(after.enabled.to_string()),
    ) {
        changes.push(change);
    }
    let optional_string = |value: Option<&String>| value.cloned();
    let optional_number = |value: Option<u32>| value.map(|value| value.to_string());
    let optional_list = |value: Option<&Vec<String>>| value.map(|values| values.join(", "));
    let fields: [(&str, Option<String>, Option<String>); 7] = [
        (
            "primary_ns",
            before_config.and_then(|config| optional_string(config.primary_ns.as_ref())),
            optional_string(after.primary_ns.as_ref()),
        ),
        (
            "admin_email",
            before_config.and_then(|config| optional_string(config.admin_email.as_ref())),
            optional_string(after.admin_email.as_ref()),
        ),
        (
            "soa_refresh",
            before_config.and_then(|config| optional_number(config.soa_refresh)),
            optional_number(after.soa_refresh),
        ),
        (
            "soa_retry",
            before_config.and_then(|config| optional_number(config.soa_retry)),
            optional_number(after.soa_retry),
        ),
        (
            "soa_expire",
            before_config.and_then(|config| optional_number(config.soa_expire)),
            optional_number(after.soa_expire),
        ),
        (
            "soa_minimum",
            before_config.and_then(|config| optional_number(config.soa_minimum)),
            optional_number(after.soa_minimum),
        ),
        (
            "ns",
            before_config.and_then(|config| optional_list(config.ns.as_ref())),
            optional_list(after.ns.as_ref()),
        ),
    ];
    for (field, before, after) in fields {
        if let Some(change) = string_field(field, before, after) {
            changes.push(change);
        }
    }
    changes
}

/// Returns non-blocking glue and delegation warnings for a zone.
#[must_use]
pub fn zone_warnings<'a, I>(zone_name: &str, ns: Option<&[String]>, records: I) -> Vec<ZoneWarning>
where
    I: IntoIterator<Item = (&'a str, RecordType, &'a str)>,
{
    let records: Vec<(&str, RecordType, &str)> = records.into_iter().collect();
    let mut warnings = Vec::new();
    if let Some(ns) = ns {
        let mut seen = HashSet::new();
        for name in ns {
            let lower = name.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                warnings.push(ZoneWarning {
                    code: "ns_duplicate".to_owned(),
                    subject: name.clone(),
                    message: format!("El NS {name} está repetido"),
                });
                continue;
            }
            let inside = lower == zone_name || lower.ends_with(&format!(".{zone_name}"));
            if inside {
                let relative = if lower == zone_name {
                    "@".to_owned()
                } else {
                    lower[..lower.len() - zone_name.len() - 1].to_owned()
                };
                let has_address = records.iter().any(|(record_name, kind, _)| {
                    record_name.eq_ignore_ascii_case(&relative)
                        && matches!(kind, RecordType::A | RecordType::Aaaa)
                });
                if !has_address {
                    warnings.push(ZoneWarning {
                        code: "ns_no_glue".to_owned(),
                        subject: name.clone(),
                        message: format!("El NS {name} está dentro de la zona y no tiene A/AAAA"),
                    });
                }
            } else {
                warnings.push(ZoneWarning {
                    code: "ns_external".to_owned(),
                    subject: name.clone(),
                    message: format!(
                        "El NS {name} está fuera de la zona; no se puede gestionar su glue aquí"
                    ),
                });
            }
        }
    }
    if records
        .iter()
        .any(|(name, kind, _)| *name == "@" && *kind == RecordType::Cname)
    {
        warnings.push(ZoneWarning {
            code: "cname_apex".to_owned(),
            subject: "@".to_owned(),
            message: "El ápice de la zona tiene un CNAME".to_owned(),
        });
    }
    for (name, kind, _) in &records {
        if *kind == RecordType::Ds {
            let delegated = records.iter().any(|(other_name, other_kind, _)| {
                other_name == name && *other_kind == RecordType::Ns
            });
            if !delegated {
                warnings.push(ZoneWarning {
                    code: "ds_without_delegation".to_owned(),
                    subject: (*name).to_owned(),
                    message: format!("El registro DS {name} no tiene una delegación NS"),
                });
            }
        }
    }
    warnings
}

pub(crate) fn duplicate(error: sqlx::Error, message: String) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.code().as_deref() == Some("23505"))
    {
        return DomainError::Conflict(message);
    }
    DomainError::Database(error)
}
