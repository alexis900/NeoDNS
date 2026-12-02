//! Record service.

use std::collections::HashMap;

use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::dns::{RecordType, validate_record, validate_ttl};
use crate::error::{DomainError, Result};
use crate::model::{Actor, NewRecord, Record, RecordRevision, RecordTypeInfo, RecordUpdate};
use crate::zones::duplicate;

/// CRUD operations over records, scoped to one organization.
#[derive(Debug, Clone)]
pub struct RecordService {
    pool: PgPool,
}

impl RecordService {
    /// Creates the service over a connection pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Lists the enabled record types.
    pub async fn types(&self) -> Result<Vec<RecordTypeInfo>> {
        Ok(self
            .all_types()
            .await?
            .into_iter()
            .filter(|info| info.enabled)
            .collect())
    }

    /// Lists every implemented type with its current visibility.
    ///
    /// The supported set and its metadata are defined in code; the database only
    /// supplies optional visibility and ordering overrides.
    pub async fn all_types(&self) -> Result<Vec<RecordTypeInfo>> {
        let rows = sqlx::query("SELECT code, enabled, sort_order FROM record_type_settings")
            .fetch_all(&self.pool)
            .await?;
        let mut settings: HashMap<String, (bool, Option<i32>)> = HashMap::new();
        for row in rows {
            settings.insert(
                row.try_get("code")?,
                (row.try_get("enabled")?, row.try_get("sort_order")?),
            );
        }

        let mut types: Vec<(i32, RecordTypeInfo)> = RecordType::ALL
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                let (enabled, order) = settings.get(kind.as_str()).copied().unwrap_or((true, None));
                let default_order = i32::try_from(index * 10).unwrap_or(i32::MAX);
                (
                    order.unwrap_or(default_order),
                    RecordTypeInfo {
                        code: kind.as_str().to_owned(),
                        description: kind.description().to_owned(),
                        uses_priority: kind.uses_priority(),
                        uses_weight: kind.uses_weight(),
                        uses_port: kind.uses_port(),
                        enabled,
                    },
                )
            })
            .collect();
        types.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.code.cmp(&right.1.code))
        });
        Ok(types.into_iter().map(|(_, info)| info).collect())
    }

    /// Enables or disables one record type for new records.
    pub async fn set_type_enabled(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        actor: &Actor,
        kind: RecordType,
        enabled: bool,
    ) -> Result<RecordTypeInfo> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO record_type_settings (code, enabled, updated_at)
             VALUES ($1, $2, now())
             ON CONFLICT (code)
             DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now()",
        )
        .bind(kind.as_str())
        .bind(enabled)
        .execute(&mut *tx)
        .await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "record_type.updated",
                "record_type",
                Some(kind.as_str().to_owned()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({ "type": kind.as_str(), "enabled": enabled })),
        )
        .await?;
        tx.commit().await?;
        Ok(RecordTypeInfo {
            code: kind.as_str().to_owned(),
            description: kind.description().to_owned(),
            uses_priority: kind.uses_priority(),
            uses_weight: kind.uses_weight(),
            uses_port: kind.uses_port(),
            enabled,
        })
    }

    /// Lists the records of a zone, verifying the zone belongs to the tenant.
    pub async fn list(
        &self,
        organization_id: Uuid,
        zone_id: Uuid,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Record>> {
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
        let term: Option<String> = search
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(200).collect());
        let rows = sqlx::query(SELECT_RECORD_BY_ORG_AND_ZONE)
            .bind(organization_id)
            .bind(zone_id)
            .bind(term.as_deref())
            .bind(limit.clamp(1, 200))
            .bind(offset.clamp(0, 1_000_000))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(map_record).collect()
    }

    /// Reads one record of one organization.
    pub async fn get(&self, organization_id: Uuid, record_id: Uuid) -> Result<Record> {
        let row = sqlx::query(SELECT_RECORD_BY_ID_AND_ORG)
            .bind(record_id)
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(DomainError::NotFound)?;
        map_record(&row)
    }

    /// Creates a record.
    pub async fn create(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        zone_id: Uuid,
        actor: &Actor,
        input: NewRecord,
    ) -> Result<Record> {
        let mut tx = self.pool.begin().await?;
        let zone_name = zone_name(&mut tx, organization_id, zone_id).await?;
        let disabled: Option<bool> =
            sqlx::query_scalar("SELECT NOT enabled FROM record_type_settings WHERE code = $1")
                .bind(input.record_type.as_str())
                .fetch_optional(&mut *tx)
                .await?;
        if disabled == Some(true) {
            return Err(DomainError::validation(format!(
                "record type {} is not enabled",
                input.record_type.as_str()
            )));
        }
        let validated = validate_record(
            input.record_type,
            &input.name,
            &input.value,
            input.priority,
            input.weight,
            input.port,
        )?;
        validate_ttl(input.ttl)?;
        validate_full_name(&validated.name, &zone_name)?;
        ensure_cname_compatible(&mut tx, zone_id, &validated.name, input.record_type, None).await?;
        let id = Uuid::now_v7();
        let row = sqlx::query(
            "INSERT INTO records (
                id, zone_id, organization_id, name, type, ttl, value,
                priority, weight, port, created_by, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now(), now())
             RETURNING id, zone_id, organization_id, name, type, ttl, value,
                       priority, weight, port, created_by, created_at, updated_at",
        )
        .bind(id)
        .bind(zone_id)
        .bind(organization_id)
        .bind(&validated.name)
        .bind(input.record_type.as_str())
        .bind(
            input
                .ttl
                .map(|value| i32::try_from(value).unwrap_or(i32::MAX)),
        )
        .bind(&validated.data.value)
        .bind(validated.data.priority.map(i32::from))
        .bind(validated.data.weight.map(i32::from))
        .bind(validated.data.port.map(i32::from))
        .bind(actor.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| duplicate(error, "an identical record already exists".to_owned()))?;
        bump_zone_serial(&mut tx, organization_id, zone_id).await?;
        let record = map_record(&row)?;
        insert_revision(&mut tx, organization_id, actor, "created", &record).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "record.created",
                "record",
                Some(record.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "zone_id": zone_id,
                "name": record.name,
                "type": record.record_type.as_str(),
                "value": record.value,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(record)
    }

    /// Replaces the mutable fields of a record. The type is immutable in 0.2.
    pub async fn update(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        record_id: Uuid,
        actor: &Actor,
        input: RecordUpdate,
    ) -> Result<Record> {
        let mut tx = self.pool.begin().await?;
        let existing = sqlx::query(
            "SELECT r.id, r.zone_id, r.name, r.type, z.name AS zone_name
               FROM records r
               JOIN zones z ON z.id = r.zone_id
              WHERE r.id = $1 AND r.organization_id = $2
                FOR UPDATE OF r",
        )
        .bind(record_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        let zone_id: Uuid = existing.try_get("zone_id")?;
        let zone_name: String = existing.try_get("zone_name")?;
        let record_type = RecordType::parse(existing.try_get::<String, _>("type")?.as_str())
            .ok_or_else(|| DomainError::validation("unsupported record type"))?;
        let validated = validate_record(
            record_type,
            &input.name,
            &input.value,
            input.priority,
            input.weight,
            input.port,
        )?;
        validate_ttl(input.ttl)?;
        validate_full_name(&validated.name, &zone_name)?;
        ensure_cname_compatible(
            &mut tx,
            zone_id,
            &validated.name,
            record_type,
            Some(record_id),
        )
        .await?;
        let row = sqlx::query(
            "UPDATE records
                SET name = $3, ttl = $4, value = $5, priority = $6,
                    weight = $7, port = $8, updated_at = now()
              WHERE id = $1 AND organization_id = $2
          RETURNING id, zone_id, organization_id, name, type, ttl, value,
                    priority, weight, port, created_by, created_at, updated_at",
        )
        .bind(record_id)
        .bind(organization_id)
        .bind(&validated.name)
        .bind(
            input
                .ttl
                .map(|value| i32::try_from(value).unwrap_or(i32::MAX)),
        )
        .bind(&validated.data.value)
        .bind(validated.data.priority.map(i32::from))
        .bind(validated.data.weight.map(i32::from))
        .bind(validated.data.port.map(i32::from))
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| duplicate(error, "an identical record already exists".to_owned()))?;
        bump_zone_serial(&mut tx, organization_id, zone_id).await?;
        let record = map_record(&row)?;
        insert_revision(&mut tx, organization_id, actor, "updated", &record).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "record.updated",
                "record",
                Some(record.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "zone_id": zone_id,
                "name": record.name,
                "type": record.record_type.as_str(),
                "value": record.value,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(record)
    }

    /// Deletes a record.
    pub async fn delete(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        record_id: Uuid,
        actor: &Actor,
    ) -> Result<Record> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "DELETE FROM records
              WHERE id = $1 AND organization_id = $2
          RETURNING id, zone_id, organization_id, name, type, ttl, value,
                    priority, weight, port, created_by, created_at, updated_at",
        )
        .bind(record_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        let record = map_record(&row)?;
        bump_zone_serial(&mut tx, organization_id, record.zone_id).await?;
        insert_revision(&mut tx, organization_id, actor, "deleted", &record).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "record.deleted",
                "record",
                Some(record.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "zone_id": record.zone_id,
                "name": record.name,
                "type": record.record_type.as_str(),
                "value": record.value,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(record)
    }

    /// Lists the revision history of one zone, newest first.
    pub async fn history(
        &self,
        organization_id: Uuid,
        zone_id: Uuid,
        record_id: Option<Uuid>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RecordRevision>> {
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
            "SELECT id, record_id, revision, action, snapshot,
                    actor_id, actor_email, occurred_at
               FROM record_revisions
              WHERE zone_id = $1 AND organization_id = $2
                AND ($3::uuid IS NULL OR record_id = $3)
              ORDER BY occurred_at DESC, id DESC
              LIMIT $4 OFFSET $5",
        )
        .bind(zone_id)
        .bind(organization_id)
        .bind(record_id)
        .bind(limit.clamp(1, 200))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| revision_from_row(&row))
            .collect()
    }

    /// Restores the record state stored in one revision.
    ///
    /// The revision must belong to the zone and organization. A deleted record
    /// is recreated with its original id; an existing record is updated. Both
    /// cases bump the zone serial and append a `restored` revision.
    pub async fn restore(
        &self,
        organization_id: Uuid,
        organization_slug: &str,
        zone_id: Uuid,
        revision_id: i64,
        actor: &Actor,
    ) -> Result<Record> {
        let mut tx = self.pool.begin().await?;
        let revision = sqlx::query(
            "SELECT rr.snapshot, z.name AS zone_name
               FROM record_revisions rr
               JOIN zones z ON z.id = rr.zone_id
              WHERE rr.id = $1 AND rr.zone_id = $2
                AND rr.organization_id = $3 AND z.organization_id = $3
                FOR UPDATE OF z",
        )
        .bind(revision_id)
        .bind(zone_id)
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(DomainError::NotFound)?;
        let snapshot: serde_json::Value = revision.try_get("snapshot")?;
        let previous: Record = serde_json::from_value(snapshot)
            .map_err(|_| DomainError::validation("stored revision is invalid"))?;
        if previous.organization_id != organization_id || previous.zone_id != zone_id {
            return Err(DomainError::NotFound);
        }
        let zone_name: String = revision.try_get("zone_name")?;
        validate_full_name(&previous.name, &zone_name)?;
        let disabled: Option<bool> =
            sqlx::query_scalar("SELECT NOT enabled FROM record_type_settings WHERE code = $1")
                .bind(previous.record_type.as_str())
                .fetch_optional(&mut *tx)
                .await?;
        if disabled == Some(true) {
            return Err(DomainError::validation(format!(
                "record type {} is not enabled",
                previous.record_type.as_str()
            )));
        }
        ensure_cname_compatible(
            &mut tx,
            zone_id,
            &previous.name,
            previous.record_type,
            Some(previous.id),
        )
        .await?;
        let record =
            write_restored_record(&mut tx, organization_id, zone_id, &previous, actor).await?;
        insert_revision(&mut tx, organization_id, actor, "restored", &record).await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "record.restored",
                "record",
                Some(record.id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({
                "zone_id": zone_id,
                "revision_id": revision_id,
                "name": record.name,
                "type": record.record_type.as_str(),
                "value": record.value,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(record)
    }
}

async fn write_restored_record(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    zone_id: Uuid,
    previous: &Record,
    actor: &Actor,
) -> Result<Record> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM records
             WHERE id = $1 AND zone_id = $2 AND organization_id = $3
         )",
    )
    .bind(previous.id)
    .bind(zone_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await?;
    let row = if exists {
        sqlx::query(
            "UPDATE records
                SET name = $3, type = $4, ttl = $5, value = $6,
                    priority = $7, weight = $8, port = $9, updated_at = now()
              WHERE id = $1 AND organization_id = $2
          RETURNING id, zone_id, organization_id, name, type, ttl, value,
                    priority, weight, port, created_by, created_at, updated_at",
        )
        .bind(previous.id)
        .bind(organization_id)
        .bind(&previous.name)
        .bind(previous.record_type.as_str())
        .bind(previous.ttl)
        .bind(&previous.value)
        .bind(previous.priority)
        .bind(previous.weight)
        .bind(previous.port)
        .fetch_one(&mut **tx)
        .await
    } else {
        sqlx::query(
            "INSERT INTO records (
                id, zone_id, organization_id, name, type, ttl, value,
                priority, weight, port, created_by, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now(), now())
             RETURNING id, zone_id, organization_id, name, type, ttl, value,
                       priority, weight, port, created_by, created_at, updated_at",
        )
        .bind(previous.id)
        .bind(zone_id)
        .bind(organization_id)
        .bind(&previous.name)
        .bind(previous.record_type.as_str())
        .bind(previous.ttl)
        .bind(&previous.value)
        .bind(previous.priority)
        .bind(previous.weight)
        .bind(previous.port)
        .bind(actor.id)
        .fetch_one(&mut **tx)
        .await
    }
    .map_err(|error| {
        duplicate(
            error,
            "restoring the record conflicts with an existing one".to_owned(),
        )
    })?;
    map_record(&row)
}

async fn insert_revision(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    actor: &Actor,
    action: &str,
    record: &Record,
) -> Result<()> {
    let snapshot = serde_json::to_value(record)
        .map_err(|_| DomainError::validation("cannot encode the record revision"))?;
    sqlx::query(
        "INSERT INTO record_revisions (
            record_id, zone_id, organization_id, revision, action,
            snapshot, actor_id, actor_email
         ) VALUES (
            $1, $2, $3,
            COALESCE((SELECT MAX(revision) FROM record_revisions WHERE record_id = $1), 0) + 1,
            $4, $5, $6, $7
         )",
    )
    .bind(record.id)
    .bind(record.zone_id)
    .bind(organization_id)
    .bind(action)
    .bind(snapshot)
    .bind(actor.id)
    .bind(&actor.email)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn revision_from_row(row: &sqlx::postgres::PgRow) -> Result<RecordRevision> {
    let snapshot: serde_json::Value = row.try_get("snapshot")?;
    let record = serde_json::from_value(snapshot)
        .map_err(|_| DomainError::validation("stored revision is invalid"))?;
    Ok(RecordRevision {
        id: row.try_get("id")?,
        record_id: row.try_get("record_id")?,
        revision: row.try_get("revision")?,
        action: row.try_get("action")?,
        record,
        actor_id: row.try_get("actor_id")?,
        actor_email: row.try_get("actor_email")?,
        occurred_at: row.try_get("occurred_at")?,
    })
}

const SELECT_RECORD_BY_ORG_AND_ZONE: &str =
    "SELECT id, zone_id, organization_id, name, type, ttl, value,
            priority, weight, port, created_by, created_at, updated_at
       FROM records
      WHERE organization_id = $1 AND zone_id = $2
        AND ($3::text IS NULL OR name ILIKE '%' || $3 || '%' OR value ILIKE '%' || $3 || '%')
      ORDER BY lower(name), type, value
      LIMIT $4 OFFSET $5";

const SELECT_RECORD_BY_ID_AND_ORG: &str =
    "SELECT id, zone_id, organization_id, name, type, ttl, value,
            priority, weight, port, created_by, created_at, updated_at
       FROM records
      WHERE id = $1 AND organization_id = $2";

fn map_record(row: &sqlx::postgres::PgRow) -> Result<Record> {
    let record_type: String = row.try_get("type")?;
    let record_type = RecordType::parse(&record_type)
        .ok_or_else(|| DomainError::validation("stored record type is not supported"))?;
    Ok(Record {
        id: row.try_get("id")?,
        zone_id: row.try_get("zone_id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        record_type,
        ttl: row.try_get("ttl")?,
        value: row.try_get("value")?,
        priority: row.try_get("priority")?,
        weight: row.try_get("weight")?,
        port: row.try_get("port")?,
        created_by: row.try_get("created_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn zone_name(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    zone_id: Uuid,
) -> Result<String> {
    sqlx::query_scalar("SELECT name FROM zones WHERE id = $1 AND organization_id = $2")
        .bind(zone_id)
        .bind(organization_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(DomainError::NotFound)
}

async fn bump_zone_serial(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    zone_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE zones
            SET soa_serial = (soa_serial + 1) % 4294967296,
                updated_at = now()
          WHERE id = $1 AND organization_id = $2",
    )
    .bind(zone_id)
    .bind(organization_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn validate_full_name(name: &str, zone: &str) -> Result<()> {
    let length = if name == "@" {
        zone.len()
    } else {
        name.len() + 1 + zone.len()
    };
    if length > 253 {
        return Err(DomainError::validation(
            "the full record name exceeds 253 characters",
        ));
    }
    Ok(())
}

/// A CNAME owns its name exclusively, and may not coexist with other rdata.
async fn ensure_cname_compatible(
    tx: &mut Transaction<'_, Postgres>,
    zone_id: Uuid,
    name: &str,
    kind: RecordType,
    exclude_id: Option<Uuid>,
) -> Result<()> {
    let conflicting_type: Option<String> = sqlx::query_scalar(
        "SELECT type
           FROM records
          WHERE zone_id = $1
            AND lower(name) = lower($2)
            AND ($3::uuid IS NULL OR id <> $3)
            AND ($4::boolean OR type = 'CNAME')
          LIMIT 1",
    )
    .bind(zone_id)
    .bind(name)
    .bind(exclude_id)
    .bind(kind == RecordType::Cname)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(other) = conflicting_type {
        let message = if kind == RecordType::Cname {
            format!("a CNAME cannot coexist with {other} records at the same name")
        } else {
            "a CNAME already owns this name".to_owned()
        };
        return Err(DomainError::Conflict(message));
    }
    Ok(())
}
