//! Zone service.

use chrono::Utc;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::dns::{normalize_zone_name, validate_ttl};
use crate::error::{DomainError, Result};
use crate::model::{Actor, NewZone, Zone, ZoneUpdate};

const MAX_DESCRIPTION: usize = 500;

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
                    default_ttl, enabled, created_by, created_at, updated_at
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
                    default_ttl, enabled, created_by, created_at, updated_at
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
        let mut tx = self.pool.begin().await?;
        let zone = sqlx::query_as::<_, Zone>(
            "INSERT INTO zones (
                id, organization_id, organization_slug, name, description,
                default_ttl, soa_serial, created_by, created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                (EXTRACT(EPOCH FROM now())::bigint % 4294967296),
                $7, now(), now()
             )
             RETURNING id, organization_id, organization_slug, name, description,
                       default_ttl, enabled, created_by, created_at, updated_at",
        )
        .bind(Uuid::now_v7())
        .bind(organization_id)
        .bind(organization_slug)
        .bind(&name)
        .bind(&description)
        .bind(i32::try_from(input.default_ttl).unwrap_or(i32::MAX))
        .bind(actor.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| duplicate(error, format!("zone {name} already exists")))?;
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
            .with_details(json!({ "name": zone.name })),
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
        let mut tx = self.pool.begin().await?;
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
        .bind(&name)
        .fetch_one(&mut *tx)
        .await?;
        if overflowing {
            return Err(DomainError::validation(
                "the new zone name would push an existing record past 253 characters",
            ));
        }
        let zone = sqlx::query_as::<_, Zone>(
            "UPDATE zones
                SET name = $3,
                    description = $4,
                    default_ttl = $5,
                    enabled = $6,
                    soa_serial = (soa_serial + 1) % 4294967296,
                    updated_at = now()
              WHERE id = $1 AND organization_id = $2
          RETURNING id, organization_id, organization_slug, name, description,
                    default_ttl, enabled, created_by, created_at, updated_at",
        )
        .bind(zone_id)
        .bind(organization_id)
        .bind(&name)
        .bind(&description)
        .bind(i32::try_from(input.default_ttl).unwrap_or(i32::MAX))
        .bind(input.enabled)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| duplicate(error, format!("zone {name} already exists")))?
        .ok_or(DomainError::NotFound)?;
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
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(zone)
    }

    /// Deletes a zone and, by cascade, its records.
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
                    default_ttl, enabled, created_by, created_at, updated_at",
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

    /// Timestamp used by tests and callers that need server time.
    #[must_use]
    pub fn now() -> chrono::DateTime<Utc> {
        Utc::now()
    }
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

pub(crate) fn duplicate(error: sqlx::Error, message: String) -> DomainError {
    if error
        .as_database_error()
        .is_some_and(|database| database.code().as_deref() == Some("23505"))
    {
        return DomainError::Conflict(message);
    }
    DomainError::Database(error)
}
