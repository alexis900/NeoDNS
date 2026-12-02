//! Append-only audit log.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::error::Result;

/// One audit event. The table has no update or delete path.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// Tenant the action belongs to.
    pub organization_id: Uuid,
    /// Tenant slug, kept for readable exports.
    pub organization_slug: String,
    /// Acting NeoID subject.
    pub actor_id: Option<Uuid>,
    /// Acting email, when known.
    pub actor_email: Option<String>,
    /// Dotted action key, for example `zone.created`.
    pub action: String,
    /// Resource kind.
    pub resource_type: String,
    /// Resource identifier.
    pub resource_id: Option<String>,
    /// Structured, non-secret details.
    pub details: Value,
    /// Event timestamp.
    pub occurred_at: DateTime<Utc>,
}

impl AuditEvent {
    /// Builds an event with the current timestamp.
    #[must_use]
    pub fn now(
        organization_id: Uuid,
        organization_slug: impl Into<String>,
        action: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: Option<String>,
    ) -> Self {
        Self {
            organization_id,
            organization_slug: organization_slug.into(),
            actor_id: None,
            actor_email: None,
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id,
            details: Value::Object(serde_json::Map::new()),
            occurred_at: Utc::now(),
        }
    }

    /// Sets the actor.
    #[must_use]
    pub fn with_actor(mut self, id: Uuid, email: Option<String>) -> Self {
        self.actor_id = Some(id);
        self.actor_email = email;
        self
    }

    /// Sets structured details.
    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

/// Records an audit event inside an existing transaction.
pub async fn insert(connection: &mut PgConnection, event: &AuditEvent) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_events (
            occurred_at, organization_id, organization_slug, actor_id, actor_email,
            action, resource_type, resource_id, details
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.occurred_at)
    .bind(event.organization_id)
    .bind(&event.organization_slug)
    .bind(event.actor_id)
    .bind(&event.actor_email)
    .bind(&event.action)
    .bind(&event.resource_type)
    .bind(&event.resource_id)
    .bind(&event.details)
    .execute(connection)
    .await?;
    Ok(())
}

/// Records an audit event outside a transaction.
pub async fn insert_pool(pool: &PgPool, event: &AuditEvent) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_events (
            occurred_at, organization_id, organization_slug, actor_id, actor_email,
            action, resource_type, resource_id, details
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.occurred_at)
    .bind(event.organization_id)
    .bind(&event.organization_slug)
    .bind(event.actor_id)
    .bind(&event.actor_email)
    .bind(&event.action)
    .bind(&event.resource_type)
    .bind(&event.resource_id)
    .bind(&event.details)
    .execute(pool)
    .await?;
    Ok(())
}

/// Read-only access to the audit log for a tenant.
#[derive(Debug, Clone)]
pub struct AuditLog {
    pool: PgPool,
}

impl AuditLog {
    /// Creates a reader over the given pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Lists the most recent events of one tenant.
    pub async fn recent(
        &self,
        organization_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditEvent>> {
        let rows = sqlx::query(
            "SELECT occurred_at, organization_id, organization_slug, actor_id, actor_email,
                    action, resource_type, resource_id, details
               FROM audit_events
              WHERE organization_id = $1
              ORDER BY occurred_at DESC, id DESC
              LIMIT $2 OFFSET $3",
        )
        .bind(organization_id)
        .bind(limit.clamp(1, 200))
        .bind(offset.clamp(0, 1_000_000))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(AuditEvent {
                    occurred_at: row.try_get("occurred_at")?,
                    organization_id: row.try_get("organization_id")?,
                    organization_slug: row.try_get("organization_slug")?,
                    actor_id: row.try_get("actor_id")?,
                    actor_email: row.try_get("actor_email")?,
                    action: row.try_get("action")?,
                    resource_type: row.try_get("resource_type")?,
                    resource_id: row.try_get("resource_id")?,
                    details: row.try_get("details")?,
                })
            })
            .collect()
    }
}
