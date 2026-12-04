//! Append-only audit log.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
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
///
/// The chain head row is locked before allocating the id, so concurrent
/// appends are serialized and can never fork the chain.
pub async fn insert(connection: &mut PgConnection, event: &AuditEvent) -> Result<()> {
    let previous: Vec<u8> =
        sqlx::query_scalar("SELECT last_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE")
            .fetch_one(&mut *connection)
            .await?;
    let id: i64 = sqlx::query_scalar("SELECT nextval('audit_events_id_seq')")
        .fetch_one(&mut *connection)
        .await?;
    let hash = chain_hash(&previous, id, event);
    sqlx::query(
        "INSERT INTO audit_events (
            id, occurred_at, organization_id, organization_slug, actor_id, actor_email,
            action, resource_type, resource_id, details, prev_hash, hash
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(event.occurred_at)
    .bind(event.organization_id)
    .bind(&event.organization_slug)
    .bind(event.actor_id)
    .bind(&event.actor_email)
    .bind(&event.action)
    .bind(&event.resource_type)
    .bind(&event.resource_id)
    .bind(&event.details)
    .bind(&previous)
    .bind(&hash)
    .execute(&mut *connection)
    .await?;
    sqlx::query("UPDATE audit_chain_head SET last_event_id = $1, last_hash = $2 WHERE id = 1")
        .bind(id)
        .bind(&hash)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Records an audit event outside a transaction.
pub async fn insert_pool(pool: &PgPool, event: &AuditEvent) -> Result<()> {
    let mut tx = pool.begin().await?;
    insert(&mut tx, event).await?;
    tx.commit().await?;
    Ok(())
}

/// Result of verifying the audit hash chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditVerification {
    /// Number of verified events.
    pub events: u64,
    /// Whether the whole chain and the head are consistent.
    pub valid: bool,
    /// First event id that failed, when invalid.
    pub first_invalid: Option<i64>,
}

/// Builds or repairs the hash chain for events written before the migration.
///
/// The append-only trigger is disabled only inside this transaction and is
/// re-enabled before commit. The head lock serializes the operation with any
/// concurrent append.
pub async fn ensure_chain(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    let last_id: i64 =
        sqlx::query_scalar("SELECT last_event_id FROM audit_chain_head WHERE id = 1 FOR UPDATE")
            .fetch_one(&mut *tx)
            .await?;
    let max_id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM audit_events")
        .fetch_one(&mut *tx)
        .await?;
    let missing: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE hash IS NULL")
        .fetch_one(&mut *tx)
        .await?;
    if last_id == max_id && missing == 0 {
        tx.commit().await?;
        return Ok(());
    }
    // Only the migration from an unchained log may rebuild hashes. Once the
    // head is initialized, a missing or mismatched row is evidence of
    // tampering and must stay visible to `audit verify`; never repair it here.
    if last_id != 0 {
        tx.commit().await?;
        return Ok(());
    }
    sqlx::query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(
        "SELECT id, occurred_at, organization_id, organization_slug, actor_id, actor_email,
                action, resource_type, resource_id, details
           FROM audit_events
          ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut previous = Vec::new();
    for row in rows {
        let id: i64 = row.try_get("id")?;
        let event = event_from_row(&row)?;
        let hash = chain_hash(&previous, id, &event);
        sqlx::query("UPDATE audit_events SET prev_hash = $2, hash = $3 WHERE id = $1")
            .bind(id)
            .bind(&previous)
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
        previous = hash;
    }
    sqlx::query("ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE audit_chain_head SET last_event_id = $1, last_hash = $2 WHERE id = 1")
        .bind(max_id)
        .bind(&previous)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Verifies every link and the chain head.
pub async fn verify(pool: &PgPool) -> Result<AuditVerification> {
    let rows = sqlx::query(
        "SELECT id, occurred_at, organization_id, organization_slug, actor_id, actor_email,
                action, resource_type, resource_id, details, prev_hash, hash
           FROM audit_events
          ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    let mut previous = Vec::new();
    let mut events = 0_u64;
    let mut max_id = 0_i64;
    let mut first_invalid = None;
    for row in rows {
        let id: i64 = row.try_get("id")?;
        max_id = id;
        let event = event_from_row(&row)?;
        let stored_prev: Option<Vec<u8>> = row.try_get("prev_hash")?;
        let stored_hash: Option<Vec<u8>> = row.try_get("hash")?;
        let expected = chain_hash(&previous, id, &event);
        if stored_prev.as_deref() != Some(previous.as_slice())
            || stored_hash.as_deref() != Some(expected.as_slice())
        {
            first_invalid = Some(id);
            break;
        }
        previous = expected;
        events += 1;
    }
    if first_invalid.is_none() {
        let (head_id, head_hash): (i64, Vec<u8>) =
            sqlx::query_as("SELECT last_event_id, last_hash FROM audit_chain_head WHERE id = 1")
                .fetch_one(pool)
                .await?;
        if head_id != max_id || head_hash != previous {
            first_invalid = Some(max_id.max(head_id));
        }
    }
    Ok(AuditVerification {
        events,
        valid: first_invalid.is_none(),
        first_invalid,
    })
}

fn event_from_row(row: &sqlx::postgres::PgRow) -> Result<AuditEvent> {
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
}

fn chain_hash(previous: &[u8], id: i64, event: &AuditEvent) -> Vec<u8> {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(b"neodns-audit-v1");
    push_bytes(&mut buffer, previous);
    buffer.extend_from_slice(&id.to_be_bytes());
    push_bytes(
        &mut buffer,
        event
            .occurred_at
            .to_rfc3339_opts(SecondsFormat::Micros, true)
            .as_bytes(),
    );
    push_bytes(&mut buffer, event.organization_id.as_bytes());
    push_bytes(&mut buffer, event.organization_slug.as_bytes());
    push_optional(
        &mut buffer,
        event
            .actor_id
            .as_ref()
            .map(|value| value.as_bytes().as_slice()),
    );
    push_optional(
        &mut buffer,
        event.actor_email.as_ref().map(String::as_bytes),
    );
    push_bytes(&mut buffer, event.action.as_bytes());
    push_bytes(&mut buffer, event.resource_type.as_bytes());
    push_optional(
        &mut buffer,
        event.resource_id.as_ref().map(String::as_bytes),
    );
    push_bytes(&mut buffer, event.details.to_string().as_bytes());
    Sha256::digest(&buffer).to_vec()
}

fn push_bytes(buffer: &mut Vec<u8>, value: &[u8]) {
    buffer.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buffer.extend_from_slice(value);
}

fn push_optional(buffer: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => {
            buffer.push(1);
            push_bytes(buffer, value);
        }
        None => buffer.push(0),
    }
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
