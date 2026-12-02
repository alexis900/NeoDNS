//! System and audit bodies.

use chrono::{DateTime, Utc};
use neodns_core::AuditEvent;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Query parameters for the audit view.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Maximum number of events (1-200).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Offset for pagination.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Audit event representation.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditDto {
    /// Event timestamp.
    pub occurred_at: DateTime<Utc>,
    /// Action key.
    pub action: String,
    /// Resource kind.
    pub resource_type: String,
    /// Resource id.
    pub resource_id: Option<String>,
    /// Actor subject.
    pub actor_id: Option<Uuid>,
    /// Actor email.
    pub actor_email: Option<String>,
    /// Structured details.
    pub details: serde_json::Value,
}

impl From<AuditEvent> for AuditDto {
    fn from(event: AuditEvent) -> Self {
        Self {
            occurred_at: event.occurred_at,
            action: event.action,
            resource_type: event.resource_type,
            resource_id: event.resource_id,
            actor_id: event.actor_id,
            actor_email: event.actor_email,
            details: event.details,
        }
    }
}
