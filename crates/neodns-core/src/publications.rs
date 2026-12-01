//! DNS publication state reported by engine agents.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::{DomainError, Result};

/// Publication state of one zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicationState {
    /// Not applied yet.
    Pending,
    /// Applied at the reported version.
    Applied,
    /// The engine rejected the zone.
    Failed,
}

impl PublicationState {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }

    /// Parses a database value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "applied" => Some(Self::Applied),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Report sent by an engine agent after applying a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicationReport {
    /// Engine key, for example `bind`.
    pub engine: String,
    /// Snapshot version that was applied.
    pub version: String,
    /// Per-zone result.
    pub zones: Vec<PublicationZone>,
}

/// Per-zone result inside a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicationZone {
    /// Zone id.
    pub zone_id: Uuid,
    /// Result.
    pub state: PublicationState,
    /// Error, when `state` is `failed`.
    #[serde(default)]
    pub error: Option<String>,
}

/// Aggregated publication status for one engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicationSummary {
    /// Engine key.
    pub engine: String,
    /// Last successfully applied version, if any.
    pub applied_version: Option<String>,
    /// When the last successful publication happened.
    pub applied_at: Option<DateTime<Utc>>,
    /// Number of zones in the current snapshot.
    pub total_zones: usize,
    /// Zones applied at the current snapshot version.
    pub applied_zones: usize,
    /// Zones with no publication or an older version.
    pub pending_zones: usize,
    /// Zones reported as failed.
    pub failed_zones: usize,
    /// Whether the engine is serving the current snapshot.
    pub drift: bool,
    /// Overall state.
    pub state: PublicationState,
    /// Last failure message, if any.
    pub last_error: Option<String>,
}

/// Stores and summarizes publication reports. The core owns the table.
#[derive(Debug, Clone)]
pub struct PublicationService {
    pool: PgPool,
}

impl PublicationService {
    /// Creates the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Records a report. Every zone must belong to an existing zone row.
    pub async fn record(&self, report: &PublicationReport) -> Result<()> {
        if report.engine.is_empty() || report.engine.len() > 32 {
            return Err(DomainError::validation("invalid engine key"));
        }
        if report.version.is_empty() || report.version.len() > 128 {
            return Err(DomainError::validation("invalid snapshot version"));
        }
        let mut tx = self.pool.begin().await?;
        for zone in &report.zones {
            if zone.error.as_ref().is_some_and(|error| error.len() > 2000) {
                return Err(DomainError::validation("publication error is too long"));
            }
            let affected = sqlx::query(
                "INSERT INTO dns_publications (
                    id, engine, zone_id, organization_id, version, state, applied_at,
                    error, created_at, updated_at
                 )
                 SELECT $1, $2, z.id, z.organization_id, $4, $5,
                        CASE WHEN $5 = 'applied' THEN now() ELSE NULL END,
                        $6, now(), now()
                   FROM zones z
                  WHERE z.id = $3
                 ON CONFLICT (engine, zone_id) DO UPDATE
                    SET version = EXCLUDED.version,
                        state = EXCLUDED.state,
                        applied_at = CASE
                            WHEN EXCLUDED.state = 'applied' THEN now()
                            ELSE dns_publications.applied_at
                        END,
                        error = EXCLUDED.error,
                        updated_at = now()",
            )
            .bind(Uuid::now_v7())
            .bind(&report.engine)
            .bind(zone.zone_id)
            .bind(&report.version)
            .bind(zone.state.as_str())
            .bind(&zone.error)
            .execute(&mut *tx)
            .await?;
            if affected.rows_affected() == 0 {
                return Err(DomainError::NotFound);
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// Summarizes the publication state for one engine.
    pub async fn summary(
        &self,
        engine: &str,
        snapshot_version: &str,
        total_zones: usize,
    ) -> Result<PublicationSummary> {
        let rows = sqlx::query(
            "SELECT version, state, applied_at, error, updated_at
               FROM dns_publications
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_all(&self.pool)
        .await?;

        let mut applied_zones = 0;
        let mut failed_zones = 0;
        let mut last_error: Option<(DateTime<Utc>, String)> = None;
        let mut applied_version: Option<(DateTime<Utc>, String)> = None;
        let mut applied_at: Option<DateTime<Utc>> = None;

        for row in rows {
            let version: String = row.try_get("version")?;
            let state: String = row.try_get("state")?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at")?;
            let row_applied_at: Option<DateTime<Utc>> = row.try_get("applied_at")?;
            if state == PublicationState::Applied.as_str() {
                if version == snapshot_version {
                    applied_zones += 1;
                }
                if applied_version
                    .as_ref()
                    .is_none_or(|(current, _)| updated_at >= *current)
                {
                    applied_version = Some((updated_at, version));
                    applied_at = row_applied_at;
                }
            }
            if state == PublicationState::Failed.as_str() {
                failed_zones += 1;
                if let Some(error) = row.try_get::<Option<String>, _>("error")?
                    && last_error
                        .as_ref()
                        .is_none_or(|(current, _)| updated_at >= *current)
                {
                    last_error = Some((updated_at, error));
                }
            }
        }

        let pending_zones = total_zones.saturating_sub(applied_zones + failed_zones);
        let drift = applied_zones != total_zones || failed_zones > 0;
        let state = if drift {
            if failed_zones > 0 {
                PublicationState::Failed
            } else {
                PublicationState::Pending
            }
        } else {
            PublicationState::Applied
        };

        Ok(PublicationSummary {
            engine: engine.to_owned(),
            applied_version: applied_version.map(|(_, version)| version),
            applied_at,
            total_zones,
            applied_zones,
            pending_zones,
            failed_zones,
            drift,
            state,
            last_error: last_error.map(|(_, error)| error),
        })
    }
}
