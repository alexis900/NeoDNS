//! DNS publication state reported by engine agents.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::error::{DomainError, Result};
use crate::model::Actor;
use crate::settings::{BIND_SECTIONS, SETTINGS_SCHEMA_VERSION};

/// Registered engine agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    /// Engine key.
    pub engine: String,
    /// Agent version, when reported.
    pub agent_version: Option<String>,
    /// Last heartbeat.
    pub last_seen_at: DateTime<Utc>,
    /// Whether a refresh was requested.
    pub refresh_requested: bool,
}

/// Status reported by the DNS engine agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStatusReport {
    /// When the agent collected the status.
    pub collected_at: DateTime<Utc>,
    /// Engine version, when it can be parsed.
    #[serde(default)]
    pub version: Option<String>,
    /// Raw `rndc status` output, truncated by the agent.
    #[serde(default)]
    pub raw: Option<String>,
    /// Uptime parsed from `rndc status`, in seconds.
    #[serde(default)]
    pub uptime_seconds: Option<u64>,
    /// Last reconfiguration reported by BIND.
    #[serde(default)]
    pub last_reload_at: Option<DateTime<Utc>>,
    /// Serial currently served per zone.
    #[serde(default)]
    pub zones: Vec<EngineZoneStatus>,
}

/// Serial served by the engine for one zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineZoneStatus {
    /// Absolute zone name.
    pub name: String,
    /// Serial reported by the engine.
    #[serde(default)]
    pub serial: Option<u32>,
}

/// Capabilities reported by an engine agent through the heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCapabilities {
    /// Engine version reported by the agent, when known.
    #[serde(default)]
    pub engine_version: Option<String>,
    /// Settings schema version the agent understands.
    #[serde(default)]
    pub settings_schema_version: u32,
    /// Option sections understood by the agent.
    #[serde(default)]
    pub sections: Vec<String>,
}

impl AgentCapabilities {
    /// Static minimum matrix used when no agent has reported capabilities.
    #[must_use]
    pub fn minimum() -> Self {
        Self {
            engine_version: None,
            settings_schema_version: SETTINGS_SCHEMA_VERSION,
            sections: BIND_SECTIONS
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    /// Truncates and filters untrusted capability values.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.engine_version = self
            .engine_version
            .map(|value| value.chars().take(200).collect());
        let mut sections = Vec::new();
        for section in self.sections {
            if BIND_SECTIONS.contains(&section.as_str()) && !sections.contains(&section) {
                sections.push(section);
            }
        }
        self.sections = sections;
        self
    }
}

/// Engine state kept by the server: agent, reported status and freeze flag.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineState {
    /// Engine key.
    pub engine: String,
    /// Agent version.
    pub agent_version: Option<String>,
    /// Last heartbeat.
    pub last_seen_at: DateTime<Utc>,
    /// Last reported status.
    pub status: Option<EngineStatusReport>,
    /// When the status was received.
    pub status_updated_at: Option<DateTime<Utc>>,
    /// Freeze marker.
    pub frozen_at: Option<DateTime<Utc>>,
    /// Freeze reason.
    pub freeze_reason: Option<String>,
    /// Capabilities reported by the agent, when available.
    pub capabilities: Option<AgentCapabilities>,
}

/// Command delivered to an engine agent through the heartbeat channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCommand {
    /// Command id.
    pub id: Uuid,
    /// `rollback`, `reload` or `notify`.
    pub kind: String,
    /// Command-specific payload.
    pub payload: serde_json::Value,
}

/// Command as stored in the server, including its lifecycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCommandRecord {
    /// Command id.
    pub id: Uuid,
    /// Command kind.
    pub kind: String,
    /// Command payload.
    pub payload: serde_json::Value,
    /// `pending`, `running`, `done` or `failed`.
    pub state: String,
    /// Requesting subject.
    pub requested_by: Option<Uuid>,
    /// Requesting email.
    pub requested_email: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Claim time.
    pub claimed_at: Option<DateTime<Utc>>,
    /// Completion time.
    pub completed_at: Option<DateTime<Utc>>,
    /// Result detail.
    pub result: Option<String>,
}

/// Current per-zone publication row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZonePublication {
    /// Zone id.
    pub zone_id: Uuid,
    /// Zone name.
    pub zone_name: String,
    /// Current state.
    pub state: PublicationState,
    /// Reported version.
    pub version: String,
    /// Last successful apply.
    pub applied_at: Option<DateTime<Utc>>,
    /// Last error.
    pub error: Option<String>,
    /// Last report.
    pub updated_at: DateTime<Utc>,
}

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

    /// Records a report for the current snapshot. Every zone must belong to an
    /// existing zone row; zones deleted between snapshot and report are skipped.
    pub async fn record(&self, report: &PublicationReport, expected_version: &str) -> Result<()> {
        if report.engine.is_empty() || report.engine.len() > 32 {
            return Err(DomainError::validation("invalid engine key"));
        }
        if report.version.is_empty() || report.version.len() > 128 {
            return Err(DomainError::validation("invalid snapshot version"));
        }
        if report.version != expected_version {
            return Err(DomainError::Conflict(format!(
                "stale publication version {:?}; current snapshot is {:?}",
                report.version, expected_version
            )));
        }
        let mut tx = self.pool.begin().await?;
        for zone in &report.zones {
            if zone.error.as_ref().is_some_and(|error| error.len() > 2000) {
                return Err(DomainError::validation("publication error is too long"));
            }
            let affected = sqlx::query(
                "INSERT INTO dns_publications (
                    id, engine, zone_id, organization_id, version, serving_version,
                    state, applied_at, error, created_at, updated_at
                 )
                 SELECT $1, $2, z.id, z.organization_id, $4, $7, $5,
                        CASE WHEN $5 = 'applied' THEN now() ELSE NULL END,
                        $6, now(), now()
                   FROM zones z
                  WHERE z.id = $3
                 ON CONFLICT (engine, zone_id) DO UPDATE
                    SET version = EXCLUDED.version,
                        serving_version = CASE
                            WHEN EXCLUDED.state = 'applied' THEN EXCLUDED.version
                            ELSE dns_publications.serving_version
                        END,
                        state = EXCLUDED.state,
                        applied_at = CASE
                            WHEN EXCLUDED.state = 'applied'
                             AND (dns_publications.serving_version IS DISTINCT FROM EXCLUDED.version
                                  OR dns_publications.state <> 'applied')
                            THEN now()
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
            .bind((zone.state == PublicationState::Applied).then_some(report.version.as_str()))
            .execute(&mut *tx)
            .await?;
            if affected.rows_affected() == 0 {
                // The zone was deleted after the snapshot was generated. Do not
                // discard the other zone results.
                continue;
            }
            sqlx::query(
                "INSERT INTO dns_publication_events (
                    id, engine, zone_id, organization_id, version, state, error, occurred_at
                 )
                 SELECT $1, $2, z.id, z.organization_id, $4, $5, $6, now()
                   FROM zones z
                  WHERE z.id = $3
                 ON CONFLICT (engine, zone_id, version, state) DO NOTHING",
            )
            .bind(Uuid::now_v7())
            .bind(&report.engine)
            .bind(zone.zone_id)
            .bind(&report.version)
            .bind(zone.state.as_str())
            .bind(&zone.error)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Records a heartbeat and returns whether a refresh was requested.
    ///
    /// The read and the clear happen in one statement so a concurrent
    /// `request_refresh` cannot be lost between them.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn heartbeat(
        &self,
        engine: &str,
        agent_version: Option<&str>,
        acknowledge: Option<i64>,
        confirmed_sequence: Option<u64>,
        confirmed_release: Option<&str>,
        status: Option<&EngineStatusReport>,
        capabilities: Option<&AgentCapabilities>,
    ) -> Result<(Option<i64>, bool, u64)> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO dns_agents (
                engine, agent_version, last_seen_at, refresh_requested_at,
                refresh_request_seq, refresh_consumed_seq, created_at, updated_at
             )
             VALUES ($1, $2, now(), NULL, 0, 0, now(), now())
             ON CONFLICT (engine) DO UPDATE
                SET agent_version = EXCLUDED.agent_version,
                    last_seen_at = now(),
                    updated_at = now()",
        )
        .bind(engine)
        .bind(agent_version)
        .execute(&mut *tx)
        .await?;
        if let Some(status) = status {
            let payload = serde_json::to_value(status).map_err(|error| {
                DomainError::validation(format!("invalid engine status: {error}"))
            })?;
            sqlx::query(
                "UPDATE dns_agents
                    SET status = $2, status_updated_at = now(), updated_at = now()
                  WHERE engine = $1",
            )
            .bind(engine)
            .bind(payload)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(capabilities) = capabilities {
            let payload =
                serde_json::to_value(capabilities.clone().sanitized()).map_err(|error| {
                    DomainError::validation(format!("invalid agent capabilities: {error}"))
                })?;
            sqlx::query(
                "UPDATE dns_agents
                    SET capabilities = $2, updated_at = now()
                  WHERE engine = $1",
            )
            .bind(engine)
            .bind(payload)
            .execute(&mut *tx)
            .await?;
        }
        let (floor, stored_release): (i64, Option<String>) = sqlx::query_as(
            "SELECT max_confirmed_sequence, max_confirmed_release
               FROM dns_agents WHERE engine = $1 FOR UPDATE",
        )
        .bind(engine)
        .fetch_one(&mut *tx)
        .await?;
        let mut restored = confirmed_sequence.is_none() && floor > 0;
        let mut next_floor = floor;
        let mut next_release = stored_release.clone();
        if let Some(sequence) = confirmed_sequence {
            let sequence = i64::try_from(sequence).unwrap_or(i64::MAX);
            if sequence < floor
                || (sequence == floor
                    && confirmed_release.is_some()
                    && stored_release.as_deref() != confirmed_release)
            {
                restored = true;
            } else if sequence > floor {
                next_floor = sequence;
                next_release = confirmed_release.map(str::to_owned);
            } else if stored_release.as_deref() != confirmed_release && confirmed_release.is_some()
            {
                next_release = confirmed_release.map(str::to_owned);
            }
        }
        if next_floor != floor || next_release != stored_release {
            sqlx::query(
                "UPDATE dns_agents
                    SET max_confirmed_sequence = $2,
                        max_confirmed_release = $3,
                        updated_at = now()
                  WHERE engine = $1",
            )
            .bind(engine)
            .bind(next_floor)
            .bind(next_release.as_deref())
            .execute(&mut *tx)
            .await?;
        }
        if let Some(acknowledge) = acknowledge {
            sqlx::query(
                "UPDATE dns_agents
                    SET refresh_consumed_seq = GREATEST(
                            refresh_consumed_seq,
                            LEAST($2, refresh_request_seq)
                        ),
                        refresh_requested_at = NULL,
                        updated_at = now()
                  WHERE engine = $1",
            )
            .bind(engine)
            .bind(acknowledge)
            .execute(&mut *tx)
            .await?;
        }
        let pending: Option<i64> = sqlx::query_scalar(
            "SELECT refresh_request_seq
               FROM dns_agents
              WHERE engine = $1 AND refresh_request_seq > refresh_consumed_seq",
        )
        .bind(engine)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((
            pending,
            restored,
            u64::try_from(next_floor).unwrap_or(u64::MAX),
        ))
    }

    /// Requests a full refresh on the next heartbeat.
    pub async fn request_refresh(&self, engine: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO dns_agents (
                engine, agent_version, last_seen_at, refresh_requested_at,
                refresh_request_seq, refresh_consumed_seq, created_at, updated_at
             )
             VALUES ($1, NULL, now(), now(), 1, 0, now(), now())
             ON CONFLICT (engine) DO UPDATE
                SET refresh_requested_at = now(),
                    refresh_request_seq = dns_agents.refresh_request_seq + 1,
                    updated_at = now()",
        )
        .bind(engine)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns the last heartbeat for an engine.
    pub async fn agent(&self, engine: &str) -> Result<Option<AgentStatus>> {
        let row = sqlx::query(
            "SELECT engine, agent_version, last_seen_at,
                    refresh_request_seq > refresh_consumed_seq AS refresh_requested
               FROM dns_agents
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(AgentStatus {
                engine: row.try_get("engine")?,
                agent_version: row.try_get("agent_version")?,
                last_seen_at: row.try_get("last_seen_at")?,
                refresh_requested: row.try_get("refresh_requested")?,
            })
        })
        .transpose()
    }

    /// Returns the agent status and freeze state for an engine.
    pub async fn engine_state(&self, engine: &str) -> Result<Option<EngineState>> {
        let row = sqlx::query(
            "SELECT engine, agent_version, last_seen_at, status, status_updated_at,
                    frozen_at, freeze_reason, capabilities
               FROM dns_agents
              WHERE engine = $1",
        )
        .bind(engine)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let status: Option<serde_json::Value> = row.try_get("status")?;
            let capabilities: Option<serde_json::Value> = row.try_get("capabilities")?;
            Ok(EngineState {
                engine: row.try_get("engine")?,
                agent_version: row.try_get("agent_version")?,
                last_seen_at: row.try_get("last_seen_at")?,
                status: status.and_then(|value| serde_json::from_value(value).ok()),
                status_updated_at: row.try_get("status_updated_at")?,
                frozen_at: row.try_get("frozen_at")?,
                freeze_reason: row.try_get("freeze_reason")?,
                capabilities: capabilities.and_then(|value| serde_json::from_value(value).ok()),
            })
        })
        .transpose()
    }

    /// Whether the engine is frozen and must not receive new snapshots.
    pub async fn is_frozen(&self, engine: &str) -> Result<bool> {
        let frozen: Option<bool> =
            sqlx::query_scalar("SELECT frozen_at IS NOT NULL FROM dns_agents WHERE engine = $1")
                .bind(engine)
                .fetch_optional(&self.pool)
                .await?;
        Ok(frozen.unwrap_or(false))
    }

    /// Freezes publication for an engine.
    pub async fn freeze(
        &self,
        engine: &str,
        reason: &str,
        organization_id: Uuid,
        organization_slug: &str,
        actor: &Actor,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO dns_agents (
                engine, agent_version, last_seen_at, refresh_requested_at,
                refresh_request_seq, refresh_consumed_seq, created_at, updated_at,
                frozen_at, frozen_by, freeze_reason
             )
             VALUES ($1, NULL, now(), NULL, 0, 0, now(), now(), now(), $2, $3)
             ON CONFLICT (engine) DO UPDATE
                SET frozen_at = now(),
                    frozen_by = EXCLUDED.frozen_by,
                    freeze_reason = EXCLUDED.freeze_reason,
                    updated_at = now()",
        )
        .bind(engine)
        .bind(actor.id)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "dns.engine.frozen",
                "dns_agent",
                Some(engine.to_owned()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({ "reason": reason })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Resumes publication for an engine.
    pub async fn resume(
        &self,
        engine: &str,
        organization_id: Uuid,
        organization_slug: &str,
        actor: &Actor,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE dns_agents
                SET frozen_at = NULL, frozen_by = NULL, freeze_reason = NULL,
                    updated_at = now()
              WHERE engine = $1",
        )
        .bind(engine)
        .execute(&mut *tx)
        .await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "dns.engine.resumed",
                "dns_agent",
                Some(engine.to_owned()),
            )
            .with_actor(actor.id, actor.email.clone()),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Enqueues a one-shot command for the engine agent.
    pub async fn enqueue_command(
        &self,
        engine: &str,
        kind: &str,
        payload: serde_json::Value,
        organization_id: Uuid,
        organization_slug: &str,
        actor: &Actor,
    ) -> Result<Uuid> {
        if !matches!(kind, "rollback" | "reload" | "notify" | "validate") {
            return Err(DomainError::validation(format!(
                "unsupported agent command {kind:?}"
            )));
        }
        let id = Uuid::now_v7();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO dns_agent_commands (
                id, engine, kind, payload, state, requested_by, requested_email
             ) VALUES ($1, $2, $3, $4, 'pending', $5, $6)",
        )
        .bind(id)
        .bind(engine)
        .bind(kind)
        .bind(&payload)
        .bind(actor.id)
        .bind(&actor.email)
        .execute(&mut *tx)
        .await?;
        audit::insert(
            &mut tx,
            &AuditEvent::now(
                organization_id,
                organization_slug,
                "dns.agent.command",
                "dns_agent_command",
                Some(id.to_string()),
            )
            .with_actor(actor.id, actor.email.clone())
            .with_details(json!({ "engine": engine, "kind": kind, "payload": payload })),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Claims the oldest pending command for an agent.
    ///
    /// A command left `running` by a dead agent is retried after ten minutes;
    /// every supported command is idempotent on the agent side.
    pub async fn claim_command(&self, engine: &str) -> Result<Option<AgentCommand>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE dns_agent_commands
                SET state = 'pending', claimed_at = NULL
              WHERE engine = $1 AND state = 'running'
                AND claimed_at < now() - interval '10 minutes'",
        )
        .bind(engine)
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query(
            "UPDATE dns_agent_commands
                SET state = 'running', claimed_at = now()
              WHERE id = (
                    SELECT id FROM dns_agent_commands
                     WHERE engine = $1 AND state = 'pending'
                     ORDER BY created_at
                     LIMIT 1
                     FOR UPDATE SKIP LOCKED
              )
          RETURNING id, kind, payload",
        )
        .bind(engine)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.map(|row| {
            Ok(AgentCommand {
                id: row.try_get("id")?,
                kind: row.try_get("kind")?,
                payload: row.try_get("payload")?,
            })
        })
        .transpose()
    }

    /// Records the result of a command executed by the agent.
    pub async fn finish_command(
        &self,
        engine: &str,
        id: Uuid,
        success: bool,
        result: &str,
    ) -> Result<()> {
        let state = if success { "done" } else { "failed" };
        let result: String = result.chars().take(4000).collect();
        let updated = sqlx::query(
            "UPDATE dns_agent_commands
                SET state = $3, result = $4, completed_at = now()
              WHERE engine = $1 AND id = $2 AND state = 'running'",
        )
        .bind(engine)
        .bind(id)
        .bind(state)
        .bind(result)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(DomainError::NotFound);
        }
        Ok(())
    }

    /// Returns one command of one engine.
    pub async fn command(&self, engine: &str, id: Uuid) -> Result<Option<AgentCommandRecord>> {
        let row = sqlx::query(
            "SELECT id, kind, payload, state, requested_by, requested_email,
                    created_at, claimed_at, completed_at, result
               FROM dns_agent_commands
              WHERE engine = $1 AND id = $2",
        )
        .bind(engine)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(AgentCommandRecord {
                id: row.try_get("id")?,
                kind: row.try_get("kind")?,
                payload: row.try_get("payload")?,
                state: row.try_get("state")?,
                requested_by: row.try_get("requested_by")?,
                requested_email: row.try_get("requested_email")?,
                created_at: row.try_get("created_at")?,
                claimed_at: row.try_get("claimed_at")?,
                completed_at: row.try_get("completed_at")?,
                result: row.try_get("result")?,
            })
        })
        .transpose()
    }

    /// Lists recent commands for an engine.
    pub async fn commands(&self, engine: &str, limit: i64) -> Result<Vec<AgentCommandRecord>> {
        let rows = sqlx::query(
            "SELECT id, kind, payload, state, requested_by, requested_email,
                    created_at, claimed_at, completed_at, result
               FROM dns_agent_commands
              WHERE engine = $1
              ORDER BY created_at DESC
              LIMIT $2",
        )
        .bind(engine)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(AgentCommandRecord {
                    id: row.try_get("id")?,
                    kind: row.try_get("kind")?,
                    payload: row.try_get("payload")?,
                    state: row.try_get("state")?,
                    requested_by: row.try_get("requested_by")?,
                    requested_email: row.try_get("requested_email")?,
                    created_at: row.try_get("created_at")?,
                    claimed_at: row.try_get("claimed_at")?,
                    completed_at: row.try_get("completed_at")?,
                    result: row.try_get("result")?,
                })
            })
            .collect()
    }

    /// Lists the current publication status per zone for one engine.
    pub async fn zones(&self, engine: &str, organization_id: Uuid) -> Result<Vec<ZonePublication>> {
        let rows = sqlx::query(
            "SELECT p.zone_id, z.name AS zone_name, p.state, p.version,
                    p.applied_at, p.error, p.updated_at
               FROM dns_publications p
               JOIN zones z ON z.id = p.zone_id
              WHERE p.engine = $1 AND z.organization_id = $2
              ORDER BY lower(z.name)",
        )
        .bind(engine)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                let state: String = row.try_get("state")?;
                Ok(ZonePublication {
                    zone_id: row.try_get("zone_id")?,
                    zone_name: row.try_get("zone_name")?,
                    state: PublicationState::parse(&state)
                        .ok_or_else(|| DomainError::validation("invalid publication state"))?,
                    version: row.try_get("version")?,
                    applied_at: row.try_get("applied_at")?,
                    error: row.try_get("error")?,
                    updated_at: row.try_get("updated_at")?,
                })
            })
            .collect()
    }

    /// Summarizes the publication state for one engine.
    pub async fn summary(
        &self,
        engine: &str,
        organization_id: Uuid,
        snapshot_version: &str,
        total_zones: usize,
    ) -> Result<PublicationSummary> {
        let rows = sqlx::query(
            "SELECT p.version, p.serving_version, p.state, p.applied_at, p.error, p.updated_at
               FROM dns_publications p
               JOIN zones z ON z.id = p.zone_id
              WHERE p.engine = $1 AND z.organization_id = $2",
        )
        .bind(engine)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;

        let mut applied_zones = 0;
        let mut failed_zones = 0;
        let mut last_error: Option<(DateTime<Utc>, String)> = None;
        let mut applied_version: Option<(DateTime<Utc>, String)> = None;
        let mut applied_at: Option<DateTime<Utc>> = None;

        for row in rows {
            let version: String = row.try_get("version")?;
            let serving_version: Option<String> = row.try_get("serving_version")?;
            let state: String = row.try_get("state")?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at")?;
            let row_applied_at: Option<DateTime<Utc>> = row.try_get("applied_at")?;
            if state == PublicationState::Applied.as_str() && version == snapshot_version {
                applied_zones += 1;
            }
            if let (Some(serving_version), Some(row_applied_at)) = (serving_version, row_applied_at)
                && applied_at.is_none_or(|current| row_applied_at >= current)
            {
                applied_version = Some((updated_at, serving_version));
                applied_at = Some(row_applied_at);
            }
            if state == PublicationState::Failed.as_str() && version == snapshot_version {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_capabilities_cover_every_section() {
        let capabilities = AgentCapabilities::minimum();
        assert_eq!(
            capabilities.settings_schema_version,
            SETTINGS_SCHEMA_VERSION
        );
        assert_eq!(capabilities.sections.len(), BIND_SECTIONS.len());
        for section in BIND_SECTIONS {
            assert!(capabilities.sections.iter().any(|value| value == section));
        }
    }

    #[test]
    fn capabilities_are_sanitized_and_unknown_sections_are_dropped() {
        let capabilities = AgentCapabilities {
            engine_version: Some("BIND 9.20.30".to_owned()),
            settings_schema_version: 1,
            sections: vec![
                "options".to_owned(),
                "unknown".to_owned(),
                "views".to_owned(),
                "options".to_owned(),
            ],
        }
        .sanitized();
        assert_eq!(capabilities.sections, vec!["options", "views"]);
        let long = AgentCapabilities {
            engine_version: Some("x".repeat(300)),
            settings_schema_version: 1,
            sections: Vec::new(),
        }
        .sanitized();
        assert_eq!(long.engine_version.unwrap().chars().count(), 200);
    }
}
