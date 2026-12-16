//! PostgreSQL snapshot loader.

use std::collections::HashMap;

use chrono::Utc;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::dns::RecordType;
use crate::error::{DomainError, Result};
use crate::settings::{EngineSettings, SettingsService};

use super::types::{Snapshot, SnapshotRecord, SnapshotZone};
use super::version::snapshot_version_with;

/// Reads snapshots from PostgreSQL.
#[derive(Debug, Clone)]
pub struct SnapshotService {
    pool: PgPool,
}

impl SnapshotService {
    /// Creates the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Loads all zones and records and computes the content version.
    pub async fn load(&self) -> Result<Snapshot> {
        self.load_inner(None).await
    }

    /// Loads the snapshot for an engine, including its settings.
    pub async fn load_for_engine(&self, engine: &str) -> Result<Snapshot> {
        let settings = SettingsService::new(self.pool.clone()).load(engine).await?;
        self.load_inner(Some(settings)).await
    }

    async fn load_inner(&self, settings: Option<EngineSettings>) -> Result<Snapshot> {
        let zone_rows = sqlx::query(
            "SELECT id, organization_id, organization_slug, name, default_ttl, soa_serial,
                    primary_ns, admin_email, soa_refresh, soa_retry, soa_expire,
                    soa_minimum, ns
               FROM zones
              WHERE enabled
              ORDER BY lower(name), organization_id",
        )
        .fetch_all(&self.pool)
        .await?;

        let record_rows = sqlx::query(
            "SELECT id, zone_id, name, type, ttl, value, priority, weight, port
               FROM records
              ORDER BY zone_id, lower(name), type, value, priority, weight, port",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut records: HashMap<Uuid, Vec<SnapshotRecord>> = HashMap::new();
        for row in record_rows {
            let zone_id: Uuid = row.try_get("zone_id")?;
            let record_type: String = row.try_get("type")?;
            let record_type = RecordType::parse(&record_type)
                .ok_or_else(|| DomainError::validation("stored record type is not supported"))?;
            records.entry(zone_id).or_default().push(SnapshotRecord {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                record_type,
                ttl: to_u32(row.try_get("ttl")?),
                value: row.try_get("value")?,
                priority: to_u16(row.try_get("priority")?),
                weight: to_u16(row.try_get("weight")?),
                port: to_u16(row.try_get("port")?),
            });
        }

        let mut zones = Vec::with_capacity(zone_rows.len());
        for row in zone_rows {
            let id: Uuid = row.try_get("id")?;
            zones.push(SnapshotZone {
                id,
                organization_id: row.try_get("organization_id")?,
                organization_slug: row.try_get("organization_slug")?,
                name: row.try_get("name")?,
                default_ttl: to_u32(row.try_get("default_ttl")?).unwrap_or(0),
                soa_serial: row
                    .try_get::<i64, _>("soa_serial")
                    .ok()
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(0),
                primary_ns: row.try_get("primary_ns")?,
                admin_email: row.try_get("admin_email")?,
                soa_refresh: to_u32(row.try_get("soa_refresh")?),
                soa_retry: to_u32(row.try_get("soa_retry")?),
                soa_expire: to_u32(row.try_get("soa_expire")?),
                soa_minimum: to_u32(row.try_get("soa_minimum")?),
                ns: row.try_get("ns")?,
                records: records.remove(&id).unwrap_or_default(),
            });
        }

        let version = snapshot_version_with(&zones, settings.as_ref());
        Ok(Snapshot {
            version,
            generated_at: Utc::now(),
            zones,
            settings,
        })
    }
}

fn to_u32(value: Option<i32>) -> Option<u32> {
    value.and_then(|value| u32::try_from(value).ok())
}

fn to_u16(value: Option<i32>) -> Option<u16> {
    value.and_then(|value| u16::try_from(value).ok())
}
