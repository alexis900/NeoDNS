//! Engine-neutral DNS snapshot.
//!
//! The snapshot is the contract between NeoDNS and any DNS engine. It contains
//! only zones and records; it never exposes tables or API details of BIND,
//! PowerDNS or a custom server. The `version` is a content hash so consumers can
//! use it as an ETag and as a reconciliation token.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::dns::RecordType;
use crate::error::{DomainError, Result};
use crate::settings::{EngineSettings, SettingsService};

/// Complete DNS snapshot for one installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Content hash of the zones and engine settings, used as ETag.
    pub version: String,
    /// Time the snapshot was generated.
    pub generated_at: DateTime<Utc>,
    /// Zones with their records.
    pub zones: Vec<SnapshotZone>,
    /// Engine settings, when the snapshot is generated for a concrete engine.
    #[serde(default)]
    pub settings: Option<EngineSettings>,
}

/// One zone in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotZone {
    /// Zone id.
    pub id: Uuid,
    /// Owning organization id.
    pub organization_id: Uuid,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Absolute zone name.
    pub name: String,
    /// Default TTL.
    pub default_ttl: u32,
    /// Persistent SOA serial, incremented on every zone mutation.
    pub soa_serial: u32,
    /// Records, ordered by name, type and value.
    pub records: Vec<SnapshotRecord>,
}

/// One record in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Record id.
    pub id: Uuid,
    /// Relative owner name, `@` for the apex.
    pub name: String,
    /// Record type.
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// Per-record TTL, `None` inherits the zone default.
    pub ttl: Option<u32>,
    /// Normalized rdata.
    pub value: String,
    /// MX/SRV priority.
    pub priority: Option<u16>,
    /// SRV weight.
    pub weight: Option<u16>,
    /// SRV port.
    pub port: Option<u16>,
}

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
            "SELECT id, organization_id, organization_slug, name, default_ttl, soa_serial
               FROM zones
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

/// Computes the content hash used as snapshot version and ETag.
#[must_use]
pub fn snapshot_version(zones: &[SnapshotZone]) -> String {
    snapshot_version_with(zones, None)
}

fn snapshot_version_with(zones: &[SnapshotZone], settings: Option<&EngineSettings>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"neodns-snapshot-v5");
    hash_len(&mut hasher, zones.len());
    for zone in zones {
        hasher.update(zone.id.as_bytes());
        hasher.update(zone.organization_id.as_bytes());
        // The slug is a mutable presentation attribute: it must not change the
        // ETag or any isolation decision. Organization identity is the id.
        hash_str(&mut hasher, &zone.name);
        hasher.update(zone.default_ttl.to_be_bytes());
        hasher.update(zone.soa_serial.to_be_bytes());
        hash_len(&mut hasher, zone.records.len());
        for record in &zone.records {
            hasher.update(record.id.as_bytes());
            hash_str(&mut hasher, &record.name);
            hash_str(&mut hasher, record.record_type.as_str());
            if let Some(ttl) = record.ttl {
                hasher.update([1]);
                hasher.update(ttl.to_be_bytes());
            } else {
                hasher.update([0]);
            }
            hash_str(&mut hasher, &record.value);
            hasher.update(record.priority.unwrap_or(0).to_be_bytes());
            hasher.update(record.weight.unwrap_or(0).to_be_bytes());
            hasher.update(record.port.unwrap_or(0).to_be_bytes());
        }
    }
    match settings {
        Some(settings) => {
            hasher.update([1]);
            hash_str(&mut hasher, &settings.engine);
            hasher.update([u8::from(settings.recursion)]);
            hasher.update([u8::from(settings.dnssec_validation)]);
            hash_list(&mut hasher, &settings.forwarders);
            hash_list(&mut hasher, &settings.listen_addresses);
            hash_list(&mut hasher, &settings.allow_transfer);
        }
        None => hasher.update([0]),
    }
    hex::encode(hasher.finalize())
}

fn hash_len(hasher: &mut Sha256, len: usize) {
    hasher.update((len as u64).to_be_bytes());
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_len(hasher, value.len());
    hasher.update(value.as_bytes());
}

fn hash_list(hasher: &mut Sha256, values: &[String]) {
    hash_len(hasher, values.len());
    for value in values {
        hash_str(hasher, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(name: &str) -> SnapshotZone {
        SnapshotZone {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            organization_slug: "homelab".to_owned(),
            name: name.to_owned(),
            default_ttl: 300,
            soa_serial: 1,
            records: vec![SnapshotRecord {
                id: Uuid::now_v7(),
                name: "www".to_owned(),
                record_type: RecordType::A,
                ttl: Some(60),
                value: "192.0.2.10".to_owned(),
                priority: None,
                weight: None,
                port: None,
            }],
        }
    }

    #[test]
    fn version_is_stable_for_the_same_zone() {
        let zone = zone("home.arpa");
        assert_eq!(
            snapshot_version(std::slice::from_ref(&zone)),
            snapshot_version(&[zone])
        );
    }

    #[test]
    fn version_changes_with_content() {
        let first = zone("home.arpa");
        let mut second = first.clone();
        second.records[0].value = "192.0.2.11".to_owned();
        assert_ne!(snapshot_version(&[first]), snapshot_version(&[second]));
    }

    #[test]
    fn version_is_unambiguous_for_variable_fields() {
        let base = SnapshotZone {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            organization_slug: "a".to_owned(),
            name: "bc".to_owned(),
            default_ttl: 300,
            soa_serial: 1,
            records: Vec::new(),
        };
        let mut other = base.clone();
        other.organization_slug = "ab".to_owned();
        other.name = "c".to_owned();
        assert_ne!(
            snapshot_version(std::slice::from_ref(&base)),
            snapshot_version(&[other])
        );

        let mut first = base;
        first.records.push(SnapshotRecord {
            id: Uuid::now_v7(),
            name: "ab".to_owned(),
            record_type: RecordType::Txt,
            ttl: None,
            value: "c".to_owned(),
            priority: None,
            weight: None,
            port: None,
        });
        let mut second = first.clone();
        second.records[0].name = "a".to_owned();
        second.records[0].value = "bc".to_owned();
        assert_ne!(snapshot_version(&[first]), snapshot_version(&[second]));
    }

    #[test]
    fn version_ignores_mutable_organization_slug() {
        let base = zone("home.arpa");
        let before = snapshot_version(std::slice::from_ref(&base));

        let mut renamed = base.clone();
        renamed.organization_slug = "renamed".to_owned();
        assert_eq!(before, snapshot_version(&[renamed]));

        let mut other_tenant = base;
        other_tenant.organization_id = Uuid::now_v7();
        assert_ne!(before, snapshot_version(&[other_tenant]));
    }

    #[test]
    fn version_changes_with_the_soa_serial() {
        let first = zone("home.arpa");
        let mut second = first.clone();
        second.soa_serial += 1;
        assert_ne!(snapshot_version(&[first]), snapshot_version(&[second]));
    }

    #[test]
    fn version_changes_with_engine_settings() {
        let zones = [zone("home.arpa")];
        let settings = |forwarders: Vec<String>| EngineSettings {
            engine: "bind".to_owned(),
            forwarders,
            recursion: false,
            dnssec_validation: true,
            listen_addresses: Vec::new(),
            allow_transfer: Vec::new(),
            updated_at: None,
        };
        let first = snapshot_version_with(&zones, Some(&settings(vec!["8.8.8.8".to_owned()])));
        let second = snapshot_version_with(&zones, Some(&settings(Vec::new())));
        assert_ne!(first, second);
        assert_ne!(
            snapshot_version_with(&zones, None),
            snapshot_version_with(&zones, Some(&settings(Vec::new())))
        );
    }

    #[test]
    fn version_is_empty_state_stable() {
        assert_eq!(snapshot_version(&[]), snapshot_version(&[]));
    }
}
