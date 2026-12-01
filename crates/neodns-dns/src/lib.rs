//! Engine-neutral DNS publishing.
//!
//! NeoDNS owns zones, validation and permissions. A DNS engine is an adapter
//! behind [`DnsPublisher`]; the domain never depends on BIND, PowerDNS or a
//! custom server. [`FilePublisher`] is the first adapter and writes a normalized
//! zone set that any engine agent can consume.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use neodns_core::{RecordType, Snapshot, SnapshotZone};
use serde::{Deserialize, Serialize};

/// Publication errors.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error("manifest error: {0}")]
    Json(#[from] serde_json::Error),
    /// The engine does not support a record in the snapshot.
    #[error("engine does not support {0} records")]
    Unsupported(RecordType),
    /// The engine rejected the snapshot.
    #[error("{0}")]
    Engine(String),
}

/// Result alias for publishers.
pub type PublishResult<T> = std::result::Result<T, PublishError>;

/// Engine identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineInfo {
    /// Stable key, for example `file` or `powerdns`.
    pub key: String,
    /// Human-readable name.
    pub name: String,
    /// Optional version.
    pub version: Option<String>,
}

/// What an engine can publish.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineCapabilities {
    /// Supported record types.
    pub record_types: Vec<RecordType>,
    /// Whether DNSSEC signing is managed by the engine.
    pub dnssec: bool,
    /// Whether zone transfers are managed by the engine.
    pub zone_transfers: bool,
}

impl EngineCapabilities {
    /// Whether `record_type` is supported.
    #[must_use]
    pub fn supports(&self, record_type: RecordType) -> bool {
        self.record_types.contains(&record_type)
    }
}

/// Result of applying one snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    /// Applied snapshot version.
    pub version: String,
    /// Number of zones written.
    pub zones: usize,
    /// Number of records written.
    pub records: usize,
}

/// A DNS engine adapter.
#[async_trait]
pub trait DnsPublisher: Send + Sync {
    /// Engine identity.
    fn engine(&self) -> EngineInfo;

    /// Supported features.
    fn capabilities(&self) -> EngineCapabilities;

    /// Applies a complete snapshot. Implementations must be idempotent.
    async fn apply(&self, snapshot: &Snapshot) -> PublishResult<ApplyReport>;
}

/// Writes the snapshot as BIND-style zone files plus a JSON manifest.
#[derive(Debug, Clone)]
pub struct FilePublisher {
    root: PathBuf,
    primary_ns: String,
    admin_email: String,
}

impl FilePublisher {
    /// Creates a publisher rooted at `root`.
    #[must_use]
    pub fn new(
        root: impl Into<PathBuf>,
        primary_ns: impl Into<String>,
        admin_email: impl Into<String>,
    ) -> Self {
        Self {
            root: root.into(),
            primary_ns: finish_name(primary_ns.into()),
            admin_email: finish_name(admin_email.into()),
        }
    }

    /// Root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn render(&self, zone: &SnapshotZone, snapshot: &Snapshot) -> String {
        let mut out = String::new();
        writeln!(&mut out, "$TTL {}", zone.default_ttl).expect("write to string");
        writeln!(
            &mut out,
            "@ IN SOA {} {} (\n  {} 3600 600 86400 300\n)",
            self.primary_ns,
            self.admin_email,
            soa_serial(&snapshot.version)
        )
        .expect("write to string");
        writeln!(&mut out, "@ IN NS {}", self.primary_ns).expect("write to string");
        for record in &zone.records {
            out.push_str(&render_record(record));
        }
        out
    }
}

#[async_trait]
impl DnsPublisher for FilePublisher {
    fn engine(&self) -> EngineInfo {
        EngineInfo {
            key: "file".to_owned(),
            name: "Normalized zone files".to_owned(),
            version: None,
        }
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            record_types: RecordType::ALL.to_vec(),
            dnssec: false,
            zone_transfers: false,
        }
    }

    async fn apply(&self, snapshot: &Snapshot) -> PublishResult<ApplyReport> {
        let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
        for zone in &snapshot.zones {
            if let Some(previous) = owners.insert(&zone.name, &zone.organization_slug) {
                return Err(PublishError::Engine(format!(
                    "duplicate zone name {:?} in organizations {:?} and {:?}; a DNS engine cannot serve two zones with the same name",
                    zone.name, previous, zone.organization_slug
                )));
            }
        }
        // Delegation inside one organization is legitimate. Across tenants an
        // ancestor/descendant pair would let one tenant become authoritative for
        // names that belong to another, so the whole snapshot fails closed.
        let zones = &snapshot.zones;
        for (index, left) in zones.iter().enumerate() {
            for right in &zones[index + 1..] {
                if left.organization_slug == right.organization_slug {
                    continue;
                }
                if is_subdomain(&left.name, &right.name) || is_subdomain(&right.name, &left.name) {
                    return Err(PublishError::Engine(format!(
                        "overlapping zone names {:?} and {:?} in organizations {:?} and {:?}; one tenant would shadow the other",
                        left.name, right.name, left.organization_slug, right.organization_slug
                    )));
                }
            }
        }
        for zone in &snapshot.zones {
            for record in &zone.records {
                if !self.capabilities().supports(record.record_type) {
                    return Err(PublishError::Unsupported(record.record_type));
                }
            }
        }
        fs::create_dir_all(&self.root)?;
        let zones_dir = self.root.join("zones");
        fs::create_dir_all(&zones_dir)?;

        let mut written = BTreeSet::new();
        let mut record_count = 0;
        for zone in &snapshot.zones {
            let path = zones_dir.join(format!("{}.zone", zone.name));
            let body = self.render(zone, snapshot);
            atomic_write(&path, body.as_bytes())?;
            written.insert(path);
            record_count += zone.records.len();
        }
        for entry in fs::read_dir(&zones_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "zone") && !written.contains(&path) {
                fs::remove_file(path)?;
            }
        }

        let manifest = serde_json::json!({
            "version": snapshot.version,
            "generated_at": snapshot.generated_at,
            "engine": self.engine(),
            "zones": snapshot.zones.iter().map(|zone| zone.name.clone()).collect::<Vec<_>>(),
        });
        atomic_write(
            &self.root.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)?.as_slice(),
        )?;

        Ok(ApplyReport {
            version: snapshot.version.clone(),
            zones: snapshot.zones.len(),
            records: record_count,
        })
    }
}

/// In-memory publisher for tests and dry runs.
#[derive(Debug, Default)]
pub struct FakePublisher {
    applied: Mutex<Vec<Snapshot>>,
}

impl FakePublisher {
    /// Creates an empty publisher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the snapshots applied so far.
    #[must_use]
    pub fn applied(&self) -> Vec<Snapshot> {
        self.applied.lock().expect("fake publisher mutex").clone()
    }
}

#[async_trait]
impl DnsPublisher for FakePublisher {
    fn engine(&self) -> EngineInfo {
        EngineInfo {
            key: "fake".to_owned(),
            name: "Fake publisher".to_owned(),
            version: None,
        }
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            record_types: RecordType::ALL.to_vec(),
            dnssec: false,
            zone_transfers: false,
        }
    }

    async fn apply(&self, snapshot: &Snapshot) -> PublishResult<ApplyReport> {
        let report = ApplyReport {
            version: snapshot.version.clone(),
            zones: snapshot.zones.len(),
            records: snapshot.zones.iter().map(|zone| zone.records.len()).sum(),
        };
        self.applied
            .lock()
            .expect("fake publisher mutex")
            .push(snapshot.clone());
        Ok(report)
    }
}

fn render_record(record: &neodns_core::SnapshotRecord) -> String {
    let name = if record.name == "@" {
        "@"
    } else {
        &record.name
    };
    let ttl = record.ttl.map_or_else(String::new, |ttl| format!("{ttl} "));
    let value = match record.record_type {
        RecordType::Txt => quote_txt(&record.value),
        RecordType::Mx => format!(
            "{} {}",
            record.priority.unwrap_or(0),
            finish_name(record.value.clone())
        ),
        RecordType::Srv => format!(
            "{} {} {} {}",
            record.priority.unwrap_or(0),
            record.weight.unwrap_or(0),
            record.port.unwrap_or(0),
            finish_name(record.value.clone())
        ),
        RecordType::Cname | RecordType::Ns => finish_name(record.value.clone()),
        RecordType::A | RecordType::Aaaa => record.value.clone(),
    };
    format!("{name} {ttl}IN {} {value}\n", record.record_type.as_str())
}

fn finish_name(mut name: String) -> String {
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// Quotes TXT rdata as one or more BIND character-strings.
///
/// Backslashes and quotes are escaped, control or non-ASCII bytes become
/// decimal escapes (`\DDD`) and long values are split into chunks of at most
/// 255 decoded bytes, the DNS character-string limit. No byte of the value can
/// terminate the string or start a new record.
/// Whether `child` is a proper subdomain of `parent`.
fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

fn quote_txt(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return "\"\"".to_owned();
    }
    let mut out = String::with_capacity(bytes.len() + 2);
    for (index, chunk) in bytes.chunks(255).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push('"');
        for &byte in chunk {
            match byte {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x20..=0x7e => out.push(char::from(byte)),
                _ => {
                    write!(&mut out, "\\{byte:03}").expect("write to string");
                }
            }
        }
        out.push('"');
    }
    out
}

/// Derives the SOA serial from a snapshot version.
#[must_use]
pub fn soa_serial(version: &str) -> u32 {
    let prefix: String = version.chars().take(8).collect();
    u32::from_str_radix(&prefix, 16)
        .ok()
        .filter(|serial| *serial != 0)
        .unwrap_or(1)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, bytes)?;
    fs::rename(temporary, path)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use neodns_core::{SnapshotRecord, SnapshotZone};
    use uuid::Uuid;

    use super::*;

    fn snapshot() -> Snapshot {
        Snapshot {
            version: "0123456789abcdef".to_owned(),
            generated_at: Utc::now(),
            zones: vec![SnapshotZone {
                id: Uuid::now_v7(),
                organization_id: Uuid::now_v7(),
                organization_slug: "homelab".to_owned(),
                name: "test.home.arpa".to_owned(),
                default_ttl: 300,
                records: vec![
                    SnapshotRecord {
                        id: Uuid::now_v7(),
                        name: "www".to_owned(),
                        record_type: RecordType::A,
                        ttl: Some(60),
                        value: "192.0.2.10".to_owned(),
                        priority: None,
                        weight: None,
                        port: None,
                    },
                    SnapshotRecord {
                        id: Uuid::now_v7(),
                        name: "@".to_owned(),
                        record_type: RecordType::Mx,
                        ttl: None,
                        value: "mail.test.home.arpa".to_owned(),
                        priority: Some(10),
                        weight: None,
                        port: None,
                    },
                    SnapshotRecord {
                        id: Uuid::now_v7(),
                        name: "txt".to_owned(),
                        record_type: RecordType::Txt,
                        ttl: None,
                        value: "hello \"world\"".to_owned(),
                        priority: None,
                        weight: None,
                        port: None,
                    },
                ],
            }],
            settings: None,
        }
    }

    #[tokio::test]
    async fn writes_zone_files_and_manifest() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        let report = publisher.apply(&snapshot()).await.unwrap();
        assert_eq!(report.zones, 1);
        assert_eq!(report.records, 3);

        let zone = fs::read_to_string(directory.path().join("zones/test.home.arpa.zone")).unwrap();
        assert!(zone.contains("@ IN SOA ns1.test.home.arpa. hostmaster.test.home.arpa."));
        assert!(zone.contains("@ IN NS ns1.test.home.arpa."));
        assert!(zone.contains("www 60 IN A 192.0.2.10"));
        assert!(zone.contains("@ IN MX 10 mail.test.home.arpa."));
        assert!(zone.contains("txt IN TXT \"hello \\\"world\\\"\""));

        let manifest = fs::read_to_string(directory.path().join("manifest.json")).unwrap();
        assert!(manifest.contains("\"version\": \"0123456789abcdef\""));
    }

    #[tokio::test]
    async fn removes_stale_zone_files() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        publisher.apply(&snapshot()).await.unwrap();
        let stale = directory.path().join("zones/stale.home.arpa.zone");
        fs::write(&stale, "stale").unwrap();
        publisher.apply(&snapshot()).await.unwrap();
        assert!(!stale.exists());
    }

    #[test]
    fn txt_quoting_cannot_break_the_zone_file() {
        assert_eq!(quote_txt("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_txt("back\\slash"), "\"back\\\\slash\"");
        assert_eq!(quote_txt("a\nb"), "\"a\\010b\"");
        assert_eq!(quote_txt("a\rb"), "\"a\\013b\"");
        assert_eq!(quote_txt("col\tb"), "\"col\\009b\"");
        assert_eq!(quote_txt("ñ"), "\"\\195\\177\"");
        assert!(!quote_txt("x\n@ IN A 203.0.113.7").contains('\n'));
    }

    #[test]
    fn txt_quoting_respects_exact_chunk_boundaries() {
        assert_eq!(quote_txt(&"x".repeat(255)).matches('"').count(), 2);
        assert_eq!(quote_txt(&"x".repeat(256)).matches('"').count(), 4);
        assert_eq!(quote_txt(&"x".repeat(4096)).matches('"').count(), 2 * 17);
        let split = format!("{}ñ", "x".repeat(254));
        let quoted = quote_txt(&split);
        assert_eq!(quoted.matches('"').count(), 4);
        assert!(quoted.ends_with("\\177\""));
        assert!(quoted.contains("\\195\" \""));
    }

    #[test]
    fn txt_quoting_splits_at_the_dns_string_limit() {
        let quoted = quote_txt(&"x".repeat(256));
        assert_eq!(quoted.matches('"').count(), 4);
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert!(quoted.contains("\" \""));
    }

    #[tokio::test]
    async fn duplicate_zone_names_are_rejected_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        publisher.apply(&snapshot()).await.unwrap();
        let live = directory.path().join("zones/test.home.arpa.zone");
        let before = std::fs::read_to_string(&live).unwrap();
        let mut snapshot = snapshot();
        let mut other = snapshot.zones[0].clone();
        other.id = Uuid::now_v7();
        other.organization_id = Uuid::now_v7();
        other.organization_slug = "other".to_owned();
        snapshot.zones.push(other);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("duplicate zone name"));
        assert_eq!(std::fs::read_to_string(&live).unwrap(), before);
        snapshot.zones.pop();
        publisher.apply(&snapshot).await.unwrap();
    }

    #[test]
    fn soa_serial_handles_non_ascii_versions_without_panicking() {
        assert_eq!(soa_serial("ááááááááá"), 1);
        assert_eq!(soa_serial("0123456789abcdef"), 0x0123_4567);
        assert_eq!(soa_serial("00000000"), 1);
    }

    #[test]
    fn subdomain_detection_uses_labels() {
        assert!(is_subdomain("app.example", "example"));
        assert!(is_subdomain("a.b.example", "example"));
        assert!(!is_subdomain("badexample", "example"));
        assert!(!is_subdomain("example", "example"));
        assert!(!is_subdomain("example", "app.example"));
    }

    #[tokio::test]
    async fn overlapping_zone_names_across_organizations_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        snapshot.zones[0].organization_slug = "alpha".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        child.organization_slug = "beta".to_owned();
        snapshot.zones.push(child);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("overlapping zone names"));
        assert!(!directory.path().join("zones").exists());
    }

    #[tokio::test]
    async fn delegation_inside_one_organization_is_allowed() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        snapshot.zones.push(child);
        publisher.apply(&snapshot).await.unwrap();
    }

    #[tokio::test]
    async fn fake_publisher_records_applied_snapshots() {
        let fake = FakePublisher::new();
        let snapshot = snapshot();
        fake.apply(&snapshot).await.unwrap();
        assert_eq!(fake.applied().len(), 1);
        assert_eq!(fake.applied()[0].version, snapshot.version);
    }
}
