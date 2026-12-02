//! Engine-neutral DNS publishing.
//!
//! NeoDNS owns zones, validation and permissions. A DNS engine is an adapter
//! behind [`DnsPublisher`]; the domain never depends on BIND, PowerDNS or a
//! custom server. [`FilePublisher`] is the first adapter and writes a normalized
//! zone set that any engine agent can consume.
//!
//! Publications are transactional. [`FilePublisher::stage`] writes a complete,
//! inactive release; the agent validates it and only then calls
//! [`FilePublisher::activate`], which switches the `current` symlink with one
//! `rename(2)`. The previous release is kept until
//! [`FilePublisher::confirm`] succeeds, so a failed publication can roll back
//! without touching the active configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer as _};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use fs2::FileExt as _;
use neodns_core::{RecordType, Snapshot, SnapshotZone};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

/// Directory holding immutable, complete releases.
const RELEASES: &str = "releases";
/// Symlink that selects the active release. It is the only activation pointer.
const CURRENT: &str = "current";
/// Marker written after the agent verified that BIND loaded the release.
const VERIFIED: &str = "verified";
/// Marker written only after the engine accepted a release.
const CONFIRMED: &str = "confirmed";
/// Marker authorizing an explicit rollback to a lower sequence.
const ROLLBACK: &str = "rollback";
/// Activation sequence marker inside each release.
const SEQUENCE: &str = "sequence";
/// Monotonic activation counter at the release-store root.
const SEQUENCE_FILE: &str = ".sequence";
/// Number of confirmed releases kept in addition to the active one.
const RETAINED: usize = 2;
/// Signed marker format written by this version.
const MARKER_FORMAT_VERSION: u32 = 1;

/// How `sequence` participates in release integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SequencePolicy {
    /// A staged candidate may omit it, but a present file and its manifest
    /// entry must agree.
    Optional,
    /// Activated releases must declare and contain a valid `sequence`.
    Required,
    /// Only for the explicit legacy migration, before the sequence is rewritten.
    Ignore,
}

/// Publication errors.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// Filesystem failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error("manifest error: {0}")]
    Json(#[from] serde_json::Error),
    /// Another process holds the publication lock.
    #[error("another publication is already in progress")]
    Busy,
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

/// A complete release that is written but not yet active.
#[derive(Debug)]
pub struct PendingRelease {
    release_name: String,
    directory: PathBuf,
    version: String,
    zones: usize,
    records: usize,
}

impl PendingRelease {
    /// Absolute directory of the candidate release.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Release name, used by engines that build their own paths.
    #[must_use]
    pub fn release_name(&self) -> &str {
        &self.release_name
    }

    /// Snapshot version carried by the release.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Number of zones in the release.
    #[must_use]
    pub fn zones(&self) -> usize {
        self.zones
    }

    /// Number of records in the release.
    #[must_use]
    pub fn records(&self) -> usize {
        self.records
    }

    /// Path of one zone file inside the candidate.
    #[must_use]
    pub fn zone_path(&self, zone_name: &str) -> PathBuf {
        self.directory
            .join("zones")
            .join(format!("{zone_name}.zone"))
    }
}

/// A release that is currently selected by the `current` symlink.
#[derive(Debug)]
pub struct Activation {
    release_name: String,
    directory: PathBuf,
    previous: Option<(String, PathBuf)>,
    version: String,
}

impl Activation {
    /// Release name.
    #[must_use]
    pub fn release_name(&self) -> &str {
        &self.release_name
    }

    /// Absolute release directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Version of the activated release.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Whether a previous release exists and can still be restored.
    #[must_use]
    pub fn has_previous(&self) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|(_, directory)| directory.is_dir())
    }

    /// Directory of the last confirmed release, when one exists.
    #[must_use]
    pub fn previous_directory(&self) -> Option<&Path> {
        self.previous
            .as_ref()
            .map(|(_, directory)| directory.as_path())
    }
}

/// Result of startup recovery.
#[derive(Debug, Clone)]
pub struct Recovery {
    /// Version of the release selected by `current`, when it can be read.
    pub active_version: Option<String>,
    /// Release name selected by `current`.
    pub active_release: Option<String>,
    /// Whether the active release has a valid `verified` marker.
    pub active_verified: bool,
    /// Whether the active release has a valid `confirmed` marker.
    pub active_confirmed: bool,
    /// Whether `current` had to be repaired.
    pub restored: bool,
}

/// Exclusive publication lock.
///
/// The lock is advisory and released by the operating system when the process
/// exits, including crashes. Waiting is not attempted: a concurrent agent must
/// not publish over an in-flight transaction.
#[derive(Debug)]
pub struct PublicationLock {
    file: File,
}

impl Drop for PublicationLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Publisher operations that require holding the exclusive publication lock.
///
/// The guard is a capability: external consumers cannot call the mutating
/// methods without obtaining it first.
#[derive(Debug)]
pub struct LockedPublisher<'a> {
    inner: &'a FilePublisher,
    _lock: PublicationLock,
}

impl LockedPublisher<'_> {
    /// Adds auditable rollback metadata to a staged candidate before activation.
    pub fn annotate_rollback(
        &self,
        pending: &PendingRelease,
        source_release: &str,
        source_version: &str,
        rolled_back_at: &str,
    ) -> PublishResult<()> {
        let manifest_path = pending.directory.join("manifest.json");
        let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
        manifest
            .as_object_mut()
            .ok_or_else(|| PublishError::Engine("manifest is not an object".to_owned()))?
            .remove("signature");
        manifest["rollback_from"] = serde_json::Value::String(source_release.to_owned());
        manifest["rollback_from_version"] = serde_json::Value::String(source_version.to_owned());
        manifest["rollback_at"] = serde_json::Value::String(rolled_back_at.to_owned());
        if let Some(key) = &self.inner.manifest_key {
            sign_manifest(&mut manifest, key);
        }
        if !persist_manifest(&pending.directory, &manifest) {
            return Err(PublishError::Engine(
                "cannot persist rollback metadata".to_owned(),
            ));
        }
        let verifier = self.inner.verifying_key();
        if !release_integrity_ok(
            &pending.directory,
            verifier.as_ref(),
            SequencePolicy::Optional,
        ) {
            return Err(PublishError::Engine(
                "annotated rollback failed integrity validation".to_owned(),
            ));
        }
        Ok(())
    }

    /// Writes an extra release file and protects it with the signed manifest.
    pub fn write_release_file(
        &self,
        pending: &PendingRelease,
        relative: &str,
        bytes: &[u8],
    ) -> PublishResult<()> {
        self.inner.write_release_file(pending, relative, bytes)
    }

    /// Creates the layout and repairs an interrupted publication.
    pub fn recover(&self) -> PublishResult<Recovery> {
        self.inner.recover()
    }

    /// Writes a complete candidate release.
    pub fn stage(&self, snapshot: &Snapshot) -> PublishResult<PendingRelease> {
        self.inner.stage(snapshot)
    }

    /// Discards a candidate that was never activated.
    pub fn discard(&self, pending: &PendingRelease) -> PublishResult<()> {
        self.inner.discard(pending)
    }

    /// Atomically points `current` at the candidate.
    pub fn activate(&self, pending: &PendingRelease) -> PublishResult<Activation> {
        self.inner.activate(pending)
    }

    /// Marks the release as verified by the engine.
    pub fn mark_verified(&self, activation: &Activation) -> PublishResult<()> {
        self.inner.mark_verified(activation)
    }

    /// Marks the release as accepted and prunes old releases.
    pub fn confirm(&self, activation: &Activation) -> PublishResult<()> {
        self.inner.confirm(activation)
    }

    /// Confirms the active release after a restart.
    pub fn confirm_active(&self, expected_version: &str) -> PublishResult<()> {
        self.inner.confirm_active(expected_version)
    }

    /// Restores the previous confirmed release.
    pub fn rollback(&self, activation: &Activation) -> PublishResult<bool> {
        self.inner.rollback(activation)
    }
}

/// Writes the snapshot as BIND-style zone files plus a JSON manifest.
#[derive(Debug, Clone)]
pub struct FilePublisher {
    root: PathBuf,
    primary_ns: String,
    admin_email: String,
    manifest_key: Option<SigningKey>,
    manifest_verifier: Option<VerifyingKey>,
    insecure_legacy_markers: bool,
    state_anchor: Option<PathBuf>,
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
            manifest_key: None,
            manifest_verifier: None,
            insecure_legacy_markers: false,
            state_anchor: None,
        }
    }

    /// Signs every manifest with an Ed25519 key kept outside the store.
    ///
    /// Once configured, recovery, rollback and pruning reject any release
    /// whose manifest signature is missing or invalid.
    #[must_use]
    pub fn with_manifest_signing_key(mut self, key: SigningKey) -> Self {
        self.manifest_verifier = Some(key.verifying_key());
        self.manifest_key = Some(key);
        self
    }

    /// Records the latest confirmed release in a file outside the store.
    ///
    /// The anchor makes a full or partial store restore detectable as long as
    /// the anchor itself is not restored with it.
    #[must_use]
    pub fn with_state_anchor(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_anchor = Some(path.into());
        self
    }

    /// Enables unsigned plaintext markers for tests and non-production use.
    ///
    /// This mode is deliberately opt-in: without it, a publisher with no key
    /// rejects marker reads and writes instead of trusting legacy text files.
    #[must_use]
    pub fn with_insecure_legacy_markers(mut self) -> Self {
        self.insecure_legacy_markers = true;
        self
    }

    /// Uses a signing key and an independent public trust anchor.
    #[must_use]
    pub fn with_manifest_keys(mut self, key: SigningKey, verifier: VerifyingKey) -> Self {
        self.manifest_key = Some(key);
        self.manifest_verifier = Some(verifier);
        self
    }

    fn verifying_key(&self) -> Option<VerifyingKey> {
        self.manifest_verifier
            .or_else(|| self.manifest_key.as_ref().map(SigningKey::verifying_key))
    }

    fn release_is_valid(&self, directory: &Path) -> bool {
        let verifier = self.verifying_key();
        release_integrity_ok(directory, verifier.as_ref(), SequencePolicy::Required)
    }

    fn release_is_valid_staged(&self, directory: &Path) -> bool {
        let verifier = self.verifying_key();
        release_integrity_ok(directory, verifier.as_ref(), SequencePolicy::Optional)
    }

    fn release_integrity_ok(&self, directory: &Path) -> bool {
        let verifier = self.verifying_key();
        release_integrity_ok(directory, verifier.as_ref(), SequencePolicy::Required)
    }

    /// Reads a verified and confirmed release snapshot for rollback.
    pub fn read_snapshot(&self, directory: &Path) -> PublishResult<Snapshot> {
        if directory.parent() != Some(self.root.join(RELEASES).as_path()) {
            return Err(PublishError::Engine(
                "snapshot source is outside the release store".to_owned(),
            ));
        }
        let Some(name) = directory.file_name().and_then(|name| name.to_str()) else {
            return Err(PublishError::Engine(
                "snapshot source has no valid release name".to_owned(),
            ));
        };
        if name.is_empty() || name == "." || name == ".." {
            return Err(PublishError::Engine(
                "snapshot source has no valid release name".to_owned(),
            ));
        }
        let metadata = fs::symlink_metadata(directory)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(PublishError::Engine(
                "snapshot source must be a real release directory".to_owned(),
            ));
        }
        if !self.release_is_valid(directory) {
            return Err(PublishError::Engine(
                "snapshot source failed integrity validation".to_owned(),
            ));
        }
        if !self.marker_matches(directory, VERIFIED) {
            return Err(PublishError::Engine(
                "snapshot source is not verified".to_owned(),
            ));
        }
        if !self.marker_matches(directory, CONFIRMED) {
            return Err(PublishError::Engine(
                "snapshot source is not confirmed".to_owned(),
            ));
        }
        let raw = fs::read(directory.join("snapshot.json"))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Confirmed state of the release currently selected by `current`.
    ///
    /// Returns `None` only for a genuine initial store with no markers and no
    /// anchor. A missing/corrupt current, an unconfirmed active release or an
    /// inconsistent anchor is an explicit error.
    pub fn confirmed_release_state(&self) -> PublishResult<Option<(String, u64)>> {
        let Some((name, directory)) = self.current_release()? else {
            if self.state_anchor.as_ref().is_some_and(|path| path.exists())
                || self.releases_have_markers()?
            {
                return Err(PublishError::Engine(
                    "current is missing but the store contains publication state".to_owned(),
                ));
            }
            return Ok(None);
        };
        if !directory.is_dir() {
            return Err(PublishError::Engine(
                "current points to a missing release".to_owned(),
            ));
        }
        let sequence = Self::release_sequence(&directory)?
            .ok_or_else(|| PublishError::Engine("current release has no sequence".to_owned()))?;
        if !self.release_is_valid(&directory) {
            return Err(PublishError::Engine(
                "current release failed integrity validation".to_owned(),
            ));
        }
        if !self.marker_matches(&directory, CONFIRMED) {
            return Err(PublishError::Engine(
                "current release is not confirmed".to_owned(),
            ));
        }
        if !self.marker_matches(&directory, VERIFIED) {
            return Err(PublishError::Engine(
                "current release is not verified".to_owned(),
            ));
        }
        if let Some(anchor) = self.read_state_anchor()?
            && (anchor.0 > sequence || (anchor.0 == sequence && anchor.1 != name))
        {
            return Err(PublishError::Engine(
                "current release is older than the external anchor".to_owned(),
            ));
        }
        Ok(Some((name, sequence)))
    }

    fn releases_have_markers(&self) -> PublishResult<bool> {
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            for marker in [VERIFIED, CONFIRMED, ROLLBACK] {
                if fs::symlink_metadata(path.join(marker)).is_ok() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn read_state_anchor(&self) -> PublishResult<Option<(u64, String)>> {
        let Some(path) = &self.state_anchor else {
            return Ok(None);
        };
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(PublishError::Io(error)),
        };
        let anchor: serde_json::Value = serde_json::from_slice(&raw)?;
        let sequence = anchor
            .get("sequence")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| PublishError::Engine("state anchor has no sequence".to_owned()))?;
        let name = anchor
            .get("release_name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| PublishError::Engine("state anchor has no release name".to_owned()))?
            .to_owned();
        Ok(Some((sequence, name)))
    }

    /// Root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Acquires the lock and returns the only handle with mutating methods.
    pub fn locked(&self) -> PublishResult<LockedPublisher<'_>> {
        Ok(LockedPublisher {
            inner: self,
            _lock: self.lock()?,
        })
    }

    /// Acquires the exclusive publication lock.
    ///
    /// Returns [`PublishError::Busy`] instead of waiting so two agents never
    /// interleave a stage/activate sequence.
    pub fn lock(&self) -> PublishResult<PublicationLock> {
        self.initialize()?;
        self.validate_store_permissions()?;
        let path = self.root.join(".publish.lock");
        let file = open_lock_file(&path)?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(PublicationLock { file }),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Err(PublishError::Busy),
            Err(error) => Err(PublishError::Io(error)),
        }
    }

    /// Creates the directory layout and repairs an interrupted publication.
    fn recover(&self) -> PublishResult<Recovery> {
        self.initialize()?;
        let current = self.current_release();
        let mut restored = false;
        let active = match current {
            // Never downgrade an existing release just because it has no
            // confirmation marker: BIND may already be serving it. The agent
            // reconciles the engine explicitly on the next cycle. A corrupt
            // release, however, must never remain selected.
            Ok(Some(release)) if release.1.is_dir() && self.release_is_valid(&release.1) => {
                Some(release)
            }
            Ok(Some(release)) if release.1.is_dir() => {
                tracing::warn!(
                    release = %release.0,
                    "active release failed integrity validation; selecting a confirmed release"
                );
                self.clear_current()?;
                restored = true;
                if let Some(newest) = self.newest_confirmed()? {
                    self.set_current(&newest.0)?;
                    Some(newest)
                } else {
                    None
                }
            }
            Err(error) if matches!(error, PublishError::Io(_)) => return Err(error),
            Ok(_) | Err(_) => {
                self.clear_current()?;
                restored = true;
                if let Some(newest) = self.newest_confirmed()? {
                    self.set_current(&newest.0)?;
                    Some(newest)
                } else {
                    None
                }
            }
        };
        let mut active = active;
        if let Some((_, directory)) = &active
            && let Some(sequence) = Self::release_sequence(directory)?
            && let Some((_, _, maximum, _)) =
                self.confirmed_releases()?
                    .into_iter()
                    .max_by(|left, right| {
                        left.2
                            .cmp(&right.2)
                            .then_with(|| left.3.cmp(&right.3))
                            .then_with(|| left.0.cmp(&right.0))
                    })
            && maximum > sequence
            && !self.marker_matches(directory, ROLLBACK)
        {
            tracing::warn!(
                release = %directory.display(),
                sequence,
                maximum,
                "current points to a replayed older release; restoring the newest confirmed release"
            );
            if let Some((name, newest)) = self.newest_confirmed()? {
                self.set_current(&name)?;
                active = Some((name, newest));
                restored = true;
            }
        }
        self.check_state_anchor()?;
        let active_name = active.as_ref().map(|(name, _)| name.clone());
        if active_name.is_some()
            && let Err(error) = self.prune(active_name.as_deref(), None)
        {
            tracing::warn!(error = %error, "cannot prune releases during recovery");
        }
        // With no recoverable active release, keep candidates: one of them may
        // be the release the engine is still serving. A later publication will
        // prune them safely.
        let active_version = active
            .as_ref()
            .and_then(|(_, directory)| read_manifest_version(directory).ok());
        let active_integrity = active
            .as_ref()
            .is_some_and(|(_, directory)| self.release_integrity_ok(directory));
        let active_verified = active_integrity
            && active
                .as_ref()
                .is_some_and(|(_, directory)| self.marker_matches(directory, VERIFIED));
        let active_confirmed = active_integrity
            && active
                .as_ref()
                .is_some_and(|(_, directory)| self.marker_matches(directory, CONFIRMED));
        if active_confirmed
            && let (Some((_, directory)), Some(version)) = (&active, &active_version)
        {
            self.write_state_anchor(directory, version)?;
        }
        Ok(Recovery {
            active_version,
            active_release: active_name,
            active_verified,
            active_confirmed,
            restored,
        })
    }

    /// Version selected by the `current` symlink.
    pub fn active_version(&self) -> PublishResult<Option<String>> {
        let Some((_, directory)) = self.current_release()? else {
            return Ok(None);
        };
        Ok(Some(read_manifest_version(&directory)?))
    }

    /// Writes a complete candidate release without making it active.
    fn stage(&self, snapshot: &Snapshot) -> PublishResult<PendingRelease> {
        self.initialize()?;
        validate_snapshot(snapshot)?;
        let release_name = release_name(&snapshot.version);
        let directory = self.root.join(RELEASES).join(&release_name);
        fs::create_dir(&directory)?;
        set_directory_mode(&directory)?;
        sync_directory(&self.root.join(RELEASES))?;
        let result = self.stage_inner(snapshot, &directory);
        match result {
            Ok((zones, records)) => Ok(PendingRelease {
                release_name,
                directory,
                version: snapshot.version.clone(),
                zones,
                records,
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&directory);
                Err(error)
            }
        }
    }

    fn stage_inner(&self, snapshot: &Snapshot, directory: &Path) -> PublishResult<(usize, usize)> {
        let zones_dir = directory.join("zones");
        fs::create_dir(&zones_dir)?;
        set_directory_mode(&zones_dir)?;

        let mut record_count = 0;
        let mut files = BTreeMap::new();
        for zone in &snapshot.zones {
            let relative = format!("zones/{}.zone", zone.name);
            let body = self.render(zone);
            write_new_file(
                &zones_dir.join(format!("{}.zone", zone.name)),
                body.as_bytes(),
            )?;
            files.insert(relative, sha256_hex(body.as_bytes()));
            record_count += zone.records.len();
        }
        sync_directory(&zones_dir)?;

        let snapshot_bytes = serde_json::to_vec(snapshot)?;
        write_new_file(&directory.join("snapshot.json"), &snapshot_bytes)?;
        files.insert("snapshot.json".to_owned(), sha256_hex(&snapshot_bytes));
        let zone_serials: BTreeMap<&str, u32> = snapshot
            .zones
            .iter()
            .map(|zone| (zone.name.as_str(), zone.soa_serial))
            .collect();
        let mut manifest = serde_json::json!({
            "version": snapshot.version,
            "generated_at": snapshot.generated_at,
            "engine": self.engine(),
            "zones": snapshot.zones.iter().map(|zone| zone.name.clone()).collect::<Vec<_>>(),
            "zone_serials": zone_serials,
            "files": files,
            "records": record_count,
        });
        if let Some(key) = &self.manifest_key {
            sign_manifest(&mut manifest, key);
        }
        write_new_file(
            &directory.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)?.as_slice(),
        )?;
        sync_directory(directory)?;
        Ok((snapshot.zones.len(), record_count))
    }

    /// Writes an extra release file and protects it with the signed manifest.
    ///
    /// Engines use this for files rendered after [`Self::stage`], such as
    /// `named.conf`. The file must live directly in the staged release and use
    /// a path relative to it.
    fn write_release_file(
        &self,
        pending: &PendingRelease,
        relative: &str,
        bytes: &[u8],
    ) -> PublishResult<()> {
        let reserved = matches!(
            relative,
            "manifest.json" | CURRENT | SEQUENCE | VERIFIED | CONFIRMED | ROLLBACK
        );
        if !safe_relative_path(relative)
            || relative.starts_with('.')
            || relative.contains('/')
            || reserved
        {
            return Err(PublishError::Engine(format!(
                "unsafe release file path {relative:?}"
            )));
        }
        if pending.directory.parent() != Some(self.root.join(RELEASES).as_path())
            || !pending.directory.is_dir()
        {
            return Err(PublishError::Engine(
                "release file target is not a staged publication".to_owned(),
            ));
        }
        write_new_file(&pending.directory.join(relative), bytes)?;
        register_file_hash(
            &pending.directory,
            relative,
            bytes,
            self.manifest_key.as_ref(),
        )?;
        sync_directory(&pending.directory)
    }

    /// Discards a candidate that was never activated.
    fn discard(&self, pending: &PendingRelease) -> PublishResult<()> {
        if pending.directory.parent() != Some(self.root.join(RELEASES).as_path()) {
            return Err(PublishError::Engine(
                "refusing to discard a directory outside the release store".to_owned(),
            ));
        }
        if self
            .current_release()?
            .is_some_and(|(_, directory)| directory == pending.directory)
        {
            return Err(PublishError::Engine(
                "refusing to discard the release referenced by current".to_owned(),
            ));
        }
        match fs::remove_dir_all(&pending.directory) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(PublishError::Io(error)),
        }
    }

    /// Atomically points `current` at the candidate release.
    ///
    /// The previous release is preserved so [`Self::rollback`] can restore it
    /// until [`Self::confirm`] succeeds.
    fn activate(&self, pending: &PendingRelease) -> PublishResult<Activation> {
        if pending.directory.parent() != Some(self.root.join(RELEASES).as_path())
            || !pending.directory.is_dir()
        {
            return Err(PublishError::Engine(
                "release directory is not a staged publication".to_owned(),
            ));
        }
        if !self.release_is_valid_staged(&pending.directory) {
            return Err(PublishError::Engine(
                "staged release failed integrity validation".to_owned(),
            ));
        }
        let sequence = self.next_sequence()?;
        // Only a confirmed release is a valid rollback target. If the current
        // pointer is an unconfirmed candidate, fall back to the newest confirmed
        // release instead of losing the rollback path.
        let current = self.current_release()?;
        let previous = match current {
            Some((name, directory))
                if directory.is_dir()
                    && self.marker_matches(&directory, CONFIRMED)
                    && self.release_is_valid(&directory) =>
            {
                Some((name, directory))
            }
            current => self
                .newest_confirmed()?
                .filter(|(name, _)| current.as_ref().is_none_or(|(current, _)| current != name)),
        };
        Self::write_sequence(&pending.directory, sequence, self.manifest_key.as_ref())?;
        self.set_current(&pending.release_name)?;
        Ok(Activation {
            release_name: pending.release_name.clone(),
            directory: pending.directory.clone(),
            previous,
            version: pending.version.clone(),
        })
    }

    /// Marks the release as verified by the engine.
    fn mark_verified(&self, activation: &Activation) -> PublishResult<()> {
        if self.current_release()?.as_ref().map(|(name, _)| name) != Some(&activation.release_name)
        {
            return Err(PublishError::Engine(
                "activation no longer matches the current release".to_owned(),
            ));
        }
        let manifest_version = read_manifest_version(&activation.directory)?;
        if manifest_version != activation.version
            || !self.release_integrity_ok(&activation.directory)
            || !manifest_has_file(&activation.directory, "named.conf")
        {
            return Err(PublishError::Engine(
                "release files do not match the manifest hashes".to_owned(),
            ));
        }
        if !self.marker_matches(&activation.directory, VERIFIED)
            && marker_version(&activation.directory, VERIFIED).is_some()
        {
            return Err(PublishError::Engine(
                "existing verified marker is invalid; refusing to overwrite".to_owned(),
            ));
        }
        self.write_marker(&activation.directory, VERIFIED, &activation.version)
    }

    /// Marks the release as accepted and prunes old releases.
    ///
    /// Confirming is idempotent: an existing marker with the same version is
    /// valid. A marker with a different version is corruption and fails closed.
    fn confirm(&self, activation: &Activation) -> PublishResult<()> {
        if self.current_release()?.as_ref().map(|(name, _)| name) != Some(&activation.release_name)
        {
            return Err(PublishError::Engine(
                "activation no longer matches the current release".to_owned(),
            ));
        }
        let manifest_version = read_manifest_version(&activation.directory)?;
        if manifest_version != activation.version {
            return Err(PublishError::Engine(format!(
                "release manifest version is {manifest_version:?}, expected {:?}",
                activation.version
            )));
        }
        if !self.release_is_valid(&activation.directory) {
            return Err(PublishError::Engine(
                "release files do not match the manifest hashes".to_owned(),
            ));
        }
        if manifest_has_file(&activation.directory, "named.conf")
            && !self.marker_matches(&activation.directory, VERIFIED)
        {
            return Err(PublishError::Engine(
                "BIND release must be verified before confirmation".to_owned(),
            ));
        }
        if !self.marker_matches(&activation.directory, CONFIRMED)
            && marker_version(&activation.directory, CONFIRMED).is_some()
        {
            return Err(PublishError::Engine(
                "existing confirmed marker is invalid; refusing to overwrite".to_owned(),
            ));
        }
        self.clear_rollback_markers()?;
        self.write_marker(&activation.directory, CONFIRMED, &activation.version)?;
        self.write_state_anchor(&activation.directory, &activation.version)?;
        if let Err(error) = self.prune(
            Some(&activation.release_name),
            activation.previous.as_ref().map(|(name, _)| name.as_str()),
        ) {
            // The confirmation marker is already durable. Old releases left
            // behind are harmless and can be pruned by a later recovery.
            tracing::warn!(
                error = %error,
                release = %activation.release_name,
                "cannot prune old releases after confirmation"
            );
        }
        Ok(())
    }

    /// Confirms the active release after a restart when its version matches.
    ///
    /// This lets the agent finish a publication that was verified but not
    /// confirmed, without reloading BIND again.
    fn confirm_active(&self, expected_version: &str) -> PublishResult<()> {
        let Some((name, directory)) = self.current_release()? else {
            return Err(PublishError::Engine(
                "there is no active release".to_owned(),
            ));
        };
        if !directory.is_dir() {
            return Err(PublishError::Engine("active release is missing".to_owned()));
        }
        let version = read_manifest_version(&directory)?;
        if version != expected_version {
            return Err(PublishError::Engine(format!(
                "active release version is {version:?}, expected {expected_version:?}"
            )));
        }
        if !self.marker_matches(&directory, VERIFIED) {
            return Err(PublishError::Engine(
                "active release has not been verified".to_owned(),
            ));
        }
        let previous = self
            .newest_confirmed()?
            .filter(|(previous, _)| previous != &name);
        let activation = Activation {
            release_name: name,
            directory,
            previous,
            version,
        };
        self.confirm(&activation)
    }

    #[cfg(unix)]
    fn validate_store_permissions(&self) -> PublishResult<()> {
        use std::os::unix::fs::MetadataExt as _;
        let euid = rustix::process::geteuid().as_raw();
        for path in [&self.root, &self.root.join(RELEASES)] {
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(PublishError::Engine(format!(
                    "{} must be a real directory",
                    path.display()
                )));
            }
            if metadata.uid() != euid {
                return Err(PublishError::Engine(format!(
                    "{} must be owned by the agent uid {euid}",
                    path.display()
                )));
            }
            if metadata.mode() & 0o022 != 0 {
                return Err(PublishError::Engine(format!(
                    "{} must not be group or world writable",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn validate_store_permissions(&self) -> PublishResult<()> {
        Ok(())
    }

    fn write_state_anchor(&self, directory: &Path, version: &str) -> PublishResult<()> {
        let Some(path) = &self.state_anchor else {
            return Ok(());
        };
        if path.starts_with(&self.root) {
            return Err(PublishError::Engine(
                "state anchor must live outside the publication store".to_owned(),
            ));
        }
        let sequence = Self::release_sequence(directory)?
            .ok_or_else(|| PublishError::Engine("confirmed release has no sequence".to_owned()))?;
        let release = directory
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| PublishError::Engine("confirmed release has no name".to_owned()))?;
        let anchor = serde_json::json!({
            "format_version": 1,
            "sequence": sequence,
            "release_name": release,
            "release_version": version,
        });
        let parent = path.parent().ok_or_else(|| {
            PublishError::Engine("state anchor has no parent directory".to_owned())
        })?;
        fs::create_dir_all(parent)?;
        let temporary = path.with_extension(format!("tmp-{}", Uuid::now_v7().simple()));
        write_new_file(&temporary, serde_json::to_vec(&anchor)?.as_slice())?;
        if let Err(error) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(PublishError::Io(error));
        }
        if let Some(parent) = path.parent() {
            sync_directory(parent)?;
        }
        Ok(())
    }

    fn check_state_anchor(&self) -> PublishResult<()> {
        let Some(path) = &self.state_anchor else {
            return Ok(());
        };
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(PublishError::Io(error)),
        };
        let anchor: serde_json::Value = serde_json::from_slice(&raw)?;
        let sequence = anchor
            .get("sequence")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| PublishError::Engine("state anchor has no sequence".to_owned()))?;
        let name = anchor
            .get("release_name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| PublishError::Engine("state anchor has no release name".to_owned()))?;
        let confirmed = self.confirmed_releases()?;
        if !confirmed.iter().any(|(release, _, _, _)| release == name)
            || confirmed
                .iter()
                .map(|(_, _, existing, _)| *existing)
                .max()
                .unwrap_or(0)
                < sequence
        {
            return Err(PublishError::Engine(format!(
                "publication store is older than the external anchor ({name}, sequence {sequence})"
            )));
        }
        Ok(())
    }

    fn marker_matches(&self, directory: &Path, name: &str) -> bool {
        let Some(verifier) = self.verifying_key() else {
            return self.insecure_legacy_markers && legacy_marker_matches(directory, name);
        };
        let Ok(manifest) = fs::read(directory.join("manifest.json")) else {
            return false;
        };
        let manifest_hash = sha256_hex(&manifest);
        let Ok(version) = read_manifest_version(directory) else {
            return false;
        };
        signed_marker_matches(directory, name, &version, &manifest_hash, &verifier)
    }

    fn clear_rollback_markers(&self) -> PublishResult<()> {
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            let marker = path.join(ROLLBACK);
            match fs::remove_file(&marker) {
                Ok(()) => sync_directory(&path)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(PublishError::Io(error)),
            }
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_string_lossy().starts_with(".rollback-") {
                    fs::remove_file(entry.path())?;
                }
            }
            sync_directory(&path)?;
        }
        sync_directory(&self.root.join(RELEASES))
    }

    fn write_marker(&self, directory: &Path, name: &str, version: &str) -> PublishResult<()> {
        if self.marker_matches(directory, name) {
            return Ok(());
        }
        let Some(_key) = &self.manifest_key else {
            if !self.insecure_legacy_markers {
                return Err(PublishError::Engine(
                    "unsigned markers are disabled; configure a manifest key".to_owned(),
                ));
            }
            let temporary = directory.join(format!(".{name}-{}", Uuid::now_v7().simple()));
            write_new_file(&temporary, version.as_bytes())?;
            match fs::rename(&temporary, directory.join(name)) {
                Ok(()) => {}
                Err(error) => {
                    let _ = fs::remove_file(&temporary);
                    return Err(PublishError::Io(error));
                }
            }
            return sync_directory(directory);
        };
        let prepared = self.prepare_marker(directory, name, version)?;
        self.commit_marker(directory, name, version, &prepared)
    }

    fn prepare_marker(
        &self,
        directory: &Path,
        name: &str,
        version: &str,
    ) -> PublishResult<PreparedMarker> {
        let raw = fs::read(directory.join("manifest.json"))?;
        let manifest: serde_json::Value = serde_json::from_slice(&raw)?;
        if manifest.get("version").and_then(serde_json::Value::as_str) != Some(version) {
            return Err(PublishError::Engine(
                "manifest version changed before writing the marker".to_owned(),
            ));
        }
        let Some(verifier) = self.verifying_key() else {
            return Err(PublishError::Engine(
                "manifest verifier disappeared before writing the marker".to_owned(),
            ));
        };
        if !manifest_signature_ok(&manifest, &verifier) || !self.release_integrity_ok(directory) {
            return Err(PublishError::Engine(
                "manifest is not trusted before writing the marker".to_owned(),
            ));
        }
        self.commit_marker_guard(directory, name, version, &raw, &verifier)
    }

    fn commit_marker_guard(
        &self,
        directory: &Path,
        name: &str,
        version: &str,
        raw: &[u8],
        verifier: &VerifyingKey,
    ) -> PublishResult<PreparedMarker> {
        let current = fs::read(directory.join("manifest.json"))?;
        if current != raw {
            return Err(PublishError::Engine(
                "manifest changed while preparing the marker".to_owned(),
            ));
        }
        let manifest: serde_json::Value = serde_json::from_slice(raw)?;
        if manifest.get("version").and_then(serde_json::Value::as_str) != Some(version) {
            return Err(PublishError::Engine(
                "manifest version changed while preparing the marker".to_owned(),
            ));
        }
        let manifest_hash = sha256_hex(raw);
        let marker = build_signed_marker(
            name,
            version,
            &manifest_hash,
            self.manifest_key.as_ref().expect("key checked"),
        )?;
        let _ = verifier;
        Ok(PreparedMarker {
            marker,
            manifest_hash,
        })
    }

    fn commit_marker(
        &self,
        directory: &Path,
        name: &str,
        version: &str,
        prepared: &PreparedMarker,
    ) -> PublishResult<()> {
        let verifier = self.verifying_key().ok_or_else(|| {
            PublishError::Engine(
                "manifest verifier disappeared while writing the marker".to_owned(),
            )
        })?;
        let raw = fs::read(directory.join("manifest.json"))?;
        if sha256_hex(&raw) != prepared.manifest_hash {
            return Err(PublishError::Engine(
                "manifest changed before committing the marker".to_owned(),
            ));
        }
        let manifest: serde_json::Value = serde_json::from_slice(&raw)?;
        if manifest.get("version").and_then(serde_json::Value::as_str) != Some(version)
            || !manifest_signature_ok(&manifest, &verifier)
            || !self.release_integrity_ok(directory)
        {
            return Err(PublishError::Engine(
                "manifest is not trusted before committing the marker".to_owned(),
            ));
        }
        write_signed_marker(directory, name, &prepared.marker)?;
        let after = fs::read(directory.join("manifest.json"))?;
        let after_manifest: serde_json::Value = serde_json::from_slice(&after)?;
        if sha256_hex(&after) != prepared.manifest_hash
            || after_manifest
                .get("version")
                .and_then(serde_json::Value::as_str)
                != Some(version)
            || !manifest_signature_ok(&after_manifest, &verifier)
            || !self.release_integrity_ok(directory)
            || !signed_marker_matches(directory, name, version, &prepared.manifest_hash, &verifier)
        {
            let _ = fs::remove_file(directory.join(name));
            return Err(PublishError::Engine(
                "manifest changed while committing the marker".to_owned(),
            ));
        }
        Ok(())
    }

    /// Restores the release that was active before [`Self::activate`].
    ///
    /// Returns `true` when a previous release was restored and `false` when this
    /// was the first publication, in which case the validated release is left in
    /// place because there is nothing safer to return to.
    fn rollback(&self, activation: &Activation) -> PublishResult<bool> {
        if self.current_release()?.as_ref().map(|(name, _)| name) != Some(&activation.release_name)
        {
            return Err(PublishError::Engine(
                "activation no longer matches the current release".to_owned(),
            ));
        }
        let Some((name, directory)) = &activation.previous else {
            return Ok(false);
        };
        if !directory.is_dir() {
            return Err(PublishError::Engine(format!(
                "previous release {name:?} is no longer available"
            )));
        }
        if !self.marker_matches(directory, CONFIRMED) || !self.release_is_valid(directory) {
            return Err(PublishError::Engine(format!(
                "previous release {name:?} is corrupt and cannot be restored"
            )));
        }
        let version = read_manifest_version(directory)?;
        self.write_marker(directory, ROLLBACK, &version)?;
        if let Err(error) = self.set_current(name) {
            let _ = fs::remove_file(directory.join(ROLLBACK));
            return Err(error);
        }
        Ok(true)
    }

    fn initialize(&self) -> PublishResult<()> {
        ensure_directory(&self.root)?;
        ensure_directory(&self.root.join(RELEASES))
    }

    fn current_release(&self) -> PublishResult<Option<(String, PathBuf)>> {
        let link = self.root.join(CURRENT);
        let target = match fs::read_link(&link) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(PublishError::Io(error)),
        };
        let Some(name) = release_from_target(&target) else {
            return Err(PublishError::Engine(format!(
                "current symlink points outside the release store: {}",
                target.display()
            )));
        };
        let directory = self.root.join(RELEASES).join(&name);
        Ok(Some((name, directory)))
    }

    fn set_current(&self, name: &str) -> PublishResult<()> {
        let temporary = self
            .root
            .join(format!(".current-{}", Uuid::now_v7().simple()));
        let target = Path::new(RELEASES).join(name);
        std::os::unix::fs::symlink(&target, &temporary)?;
        match fs::rename(&temporary, self.root.join(CURRENT)) {
            Ok(()) => {}
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                return Err(PublishError::Io(error));
            }
        }
        sync_directory(&self.root)?;
        Ok(())
    }

    fn clear_current(&self) -> PublishResult<()> {
        let link = self.root.join(CURRENT);
        match fs::symlink_metadata(&link) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                fs::remove_file(&link)?;
                sync_directory(&self.root)?;
                Ok(())
            }
            Ok(_) => {
                let backup = self
                    .root
                    .join(format!("current.invalid-{}", Uuid::now_v7().simple()));
                fs::rename(&link, &backup)?;
                sync_directory(&self.root)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(PublishError::Io(error)),
        }
    }

    fn newest_confirmed(&self) -> PublishResult<Option<(String, PathBuf)>> {
        let releases = self.confirmed_releases()?;
        // Tie-break by name so recovery is deterministic even when the
        // filesystem reports the same mtime for several releases.
        Ok(releases
            .into_iter()
            .max_by(|left, right| {
                left.2
                    .cmp(&right.2)
                    .then_with(|| left.3.cmp(&right.3))
                    .then_with(|| left.0.cmp(&right.0))
            })
            .map(|(name, directory, _, _)| (name, directory)))
    }

    fn next_sequence(&self) -> PublishResult<u64> {
        let path = self.root.join(SEQUENCE_FILE);
        let root_sequence = match fs::read_to_string(&path) {
            Ok(value) => value
                .trim()
                .parse::<u64>()
                .map_err(|_| PublishError::Engine("activation sequence is corrupt".to_owned()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(PublishError::Io(error)),
        };
        // The root counter can be lost or rolled back. Never issue a sequence
        // lower than one already present in a release.
        let mut current = root_sequence;
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let release = entry.path();
            let metadata = fs::symlink_metadata(&release)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                // Not a release: it cannot carry a sequence. Ignoring it is
                // safe and avoids blocking publication on editor leftovers.
                continue;
            }
            if let Some(sequence) = Self::release_sequence(&release)? {
                current = current.max(sequence);
            }
        }
        let next = current
            .checked_add(1)
            .ok_or_else(|| PublishError::Engine("activation sequence overflow".to_owned()))?;
        self.write_root_file(SEQUENCE_FILE, next.to_string().as_bytes())?;
        Ok(next)
    }

    fn write_root_file(&self, name: &str, bytes: &[u8]) -> PublishResult<()> {
        let temporary = self
            .root
            .join(format!(".{name}-{}", Uuid::now_v7().simple()));
        write_new_file(&temporary, bytes)?;
        if let Err(error) = fs::rename(&temporary, self.root.join(name)) {
            let _ = fs::remove_file(&temporary);
            return Err(PublishError::Io(error));
        }
        sync_directory(&self.root)
    }

    fn write_sequence(
        directory: &Path,
        sequence: u64,
        key: Option<&SigningKey>,
    ) -> PublishResult<()> {
        let bytes = sequence.to_string();
        let temporary = directory.join(format!(".{SEQUENCE}-{}", Uuid::now_v7().simple()));
        write_new_file(&temporary, bytes.as_bytes())?;
        if let Err(error) = fs::rename(&temporary, directory.join(SEQUENCE)) {
            let _ = fs::remove_file(&temporary);
            return Err(PublishError::Io(error));
        }
        register_file_hash(directory, SEQUENCE, bytes.as_bytes(), key)?;
        sync_directory(directory)
    }

    fn release_sequence(directory: &Path) -> PublishResult<Option<u64>> {
        let path = directory.join(SEQUENCE);
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(PublishError::Engine(format!(
                    "{} must be a regular file",
                    path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(PublishError::Io(error)),
        }
        let value = fs::read_to_string(&path)?;
        value
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| PublishError::Engine("release sequence is corrupt".to_owned()))
    }

    fn confirmed_releases(
        &self,
    ) -> PublishResult<Vec<(String, PathBuf, u64, std::time::SystemTime)>> {
        let mut releases = Vec::new();
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_dir() || !self.marker_matches(&path, CONFIRMED) {
                continue;
            }
            if !self.release_is_valid(&path) {
                tracing::warn!(release = %path.display(), "ignoring corrupt confirmed release");
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
            let sequence = Self::release_sequence(&path)?.ok_or_else(|| {
                PublishError::Engine(format!(
                    "confirmed release {} has no sequence",
                    path.display()
                ))
            })?;
            releases.push((name.to_owned(), path, sequence, modified));
        }
        Ok(releases)
    }

    fn releases_with_marker(
        &self,
        marker: &str,
    ) -> PublishResult<Vec<(String, u64, std::time::SystemTime)>> {
        let mut releases = Vec::new();
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_dir()
                || !self.marker_matches(&path, marker)
                || !self.release_integrity_ok(&path)
            {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let sequence = Self::release_sequence(&path)?.ok_or_else(|| {
                PublishError::Engine(format!(
                    "release {} with the {marker} marker has no sequence",
                    path.display()
                ))
            })?;
            let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
            releases.push((name.to_owned(), sequence, modified));
        }
        Ok(releases)
    }

    fn prune(&self, active: Option<&str>, previous: Option<&str>) -> PublishResult<()> {
        let mut keep = BTreeSet::new();
        if let Some(active) = active {
            keep.insert(active.to_owned());
        }
        if let Some(previous) = previous {
            keep.insert(previous.to_owned());
        }
        let mut confirmed = self.confirmed_releases()?;
        confirmed.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| right.3.cmp(&left.3)));
        for (name, _, _, _) in confirmed.into_iter().take(RETAINED) {
            keep.insert(name);
        }
        // A verified release may be what BIND is serving even if confirmation
        // was interrupted. Preserve a bounded number of them for diagnosis and
        // for the next reconciliation.
        let mut verified = self.releases_with_marker(VERIFIED)?;
        verified.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.2.cmp(&left.2)));
        for (name, _, _) in verified.into_iter().take(RETAINED) {
            keep.insert(name);
        }
        let mut legacy = Vec::new();
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if keep.contains(name) || !manifest_is_unsigned_legacy(&path) {
                continue;
            }
            let sequence = Self::release_sequence(&path)?.unwrap_or(0);
            let modified = fs::symlink_metadata(&path)
                .and_then(|metadata| metadata.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            legacy.push((name.to_owned(), sequence, modified));
        }
        legacy.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.2.cmp(&left.2)));
        for (name, _, _) in legacy.into_iter().take(RETAINED) {
            keep.insert(name);
        }
        for entry in fs::read_dir(self.root.join(RELEASES))? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if keep.contains(name) {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
        sync_directory(&self.root.join(RELEASES))?;
        Ok(())
    }

    fn render(&self, zone: &SnapshotZone) -> String {
        let mut out = String::new();
        writeln!(&mut out, "$TTL {}", zone.default_ttl).expect("write to string");
        writeln!(
            &mut out,
            "@ IN SOA {} {} (\n  {} 3600 600 86400 300\n)",
            self.primary_ns, self.admin_email, zone.soa_serial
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
        let _lock = self.lock()?;
        self.recover()?;
        let pending = self.stage(snapshot)?;
        let activation = match self.activate(&pending) {
            Ok(activation) => activation,
            Err(error) => {
                let _ = self.discard(&pending);
                return Err(error);
            }
        };
        if let Err(error) = self.confirm(&activation) {
            if let Err(rollback) = self.rollback(&activation) {
                tracing::warn!(error = %rollback, "cannot roll back after confirmation failure");
            }
            return Err(error);
        }
        Ok(ApplyReport {
            version: snapshot.version.clone(),
            zones: pending.zones,
            records: pending.records,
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

fn validate_snapshot(snapshot: &Snapshot) -> PublishResult<()> {
    for zone in &snapshot.zones {
        if zone.name.is_empty()
            || zone.name == "."
            || zone.name == ".."
            || !zone.name.is_ascii()
            || zone.name.chars().any(|character| {
                character.is_control()
                    || character.is_whitespace()
                    || matches!(
                        character,
                        '/' | '\\' | '\0' | '"' | ';' | '{' | '}' | '$' | '(' | ')'
                    )
            })
            || zone.name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
        {
            return Err(PublishError::Engine(format!(
                "unsafe zone name {:?}",
                zone.name
            )));
        }
    }

    let mut owners: BTreeMap<String, &SnapshotZone> = BTreeMap::new();
    for zone in &snapshot.zones {
        if owners
            .insert(zone.name.to_ascii_lowercase(), zone)
            .is_some()
        {
            // Do not include organization ids or slugs here: callers may
            // forward the message to a tenant-facing error channel.
            return Err(PublishError::Engine(format!(
                "duplicate zone name {:?} across organizations; a DNS engine cannot serve two zones with the same name",
                zone.name
            )));
        }
    }

    // Delegation inside one organization is legitimate. Across tenants an
    // ancestor/descendant pair would let one tenant become authoritative for
    // names that belong to another, so the whole snapshot fails closed.
    // Identity is the stable organization id; the slug is presentation only.
    let zones = &snapshot.zones;
    for (index, left) in zones.iter().enumerate() {
        for right in &zones[index + 1..] {
            if left.organization_id == right.organization_id {
                continue;
            }
            if is_subdomain(&left.name, &right.name) || is_subdomain(&right.name, &left.name) {
                // Organization identity stays out of the message on purpose;
                // the agent logs it locally and the API receives a generic text.
                return Err(PublishError::Engine(format!(
                    "overlapping zone names {:?} and {:?} across organizations; one tenant would shadow the other",
                    left.name, right.name
                )));
            }
        }
    }

    let capabilities = FilePublisher::new("", "", "").capabilities();
    for zone in &snapshot.zones {
        for record in &zone.records {
            if !capabilities.supports(record.record_type) {
                return Err(PublishError::Unsupported(record.record_type));
            }
        }
    }
    Ok(())
}

fn release_name(version: &str) -> String {
    let mut safe: String = version
        .chars()
        .take(48)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        safe.push_str("snapshot");
    }
    format!("{safe}-{}", Uuid::now_v7().simple())
}

fn release_from_target(target: &Path) -> Option<String> {
    if target.is_absolute() {
        return None;
    }
    let mut components = target.components();
    let first = components.next()?;
    let name = components.next()?;
    if components.next().is_some() {
        return None;
    }
    if first != Component::Normal(Path::new(RELEASES).as_os_str()) {
        return None;
    }
    let Component::Normal(name) = name else {
        return None;
    };
    let name = name.to_str()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(name.to_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
fn release_is_valid(
    directory: &Path,
    verifier: Option<&VerifyingKey>,
    sequence: SequencePolicy,
) -> bool {
    release_integrity_ok(directory, verifier, sequence)
}

/// Result of an explicit legacy manifest migration.
#[derive(Debug, Clone, Serialize)]
pub struct MigrationReport {
    /// Whether this call wrote the signature, or found it already migrated.
    pub migrated: bool,
    /// Sequence recorded in the release.
    pub sequence: u64,
}

/// Signs a legacy release only when its manifest matches a trusted digest.
#[allow(clippy::too_many_lines)]
///
/// The digest must come from outside the publication store (a backup, an
/// audit trail or the server operator). Without it there is no way to
/// distinguish an authentic legacy manifest from one rewritten together with
/// its zone files. The function is idempotent: an already valid signature is
/// reported without changes.
pub fn migrate_legacy_manifest(
    directory: &Path,
    key: &SigningKey,
    expected_sha256: &str,
    sequence: Option<u64>,
    migrated_at: &str,
) -> PublishResult<MigrationReport> {
    let releases = directory
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == RELEASES))
        .ok_or_else(|| {
            PublishError::Engine("legacy release must live under a releases directory".to_owned())
        })?;
    let root = releases
        .parent()
        .ok_or_else(|| PublishError::Engine("legacy release has no publication root".to_owned()))?;
    let publisher = FilePublisher::new(root, "", "").with_manifest_signing_key(key.clone());
    let _lock = publisher.lock()?;
    migrate_legacy_manifest_locked(root, directory, key, expected_sha256, sequence, migrated_at)
}

#[allow(clippy::too_many_lines)]
fn migrate_legacy_manifest_locked(
    root: &Path,
    directory: &Path,
    key: &SigningKey,
    expected_sha256: &str,
    sequence: Option<u64>,
    migrated_at: &str,
) -> PublishResult<MigrationReport> {
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PublishError::Engine(
            "legacy migration target must be a real directory".to_owned(),
        ));
    }
    let manifest_path = directory.join("manifest.json");
    let manifest_metadata = fs::symlink_metadata(&manifest_path)?;
    if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
        return Err(PublishError::Engine(
            "legacy manifest must be a regular file".to_owned(),
        ));
    }
    let raw = fs::read(&manifest_path)?;
    let mut manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    if manifest.as_object().is_none() {
        return Err(PublishError::Engine(
            "legacy manifest must be a JSON object".to_owned(),
        ));
    }
    let verifier = key.verifying_key();
    if manifest.get("signature").is_some() {
        if !manifest_signature_ok(&manifest, &verifier) {
            return Err(PublishError::Engine(
                "existing manifest signature is invalid for this key".to_owned(),
            ));
        }
        if !release_integrity_ok(directory, Some(&verifier), SequencePolicy::Required) {
            return Err(PublishError::Engine(
                "signed release no longer matches its manifest".to_owned(),
            ));
        }
        let sequence = FilePublisher::release_sequence(directory)?.ok_or_else(|| {
            PublishError::Engine("signed manifest has no sequence file".to_owned())
        })?;
        return Ok(MigrationReport {
            migrated: false,
            sequence,
        });
    }
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PublishError::Engine(
            "expected manifest digest must be 64 hex characters".to_owned(),
        ));
    }
    if sha256_hex(&raw) != expected {
        return Err(PublishError::Engine(
            "manifest digest does not match the trusted value".to_owned(),
        ));
    }
    if !release_integrity_ok(directory, None, SequencePolicy::Ignore) {
        return Err(PublishError::Engine(
            "legacy release content does not match its manifest".to_owned(),
        ));
    }
    let physical = FilePublisher::release_sequence(directory)?;
    let sequence = match (sequence, physical) {
        (Some(requested), Some(existing)) if requested != existing => {
            return Err(PublishError::Engine(format!(
                "requested sequence {requested} does not match the existing file {existing}"
            )));
        }
        (Some(requested), _) => requested,
        (None, Some(existing)) => existing,
        (None, None) => {
            return Err(PublishError::Engine(
                "legacy release has no sequence; provide the trusted value".to_owned(),
            ));
        }
    };
    validate_migration_sequence(root, directory, sequence, physical.is_some())?;
    // Always rewrite the sequence canonically: the manifest hashes the bytes,
    // not the parsed integer, so `17\n` and `017` must not be signed as if they
    // were `17`.
    let bytes = sequence.to_string();
    let temporary = directory.join(format!(".{SEQUENCE}-{}", Uuid::now_v7().simple()));
    write_new_file(&temporary, bytes.as_bytes())?;
    if let Err(error) = fs::rename(&temporary, directory.join(SEQUENCE)) {
        let _ = fs::remove_file(&temporary);
        return Err(PublishError::Io(error));
    }
    sync_directory(directory)?;
    let Some(files) = manifest
        .as_object_mut()
        .and_then(|object| object.get_mut("files"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Err(PublishError::Engine(
            "legacy manifest has no file map".to_owned(),
        ));
    };
    files.insert(
        SEQUENCE.to_owned(),
        serde_json::Value::String(sha256_hex(sequence.to_string().as_bytes())),
    );
    manifest["migration"] = serde_json::json!({
        "from_sha256": expected,
        "sequence": sequence,
        "migrated_at": migrated_at,
    });
    sign_manifest(&mut manifest, key);
    if !persist_manifest(directory, &manifest) {
        return Err(PublishError::Engine(
            "cannot persist the migrated manifest".to_owned(),
        ));
    }
    if !release_integrity_ok(directory, Some(&verifier), SequencePolicy::Required) {
        return Err(PublishError::Engine(
            "migrated release failed integrity verification".to_owned(),
        ));
    }
    Ok(MigrationReport {
        migrated: true,
        sequence,
    })
}

fn validate_migration_sequence(
    root: &Path,
    directory: &Path,
    sequence: u64,
    physical_exists: bool,
) -> PublishResult<()> {
    let mut other_max = 0u64;
    for entry in fs::read_dir(root.join(RELEASES))? {
        let path = entry?.path();
        if path == directory {
            continue;
        }
        if let Some(existing) = FilePublisher::release_sequence(&path)? {
            if existing == sequence {
                return Err(PublishError::Engine(format!(
                    "sequence {sequence} is already used by {}",
                    path.display()
                )));
            }
            other_max = other_max.max(existing);
        }
    }
    let root_sequence = match fs::read_to_string(root.join(SEQUENCE_FILE)) {
        Ok(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| PublishError::Engine("activation sequence is corrupt".to_owned()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => return Err(PublishError::Io(error)),
    };
    if !physical_exists && sequence <= other_max.max(root_sequence) {
        return Err(PublishError::Engine(format!(
            "new legacy sequence {sequence} must be greater than {other_max} and the root counter {root_sequence}"
        )));
    }
    Ok(())
}

fn manifest_is_unsigned_legacy(directory: &Path) -> bool {
    let unsigned = fs::read(directory.join("manifest.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .is_some_and(|manifest| manifest.get("signature").is_none());
    unsigned
        && (marker_matches(directory, CONFIRMED) || marker_matches(directory, VERIFIED))
        && release_integrity_ok(directory, None, SequencePolicy::Optional)
}

/// Explicitly replaces a legacy marker with a signed one.
///
/// This never runs during recovery. The signed manifest and full release
/// integrity are the trust source; the operator must choose the marker type.
pub fn migrate_marker(
    directory: &Path,
    marker_type: &str,
    key: &SigningKey,
) -> PublishResult<bool> {
    if !matches!(marker_type, VERIFIED | CONFIRMED) {
        return Err(PublishError::Engine(format!(
            "unknown marker type {marker_type:?}"
        )));
    }
    let releases = directory
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == RELEASES))
        .ok_or_else(|| {
            PublishError::Engine("release must live under a releases directory".to_owned())
        })?;
    let root = releases
        .parent()
        .ok_or_else(|| PublishError::Engine("release has no publication root".to_owned()))?;
    let publisher = FilePublisher::new(root, "", "").with_manifest_signing_key(key.clone());
    let _lock = publisher.lock()?;
    if !release_integrity_ok(
        directory,
        Some(&key.verifying_key()),
        SequencePolicy::Required,
    ) {
        return Err(PublishError::Engine(
            "release manifest or files are not trusted".to_owned(),
        ));
    }
    if marker_type == CONFIRMED
        && manifest_has_file(directory, "named.conf")
        && !publisher.marker_matches(directory, VERIFIED)
    {
        return Err(PublishError::Engine(
            "BIND release must have a signed verified marker before confirmation".to_owned(),
        ));
    }
    if publisher.marker_matches(directory, marker_type) {
        return Ok(false);
    }
    let version = read_manifest_version(directory)?;
    publisher.write_marker(directory, marker_type, &version)?;
    if !publisher.marker_matches(directory, marker_type) {
        return Err(PublishError::Engine(
            "migrated marker failed verification".to_owned(),
        ));
    }
    Ok(true)
}

/// Explicitly authorizes and activates a rollback to a confirmed release.
///
/// The release must have a valid signed `confirmed` marker and full integrity.
/// The signed `rollback` marker is written before switching `current`, so a
/// crash cannot leave an unauthenticated rollback target.
/// Result of rotating the manifest signing key.
#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    /// Whether this call re-signed the manifest.
    pub rotated: bool,
}

/// Re-signs a release from a trusted old public key to a new signing key.
///
/// The old signature authenticates every field and file hash, so this is safe
/// without an external digest. It is idempotent with the new key and fails
/// closed if neither key authenticates the manifest.
pub fn rotate_manifest_key(
    directory: &Path,
    old_verifier: &VerifyingKey,
    new_key: &SigningKey,
    rotated_at: &str,
) -> PublishResult<RotationReport> {
    let releases = directory
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == RELEASES))
        .ok_or_else(|| {
            PublishError::Engine("release must live under a releases directory".to_owned())
        })?;
    let root = releases
        .parent()
        .ok_or_else(|| PublishError::Engine("release has no publication root".to_owned()))?;
    let publisher = FilePublisher::new(root, "", "").with_manifest_signing_key(new_key.clone());
    let _lock = publisher.lock()?;

    let manifest_path = directory.join("manifest.json");
    let raw = fs::read(&manifest_path)?;
    let mut manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    let version = manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| PublishError::Engine("manifest has no version".to_owned()))?
        .to_owned();
    let old_hash = sha256_hex(&raw);
    let new_verifier = new_key.verifying_key();
    let new_signed = manifest_signature_ok(&manifest, &new_verifier);

    let marker_types = marker_types_for_rotation(
        directory,
        &version,
        &old_hash,
        old_verifier,
        &manifest,
        new_signed,
    );

    if new_signed {
        if !release_integrity_ok(directory, Some(&new_verifier), SequencePolicy::Required) {
            return Err(PublishError::Engine(
                "rotated release no longer matches its manifest".to_owned(),
            ));
        }
        let new_hash = sha256_hex(&raw);
        for marker in [VERIFIED, CONFIRMED, ROLLBACK] {
            if directory.join(marker).exists()
                && !signed_marker_matches(directory, marker, &version, &new_hash, &new_verifier)
                && !marker_types.iter().any(|item| item == marker)
            {
                return Err(PublishError::Engine(format!(
                    "cannot reissue {marker} marker; use the previous public key"
                )));
            }
        }
        reissue_markers(directory, &version, &new_hash, new_key, &marker_types)?;
        return Ok(RotationReport { rotated: false });
    }
    if !manifest_signature_ok(&manifest, old_verifier) {
        return Err(PublishError::Engine(
            "manifest signature does not match the old public key".to_owned(),
        ));
    }
    if !release_integrity_ok(directory, Some(old_verifier), SequencePolicy::Required) {
        return Err(PublishError::Engine(
            "release files do not match the old signed manifest".to_owned(),
        ));
    }
    manifest.as_object_mut().unwrap().remove("signature");
    let rotations = manifest
        .as_object_mut()
        .unwrap()
        .entry("rotations")
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let Some(rotations) = rotations.as_array_mut() else {
        return Err(PublishError::Engine(
            "manifest rotations field is not an array".to_owned(),
        ));
    };
    rotations.push(serde_json::json!({
        "from_public_key": hex::encode(old_verifier.to_bytes()),
        "to_public_key": hex::encode(new_verifier.to_bytes()),
        "previous_manifest_sha256": old_hash,
        "rotated_at": rotated_at,
    }));
    sign_manifest(&mut manifest, new_key);
    if !persist_manifest(directory, &manifest) {
        return Err(PublishError::Engine(
            "cannot persist the rotated manifest".to_owned(),
        ));
    }
    if !release_integrity_ok(directory, Some(&new_verifier), SequencePolicy::Required) {
        return Err(PublishError::Engine(
            "rotated release failed integrity verification".to_owned(),
        ));
    }
    let new_raw = fs::read(&manifest_path)?;
    reissue_markers(
        directory,
        &version,
        &sha256_hex(&new_raw),
        new_key,
        &marker_types,
    )?;
    Ok(RotationReport { rotated: true })
}

fn marker_types_for_rotation(
    directory: &Path,
    version: &str,
    current_hash: &str,
    old_verifier: &VerifyingKey,
    manifest: &serde_json::Value,
    new_signed: bool,
) -> Vec<String> {
    let mut types = Vec::new();
    for marker in [VERIFIED, CONFIRMED, ROLLBACK] {
        if signed_marker_matches(directory, marker, version, current_hash, old_verifier) {
            types.push(marker.to_owned());
        }
    }
    if !new_signed || !types.is_empty() {
        return types;
    }
    // Retry after an interrupted rotation: the old markers still reference the
    // pre-rotation manifest hash recorded in the signed rotation history.
    let Some(rotations) = manifest
        .get("rotations")
        .and_then(serde_json::Value::as_array)
    else {
        return types;
    };
    let Some(last) = rotations.last() else {
        return types;
    };
    let Some(previous) = last
        .get("previous_manifest_sha256")
        .and_then(serde_json::Value::as_str)
    else {
        return types;
    };
    let Some(from_key) = last
        .get("from_public_key")
        .and_then(serde_json::Value::as_str)
    else {
        return types;
    };
    if from_key != hex::encode(old_verifier.to_bytes()) {
        return types;
    }
    for marker in [VERIFIED, CONFIRMED, ROLLBACK] {
        if signed_marker_matches(directory, marker, version, previous, old_verifier) {
            types.push(marker.to_owned());
        }
    }
    types
}

fn reissue_markers(
    directory: &Path,
    version: &str,
    manifest_hash: &str,
    key: &SigningKey,
    marker_types: &[String],
) -> PublishResult<()> {
    let verifier = key.verifying_key();
    for marker_type in marker_types {
        if signed_marker_matches(directory, marker_type, version, manifest_hash, &verifier) {
            continue;
        }
        let marker = build_signed_marker(marker_type, version, manifest_hash, key)?;
        write_signed_marker(directory, marker_type, &marker)?;
        if !signed_marker_matches(directory, marker_type, version, manifest_hash, &verifier) {
            return Err(PublishError::Engine(format!(
                "reissued {marker_type} marker failed verification"
            )));
        }
    }
    Ok(())
}

fn persist_manifest(directory: &Path, manifest: &serde_json::Value) -> bool {
    let manifest_path = directory.join("manifest.json");
    let Ok(bytes) = serde_json::to_vec_pretty(manifest) else {
        return false;
    };
    let temporary = directory.join(format!(".manifest-{}", Uuid::now_v7().simple()));
    if write_new_file(&temporary, &bytes).is_err() {
        return false;
    }
    if fs::rename(&temporary, &manifest_path).is_err() {
        let _ = fs::remove_file(&temporary);
        return false;
    }
    sync_directory(directory).is_ok()
}

fn manifest_signature_payload(manifest: &serde_json::Value) -> Option<Vec<u8>> {
    let mut unsigned = manifest.clone();
    unsigned.as_object_mut()?.remove("signature");
    serde_json::to_vec(&unsigned).ok()
}

fn sign_manifest(manifest: &mut serde_json::Value, key: &SigningKey) {
    let Some(payload) = manifest_signature_payload(manifest) else {
        return;
    };
    let signature = key.sign(&payload);
    manifest["signature"] = serde_json::Value::String(hex::encode(signature.to_bytes()));
}

fn manifest_signature_ok(manifest: &serde_json::Value, key: &VerifyingKey) -> bool {
    let Some(encoded) = manifest
        .get("signature")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    let Ok(bytes) = hex::decode(encoded) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&bytes);
    let Some(payload) = manifest_signature_payload(manifest) else {
        return false;
    };
    key.verify_strict(&payload, &signature).is_ok()
}

#[allow(clippy::too_many_lines)]
fn release_integrity_ok(
    directory: &Path,
    verifier: Option<&VerifyingKey>,
    sequence_policy: SequencePolicy,
) -> bool {
    let Ok(metadata) = fs::symlink_metadata(directory) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    let manifest_path = directory.join("manifest.json");
    let Ok(manifest_metadata) = fs::symlink_metadata(&manifest_path) else {
        return false;
    };
    if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
        return false;
    }
    let Ok(raw) = fs::read(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    if verifier.is_some_and(|verifier| !manifest_signature_ok(&manifest, verifier)) {
        return false;
    }
    if manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .is_none_or(str::is_empty)
    {
        return false;
    }
    let Some(files) = manifest.get("files").and_then(serde_json::Value::as_object) else {
        return false;
    };
    let Some(zones) = manifest.get("zones").and_then(serde_json::Value::as_array) else {
        return false;
    };

    let mut expected = BTreeSet::new();
    for zone in zones {
        let Some(zone) = zone.as_str() else {
            return false;
        };
        if zone.is_empty()
            || zone == "."
            || zone == ".."
            || zone
                .chars()
                .any(|character| matches!(character, '/' | '\\' | '\0'))
        {
            return false;
        }
        expected.insert(format!("zones/{zone}.zone"));
    }
    if files.contains_key("named.conf") {
        expected.insert("named.conf".to_owned());
    }
    if files.contains_key("snapshot.json") {
        expected.insert("snapshot.json".to_owned());
    }
    let sequence_declared = files.contains_key(SEQUENCE);
    let sequence_metadata = fs::symlink_metadata(directory.join(SEQUENCE));
    let sequence_exists = match sequence_metadata {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        _ => return false,
    };
    if sequence_policy != SequencePolicy::Ignore {
        if sequence_exists != sequence_declared {
            return false;
        }
        if sequence_policy == SequencePolicy::Required && !sequence_exists {
            return false;
        }
        if sequence_exists {
            let Ok(value) = fs::read_to_string(directory.join(SEQUENCE)) else {
                return false;
            };
            if value.trim().parse::<u64>().is_err() {
                return false;
            }
        }
    }
    if sequence_declared && sequence_policy != SequencePolicy::Ignore {
        expected.insert(SEQUENCE.to_owned());
    }

    for (relative, hash) in files {
        let Some(hash) = hash.as_str() else {
            return false;
        };
        if sequence_policy == SequencePolicy::Ignore && relative == SEQUENCE {
            continue;
        }
        if !expected.contains(relative) || !safe_relative_path(relative) {
            return false;
        }
        let path = directory.join(relative);
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return false;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return false;
        }
        let Ok(bytes) = fs::read(&path) else {
            return false;
        };
        if sha256_hex(&bytes) != hash {
            return false;
        }
    }
    if expected
        .iter()
        .any(|relative| !files.contains_key(relative))
    {
        return false;
    }
    let Some(serials) = manifest
        .get("zone_serials")
        .and_then(serde_json::Value::as_object)
    else {
        return false;
    };
    let serial_zones: BTreeSet<&str> = zones.iter().filter_map(serde_json::Value::as_str).collect();
    if serials.len() != serial_zones.len()
        || serials.iter().any(|(name, serial)| {
            !serial_zones.contains(name.as_str())
                || serial
                    .as_u64()
                    .is_none_or(|value| value > u64::from(u32::MAX))
        })
    {
        return false;
    }

    let Ok(entries) = fs::read_dir(directory) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let Ok(name) = entry.file_name().into_string() else {
            return false;
        };
        if name == "zones" {
            let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return false;
            }
            let Ok(zone_entries) = fs::read_dir(entry.path()) else {
                return false;
            };
            for zone_entry in zone_entries {
                let Ok(zone_entry) = zone_entry else {
                    return false;
                };
                let Ok(zone_name) = zone_entry.file_name().into_string() else {
                    return false;
                };
                if !expected.contains(&format!("zones/{zone_name}")) {
                    return false;
                }
                let Ok(metadata) = fs::symlink_metadata(zone_entry.path()) else {
                    return false;
                };
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return false;
                }
            }
        } else if name == "named.conf" {
            if !files.contains_key("named.conf") {
                return false;
            }
            let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return false;
            }
        } else if matches!(
            name.as_str(),
            "manifest.json" | "snapshot.json" | "sequence" | "confirmed" | "verified" | "rollback"
        ) || [
            ".confirmed-",
            ".verified-",
            ".rollback-",
            ".sequence-",
            ".manifest-",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        {
            let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

fn register_file_hash(
    directory: &Path,
    relative: &str,
    bytes: &[u8],
    key: Option<&SigningKey>,
) -> PublishResult<()> {
    let manifest_path = directory.join("manifest.json");
    let raw = fs::read(&manifest_path)?;
    let mut manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    let Some(files) = manifest
        .as_object_mut()
        .and_then(|object| object.get_mut("files"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Err(PublishError::Engine("manifest has no file map".to_owned()));
    };
    files.insert(
        relative.to_owned(),
        serde_json::Value::String(sha256_hex(bytes)),
    );
    if let Some(key) = key {
        sign_manifest(&mut manifest, key);
    }
    let temporary = directory.join(format!(".manifest-{}", Uuid::now_v7().simple()));
    write_new_file(&temporary, serde_json::to_vec_pretty(&manifest)?.as_slice())?;
    fs::rename(&temporary, &manifest_path)?;
    sync_directory(directory)
}

fn safe_relative_path(value: &str) -> bool {
    let path = Path::new(value);
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn manifest_has_file(directory: &Path, relative: &str) -> bool {
    fs::read(directory.join("manifest.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|manifest| manifest.get("files").cloned())
        .and_then(|files| files.as_object().cloned())
        .is_some_and(|files| files.contains_key(relative))
}

struct PreparedMarker {
    marker: SignedMarker,
    manifest_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedMarker {
    format_version: u32,
    marker_type: String,
    release_version: String,
    manifest_sha256: String,
    key_id: String,
    signature: String,
}

#[derive(Serialize)]
struct MarkerPayload<'a> {
    domain: &'static str,
    format_version: u32,
    marker_type: &'a str,
    release_version: &'a str,
    manifest_sha256: &'a str,
    key_id: &'a str,
}

fn marker_key_id(verifier: &VerifyingKey) -> String {
    sha256_hex(&verifier.to_bytes())
}

fn marker_payload_bytes(
    marker_type: &str,
    release_version: &str,
    manifest_sha256: &str,
    key_id: &str,
) -> PublishResult<Vec<u8>> {
    Ok(serde_json::to_vec(&MarkerPayload {
        domain: "neodns-marker-v1",
        format_version: MARKER_FORMAT_VERSION,
        marker_type,
        release_version,
        manifest_sha256,
        key_id,
    })?)
}

fn build_signed_marker(
    marker_type: &str,
    release_version: &str,
    manifest_sha256: &str,
    key: &SigningKey,
) -> PublishResult<SignedMarker> {
    let key_id = marker_key_id(&key.verifying_key());
    let payload = marker_payload_bytes(marker_type, release_version, manifest_sha256, &key_id)?;
    Ok(SignedMarker {
        format_version: MARKER_FORMAT_VERSION,
        marker_type: marker_type.to_owned(),
        release_version: release_version.to_owned(),
        manifest_sha256: manifest_sha256.to_owned(),
        key_id,
        signature: hex::encode(key.sign(&payload).to_bytes()),
    })
}

fn read_signed_marker(directory: &Path, name: &str) -> Option<SignedMarker> {
    let path = directory.join(name);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 8192 {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn signed_marker_matches(
    directory: &Path,
    name: &str,
    release_version: &str,
    manifest_sha256: &str,
    verifier: &VerifyingKey,
) -> bool {
    let Some(marker) = read_signed_marker(directory, name) else {
        return false;
    };
    if marker.format_version != MARKER_FORMAT_VERSION
        || marker.marker_type != name
        || marker.release_version != release_version
        || marker.manifest_sha256 != manifest_sha256
        || marker.key_id != marker_key_id(verifier)
    {
        return false;
    }
    let Ok(expected) = marker_payload_bytes(
        &marker.marker_type,
        &marker.release_version,
        &marker.manifest_sha256,
        &marker.key_id,
    ) else {
        return false;
    };
    let Ok(bytes) = hex::decode(&marker.signature) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(bytes) else {
        return false;
    };
    verifier
        .verify_strict(&expected, &Signature::from_bytes(&bytes))
        .is_ok()
}

fn write_signed_marker(directory: &Path, name: &str, marker: &SignedMarker) -> PublishResult<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let temporary = directory.join(format!(".{name}-{}", Uuid::now_v7().simple()));
    let bytes = serde_json::to_vec(marker)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temporary);
        return Err(PublishError::Io(error));
    }
    if let Err(error) = fs::rename(&temporary, directory.join(name)) {
        let _ = fs::remove_file(&temporary);
        return Err(PublishError::Io(error));
    }
    sync_directory(directory)
}

fn legacy_marker_matches(directory: &Path, name: &str) -> bool {
    let path = directory.join(name);
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return false;
    }
    let Ok(raw) = fs::read(&path) else {
        return false;
    };
    if serde_json::from_slice::<SignedMarker>(&raw).is_ok() {
        // A signed marker without a configured verifier is not legacy trust.
        return false;
    }
    let Ok(value) = std::str::from_utf8(&raw) else {
        return false;
    };
    let value = value.trim();
    !value.is_empty() && read_manifest_version(directory).is_ok_and(|manifest| manifest == value)
}

fn marker_version(directory: &Path, name: &str) -> Option<String> {
    let path = directory.join(name);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 8192 {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    if let Ok(marker) = serde_json::from_slice::<SignedMarker>(&raw) {
        if marker.format_version == MARKER_FORMAT_VERSION && !marker.release_version.is_empty() {
            return Some(marker.release_version);
        }
        return None;
    }
    let value = std::str::from_utf8(&raw).ok()?.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn marker_matches(directory: &Path, name: &str) -> bool {
    legacy_marker_matches(directory, name)
}

fn read_manifest_version(directory: &Path) -> PublishResult<String> {
    let raw = fs::read(directory.join("manifest.json"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| PublishError::Engine("release manifest has no version".to_owned()))
}

fn ensure_directory(path: &Path) -> PublishResult<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(PublishError::Engine(format!(
            "{} must be a real directory, not a symlink",
            path.display()
        ))),
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(PublishError::Engine(format!(
            "{} exists and is not a directory",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            set_directory_mode(path)?;
            Ok(())
        }
        Err(error) => Err(PublishError::Io(error)),
    }
}

fn open_lock_file(path: &Path) -> PublishResult<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let nofollow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or_default();
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nofollow)
        .open(path)?;
    reject_network_filesystem(&file, path)?;
    Ok(file)
}

/// Rejects filesystems where `flock` is advisory only across hosts.
///
/// Two agents on different machines sharing the same NFS export would both
/// take their local lock and interleave a stage/activate sequence. Failing
/// closed is the only safe option without a distributed lock.
#[cfg(target_os = "linux")]
fn reject_network_filesystem(file: &File, path: &Path) -> PublishResult<()> {
    let stat =
        rustix::fs::fstatfs(file).map_err(|error| PublishError::Io(std::io::Error::from(error)))?;
    let magic = u64::try_from(stat.f_type).unwrap_or_default();
    if is_network_filesystem(magic) {
        return Err(PublishError::Engine(format!(
            "{} is on a network filesystem where flock is not coherent across hosts; \
             keep the publication store on local storage or use a distributed lock",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reject_network_filesystem(_file: &File, _path: &Path) -> PublishResult<()> {
    Ok(())
}

fn is_network_filesystem(magic: u64) -> bool {
    // Linux `statfs` magic numbers, stable ABI.
    matches!(
        magic,
        0x6969 // NFS
            | 0xFF53_4D42 // CIFS
            | 0xFE53_4D42 // SMB2/SMB3
            | 0x5346_414F // AFS
            | 0x7375_7245 // CODA
            | 0x0102_1997 // 9P
            | 0x6573_5546 // FUSE (sshfs, s3fs, ...)
    )
}

fn write_new_file(path: &Path, bytes: &[u8]) -> PublishResult<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    file.sync_all()?;
    Ok(())
}

fn set_directory_mode(path: &Path) -> PublishResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> PublishResult<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    Ok(())
}

fn render_record(record: &neodns_core::SnapshotRecord) -> String {
    let name = if record.name == "@" {
        "@"
    } else {
        &record.name
    };
    let ttl = record.ttl.map_or_else(String::new, |ttl| format!("{ttl} "));
    format!(
        "{name} {ttl}IN {} {}\n",
        record.record_type.as_str(),
        record_rdata(record)
    )
}

fn record_rdata(record: &neodns_core::SnapshotRecord) -> String {
    match record.record_type {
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
        RecordType::Cname | RecordType::Ns | RecordType::Ptr => finish_name(record.value.clone()),
        RecordType::A
        | RecordType::Aaaa
        | RecordType::Caa
        | RecordType::Ds
        | RecordType::Sshfp
        | RecordType::Tlsa => record.value.clone(),
    }
}

/// A DNS record with semantically normalized fields.
///
/// Textual AXFR output is parsed into this type so equivalent representations
/// (IPv6 compression, name case, TXT quoting) compare equal without hiding
/// real differences in owner, TTL, type or RDATA.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZoneRecord {
    /// Owner name, lowercase and without a trailing dot.
    pub name: String,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// Record class; NeoDNS only publishes `IN`.
    pub class: String,
    /// Upper-case record type.
    pub record_type: String,
    /// Semantically normalized RDATA.
    pub rdata: ZoneRdata,
}

/// Typed RDATA for the record types NeoDNS publishes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZoneRdata {
    /// IPv4 address.
    A(std::net::Ipv4Addr),
    /// IPv6 address.
    Aaaa(std::net::Ipv6Addr),
    /// A single domain name (NS, CNAME, PTR).
    Name(String),
    /// MX preference and exchange.
    Mx(u16, String),
    /// SRV priority, weight, port and target.
    Srv(u16, u16, u16, String),
    /// SOA fields.
    Soa {
        /// Primary name server.
        mname: String,
        /// Responsible mailbox.
        rname: String,
        /// Zone serial.
        serial: u32,
        /// Refresh interval.
        refresh: u32,
        /// Retry interval.
        retry: u32,
        /// Expire interval.
        expire: u32,
        /// Negative TTL.
        minimum: u32,
    },
    /// TXT character-strings, preserving segment boundaries.
    Txt(Vec<Vec<u8>>),
    /// CAA flags, tag and value.
    Caa {
        /// CAA flags.
        flags: u8,
        /// CAA tag, lowercase.
        tag: String,
        /// CAA value bytes.
        value: Vec<u8>,
    },
    /// DS key tag, algorithm, digest type and digest.
    Ds {
        /// Key tag.
        key_tag: u16,
        /// Algorithm.
        algorithm: u8,
        /// Digest type.
        digest_type: u8,
        /// Lower-case hex digest.
        digest: String,
    },
    /// SSHFP algorithm, fingerprint type and fingerprint.
    Sshfp {
        /// Algorithm.
        algorithm: u8,
        /// Fingerprint type.
        fingerprint_type: u8,
        /// Lower-case hex fingerprint.
        fingerprint: String,
    },
    /// TLSA usage, selector, matching type and certificate association.
    Tlsa {
        /// Certificate usage.
        usage: u8,
        /// Selector.
        selector: u8,
        /// Matching type.
        matching_type: u8,
        /// Lower-case hex association data.
        certificate: String,
    },
}

impl ZoneRecord {
    /// Presentation-format representation, used by diagnostics and tests.
    #[must_use]
    pub fn to_zone_line(&self) -> String {
        let name = if self.name == "." {
            ".".to_owned()
        } else {
            format!("{}.", self.name)
        };
        let rdata = match &self.rdata {
            ZoneRdata::A(address) => address.to_string(),
            ZoneRdata::Aaaa(address) => address.to_string(),
            ZoneRdata::Name(target) => format!("{target}."),
            ZoneRdata::Mx(priority, exchange) => format!("{priority} {exchange}."),
            ZoneRdata::Srv(priority, weight, port, target) => {
                format!("{priority} {weight} {port} {target}.")
            }
            ZoneRdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => format!("{mname}. {rname}. {serial} {refresh} {retry} {expire} {minimum}"),
            ZoneRdata::Txt(segments) => segments
                .iter()
                .map(|segment| quote_bytes(segment))
                .collect::<Vec<_>>()
                .join(" "),
            ZoneRdata::Caa { flags, tag, value } => {
                format!("{flags} {tag} {}", quote_bytes(value))
            }
            ZoneRdata::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => format!("{key_tag} {algorithm} {digest_type} {digest}"),
            ZoneRdata::Sshfp {
                algorithm,
                fingerprint_type,
                fingerprint,
            } => format!("{algorithm} {fingerprint_type} {fingerprint}"),
            ZoneRdata::Tlsa {
                usage,
                selector,
                matching_type,
                certificate,
            } => format!("{usage} {selector} {matching_type} {certificate}"),
        };
        format!(
            "{name} {} {} {} {rdata}",
            self.ttl, self.class, self.record_type
        )
    }
}

impl std::fmt::Display for ZoneRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_zone_line())
    }
}

fn quote_bytes(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for &byte in value {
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
    out
}

#[derive(Debug, Clone)]
enum Token {
    Bare(String),
    Quoted(Vec<u8>),
}

impl Token {
    fn bare(self) -> Result<String, String> {
        match self {
            Self::Bare(value) => Ok(value),
            Self::Quoted(_) => Err("expected an unquoted token".to_owned()),
        }
    }

    fn text(self) -> Vec<u8> {
        match self {
            Self::Bare(value) => value.into_bytes(),
            Self::Quoted(value) => value,
        }
    }
}

fn tokenize(line: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        if character.is_whitespace() {
            continue;
        }
        if character == '"' {
            let mut value = Vec::new();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(digit @ '0'..='9') => {
                            let two: String = std::iter::once(digit)
                                .chain(chars.next())
                                .chain(chars.next())
                                .collect();
                            if two.len() != 3 {
                                return Err("truncated decimal escape".to_owned());
                            }
                            let byte = two
                                .parse::<u8>()
                                .map_err(|_| "invalid decimal escape".to_owned())?;
                            value.push(byte);
                        }
                        Some(escaped) => value.extend(escaped.to_string().as_bytes()),
                        None => return Err("unterminated escape".to_owned()),
                    },
                    Some(other) => {
                        let mut buffer = [0u8; 4];
                        value.extend(other.encode_utf8(&mut buffer).as_bytes());
                    }
                    None => return Err("unterminated quoted string".to_owned()),
                }
            }
            tokens.push(Token::Quoted(value));
            continue;
        }
        let mut value = String::new();
        value.push(character);
        while let Some(next) = chars.peek() {
            if next.is_whitespace() {
                break;
            }
            value.push(chars.next().expect("peeked character"));
        }
        tokens.push(Token::Bare(value));
    }
    Ok(tokens)
}

fn normalize_name(value: &str) -> String {
    if value == "." {
        return ".".to_owned();
    }
    value.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_u8(value: &str, field: &str) -> Result<u8, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_u16(value: &str, field: &str) -> Result<u16, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_u32(value: &str, field: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_hex(value: &str) -> Result<String, String> {
    let value = value.to_ascii_lowercase();
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid hex value: {value:?}"));
    }
    Ok(value)
}

fn require_fields(tokens: &[Token], expected: usize, record_type: &str) -> Result<(), String> {
    if tokens.len() != expected {
        return Err(format!(
            "{record_type} needs {expected} RDATA fields, got {}",
            tokens.len()
        ));
    }
    Ok(())
}

fn hex_fields(tokens: &[Token], skip: usize, record_type: &str) -> Result<String, String> {
    if tokens.len() <= skip {
        return Err(format!("{record_type} has no hex data"));
    }
    let mut value = String::new();
    for token in &tokens[skip..] {
        value.push_str(&token.clone().bare()?);
    }
    parse_hex(&value)
}

impl ZoneRecord {
    /// Parses one `dig` AXFR answer line.
    #[allow(clippy::too_many_lines)]
    pub fn parse_axfr_line(line: &str) -> Result<Self, String> {
        let tokens = tokenize(line)?;
        if tokens.len() < 5 {
            return Err(format!("record has too few fields: {line:?}"));
        }
        let mut tokens = tokens.into_iter();
        let name = normalize_name(
            &tokens
                .next()
                .ok_or_else(|| "missing owner".to_owned())?
                .bare()?,
        );
        let ttl = parse_u32(
            &tokens
                .next()
                .ok_or_else(|| "missing TTL".to_owned())?
                .bare()?,
            "TTL",
        )?;
        let class = tokens
            .next()
            .ok_or_else(|| "missing class".to_owned())?
            .bare()?
            .to_ascii_uppercase();
        if class != "IN" {
            return Err(format!("unsupported class {class:?}"));
        }
        let record_type = tokens
            .next()
            .ok_or_else(|| "missing type".to_owned())?
            .bare()?
            .to_ascii_uppercase();
        let rest: Vec<Token> = tokens.collect();
        let rdata = match record_type.as_str() {
            "A" => {
                require_fields(&rest, 1, "A")?;
                ZoneRdata::A(
                    rest.first()
                        .ok_or_else(|| "missing IPv4".to_owned())?
                        .clone()
                        .bare()?
                        .parse()
                        .map_err(|_| "invalid IPv4 address".to_owned())?,
                )
            }
            "AAAA" => {
                require_fields(&rest, 1, "AAAA")?;
                ZoneRdata::Aaaa(
                    rest.first()
                        .ok_or_else(|| "missing IPv6".to_owned())?
                        .clone()
                        .bare()?
                        .parse()
                        .map_err(|_| "invalid IPv6 address".to_owned())?,
                )
            }
            "NS" | "CNAME" | "PTR" => {
                require_fields(&rest, 1, &record_type)?;
                ZoneRdata::Name(normalize_name(
                    &rest
                        .first()
                        .ok_or_else(|| "missing target name".to_owned())?
                        .clone()
                        .bare()?,
                ))
            }
            "MX" => {
                require_fields(&rest, 2, "MX")?;
                ZoneRdata::Mx(
                    parse_u16(
                        &rest
                            .first()
                            .ok_or_else(|| "missing MX priority".to_owned())?
                            .clone()
                            .bare()?,
                        "MX priority",
                    )?,
                    normalize_name(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing MX exchange".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                )
            }
            "SRV" => {
                require_fields(&rest, 4, "SRV")?;
                ZoneRdata::Srv(
                    parse_u16(
                        &rest
                            .first()
                            .ok_or_else(|| "missing SRV priority".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV priority",
                    )?,
                    parse_u16(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing SRV weight".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV weight",
                    )?,
                    parse_u16(
                        &rest
                            .get(2)
                            .ok_or_else(|| "missing SRV port".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV port",
                    )?,
                    normalize_name(
                        &rest
                            .get(3)
                            .ok_or_else(|| "missing SRV target".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                )
            }
            "SOA" => {
                require_fields(&rest, 7, "SOA")?;
                ZoneRdata::Soa {
                    mname: normalize_name(
                        &rest
                            .first()
                            .ok_or_else(|| "missing SOA mname".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                    rname: normalize_name(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing SOA rname".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                    serial: parse_u32(
                        &rest
                            .get(2)
                            .ok_or_else(|| "missing SOA serial".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA serial",
                    )?,
                    refresh: parse_u32(
                        &rest
                            .get(3)
                            .ok_or_else(|| "missing SOA refresh".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA refresh",
                    )?,
                    retry: parse_u32(
                        &rest
                            .get(4)
                            .ok_or_else(|| "missing SOA retry".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA retry",
                    )?,
                    expire: parse_u32(
                        &rest
                            .get(5)
                            .ok_or_else(|| "missing SOA expire".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA expire",
                    )?,
                    minimum: parse_u32(
                        &rest
                            .get(6)
                            .ok_or_else(|| "missing SOA minimum".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA minimum",
                    )?,
                }
            }
            "TXT" => {
                let mut segments = Vec::new();
                for token in &rest {
                    let Token::Quoted(value) = token else {
                        return Err("TXT fields must be quoted".to_owned());
                    };
                    segments.push(value.clone());
                }
                if segments.is_empty() {
                    return Err("TXT has no character-strings".to_owned());
                }
                ZoneRdata::Txt(segments)
            }
            "CAA" => {
                require_fields(&rest, 3, "CAA")?;
                let flags = parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing CAA flags".to_owned())?
                        .clone()
                        .bare()?,
                    "CAA flags",
                )?;
                let tag = rest
                    .get(1)
                    .ok_or_else(|| "missing CAA tag".to_owned())?
                    .clone()
                    .bare()?
                    .to_ascii_lowercase();
                let value = rest
                    .get(2)
                    .ok_or_else(|| "missing CAA value".to_owned())?
                    .clone()
                    .text();
                ZoneRdata::Caa { flags, tag, value }
            }
            "DS" => ZoneRdata::Ds {
                key_tag: parse_u16(
                    &rest
                        .first()
                        .ok_or_else(|| "missing DS key tag".to_owned())?
                        .clone()
                        .bare()?,
                    "DS key tag",
                )?,
                algorithm: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing DS algorithm".to_owned())?
                        .clone()
                        .bare()?,
                    "DS algorithm",
                )?,
                digest_type: parse_u8(
                    &rest
                        .get(2)
                        .ok_or_else(|| "missing DS digest type".to_owned())?
                        .clone()
                        .bare()?,
                    "DS digest type",
                )?,
                digest: hex_fields(&rest, 3, "DS")?,
            },
            "SSHFP" => ZoneRdata::Sshfp {
                algorithm: parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing SSHFP algorithm".to_owned())?
                        .clone()
                        .bare()?,
                    "SSHFP algorithm",
                )?,
                fingerprint_type: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing SSHFP type".to_owned())?
                        .clone()
                        .bare()?,
                    "SSHFP fingerprint type",
                )?,
                fingerprint: hex_fields(&rest, 2, "SSHFP")?,
            },
            "TLSA" => ZoneRdata::Tlsa {
                usage: parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing TLSA usage".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA usage",
                )?,
                selector: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing TLSA selector".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA selector",
                )?,
                matching_type: parse_u8(
                    &rest
                        .get(2)
                        .ok_or_else(|| "missing TLSA matching type".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA matching type",
                )?,
                certificate: hex_fields(&rest, 3, "TLSA")?,
            },
            other => return Err(format!("unsupported record type {other:?}")),
        };
        Ok(Self {
            name,
            ttl,
            class,
            record_type,
            rdata,
        })
    }
}

fn split_rdata(value: &str, fields: usize) -> Result<Vec<String>, String> {
    let tokens = tokenize(value)?;
    if tokens.len() < fields {
        return Err(format!("rdata has too few fields: {value:?}"));
    }
    let mut values = Vec::new();
    for token in tokens.into_iter().take(fields) {
        values.push(token.bare()?);
    }
    Ok(values)
}

/// Canonical records as BIND should serve them, for AXFR verification.
#[allow(clippy::too_many_lines)]
pub fn canonical_zone_records(
    zone: &SnapshotZone,
    primary_ns: &str,
    admin_email: &str,
) -> Result<Vec<ZoneRecord>, String> {
    let primary_ns = normalize_name(primary_ns);
    let admin_email = normalize_name(admin_email);
    let zone_name = normalize_name(&zone.name);
    let mut records = vec![
        ZoneRecord {
            name: zone_name.clone(),
            ttl: zone.default_ttl,
            class: "IN".to_owned(),
            record_type: "SOA".to_owned(),
            rdata: ZoneRdata::Soa {
                mname: primary_ns.clone(),
                rname: admin_email,
                serial: zone.soa_serial,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            },
        },
        ZoneRecord {
            name: zone_name.clone(),
            ttl: zone.default_ttl,
            class: "IN".to_owned(),
            record_type: "NS".to_owned(),
            rdata: ZoneRdata::Name(primary_ns),
        },
    ];
    for record in &zone.records {
        let owner = if record.name == "@" {
            zone_name.clone()
        } else {
            normalize_name(&format!("{}.{}", record.name, zone_name))
        };
        let record_type = record.record_type.as_str().to_ascii_uppercase();
        let rdata = match record.record_type {
            RecordType::A => ZoneRdata::A(
                record
                    .value
                    .parse()
                    .map_err(|_| format!("invalid IPv4 address {:?}", record.value))?,
            ),
            RecordType::Aaaa => ZoneRdata::Aaaa(
                record
                    .value
                    .parse()
                    .map_err(|_| format!("invalid IPv6 address {:?}", record.value))?,
            ),
            RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
                ZoneRdata::Name(normalize_name(&record.value))
            }
            RecordType::Mx => {
                let values = split_rdata(&record.value, 1)?;
                ZoneRdata::Mx(record.priority.unwrap_or(0), normalize_name(&values[0]))
            }
            RecordType::Srv => ZoneRdata::Srv(
                record.priority.unwrap_or(0),
                record.weight.unwrap_or(0),
                record.port.unwrap_or(0),
                normalize_name(&record.value),
            ),
            RecordType::Txt => {
                let bytes = record.value.as_bytes();
                ZoneRdata::Txt(if bytes.is_empty() {
                    vec![Vec::new()]
                } else {
                    bytes.chunks(255).map(<[u8]>::to_vec).collect()
                })
            }
            RecordType::Caa => {
                let values = split_rdata(&record.value, 2)?;
                let rest = record
                    .value
                    .trim_start()
                    .strip_prefix(&values[0])
                    .and_then(|value| value.trim_start().strip_prefix(&values[1]))
                    .ok_or_else(|| format!("invalid CAA rdata {:?}", record.value))?
                    .trim_start();
                let value = tokenize(rest)?
                    .first()
                    .ok_or_else(|| "missing CAA value".to_owned())?
                    .clone()
                    .text();
                ZoneRdata::Caa {
                    flags: values[0]
                        .parse()
                        .map_err(|_| format!("invalid CAA flags {:?}", values[0]))?,
                    tag: values[1].to_ascii_lowercase(),
                    value,
                }
            }
            RecordType::Ds => {
                let values = split_rdata(&record.value, 4)?;
                ZoneRdata::Ds {
                    key_tag: values[0]
                        .parse()
                        .map_err(|_| format!("invalid DS key tag {:?}", values[0]))?,
                    algorithm: values[1]
                        .parse()
                        .map_err(|_| format!("invalid DS algorithm {:?}", values[1]))?,
                    digest_type: values[2]
                        .parse()
                        .map_err(|_| format!("invalid DS digest type {:?}", values[2]))?,
                    digest: parse_hex(&values[3])?,
                }
            }
            RecordType::Sshfp => {
                let values = split_rdata(&record.value, 3)?;
                ZoneRdata::Sshfp {
                    algorithm: values[0]
                        .parse()
                        .map_err(|_| format!("invalid SSHFP algorithm {:?}", values[0]))?,
                    fingerprint_type: values[1]
                        .parse()
                        .map_err(|_| format!("invalid SSHFP type {:?}", values[1]))?,
                    fingerprint: parse_hex(&values[2])?,
                }
            }
            RecordType::Tlsa => {
                let values = split_rdata(&record.value, 4)?;
                ZoneRdata::Tlsa {
                    usage: values[0]
                        .parse()
                        .map_err(|_| format!("invalid TLSA usage {:?}", values[0]))?,
                    selector: values[1]
                        .parse()
                        .map_err(|_| format!("invalid TLSA selector {:?}", values[1]))?,
                    matching_type: values[2]
                        .parse()
                        .map_err(|_| format!("invalid TLSA matching type {:?}", values[2]))?,
                    certificate: parse_hex(&values[3])?,
                }
            }
        };
        records.push(ZoneRecord {
            name: owner,
            ttl: record.ttl.unwrap_or(zone.default_ttl),
            class: "IN".to_owned(),
            record_type,
            rdata,
        });
    }
    Ok(records)
}

fn finish_name(mut name: String) -> String {
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// Whether `child` is a proper subdomain of `parent`.
fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

/// Quotes TXT rdata as one or more BIND character-strings.
///
/// Backslashes and quotes are escaped, control or non-ASCII bytes become
/// decimal escapes (`\DDD`) and long values are split into chunks of at most
/// 255 decoded bytes, the DNS character-string limit. No byte of the value can
/// terminate the string or start a new record.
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

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use neodns_core::{SnapshotRecord, SnapshotZone};
    use uuid::Uuid;

    use super::*;

    fn snapshot() -> Snapshot {
        snapshot_with_version("0123456789abcdef")
    }

    fn snapshot_with_version(version: &str) -> Snapshot {
        Snapshot {
            version: version.to_owned(),
            generated_at: Utc::now(),
            zones: vec![SnapshotZone {
                id: Uuid::now_v7(),
                organization_id: Uuid::now_v7(),
                organization_slug: "homelab".to_owned(),
                name: "test.home.arpa".to_owned(),
                default_ttl: 300,
                soa_serial: 1,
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

    fn publisher(directory: &Path) -> FilePublisher {
        FilePublisher::new(directory, "ns1.test.home.arpa", "hostmaster.test.home.arpa")
            .with_insecure_legacy_markers()
    }

    fn active_directory(root: &Path) -> PathBuf {
        let target = fs::read_link(root.join(CURRENT)).expect("current symlink");
        root.join(target)
    }

    #[tokio::test]
    async fn writes_zone_files_and_manifest() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let report = publisher.apply(&snapshot()).await.unwrap();
        assert_eq!(report.zones, 1);
        assert_eq!(report.records, 3);
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("0123456789abcdef")
        );

        let active = active_directory(directory.path());
        let zone = fs::read_to_string(active.join("zones/test.home.arpa.zone")).unwrap();
        assert!(zone.contains("@ IN SOA ns1.test.home.arpa. hostmaster.test.home.arpa."));
        assert!(zone.contains("\n  1 3600 600 86400 300\n"));
        assert!(zone.contains("@ IN NS ns1.test.home.arpa."));
        assert!(zone.contains("www 60 IN A 192.0.2.10"));
        assert!(zone.contains("@ IN MX 10 mail.test.home.arpa."));
        assert!(zone.contains("txt IN TXT \"hello \\\"world\\\"\""));
        assert!(active.join(CONFIRMED).is_file());

        let manifest = fs::read_to_string(active.join("manifest.json")).unwrap();
        assert!(manifest.contains("\"version\": \"0123456789abcdef\""));
    }

    #[tokio::test]
    async fn renders_extended_record_types() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        let zone = &mut snapshot.zones[0];
        zone.records = vec![
            snapshot_record("caa", RecordType::Caa, "0 issue \"letsencrypt.org\""),
            snapshot_record("ptr", RecordType::Ptr, "host.example"),
            snapshot_record("_443._tcp", RecordType::Tlsa, "3 1 1 aabb"),
            snapshot_record("host", RecordType::Sshfp, "1 1 aabb"),
            snapshot_record("child", RecordType::Ds, "123 13 2 aabb"),
        ];
        publisher.apply(&snapshot).await.unwrap();
        let active = active_directory(directory.path());
        let body = fs::read_to_string(active.join("zones/test.home.arpa.zone")).unwrap();
        assert!(body.contains("caa IN CAA 0 issue \"letsencrypt.org\""));
        assert!(body.contains("ptr IN PTR host.example."));
        assert!(body.contains("_443._tcp IN TLSA 3 1 1 aabb"));
        assert!(body.contains("host IN SSHFP 1 1 aabb"));
        assert!(body.contains("child IN DS 123 13 2 aabb"));
    }

    fn snapshot_record(name: &str, record_type: RecordType, value: &str) -> SnapshotRecord {
        SnapshotRecord {
            id: Uuid::now_v7(),
            name: name.to_owned(),
            record_type,
            ttl: None,
            value: value.to_owned(),
            priority: None,
            weight: None,
            port: None,
        }
    }

    #[tokio::test]
    async fn removes_stale_zone_files_by_switching_releases() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        publisher.apply(&snapshot()).await.unwrap();
        let mut next = snapshot_with_version("fedcba9876543210");
        next.zones[0].name = "next.home.arpa".to_owned();
        publisher.apply(&next).await.unwrap();
        let active = active_directory(directory.path());
        assert!(!active.join("zones/test.home.arpa.zone").exists());
        assert!(active.join("zones/next.home.arpa.zone").exists());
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
        let publisher = publisher(directory.path());
        publisher.apply(&snapshot()).await.unwrap();
        let before = publisher.active_version().unwrap();
        let mut snapshot = snapshot_with_version("1111111111111111");
        let mut other = snapshot.zones[0].clone();
        other.id = Uuid::now_v7();
        other.organization_id = Uuid::now_v7();
        other.organization_slug = "other".to_owned();
        snapshot.zones.push(other);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("duplicate zone name"));
        assert_eq!(publisher.active_version().unwrap(), before);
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
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.organization_id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        snapshot.zones.push(child);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("overlapping zone names"));
        assert!(!directory.path().join(RELEASES).join("x").exists());
        assert!(publisher.active_version().unwrap().is_none());
    }

    #[tokio::test]
    async fn delegation_inside_one_organization_is_allowed() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        snapshot.zones.push(child);
        publisher.apply(&snapshot).await.unwrap();
    }

    #[tokio::test]
    async fn same_slug_with_different_ids_is_not_one_tenant() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        snapshot.zones[0].organization_slug = "shared".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.organization_id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        snapshot.zones.push(child);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("overlapping zone names"));
    }

    #[tokio::test]
    async fn same_id_with_different_slugs_is_one_tenant() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        snapshot.zones[0].name = "example".to_owned();
        snapshot.zones[0].organization_slug = "before".to_owned();
        let mut child = snapshot.zones[0].clone();
        child.id = Uuid::now_v7();
        child.name = "app.example".to_owned();
        child.organization_slug = "after".to_owned();
        snapshot.zones.push(child);
        publisher.apply(&snapshot).await.unwrap();
    }

    #[tokio::test]
    async fn unsafe_zone_names_cannot_escape_the_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        for name in [
            "../../etc/passwd",
            "evil\" { }; zone \"x",
            "evil; zone",
            "evil name",
            "münchen.arpa",
        ] {
            let mut snapshot = snapshot();
            snapshot.zones[0].name = name.to_owned();
            let error = publisher.apply(&snapshot).await.unwrap_err();
            assert!(
                error.to_string().contains("unsafe zone name"),
                "{name:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn duplicate_zone_names_are_case_insensitive() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        let mut other = snapshot.zones[0].clone();
        other.id = Uuid::now_v7();
        other.organization_id = Uuid::now_v7();
        other.name = snapshot.zones[0].name.to_ascii_uppercase();
        snapshot.zones.push(other);
        let error = publisher.apply(&snapshot).await.unwrap_err();
        assert!(error.to_string().contains("duplicate zone name"));
    }

    #[test]
    fn release_integrity_detects_a_tampered_zone_file() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
        let zone = pending.zone_path("test.home.arpa");
        fs::write(&zone, "tampered").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn a_mismatched_verifier_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let signing = SigningKey::from_bytes(&[21u8; 32]);
        let unrelated = SigningKey::from_bytes(&[22u8; 32]);
        let publisher = publisher(directory.path())
            .with_manifest_keys(signing.clone(), unrelated.verifying_key());
        let pending = publisher.stage(&snapshot()).unwrap();
        assert!(
            publisher.activate(&pending).is_err(),
            "a manifest signed by another key must not activate"
        );
        assert!(!release_is_valid(
            pending.directory(),
            Some(&unrelated.verifying_key()),
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn signed_manifest_rejects_any_tampering() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        let verifier = key.verifying_key();
        assert!(release_integrity_ok(
            pending.directory(),
            Some(&verifier),
            SequencePolicy::Optional
        ));

        let manifest_path = pending.directory().join("manifest.json");
        let original = fs::read_to_string(&manifest_path).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_str(&original).unwrap();
        assert!(manifest["signature"].is_string());

        manifest["records"] = serde_json::json!(999);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            Some(&verifier),
            SequencePolicy::Optional
        ));

        let mut unsigned: serde_json::Value = serde_json::from_str(&original).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature");
        fs::write(&manifest_path, serde_json::to_vec(&unsigned).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            Some(&verifier),
            SequencePolicy::Optional
        ));

        fs::write(&manifest_path, &original).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            Some(&verifier),
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn signed_manifest_is_required_during_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();

        let manifest_path = pending.directory().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["version"] = serde_json::json!("forged");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let recovery = publisher.recover().unwrap();
        assert!(recovery.active_release.is_none());
        assert!(!recovery.active_confirmed);
    }

    #[test]
    fn unsigned_manifest_is_not_trusted_during_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("signature");
        fs::write(&manifest_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            Some(&key.verifying_key()),
            SequencePolicy::Required
        ));

        let recovery = publisher.recover().unwrap();
        assert!(recovery.active_release.is_none());
        let stored: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        assert!(stored.get("signature").is_none(), "recovery must not sign");
    }

    #[test]
    fn legacy_manifest_migrates_only_with_a_trusted_digest() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[12u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("signature");
        fs::write(&manifest_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        fs::write(pending.directory().join(SEQUENCE), b"1\n").unwrap();
        let trusted = sha256_hex(&fs::read(&manifest_path).unwrap());

        let held = publisher.lock().unwrap();
        assert!(
            migrate_legacy_manifest(
                pending.directory(),
                &key,
                &trusted,
                None,
                "2026-12-02T00:00:00Z"
            )
            .is_err(),
            "migration must respect the publication lock"
        );
        drop(held);
        assert!(
            migrate_legacy_manifest(
                pending.directory(),
                &key,
                &"00".repeat(32),
                None,
                "2026-12-02T00:00:00Z"
            )
            .is_err(),
            "an unauthorized digest must not migrate"
        );
        let report = migrate_legacy_manifest(
            pending.directory(),
            &key,
            &trusted,
            None,
            "2026-12-02T00:00:00Z",
        )
        .unwrap();
        assert!(report.migrated);
        assert_eq!(
            fs::read_to_string(pending.directory().join(SEQUENCE)).unwrap(),
            report.sequence.to_string()
        );
        assert!(release_is_valid(
            pending.directory(),
            Some(&key.verifying_key()),
            SequencePolicy::Required
        ));
        let migrated: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        assert!(migrated["signature"].is_string());
        assert_eq!(migrated["migration"]["from_sha256"], trusted);

        let again = migrate_legacy_manifest(
            pending.directory(),
            &key,
            &trusted,
            None,
            "2026-12-02T00:01:00Z",
        )
        .unwrap();
        assert!(!again.migrated, "migration must be idempotent");

        let zone = pending.zone_path("test.home.arpa");
        let original = fs::read(&zone).unwrap();
        fs::write(&zone, "tampered").unwrap();
        assert!(
            migrate_legacy_manifest(
                pending.directory(),
                &key,
                &trusted,
                None,
                "2026-12-02T00:02:00Z"
            )
            .is_err(),
            "an already signed but tampered release must fail"
        );
        fs::write(&zone, original).unwrap();
    }

    #[test]
    fn signed_markers_are_bound_to_manifest_and_purpose() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[51u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();

        let verified_path = pending.directory().join(VERIFIED);
        let confirmed_path = pending.directory().join(CONFIRMED);
        assert!(publisher.marker_matches(pending.directory(), VERIFIED));
        assert!(publisher.marker_matches(pending.directory(), CONFIRMED));
        assert_eq!(
            fs::metadata(&verified_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let original = fs::read(&confirmed_path).unwrap();
        let parsed: SignedMarker = serde_json::from_slice(&original).unwrap();
        assert_eq!(parsed.marker_type, CONFIRMED);
        assert_eq!(parsed.format_version, MARKER_FORMAT_VERSION);
        assert_eq!(
            parsed.manifest_sha256,
            sha256_hex(&fs::read(pending.directory().join("manifest.json")).unwrap())
        );

        let marker: serde_json::Value = serde_json::from_slice(&original).unwrap();
        for (field, value) in [
            ("release_version", serde_json::json!("other")),
            ("manifest_sha256", serde_json::json!("00".repeat(32))),
            ("marker_type", serde_json::json!(VERIFIED)),
            ("signature", serde_json::json!("00".repeat(64))),
            ("format_version", serde_json::json!(999)),
        ] {
            let mut tampered = marker.clone();
            tampered[field] = value;
            fs::write(&confirmed_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
            assert!(
                !publisher.marker_matches(pending.directory(), CONFIRMED),
                "tampered {field} must not verify"
            );
        }
        fs::write(
            &confirmed_path,
            br#"{"format_version":1,"format_version":1}"#,
        )
        .unwrap();
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));
        fs::write(&confirmed_path, b"").unwrap();
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));
        fs::write(&confirmed_path, &original).unwrap();

        // A verified marker cannot be used as a confirmed one.
        fs::copy(&verified_path, &confirmed_path).unwrap();
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));
        fs::write(&confirmed_path, &original).unwrap();

        // Copying a marker to another release fails on the manifest hash.
        let other = locked.stage(&snapshot_with_version("other")).unwrap();
        fs::copy(&verified_path, other.directory().join(VERIFIED)).unwrap();
        assert!(!publisher.marker_matches(other.directory(), VERIFIED));

        // Removing a marker means the state is not trusted.
        fs::remove_file(&verified_path).unwrap();
        assert!(!publisher.marker_matches(pending.directory(), VERIFIED));
        locked.mark_verified(&activation).unwrap();
        assert!(publisher.marker_matches(pending.directory(), VERIFIED));

        // A symlink is never accepted as a marker.
        fs::remove_file(&verified_path).unwrap();
        std::os::unix::fs::symlink(&confirmed_path, &verified_path).unwrap();
        assert!(!publisher.marker_matches(pending.directory(), VERIFIED));
    }

    #[test]
    fn legacy_markers_migrate_only_explicitly() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[61u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let version = read_manifest_version(pending.directory()).unwrap();
        fs::write(pending.directory().join(CONFIRMED), &version).unwrap();
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));

        assert!(
            migrate_marker(pending.directory(), "unknown", &key).is_err(),
            "unknown marker types must be rejected"
        );
        assert!(
            migrate_marker(
                pending.directory(),
                CONFIRMED,
                &SigningKey::from_bytes(&[62u8; 32])
            )
            .is_err(),
            "an untrusted key must not migrate"
        );
        assert!(
            migrate_marker(pending.directory(), CONFIRMED, &key).unwrap(),
            "explicit migration must replace the legacy marker"
        );
        assert!(publisher.marker_matches(pending.directory(), CONFIRMED));
        assert!(
            !migrate_marker(pending.directory(), CONFIRMED, &key).unwrap(),
            "migration must be idempotent"
        );
        let marker: SignedMarker =
            serde_json::from_slice(&fs::read(pending.directory().join(CONFIRMED)).unwrap())
                .unwrap();
        assert_eq!(marker.marker_type, CONFIRMED);
    }

    #[test]
    fn a_forged_marker_with_the_right_version_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[74u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        let version = read_manifest_version(pending.directory()).unwrap();
        fs::write(pending.directory().join(CONFIRMED), &version).unwrap();
        assert!(locked.confirm(&activation).is_err());
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));
    }

    #[test]
    fn recovery_does_not_trust_a_tampered_marker() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[71u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        drop(locked);
        fs::write(pending.directory().join(CONFIRMED), "forged").unwrap();
        let recovery = publisher.recover().unwrap();
        assert!(recovery.active_release.is_some());
        assert!(!recovery.active_confirmed);
    }

    #[cfg(unix)]
    #[test]
    fn a_marker_write_failure_does_not_confirm_the_release() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[72u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        let mode = fs::metadata(pending.directory())
            .unwrap()
            .permissions()
            .mode();
        fs::set_permissions(pending.directory(), fs::Permissions::from_mode(0o555)).unwrap();
        let writable = fs::write(pending.directory().join(".probe"), b"x").is_ok();
        let result = locked.confirm(&activation);
        fs::set_permissions(pending.directory(), fs::Permissions::from_mode(mode)).unwrap();
        let _ = fs::remove_file(pending.directory().join(".probe"));
        if writable {
            return; // running as root: permissions cannot reproduce the fault
        }
        assert!(result.is_err());
        assert!(!publisher.marker_matches(pending.directory(), CONFIRMED));
    }

    #[test]
    fn manifest_key_rotation_requires_the_old_signature() {
        let directory = tempfile::tempdir().unwrap();
        let old = SigningKey::from_bytes(&[41u8; 32]);
        let new = SigningKey::from_bytes(&[42u8; 32]);
        let unrelated = SigningKey::from_bytes(&[43u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(old.clone());
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        let old_verified = fs::read(pending.directory().join(VERIFIED)).unwrap();
        let old_confirmed = fs::read(pending.directory().join(CONFIRMED)).unwrap();
        drop(locked);

        assert!(
            rotate_manifest_key(
                pending.directory(),
                &unrelated.verifying_key(),
                &new,
                "2026-12-02T00:00:00Z"
            )
            .is_err(),
            "an unrelated old key must not rotate"
        );
        assert!(
            rotate_manifest_key(
                pending.directory(),
                &old.verifying_key(),
                &new,
                "2026-12-02T00:00:00Z"
            )
            .unwrap()
            .rotated
        );
        let rotated_publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        )
        .with_manifest_signing_key(new.clone());
        assert!(rotated_publisher.marker_matches(pending.directory(), VERIFIED));
        assert!(rotated_publisher.marker_matches(pending.directory(), CONFIRMED));
        assert!(release_is_valid(
            pending.directory(),
            Some(&new.verifying_key()),
            SequencePolicy::Required
        ));
        assert!(!release_is_valid(
            pending.directory(),
            Some(&old.verifying_key()),
            SequencePolicy::Required
        ));
        // Simulate an interruption after the manifest was re-signed but before
        // the markers were reissued.
        fs::write(pending.directory().join(VERIFIED), &old_verified).unwrap();
        fs::write(pending.directory().join(CONFIRMED), &old_confirmed).unwrap();
        assert!(
            !rotate_manifest_key(
                pending.directory(),
                &old.verifying_key(),
                &new,
                "2026-12-02T00:01:00Z"
            )
            .unwrap()
            .rotated,
            "rotation must be idempotent with the new key"
        );
        assert!(rotated_publisher.marker_matches(pending.directory(), VERIFIED));
        assert!(rotated_publisher.marker_matches(pending.directory(), CONFIRMED));
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(pending.directory().join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["rotations"].as_array().unwrap().len(), 1);
        assert!(manifest["rotations"][0]["previous_manifest_sha256"].is_string());

        let zone = pending.zone_path("test.home.arpa");
        fs::write(&zone, "tampered").unwrap();
        assert!(
            rotate_manifest_key(
                pending.directory(),
                &new.verifying_key(),
                &new,
                "2026-12-02T00:02:00Z"
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_manifest_without_hashes_is_not_migrated() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key.clone());
        let pending = publisher.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("files");
        legacy.as_object_mut().unwrap().remove("zone_serials");
        legacy.as_object_mut().unwrap().remove("signature");
        fs::write(&manifest_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let trusted = sha256_hex(&fs::read(&manifest_path).unwrap());
        assert!(
            migrate_legacy_manifest(
                pending.directory(),
                &key,
                &trusted,
                None,
                "2026-12-02T00:00:00Z"
            )
            .is_err()
        );
        assert!(!release_is_valid(
            pending.directory(),
            Some(&key.verifying_key()),
            SequencePolicy::Required
        ));
    }

    #[test]
    fn release_integrity_detects_manifest_and_path_corruption() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let original = fs::read_to_string(&manifest_path).unwrap();

        fs::write(&manifest_path, "not json").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
        fs::write(&manifest_path, &original).unwrap();

        let mut manifest: serde_json::Value = serde_json::from_str(&original).unwrap();
        manifest["files"] = serde_json::json!({ "/etc/passwd": "00" });
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));

        manifest["files"] = serde_json::json!({ "../escape": "00" });
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));

        fs::write(&manifest_path, &original).unwrap();
        fs::remove_file(pending.zone_path("test.home.arpa")).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn release_integrity_rejects_symlinked_and_unlisted_files() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let zone = pending.zone_path("test.home.arpa");
        let content = fs::read(&zone).unwrap();
        let outside = directory.path().join("outside.zone");
        fs::write(&outside, &content).unwrap();
        fs::remove_file(&zone).unwrap();
        std::os::unix::fs::symlink(&outside, &zone).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));

        fs::remove_file(&zone).unwrap();
        fs::write(&zone, &content).unwrap();
        fs::write(pending.directory().join("unexpected.txt"), "x").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn release_integrity_detects_named_conf_tampering() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let named_conf = pending.directory().join("named.conf");
        fs::write(&named_conf, "options {};").unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["files"]["named.conf"] = serde_json::Value::String(sha256_hex(b"options {};"));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
        fs::write(&named_conf, "options { };").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn recovery_skips_a_corrupt_confirmed_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();
        fs::write(second.zone_path("test.home.arpa"), "corrupt").unwrap();

        fs::remove_file(directory.path().join(CURRENT)).unwrap();
        let recovery = publisher.recover().unwrap();
        assert_eq!(recovery.active_version.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn a_bind_release_requires_verified_before_confirmation() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let named_conf = pending.directory().join("named.conf");
        fs::write(&named_conf, "options {};").unwrap();
        let manifest_path = pending.directory().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["files"]["named.conf"] = serde_json::Value::String(sha256_hex(b"options {};"));
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        assert!(publisher.confirm(&activation).is_err());
        publisher.mark_verified(&activation).unwrap();
        publisher.confirm(&activation).unwrap();
    }

    #[test]
    fn recovery_discards_a_corrupt_current_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();
        fs::write(second.zone_path("test.home.arpa"), "corrupt").unwrap();

        let recovery = publisher.recover().unwrap();
        assert_eq!(recovery.active_version.as_deref(), Some("0123456789abcdef"));
        assert!(!second_activation.directory().join(CONFIRMED).is_file());
    }

    #[test]
    fn stale_activation_cannot_confirm_or_rollback_another_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();

        assert!(publisher.confirm(&first_activation).is_err());
        assert!(publisher.rollback(&first_activation).is_err());
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("bbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn rollback_refuses_a_corrupt_previous_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();
        fs::write(first.zone_path("test.home.arpa"), "corrupt").unwrap();

        assert!(publisher.rollback(&second_activation).is_err());
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("bbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn confirm_rejects_a_manifest_version_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        let manifest_path = activation.directory().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["version"] = serde_json::Value::String("other".to_owned());
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(publisher.confirm(&activation).is_err());
    }

    #[test]
    fn release_integrity_rejects_unhashed_named_conf_and_hidden_files() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        fs::write(pending.directory().join("named.conf"), "options {};").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
        fs::remove_file(pending.directory().join("named.conf")).unwrap();
        fs::write(pending.directory().join(".evil"), "x").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn sequence_never_moves_backwards_when_the_root_counter_is_reset() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&first).unwrap();
        publisher.confirm(&activation).unwrap();
        fs::write(directory.path().join(SEQUENCE_FILE), "0").unwrap();
        assert_eq!(publisher.next_sequence().unwrap(), 2);
    }

    #[test]
    fn lock_refuses_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, directory.path().join(".publish.lock")).unwrap();
        let publisher = publisher(directory.path());
        assert!(publisher.lock().is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn network_filesystems_are_rejected() {
        for magic in [
            0x6969,
            0xFF53_4D42,
            0xFE53_4D42,
            0x5346_414F,
            0x0102_1997,
            0x6573_5546,
        ] {
            assert!(is_network_filesystem(magic), "{magic:#x} must be rejected");
        }
        for magic in [0xEF53, 0x5846_5342, 0x9123_683E, 0x794C_7630] {
            assert!(!is_network_filesystem(magic), "{magic:#x} is local");
        }
    }

    #[test]
    fn lock_works_on_local_storage() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let lock = publisher.lock().unwrap();
        assert!(publisher.lock().is_err(), "the lock is exclusive");
        drop(lock);
        assert!(publisher.lock().is_ok());
    }

    #[test]
    fn sequence_overflow_is_an_explicit_error_and_is_not_rewritten() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let path = directory.path().join(SEQUENCE_FILE);
        fs::write(&path, u64::MAX.to_string()).unwrap();
        assert!(publisher.next_sequence().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), u64::MAX.to_string());
    }

    #[test]
    fn corrupt_sequence_is_an_explicit_error_and_is_not_rewritten() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let path = directory.path().join(SEQUENCE_FILE);
        fs::write(&path, "not-a-number").unwrap();
        assert!(publisher.next_sequence().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "not-a-number");
    }

    #[cfg(unix)]
    #[test]
    fn sequence_write_failure_keeps_the_previous_value() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let path = directory.path().join(SEQUENCE_FILE);
        fs::write(&path, "7").unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = publisher.next_sequence();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "7");
    }

    #[test]
    fn corrupt_release_sequence_cannot_be_confirmed() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        fs::write(activation.directory().join(SEQUENCE), "bad").unwrap();
        assert!(publisher.confirm(&activation).is_err());
    }

    #[test]
    fn sequence_is_mandatory_and_hashed_after_activation() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Required
        ));

        publisher.activate(&pending).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Required
        ));

        let sequence_path = pending.directory().join(SEQUENCE);
        let original = fs::read(&sequence_path).unwrap();
        fs::write(&sequence_path, "9999").unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Required
        ));
        fs::write(&sequence_path, &original).unwrap();
        assert!(release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Required
        ));

        let manifest_path = pending.directory().join("manifest.json");
        let original_manifest = fs::read(&manifest_path).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
        manifest["files"].as_object_mut().unwrap().remove(SEQUENCE);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));

        fs::write(&manifest_path, &original_manifest).unwrap();
        fs::remove_file(&sequence_path).unwrap();
        assert!(!release_integrity_ok(
            pending.directory(),
            None,
            SequencePolicy::Optional
        ));
    }

    #[test]
    fn next_sequence_fails_closed_when_releases_cannot_be_enumerated() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let lock = publisher.lock().unwrap();
        drop(lock);
        fs::remove_dir_all(directory.path().join(RELEASES)).unwrap();
        assert!(publisher.next_sequence().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn next_sequence_fails_closed_when_a_release_is_unreadable() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let lock = publisher.lock().unwrap();
        drop(lock);
        let release = directory.path().join(RELEASES).join("broken");
        fs::create_dir(&release).unwrap();
        let sequence = release.join(SEQUENCE);
        fs::write(&sequence, "3").unwrap();
        fs::set_permissions(&sequence, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_to_string(&sequence).is_ok();
        let result = publisher.next_sequence();
        fs::set_permissions(&sequence, fs::Permissions::from_mode(0o644)).unwrap();
        if readable {
            return; // running as root: permissions cannot reproduce the fault
        }
        assert!(result.is_err());
    }

    #[test]
    fn next_sequence_ignores_non_release_entries() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let lock = publisher.lock().unwrap();
        drop(lock);
        fs::write(directory.path().join(RELEASES).join("README"), "x").unwrap();
        fs::write(directory.path().join(RELEASES).join(".tmp"), "x").unwrap();
        assert_eq!(publisher.next_sequence().unwrap(), 1);
    }

    #[test]
    fn next_sequence_rejects_a_corrupt_release_sequence() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let lock = publisher.lock().unwrap();
        drop(lock);
        let release = directory.path().join(RELEASES).join("broken");
        fs::create_dir(&release).unwrap();
        fs::write(release.join(SEQUENCE), "not-a-number").unwrap();
        assert!(publisher.next_sequence().is_err());
        assert!(!directory.path().join(SEQUENCE_FILE).exists());
    }

    #[test]
    fn concurrent_publishers_do_not_share_a_sequence() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let publisher = publisher.clone();
            handles.push(std::thread::spawn(move || match publisher.lock() {
                Ok(_lock) => Ok(publisher.next_sequence().unwrap()),
                Err(error) => Err(error),
            }));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let mut sequences: Vec<u64> = results
            .iter()
            .filter_map(|result| result.as_ref().ok().copied())
            .collect();
        sequences.sort_unstable();
        sequences.dedup();
        assert_eq!(
            sequences.len(),
            results.iter().filter(|r| r.is_ok()).count()
        );
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(_) | Err(PublishError::Busy)))
        );
        assert_eq!(
            publisher.next_sequence().unwrap(),
            u64::try_from(sequences.len()).unwrap() + 1
        );
    }

    #[test]
    fn recovery_uses_the_persisted_activation_sequence_not_mtime() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();

        // Make the older release look newer to the filesystem.
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3_600);
        fs::File::open(first_activation.directory())
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(future))
            .unwrap();
        fs::remove_file(directory.path().join(CURRENT)).unwrap();

        let recovery = publisher.recover().unwrap();
        assert_eq!(recovery.active_version.as_deref(), Some("bbbbbbbbbbbbbbbb"));
    }

    #[test]
    fn locked_guard_is_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let _first = publisher.locked().unwrap();
        assert!(publisher.locked().is_err());
    }

    #[test]
    fn only_one_publication_lock_is_granted() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.lock().unwrap();
        assert!(matches!(publisher.lock(), Err(PublishError::Busy)));
        drop(first);
        publisher.lock().expect("lock released");
    }

    #[test]
    fn recovery_restores_the_newest_confirmed_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&first).unwrap();
        publisher.confirm(&activation).unwrap();
        fs::remove_file(directory.path().join(CURRENT)).unwrap();

        let recovery = publisher.recover().unwrap();
        assert!(recovery.restored);
        assert_eq!(recovery.active_version.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn recovery_keeps_an_unconfirmed_active_release_instead_of_reverting_it() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_directory = second.directory().to_path_buf();
        publisher.activate(&second).unwrap();
        let recovery = publisher.recover().unwrap();
        assert_eq!(recovery.active_version.as_deref(), Some("bbbbbbbbbbbbbbbb"));
        assert!(!recovery.restored);
        assert!(!recovery.active_confirmed);
        assert!(!recovery.active_verified);
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("bbbbbbbbbbbbbbbb")
        );
        assert!(second_directory.exists());
    }

    #[test]
    fn recovery_repairs_a_malformed_current_pointer() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        fs::remove_file(directory.path().join(CURRENT)).unwrap();
        std::os::unix::fs::symlink("../../etc", directory.path().join(CURRENT)).unwrap();
        let recovery = publisher.recover().unwrap();
        assert!(recovery.restored);
        assert_eq!(recovery.active_version.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn recovery_without_current_keeps_the_only_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let release = pending.directory().to_path_buf();
        drop(pending);
        let recovery = publisher.recover().unwrap();
        assert!(recovery.active_version.is_none());
        assert!(release.exists());
    }

    #[test]
    fn recovery_removes_abandoned_candidates() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&first).unwrap();
        publisher.confirm(&activation).unwrap();
        let pending = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let abandoned = pending.directory().to_path_buf();
        drop(pending);
        assert!(abandoned.is_dir());
        publisher.recover().unwrap();
        assert!(!abandoned.exists());
    }

    #[test]
    fn activation_keeps_the_previous_release_until_confirmed() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();
        let first_directory = first_activation.directory().to_path_buf();

        let second = publisher
            .stage(&snapshot_with_version("aaaaaaaaaaaaaaaa"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        assert!(first_directory.is_dir());
        assert!(publisher.rollback(&second_activation).unwrap());
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
        publisher.discard(&second).unwrap();
    }

    #[test]
    fn replaying_current_requires_a_signed_rollback_marker() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[75u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let snapshot_a = snapshot_with_version("aaaa");
        let first = locked.stage(&snapshot_a).unwrap();
        locked
            .write_release_file(&first, "named.conf", b"options {};")
            .unwrap();
        let first_activation = locked.activate(&first).unwrap();
        locked.mark_verified(&first_activation).unwrap();
        locked.confirm(&first_activation).unwrap();

        let snapshot_b = snapshot_with_version("bbbb");
        let second = locked.stage(&snapshot_b).unwrap();
        locked
            .write_release_file(&second, "named.conf", b"options {};")
            .unwrap();
        let second_activation = locked.activate(&second).unwrap();
        locked.mark_verified(&second_activation).unwrap();
        locked.confirm(&second_activation).unwrap();
        drop(locked);

        publisher
            .set_current(&first_activation.release_name)
            .unwrap();
        let recovery = publisher.recover().unwrap();
        assert_eq!(
            recovery.active_release.as_deref(),
            Some(second_activation.release_name.as_str())
        );
        assert!(recovery.restored);

        assert!(publisher.rollback(&second_activation).unwrap());
        assert!(publisher.marker_matches(first.directory(), ROLLBACK));
        let recovery = publisher.recover().unwrap();
        assert_eq!(
            recovery.active_release.as_deref(),
            Some(first_activation.release_name.as_str())
        );
        assert!(!recovery.restored);

        // A later confirmation consumes rollback authorizations: replaying the
        // old release now needs a fresh signed rollback marker.
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        )
        .with_manifest_signing_key(SigningKey::from_bytes(&[75u8; 32]));
        let locked = publisher.locked().unwrap();
        let third = locked.stage(&snapshot_with_version("cccc")).unwrap();
        locked
            .write_release_file(&third, "named.conf", b"options {};")
            .unwrap();
        let third_activation = locked.activate(&third).unwrap();
        locked.mark_verified(&third_activation).unwrap();
        locked.confirm(&third_activation).unwrap();
        drop(locked);
        assert!(!first.directory().join(ROLLBACK).exists());
        publisher
            .set_current(&first_activation.release_name)
            .unwrap();
        let recovery = publisher.recover().unwrap();
        assert_eq!(
            recovery.active_release.as_deref(),
            Some(third_activation.release_name.as_str())
        );
    }

    #[test]
    fn rollback_marker_temporaries_do_not_invalidate_a_release() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[76u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        fs::write(
            pending.directory().join(".rollback-0123456789abcdef"),
            "partial",
        )
        .unwrap();
        assert!(publisher.release_is_valid(pending.directory()));
    }

    #[cfg(unix)]
    #[test]
    fn a_group_writable_store_is_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o775)).unwrap();
        let publisher = publisher(directory.path());
        assert!(publisher.lock().is_err());
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(publisher.lock().is_ok());
    }

    #[test]
    fn concurrent_writer_ignoring_the_lock_cannot_get_a_tampered_marker() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[80u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        drop(locked);

        let manifest_path = pending.directory().join("manifest.json");
        let original = fs::read(&manifest_path).unwrap();
        let original_hash = sha256_hex(&original);
        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));
        let writer = {
            let stop = stop.clone();
            let barrier = barrier.clone();
            let manifest_path = manifest_path.clone();
            let original = original.clone();
            std::thread::spawn(move || {
                barrier.wait();
                while !stop.load(Ordering::SeqCst) {
                    fs::write(&manifest_path, b"{}").unwrap();
                    fs::write(&manifest_path, &original).unwrap();
                    std::thread::yield_now();
                }
            })
        };
        barrier.wait();
        let mut succeeded = false;
        for _ in 0..200 {
            if publisher.confirm(&activation).is_ok() {
                succeeded = true;
                break;
            }
            std::thread::yield_now();
        }
        stop.store(true, Ordering::SeqCst);
        writer.join().unwrap();
        fs::write(&manifest_path, &original).unwrap();

        if succeeded {
            assert!(publisher.marker_matches(pending.directory(), CONFIRMED));
            assert!(publisher.release_is_valid(pending.directory()));
            let marker: SignedMarker =
                serde_json::from_slice(&fs::read(pending.directory().join(CONFIRMED)).unwrap())
                    .unwrap();
            assert_eq!(marker.manifest_sha256, original_hash);
        } else {
            assert!(
                !publisher.marker_matches(pending.directory(), CONFIRMED),
                "a failed confirmation must not leave an acceptable marker"
            );
        }
    }

    #[test]
    fn marker_commit_rejects_a_zone_file_swapped_after_validation() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[81u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let version = read_manifest_version(pending.directory()).unwrap();
        let prepared = publisher
            .prepare_marker(pending.directory(), VERIFIED, &version)
            .unwrap();
        let zone = pending.zone_path("test.home.arpa");
        fs::write(&zone, "tampered").unwrap();
        assert!(
            publisher
                .commit_marker(pending.directory(), VERIFIED, &version, &prepared)
                .is_err()
        );
        assert!(!pending.directory().join(VERIFIED).exists());

        fs::remove_file(&zone).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &zone).unwrap();
        assert!(
            publisher
                .commit_marker(pending.directory(), VERIFIED, &version, &prepared)
                .is_err()
        );
        assert!(!pending.directory().join(VERIFIED).exists());
    }

    #[test]
    fn marker_commit_rejects_a_manifest_swapped_after_validation() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[79u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        publisher.activate(&pending).unwrap();
        let version = read_manifest_version(pending.directory()).unwrap();
        let prepared = publisher
            .prepare_marker(pending.directory(), VERIFIED, &version)
            .unwrap();
        fs::write(pending.directory().join("manifest.json"), b"{}").unwrap();
        assert!(
            publisher
                .commit_marker(pending.directory(), VERIFIED, &version, &prepared)
                .is_err()
        );
        assert!(!pending.directory().join(VERIFIED).exists());
    }

    #[test]
    fn confirmed_state_requires_current_integrity_and_anchor_consistency() {
        let directory = tempfile::tempdir().unwrap();
        let anchor_dir = tempfile::tempdir().unwrap();
        let anchor_path = anchor_dir.path().join("state.anchor");
        let key = SigningKey::from_bytes(&[82u8; 32]);
        let publisher = publisher(directory.path())
            .with_manifest_signing_key(key)
            .with_state_anchor(&anchor_path);
        let locked = publisher.locked().unwrap();
        assert_eq!(publisher.confirmed_release_state().unwrap(), None);
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        assert!(
            publisher.confirmed_release_state().is_err(),
            "an activated but unconfirmed release is not confirmed state"
        );
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        drop(locked);
        assert_eq!(
            publisher.confirmed_release_state().unwrap(),
            Some((activation.release_name.clone(), 1))
        );

        fs::write(&anchor_path, "not json").unwrap();
        assert!(publisher.confirmed_release_state().is_err());
        let higher = serde_json::json!({
            "format_version": 1,
            "sequence": 99,
            "release_name": activation.release_name,
            "release_version": activation.version,
        });
        fs::write(&anchor_path, serde_json::to_vec(&higher).unwrap()).unwrap();
        assert!(publisher.confirmed_release_state().is_err());

        let manifest = pending.directory().join("manifest.json");
        let original = fs::read(&manifest).unwrap();
        fs::write(&manifest, b"{}").unwrap();
        assert!(publisher.confirmed_release_state().is_err());
        fs::write(&manifest, original).unwrap();
        fs::remove_file(directory.path().join(CURRENT)).unwrap();
        assert!(
            publisher.confirmed_release_state().is_err(),
            "a missing current with publication state must not look like bootstrap"
        );
    }

    #[test]
    fn rollback_annotation_preserves_the_signed_candidate() {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[83u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .annotate_rollback(
                &pending,
                "source-release",
                "source-version",
                "2026-12-02T00:00:00Z",
            )
            .unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(pending.directory().join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["rollback_from"], "source-release");
        assert_eq!(manifest["rollback_from_version"], "source-version");
        assert!(manifest["signature"].is_string());
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        let snapshot = publisher.read_snapshot(pending.directory()).unwrap();
        assert_eq!(snapshot.version, "0123456789abcdef");
    }

    #[test]
    fn snapshot_source_requires_verified_and_confirmed_release() {
        let directory = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[84u8; 32]);
        let publisher = publisher(directory.path()).with_manifest_signing_key(key);
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        assert!(publisher.read_snapshot(pending.directory()).is_err());
        locked.mark_verified(&activation).unwrap();
        assert!(publisher.read_snapshot(pending.directory()).is_err());
        locked.confirm(&activation).unwrap();
        assert_eq!(
            publisher
                .read_snapshot(pending.directory())
                .unwrap()
                .version,
            "0123456789abcdef"
        );

        let confirmed_path = pending.directory().join(CONFIRMED);
        let verified_path = pending.directory().join(VERIFIED);
        let confirmed = fs::read(&confirmed_path).unwrap();
        let verified = fs::read(&verified_path).unwrap();
        fs::write(&confirmed_path, "forged").unwrap();
        assert!(publisher.read_snapshot(pending.directory()).is_err());
        fs::write(&confirmed_path, &confirmed).unwrap();
        fs::write(&verified_path, "forged").unwrap();
        assert!(publisher.read_snapshot(pending.directory()).is_err());
        fs::write(&verified_path, &verified).unwrap();

        let snapshot_path = pending.directory().join("snapshot.json");
        let original = fs::read(&snapshot_path).unwrap();
        fs::write(&snapshot_path, b"{}").unwrap();
        assert!(publisher.read_snapshot(pending.directory()).is_err());
        fs::write(&snapshot_path, original).unwrap();

        assert!(
            publisher.read_snapshot(external.path()).is_err(),
            "directories outside the release store must be rejected"
        );
        let link = directory.path().join(RELEASES).join("linked-release");
        std::os::unix::fs::symlink(pending.directory(), &link).unwrap();
        assert!(publisher.read_snapshot(&link).is_err());
    }

    #[test]
    fn unsigned_markers_require_an_explicit_opt_in() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        );
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot()).unwrap();
        locked
            .write_release_file(&pending, "named.conf", b"options {};")
            .unwrap();
        let activation = locked.activate(&pending).unwrap();
        assert!(locked.mark_verified(&activation).is_err());
        assert!(!publisher.marker_matches(pending.directory(), VERIFIED));
    }

    #[test]
    fn external_anchor_detects_a_restored_store() {
        let directory = tempfile::tempdir().unwrap();
        let anchor_dir = tempfile::tempdir().unwrap();
        let anchor_path = anchor_dir.path().join("state.anchor");
        let key = SigningKey::from_bytes(&[78u8; 32]);
        let publisher = publisher(directory.path())
            .with_manifest_signing_key(key)
            .with_state_anchor(&anchor_path);
        let locked = publisher.locked().unwrap();
        let first = locked.stage(&snapshot_with_version("aaaa")).unwrap();
        locked
            .write_release_file(&first, "named.conf", b"options {};")
            .unwrap();
        let first_activation = locked.activate(&first).unwrap();
        locked.mark_verified(&first_activation).unwrap();
        locked.confirm(&first_activation).unwrap();

        let second = locked.stage(&snapshot_with_version("bbbb")).unwrap();
        locked
            .write_release_file(&second, "named.conf", b"options {};")
            .unwrap();
        let second_activation = locked.activate(&second).unwrap();
        locked.mark_verified(&second_activation).unwrap();
        locked.confirm(&second_activation).unwrap();
        drop(locked);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&anchor_path).unwrap()).unwrap();
        assert_eq!(value["sequence"], 2);
        assert_eq!(value["release_name"], second_activation.release_name);

        // Restore an older store: current points to A and B is gone, but the
        // external anchor still records B.
        publisher
            .set_current(&first_activation.release_name)
            .unwrap();
        fs::remove_dir_all(second.directory()).unwrap();
        assert!(publisher.recover().is_err());
    }

    #[test]
    fn confirmation_is_idempotent_and_validates_the_marker() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        publisher.confirm(&activation).unwrap();
        publisher
            .confirm(&activation)
            .expect("second confirm is a no-op");

        fs::write(activation.directory().join(CONFIRMED), "different").unwrap();
        assert!(publisher.confirm(&activation).is_err());
        assert!(!publisher.recover().unwrap().active_confirmed);
    }

    #[test]
    fn discard_refuses_to_remove_the_release_current_points_to() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let directory_to_keep = pending.directory().to_path_buf();
        publisher.activate(&pending).unwrap();
        assert!(publisher.discard(&pending).is_err());
        assert!(directory_to_keep.exists());
    }

    #[test]
    fn activating_after_an_unconfirmed_current_rolls_back_to_the_last_confirmed() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        publisher.activate(&second).unwrap();

        let third = publisher
            .stage(&snapshot_with_version("cccccccccccccccc"))
            .unwrap();
        let third_activation = publisher.activate(&third).unwrap();
        assert_eq!(
            third_activation
                .previous
                .as_ref()
                .map(|(name, _)| name.clone()),
            Some(first_activation.release_name.clone())
        );
    }

    #[test]
    fn prune_preserves_unsigned_legacy_releases_for_migration() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&first).unwrap();
        publisher.confirm(&activation).unwrap();

        let legacy = publisher
            .stage(&snapshot_with_version("legacy-unsigned"))
            .unwrap();
        fs::write(legacy.directory().join(CONFIRMED), "legacy-unsigned").unwrap();
        assert!(manifest_is_unsigned_legacy(legacy.directory()));
        publisher
            .prune(Some(&activation.release_name), None)
            .unwrap();
        assert!(
            legacy.directory().is_dir(),
            "an unsigned legacy release must survive pruning until migrated"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_prune_failure_does_not_undo_a_durable_confirmation() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        let releases = directory.path().join(RELEASES);
        fs::set_permissions(&releases, fs::Permissions::from_mode(0o555)).unwrap();
        let result = publisher.confirm(&second_activation);
        fs::set_permissions(&releases, fs::Permissions::from_mode(0o755)).unwrap();
        result.expect("confirmation marker is durable");
        assert!(second_activation.directory().join(CONFIRMED).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_confirmation_write_failure_does_not_confirm_the_release() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        let release = activation.directory().to_path_buf();
        fs::set_permissions(&release, fs::Permissions::from_mode(0o555)).unwrap();
        let result = publisher.confirm(&activation);
        fs::set_permissions(&release, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert!(!publisher.recover().unwrap().active_confirmed);
    }

    #[test]
    fn first_publication_has_no_rollback_target() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let pending = publisher.stage(&snapshot()).unwrap();
        let activation = publisher.activate(&pending).unwrap();
        assert!(!publisher.rollback(&activation).unwrap());
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
    }

    #[test]
    fn a_failed_activation_keeps_the_previous_release() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();

        let second = publisher
            .stage(&snapshot_with_version("bbbbbbbbbbbbbbbb"))
            .unwrap();
        let link = directory.path().join(CURRENT);
        fs::remove_file(&link).unwrap();
        fs::create_dir(&link).unwrap();
        fs::write(link.join("blocked"), b"x").unwrap();
        assert!(publisher.activate(&second).is_err());
        assert!(first_activation.directory().is_dir());

        fs::remove_dir_all(&link).unwrap();
        publisher
            .set_current(first_activation.release_name())
            .unwrap();
        assert_eq!(
            publisher.active_version().unwrap().as_deref(),
            Some("0123456789abcdef")
        );
    }

    #[test]
    fn release_store_must_not_be_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), directory.path().join(RELEASES)).unwrap();
        let publisher = publisher(directory.path());
        assert!(publisher.stage(&snapshot()).is_err());
    }

    #[tokio::test]
    async fn fake_publisher_records_applied_snapshots() {
        let fake = FakePublisher::new();
        let snapshot = snapshot();
        fake.apply(&snapshot).await.unwrap();
        assert_eq!(fake.applied().len(), 1);
        assert_eq!(fake.applied()[0].version, snapshot.version);
    }
    fn parse_record(line: &str) -> ZoneRecord {
        ZoneRecord::parse_axfr_line(line).unwrap()
    }

    #[test]
    fn axfr_parser_normalizes_equivalent_records() {
        assert_eq!(
            parse_record("www.example. 300 IN A 192.0.2.1"),
            parse_record("WWW.EXAMPLE 300 in a 192.0.2.1")
        );
        assert_eq!(
            parse_record("www.example. 300 IN AAAA 2001:0db8::1"),
            parse_record("www.example. 300 IN AAAA 2001:db8:0:0:0:0:0:1")
        );
        assert_eq!(
            parse_record("alias.example. 300 IN CNAME Target.Example."),
            parse_record("ALIAS.EXAMPLE. 300 IN CNAME target.example")
        );
        assert_eq!(
            parse_record("txt.example. 300 IN TXT \"a\" \"b\""),
            parse_record("txt.example. 300 IN TXT \"a\" \"b\"")
        );
        assert_eq!(
            parse_record("txt.example. 300 IN TXT \"\\097\""),
            parse_record("txt.example. 300 IN TXT \"a\"")
        );
        assert_eq!(
            parse_record("caa.example. 300 IN CAA 0 ISSUE \"letsencrypt.org\""),
            parse_record("caa.example. 300 IN CAA 0 issue \"letsencrypt.org\"")
        );
        assert_eq!(
            parse_record("ds.example. 300 IN DS 12345 13 2 AABBCCDD"),
            parse_record("ds.example. 300 IN DS 12345 13 2 aabbccdd")
        );
        assert_eq!(
            parse_record("tlsa.example. 300 IN TLSA 3 1 1 AABBCC"),
            parse_record("tlsa.example. 300 IN TLSA 3 1 1 aabbcc")
        );
        let hex = "8acb6f3d771d7805a8acb6f3d771d7805a8acb6f3d771d7805a8acb6f3d771d7805a";
        let (first, second) = hex.split_at(56);
        assert_eq!(
            parse_record(&format!("ds.example. 300 IN DS 19718 13 2 {hex}")),
            parse_record(&format!(
                "ds.example. 300 IN DS 19718 13 2 {first} {second}"
            ))
        );
        assert_eq!(
            parse_record(&format!("sshfp.example. 300 IN SSHFP 4 2 {hex}")),
            parse_record(&format!("sshfp.example. 300 IN SSHFP 4 2 {first} {second}"))
        );
        assert_eq!(
            parse_record(&format!("tlsa.example. 300 IN TLSA 3 1 1 {hex}")),
            parse_record(&format!("tlsa.example. 300 IN TLSA 3 1 1 {first} {second}"))
        );
    }

    #[test]
    fn axfr_parser_detects_real_differences() {
        let base = parse_record("www.example. 300 IN A 192.0.2.1");
        assert_ne!(base, parse_record("www.example. 600 IN A 192.0.2.1"));
        assert_ne!(base, parse_record("other.example. 300 IN A 192.0.2.1"));
        assert_ne!(base, parse_record("www.example. 300 IN A 192.0.2.2"));
        assert_ne!(
            parse_record("txt.example. 300 IN TXT \"a\" \"b\""),
            parse_record("txt.example. 300 IN TXT \"ab\"")
        );
    }

    #[test]
    fn axfr_parser_rejects_malformed_and_unsupported_records() {
        for line in [
            "",
            "www.example. 300 IN",
            "www.example. 300 CH A 192.0.2.1",
            "www.example. 300 IN A not-an-ip",
            "www.example. 300 IN TXT unquoted",
            "www.example. 300 IN UNKNOWN value",
            "www.example. 300 IN A 192.0.2.1 extra",
            "www.example. 300 IN MX 10 mail.example extra",
        ] {
            assert!(
                ZoneRecord::parse_axfr_line(line).is_err(),
                "{line:?} must be rejected"
            );
        }
    }

    #[test]
    fn duplicate_axfr_records_collapse_semantically() {
        let records: BTreeSet<ZoneRecord> = [
            "www.example. 300 IN A 192.0.2.1",
            "WWW.EXAMPLE. 300 IN A 192.0.2.1",
        ]
        .into_iter()
        .map(parse_record)
        .collect();
        assert_eq!(records.len(), 1);
    }
}
