//! Engine-neutral DNS publishing.
//!
//! NeoDNS owns zones, validation and permissions. A DNS engine is an adapter
//! behind [`DnsPublisher`]; the domain never depends on BIND, PowerDNS or a
//! custom server. [`FilePublisher`] is the first adapter and writes a normalized
//! zone set that any engine agent can consume.
//!
//! Publications are transactional. [`FilePublisher`] stages a complete,
//! inactive release; the agent validates it and only then activates it, which
//! switches the `current` symlink with one `rename(2)`. The previous release is
//! kept until confirmation succeeds, so a failed publication can roll back
//! without touching the active configuration.

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use fs2::FileExt as _;
use neodns_core::{RecordType, Snapshot, SnapshotZone};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod axfr;
mod bind_conf;
mod manifest;
mod markers;
mod migration;
mod recovery;
mod release;
mod render;
pub use axfr::{ZoneRdata, ZoneRecord, canonical_zone_records};
pub use bind_conf::{BindConf, render_named_conf, safe_acl, safe_path, safe_value};
#[cfg(test)]
use manifest::release_is_valid;
use manifest::{
    manifest_signature_ok, persist_manifest, read_manifest_version, release_integrity_ok,
    sha256_hex, sign_manifest,
};
#[cfg(test)]
use markers::SignedMarker;
use markers::{
    PreparedMarker, build_signed_marker, legacy_marker_matches, signed_marker_matches,
    write_signed_marker,
};
#[cfg(test)]
use migration::manifest_is_unsigned_legacy;
pub use migration::{
    MigrationReport, RotationReport, migrate_legacy_manifest, migrate_marker, rotate_manifest_key,
};
#[cfg(test)]
use render::quote_txt;
use render::{finish_name, is_subdomain, render_record};

/// Directory holding immutable, complete releases.
pub(crate) const RELEASES: &str = "releases";
/// Symlink that selects the active release. It is the only activation pointer.
const CURRENT: &str = "current";
/// Marker written after the agent verified that BIND loaded the release.
pub(crate) const VERIFIED: &str = "verified";
/// Marker written only after the engine accepted a release.
pub(crate) const CONFIRMED: &str = "confirmed";
/// Marker authorizing an explicit rollback to a lower sequence.
pub(crate) const ROLLBACK: &str = "rollback";
/// Activation sequence marker inside each release.
pub(crate) const SEQUENCE: &str = "sequence";
/// Monotonic activation counter at the release-store root.
pub(crate) const SEQUENCE_FILE: &str = ".sequence";
/// Number of confirmed releases kept in addition to the active one.
const RETAINED: usize = 2;
/// Signed marker format written by this version.
pub(crate) const MARKER_FORMAT_VERSION: u32 = 1;

/// How `sequence` participates in release integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SequencePolicy {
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

    /// Returns the snapshot of the confirmed active release.
    ///
    /// The agent uses it to report the serial BIND should be serving without
    /// keeping the last snapshot in memory across restarts.
    pub fn active_snapshot(&self) -> PublishResult<Option<Snapshot>> {
        let Some((_name, directory)) = self.current_release()? else {
            return Ok(None);
        };
        self.read_snapshot(&directory).map(Some)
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

    /// Renders one zone file exactly as `stage` would write it.
    ///
    /// Used by the control plane to preview a publication without touching the
    /// store; the output includes the synthetic SOA and apex NS records.
    #[must_use]
    pub fn render_zone(&self, zone: &SnapshotZone) -> String {
        self.render(zone)
    }

    fn render(&self, zone: &SnapshotZone) -> String {
        let primary_ns = zone
            .primary_ns
            .as_deref()
            .filter(|value| !value.is_empty())
            .map_or_else(
                || self.primary_ns.clone(),
                |value| finish_name(value.to_owned()),
            );
        let admin_email = zone
            .admin_email
            .as_deref()
            .filter(|value| !value.is_empty())
            .map_or_else(
                || self.admin_email.clone(),
                |value| finish_name(value.to_owned()),
            );
        let refresh = zone.soa_refresh.unwrap_or(neodns_core::DEFAULT_SOA_REFRESH);
        let retry = zone.soa_retry.unwrap_or(neodns_core::DEFAULT_SOA_RETRY);
        let expire = zone.soa_expire.unwrap_or(neodns_core::DEFAULT_SOA_EXPIRE);
        let minimum = zone.soa_minimum.unwrap_or(neodns_core::DEFAULT_SOA_MINIMUM);
        let ns_names: Vec<String> = zone
            .ns
            .as_ref()
            .filter(|values| !values.is_empty())
            .map_or_else(
                || vec![self.primary_ns.clone()],
                |values| {
                    values
                        .iter()
                        .map(|value| finish_name(value.clone()))
                        .collect()
                },
            );
        let mut out = String::new();
        writeln!(&mut out, "$TTL {}", zone.default_ttl).expect("write to string");
        writeln!(
            &mut out,
            "@ IN SOA {} {} (\n  {} {} {} {} {}\n)",
            primary_ns, admin_email, zone.soa_serial, refresh, retry, expire, minimum
        )
        .expect("write to string");
        for name in &ns_names {
            writeln!(&mut out, "@ IN NS {name}").expect("write to string");
        }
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

pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> PublishResult<()> {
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

pub(crate) fn sync_directory(path: &Path) -> PublishResult<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()?;
    }
    Ok(())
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
                primary_ns: None,
                admin_email: None,
                soa_refresh: None,
                soa_retry: None,
                soa_expire: None,
                soa_minimum: None,
                ns: None,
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
    async fn renders_zone_soa_and_ns_overrides() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        let mut snapshot = snapshot();
        let zone = &mut snapshot.zones[0];
        zone.primary_ns = Some("ns2.test.home.arpa".to_owned());
        zone.admin_email = Some("dns-admin.test.home.arpa".to_owned());
        zone.soa_refresh = Some(1800);
        zone.soa_retry = Some(300);
        zone.soa_expire = Some(1_209_600);
        zone.soa_minimum = Some(120);
        zone.ns = Some(vec![
            "ns2.test.home.arpa".to_owned(),
            "ns3.test.home.arpa".to_owned(),
        ]);
        zone.records
            .push(snapshot_record("ns2", RecordType::A, "192.0.2.20"));
        zone.records
            .push(snapshot_record("ns3", RecordType::A, "192.0.2.21"));
        publisher.apply(&snapshot).await.unwrap();
        let active = active_directory(directory.path());
        let body = fs::read_to_string(active.join("zones/test.home.arpa.zone")).unwrap();
        assert!(body.contains("@ IN SOA ns2.test.home.arpa. dns-admin.test.home.arpa. ("));
        assert!(body.contains("1 1800 300 1209600 120"));
        assert!(body.contains("@ IN NS ns2.test.home.arpa."));
        assert!(body.contains("@ IN NS ns3.test.home.arpa."));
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
    fn previous_confirmed_release_skips_the_active_one() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = publisher(directory.path());
        assert!(publisher.previous_confirmed_release().unwrap().is_none());
        let first = publisher.stage(&snapshot()).unwrap();
        let first_activation = publisher.activate(&first).unwrap();
        publisher.confirm(&first_activation).unwrap();
        assert!(publisher.previous_confirmed_release().unwrap().is_none());

        let second = publisher
            .stage(&snapshot_with_version("aaaaaaaaaaaaaaaa"))
            .unwrap();
        let second_activation = publisher.activate(&second).unwrap();
        publisher.confirm(&second_activation).unwrap();
        assert_eq!(
            publisher.previous_confirmed_release().unwrap().as_deref(),
            Some(first_activation.release_name.as_str())
        );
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
