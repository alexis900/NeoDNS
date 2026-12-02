//! Release layout, staging, activation and sequence management.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use neodns_core::Snapshot;
use uuid::Uuid;

use crate::manifest::{
    manifest_has_file, read_manifest_version, register_file_hash, safe_relative_path, sha256_hex,
    sign_manifest,
};
use crate::markers::marker_version;
use crate::{
    Activation, CONFIRMED, CURRENT, DnsPublisher, FilePublisher, PendingRelease, PublishError,
    PublishResult, RELEASES, ROLLBACK, SEQUENCE, SEQUENCE_FILE, SigningKey, VERIFIED,
    ensure_directory, release_from_target, release_name, set_directory_mode, sync_directory,
    validate_snapshot, write_new_file,
};

impl FilePublisher {
    /// Version selected by the `current` symlink.
    pub fn active_version(&self) -> PublishResult<Option<String>> {
        let Some((_, directory)) = self.current_release()? else {
            return Ok(None);
        };
        Ok(Some(read_manifest_version(&directory)?))
    }

    /// Writes a complete candidate release without making it active.
    pub(crate) fn stage(&self, snapshot: &Snapshot) -> PublishResult<PendingRelease> {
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

    pub(crate) fn stage_inner(
        &self,
        snapshot: &Snapshot,
        directory: &Path,
    ) -> PublishResult<(usize, usize)> {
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
    pub(crate) fn write_release_file(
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
    pub(crate) fn discard(&self, pending: &PendingRelease) -> PublishResult<()> {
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
    pub(crate) fn activate(&self, pending: &PendingRelease) -> PublishResult<Activation> {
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
    pub(crate) fn mark_verified(&self, activation: &Activation) -> PublishResult<()> {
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
    pub(crate) fn confirm(&self, activation: &Activation) -> PublishResult<()> {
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
    pub(crate) fn confirm_active(&self, expected_version: &str) -> PublishResult<()> {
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

    pub(crate) fn initialize(&self) -> PublishResult<()> {
        ensure_directory(&self.root)?;
        ensure_directory(&self.root.join(RELEASES))
    }

    pub(crate) fn current_release(&self) -> PublishResult<Option<(String, PathBuf)>> {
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

    pub(crate) fn set_current(&self, name: &str) -> PublishResult<()> {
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

    pub(crate) fn clear_current(&self) -> PublishResult<()> {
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

    pub(crate) fn next_sequence(&self) -> PublishResult<u64> {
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

    pub(crate) fn write_root_file(&self, name: &str, bytes: &[u8]) -> PublishResult<()> {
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

    pub(crate) fn write_sequence(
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

    pub(crate) fn release_sequence(directory: &Path) -> PublishResult<Option<u64>> {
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
}
