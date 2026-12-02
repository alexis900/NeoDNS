//! Recovery, replay detection and pruning of the release store.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use crate::migration::manifest_is_unsigned_legacy;
use crate::{
    Activation, CONFIRMED, FilePublisher, PublishError, PublishResult, RELEASES, RETAINED,
    ROLLBACK, Recovery, VERIFIED, read_manifest_version, sync_directory,
};

impl FilePublisher {
    /// Creates the directory layout and repairs an interrupted publication.
    pub(crate) fn recover(&self) -> PublishResult<Recovery> {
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

    /// Restores the release that was active before [`Self::activate`].
    ///
    /// Returns `true` when a previous release was restored and `false` when this
    /// was the first publication, in which case the validated release is left in
    /// place because there is nothing safer to return to.
    pub(crate) fn rollback(&self, activation: &Activation) -> PublishResult<bool> {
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

    pub(crate) fn newest_confirmed(&self) -> PublishResult<Option<(String, PathBuf)>> {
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

    /// Returns the highest confirmed release below the active one.
    ///
    /// Used by the agent to execute a rollback requested from the console.
    pub fn previous_confirmed_release(&self) -> PublishResult<Option<String>> {
        if !self.root.join(RELEASES).is_dir() {
            return Ok(None);
        }
        let current = self.current_release()?.map(|(name, _)| name);
        let mut releases = self.confirmed_releases()?;
        releases.retain(|(name, _, _, _)| Some(name) != current.as_ref());
        releases.sort_by(|left, right| {
            left.2
                .cmp(&right.2)
                .then_with(|| left.3.cmp(&right.3))
                .then_with(|| left.0.cmp(&right.0))
        });
        Ok(releases.pop().map(|(name, _, _, _)| name))
    }

    pub(crate) fn confirmed_releases(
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

    pub(crate) fn releases_with_marker(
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

    pub(crate) fn prune(&self, active: Option<&str>, previous: Option<&str>) -> PublishResult<()> {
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
}
