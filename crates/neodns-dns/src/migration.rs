//! Legacy manifest/marker migration and signing-key rotation.

use std::fs;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Serialize;
use uuid::Uuid;

use crate::manifest::{
    manifest_has_file, manifest_signature_ok, persist_manifest, release_integrity_ok, sha256_hex,
    sign_manifest,
};
use crate::markers::{
    build_signed_marker, marker_matches, signed_marker_matches, write_signed_marker,
};
use crate::{
    CONFIRMED, FilePublisher, PublishError, PublishResult, RELEASES, ROLLBACK, SEQUENCE,
    SEQUENCE_FILE, SequencePolicy, VERIFIED, read_manifest_version, sync_directory, write_new_file,
};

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

pub(crate) fn manifest_is_unsigned_legacy(directory: &Path) -> bool {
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
