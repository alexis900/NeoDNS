//! Signed release markers (`verified`, `confirmed`, `rollback`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::manifest::{read_manifest_version, sha256_hex};
use crate::{MARKER_FORMAT_VERSION, PublishError, PublishResult, sync_directory};

pub(crate) struct PreparedMarker {
    pub(crate) marker: SignedMarker,
    pub(crate) manifest_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedMarker {
    pub(crate) format_version: u32,
    pub(crate) marker_type: String,
    pub(crate) release_version: String,
    pub(crate) manifest_sha256: String,
    pub(crate) key_id: String,
    pub(crate) signature: String,
}

#[derive(Serialize)]
pub(crate) struct MarkerPayload<'a> {
    domain: &'static str,
    format_version: u32,
    marker_type: &'a str,
    release_version: &'a str,
    manifest_sha256: &'a str,
    key_id: &'a str,
}

pub(crate) fn marker_key_id(verifier: &VerifyingKey) -> String {
    sha256_hex(&verifier.to_bytes())
}

pub(crate) fn marker_payload_bytes(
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

pub(crate) fn build_signed_marker(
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

pub(crate) fn read_signed_marker(directory: &Path, name: &str) -> Option<SignedMarker> {
    let path = directory.join(name);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 8192 {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub(crate) fn signed_marker_matches(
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

pub(crate) fn write_signed_marker(
    directory: &Path,
    name: &str,
    marker: &SignedMarker,
) -> PublishResult<()> {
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

pub(crate) fn legacy_marker_matches(directory: &Path, name: &str) -> bool {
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

pub(crate) fn marker_version(directory: &Path, name: &str) -> Option<String> {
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

pub(crate) fn marker_matches(directory: &Path, name: &str) -> bool {
    legacy_marker_matches(directory, name)
}
