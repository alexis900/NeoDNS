//! Release manifest hashing, signing and integrity verification.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::{
    PublishError, PublishResult, SEQUENCE, SequencePolicy, sync_directory, write_new_file,
};

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
pub(crate) fn release_is_valid(
    directory: &Path,
    verifier: Option<&VerifyingKey>,
    sequence: SequencePolicy,
) -> bool {
    release_integrity_ok(directory, verifier, sequence)
}

pub(crate) fn persist_manifest(directory: &Path, manifest: &serde_json::Value) -> bool {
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

pub(crate) fn manifest_signature_payload(manifest: &serde_json::Value) -> Option<Vec<u8>> {
    let mut unsigned = manifest.clone();
    unsigned.as_object_mut()?.remove("signature");
    serde_json::to_vec(&unsigned).ok()
}

pub(crate) fn sign_manifest(manifest: &mut serde_json::Value, key: &SigningKey) {
    let Some(payload) = manifest_signature_payload(manifest) else {
        return;
    };
    let signature = key.sign(&payload);
    manifest["signature"] = serde_json::Value::String(hex::encode(signature.to_bytes()));
}

pub(crate) fn manifest_signature_ok(manifest: &serde_json::Value, key: &VerifyingKey) -> bool {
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
pub(crate) fn release_integrity_ok(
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

pub(crate) fn register_file_hash(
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

pub(crate) fn safe_relative_path(value: &str) -> bool {
    let path = Path::new(value);
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

pub(crate) fn manifest_has_file(directory: &Path, relative: &str) -> bool {
    fs::read(directory.join("manifest.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|manifest| manifest.get("files").cloned())
        .and_then(|files| files.as_object().cloned())
        .is_some_and(|files| files.contains_key(relative))
}

pub(crate) fn read_manifest_version(directory: &Path) -> PublishResult<String> {
    let raw = fs::read(directory.join("manifest.json"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| PublishError::Engine("release manifest has no version".to_owned()))
}
