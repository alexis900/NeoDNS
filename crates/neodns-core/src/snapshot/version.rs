//! Snapshot content hash used as version and ETag.

use sha2::{Digest, Sha256};

use crate::settings::EngineSettings;

use super::types::SnapshotZone;

/// Computes the content hash used as snapshot version and ETag.
#[must_use]
pub fn snapshot_version(zones: &[SnapshotZone]) -> String {
    snapshot_version_with(zones, None)
}

pub(super) fn snapshot_version_with(
    zones: &[SnapshotZone],
    settings: Option<&EngineSettings>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"neodns-snapshot-v6");
    hash_len(&mut hasher, zones.len());
    for zone in zones {
        hasher.update(zone.id.as_bytes());
        hasher.update(zone.organization_id.as_bytes());
        // The slug is a mutable presentation attribute: it must not change the
        // ETag or any isolation decision. Organization identity is the id.
        hash_str(&mut hasher, &zone.name);
        hasher.update(zone.default_ttl.to_be_bytes());
        hasher.update(zone.soa_serial.to_be_bytes());
        hash_option_str(&mut hasher, zone.primary_ns.as_deref());
        hash_option_str(&mut hasher, zone.admin_email.as_deref());
        hash_option_u32(&mut hasher, zone.soa_refresh);
        hash_option_u32(&mut hasher, zone.soa_retry);
        hash_option_u32(&mut hasher, zone.soa_expire);
        hash_option_u32(&mut hasher, zone.soa_minimum);
        match &zone.ns {
            Some(values) => {
                hasher.update([1]);
                hash_list(&mut hasher, values);
            }
            None => hasher.update([0]),
        }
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
            hash_list(&mut hasher, &settings.allow_query);
            hasher.update([u8::from(settings.listen_on_v6)]);
            hasher.update(settings.port.to_be_bytes());
            match settings.schema_version {
                Some(version) => {
                    hasher.update([1]);
                    hasher.update(version.to_be_bytes());
                }
                None => hasher.update([0]),
            }
            if let Ok(bytes) = serde_json::to_vec(&settings.bind_options) {
                hash_len(&mut hasher, bytes.len());
                hasher.update(bytes);
            }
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

fn hash_option_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            hash_str(hasher, value);
        }
        None => hasher.update([0]),
    }
}

fn hash_option_u32(hasher: &mut Sha256, value: Option<u32>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            hasher.update(value.to_be_bytes());
        }
        None => hasher.update([0]),
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use crate::dns::RecordType;
    use crate::settings::EngineSettings;

    use super::super::types::{SnapshotRecord, SnapshotZone};
    use super::*;

    fn zone(name: &str) -> SnapshotZone {
        SnapshotZone {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            organization_slug: "homelab".to_owned(),
            name: name.to_owned(),
            default_ttl: 300,
            soa_serial: 1,
            primary_ns: None,
            admin_email: None,
            soa_refresh: None,
            soa_retry: None,
            soa_expire: None,
            soa_minimum: None,
            ns: None,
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
            primary_ns: None,
            admin_email: None,
            soa_refresh: None,
            soa_retry: None,
            soa_expire: None,
            soa_minimum: None,
            ns: None,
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
            allow_query: vec!["any".to_owned()],
            listen_on_v6: false,
            port: crate::settings::DEFAULT_PORT,
            schema_version: Some(crate::settings::SETTINGS_SCHEMA_VERSION),
            bind_options: crate::settings::BindOptions::default(),
            updated_at: None,
        };
        let first = snapshot_version_with(&zones, Some(&settings(vec!["8.8.8.8".to_owned()])));
        let second = snapshot_version_with(&zones, Some(&settings(Vec::new())));
        assert_ne!(first, second);
        assert_ne!(
            snapshot_version_with(&zones, None),
            snapshot_version_with(&zones, Some(&settings(Vec::new())))
        );

        let mut closed = settings(Vec::new());
        let base = snapshot_version_with(&zones, Some(&closed));
        closed.allow_query = Vec::new();
        assert_ne!(base, snapshot_version_with(&zones, Some(&closed)));
        closed.allow_query = vec!["any".to_owned()];
        closed.listen_on_v6 = true;
        assert_ne!(base, snapshot_version_with(&zones, Some(&closed)));
        closed.listen_on_v6 = false;
        closed.port = 5353;
        assert_ne!(base, snapshot_version_with(&zones, Some(&closed)));
    }

    #[test]
    fn version_is_empty_state_stable() {
        assert_eq!(snapshot_version(&[]), snapshot_version(&[]));
    }
}
