//! Post-activation verification through `rndc` and, optionally, AXFR.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use neodns_core::Snapshot;
use tokio::process::Command;
use uuid::Uuid;

use crate::bind::{
    command_detail, command_output, command_timeout, output_with_timeout, parse_file, parse_serial,
    rndc,
};
use crate::config::AgentConfig;

pub(crate) async fn verify_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
    skip: &HashMap<Uuid, String>,
    release_name: Option<&str>,
) -> HashMap<Uuid, String> {
    let mut failures = HashMap::new();
    let timeout = Duration::from_secs(agent.status_timeout_seconds);
    for zone in &snapshot.zones {
        if skip.contains_key(&zone.id) {
            continue;
        }
        let expected_serial = zone.soa_serial;
        let expected_file = release_name.map(|release| {
            format!(
                "{}/releases/{release}/zones/{}.zone",
                agent.bind_zones_dir().trim_end_matches('/'),
                zone.name
            )
        });
        if let Err(error) = verify_zone(
            agent,
            &zone.name,
            expected_serial,
            expected_file.as_deref(),
            timeout,
        )
        .await
        {
            failures.insert(zone.id, error);
        }
    }
    failures
}

pub(crate) async fn verify_axfr(agent: &AgentConfig, snapshot: &Snapshot) -> HashMap<Uuid, String> {
    let mut failures = HashMap::new();
    if agent.content_verification != "axfr" {
        return failures;
    }
    for zone in &snapshot.zones {
        let mut command = Command::new(&agent.dig_binary);
        command
            .args(["+noall", "+answer", "AXFR", &zone.name])
            .args([&format!("@{}", agent.dns_server), "-p"])
            .arg(agent.dns_port.to_string());
        let output = output_with_timeout(command, command_timeout(agent)).await;
        let output = match output {
            Ok(output) if output.status.success() => output,
            Ok(output) => {
                failures.insert(
                    zone.id,
                    format!("AXFR rejected: {}", command_detail(&output)),
                );
                continue;
            }
            Err(error) => {
                failures.insert(zone.id, format!("cannot execute AXFR: {error}"));
                continue;
            }
        };
        let mut actual = BTreeSet::new();
        let mut malformed = None;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if line.trim().is_empty() || line.trim_start().starts_with(';') {
                continue;
            }
            match neodns_dns::ZoneRecord::parse_axfr_line(line) {
                Ok(record) => {
                    actual.insert(record);
                }
                Err(error) => {
                    malformed = Some(format!("{error}; line: {line:?}"));
                    break;
                }
            }
        }
        if let Some(error) = malformed {
            failures.insert(zone.id, format!("AXFR response is malformed: {error}"));
            continue;
        }
        let expected =
            match neodns_dns::canonical_zone_records(zone, &agent.primary_ns, &agent.admin_email) {
                Ok(records) => records.into_iter().collect(),
                Err(error) => {
                    failures.insert(zone.id, format!("cannot canonicalize snapshot: {error}"));
                    continue;
                }
            };
        if actual != expected {
            let missing: Vec<String> = expected
                .difference(&actual)
                .take(3)
                .map(ToString::to_string)
                .collect();
            let extra: Vec<String> = actual
                .difference(&expected)
                .take(3)
                .map(ToString::to_string)
                .collect();
            failures.insert(
                zone.id,
                format!("AXFR content mismatch; missing: {missing:?}; extra: {extra:?}"),
            );
        }
    }
    failures
}

pub(crate) async fn verify_removed_zones(
    agent: &AgentConfig,
    previous: &Path,
    snapshot: &Snapshot,
) -> std::result::Result<(), String> {
    let raw = std::fs::read_to_string(previous.join("manifest.json"))
        .map_err(|error| format!("cannot read previous manifest: {error}"))?;
    let manifest: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid previous manifest: {error}"))?;
    let previous_zones = manifest
        .get("zones")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "previous manifest has no zone list".to_owned())?;
    let current: HashSet<&str> = snapshot
        .zones
        .iter()
        .map(|zone| zone.name.as_str())
        .collect();
    for name in previous_zones {
        let Some(name) = name.as_str() else {
            continue;
        };
        if current.contains(name) {
            continue;
        }
        verify_absent_zone(agent, name).await?;
    }
    Ok(())
}

async fn verify_absent_zone(agent: &AgentConfig, name: &str) -> std::result::Result<(), String> {
    match rndc(agent, &["zonestatus", name]).await {
        Ok(output) if output.status.success() => Err(format!(
            "zone {name:?} is still loaded after reconfiguration"
        )),
        Ok(output) => {
            let detail = command_detail(&output).to_ascii_lowercase();
            if detail.contains("not found")
                || detail.contains("not loaded")
                || detail.contains("unknown zone")
            {
                Ok(())
            } else {
                Err(format!(
                    "cannot verify absence of zone {name:?}: {}",
                    command_detail(&output)
                ))
            }
        }
        Err(error) => Err(format!("cannot verify absence of zone {name:?}: {error}")),
    }
}

fn release_zone_names(directory: &Path) -> std::result::Result<HashSet<String>, String> {
    let raw = std::fs::read_to_string(directory.join("manifest.json"))
        .map_err(|error| format!("cannot read manifest: {error}"))?;
    let manifest: serde_json::Value =
        serde_json::from_str(&raw).map_err(|error| format!("invalid manifest: {error}"))?;
    Ok(manifest
        .get("zones")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "manifest has no zone list".to_owned())?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_owned)
        .collect())
}

pub(crate) async fn verify_release_removals(
    agent: &AgentConfig,
    candidate: &Path,
    previous: &Path,
) -> std::result::Result<(), String> {
    let previous_names = release_zone_names(previous)?;
    for name in release_zone_names(candidate)? {
        if !previous_names.contains(&name) {
            verify_absent_zone(agent, &name).await?;
        }
    }
    Ok(())
}

pub(crate) async fn verify_release(
    agent: &AgentConfig,
    directory: &Path,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let raw = std::fs::read_to_string(directory.join("manifest.json"))
        .map_err(|error| format!("cannot read rollback manifest: {error}"))?;
    let manifest: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid rollback manifest: {error}"))?;
    let Some(serials) = manifest
        .get("zone_serials")
        .and_then(serde_json::Value::as_object)
    else {
        // Releases written before this field existed cannot be verified by
        // serial. The reload itself already succeeded.
        return Ok(());
    };
    for (name, serial) in serials {
        let Some(serial) = serial.as_u64().and_then(|value| u32::try_from(value).ok()) else {
            return Err(format!("invalid rollback serial for zone {name:?}"));
        };
        let expected_file = directory
            .file_name()
            .and_then(|name| name.to_str())
            .map(|release| {
                format!(
                    "{}/releases/{release}/zones/{name}.zone",
                    agent.bind_zones_dir().trim_end_matches('/')
                )
            });
        verify_zone(agent, name, serial, expected_file.as_deref(), timeout).await?;
    }
    Ok(())
}

pub(crate) async fn verify_zone(
    agent: &AgentConfig,
    zone: &str,
    expected_serial: u32,
    expected_file: Option<&str>,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last;
    loop {
        match rndc(agent, &["zonestatus", zone]).await {
            Ok(output) if output.status.success() => {
                let text = command_output(&output);
                if parse_serial(&text) == Some(expected_serial)
                    && expected_file.is_none_or(|expected| {
                        parse_file(&text).is_some_and(|loaded| loaded == expected)
                    })
                {
                    return Ok(());
                }
                last = format!("expected serial {expected_serial}; got: {text}");
            }
            Ok(output) => last = command_detail(&output),
            Err(error) => last = error.to_string(),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(last);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
