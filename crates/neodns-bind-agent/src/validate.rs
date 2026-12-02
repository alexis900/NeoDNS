//! `named-checkzone` and `named-checkconf` validation of a staged release.

use std::collections::HashMap;
use std::path::Path;

use neodns_core::Snapshot;
use neodns_dns::PendingRelease;
use tokio::process::Command;
use tracing::warn;
use uuid::Uuid;

use crate::bind::{command_detail, command_timeout, output_with_timeout};
use crate::config::AgentConfig;

pub(crate) async fn validate_candidate(
    agent: &AgentConfig,
    pending: &PendingRelease,
    snapshot: &Snapshot,
) -> std::result::Result<HashMap<Uuid, String>, String> {
    let mut failures = HashMap::new();
    for zone in &snapshot.zones {
        let file = pending.zone_path(&zone.name);
        if !file.is_file() {
            failures.insert(
                zone.id,
                format!("missing rendered zone file {}", file.display()),
            );
            continue;
        }
        let mut command = Command::new(&agent.checkzone_binary);
        command.arg("-q").arg(&zone.name).arg(&file);
        match output_with_timeout(command, command_timeout(agent)).await {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                failures.insert(zone.id, command_detail(&output));
            }
            Err(error) => {
                failures.insert(
                    zone.id,
                    format!("cannot execute {}: {error}", agent.checkzone_binary),
                );
            }
        }
    }

    let config = pending.directory().join("named.conf");
    validate_config(agent, &config, Path::new(&agent.zones_dir)).await?;
    Ok(failures)
}

/// Runs `named-checkconf` against the candidate. `named.conf` uses the paths
/// BIND will see; when the agent sees the same volume at a different path, a
/// temporary copy rewrites the prefix so the check also validates the files.
async fn validate_config(
    agent: &AgentConfig,
    config: &Path,
    filesystem_root: &Path,
) -> std::result::Result<(), String> {
    let bind_root = agent.bind_zones_dir().trim_end_matches('/');
    let filesystem_root = filesystem_root.display().to_string();
    let filesystem_root = filesystem_root.trim_end_matches('/');
    let bind_root = if bind_root.is_empty() { "/" } else { bind_root };
    let (path, temporary) = if bind_root == filesystem_root {
        (config.to_path_buf(), None)
    } else {
        let body = std::fs::read_to_string(config)
            .map_err(|error| format!("cannot read {}: {error}", config.display()))?;
        let rewritten = body.replace(&format!("{bind_root}/"), &format!("{filesystem_root}/"));
        let temporary = std::env::temp_dir().join(format!(
            "neodns-check-{}.conf",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::write(&temporary, rewritten)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        (temporary.clone(), Some(temporary))
    };
    let mut command = Command::new(&agent.checkconf_binary);
    command.arg(&path);
    let output = output_with_timeout(command, command_timeout(agent)).await;
    if let Some(temporary) = temporary
        && let Err(error) = std::fs::remove_file(&temporary)
    {
        warn!(path = %temporary.display(), error = %error, "cannot remove temporary check file");
    }
    match output {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(format!(
            "{} rejected the candidate: {}",
            agent.checkconf_binary,
            command_detail(&output)
        )),
        Err(error) => Err(format!(
            "cannot execute {}: {error}",
            agent.checkconf_binary
        )),
    }
}
