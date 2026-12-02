//! Durable publication reporting and retries.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use neodns_core::Snapshot;
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::config::AgentConfig;

/// Tenant-facing text for failures that can involve other organizations.
///
/// The detailed error, which may name zones or paths from another tenant, is
/// written to the agent log only. `/v1/services` returns reports per
/// organization, so forwarding the detail would leak cross-tenant metadata.
pub(crate) const GENERIC_PUBLICATION_ERROR: &str =
    "publication rejected; see the agent logs for details";

const REPORT_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PublicationBody {
    engine: String,
    version: String,
    zones: Vec<PublicationZoneBody>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicationZoneBody {
    zone_id: Uuid,
    state: String,
    error: Option<String>,
}

pub(crate) fn report_directory(agent: &AgentConfig) -> PathBuf {
    Path::new(&agent.zones_dir).join(".reports")
}

pub(crate) fn report_path(agent: &AgentConfig, version: &str) -> PathBuf {
    let safe: String = version
        .chars()
        .take(96)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    report_directory(agent).join(format!("report-{safe}.json"))
}

fn persist_report(
    agent: &AgentConfig,
    body: &PublicationBody,
) -> std::result::Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = report_directory(agent);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("cannot create report directory: {error}"))?;
    let _ = std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700));
    let path = report_path(agent, &body.version);
    let temporary = directory.join(format!(".report-{}.tmp", Uuid::now_v7().simple()));
    let bytes = serde_json::to_vec(body)
        .map_err(|error| format!("cannot encode publication report: {error}"))?;
    write_synced_file(&temporary, &bytes)
        .map_err(|error| format!("cannot persist publication report: {error}"))?;
    std::fs::rename(&temporary, &path)
        .map_err(|error| format!("cannot publish report file: {error}"))?;
    sync_directory(&directory).map_err(|error| format!("cannot sync report directory: {error}"))?;
    Ok(path)
}

fn remove_report(path: &Path) -> std::result::Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot remove report {}: {error}", path.display())),
    }
    if let Some(directory) = path.parent() {
        sync_directory(directory)
            .map_err(|error| format!("cannot sync report directory: {error}"))?;
    }
    Ok(())
}

/// Persists the report before sending it and removes it only after a 2xx.
pub(crate) async fn report_zones(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    states: Vec<(String, Option<String>)>,
) -> std::result::Result<(), String> {
    if states.len() != snapshot.zones.len() {
        return Err(format!(
            "publication report has {} states for {} zones",
            states.len(),
            snapshot.zones.len()
        ));
    }
    let zones = snapshot
        .zones
        .iter()
        .zip(states)
        .map(|(zone, (state, error))| PublicationZoneBody {
            zone_id: zone.id,
            state,
            error: error.map(|error| truncate_error(&error)),
        })
        .collect();
    let body = PublicationBody {
        engine: agent.engine.clone(),
        version: snapshot.version.clone(),
        zones,
    };
    let path = persist_report(agent, &body)?;
    send_report(client, base, token, &body, &path).await
}

async fn send_report(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: &PublicationBody,
    path: &Path,
) -> std::result::Result<(), String> {
    let mut last = String::from("publication report was not attempted");
    for attempt in 0..REPORT_ATTEMPTS {
        match client
            .post(format!("{base}/v1/dns/publications"))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                if let Err(error) = remove_report(path) {
                    // The server already accepted the report. A failure to
                    // remove the local copy must not turn a successful
                    // publication into a reported failure; it will be retried
                    // idempotently on the next cycle.
                    warn!(error = %error, "cannot remove accepted publication report");
                }
                return Ok(());
            }
            Ok(response) if response.status() == reqwest::StatusCode::CONFLICT => {
                // The server has a newer snapshot. This report can never be
                // applied and must not be retried forever.
                remove_report(path)?;
                return Err(
                    "publication report is stale: the server has a newer snapshot".to_owned(),
                );
            }
            Ok(response) => last = format!("publication endpoint returned {}", response.status()),
            Err(error) => last = format!("cannot send publication report: {error}"),
        }
        if attempt + 1 < REPORT_ATTEMPTS {
            let delay = 1_u64 << attempt;
            warn!(
                attempt = attempt + 1,
                error = %last,
                "publication report failed; retrying"
            );
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
    }
    Err(last)
}

/// Re-sends reports persisted by a previous run.
pub(crate) async fn flush_pending_reports(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
) -> std::result::Result<(), String> {
    let directory = report_directory(agent);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot read report directory: {error}")),
    };
    let mut first_error = None;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read report entry: {error}"))?;
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let raw = std::fs::read(&path)
            .map_err(|error| format!("cannot read report {}: {error}", path.display()))?;
        let body: PublicationBody = match serde_json::from_slice(&raw) {
            Ok(body) => body,
            Err(error) => {
                let bad = path.with_extension("bad");
                let _ = std::fs::rename(&path, &bad);
                warn!(path = %bad.display(), error = %error, "quarantined corrupt pending report");
                continue;
            }
        };
        if let Err(error) = send_report(client, base, token, &body, &path).await {
            warn!(version = %body.version, error = %error, "pending report still failing");
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

pub(crate) async fn report_zone_failures(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    failures: &std::collections::HashMap<Uuid, String>,
) {
    let states = snapshot
        .zones
        .iter()
        .map(|zone| {
            failures.get(&zone.id).map_or_else(
                || ("pending".to_owned(), None),
                |error| ("failed".to_owned(), Some(error.clone())),
            )
        })
        .collect::<Vec<_>>();
    if let Err(error) = report_zones(client, base, token, agent, snapshot, states).await {
        warn!(error = %error, "cannot report zone failures");
    }
}

pub(crate) async fn report_generic_failure(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
) {
    if let Err(error) = report_all_failed(
        client,
        base,
        token,
        agent,
        snapshot,
        GENERIC_PUBLICATION_ERROR,
    )
    .await
    {
        warn!(error = %error, "cannot report publication failure");
    }
}

async fn report_all_failed(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    error: &str,
) -> std::result::Result<(), String> {
    let states = snapshot
        .zones
        .iter()
        .map(|_| ("failed".to_owned(), Some(error.to_owned())))
        .collect();
    report_zones(client, base, token, agent, snapshot, states).await
}

pub(crate) fn truncate_error(error: &str) -> String {
    const LIMIT: usize = 2000;
    if error.len() <= LIMIT {
        return error.to_owned();
    }
    let mut end = LIMIT;
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    error[..end].to_owned()
}

pub(crate) fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
    }
    Ok(())
}
