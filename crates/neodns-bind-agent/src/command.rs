//! Execution of one-shot commands requested from the control plane.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};
use neodns_core::{AgentCommand, Snapshot};
use neodns_dns::{BindConf, FilePublisher, render_named_conf};
use serde::Deserialize;
use tokio::process::Command as ProcessCommand;
use tracing::info;
use uuid::Uuid;

use crate::bind::{command_detail, command_timeout, output_with_timeout, rndc};
use crate::config::AgentConfig;
use crate::http::post_command_result;
use crate::publish::publish;

/// Executes a claimed command and reports its result to NeoDNS.
pub(crate) async fn execute(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    command: &AgentCommand,
) -> Result<()> {
    info!(kind = %command.kind, id = %command.id, "executing agent command");
    let (success, detail) = match run(client, base, token, agent, publisher, command).await {
        Ok(detail) => (true, detail),
        Err(error) => (false, format!("{error:#}")),
    };
    let detail = truncate(&detail, 4000);
    post_command_result(
        client,
        base,
        token,
        &agent.engine,
        command.id,
        success,
        &detail,
    )
    .await?;
    if success {
        Ok(())
    } else {
        anyhow::bail!("command failed: {detail}")
    }
}

async fn run(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    command: &AgentCommand,
) -> Result<String> {
    match command.kind.as_str() {
        "rollback" => rollback(client, base, token, agent, publisher, command).await,
        "reload" => reload(agent, command).await,
        "notify" => notify(agent, command).await,
        "validate" => validate(agent, publisher, command).await,
        other => anyhow::bail!("unsupported command {other:?}"),
    }
}

async fn rollback(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    command: &AgentCommand,
) -> Result<String> {
    let requested = command
        .payload
        .get("release")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty());
    let release = match requested {
        Some(release) => validate_release(release)?.to_owned(),
        None => publisher
            .previous_confirmed_release()?
            .ok_or_else(|| anyhow::anyhow!("there is no previous confirmed release"))?,
    };
    let directory = Path::new(&agent.zones_dir).join("releases").join(&release);
    let snapshot = publisher.read_snapshot(&directory)?;
    let at = chrono::Utc::now().to_rfc3339();
    publish(
        client,
        base,
        token,
        agent,
        publisher,
        &snapshot,
        Some((&release, &snapshot.version, &at)),
    )
    .await?;
    Ok(format!("rollback published release {release}"))
}

async fn reload(agent: &AgentConfig, command: &AgentCommand) -> Result<String> {
    let zone = command
        .payload
        .get("zone")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty());
    let zone = match zone {
        Some(zone) => Some(neodns_core::normalize_zone_name(zone)?),
        None => None,
    };
    let command_args = match &zone {
        Some(zone) => vec!["reload".to_owned(), zone.clone()],
        None => vec!["reload".to_owned()],
    };
    let refs: Vec<&str> = command_args.iter().map(String::as_str).collect();
    let output = rndc(agent, &refs).await.map_err(anyhow::Error::msg)?;
    if !output.status.success() {
        anyhow::bail!("rndc reload failed: {}", command_detail(&output));
    }
    Ok(match zone {
        Some(zone) => format!("reload requested for {zone}"),
        None => "reload requested".to_owned(),
    })
}

#[derive(Debug, Deserialize)]
struct ValidateBind {
    primary_ns: String,
    admin_email: String,
    #[serde(default)]
    allow_query: Vec<String>,
    #[serde(default)]
    listen_on_v6: bool,
}

async fn validate(
    agent: &AgentConfig,
    _publisher: &FilePublisher,
    command: &AgentCommand,
) -> Result<String> {
    let root = Path::new(&agent.zones_dir).join(format!(".preview-{}", Uuid::now_v7().simple()));
    let result = validate_inner(agent, &root, command).await;
    if let Err(error) = std::fs::remove_dir_all(&root) {
        info!(path = %root.display(), error = %error, "cannot remove preview directory");
    }
    result
}

async fn validate_inner(
    agent: &AgentConfig,
    root: &Path,
    command: &AgentCommand,
) -> Result<String> {
    let bind: ValidateBind = serde_json::from_value(
        command
            .payload
            .get("bind")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("validate command has no bind options"))?,
    )
    .context("invalid bind options")?;
    neodns_core::normalize_zone_name(&bind.primary_ns)
        .map_err(|_| anyhow::anyhow!("invalid primary_ns"))?;
    neodns_core::normalize_zone_name(&bind.admin_email)
        .map_err(|_| anyhow::anyhow!("invalid admin_email"))?;
    let raw: serde_json::Value = command
        .payload
        .get("snapshot")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("validate command has no snapshot"))?;
    let mut snapshot: Snapshot =
        serde_json::from_value(raw).context("invalid snapshot in validation command")?;
    normalize_snapshot(&mut snapshot)?;

    let zones_dir = root.join("releases").join("preview").join("zones");
    std::fs::create_dir_all(&zones_dir).context("cannot create the preview directory")?;
    let publisher = FilePublisher::new(root, &bind.primary_ns, &bind.admin_email);
    for zone in &snapshot.zones {
        let path = zones_dir.join(format!("{}.zone", zone.name));
        std::fs::write(&path, publisher.render_zone(zone))
            .with_context(|| format!("cannot write {}", path.display()))?;
    }
    let config = render_named_conf(
        &snapshot,
        &BindConf {
            bind_root: &root.display().to_string(),
            bind_directory: &agent.bind_directory,
            release: "preview",
            allow_query: &bind.allow_query,
            listen_on_v6: bind.listen_on_v6,
        },
    )
    .map_err(|error| anyhow::anyhow!("cannot render named.conf: {error}"))?;
    std::fs::write(root.join("named.conf"), config).context("cannot write named.conf")?;

    for zone in &snapshot.zones {
        let file = zones_dir.join(format!("{}.zone", zone.name));
        let mut process = ProcessCommand::new(&agent.checkzone_binary);
        process.arg("-q").arg(&zone.name).arg(&file);
        match output_with_timeout(process, command_timeout(agent)).await {
            Ok(output) if output.status.success() => {}
            Ok(output) => anyhow::bail!(
                "named-checkzone rejected {}: {}",
                zone.name,
                command_detail(&output)
            ),
            Err(error) => anyhow::bail!("cannot execute {}: {error}", agent.checkzone_binary),
        }
    }
    let mut process = ProcessCommand::new(&agent.checkconf_binary);
    process.arg(root.join("named.conf"));
    match output_with_timeout(process, command_timeout(agent)).await {
        Ok(output) if output.status.success() => {}
        Ok(output) => anyhow::bail!(
            "named-checkconf rejected the preview: {}",
            command_detail(&output)
        ),
        Err(error) => anyhow::bail!("cannot execute {}: {error}", agent.checkconf_binary),
    }
    Ok(format!(
        "named-checkconf and named-checkzone accepted {} zones",
        snapshot.zones.len()
    ))
}

fn normalize_snapshot(snapshot: &mut Snapshot) -> Result<()> {
    if snapshot.zones.len() > 1000 {
        anyhow::bail!("validation snapshot has too many zones");
    }
    let mut names = HashSet::new();
    for zone in &mut snapshot.zones {
        let name = neodns_core::normalize_zone_name(&zone.name)
            .map_err(|_| anyhow::anyhow!("invalid zone name {:?}", zone.name))?;
        if !names.insert(name.clone()) {
            anyhow::bail!("duplicate zone name {name}");
        }
        zone.name = name;
    }
    Ok(())
}

async fn notify(agent: &AgentConfig, command: &AgentCommand) -> Result<String> {
    let zone = command
        .payload
        .get("zone")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("notify command has no zone"))?;
    let zone = neodns_core::normalize_zone_name(zone)?;
    let output = rndc(agent, &["notify", &zone])
        .await
        .map_err(anyhow::Error::msg)?;
    if !output.status.success() {
        anyhow::bail!(
            "rndc notify failed: {}",
            crate::bind::command_detail(&output)
        );
    }
    Ok(format!("notify sent for {zone}"))
}

fn validate_release(release: &str) -> Result<&str> {
    let valid = release.len() <= 128
        && release
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && release != "."
        && release != ".."
        && neodns_dns::safe_path(release);
    if !valid {
        anyhow::bail!("invalid release name {release:?}");
    }
    Ok(release)
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use serde_json::json;

    fn script(directory: &Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let path = directory.join(format!("check-{}.sh", Uuid::now_v7()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn agent(directory: &Path, checkconf: &str) -> AgentConfig {
        AgentConfig {
            url: "https://neodns.example".to_owned(),
            snapshot_token_file: "/tmp/token".to_owned(),
            zones_dir: directory.to_string_lossy().into_owned(),
            bind_zones_dir: None,
            primary_ns: "ns1.example".to_owned(),
            admin_email: "hostmaster.example".to_owned(),
            bind_directory: "/var/cache/bind".to_owned(),
            listen_on_v6: false,
            allow_query: vec!["any".to_owned()],
            rndc_binary: "rndc".to_owned(),
            checkzone_binary: script(directory, "exit 0"),
            checkconf_binary: checkconf.to_owned(),
            rndc_server: "127.0.0.1".to_owned(),
            rndc_port: 953,
            rndc_key_file: "/tmp/rndc.key".to_owned(),
            manifest_key_file: "/tmp/manifest.key".to_owned(),
            manifest_public_key_file: "/tmp/manifest.pub".to_owned(),
            state_anchor_file: "/tmp/state.anchor".to_owned(),
            content_verification: "rndc".to_owned(),
            dig_binary: "/usr/bin/dig".to_owned(),
            dns_server: "127.0.0.1".to_owned(),
            dns_port: 53,
            status_timeout_seconds: 1,
            command_timeout_seconds: 1,
            allow_insecure_http: true,
            interval_seconds: 1,
            status_interval_seconds: 300,
            once: true,
            engine: "bind".to_owned(),
        }
    }

    fn validation_command() -> AgentCommand {
        let snapshot = Snapshot {
            version: "v1".to_owned(),
            generated_at: chrono::Utc::now(),
            zones: vec![neodns_core::SnapshotZone {
                id: Uuid::now_v7(),
                organization_id: Uuid::now_v7(),
                organization_slug: "homelab".to_owned(),
                name: "example.arpa".to_owned(),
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
            }],
            settings: None,
        };
        AgentCommand {
            id: Uuid::now_v7(),
            kind: "validate".to_owned(),
            payload: json!({
                "snapshot": snapshot,
                "bind": {
                    "primary_ns": "ns1.example",
                    "admin_email": "hostmaster.example",
                    "allow_query": ["any"],
                    "listen_on_v6": false
                }
            }),
        }
    }

    #[tokio::test]
    async fn validation_renders_runs_checks_and_cleans_up() {
        let directory = tempfile::tempdir().unwrap();
        let checkconf = script(directory.path(), "exit 0");
        let agent = agent(directory.path(), &checkconf);
        let publisher = FilePublisher::new(directory.path(), &agent.primary_ns, &agent.admin_email);
        let result = validate(&agent, &publisher, &validation_command())
            .await
            .expect("validation");
        assert!(result.contains("accepted 1 zones"));
        assert!(std::fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".preview-")
        }));
    }

    #[tokio::test]
    async fn validation_reports_checkconf_failures_and_cleans_up() {
        let directory = tempfile::tempdir().unwrap();
        let checkconf = script(directory.path(), "echo broken; exit 1");
        let agent = agent(directory.path(), &checkconf);
        let publisher = FilePublisher::new(directory.path(), &agent.primary_ns, &agent.admin_email);
        let error = validate(&agent, &publisher, &validation_command())
            .await
            .expect_err("checkconf failure");
        assert!(error.to_string().contains("named-checkconf rejected"));
        assert!(std::fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".preview-")
        }));
    }

    #[test]
    fn snapshots_with_unsafe_zone_names_are_rejected() {
        let zone = neodns_core::SnapshotZone {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            organization_slug: "homelab".to_owned(),
            name: "../escape".to_owned(),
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
        let mut snapshot = Snapshot {
            version: "x".to_owned(),
            generated_at: chrono::Utc::now(),
            zones: vec![zone],
            settings: None,
        };
        assert!(normalize_snapshot(&mut snapshot).is_err());
    }

    #[test]
    fn release_names_reject_traversal() {
        assert!(validate_release("release-1").is_ok());
        assert!(validate_release("../etc").is_err());
        assert!(validate_release("a/b").is_err());
        assert!(validate_release("").is_err());
        assert!(validate_release("..").is_err());
    }
}
