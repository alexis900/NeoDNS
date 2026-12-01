//! Applies NeoDNS snapshots to BIND 9.
//!
//! The agent is deliberately separate from NeoDNS and from BIND's management:
//! it pulls the engine-neutral snapshot, renders normal zone files, writes the
//! zone catalog and asks BIND to reconfig through `rndc`. No shell is involved.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use neodns_core::{EngineSettings, Snapshot};
use neodns_dns::{DnsPublisher, FilePublisher};
use reqwest::header::{ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{info, warn};
use uuid::Uuid;

const DEFAULT_INTERVAL: u64 = 30;

#[derive(Debug, Clone, Deserialize)]
struct Config {
    agent: AgentConfig,
}

#[derive(Debug, Clone, Deserialize)]
struct AgentConfig {
    url: String,
    snapshot_token_file: String,
    zones_dir: String,
    #[serde(default)]
    bind_zones_dir: Option<String>,
    primary_ns: String,
    admin_email: String,
    #[serde(default = "default_rndc")]
    rndc_binary: String,
    #[serde(default = "default_checkzone")]
    checkzone_binary: String,
    #[serde(default = "default_checkconf")]
    checkconf_binary: String,
    #[serde(default = "default_rndc_server")]
    rndc_server: String,
    #[serde(default = "default_rndc_port")]
    rndc_port: u16,
    rndc_key_file: String,
    #[serde(default = "default_status_timeout")]
    status_timeout_seconds: u64,
    #[serde(default = "default_interval")]
    interval_seconds: u64,
    #[serde(default)]
    once: bool,
    #[serde(default = "default_engine")]
    engine: String,
}

fn default_rndc() -> String {
    "rndc".to_owned()
}

fn default_checkzone() -> String {
    "/usr/bin/named-checkzone".to_owned()
}

fn default_checkconf() -> String {
    "/usr/bin/named-checkconf".to_owned()
}

fn default_status_timeout() -> u64 {
    5
}

fn default_rndc_server() -> String {
    "127.0.0.1".to_owned()
}

fn default_rndc_port() -> u16 {
    953
}

fn default_interval() -> u64 {
    DEFAULT_INTERVAL
}

fn default_engine() -> String {
    "bind".to_owned()
}

impl AgentConfig {
    fn bind_zones_dir(&self) -> &str {
        self.bind_zones_dir.as_deref().unwrap_or(&self.zones_dir)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "neodns_bind_agent=info".into()),
        )
        .with_target(false)
        .init();

    let path = std::env::var("NEO_DNS_AGENT_CONFIG")
        .unwrap_or_else(|_| "neodns-bind-agent.toml".to_owned());
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read agent configuration at {path}"))?;
    let config: Config = toml::from_str(&raw).context("invalid agent TOML")?;
    let agent = config.agent;
    let token = std::fs::read_to_string(&agent.snapshot_token_file)
        .with_context(|| {
            format!(
                "cannot read snapshot token at {}",
                agent.snapshot_token_file
            )
        })?
        .trim()
        .to_owned();
    if token.is_empty() {
        anyhow::bail!("snapshot token is empty");
    }

    let publisher = FilePublisher::new(
        agent.zones_dir.as_str(),
        agent.primary_ns.as_str(),
        agent.admin_email.as_str(),
    );
    let client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let base = agent.url.trim_end_matches('/').to_owned();
    let mut etag: Option<String> = None;

    loop {
        match heartbeat(&client, &base, &token, &agent).await {
            Ok(true) => {
                info!("refresh requested by NeoDNS");
                etag = None;
            }
            Ok(false) => {}
            Err(error) => warn!(error = %error, "heartbeat failed"),
        }
        match sync(&client, &base, &token, &agent, &publisher, etag.as_deref()).await {
            Ok(next) => {
                if next.is_some() {
                    etag = next;
                }
            }
            Err(error) => warn!(error = %error, "snapshot publication failed"),
        }
        if agent.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(agent.interval_seconds)).await;
    }
    Ok(())
}

async fn heartbeat(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
) -> Result<bool> {
    let response = client
        .post(format!("{base}/v1/dns/heartbeat"))
        .bearer_auth(token)
        .json(&HeartbeatBody {
            engine: &agent.engine,
            agent_version: env!("CARGO_PKG_VERSION"),
        })
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("heartbeat endpoint returned {}", response.status());
    }
    let body: HeartbeatResponse = response.json().await?;
    Ok(body.refresh_requested)
}

async fn sync(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    etag: Option<&str>,
) -> Result<Option<String>> {
    let mut request = client
        .get(format!("{base}/v1/dns/snapshot"))
        .bearer_auth(token);
    if let Some(etag) = etag {
        request = request.header(IF_NONE_MATCH, etag);
    }
    let response = request.send().await?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    if !response.status().is_success() {
        anyhow::bail!("snapshot endpoint returned {}", response.status());
    }
    let next_etag = response
        .headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let snapshot: Snapshot = response.json().await.context("invalid snapshot JSON")?;
    publish(client, base, token, agent, publisher, &snapshot).await?;
    Ok(next_etag)
}

async fn publish(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    snapshot: &Snapshot,
) -> Result<()> {
    let report = match publisher.apply(snapshot).await {
        Ok(report) => report,
        Err(error) => {
            report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
            return Err(error).context("cannot write zone files");
        }
    };
    if let Err(error) = write_catalog(
        Path::new(&agent.zones_dir),
        agent.bind_zones_dir(),
        snapshot,
    ) {
        report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
        return Err(error).context("cannot write zone catalog");
    }
    if let Err(error) = write_options(Path::new(&agent.zones_dir), snapshot.settings.as_ref()) {
        report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
        return Err(error).context("cannot write options");
    }
    if let Err(error) = validate_options(agent).await {
        report_all_failed(client, base, token, agent, snapshot, &error).await;
        anyhow::bail!("options validation failed: {error}");
    }

    let validation = validate_zones(agent, snapshot).await;
    if !validation.is_empty() {
        let detail = validation
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        let states = snapshot
            .zones
            .iter()
            .map(|zone| {
                validation.get(&zone.id).map_or_else(
                    || ("pending".to_owned(), None),
                    |error| ("failed".to_owned(), Some(error.clone())),
                )
            })
            .collect::<Vec<_>>();
        report_zones(client, base, token, agent, snapshot, states).await;
        anyhow::bail!("zone validation failed: {detail}");
    }

    let reconfig = rndc(agent, &["reconfig"]).await;
    match reconfig {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let detail = command_detail(&output);
            report_all_failed(client, base, token, agent, snapshot, &detail).await;
            anyhow::bail!("rndc reconfig failed: {detail}");
        }
        Err(error) => {
            report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
            return Err(error).context("cannot execute rndc");
        }
    }

    // `rndc reconfig` only re-reads the configuration: it does not reload a
    // zone whose file changed. Reload each zone explicitly before verifying.
    let mut failures = reload_zones(agent, snapshot).await;
    failures.extend(verify_zones(agent, snapshot, &failures).await);
    let states = snapshot
        .zones
        .iter()
        .map(|zone| {
            failures.get(&zone.id).map_or_else(
                || ("applied".to_owned(), None),
                |error| ("failed".to_owned(), Some(error.clone())),
            )
        })
        .collect::<Vec<_>>();
    report_zones(client, base, token, agent, snapshot, states).await;
    if !failures.is_empty() {
        let detail = failures
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        anyhow::bail!("BIND did not load every zone: {detail}");
    }

    info!(
        version = %report.version,
        zones = report.zones,
        records = report.records,
        "snapshot applied and verified"
    );
    Ok(())
}

async fn validate_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
    for zone in &snapshot.zones {
        let file = Path::new(&agent.zones_dir)
            .join("zones")
            .join(format!("{}.zone", zone.name));
        let output = Command::new(&agent.checkzone_binary)
            .arg("-q")
            .arg(&zone.name)
            .arg(&file)
            .output()
            .await;
        match output {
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
    failures
}

async fn reload_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
    for zone in &snapshot.zones {
        match rndc(agent, &["reload", &zone.name]).await {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                failures.insert(zone.id, command_detail(&output));
            }
            Err(error) => {
                failures.insert(zone.id, error.to_string());
            }
        }
    }
    failures
}

async fn verify_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
    skip: &std::collections::HashMap<Uuid, String>,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
    let timeout = Duration::from_secs(agent.status_timeout_seconds);
    let expected_serial = neodns_dns::soa_serial(&snapshot.version);
    for zone in &snapshot.zones {
        if skip.contains_key(&zone.id) {
            continue;
        }
        if let Err(error) = verify_zone(agent, &zone.name, expected_serial, timeout).await {
            failures.insert(zone.id, error);
        }
    }
    failures
}

async fn verify_zone(
    agent: &AgentConfig,
    zone: &str,
    expected_serial: u32,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last;
    loop {
        match rndc(agent, &["zonestatus", zone]).await {
            Ok(output) if output.status.success() => {
                let text = command_output(&output);
                if parse_serial(&text) == Some(expected_serial) {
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

async fn rndc(agent: &AgentConfig, command: &[&str]) -> std::io::Result<std::process::Output> {
    let mut process = Command::new(&agent.rndc_binary);
    process.args([
        "-s",
        &agent.rndc_server,
        "-p",
        &agent.rndc_port.to_string(),
        "-k",
        &agent.rndc_key_file,
    ]);
    process.args(command).output().await
}

fn command_detail(output: &std::process::Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .to_owned();
    if text.is_empty() {
        output.status.to_string()
    } else {
        text
    }
}

fn command_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn parse_serial(output: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("serial:")
            .and_then(|value| value.trim().parse().ok())
    })
}

fn truncate_error(error: &str) -> String {
    error.chars().take(2000).collect()
}

#[derive(Serialize)]
struct HeartbeatBody<'a> {
    engine: &'a str,
    agent_version: &'a str,
}

#[derive(Deserialize)]
struct HeartbeatResponse {
    #[serde(default)]
    refresh_requested: bool,
}

#[derive(Serialize)]
struct PublicationBody<'a> {
    engine: &'a str,
    version: &'a str,
    zones: Vec<PublicationZoneBody>,
}

#[derive(Serialize)]
struct PublicationZoneBody {
    zone_id: Uuid,
    state: String,
    error: Option<String>,
}

async fn report_zones(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    states: Vec<(String, Option<String>)>,
) {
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
        engine: &agent.engine,
        version: &snapshot.version,
        zones,
    };
    match client
        .post(format!("{base}/v1/dns/publications"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {}
        Ok(response) => warn!(
            status = %response.status(),
            "publication report rejected"
        ),
        Err(error) => warn!(error = %error, "cannot send publication report"),
    }
}

async fn report_all_failed(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    error: &str,
) {
    let states = snapshot
        .zones
        .iter()
        .map(|_| ("failed".to_owned(), Some(error.to_owned())))
        .collect();
    report_zones(client, base, token, agent, snapshot, states).await;
}

fn write_catalog(root: &Path, bind_zones_dir: &str, snapshot: &Snapshot) -> Result<()> {
    let mut body = String::new();
    for zone in &snapshot.zones {
        writeln!(
            &mut body,
            "zone \"{}\" {{ type primary; file \"{}/{}.zone\"; }};",
            zone.name,
            bind_zones_dir.trim_end_matches('/'),
            zone.name
        )
        .expect("write to string");
    }
    let path = root.join("zones.conf");
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, body)?;
    std::fs::rename(temporary, path)?;
    Ok(())
}

fn write_options(root: &Path, settings: Option<&EngineSettings>) -> Result<()> {
    let defaults = EngineSettings::defaults("bind");
    let settings = settings.unwrap_or(&defaults);
    let mut body = String::from("// Generated by neodns-bind-agent. Do not edit.\n");
    writeln!(
        &mut body,
        "recursion {};",
        if settings.recursion { "yes" } else { "no" }
    )
    .expect("write to string");
    writeln!(
        &mut body,
        "dnssec-validation {};",
        if settings.dnssec_validation {
            "auto"
        } else {
            "no"
        }
    )
    .expect("write to string");
    if !settings.forwarders.is_empty() {
        writeln!(
            &mut body,
            "forwarders {{ {} }};",
            entries(&settings.forwarders)?
        )
        .expect("write to string");
    }
    if !settings.listen_addresses.is_empty() {
        writeln!(
            &mut body,
            "listen-on {{ {} }};",
            entries(&settings.listen_addresses)?
        )
        .expect("write to string");
    }
    if settings.allow_transfer.is_empty() {
        body.push_str("allow-transfer { none; };\n");
    } else {
        writeln!(
            &mut body,
            "allow-transfer {{ {} }};",
            entries(&settings.allow_transfer)?
        )
        .expect("write to string");
    }
    let path = root.join("options.conf");
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, body)?;
    std::fs::rename(temporary, path)?;
    Ok(())
}

fn entries(values: &[String]) -> Result<String> {
    let mut out = String::new();
    for value in values {
        if !safe_value(value) {
            anyhow::bail!("unsafe settings value {value:?}");
        }
        out.push_str(value);
        out.push_str("; ");
    }
    Ok(out.trim_end().to_owned())
}

fn safe_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/' | '-'))
}

async fn validate_options(agent: &AgentConfig) -> std::result::Result<(), String> {
    let root = Path::new(&agent.zones_dir);
    let body = std::fs::read_to_string(root.join("options.conf"))
        .map_err(|error| format!("cannot read options.conf: {error}"))?;
    let wrapper = format!("options {{\n{body}}};\n");
    let path = root.join("options.check.conf");
    std::fs::write(&path, wrapper).map_err(|error| format!("cannot write check file: {error}"))?;
    let output = Command::new(&agent.checkconf_binary)
        .arg(&path)
        .output()
        .await;
    let _ = std::fs::remove_file(&path);
    match output {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(command_detail(&output)),
        Err(error) => Err(format!(
            "cannot execute {}: {error}",
            agent.checkconf_binary
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_engine_neutral() {
        let directory = tempfile::tempdir().unwrap();
        let snapshot = Snapshot {
            version: "abc".to_owned(),
            generated_at: chrono::Utc::now(),
            zones: vec![neodns_core::SnapshotZone {
                id: uuid::Uuid::now_v7(),
                organization_id: uuid::Uuid::now_v7(),
                organization_slug: "homelab".to_owned(),
                name: "test.home.arpa".to_owned(),
                default_ttl: 300,
                records: Vec::new(),
            }],
            settings: None,
        };
        write_catalog(directory.path(), "/zones", &snapshot).unwrap();
        let catalog = std::fs::read_to_string(directory.path().join("zones.conf")).unwrap();
        assert_eq!(
            catalog,
            "zone \"test.home.arpa\" { type primary; file \"/zones/test.home.arpa.zone\"; };\n"
        );
    }

    #[test]
    fn renders_forwarders_and_defaults() {
        let directory = tempfile::tempdir().unwrap();
        write_options(directory.path(), None).unwrap();
        let body = std::fs::read_to_string(directory.path().join("options.conf")).unwrap();
        assert!(body.contains("recursion no;"));
        assert!(body.contains("dnssec-validation auto;"));
        assert!(body.contains("allow-transfer { none; };"));
        assert!(!body.contains("forwarders"));

        let settings = neodns_core::EngineSettings {
            engine: "bind".to_owned(),
            forwarders: vec!["8.8.8.8".to_owned(), "1.1.1.1:53".to_owned()],
            recursion: true,
            dnssec_validation: false,
            listen_addresses: vec!["10.0.1.10".to_owned()],
            allow_transfer: vec!["10.0.0.0/8".to_owned()],
            updated_at: None,
        };
        write_options(directory.path(), Some(&settings)).unwrap();
        let body = std::fs::read_to_string(directory.path().join("options.conf")).unwrap();
        assert!(body.contains("recursion yes;"));
        assert!(body.contains("dnssec-validation no;"));
        assert!(body.contains("forwarders { 8.8.8.8; 1.1.1.1:53; };"));
        assert!(body.contains("listen-on { 10.0.1.10; };"));
        assert!(body.contains("allow-transfer { 10.0.0.0/8; };"));
    }

    #[test]
    fn rejects_unsafe_settings_values() {
        assert!(!safe_value("8.8.8.8; }; zone \"x\""));
        assert!(!safe_value(""));
        assert!(safe_value("10.0.0.0/8"));
        assert!(safe_value("2001:db8::/32"));
    }

    #[test]
    fn parses_rndc_zonestatus_serial() {
        let output = "name: test.home.arpa\nserial: 1652998499\nnodes: 3\n";
        assert_eq!(parse_serial(output), Some(1_652_998_499));
        assert_eq!(parse_serial("serial: not-a-number"), None);
    }
}
