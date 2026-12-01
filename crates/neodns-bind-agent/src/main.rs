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
    #[serde(default = "default_command_timeout")]
    command_timeout_seconds: u64,
    /// Accept plain HTTP. Only for local development.
    #[serde(default)]
    allow_insecure_http: bool,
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

fn default_command_timeout() -> u64 {
    30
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

/// Result of one snapshot synchronization.
#[derive(Debug)]
enum SyncOutcome {
    /// The server confirmed the current ETag (304).
    NotModified,
    /// A new snapshot was applied; carries the ETag the next request may use.
    Updated(Option<String>),
}

/// Decides which ETag to keep after a sync attempt.
///
/// A failed attempt clears the ETag so the next cycle re-fetches the full
/// snapshot and re-sends the publication report. Without this, a 304 after a
/// failure would keep a stale `failed` state forever.
fn next_etag(
    previous: Option<String>,
    outcome: std::result::Result<SyncOutcome, ()>,
) -> Option<String> {
    match outcome {
        Ok(SyncOutcome::Updated(next)) => next,
        Ok(SyncOutcome::NotModified) => previous,
        Err(()) => None,
    }
}

/// Validates the agent base URL. HTTPS is mandatory unless the explicit
/// development flag allows plain HTTP; credentials in the URL are rejected so
/// they can never end up in logs or error messages.
fn validate_base_url(raw: &str, allow_insecure_http: bool) -> Result<String> {
    let url = reqwest::Url::parse(raw).context("invalid agent url")?;
    if url.host_str().is_none() {
        anyhow::bail!("agent url must include a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("agent url must not include credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("agent url must not include a query or fragment");
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {
            warn!(
                "agent url uses plain HTTP because allow_insecure_http is enabled; do not use this in production"
            );
        }
        "http" => anyhow::bail!(
            "agent url must use https; set allow_insecure_http = true only for local development"
        ),
        scheme => anyhow::bail!("unsupported agent url scheme {scheme:?}"),
    }
    Ok(url.to_string().trim_end_matches('/').to_owned())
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
    let base = validate_base_url(&agent.url, agent.allow_insecure_http)?;
    let mut etag: Option<String> = None;
    let mut sync_failed;

    loop {
        sync_failed = false;
        match heartbeat(&client, &base, &token, &agent).await {
            Ok(true) => {
                info!("refresh requested by NeoDNS");
                etag = None;
            }
            Ok(false) => {}
            Err(error) => warn!(error = %error, "heartbeat failed"),
        }
        let outcome = sync(&client, &base, &token, &agent, &publisher, etag.as_deref()).await;
        if let Err(error) = &outcome {
            warn!(error = %error, "snapshot publication failed");
            sync_failed = true;
        }
        etag = next_etag(etag, outcome.map_err(|_| ()));
        if agent.once {
            if sync_failed {
                anyhow::bail!("one-shot sync failed");
            }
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
) -> Result<SyncOutcome> {
    let mut request = client
        .get(format!("{base}/v1/dns/snapshot"))
        .bearer_auth(token);
    if let Some(etag) = etag {
        request = request.header(IF_NONE_MATCH, etag);
    }
    let response = request.send().await?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(SyncOutcome::NotModified);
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
    Ok(SyncOutcome::Updated(next_etag))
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
            let _ =
                report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
            return Err(error).context("cannot write zone files");
        }
    };
    if let Err(error) = write_catalog(
        Path::new(&agent.zones_dir),
        agent.bind_zones_dir(),
        snapshot,
    ) {
        let _ = report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
        return Err(error).context("cannot write zone catalog");
    }
    if let Err(error) = write_options(Path::new(&agent.zones_dir), snapshot.settings.as_ref()) {
        let _ = report_all_failed(client, base, token, agent, snapshot, &error.to_string()).await;
        return Err(error).context("cannot write options");
    }
    if let Err(error) = validate_options(agent).await {
        let _ = report_all_failed(client, base, token, agent, snapshot, &error).await;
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
        let _ = report_zones(client, base, token, agent, snapshot, states).await;
        anyhow::bail!("zone validation failed: {detail}");
    }

    let reconfig = rndc(agent, &["reconfig"]).await;
    match reconfig {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let detail = command_detail(&output);
            let _ = report_all_failed(client, base, token, agent, snapshot, &detail).await;
            anyhow::bail!("rndc reconfig failed: {detail}");
        }
        Err(error) => {
            let _ = report_all_failed(client, base, token, agent, snapshot, &error).await;
            anyhow::bail!("cannot execute rndc: {error}");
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
    if let Err(error) = report_zones(client, base, token, agent, snapshot, states).await {
        anyhow::bail!("cannot report publication: {error}");
    }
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

async fn rndc(
    agent: &AgentConfig,
    command: &[&str],
) -> std::result::Result<std::process::Output, String> {
    let mut process = Command::new(&agent.rndc_binary);
    process.args([
        "-s",
        &agent.rndc_server,
        "-p",
        &agent.rndc_port.to_string(),
        "-k",
        &agent.rndc_key_file,
    ]);
    process.args(command);
    output_with_timeout(process, command_timeout(agent)).await
}

fn command_timeout(agent: &AgentConfig) -> Duration {
    Duration::from_secs(agent.command_timeout_seconds.max(1))
}

async fn output_with_timeout(
    mut command: Command,
    timeout: Duration,
) -> std::result::Result<std::process::Output, String> {
    command.kill_on_drop(true);
    match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!(
            "command timed out after {} seconds",
            timeout.as_secs()
        )),
    }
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

const REPORT_ATTEMPTS: u32 = 3;

/// Sends one publication report. It is retried with a bounded backoff so a
/// transient network failure does not lose the state. The caller must only
/// commit the snapshot ETag when this returns `Ok`.
async fn report_zones(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    snapshot: &Snapshot,
    states: Vec<(String, Option<String>)>,
) -> std::result::Result<(), String> {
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
    let mut last = String::from("publication report was not attempted");
    for attempt in 0..REPORT_ATTEMPTS {
        match client
            .post(format!("{base}/v1/dns/publications"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => return Ok(()),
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
    let mut command = Command::new(&agent.checkconf_binary);
    command.arg(&path);
    let output = output_with_timeout(command, command_timeout(agent)).await;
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
            listen_addresses: vec!["192.0.2.10".to_owned()],
            allow_transfer: vec!["10.0.0.0/8".to_owned()],
            updated_at: None,
        };
        write_options(directory.path(), Some(&settings)).unwrap();
        let body = std::fs::read_to_string(directory.path().join("options.conf")).unwrap();
        assert!(body.contains("recursion yes;"));
        assert!(body.contains("dnssec-validation no;"));
        assert!(body.contains("forwarders { 8.8.8.8; 1.1.1.1:53; };"));
        assert!(body.contains("listen-on { 192.0.2.10; };"));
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
    fn failed_sync_clears_the_etag_for_recovery() {
        let old = Some("old".to_owned());
        assert_eq!(next_etag(old.clone(), Err(())), None);
        assert_eq!(
            next_etag(
                old.clone(),
                Ok(SyncOutcome::Updated(Some("new".to_owned())))
            ),
            Some("new".to_owned())
        );
        assert_eq!(next_etag(old.clone(), Ok(SyncOutcome::Updated(None))), None);
        assert_eq!(next_etag(old.clone(), Ok(SyncOutcome::NotModified)), old);
    }

    #[test]
    fn base_url_requires_https_by_default() {
        assert_eq!(
            validate_base_url("https://neodns.example/", false).unwrap(),
            "https://neodns.example"
        );
        assert!(validate_base_url("http://neodns.example", false).is_err());
        assert!(validate_base_url("http://127.0.0.1:8081", true).is_ok());
        assert!(validate_base_url("ftp://neodns.example", true).is_err());
        assert!(validate_base_url("https://user:pass@neodns.example", false).is_err());
        assert!(validate_base_url("not a url", false).is_err());
    }

    fn agent_config() -> AgentConfig {
        AgentConfig {
            url: "https://neodns.example".to_owned(),
            snapshot_token_file: "/tmp/token".to_owned(),
            zones_dir: "/tmp/zones".to_owned(),
            bind_zones_dir: None,
            primary_ns: "ns1.example".to_owned(),
            admin_email: "hostmaster.example".to_owned(),
            rndc_binary: "rndc".to_owned(),
            checkzone_binary: "named-checkzone".to_owned(),
            checkconf_binary: "named-checkconf".to_owned(),
            rndc_server: "127.0.0.1".to_owned(),
            rndc_port: 953,
            rndc_key_file: "/tmp/rndc.key".to_owned(),
            status_timeout_seconds: 1,
            command_timeout_seconds: 1,
            allow_insecure_http: true,
            interval_seconds: 1,
            once: true,
            engine: "bind".to_owned(),
        }
    }

    fn single_zone_snapshot() -> Snapshot {
        Snapshot {
            version: "abc123".to_owned(),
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
        }
    }

    async fn report_server(
        statuses: Vec<u16>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        tokio::spawn(async move {
            for status in statuses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = [0_u8; 2048];
                let _ = socket.read(&mut buffer).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        (format!("http://{address}"), calls)
    }

    #[tokio::test]
    async fn publication_report_retries_until_accepted() {
        let (base, calls) = report_server(vec![503, 503, 204]).await;
        let client = reqwest::Client::new();
        let snapshot = single_zone_snapshot();
        let agent = agent_config();
        report_zones(
            &client,
            &base,
            "token",
            &agent,
            &snapshot,
            vec![("applied".to_owned(), None)],
        )
        .await
        .expect("report accepted after retries");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn publication_report_fails_after_bounded_retries() {
        let (base, calls) = report_server(vec![500, 500, 500]).await;
        let client = reqwest::Client::new();
        let snapshot = single_zone_snapshot();
        let agent = agent_config();
        let error = report_zones(
            &client,
            &base,
            "token",
            &agent,
            &snapshot,
            vec![("applied".to_owned(), None)],
        )
        .await
        .expect_err("report must fail");
        assert!(error.contains("500"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn external_commands_are_bounded_by_a_timeout() {
        let mut command = Command::new("sleep");
        command.arg("5");
        let started = std::time::Instant::now();
        let error = output_with_timeout(command, Duration::from_millis(100))
            .await
            .expect_err("command must time out");
        assert!(error.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn error_truncation_respects_multibyte_boundaries() {
        let value = "ñ".repeat(1500);
        let truncated = truncate_error(&value);
        assert!(truncated.len() <= 2000);
        assert!(truncated.is_char_boundary(truncated.len()));
        assert!(value.starts_with(&truncated));
        assert_eq!(truncate_error("short"), "short");
    }

    #[test]
    fn parses_rndc_zonestatus_serial() {
        let output = "name: test.home.arpa\nserial: 1652998499\nnodes: 3\n";
        assert_eq!(parse_serial(output), Some(1_652_998_499));
        assert_eq!(parse_serial("serial: not-a-number"), None);
    }
}
