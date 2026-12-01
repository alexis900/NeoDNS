//! Applies NeoDNS snapshots to BIND 9.
//!
//! The agent is deliberately separate from NeoDNS and from BIND's management:
//! it pulls the engine-neutral snapshot, renders normal zone files, writes the
//! zone catalog and asks BIND to reconfig through `rndc`. No shell is involved.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use neodns_core::Snapshot;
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
    #[serde(default = "default_rndc_server")]
    rndc_server: String,
    #[serde(default = "default_rndc_port")]
    rndc_port: u16,
    rndc_key_file: String,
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
    let outcome = publish(&snapshot, agent, publisher).await;
    match &outcome {
        Ok(report) => {
            report_outcome(
                client,
                base,
                token,
                &agent.engine,
                &snapshot,
                "applied",
                None,
            )
            .await;
            info!(
                version = %report.version,
                zones = report.zones,
                records = report.records,
                "snapshot applied"
            );
        }
        Err(error) => {
            report_outcome(
                client,
                base,
                token,
                &agent.engine,
                &snapshot,
                "failed",
                Some(&error.to_string()),
            )
            .await;
        }
    }
    outcome?;
    Ok(next_etag)
}

async fn publish(
    snapshot: &Snapshot,
    agent: &AgentConfig,
    publisher: &FilePublisher,
) -> Result<neodns_dns::ApplyReport> {
    let report = publisher
        .apply(snapshot)
        .await
        .context("cannot write zone files")?;
    write_catalog(
        Path::new(&agent.zones_dir),
        agent.bind_zones_dir(),
        snapshot,
    )?;
    let status = Command::new(&agent.rndc_binary)
        .args([
            "-s",
            &agent.rndc_server,
            "-p",
            &agent.rndc_port.to_string(),
            "-k",
            &agent.rndc_key_file,
            "reconfig",
        ])
        .status()
        .await
        .context("cannot execute rndc")?;
    if !status.success() {
        anyhow::bail!("rndc reconfig failed with {status}");
    }
    Ok(report)
}

#[derive(Serialize)]
struct PublicationBody<'a> {
    engine: &'a str,
    version: &'a str,
    zones: Vec<PublicationZoneBody<'a>>,
}

#[derive(Serialize)]
struct PublicationZoneBody<'a> {
    zone_id: Uuid,
    state: &'a str,
    error: Option<&'a str>,
}

async fn report_outcome(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    engine: &str,
    snapshot: &Snapshot,
    state: &str,
    error: Option<&str>,
) {
    let body = PublicationBody {
        engine,
        version: &snapshot.version,
        zones: snapshot
            .zones
            .iter()
            .map(|zone| PublicationZoneBody {
                zone_id: zone.id,
                state,
                error,
            })
            .collect(),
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
        };
        write_catalog(directory.path(), "/zones", &snapshot).unwrap();
        let catalog = std::fs::read_to_string(directory.path().join("zones.conf")).unwrap();
        assert_eq!(
            catalog,
            "zone \"test.home.arpa\" { type primary; file \"/zones/test.home.arpa.zone\"; };\n"
        );
    }
}
