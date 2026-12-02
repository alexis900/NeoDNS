//! Applies NeoDNS snapshots to BIND 9.
//!
//! The agent is deliberately separate from NeoDNS and from BIND's management:
//! it pulls the engine-neutral snapshot, renders normal zone files, writes the
//! zone catalog and asks BIND to reconfig through `rndc`. No shell is involved.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use neodns_core::{EngineSettings, Snapshot};
use neodns_dns::{
    Activation, FilePublisher, PendingRelease, Recovery, SigningKey, VerifyingKey,
    migrate_legacy_manifest, migrate_marker, rotate_manifest_key,
};
use rand::RngCore as _;
use reqwest::header::{ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{info, warn};
use uuid::Uuid;

const DEFAULT_INTERVAL: u64 = 30;

/// Tenant-facing text for failures that can involve other organizations.
///
/// The detailed error, which may name zones or paths from another tenant, is
/// written to the agent log only. `/v1/services` returns reports per
/// organization, so forwarding the detail would leak cross-tenant metadata.
const GENERIC_PUBLICATION_ERROR: &str = "publication rejected; see the agent logs for details";

#[derive(Debug, Clone, Deserialize)]
struct Config {
    agent: AgentConfig,
}

#[derive(Debug, Clone, Deserialize)]
struct AgentConfig {
    url: String,
    snapshot_token_file: String,
    zones_dir: String,
    /// Path where BIND sees `zones_dir`. Defaults to `zones_dir`; it is only
    /// different when the agent and BIND mount the same volume at other paths.
    #[serde(default)]
    bind_zones_dir: Option<String>,
    primary_ns: String,
    admin_email: String,
    #[serde(default = "default_bind_directory")]
    bind_directory: String,
    #[serde(default)]
    listen_on_v6: bool,
    #[serde(default = "default_allow_query")]
    allow_query: Vec<String>,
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
    /// Ed25519 private key for release manifests. It must live outside
    /// `zones_dir`; release recovery rejects unsigned or tampered manifests.
    manifest_key_file: String,
    /// Public key used as the signature trust anchor. It must match the
    /// private key and lives outside `zones_dir`.
    manifest_public_key_file: String,
    /// Monotonic anchor outside the publication store.
    #[serde(default = "default_state_anchor")]
    state_anchor_file: String,
    #[serde(default = "default_content_verification")]
    content_verification: String,
    #[serde(default = "default_dig")]
    dig_binary: String,
    #[serde(default = "default_dns_server")]
    dns_server: String,
    #[serde(default = "default_dns_port")]
    dns_port: u16,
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

fn default_bind_directory() -> String {
    "/var/cache/bind".to_owned()
}

fn default_allow_query() -> Vec<String> {
    vec!["any".to_owned()]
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

fn default_state_anchor() -> String {
    "/var/lib/neodns/state.anchor".to_owned()
}

fn default_content_verification() -> String {
    "rndc".to_owned()
}

fn default_dig() -> String {
    "/usr/bin/dig".to_owned()
}

fn default_dns_server() -> String {
    "127.0.0.1".to_owned()
}

fn default_dns_port() -> u16 {
    53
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

fn read_signing_key(path: &str) -> Result<SigningKey> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("cannot stat manifest key at {path}"))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        anyhow::bail!("manifest key {path} must be a regular file, not a symlink");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!("manifest key {path} must not be group or world accessible");
        }
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read manifest key at {path}"))?;
    let mut bytes = hex::decode(raw.trim()).context("manifest key must be hex encoded")?;
    let secret: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest key must be exactly 32 bytes"))?;
    bytes.fill(0);
    Ok(SigningKey::from_bytes(&secret))
}

fn load_manifest_keys(agent: &AgentConfig) -> Result<(SigningKey, VerifyingKey)> {
    let key = read_signing_key(&agent.manifest_key_file)?;
    let raw = std::fs::read_to_string(&agent.manifest_public_key_file).with_context(|| {
        format!(
            "cannot read manifest public key at {}",
            agent.manifest_public_key_file
        )
    })?;
    let bytes = hex::decode(raw.trim()).context("manifest public key must be hex encoded")?;
    let public: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest public key must be exactly 32 bytes"))?;
    let verifier = VerifyingKey::from_bytes(&public)
        .map_err(|_| anyhow::anyhow!("manifest public key is not a valid Ed25519 key"))?;
    if key.verifying_key() != verifier {
        anyhow::bail!(
            "manifest public key at {} does not match the private key",
            agent.manifest_public_key_file
        );
    }
    Ok((key, verifier))
}

fn keygen() -> Result<()> {
    let mut private = None;
    let mut public = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--private" => private = arguments.next(),
            "--public" => public = arguments.next(),
            other => anyhow::bail!("unknown keygen argument {other:?}"),
        }
    }
    let (Some(private), Some(public)) = (private, public) else {
        anyhow::bail!("usage: neodns-bind-agent keygen --private <path> --public <path>");
    };
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    secret.fill(0);
    write_key_file(&private, &hex::encode(key.to_bytes()), 0o600)?;
    if let Err(error) = write_key_file(&public, &hex::encode(key.verifying_key().to_bytes()), 0o644)
    {
        let _ = std::fs::remove_file(&private);
        return Err(error);
    }
    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(())
}

fn read_verifying_key(path: &str) -> Result<VerifyingKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read manifest public key at {path}"))?;
    let bytes = hex::decode(raw.trim()).context("manifest public key must be hex encoded")?;
    let public: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest public key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&public)
        .map_err(|_| anyhow::anyhow!("manifest public key is not a valid Ed25519 key"))
}

async fn rollback_to_command() -> Result<()> {
    let mut release = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--release" => release = arguments.next(),
            other => anyhow::bail!("unknown rollback-to argument {other:?}"),
        }
    }
    let Some(release) = release else {
        anyhow::bail!("usage: neodns-bind-agent rollback-to --release <dir>");
    };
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
    let (key, verifier) = load_manifest_keys(&agent)?;
    let publisher = FilePublisher::new(
        agent.zones_dir.as_str(),
        agent.primary_ns.as_str(),
        agent.admin_email.as_str(),
    )
    .with_manifest_keys(key, verifier)
    .with_state_anchor(&agent.state_anchor_file);
    let snapshot = publisher.read_snapshot(Path::new(&release))?;
    let client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let base = validate_base_url(&agent.url, agent.allow_insecure_http)?;
    let source_name = Path::new(&release)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("rollback source has no valid name"))?;
    let at = chrono::Utc::now().to_rfc3339();
    publish(
        &client,
        &base,
        &token,
        &agent,
        &publisher,
        &snapshot,
        Some((source_name, &snapshot.version, &at)),
    )
    .await?;
    println!("rollback published through the normal flow");
    Ok(())
}

fn migrate_marker_command() -> Result<()> {
    let mut release = None;
    let mut marker = None;
    let mut key_path = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--release" => release = arguments.next(),
            "--marker" => marker = arguments.next(),
            "--key" => key_path = arguments.next(),
            other => anyhow::bail!("unknown migrate-marker argument {other:?}"),
        }
    }
    let (Some(release), Some(marker), Some(key_path)) = (release, marker, key_path) else {
        anyhow::bail!(
            "usage: neodns-bind-agent migrate-marker --release <dir> --marker <verified|confirmed> --key <path>"
        );
    };
    let key = read_signing_key(&key_path)?;
    let changed = migrate_marker(Path::new(&release), &marker, &key)?;
    println!("migrated={changed}");
    Ok(())
}

fn rotate_manifest() -> Result<()> {
    let mut release = None;
    let mut old_public = None;
    let mut new_key = None;
    let mut rotated_at = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--release" => release = arguments.next(),
            "--old-public-key" => old_public = arguments.next(),
            "--new-key" => new_key = arguments.next(),
            "--at" => rotated_at = arguments.next(),
            other => anyhow::bail!("unknown rotate-manifest argument {other:?}"),
        }
    }
    let (Some(release), Some(old_public), Some(new_key)) = (release, old_public, new_key) else {
        anyhow::bail!(
            "usage: neodns-bind-agent rotate-manifest --release <dir> --old-public-key <path> --new-key <path> [--at <rfc3339>]"
        );
    };
    let old_verifier = read_verifying_key(&old_public)?;
    let new_key = read_signing_key(&new_key)?;
    let rotated_at = rotated_at.unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
    let report = rotate_manifest_key(Path::new(&release), &old_verifier, &new_key, &rotated_at)?;
    println!("rotated={}", report.rotated);
    Ok(())
}

fn migrate_manifest() -> Result<()> {
    let mut release = None;
    let mut expected = None;
    let mut sequence = None;
    let mut key_path = None;
    let mut migrated_at = None;
    let mut arguments = std::env::args().skip(2);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--release" => release = arguments.next(),
            "--expected-sha256" => expected = arguments.next(),
            "--sequence" => {
                sequence = Some(
                    arguments
                        .next()
                        .context("--sequence needs a value")?
                        .parse::<u64>()
                        .context("--sequence must be a number")?,
                );
            }
            "--key" => key_path = arguments.next(),
            "--at" => migrated_at = arguments.next(),
            other => anyhow::bail!("unknown migrate-manifest argument {other:?}"),
        }
    }
    let (Some(release), Some(expected), Some(key_path)) = (release, expected, key_path) else {
        anyhow::bail!(
            "usage: neodns-bind-agent migrate-manifest --release <dir> --expected-sha256 <hex> --key <path> [--sequence <n>] [--at <rfc3339>]"
        );
    };
    let key = read_signing_key(&key_path)?;
    let migrated_at = migrated_at.unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
    let report =
        migrate_legacy_manifest(Path::new(&release), &key, &expected, sequence, &migrated_at)?;
    println!("migrated={} sequence={}", report.migrated, report.sequence);
    Ok(())
}

fn write_key_file(path: &str, contents: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot create key file at {path}"))?;
    writeln!(file, "{contents}")?;
    file.sync_all()?;
    Ok(())
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => return keygen(),
        Some("migrate-manifest") => return migrate_manifest(),
        Some("rotate-manifest") => return rotate_manifest(),
        Some("migrate-marker") => return migrate_marker_command(),
        Some("rollback-to") => return rollback_to_command().await,
        _ => {}
    }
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
    if !matches!(agent.content_verification.as_str(), "rndc" | "axfr") {
        anyhow::bail!(
            "unsupported content_verification {:?}; expected rndc or axfr",
            agent.content_verification
        );
    }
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

    let (key, verifier) = load_manifest_keys(&agent)?;
    let publisher = FilePublisher::new(
        agent.zones_dir.as_str(),
        agent.primary_ns.as_str(),
        agent.admin_email.as_str(),
    )
    .with_manifest_keys(key, verifier)
    .with_state_anchor(&agent.state_anchor_file);
    let client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let base = validate_base_url(&agent.url, agent.allow_insecure_http)?;
    recover_at_startup(&publisher, &agent).await?;
    if let Err(error) = flush_pending_reports(&client, &base, &token, &agent).await {
        warn!(error = %error, "cannot flush pending publication reports");
    }
    let mut etag: Option<String> = None;
    let mut refresh_pending: Option<i64> = None;
    let mut refresh_ack: Option<i64> = None;
    let mut sync_failed;
    #[cfg(unix)]
    let reload_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(unix)]
    {
        use std::sync::atomic::Ordering;
        use tokio::signal::unix::{SignalKind, signal};
        let reload_requested = reload_requested.clone();
        let mut hangup = signal(SignalKind::hangup())?;
        tokio::spawn(async move {
            if hangup.recv().await.is_some() {
                reload_requested.store(true, Ordering::SeqCst);
            }
        });
    }

    loop {
        #[cfg(unix)]
        if reload_requested.load(std::sync::atomic::Ordering::SeqCst) {
            info!("SIGHUP received; exiting so the supervisor reloads keys");
            break;
        }
        sync_failed = false;
        let confirmed = publisher.confirmed_release_state()?;
        match heartbeat(
            &client,
            &base,
            &token,
            &agent,
            refresh_ack,
            confirmed.as_ref(),
        )
        .await
        {
            Ok(response) => {
                if response.restore_detected {
                    anyhow::bail!(
                        "server detected a restored publication store; required sequence {}",
                        response.required_sequence
                    );
                }
                refresh_ack = None;
                if let Some(sequence) = response.refresh_request_seq {
                    info!(sequence, "refresh requested by NeoDNS");
                    etag = None;
                    refresh_pending = Some(sequence);
                } else {
                    refresh_pending = None;
                }
            }
            Err(error) => warn!(error = %error, "heartbeat failed"),
        }
        let outcome = sync(&client, &base, &token, &agent, &publisher, etag.as_deref()).await;
        if let Err(error) = &outcome {
            warn!(error = %error, "snapshot publication failed");
            sync_failed = true;
        } else if let Some(sequence) = refresh_pending.take() {
            // Acknowledge only after the refresh was applied successfully.
            refresh_ack = Some(sequence);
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

/// Repairs a broken `current`/`current.conf` before the first snapshot fetch.
///
/// This runs even when NeoDNS is unreachable, so a restart after a crash leaves
/// BIND pointing to the last confirmed release instead of a dangling symlink.
async fn recover_at_startup(publisher: &FilePublisher, agent: &AgentConfig) -> Result<()> {
    let locked = publisher.locked()?;
    let recovery = locked.recover()?;
    ensure_current_conf(Path::new(&agent.zones_dir))?;
    if recovery.restored {
        warn!(
            active_version = ?recovery.active_version,
            "repaired the active release pointer at startup"
        );
        if recovery.active_version.is_some()
            && let Err(error) = reconfig(agent).await
        {
            warn!(error = %error, "cannot reconcile BIND after repairing current");
        }
    } else if let Some(version) = &recovery.active_version {
        info!(
            version = %version,
            verified = recovery.active_verified,
            confirmed = recovery.active_confirmed,
            "active release detected at startup"
        );
    }
    Ok(())
}

async fn heartbeat(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    acknowledge: Option<i64>,
    confirmed: Option<&(String, u64)>,
) -> Result<HeartbeatResponse> {
    let response = client
        .post(format!("{base}/v1/dns/heartbeat"))
        .bearer_auth(token)
        .json(&HeartbeatBody {
            engine: &agent.engine,
            agent_version: env!("CARGO_PKG_VERSION"),
            ack_refresh_seq: acknowledge,
            confirmed_sequence: confirmed.map(|(_, sequence)| *sequence),
            confirmed_release: confirmed.map(|(name, _)| name.as_str()),
        })
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("heartbeat endpoint returned {}", response.status());
    }
    Ok(response.json().await?)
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
    publish(client, base, token, agent, publisher, &snapshot, None).await?;
    Ok(SyncOutcome::Updated(next_etag))
}

#[allow(clippy::too_many_lines)]
async fn publish(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    publisher: &FilePublisher,
    snapshot: &Snapshot,
    rollback: Option<(&str, &str, &str)>,
) -> Result<()> {
    let locked = publisher
        .locked()
        .map_err(|error| anyhow::anyhow!("cannot acquire publication lock: {error}"))?;
    let recovery = match locked.recover() {
        Ok(recovery) => recovery,
        Err(error) => {
            report_generic_failure(client, base, token, agent, snapshot).await;
            return Err(error).context("cannot recover the previous publication");
        }
    };
    if let Err(error) = ensure_current_conf(Path::new(&agent.zones_dir)) {
        report_generic_failure(client, base, token, agent, snapshot).await;
        return Err(error).context("cannot prepare current.conf");
    }
    if recovery.restored {
        warn!(
            active_version = ?recovery.active_version,
            "repaired the active release pointer after an interrupted publication"
        );
    } else if let Some(version) = &recovery.active_version {
        info!(version = %version, "active release detected");
    }

    if apply_already_active(client, base, token, agent, &locked, &recovery, snapshot).await? {
        return Ok(());
    }

    let pending = match locked.stage(snapshot) {
        Ok(pending) => pending,
        Err(error) => {
            report_generic_failure(client, base, token, agent, snapshot).await;
            return Err(error).context("cannot stage the snapshot");
        }
    };

    if let Some((source, source_version, at)) = rollback
        && let Err(error) = locked.annotate_rollback(&pending, source, source_version, at)
    {
        let _ = locked.discard(&pending);
        report_generic_failure(client, base, token, agent, snapshot).await;
        return Err(error).context("cannot annotate the rollback release");
    }
    if let Err(error) = write_named_conf(&locked, &pending, agent, snapshot) {
        let _ = locked.discard(&pending);
        report_generic_failure(client, base, token, agent, snapshot).await;
        return Err(error).context("cannot render named.conf");
    }

    let validation = match validate_candidate(agent, &pending, snapshot).await {
        Ok(validation) => validation,
        Err(error) => {
            let _ = locked.discard(&pending);
            report_generic_failure(client, base, token, agent, snapshot).await;
            anyhow::bail!("configuration validation failed: {error}");
        }
    };
    if !validation.is_empty() {
        let detail = validation
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        report_zone_failures(client, base, token, agent, snapshot, &validation).await;
        let _ = locked.discard(&pending);
        anyhow::bail!("zone validation failed: {detail}");
    }

    let activation = match locked.activate(&pending) {
        Ok(activation) => activation,
        Err(error) => {
            let _ = locked.discard(&pending);
            report_generic_failure(client, base, token, agent, snapshot).await;
            return Err(error).context("cannot activate the release");
        }
    };

    if let Err(detail) = reconfig(agent).await {
        let rollback = restore_previous(agent, &locked, &activation).await;
        let message = combine_failure(&detail, &rollback);
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("rndc reconfig failed: {message}");
    }

    // `rndc reconfig` only re-reads the configuration: it does not reload a
    // zone whose file changed. Reload each zone explicitly before verifying.
    let mut failures = reload_zones(agent, snapshot).await;
    failures
        .extend(verify_zones(agent, snapshot, &failures, Some(activation.release_name())).await);
    if failures.is_empty()
        && let Some(previous) = activation.previous_directory()
        && let Err(detail) = verify_removed_zones(agent, previous, snapshot).await
    {
        let rollback = restore_previous(agent, &locked, &activation).await;
        let message = combine_failure(&detail, &rollback);
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("BIND still serves removed zones: {message}");
    }
    if failures.is_empty() {
        failures.extend(verify_axfr(agent, snapshot).await);
    }
    if !failures.is_empty() {
        let detail = failures
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        let rollback = restore_previous(agent, &locked, &activation).await;
        let message = combine_failure(&detail, &rollback);
        report_zone_failures(client, base, token, agent, snapshot, &failures).await;
        anyhow::bail!("BIND did not load every zone: {message}");
    }

    if let Err(error) = locked.mark_verified(&activation) {
        let rollback = restore_previous(agent, &locked, &activation).await;
        let message = combine_failure(&format!("cannot persist verification: {error}"), &rollback);
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("cannot persist verification: {message}");
    }
    if let Err(error) = locked.confirm(&activation) {
        let rollback = restore_previous(agent, &locked, &activation).await;
        let message = combine_failure(&format!("cannot persist confirmation: {error}"), &rollback);
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("cannot persist confirmation: {message}");
    }
    let states = snapshot
        .zones
        .iter()
        .map(|_| ("applied".to_owned(), None))
        .collect::<Vec<_>>();
    if let Err(error) = report_zones(client, base, token, agent, snapshot, states).await {
        anyhow::bail!("cannot report publication: {error}");
    }

    info!(
        version = %pending.version(),
        zones = pending.zones(),
        records = pending.records(),
        "snapshot applied and verified"
    );
    Ok(())
}

/// Finishes a publication that is already active and verified without
/// reloading BIND. Returns `true` when the snapshot was handled here.
async fn apply_already_active(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    locked: &neodns_dns::LockedPublisher<'_>,
    recovery: &Recovery,
    snapshot: &Snapshot,
) -> Result<bool> {
    if recovery.active_version.as_deref() != Some(snapshot.version.as_str())
        || !recovery.active_verified
    {
        return Ok(false);
    }
    let mut verification = verify_zones(
        agent,
        snapshot,
        &std::collections::HashMap::new(),
        recovery.active_release.as_deref(),
    )
    .await;
    if !verification.is_empty() {
        // The release was already verified once. Try to reconcile BIND without
        // staging another release. A transport error must not turn an applied
        // publication into a failed report; the next cycle retries.
        warn!(
            failed_zones = verification.len(),
            "active release no longer matches BIND; reconfiguring"
        );
        if let Err(error) = reconfig(agent).await {
            anyhow::bail!("cannot reconcile BIND with the active release: {error}");
        }
        if let Err(error) = reload_all(agent).await {
            anyhow::bail!("cannot reload zones for the active release: {error}");
        }
        verification = verify_zones(
            agent,
            snapshot,
            &std::collections::HashMap::new(),
            recovery.active_release.as_deref(),
        )
        .await;
        if !verification.is_empty() {
            let detail = verification
                .values()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("; ");
            report_generic_failure(client, base, token, agent, snapshot).await;
            anyhow::bail!("active release still does not match BIND: {detail}");
        }
    }
    let axfr = verify_axfr(agent, snapshot).await;
    if !axfr.is_empty() {
        let detail = axfr
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("active release content does not match BIND: {detail}");
    }
    if !recovery.active_confirmed
        && let Err(error) = locked.confirm_active(&snapshot.version)
    {
        let detail = format!("cannot confirm the active release: {error}");
        report_generic_failure(client, base, token, agent, snapshot).await;
        anyhow::bail!("{detail}");
    }
    let states = snapshot
        .zones
        .iter()
        .map(|_| ("applied".to_owned(), None))
        .collect::<Vec<_>>();
    if let Err(error) = report_zones(client, base, token, agent, snapshot, states).await {
        anyhow::bail!("cannot report publication: {error}");
    }
    info!(
        version = %snapshot.version,
        zones = snapshot.zones.len(),
        "snapshot already applied and verified"
    );
    Ok(true)
}

fn combine_failure(detail: &str, rollback: &std::result::Result<String, String>) -> String {
    match rollback {
        Ok(note) => format!("{detail}; rollback: {note}"),
        Err(error) => format!("{detail}; rollback failed: {error}"),
    }
}

async fn reconfig(agent: &AgentConfig) -> std::result::Result<(), String> {
    let mut last = String::from("reconfig was not attempted");
    for attempt in 0..COMMAND_ATTEMPTS {
        match rndc(agent, &["reconfig"]).await {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => last = command_detail(&output),
            Err(error) => last = format!("cannot execute rndc: {error}"),
        }
        if attempt + 1 < COMMAND_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt + 1))).await;
        }
    }
    Err(last)
}

async fn reload_all(agent: &AgentConfig) -> std::result::Result<(), String> {
    match rndc(agent, &["reload"]).await {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(command_detail(&output)),
        Err(error) => Err(format!("cannot execute rndc: {error}")),
    }
}

/// Restores the previous release and asks BIND to load it again.
///
/// Returns `Ok` with a human-readable note when the rollback completed, and
/// `Err` when the previous configuration could not be restored. When there is
/// no previous release the validated new release is intentionally kept: it is
/// the only configuration available and it passed validation.
async fn restore_previous(
    agent: &AgentConfig,
    publisher: &neodns_dns::LockedPublisher<'_>,
    activation: &Activation,
) -> std::result::Result<String, String> {
    let restored = publisher
        .rollback(activation)
        .map_err(|error| error.to_string())?;
    if !restored {
        return Ok("no previous release; the validated release remains on disk".to_owned());
    }
    reconfig(agent).await?;
    reload_all(agent).await?;
    let Some(previous) = activation.previous_directory() else {
        return Ok("previous release restored and reloaded".to_owned());
    };
    verify_release(
        agent,
        previous,
        Duration::from_secs(agent.status_timeout_seconds),
    )
    .await?;
    verify_release_removals(agent, activation.directory(), previous).await?;
    Ok("previous release restored, reloaded and verified".to_owned())
}

async fn validate_candidate(
    agent: &AgentConfig,
    pending: &PendingRelease,
    snapshot: &Snapshot,
) -> std::result::Result<std::collections::HashMap<Uuid, String>, String> {
    let mut failures = std::collections::HashMap::new();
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

async fn reload_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
    for zone in &snapshot.zones {
        let mut last = String::from("reload was not attempted");
        let mut reloaded = false;
        for attempt in 0..COMMAND_ATTEMPTS {
            match rndc(agent, &["reload", &zone.name]).await {
                Ok(output) if output.status.success() => {
                    reloaded = true;
                    break;
                }
                Ok(output) => last = command_detail(&output),
                Err(error) => last = error.to_string(),
            }
            if attempt + 1 < COMMAND_ATTEMPTS {
                tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt + 1))).await;
            }
        }
        if !reloaded {
            failures.insert(zone.id, last);
        }
    }
    failures
}

async fn verify_zones(
    agent: &AgentConfig,
    snapshot: &Snapshot,
    skip: &std::collections::HashMap<Uuid, String>,
    release_name: Option<&str>,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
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

async fn verify_axfr(
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> std::collections::HashMap<Uuid, String> {
    let mut failures = std::collections::HashMap::new();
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
        let mut actual = std::collections::BTreeSet::new();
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

async fn verify_removed_zones(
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
    let current: std::collections::HashSet<&str> = snapshot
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

fn release_zone_names(
    directory: &Path,
) -> std::result::Result<std::collections::HashSet<String>, String> {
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

async fn verify_release_removals(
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

async fn verify_release(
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

async fn verify_zone(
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

fn parse_file(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("file:")
            .or_else(|| line.strip_prefix("files:"))
            .map(str::trim)
    })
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
    ack_refresh_seq: Option<i64>,
    confirmed_sequence: Option<u64>,
    confirmed_release: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct HeartbeatResponse {
    #[serde(default)]
    refresh_request_seq: Option<i64>,
    #[serde(default)]
    restore_detected: bool,
    #[serde(default)]
    required_sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicationBody {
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

const REPORT_ATTEMPTS: u32 = 3;
const COMMAND_ATTEMPTS: u32 = 3;

fn report_directory(agent: &AgentConfig) -> std::path::PathBuf {
    Path::new(&agent.zones_dir).join(".reports")
}

fn report_path(agent: &AgentConfig, version: &str) -> std::path::PathBuf {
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
) -> std::result::Result<std::path::PathBuf, String> {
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
async fn report_zones(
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
async fn flush_pending_reports(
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

async fn report_zone_failures(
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

async fn report_generic_failure(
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

/// Writes one self-contained BIND configuration inside the candidate release.
///
/// The `options` block and every `zone` declaration live in the same file, so
/// activating one symlink switches the whole configuration. Zone paths are
/// absolute and release-specific: after the switch BIND can only read files
/// from the same release that the configuration names.
/// Creates the fixed `current.conf -> current/named.conf` symlink.
///
/// `named.conf` includes only `current.conf`; switching `current` therefore
/// switches the whole generated configuration. An existing file with another
/// target is a migration error, never silently overwritten.
fn ensure_current_conf(root: &Path) -> Result<()> {
    let link = root.join("current.conf");
    let expected = Path::new("current/named.conf");
    match std::fs::symlink_metadata(&link) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = std::fs::read_link(&link)?;
            if target != expected {
                anyhow::bail!(
                    "{} points to {}; expected {}",
                    link.display(),
                    target.display(),
                    expected.display()
                );
            }
            Ok(())
        }
        Ok(_) => anyhow::bail!(
            "{} exists and is not managed by the agent; remove the legacy file and include current.conf instead",
            link.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let temporary = root.join(format!(".current-conf-{}", Uuid::now_v7().simple()));
            std::os::unix::fs::symlink(expected, &temporary)?;
            std::fs::rename(&temporary, &link)?;
            sync_directory(root)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn write_named_conf(
    publisher: &neodns_dns::LockedPublisher<'_>,
    pending: &PendingRelease,
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> Result<()> {
    let defaults = EngineSettings::defaults("bind");
    let settings = snapshot.settings.as_ref().unwrap_or(&defaults);
    let bind_root = agent.bind_zones_dir().trim_end_matches('/');
    if !safe_path(bind_root) {
        anyhow::bail!("unsafe bind_zones_dir {:?}", agent.bind_zones_dir());
    }
    if !safe_path(&agent.bind_directory) {
        anyhow::bail!("unsafe bind_directory {:?}", agent.bind_directory);
    }
    let mut body = String::from("// Generated by neodns-bind-agent. Do not edit.\n");
    body.push_str("options {\n");
    writeln!(&mut body, "    directory \"{}\";", agent.bind_directory).expect("write to string");
    writeln!(
        &mut body,
        "    listen-on-v6 {{ {}; }};",
        if agent.listen_on_v6 { "any" } else { "none" }
    )
    .expect("write to string");
    writeln!(
        &mut body,
        "    allow-query {{ {} }};",
        acl_entries(&agent.allow_query)?
    )
    .expect("write to string");
    writeln!(
        &mut body,
        "    recursion {};",
        if settings.recursion { "yes" } else { "no" }
    )
    .expect("write to string");
    writeln!(
        &mut body,
        "    dnssec-validation {};",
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
            "    forwarders {{ {} }};",
            entries(&settings.forwarders)?
        )
        .expect("write to string");
    }
    if !settings.listen_addresses.is_empty() {
        writeln!(
            &mut body,
            "    listen-on {{ {} }};",
            entries(&settings.listen_addresses)?
        )
        .expect("write to string");
    }
    if settings.allow_transfer.is_empty() {
        body.push_str("    allow-transfer { none; };\n");
    } else {
        writeln!(
            &mut body,
            "    allow-transfer {{ {} }};",
            entries(&settings.allow_transfer)?
        )
        .expect("write to string");
    }
    body.push_str("};\n");
    for zone in &snapshot.zones {
        writeln!(
            &mut body,
            "zone \"{}\" {{ type primary; file \"{bind_root}/releases/{}/zones/{}.zone\"; }};",
            zone.name,
            pending.release_name(),
            zone.name
        )
        .expect("write to string");
    }
    publisher
        .write_release_file(pending, "named.conf", body.as_bytes())
        .map_err(Into::into)
}

fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<()> {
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

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
    }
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

fn safe_acl(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_' | '!' | '*')
        })
}

fn acl_entries(values: &[String]) -> Result<String> {
    if values.is_empty() {
        return Ok("none;".to_owned());
    }
    let mut out = String::new();
    for value in values {
        if !safe_acl(value) {
            anyhow::bail!("unsafe ACL value {value:?}");
        }
        out.push_str(value);
        out.push_str("; ");
    }
    Ok(out.trim_end().to_owned())
}

fn safe_path(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_conf_is_a_fixed_symlink() {
        let directory = tempfile::tempdir().unwrap();
        ensure_current_conf(directory.path()).unwrap();
        assert_eq!(
            std::fs::read_link(directory.path().join("current.conf")).unwrap(),
            Path::new("current/named.conf")
        );
        ensure_current_conf(directory.path()).expect("idempotent");

        let legacy = tempfile::tempdir().unwrap();
        std::fs::write(legacy.path().join("current.conf"), "legacy").unwrap();
        assert!(ensure_current_conf(legacy.path()).is_err());
    }

    #[test]
    fn named_conf_is_engine_neutral_and_release_specific() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let snapshot = single_zone_snapshot();
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot).unwrap();
        let mut agent = agent_config();
        agent.bind_zones_dir = Some("/zones".to_owned());
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();

        let catalog = std::fs::read_to_string(pending.directory().join("named.conf")).unwrap();
        assert!(catalog.contains(&format!(
            "zone \"test.home.arpa\" {{ type primary; file \"/zones/releases/{}/zones/test.home.arpa.zone\"; }};",
            pending.release_name()
        )));
        assert!(catalog.contains("options {"));
        assert!(catalog.contains("listen-on-v6 { none; };"));
        assert!(catalog.contains("allow-query { any; };"));
        assert!(catalog.contains("recursion no;"));
        assert!(catalog.contains("allow-transfer { none; };"));
    }

    #[test]
    fn renders_forwarders_and_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let mut snapshot = single_zone_snapshot();
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot).unwrap();
        let agent = agent_config();
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        let body = std::fs::read_to_string(pending.directory().join("named.conf")).unwrap();
        assert!(body.contains("recursion no;"));
        assert!(body.contains("dnssec-validation auto;"));
        assert!(body.contains("allow-transfer { none; };"));
        assert!(!body.contains("forwarders"));
        drop(locked);

        snapshot.settings = Some(neodns_core::EngineSettings {
            engine: "bind".to_owned(),
            forwarders: vec!["8.8.8.8".to_owned(), "1.1.1.1:53".to_owned()],
            recursion: true,
            dnssec_validation: false,
            listen_addresses: vec!["192.0.2.10".to_owned()],
            allow_transfer: vec!["10.0.0.0/8".to_owned()],
            updated_at: None,
        });
        let locked = publisher.locked().unwrap();
        let pending = locked
            .stage(&snapshot_with_version(&snapshot, "settings"))
            .unwrap();
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        let body = std::fs::read_to_string(pending.directory().join("named.conf")).unwrap();
        assert!(body.contains("recursion yes;"));
        assert!(body.contains("dnssec-validation no;"));
        assert!(body.contains("forwarders { 8.8.8.8; 1.1.1.1:53; };"));
        assert!(body.contains("listen-on { 192.0.2.10; };"));
        assert!(body.contains("allow-transfer { 10.0.0.0/8; };"));
    }

    fn snapshot_with_version(snapshot: &Snapshot, version: &str) -> Snapshot {
        let mut next = snapshot.clone();
        next.version = version.to_owned();
        next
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
            bind_directory: "/var/cache/bind".to_owned(),
            listen_on_v6: false,
            allow_query: vec!["any".to_owned()],
            rndc_binary: "rndc".to_owned(),
            checkzone_binary: "named-checkzone".to_owned(),
            checkconf_binary: "named-checkconf".to_owned(),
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
                soa_serial: 1,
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

    fn script(directory: &Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let path = directory.join(format!("check-{}.sh", uuid::Uuid::now_v7()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn candidate() -> (tempfile::TempDir, Snapshot, PendingRelease, AgentConfig) {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let snapshot = single_zone_snapshot();
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot).unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        agent.bind_zones_dir = None;
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        (directory, snapshot, pending, agent)
    }

    #[tokio::test]
    async fn candidate_validation_reports_a_checkzone_failure() {
        let (directory, snapshot, pending, mut agent) = candidate();
        agent.checkzone_binary = script(directory.path(), "exit 1");
        agent.checkconf_binary = script(directory.path(), "exit 0");
        let failures = validate_candidate(&agent, &pending, &snapshot)
            .await
            .expect("checkconf succeeds");
        assert_eq!(failures.len(), 1);
        assert!(failures.values().any(|error| error.contains("exit")));
    }

    #[tokio::test]
    async fn candidate_validation_rejects_a_bad_configuration() {
        let (directory, snapshot, pending, mut agent) = candidate();
        agent.checkzone_binary = script(directory.path(), "exit 0");
        agent.checkconf_binary = script(directory.path(), "echo broken >&2; exit 1");
        let error = validate_candidate(&agent, &pending, &snapshot)
            .await
            .expect_err("checkconf must reject the candidate");
        assert!(error.contains("rejected the candidate"));
    }

    #[tokio::test]
    async fn a_missing_rendered_zone_file_is_a_zone_failure() {
        let (directory, snapshot, pending, mut agent) = candidate();
        std::fs::remove_file(pending.zone_path(&snapshot.zones[0].name)).unwrap();
        agent.checkzone_binary = script(directory.path(), "exit 0");
        agent.checkconf_binary = script(directory.path(), "exit 0");
        let failures = validate_candidate(&agent, &pending, &snapshot)
            .await
            .expect("checkconf succeeds");
        assert!(failures.values().any(|error| error.contains("missing")));
    }

    async fn capture_server() -> (String, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = captured.clone();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = [0_u8; 8192];
            let read = socket.read(&mut buffer).await.unwrap_or(0);
            sink.lock().unwrap().extend_from_slice(&buffer[..read]);
            let _ = socket
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        (format!("http://{address}"), captured)
    }

    #[tokio::test]
    async fn cross_tenant_identifiers_are_not_sent_in_publication_errors() {
        let (base, captured) = capture_server().await;
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let mut snapshot = single_zone_snapshot();
        let mut duplicate = snapshot.zones[0].clone();
        duplicate.id = uuid::Uuid::now_v7();
        duplicate.organization_id = uuid::Uuid::now_v7();
        duplicate.organization_slug = "other-tenant".to_owned();
        let secret_id = duplicate.organization_id;
        snapshot.zones.push(duplicate);
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        agent.checkzone_binary = "/bin/true".to_owned();
        agent.checkconf_binary = "/bin/true".to_owned();

        let error = publish(
            &reqwest::Client::new(),
            &base,
            "token",
            &agent,
            &publisher,
            &snapshot,
            None,
        )
        .await
        .expect_err("duplicate zones must fail");
        assert!(format!("{error:#}").contains("duplicate zone name"));
        let body = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(body.contains("publication rejected"));
        assert!(!body.contains(&secret_id.to_string()));
        assert!(!body.contains("other-tenant"));
    }

    #[tokio::test]
    async fn fast_path_reconfigures_bind_when_the_serial_no_longer_matches() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let locked = publisher.locked().unwrap();
        let snapshot = single_zone_snapshot();
        let pending = locked.stage(&snapshot).unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();

        let state = directory.path().join("rndc-state");
        let zone_file = format!(
            "{}/releases/{}/zones/test.home.arpa.zone",
            directory.path().display(),
            pending.release_name()
        );
        let script_body = format!(
            r#"case "$*" in
  *zonestatus*)
    if [ -f "{state}" ]; then echo "serial: 1"; else touch "{state}"; echo "serial: 999"; fi
    echo "file: {zone_file}"
    ;;
esac
exit 0"#,
            state = state.display(),
            zone_file = zone_file
        );
        agent.rndc_binary = script(directory.path(), &script_body);
        let (base, captured) = capture_server().await;
        let recovery = locked.recover().unwrap();
        assert!(recovery.active_verified);
        let handled = apply_already_active(
            &reqwest::Client::new(),
            &base,
            "token",
            &agent,
            &locked,
            &recovery,
            &snapshot,
        )
        .await
        .expect("fast path reconciles BIND");
        assert!(handled);
        let body = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(body.contains("applied"));
        assert!(state.exists(), "the fake rndc must have been called");
    }

    #[tokio::test]
    async fn axfr_content_verification_compares_records() {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.content_verification = "axfr".to_owned();
        let snapshot = single_zone_snapshot();
        let expected = neodns_dns::canonical_zone_records(
            &snapshot.zones[0],
            &agent.primary_ns,
            &agent.admin_email,
        )
        .unwrap()
        .iter()
        .map(neodns_dns::ZoneRecord::to_zone_line)
        .collect::<Vec<_>>()
        .join("\n");
        agent.dig_binary = script(directory.path(), &format!("printf '%s\\n' '{expected}'"));
        assert!(verify_axfr(&agent, &snapshot).await.is_empty());

        agent.dig_binary = script(
            directory.path(),
            "printf 'test.home.arpa. 300 IN SOA ns1.example. hostmaster.example. 99 3600 600 86400 300\\n'",
        );
        assert!(!verify_axfr(&agent, &snapshot).await.is_empty());
    }

    #[test]
    fn rndc_file_line_accepts_both_spellings() {
        assert_eq!(parse_file("file: /zones/a.zone"), Some("/zones/a.zone"));
        assert_eq!(parse_file("files: /zones/a.zone"), Some("/zones/a.zone"));
        assert_eq!(parse_file("serial: 1"), None);
    }

    #[tokio::test]
    async fn signed_publisher_survives_named_conf_and_confirmation() {
        let directory = tempfile::tempdir().unwrap();
        let key = neodns_dns::SigningKey::from_bytes(&[31u8; 32]);
        let publisher = FilePublisher::new(
            directory.path(),
            "ns1.test.home.arpa",
            "hostmaster.test.home.arpa",
        )
        .with_manifest_signing_key(key);
        let snapshot = single_zone_snapshot();
        let locked = publisher.locked().unwrap();
        let pending = locked.stage(&snapshot).unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        agent.bind_zones_dir = None;
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        assert!(pending.directory().join("manifest.json").is_file());
    }

    #[tokio::test]
    async fn axfr_rejection_timeout_and_malformed_lines_fail() {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.content_verification = "axfr".to_owned();
        let snapshot = single_zone_snapshot();

        agent.dig_binary = script(directory.path(), "echo rejected >&2; exit 1");
        assert!(!verify_axfr(&agent, &snapshot).await.is_empty());

        agent.dig_binary = script(directory.path(), "printf 'not a dns record\\n'");
        assert!(!verify_axfr(&agent, &snapshot).await.is_empty());

        agent.dig_binary = script(directory.path(), "sleep 5");
        agent.command_timeout_seconds = 1;
        assert!(!verify_axfr(&agent, &snapshot).await.is_empty());
    }

    #[tokio::test]
    async fn verification_rejects_a_different_loaded_zone_file() {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.rndc_binary = script(
            directory.path(),
            "printf 'serial: 1\\nfile: /other/release/zone.zone\\n'; exit 0",
        );
        let error = verify_zone(
            &agent,
            "test.home.arpa",
            1,
            Some("/zones/releases/expected/zones/test.home.arpa.zone"),
            Duration::from_millis(200),
        )
        .await
        .expect_err("different file must fail");
        assert!(error.contains("expected serial"));
    }

    #[tokio::test]
    async fn reconfig_retries_transient_failures() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("attempts");
        let script_body = format!(
            r#"if [ ! -f "{state}" ]; then echo 0 > "{state}"; fi
n=$(cat "{state}")
n=$((n + 1))
echo "$n" > "{state}"
if [ "$n" -lt 3 ]; then exit 1; fi
exit 0"#,
            state = state.display()
        );
        let mut agent = agent_config();
        agent.rndc_binary = script(directory.path(), &script_body);
        reconfig(&agent).await.expect("third attempt succeeds");
        assert_eq!(std::fs::read_to_string(&state).unwrap().trim(), "3");
    }

    #[tokio::test]
    async fn persistent_fast_path_mismatch_is_reported_as_failure() {
        let directory = tempfile::tempdir().unwrap();
        let publisher = FilePublisher::new(directory.path(), "ns1.example", "hostmaster.example")
            .with_insecure_legacy_markers();
        let locked = publisher.locked().unwrap();
        let snapshot = single_zone_snapshot();
        let pending = locked.stage(&snapshot).unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        write_named_conf(&locked, &pending, &agent, &snapshot).unwrap();
        let activation = locked.activate(&pending).unwrap();
        locked.mark_verified(&activation).unwrap();
        locked.confirm(&activation).unwrap();
        agent.rndc_binary = script(directory.path(), "echo 'serial: 999'; exit 0");
        let (base, captured) = capture_server().await;
        let recovery = locked.recover().unwrap();
        let error = apply_already_active(
            &reqwest::Client::new(),
            &base,
            "token",
            &agent,
            &locked,
            &recovery,
            &snapshot,
        )
        .await
        .expect_err("persistent mismatch must fail");
        assert!(error.to_string().contains("still does not match"));
        let body = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(body.contains("publication rejected"));
    }

    #[tokio::test]
    async fn rollback_serial_verification_detects_a_wrong_serial() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("manifest.json"),
            r#"{"version":"v1","zones":["test.home.arpa"],"zone_serials":{"test.home.arpa":42}}"#,
        )
        .unwrap();
        let mut agent = agent_config();
        let release = directory
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap();
        let zone_file = format!(
            "{}/releases/{release}/zones/test.home.arpa.zone",
            agent.bind_zones_dir()
        );
        agent.rndc_binary = script(
            directory.path(),
            &format!("echo 'serial: 42'; echo 'file: {zone_file}'; exit 0"),
        );
        verify_release(&agent, directory.path(), Duration::from_millis(200))
            .await
            .expect("matching serial");
        agent.rndc_binary = script(directory.path(), "echo 'serial: 41'; exit 0");
        assert!(
            verify_release(&agent, directory.path(), Duration::from_millis(200))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn removed_zones_must_not_remain_loaded() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("manifest.json"),
            r#"{"version":"v1","zones":["old.home.arpa"]}"#,
        )
        .unwrap();
        let snapshot = single_zone_snapshot();
        let mut agent = agent_config();
        agent.rndc_binary = script(directory.path(), "exit 0");
        assert!(
            verify_removed_zones(&agent, directory.path(), &snapshot)
                .await
                .is_err()
        );
        agent.rndc_binary = script(directory.path(), "echo 'not found' >&2; exit 1");
        verify_removed_zones(&agent, directory.path(), &snapshot)
            .await
            .expect("removed zone is absent");
        agent.rndc_binary = script(directory.path(), "echo 'connect failed' >&2; exit 1");
        assert!(
            verify_removed_zones(&agent, directory.path(), &snapshot)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn publication_report_retries_until_accepted() {
        let (base, calls) = report_server(vec![503, 503, 204]).await;
        let client = reqwest::Client::new();
        let snapshot = single_zone_snapshot();
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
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
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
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
    async fn pending_report_survives_and_is_flushed_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        let snapshot = single_zone_snapshot();
        let client = reqwest::Client::new();

        let (base, _) = report_server(vec![500, 500, 500]).await;
        report_zones(
            &client,
            &base,
            "token",
            &agent,
            &snapshot,
            vec![("applied".to_owned(), None)],
        )
        .await
        .expect_err("server rejects the report");
        let pending = report_path(&agent, &snapshot.version);
        assert!(pending.is_file());

        let (base, _) = report_server(vec![204]).await;
        flush_pending_reports(&client, &base, "token", &agent)
            .await
            .expect("pending report flushed");
        assert!(!pending.exists());
    }

    #[tokio::test]
    async fn report_rejects_a_state_length_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        let mut agent = agent_config();
        agent.zones_dir = directory.path().to_string_lossy().into_owned();
        let snapshot = single_zone_snapshot();
        let error = report_zones(
            &reqwest::Client::new(),
            "http://127.0.0.1:1",
            "token",
            &agent,
            &snapshot,
            Vec::new(),
        )
        .await
        .expect_err("mismatched states must fail");
        assert!(error.contains("states for"));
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
