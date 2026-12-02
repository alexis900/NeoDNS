//! One-shot subcommands: manifest/key maintenance and rollback publication.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use neodns_dns::{FilePublisher, migrate_legacy_manifest, migrate_marker, rotate_manifest_key};

use crate::config::Config;
use crate::http::validate_base_url;
use crate::keys::{load_manifest_keys, read_signing_key, read_verifying_key};
use crate::publish::publish;

pub(crate) async fn rollback_to_command() -> Result<()> {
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

pub(crate) fn migrate_marker_command() -> Result<()> {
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

pub(crate) fn rotate_manifest() -> Result<()> {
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

pub(crate) fn migrate_manifest() -> Result<()> {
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
