//! Staging, activation, verification and rollback of one snapshot release.

use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use anyhow::{Context, Result};
use neodns_core::Snapshot;
use neodns_dns::{Activation, FilePublisher, PendingRelease, Recovery};
use tracing::{info, warn};
use uuid::Uuid;

use crate::bind::{reconfig, reload_all, reload_zones};
use crate::config::AgentConfig;
use crate::report::{report_generic_failure, report_zone_failures, report_zones, sync_directory};
use crate::validate::validate_candidate;
use crate::verify::{
    verify_axfr, verify_release, verify_release_removals, verify_removed_zones, verify_zones,
};

#[allow(clippy::too_many_lines)]
pub(crate) async fn publish(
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
pub(crate) async fn apply_already_active(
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

static LEGACY_SETTINGS_WARNED: Once = Once::new();

/// Writes one self-contained BIND configuration inside the candidate release.
///
/// The `options` block and every `zone` declaration live in the same file, so
/// activating one symlink switches the whole configuration. Zone paths are
/// absolute and release-specific: after the switch BIND can only read files
/// from the same release that the configuration names.
pub(crate) fn write_named_conf(
    publisher: &neodns_dns::LockedPublisher<'_>,
    pending: &PendingRelease,
    agent: &AgentConfig,
    snapshot: &Snapshot,
) -> Result<()> {
    let legacy_settings = snapshot.settings.as_ref().is_none_or(|settings| {
        settings
            .schema_version
            .is_none_or(|version| version < neodns_core::SETTINGS_SCHEMA_VERSION)
    });
    if legacy_settings {
        LEGACY_SETTINGS_WARNED.call_once(|| {
            warn!(
                "snapshot settings do not declare the current schema; using agent.toml \
                 allow_query/listen_on_v6 fallback until engine options are saved in the console"
            );
        });
    }
    let body = neodns_dns::render_named_conf(
        snapshot,
        &neodns_dns::BindConf {
            bind_root: agent.bind_zones_dir().trim_end_matches('/'),
            bind_directory: &agent.bind_directory,
            release: pending.release_name(),
            allow_query: &agent.allow_query,
            listen_on_v6: agent.listen_on_v6,
        },
    )
    .map_err(anyhow::Error::msg)?;
    publisher
        .write_release_file(pending, "named.conf", body.as_bytes())
        .map_err(Into::into)
}

/// Creates the fixed `current.conf -> current/named.conf` symlink.
///
/// `named.conf` includes only `current.conf`; switching `current` therefore
/// switches the whole generated configuration. An existing file with another
/// target is a migration error, never silently overwritten.
pub(crate) fn ensure_current_conf(root: &Path) -> Result<()> {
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
