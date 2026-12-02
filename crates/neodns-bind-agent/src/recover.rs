//! Startup repair of the active release pointer before the first fetch.

use std::path::Path;

use anyhow::Result;
use neodns_dns::FilePublisher;
use tracing::{info, warn};

use crate::bind::reconfig;
use crate::config::AgentConfig;
use crate::publish::ensure_current_conf;

/// Repairs a broken `current`/`current.conf` before the first snapshot fetch.
///
/// This runs even when NeoDNS is unreachable, so a restart after a crash leaves
/// BIND pointing to the last confirmed release instead of a dangling symlink.
pub(crate) async fn recover_at_startup(
    publisher: &FilePublisher,
    agent: &AgentConfig,
) -> Result<()> {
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
