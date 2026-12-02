//! BIND `rndc` invocation, retries and process timeouts.

use std::collections::HashMap;
use std::time::Duration;

use tokio::process::Command;
use uuid::Uuid;

use crate::config::AgentConfig;

pub(crate) const COMMAND_ATTEMPTS: u32 = 3;

pub(crate) async fn reconfig(agent: &AgentConfig) -> std::result::Result<(), String> {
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

pub(crate) async fn reload_all(agent: &AgentConfig) -> std::result::Result<(), String> {
    match rndc(agent, &["reload"]).await {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(command_detail(&output)),
        Err(error) => Err(format!("cannot execute rndc: {error}")),
    }
}

pub(crate) async fn reload_zones(
    agent: &AgentConfig,
    snapshot: &neodns_core::Snapshot,
) -> HashMap<Uuid, String> {
    let mut failures = HashMap::new();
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

pub(crate) async fn rndc(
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

pub(crate) fn command_timeout(agent: &AgentConfig) -> Duration {
    Duration::from_secs(agent.command_timeout_seconds.max(1))
}

pub(crate) async fn output_with_timeout(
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

pub(crate) fn command_detail(output: &std::process::Output) -> String {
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

pub(crate) fn command_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

pub(crate) fn parse_file(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("file:")
            .or_else(|| line.strip_prefix("files:"))
            .map(str::trim)
    })
}

pub(crate) fn parse_serial(output: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("serial:")
            .and_then(|value| value.trim().parse().ok())
    })
}
