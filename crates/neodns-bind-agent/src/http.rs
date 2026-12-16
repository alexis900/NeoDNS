//! Heartbeat and snapshot download from the NeoDNS API.

use anyhow::{Context, Result};
use neodns_core::{AgentCommand, EngineStatusReport, Snapshot};
use neodns_dns::FilePublisher;
use reqwest::header::{ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::AgentConfig;
use crate::publish::publish;

/// Result of one snapshot synchronization.
#[derive(Debug)]
pub(crate) enum SyncOutcome {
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
pub(crate) fn next_etag(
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
pub(crate) fn validate_base_url(raw: &str, allow_insecure_http: bool) -> Result<String> {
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn heartbeat(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    agent: &AgentConfig,
    acknowledge: Option<i64>,
    confirmed: Option<&(String, u64)>,
    status: Option<&EngineStatusReport>,
    engine_version: Option<&str>,
) -> Result<HeartbeatResponse> {
    let capabilities = neodns_core::AgentCapabilities {
        engine_version: engine_version.map(str::to_owned),
        settings_schema_version: neodns_core::SETTINGS_SCHEMA_VERSION,
        sections: neodns_core::BIND_SECTIONS
            .iter()
            .map(|section| (*section).to_owned())
            .collect(),
    }
    .sanitized();
    let response = client
        .post(format!("{base}/v1/dns/heartbeat"))
        .bearer_auth(token)
        .json(&HeartbeatBody {
            engine: &agent.engine,
            agent_version: env!("CARGO_PKG_VERSION"),
            ack_refresh_seq: acknowledge,
            confirmed_sequence: confirmed.map(|(_, sequence)| *sequence),
            confirmed_release: confirmed.map(|(name, _)| name.as_str()),
            status,
            capabilities: &capabilities,
        })
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("heartbeat endpoint returned {}", response.status());
    }
    Ok(response.json().await?)
}

pub(crate) async fn sync(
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

#[derive(Serialize)]
struct HeartbeatBody<'a> {
    engine: &'a str,
    agent_version: &'a str,
    ack_refresh_seq: Option<i64>,
    confirmed_sequence: Option<u64>,
    confirmed_release: Option<&'a str>,
    status: Option<&'a EngineStatusReport>,
    capabilities: &'a neodns_core::AgentCapabilities,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HeartbeatResponse {
    #[serde(default)]
    pub(crate) refresh_request_seq: Option<i64>,
    #[serde(default)]
    pub(crate) restore_detected: bool,
    #[serde(default)]
    pub(crate) required_sequence: u64,
    #[serde(default)]
    pub(crate) command: Option<AgentCommand>,
}

/// Reports the result of one command claimed through the heartbeat.
pub(crate) async fn post_command_result(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    engine: &str,
    id: uuid::Uuid,
    success: bool,
    result: &str,
) -> Result<()> {
    let response = client
        .post(format!("{base}/v1/dns/commands/{id}/result"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "engine": engine,
            "success": success,
            "result": result,
        }))
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("command result endpoint returned {}", response.status());
    }
    Ok(())
}
