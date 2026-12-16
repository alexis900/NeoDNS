//! Applies NeoDNS snapshots to BIND 9.
//!
//! The agent is deliberately separate from NeoDNS and from BIND's management:
//! it pulls the engine-neutral snapshot, renders normal zone files, writes the
//! zone catalog and asks BIND to reconfig through `rndc`. No shell is involved.

use std::time::Duration;

use anyhow::{Context, Result};
use neodns_dns::FilePublisher;
use tracing::{info, warn};

mod bind;
mod cli;
mod command;
mod config;
mod http;
mod keys;
mod publish;
mod recover;
mod report;
mod status;
mod validate;
mod verify;

use config::Config;
use http::{heartbeat, next_etag, sync, validate_base_url};
use keys::{keygen, load_manifest_keys};
use recover::recover_at_startup;
use report::flush_pending_reports;

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => return keygen(),
        Some("migrate-manifest") => return cli::migrate_manifest(),
        Some("rotate-manifest") => return cli::rotate_manifest(),
        Some("migrate-marker") => return cli::migrate_marker_command(),
        Some("rollback-to") => return cli::rollback_to_command().await,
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
    let mut last_status: Option<std::time::Instant> = None;
    let mut engine_version: Option<String> = None;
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
        let status_due = last_status.is_none_or(|at| {
            at.elapsed() >= Duration::from_secs(agent.status_interval_seconds.max(30))
        });
        let status = if status_due {
            last_status = Some(std::time::Instant::now());
            let collected = status::collect(&publisher, &agent).await;
            if let Some(version) = collected.version.clone() {
                engine_version = Some(version);
            }
            Some(collected)
        } else {
            None
        };
        match heartbeat(
            &client,
            &base,
            &token,
            &agent,
            refresh_ack,
            confirmed.as_ref(),
            status.as_ref(),
            engine_version.as_deref(),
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
                if let Some(command) = response.command.as_ref()
                    && let Err(error) =
                        command::execute(&client, &base, &token, &agent, &publisher, command).await
                {
                    warn!(error = %error, "agent command failed");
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

#[cfg(test)]
mod tests {
    use super::*;
    use neodns_core::Snapshot;
    use neodns_dns::PendingRelease;
    use std::path::Path;
    use tokio::process::Command;

    use crate::bind::{output_with_timeout, parse_file, parse_serial, reconfig};
    use crate::config::AgentConfig;
    use crate::http::{SyncOutcome, validate_base_url};
    use crate::publish::{apply_already_active, ensure_current_conf, publish, write_named_conf};
    use crate::report::{flush_pending_reports, report_path, report_zones, truncate_error};
    use crate::validate::validate_candidate;
    use crate::verify::{verify_axfr, verify_release, verify_removed_zones, verify_zone};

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
        assert!(body.contains("allow-query { any; };"));
        assert!(body.contains("listen-on-v6 { none; };"));
        assert!(!body.contains("forwarders"));
        drop(locked);

        snapshot.settings = Some(neodns_core::EngineSettings {
            engine: "bind".to_owned(),
            forwarders: vec!["8.8.8.8".to_owned(), "1.1.1.1:53".to_owned()],
            recursion: true,
            dnssec_validation: false,
            listen_addresses: vec!["192.0.2.10".to_owned()],
            allow_transfer: vec!["10.0.0.0/8".to_owned()],
            allow_query: vec!["192.0.2.0/24".to_owned()],
            listen_on_v6: true,
            port: 5353,
            schema_version: Some(neodns_core::SETTINGS_SCHEMA_VERSION),
            bind_options: neodns_core::BindOptions::default(),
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
        assert!(body.contains("allow-query { 192.0.2.0/24; };"));
        assert!(body.contains("listen-on-v6 { any; };"));
        assert!(body.contains("port 5353;"));
    }

    fn snapshot_with_version(snapshot: &Snapshot, version: &str) -> Snapshot {
        let mut next = snapshot.clone();
        next.version = version.to_owned();
        next
    }

    #[test]
    fn rejects_unsafe_settings_values() {
        assert!(!neodns_dns::safe_value("8.8.8.8; }; zone \"x\""));
        assert!(!neodns_dns::safe_value(""));
        assert!(neodns_dns::safe_value("10.0.0.0/8"));
        assert!(neodns_dns::safe_value("2001:db8::/32"));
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
            status_interval_seconds: 300,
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
