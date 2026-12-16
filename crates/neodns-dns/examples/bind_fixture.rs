//! Writes a deterministic BIND fixture so CI can validate it with a real BIND.
//!
//! Usage: `bind_fixture <output-directory>`
//! The generated `named.conf` uses `/work` as the container mount root.

use std::fs;
use std::path::PathBuf;

use neodns_core::{EngineSettings, RecordType, Snapshot, SnapshotRecord, SnapshotZone};
use neodns_dns::{BindConf, FilePublisher, render_named_conf};
use uuid::Uuid;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "/tmp/neodns-bind-fixture".to_owned()),
    );
    if out.exists() {
        fs::remove_dir_all(&out)?;
    }
    let zones_dir = out.join("releases").join("fixture").join("zones");
    fs::create_dir_all(&zones_dir)?;

    let zone = SnapshotZone {
        id: Uuid::now_v7(),
        organization_id: Uuid::now_v7(),
        organization_slug: "homelab".to_owned(),
        name: "example.arpa".to_owned(),
        default_ttl: 300,
        soa_serial: 7,
        primary_ns: Some("ns1.example.arpa".to_owned()),
        admin_email: Some("hostmaster.example.arpa".to_owned()),
        soa_refresh: Some(1800),
        soa_retry: Some(300),
        soa_expire: Some(1_209_600),
        soa_minimum: Some(120),
        ns: Some(vec!["ns1.example.arpa".to_owned()]),
        records: vec![
            SnapshotRecord {
                id: Uuid::now_v7(),
                name: "ns1".to_owned(),
                record_type: RecordType::A,
                ttl: Some(300),
                value: "192.0.2.53".to_owned(),
                priority: None,
                weight: None,
                port: None,
            },
            SnapshotRecord {
                id: Uuid::now_v7(),
                name: "www".to_owned(),
                record_type: RecordType::A,
                ttl: Some(300),
                value: "192.0.2.10".to_owned(),
                priority: None,
                weight: None,
                port: None,
            },
            SnapshotRecord {
                id: Uuid::now_v7(),
                name: "@".to_owned(),
                record_type: RecordType::Txt,
                ttl: None,
                value: "neodns bind fixture".to_owned(),
                priority: None,
                weight: None,
                port: None,
            },
        ],
    };
    let settings = EngineSettings {
        engine: "bind".to_owned(),
        forwarders: Vec::new(),
        recursion: false,
        dnssec_validation: true,
        listen_addresses: vec!["127.0.0.1".to_owned()],
        allow_transfer: Vec::new(),
        allow_query: vec!["any".to_owned()],
        listen_on_v6: false,
        port: 5353,
        schema_version: Some(neodns_core::SETTINGS_SCHEMA_VERSION),
        bind_options: neodns_core::BindOptions::default(),
        updated_at: None,
    };
    let snapshot = Snapshot {
        version: "bind-fixture".to_owned(),
        generated_at: chrono::Utc::now(),
        zones: vec![zone.clone()],
        settings: Some(settings),
    };
    let publisher = FilePublisher::new(
        out.join("fixture"),
        "ns1.example.arpa",
        "hostmaster.example.arpa",
    );
    fs::write(
        zones_dir.join("example.arpa.zone"),
        publisher.render_zone(&zone),
    )?;
    let named_conf = render_named_conf(
        &snapshot,
        &BindConf {
            bind_root: "/work",
            bind_directory: "/tmp/bind",
            release: "fixture",
            allow_query: &[],
            listen_on_v6: false,
        },
    )?;
    fs::write(out.join("named.conf"), named_conf)?;
    println!("{}", out.display());
    Ok(())
}
