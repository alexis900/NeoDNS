//! Upgrade test from the 0.5.0 schema with legacy data.
//!
//! Creates a temporary database, applies migrations 0001-0016, inserts
//! 0.5.0-style rows, applies 0017-0020 and checks that the old data is still
//! readable and that the new history starts working.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use neodns_core::{
    Actor, NewZone, PublicationService, SettingsService, SnapshotService, ZoneOptions, ZoneService,
    ZoneUpdate,
};
use sqlx::postgres::PgConnectOptions;
use uuid::Uuid;

fn migrations_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

fn copy_migrations(from: u32, to: u32, target: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(migrations_dir())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !Path::new(&name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("sql"))
            || name.len() < 4
        {
            continue;
        }
        let Ok(version) = name[..4].parse::<u32>() else {
            continue;
        };
        if (from..=to).contains(&version) {
            fs::copy(entry.path(), target.join(&name))?;
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn upgrade_from_0_5_0_keeps_legacy_data_and_enables_new_features()
-> Result<(), Box<dyn std::error::Error>> {
    let base_url = std::env::var("TEST_DATABASE_URL")?;
    let options = PgConnectOptions::from_str(&base_url)?;
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone().database("postgres"))
        .await?;
    let database = format!("neodns_upgrade_{}", Uuid::now_v7().simple());
    sqlx::query(&format!("CREATE DATABASE \"{database}\""))
        .execute(&admin)
        .await?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.database(&database))
        .await?;
    let work = std::env::temp_dir().join(format!("neodns-upgrade-{}", Uuid::now_v7()));
    let legacy_dir = work.join("legacy");
    copy_migrations(1, 16, &legacy_dir)?;

    let legacy = sqlx::migrate::Migrator::new(legacy_dir.as_path()).await?;
    legacy.run(&pool).await?;

    let organization_id = Uuid::now_v7();
    let actor = Actor {
        id: Uuid::now_v7(),
        email: Some("legacy@example.com".to_owned()),
    };
    let zone_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO zones (
            id, organization_id, organization_slug, name, description,
            default_ttl, created_by
         ) VALUES ($1, $2, 'homelab', 'legacy.arpa', 'from 0.5', 300, $3)",
    )
    .bind(zone_id)
    .bind(organization_id)
    .bind(actor.id)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO records (
            id, zone_id, organization_id, name, type, ttl, value, created_by
         ) VALUES ($1, $2, $3, 'www', 'A', 60, '192.0.2.10', $4)",
    )
    .bind(Uuid::now_v7())
    .bind(zone_id)
    .bind(organization_id)
    .bind(actor.id)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO dns_settings (
            engine, forwarders, recursion, dnssec_validation,
            listen_addresses, allow_transfer
         ) VALUES ('bind', ARRAY['8.8.8.8'], true, true,
                   ARRAY['192.0.2.10'], ARRAY['10.0.0.0/8'])",
    )
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO dns_agents (engine, agent_version) VALUES ('bind', '0.5.0')")
        .execute(&pool)
        .await?;

    let current = sqlx::migrate::Migrator::new(migrations_dir().as_path()).await?;
    current.run(&pool).await?;

    let settings_service = SettingsService::new(pool.clone());
    let settings = settings_service.load("bind").await?;
    assert_eq!(settings.forwarders, vec!["8.8.8.8"]);
    assert_eq!(settings.allow_query, vec!["any"]);
    assert_eq!(settings.port, 53);
    assert!(!settings.listen_on_v6);
    assert_eq!(settings.schema_version, None);
    assert_eq!(settings.bind_options, neodns_core::BindOptions::default());

    let zones = ZoneService::new(pool.clone());
    let zone = zones.get(organization_id, zone_id).await?;
    assert_eq!(zone.name, "legacy.arpa");
    assert_eq!(zone.description, "from 0.5");
    assert_eq!(zone.primary_ns, None);
    assert_eq!(zone.ns, None);
    assert!(zones.warnings(organization_id, zone_id).await?.is_empty());

    let snapshot = SnapshotService::new(pool.clone())
        .load_for_engine("bind")
        .await?;
    let snapshot_zone = snapshot
        .zones
        .iter()
        .find(|item| item.id == zone_id)
        .expect("legacy zone in snapshot");
    assert_eq!(snapshot_zone.records.len(), 1);
    assert_eq!(snapshot_zone.primary_ns, None);
    assert_eq!(snapshot_zone.ns, None);
    assert_eq!(
        snapshot
            .settings
            .as_ref()
            .and_then(|value| value.schema_version),
        None
    );

    let agent = PublicationService::new(pool.clone());
    let state = agent.engine_state("bind").await?.expect("legacy agent row");
    assert_eq!(state.agent_version.as_deref(), Some("0.5.0"));
    assert!(state.capabilities.is_none());

    assert!(
        zones
            .config_history(organization_id, zone_id, 10, 0)
            .await?
            .is_empty()
    );
    zones
        .update(
            organization_id,
            "homelab",
            zone_id,
            &actor,
            ZoneUpdate {
                name: zone.name,
                description: zone.description,
                default_ttl: 300,
                enabled: true,
                options: ZoneOptions::default(),
            },
        )
        .await?;
    let history = zones
        .config_history(organization_id, zone_id, 10, 0)
        .await?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].action, "updated");
    assert_eq!(history[1].action, "created");

    // A new zone can use the 0.6 fields.
    let created = zones
        .create(
            organization_id,
            "homelab",
            &actor,
            NewZone {
                name: "new.arpa".to_owned(),
                description: String::new(),
                default_ttl: 300,
                options: ZoneOptions {
                    primary_ns: Some("ns1.new.arpa".to_owned()),
                    ns: Some(vec!["ns1.new.arpa".to_owned()]),
                    ..ZoneOptions::default()
                },
            },
        )
        .await?;
    assert_eq!(created.primary_ns.as_deref(), Some("ns1.new.arpa"));

    pool.close().await;
    sqlx::query(&format!("DROP DATABASE \"{database}\" WITH (FORCE)"))
        .execute(&admin)
        .await?;
    admin.close().await;
    let _ = fs::remove_dir_all(&work);
    Ok(())
}
