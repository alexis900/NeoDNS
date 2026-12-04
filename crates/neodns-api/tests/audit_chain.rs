//! Audit hash chain verification.

mod common;

use axum::http::StatusCode;
use common::{ALL, harness};
use serde_json::json;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn audit_chain_is_valid_and_detects_tampering() {
    let tenant = harness(ALL).await;
    let (status, _) = tenant
        .call(
            "POST",
            "/v1/zones",
            true,
            Some(json!({ "name": format!("audit-{}.arpa", uuid::Uuid::now_v7().simple()) })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(report.valid, "{report:?}");
    assert!(report.events > 0);

    let target: i64 = sqlx::query_scalar("SELECT max(id) FROM audit_events")
        .fetch_one(&tenant.pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only")
        .execute(&tenant.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE audit_events
            SET details = details || '{\"tampered\": true}'::jsonb,
                hash = NULL
          WHERE id = $1",
    )
    .bind(target)
    .execute(&tenant.pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only")
        .execute(&tenant.pool)
        .await
        .unwrap();

    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(!report.valid);
    assert_eq!(report.first_invalid, Some(target));

    // Simulate the one-time migration from an unchained log and verify the
    // rebuilt chain. An initialized chain must never be silently rewritten.
    reset_chain(&tenant.pool).await;
    neodns_core::audit::ensure_chain(&tenant.pool)
        .await
        .unwrap();
    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(report.valid, "{report:?}");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn ensure_chain_backfills_rows_without_hashes() {
    let tenant = harness(ALL).await;
    reset_chain(&tenant.pool).await;
    sqlx::query(
        "INSERT INTO audit_events (
            occurred_at, organization_id, organization_slug, actor_id, actor_email,
            action, resource_type, resource_id, details
         ) VALUES (
            now(), $1, 'homelab', NULL, NULL, 'test.backfill', 'test', NULL, '{}'::jsonb
         )",
    )
    .bind(tenant.organization_id)
    .execute(&tenant.pool)
    .await
    .unwrap();

    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(!report.valid);

    neodns_core::audit::ensure_chain(&tenant.pool)
        .await
        .unwrap();
    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(report.valid, "{report:?}");
}

async fn reset_chain(pool: &sqlx::PgPool) {
    sqlx::query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_events SET prev_hash = NULL, hash = NULL")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_chain_head SET last_event_id = 0, last_hash = ''::bytea")
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn concurrent_appends_keep_a_single_chain() {
    let tenant = harness(ALL).await;
    let first = neodns_core::AuditEvent::now(
        tenant.organization_id,
        "homelab",
        "test.concurrent.1",
        "test",
        None,
    );
    let second = neodns_core::AuditEvent::now(
        tenant.organization_id,
        "homelab",
        "test.concurrent.2",
        "test",
        None,
    );
    let (left, right) = tokio::join!(
        neodns_core::audit::insert_pool(&tenant.pool, &first),
        neodns_core::audit::insert_pool(&tenant.pool, &second)
    );
    left.unwrap();
    right.unwrap();
    let report = neodns_core::audit::verify(&tenant.pool).await.unwrap();
    assert!(report.valid, "{report:?}");
}
