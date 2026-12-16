//! Publication preview: renders the exact files a publish would write.
//!
//! The preview is read-only. It normalizes proposed settings with the same
//! validator used by `PUT /v1/settings/dns`, renders `named.conf` with the same
//! function the BIND agent uses, and returns a line diff. It never writes to the
//! database, never emits audit events and never creates a release.

use axum::Json;
use axum::extract::State;
use neodns_core::{
    EngineSettings, Permission, SettingsService, SettingsUpdate, Snapshot, zone_warnings,
};
use neodns_dns::{BindConf, FilePublisher, render_named_conf, safe_acl, safe_path};
use sha2::{Digest, Sha256};

use crate::auth::CurrentSession;
use crate::dto::{
    DiffLineDto, PreviewBind, PreviewCheckDto, PreviewDto, PreviewRequest, PreviewZoneDto,
    PreviewZoneFileDto,
};
use crate::error::{ApiError, Problem};
use crate::state::AppState;

/// Maximum number of zones whose full content is returned in one preview.
const MAX_ZONE_FILES: usize = 100;
/// Maximum total size of the rendered zone files returned by one preview.
const MAX_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
/// Maximum JSON size of one agent validation request.
const MAX_VALIDATION_BYTES: usize = 512 * 1024;

/// Renders the publication plan without applying it.
#[utoipa::path(
    post,
    path = "/v1/dns/preview",
    tag = "dns",
    request_body = PreviewRequest,
    responses(
        (status = 200, body = PreviewDto),
        (status = 400, body = Problem),
        (status = 401, body = Problem),
        (status = 403, body = Problem)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Json(body): Json<PreviewRequest>,
) -> Result<Json<PreviewDto>, ApiError> {
    session.principal.require(Permission::SettingsRead)?;
    // The snapshot contains every organization's zones, so only the control
    // organization may render it.
    crate::settings::require_control_organization(&state, &session)?;

    let engine = state.config.dns_engine.as_str();
    let current = state.settings.load(engine).await?;
    let mut proposed = match body.settings {
        Some(input) => SettingsService::validate(engine, &SettingsUpdate::from(input))
            .map_err(ApiError::from)?,
        None => current.clone(),
    };
    let snapshot = state.snapshots.load().await?;
    validate_bind(&body.bind)?;
    apply_bind_overrides(engine, &mut proposed, &body.bind)?;
    let changed = settings_changed(&current, &proposed);

    let proposed_conf = bind_conf(&body.bind, &proposed);
    let current_conf = bind_conf(&body.bind, &current);
    let named_conf = render(
        &snapshot_with_settings(&snapshot, &proposed),
        &proposed_conf,
    )?;
    let current_named_conf = render(&snapshot_with_settings(&snapshot, &current), &current_conf)?;
    let diff = diff_lines(&current_named_conf, &named_conf);

    enforce_zone_file_limits(body.include_zone_files, snapshot.zones.len(), 0)?;
    let publisher = FilePublisher::new(
        body.bind.bind_zones_dir.clone(),
        body.bind.primary_ns.clone(),
        body.bind.admin_email.clone(),
    );
    let mut zones = Vec::with_capacity(snapshot.zones.len());
    let mut zone_files = body.include_zone_files.then(Vec::new);
    let mut total_bytes = 0_usize;
    for zone in &snapshot.zones {
        let content = publisher.render_zone(zone);
        total_bytes = total_bytes.saturating_add(content.len());
        zones.push(PreviewZoneDto {
            id: zone.id,
            name: zone.name.clone(),
            records: zone.records.len(),
            sha256: sha256_hex(content.as_bytes()),
        });
        if let Some(files) = zone_files.as_mut() {
            files.push(PreviewZoneFileDto {
                name: zone.name.clone(),
                content,
            });
        }
    }
    enforce_zone_file_limits(body.include_zone_files, snapshot.zones.len(), total_bytes)?;

    let checks = checks(&body.bind, &proposed, &snapshot);
    let validation_command_id = if body.validate_with_agent {
        let candidate = snapshot_with_settings(&snapshot, &proposed);
        Some(enqueue_validation(&state, &session, engine, &body.bind, &candidate).await?)
    } else {
        None
    };
    Ok(Json(PreviewDto {
        changed,
        settings: proposed.into(),
        zones,
        named_conf,
        current_named_conf,
        diff,
        checks,
        zone_files,
        validation_command_id,
    }))
}

async fn enqueue_validation(
    state: &AppState,
    session: &neodns_auth::AuthenticatedSession,
    engine: &str,
    bind: &PreviewBind,
    snapshot: &Snapshot,
) -> Result<uuid::Uuid, ApiError> {
    session.principal.require(Permission::PublicationControl)?;
    let snapshot_json = serde_json::to_value(snapshot).map_err(|error| {
        tracing::error!(error = %error, "cannot encode the validation snapshot");
        ApiError::Internal
    })?;
    let payload = serde_json::json!({
        "snapshot": snapshot_json,
        "bind": {
            "primary_ns": bind.primary_ns,
            "admin_email": bind.admin_email,
            "allow_query": bind.allow_query.clone().unwrap_or_default(),
            "listen_on_v6": bind.listen_on_v6.unwrap_or(false),
        }
    });
    let encoded = serde_json::to_vec(&payload).map_err(|error| {
        tracing::error!(error = %error, "cannot encode the validation payload");
        ApiError::Internal
    })?;
    if encoded.len() > MAX_VALIDATION_BYTES {
        return Err(ApiError::Validation(format!(
            "validation payload exceeds {MAX_VALIDATION_BYTES} bytes"
        )));
    }
    state
        .publications
        .enqueue_command(
            engine,
            "validate",
            payload,
            session.principal.organization_id,
            &session.principal.organization_slug,
            &crate::zones::actor(session),
        )
        .await
        .map_err(ApiError::from)
}

fn snapshot_with_settings(snapshot: &Snapshot, settings: &EngineSettings) -> Snapshot {
    let mut next = snapshot.clone();
    next.settings = Some(settings.clone());
    next
}

fn enforce_zone_file_limits(
    include: bool,
    zones: usize,
    total_bytes: usize,
) -> Result<(), ApiError> {
    if !include {
        return Ok(());
    }
    if zones > MAX_ZONE_FILES {
        return Err(ApiError::Validation(format!(
            "cannot include zone files for more than {MAX_ZONE_FILES} zones"
        )));
    }
    if total_bytes > MAX_PREVIEW_BYTES {
        return Err(ApiError::Validation(format!(
            "zone files exceed the preview limit of {MAX_PREVIEW_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_bind(bind: &PreviewBind) -> Result<(), ApiError> {
    if !safe_path(bind.bind_zones_dir.trim_end_matches('/'))
        || !safe_path(&bind.bind_directory)
        || bind.bind_zones_dir.trim_end_matches('/').is_empty()
    {
        return Err(ApiError::Validation(
            "bind_zones_dir and bind_directory must be safe absolute paths".to_owned(),
        ));
    }
    if let Some(allow_query) = &bind.allow_query
        && !allow_query.iter().all(|value| safe_acl(value))
    {
        return Err(ApiError::Validation(
            "allow_query contains an invalid ACL entry".to_owned(),
        ));
    }
    if bind.port == Some(0) {
        return Err(ApiError::Validation(
            "port must be between 1 and 65535".to_owned(),
        ));
    }
    neodns_core::normalize_zone_name(&bind.primary_ns)
        .map_err(|_| ApiError::Validation("primary_ns is not a valid DNS name".to_owned()))?;
    neodns_core::normalize_zone_name(&bind.admin_email)
        .map_err(|_| ApiError::Validation("admin_email is not a valid DNS name".to_owned()))?;
    let release = &bind.release;
    let valid = release.len() <= 128
        && release
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && release != "."
        && release != "..";
    if !valid {
        return Err(ApiError::Validation(
            "release is not a valid name".to_owned(),
        ));
    }
    Ok(())
}

fn bind_conf<'a>(bind: &'a PreviewBind, settings: &'a EngineSettings) -> BindConf<'a> {
    BindConf {
        bind_root: bind.bind_zones_dir.trim_end_matches('/'),
        bind_directory: &bind.bind_directory,
        release: &bind.release,
        allow_query: &settings.allow_query,
        listen_on_v6: settings.listen_on_v6,
    }
}

fn apply_bind_overrides(
    engine: &str,
    proposed: &mut EngineSettings,
    bind: &PreviewBind,
) -> Result<(), ApiError> {
    if bind.allow_query.is_none() && bind.listen_on_v6.is_none() && bind.port.is_none() {
        return Ok(());
    }
    let update = SettingsUpdate {
        forwarders: proposed.forwarders.clone(),
        recursion: proposed.recursion,
        dnssec_validation: proposed.dnssec_validation,
        listen_addresses: proposed.listen_addresses.clone(),
        allow_transfer: proposed.allow_transfer.clone(),
        allow_query: Some(
            bind.allow_query
                .clone()
                .unwrap_or_else(|| proposed.allow_query.clone()),
        ),
        listen_on_v6: bind.listen_on_v6.unwrap_or(proposed.listen_on_v6),
        port: bind.port.unwrap_or(proposed.port),
        bind_options: proposed.bind_options.clone(),
    };
    *proposed = SettingsService::validate(engine, &update).map_err(ApiError::from)?;
    Ok(())
}

fn render(snapshot: &Snapshot, conf: &BindConf<'_>) -> Result<String, ApiError> {
    render_named_conf(snapshot, conf).map_err(|error| ApiError::Validation(error.to_string()))
}

fn settings_changed(current: &EngineSettings, proposed: &EngineSettings) -> bool {
    current.forwarders != proposed.forwarders
        || current.recursion != proposed.recursion
        || current.dnssec_validation != proposed.dnssec_validation
        || current.listen_addresses != proposed.listen_addresses
        || current.allow_transfer != proposed.allow_transfer
        || current.allow_query != proposed.allow_query
        || current.listen_on_v6 != proposed.listen_on_v6
        || current.port != proposed.port
        || current.schema_version != proposed.schema_version
}

fn checks(
    bind: &PreviewBind,
    settings: &EngineSettings,
    snapshot: &Snapshot,
) -> Vec<PreviewCheckDto> {
    let paths_ok = safe_path(bind.bind_zones_dir.trim_end_matches('/'))
        && safe_path(&bind.bind_directory)
        && !bind.bind_zones_dir.trim_end_matches('/').is_empty();
    let acl_ok = settings.allow_query.iter().all(|value| safe_acl(value))
        && safe_path(&bind.primary_ns)
        && safe_path(&bind.admin_email);
    let zones_ok = snapshot
        .zones
        .iter()
        .all(|zone| safe_path(&zone.name) && !zone.name.is_empty());
    let mut warnings = Vec::new();
    for zone in &snapshot.zones {
        for warning in zone_warnings(
            &zone.name,
            zone.ns.as_deref(),
            zone.records.iter().map(|record| {
                (
                    record.name.as_str(),
                    record.record_type,
                    record.value.as_str(),
                )
            }),
        ) {
            warnings.push(format!("{}: {}", zone.name, warning.message));
        }
    }
    let glue_ok = warnings.is_empty();
    vec![
        PreviewCheckDto {
            name: "bind_paths".to_owned(),
            status: if paths_ok { "ok" } else { "error" }.to_owned(),
            detail: if paths_ok {
                "las rutas de BIND son válidas".to_owned()
            } else {
                "bind_zones_dir o bind_directory contienen caracteres no permitidos".to_owned()
            },
        },
        PreviewCheckDto {
            name: "allow_query".to_owned(),
            status: if acl_ok { "ok" } else { "error" }.to_owned(),
            detail: if acl_ok {
                "la ACL y los nombres del SOA son válidos".to_owned()
            } else {
                "allow_query, primary_ns o admin_email contienen caracteres no permitidos"
                    .to_owned()
            },
        },
        PreviewCheckDto {
            name: "zone_names".to_owned(),
            status: if zones_ok { "ok" } else { "error" }.to_owned(),
            detail: format!("{} zonas revisadas", snapshot.zones.len()),
        },
        PreviewCheckDto {
            name: "zone_glue".to_owned(),
            status: if glue_ok { "ok" } else { "warning" }.to_owned(),
            detail: if glue_ok {
                "sin avisos de glue o delegación".to_owned()
            } else {
                warnings.join("; ")
            },
        },
        PreviewCheckDto {
            name: "named_checkconf".to_owned(),
            status: "warning".to_owned(),
            detail:
                "el preview no invoca BIND; el agente ejecuta named-checkconf antes de publicar"
                    .to_owned(),
        },
    ]
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Minimal line diff based on the longest common subsequence.
fn diff_lines(current: &str, proposed: &str) -> Vec<DiffLineDto> {
    let old: Vec<&str> = current.lines().collect();
    let new: Vec<&str> = proposed.lines().collect();
    let mut table = vec![vec![0_usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            table[i][j] = if old[i] == new[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            out.push(DiffLineDto {
                kind: "equal".to_owned(),
                text: old[i].to_owned(),
            });
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            out.push(DiffLineDto {
                kind: "removed".to_owned(),
                text: old[i].to_owned(),
            });
            i += 1;
        } else {
            out.push(DiffLineDto {
                kind: "added".to_owned(),
                text: new[j].to_owned(),
            });
            j += 1;
        }
    }
    for line in &old[i..] {
        out.push(DiffLineDto {
            kind: "removed".to_owned(),
            text: (*line).to_owned(),
        });
    }
    for line in &new[j..] {
        out.push(DiffLineDto {
            kind: "added".to_owned(),
            text: (*line).to_owned(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_marks_added_and_removed_lines() {
        let diff = diff_lines("a\nb\nc\n", "a\nc\nd\n");
        assert_eq!(diff[0].kind, "equal");
        assert!(
            diff.iter()
                .any(|line| line.kind == "removed" && line.text == "b")
        );
        assert!(
            diff.iter()
                .any(|line| line.kind == "added" && line.text == "d")
        );
    }

    #[test]
    fn identical_configurations_have_no_changes() {
        let diff = diff_lines("a\nb\n", "a\nb\n");
        assert!(diff.iter().all(|line| line.kind == "equal"));
    }

    #[test]
    fn preview_size_limits_are_enforced() {
        assert!(enforce_zone_file_limits(false, 10_000, usize::MAX).is_ok());
        assert!(enforce_zone_file_limits(true, MAX_ZONE_FILES, 0).is_ok());
        assert!(enforce_zone_file_limits(true, MAX_ZONE_FILES + 1, 0).is_err());
        assert!(enforce_zone_file_limits(true, 1, MAX_PREVIEW_BYTES).is_ok());
        assert!(enforce_zone_file_limits(true, 1, MAX_PREVIEW_BYTES + 1).is_err());
    }

    #[test]
    fn settings_comparison_ignores_the_timestamp() {
        let base = EngineSettings::defaults("bind");
        let mut same = base.clone();
        same.updated_at = None;
        assert!(!settings_changed(&base, &same));
        same.recursion = true;
        assert!(settings_changed(&base, &same));
    }
}
