use super::*;
use crate::agent_ops::{build_capabilities_payload, build_daemon_status_payload};
use crate::config::{config_domains, config_get, config_inventory, config_schema_summary};
use maint_core::config::{OutPaths, Policy, expand_env_vars};
use serde_json::Value;
use std::path::Path;

mod dto;
mod prompts;
mod telemetry;

pub(super) use prompts::get_mcp_prompt;

use maint_protocol::strings::{
    MIME_APPLICATION_JSON, MIME_APPLICATION_NDJSON, MIME_APPLICATION_SCHEMA_JSON,
};

pub(super) fn json_compact<T: Serialize>(
    label: &str,
    value: &T,
) -> std::result::Result<(String, String), (i64, String)> {
    let txt = serde_json::to_string(value)
        .map_err(|e| (-32603, format!("serialize {label} error: {e}")))?;
    Ok((MIME_APPLICATION_JSON.to_owned(), txt))
}

pub(super) fn read_mcp_resource_bounded(
    path: &Path,
    mime: &str,
) -> maint_core::error::Result<String> {
    use maint_core::error::MaintError;
    use std::io::Read;
    let max_bytes = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;
    let file = std::fs::File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let total_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut raw = Vec::new();
    file.take((max_bytes + 4) as u64)
        .read_to_end(&mut raw)
        .map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
    let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    if body.len() <= max_bytes {
        return String::from_utf8(body.to_vec()).map_err(|_| {
            MaintError::InvalidConfig(format!("Resource `{}` is not valid UTF-8", path.display()))
        });
    }
    if mime == MIME_APPLICATION_JSON || mime == MIME_APPLICATION_SCHEMA_JSON {
        return Err(MaintError::InvalidConfig(format!(
            "JSON resource `{}` exceeds 2 MiB MCP guard ({} bytes); query via `maint_telemetry` with section/limit filters instead",
            path.display(),
            total_len.max(body.len() as u64)
        )));
    }
    let mut cut = max_bytes.min(body.len());
    while cut > 0 && (body[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    let slice = std::str::from_utf8(&body[..cut]).map_err(|_| {
        MaintError::InvalidConfig(format!("Resource `{}` is not valid UTF-8", path.display()))
    })?;
    if mime == MIME_APPLICATION_NDJSON {
        let last_nl = slice.rfind('\n').unwrap_or(0);
        return Ok(slice[..last_nl].to_owned());
    }
    Ok(format!(
        "{slice}\n\n[... truncated at {cut} bytes by MCP resource guard; inspect full file at {}]",
        path.display()
    ))
}

pub(super) fn is_known_resource_uri(uri: &str, ctx: &McpExposureContext) -> bool {
    if let Some(tid) = uri.strip_prefix("maint://config/target/") {
        return crate::config::ConfigTargetKind::parse(tid).is_ok();
    }
    if uri == "maint://reports/logs"
        || uri.starts_with("maint://reports/logs?")
        || uri == "maint://reports/memory-file-cache"
        || uri.starts_with("maint://reports/memory-file-cache?")
        || uri == "maint://reports/audit-history"
        || uri.starts_with("maint://reports/audit-history?")
    {
        return true;
    }
    #[cfg(feature = "telemetry-digest")]
    if uri.starts_with("maint://telemetry/snapshot?")
        || uri.starts_with("maint://telemetry/series?")
    {
        return ctx.telemetry_enabled;
    }
    super::surface::resource_defs(ctx)
        .as_array()
        .is_some_and(|arr| {
            arr.iter()
                .any(|r| r.get("uri").and_then(Value::as_str) == Some(uri))
        })
}

pub(super) fn read_mcp_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
    cli_schema_fn: Option<&super::CliSchemaFn>,
) -> std::result::Result<(String, String), (i64, String)> {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let obs = match &snap_opt {
        Some(s) if !s.loaded_from_lkg || !uri.starts_with("maint://telemetry/") => {
            std::sync::Arc::clone(&s.observability)
        }
        _ if uri.starts_with("maint://telemetry/") => std::sync::Arc::new(
            maint_core::config::LoggingPolicy::load_from_main_dir(main_dir)
                .map_err(|_| (-32002, "telemetry policy unavailable".to_owned()))?,
        ),
        _ => std::sync::Arc::new(maint_core::config::LoggingPolicy::default()),
    };
    match uri {
        "maint://protocol/catalog" => {
            let prof_lbl = match pol.mcp.profile.trim() {
                "core" => "core",
                "full" => "full",
                _ => "standard",
            };
            json_compact(
                "protocol catalog",
                &maint_protocol::build_mcp_protocol_catalog_payload(
                    prof_lbl,
                    pol.mcp.expose_mutation_tools,
                ),
            )
        }
        "maint://config/capabilities" => json_compact(
            "capabilities",
            &build_capabilities_payload(main_dir, out_dir),
        ),
        "maint://config/domains" => {
            let doms = config_domains(main_dir, out_dir).map_err(|e| (-32000, e.to_string()))?;
            json_compact("domains", &doms)
        }
        "maint://config/catalog" => {
            let inv = config_inventory(main_dir).map_err(|e| (-32000, e.to_string()))?;
            json_compact("catalog", &inv)
        }
        other if other.starts_with("maint://config/target/") => {
            let target_id = &other["maint://config/target/".len()..];
            let got = config_get(main_dir, Some(target_id), None, None, "effective")
                .map_err(|e| (-32002, e.to_string()))?;
            json_compact("config target", &got)
        }
        "maint://config/zones" => {
            #[cfg(windows)]
            let zones = maint_observe::clean_catalog::effective_recognition_zones(&pol);
            #[cfg(not(windows))]
            let zones = {
                let mut z = maint_core::rules::builtin_recognition_zones(&Default::default());
                z.extend(pol.registered_zones.iter().cloned());
                z
            };
            json_compact(
                "zones",
                &dto::ZonesResource {
                    ok: true,
                    custom_count: pol.registered_zones.len(),
                    effective_count: zones.len(),
                    zones: &zones,
                },
            )
        }
        "maint://config/rules" => {
            #[cfg(windows)]
            let rules = maint_observe::clean_catalog::effective_registered_rules_cow(&pol);
            #[cfg(not(windows))]
            let rules = &pol.registered_rules;
            json_compact(
                "rules",
                &dto::RulesResource {
                    ok: true,
                    custom_count: pol.registered_rules.len(),
                    effective_count: rules.len(),
                    rules: &rules,
                    custom_autogc_count: pol.registered_autogc_paths.len(),
                    autogc_rules: &pol.registered_autogc_paths,
                },
            )
        }
        "maint://config/schema" => {
            let mut schema_val = cli_schema_fn.map_or_else(
                || {
                    maint_core::to_json_value(dto::SchemaFallbackResource {
                        ok: true,
                        tools: maint_protocol::project_open_bus_tools_cached(),
                    })
                    .unwrap_or(Value::Null)
                },
                |f| f(None),
            );
            if let Ok(cfg_schemas) = config_schema_summary(main_dir, None, None)
                && let Some(obj) = schema_val.as_object_mut()
            {
                obj.insert("configSchemas".to_owned(), cfg_schemas);
            }
            json_compact("schema", &schema_val)
        }
        "maint://config/extensions" => {
            let udirs = maint_core::host_user_dirs();
            let home_dir = udirs.home;
            let roam_dir = udirs.config_dir;
            let effective_adapters = maint_observe::adapters::resolve_effective_adapters_for_home(
                Some(&pol),
                &home_dir,
                &roam_dir,
                Some(main_dir),
            );
            json_compact(
                "extensions",
                &dto::ExtensionsResource {
                    ok: true,
                    agent_adapters: &pol.agent_adapters,
                    effective_adapters_count: effective_adapters.len(),
                    effective_adapter_ids: effective_adapters
                        .iter()
                        .map(|a| a.id.as_str())
                        .collect(),
                    custom_measures: &pol.custom_measures,
                    custom_project_markers: &pol.custom_project_markers,
                    blindspot_vendor_safelist_extra: &pol.blindspot_vendor_safelist_extra,
                    dev_drive_skip_dirs_extra: &pol.dev_drive_skip_dirs_extra,
                    components: dto::ExtensionsComponents {
                        memory_bridge: &pol.memory_bridge,
                        context_governance: &pol.context_governance,
                        inference_governance: &pol.inference_governance,
                        session_governance: &pol.session_governance,
                        telemetry_digest: &obs.telemetry_digest,
                    },
                },
            )
        }
        "maint://runtime/daemons" => json_compact(
            "daemon status",
            &build_daemon_status_payload(main_dir, out_dir),
        ),
        "maint://extensions/topology" => {
            let topo = crate::companion::build_topology_report_value(main_dir, out_dir, &pol)
                .map_err(|e| (-32000, e.to_string()))?;
            json_compact("extensions topology", &topo)
        }
        "maint://reports/audit-latest" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let txt = read_mcp_resource_bounded(&p, MIME_APPLICATION_JSON).map_err(|e| {
                (
                    -32002,
                    format!("audit-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok((MIME_APPLICATION_JSON.to_owned(), txt))
        }
        other
            if other == "maint://reports/audit-history"
                || other.starts_with("maint://reports/audit-history?") =>
        {
            let mut limit = 50_usize;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.eq_ignore_ascii_case("limit")
                        && let Ok(n) = v.trim().parse::<usize>()
                    {
                        limit = n.clamp(1, 500);
                    }
                }
            }
            let hist_p = OutPaths::new(out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                maint_core::RollingStore::<maint_core::store::AuditHistoryRecord>::new(&hist_p, 0)
                    .read_tail(limit)
            } else {
                Vec::new()
            };
            json_compact(
                "audit history",
                &dto::AuditHistoryResource {
                    ok: true,
                    count: rows.len(),
                    rows: &rows,
                },
            )
        }
        "maint://reports/autogc-latest" => {
            let p = OutPaths::new(out_dir).autogc_latest_json();
            let txt = read_mcp_resource_bounded(&p, MIME_APPLICATION_JSON).map_err(|e| {
                (
                    -32002,
                    format!("autogc-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok((MIME_APPLICATION_JSON.to_owned(), txt))
        }
        other
            if other == "maint://reports/memory-file-cache"
                || other.starts_with("maint://reports/memory-file-cache?") =>
        {
            telemetry::read_memory_file_cache_resource(other, main_dir, out_dir)
        }
        "maint://reports/storage-reclaim" => {
            telemetry::read_storage_reclaim_resource(main_dir, out_dir)
        }
        "maint://logs/health" => {
            let health = maint_observe::logs::build_log_health_snapshot(Some(out_dir), main_dir);
            json_compact(
                "log health",
                &dto::LogHealthResource {
                    ok: true,
                    schema_version: "1.0",
                    log_health: health,
                },
            )
        }
        other if other == "maint://reports/logs" || other.starts_with("maint://reports/logs?") => {
            telemetry::read_logs_report_resource(other, main_dir, out_dir)
        }
        "maint://analytics/sessions" => {
            let p = OutPaths::new(out_dir).sessions_analytics_latest_md();
            let txt = read_mcp_resource_bounded(&p, "text/markdown").map_err(|e| {
                (
                    -32002,
                    format!("sessions report missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("text/markdown".to_owned(), txt))
        }
        "maint://analytics/session-lifecycle" => {
            let due =
                maint_observe::session_lifecycle::evaluate_session_lifecycle_due(out_dir, &pol);
            json_compact(
                "session lifecycle",
                &dto::SessionLifecycleResource {
                    ok: true,
                    detected_preset: pol.session_governance.detected_lifecycle_preset(),
                    lifecycle_status: due,
                    session_governance: &pol.session_governance,
                    subagent_gc: &pol.session_governance.subagent_gc,
                    agent_storage_governance: &pol.agent_storage_governance,
                    memory_bridge: &pol.memory_bridge,
                },
            )
        }
        "maint://analytics/sessions-ir" => {
            let paths = OutPaths::new(out_dir);
            let ir_path = paths.sessions_ir_jsonl();
            if !ir_path.is_file()
                && let Ok(con) = maint_sessions::catalog::open_sessions_catalog_readonly(out_dir)
            {
                let _ = maint_sessions::catalog::export_normalized_ir_jsonl(&con, &ir_path);
            }
            let txt = if ir_path.is_file() {
                read_mcp_resource_bounded(&ir_path, "application/x-ndjson")
                    .map_err(|e| (-32002, e.to_string()))?
            } else {
                String::new()
            };
            Ok(("application/x-ndjson".to_owned(), txt))
        }
        "maint://config/gateway-interop" => {
            let paths = OutPaths::new(out_dir);
            json_compact(
                "gateway-interop",
                &dto::GatewayInteropResource {
                    ok: true,
                    session_governance: &pol.session_governance,
                    catalog_path: paths.sessions_catalog_sqlite().display().to_string(),
                    sessions_ir_path: paths.sessions_ir_jsonl().display().to_string(),
                    archives_dir: paths.session_archives_dir().display().to_string(),
                },
            )
        }
        "maint://releases/deployments" => {
            let mut entries = crate::deploy::run_releases_list(main_dir, out_dir)
                .map_err(|e| (-32000, e.to_string()))?;
            if let Some(arr) = entries.get_mut("deployments").and_then(Value::as_array_mut)
                && arr.len() > 20
            {
                let drop_n = arr.len() - 20;
                *arr = arr.split_off(drop_n);
            }
            json_compact("deployments", &entries)
        }
        "maint://manual/guide" => {
            let raw = expand_env_vars(pol.manual_path.trim());
            let txt = read_mcp_resource_bounded(Path::new(&raw), "text/markdown")
                .map_err(|e| (-32002, format!("manual missing ({raw}): {e}")))?;
            Ok(("text/markdown".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        other if other.starts_with("maint://telemetry/") => {
            telemetry::read_telemetry_resource(other, &obs, main_dir, out_dir)
        }
        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}
