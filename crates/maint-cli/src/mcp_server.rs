use crate::agent_ops::{build_capabilities_payload, build_daemon_status_payload};
use crate::dispatch_admin::resolve_setup_dir;
use crate::ops_config::{
    config_get, config_inventory, config_patch_or_set, config_reset_overlay, config_schema_summary,
    ConfigTargetKind,
};
use crate::ops_tasks::{
    run_task_control, run_task_register, run_task_unregister, run_tasks_install_with_opts,
    run_tasks_status_filtered, run_tasks_uninstall_with_opts, TaskControlOp,
};
use crate::ops_verify::{run_verify_prod, VerifyProdOpts};
use crate::protocol::build_cli_schema;
use maint_analytics::audit::docs::verify_docs_contract;
use maint_analytics::audit::{run_audit, AuditOpts, AuditScope};
use maint_analytics::autogc::{run_auto_gc, AutoGcOpts};
use maint_analytics::clean::{run_clean, CleanOpts};
use maint_analytics::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules,
};
use maint_analytics::context_telemetry::invoke_context_audit;
use maint_analytics::dedup::{run_dedup, DedupAlgo, DedupExecutionMode, DedupOpts};
use maint_analytics::discovery::{
    apply_discovered_extensions_to_local_overlay, discover_suggested_extensions, probe_capabilities,
};
use maint_analytics::gc::build_maint_gc_trend_report;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_analytics::logs::{
    format_logs_agent_summary_value, get_maint_log_analytics, LogFilterOpts,
};
use maint_analytics::memcache::build_maint_mem_cache_report;
use maint_analytics::plan_engine::{
    apply_plan_file, build_plan_from_scan_opts, rollback_plan_file, run_session_lifecycle_op,
    PlanBuildOpts, PlanTarget, SessionLifecycleOpts,
};
use maint_analytics::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use maint_analytics::session_lifecycle::evaluate_session_lifecycle_due;
use maint_analytics::sessions_catalog::{
    export_normalized_ir_jsonl, list_cold_archives, open_sessions_catalog_readonly,
    query_recent_subagent_sessions, search_sessions_fts,
};
use maint_analytics::sessions_pipeline::{
    resolve_effective_adapters_for_home, run_session_lifecycle_tick, run_unified_pipeline,
    SessionLifecycleOpts as SessionLifecycleTickOpts, UnifiedPipelineOpts,
};
#[cfg(feature = "telemetry-digest")]
use maint_analytics::telemetry_digest::{
    build_open_bus_discovery_payload, build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with,
    build_telemetry_digest_report, build_telemetry_json_schema_2020_12, filter_curves_by_domain,
    parse_digest_window_query, read_latest_push_seq, render_openmetrics_1_0, DigestWindowQuery,
};
use maint_analytics::usage_ledger::{
    build_token_analytics, open_ledger, usage_ledger_db_path, IngestStats,
};
use maint_core::config::{
    expand_env_vars, local_overlay_path, AgentAdapterSpec, AutoGcCfg, ContextGovCfg,
    CustomCommandMeasureSpec, CustomProjectMarkerSpec, DaemonScheduleCfg, DevMemorySyncCfg,
    DnsDohConfig, HardwareGuardCfg, InferenceGovCfg, McpProfileCfg, MemoryBridgeCfg,
    NetworkProfileCfg, OutPaths, Policy, PortsConfig, ScanZoneCfg, SessionGovernanceCfg,
    TelemetryDigestCfg, ThresholdsCfg, WslCleanCfg,
};
use maint_core::error::{MaintError, MaintErrorEnvelope};
use maint_core::rules::{
    validate_zones_rules_and_autogc, AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec,
    RuleMatcherSpec,
};
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_win32::doh::verify_ports_contract;
use maint_win32::{trigger_daemon_reload_and_verify, NamedMutex};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

mod handlers_config;
mod handlers_ops;
mod schemas;
#[cfg(test)]
mod tests;

use handlers_config::{
    handle_maint_config, handle_maint_extensions, handle_maint_net_config, handle_maint_zones,
};
use handlers_ops::{handle_maint_maintain, handle_maint_reports};
use schemas::{
    dynamic_inspect_targets, prompt_defs, resource_defs, resource_template_defs, tool_defs,
};

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const SUPPORTED_MCP_LOG_LEVELS: &[&str] = &[
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpExposureProfile {
    Core,
    Standard,
    Full,
}

impl McpExposureProfile {
    #[must_use]
    pub(crate) fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("standard")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "core" | "minimal" => Self::Core,
            "full" | "all" => Self::Full,
            _ => Self::Standard,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct McpExposureContext {
    profile: McpExposureProfile,
    expose_mutations: bool,
    default_dry_run: bool,
    summary_only_plans: bool,
    proxy_configured: bool,
    prod_initialized: bool,
    #[cfg(feature = "dev-ops")]
    repo_present: bool,
    manual_present: bool,
    extensions_configured: bool,
    extensions_exposure: String,
    telemetry_enabled: bool,
    schema_discovery_enabled: bool,
}

impl McpExposureContext {
    fn resource_visibility_key(&self) -> (bool, bool, bool, bool) {
        (
            self.prod_initialized,
            self.manual_present,
            self.telemetry_enabled,
            self.schema_discovery_enabled,
        )
    }

    fn should_expose_extensions(&self) -> bool {
        match self.extensions_exposure.as_str() {
            "off" => false,
            "always" => self.profile != McpExposureProfile::Core && self.expose_mutations,
            "full_only" => self.profile == McpExposureProfile::Full,
            _ => {
                self.profile == McpExposureProfile::Full
                    || (self.profile == McpExposureProfile::Standard
                        && self.expose_mutations
                        && self.extensions_configured)
            }
        }
    }
}

fn cached_policy_or_default(main_dir: &Path) -> std::sync::Arc<Policy> {
    maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()))
}

fn compute_exposure_context(
    main_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> McpExposureContext {
    let pol = cached_policy_or_default(main_dir);
    let profile = profile_override
        .unwrap_or_else(|| McpExposureProfile::from_str_opt(Some(&pol.mcp.profile)));
    let ports_file = pol.resolved_proxy_setup_dir_in(main_dir).join("ports.json");
    let proxy_configured = pol.network_profile.enabled && ports_file.is_file();
    let prod_initialized = main_dir.join("config").join("policy.json").is_file()
        || main_dir
            .join("releases")
            .join("deployments.jsonl")
            .is_file();
    #[cfg(feature = "dev-ops")]
    let repo_present = crate::ops_deploy::resolve_repo_root().is_ok();
    let manual_raw = pol.manual_path.trim();
    let manual_present =
        !manual_raw.is_empty() && Path::new(&expand_env_vars(manual_raw)).is_file();
    let extensions_configured = !pol.agent_adapters.is_empty()
        || !pol.custom_measures.is_empty()
        || !pol.custom_project_markers.is_empty()
        || !pol.blindspot_vendor_safelist_extra.is_empty()
        || !pol.dev_drive_skip_dirs_extra.is_empty()
        || pol.memory_bridge_active()
        || pol.context_governance.enabled == Some(true)
        || pol.inference_governance.enabled == Some(true)
        || pol.dev_memory_sync.enabled;
    let extensions_exposure = {
        let s = pol.mcp.extensions_exposure.trim().to_ascii_lowercase();
        if s.is_empty() {
            "auto".to_owned()
        } else {
            s
        }
    };
    McpExposureContext {
        profile,
        expose_mutations: pol.mcp.expose_mutation_tools,
        default_dry_run: pol.mcp.default_dry_run,
        summary_only_plans: pol.mcp.summary_only_plans,
        proxy_configured,
        prod_initialized,
        #[cfg(feature = "dev-ops")]
        repo_present,
        manual_present,
        extensions_configured,
        extensions_exposure,
        telemetry_enabled: pol.telemetry_digest.enabled,
        schema_discovery_enabled: pol.telemetry_digest.schema_discovery_enabled,
    }
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn annotations_ro() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn annotations_mut(destructive: bool, idempotent: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

fn map_error_envelope(err: anyhow::Error) -> MaintErrorEnvelope {
    if let Some(me) = err.downcast_ref::<MaintError>() {
        me.to_envelope()
    } else {
        MaintErrorEnvelope {
            ok: false,
            exit_code: 1,
            error_code: "E_RUNTIME".to_owned(),
            message: err.to_string(),
            retryable: false,
            hint: "Inspect logs via `maint_reports(kind='logs')` or verify arguments.".to_owned(),
        }
    }
}

struct ToolRpcErr(MaintErrorEnvelope);

impl From<anyhow::Error> for ToolRpcErr {
    fn from(err: anyhow::Error) -> Self {
        Self(map_error_envelope(err))
    }
}

enum DispatchErr {
    Protocol(i64, String),
    Tool(ToolRpcErr),
}

impl From<anyhow::Error> for DispatchErr {
    fn from(err: anyhow::Error) -> Self {
        Self::Tool(ToolRpcErr(map_error_envelope(err)))
    }
}

impl From<MaintError> for DispatchErr {
    fn from(err: MaintError) -> Self {
        Self::Tool(ToolRpcErr(err.to_envelope()))
    }
}

fn parse_typed_args<A: DeserializeOwned + Default>(
    args: &Value,
) -> std::result::Result<A, DispatchErr> {
    if args.is_null() {
        Ok(A::default())
    } else {
        serde_json::from_value(args.clone())
            .map_err(|e| DispatchErr::Protocol(-32602, format!("invalid params: {e}")))
    }
}

fn read_mcp_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    let pol = cached_policy_or_default(main_dir);
    match uri {
        "maint://config/capabilities" => {
            let txt = serde_json::to_string_pretty(&build_capabilities_payload(main_dir, out_dir))
                .map_err(|e| (-32603, format!("serialize capabilities error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://config/catalog" => {
            let inv = config_inventory(main_dir).map_err(|e| (-32000, e.to_string()))?;
            let txt = serde_json::to_string_pretty(&inv)
                .map_err(|e| (-32603, format!("serialize catalog error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        other if other.starts_with("maint://config/target/") => {
            let target_id = &other["maint://config/target/".len()..];
            let got = config_get(main_dir, target_id, None, "effective")
                .map_err(|e| (-32002, e.to_string()))?;
            let txt = serde_json::to_string_pretty(&got)
                .map_err(|e| (-32603, format!("serialize config target error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://config/zones" => {
            let zones = effective_recognition_zones(&pol);
            let payload = json!({
                "ok": true,
                "customCount": pol.registered_zones.len(),
                "effectiveCount": zones.len(),
                "zones": zones,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize zones error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://config/rules" => {
            let rules = effective_registered_rules(&pol);
            let payload = json!({
                "ok": true,
                "customCount": pol.registered_rules.len(),
                "effectiveCount": rules.len(),
                "rules": rules,
                "customAutogcCount": pol.registered_autogc_paths.len(),
                "autogcRules": pol.registered_autogc_paths,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize rules error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://config/schema" => {
            let txt = serde_json::to_string_pretty(&build_cli_schema(None))
                .map_err(|e| (-32603, format!("serialize schema error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://config/extensions" => {
            let home_dir = std::env::var("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_default();
            let roam_dir = std::env::var("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
            let effective_adapters =
                maint_analytics::discovery::resolve_effective_adapters_for_home(
                    Some(&pol),
                    &home_dir,
                    &roam_dir,
                    Some(main_dir),
                );
            let payload = json!({
                "ok": true,
                "agentAdapters": pol.agent_adapters,
                "effectiveAdaptersCount": effective_adapters.len(),
                "effectiveAdapterIds": effective_adapters.iter().map(|a| &a.id).collect::<Vec<_>>(),
                "customMeasures": pol.custom_measures,
                "customProjectMarkers": pol.custom_project_markers,
                "blindspotVendorSafelistExtra": pol.blindspot_vendor_safelist_extra,
                "devDriveSkipDirsExtra": pol.dev_drive_skip_dirs_extra,
                "components": {
                    "memoryBridge": pol.memory_bridge,
                    "contextGovernance": pol.context_governance,
                    "inferenceGovernance": pol.inference_governance,
                    "devMemorySync": pol.dev_memory_sync,
                    "sessionGovernance": pol.session_governance,
                    "telemetryDigest": pol.telemetry_digest,
                }
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize extensions error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://runtime/daemons" => {
            let payload = build_daemon_status_payload(main_dir, out_dir);
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize daemon status error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://reports/audit-latest" => {
            let p = maint_core::OutPaths::new(out_dir).audit_latest_json();
            let txt = read_mcp_resource_bounded(&p, "application/json").map_err(|e| {
                (
                    -32002,
                    format!("audit-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        other
            if other == "maint://reports/audit-history"
                || other.starts_with("maint://reports/audit-history?") =>
        {
            let mut limit = 50_usize;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.eq_ignore_ascii_case("limit") {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            limit = n.clamp(1, 500);
                        }
                    }
                }
            }
            let hist_p = OutPaths::new(out_dir).history_metrics();
            let rows = if hist_p.is_file() {
                maint_core::RollingStore::<Value>::new(&hist_p, 0).read_tail(limit)
            } else {
                Vec::new()
            };
            let payload = json!({
                "ok": true,
                "count": rows.len(),
                "rows": rows,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize audit history error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://reports/autogc-latest" => {
            let p = maint_core::OutPaths::new(out_dir).autogc_latest_json();
            let txt = read_mcp_resource_bounded(&p, "application/json").map_err(|e| {
                (
                    -32002,
                    format!("autogc-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        other
            if other == "maint://reports/memcache"
                || other.starts_with("maint://reports/memcache?") =>
        {
            let mut hours = 24_i64;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if k.eq_ignore_ascii_case("hours") {
                        if let Ok(h) = v.trim().parse::<i64>() {
                            hours = h.clamp(1, 24 * 30);
                        }
                    }
                }
            }
            let built = maint_analytics::memcache::build_maint_mem_cache_report(
                out_dir, main_dir, hours, None,
            )
            .map_err(|e| (-32000, e.to_string()))?;
            let payload = json!({
                "ok": true,
                "hours": hours,
                "analytics": built.analytics,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize memcache error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://reports/gc-trend" => {
            let built = maint_analytics::gc::build_maint_gc_trend_report(out_dir, main_dir, false)
                .map_err(|e| (-32000, e.to_string()))?;
            let payload = json!({
                "ok": true,
                "analytics": built.analytics,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize gc trend error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        other if other == "maint://reports/logs" || other.starts_with("maint://reports/logs?") => {
            let mut hours = 24_i64;
            let mut domain: Option<String> = None;
            let mut level: Option<String> = None;
            if let Some((_, qs)) = other.split_once('?') {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let v = v.trim();
                    if v.is_empty() {
                        continue;
                    }
                    match k {
                        "hours" => {
                            if let Ok(h) = v.parse::<i64>() {
                                hours = h.clamp(1, 24 * 365);
                            }
                        }
                        "domain" => domain = Some(v.to_owned()),
                        "level" => level = Some(v.to_owned()),
                        _ => {}
                    }
                }
            }
            let an = get_maint_log_analytics(
                Some(out_dir),
                main_dir,
                &LogFilterOpts {
                    hours,
                    levels: level.into_iter().collect(),
                    components: Vec::new(),
                    domains: domain.into_iter().collect(),
                    op_id: String::new(),
                    include_external: false,
                },
            )
            .map_err(|e| (-32000, e.to_string()))?;
            let summary = format_logs_agent_summary_value(&an, "");
            let txt = serde_json::to_string_pretty(&summary)
                .map_err(|e| (-32603, format!("serialize logs report error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://analytics/sessions" => {
            let p = maint_core::OutPaths::new(out_dir).sessions_analytics_latest_md();
            let txt = read_mcp_resource_bounded(&p, "text/markdown").map_err(|e| {
                (
                    -32002,
                    format!("sessions report missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("text/markdown".to_owned(), txt))
        }
        "maint://analytics/session-lifecycle" => {
            let due = evaluate_session_lifecycle_due(out_dir, &pol);
            let payload = json!({
                "ok": true,
                "detectedPreset": pol.session_governance.detected_lifecycle_preset(),
                "lifecycleStatus": due,
                "sessionGovernance": pol.session_governance,
                "subagentGc": pol.session_governance.subagent_gc,
                "geminiGovernance": pol.gemini_governance,
                "devMemorySync": pol.dev_memory_sync,
                "memoryBridge": pol.memory_bridge,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize session lifecycle error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://analytics/sessions-ir" => {
            let paths = OutPaths::new(out_dir);
            let ir_path = paths.sessions_ir_jsonl();
            if !ir_path.is_file() {
                if let Ok(con) = open_sessions_catalog_readonly(out_dir) {
                    let _ = export_normalized_ir_jsonl(&con, &ir_path);
                }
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
            let payload = json!({
                "ok": true,
                "sessionGovernance": pol.session_governance,
                "catalogPath": paths.sessions_catalog_sqlite().display().to_string(),
                "sessionsIrPath": paths.sessions_ir_jsonl().display().to_string(),
                "archivesDir": paths.session_archives_dir().display().to_string(),
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize gateway-interop error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://releases/deployments" => {
            let mut entries = crate::ops_deploy::run_releases_list(main_dir, out_dir)
                .map_err(|e| (-32000, e.to_string()))?;
            if let Some(arr) = entries.get_mut("deployments").and_then(Value::as_array_mut) {
                if arr.len() > 20 {
                    let drop_n = arr.len() - 20;
                    *arr = arr.split_off(drop_n);
                }
            }
            let txt = serde_json::to_string_pretty(&entries)
                .map_err(|e| (-32603, format!("serialize deployments error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://manual/guide" => {
            let raw = expand_env_vars(pol.manual_path.trim());
            let txt = read_mcp_resource_bounded(Path::new(&raw), "text/markdown")
                .map_err(|e| (-32002, format!("manual missing ({raw}): {e}")))?;
            Ok(("text/markdown".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        other if other.starts_with("maint://telemetry/") => {
            if !pol.telemetry_digest.enabled {
                return Err((-32002, "telemetry_digest is disabled in policy".to_owned()));
            }
            let (base_uri, query_opt) = match other.split_once('?') {
                Some((b, q)) => (b, Some(q)),
                None => (other, None),
            };
            match base_uri {
                "maint://telemetry/digest" | "maint://telemetry/snapshot" => {
                    if let Some(qs) = query_opt {
                        let q = parse_digest_window_query(qs);
                        let built =
                            build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                                .map_err(|e| (-32000, e.to_string()))?;
                        let txt = serde_json::to_string_pretty(&built.digest)
                            .map_err(|e| (-32603, format!("serialize digest error: {e}")))?;
                        return Ok(("application/json".to_owned(), txt));
                    }
                    let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
                    if p.is_file() {
                        let txt = read_mcp_resource_bounded(&p, "application/json")
                            .map_err(|e| (-32002, e.to_string()))?;
                        Ok(("application/json".to_owned(), txt))
                    } else {
                        let built = build_telemetry_digest_report(
                            out_dir,
                            main_dir,
                            &DigestWindowQuery::default(),
                            None,
                            true,
                        )
                        .map_err(|e| (-32000, e.to_string()))?;
                        let txt = serde_json::to_string_pretty(&built.digest)
                            .map_err(|e| (-32603, format!("serialize digest error: {e}")))?;
                        Ok(("application/json".to_owned(), txt))
                    }
                }
                "maint://telemetry/curves" | "maint://telemetry/series" => {
                    let mut domain_filter: Option<String> = None;
                    let mut has_window_override = false;
                    if let Some(qs) = query_opt {
                        for pair in qs.split('&').filter(|s| !s.is_empty()) {
                            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                            let v = v.trim();
                            if v.is_empty() {
                                continue;
                            }
                            if k.eq_ignore_ascii_case("domain") {
                                domain_filter = Some(v.to_owned());
                            } else if k.eq_ignore_ascii_case("window")
                                || k.eq_ignore_ascii_case("bucket")
                                || k.eq_ignore_ascii_case("days")
                            {
                                has_window_override = true;
                            }
                        }
                    }
                    let digest: maint_analytics::telemetry_digest::MaintTelemetryDigestV1 =
                        if has_window_override {
                            let q = parse_digest_window_query(query_opt.unwrap_or(""));
                            build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                                .map_err(|e| (-32000, e.to_string()))?
                                .digest
                        } else {
                            let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
                            if p.is_file() {
                                read_json_no_bom(&p).map_err(|e| (-32002, e.to_string()))?
                            } else {
                                build_telemetry_digest_report(
                                    out_dir,
                                    main_dir,
                                    &DigestWindowQuery::default(),
                                    None,
                                    true,
                                )
                                .map_err(|e| (-32000, e.to_string()))?
                                .digest
                            }
                        };
                    let curves = filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
                    let payload = json!({
                        "ok": true,
                        "schemaVersion": digest.schema_version,
                        "generatedAtUtc": digest.generated_at_utc,
                        "window": digest.window,
                        "domainFilter": domain_filter,
                        "kpis": digest.kpis,
                        "series": curves,
                        "curves": curves,
                    });
                    let txt = serde_json::to_string_pretty(&payload)
                        .map_err(|e| (-32603, format!("serialize curves error: {e}")))?;
                    Ok(("application/json".to_owned(), txt))
                }
                "maint://telemetry/openmetrics" => {
                    let p = OutPaths::new(out_dir).telemetry_openmetrics_prom();
                    let txt = if p.is_file() {
                        read_mcp_resource_bounded(
                            &p,
                            "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        )
                        .map_err(|e| (-32002, e.to_string()))?
                    } else {
                        let built = build_telemetry_digest_report(
                            out_dir,
                            main_dir,
                            &DigestWindowQuery::default(),
                            None,
                            true,
                        )
                        .map_err(|e| (-32000, e.to_string()))?;
                        render_openmetrics_1_0(&built.digest)
                    };
                    Ok((
                        "application/openmetrics-text; version=1.0.0; charset=utf-8".to_owned(),
                        txt,
                    ))
                }
                "maint://telemetry/otlp-metrics" => {
                    let p = OutPaths::new(out_dir).telemetry_otlp_latest_json();
                    let txt = if p.is_file() {
                        read_mcp_resource_bounded(&p, "application/json")
                            .map_err(|e| (-32002, e.to_string()))?
                    } else {
                        let built = build_telemetry_digest_report(
                            out_dir,
                            main_dir,
                            &DigestWindowQuery::default(),
                            None,
                            true,
                        )
                        .map_err(|e| (-32000, e.to_string()))?;
                        serde_json::to_string_pretty(&build_otlp_metrics_json(&built.digest))
                            .map_err(|e| (-32603, format!("serialize otlp error: {e}")))?
                    };
                    Ok(("application/json".to_owned(), txt))
                }
                "maint://telemetry/schema" => {
                    if !pol.telemetry_digest.schema_discovery_enabled {
                        return Err((
                            -32002,
                            "telemetry schema discovery is disabled in policy".to_owned(),
                        ));
                    }
                    let txt = serde_json::to_string_pretty(&build_telemetry_json_schema_2020_12())
                        .map_err(|e| (-32603, format!("serialize schema error: {e}")))?;
                    Ok(("application/schema+json".to_owned(), txt))
                }
                "maint://telemetry/endpoints" => {
                    let (live_ep, live_pipe) =
                        crate::agent_ops::read_live_telemetry_binding(out_dir);
                    let payload = build_open_bus_discovery_payload(
                        main_dir,
                        out_dir,
                        &pol.telemetry_digest,
                        live_ep.as_deref(),
                        live_pipe.as_deref(),
                    );
                    let txt = serde_json::to_string_pretty(&payload)
                        .map_err(|e| (-32603, format!("serialize endpoints error: {e}")))?;
                    Ok(("application/json".to_owned(), txt))
                }
                "maint://telemetry/asyncapi" => {
                    if !pol.telemetry_digest.schema_discovery_enabled {
                        return Err((
                            -32002,
                            "telemetry schema discovery is disabled in policy".to_owned(),
                        ));
                    }
                    let (live_ep, live_pipe) =
                        crate::agent_ops::read_live_telemetry_binding(out_dir);
                    let eff_host = live_ep.unwrap_or_else(|| {
                        format!(
                            "{}:{}",
                            pol.telemetry_digest.push.resolved_bind_addr(),
                            pol.telemetry_digest.push.sse_port
                        )
                    });
                    let eff_pipe = live_pipe
                        .as_deref()
                        .unwrap_or(maint_core::config::DEFAULT_DIGEST_PIPE_NAME);
                    Ok((
                        "application/yaml".to_owned(),
                        build_telemetry_asyncapi_3_0_with(&eff_host, eff_pipe),
                    ))
                }
                "maint://telemetry/push-stream" => {
                    let p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
                    let txt = if p.is_file() {
                        read_mcp_resource_bounded(&p, "application/x-ndjson")
                            .map_err(|e| (-32002, e.to_string()))?
                    } else {
                        String::new()
                    };
                    Ok(("application/x-ndjson".to_owned(), txt))
                }
                _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
            }
        }
        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}

fn get_mcp_prompt(
    name: &str,
    args: &Value,
    expose_mutations: bool,
) -> std::result::Result<Value, (i64, String)> {
    if !args.is_null() && !args.is_object() {
        return Err((-32602, "prompt `arguments` must be an object".to_owned()));
    }
    match name {
        "maint_routine_checkup" => {
            let scope = match args.get("scope") {
                None | Some(Value::Null) => "Quick",
                Some(Value::String(s))
                    if matches!(
                        s.as_str(),
                        "Quick" | "Full" | "Security" | "Network" | "Context"
                    ) =>
                {
                    s.as_str()
                }
                Some(_) => {
                    return Err((
                        -32602,
                        "prompt argument `scope` must be one of Quick|Full|Security|Network|Context"
                            .to_owned(),
                    ));
                }
            };
            let step3 = if expose_mutations {
                "3. Review findings and build a plan via `maint_plan(target='all', summaryOnly=true)` before asking user approval for `maint_apply_plan`."
            } else {
                "3. Review findings and generate a dry-run plan via `maint_plan(target='all', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Safe host checkup workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("1. Call `maint_audit` with scope=`{scope}`.\n2. Read `maint://analytics/sessions` or call `maint_reports(kind='sessions')` if AI session stores need inspection.\n{step3}")
                    }
                }]
            }))
        }
        "maint_disk_triage" => {
            let body = if expose_mutations {
                "1. Call `maint_reports(kind='gc', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Preview recoverable items safely with `maint_maintain(action='autogc', dryRun=true)`.\n3. Register missing custom project/cache dirs with `maint_zones` (`dryRun=true` preview first) or generate a fingerprinted plan with `maint_plan`."
            } else {
                "1. Call `maint_reports(kind='gc', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Inspect host capabilities and generate a dry-run remediation plan with `maint_plan(target='autogc', summaryOnly=true)` (read-only mode active; mutations are disabled)."
            };
            Ok(json!({
                "description": "Dev Drive & System Drive disk triage workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": body
                    }
                }]
            }))
        }
        _ => Err((-32602, format!("unknown prompt `{name}`"))),
    }
}

#[inline]
fn serialize_tool_result<R: Serialize>(res: R) -> std::result::Result<Value, DispatchErr> {
    serde_json::to_value(res)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
}

fn invoke_typed<A, R>(
    args: &Value,
    exec: fn(A) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: DeserializeOwned + Default,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed)?)
}

fn invoke_typed_ctx<A, R>(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec: fn(A, &Path, &Path) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: DeserializeOwned + Default,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed, main_dir, out_dir)?)
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PathCollisionsArgs {
    max_groups: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct EventLogArgs {
    hours: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DedupArgs {
    path: Option<String>,
    min_kb: Option<u64>,
    algo: Option<String>,
    limit: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NetVerifyArgs {
    setup_dir: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct TzProbeArgs {
    setup_dir: Option<String>,
    deep: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct VerifyProdArgs {
    expect_daemons: Option<bool>,
    expect_network_proxy: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ContextArgs {
    force_refresh: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct TasksStatusArgs {
    target: Option<String>,
    include_elevated: Option<bool>,
    include_digest_task: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct TasksManageArgs {
    action: Option<String>,
    target: Option<String>,
    task: Option<Value>,
    register_elevation: Option<bool>,
    remove_config: Option<bool>,
    include_elevated: Option<bool>,
    include_digest_task: Option<bool>,
    dry_run: Option<bool>,
    approve: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AuditArgs {
    scope: Option<String>,
    no_wsl: Option<bool>,
    include_context: Option<bool>,
    all_zones: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PlanArgs {
    target: Option<String>,
    categories: Option<Vec<String>>,
    reclaim_categories: Option<Vec<String>>,
    include_cold_seal: Option<bool>,
    dedup_root: Option<String>,
    dedup_min_kb: Option<u64>,
    dedup_algo: Option<String>,
    dedup_mode: Option<String>,
    summary_only: Option<bool>,
    max_steps: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PlanPathActionArgs {
    plan_path: Option<String>,
    approve: Option<bool>,
    dry_run: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DryApproveArgs {
    dry_run: Option<bool>,
    approve: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ActionPrecheckArgs {
    action: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct InspectArgs {
    target: Option<String>,
    action: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SetupDirArgs {
    setup_dir: Option<String>,
}

#[cfg(feature = "dev-ops")]
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ChangelogPreviewArgs {
    since: Option<String>,
    to: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ReleasesArgs {
    action: Option<String>,
    version: Option<String>,
}

fn exec_path_collisions(a: PathCollisionsArgs) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(maint_win32::sys_info::scan_path_executable_collisions(
        a.max_groups.unwrap_or(20),
    ))
}

fn exec_eventlog(a: EventLogArgs) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(maint_win32::sys_info::query_recent_system_events(
        a.hours.unwrap_or(168),
        20,
    ))
}

fn exec_dedup(
    a: DedupArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let raw_path = a
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing path".to_owned()))?;
    let pol = cached_policy_or_default(main_dir);
    let mut val = serialize_tool_result(maint_analytics::dedup::run_dedup(
        &pol,
        &maint_analytics::dedup::DedupOpts {
            root: PathBuf::from(raw_path),
            min_kb: a.min_kb.unwrap_or(64),
            refs_clone: false,
            dry_run: true,
            ignore_hw_guard: false,
            cache_dir: Some(out_dir.join("state")),
            algo: maint_analytics::dedup::DedupAlgo::from_str_opt(a.algo.as_deref()),
            ..Default::default()
        },
    )?)?;
    let limit = a.limit.unwrap_or(100);
    if let Some(obj) = val.as_object_mut() {
        let total_groups = obj
            .get("groups")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        obj.insert("totalGroups".to_owned(), json!(total_groups));
        if limit > 0 && total_groups > limit {
            if let Some(arr) = obj.get_mut("groups").and_then(Value::as_array_mut) {
                arr.truncate(limit);
            }
            obj.insert("groupsTruncated".to_owned(), json!(true));
        }
    }
    Ok(val)
}

fn exec_context(
    a: ContextArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let built = invoke_context_audit(
        &home,
        out_dir,
        main_dir,
        &pol,
        a.force_refresh.unwrap_or(false),
        "mcp",
    )?;
    serde_json::from_str::<Value>(&built.agent_summary_json)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
}

fn exec_net_verify(
    a: NetVerifyArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy);
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), pol.as_deref());
    serialize_tool_result(verify_ports_contract(&sdir)?)
}

fn exec_tz_probe(
    a: TzProbeArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = cached_policy_or_default(main_dir);
    let sdir = resolve_setup_dir(a.setup_dir.map(PathBuf::from), Some(&pol));
    let baseline_p = out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE);
    let baseline = maint_win32::read_env_tz_baseline(&baseline_p);
    let expected_exit_iana = baseline
        .as_ref()
        .filter(|b| b.override_active)
        .and_then(|b| b.managed_exit_iana.as_deref());
    let wsl_file = sdir.join("archive").join("current-tz.iana");
    let ports_cfg_opt =
        maint_core::cached_ports_config(&sdir.join(maint_core::config::catalog::FILE_PORTS_JSON))
            .ok();
    let runtime =
        maint_win32::discover_active_proxy_runtime(&pol.network_profile, ports_cfg_opt.as_deref());
    let probe = maint_win32::probe_toolchain_timezone_with_runtimes(
        expected_exit_iana,
        Some(&baseline_p),
        Some(&wsl_file),
        a.deep,
    );
    Ok(json!({
        "ok": !probe.conflict_detected,
        "activeProxyRuntime": runtime,
        "toolchainTzProbe": probe,
        "baselineActive": baseline.as_ref().is_some_and(|b| b.override_active),
    }))
}

fn exec_tasks_status(
    a: TasksStatusArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = cached_policy_or_default(main_dir);
    serialize_tool_result(run_tasks_status_filtered(
        main_dir,
        &pol,
        a.include_elevated.unwrap_or(true),
        a.include_digest_task.unwrap_or(false),
        a.target.as_deref(),
    )?)
}

fn handle_maint_tasks(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let a: TasksManageArgs = parse_typed_args(args)?;
    let action = a.action.as_deref().unwrap_or("status");
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| cached_policy_or_default(main_dir));
    let dry_run = a.dry_run.unwrap_or(default_dry_run);
    let approve = a.approve.unwrap_or(false);
    let eff_dry = dry_run || !approve;
    let inc_elev = a.include_elevated.unwrap_or(false);
    let inc_digest = a.include_digest_task.unwrap_or(false);

    match action {
        "status" => serialize_tool_result(run_tasks_status_filtered(
            main_dir,
            &pol,
            true,
            inc_digest,
            a.target.as_deref(),
        )?),
        "register" => {
            let tv = a.task.as_ref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `task` object for register".to_owned())
            })?;
            let spec: maint_core::config::ScheduledTaskTemplateSpec =
                serde_json::from_value(tv.clone()).map_err(MaintError::from)?;
            serialize_tool_result(run_task_register(
                main_dir,
                &pol,
                spec,
                a.register_elevation.unwrap_or(false),
                eff_dry,
            )?)
        }
        "unregister" => {
            let target = a.target.as_deref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, "missing `target` for unregister".to_owned())
            })?;
            serialize_tool_result(run_task_unregister(
                main_dir,
                &pol,
                target,
                a.remove_config.unwrap_or(true),
                eff_dry,
            )?)
        }
        "run" | "stop" | "enable" | "disable" => {
            let target = a.target.as_deref().ok_or_else(|| {
                DispatchErr::Protocol(-32602, format!("missing `target` for `{action}`"))
            })?;
            let op = match action {
                "run" => TaskControlOp::Run,
                "stop" => TaskControlOp::Stop,
                "enable" => TaskControlOp::Enable,
                _ => TaskControlOp::Disable,
            };
            serialize_tool_result(run_task_control(main_dir, &pol, target, op, eff_dry)?)
        }
        "install_all" => serialize_tool_result(run_tasks_install_with_opts(
            main_dir, &pol, inc_elev, inc_digest, eff_dry,
        )?),
        "uninstall_all" => serialize_tool_result(run_tasks_uninstall_with_opts(
            main_dir, &pol, inc_elev, inc_digest, eff_dry,
        )?),
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_tasks action `{other}`"),
        )),
    }
}

fn exec_verify_prod(
    a: VerifyProdArgs,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    serialize_tool_result(run_verify_prod(&VerifyProdOpts {
        main_dir: main_dir.to_path_buf(),
        out_dir_override: Some(out_dir.to_path_buf()),
        expect_daemons: a.expect_daemons.unwrap_or(false),
        expect_network_proxy: a.expect_network_proxy.unwrap_or(false),
        allow_legacy_shims: false,
    })?)
}

fn read_mcp_resource_bounded(path: &Path, mime: &str) -> maint_core::error::Result<String> {
    const MAX_MCP_RESOURCE_BYTES: usize = 2 * 1024 * 1024;
    let txt = read_utf8_no_bom(path)?;
    if txt.len() <= MAX_MCP_RESOURCE_BYTES {
        return Ok(txt);
    }
    if mime == "application/json" || mime == "application/schema+json" {
        return Err(MaintError::InvalidConfig(format!(
            "JSON resource `{}` exceeds 2 MiB MCP guard ({} bytes); query via `maint_reports` with section/limit filters instead",
            path.display(),
            txt.len()
        )));
    }
    let mut cut = MAX_MCP_RESOURCE_BYTES;
    while cut > 0 && !txt.is_char_boundary(cut) {
        cut -= 1;
    }
    if mime == "application/x-ndjson" {
        let slice = &txt[..cut];
        let last_nl = slice.rfind('\n').unwrap_or(0);
        return Ok(slice[..last_nl].to_owned());
    }
    Ok(format!(
        "{}\n\n[... truncated at {} bytes by MCP resource guard; inspect full file at {}]",
        &txt[..cut],
        cut,
        path.display()
    ))
}

fn is_known_resource_uri(uri: &str, ctx: &McpExposureContext) -> bool {
    if let Some(tid) = uri.strip_prefix("maint://config/target/") {
        return ConfigTargetKind::parse(tid).is_ok();
    }
    if uri == "maint://reports/logs"
        || uri.starts_with("maint://reports/logs?")
        || uri == "maint://reports/memcache"
        || uri.starts_with("maint://reports/memcache?")
        || uri == "maint://reports/audit-history"
        || uri.starts_with("maint://reports/audit-history?")
    {
        return true;
    }
    #[cfg(feature = "telemetry-digest")]
    if uri.starts_with("maint://telemetry/digest?")
        || uri.starts_with("maint://telemetry/series?")
        || uri.starts_with("maint://telemetry/curves?")
    {
        return ctx.telemetry_enabled;
    }
    resource_defs(ctx).as_array().is_some_and(|arr| {
        arr.iter()
            .any(|r| r.get("uri").and_then(Value::as_str) == Some(uri))
    })
}

fn is_tool_exposed(name: &str, ctx: &McpExposureContext) -> bool {
    match name {
        "maint_audit" | "maint_reports" | "maint_plan" => true,
        "maint_maintain" | "maint_zones" | "maint_apply_plan" | "maint_rollback_plan" => {
            ctx.expose_mutations
        }
        "maint_net_config" | "maint_daemon_reload" | "maint_tasks" => {
            ctx.profile != McpExposureProfile::Core && ctx.expose_mutations
        }
        "maint_inspect" | "maint_config" => ctx.profile != McpExposureProfile::Core,
        "maint_extensions" => {
            if ctx.profile == McpExposureProfile::Core || ctx.extensions_exposure == "off" {
                return false;
            }
            if ctx.extensions_exposure == "full_only" && ctx.profile != McpExposureProfile::Full {
                return false;
            }
            ctx.expose_mutations || ctx.should_expose_extensions()
        }
        "maint_capabilities"
        | "maint_daemon_status"
        | "maint_dedup"
        | "maint_context"
        | "maint_tasks_status"
        | "maint_path_collisions"
        | "maint_eventlog"
        | "maint_docs_verify"
        | "maint_token_ledger" => ctx.profile == McpExposureProfile::Full,
        "maint_net_verify" | "maint_doh_status" => {
            ctx.profile == McpExposureProfile::Full && ctx.proxy_configured
        }
        "maint_verify_prod" | "maint_releases" => {
            ctx.profile == McpExposureProfile::Full && ctx.prod_initialized
        }
        #[cfg(feature = "dev-ops")]
        "maint_changelog_preview" => ctx.profile == McpExposureProfile::Full && ctx.repo_present,
        _ => false,
    }
}

fn dispatch_tool_call(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
) -> std::result::Result<Value, DispatchErr> {
    if !is_tool_exposed(name, ctx) {
        return Err(DispatchErr::Protocol(
            -32601,
            format!("tool `{name}` is not exposed in active MCP profile/policy"),
        ));
    }
    dispatch_tool_call_inner(name, args, main_dir, out_dir, ctx)
}

fn dispatch_tool_call_inner(
    name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: &McpExposureContext,
) -> std::result::Result<Value, DispatchErr> {
    match name {
        "maint_capabilities" => Ok(build_capabilities_payload(main_dir, out_dir)),
        "maint_daemon_status" => Ok(build_daemon_status_payload(main_dir, out_dir)),
        "maint_audit" => {
            let a: AuditArgs = parse_typed_args(args)?;
            let scope_raw = a.scope.as_deref().unwrap_or("Quick");
            let scope = match scope_raw {
                "Quick" => AuditScope::Quick,
                "Full" => AuditScope::Full,
                "Security" => AuditScope::Security,
                "Network" => AuditScope::Network,
                "Context" => AuditScope::Context,
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_audit scope `{other}`"),
                    ));
                }
            };
            let res = run_audit(&AuditOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                scope,
                no_wsl: a.no_wsl.unwrap_or(true),
                quiet: true,
                agent_summary: true,
                include_context: a.include_context.unwrap_or(false),
                all_zones: a.all_zones.unwrap_or(false),
            })?;
            serde_json::from_str::<Value>(&res.agent_summary_json)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "maint_plan" => {
            let a: PlanArgs = parse_typed_args(args)?;
            let tgt_raw = a.target.as_deref().unwrap_or("clean");
            let tgt = match tgt_raw {
                "clean" => PlanTarget::Clean,
                "autogc" => PlanTarget::Autogc,
                "dedup" => PlanTarget::Dedup,
                "sessions" => PlanTarget::Sessions,
                "all" => PlanTarget::All,
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_plan target `{other}`"),
                    ));
                }
            };
            let cats = a.categories.unwrap_or_default();
            let reclaim_cats = a.reclaim_categories.unwrap_or_default();
            let dedup_root_buf = a
                .dedup_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| PathBuf::from(expand_env_vars(s)));
            let summary_only = a.summary_only.unwrap_or(ctx.summary_only_plans);
            let max_steps = a.max_steps.unwrap_or(25) as usize;
            let plan = build_plan_from_scan_opts(&PlanBuildOpts {
                main_dir,
                out_dir,
                target: tgt,
                categories: &cats,
                max_temp_days: 7,
                include_cold_seal: a.include_cold_seal,
                reclaim_categories: &reclaim_cats,
                dedup_root: dedup_root_buf.as_deref(),
                dedup_min_kb: a.dedup_min_kb,
                dedup_algo: a.dedup_algo.as_deref(),
                dedup_mode: a.dedup_mode.as_deref(),
            })?;
            let saved = OutPaths::new(out_dir)
                .plans_dir()
                .join(format!("{}.json", plan.plan_id));
            let text = serde_json::to_string_pretty(&plan)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))?;
            write_atomic_utf8(&saved, &format!("{text}\n"))?;
            let est_mb: f64 = plan.steps.iter().map(|s| s.estimated_mb).sum();
            if summary_only {
                Ok(json!({
                    "ok": true,
                    "planPath": saved.display().to_string(),
                    "planId": plan.plan_id,
                    "expiresAtUtc": plan.expires_at_utc,
                    "stepCount": plan.steps.len(),
                    "estimatedMb": (est_mb * 100.0).round() / 100.0,
                    "previewSteps": plan.steps.iter().take(max_steps).collect::<Vec<_>>(),
                }))
            } else {
                Ok(json!({ "ok": true, "planPath": saved.display().to_string(), "plan": plan }))
            }
        }
        "maint_apply_plan" => {
            let a: PlanPathActionArgs = parse_typed_args(args)?;
            let plan_path = a
                .plan_path
                .as_deref()
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let approve = a.approve.unwrap_or(false);
            let dry_run = a.dry_run.unwrap_or(!approve || ctx.default_dry_run);
            Ok(apply_plan_file(
                Path::new(plan_path),
                out_dir,
                dry_run,
                approve,
            )?)
        }
        "maint_rollback_plan" => {
            let a: PlanPathActionArgs = parse_typed_args(args)?;
            let plan_path = a
                .plan_path
                .as_deref()
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let dry_run = a.dry_run.unwrap_or(false);
            Ok(rollback_plan_file(Path::new(plan_path), out_dir, dry_run)?)
        }
        "maint_daemon_reload" => {
            let a: DryApproveArgs = parse_typed_args(args)?;
            let dry_run = a.dry_run.unwrap_or(ctx.default_dry_run);
            let approve = a.approve.unwrap_or(false);
            if dry_run || !approve {
                return Ok(json!({
                    "ok": true,
                    "dryRun": true,
                    "status": "REQUIRES_APPROVE_AND_NO_DRYRUN",
                    "daemons": build_daemon_status_payload(main_dir, out_dir),
                }));
            }
            let val = trigger_daemon_reload_and_verify(main_dir, out_dir)?;
            Ok(val)
        }
        "maint_reports" => handle_maint_reports(args, main_dir, out_dir, ctx),
        "maint_maintain" => handle_maint_maintain(args, main_dir, out_dir, ctx.default_dry_run),
        "maint_zones" => handle_maint_zones(args, main_dir, ctx.default_dry_run),
        "maint_extensions" => {
            let a: ActionPrecheckArgs = parse_typed_args(args)?;
            let act = a.action.as_deref().unwrap_or("list");
            if !ctx.expose_mutations
                && !matches!(
                    act,
                    "list"
                        | "show"
                        | "discover_optional"
                        | "probe_custom_markers"
                        | "list_companions"
                        | "get_session_lifecycle"
                        | "list_session_presets"
                        | "preview_session_lifecycle"
                        | "get_subagent_gc"
                        | "preview_subagent_gc"
                )
            {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_extensions` actions are disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            handle_maint_extensions(args, main_dir, out_dir, ctx.default_dry_run)
        }
        "maint_config" => {
            let a: ActionPrecheckArgs = parse_typed_args(args)?;
            let act = a.action.as_deref().unwrap_or("inventory");
            if !ctx.expose_mutations && matches!(act, "set" | "patch" | "reset_overlay") {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_config` actions are disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            handle_maint_config(args, main_dir, ctx.default_dry_run)
        }
        "maint_net_config" => handle_maint_net_config(args, main_dir, out_dir, ctx.default_dry_run),
        "maint_inspect" => {
            let a: InspectArgs = parse_typed_args(args)?;
            let target = a
                .target
                .as_deref()
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing target".to_owned()))?;
            if !dynamic_inspect_targets(ctx).contains(&target) {
                return Err(DispatchErr::Protocol(
                    -32602,
                    format!("inspect target `{target}` is unavailable in current host context"),
                ));
            }
            if target == "extensions" {
                let act_raw = a.action.as_deref().unwrap_or("list");
                let act = match act_raw {
                    "discover_optional" | "list" | "show" => act_raw,
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown maint_inspect(extensions) action `{other}`"),
                        ));
                    }
                };
                return handle_maint_extensions(&json!({ "action": act }), main_dir, out_dir, true);
            }
            let mapped = match target {
                "capabilities" => "maint_capabilities",
                "daemons" => "maint_daemon_status",
                "tasks" => "maint_tasks_status",
                "context" => "maint_context",
                "dedup" => "maint_dedup",
                "path_collisions" => "maint_path_collisions",
                "eventlog" => "maint_eventlog",
                "docs_verify" => "maint_docs_verify",
                "token_ledger" => "maint_token_ledger",
                "net" => "maint_net_verify",
                "doh_status" => "maint_doh_status",
                "tz_probe" => return invoke_typed_ctx(args, main_dir, out_dir, exec_tz_probe),
                "verify_prod" => "maint_verify_prod",
                "releases" => "maint_releases",
                #[cfg(feature = "dev-ops")]
                "changelog" => "maint_changelog_preview",
                _ => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_inspect target `{target}`"),
                    ))
                }
            };
            dispatch_tool_call_inner(mapped, args, main_dir, out_dir, ctx)
        }
        "maint_docs_verify" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let pol = cached_policy_or_default(main_dir);
            let sdir = resolve_setup_dir(setup_dir, Some(&pol));
            let rep = verify_docs_contract(&sdir, Some(main_dir))?;
            let mut val = serialize_tool_result(rep)?;
            if let Some(obj) = val.as_object_mut() {
                let failed = obj.get("failedCount").and_then(Value::as_u64).unwrap_or(0);
                obj.entry("ok".to_owned())
                    .or_insert_with(|| json!(failed == 0));
            }
            Ok(val)
        }
        "maint_token_ledger" => {
            let db_p = usage_ledger_db_path(out_dir);
            if !db_p.is_file() {
                return Ok(json!({
                    "ok": true,
                    "exists": false,
                    "ledgerPath": db_p.display().to_string(),
                }));
            }
            let con = open_ledger(&db_p)?;
            let built = build_token_analytics(
                &con,
                out_dir,
                IngestStats {
                    total_csv_rows: 0,
                    inserted_rows: 0,
                    window: None,
                },
                None,
            )?;
            Ok(json!({
                "ok": true,
                "exists": true,
                "ledgerPath": db_p.display().to_string(),
                "report": built.report,
            }))
        }
        "maint_doh_status" => {
            let a: SetupDirArgs = parse_typed_args(args)?;
            let setup_dir = a.setup_dir.map(PathBuf::from);
            let pol = cached_policy_or_default(main_dir);
            let sdir = resolve_setup_dir(setup_dir, Some(&pol));
            let health_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_HEALTH);
            let st: Value = std::fs::read_to_string(&health_p)
                .ok()
                .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
                .unwrap_or_else(|| json!({}));
            Ok(json!({
                "ok": true,
                "supervisorAlive": NamedMutex::is_existing(pol.network_profile.resolved_supervisor_mutex()),
                "dnsHealth": st,
            }))
        }
        "maint_path_collisions" => invoke_typed(args, exec_path_collisions),
        "maint_eventlog" => invoke_typed(args, exec_eventlog),
        "maint_dedup" => invoke_typed_ctx(args, main_dir, out_dir, exec_dedup),
        #[cfg(feature = "dev-ops")]
        "maint_changelog_preview" => {
            let a: ChangelogPreviewArgs = parse_typed_args(args)?;
            let root = crate::ops_deploy::resolve_repo_root()?;
            let to = a.to.as_deref().unwrap_or("HEAD");
            serialize_tool_result(crate::ops_changelog::run_changelog_preview(
                &root,
                a.since.as_deref(),
                to,
            )?)
        }
        "maint_context" => invoke_typed_ctx(args, main_dir, out_dir, exec_context),
        "maint_net_verify" => invoke_typed_ctx(args, main_dir, out_dir, exec_net_verify),
        "maint_tasks_status" => invoke_typed_ctx(args, main_dir, out_dir, exec_tasks_status),
        "maint_tasks" => handle_maint_tasks(args, main_dir, ctx.default_dry_run),
        "maint_verify_prod" => invoke_typed_ctx(args, main_dir, out_dir, exec_verify_prod),
        "maint_releases" => {
            let a: ReleasesArgs = parse_typed_args(args)?;
            let act = a.action.as_deref().unwrap_or("list");
            match act {
                "list" => Ok(crate::ops_deploy::run_releases_list(main_dir, out_dir)?),
                "show" => Ok(crate::ops_deploy::run_releases_show(
                    main_dir,
                    a.version.as_deref(),
                )?),
                other => Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown maint_releases action `{other}`"),
                )),
            }
        }
        _ => Err(DispatchErr::Protocol(
            -32601,
            format!("unknown tool `{name}`"),
        )),
    }
}

/// Handle a single decoded JSON-RPC 2.0 request/notification value. Returns `None` for notifications.
pub(crate) fn handle_jsonrpc_value_with_profile(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(rpc_err(Value::Null, -32600, "invalid JSON-RPC request"));
    };
    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    if !has_id {
        return None;
    }
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_err(
            id,
            -32600,
            "invalid JSON-RPC version (expected 2.0)",
        ));
    }
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "ping" {
        return Some(rpc_ok(id, json!({})));
    }

    struct CachedSurface {
        main_dir: PathBuf,
        profile_override: Option<McpExposureProfile>,
        ctx: McpExposureContext,
        tools: Value,
        resources: Value,
    }
    static SURFACE_CACHE: OnceLock<Mutex<Vec<CachedSurface>>> = OnceLock::new();

    let ctx = compute_exposure_context(main_dir, profile_override);

    let cached_defs = |need_tools: bool| -> Value {
        let cell = SURFACE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cell.lock() {
            if let Some(hit) = guard.iter().find(|c| {
                c.main_dir == main_dir && c.profile_override == profile_override && c.ctx == ctx
            }) {
                return if need_tools {
                    hit.tools.clone()
                } else {
                    hit.resources.clone()
                };
            }
            let tools = tool_defs(&ctx);
            let resources = resource_defs(&ctx);
            let out = if need_tools {
                tools.clone()
            } else {
                resources.clone()
            };
            guard.retain(|c| !(c.main_dir == main_dir && c.profile_override == profile_override));
            if guard.len() >= 8 {
                guard.remove(0);
            }
            guard.push(CachedSurface {
                main_dir: main_dir.to_path_buf(),
                profile_override,
                ctx: ctx.clone(),
                tools,
                resources,
            });
            return out;
        }
        if need_tools {
            tool_defs(&ctx)
        } else {
            resource_defs(&ctx)
        }
    };

    let resp = match method {
        "initialize" => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let negotiated = SUPPORTED_MCP_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&v| v == requested)
                .unwrap_or(SUPPORTED_MCP_PROTOCOL_VERSIONS[0]);
            rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": true },
                        "resources": { "subscribe": true, "listChanged": true },
                        "prompts": { "listChanged": false },
                        "logging": {}
                    },
                    "serverInfo": {
                        "name": "Maint",
                        "title": "Maint Host Governance Kernel",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Maint exposes host telemetry, audits, remediation planning, and optional safe mutations. All mutating tools default to dryRun=true and require explicit dryRun=false + approve=true to modify host state."
                }),
            )
        }
        "logging/setLevel" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(level) = params.get("level").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.level"));
            };
            if !SUPPORTED_MCP_LOG_LEVELS.contains(&level) {
                return Some(rpc_err(
                    id,
                    -32602,
                    &format!("unsupported logging level `{level}`"),
                ));
            }
            rpc_ok(id, json!({}))
        }
        "tools/list" => rpc_ok(id, json!({ "tools": cached_defs(true) })),
        "resources/list" => rpc_ok(id, json!({ "resources": cached_defs(false) })),
        "resources/templates/list" => rpc_ok(
            id,
            json!({ "resourceTemplates": resource_template_defs(&ctx) }),
        ),
        "resources/read" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            match read_mcp_resource(uri, main_dir, out_dir) {
                Ok((mime, text)) => rpc_ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": mime,
                            "text": text
                        }]
                    }),
                ),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "prompts/list" => rpc_ok(id, json!({ "prompts": prompt_defs() })),
        "resources/subscribe" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            if !is_known_resource_uri(uri, &ctx) {
                return Some(rpc_err(
                    id,
                    -32602,
                    &format!("unknown or unavailable resource URI `{uri}`"),
                ));
            }
            rpc_ok(id, json!({}))
        }
        "resources/unsubscribe" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(_uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            rpc_ok(id, json!({}))
        }
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.name"));
            };
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match get_mcp_prompt(name, args, ctx.expose_mutations) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.name"));
            };
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool_call(name, args, main_dir, out_dir, &ctx) {
                Ok(payload) => {
                    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": payload,
                            "isError": false,
                        }),
                    )
                }
                Err(DispatchErr::Protocol(code, msg)) => rpc_err(id, code, &msg),
                Err(DispatchErr::Tool(ToolRpcErr(env))) => {
                    let text = serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": env,
                            "isError": true,
                        }),
                    )
                }
            }
        }
        "" => rpc_err(id, -32600, "missing JSON-RPC method"),
        _ => rpc_err(id, -32601, &format!("method not found: {method}")),
    };
    Some(resp)
}

#[cfg(test)]
pub(crate) fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    handle_jsonrpc_value_with_profile(req, main_dir, out_dir, None)
}

fn collect_updated_resource_notifications(
    req: &Value,
    resp: Option<&Value>,
    main_dir: &Path,
    out_dir: &Path,
    subscribed_uris: &BTreeSet<String>,
    last_push_seq: &mut u64,
) -> Vec<Value> {
    if subscribed_uris.is_empty() {
        #[cfg(feature = "telemetry-digest")]
        {
            *last_push_seq = read_latest_push_seq(out_dir);
        }
        #[cfg(not(feature = "telemetry-digest"))]
        let _ = (main_dir, out_dir);
        return Vec::new();
    }
    let pol = cached_policy_or_default(main_dir);
    let telemetry_notify_allowed =
        pol.telemetry_digest.enabled && pol.telemetry_digest.push.mcp_subscribe_enabled;
    let mut notify_uris: BTreeSet<String> = BTreeSet::new();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "tools/call" {
        let name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tool_ok = resp.and_then(|r| r.get("result")).is_some()
            && resp
                .and_then(|r| r.pointer("/result/isError"))
                .and_then(Value::as_bool)
                != Some(true);
        let sc = resp.and_then(|r| r.pointer("/result/structuredContent"));
        let persisted = sc
            .and_then(|v| v.get("persisted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mutating_completed = tool_ok
            && (persisted
                || sc.and_then(|v| v.get("dryRun")).and_then(Value::as_bool) == Some(false)
                || sc.and_then(|v| v.get("mode")).and_then(Value::as_str) == Some("distill"));
        if persisted {
            match name {
                "maint_config" => {
                    let tgt = req
                        .pointer("/params/arguments/target")
                        .and_then(Value::as_str)
                        .and_then(|s| ConfigTargetKind::parse(s).ok());
                    if subscribed_uris.contains("maint://config/catalog") {
                        notify_uris.insert("maint://config/catalog".to_owned());
                    }
                    if let Some(t) = tgt {
                        let uri = format!("maint://config/target/{}", t.id());
                        if subscribed_uris.contains(&uri) {
                            notify_uris.insert(uri);
                        }
                        if t == ConfigTargetKind::Policy {
                            for u in [
                                "maint://config/zones",
                                "maint://config/rules",
                                "maint://config/gateway-interop",
                            ] {
                                if subscribed_uris.contains(u) {
                                    notify_uris.insert(u.to_owned());
                                }
                            }
                        }
                    }
                    if subscribed_uris.contains("maint://config/extensions") {
                        notify_uris.insert("maint://config/extensions".to_owned());
                    }
                }
                "maint_extensions" => {
                    for u in [
                        "maint://config/extensions",
                        "maint://config/target/policy",
                        "maint://analytics/session-lifecycle",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                "maint_zones" => {
                    for u in [
                        "maint://config/zones",
                        "maint://config/rules",
                        "maint://config/target/policy",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                "maint_net_config" => {
                    for u in [
                        "maint://config/target/ports",
                        "maint://config/target/dns_doh",
                        "maint://config/target/policy",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        if tool_ok && name == "maint_audit" {
            for u in [
                "maint://reports/audit-latest",
                "maint://reports/audit-history",
                "maint://reports/memcache",
                "maint://reports/gc-trend",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if tool_ok && name == "maint_daemon_reload" {
            for u in ["maint://runtime/daemons", "maint://telemetry/endpoints"] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if mutating_completed
            && matches!(
                name,
                "maint_maintain" | "maint_apply_plan" | "maint_rollback_plan"
            )
        {
            for u in subscribed_uris {
                if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                    notify_uris.insert(u.clone());
                }
            }
        } else if tool_ok && name == "maint_reports" {
            let kind = req
                .pointer("/params/arguments/kind")
                .and_then(Value::as_str)
                .unwrap_or("");
            if kind == "digest"
                && telemetry_notify_allowed
                && req
                    .pointer("/params/arguments/refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                for u in [
                    "maint://telemetry/snapshot",
                    "maint://telemetry/digest",
                    "maint://telemetry/series",
                    "maint://telemetry/curves",
                    "maint://telemetry/openmetrics",
                    "maint://telemetry/otlp-metrics",
                ] {
                    if subscribed_uris.contains(u) {
                        notify_uris.insert(u.to_owned());
                    }
                }
            } else if persisted {
                for u in subscribed_uris {
                    if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(feature = "telemetry-digest")]
    {
        let cur_seq = read_latest_push_seq(out_dir);
        if cur_seq > *last_push_seq {
            *last_push_seq = cur_seq;
            if telemetry_notify_allowed {
                for u in subscribed_uris {
                    if u.starts_with("maint://telemetry/") {
                        notify_uris.insert(u.clone());
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, last_push_seq, telemetry_notify_allowed);
    }
    notify_uris
        .into_iter()
        .map(|uri| {
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": { "uri": uri }
            })
        })
        .collect()
}

pub(crate) fn process_mcp_request_with_subscriptions(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    subscribed_uris: &mut BTreeSet<String>,
    last_push_seq: &mut u64,
) -> (Option<Value>, Vec<Value>) {
    let resp = handle_jsonrpc_value_with_profile(req, main_dir, out_dir, profile_override);
    let rpc_succeeded = resp.as_ref().is_some_and(|r| r.get("result").is_some());
    if rpc_succeeded {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "resources/subscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                subscribed_uris.insert(uri.to_owned());
            }
        } else if method == "resources/unsubscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                subscribed_uris.remove(uri);
            }
        }
    }
    let notifs = collect_updated_resource_notifications(
        req,
        resp.as_ref(),
        main_dir,
        out_dir,
        subscribed_uris,
        last_push_seq,
    );
    (resp, notifs)
}

/// Cold-start synchronous stdio JSON-RPC 2.0 MCP loop exiting cleanly on EOF.
pub(crate) fn run_mcp_serve(
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> anyhow::Result<i32> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut last_ctx = compute_exposure_context(main_dir, profile_override);
    let mut subscribed_uris: BTreeSet<String> = BTreeSet::new();
    #[cfg(feature = "telemetry-digest")]
    let mut last_push_seq = read_latest_push_seq(out_dir);
    #[cfg(not(feature = "telemetry-digest"))]
    let mut last_push_seq = 0_u64;
    for line in stdin.lock().lines() {
        let ln = line?;
        let trimmed = ln.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (resp, resource_notifs) = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => process_mcp_request_with_subscriptions(
                &req,
                main_dir,
                out_dir,
                profile_override,
                &mut subscribed_uris,
                &mut last_push_seq,
            ),
            Err(e) => (
                Some(rpc_err(Value::Null, -32700, &format!("parse error: {e}"))),
                Vec::new(),
            ),
        };
        if let Some(val) = resp {
            writeln!(out, "{}", serde_json::to_string(&val)?)?;
            let cur_ctx = compute_exposure_context(main_dir, profile_override);
            if cur_ctx != last_ctx {
                let resources_changed =
                    cur_ctx.resource_visibility_key() != last_ctx.resource_visibility_key();
                last_ctx = cur_ctx;
                let tool_notif = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                });
                writeln!(out, "{}", serde_json::to_string(&tool_notif)?)?;
                if resources_changed {
                    let res_notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/resources/list_changed"
                    });
                    writeln!(out, "{}", serde_json::to_string(&res_notif)?)?;
                }
            }
            for rn in resource_notifs {
                writeln!(out, "{}", serde_json::to_string(&rn)?)?;
            }
            out.flush()?;
        }
    }
    Ok(0)
}
