use crate::agent_ops::{build_capabilities_payload, build_daemon_status_payload};
use crate::dispatch_admin::resolve_setup_dir;
use crate::ops_config::{
    config_domains, config_get, config_inventory, config_patch_or_set, config_reset_overlay,
    config_schema_summary, resolve_target_and_domain, ConfigTargetKind,
};
use crate::ops_tasks::{
    run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
    TaskControlOp,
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
use maint_analytics::dedup::{run_dedup, DedupExecutionMode, DedupOpts};
use maint_analytics::discovery::resolve_effective_adapters_for_home;
use maint_analytics::discovery::{
    apply_discovered_extensions_to_local_overlay, discover_suggested_extensions, probe_capabilities,
};
use maint_analytics::gc::build_maint_gc_trend_report;
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_analytics::logs::{
    build_log_health_snapshot, format_logs_agent_summary_value, get_maint_log_analytics,
    LogFilterOpts,
};
use maint_analytics::memcache::build_maint_mem_cache_report;
use maint_analytics::plan_engine::{
    apply_plan_file, build_plan_from_scan_opts, rollback_plan_file, run_session_lifecycle_op,
    PlanBuildOpts, PlanTarget, SessionLifecyclePlanOpts,
};
use maint_analytics::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use maint_analytics::session_lifecycle::evaluate_session_lifecycle_due;
use maint_analytics::sessions_pipeline::{
    run_session_lifecycle_tick, run_unified_pipeline, SessionLifecycleOpts, UnifiedPipelineOpts,
};
#[cfg(feature = "telemetry-digest")]
use maint_analytics::telemetry_digest::{
    build_open_bus_discovery_payload, build_otlp_metrics_json, build_telemetry_asyncapi_3_0_with,
    build_telemetry_digest_report, build_telemetry_json_schema_2020_12, filter_curves_by_domain,
    parse_digest_window_query, read_latest_push_seq, render_openmetrics_1_0, DigestWindowQuery,
};
use maint_core::config::{
    expand_env_vars, local_overlay_path, AgentAdapterSpec, AutoGcCfg, CustomCommandMeasureSpec,
    CustomProjectMarkerSpec, DaemonScheduleCfg, HardwareGuardCfg, McpProfileCfg, NetworkProfileCfg,
    OutPaths, Policy, PortsConfig, ScanZoneCfg, SessionGovernanceCfg, TelemetryDigestCfg,
    ThresholdsCfg, WslCleanCfg,
};
use maint_core::error::{MaintError, MaintErrorEnvelope};
use maint_core::rules::{
    validate_zones_rules_and_autogc, AutoGcPathRuleSpec, RecognitionZoneSpec, RegisteredRuleSpec,
    RuleMatcherSpec,
};
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_core::{mcp_ro_annotations as annotations_ro, rpc_err, rpc_ok};
use maint_sessions::sessions_catalog::{
    export_normalized_ir_jsonl, list_cold_archives, open_sessions_catalog_readonly,
    query_recent_subagent_sessions, search_sessions_fts,
};
use maint_sessions::usage_ledger::{
    build_token_analytics, open_ledger_readonly, usage_ledger_db_path, IngestStats,
};
use maint_win32::doh::verify_ports_contract;
use maint_win32::{trigger_daemon_reload_and_verify, NamedMutex};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

mod dispatch;
mod handlers_config;
mod handlers_ops;
mod resources;
mod schemas;
mod schemas_output;
#[cfg(test)]
mod tests;

use dispatch::{dispatch_tool_call, exec_tz_probe, TzProbeArgs};
use handlers_config::{
    handle_maint_config, handle_maint_extensions, handle_maint_net_config, handle_maint_zones,
};
use handlers_ops::{handle_maint_maintain, handle_maint_reports};
use resources::{get_mcp_prompt, is_known_resource_uri, read_mcp_resource};
use schemas::{
    dynamic_inspect_targets, prompt_defs, resource_defs, resource_template_defs, tool_defs,
};

static STARTUP_EXE_SIG: OnceLock<(u64, u128)> = OnceLock::new();

fn current_exe_stat_sig() -> Option<(u64, u128)> {
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(exe).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

pub(super) fn record_startup_exe_sig() {
    let _ = STARTUP_EXE_SIG.get_or_init(|| current_exe_stat_sig().unwrap_or((0, 0)));
}

#[must_use]
pub(super) fn detect_running_binary_stale() -> bool {
    let Some(start) = STARTUP_EXE_SIG.get().copied() else {
        return false;
    };
    if start == (0, 0) {
        return false;
    }
    current_exe_stat_sig().is_some_and(|cur| cur != (0, 0) && cur != start)
}

fn tool_resource_link(name: &str, args: &Value) -> Option<(&'static str, &'static str)> {
    match name {
        "maint_audit" => Some(("maint://reports/audit-latest", "Latest Audit Report")),
        "maint_reports" => match args.get("kind").and_then(Value::as_str) {
            Some("digest") => Some(("maint://telemetry/snapshot", "Telemetry Snapshot V1")),
            Some("gc") => Some(("maint://reports/gc-trend", "GC Trend Report")),
            Some("memcache") => Some(("maint://reports/memcache", "MemCache Report")),
            Some("logs") => Some(("maint://logs/health", "Log Health Snapshot")),
            _ => None,
        },
        "maint_inspect" => match args.get("target").and_then(Value::as_str) {
            Some("capabilities") => Some(("maint://config/capabilities", "Host Capabilities")),
            Some("daemons") => Some(("maint://runtime/daemons", "Dual-IL Daemon State")),
            Some("context") => Some(("maint://config/extensions", "Context Governance")),
            _ => None,
        },
        _ => None,
    }
}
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

static MCP_SESSION_LOG_RANK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);

fn mcp_log_level_rank(raw: &str) -> u8 {
    match raw {
        "debug" => maint_core::logging::LogLevel::Debug.rank(),
        "warning" => maint_core::logging::LogLevel::Warn.rank(),
        "error" => maint_core::logging::LogLevel::Error.rank(),
        "critical" | "alert" | "emergency" => maint_core::logging::LogLevel::Fatal.rank(),
        // Matches "info", "notice", and any unrecognized syslog severity.
        _ => maint_core::logging::LogLevel::Info.rank(),
    }
}

fn cached_policy_or_default(main_dir: &Path) -> std::sync::Arc<Policy> {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()))
}

fn compute_exposure_context(
    main_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> McpExposureContext {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let net = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::NetworkConfig::default()));
    let obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::LoggingPolicy::default()));
    let profile = profile_override
        .unwrap_or_else(|| McpExposureProfile::from_str_opt(Some(&pol.mcp.profile)));
    let proxy_configured = net.profile.enabled && net.is_ports_configured();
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
        || pol.inference_governance.enabled == Some(true);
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
        telemetry_enabled: obs.telemetry_digest.enabled,
        schema_discovery_enabled: obs.telemetry_digest.schema_discovery_enabled,
    }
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
    let raw = if let Some(me) = err.downcast_ref::<MaintError>() {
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
    };
    maint_core::redact_error_envelope(raw)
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
        tools: Option<Value>,
        resources: Option<Value>,
    }
    static SURFACE_CACHE: OnceLock<Mutex<Vec<CachedSurface>>> = OnceLock::new();

    let lazy_ctx = std::cell::OnceCell::new();
    let get_ctx = || lazy_ctx.get_or_init(|| compute_exposure_context(main_dir, profile_override));

    let cached_defs = |need_tools: bool| -> Value {
        let ctx = get_ctx();
        let cell = SURFACE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cell.lock() {
            if let Some(hit) = guard.iter_mut().find(|c| {
                c.main_dir == main_dir && c.profile_override == profile_override && &c.ctx == ctx
            }) {
                let slot = if need_tools {
                    &mut hit.tools
                } else {
                    &mut hit.resources
                };
                if let Some(existing) = slot {
                    return existing.clone();
                }
                let built = if need_tools {
                    tool_defs(ctx)
                } else {
                    resource_defs(ctx)
                };
                *slot = Some(built.clone());
                return built;
            }
            let built = if need_tools {
                tool_defs(ctx)
            } else {
                resource_defs(ctx)
            };
            guard.retain(|c| !(c.main_dir == main_dir && c.profile_override == profile_override));
            if guard.len() >= 8 {
                guard.remove(0);
            }
            guard.push(CachedSurface {
                main_dir: main_dir.to_path_buf(),
                profile_override,
                ctx: ctx.clone(),
                tools: if need_tools {
                    Some(built.clone())
                } else {
                    None
                },
                resources: if need_tools {
                    None
                } else {
                    Some(built.clone())
                },
            });
            return built;
        }
        if need_tools {
            tool_defs(ctx)
        } else {
            resource_defs(ctx)
        }
    };

    let resp = match method {
        "initialize" => {
            record_startup_exe_sig();
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let negotiated = SUPPORTED_MCP_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&v| v == requested)
                .unwrap_or(SUPPORTED_MCP_PROTOCOL_VERSIONS[0]);
            let stale = detect_running_binary_stale();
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
                        "_meta": {
                            "binaryStale": stale,
                            "runningVersion": env!("CARGO_PKG_VERSION")
                        }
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
            MCP_SESSION_LOG_RANK.store(
                mcp_log_level_rank(level),
                std::sync::atomic::Ordering::Relaxed,
            );
            rpc_ok(id, json!({}))
        }
        "tools/list" => rpc_ok(id, json!({ "tools": cached_defs(true) })),
        "resources/list" => rpc_ok(id, json!({ "resources": cached_defs(false) })),
        "resources/templates/list" => rpc_ok(
            id,
            json!({ "resourceTemplates": resource_template_defs(get_ctx()) }),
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
            if !is_known_resource_uri(uri, get_ctx()) {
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
            match get_mcp_prompt(name, args, get_ctx().expose_mutations) {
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
            match dispatch_tool_call(name, args, main_dir, out_dir, get_ctx()) {
                Ok(raw_payload) => {
                    let link_info = tool_resource_link(name, args);
                    let (payload, _trunc) = maint_core::bound_mcp_response_payload(
                        raw_payload,
                        maint_core::MAX_MCP_RESPONSE_BYTES,
                        link_info.map(|(u, _)| u),
                    );
                    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
                    let mut content = vec![json!({ "type": "text", "text": text })];
                    if let Some((uri, title)) = link_info {
                        content.push(json!({
                            "type": "resource_link",
                            "uri": uri,
                            "name": title,
                            "mimeType": "application/json",
                            "annotations": {
                                "audience": ["assistant"],
                                "priority": 0.7,
                                "lastModified": maint_core::now_iso_utc()
                            }
                        }));
                    }
                    rpc_ok(
                        id,
                        json!({
                            "content": content,
                            "structuredContent": payload,
                            "isError": false,
                        }),
                    )
                }
                Err(DispatchErr::Protocol(code, msg)) => {
                    rpc_err(id, code, maint_core::redact_text_cow(&msg).as_ref())
                }
                Err(DispatchErr::Tool(ToolRpcErr(env))) => {
                    let clean_env = maint_core::redact_error_envelope(env);
                    let text =
                        serde_json::to_string(&clean_env).unwrap_or_else(|_| "{}".to_owned());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": clean_env,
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
    let obs = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.observability).clone())
        .unwrap_or_default();
    let telemetry_notify_allowed =
        obs.telemetry_digest.enabled && obs.telemetry_digest.push.mcp_subscribe_enabled;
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
                    let tgt = resolve_target_and_domain(
                        req.pointer("/params/arguments/target")
                            .and_then(Value::as_str),
                        req.pointer("/params/arguments/domain")
                            .and_then(Value::as_str),
                        None,
                    )
                    .ok()
                    .map(|(t, _, _)| t);
                    for u in ["maint://config/catalog", "maint://config/domains"] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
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
                        } else if t == ConfigTargetKind::Network
                            && subscribed_uris.contains("maint://runtime/daemons")
                        {
                            notify_uris.insert("maint://runtime/daemons".to_owned());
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
                        "maint://config/domains",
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
                        "maint://config/domains",
                    ] {
                        if subscribed_uris.contains(u) {
                            notify_uris.insert(u.to_owned());
                        }
                    }
                }
                "maint_net_config" => {
                    for u in [
                        "maint://config/target/network",
                        "maint://config/target/policy",
                        "maint://config/domains",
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
                    "maint://telemetry/series",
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
    if !subscribed_uris.is_empty() {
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

/// Read a UTF-8 newline-delimited JSON-RPC frame bounded by `max_bytes`.
/// Returns `Ok(Some(true))` if line fit, `Ok(Some(false))` if line exceeded `max_bytes` (tail drained), or `Ok(None)` on EOF.
fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> io::Result<Option<bool>> {
    buf.clear();
    let mut overflow = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if buf.is_empty() && !overflow {
                None
            } else {
                Some(!overflow)
            });
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=nl];
            if !overflow && buf.len().saturating_add(chunk.len()) <= max_bytes {
                if let Ok(s) = std::str::from_utf8(chunk) {
                    buf.push_str(s);
                } else {
                    buf.push_str(&String::from_utf8_lossy(chunk));
                }
            } else {
                overflow = true;
            }
            reader.consume(nl + 1);
            return Ok(Some(!overflow));
        }
        let n = avail.len();
        if !overflow && buf.len().saturating_add(n) <= max_bytes {
            if let Ok(s) = std::str::from_utf8(avail) {
                buf.push_str(s);
            } else {
                buf.push_str(&String::from_utf8_lossy(avail));
            }
        } else {
            overflow = true;
        }
        reader.consume(n);
    }
}

/// Cold-start synchronous stdio JSON-RPC 2.0 MCP loop exiting cleanly on EOF.
pub(crate) fn run_mcp_serve(
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> anyhow::Result<i32> {
    record_startup_exe_sig();
    let stdin = io::stdin();
    let mut locked_in = io::BufReader::with_capacity(16 * 1024, stdin.lock());
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut last_ctx = compute_exposure_context(main_dir, profile_override);
    let mut subscribed_uris: BTreeSet<String> = BTreeSet::new();
    #[cfg(feature = "telemetry-digest")]
    let mut last_push_seq = read_latest_push_seq(out_dir);
    #[cfg(not(feature = "telemetry-digest"))]
    let mut last_push_seq = 0_u64;
    let mut req_buf = String::new();
    while let Some(within_cap) = read_bounded_stdio_line(
        &mut locked_in,
        &mut req_buf,
        maint_core::MAX_MCP_STDIO_LINE_BYTES,
    )? {
        if !within_cap {
            let err_val = rpc_err(
                Value::Null,
                -32600,
                "JSON-RPC request line exceeds 1 MiB stdio ceiling",
            );
            serde_json::to_writer(&mut out, &err_val)?;
            out.write_all(b"\n")?;
            out.flush()?;
            continue;
        }
        let trimmed = req_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut can_mutate_surface = false;
        let mut progress_tok: Option<Value> = None;
        let mut progress_tool: Option<String> = None;
        let (resp, resource_notifs) = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => {
                let is_call = req.get("method").and_then(Value::as_str) == Some("tools/call");
                can_mutate_surface = is_call;
                if is_call {
                    if let Some(tok) = req.pointer("/params/_meta/progressToken").cloned() {
                        progress_tok = Some(tok.clone());
                        progress_tool = req
                            .pointer("/params/name")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        let start_notif = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": tok,
                                "progress": 0,
                                "total": 1,
                                "message": format!(
                                    "executing {}",
                                    progress_tool.as_deref().unwrap_or("tool")
                                ),
                            }
                        });
                        serde_json::to_writer(&mut out, &start_notif)?;
                        out.write_all(b"\n")?;
                        out.flush()?;
                    }
                }
                process_mcp_request_with_subscriptions(
                    &req,
                    main_dir,
                    out_dir,
                    profile_override,
                    &mut subscribed_uris,
                    &mut last_push_seq,
                )
            }
            Err(e) => (
                Some(rpc_err(Value::Null, -32700, &format!("parse error: {e}"))),
                Vec::new(),
            ),
        };
        if let Some(tok) = progress_tok {
            let done_notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": tok,
                    "progress": 1,
                    "total": 1,
                    "message": format!(
                        "completed {}",
                        progress_tool.as_deref().unwrap_or("tool")
                    ),
                }
            });
            serde_json::to_writer(&mut out, &done_notif)?;
            out.write_all(b"\n")?;
        }
        if let Some(val) = resp {
            serde_json::to_writer(&mut out, &val)?;
            out.write_all(b"\n")?;
            if can_mutate_surface {
                let cur_ctx = compute_exposure_context(main_dir, profile_override);
                if cur_ctx != last_ctx {
                    let resources_changed =
                        cur_ctx.resource_visibility_key() != last_ctx.resource_visibility_key();
                    last_ctx = cur_ctx;
                    let tool_notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed"
                    });
                    serde_json::to_writer(&mut out, &tool_notif)?;
                    out.write_all(b"\n")?;
                    if resources_changed {
                        let res_notif = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/resources/list_changed"
                        });
                        serde_json::to_writer(&mut out, &res_notif)?;
                        out.write_all(b"\n")?;
                    }
                }
            }
            for rn in resource_notifs {
                serde_json::to_writer(&mut out, &rn)?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
        }
    }
    Ok(0)
}
