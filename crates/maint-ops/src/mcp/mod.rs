use crate::agent_ops::{
    build_capabilities_payload, build_daemon_status_payload, resolve_setup_dir,
};
use crate::config::{
    config_domains, config_get, config_inventory, config_patch_or_set, config_reset_overlay,
    config_schema_summary, resolve_target_and_domain, ConfigTargetKind,
};
use crate::tasks::{
    run_task_control, run_task_register_scoped, run_task_unregister_scoped,
    run_tasks_install_with_opts, run_tasks_status_filtered, run_tasks_uninstall_with_opts,
    TaskControlOp,
};
use crate::verify::{run_verify_prod, VerifyProdOpts};
use maint_analytics::audit::docs::verify_docs_contract;
use maint_analytics::audit::{run_audit_with_sink, AuditOpts, AuditScope};
use maint_analytics::autogc::{run_auto_gc_with_sink, AutoGcOpts};
use maint_analytics::clean::{run_clean, CleanOpts};
use maint_analytics::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules,
};
use maint_analytics::context_telemetry::invoke_context_audit;
use maint_analytics::dedup::{run_dedup_with_sink, DedupExecutionMode, DedupOpts};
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
use maint_core::{
    dispatch_mcp_jsonrpc_with_ctx, project_mcp_tools, ExecutionContext, McpBackendEngine,
    McpToolCallErr, McpToolCallResult, McpToolProjection, SUPPORTED_MCP_LOG_LEVELS,
};
use maint_sessions::catalog::{
    export_normalized_ir_jsonl, list_cold_archives, open_sessions_catalog_readonly,
    query_recent_subagent_sessions, search_sessions_fts,
};
use maint_sessions::usage_ledger::{
    build_token_analytics, open_ledger_readonly, usage_ledger_db_path, IngestStats,
};
use maint_win32::trigger_daemon_reload_and_verify;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

mod dispatch;
mod handlers_config;
mod handlers_ops;
mod resources;

use dispatch::dispatch_tool_call;
use handlers_config::{
    handle_config_control_action, handle_maint_extensions, handle_maint_storage_policy,
    handle_net_control_action,
};
use handlers_ops::{handle_maint_reports, handle_remediate_action};
use resources::{get_mcp_prompt, is_known_resource_uri, read_mcp_resource};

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

pub fn record_startup_exe_sig() {
    let _ = STARTUP_EXE_SIG.get_or_init(|| current_exe_stat_sig().unwrap_or((0, 0)));
}

#[must_use]
pub fn detect_running_binary_stale() -> bool {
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
        "maint_observe" => {
            if let Some(t) = args.get("target").and_then(Value::as_str) {
                match t {
                    "capabilities" => Some(("maint://config/capabilities", "Host Capabilities")),
                    "daemons" => Some(("maint://runtime/daemons", "Dual-IL Daemon State")),
                    "context" => Some(("maint://config/extensions", "Context Governance")),
                    _ => None,
                }
            } else {
                Some(("maint://reports/audit-latest", "Latest Audit Report"))
            }
        }
        "maint_telemetry" => match args.get("kind").and_then(Value::as_str) {
            Some("digest") => Some(("maint://telemetry/snapshot", "Telemetry Snapshot V1")),
            Some("gc") => Some(("maint://reports/gc-trend", "GC Trend Report")),
            Some("memcache") => Some(("maint://reports/memcache", "MemCache Report")),
            Some("logs") => Some(("maint://logs/health", "Log Health Snapshot")),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpExposureProfile {
    Core,
    Standard,
    Full,
}

impl McpExposureProfile {
    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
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
pub struct McpExposureContext {
    pub profile: McpExposureProfile,
    pub expose_mutations: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub proxy_configured: bool,
    pub prod_initialized: bool,
    pub manual_present: bool,
    pub extensions_configured: bool,
    pub extensions_exposure: String,
    pub telemetry_enabled: bool,
    pub schema_discovery_enabled: bool,
}

impl McpExposureContext {
    pub(crate) fn should_expose_extensions(&self) -> bool {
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

pub static MCP_SESSION_LOG_RANK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);

#[must_use]
pub fn mcp_log_level_rank(raw: &str) -> u8 {
    match raw {
        "debug" => maint_core::logging::LogLevel::Debug.rank(),
        "warning" => maint_core::logging::LogLevel::Warn.rank(),
        "error" => maint_core::logging::LogLevel::Error.rank(),
        "critical" | "alert" | "emergency" => maint_core::logging::LogLevel::Fatal.rank(),
        _ => maint_core::logging::LogLevel::Info.rank(),
    }
}

pub(crate) fn cached_policy_or_default(main_dir: &Path) -> std::sync::Arc<Policy> {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()))
}

#[must_use]
pub fn compute_exposure_context(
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
        manual_present,
        extensions_configured,
        extensions_exposure,
        telemetry_enabled: obs.telemetry_digest.enabled,
        schema_discovery_enabled: obs.telemetry_digest.schema_discovery_enabled,
    }
}

pub(crate) fn dynamic_inspect_targets(ctx: &McpExposureContext) -> Vec<&'static str> {
    let mut targets = vec![
        "capabilities",
        "daemons",
        "tasks",
        "context",
        "dedup",
        "path_collisions",
        "eventlog",
        "extensions",
        "tz_probe",
        "docs_verify",
        "token_ledger",
        "probe_candidate",
        "autogc_paths",
    ];
    if ctx.proxy_configured {
        targets.push("net");
        targets.push("doh_status");
    }
    if ctx.prod_initialized {
        targets.push("verify_prod");
        targets.push("releases");
    }
    targets
}

fn parse_val(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

fn parse_array(raw: &str) -> Vec<Value> {
    match parse_val(raw) {
        Value::Array(items) => items,
        _ => Vec::new(),
    }
}

pub fn tool_defs(ctx: &McpExposureContext) -> Value {
    let targets = dynamic_inspect_targets(ctx);
    project_mcp_tools(McpToolProjection::Stdio {
        is_core_profile: ctx.profile == McpExposureProfile::Core,
        expose_mutations: ctx.expose_mutations,
        expose_extensions: ctx.should_expose_extensions(),
        default_dry_run: ctx.default_dry_run,
        summary_only_plans: ctx.summary_only_plans,
        inspect_targets: &targets,
    })
}

const BASE_RESOURCES_JSON: &str = r#"[{"uri":"maint://protocol/catalog","name":"protocol_catalog","title":"MCP 6-Cluster Protocol & Tool Governance Matrix","mimeType":"application/json"},{"uri":"maint://config/capabilities","name":"capabilities","title":"Host Capabilities & Tool Cache Paths","mimeType":"application/json"},{"uri":"maint://config/domains","name":"config_domains","title":"8-Domain Configuration Plane & Generations","mimeType":"application/json"},{"uri":"maint://config/catalog","name":"config_catalog","title":"Consolidated 5-Target Configuration Inventory & Hashes","mimeType":"application/json"},{"uri":"maint://config/target/policy","name":"config_policy","title":"Config Target: policy.json (+ policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/network","name":"config_network","title":"Config Target: network.json (+ network.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/logging_policy","name":"config_logging_policy","title":"Config Target: logging-policy.json (+ logging-policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/catalog_overrides","name":"config_catalog_overrides","title":"Config Target: Compiled SSOT + catalog-overrides.local.json","mimeType":"application/json"},{"uri":"maint://config/target/third_party_extensions","name":"config_third_party_extensions","title":"Config Target: third-party-extensions.json (Medium-IL User Scope)","mimeType":"application/json"},{"uri":"maint://config/zones","name":"recognition_zones","title":"Effective Recognition Zones Registry","mimeType":"application/json"},{"uri":"maint://config/rules","name":"cleanup_rules","title":"Effective Probe & Cleanup Rules Registry","mimeType":"application/json"},{"uri":"maint://config/extensions","name":"extensions_registry","title":"Agent Adapters, Optional Components & Custom Measures","mimeType":"application/json"},{"uri":"maint://extensions/topology","name":"extensions_topology","title":"Extension Dependency DAG & Live Lifecycle Topology","mimeType":"application/json"},{"uri":"maint://config/schema","name":"cli_mcp_schema","title":"CLI & MCP Schema Contract","mimeType":"application/json"},{"uri":"maint://runtime/daemons","name":"runtime_daemons","title":"Dual-IL Daemon Live Status & Queue","mimeType":"application/json"},{"uri":"maint://reports/audit-latest","name":"audit_latest","title":"Latest Host Audit Report","mimeType":"application/json"},{"uri":"maint://reports/audit-history","name":"audit_history","title":"Audit History Metrics Time-Series","mimeType":"application/json"},{"uri":"maint://logs/health","name":"logs_health","title":"Logging Storage Budget, Rotation & Self-Telemetry Health","mimeType":"application/json"},{"uri":"maint://reports/autogc-latest","name":"autogc_latest","title":"Latest Auto-GC Report","mimeType":"application/json"},{"uri":"maint://reports/memcache","name":"memcache_report","title":"Memory Cache & Runtime Trend Report","mimeType":"application/json"},{"uri":"maint://reports/gc-trend","name":"gc_trend_report","title":"Auto-GC & Disk Clean Reclaim Trend","mimeType":"application/json"},{"uri":"maint://analytics/sessions","name":"sessions_report","title":"AI Assistant Sessions & Token Analytics","mimeType":"text/markdown"},{"uri":"maint://analytics/session-lifecycle","name":"session_lifecycle","title":"AI Session Opt-In Lifecycle Policy & State","mimeType":"application/json"},{"uri":"maint://analytics/sessions-ir","name":"sessions_ir","title":"Normalized AI Session IR Stream (JSONL)","mimeType":"application/x-ndjson"},{"uri":"maint://config/gateway-interop","name":"gateway_interop","title":"Session Governance & Gateway Interop Profile","mimeType":"application/json"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_RESOURCES_JSON: &str = r#"[{"uri":"maint://telemetry/snapshot","name":"telemetry_snapshot","title":"Headless Telemetry Snapshot V1 (JSON)","mimeType":"application/json"},{"uri":"maint://telemetry/series","name":"telemetry_series","title":"Normalized Quantitative Series V1 (JSON)","mimeType":"application/json"},{"uri":"maint://telemetry/openmetrics","name":"telemetry_openmetrics","title":"CNCF OpenMetrics 1.0 Exposition Text","mimeType":"application/openmetrics-text; version=1.0.0; charset=utf-8"},{"uri":"maint://telemetry/otlp-metrics","name":"telemetry_otlp","title":"OpenTelemetry OTLP/HTTP JSON Metrics V1","mimeType":"application/json"},{"uri":"maint://telemetry/endpoints","name":"telemetry_endpoints","title":"Open Bus HTTP/SSE & Named Pipe Endpoints","mimeType":"application/json"},{"uri":"maint://telemetry/push-stream","name":"telemetry_push_stream","title":"CNCF CloudEvents v1.0 Push Stream (NDJSON)","mimeType":"application/x-ndjson"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_DISCOVERY_RESOURCES_JSON: &str = r#"[{"uri":"maint://telemetry/schema","name":"telemetry_schema","title":"Telemetry JSON Schema Draft 2020-12 Contract","mimeType":"application/schema+json"},{"uri":"maint://telemetry/asyncapi","name":"telemetry_asyncapi","title":"Maint Open Telemetry Bus AsyncAPI 3.0 Spec","mimeType":"application/yaml"}]"#;

pub(crate) fn resource_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static BASE_RES: OnceLock<Vec<Value>> = OnceLock::new();
    #[cfg(feature = "telemetry-digest")]
    static TEL_RES: OnceLock<Vec<Value>> = OnceLock::new();
    #[cfg(feature = "telemetry-digest")]
    static TEL_DISC_RES: OnceLock<Vec<Value>> = OnceLock::new();
    static DEPLOY_RES: OnceLock<Value> = OnceLock::new();
    static MANUAL_RES: OnceLock<Value> = OnceLock::new();

    let mut res = BASE_RES
        .get_or_init(|| parse_array(BASE_RESOURCES_JSON))
        .clone();
    #[cfg(feature = "telemetry-digest")]
    if ctx.telemetry_enabled {
        res.extend(
            TEL_RES
                .get_or_init(|| parse_array(TELEMETRY_RESOURCES_JSON))
                .iter()
                .cloned(),
        );
        if ctx.schema_discovery_enabled {
            res.extend(
                TEL_DISC_RES
                    .get_or_init(|| parse_array(TELEMETRY_DISCOVERY_RESOURCES_JSON))
                    .iter()
                    .cloned(),
            );
        }
    }
    if ctx.prod_initialized {
        res.push(
            DEPLOY_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://releases/deployments","name":"deployments_ledger","title":"Production Deployments Ledger (last 20)","mimeType":"application/json"}"#,
                    )
                })
                .clone(),
        );
    }
    if ctx.manual_present {
        res.push(
            MANUAL_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://manual/guide","name":"host_manual","title":"Host Maintenance Manual Anchor","mimeType":"text/markdown"}"#,
                    )
                })
                .clone(),
        );
    }
    Value::Array(res)
}

const BASE_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://config/target/{target}","name":"config_target","title":"Inspect Maint Config Target","description":"Read effective JSON for one of the 5 consolidated Maint configuration targets (policy, network, logging_policy, catalog_overrides, third_party_extensions).","mimeType":"application/json"},{"uriTemplate":"maint://reports/logs{?hours,domain,level,opId,traceId}","name":"filtered_logs_report","title":"Filtered Maint Log Analytics","description":"Query compact Maint log triage analytics filtered by time window, domain, level, opId, or causal traceId.","mimeType":"application/json"},{"uriTemplate":"maint://reports/memcache{?hours}","name":"windowed_memcache_report","title":"Windowed Memory Cache Trend Report","description":"Query headless Maint memory cache hit-rate and runtime trend analytics for the requested trailing hours.","mimeType":"application/json"}]"#;

#[cfg(feature = "telemetry-digest")]
const TELEMETRY_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://telemetry/snapshot{?window,bucket}","name":"windowed_telemetry_snapshot","title":"Windowed Telemetry Snapshot","description":"Query headless Maint telemetry snapshot over a preset or custom window and bucket granularity.","mimeType":"application/json"},{"uriTemplate":"maint://telemetry/series{?window,bucket,domain}","name":"filtered_telemetry_series","title":"Domain-Filtered Telemetry Quantitative Series","description":"Query normalized quantitative KPI curves optionally filtered by window, bucket granularity, and domain.","mimeType":"application/json"}]"#;

pub(crate) fn resource_template_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static BASE_TMPLS: OnceLock<Vec<Value>> = OnceLock::new();
    #[cfg(feature = "telemetry-digest")]
    static TEL_TMPLS: OnceLock<Vec<Value>> = OnceLock::new();

    #[cfg(feature = "telemetry-digest")]
    let templates = {
        let mut t = BASE_TMPLS
            .get_or_init(|| parse_array(BASE_TEMPLATES_JSON))
            .clone();
        if ctx.telemetry_enabled {
            t.extend(
                TEL_TMPLS
                    .get_or_init(|| parse_array(TELEMETRY_TEMPLATES_JSON))
                    .iter()
                    .cloned(),
            );
        }
        t
    };
    #[cfg(not(feature = "telemetry-digest"))]
    let templates = {
        let _ = ctx;
        BASE_TMPLS
            .get_or_init(|| parse_array(BASE_TEMPLATES_JSON))
            .clone()
    };
    Value::Array(templates)
}

const PROMPTS_JSON: &str = r#"[{"name":"maint_routine_checkup","title":"Routine Host Health Checkup","description":"Guided safe checkup workflow matching the host maintenance manual.","arguments":[{"name":"scope","description":"Audit scope (Quick | Full | Security | Network | Context)","required":false}]},{"name":"maint_disk_triage","title":"Disk & Dev Drive Pressure Triage","description":"Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.","arguments":[]}]"#;

pub(crate) fn prompt_defs() -> Value {
    static PROMPTS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    PROMPTS.get_or_init(|| parse_val(PROMPTS_JSON)).clone()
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
            hint: "Inspect logs via `maint_telemetry(kind='logs')` or verify arguments.".to_owned(),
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
        maint_core::config::parse_json_value(args)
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

pub type CliSchemaFn = dyn Fn(Option<&str>) -> Value + Sync;

/// Mutable session context shared across stdio / contract-test MCP JSON-RPC calls.
pub struct McpRequestSession<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    pub subscribed_uris: &'a mut BTreeSet<String>,
    pub last_push_seq: &'a mut u64,
}

/// Shared MCP server backend used by thin stdio transport in `maint-cli` and contract tests.
pub struct McpControlBackend<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    lazy_ctx: std::cell::OnceCell<McpExposureContext>,
}

impl<'a> McpControlBackend<'a> {
    #[must_use]
    pub fn new(
        main_dir: &'a Path,
        out_dir: &'a Path,
        profile_override: Option<McpExposureProfile>,
        cli_schema_fn: Option<&'a CliSchemaFn>,
    ) -> Self {
        Self {
            main_dir,
            out_dir,
            profile_override,
            cli_schema_fn,
            lazy_ctx: std::cell::OnceCell::new(),
        }
    }

    fn get_ctx(&self) -> &McpExposureContext {
        self.lazy_ctx
            .get_or_init(|| compute_exposure_context(self.main_dir, self.profile_override))
    }

    fn cached_defs(&self, need_tools: bool) -> Value {
        struct CachedSurface {
            main_dir: PathBuf,
            profile_override: Option<McpExposureProfile>,
            ctx: McpExposureContext,
            tools: Option<Value>,
            resources: Option<Value>,
        }
        static SURFACE_CACHE: OnceLock<Mutex<Vec<CachedSurface>>> = OnceLock::new();

        let ctx = self.get_ctx();
        let cell = SURFACE_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cell.lock() {
            if let Some(hit) = guard.iter_mut().find(|c| {
                c.main_dir == self.main_dir
                    && c.profile_override == self.profile_override
                    && &c.ctx == ctx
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
            guard.retain(|c| {
                !(c.main_dir == self.main_dir && c.profile_override == self.profile_override)
            });
            if guard.len() >= 8 {
                guard.remove(0);
            }
            guard.push(CachedSurface {
                main_dir: self.main_dir.to_path_buf(),
                profile_override: self.profile_override,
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
    }
}

impl McpBackendEngine for McpControlBackend<'_> {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value {
        record_startup_exe_sig();
        let stale = detect_running_binary_stale();
        json!({
            "protocolVersion": negotiated_version,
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
        })
    }

    fn set_log_level(&mut self, level: &str) -> std::result::Result<(), (i64, String)> {
        if !SUPPORTED_MCP_LOG_LEVELS.contains(&level) {
            return Err((-32602, format!("unsupported logging level `{level}`")));
        }
        MCP_SESSION_LOG_RANK.store(
            mcp_log_level_rank(level),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(())
    }

    fn list_tools(&mut self) -> Value {
        self.cached_defs(true)
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult {
        let mut exec_ctx = ExecutionContext::batch_readonly(None, None);
        self.call_tool_with_ctx(&mut exec_ctx, name, args)
    }

    fn call_tool_with_ctx(
        &mut self,
        exec_ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        match dispatch_tool_call(
            name,
            args,
            self.main_dir,
            self.out_dir,
            self.get_ctx(),
            exec_ctx,
        ) {
            Ok(raw_payload) => Ok((raw_payload, tool_resource_link(name, args))),
            Err(DispatchErr::Protocol(code, msg)) => Err(McpToolCallErr::Protocol(code, msg)),
            Err(DispatchErr::Tool(ToolRpcErr(env))) => Err(McpToolCallErr::Envelope(env)),
        }
    }

    fn list_resources(&mut self) -> Value {
        self.cached_defs(false)
    }

    fn list_resource_templates(&mut self) -> Value {
        resource_template_defs(self.get_ctx())
    }

    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)> {
        read_mcp_resource(uri, self.main_dir, self.out_dir, self.cli_schema_fn)
    }

    fn list_prompts(&mut self) -> Value {
        prompt_defs()
    }

    fn get_prompt(
        &mut self,
        name: &str,
        args: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        get_mcp_prompt(name, args, self.get_ctx().expose_mutations)
    }

    fn subscribe_resource(&mut self, uri: &str) -> std::result::Result<(), (i64, String)> {
        if !is_known_resource_uri(uri, self.get_ctx()) {
            return Err((
                -32602,
                format!("unknown or unavailable resource URI `{uri}`"),
            ));
        }
        Ok(())
    }

    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Ok(())
    }
}

/// Handle a single decoded JSON-RPC 2.0 request/notification with explicit execution context and schema hook.
pub fn handle_jsonrpc_value_with_ctx(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    cli_schema_fn: Option<&CliSchemaFn>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> Option<Value> {
    let mut backend = McpControlBackend::new(main_dir, out_dir, profile_override, cli_schema_fn);
    dispatch_mcp_jsonrpc_with_ctx(req, &mut backend, exec_ctx, &maint_core::now_iso_utc())
}

/// Handle a single decoded JSON-RPC 2.0 request/notification value. Returns `None` for notifications.
pub fn handle_jsonrpc_value_with_profile(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> Option<Value> {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    handle_jsonrpc_value_with_ctx(
        req,
        main_dir,
        out_dir,
        profile_override,
        None,
        &mut exec_ctx,
    )
}

#[must_use]
pub fn handle_jsonrpc_value(req: &Value, main_dir: &Path, out_dir: &Path) -> Option<Value> {
    handle_jsonrpc_value_with_profile(req, main_dir, out_dir, None)
}

#[must_use]
pub fn collect_updated_resource_notifications(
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
                "maint_control_plane" => {
                    let act = req
                        .pointer("/params/arguments/action")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if act.starts_with("net.") {
                        for u in [
                            "maint://config/target/network",
                            "maint://config/target/policy",
                            "maint://config/domains",
                        ] {
                            if subscribed_uris.contains(u) {
                                notify_uris.insert(u.to_owned());
                            }
                        }
                    } else {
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
                "maint_storage_policy" => {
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
                _ => {}
            }
        }
        let call_action = req
            .pointer("/params/arguments/action")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tool_ok
            && name == "maint_observe"
            && (call_action == "audit"
                || (call_action.is_empty() && req.pointer("/params/arguments/target").is_none()))
        {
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
        } else if tool_ok && name == "maint_control_plane" && call_action == "daemon.reload" {
            for u in [
                "maint://runtime/daemons",
                "maint://telemetry/endpoints",
                "maint://telemetry/discovery",
            ] {
                if subscribed_uris.contains(u) {
                    notify_uris.insert(u.to_owned());
                }
            }
        } else if mutating_completed && name == "maint_remediate" && call_action != "plan" {
            for u in subscribed_uris {
                if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/") {
                    notify_uris.insert(u.clone());
                }
            }
        } else if tool_ok && name == "maint_telemetry" {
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

/// Process one JSON-RPC request while updating resource subscriptions and generating change notifications.
pub fn process_mcp_request_with_subscriptions_and_ctx(
    req: &Value,
    sess: &mut McpRequestSession<'_>,
    exec_ctx: &mut ExecutionContext<'_>,
) -> (Option<Value>, Vec<Value>) {
    let resp = handle_jsonrpc_value_with_ctx(
        req,
        sess.main_dir,
        sess.out_dir,
        sess.profile_override,
        sess.cli_schema_fn,
        exec_ctx,
    );
    let rpc_succeeded = resp.as_ref().is_some_and(|r| r.get("result").is_some());
    if rpc_succeeded {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        if method == "resources/subscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                sess.subscribed_uris.insert(uri.to_owned());
            }
        } else if method == "resources/unsubscribe" {
            if let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) {
                sess.subscribed_uris.remove(uri);
            }
        }
    }
    let notifs = collect_updated_resource_notifications(
        req,
        resp.as_ref(),
        sess.main_dir,
        sess.out_dir,
        sess.subscribed_uris,
        sess.last_push_seq,
    );
    (resp, notifs)
}

pub fn process_mcp_request_with_subscriptions(
    req: &Value,
    main_dir: &Path,
    out_dir: &Path,
    profile_override: Option<McpExposureProfile>,
    subscribed_uris: &mut BTreeSet<String>,
    last_push_seq: &mut u64,
) -> (Option<Value>, Vec<Value>) {
    let mut exec_ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    let mut sess = McpRequestSession {
        main_dir,
        out_dir,
        profile_override,
        cli_schema_fn: None,
        subscribed_uris,
        last_push_seq,
    };
    process_mcp_request_with_subscriptions_and_ctx(req, &mut sess, &mut exec_ctx)
}
