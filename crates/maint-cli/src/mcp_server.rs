use crate::agent_ops::{build_capabilities_payload, build_daemon_status_payload};
use crate::dispatch_admin::resolve_setup_dir;
use crate::ops_config::{
    config_get, config_inventory, config_patch_or_set, config_reset_overlay, config_schema_summary,
    ConfigTargetKind,
};
use crate::ops_tasks::run_tasks_status;
use crate::ops_verify::{run_verify_prod, VerifyProdOpts};
use crate::plan_engine::{
    apply_plan_file, build_plan_from_scan_opts, rollback_plan_file, run_session_lifecycle_op,
    CliPlanTarget, PlanBuildOpts, SessionLifecycleOpts,
};
use crate::protocol::build_cli_schema;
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
use maint_analytics::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use maint_analytics::sessions_catalog::{
    export_normalized_ir_jsonl, list_cold_archives, open_sessions_catalog_readonly,
    search_sessions_fts,
};
use maint_analytics::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
#[cfg(feature = "telemetry-digest")]
use maint_analytics::telemetry_digest::{
    build_otlp_metrics_json, build_telemetry_asyncapi_3_0, build_telemetry_digest_report,
    build_telemetry_json_schema_2020_12, read_latest_push_seq, render_openmetrics_1_0,
    DigestWindowQuery,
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
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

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
}

impl McpExposureContext {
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

fn dynamic_inspect_targets(ctx: &McpExposureContext) -> Vec<&'static str> {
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
    ];
    if ctx.proxy_configured {
        targets.push("net");
    }
    if ctx.prod_initialized {
        targets.push("verify_prod");
        targets.push("releases");
    }
    #[cfg(feature = "dev-ops")]
    if ctx.repo_present {
        targets.push("changelog");
    }
    #[cfg(not(feature = "dev-ops"))]
    let _ = &ctx;
    targets
}

fn tool_defs(ctx: &McpExposureContext) -> Value {
    let mut tools = vec![
        json!({
            "name": "maint_audit",
            "description": "Run hardware/OS/network/security/agent audit and return verdict + triage.nextActions (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["Quick", "Full", "Security", "Network", "Context"], "default": "Quick" },
                    "noWsl": { "type": "boolean", "default": true },
                    "includeContext": { "type": "boolean", "default": false },
                    "allZones": { "type": "boolean", "default": false }
                }
            }
        }),
        json!({
            "name": "maint_reports",
            "description": "Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only).",
            "annotations": annotations_ro(),
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "schemaVersion": { "type": "string" },
                    "generatedAtUtc": { "type": "string" },
                    "window": { "type": "object" },
                    "kpis": { "type": "object" },
                    "curves": { "type": "array" },
                    "domains": { "type": "object" },
                    "openmetrics": { "type": "string" },
                    "otlp": { "type": "object" },
                    "schema": { "type": "object" },
                    "artifacts": { "type": "object" }
                }
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["logs", "memcache", "gc", "sessions", "digest"] },
                    "section": {
                        "type": "string",
                        "enum": [
                            "summary",
                            "agent",
                            "trace",
                            "categories",
                            "daily",
                            "recent",
                            "insights",
                            "kpis",
                            "curves",
                            "domains",
                            "openmetrics",
                            "otlp",
                            "schema",
                            "all",
                            "tiers",
                            "reclaim",
                            "search",
                            "archives",
                            "gateway"
                        ],
                        "default": "summary"
                    },
                    "domain": { "type": "string" },
                    "level": { "type": "string" },
                    "component": { "type": "string" },
                    "opId": { "type": "string" },
                    "compact": { "type": "boolean", "default": true },
                    "query": { "type": "string" },
                    "agent": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 },
                    "hours": { "type": "integer", "default": 24 },
                    "window": { "type": "string", "enum": ["rolling_7d", "calendar_week", "24h", "14d", "30d", "custom"] },
                    "days": { "type": "number" },
                    "fromUtc": { "type": "string" },
                    "toUtc": { "type": "string" },
                    "bucket": { "type": "string", "enum": ["auto", "hour", "day"] },
                    "tzOffsetMinutes": { "type": "integer" },
                    "refresh": { "type": "boolean", "default": false }
                },
                "required": ["kind"]
            }
        }),
        json!({
            "name": "maint_plan",
            "description": "Build a fingerprinted, 30m-TTL remediation plan JSON file from dry-run scans including L1-L4 session governance steps (`sessions` target) (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": ["clean", "autogc", "dedup", "sessions", "all"], "default": "clean" },
                    "categories": { "type": "array", "items": { "type": "string" } },
                    "reclaimCategories": { "type": "array", "items": { "type": "string" } },
                    "includeColdSeal": { "type": "boolean" },
                    "dedupRoot": { "type": "string" },
                    "dedupMinKb": { "type": "integer", "default": 256 },
                    "dedupAlgo": { "type": "string", "enum": ["blake3", "sha256"] },
                    "dedupMode": { "type": "string", "enum": ["auto", "refs_clone", "ntfs_immutable_hardlink", "dry_run"] },
                    "summaryOnly": { "type": "boolean", "default": ctx.summary_only_plans },
                    "maxSteps": { "type": "integer", "default": 25 }
                }
            }
        }),
    ];

    if ctx.expose_mutations {
        tools.extend([
            json!({
                "name": "maint_maintain",
                "description": "Unified maintenance executor (`autogc`, `clean`, `dedup`, `governor`, `distill`). Defaults to dryRun=true; requires dryRun=false + approve=true to mutate.",
                "annotations": annotations_mut(true, false),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["autogc", "clean", "dedup", "governor", "distill"] },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false },
                        "categories": { "type": "array", "items": { "type": "string" } },
                        "onlyZones": { "type": "array", "items": { "type": "string" } },
                        "allSafe": { "type": "boolean", "default": true },
                        "autoCompactCold": { "type": "boolean", "default": false },
                        "includeDormantScan": { "type": "boolean", "default": false },
                        "forceCargoSweep": { "type": "boolean", "default": false },
                        "compactOnly": { "type": "boolean", "default": false },
                        "ignoreBootQuiet": { "type": "boolean", "default": false },
                        "ignoreHwGuard": { "type": "boolean", "default": false },
                        "includeWsl": { "type": "boolean", "default": false },
                        "path": { "type": "string" },
                        "minKb": { "type": "integer", "default": 64 },
                        "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                        "maxGroupsReported": { "type": "integer", "default": 50 },
                        "watermarkMode": { "type": "string", "enum": ["gb", "pct"] },
                        "yellowGb": { "type": "number" },
                        "redGb": { "type": "number" },
                        "yellowPct": { "type": "number" },
                        "redPct": { "type": "number" },
                        "mode": {
                            "type": "string",
                            "default": "audit"
                        },
                        "agent": { "type": "string" },
                        "sessionId": { "type": "string" },
                        "archiveId": { "type": "string" },
                        "query": { "type": "string" },
                        "sources": { "type": "array", "items": { "type": "string" } },
                        "reason": { "type": "string", "default": "mcp" }
                    },
                    "required": ["action"]
                }
            }),
            json!({
                "name": "maint_zones",
                "description": "Inspect, validate, probe candidates, discover AutoGC paths, register/unregister zones/rules/custom AutoGC paths, apply disk presets, or customize wsl_clean / autogc / host governance settings (code_roots, hardware_guard, scan_zones, thresholds, daemon_schedule) in policy.local.json.",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["list", "validate", "probe_candidate", "discover_autogc_paths", "register_zone", "unregister_zone", "register_rule", "unregister_rule", "register_autogc_path", "unregister_autogc_path", "get_wsl_policy", "set_wsl_policy", "get_autogc_policy", "set_autogc_policy", "list_presets", "apply_disk_preset", "get_governance_policy", "set_governance_policy"], "default": "list" },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false },
                        "zone": { "type": "object" },
                        "rule": { "type": "object" },
                        "autogcRule": { "type": "object" },
                        "path": { "type": "string" },
                        "matcher": { "type": "object" },
                        "mode": { "type": "string", "enum": ["audit", "autogc"], "default": "audit" },
                        "limit": { "type": "integer", "default": 15 },
                        "wslPolicy": { "type": "object" },
                        "autogcPolicy": { "type": "object" },
                        "preset": { "type": "string", "enum": ["read_only", "silent_hygiene", "dev_aggressive"] },
                        "governancePolicy": { "type": "object" },
                        "id": { "type": "string" },
                        "name": { "type": "string" }
                    }
                }
            }),
            json!({
                "name": "maint_apply_plan",
                "description": "Apply a validated plan via quarantine or LZX compression (T1 safe, requires approve=true and dryRun=false to mutate).",
                "annotations": annotations_mut(true, false),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "planPath": { "type": "string" },
                        "approve": { "type": "boolean", "default": false },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run }
                    },
                    "required": ["planPath"]
                }
            }),
        ]);
    }

    if ctx.profile != McpExposureProfile::Core {
        tools.push(json!({
            "name": "maint_config",
            "description": "Unified configuration control plane across all 7 Maint config files (`policy`, `logging_policy`, `ports`, `dns_doh`, `agent_catalog`, `governance_matrix`, `elevation_registry`). Supports `inventory`, `get`, `validate`, `schema`, and (when `expose_mutation_tools=true` + `dryRun=false, approve=true`) `.local.json` `patch`/`set`/`reset_overlay` with immutable protected-prefix guards and daemon hot-reload.",
            "annotations": annotations_mut(false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["inventory", "get", "validate", "schema", "set", "patch", "reset_overlay"],
                        "default": "inventory"
                    },
                    "target": {
                        "type": "string",
                        "enum": [
                            "policy",
                            "logging_policy",
                            "ports",
                            "dns_doh",
                            "agent_catalog",
                            "governance_matrix",
                            "elevation_registry"
                        ]
                    },
                    "pointer": { "type": "string" },
                    "view": {
                        "type": "string",
                        "enum": ["effective", "base", "local_overlay"],
                        "default": "effective"
                    },
                    "value": {},
                    "mergeObjects": { "type": "boolean", "default": true },
                    "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                    "approve": { "type": "boolean", "default": false }
                }
            },
            "outputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["ok"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "target": { "type": "string" },
                    "targets": { "type": "array" },
                    "dryRun": { "type": "boolean" },
                    "persisted": { "type": "boolean" },
                    "diffs": { "type": "array" },
                    "hotReloadSignaled": { "type": "object" }
                }
            }
        }));
        if ctx.expose_mutations {
            tools.push(json!({
                "name": "maint_net_config",
                "description": "Inspect, normalize, preset-switch, or customize network ports & stack governance (ports.json, DoH, WinHTTP, supervisor policies) with dry-run validation and daemon hot-reload.",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["get", "list_presets", "apply_preset", "set_config", "tz_probe"],
                            "default": "get"
                        },
                        "preset": { "type": "string", "enum": ["neutral", "auto_proxy", "local_ports", "proxypair_doh"] },
                        "deep": { "type": "boolean", "default": false },
                        "networkSsotPath": { "type": "string" },
                        "networkProfile": { "type": "object" },
                        "portsConfig": { "type": "object" },
                        "dnsDohConfig": { "type": "object" },
                        "processFamilies": { "type": "object" },
                        "approve": { "type": "boolean", "default": false },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run }
                    }
                }
            }));
            tools.push(json!({
                "name": "maint_rollback_plan",
                "description": "Restore items from a plan's rollback manifest (T1 safe).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "planPath": { "type": "string" },
                        "dryRun": { "type": "boolean", "default": false }
                    },
                    "required": ["planPath"]
                }
            }));
        }
        let targets = dynamic_inspect_targets(ctx);
        tools.push(json!({
            "name": "maint_inspect",
            "description": "Consolidated host/subsystem inspector dynamically scoped to active host capabilities (T0 read-only).",
            "annotations": annotations_ro(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": targets },
                    "path": { "type": "string" },
                    "minKb": { "type": "integer", "default": 64 },
                    "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                    "limit": { "type": "integer", "default": 100 },
                    "maxGroups": { "type": "integer", "default": 20 },
                    "hours": { "type": "integer", "default": 168 },
                    "forceRefresh": { "type": "boolean", "default": false },
                    "action": { "type": "string", "enum": ["list", "show", "discover_optional"], "default": "list" },
                    "version": { "type": "string" },
                    "since": { "type": "string" },
                    "to": { "type": "string" },
                    "setupDir": { "type": "string" },
                    "deep": { "type": "boolean", "default": false },
                    "expectDaemons": { "type": "boolean", "default": false },
                    "expectNetworkProxy": { "type": "boolean", "default": false }
                },
                "required": ["target"]
            }
        }));
        if ctx.should_expose_extensions() {
            tools.push(json!({
                "name": "maint_extensions",
                "description": "Dynamically discover, inspect, add/toggle agent_adapters, optional component policies (memory_bridge, context_governance, inference_governance, dev_memory_sync, session_governance), and custom command measures in policy.local.json (dryRun=true default, approve=true to write, shell wrappers rejected).",
                "annotations": annotations_mut(false, true),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "list",
                                "discover_optional",
                                "apply_discovered",
                                "upsert_adapter",
                                "toggle_adapter",
                                "remove_adapter",
                                "upsert_custom_measure",
                                "toggle_custom_measure",
                                "remove_custom_measure",
                                "probe_custom_markers",
                                "upsert_custom_marker",
                                "remove_custom_marker",
                                "set_component_policy"
                            ],
                            "default": "list"
                        },
                        "id": { "type": "string" },
                        "enabled": { "type": "boolean" },
                        "force": { "type": "boolean", "default": false },
                        "adapter": { "type": "object" },
                        "measure": { "type": "object" },
                        "customMarker": { "type": "object" },
                        "component": {
                            "type": "string",
                            "enum": [
                                "memory_bridge",
                                "context_governance",
                                "inference_governance",
                                "dev_memory_sync",
                                "session_governance",
                                "telemetry_digest",
                                "extras"
                            ]
                        },
                        "config": { "type": "object" },
                        "dryRun": { "type": "boolean", "default": ctx.default_dry_run },
                        "approve": { "type": "boolean", "default": false }
                    }
                }
            }));
        }
    }

    if ctx.profile == McpExposureProfile::Full {
        tools.extend([
            json!({
                "name": "maint_capabilities",
                "description": "Probe host hardware, volumes, WSL distros, GPU/NVML, toolchain caches, and rule catalogs (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
            json!({
                "name": "maint_daemon_status",
                "description": "Inspect High/Medium resident daemon state snapshots and mutex liveness (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
            json!({
                "name": "maint_dedup",
                "description": "Read-only 3-stage duplicate file finder respecting protected paths (T0 dry-run).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "minKb": { "type": "integer", "default": 64 },
                        "algo": { "type": "string", "enum": ["blake3", "sha256"], "default": "blake3" },
                        "limit": { "type": "integer", "default": 100 }
                    },
                    "required": ["path"]
                }
            }),
            json!({
                "name": "maint_path_collisions",
                "description": "Detect duplicate executable names shadowing each other along PATH (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "maxGroups": { "type": "integer", "default": 20 } }
                }
            }),
            json!({
                "name": "maint_eventlog",
                "description": "Query recent Windows System/Application Warning/Error Event Log entries (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": {
                    "type": "object",
                    "properties": { "hours": { "type": "integer", "default": 168 } }
                }
            }),
            json!({
                "name": "maint_context",
                "description": "Collect multi-assistant context health, transcript/ledger metrics, and handoff telemetry (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "forceRefresh": { "type": "boolean" } } }
            }),
            json!({
                "name": "maint_tasks_status",
                "description": "Inspect windowless Scheduled Task catalog (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
        ]);
        if ctx.proxy_configured {
            tools.push(json!({
                "name": "maint_net_verify",
                "description": "Validate port-band allocation, WinNAT excluded ranges, PortProxy, and DoH DNS configuration (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "setupDir": { "type": "string" } } }
            }));
        }
        if ctx.prod_initialized {
            tools.extend([
                json!({
                    "name": "maint_verify_prod",
                    "description": "Verify production home PE32+ zero-debug headers, VersionInfo, manifest/CHANGELOG parity, and daemon health (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "expectDaemons": { "type": "boolean" }, "expectNetworkProxy": { "type": "boolean" } }
                    }
                }),
                json!({
                    "name": "maint_releases",
                    "description": "Inspect deployed rollout history ledger or read a specific version's optimization dossier (T0 read-only).",
                    "annotations": annotations_ro(),
                    "inputSchema": {
                        "type": "object",
                        "properties": { "action": { "type": "string", "enum": ["list", "show"] }, "version": { "type": "string" } }
                    }
                }),
            ]);
        }
        #[cfg(feature = "dev-ops")]
        if ctx.repo_present {
            tools.push(json!({
                "name": "maint_changelog_preview",
                "description": "Inspect Conventional Commits since previous tag, recommended SemVer bump, and CHANGELOG preview (T0 read-only).",
                "annotations": annotations_ro(),
                "inputSchema": { "type": "object", "properties": { "since": { "type": "string" }, "to": { "type": "string" } } }
            }));
        }
    }

    Value::Array(tools)
}

fn resource_defs(ctx: &McpExposureContext) -> Value {
    let mut res = vec![
        json!({ "uri": "maint://config/capabilities", "name": "Host Capabilities & Tool Cache Paths", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/catalog", "name": "Universal 7-Target Configuration Inventory & Hashes", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/policy", "name": "Config Target: policy.json (+ policy.local.json)", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/logging_policy", "name": "Config Target: logging-policy.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/ports", "name": "Config Target: ports.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/dns_doh", "name": "Config Target: dns-doh-config.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/agent_catalog", "name": "Config Target: agent-catalog.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/governance_matrix", "name": "Config Target: governance-matrix.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/target/elevation_registry", "name": "Config Target: elevation-registry.json", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/zones", "name": "Effective Recognition Zones Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/rules", "name": "Effective Probe & Cleanup Rules Registry", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/extensions", "name": "Agent Adapters, Optional Components & Custom Measures", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/schema", "name": "CLI & MCP Schema Contract", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/audit-latest", "name": "Latest Host Audit Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/autogc-latest", "name": "Latest Auto-GC Report", "mimeType": "application/json" }),
        json!({ "uri": "maint://analytics/sessions", "name": "AI Assistant Sessions & Token Analytics", "mimeType": "text/markdown" }),
        json!({ "uri": "maint://analytics/sessions-ir", "name": "Normalized AI Session IR Stream (JSONL)", "mimeType": "application/x-ndjson" }),
        json!({ "uri": "maint://config/gateway-interop", "name": "Session Governance & Gateway Interop Profile", "mimeType": "application/json" }),
    ];
    #[cfg(feature = "telemetry-digest")]
    res.extend([
        json!({ "uri": "maint://telemetry/snapshot", "name": "Headless Telemetry Snapshot V1 (JSON)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/digest", "name": "Headless Telemetry Snapshot V1 (Alias)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/series", "name": "Normalized Quantitative Series V1 (JSON)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/curves", "name": "Normalized Quantitative Series V1 (Alias)", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/openmetrics", "name": "CNCF OpenMetrics 1.0 Exposition Text", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" }),
        json!({ "uri": "maint://telemetry/otlp-metrics", "name": "OpenTelemetry OTLP/HTTP JSON Metrics V1", "mimeType": "application/json" }),
        json!({ "uri": "maint://telemetry/push-stream", "name": "CNCF CloudEvents v1.0 Push Stream (NDJSON)", "mimeType": "application/x-ndjson" }),
        json!({ "uri": "maint://telemetry/schema", "name": "Telemetry JSON Schema Draft 2020-12 Contract", "mimeType": "application/schema+json" }),
        json!({ "uri": "maint://telemetry/asyncapi", "name": "Maint Open Telemetry Bus AsyncAPI 3.0 Spec", "mimeType": "application/yaml" }),
    ]);
    if ctx.prod_initialized {
        res.push(json!({
            "uri": "maint://releases/deployments",
            "name": "Production Deployments Ledger (last 20)",
            "mimeType": "application/json"
        }));
    }
    if ctx.manual_present {
        res.push(json!({
            "uri": "maint://manual/guide",
            "name": "Host Maintenance Manual Anchor",
            "mimeType": "text/markdown"
        }));
    }
    Value::Array(res)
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
            let payload = json!({
                "ok": true,
                "agentAdapters": pol.agent_adapters,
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
        "maint://reports/audit-latest" => {
            let p = maint_core::OutPaths::new(out_dir).audit_latest_json();
            let txt = read_mcp_resource_bounded(&p).map_err(|e| {
                (
                    -32002,
                    format!("audit-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://reports/autogc-latest" => {
            let p = maint_core::OutPaths::new(out_dir).autogc_latest_json();
            let txt = read_mcp_resource_bounded(&p).map_err(|e| {
                (
                    -32002,
                    format!("autogc-latest missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("application/json".to_owned(), txt))
        }
        "maint://analytics/sessions" => {
            let p = maint_core::OutPaths::new(out_dir).sessions_analytics_latest_md();
            let txt = read_mcp_resource_bounded(&p).map_err(|e| {
                (
                    -32002,
                    format!("sessions report missing ({}): {e}", p.display()),
                )
            })?;
            Ok(("text/markdown".to_owned(), txt))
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
                read_mcp_resource_bounded(&ir_path).map_err(|e| (-32002, e.to_string()))?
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
            let txt = read_mcp_resource_bounded(Path::new(&raw))
                .map_err(|e| (-32002, format!("manual missing ({raw}): {e}")))?;
            Ok(("text/markdown".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/digest" | "maint://telemetry/snapshot" => {
            let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
            if p.is_file() {
                let txt = read_mcp_resource_bounded(&p).map_err(|e| (-32002, e.to_string()))?;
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
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/curves" | "maint://telemetry/series" => {
            let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
            let digest: maint_analytics::telemetry_digest::MaintTelemetryDigestV1 = if p.is_file() {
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
            };
            let payload = json!({
                "ok": true,
                "schemaVersion": digest.schema_version,
                "generatedAtUtc": digest.generated_at_utc,
                "window": digest.window,
                "kpis": digest.kpis,
                "series": digest.curves,
                "curves": digest.curves,
            });
            let txt = serde_json::to_string_pretty(&payload)
                .map_err(|e| (-32603, format!("serialize curves error: {e}")))?;
            Ok(("application/json".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/openmetrics" => {
            let p = OutPaths::new(out_dir).telemetry_openmetrics_prom();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(&p).map_err(|e| (-32002, e.to_string()))?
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
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/otlp-metrics" => {
            let p = OutPaths::new(out_dir).telemetry_otlp_latest_json();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(&p).map_err(|e| (-32002, e.to_string()))?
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
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/schema" => {
            let txt = serde_json::to_string_pretty(&build_telemetry_json_schema_2020_12())
                .map_err(|e| (-32603, format!("serialize schema error: {e}")))?;
            Ok(("application/schema+json".to_owned(), txt))
        }
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/asyncapi" => Ok((
            "application/yaml".to_owned(),
            build_telemetry_asyncapi_3_0(),
        )),
        #[cfg(feature = "telemetry-digest")]
        "maint://telemetry/push-stream" => {
            let p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(&p).map_err(|e| (-32002, e.to_string()))?
            } else {
                String::new()
            };
            Ok(("application/x-ndjson".to_owned(), txt))
        }
        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}

fn prompt_defs() -> Value {
    json!([
        {
            "name": "maint_routine_checkup",
            "description": "Guided safe checkup workflow matching the host maintenance manual.",
            "arguments": [
                { "name": "scope", "description": "Audit scope (Quick | Full)", "required": false }
            ]
        },
        {
            "name": "maint_disk_triage",
            "description": "Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.",
            "arguments": []
        }
    ])
}

fn get_mcp_prompt(name: &str, args: &Value) -> std::result::Result<Value, (i64, String)> {
    match name {
        "maint_routine_checkup" => {
            let scope = args.get("scope").and_then(Value::as_str).unwrap_or("Quick");
            Ok(json!({
                "description": "Safe host checkup workflow",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!("1. Call `maint_audit` with scope=`{scope}`.\n2. Read `maint://analytics/sessions` or call `maint_maintain(action='distill', mode='audit')` if AI session stores need inspection.\n3. Review findings and build a plan via `maint_plan(target='all', summaryOnly=true)` before asking user approval for `maint_apply_plan`.")
                    }
                }]
            }))
        }
        "maint_disk_triage" => Ok(json!({
            "description": "Dev Drive & System Drive disk triage workflow",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "1. Call `maint_reports(kind='gc', section='insights')` and inspect `maint://reports/autogc-latest`.\n2. Preview recoverable items safely with `maint_maintain(action='autogc', dryRun=true)`.\n3. Register missing custom project/cache dirs with `maint_zones` (`dryRun=true` preview first) or generate a fingerprinted plan with `maint_plan`."
                }
            }]
        })),
        _ => Err((-32602, format!("unknown prompt `{name}`"))),
    }
}

fn canonical_autogc_key(raw: &str) -> String {
    if raw.contains('_') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 6);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn signal_hot_reload(main_dir: &Path) -> Value {
    let pol = cached_policy_or_default(main_dir);
    let user =
        maint_win32::sync::NamedEvent::signal_existing(pol.hot_reload.resolved_user_reload_event());
    let sys =
        maint_win32::sync::NamedEvent::signal_existing(pol.hot_reload.resolved_sys_reload_event());
    json!({
        "user": user,
        "sys": sys,
    })
}

fn handle_maint_zones(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
    let pol_path = main_dir.join("config").join("policy.json");
    let local_path = local_overlay_path(&pol_path)
        .unwrap_or_else(|| main_dir.join("config").join("policy.local.json"));
    let current_pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;

    match action {
        "list" => {
            let zones = effective_recognition_zones(&current_pol);
            let rules = effective_registered_rules(&current_pol);
            Ok(json!({
                "ok": true,
                "customZones": current_pol.registered_zones,
                "customRules": current_pol.registered_rules,
                "customAutogcRules": current_pol.registered_autogc_paths,
                "customAutogcRuleCount": current_pol.registered_autogc_paths.len(),
                "wslClean": current_pol.wsl_clean,
                "effectiveZoneCount": zones.len(),
                "effectiveRuleCount": rules.len(),
                "effectiveZoneIds": zones.iter().map(|z| z.id.as_str()).collect::<Vec<_>>(),
            }))
        }
        "probe_candidate" => {
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("audit");
            let rule_opt: Option<RegisteredRuleSpec> = match args.get("rule") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let autogc_opt: Option<AutoGcPathRuleSpec> = match args.get("autogcRule") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let matcher_opt: Option<RuleMatcherSpec> = match args.get("matcher") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(MaintError::from)?)
                }
                _ => None,
            };
            let path_opt = args.get("path").and_then(Value::as_str);
            let prev = preview_mcp_probe(
                &current_pol,
                mode,
                rule_opt.as_ref(),
                autogc_opt.as_ref(),
                path_opt,
                matcher_opt.as_ref(),
            )?;
            Ok(serde_json::to_value(prev).map_err(MaintError::from)?)
        }
        "discover_autogc_paths" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(15, |n| n as usize);
            let suggestions = discover_autogc_candidate_paths(&current_pol, limit);
            Ok(json!({
                "ok": true,
                "count": suggestions.len(),
                "suggestions": suggestions,
            }))
        }
        "get_wsl_policy" => Ok(json!({
            "ok": true,
            "wslClean": current_pol.wsl_clean,
            "policyLocalPath": local_path.display().to_string(),
        })),
        "get_autogc_policy" => Ok(json!({
            "ok": true,
            "watermarkMode": current_pol.autogc.normalized_watermark_mode(),
            "autogc": current_pol.autogc,
            "policyLocalPath": local_path.display().to_string(),
        })),
        "set_autogc_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let patch_obj = args
                .get("autogcPolicy")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    MaintError::InvalidConfig("missing `autogcPolicy` object".to_owned())
                })?;

            let mut merged_val =
                serde_json::to_value(&current_pol.autogc).map_err(MaintError::from)?;
            if let Some(m) = merged_val.as_object_mut() {
                for (raw_k, v) in patch_obj {
                    let snake_k = canonical_autogc_key(raw_k);
                    if !m.contains_key(&snake_k) {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown autogcPolicy field `{raw_k}`"
                        ))
                        .into());
                    }
                    m.insert(snake_k, v.clone());
                }
            }
            let next_autogc: AutoGcCfg =
                serde_json::from_value(merged_val).map_err(MaintError::from)?;
            let mut simulated = (*current_pol).clone();
            simulated.autogc = next_autogc.clone();
            simulated.validate()?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "autogc",
                    serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_autogc_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "preset": next_autogc.detected_preset(),
                "watermarkMode": next_autogc.normalized_watermark_mode(),
                "autogc": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "list_presets" => Ok(json!({
            "ok": true,
            "currentPreset": current_pol.autogc.detected_preset(),
            "presets": [
                {
                    "id": "read_only",
                    "description": "Observation only (zero background deletion, dedup, or WOF compression)",
                    "autogc": AutoGcCfg::preset_read_only(&current_pol.autogc),
                },
                {
                    "id": "silent_hygiene",
                    "description": "Recommended zero-disruption idle hygiene (Tier-1 caches, ReFS CoW dedup, adaptive cold WOF, GPU/NVMe/fullscreen/compiler yield)",
                    "autogc": AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
                },
                {
                    "id": "dev_aggressive",
                    "description": "Aggressive workstation cleanup (short cooldowns, dormant artifact pruning, ReFS/NTFS configured roots + sparse zero punch)",
                    "autogc": AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
                }
            ]
        })),
        "apply_disk_preset" => {
            let preset = args
                .get("preset")
                .and_then(Value::as_str)
                .ok_or_else(|| MaintError::InvalidConfig("missing `preset`".to_owned()))?;
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let next_autogc = match preset.trim().to_ascii_lowercase().as_str() {
                "read_only" => AutoGcCfg::preset_read_only(&current_pol.autogc),
                "silent_hygiene" => AutoGcCfg::preset_silent_hygiene(&current_pol.autogc),
                "dev_aggressive" => AutoGcCfg::preset_dev_aggressive(&current_pol.autogc),
                other => {
                    return Err(MaintError::InvalidConfig(format!(
                        "unknown disk preset `{other}` (expected read_only, silent_hygiene, or dev_aggressive)"
                    ))
                    .into());
                }
            };
            let mut simulated = (*current_pol).clone();
            simulated.autogc = next_autogc.clone();
            simulated.validate()?;
            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "autogc",
                    serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "apply_disk_preset",
                "preset": next_autogc.detected_preset(),
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "autogc": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "get_governance_policy" => Ok(json!({
            "ok": true,
            "policyLocalPath": local_path.display().to_string(),
            "autogcPreset": current_pol.autogc.detected_preset(),
            "codeRoots": current_pol.code_roots,
            "watchedDataDrives": current_pol.autogc.watched_data_drives,
            "protectedPrefixes": current_pol.protected_prefixes,
            "hardwareGuard": current_pol.hardware_guard,
            "scanZones": current_pol.scan_zones,
            "thresholds": current_pol.thresholds,
            "daemonSchedule": current_pol.daemon_schedule,
            "mcp": current_pol.mcp,
        })),
        "set_governance_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let gov_obj = args
                .get("governancePolicy")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    MaintError::InvalidConfig("missing `governancePolicy` object".to_owned())
                })?;

            let mut simulated = (*current_pol).clone();
            let mut patches: Vec<(&'static str, Value)> = Vec::new();
            for (k, v) in gov_obj {
                match k.as_str() {
                    "codeRoots" | "code_roots" => {
                        simulated.code_roots =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push(("code_roots", v.clone()));
                    }
                    "protectedPrefixes" | "protected_prefixes" => {
                        simulated.protected_prefixes =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push(("protected_prefixes", v.clone()));
                    }
                    "watchedDataDrives" | "watched_data_drives" => {
                        simulated.autogc.watched_data_drives =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        patches.push((
                            "autogc",
                            serde_json::to_value(&simulated.autogc).map_err(MaintError::from)?,
                        ));
                    }
                    "hardwareGuard" | "hardware_guard" => {
                        let hw: HardwareGuardCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.hardware_guard = hw;
                        patches.push((
                            "hardware_guard",
                            serde_json::to_value(&simulated.hardware_guard)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "scanZones" | "scan_zones" => {
                        let sz: ScanZoneCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.scan_zones = sz;
                        patches.push((
                            "scan_zones",
                            serde_json::to_value(&simulated.scan_zones)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "thresholds" => {
                        let th: ThresholdsCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.thresholds = th;
                        patches.push((
                            "thresholds",
                            serde_json::to_value(&simulated.thresholds)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "daemonSchedule" | "daemon_schedule" => {
                        let ds: DaemonScheduleCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.daemon_schedule = ds;
                        patches.push((
                            "daemon_schedule",
                            serde_json::to_value(&simulated.daemon_schedule)
                                .map_err(MaintError::from)?,
                        ));
                    }
                    "mcp" => {
                        let mp: McpProfileCfg =
                            serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                        simulated.mcp = mp;
                        patches.push((
                            "mcp",
                            serde_json::to_value(&simulated.mcp).map_err(MaintError::from)?,
                        ));
                    }
                    other => {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown governancePolicy field `{other}`"
                        ))
                        .into());
                    }
                }
            }
            simulated.validate()?;
            simulated.require_mutation_safelist()?;

            let mutated = !dry_run && approve;
            if mutated && !patches.is_empty() {
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_governance_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "codeRoots": simulated.code_roots,
                "watchedDataDrives": simulated.autogc.watched_data_drives,
                "protectedPrefixes": simulated.protected_prefixes,
                "hardwareGuard": simulated.hardware_guard,
                "scanZones": simulated.scan_zones,
                "thresholds": simulated.thresholds,
                "daemonSchedule": simulated.daemon_schedule,
                "mcp": simulated.mcp,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "set_wsl_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let w_val = args.get("wslPolicy").ok_or_else(|| {
                MaintError::InvalidConfig("missing `wslPolicy` object".to_owned())
            })?;
            let wsl_cfg: WslCleanCfg =
                serde_json::from_value(w_val.clone()).map_err(MaintError::from)?;
            let mut simulated = (*current_pol).clone();
            simulated.wsl_clean = wsl_cfg.clone();
            simulated.validate()?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [(
                    "wsl_clean",
                    serde_json::to_value(&wsl_cfg).map_err(MaintError::from)?,
                )];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": "set_wsl_policy",
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "wslClean": wsl_cfg,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "validate" => {
            let env = build_host_path_env(&current_pol);
            validate_zones_rules_and_autogc(
                &current_pol.registered_zones,
                &current_pol.registered_rules,
                &current_pol.registered_autogc_paths,
                Some(&env),
                |p| current_pol.is_protected_path(p),
            )?;
            Ok(json!({
                "ok": true,
                "validated": true,
                "customZoneCount": current_pol.registered_zones.len(),
                "customRuleCount": current_pol.registered_rules.len(),
                "customAutogcRuleCount": current_pol.registered_autogc_paths.len(),
            }))
        }
        "register_zone"
        | "unregister_zone"
        | "register_rule"
        | "unregister_rule"
        | "register_autogc_path"
        | "unregister_autogc_path" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut next_zones = current_pol.registered_zones.clone();
            let mut next_rules = current_pol.registered_rules.clone();
            let mut next_autogc = current_pol.registered_autogc_paths.clone();

            match action {
                "register_zone" => {
                    let z_val = args.get("zone").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `zone` object".to_owned())
                    })?;
                    let zone: RecognitionZoneSpec =
                        serde_json::from_value(z_val.clone()).map_err(MaintError::from)?;
                    next_zones.retain(|z| !z.id.eq_ignore_ascii_case(&zone.id));
                    next_zones.push(zone);
                }
                "unregister_zone" => {
                    let zid = args
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| MaintError::InvalidConfig("missing zone `id`".to_owned()))?;
                    next_zones.retain(|z| !z.id.eq_ignore_ascii_case(zid));
                }
                "register_rule" => {
                    let r_val = args.get("rule").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `rule` object".to_owned())
                    })?;
                    let rule: RegisteredRuleSpec =
                        serde_json::from_value(r_val.clone()).map_err(MaintError::from)?;
                    next_rules.retain(|r| {
                        !(r.id.eq_ignore_ascii_case(&rule.id)
                            && r.name.eq_ignore_ascii_case(&rule.name))
                    });
                    next_rules.push(rule);
                }
                "unregister_rule" => {
                    let rid = args
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| MaintError::InvalidConfig("missing rule `id`".to_owned()))?;
                    let name_opt = args.get("name").and_then(Value::as_str);
                    next_rules.retain(|r| {
                        let id_hit = r.id.eq_ignore_ascii_case(rid);
                        let name_hit = name_opt.is_none_or(|n| r.name.eq_ignore_ascii_case(n));
                        !(id_hit && name_hit)
                    });
                }
                "register_autogc_path" => {
                    let a_val = args.get("autogcRule").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `autogcRule` object".to_owned())
                    })?;
                    let rule: AutoGcPathRuleSpec =
                        serde_json::from_value(a_val.clone()).map_err(MaintError::from)?;
                    next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(&rule.id));
                    next_autogc.push(rule);
                }
                "unregister_autogc_path" => {
                    let rid = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing autogc rule `id`".to_owned())
                    })?;
                    next_autogc.retain(|r| !r.id.eq_ignore_ascii_case(rid));
                }
                _ => {}
            }

            let env = build_host_path_env(&current_pol);
            let mut simulated = (*current_pol).clone();
            simulated.registered_zones = next_zones.clone();
            simulated.registered_rules = next_rules.clone();
            simulated.registered_autogc_paths = next_autogc.clone();
            simulated.validate()?;
            validate_zones_rules_and_autogc(
                &simulated.registered_zones,
                &simulated.registered_rules,
                &simulated.registered_autogc_paths,
                Some(&env),
                |p| simulated.is_protected_path(p),
            )?;

            let mutated = !dry_run && approve;
            if mutated {
                let patches = [
                    (
                        "registered_zones",
                        serde_json::to_value(&next_zones).map_err(MaintError::from)?,
                    ),
                    (
                        "registered_rules",
                        serde_json::to_value(&next_rules).map_err(MaintError::from)?,
                    ),
                    (
                        "registered_autogc_paths",
                        serde_json::to_value(&next_autogc).map_err(MaintError::from)?,
                    ),
                ];
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "customZones": next_zones,
                "customRules": next_rules,
                "customAutogcRules": next_autogc,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_zones action `{action}`"),
        )),
    }
}

fn handle_maint_extensions(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
    let pol_path = main_dir.join("config").join("policy.json");
    let local_path = local_overlay_path(&pol_path)
        .unwrap_or_else(|| main_dir.join("config").join("policy.local.json"));
    let current_pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());

    match action {
        "list" | "show" => Ok(json!({
            "ok": true,
            "extensionsExposure": current_pol.mcp.extensions_exposure,
            "agentAdapters": current_pol.agent_adapters,
            "customMeasures": current_pol.custom_measures,
            "customProjectMarkers": current_pol.custom_project_markers,
            "blindspotVendorSafelistExtra": current_pol.blindspot_vendor_safelist_extra,
            "devDriveSkipDirsExtra": current_pol.dev_drive_skip_dirs_extra,
            "components": {
                "memoryBridge": current_pol.memory_bridge,
                "contextGovernance": current_pol.context_governance,
                "inferenceGovernance": current_pol.inference_governance,
                "devMemorySync": current_pol.dev_memory_sync,
                "sessionGovernance": current_pol.session_governance,
                "telemetryDigest": current_pol.telemetry_digest,
            }
        })),
        "discover_optional" => {
            let discovered = discover_suggested_extensions(
                &home,
                main_dir,
                current_pol.resolved_dev_drive().as_deref(),
            );
            Ok(json!({
                "ok": true,
                "discovered": discovered,
                "configuredAdapterCount": current_pol.agent_adapters.len(),
                "configuredMeasureCount": current_pol.custom_measures.len(),
            }))
        }
        "apply_discovered" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let discovered = discover_suggested_extensions(
                &home,
                main_dir,
                current_pol.resolved_dev_drive().as_deref(),
            );
            let mutated = !dry_run && approve;
            let persisted = if mutated {
                let changed =
                    apply_discovered_extensions_to_local_overlay(main_dir, &discovered, force)?;
                let _ = maint_core::pool::global_policy_pool().force_reload(main_dir);
                changed
            } else {
                false
            };
            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": persisted,
                "policyLocalPath": local_path.display().to_string(),
                "discovered": discovered,
                "hotReloadSignaled": hot_reload,
            }))
        }
        "probe_custom_markers" => {
            let min_age = current_pol.autogc.resolved_dormant_min_age_days();
            let min_bytes = current_pol.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
            let (hits, gc_roots_cnt) = maint_analytics::autogc::evaluate_ecosystem_artifacts(
                &current_pol,
                &home,
                min_age,
                min_bytes,
                true,
            );
            let mapped: Vec<Value> = hits
                .into_iter()
                .map(|h| {
                    json!({
                        "ecosystem": h.ecosystem,
                        "package": h.pkg_name,
                        "path": h.path.display().to_string(),
                        "logicalMb": ((h.logical_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                        "reclaimableMb": ((h.effective_reclaimable_bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0,
                        "ageDays": (h.age_days * 10.0).round() / 10.0,
                        "casHardlinked": h.cas_hardlinked,
                        "safeAuto": h.safe_auto,
                        "reason": h.reason,
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "action": "probe_custom_markers",
                "gcRootsProtected": gc_roots_cnt,
                "customMarkerCount": current_pol.custom_project_markers.len(),
                "count": mapped.len(),
                "artifacts": mapped,
            }))
        }
        "upsert_adapter"
        | "toggle_adapter"
        | "remove_adapter"
        | "upsert_custom_measure"
        | "toggle_custom_measure"
        | "remove_custom_measure"
        | "upsert_custom_marker"
        | "remove_custom_marker"
        | "set_component_policy" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut simulated = (*current_pol).clone();
            let mut overlay_patches: Vec<(&str, Value)> = Vec::new();

            match action {
                "upsert_adapter" => {
                    let av = args.get("adapter").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `adapter` object".to_owned())
                    })?;
                    let spec: AgentAdapterSpec =
                        serde_json::from_value(av.clone()).map_err(MaintError::from)?;
                    simulated
                        .agent_adapters
                        .retain(|a| !a.id.eq_ignore_ascii_case(&spec.id));
                    simulated.agent_adapters.push(spec);
                    overlay_patches.push((
                        "agent_adapters",
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "toggle_adapter" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing adapter `id`".to_owned())
                    })?;
                    let enabled =
                        args.get("enabled")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| {
                                MaintError::InvalidConfig("missing `enabled` boolean".to_owned())
                            })?;
                    let mut found = false;
                    for a in &mut simulated.agent_adapters {
                        if a.id.eq_ignore_ascii_case(id) {
                            a.enabled = enabled;
                            found = true;
                        }
                    }
                    if !found {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown agent_adapters[].id `{id}`"
                        ))
                        .into());
                    }
                    overlay_patches.push((
                        "agent_adapters",
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "remove_adapter" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing adapter `id`".to_owned())
                    })?;
                    simulated
                        .agent_adapters
                        .retain(|a| !a.id.eq_ignore_ascii_case(id));
                    overlay_patches.push((
                        "agent_adapters",
                        serde_json::to_value(&simulated.agent_adapters)
                            .map_err(MaintError::from)?,
                    ));
                }
                "upsert_custom_measure" => {
                    let mv = args.get("measure").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `measure` object".to_owned())
                    })?;
                    let spec: CustomCommandMeasureSpec =
                        serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
                    simulated
                        .custom_measures
                        .retain(|m| !m.id.eq_ignore_ascii_case(&spec.id));
                    simulated.custom_measures.push(spec);
                    overlay_patches.push((
                        "custom_measures",
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "toggle_custom_measure" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing measure `id`".to_owned())
                    })?;
                    let enabled =
                        args.get("enabled")
                            .and_then(Value::as_bool)
                            .ok_or_else(|| {
                                MaintError::InvalidConfig("missing `enabled` boolean".to_owned())
                            })?;
                    let mut found = false;
                    for m in &mut simulated.custom_measures {
                        if m.id.eq_ignore_ascii_case(id) {
                            m.enabled = enabled;
                            found = true;
                        }
                    }
                    if !found {
                        return Err(MaintError::InvalidConfig(format!(
                            "unknown custom_measures[].id `{id}`"
                        ))
                        .into());
                    }
                    overlay_patches.push((
                        "custom_measures",
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "remove_custom_measure" => {
                    let id = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig("missing measure `id`".to_owned())
                    })?;
                    simulated
                        .custom_measures
                        .retain(|m| !m.id.eq_ignore_ascii_case(id));
                    overlay_patches.push((
                        "custom_measures",
                        serde_json::to_value(&simulated.custom_measures)
                            .map_err(MaintError::from)?,
                    ));
                }
                "upsert_custom_marker" => {
                    let mv = args.get("customMarker").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `customMarker` object".to_owned())
                    })?;
                    let spec: CustomProjectMarkerSpec =
                        serde_json::from_value(mv.clone()).map_err(MaintError::from)?;
                    if spec.marker_file.trim().is_empty() || spec.artifact_dir.trim().is_empty() {
                        return Err(MaintError::InvalidConfig(
                            "`customMarker` requires non-empty marker_file and artifact_dir"
                                .to_owned(),
                        )
                        .into());
                    }
                    simulated.custom_project_markers.retain(|m| {
                        !(m.marker_file.eq_ignore_ascii_case(&spec.marker_file)
                            && m.artifact_dir.eq_ignore_ascii_case(&spec.artifact_dir))
                    });
                    simulated.custom_project_markers.push(spec);
                    overlay_patches.push((
                        "custom_project_markers",
                        serde_json::to_value(&simulated.custom_project_markers)
                            .map_err(MaintError::from)?,
                    ));
                }
                "remove_custom_marker" => {
                    let id_raw = args.get("id").and_then(Value::as_str).ok_or_else(|| {
                        MaintError::InvalidConfig(
                            "missing `id` (marker_file or kind) for remove_custom_marker"
                                .to_owned(),
                        )
                    })?;
                    simulated.custom_project_markers.retain(|m| {
                        !(m.marker_file.eq_ignore_ascii_case(id_raw)
                            || m.kind.eq_ignore_ascii_case(id_raw))
                    });
                    overlay_patches.push((
                        "custom_project_markers",
                        serde_json::to_value(&simulated.custom_project_markers)
                            .map_err(MaintError::from)?,
                    ));
                }
                "set_component_policy" => {
                    let comp = args
                        .get("component")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            MaintError::InvalidConfig("missing `component`".to_owned())
                        })?;
                    let cfg_val = args.get("config").ok_or_else(|| {
                        MaintError::InvalidConfig("missing `config` object".to_owned())
                    })?;
                    match comp {
                        "memory_bridge" => {
                            let parsed: MemoryBridgeCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.memory_bridge = parsed;
                            overlay_patches.push((
                                "memory_bridge",
                                serde_json::to_value(&simulated.memory_bridge)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "context_governance" => {
                            let parsed: ContextGovCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.context_governance = parsed;
                            overlay_patches.push((
                                "context_governance",
                                serde_json::to_value(&simulated.context_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "inference_governance" => {
                            let parsed: InferenceGovCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.inference_governance = parsed;
                            overlay_patches.push((
                                "inference_governance",
                                serde_json::to_value(&simulated.inference_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "dev_memory_sync" => {
                            let parsed: DevMemorySyncCfg = serde_json::from_value(cfg_val.clone())
                                .map_err(MaintError::from)?;
                            simulated.dev_memory_sync = parsed;
                            overlay_patches.push((
                                "dev_memory_sync",
                                serde_json::to_value(&simulated.dev_memory_sync)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "session_governance" => {
                            let parsed: SessionGovernanceCfg =
                                serde_json::from_value(cfg_val.clone())
                                    .map_err(MaintError::from)?;
                            simulated.session_governance = parsed;
                            overlay_patches.push((
                                "session_governance",
                                serde_json::to_value(&simulated.session_governance)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "telemetry_digest" => {
                            let parsed: TelemetryDigestCfg =
                                serde_json::from_value(cfg_val.clone())
                                    .map_err(MaintError::from)?;
                            parsed.validate()?;
                            simulated.telemetry_digest = parsed;
                            overlay_patches.push((
                                "telemetry_digest",
                                serde_json::to_value(&simulated.telemetry_digest)
                                    .map_err(MaintError::from)?,
                            ));
                        }
                        "extras" => {
                            if let Some(obj) = cfg_val.as_object() {
                                for k in obj.keys() {
                                    if !matches!(
                                        k.as_str(),
                                        "customProjectMarkers"
                                            | "blindspotVendorSafelistExtra"
                                            | "devDriveSkipDirsExtra"
                                            | "extensionsExposure"
                                    ) {
                                        return Err(MaintError::InvalidConfig(format!(
                                            "unknown extras key `{k}`"
                                        ))
                                        .into());
                                    }
                                }
                            } else {
                                return Err(MaintError::InvalidConfig(
                                    "`config` for `extras` must be a JSON object".to_owned(),
                                )
                                .into());
                            }
                            if let Some(m) = cfg_val.get("customProjectMarkers") {
                                let markers: Vec<CustomProjectMarkerSpec> =
                                    serde_json::from_value(m.clone()).map_err(MaintError::from)?;
                                simulated.custom_project_markers = markers;
                                overlay_patches.push((
                                    "custom_project_markers",
                                    serde_json::to_value(&simulated.custom_project_markers)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(v) = cfg_val.get("blindspotVendorSafelistExtra") {
                                let items: Vec<String> =
                                    serde_json::from_value(v.clone()).map_err(MaintError::from)?;
                                simulated.blindspot_vendor_safelist_extra = items;
                                overlay_patches.push((
                                    "blindspot_vendor_safelist_extra",
                                    serde_json::to_value(
                                        &simulated.blindspot_vendor_safelist_extra,
                                    )
                                    .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(d) = cfg_val.get("devDriveSkipDirsExtra") {
                                let items: Vec<String> =
                                    serde_json::from_value(d.clone()).map_err(MaintError::from)?;
                                simulated.dev_drive_skip_dirs_extra = items;
                                overlay_patches.push((
                                    "dev_drive_skip_dirs_extra",
                                    serde_json::to_value(&simulated.dev_drive_skip_dirs_extra)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                            if let Some(e) =
                                cfg_val.get("extensionsExposure").and_then(Value::as_str)
                            {
                                simulated.mcp.extensions_exposure = e.to_owned();
                                overlay_patches.push((
                                    "mcp",
                                    serde_json::to_value(&simulated.mcp)
                                        .map_err(MaintError::from)?,
                                ));
                            }
                        }
                        other => {
                            return Err(MaintError::InvalidConfig(format!(
                                "unknown component `{other}`"
                            ))
                            .into())
                        }
                    }
                }
                _ => {}
            }

            simulated.validate()?;
            let mutated = !dry_run && approve;
            if mutated {
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &overlay_patches)?;
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_path.display().to_string(),
                "agentAdapters": simulated.agent_adapters,
                "customMeasures": simulated.custom_measures,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_extensions action `{action}`"),
        )),
    }
}

fn handle_maint_config(
    args: &Value,
    main_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("inventory");
    let target_opt = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pointer_opt = args.get("pointer").and_then(Value::as_str);
    let view = args
        .get("view")
        .and_then(Value::as_str)
        .unwrap_or("effective");
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(default_dry_run);
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let merge_objects = args
        .get("mergeObjects")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    match action {
        "inventory" => Ok(config_inventory(main_dir)?),
        "schema" => Ok(config_schema_summary(main_dir, target_opt)?),
        "get" => {
            let target = target_opt.unwrap_or("policy");
            Ok(config_get(main_dir, target, pointer_opt, view)?)
        }
        "validate" | "set" | "patch" => {
            let target = target_opt.unwrap_or("policy");
            let val = args.get("value").cloned().ok_or_else(|| {
                DispatchErr::Protocol(
                    -32602,
                    "missing `value` for config validate/set/patch".to_owned(),
                )
            })?;
            let is_validate = action == "validate";
            let eff_dry = if is_validate { true } else { dry_run };
            let eff_approve = if is_validate { false } else { approve };
            let eff_merge = if action == "set" {
                false
            } else {
                merge_objects
            };
            let mut res = config_patch_or_set(
                main_dir,
                target,
                pointer_opt,
                val,
                eff_merge,
                eff_dry,
                eff_approve,
            )?;
            let persisted = res
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let hot_reload = if persisted {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            if let Some(m) = res.as_object_mut() {
                m.insert("hotReloadSignaled".to_owned(), hot_reload);
            }
            Ok(res)
        }
        "reset_overlay" => {
            let target = target_opt.unwrap_or("policy");
            let ptrs: Vec<&str> = pointer_opt.map_or_else(Vec::new, |p| vec![p]);
            let mut res = config_reset_overlay(main_dir, target, &ptrs, dry_run, approve)?;
            let persisted = res
                .get("persisted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let hot_reload = if persisted {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            if let Some(m) = res.as_object_mut() {
                m.insert("hotReloadSignaled".to_owned(), hot_reload);
            }
            Ok(res)
        }
        other => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_config action `{other}`"),
        )),
    }
}

fn handle_maint_net_config(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("get");
    let current_policy = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.policy).clone())
        .unwrap_or_default();

    match action {
        "list_presets" => Ok(json!({
            "ok": true,
            "presets": [
                {
                    "id": "neutral",
                    "description": "Minimal neutral default with network management disabled (zero third-party proxy assumptions).",
                    "networkProfile": NetworkProfileCfg::default()
                },
                {
                    "id": "auto_proxy",
                    "description": "Vendor-agnostic automatic proxy/TUN discovery + stabilized GeoIP OS/WSL/toolchain timezone cascade with strict baseline restore on exit.",
                    "networkProfile": NetworkProfileCfg::preset_auto_proxy()
                },
                {
                    "id": "local_ports",
                    "description": "Normalized host local port inventory and LoopbackOnly verification template without third-party proxy vendor software.",
                    "networkProfile": NetworkProfileCfg::preset_local_ports()
                },
                {
                    "id": "proxypair_doh",
                    "description": "Full ProxyBridge + Mihomo/ClashVerge + DoH Guard + browser policy hardening preset.",
                    "networkProfile": NetworkProfileCfg::preset_proxypair()
                }
            ]
        })),
        "tz_probe" => {
            let deep = args.get("deep").and_then(Value::as_bool).unwrap_or(false);
            let setup_dir = args
                .get("setupDir")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            exec_tz_probe(TzProbeArgs { setup_dir, deep }, main_dir, out_dir)
        }
        "get" => {
            let cap = probe_capabilities(Some(main_dir), Some(out_dir));
            let sdir = current_policy.resolved_proxy_setup_dir_in(main_dir);
            let ports_p = sdir.join("ports.json");
            let doh_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);
            let ports = if ports_p.is_file() {
                maint_core::cached_ports_config(&ports_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let doh = if doh_p.is_file() {
                maint_core::cached_doh_config(&doh_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let normalized_port_map = maint_analytics::discovery::build_live_normalized_port_map(
                ports.as_ref(),
                None,
                None,
            )
            .summary();
            Ok(json!({
                "ok": true,
                "networkSsotPath": current_policy.network_ssot_path,
                "setupDir": sdir.display().to_string(),
                "networkProfile": current_policy.network_profile,
                "portsConfig": ports,
                "dnsDohConfig": doh,
                "normalizedPortMap": normalized_port_map,
                "networkDisclosure": cap.network_disclosure,
                "poolStats": maint_core::all_core_pool_stats(),
            }))
        }
        "apply_preset" | "set_config" => {
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(default_dry_run);
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mutated = !dry_run && approve;

            let base_policy_p = main_dir.join(maint_core::config::catalog::REL_POLICY_JSON);
            let local_p = local_overlay_path(&base_policy_p).unwrap_or_else(|| {
                main_dir.join(maint_core::config::catalog::REL_POLICY_LOCAL_JSON)
            });
            let mut simulated = current_policy.clone();
            let mut next_ports_opt: Option<PortsConfig> = None;
            let mut next_doh_opt: Option<DnsDohConfig> = None;

            if action == "apply_preset" {
                let preset = args
                    .get("preset")
                    .and_then(Value::as_str)
                    .unwrap_or("local_ports")
                    .trim()
                    .to_ascii_lowercase();
                match preset.as_str() {
                    "neutral" => {
                        simulated.network_profile = NetworkProfileCfg::default();
                        simulated.network_profile.managed_by_user = Some(false);
                    }
                    "auto_proxy" | "auto" => {
                        simulated.network_profile = NetworkProfileCfg::preset_auto_proxy();
                        simulated.network_profile.managed_by_user = Some(true);
                    }
                    "local_ports" | "local" => {
                        let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                        simulated.network_ssot_path =
                            maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                        simulated.network_profile = NetworkProfileCfg::preset_local_ports();
                        next_ports_opt = Some(PortsConfig::build_neutral_managed_template(
                            &cap.network_disclosure.discovered_ports(),
                        ));
                    }
                    "proxypair_doh" | "proxypair" => {
                        simulated.network_profile = NetworkProfileCfg::preset_proxypair();
                        if simulated.network_ssot_path.trim().is_empty() {
                            simulated.network_ssot_path =
                                maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                        }
                        if !simulated
                            .resolved_proxy_setup_dir_in(main_dir)
                            .join("ports.json")
                            .is_file()
                        {
                            next_ports_opt = Some(PortsConfig::preset_proxypair());
                        }
                    }
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown network preset `{other}`"),
                        ));
                    }
                }
            } else {
                if let Some(ssot) = args.get("networkSsotPath").and_then(Value::as_str) {
                    simulated.network_ssot_path = ssot.trim().to_owned();
                }
                if let Some(np_val) = args.get("networkProfile") {
                    let merged_np = if let Ok(mut cur_v) =
                        serde_json::to_value(&simulated.network_profile)
                    {
                        if let (Some(dst), Some(src)) = (cur_v.as_object_mut(), np_val.as_object())
                        {
                            for (k, v) in src {
                                dst.insert(k.clone(), v.clone());
                            }
                        }
                        cur_v
                    } else {
                        np_val.clone()
                    };
                    simulated.network_profile =
                        serde_json::from_value(merged_np).map_err(MaintError::from)?;
                    simulated.network_profile.managed_by_user = Some(true);
                }
                if let Some(pf_val) = args.get("processFamilies") {
                    let parsed_pf: std::collections::BTreeMap<String, String> =
                        serde_json::from_value(pf_val.clone()).map_err(MaintError::from)?;
                    simulated.process_families = parsed_pf;
                }
                if let Some(pc_val) = args.get("portsConfig") {
                    let parsed_pc: PortsConfig =
                        serde_json::from_value(pc_val.clone()).map_err(MaintError::from)?;
                    next_ports_opt = Some(parsed_pc);
                }
                if let Some(dc_val) = args.get("dnsDohConfig") {
                    let parsed_dc: DnsDohConfig =
                        serde_json::from_value(dc_val.clone()).map_err(MaintError::from)?;
                    next_doh_opt = Some(parsed_dc);
                }
            }

            simulated.validate()?;
            let sdir = if simulated.network_ssot_path.trim().is_empty()
                && simulated.network_profile.proxy_root.trim().is_empty()
            {
                main_dir.join("config")
            } else {
                simulated.resolved_proxy_setup_dir_in(main_dir)
            };
            let ports_path = if simulated.network_ssot_path.trim().is_empty() {
                main_dir.join("config").join("ports.json")
            } else {
                let raw_ssot = PathBuf::from(expand_env_vars(simulated.network_ssot_path.trim()));
                if raw_ssot.is_absolute() {
                    raw_ssot
                } else {
                    main_dir.join(raw_ssot)
                }
            };
            let doh_path = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);

            if mutated {
                let mut patches = vec![
                    ("network_ssot_path", json!(simulated.network_ssot_path)),
                    (
                        "network_profile",
                        serde_json::to_value(&simulated.network_profile)
                            .map_err(MaintError::from)?,
                    ),
                ];
                if !simulated.process_families.is_empty() || args.get("processFamilies").is_some() {
                    patches.push((
                        "process_families",
                        serde_json::to_value(&simulated.process_families)
                            .map_err(MaintError::from)?,
                    ));
                }
                let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;

                if let Some(ref pc) = next_ports_opt {
                    if let Some(p_parent) = ports_path.parent() {
                        std::fs::create_dir_all(p_parent).map_err(|e| MaintError::IoPath {
                            path: p_parent.to_path_buf(),
                            source: e,
                        })?;
                    }
                    let mut p_txt = serde_json::to_string_pretty(pc).map_err(MaintError::from)?;
                    p_txt.push('\n');
                    write_atomic_utf8(&ports_path, &p_txt)?;
                    maint_core::global_ports_cache().invalidate(&ports_path);
                }
                if let Some(ref dc) = next_doh_opt {
                    if let Some(d_parent) = doh_path.parent() {
                        std::fs::create_dir_all(d_parent).map_err(|e| MaintError::IoPath {
                            path: d_parent.to_path_buf(),
                            source: e,
                        })?;
                    }
                    let mut d_txt = serde_json::to_string_pretty(dc).map_err(MaintError::from)?;
                    d_txt.push('\n');
                    write_atomic_utf8(&doh_path, &d_txt)?;
                    maint_core::global_doh_cache().invalidate(&doh_path);
                }
            }

            let mut proxy_cleanup_val = Value::Null;
            let mut port_proxy_cleanup_val = Value::Null;
            let mut tz_baseline_restored = false;
            if mutated && !simulated.network_profile.enabled {
                tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
                    &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
                    Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
                    Some(simulated.network_profile.resolved_sys_tz_sync_event()),
                )
                .unwrap_or(false);
                let cascade_state_p =
                    out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
                let marker_active = maint_win32::read_cascade_proxy_state(&cascade_state_p)
                    .is_some_and(|st| st.cascade_owned);
                let wsl_script = simulated.network_profile.resolved_wsl_proxy_script();
                let hygiene =
                    maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
                if marker_active || hygiene.orphan_cascade_detected {
                    let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
                        None,
                        wsl_script,
                        simulated.network_profile.http_client.resolved_no_proxy(),
                        true,
                        false,
                    );
                    let _ = maint_win32::write_cascade_proxy_state(
                        &cascade_state_p,
                        &maint_win32::CascadeProxyState {
                            schema: 1,
                            cascade_owned: false,
                            upstream_port: 0,
                            wsl_proxy_script: wsl_script.to_owned(),
                            updated_utc: maint_core::now_iso_utc(),
                        },
                    );
                    if let Ok(v) = serde_json::to_value(cleaned) {
                        proxy_cleanup_val = v;
                    }
                }
                if let Some(wsl_port) = maint_win32::resolve_wsl_portproxy_listen_port(&sdir) {
                    let admin = maint_win32::os_env::is_current_process_admin();
                    if admin {
                        let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                            wsl_port,
                            &simulated.network_profile.supervisor_policy,
                        );
                        port_proxy_cleanup_val = json!({
                            "port": wsl_port,
                            "elevated": true,
                            "cleanOrRemoved": ok,
                            "changed": changed,
                        });
                    } else {
                        port_proxy_cleanup_val = json!({
                            "port": wsl_port,
                            "elevated": false,
                            "delegatedToSysHotReload": true,
                            "manualFallback": "maint doh restore --full (Admin)",
                        });
                    }
                }
            }

            let hot_reload = if mutated {
                signal_hot_reload(main_dir)
            } else {
                json!({ "user": false, "sys": false })
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "dryRun": !mutated,
                "persisted": mutated,
                "policyLocalPath": local_p.display().to_string(),
                "portsJsonPath": ports_path.display().to_string(),
                "networkSsotPath": simulated.network_ssot_path,
                "networkProfile": simulated.network_profile,
                "portsConfigWritten": mutated && next_ports_opt.is_some(),
                "dohConfigWritten": mutated && next_doh_opt.is_some(),
                "proxyCleanup": proxy_cleanup_val,
                "portProxyCleanup": port_proxy_cleanup_val,
                "tzBaselineRestored": tz_baseline_restored,
                "hotReloadSignaled": hot_reload,
            }))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_net_config action `{action}`"),
        )),
    }
}

fn handle_maint_maintain(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing action".to_owned()))?;
    let dry_run = args
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(default_dry_run);
    let approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_mut = !dry_run && approve;

    match action {
        "autogc" => {
            let categories: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let only_zone_ids: Vec<String> = match args.get("onlyZones") {
                Some(v) if !v.is_null() => {
                    let arr = v.as_array().ok_or_else(|| {
                        DispatchErr::Protocol(-32602, "`onlyZones` must be an array".to_owned())
                    })?;
                    let pol_cur = maint_core::pool::global_policy_pool()
                        .snapshot_for(main_dir)?
                        .policy;
                    let valid_zones = effective_recognition_zones(&pol_cur);
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        let raw = item.as_str().ok_or_else(|| {
                            DispatchErr::Protocol(
                                -32602,
                                "`onlyZones` elements must be strings".to_owned(),
                            )
                        })?;
                        let norm = raw.trim().to_ascii_lowercase();
                        let known = maint_analytics::scan_zones::ScanZone::from_id(raw).is_some()
                            || valid_zones.iter().any(|z| z.id.eq_ignore_ascii_case(&norm));
                        if !known {
                            return Err(DispatchErr::Protocol(
                                -32602,
                                format!("unknown scan zone `{raw}`"),
                            ));
                        }
                        parsed.push(norm);
                    }
                    parsed
                }
                _ => Vec::new(),
            };
            let mut opts = AutoGcOpts::new(main_dir);
            opts.out_dir_override = Some(out_dir);
            opts.approve = allow_mut;
            opts.auto_safe_tier1 =
                allow_mut && args.get("allSafe").and_then(Value::as_bool).unwrap_or(true);
            opts.auto_compact_cold = allow_mut
                && args
                    .get("autoCompactCold")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            opts.include_dormant_scan = args
                .get("includeDormantScan")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.force_cargo_sweep = args
                .get("forceCargoSweep")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.compact_only = args
                .get("compactOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.ignore_boot_quiet = args
                .get("ignoreBootQuiet")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.ignore_hw_guard = args
                .get("ignoreHwGuard")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.categories = categories;
            opts.only_zone_ids = only_zone_ids;
            opts.include_wsl = args
                .get("includeWsl")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            opts.watermark_mode_override = args.get("watermarkMode").and_then(Value::as_str);
            opts.yellow_gb_override = args.get("yellowGb").and_then(Value::as_f64);
            opts.red_gb_override = args.get("redGb").and_then(Value::as_f64);
            opts.yellow_pct_override = args.get("yellowPct").and_then(Value::as_f64);
            opts.red_pct_override = args.get("redPct").and_then(Value::as_f64);
            opts.dry_run = !allow_mut;
            let res = run_auto_gc(&opts)?;
            let reclaimed_mb: f64 = res.executed.iter().map(|e| e.reclaimed_mb).sum();
            Ok(json!({
                "ok": true,
                "action": "autogc",
                "dryRun": !allow_mut,
                "watermark": res.watermark,
                "totalReclaimableGb": res.total_reclaimable_gb,
                "reclaimedMb": reclaimed_mb,
                "candidateCount": res.candidates.len(),
                "executedCount": res.executed.len(),
            }))
        }
        "dedup" => {
            let pol = maint_core::pool::global_policy_pool()
                .snapshot_for(main_dir)?
                .policy;
            if allow_mut {
                pol.require_mutation_safelist()?;
            }
            let scan_root = args
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| PathBuf::from(expand_env_vars(s)))
                .or_else(|| pol.resolved_dev_drive())
                .ok_or_else(|| {
                    DispatchErr::Protocol(
                        -32602,
                        "missing `path` (and no Dev Drive configured)".to_owned(),
                    )
                })?;
            let min_kb = args.get("minKb").and_then(Value::as_u64).unwrap_or(64);
            let algo = DedupAlgo::from_str_opt(args.get("algo").and_then(Value::as_str));
            let requested_mode = DedupExecutionMode::from_str_opt(
                args.get("mode")
                    .and_then(Value::as_str)
                    .or(Some("auto_by_volume")),
            );
            let eff_mode = if allow_mut {
                requested_mode
            } else {
                DedupExecutionMode::DryRun
            };
            let max_groups = args
                .get("maxGroupsReported")
                .and_then(Value::as_u64)
                .unwrap_or(50) as usize;
            let rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: scan_root,
                    min_kb,
                    refs_clone: eff_mode == DedupExecutionMode::RefsClone,
                    execution_mode: eff_mode,
                    dry_run: !allow_mut,
                    ignore_hw_guard: args
                        .get("ignoreHwGuard")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    cache_dir: Some(out_dir.join("state")),
                    algo,
                    scan_backend: maint_win32::VolumeScanBackend::Auto,
                    max_groups_reported: max_groups,
                },
            )?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "clean" => {
            let categories: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| vec!["A1".to_owned(), "A3".to_owned()]);
            let rep = run_clean(CleanOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                categories,
                paths: Vec::new(),
                approve: allow_mut,
                max_temp_days: 7,
                include_wsl: args
                    .get("includeWsl")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "governor" => {
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("mcp")
                .to_owned();
            let rep = run_runtime_governor(&GovernorOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                reason: &reason,
                dry_run: !allow_mut,
                force_memcache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            })?;
            serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "distill" => {
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("audit");
            let policy = maint_core::pool::global_policy_pool()
                .snapshot_for(main_dir)?
                .policy;
            if matches!(mode, "export-ir" | "seal" | "restore") {
                let agent = args.get("agent").and_then(Value::as_str);
                let session_id = args.get("sessionId").and_then(Value::as_str);
                let archive_id = args.get("archiveId").and_then(Value::as_str);
                let query = args.get("query").and_then(Value::as_str);
                let sources: Vec<PathBuf> = args
                    .get("sources")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(PathBuf::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let res = run_session_lifecycle_op(&SessionLifecycleOpts {
                    out_dir,
                    policy: &policy,
                    mode,
                    agent,
                    session_id,
                    archive_id,
                    query,
                    sources: &sources,
                    allow_mut,
                })?;
                return Ok(res);
            }
            let eff_mode = match mode {
                "audit" | "audit-only" => mode,
                "distill" | "clean" => {
                    if allow_mut {
                        mode
                    } else {
                        "audit"
                    }
                }
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_maintain distill mode `{other}`"),
                    ));
                }
            };
            let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
            let rep = run_unified_pipeline(&UnifiedPipelineOpts {
                mode: eff_mode,
                home: &home,
                out_dir,
                policy_cfg: &policy.gemini_governance,
                main_dir: Some(main_dir),
                policy: Some(&policy),
                skip_magpie: false,
                magpie_csv_file: None,
                full_ledger_sync: false,
            })?;
            let mut val = serde_json::to_value(rep)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))?;
            if let Some(obj) = val.as_object_mut() {
                if let Some(paths) = obj.get("lzxPendingPaths").and_then(Value::as_array) {
                    let count = paths.len();
                    obj.insert("lzxPendingCount".to_owned(), json!(count));
                    obj.remove("lzxPendingPaths");
                }
            }
            Ok(val)
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_maintain action `{action}`"),
        )),
    }
}

fn handle_maint_reports(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| DispatchErr::Protocol(-32602, "missing kind".to_owned()))?;
    let section = args
        .get("section")
        .and_then(Value::as_str)
        .unwrap_or("summary");
    if !matches!(
        section,
        "summary"
            | "agent"
            | "trace"
            | "categories"
            | "daily"
            | "recent"
            | "insights"
            | "kpis"
            | "curves"
            | "domains"
            | "openmetrics"
            | "otlp"
            | "schema"
            | "all"
            | "tiers"
            | "reclaim"
            | "search"
            | "archives"
            | "gateway"
    ) {
        return Err(DispatchErr::Protocol(
            -32602,
            format!("unknown report section `{section}`"),
        ));
    }
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
    let hours = args.get("hours").and_then(Value::as_i64).unwrap_or(24);
    let compact = args.get("compact").and_then(Value::as_bool).unwrap_or(true);
    match kind {
        "logs" => {
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let level = args
                .get("level")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let component = args
                .get("component")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let op_id = args
                .get("opId")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let an = get_maint_log_analytics(
                Some(out_dir),
                main_dir,
                &LogFilterOpts {
                    hours,
                    levels: level.into_iter().collect(),
                    components: component.into_iter().collect(),
                    domains: domain.into_iter().collect(),
                    op_id: op_id.clone(),
                    include_external: false,
                },
            )?;
            match section {
                "agent" => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
                    }
                    Ok(obj)
                }
                "trace" => {
                    let tr: Vec<String> = an
                        .op_trace
                        .iter()
                        .take(limit)
                        .map(|t| {
                            let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                            format!(
                                "{hms} [{}|{}|{}] {}",
                                t.level,
                                t.component,
                                t.event,
                                maint_core::truncate_chars_ellipsis(&t.message, 160)
                            )
                        })
                        .collect();
                    Ok(json!({
                        "ok": true,
                        "opId": op_id,
                        "count": tr.len(),
                        "trace": tr,
                    }))
                }
                "recent" => {
                    if compact {
                        let rec: Vec<Value> = an
                            .recent_warn_errors
                            .iter()
                            .take(limit)
                            .map(|r| {
                                let hms = r.ts.get(11..19).unwrap_or(&r.ts);
                                json!({
                                    "ts": hms,
                                    "lvl": r.level,
                                    "dom": r.domain,
                                    "ev": r.event,
                                    "op": r.op_id,
                                    "msg": maint_core::truncate_chars_ellipsis(&r.message, 160),
                                })
                            })
                            .collect();
                        Ok(json!({
                            "ok": true,
                            "verdict": an.triage_verdict,
                            "hours": an.window_hours,
                            "recentWarnErrors": rec,
                        }))
                    } else {
                        Ok(json!({
                            "ok": true,
                            "triageVerdict": an.triage_verdict,
                            "windowHours": an.window_hours,
                            "recentWarnErrors": an.recent_warn_errors.into_iter().take(limit).collect::<Vec<_>>(),
                        }))
                    }
                }
                "categories" | "insights" => Ok(json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
                    "externalAnomalies": an.external_anomalies.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "all" => serialize_tool_result(an),
                _ if compact => {
                    let mut obj = format_logs_agent_summary_value(&an, &op_id);
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("ok".to_owned(), json!(true));
                    }
                    Ok(obj)
                }
                _ => Ok(json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "windowHours": an.window_hours,
                    "totalMatchedEvents": an.total_matched_events,
                    "warnErrorCount": an.warn_error_count,
                    "byLevel": an.by_level,
                    "byDomain": an.by_domain,
                    "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
                    "recentIncidents": an.recent_incidents.into_iter().take(limit).collect::<Vec<_>>(),
                })),
            }
        }
        "memcache" => {
            let built = build_maint_mem_cache_report(out_dir, main_dir, hours, None)?;
            match section {
                "all" => serialize_tool_result(built.analytics),
                _ => Ok(json!({ "ok": true, "summary": built.analytics.summary })),
            }
        }
        "gc" => {
            let built = build_maint_gc_trend_report(out_dir, main_dir, false)?;
            let an = built.analytics;
            match section {
                "categories" => Ok(json!({
                    "ok": true,
                    "byCategory": an.by_category.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "daily" => Ok(json!({
                    "ok": true,
                    "dailySeries": an.daily_series.into_iter().rev().take(limit).collect::<Vec<_>>(),
                })),
                "recent" => Ok(json!({
                    "ok": true,
                    "recentRuns": an.recent_runs.into_iter().take(limit).collect::<Vec<_>>(),
                })),
                "insights" => Ok(json!({
                    "ok": true,
                    "insights": an.insights,
                    "summary": an.summary,
                })),
                "all" => serialize_tool_result(an),
                _ => Ok(json!({ "ok": true, "summary": an.summary, "insights": an.insights })),
            }
        }
        "sessions" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let agent_filter = args
                .get("agent")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match section {
                "search" => {
                    let con = open_sessions_catalog_readonly(out_dir)?;
                    let hits = search_sessions_fts(&con, query, agent_filter, limit.max(1))?;
                    Ok(json!({
                        "ok": true,
                        "query": query,
                        "agent": agent_filter,
                        "count": hits.len(),
                        "hits": hits,
                    }))
                }
                "archives" => {
                    let con = open_sessions_catalog_readonly(out_dir)?;
                    let archives = list_cold_archives(&con, limit.max(1))?;
                    Ok(json!({
                        "ok": true,
                        "count": archives.len(),
                        "archives": archives,
                    }))
                }
                "gateway" => {
                    let pol = cached_policy_or_default(main_dir);
                    let paths = OutPaths::new(out_dir);
                    let ir_path = paths.sessions_ir_jsonl();
                    Ok(json!({
                        "ok": true,
                        "activeGateway": pol.session_governance.active_gateway(),
                        "gateways": pol.session_governance.gateway_interop,
                        "sessionsCatalogPath": paths.sessions_catalog_sqlite().display().to_string(),
                        "sessionsIrPath": ir_path.display().to_string(),
                        "sessionsIrExists": ir_path.is_file(),
                    }))
                }
                "tiers" | "reclaim" => {
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    let cands: Vec<Value> = v
                        .get("reclaimCandidates")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter(|item| {
                                    agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                                })
                                .take(limit)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(json!({
                        "ok": true,
                        "generatedAt": v.get("generatedAt"),
                        "tiers": v.get("tiers"),
                        "reclaimSummary": v.get("reclaimSummary"),
                        "reclaimCandidates": cands,
                    }))
                }
                _ => {
                    let p = OutPaths::new(out_dir).sessions_analytics_latest();
                    let v: Value = read_json_no_bom(&p)?;
                    if section == "all" {
                        return Ok(v);
                    }
                    let agents = v.get("agents").and_then(Value::as_array).map(|arr| {
                        Value::Array(
                            arr.iter()
                                .filter(|item| {
                                    agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                                })
                                .take(limit)
                                .cloned()
                                .collect(),
                        )
                    });
                    Ok(json!({
                        "ok": true,
                        "generatedAt": v.get("generatedAt"),
                        "totals": v.get("totals"),
                        "tiers": v.get("tiers"),
                        "reclaimSummary": v.get("reclaimSummary"),
                        "agents": agents.unwrap_or_else(|| v.get("agents").cloned().unwrap_or(Value::Null)),
                    }))
                }
            }
        }
        "digest" => {
            #[cfg(feature = "telemetry-digest")]
            {
                let window = args
                    .get("window")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let days = args.get("days").and_then(Value::as_f64);
                let from_utc = args
                    .get("fromUtc")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let to_utc = args
                    .get("toUtc")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let bucket = args
                    .get("bucket")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let tz_offset_minutes = args
                    .get("tzOffsetMinutes")
                    .and_then(Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let refresh = args
                    .get("refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let explicit_hours = args.get("hours").and_then(Value::as_i64);
                let is_default_window = window.is_none()
                    && days.is_none()
                    && from_utc.is_none()
                    && to_utc.is_none()
                    && explicit_hours.is_none();
                let write_artifacts = refresh
                    || (is_default_window
                        && !OutPaths::new(out_dir)
                            .telemetry_digest_latest_json()
                            .is_file());
                let query = DigestWindowQuery {
                    preset: window,
                    days,
                    hours: explicit_hours,
                    from_utc,
                    to_utc,
                    bucket,
                    tz_offset_minutes,
                    week_start_day: None,
                };
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &query,
                    None,
                    write_artifacts,
                )?;
                let d = built.digest;
                match section {
                    "kpis" => Ok(json!({
                        "ok": true,
                        "schemaVersion": d.schema_version,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "kpis": d.kpis,
                    })),
                    "curves" => Ok(json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "curves": d.curves,
                    })),
                    "domains" => Ok(json!({
                        "ok": true,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "domains": d.domains,
                    })),
                    "openmetrics" => Ok(json!({
                        "ok": true,
                        "contentType": "application/openmetrics-text; version=1.0.0; charset=utf-8",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "openmetrics": render_openmetrics_1_0(&d),
                    })),
                    "otlp" => Ok(json!({
                        "ok": true,
                        "contentType": "application/json",
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "otlp": build_otlp_metrics_json(&d),
                    })),
                    "schema" => Ok(json!({
                        "ok": true,
                        "schema": build_telemetry_json_schema_2020_12(),
                    })),
                    "all" => serialize_tool_result(d),
                    _ => Ok(json!({
                        "ok": true,
                        "schemaVersion": d.schema_version,
                        "generatedAtUtc": d.generated_at_utc,
                        "window": d.window,
                        "kpis": d.kpis,
                        "curves": d.curves,
                        "insights": d.insights,
                        "artifacts": {
                            "jsonPath": d.artifacts.json,
                            "mdPath": d.artifacts.markdown,
                            "openmetricsPath": d.artifacts.openmetrics,
                            "otlpJsonPath": d.artifacts.otlp_json,
                            "historyJsonl": d.artifacts.history_jsonl,
                            "pushStreamPath": OutPaths::new(out_dir).telemetry_push_stream_jsonl().display().to_string(),
                        }
                    })),
                }
            }
            #[cfg(not(feature = "telemetry-digest"))]
            {
                let _ = (main_dir, out_dir);
                Err(DispatchErr::Protocol(
                    -32601,
                    "telemetry-digest feature is not compiled into this binary".to_owned(),
                ))
            }
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown report kind `{kind}`"),
        )),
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
    let typed: A = if args.is_null() {
        A::default()
    } else {
        serde_json::from_value(args.clone())
            .map_err(|e| DispatchErr::Protocol(-32602, format!("invalid params: {e}")))?
    };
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
    let typed: A = if args.is_null() {
        A::default()
    } else {
        serde_json::from_value(args.clone())
            .map_err(|e| DispatchErr::Protocol(-32602, format!("invalid params: {e}")))?
    };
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
struct EmptyArgs {}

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
    _a: EmptyArgs,
    main_dir: &Path,
    _out_dir: &Path,
) -> std::result::Result<Value, DispatchErr> {
    let pol = cached_policy_or_default(main_dir);
    serialize_tool_result(run_tasks_status(main_dir, &pol, true)?)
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

fn read_mcp_resource_bounded(path: &Path) -> maint_core::error::Result<String> {
    const MAX_MCP_RESOURCE_BYTES: usize = 2 * 1024 * 1024;
    let txt = read_utf8_no_bom(path)?;
    if txt.len() <= MAX_MCP_RESOURCE_BYTES {
        return Ok(txt);
    }
    let mut cut = MAX_MCP_RESOURCE_BYTES;
    while cut > 0 && !txt.is_char_boundary(cut) {
        cut -= 1;
    }
    Ok(format!(
        "{}\n\n[... truncated at {} bytes by MCP resource guard; inspect full file at {}]",
        &txt[..cut],
        cut,
        path.display()
    ))
}

fn is_tool_exposed(name: &str, ctx: &McpExposureContext) -> bool {
    match name {
        "maint_audit" | "maint_reports" | "maint_plan" => true,
        "maint_maintain" | "maint_zones" | "maint_apply_plan" => ctx.expose_mutations,
        "maint_net_config" | "maint_rollback_plan" => {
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
        | "maint_eventlog" => ctx.profile == McpExposureProfile::Full,
        "maint_net_verify" => ctx.profile == McpExposureProfile::Full && ctx.proxy_configured,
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
            let scope_raw = args.get("scope").and_then(Value::as_str).unwrap_or("Quick");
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
            let no_wsl = args.get("noWsl").and_then(Value::as_bool).unwrap_or(true);
            let include_context = args
                .get("includeContext")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let all_zones = args
                .get("allZones")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let res = run_audit(&AuditOpts {
                main_dir,
                out_dir_override: Some(out_dir),
                scope,
                no_wsl,
                quiet: true,
                agent_summary: true,
                include_context,
                all_zones,
            })?;
            serde_json::from_str::<Value>(&res.agent_summary_json)
                .map_err(|e| DispatchErr::Tool(ToolRpcErr(map_error_envelope(e.into()))))
        }
        "maint_plan" => {
            let tgt_raw = args
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("clean");
            let tgt = match tgt_raw {
                "clean" => CliPlanTarget::Clean,
                "autogc" => CliPlanTarget::Autogc,
                "dedup" => CliPlanTarget::Dedup,
                "sessions" => CliPlanTarget::Sessions,
                "all" => CliPlanTarget::All,
                other => {
                    return Err(DispatchErr::Protocol(
                        -32602,
                        format!("unknown maint_plan target `{other}`"),
                    ));
                }
            };
            let cats: Vec<String> = args
                .get("categories")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let reclaim_cats: Vec<String> = args
                .get("reclaimCategories")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let include_cold_seal = args.get("includeColdSeal").and_then(Value::as_bool);
            let dedup_root_buf = args
                .get("dedupRoot")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| PathBuf::from(expand_env_vars(s)));
            let dedup_min_kb = args.get("dedupMinKb").and_then(Value::as_u64);
            let dedup_algo = args.get("dedupAlgo").and_then(Value::as_str);
            let dedup_mode = args.get("dedupMode").and_then(Value::as_str);
            let summary_only = args
                .get("summaryOnly")
                .and_then(Value::as_bool)
                .unwrap_or(ctx.summary_only_plans);
            let max_steps = args.get("maxSteps").and_then(Value::as_u64).unwrap_or(25) as usize;
            let plan = build_plan_from_scan_opts(&PlanBuildOpts {
                main_dir,
                out_dir,
                target: tgt,
                categories: &cats,
                max_temp_days: 7,
                include_cold_seal,
                reclaim_categories: &reclaim_cats,
                dedup_root: dedup_root_buf.as_deref(),
                dedup_min_kb,
                dedup_algo,
                dedup_mode,
            })?;
            let saved = out_dir.join("plans").join(format!("{}.json", plan.plan_id));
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
            let plan_path = args
                .get("planPath")
                .and_then(Value::as_str)
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let approve = args
                .get("approve")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dry_run = args
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(!approve || ctx.default_dry_run);
            Ok(apply_plan_file(
                Path::new(plan_path),
                out_dir,
                dry_run,
                approve,
            )?)
        }
        "maint_rollback_plan" => {
            let plan_path = args
                .get("planPath")
                .and_then(Value::as_str)
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing planPath".to_owned()))?;
            let dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
            Ok(rollback_plan_file(Path::new(plan_path), out_dir, dry_run)?)
        }
        "maint_reports" => handle_maint_reports(args, main_dir, out_dir),
        "maint_maintain" => handle_maint_maintain(args, main_dir, out_dir, ctx.default_dry_run),
        "maint_zones" => handle_maint_zones(args, main_dir, ctx.default_dry_run),
        "maint_extensions" => {
            let act = args.get("action").and_then(Value::as_str).unwrap_or("list");
            if !ctx.expose_mutations && !matches!(act, "list" | "show" | "discover_optional") {
                return Err(DispatchErr::Protocol(
                    -32601,
                    "mutating `maint_extensions` actions are disabled (expose_mutation_tools=false)"
                        .to_owned(),
                ));
            }
            handle_maint_extensions(args, main_dir, ctx.default_dry_run)
        }
        "maint_config" => {
            let act = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("inventory");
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
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| DispatchErr::Protocol(-32602, "missing target".to_owned()))?;
            if !dynamic_inspect_targets(ctx).contains(&target) {
                return Err(DispatchErr::Protocol(
                    -32602,
                    format!("inspect target `{target}` is unavailable in current host context"),
                ));
            }
            if target == "extensions" {
                let act_raw = args.get("action").and_then(Value::as_str).unwrap_or("list");
                let act = match act_raw {
                    "discover_optional" | "list" => act_raw,
                    other => {
                        return Err(DispatchErr::Protocol(
                            -32602,
                            format!("unknown maint_inspect(extensions) action `{other}`"),
                        ));
                    }
                };
                return handle_maint_extensions(&json!({ "action": act }), main_dir, true);
            }
            let mapped = match target {
                "capabilities" => "maint_capabilities",
                "daemons" => "maint_daemon_status",
                "tasks" => "maint_tasks_status",
                "context" => "maint_context",
                "dedup" => "maint_dedup",
                "path_collisions" => "maint_path_collisions",
                "eventlog" => "maint_eventlog",
                "net" => "maint_net_verify",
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
        "maint_path_collisions" => invoke_typed(args, exec_path_collisions),
        "maint_eventlog" => invoke_typed(args, exec_eventlog),
        "maint_dedup" => invoke_typed_ctx(args, main_dir, out_dir, exec_dedup),
        #[cfg(feature = "dev-ops")]
        "maint_changelog_preview" => {
            let root = crate::ops_deploy::resolve_repo_root()?;
            let since = args.get("since").and_then(Value::as_str);
            let to = args.get("to").and_then(Value::as_str).unwrap_or("HEAD");
            serialize_tool_result(crate::ops_changelog::run_changelog_preview(
                &root, since, to,
            )?)
        }
        "maint_context" => invoke_typed_ctx(args, main_dir, out_dir, exec_context),
        "maint_net_verify" => invoke_typed_ctx(args, main_dir, out_dir, exec_net_verify),
        "maint_tasks_status" => invoke_typed_ctx(args, main_dir, out_dir, exec_tasks_status),
        "maint_verify_prod" => invoke_typed_ctx(args, main_dir, out_dir, exec_verify_prod),
        "maint_releases" => {
            let act = args.get("action").and_then(Value::as_str).unwrap_or("list");
            match act {
                "list" => Ok(crate::ops_deploy::run_releases_list(main_dir, out_dir)?),
                "show" => {
                    let ver = args.get("version").and_then(Value::as_str);
                    Ok(crate::ops_deploy::run_releases_show(main_dir, ver)?)
                }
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
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": true },
                    "resources": { "subscribe": true, "listChanged": true },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "Maint",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": cached_defs(true) })),
        "resources/list" => rpc_ok(id, json!({ "resources": cached_defs(false) })),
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
            let Some(_uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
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
            match get_mcp_prompt(name, args) {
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
        let _ = out_dir;
        return Vec::new();
    }
    let mut notify_uris: BTreeSet<String> = BTreeSet::new();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "tools/call" {
        let name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        let persisted = resp
            .and_then(|r| r.pointer("/result/structuredContent/persisted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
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
                    }
                    if subscribed_uris.contains("maint://config/extensions") {
                        notify_uris.insert("maint://config/extensions".to_owned());
                    }
                }
                "maint_extensions" => {
                    for u in ["maint://config/extensions", "maint://config/target/policy"] {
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
                "maint_maintain" | "maint_apply_plan" | "maint_reports" => {
                    for u in subscribed_uris {
                        if u.starts_with("maint://reports/") || u.starts_with("maint://analytics/")
                        {
                            notify_uris.insert(u.clone());
                        }
                    }
                }
                _ => {}
            }
        } else if name == "maint_reports"
            && req
                .pointer("/params/arguments/kind")
                .and_then(Value::as_str)
                == Some("digest")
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
        }
    }
    #[cfg(feature = "telemetry-digest")]
    {
        let cur_seq = read_latest_push_seq(out_dir);
        if cur_seq > *last_push_seq {
            *last_push_seq = cur_seq;
            for u in subscribed_uris {
                if u.starts_with("maint://telemetry/") {
                    notify_uris.insert(u.clone());
                }
            }
        }
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, last_push_seq);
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
    let resp = handle_jsonrpc_value_with_profile(req, main_dir, out_dir, profile_override);
    let notifs = collect_updated_resource_notifications(
        req,
        resp.as_ref(),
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
                last_ctx = cur_ctx;
                let notif = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                });
                writeln!(out, "{}", serde_json::to_string(&notif)?)?;
            }
            for rn in resource_notifs {
                writeln!(out, "{}", serde_json::to_string(&rn)?)?;
            }
            out.flush()?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::capabilities::{build_capability_registry, init_maint_home, ProbeSnapshot};

    #[test]
    fn mcp_v2_dynamic_tools_resources_prompts_and_zone_registration_work() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        let Some(dir) = td else { return };
        let home = dir.path().join("home");
        let out_dir = dir.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let init_r = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            &home,
            &out_dir,
        );
        assert!(init_r
            .as_ref()
            .and_then(|v| v.pointer("/result/capabilities/resources"))
            .is_some());

        let notif = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &home,
            &out_dir,
        );
        assert!(notif.is_none());

        // Standard profile dynamically exposes 10-tool surface (including maint_net_config and maint_config).
        let list_std = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &home,
            &out_dir,
        );
        let tools_std = list_std
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array);
        assert_eq!(tools_std.map_or(0, Vec::len), 10);
        assert!(tools_std.is_some_and(|arr| {
            arr.iter()
                .all(|t| t.pointer("/annotations/readOnlyHint").is_some())
        }));

        // MCP maint_net_config supports preset listing and custom/normalized local_ports persistence.
        let net_presets = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": { "name": "maint_net_config", "arguments": { "action": "list_presets" } }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            net_presets
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/presets"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            4
        );
        let net_apply = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "tools/call",
                "params": {
                    "name": "maint_net_config",
                    "arguments": {
                        "action": "apply_preset",
                        "preset": "local_ports",
                        "dryRun": false,
                        "approve": true
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            net_apply
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(home.join("config").join("ports.json").is_file());

        // Core profile reduces surface further to 6 tools.
        let list_core = handle_jsonrpc_value_with_profile(
            &json!({"jsonrpc":"2.0","id":21,"method":"tools/list"}),
            &home,
            &out_dir,
            Some(McpExposureProfile::Core),
        );
        assert_eq!(
            list_core
                .as_ref()
                .and_then(|v| v.pointer("/result/tools"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            6
        );

        // Resources & Prompts work offline.
        let res_r = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"maint://config/zones"}}),
            &home,
            &out_dir,
        );
        assert!(res_r
            .as_ref()
            .and_then(|v| v.pointer("/result/contents/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("os_temp")));

        let prompt_r = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"maint_routine_checkup","arguments":{"scope":"Full"}}}),
            &home,
            &out_dir,
        );
        assert!(prompt_r
            .as_ref()
            .and_then(|v| v.pointer("/result/messages/0/content/text"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("Full")));

        // Legacy tool names still dispatch seamlessly via consolidated handler or direct match.
        let call_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "maint_inspect", "arguments": { "target": "capabilities" } }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            call_r
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/ok"))
                .and_then(Value::as_bool),
            Some(true)
        );

        // Register custom zone safely into policy.local.json when dryRun=false + approve=true.
        let z_reg = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "register_zone",
                        "dryRun": false,
                        "approve": true,
                        "zone": { "id": "custom_sdk", "label": "Custom SDK", "ttlHours": 12.0 }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            z_reg
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let wsl_res = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "set_wsl_policy",
                        "dryRun": false,
                        "approve": true,
                        "wslPolicy": { "includeInClean": true, "keepVscVersions": 3 }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            wsl_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            wsl_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/wslClean/keepVscVersions"))
                .and_then(Value::as_u64),
            Some(3)
        );

        let ag_get = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "maint_zones", "arguments": { "action": "get_autogc_policy" } }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            ag_get
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/watermarkMode"))
                .and_then(Value::as_str),
            Some("gb")
        );

        let ag_bad = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "set_autogc_policy",
                        "dryRun": false,
                        "approve": true,
                        "autogcPolicy": { "watermarkYellowGb": 20.0, "watermarkRedGb": 30.0 }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            ag_bad
                .as_ref()
                .and_then(|v| v.pointer("/result/isError"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let ag_set = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "set_autogc_policy",
                        "dryRun": false,
                        "approve": true,
                        "autogcPolicy": { "watermarkMode": "pct", "watermarkYellowPct": 28.0, "watermarkRedPct": 12.0 }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            ag_set
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            ag_set
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/watermarkMode"))
                .and_then(Value::as_str),
            Some("pct")
        );
        assert!(ag_set
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/hotReloadSignaled/user"))
            .and_then(Value::as_bool)
            .is_some());

        // Probe arbitrary directory & register/unregister custom AutoGC path via maint_zones.
        let sample_cache = dir.path().join("custom_sdk_cache");
        assert!(std::fs::create_dir_all(&sample_cache).is_ok());
        assert!(std::fs::write(sample_cache.join("blob.bin"), vec![0xABu8; 8192]).is_ok());
        let probe_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "probe_candidate",
                        "mode": "autogc",
                        "autogcRule": {
                            "id": "ag_custom_sdk",
                            "zoneId": "caches_blindspot",
                            "category": "CustomAutoGc",
                            "title": "Custom SDK Cache",
                            "origin": { "kind": "absolute", "path": sample_cache.display().to_string() },
                            "matcher": { "kind": "dir_size" },
                            "actionTier": "T2_CONFIRM",
                            "actionKind": "RemoveDir",
                            "safeAuto": false
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            probe_r
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/evaluation/matchedPhysicalBytes"))
                .and_then(Value::as_u64),
            Some(8192)
        );
        let ag_reg = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "register_autogc_path",
                        "dryRun": false,
                        "approve": true,
                        "autogcRule": {
                            "id": "ag_custom_sdk",
                            "zoneId": "caches_blindspot",
                            "category": "CustomAutoGc",
                            "title": "Custom SDK Cache",
                            "origin": { "kind": "absolute", "path": sample_cache.display().to_string() },
                            "matcher": { "kind": "dir_size" },
                            "actionTier": "T2_CONFIRM",
                            "actionKind": "RemoveDir",
                            "safeAuto": false
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            ag_reg
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        let prot_refused = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "register_autogc_path",
                        "dryRun": false,
                        "approve": true,
                        "autogcRule": {
                            "id": "bad_sys_root",
                            "origin": { "kind": "absolute", "path": "C:\\" },
                            "actionKind": "RemoveDir",
                            "safeAuto": true
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            prot_refused
                .as_ref()
                .and_then(|v| v.pointer("/result/isError"))
                .and_then(Value::as_bool),
            Some(true)
        );
        let disc_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": { "action": "discover_autogc_paths", "limit": 5 }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            disc_r
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/ok"))
                .and_then(Value::as_bool),
            Some(true)
        );

        // Structured tool-level MaintErrorEnvelope on protected apply / missing path.
        let err_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "maint_apply_plan", "arguments": { "planPath": "Z:\\missing\\plan.json" } }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            err_r
                .as_ref()
                .and_then(|v| v.pointer("/result/isError"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let unknown_r = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "does_not_exist" }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            unknown_r
                .as_ref()
                .and_then(|v| v.pointer("/error/code"))
                .and_then(Value::as_i64),
            Some(-32601)
        );

        // Dynamic maint_extensions: reject shell wrappers, persist safe adapter & measure, then expose dynamically.
        let bad_measure = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "maint_extensions",
                    "arguments": {
                        "action": "upsert_custom_measure",
                        "dryRun": false,
                        "approve": true,
                        "measure": {
                            "id": "bad_cmd",
                            "phase": "probe",
                            "executable": "cmd.exe",
                            "args": ["/c", "dir"],
                            "timeoutSec": 10,
                            "enabled": true
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            bad_measure
                .as_ref()
                .and_then(|v| v.pointer("/result/isError"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let reg_ad = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "maint_extensions",
                    "arguments": {
                        "action": "upsert_adapter",
                        "dryRun": false,
                        "approve": true,
                        "adapter": {
                            "id": "custom-cli",
                            "kind": "light",
                            "store_paths": ["~/.custom-cli"],
                            "enabled": true
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            reg_ad
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );

        // Once extensions are configured, Standard profile dynamically exposes maint_extensions (10 -> 11 tools).
        let list_dyn = handle_jsonrpc_value(
            &json!({"jsonrpc":"2.0","id":32,"method":"tools/list"}),
            &home,
            &out_dir,
        );
        let tools_dyn = list_dyn
            .as_ref()
            .and_then(|v| v.pointer("/result/tools"))
            .and_then(Value::as_array);
        assert_eq!(tools_dyn.map_or(0, Vec::len), 11);
        assert!(tools_dyn.is_some_and(|arr| {
            arr.iter()
                .any(|t| t.get("name").and_then(Value::as_str) == Some("maint_extensions"))
        }));

        // Explicit dispatch gates: Core rejects Standard/Full-only tools, read-only policy blocks mutations,
        // and maint_maintain(distill, mode="clean") refuses mutation without dryRun=false + approve=true.
        let core_net = handle_jsonrpc_value_with_profile(
            &json!({
                "jsonrpc": "2.0",
                "id": 40,
                "method": "tools/call",
                "params": { "name": "maint_net_config", "arguments": { "action": "get" } }
            }),
            &home,
            &out_dir,
            Some(McpExposureProfile::Core),
        );
        assert_eq!(
            core_net
                .as_ref()
                .and_then(|v| v.pointer("/error/code"))
                .and_then(Value::as_i64),
            Some(-32601)
        );
        let bad_zone = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "maint_maintain",
                    "arguments": { "action": "autogc", "onlyZones": ["Z99_BOGUS"] }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            bad_zone
                .as_ref()
                .and_then(|v| v.pointer("/error/code"))
                .and_then(Value::as_i64),
            Some(-32602)
        );
        let null_id_ping = handle_jsonrpc_value(
            &json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            &home,
            &out_dir,
        );
        assert!(null_id_ping.is_some());

        // Session governance component policy persisted cleanly via maint_extensions
        let sg_res = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": {
                    "name": "maint_extensions",
                    "arguments": {
                        "action": "set_component_policy",
                        "component": "session_governance",
                        "dryRun": false,
                        "approve": true,
                        "config": {
                            "enabled": true,
                            "adapter_discovery_mode": "auto_present_readonly",
                            "autogc_distill_mode": "distill",
                            "parse_cache_max_entries": 4096,
                            "archive_vault": {
                                "enabled": true,
                                "min_cold_days": 30,
                                "zstd_level": 9
                            }
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            sg_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );

        // Seal a sample file via maint_maintain(action="distill", mode="seal"), inspect archives & IR, and restore
        let seal_src = dir.path().join("cold-chat.jsonl");
        let seal_bytes = br#"{"role":"user","text":"Check session catalog search"}
{"role":"agent","text":"FTS5 unicode61 index and FastCDC archive ready."}
"#;
        assert!(std::fs::write(&seal_src, seal_bytes).is_ok());

        let dry_seal = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": {
                    "name": "maint_maintain",
                    "arguments": {
                        "action": "distill",
                        "mode": "seal",
                        "agent": "codex",
                        "sessionId": "mcp-sess-1",
                        "sources": [seal_src.display().to_string()]
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            dry_seal
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/dryRun"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(seal_src.is_file());

        let real_seal = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": {
                    "name": "maint_maintain",
                    "arguments": {
                        "action": "distill",
                        "mode": "seal",
                        "dryRun": false,
                        "approve": true,
                        "agent": "codex",
                        "sessionId": "mcp-sess-1",
                        "sources": [seal_src.display().to_string()]
                    }
                }
            }),
            &home,
            &out_dir,
        );
        let archive_id = real_seal
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/archiveId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        assert!(!archive_id.is_empty());
        assert!(!seal_src.exists());

        let rep_arch = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 53,
                "method": "tools/call",
                "params": {
                    "name": "maint_reports",
                    "arguments": { "kind": "sessions", "section": "archives", "limit": 10 }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            rep_arch
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/count"))
                .and_then(Value::as_u64),
            Some(1)
        );

        let restore_res = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 54,
                "method": "tools/call",
                "params": {
                    "name": "maint_maintain",
                    "arguments": {
                        "action": "distill",
                        "mode": "restore",
                        "dryRun": false,
                        "approve": true,
                        "archiveId": archive_id
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            restore_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/verifiedSha256"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            std::fs::read(&seal_src).ok().as_deref(),
            Some(seal_bytes.as_slice())
        );

        // Compact Agent-first logs report filters domain & clusters dynamic IPs cleanly.
        let logs_dir = out_dir.join("logs");
        let _ = std::fs::create_dir_all(&logs_dir);
        let now_s = maint_core::now_iso_utc();
        let seed_jsonl = format!(
            "{{\"ts\":\"{now_s}\",\"level\":\"WARN\",\"component\":\"maintd-user\",\"event\":\"tz_flap_circuit_open\",\"opId\":\"usr-1\",\"pid\":100,\"elevated\":false,\"message\":\"[TZ_FLAP_CIRCUIT_OPEN] exit ip=198.51.100.1 target=America/New_York cooldown_remaining_sec=120\"}}\n\
             {{\"ts\":\"{now_s}\",\"level\":\"WARN\",\"component\":\"maintd-user\",\"event\":\"tz_flap_circuit_open\",\"opId\":\"usr-2\",\"pid\":100,\"elevated\":false,\"message\":\"[TZ_FLAP_CIRCUIT_OPEN] exit ip=203.0.113.2 target=Europe/London cooldown_remaining_sec=90\"}}\n"
        );
        let _ = std::fs::write(logs_dir.join("maintenance.jsonl"), seed_jsonl);
        let log_rep = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 55,
                "method": "tools/call",
                "params": {
                    "name": "maint_reports",
                    "arguments": { "kind": "logs", "section": "agent", "domain": "NET" }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            log_rep
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/uniqClust"))
                .and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            log_rep
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/clusters/0/cnt"))
                .and_then(Value::as_u64),
            Some(2)
        );
        assert!(log_rep
            .as_ref()
            .and_then(|v| v.pointer("/result/structuredContent/extAnoms"))
            .is_none());

        // MCP host disk presets, governance customization, custom marker upsert/probe, and NTFS dedup flow cleanly.
        let preset_res = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 56,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": { "action": "apply_disk_preset", "preset": "silent_hygiene", "dryRun": false, "approve": true }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            preset_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/preset"))
                .and_then(Value::as_str),
            Some("silent_hygiene")
        );

        let gov_set = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 57,
                "method": "tools/call",
                "params": {
                    "name": "maint_zones",
                    "arguments": {
                        "action": "set_governance_policy",
                        "dryRun": false,
                        "approve": true,
                        "governancePolicy": {
                            "hardwareGuard": { "max_scan_threads": 2 }
                        }
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            gov_set
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/hardwareGuard/max_scan_threads"))
                .and_then(Value::as_u64),
            Some(2)
        );

        let dedup_dir = dir.path().join("dedup_probe");
        let _ = std::fs::create_dir_all(&dedup_dir);
        let _ = std::fs::write(dedup_dir.join("a.bin"), vec![0x77u8; 70 * 1024]);
        let _ = std::fs::write(dedup_dir.join("b.bin"), vec![0x77u8; 70 * 1024]);
        let dedup_res = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 58,
                "method": "tools/call",
                "params": {
                    "name": "maint_maintain",
                    "arguments": {
                        "action": "dedup",
                        "path": dedup_dir.display().to_string(),
                        "minKb": 64,
                        "mode": if maint_win32::is_refs_volume_path(&dedup_dir) { "refs_clone" } else { "ntfs_immutable_hardlink" },
                        "dryRun": false,
                        "approve": true
                    }
                }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            dedup_res
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/duplicateGroups"))
                .and_then(Value::as_u64),
            Some(1)
        );

        // Universal config control plane + telemetry_digest extension + resources/subscribe + digest reports/SVG.
        let cfg_inv = handle_jsonrpc_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 59,
                "method": "tools/call",
                "params": { "name": "maint_config", "arguments": { "action": "inventory" } }
            }),
            &home,
            &out_dir,
        );
        assert_eq!(
            cfg_inv
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/targets"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            7
        );

        let mut subs = BTreeSet::new();
        let mut last_seq = 0_u64;
        let (sub_res, _) = process_mcp_request_with_subscriptions(
            &json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "resources/subscribe",
                "params": { "uri": "maint://config/target/policy" }
            }),
            &home,
            &out_dir,
            None,
            &mut subs,
            &mut last_seq,
        );
        assert!(sub_res.as_ref().and_then(|v| v.get("result")).is_some());

        let (cfg_patch, notifs) = process_mcp_request_with_subscriptions(
            &json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": {
                    "name": "maint_config",
                    "arguments": {
                        "action": "patch",
                        "target": "policy",
                        "pointer": "/telemetry_digest/default_window",
                        "value": "rolling_14d",
                        "dryRun": false,
                        "approve": true
                    }
                }
            }),
            &home,
            &out_dir,
            None,
            &mut subs,
            &mut last_seq,
        );
        assert_eq!(
            cfg_patch
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(notifs.iter().any(|n| {
            n.get("method").and_then(Value::as_str) == Some("notifications/resources/updated")
                && n.pointer("/params/uri").and_then(Value::as_str)
                    == Some("maint://config/target/policy")
        }));

        #[cfg(feature = "telemetry-digest")]
        {
            let rep_om = handle_jsonrpc_value(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 62,
                    "method": "tools/call",
                    "params": {
                        "name": "maint_reports",
                        "arguments": { "kind": "digest", "section": "openmetrics", "window": "rolling_7d", "refresh": true }
                    }
                }),
                &home,
                &out_dir,
            );
            assert!(rep_om
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/openmetrics"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("# EOF")));

            let rep_otlp = handle_jsonrpc_value(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 63,
                    "method": "tools/call",
                    "params": {
                        "name": "maint_reports",
                        "arguments": { "kind": "digest", "section": "otlp", "window": "rolling_7d" }
                    }
                }),
                &home,
                &out_dir,
            );
            assert!(rep_otlp
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/otlp/resourceMetrics/0"))
                .is_some());

            let res_schema = handle_jsonrpc_value(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 64,
                    "method": "resources/read",
                    "params": { "uri": "maint://telemetry/schema" }
                }),
                &home,
                &out_dir,
            );
            assert!(res_schema
                .as_ref()
                .and_then(|v| v.pointer("/result/contents/0/text"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("2020-12")));

            let res_asyncapi = handle_jsonrpc_value(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 65,
                    "method": "resources/read",
                    "params": { "uri": "maint://telemetry/asyncapi" }
                }),
                &home,
                &out_dir,
            );
            assert!(res_asyncapi
                .as_ref()
                .and_then(|v| v.pointer("/result/contents/0/text"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("asyncapi: '3.0.0'")));
        }
    }
}
