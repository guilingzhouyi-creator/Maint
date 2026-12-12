//! OS-agnostic Single Source of Truth (SSOT) for MCP tool capability clusters, canonical `outputSchema`
//! definitions, shared parameter validation, payload ceilings, and secret-safe error envelopes.

use crate::error::MaintErrorEnvelope;
use crate::exec_ctx::ExecutionContext;
use crate::json_val::{mcp_ro_annotations, rpc_err, rpc_ok};
use crate::math::percent_decode;
use crate::redaction::redact_text_cow;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Maximum line size (bytes) accepted from `maint mcp-serve` stdio JSON-RPC input.
pub const MAX_MCP_STDIO_LINE_BYTES: usize = 1024 * 1024;

/// Maximum serialized `structuredContent` payload ceiling before truncation + resource spillover.
pub const MAX_MCP_RESPONSE_BYTES: usize = 1536 * 1024;

/// Supported MCP protocol negotiation order (newest preferred).
pub const SUPPORTED_MCP_VERSIONS: [&str; 4] =
    ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Canonical MCP `logging/setLevel` severity names (RFC 5424 order).
pub const SUPPORTED_MCP_LOG_LEVELS: [&str; 8] = [
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

/// Canonical orthogonal capability clusters governing all 6 physical `maint_*` MCP tools (v1.14.2 converged matrix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolCluster {
    Observe,
    Telemetry,
    Remediate,
    StoragePolicy,
    ControlPlane,
    Extensions,
}

impl McpToolCluster {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Telemetry => "telemetry",
            Self::Remediate => "remediate",
            Self::StoragePolicy => "storage_policy",
            Self::ControlPlane => "control_plane",
            Self::Extensions => "extensions",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Observe => "T0 read-only host governance audits and subsystem runtime inspection",
            Self::Telemetry => {
                "T0 headless telemetry digest, logs analytics, OpenMetrics, OTLP JSON, and FTS5 reports"
            }
            Self::Remediate => {
                "Reversible remediation planning, apply/rollback execution, AutoGC, dedup, and distill"
            }
            Self::StoragePolicy => {
                "Recognition zones, AutoGC policies, custom path rules, and WSL disk governance"
            }
            Self::ControlPlane => {
                "8-domain config control plane, network/DoH/LKG stacks, Dual-IL daemon reload, and tasks"
            }
            Self::Extensions => {
                "Optional agent adapters, companion supervision, session auto-lifecycle, and SubAgent GC"
            }
        }
    }
}

/// Complete array of the 6 canonical MCP clusters in display order.
pub const ALL_MCP_CLUSTERS: [McpToolCluster; 6] = [
    McpToolCluster::Observe,
    McpToolCluster::Telemetry,
    McpToolCluster::Remediate,
    McpToolCluster::StoragePolicy,
    McpToolCluster::ControlPlane,
    McpToolCluster::Extensions,
];

/// SSOT catalog entry describing a canonical `maint_*` MCP tool across stdio and Open Bus HTTP.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolCatalogEntry {
    pub name: &'static str,
    pub cluster: McpToolCluster,
    pub tier: &'static str,
    pub min_profile: &'static str,
    pub http_open_bus: bool,
    pub title: &'static str,
    pub action_subgroups: &'static [&'static str],
}

/// Single Source of Truth registry for all 6 orthogonal `maint_*` MCP cluster tools.
pub const MCP_TOOL_CATALOG: [McpToolCatalogEntry; 6] = [
    McpToolCatalogEntry {
        name: "maint_observe",
        cluster: McpToolCluster::Observe,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Host Governance Audit & Subsystem Inspector",
        action_subgroups: &["audit", "inspect"],
    },
    McpToolCatalogEntry {
        name: "maint_telemetry",
        cluster: McpToolCluster::Telemetry,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Inspect Headless Telemetry & Analytics Reports",
        action_subgroups: &["logs", "memcache", "gc", "sessions", "digest"],
    },
    McpToolCatalogEntry {
        name: "maint_remediate",
        cluster: McpToolCluster::Remediate,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Plan, Apply, Rollback & Execute Maintenance",
        action_subgroups: &[
            "plan",
            "apply_plan",
            "rollback_plan",
            "autogc",
            "clean",
            "dedup",
            "governor",
            "distill",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_storage_policy",
        cluster: McpToolCluster::StoragePolicy,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Manage Recognition Zones & Disk Governance",
        action_subgroups: &[
            "list",
            "validate",
            "register_zone",
            "unregister_zone",
            "register_rule",
            "unregister_rule",
            "register_autogc_path",
            "unregister_autogc_path",
            "get_wsl_policy",
            "set_wsl_policy",
            "get_autogc_policy",
            "set_autogc_policy",
            "list_presets",
            "apply_disk_preset",
            "get_governance_policy",
            "set_governance_policy",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_control_plane",
        cluster: McpToolCluster::ControlPlane,
        tier: "T2_ELEVATED",
        min_profile: "standard",
        http_open_bus: true,
        title: "Unified Config, Network, Daemon & Tasks Control Plane",
        action_subgroups: &[
            "config.inventory",
            "config.domains",
            "config.get",
            "config.validate",
            "config.schema",
            "config.doctor",
            "config.set",
            "config.patch",
            "config.reset_overlay",
            "net.get",
            "net.list_presets",
            "net.apply_preset",
            "net.set_config",
            "net.get_stacks",
            "net.sync_stacks",
            "net.register_stack",
            "net.remove_stack",
            "net.rollback_stacks",
            "net.compile_diagnostics",
            "net.lkg_history",
            "net.diff_stacks",
            "net.rollback_lkg_gen",
            "daemon.status",
            "daemon.reload",
            "tasks.status",
            "tasks.register",
            "tasks.unregister",
            "tasks.run",
            "tasks.stop",
            "tasks.enable",
            "tasks.disable",
            "tasks.install_all",
            "tasks.uninstall_all",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_extensions",
        cluster: McpToolCluster::Extensions,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: false,
        title: "Manage Agent Adapters & Optional Extensions",
        action_subgroups: &[
            "list",
            "show",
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
            "list_companions",
            "topology",
            "companion_logs",
            "upsert_companion",
            "remove_companion",
            "pause_companion",
            "resume_companion",
            "circuit_reset",
            "sync_companion",
            "stop_companion",
            "set_component_policy",
            "get_session_lifecycle",
            "set_session_lifecycle",
            "list_session_presets",
            "apply_session_preset",
            "upsert_adapter_rule",
            "remove_adapter_rule",
            "preview_session_lifecycle",
            "get_subagent_gc",
            "set_subagent_gc",
            "preview_subagent_gc",
        ],
    },
];

/// Look up SSOT catalog metadata by canonical tool name.
#[must_use]
pub fn mcp_catalog_entry(name: &str) -> Option<&'static McpToolCatalogEntry> {
    MCP_TOOL_CATALOG.iter().find(|e| e.name == name)
}

/// Look up canonical [`McpToolCluster`] by tool name.
#[must_use]
pub fn mcp_tool_cluster(name: &str) -> Option<McpToolCluster> {
    mcp_catalog_entry(name).map(|e| e.cluster)
}

/// Parsed `maint://...{?...}` resource URI splitting canonical base URI and decoded query parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMaintResourceUri<'a> {
    pub raw: &'a str,
    pub base: &'a str,
    pub query: BTreeMap<String, String>,
}

/// Parse an exact or templated `maint://...` URI (supporting RFC 6570 `{?...}` runtime queries).
#[must_use]
pub fn parse_maint_resource_uri(uri: &str) -> ParsedMaintResourceUri<'_> {
    let mut query = BTreeMap::new();
    let base = match uri.split_once('?') {
        Some((b, q)) => {
            for pair in q.split('&') {
                if pair.trim().is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let key = percent_decode(k);
                let val = percent_decode(v);
                if !key.trim().is_empty() {
                    query.insert(key, val);
                }
            }
            b
        }
        None => uri,
    };
    ParsedMaintResourceUri {
        raw: uri,
        base,
        query,
    }
}

/// Exposure mode controlling SSOT MCP tool projection for Stdio vs Open Bus HTTP `/mcp`.
#[derive(Debug, Clone, Copy)]
pub enum McpToolProjection<'a> {
    /// Strict T0 read-only projection for Open Bus `POST /mcp`.
    OpenBusReadOnly,
    /// Configurable Stdio MCP profile projection.
    Stdio {
        is_core_profile: bool,
        expose_mutations: bool,
        expose_extensions: bool,
        default_dry_run: bool,
        summary_only_plans: bool,
        inspect_targets: &'a [&'a str],
    },
}

const SSOT_TOOL_MAINT_OBSERVE: &str = r#"{"name":"maint_observe","title":"Host Governance Audit & Subsystem Inspector","description":"Consolidated T0 read-only host audit (`action='audit'`) and dynamic subsystem inspector (`action='inspect'`).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["audit"],"default":"audit"},"cachedOnly":{"type":"boolean","default":false},"scope":{"type":"string","enum":["Quick","Full","Security","Network","Context"],"default":"Quick"},"noWsl":{"type":"boolean","default":true},"includeContext":{"type":"boolean","default":false},"allZones":{"type":"boolean","default":false},"target":{"type":"string","enum":[]},"path":{"type":"string"},"mode":{"type":"string","enum":["audit","autogc"],"default":"audit"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"matcher":{"type":"object"},"minKb":{"type":"integer","default":64},"limit":{"type":"integer","default":100},"maxGroups":{"type":"integer","default":20},"hours":{"type":"integer","default":168},"forceRefresh":{"type":"boolean","default":false},"inspectAction":{"type":"string","enum":["list","show","discover_optional"],"default":"list"},"version":{"type":"string"},"since":{"type":"string"},"to":{"type":"string"},"setupDir":{"type":"string"},"deep":{"type":"boolean","default":false},"expectDaemons":{"type":"boolean","default":false},"expectNetworkProxy":{"type":"boolean","default":false}}}}"#;
const SSOT_TOOL_MAINT_TELEMETRY: &str = r#"{"name":"maint_telemetry","title":"Inspect Headless Telemetry & Analytics Reports","description":"Inspect structured headless reports (`gc`, `memcache`, `logs`, `sessions`, `digest`) including FTS5 session search, normalized telemetry series, OpenMetrics 1.0, OTLP/HTTP JSON, and JSON Schema 2020-12 (zero UI/SVG rendering; T0 read-only unless refresh/push is requested).","inputSchema":{"type":"object","properties":{"kind":{"type":"string","enum":["logs","memcache","gc","sessions","digest"]},"section":{"type":"string","enum":["summary","agent","trace","categories","daily","recent","insights","kpis","curves","domains","openmetrics","otlp","schema","all","tiers","reclaim","subagents","search","archives","gateway","health"],"default":"summary"},"domain":{"type":"string"},"level":{"type":"string"},"component":{"type":"string"},"opId":{"type":"string"},"traceId":{"type":"string"},"scope":{"type":"string","enum":["all","core","third_party"],"default":"all"},"compact":{"type":"boolean","default":true},"includeExternal":{"type":"boolean","default":false},"includeLive":{"type":"boolean","default":false},"syncHistory":{"type":"boolean","default":false},"query":{"type":"string"},"agent":{"type":"string"},"limit":{"type":"integer","default":20},"hours":{"type":"integer","default":24},"window":{"type":"string","enum":["rolling_7d","calendar_week","rolling_24h","24h","rolling_14d","14d","rolling_30d","30d","custom","custom_days"]},"days":{"type":"number"},"fromUtc":{"type":"string"},"toUtc":{"type":"string"},"bucket":{"type":"string","enum":["auto","hour","day"]},"tzOffsetMinutes":{"type":"integer"},"refresh":{"type":"boolean","default":false},"push":{"type":"boolean","default":false}},"required":["kind"]}}"#;
const SSOT_TOOL_MAINT_REMEDIATE: &str = r#"{"name":"maint_remediate","title":"Plan, Apply, Rollback & Execute Maintenance","description":"Unified remediation cluster (`plan` T0 scan; `apply_plan`, `rollback_plan`, `autogc`, `clean`, `dedup`, `governor`, `distill` T1 reversible). Mutating actions default to dryRun=true and require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["plan"],"default":"plan"},"target":{"type":"string","enum":["clean","autogc","dedup","sessions","all"],"default":"clean"},"planPath":{"type":"string"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"summaryOnly":{"type":"boolean","default":false},"maxSteps":{"type":"integer","default":25},"includeColdSeal":{"type":"boolean"},"dedupRoot":{"type":"string"},"dedupMinKb":{"type":"integer","default":256},"dedupMode":{"type":"string","enum":["auto","refs_clone","ntfs_immutable_hardlink","dry_run"]},"categories":{"type":"array","items":{"type":"string"}},"onlyZones":{"type":"array","items":{"type":"string"}},"allZones":{"type":"boolean","default":false},"allSafe":{"type":"boolean","default":true},"autoCompactCold":{"type":"boolean","default":false},"includeDormantScan":{"type":"boolean","default":false},"includeGit":{"type":"boolean","default":false},"forceCargoSweep":{"type":"boolean","default":false},"compactOnly":{"type":"boolean","default":false},"ignoreBootQuiet":{"type":"boolean","default":false},"ignoreHwGuard":{"type":"boolean","default":false},"includeWsl":{"type":"boolean","default":false},"maxTempDays":{"type":"integer","default":7},"path":{"type":"string"},"minKb":{"type":"integer","default":64},"scanBackend":{"type":"string","enum":["auto","mft","worksteal"],"default":"auto"},"maxGroupsReported":{"type":"integer","default":50},"watermarkMode":{"type":"string","enum":["gb","pct"]},"yellowGb":{"type":"number"},"redGb":{"type":"number"},"yellowPct":{"type":"number"},"redPct":{"type":"number"},"forceMemcacheReport":{"type":"boolean","default":false},"forceLogDistill":{"type":"boolean","default":false},"skipWsl":{"type":"boolean","default":false},"wslOnly":{"type":"boolean","default":false},"inferenceOnly":{"type":"boolean","default":false},"immediateIfIdle":{"type":"boolean","default":false},"skipMagpie":{"type":"boolean","default":false},"fullLedgerSync":{"type":"boolean","default":false},"mode":{"type":"string","enum":["audit","distill","clean","export-ir","seal","restore","auto_by_volume","auto","refs_clone","ntfs_immutable_hardlink","dry_run"],"default":"audit"},"agent":{"type":"string"},"sessionId":{"type":"string"},"archiveId":{"type":"string"},"query":{"type":"string"},"sources":{"type":"array","items":{"type":"string"}},"lifecycleAuto":{"type":"boolean","default":false},"forceInterval":{"type":"boolean","default":false},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncDevmem":{"type":"boolean"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"backfillFtsLimit":{"type":"integer","minimum":0},"reason":{"type":"string","default":"mcp"}},"required":["action"]}}"#;
const SSOT_TOOL_MAINT_STORAGE_POLICY: &str = r#"{"name":"maint_storage_policy","title":"Manage Recognition Zones & Disk Governance","description":"List, validate, register/unregister custom recognition zones, cleanup rules, AutoGC paths, disk presets, or customize wsl_clean / autogc / host governance settings in policy.local.json (probes live exclusively on maint_observe).","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","validate","register_zone","unregister_zone","register_rule","unregister_rule","register_autogc_path","unregister_autogc_path","get_wsl_policy","set_wsl_policy","get_autogc_policy","set_autogc_policy","list_presets","apply_disk_preset","get_governance_policy","set_governance_policy"],"default":"list"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false},"zone":{"type":"object"},"rule":{"type":"object"},"autogcRule":{"type":"object"},"wslPolicy":{"type":"object"},"autogcPolicy":{"type":"object"},"preset":{"type":"string","enum":["read_only","silent_hygiene","dev_aggressive"]},"governancePolicy":{"type":"object"},"id":{"type":"string"},"name":{"type":"string"}}}}"#;
const SSOT_TOOL_MAINT_CONTROL_PLANE: &str = r#"{"name":"maint_control_plane","title":"Unified Config, Network, Daemon & Tasks Control Plane","description":"Unified host control plane spanning 8 config domains (`config.*`), network/ports/DoH/LKG stacks (`net.*`), dual-IL daemon status/reload (`daemon.*`), and scheduled task COM lifecycle (`tasks.*`). Mutating actions require dryRun=false + approve=true.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["config.inventory","config.domains","config.get","config.validate","config.schema","config.doctor","net.get","net.list_presets","net.get_stacks","net.compile_diagnostics","net.lkg_history","net.diff_stacks","daemon.status","tasks.status"],"default":"config.inventory"},"target":{"type":"string"},"domain":{"type":"string","enum":["core_host","storage_gc","network","observability_logs","daemon_runtime","sessions_memory","governance_ssot","user_extensions"]},"pointer":{"type":"string"},"view":{"type":"string","enum":["effective","base","local_overlay"],"default":"effective"},"value":{},"fix":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"preset":{"type":"string","enum":["neutral","auto_proxy","local_ports","proxypair_doh"]},"networkProfile":{"type":"object"},"portsConfig":{"type":"object"},"dnsDohConfig":{"type":"object"},"processFamilies":{"type":"object"},"networkStack":{"type":"object"},"stackId":{"type":"string"},"generation":{"type":"integer","minimum":1},"task":{"type":"object"},"registerElevation":{"type":"boolean","default":false},"removeConfig":{"type":"boolean","default":true},"userScope":{"type":"boolean","default":false},"optional":{"type":"boolean","default":false},"owner":{"type":"string"},"logComponent":{"type":"string"},"includeElevated":{"type":"boolean","default":false},"includeDigestTask":{"type":"boolean","default":false},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;
const SSOT_TOOL_MAINT_EXTENSIONS: &str = r#"{"name":"maint_extensions","title":"Manage Agent Adapters & Optional Extensions","description":"Dynamically discover, inspect, add/toggle agent_adapters, optional component policies, SubAgent GC customization, per-adapter rules, session lifecycle presets, companion supervision, and custom command measures.","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["list","show","discover_optional","probe_custom_markers","list_companions","topology","companion_logs","get_session_lifecycle","list_session_presets","preview_session_lifecycle","get_subagent_gc","preview_subagent_gc"],"default":"list"},"id":{"type":"string"},"enabled":{"type":"boolean"},"force":{"type":"boolean","default":false},"mergeObjects":{"type":"boolean","default":true},"adapter":{"type":"object"},"measure":{"type":"object"},"customMarker":{"type":"object"},"companion":{"type":"object"},"userScope":{"type":"boolean","default":false},"waitSec":{"type":"integer","minimum":0},"stopIfDepDown":{"type":"boolean","default":false},"ttlSec":{"type":"integer","minimum":0},"reason":{"type":"string"},"includeAppLogs":{"type":"boolean","default":false},"clusterErrors":{"type":"boolean","default":false},"lines":{"type":"integer","minimum":1,"maximum":500},"component":{"type":"string","enum":["memory_bridge","context_governance","inference_governance","session_governance","session_auto_lifecycle","subagent_gc","agent_storage_governance","telemetry_digest","extras"]},"config":{"type":"object"},"sessionPolicy":{"type":"object"},"subagentGcPolicy":{"type":"object"},"subagentGcMode":{"type":"string","enum":["off","trim_artifacts","quarantine_after_distill","seal_cold_vault"]},"subagentMinAgeDays":{"type":"integer","minimum":1},"preset":{"type":"string","enum":["disabled_readonly","distill_and_lzx","balanced_hygiene","full_lifecycle_vault"]},"adapterId":{"type":"string"},"ruleId":{"type":"string"},"adapterOverride":{"type":"object"},"ruleOverride":{"type":"object"},"extraRule":{"type":"object"},"agents":{"type":"array","items":{"type":"string"}},"reclaimCategories":{"type":"array","items":{"type":"string"}},"includeL1Compact":{"type":"boolean"},"includeL4Seal":{"type":"boolean"},"syncDevmem":{"type":"boolean"},"dryRun":{"type":"boolean","default":true},"approve":{"type":"boolean","default":false}}}}"#;

fn mcp_mut_annotations(destructive: bool, idempotent: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

fn patch_schema_prop(tool: &mut Value, prop: &str, key: &str, val: Value) {
    if let Some(obj) = tool
        .get_mut("inputSchema")
        .and_then(|s| s.get_mut("properties"))
        .and_then(|p| p.get_mut(prop))
        .and_then(Value::as_object_mut)
    {
        obj.insert(key.to_owned(), val);
    }
}

fn cached_base_tool_schema(raw: &str) -> Value {
    use std::sync::OnceLock;
    static OBSERVE: OnceLock<Value> = OnceLock::new();
    static TELEMETRY: OnceLock<Value> = OnceLock::new();
    static REMEDIATE: OnceLock<Value> = OnceLock::new();
    static STORAGE_POLICY: OnceLock<Value> = OnceLock::new();
    static CONTROL_PLANE: OnceLock<Value> = OnceLock::new();
    static EXTENSIONS: OnceLock<Value> = OnceLock::new();
    let parse = || serde_json::from_str(raw).unwrap_or(Value::Null);
    if std::ptr::eq(raw, SSOT_TOOL_MAINT_OBSERVE) {
        OBSERVE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_TELEMETRY) {
        TELEMETRY.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_REMEDIATE) {
        REMEDIATE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_STORAGE_POLICY) {
        STORAGE_POLICY.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_CONTROL_PLANE) {
        CONTROL_PLANE.get_or_init(parse).clone()
    } else if std::ptr::eq(raw, SSOT_TOOL_MAINT_EXTENSIONS) {
        EXTENSIONS.get_or_init(parse).clone()
    } else {
        parse()
    }
}

fn build_projected_tool(
    raw: &str,
    mut_ann: Option<(bool, bool)>,
    tier_override: Option<&str>,
    action_subgroups_override: Option<&[&str]>,
    transports_override: Option<&[&str]>,
) -> Value {
    let mut tool: Value = cached_base_tool_schema(raw);
    if let Some(obj) = tool.as_object_mut() {
        let ann = match mut_ann {
            Some((destructive, idempotent)) => mcp_mut_annotations(destructive, idempotent),
            None => mcp_ro_annotations(),
        };
        obj.insert("annotations".to_owned(), ann);
        let tname = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(entry) = mcp_catalog_entry(&tname) {
            let default_transports: &[&str] = if entry.http_open_bus {
                &["stdio", "http"]
            } else {
                &["stdio"]
            };
            obj.insert(
                "_meta".to_owned(),
                json!({
                    "cluster": entry.cluster.as_str(),
                    "tier": tier_override.unwrap_or(entry.tier),
                    "minProfile": entry.min_profile,
                    "actionSubgroups": action_subgroups_override.unwrap_or(entry.action_subgroups),
                    "transports": transports_override.unwrap_or(default_transports),
                }),
            );
        }
        obj.insert(
            "outputSchema".to_owned(),
            canonical_tool_output_schema(&tname),
        );
    }
    tool
}

/// Project canonical MCP tool definitions cleanly for either Stdio or Open Bus T0 Read-Only `/mcp`.
/// Guarantees Open Bus `_meta.tier`, `_meta.actionSubgroups`, and `inputSchema` stay 100% consistent.
#[must_use]
pub fn project_mcp_tools(projection: McpToolProjection<'_>) -> Value {
    match projection {
        McpToolProjection::OpenBusReadOnly => {
            let mut obs = build_projected_tool(
                SSOT_TOOL_MAINT_OBSERVE,
                None,
                Some("T0_RO"),
                Some(&["audit", "inspect"]),
                Some(&["http"]),
            );
            patch_schema_prop(&mut obs, "action", "enum", json!(["audit", "inspect"]));
            patch_schema_prop(
                &mut obs,
                "target",
                "enum",
                json!([
                    "telemetry_discovery",
                    "daemons",
                    "capabilities",
                    "logs_health",
                    "token_ledger"
                ]),
            );
            patch_schema_prop(&mut obs, "cachedOnly", "default", Value::Bool(true));

            let mut tel = build_projected_tool(
                SSOT_TOOL_MAINT_TELEMETRY,
                None,
                Some("T0_RO"),
                Some(&["digest", "gc", "memcache", "logs", "sessions"]),
                Some(&["stdio", "http"]),
            );
            patch_schema_prop(&mut tel, "refresh", "enum", json!([false]));
            patch_schema_prop(&mut tel, "push", "enum", json!([false]));

            let mut cp = build_projected_tool(
                SSOT_TOOL_MAINT_CONTROL_PLANE,
                None,
                Some("T0_RO"),
                Some(&["config.domains", "config.get"]),
                Some(&["stdio", "http"]),
            );
            patch_schema_prop(
                &mut cp,
                "action",
                "enum",
                json!(["config.domains", "config.get"]),
            );
            patch_schema_prop(&mut cp, "action", "default", json!("config.domains"));
            if let Some(obj) = cp.get_mut("inputSchema").and_then(Value::as_object_mut) {
                obj.insert("required".to_owned(), json!(["action"]));
            }

            Value::Array(vec![tel, obs, cp])
        }
        McpToolProjection::Stdio {
            is_core_profile,
            expose_mutations,
            expose_extensions,
            default_dry_run,
            summary_only_plans,
            inspect_targets,
        } => {
            let mut observe = build_projected_tool(SSOT_TOOL_MAINT_OBSERVE, None, None, None, None);
            patch_schema_prop(&mut observe, "target", "enum", json!(inspect_targets));
            if !is_core_profile {
                patch_schema_prop(&mut observe, "action", "enum", json!(["audit", "inspect"]));
            } else {
                patch_schema_prop(&mut observe, "action", "enum", json!(["audit"]));
            }

            let telemetry = build_projected_tool(SSOT_TOOL_MAINT_TELEMETRY, None, None, None, None);

            let mut remediate = build_projected_tool(
                SSOT_TOOL_MAINT_REMEDIATE,
                Some((expose_mutations, !expose_mutations)),
                if expose_mutations {
                    None
                } else {
                    Some("T0_RO")
                },
                if expose_mutations {
                    None
                } else {
                    Some(&["plan"])
                },
                None,
            );
            if expose_mutations {
                patch_schema_prop(
                    &mut remediate,
                    "dryRun",
                    "default",
                    Value::Bool(default_dry_run),
                );
                patch_schema_prop(
                    &mut remediate,
                    "action",
                    "enum",
                    json!(MCP_TOOL_CATALOG[2].action_subgroups),
                );
            } else {
                patch_schema_prop(
                    &mut remediate,
                    "summaryOnly",
                    "default",
                    Value::Bool(summary_only_plans),
                );
            }

            let mut tools = vec![observe, telemetry, remediate];
            if expose_mutations {
                let mut sp = build_projected_tool(
                    SSOT_TOOL_MAINT_STORAGE_POLICY,
                    Some((false, true)),
                    None,
                    None,
                    None,
                );
                patch_schema_prop(&mut sp, "dryRun", "default", Value::Bool(default_dry_run));
                tools.push(sp);
            }

            if !is_core_profile {
                let cp_ann = if expose_mutations {
                    Some((false, true))
                } else {
                    None
                };
                let cp_actions: &[&str] = if expose_mutations {
                    MCP_TOOL_CATALOG[4].action_subgroups
                } else {
                    &[
                        "config.inventory",
                        "config.domains",
                        "config.get",
                        "config.validate",
                        "config.schema",
                        "config.doctor",
                        "net.get",
                        "net.list_presets",
                        "net.get_stacks",
                        "net.compile_diagnostics",
                        "net.lkg_history",
                        "net.diff_stacks",
                        "daemon.status",
                        "tasks.status",
                    ]
                };
                let mut cp = build_projected_tool(
                    SSOT_TOOL_MAINT_CONTROL_PLANE,
                    cp_ann,
                    if expose_mutations {
                        None
                    } else {
                        Some("T0_RO")
                    },
                    Some(cp_actions),
                    None,
                );
                patch_schema_prop(&mut cp, "dryRun", "default", Value::Bool(default_dry_run));
                if expose_mutations {
                    patch_schema_prop(&mut cp, "action", "enum", json!(cp_actions));
                }
                tools.push(cp);

                if expose_extensions {
                    let ext_ann = if expose_mutations {
                        Some((false, true))
                    } else {
                        None
                    };
                    let ext_actions: &[&str] = if expose_mutations {
                        MCP_TOOL_CATALOG[5].action_subgroups
                    } else {
                        &[
                            "list",
                            "show",
                            "discover_optional",
                            "probe_custom_markers",
                            "list_companions",
                            "topology",
                            "companion_logs",
                            "get_session_lifecycle",
                            "list_session_presets",
                            "preview_session_lifecycle",
                            "get_subagent_gc",
                            "preview_subagent_gc",
                        ]
                    };
                    let mut ext_tool = build_projected_tool(
                        SSOT_TOOL_MAINT_EXTENSIONS,
                        ext_ann,
                        if expose_mutations {
                            None
                        } else {
                            Some("T0_RO")
                        },
                        Some(ext_actions),
                        None,
                    );
                    patch_schema_prop(
                        &mut ext_tool,
                        "dryRun",
                        "default",
                        Value::Bool(default_dry_run),
                    );
                    if expose_mutations {
                        patch_schema_prop(&mut ext_tool, "action", "enum", json!(ext_actions));
                    }
                    tools.push(ext_tool);
                }
            }

            Value::Array(tools)
        }
    }
}

/// Canonical Open Bus T0 telemetry resources list shared across HTTP `/mcp` and stdio discovery alignment.
#[must_use]
pub fn canonical_open_bus_resources(
    telemetry_enabled: bool,
    schema_discovery_enabled: bool,
) -> Value {
    let mut out = vec![
        json!({ "uri": "maint://protocol/catalog", "name": "protocol_catalog", "title": "MCP 6-Cluster Protocol & Tool Governance Matrix", "mimeType": "application/json" }),
        json!({ "uri": "maint://runtime/daemons", "name": "runtime_daemons", "title": "Dual-IL Daemon Live Status & Queue", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/capabilities", "name": "capabilities", "title": "Host Capabilities & Tool Cache Paths", "mimeType": "application/json" }),
        json!({ "uri": "maint://config/domains", "name": "config_domains", "title": "8-Domain Configuration Plane & Generations", "mimeType": "application/json" }),
        json!({ "uri": "maint://logs/health", "name": "logs_health", "title": "Logging Storage Budget, Rotation & Self-Telemetry Health", "mimeType": "application/json" }),
        json!({ "uri": "maint://reports/audit-latest", "name": "audit_latest", "title": "Latest Host Audit Report", "mimeType": "application/json" }),
    ];
    if telemetry_enabled {
        out.extend([
            json!({ "uri": "maint://telemetry/discovery", "name": "telemetry_discovery", "title": "Open Bus Endpoint & Discovery Manifest", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/endpoints", "name": "telemetry_endpoints", "title": "Open Bus HTTP/SSE & Named Pipe Endpoints", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/snapshot", "name": "telemetry_snapshot", "title": "Headless Telemetry Snapshot V1 (JSON)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/series", "name": "telemetry_series", "title": "Normalized Quantitative Series V1 (JSON)", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/openmetrics", "name": "telemetry_openmetrics", "title": "CNCF OpenMetrics 1.0 Exposition Text", "mimeType": "application/openmetrics-text; version=1.0.0; charset=utf-8" }),
            json!({ "uri": "maint://telemetry/otlp-metrics", "name": "telemetry_otlp", "title": "OpenTelemetry OTLP/HTTP JSON Metrics V1", "mimeType": "application/json" }),
            json!({ "uri": "maint://telemetry/otlp-logs", "name": "telemetry_otlp_logs", "title": "OpenTelemetry OTLP/HTTP JSON Logs V1", "mimeType": "application/json" }),
        ]);
        if schema_discovery_enabled {
            out.extend([
                json!({ "uri": "maint://telemetry/schema", "name": "telemetry_schema", "title": "Telemetry JSON Schema Draft 2020-12 Contract", "mimeType": "application/schema+json" }),
                json!({ "uri": "maint://telemetry/asyncapi", "name": "telemetry_asyncapi", "title": "Maint Open Telemetry Bus AsyncAPI 3.0 Spec", "mimeType": "application/yaml" }),
            ]);
        }
    }
    Value::Array(out)
}

/// Canonical Open Bus MCP Resource Templates list shared across HTTP `/mcp` and stdio.
#[must_use]
pub fn canonical_open_bus_resource_templates(telemetry_enabled: bool) -> Value {
    let mut out = vec![json!({
        "uriTemplate": "maint://reports/logs{?hours,domain,level,component,opId,traceId}",
        "name": "reports_logs_filtered",
        "title": "Filtered Maint Log Analytics",
        "mimeType": "application/json"
    })];
    if telemetry_enabled {
        out.extend([
            json!({
                "uriTemplate": "maint://telemetry/snapshot{?window,bucket,hours}",
                "name": "telemetry_snapshot_window",
                "title": "Windowed Telemetry Snapshot",
                "mimeType": "application/json"
            }),
            json!({
                "uriTemplate": "maint://telemetry/series{?window,bucket,domain}",
                "name": "filtered_telemetry_series",
                "title": "Domain-Filtered Telemetry Quantitative Series",
                "mimeType": "application/json"
            }),
        ]);
    }
    Value::Array(out)
}

/// Canonical SSOT validation for `maint_telemetry(kind, section)` across stdio MCP and Open Bus HTTP.
pub fn validate_reports_kind_section(kind: &str, section: &str) -> std::result::Result<(), String> {
    let valid: &[&str] = match kind {
        "logs" => &[
            "summary",
            "agent",
            "trace",
            "categories",
            "recent",
            "insights",
            "health",
            "all",
        ],
        "memcache" => &["summary", "kpis", "curves", "recent", "insights", "all"],
        "gc" => &[
            "summary",
            "categories",
            "daily",
            "recent",
            "insights",
            "all",
        ],
        "sessions" => &[
            "summary",
            "agent",
            "tiers",
            "reclaim",
            "subagents",
            "search",
            "archives",
            "gateway",
            "all",
        ],
        "digest" => &[
            "summary",
            "kpis",
            "curves",
            "domains",
            "insights",
            "openmetrics",
            "otlp",
            "schema",
            "all",
        ],
        other => {
            return Err(format!(
                "unknown report kind `{other}`; expected one of: logs, memcache, gc, sessions, digest"
            ));
        }
    };
    if valid.contains(&section) {
        Ok(())
    } else {
        Err(format!(
            "section `{section}` is invalid for kind `{kind}`; valid sections: {}",
            valid.join(", ")
        ))
    }
}

fn has_non_empty_str(args: &Value, key: &str) -> bool {
    args.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn has_object(args: &Value, key: &str) -> bool {
    args.get(key).is_some_and(Value::is_object)
}

#[derive(Clone, Copy)]
struct ActionReqRule {
    tool: &'static str,
    actions: &'static [&'static str],
    req_strs: &'static [&'static str],
    req_objs: &'static [&'static str],
    req_value: bool,
}

const ACTION_REQ_RULES: &[ActionReqRule] = &[
    ActionReqRule {
        tool: "maint_observe",
        actions: &["inspect"],
        req_strs: &["target"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_remediate",
        actions: &["apply_plan", "rollback_plan"],
        req_strs: &["planPath"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_zone"],
        req_strs: &[],
        req_objs: &["zone"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &[
            "unregister_zone",
            "unregister_rule",
            "unregister_autogc_path",
        ],
        req_strs: &["id"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_rule"],
        req_strs: &[],
        req_objs: &["rule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["register_autogc_path"],
        req_strs: &[],
        req_objs: &["autogcRule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_wsl_policy"],
        req_strs: &[],
        req_objs: &["wslPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_autogc_policy"],
        req_strs: &[],
        req_objs: &["autogcPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["apply_disk_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_storage_policy",
        actions: &["set_governance_policy"],
        req_strs: &[],
        req_objs: &["governancePolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.set"],
        req_strs: &["pointer"],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.patch"],
        req_strs: &[],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["config.reset_overlay"],
        req_strs: &[],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.apply_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.register_stack"],
        req_strs: &[],
        req_objs: &["networkStack"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["net.remove_stack"],
        req_strs: &["stackId"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["tasks.register"],
        req_strs: &[],
        req_objs: &["task"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &[
            "tasks.unregister",
            "tasks.run",
            "tasks.stop",
            "tasks.enable",
            "tasks.disable",
        ],
        req_strs: &["target"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &[
            "show",
            "toggle_adapter",
            "remove_adapter",
            "toggle_custom_measure",
            "remove_custom_measure",
            "remove_custom_marker",
            "remove_companion",
            "pause_companion",
            "resume_companion",
            "circuit_reset",
            "sync_companion",
            "stop_companion",
        ],
        req_strs: &["id"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_component_policy"],
        req_strs: &["component"],
        req_objs: &["config"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_session_lifecycle"],
        req_strs: &[],
        req_objs: &["sessionPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["apply_session_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["set_subagent_gc"],
        req_strs: &[],
        req_objs: &["subagentGcPolicy"],
        req_value: false,
    },
];

/// Action-scoped required-field pre-validation for all 6 orthogonal cluster tools before handler dispatch.
pub fn validate_clustered_action_args(
    tool_name: &str,
    action: &str,
    args: &Value,
) -> std::result::Result<(), String> {
    if tool_name == "maint_control_plane"
        && matches!(
            action,
            "config.set" | "config.patch" | "config.reset_overlay"
        )
        && !has_non_empty_str(args, "target")
        && !has_non_empty_str(args, "domain")
    {
        return Err(format!(
            "maint_control_plane action `{action}` requires non-empty `target` or `domain`"
        ));
    }
    if tool_name == "maint_observe"
        && action == "inspect"
        && args.get("target").and_then(Value::as_str) == Some("probe_candidate")
        && !has_non_empty_str(args, "path")
        && !has_object(args, "autogcRule")
        && !has_object(args, "rule")
    {
        return Err(
            "maint_observe(inspect, target=probe_candidate) requires one of: path, autogcRule, rule"
                .to_owned(),
        );
    }
    for rule in ACTION_REQ_RULES {
        if rule.tool == tool_name && rule.actions.contains(&action) {
            for &key in rule.req_strs {
                if !has_non_empty_str(args, key) {
                    return Err(format!(
                        "{tool_name} action `{action}` requires non-empty `{key}`"
                    ));
                }
            }
            for &key in rule.req_objs {
                if !has_object(args, key) {
                    return Err(format!(
                        "{tool_name} action `{action}` requires `{key}` object"
                    ));
                }
            }
            if rule.req_value && args.get("value").is_none() {
                return Err(format!("{tool_name} action `{action}` requires `value`"));
            }
        }
    }
    Ok(())
}

/// Build a canonical Draft 2020-12 `outputSchema` object from typed property tuples.
#[must_use]
pub fn build_output_schema(fields: &[(&str, &str)], required: &[&str]) -> Value {
    let mut props = serde_json::Map::with_capacity(fields.len() + 2);
    props.insert("ok".to_owned(), json!({ "type": "boolean" }));
    props.insert("truncated".to_owned(), json!({ "type": "boolean" }));
    for &(name, ty) in fields {
        let mut entry = serde_json::Map::with_capacity(1);
        entry.insert("type".to_owned(), Value::String(ty.to_owned()));
        props.insert(name.to_owned(), Value::Object(entry));
    }
    let req: Vec<Value> = if required.is_empty() {
        vec![Value::String("ok".to_owned())]
    } else {
        required
            .iter()
            .map(|r| Value::String((*r).to_owned()))
            .collect()
    };
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": req,
        "additionalProperties": true,
        "properties": Value::Object(props)
    })
}

/// Canonical shared `outputSchema` for any of the 6 physical cluster `maint_*` tools (used by both stdio & HTTP `/mcp`).
#[must_use]
pub fn canonical_tool_output_schema(name: &str) -> Value {
    match name {
        "maint_observe" => build_output_schema(
            &[
                ("verdict", "string"),
                ("scope", "string"),
                ("constraints", "object"),
                ("triage", "object"),
                ("summary", "object"),
                ("target", "string"),
                ("version", "string"),
                ("binaryStale", "boolean"),
                ("exists", "boolean"),
                ("collisionCount", "integer"),
                ("report", "object"),
            ],
            &["ok"],
        ),
        "maint_telemetry" => build_output_schema(
            &[
                ("enabled", "boolean"),
                ("skipped", "boolean"),
                ("schemaVersion", "string"),
                ("generatedAtUtc", "string"),
                ("window", "object"),
                ("kpis", "object"),
                ("curves", "array"),
                ("domains", "object"),
                ("summary", "object"),
                ("insights", "array"),
                ("openmetrics", "string"),
                ("otlp", "object"),
                ("schema", "object"),
                ("artifacts", "object"),
                ("pushOutcome", "object"),
                ("nextCursor", "string"),
            ],
            &["ok"],
        ),
        "maint_remediate" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("planPath", "string"),
                ("planId", "string"),
                ("stepCount", "integer"),
                ("estimatedMb", "number"),
                ("plan", "object"),
                ("appliedCount", "integer"),
                ("skippedCount", "integer"),
                ("restoredCount", "integer"),
                ("failedCount", "integer"),
                ("rollbackManifestPath", "string"),
                ("reclaimableGb", "number"),
                ("reclaimedMb", "number"),
                ("watermark", "string"),
                ("verdict", "string"),
            ],
            &["ok"],
        ),
        "maint_storage_policy" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("zones", "array"),
                ("rules", "array"),
                ("candidates", "array"),
            ],
            &["ok"],
        ),
        "maint_control_plane" => build_output_schema(
            &[
                ("action", "string"),
                ("target", "string"),
                ("domain", "string"),
                ("targets", "array"),
                ("domains", "array"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("diffs", "array"),
                ("preset", "string"),
                ("hotReloadSignaled", "object"),
                ("signaled", "object"),
                ("tasks", "array"),
                ("healthyCount", "integer"),
            ],
            &["ok"],
        ),
        "maint_extensions" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("adapters", "array"),
                ("companions", "array"),
            ],
            &["ok"],
        ),
        _ => build_output_schema(&[], &["ok"]),
    }
}

/// Redact secret/credential fragments inside a typed [`MaintErrorEnvelope`].
#[must_use]
pub fn redact_error_envelope(mut env: MaintErrorEnvelope) -> MaintErrorEnvelope {
    env.message = redact_text_cow(&env.message).into_owned();
    env.hint = redact_text_cow(&env.hint).into_owned();
    env
}

/// Build and redact a [`MaintErrorEnvelope`] from an optional downcast [`crate::error::MaintError`],
/// falling back cleanly for untyped errors without duplicating boilerplate across frontends.
#[must_use]
pub fn build_redacted_error_envelope(
    me_opt: Option<&crate::error::MaintError>,
    fallback_msg: impl FnOnce() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let mut slot = Some(fallback_msg);
    build_redacted_error_envelope_dyn(
        me_opt,
        &mut || slot.take().map_or_else(String::new, |f| f()),
        fallback_hint,
    )
}

#[inline(never)]
fn build_redacted_error_envelope_dyn(
    me_opt: Option<&crate::error::MaintError>,
    fallback_msg: &mut dyn FnMut() -> String,
    fallback_hint: &str,
) -> MaintErrorEnvelope {
    let raw = match me_opt {
        Some(me) => me.to_envelope(),
        None => MaintErrorEnvelope {
            ok: false,
            exit_code: 1,
            error_code: "E_RUNTIME".to_owned(),
            message: fallback_msg(),
            retryable: false,
            hint: fallback_hint.to_owned(),
        },
    };
    redact_error_envelope(raw)
}

/// Construct the canonical `maint://protocol/catalog` payload describing the 6 MCP clusters & profile matrix.
#[must_use]
pub fn build_mcp_protocol_catalog_payload(exposure_profile: &str, expose_mutations: bool) -> Value {
    let clusters: Vec<Value> = ALL_MCP_CLUSTERS
        .iter()
        .map(|c| {
            let tools: Vec<&'static McpToolCatalogEntry> = MCP_TOOL_CATALOG
                .iter()
                .filter(|t| t.cluster == *c)
                .collect();
            json!({
                "id": c.as_str(),
                "description": c.description(),
                "toolCount": tools.len(),
                "tools": tools,
            })
        })
        .collect();
    json!({
        "ok": true,
        "schemaVersion": "1.0",
        "protocolVersions": SUPPORTED_MCP_VERSIONS,
        "activeProfile": exposure_profile,
        "exposeMutations": expose_mutations,
        "limits": {
            "maxStdioLineBytes": MAX_MCP_STDIO_LINE_BYTES,
            "maxResponseBytes": MAX_MCP_RESPONSE_BYTES
        },
        "clusters": clusters
    })
}

struct JsonByteCounter(usize);

impl std::io::Write for JsonByteCounter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[inline]
fn serialized_json_len<T: Serialize + ?Sized>(val: &T) -> Option<usize> {
    let mut cw = JsonByteCounter(0);
    serde_json::to_writer(&mut cw, val).ok().map(|()| cw.0)
}

/// Bound oversized MCP `structuredContent` responses cleanly without blowing stdout/HTTP buffers.
/// When serialized length exceeds `max_bytes`, shrinks large array properties inside the top-level object
/// (or nested `"report"`/`"analytics"`/`"plan"` maps) and stamps `truncated = true` + `truncateReason`.
#[must_use]
pub fn bound_mcp_response_payload(
    mut payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, bool) {
    let cur_len = serialized_json_len(&payload).unwrap_or(0);
    if cur_len <= max_bytes {
        return (payload, false);
    }

    let mut truncated = false;
    fn shrink_arrays(obj: &mut serde_json::Map<String, Value>, cap: usize, changed: &mut bool) {
        for val in obj.values_mut() {
            if let Value::Array(arr) = val {
                if arr.len() > cap {
                    arr.truncate(cap);
                    *changed = true;
                }
            } else if let Value::Object(inner) = val {
                for iv in inner.values_mut() {
                    if let Value::Array(arr) = iv {
                        if arr.len() > cap {
                            arr.truncate(cap);
                            *changed = true;
                        }
                    }
                }
            }
        }
    }

    if let Some(obj) = payload.as_object_mut() {
        for cap in [200usize, 50, 15, 3] {
            shrink_arrays(obj, cap, &mut truncated);
            if serialized_json_len(&obj).unwrap_or(0) <= max_bytes {
                break;
            }
        }
        obj.insert("truncated".to_owned(), Value::Bool(true));
        obj.insert(
            "truncateReason".to_owned(),
            Value::String("payload_ceiling".to_owned()),
        );
        obj.insert("maxResponseBytes".to_owned(), Value::from(max_bytes as u64));
        if let Some(uri) = overflow_resource_uri {
            obj.insert(
                "overflowResourceUri".to_owned(),
                Value::String(uri.to_owned()),
            );
        }
        truncated = true;
    }

    if serialized_json_len(&payload).unwrap_or(usize::MAX) > max_bytes {
        let fallback = json!({
            "ok": payload.get("ok").and_then(Value::as_bool).unwrap_or(true),
            "truncated": true,
            "truncateReason": "payload_ceiling_summary",
            "maxResponseBytes": max_bytes,
            "overflowResourceUri": overflow_resource_uri,
        });
        return (fallback, true);
    }

    (payload, truncated)
}

/// Negotiate the highest mutually supported MCP protocol version.
#[must_use]
pub fn negotiate_mcp_protocol_version(requested: &str) -> &'static str {
    SUPPORTED_MCP_VERSIONS
        .iter()
        .copied()
        .find(|&v| v == requested)
        .unwrap_or(SUPPORTED_MCP_VERSIONS[0])
}

/// Filter and optionally compact an MCP `tools/list` array for progressive token-light discovery.
pub fn filter_mcp_tools(
    tools: Value,
    cluster: Option<&str>,
    compact: bool,
) -> std::result::Result<Value, String> {
    if let Some(c) = cluster {
        if !ALL_MCP_CLUSTERS.iter().any(|k| k.as_str() == c) {
            return Err(format!(
                "unknown MCP cluster `{c}` (expected: observe, telemetry, remediate, storage_policy, control_plane, extensions)"
            ));
        }
    }
    let Value::Array(items) = tools else {
        return Ok(tools);
    };
    let mut out = Vec::with_capacity(items.len());
    for mut item in items {
        if let Some(target_cluster) = cluster {
            let item_cluster = item.pointer("/_meta/cluster").and_then(Value::as_str);
            if item_cluster != Some(target_cluster) {
                continue;
            }
        }
        if compact {
            if let Some(obj) = item.as_object_mut() {
                obj.remove("inputSchema");
                obj.remove("outputSchema");
            }
        }
        out.push(item);
    }
    Ok(Value::Array(out))
}

/// Format a successful MCP `tools/call` result with payload bounding, optional `resource_link`, and `structuredContent`.
#[must_use]
pub fn format_mcp_tool_call_ok(
    raw_payload: Value,
    link_info: Option<(&str, &str)>,
    timestamp_iso: &str,
) -> Value {
    let (payload, _trunc) = bound_mcp_response_payload(
        raw_payload,
        MAX_MCP_RESPONSE_BYTES,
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
                "lastModified": timestamp_iso
            }
        }));
    }
    json!({
        "content": content,
        "structuredContent": payload,
        "isError": false
    })
}

/// Format a secret-redacted MCP `tools/call` application error envelope (`isError: true`).
#[must_use]
pub fn format_mcp_tool_call_err(env: MaintErrorEnvelope) -> Value {
    let clean_env = redact_error_envelope(env);
    let err_text = serde_json::to_string(&clean_env).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": err_text }],
        "structuredContent": clean_env,
        "isError": true
    })
}

/// Format a canonical MCP `resources/read` result object.
#[must_use]
pub fn format_mcp_resource_read_ok(uri: &str, mime: &str, text: String) -> Value {
    json!({
        "contents": [{
            "uri": uri,
            "mimeType": mime,
            "text": text
        }]
    })
}

/// Shared transport-neutral error for [`McpBackendEngine::call_tool`].
pub enum McpToolCallErr {
    Protocol(i64, String),
    Envelope(MaintErrorEnvelope),
}

/// Shared transport-neutral return type for [`McpBackendEngine::call_tool`].
pub type McpToolCallResult =
    std::result::Result<(Value, Option<(&'static str, &'static str)>), McpToolCallErr>;

/// Transport-neutral MCP server backend implemented by stdio `maint mcp-serve` and Open Bus `POST /mcp`.
pub trait McpBackendEngine {
    fn initialize_result(&mut self, negotiated_version: &str) -> Value;
    fn set_log_level(&mut self, _level: &str) -> std::result::Result<(), (i64, String)> {
        Ok(())
    }
    fn list_tools(&mut self) -> Value;
    fn call_tool(&mut self, name: &str, args: &Value) -> McpToolCallResult;
    fn call_tool_with_ctx(
        &mut self,
        _ctx: &mut ExecutionContext<'_>,
        name: &str,
        args: &Value,
    ) -> McpToolCallResult {
        self.call_tool(name, args)
    }
    fn list_resources(&mut self) -> Value;
    fn list_resource_templates(&mut self) -> Value;
    fn read_resource(&mut self, uri: &str) -> std::result::Result<(String, String), (i64, String)>;
    fn list_prompts(&mut self) -> Value;
    fn get_prompt(&mut self, name: &str, args: &Value)
        -> std::result::Result<Value, (i64, String)>;
    fn subscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/subscribe not supported on this transport".to_owned(),
        ))
    }
    fn unsubscribe_resource(&mut self, _uri: &str) -> std::result::Result<(), (i64, String)> {
        Err((
            -32601,
            "resources/unsubscribe not supported on this transport".to_owned(),
        ))
    }
}

/// Unified JSON-RPC 2.0 frame dispatcher shared by stdio `maint mcp-serve` and Open Bus `POST /mcp`.
/// Returns `None` for notifications (requests without `"id"`).
pub fn dispatch_mcp_jsonrpc(
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    timestamp_iso: &str,
) -> Option<Value> {
    let mut ctx = ExecutionContext::batch_readonly(
        req.pointer("/params/_meta/traceId").and_then(Value::as_str),
        None,
    );
    dispatch_mcp_jsonrpc_with_ctx(req, backend, &mut ctx, timestamp_iso)
}

/// Transport-neutral JSON-RPC 2.0 frame dispatcher bound to an explicit [`ExecutionContext`].
/// Carries cooperative cancellation, causal `traceId`/`opId`, and real-time `StreamSink` progress.
pub fn dispatch_mcp_jsonrpc_with_ctx(
    req: &Value,
    backend: &mut dyn McpBackendEngine,
    ctx: &mut ExecutionContext<'_>,
    timestamp_iso: &str,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(rpc_err(Value::Null, -32600, "invalid JSON-RPC request"));
    };
    let id = obj.get("id")?.clone();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_err(
            id,
            -32600,
            "invalid JSON-RPC version (expected 2.0)",
        ));
    }
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let resp = match method {
        "ping" => rpc_ok(id, json!({})),
        "initialize" => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            let negotiated = negotiate_mcp_protocol_version(requested);
            rpc_ok(id, backend.initialize_result(negotiated))
        }
        "logging/setLevel" => {
            let Some(level) = req.pointer("/params/level").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.level"));
            };
            if !SUPPORTED_MCP_LOG_LEVELS.contains(&level) {
                return Some(rpc_err(
                    id,
                    -32602,
                    &format!("unsupported logging level `{level}`"),
                ));
            }
            match backend.set_log_level(level) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "tools/list" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let cluster = params
                .get("cluster")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let compact = params
                .get("compact")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tools = backend.list_tools();
            match filter_mcp_tools(tools, cluster, compact) {
                Ok(filtered) => rpc_ok(id, json!({ "tools": filtered })),
                Err(msg) => rpc_err(id, -32602, &msg),
            }
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(tname) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.name"));
            };
            let targs = params.get("arguments").unwrap_or(&Value::Null);
            match backend.call_tool_with_ctx(ctx, tname, targs) {
                Ok((raw_payload, link_info)) => rpc_ok(
                    id,
                    format_mcp_tool_call_ok(raw_payload, link_info, timestamp_iso),
                ),
                Err(McpToolCallErr::Protocol(code, msg)) => {
                    rpc_err(id, code, redact_text_cow(&msg).as_ref())
                }
                Err(McpToolCallErr::Envelope(env)) => rpc_ok(id, format_mcp_tool_call_err(env)),
            }
        }
        "resources/list" => rpc_ok(id, json!({ "resources": backend.list_resources() })),
        "resources/templates/list" => rpc_ok(
            id,
            json!({ "resourceTemplates": backend.list_resource_templates() }),
        ),
        "resources/read" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            match backend.read_resource(uri) {
                Ok((mime, text)) => rpc_ok(id, format_mcp_resource_read_ok(uri, &mime, text)),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "resources/subscribe" => {
            let Some(uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            match backend.subscribe_resource(uri) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "resources/unsubscribe" => {
            let Some(_uri) = req.pointer("/params/uri").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.uri"));
            };
            match backend.unsubscribe_resource(_uri) {
                Ok(()) => rpc_ok(id, json!({})),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "prompts/list" => rpc_ok(id, json!({ "prompts": backend.list_prompts() })),
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(pname) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "missing params.name"));
            };
            let pargs = params.get("arguments").unwrap_or(&Value::Null);
            match backend.get_prompt(pname, pargs) {
                Ok(val) => rpc_ok(id, val),
                Err((code, msg)) => rpc_err(id, code, &msg),
            }
        }
        "" => rpc_err(id, -32600, "missing JSON-RPC method"),
        _ => rpc_err(id, -32601, &format!("method not found: {method}")),
    };
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_catalog_covers_all_6_cluster_tools() {
        assert_eq!(MCP_TOOL_CATALOG.len(), 6);
        let mut seen = std::collections::BTreeSet::new();
        for c in ALL_MCP_CLUSTERS {
            assert_eq!(
                MCP_TOOL_CATALOG.iter().filter(|e| e.cluster == c).count(),
                1,
                "cluster `{}` must map to 1 canonical tool",
                c.as_str()
            );
        }
        for e in MCP_TOOL_CATALOG {
            assert!(seen.insert(e.name), "duplicate tool in SSOT: {}", e.name);
            let schema = canonical_tool_output_schema(e.name);
            assert!(
                schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some_and(|p| p.contains_key("ok")),
                "tool `{}` outputSchema missing ok",
                e.name
            );
        }
    }

    #[test]
    fn reports_validation_accepts_known_and_rejects_bad_sections() {
        assert!(validate_reports_kind_section("digest", "openmetrics").is_ok());
        assert!(validate_reports_kind_section("logs", "trace").is_ok());
        assert!(validate_reports_kind_section("logs", "openmetrics").is_err());
        assert!(validate_reports_kind_section("bogus", "summary").is_err());
    }

    #[test]
    fn action_validation_guards_missing_required_fields() {
        assert!(
            validate_clustered_action_args("maint_control_plane", "config.set", &json!({}))
                .is_err()
        );
        assert!(validate_clustered_action_args(
            "maint_control_plane",
            "config.set",
            &json!({"target":"policy","pointer":"/a","value":1})
        )
        .is_ok());
        assert!(validate_clustered_action_args("maint_storage_policy", "list", &json!({})).is_ok());
        assert!(validate_clustered_action_args(
            "maint_storage_policy",
            "unregister_rule",
            &json!({})
        )
        .is_err());
        assert!(validate_clustered_action_args("maint_observe", "inspect", &json!({})).is_err());
    }

    #[test]
    fn payload_bounding_truncates_oversized_arrays_gracefully() {
        let big: Vec<String> = (0..2000).map(|i| format!("entry-{i:04}-padding")).collect();
        let val = json!({ "ok": true, "rows": big });
        let (bounded, was_trunc) =
            bound_mcp_response_payload(val, 4096, Some("maint://reports/logs"));
        assert!(was_trunc);
        assert_eq!(
            bounded.get("truncated").and_then(Value::as_bool),
            Some(true)
        );
        let serialized = serde_json::to_string(&bounded).unwrap_or_default();
        assert!(serialized.len() <= 4096);
    }

    #[test]
    fn filter_mcp_tools_supports_cluster_and_compact_disclosure() {
        let tools = json!([
            {
                "name": "maint_observe",
                "_meta": { "cluster": "observe" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            },
            {
                "name": "maint_telemetry",
                "_meta": { "cluster": "telemetry" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            }
        ]);
        let obs = filter_mcp_tools(tools.clone(), Some("observe"), true).unwrap_or(Value::Null);
        let arr = obs.as_array().map_or(&[][..], Vec::as_slice);
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("name").and_then(Value::as_str),
            Some("maint_observe")
        );
        assert!(arr[0].get("inputSchema").is_none());
        assert!(filter_mcp_tools(tools, Some("nonexistent"), false).is_err());
    }
}
