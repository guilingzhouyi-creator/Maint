//! OS-agnostic Single Source of Truth (SSOT) for MCP tool capability clusters, canonical `outputSchema`
//! definitions, shared parameter validation, payload ceilings, and secret-safe error envelopes.

use crate::error::MaintErrorEnvelope;
use crate::json_val::{rpc_err, rpc_ok};
use crate::redaction::redact_text_cow;
use serde::Serialize;
use serde_json::{json, Value};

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

/// Canonical orthogonal capability clusters governing all `maint_*` MCP tools (transition baseline for v1.14.x).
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

/// Single Source of Truth registry for all 13 `maint_*` MCP tools.
pub const MCP_TOOL_CATALOG: [McpToolCatalogEntry; 13] = [
    McpToolCatalogEntry {
        name: "maint_audit",
        cluster: McpToolCluster::Observe,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Run Host Governance Audit",
        action_subgroups: &["Quick", "Full", "Security", "Network", "Context"],
    },
    McpToolCatalogEntry {
        name: "maint_inspect",
        cluster: McpToolCluster::Observe,
        tier: "T0_RO",
        min_profile: "standard",
        http_open_bus: true,
        title: "Consolidated Subsystem Inspector",
        action_subgroups: &[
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
            "telemetry_discovery",
            "logs_health",
            "probe_candidate",
            "autogc_paths",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_reports",
        cluster: McpToolCluster::Telemetry,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: true,
        title: "Inspect Headless Telemetry & Analytics Reports",
        action_subgroups: &["logs", "memcache", "gc", "sessions", "digest"],
    },
    McpToolCatalogEntry {
        name: "maint_plan",
        cluster: McpToolCluster::Remediate,
        tier: "T0_RO",
        min_profile: "core",
        http_open_bus: false,
        title: "Build Reversible Remediation Plan",
        action_subgroups: &["clean", "autogc", "dedup", "sessions", "all"],
    },
    McpToolCatalogEntry {
        name: "maint_apply_plan",
        cluster: McpToolCluster::Remediate,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Apply Fingerprinted Remediation Plan",
        action_subgroups: &["apply"],
    },
    McpToolCatalogEntry {
        name: "maint_rollback_plan",
        cluster: McpToolCluster::Remediate,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Rollback Applied Plan",
        action_subgroups: &["rollback"],
    },
    McpToolCatalogEntry {
        name: "maint_maintain",
        cluster: McpToolCluster::Remediate,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Execute Maintenance Action",
        action_subgroups: &["autogc", "clean", "dedup", "governor", "distill"],
    },
    McpToolCatalogEntry {
        name: "maint_zones",
        cluster: McpToolCluster::StoragePolicy,
        tier: "T1_REVERSIBLE",
        min_profile: "core",
        http_open_bus: false,
        title: "Manage Recognition Zones & Disk Governance",
        action_subgroups: &["read_validate", "registry_mutate", "policy_presets"],
    },
    McpToolCatalogEntry {
        name: "maint_config",
        cluster: McpToolCluster::ControlPlane,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: true,
        title: "Inspect & Patch Maint Configuration",
        action_subgroups: &["read_validate", "overlay_mutate"],
    },
    McpToolCatalogEntry {
        name: "maint_net_config",
        cluster: McpToolCluster::ControlPlane,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: false,
        title: "Configure Network, Ports & DoH Policy",
        action_subgroups: &["read_probe", "preset_config", "stack_lkg"],
    },
    McpToolCatalogEntry {
        name: "maint_daemon_reload",
        cluster: McpToolCluster::ControlPlane,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: false,
        title: "Hot-Reload Resident Daemons",
        action_subgroups: &["reload"],
    },
    McpToolCatalogEntry {
        name: "maint_tasks",
        cluster: McpToolCluster::ControlPlane,
        tier: "T2_ELEVATED",
        min_profile: "standard",
        http_open_bus: false,
        title: "Manage Scheduled Task Lifecycle",
        action_subgroups: &["status", "single_task_ops", "catalog_batch"],
    },
    McpToolCatalogEntry {
        name: "maint_extensions",
        cluster: McpToolCluster::Extensions,
        tier: "T1_REVERSIBLE",
        min_profile: "standard",
        http_open_bus: false,
        title: "Manage Agent Adapters & Optional Extensions",
        action_subgroups: &[
            "discover_inspect",
            "adapter_rules",
            "companions",
            "session_subagent_lifecycle",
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

/// Canonical SSOT validation for `maint_reports(kind, section)` across stdio MCP and Open Bus HTTP.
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
        tool: "maint_config",
        actions: &["set"],
        req_strs: &["pointer"],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_config",
        actions: &["patch"],
        req_strs: &[],
        req_objs: &[],
        req_value: true,
    },
    ActionReqRule {
        tool: "maint_config",
        actions: &["reset_overlay"],
        req_strs: &[],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["register_zone"],
        req_strs: &[],
        req_objs: &["zone"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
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
        tool: "maint_zones",
        actions: &["register_rule"],
        req_strs: &[],
        req_objs: &["rule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["register_autogc_path"],
        req_strs: &[],
        req_objs: &["autogcRule"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["set_wsl_policy"],
        req_strs: &[],
        req_objs: &["wslPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["set_autogc_policy"],
        req_strs: &[],
        req_objs: &["autogcPolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["apply_disk_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_zones",
        actions: &["set_governance_policy"],
        req_strs: &[],
        req_objs: &["governancePolicy"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_net_config",
        actions: &["apply_preset"],
        req_strs: &["preset"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_net_config",
        actions: &["register_stack"],
        req_strs: &[],
        req_objs: &["networkStack"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_net_config",
        actions: &["remove_stack"],
        req_strs: &["stackId"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_tasks",
        actions: &["register"],
        req_strs: &[],
        req_objs: &["task"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_tasks",
        actions: &["unregister", "run", "stop", "enable", "disable"],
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

/// Action-scoped required-field pre-validation for overloaded `action` tools before executing handler logic.
/// Preserves existing tool names while tightening contract errors cleanly with `-32602`-compatible messages.
pub fn validate_clustered_action_args(
    tool_name: &str,
    action: &str,
    args: &Value,
) -> std::result::Result<(), String> {
    if tool_name == "maint_config"
        && matches!(action, "set" | "patch" | "reset_overlay")
        && !has_non_empty_str(args, "target")
        && !has_non_empty_str(args, "domain")
    {
        return Err(format!(
            "maint_config action `{action}` requires non-empty `target` or `domain`"
        ));
    }
    if ((tool_name == "maint_zones" && action == "probe_candidate")
        || (tool_name == "maint_inspect" && action == "probe_candidate"))
        && !has_non_empty_str(args, "path")
        && !has_object(args, "autogcRule")
        && !has_object(args, "rule")
    {
        return Err(format!(
            "{tool_name} `probe_candidate` requires one of: path, autogcRule, rule"
        ));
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

/// Canonical shared `outputSchema` for any of the 13 `maint_*` tools (used by both stdio & HTTP `/mcp`).
#[must_use]
pub fn canonical_tool_output_schema(name: &str) -> Value {
    match name {
        "maint_audit" => build_output_schema(
            &[
                ("verdict", "string"),
                ("scope", "string"),
                ("constraints", "object"),
                ("triage", "object"),
                ("summary", "object"),
            ],
            &[],
        ),
        "maint_reports" => build_output_schema(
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
        "maint_plan" => build_output_schema(
            &[
                ("planPath", "string"),
                ("planId", "string"),
                ("stepCount", "integer"),
                ("estimatedMb", "number"),
                ("plan", "object"),
            ],
            &["ok", "planPath"],
        ),
        "maint_maintain" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("reclaimableGb", "number"),
                ("reclaimedMb", "number"),
                ("watermark", "string"),
                ("verdict", "string"),
            ],
            &["ok"],
        ),
        "maint_zones" => build_output_schema(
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
        "maint_apply_plan" => build_output_schema(
            &[
                ("dryRun", "boolean"),
                ("appliedCount", "integer"),
                ("skippedCount", "integer"),
                ("reclaimedMb", "number"),
                ("rollbackManifestPath", "string"),
            ],
            &["ok"],
        ),
        "maint_rollback_plan" => build_output_schema(
            &[
                ("dryRun", "boolean"),
                ("restoredCount", "integer"),
                ("failedCount", "integer"),
            ],
            &["ok"],
        ),
        "maint_config" => build_output_schema(
            &[
                ("action", "string"),
                ("target", "string"),
                ("domain", "string"),
                ("targets", "array"),
                ("domains", "array"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("diffs", "array"),
                ("hotReloadSignaled", "object"),
            ],
            &["ok"],
        ),
        "maint_net_config" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
                ("persisted", "boolean"),
                ("preset", "string"),
                ("hotReloadSignaled", "object"),
            ],
            &["ok"],
        ),
        "maint_daemon_reload" => {
            build_output_schema(&[("dryRun", "boolean"), ("signaled", "object")], &["ok"])
        }
        "maint_inspect" => build_output_schema(
            &[
                ("target", "string"),
                ("version", "string"),
                ("binaryStale", "boolean"),
                ("exists", "boolean"),
                ("collisionCount", "integer"),
                ("report", "object"),
            ],
            &["ok"],
        ),
        "maint_tasks" => build_output_schema(
            &[
                ("action", "string"),
                ("dryRun", "boolean"),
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

/// Bound oversized MCP `structuredContent` responses cleanly without blowing stdout/HTTP buffers.
/// When serialized length exceeds `max_bytes`, shrinks large array properties inside the top-level object
/// (or nested `"report"`/`"analytics"`/`"plan"` maps) and stamps `truncated = true` + `truncateReason`.
#[must_use]
pub fn bound_mcp_response_payload(
    mut payload: Value,
    max_bytes: usize,
    overflow_resource_uri: Option<&str>,
) -> (Value, bool) {
    let cur_len = serde_json::to_string(&payload).map_or(0, |s| s.len());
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
            if serde_json::to_string(&obj).map_or(0, |s| s.len()) <= max_bytes {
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

    if serde_json::to_string(&payload).map_or(usize::MAX, |s| s.len()) > max_bytes {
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
            match backend.call_tool(tname, targs) {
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
    fn mcp_catalog_covers_all_13_tools_across_6_clusters() {
        assert_eq!(MCP_TOOL_CATALOG.len(), 13);
        let mut seen = std::collections::BTreeSet::new();
        for c in ALL_MCP_CLUSTERS {
            assert!(
                MCP_TOOL_CATALOG.iter().any(|e| e.cluster == c),
                "cluster `{}` has no tools",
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
        assert!(validate_clustered_action_args("maint_config", "set", &json!({})).is_err());
        assert!(validate_clustered_action_args(
            "maint_config",
            "set",
            &json!({"target":"policy","pointer":"/a","value":1})
        )
        .is_ok());
        assert!(validate_clustered_action_args("maint_zones", "list", &json!({})).is_ok());
        assert!(
            validate_clustered_action_args("maint_zones", "unregister_rule", &json!({})).is_err()
        );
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
                "name": "maint_audit",
                "_meta": { "cluster": "observe" },
                "inputSchema": { "type": "object" },
                "outputSchema": { "type": "object" }
            },
            {
                "name": "maint_reports",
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
            Some("maint_audit")
        );
        assert!(arr[0].get("inputSchema").is_none());
        assert!(filter_mcp_tools(tools, Some("nonexistent"), false).is_err());
    }
}
