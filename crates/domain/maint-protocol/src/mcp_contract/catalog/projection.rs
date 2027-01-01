//! Profile-scoped MCP tool projection builder for Stdio vs Open Bus Read-Only `/mcp`.

use super::super::schema::{canonical_tool_output_schema, canonical_tool_output_schema_ref};
use super::{
    MCP_TOOL_CATALOG, McpToolCatalogEntry, McpToolProjection, control_ext_defs, tool_defs,
};
use crate::strings::ACCESS_TIER_READ_ONLY;
use serde_json::{Map, Value};
use std::sync::OnceLock;

fn cached_ro_annotations() -> Value {
    static RO: OnceLock<Value> = OnceLock::new();
    RO.get_or_init(|| {
        let mut m = Map::with_capacity(4);
        m.insert("readOnlyHint".to_owned(), Value::Bool(true));
        m.insert("destructiveHint".to_owned(), Value::Bool(false));
        m.insert("idempotentHint".to_owned(), Value::Bool(true));
        m.insert("openWorldHint".to_owned(), Value::Bool(false));
        Value::Object(m)
    })
    .clone()
}

fn cached_mut_annotations(destructive: bool, idempotent: bool) -> Value {
    static MUT_DD: OnceLock<Value> = OnceLock::new();
    static MUT_DI: OnceLock<Value> = OnceLock::new();
    static MUT_ND: OnceLock<Value> = OnceLock::new();
    static MUT_NI: OnceLock<Value> = OnceLock::new();
    let build = |d: bool, i: bool| {
        let mut m = Map::with_capacity(4);
        m.insert("readOnlyHint".to_owned(), Value::Bool(false));
        m.insert("destructiveHint".to_owned(), Value::Bool(d));
        m.insert("idempotentHint".to_owned(), Value::Bool(i));
        m.insert("openWorldHint".to_owned(), Value::Bool(false));
        Value::Object(m)
    };
    match (destructive, idempotent) {
        (true, true) => MUT_DD.get_or_init(|| build(true, true)).clone(),
        (true, false) => MUT_DI.get_or_init(|| build(true, false)).clone(),
        (false, true) => MUT_NI.get_or_init(|| build(false, true)).clone(),
        (false, false) => MUT_ND.get_or_init(|| build(false, false)).clone(),
    }
}

fn cached_task_execution_optional() -> Value {
    static EXEC: OnceLock<Value> = OnceLock::new();
    EXEC.get_or_init(|| {
        let mut m = Map::with_capacity(1);
        m.insert(
            "taskSupport".to_owned(),
            Value::String("optional".to_owned()),
        );
        Value::Object(m)
    })
    .clone()
}

fn build_tool_meta(cluster: &str, tier: &str, min_profile: &str, transports: &[&str]) -> Value {
    let mut m = Map::with_capacity(4);
    m.insert("cluster".to_owned(), Value::String(cluster.to_owned()));
    m.insert("tier".to_owned(), Value::String(tier.to_owned()));
    m.insert(
        "minProfile".to_owned(),
        Value::String(min_profile.to_owned()),
    );
    m.insert(
        "transports".to_owned(),
        tool_defs::str_enum_array(transports),
    );
    Value::Object(m)
}

fn assemble_tool_value(
    entry: &McpToolCatalogEntry,
    description: &str,
    input_schema: Value,
    mut_ann: Option<(bool, bool)>,
    tier_override: Option<&str>,
    transports_override: Option<&[&str]>,
    task_support: bool,
) -> Value {
    let mut obj = Map::with_capacity(8);
    obj.insert("name".to_owned(), Value::String(entry.name.to_owned()));
    obj.insert("title".to_owned(), Value::String(entry.title.to_owned()));
    obj.insert(
        "description".to_owned(),
        Value::String(description.to_owned()),
    );
    obj.insert("inputSchema".to_owned(), input_schema);
    if let Some(cached_out) = canonical_tool_output_schema_ref(entry.name) {
        obj.insert("outputSchema".to_owned(), cached_out.clone());
    } else {
        obj.insert(
            "outputSchema".to_owned(),
            canonical_tool_output_schema(entry.name),
        );
    }
    obj.insert(
        "annotations".to_owned(),
        mut_ann.map_or_else(cached_ro_annotations, |(d, i)| cached_mut_annotations(d, i)),
    );
    let default_transports: &[&str] = if entry.http_open_bus {
        &["stdio", "http"]
    } else {
        &["stdio"]
    };
    obj.insert(
        "_meta".to_owned(),
        build_tool_meta(
            entry.cluster.as_str(),
            tier_override.unwrap_or(entry.tier),
            entry.min_profile,
            transports_override.unwrap_or(default_transports),
        ),
    );
    if task_support {
        obj.insert("execution".to_owned(), cached_task_execution_optional());
    }
    Value::Object(obj)
}

/// Cached `OnceLock<Arc<Value>>` projection for Open Bus Read-Only `/mcp` tool list.
#[must_use]
pub fn project_open_bus_tools_arc() -> &'static std::sync::Arc<Value> {
    static OPEN_BUS_TOOLS: std::sync::OnceLock<std::sync::Arc<Value>> = std::sync::OnceLock::new();
    OPEN_BUS_TOOLS.get_or_init(|| {
        let obs_targets = [
            "telemetry_discovery",
            "daemons",
            "capabilities",
            "logs_health",
            "token_ledger",
        ];
        let mut obs = assemble_tool_value(
            &MCP_TOOL_CATALOG[0],
            "Read-only audit, inspect or collect selected host probes.",
            tool_defs::observe_input_schema(&["audit","inspect","collect","capabilities"], &obs_targets),
            None,
            Some(ACCESS_TIER_READ_ONLY),
            Some(&["stdio", "http"]),
            false,
        );
        if let Some(p) = obs
            .pointer_mut("/inputSchema/properties/cachedOnly")
            .and_then(Value::as_object_mut)
        {
            p.insert("default".to_owned(), Value::Bool(true));
        }

        let tel = assemble_tool_value(
            &MCP_TOOL_CATALOG[1],
            "Inspect structured read-only logs, memory file cache, storage reclaim, sessions, and digest telemetry.",
            tool_defs::telemetry_input_schema(true),
            None,
            Some(ACCESS_TIER_READ_ONLY),
            Some(&["stdio", "http"]),
            false,
        );

        let cp = assemble_tool_value(
            &MCP_TOOL_CATALOG[4],
            "Read-only configuration domain inventory and pointer inspection (`config.domains`, `config.get`).",
            control_ext_defs::control_plane_input_schema(
                true,
                false,
                &["config.domains", "config.get"],
                true,
            ),
            None,
            Some(ACCESS_TIER_READ_ONLY),
            Some(&["stdio", "http"]),
            false,
        );

        std::sync::Arc::new(Value::Array(vec![tel, obs, cp]))
    })
}

/// Cached `OnceLock<Value>` reference for Open Bus Read-Only `/mcp` tool list.
#[must_use]
pub fn project_open_bus_tools_cached() -> &'static Value {
    project_open_bus_tools_arc().as_ref()
}

/// Project canonical MCP tool definitions cleanly for either Stdio or Open Bus Read-Only `/mcp`.
#[must_use]
pub fn project_mcp_tools(projection: McpToolProjection<'_>) -> Value {
    match projection {
        McpToolProjection::OpenBusReadOnly => project_open_bus_tools_cached().clone(),
        McpToolProjection::Stdio {
            is_core_profile,
            expose_mutations,
            expose_extensions,
            default_dry_run,
            summary_only_plans,
            inspect_targets,
        } => {
            let obs_actions: &[&str] = if is_core_profile {
                &["audit"]
            } else {
                MCP_TOOL_CATALOG[0].action_subgroups
            };
            let observe = assemble_tool_value(
                &MCP_TOOL_CATALOG[0],
                if is_core_profile {
                    "Read-only audit of host state."
                } else {
                    "Read-only audit, inspect, capabilities, collect or workflow."
                },
                tool_defs::observe_input_schema(obs_actions, inspect_targets),
                None,
                None,
                None,
                true,
            );

            let telemetry = assemble_tool_value(
                &MCP_TOOL_CATALOG[1],
                "Inspect headless telemetry reports (`logs`, `memory_file_cache`, `storage_reclaim`, `sessions`, `digest`), OpenMetrics, and OTLP JSON.",
                tool_defs::telemetry_input_schema(false),
                None,
                None,
                None,
                false,
            );

            let rem_actions: &[&str] = if expose_mutations {
                MCP_TOOL_CATALOG[2].action_subgroups
            } else {
                &["plan"]
            };
            let rem_desc = if expose_mutations {
                "Remediation cluster (`plan` read-only; mutating actions require `dryRun=false` + `approve=true`)."
            } else {
                "Read-only remediation plan builder (`action='plan'`)."
            };
            let remediate = assemble_tool_value(
                &MCP_TOOL_CATALOG[2],
                rem_desc,
                tool_defs::remediate_input_schema(
                    expose_mutations,
                    rem_actions,
                    default_dry_run,
                    summary_only_plans,
                ),
                expose_mutations.then_some((true, false)),
                (!expose_mutations).then_some(ACCESS_TIER_READ_ONLY),
                None,
                true,
            );

            let mut tools = vec![observe, telemetry, remediate];
            if expose_mutations {
                let sp = assemble_tool_value(
                    &MCP_TOOL_CATALOG[3],
                    "Manage recognition zones, cleanup rules, storage reclaim paths, and disk presets.",
                    tool_defs::storage_policy_input_schema(
                        MCP_TOOL_CATALOG[3].action_subgroups,
                        default_dry_run,
                    ),
                    Some((false, true)),
                    None,
                    None,
                    true,
                );
                tools.push(sp);
            }

            if !is_core_profile {
                let cp_actions: &[&str] = if expose_mutations {
                    MCP_TOOL_CATALOG[4].action_subgroups
                } else {
                    &[
                        "config.inventory",
                        "config.domains",
                        "config.get",
                        "config.validate",
                        "config.diff",
                        "config.schema",
                        "config.doctor",
                        "net.get",
                        "net.list_presets",
                        "net.get_stacks",
                        "net.compile_diagnostics",
                        "net.last_known_good_history",
                        "net.diff_stacks",
                        "daemon.status",
                        "tasks.status",
                        "peer.status",
                        "scope.check",
                        "governance.presets",
                        "governance.inspect",
                        "governance.export_cedar",
                        "governance.plan_apply",
                    ]
                };
                let cp_desc = if expose_mutations {
                    "Unified config, network stacks, daemon, task scheduler, peer federation, and capability governance control plane."
                } else {
                    "Read-only configuration, network diagnostics, daemon/task status, and governance inspection."
                };
                let mut cp = assemble_tool_value(
                    &MCP_TOOL_CATALOG[4],
                    cp_desc,
                    control_ext_defs::control_plane_input_schema(
                        false,
                        expose_mutations,
                        cp_actions,
                        default_dry_run,
                    ),
                    expose_mutations.then_some((true, false)),
                    (!expose_mutations).then_some(ACCESS_TIER_READ_ONLY),
                    None,
                    true,
                );
                if expose_mutations {
                    super::super::collect::extend(&mut cp["inputSchema"], "config.sampling");
                }
                tools.push(cp);

                if expose_extensions {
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
                    let ext_desc = if expose_mutations {
                        "Manage agent adapters, component policies, session lifecycle, companion supervision, and custom measures."
                    } else {
                        "Read-only inspection of agent adapters, companion topology/logs, and session lifecycle previews."
                    };
                    let ext = assemble_tool_value(
                        &MCP_TOOL_CATALOG[5],
                        ext_desc,
                        control_ext_defs::extensions_input_schema(
                            expose_mutations,
                            ext_actions,
                            default_dry_run,
                        ),
                        expose_mutations.then_some((true, false)),
                        (!expose_mutations).then_some(ACCESS_TIER_READ_ONLY),
                        None,
                        false,
                    );
                    tools.push(ext);
                }
            }

            Value::Array(tools)
        }
    }
}
