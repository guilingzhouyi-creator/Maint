//! Action-scoped argument pre-validation and telemetry report kind/section validation
//! across all 6 orthogonal MCP cluster tools.

pub(super) use super::output_schema::canonical_tool_output_schema_ref;
pub use super::output_schema::{build_output_schema, canonical_tool_output_schema};
use serde_json::Value;

/// Canonical SSOT validation for `maint_telemetry(kind, section)` using v5 vocabulary.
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
        "memory_file_cache" => &["summary", "kpis", "curves", "recent", "insights", "all"],
        "storage_reclaim" => &[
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
                "unknown report kind `{other}`; expected: logs, memory_file_cache, storage_reclaim, sessions, digest"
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
            "unregister_reclaim_path",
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
        actions: &["register_reclaim_path"],
        req_strs: &[],
        req_objs: &["reclaimRule"],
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
        actions: &["set_reclaim_policy"],
        req_strs: &[],
        req_objs: &["reclaimPolicy"],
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
        tool: "maint_control_plane",
        actions: &["peer.dispatch"],
        req_strs: &["peerId", "tool"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["peer.wake"],
        req_strs: &["peerId"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_control_plane",
        actions: &["scope.check"],
        req_strs: &["path"],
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
        actions: &["upsert_adapter"],
        req_strs: &[],
        req_objs: &["adapter"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["upsert_custom_measure"],
        req_strs: &[],
        req_objs: &["measure"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["upsert_custom_marker"],
        req_strs: &[],
        req_objs: &["customMarker"],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["upsert_companion"],
        req_strs: &[],
        req_objs: &["companion"],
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
        actions: &["upsert_adapter_rule"],
        req_strs: &["adapterId"],
        req_objs: &[],
        req_value: false,
    },
    ActionReqRule {
        tool: "maint_extensions",
        actions: &["remove_adapter_rule"],
        req_strs: &["adapterId", "ruleId"],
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
    if tool_name == "maint_observe" {
        let cache = action == "inspect"
            && args.get("target").and_then(Value::as_str) == Some("project_caches");
        if !cache && args.get("rootIndex").is_some() {
            return Err("rootIndex requires inspect target project_caches".into());
        }
        if cache {
            if args.as_object().is_none_or(|m| {
                m.keys()
                    .any(|key| !matches!(key.as_str(), "action" | "target" | "rootIndex" | "limit"))
            }) {
                return Err("project_caches accepts only rootIndex and limit".into());
            }
            if args.get("rootIndex").is_some_and(|v| v.as_u64().is_none())
                || args.get("limit").is_some_and(|v| {
                    v.as_u64().is_none_or(|n| {
                        !(1..=maint_core::config::policy::project_cache::MAX_CACHE_ROWS as u64)
                            .contains(&n)
                    })
                })
            {
                return Err(
                    "project_caches requires nonnegative rootIndex and limit 1..500".into(),
                );
            }
        }
    }
    if tool_name == "maint_extensions" {
        super::catalog::companion_schema::validate(action, args)?;
    }
    if tool_name == "maint_control_plane" {
        if matches!(
            action,
            "config.get" | "config.set" | "config.patch" | "config.reset_overlay"
        ) && !has_non_empty_str(args, "target")
            && !has_non_empty_str(args, "domain")
        {
            return Err(format!(
                "maint_control_plane action `{action}` requires non-empty `target` or `domain`"
            ));
        }
        if action == "net.set_config"
            && !has_object(args, "networkProfile")
            && !has_object(args, "portsConfig")
            && !has_object(args, "dnsDohConfig")
            && !has_object(args, "processFamilies")
        {
            return Err(
                "maint_control_plane action `net.set_config` requires one of: networkProfile, portsConfig, dnsDohConfig, processFamilies"
                    .to_owned(),
            );
        }
        if matches!(action, "governance.plan_apply" | "governance.apply")
            && !has_non_empty_str(args, "governancePreset")
            && !has_object(args, "governanceProfile")
        {
            return Err(format!(
                "maint_control_plane action `{action}` requires `governancePreset` or `governanceProfile`"
            ));
        }
    }
    if tool_name == "maint_observe"
        && action == "inspect"
        && args.get("target").and_then(Value::as_str) == Some("probe_candidate")
        && !has_non_empty_str(args, "path")
        && !has_object(args, "reclaimRule")
        && !has_object(args, "rule")
    {
        return Err(
            "maint_observe(inspect, target=probe_candidate) requires one of: path, reclaimRule, rule"
                .to_owned(),
        );
    }
    if tool_name == "maint_extensions"
        && action == "upsert_adapter_rule"
        && !has_object(args, "ruleOverride")
        && !has_object(args, "extraRule")
        && !has_object(args, "adapterOverride")
    {
        return Err(
            "maint_extensions action `upsert_adapter_rule` requires one of: ruleOverride, extraRule, adapterOverride"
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
