//! Single Source of Truth (SSOT) registry and profile-scoped projection exports for all 6 MCP tools.

pub(super) mod companion_schema;
mod control_ext_defs;
mod projection;
mod resources;
mod tool_defs;

pub use projection::{
    project_mcp_tools, project_open_bus_tools_arc, project_open_bus_tools_cached,
};
pub use resources::{
    ParsedMaintResourceUri, canonical_open_bus_resource_templates,
    canonical_open_bus_resource_uris, canonical_open_bus_resources, parse_maint_resource_uri,
};

use super::McpToolCluster;
use crate::strings::{
    ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_READ_ONLY, ACCESS_TIER_REVERSIBLE_LOCAL,
};
use serde::Serialize;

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
        tier: ACCESS_TIER_READ_ONLY,
        min_profile: "core",
        http_open_bus: true,
        title: "Host Audit & Subsystem Inspector",
        action_subgroups: &["audit", "inspect", "collect", "capabilities", "workflow"],
    },
    McpToolCatalogEntry {
        name: "maint_telemetry",
        cluster: McpToolCluster::Telemetry,
        tier: ACCESS_TIER_READ_ONLY,
        min_profile: "core",
        http_open_bus: true,
        title: "Inspect Headless Telemetry & Analytics Reports",
        action_subgroups: &[
            "logs",
            "memory_file_cache",
            "storage_reclaim",
            "sessions",
            "digest",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_remediate",
        cluster: McpToolCluster::Remediate,
        tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        min_profile: "core",
        http_open_bus: false,
        title: "Plan, Apply, Rollback & Execute Maintenance",
        action_subgroups: &[
            "plan",
            "apply_plan",
            "rollback_plan",
            "purge_quarantine",
            "storage_reclaim",
            "clean",
            "dedup",
            "governor",
            "distill",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_storage_policy",
        cluster: McpToolCluster::StoragePolicy,
        tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        min_profile: "core",
        http_open_bus: false,
        title: "Manage Recognition Zones & Disk Policy",
        action_subgroups: &[
            "list",
            "validate",
            "register_zone",
            "unregister_zone",
            "register_rule",
            "unregister_rule",
            "register_reclaim_path",
            "unregister_reclaim_path",
            "get_wsl_policy",
            "set_wsl_policy",
            "get_reclaim_policy",
            "set_reclaim_policy",
            "list_presets",
            "apply_disk_preset",
            "get_governance_policy",
            "set_governance_policy",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_control_plane",
        cluster: McpToolCluster::ControlPlane,
        tier: ACCESS_TIER_ELEVATED_SYSTEM,
        min_profile: "standard",
        http_open_bus: true,
        title: "Unified Config, Network, Daemon & Tasks Control Plane",
        action_subgroups: &[
            "config.inventory",
            "config.domains",
            "config.get",
            "config.validate",
            "config.diff",
            "config.schema",
            "config.doctor",
            "config.set",
            "config.patch",
            "config.sampling",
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
            "net.last_known_good_history",
            "net.diff_stacks",
            "net.rollback_last_known_good",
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
            "peer.status",
            "peer.dispatch",
            "peer.wake",
            "bus.wake",
            "scope.check",
            "governance.presets",
            "governance.inspect",
            "governance.export_cedar",
            "governance.plan_apply",
            "governance.apply",
            "governance.rollback",
        ],
    },
    McpToolCatalogEntry {
        name: "maint_extensions",
        cluster: McpToolCluster::Extensions,
        tier: ACCESS_TIER_REVERSIBLE_LOCAL,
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

/// Exposure mode controlling SSOT MCP tool projection for Stdio vs Open Bus HTTP `/mcp`.
#[derive(Debug, Clone, Copy)]
pub enum McpToolProjection<'a> {
    /// Strict read-only projection for Open Bus `POST /mcp`.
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
