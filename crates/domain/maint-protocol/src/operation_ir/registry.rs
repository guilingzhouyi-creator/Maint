//! Compile-time static [`OPERATION_REGISTRY`] with domain-grouped numeric [`OperationId`]s
//! and compile-time sorted index tables for zero-allocation O(log N) lookup.

use maint_core::AccessTier;

use super::op_id::{OperationId, fnv1a64_str};

/// Compile-time SSOT descriptor binding a logical Maint operation across CLI, MCP, Open Bus, and Kernel Governance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationDescriptor {
    pub op_code: OperationId,
    pub id: &'static str,
    pub id_hash: u64,
    pub cli_command: Option<&'static str>,
    pub cli_subcommand: Option<&'static str>,
    pub mcp_tool: Option<&'static str>,
    pub mcp_action: Option<&'static str>,
    pub mcp_target: Option<&'static str>,
    pub http_route: Option<&'static str>,
    pub tier: AccessTier,
    pub cli_tier_label: &'static str,
    pub requires_approval: bool,
    pub supports_stream: bool,
    pub idempotent: bool,
    pub destructive: bool,
    pub schema_id: &'static str,
}

/// Canonical tier labels used by `maint schema` aligned with [`AccessTier`].
#[must_use]
pub const fn operation_tier_label(tier: AccessTier, requires_approval: bool) -> &'static str {
    match (tier, requires_approval) {
        (AccessTier::ReadOnly, _) => "read_only",
        (AccessTier::ReversibleLocal, false) => "reversible_local",
        (AccessTier::ReversibleLocal, true) => "reversible_approval_gated",
        (AccessTier::ElevatedSystem, _) => "elevated_system",
        (AccessTier::ElevatedBatch, _) => "elevated_batch",
    }
}

macro_rules! op_desc {
    (
        code: $code:literal,
        id: $id:literal,
        cli: ($cmd:expr, $sub:expr),
        mcp: ($tool:expr, $act:expr, $tgt:expr),
        http: $http:expr,
        tier: ($tier:expr, $label:literal),
        flags: ($approve:expr, $stream:expr, $idem:expr, $destr:expr),
        schema: $schema:expr
    ) => {
        OperationDescriptor {
            op_code: OperationId($code),
            id: $id,
            id_hash: fnv1a64_str($id),
            cli_command: $cmd,
            cli_subcommand: $sub,
            mcp_tool: $tool,
            mcp_action: $act,
            mcp_target: $tgt,
            http_route: $http,
            tier: $tier,
            cli_tier_label: $label,
            requires_approval: $approve,
            supports_stream: $stream,
            idempotent: $idem,
            destructive: $destr,
            schema_id: $schema,
        }
    };
}

/// Unified static Operation Registry mapping top-level & subcommand operations across CLI, MCP, Open Bus, and Kernel Governance.
pub const OPERATION_REGISTRY: &[OperationDescriptor] = &[
    // --- 0x01xx Observe & 0x02xx Telemetry (read_only) ---
    op_desc!(code: 0x0101, id: "observe.audit", cli: (Some("audit"), None), mcp: (Some("maint_observe"), Some("audit"), None), http: Some("/v1/reports/audit-latest"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.observe.audit.v1"),
    op_desc!(code: 0x0102, id: "observe.capabilities", cli: (Some("capabilities"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("capabilities")), http: Some("/v1/runtime/capabilities"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.capabilities.v1"),
    op_desc!(code: 0x0103, id: "observe.schema", cli: (Some("schema"), None), mcp: (None, None, None), http: Some("/v1/telemetry/schema"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.protocol.schema.v1"),
    op_desc!(code: 0x0202, id: "observe.report.storage_reclaim", cli: (Some("report"), Some("storage-reclaim")), mcp: (Some("maint_telemetry"), Some("storage_reclaim"), None), http: Some("/v1/reports/storage-reclaim"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.storage_reclaim.v1"),
    op_desc!(code: 0x0203, id: "observe.report.memory_file_cache", cli: (Some("report"), Some("memory-file-cache")), mcp: (Some("maint_telemetry"), Some("memory_file_cache"), None), http: Some("/v1/reports/memory-file-cache"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.memory_file_cache.v1"),
    op_desc!(code: 0x0204, id: "observe.report.logs", cli: (Some("report"), Some("logs")), mcp: (Some("maint_telemetry"), Some("logs"), Some("summary")), http: Some("/v1/reports/logs"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.logs.v1"),
    op_desc!(code: 0x0205, id: "observe.report.sessions", cli: (None, None), mcp: (Some("maint_telemetry"), Some("sessions"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.sessions.v1"),
    op_desc!(code: 0x0206, id: "observe.report.digest", cli: (Some("report"), Some("digest")), mcp: (Some("maint_telemetry"), Some("digest"), None), http: Some("/v1/telemetry/snapshot"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(code: 0x0207, id: "observe.digest", cli: (Some("digest"), None), mcp: (Some("maint_telemetry"), Some("digest"), Some("summary")), http: Some("/v1/telemetry/snapshot"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.digest.v1"),
    op_desc!(code: 0x0104, id: "observe.context", cli: (Some("context"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("context")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.context.v1"),
    op_desc!(code: 0x0105, id: "observe.net_verify", cli: (Some("net-verify"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("net")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.net_verify.v1"),
    op_desc!(code: 0x0106, id: "observe.tz_probe", cli: (Some("tz-probe"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("tz_probe")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.tz_probe.v1"),
    op_desc!(code: 0x0107, id: "observe.docs_verify", cli: (Some("docs-verify"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("docs_verify")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.docs_verify.v1"),
    op_desc!(code: 0x0108, id: "observe.releases", cli: (Some("releases"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("releases")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.releases.v1"),
    op_desc!(code: 0x0109, id: "observe.verify_prod", cli: (Some("verify-prod"), None), mcp: (Some("maint_observe"), Some("inspect"), Some("verify_prod")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.observe.verify_prod.v1"),
    op_desc!(code: 0x010A, id: "observe.collect", cli: (None, None), mcp: (Some("maint_observe"), Some("collect"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.observe.collect.v1"),
    op_desc!(code: 0x010B, id: "observe.agent_capabilities", cli: (None, None), mcp: (Some("maint_observe"), Some("capabilities"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.capabilities.v1"),
    op_desc!(code: 0x010C, id: "observe.workflow", cli: (None, None), mcp: (Some("maint_observe"), Some("workflow"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.workflow.v1"),
    op_desc!(code: 0x010D, id: "observe.project_caches", cli: (Some("inventory"), Some("caches")), mcp: (Some("maint_observe"), Some("inspect"), Some("project_caches")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.observe.project_caches.v1"),
    op_desc!(code: 0x010E, id: "observe.git_repositories", cli: (Some("inventory"), Some("git")), mcp: (Some("maint_observe"), Some("inspect"), Some("git_repositories")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.observe.git_repositories.v1"),
    op_desc!(code: 0x0208, id: "observe.telemetry_discovery", cli: (None, None), mcp: (Some("maint_observe"), Some("inspect"), Some("telemetry_discovery")), http: Some("/v1/telemetry/discovery"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.telemetry.discovery.v1"),
    op_desc!(code: 0x0209, id: "observe.logs_health", cli: (None, None), mcp: (Some("maint_observe"), Some("inspect"), Some("logs_health")), http: Some("/v1/logs/health"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.logs.health.v1"),
    op_desc!(code: 0x020A, id: "observe.network_traffic", cli: (None, None), mcp: (None, None, None), http: Some(maint_core::open_bus::NETWORK_TRAFFIC_PATH), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: maint_core::open_bus::NETWORK_TRAFFIC_SCHEMA),
    op_desc!(code: 0x020B, id: "observe.network_traffic_sample", cli: (None, None), mcp: (None, None, None), http: Some(maint_core::open_bus::NETWORK_SAMPLE_PATH), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: maint_core::open_bus::NETWORK_SAMPLE_SCHEMA),
    // --- 0x04xx Control Plane (Peer/Bus/Scope) & 0x05xx Governance ---
    op_desc!(code: 0x0401, id: "control.peer_status", cli: (None, None), mcp: (Some("maint_control_plane"), Some("peer.status"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.peer_status.v1"),
    op_desc!(code: 0x0402, id: "control.peer_dispatch", cli: (None, None), mcp: (Some("maint_control_plane"), Some("peer.dispatch"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.peer_dispatch.v1"),
    op_desc!(code: 0x0403, id: "control.peer_wake", cli: (None, None), mcp: (Some("maint_control_plane"), Some("peer.wake"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.peer_wake.v1"),
    op_desc!(code: 0x0404, id: "control.bus_wake", cli: (None, None), mcp: (Some("maint_control_plane"), Some("bus.wake"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.bus_wake.v1"),
    op_desc!(code: 0x0501, id: "control.scope_check", cli: (None, None), mcp: (Some("maint_control_plane"), Some("scope.check"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.scope_check.v1"),
    op_desc!(code: 0x0502, id: "control.governance.presets", cli: (Some("gov"), Some("presets")), mcp: (Some("maint_control_plane"), Some("governance.presets"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.governance.presets.v5"),
    op_desc!(code: 0x0503, id: "control.governance.inspect", cli: (Some("gov"), Some("inspect")), mcp: (Some("maint_control_plane"), Some("governance.inspect"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.governance.inspect.v5"),
    op_desc!(code: 0x0504, id: "control.governance.plan_apply", cli: (Some("gov"), Some("plan-apply")), mcp: (Some("maint_control_plane"), Some("governance.plan_apply"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.governance.plan_apply.v5"),
    op_desc!(code: 0x0505, id: "control.governance.apply", cli: (Some("gov"), Some("apply")), mcp: (Some("maint_control_plane"), Some("governance.apply"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.governance.apply.v5"),
    op_desc!(code: 0x0506, id: "control.governance.rollback", cli: (Some("gov"), Some("rollback")), mcp: (Some("maint_control_plane"), Some("governance.rollback"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.governance.rollback.v5"),
    op_desc!(code: 0x0507, id: "control.governance.repair_ledger", cli: (Some("gov"), Some("repair-ledger")), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedSystem, "elevated_system"), flags: (true, false, false, true), schema: "maint.control.governance.repair_ledger.v5"),
    op_desc!(code: 0x0508, id: "control.governance.export_cedar", cli: (Some("gov"), Some("export-cedar")), mcp: (Some("maint_control_plane"), Some("governance.export_cedar"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.governance.cedar.v5"),
    // --- 0x03xx Reversible Remediation ---
    op_desc!(code: 0x0301, id: "remediate.plan", cli: (Some("plan"), None), mcp: (Some("maint_remediate"), Some("plan"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, true, true, false), schema: "maint.remediate.plan.v1"),
    op_desc!(code: 0x0302, id: "remediate.apply", cli: (Some("apply"), None), mcp: (Some("maint_remediate"), Some("apply_plan"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.remediate.apply.v1"),
    op_desc!(code: 0x0303, id: "remediate.rollback", cli: (Some("rollback"), None), mcp: (Some("maint_remediate"), Some("rollback_plan"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.remediate.rollback.v1"),
    op_desc!(code: 0x0304, id: "remediate.purge_quarantine", cli: (Some("plan"), Some("purge")), mcp: (Some("maint_remediate"), Some("purge_quarantine"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.remediate.purge_quarantine.v1"),
    op_desc!(code: 0x0305, id: "remediate.clean", cli: (Some("clean"), None), mcp: (Some("maint_remediate"), Some("clean"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.remediate.clean.v1"),
    op_desc!(code: 0x0306, id: "remediate.storage_reclaim", cli: (Some("autogc"), None), mcp: (Some("maint_remediate"), Some("storage_reclaim"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, true, false, true), schema: "maint.remediate.storage_reclaim.v1"),
    op_desc!(code: 0x0307, id: "remediate.governor", cli: (Some("governor"), None), mcp: (Some("maint_remediate"), Some("governor"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.remediate.governor.v1"),
    op_desc!(code: 0x0308, id: "remediate.dedup", cli: (Some("dedup"), None), mcp: (Some("maint_remediate"), Some("dedup"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, true, true, false), schema: "maint.remediate.dedup.v1"),
    op_desc!(code: 0x0309, id: "remediate.distill", cli: (Some("distill"), None), mcp: (Some("maint_remediate"), Some("distill"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.remediate.distill.v1"),
    // --- 0x04xx Control Plane: Daemon ---
    op_desc!(code: 0x0410, id: "control.daemon", cli: (Some("daemon"), None), mcp: (Some("maint_control_plane"), None, None), http: Some("/v1/runtime/daemons"), tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.daemon.v1"),
    op_desc!(code: 0x0411, id: "control.daemon.status", cli: (Some("daemon"), Some("status")), mcp: (Some("maint_control_plane"), Some("daemon.status"), None), http: Some("/v1/runtime/daemons"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.daemon.status.v1"),
    op_desc!(code: 0x0412, id: "control.daemon.reload", cli: (Some("daemon"), Some("reload")), mcp: (Some("maint_control_plane"), Some("daemon.reload"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.daemon.reload.v1"),
    // --- 0x04xx Control Plane: Config ---
    op_desc!(code: 0x0420, id: "control.config", cli: (Some("config"), None), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: Some("/v1/config/domains"), tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.config.v1"),
    op_desc!(code: 0x0421, id: "control.config.inventory", cli: (Some("config"), Some("inventory")), mcp: (Some("maint_control_plane"), Some("config.inventory"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.inventory.v1"),
    op_desc!(code: 0x0422, id: "control.config.domains", cli: (Some("config"), Some("domains")), mcp: (Some("maint_control_plane"), Some("config.domains"), None), http: Some("/v1/config/domains"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.domains.v1"),
    op_desc!(code: 0x0423, id: "control.config.get", cli: (Some("config"), Some("get")), mcp: (Some("maint_control_plane"), Some("config.get"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.get.v1"),
    op_desc!(code: 0x0424, id: "control.config.schema", cli: (Some("config"), Some("schema")), mcp: (Some("maint_control_plane"), Some("config.schema"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.schema.v1"),
    op_desc!(code: 0x0425, id: "control.config.doctor", cli: (Some("config"), Some("doctor")), mcp: (Some("maint_control_plane"), Some("config.doctor"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.doctor.v1"),
    op_desc!(code: 0x0426, id: "control.config.patch", cli: (Some("config"), Some("patch")), mcp: (Some("maint_control_plane"), Some("config.patch"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.config.patch.v1"),
    op_desc!(code: 0x0427, id: "control.config.reset_overlay", cli: (Some("config"), Some("reset-overlay")), mcp: (Some("maint_control_plane"), Some("config.reset_overlay"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.control.config.reset_overlay.v1"),
    op_desc!(code: 0x0428, id: "control.config.split_local", cli: (Some("config"), Some("split-local")), mcp: (None, None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, false), schema: "maint.control.config.split_local.v1"),
    op_desc!(code: 0x0429, id: "control.config.set", cli: (Some("config"), Some("set")), mcp: (Some("maint_control_plane"), Some("config.set"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.config.set.v1"),
    op_desc!(code: 0x042A, id: "control.config.validate", cli: (Some("config"), Some("validate")), mcp: (Some("maint_control_plane"), Some("config.validate"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.validate.v1"),
    op_desc!(code: 0x042B, id: "control.config.diff", cli: (Some("config"), Some("diff")), mcp: (Some("maint_control_plane"), Some("config.diff"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.config.diff.v1"),
    // 0x042C was retired with config.migrate and must remain unassigned.
    op_desc!(code: 0x042D, id: "control.config.sampling", cli: (None, None), mcp: (Some("maint_control_plane"), Some("config.sampling"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.config.v1"),
    // --- 0x04xx Control Plane: Zones & Storage Policy ---
    op_desc!(code: 0x0430, id: "control.zones", cli: (Some("zones"), None), mcp: (Some("maint_storage_policy"), None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.zones.v1"),
    op_desc!(code: 0x0431, id: "control.zones.list", cli: (Some("zones"), Some("list")), mcp: (Some("maint_storage_policy"), Some("list"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.zones.list.v1"),
    op_desc!(code: 0x0432, id: "control.zones.probe", cli: (Some("zones"), Some("probe")), mcp: (Some("maint_observe"), Some("inspect"), Some("probe_candidate")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.zones.probe.v1"),
    op_desc!(code: 0x0433, id: "control.zones.discover_storage_reclaim", cli: (Some("zones"), Some("discover-autogc")), mcp: (Some("maint_observe"), Some("inspect"), Some("storage_reclaim")), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.zones.discover_storage_reclaim.v1"),
    op_desc!(code: 0x0434, id: "control.zones.register_reclaim_path", cli: (Some("zones"), Some("register-autogc")), mcp: (Some("maint_storage_policy"), Some("register_reclaim_path"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.zones.register_reclaim_path.v1"),
    op_desc!(code: 0x0435, id: "control.zones.unregister_reclaim_path", cli: (Some("zones"), Some("unregister-autogc")), mcp: (Some("maint_storage_policy"), Some("unregister_reclaim_path"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, true), schema: "maint.control.zones.unregister_reclaim_path.v1"),
    // --- 0x04xx Control Plane: Tasks ---
    op_desc!(code: 0x0440, id: "control.tasks", cli: (Some("tasks"), None), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.tasks.v1"),
    op_desc!(code: 0x0441, id: "control.tasks.status", cli: (Some("tasks"), Some("status")), mcp: (Some("maint_control_plane"), Some("tasks.status"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.tasks.status.v1"),
    op_desc!(code: 0x0442, id: "control.tasks.register", cli: (Some("tasks"), Some("register")), mcp: (Some("maint_control_plane"), Some("tasks.register"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.tasks.register.v1"),
    op_desc!(code: 0x0443, id: "control.tasks.unregister", cli: (Some("tasks"), Some("unregister")), mcp: (Some("maint_control_plane"), Some("tasks.unregister"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.control.tasks.unregister.v1"),
    op_desc!(code: 0x0444, id: "control.tasks.run", cli: (Some("tasks"), Some("run")), mcp: (Some("maint_control_plane"), Some("tasks.run"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, false), schema: "maint.control.tasks.run.v1"),
    op_desc!(code: 0x0445, id: "control.tasks.stop", cli: (Some("tasks"), Some("stop")), mcp: (Some("maint_control_plane"), Some("tasks.stop"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.tasks.stop.v1"),
    op_desc!(code: 0x0446, id: "control.tasks.enable", cli: (Some("tasks"), Some("enable")), mcp: (Some("maint_control_plane"), Some("tasks.enable"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.tasks.enable.v1"),
    op_desc!(code: 0x0447, id: "control.tasks.disable", cli: (Some("tasks"), Some("disable")), mcp: (Some("maint_control_plane"), Some("tasks.disable"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.tasks.disable.v1"),
    op_desc!(code: 0x0448, id: "control.tasks.install", cli: (Some("tasks"), Some("install")), mcp: (Some("maint_control_plane"), Some("tasks.install_all"), None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, true, false), schema: "maint.control.tasks.install.v1"),
    op_desc!(code: 0x0449, id: "control.tasks.uninstall", cli: (Some("tasks"), Some("uninstall")), mcp: (Some("maint_control_plane"), Some("tasks.uninstall_all"), None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, false, true), schema: "maint.control.tasks.uninstall.v1"),
    // --- 0x04xx Control Plane: Companion & Extensions ---
    op_desc!(code: 0x0450, id: "control.companion", cli: (Some("companion"), None), mcp: (Some("maint_extensions"), None, None), http: Some("/v1/extensions/topology"), tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.companion.v1"),
    op_desc!(code: 0x0451, id: "control.companion.status", cli: (Some("companion"), Some("status")), mcp: (Some("maint_extensions"), Some("list_companions"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.companion.status.v1"),
    op_desc!(code: 0x0452, id: "control.companion.logs", cli: (Some("companion"), Some("logs")), mcp: (Some("maint_extensions"), Some("companion_logs"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.companion.logs.v1"),
    op_desc!(code: 0x0453, id: "control.companion.topology", cli: (Some("companion"), Some("topology")), mcp: (Some("maint_extensions"), Some("topology"), None), http: Some("/v1/extensions/topology"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.companion.topology.v1"),
    op_desc!(code: 0x0454, id: "control.companion.register", cli: (Some("companion"), Some("register")), mcp: (Some("maint_extensions"), Some("upsert_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.companion.register.v1"),
    op_desc!(code: 0x0455, id: "control.companion.remove", cli: (Some("companion"), Some("remove")), mcp: (Some("maint_extensions"), Some("remove_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.control.companion.remove.v1"),
    op_desc!(code: 0x0456, id: "control.companion.pause", cli: (Some("companion"), Some("pause")), mcp: (Some("maint_extensions"), Some("pause_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.companion.pause.v1"),
    op_desc!(code: 0x0457, id: "control.companion.resume", cli: (Some("companion"), Some("resume")), mcp: (Some("maint_extensions"), Some("resume_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.companion.resume.v1"),
    op_desc!(code: 0x0458, id: "control.companion.sync", cli: (Some("companion"), Some("sync")), mcp: (Some("maint_extensions"), Some("sync_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.companion.sync.v1"),
    op_desc!(code: 0x0459, id: "control.companion.stop", cli: (Some("companion"), Some("stop")), mcp: (Some("maint_extensions"), Some("stop_companion"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.control.companion.stop.v1"),
    op_desc!(code: 0x045A, id: "control.companion.circuit_reset", cli: (Some("companion"), Some("circuit-reset")), mcp: (Some("maint_extensions"), Some("circuit_reset"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.companion.circuit_reset.v1"),
    // --- 0x04xx Control Plane: Network Stacks ---
    op_desc!(code: 0x0460, id: "control.net_stacks", cli: (Some("net-stacks"), None), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.net_stacks.v1"),
    op_desc!(code: 0x0461, id: "control.net_stacks.status", cli: (Some("net-stacks"), Some("status")), mcp: (Some("maint_control_plane"), Some("net.get_stacks"), None), http: Some("/v1/network/compiled"), tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.net_stacks.status.v1"),
    op_desc!(code: 0x0462, id: "control.net_stacks.diff", cli: (Some("net-stacks"), Some("diff")), mcp: (Some("maint_control_plane"), Some("net.diff_stacks"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.net_stacks.diff.v1"),
    op_desc!(code: 0x0463, id: "control.net_stacks.env", cli: (Some("net-stacks"), Some("env")), mcp: (Some("maint_control_plane"), Some("net.compile_diagnostics"), None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.control.net_stacks.env.v1"),
    op_desc!(code: 0x0464, id: "control.net_stacks.register", cli: (Some("net-stacks"), Some("register")), mcp: (Some("maint_control_plane"), Some("net.register_stack"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.net_stacks.register.v1"),
    op_desc!(code: 0x0465, id: "control.net_stacks.remove", cli: (Some("net-stacks"), Some("remove")), mcp: (Some("maint_control_plane"), Some("net.remove_stack"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, false, true), schema: "maint.control.net_stacks.remove.v1"),
    op_desc!(code: 0x0466, id: "control.net_stacks.rollback", cli: (Some("net-stacks"), Some("rollback")), mcp: (Some("maint_control_plane"), Some("net.rollback_last_known_good"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.net_stacks.rollback.v1"),
    op_desc!(code: 0x0467, id: "control.net_stacks.sync", cli: (Some("net-stacks"), Some("sync")), mcp: (Some("maint_control_plane"), Some("net.sync_stacks"), None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_approval_gated"), flags: (true, false, true, false), schema: "maint.control.net_stacks.sync.v1"),
    // --- 0x04xx General Control & 0x06xx Elevated Admin ---
    op_desc!(code: 0x0470, id: "control.init", cli: (Some("init"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.init.v1"),
    op_desc!(code: 0x0471, id: "control.manual", cli: (Some("manual"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.manual.v1"),
    op_desc!(code: 0x0472, id: "control.sync_memory_bridge", cli: (Some("sync-memory-bridge"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.sync_memory_bridge.v1"),
    op_desc!(code: 0x0473, id: "control.token_ledger", cli: (Some("token-ledger"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, false, true, false), schema: "maint.control.token_ledger.v1"),
    op_desc!(code: 0x0474, id: "control.mcp_serve", cli: (Some("mcp-serve"), None), mcp: (None, None, None), http: Some("/mcp"), tier: (AccessTier::ReversibleLocal, "reversible_local"), flags: (false, true, true, false), schema: "maint.control.mcp_serve.v1"),
    op_desc!(code: 0x0601, id: "admin.deploy", cli: (Some("deploy"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, false, true), schema: "maint.admin.deploy.v1"),
    op_desc!(code: 0x0602, id: "admin.uac_batch", cli: (Some("uac-batch"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, false, true), schema: "maint.admin.uac_batch.v1"),
    op_desc!(code: 0x0603, id: "admin.uac_worker", cli: (Some("uac-worker"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, false, true), schema: "maint.admin.uac_worker.v1"),
    op_desc!(code: 0x0604, id: "admin.doh", cli: (Some("doh"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedSystem, "elevated_system"), flags: (true, false, false, false), schema: "maint.admin.doh.v1"),
    op_desc!(code: 0x0605, id: "admin.doh.check", cli: (Some("doh"), Some("check")), mcp: (None, None, None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.admin.doh.check.v1"),
    op_desc!(code: 0x0606, id: "admin.doh.status", cli: (Some("doh"), Some("status")), mcp: (None, None, None), http: None, tier: (AccessTier::ReadOnly, "read_only"), flags: (false, false, true, false), schema: "maint.admin.doh.status.v1"),
    op_desc!(code: 0x0608, id: "admin.doh.ensure", cli: (Some("doh"), Some("ensure")), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, true, false), schema: "maint.admin.doh.ensure.v1"),
    op_desc!(code: 0x0609, id: "admin.doh.apply", cli: (Some("doh"), Some("apply")), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, true, false), schema: "maint.admin.doh.apply.v1"),
    op_desc!(code: 0x060A, id: "admin.doh.restore", cli: (Some("doh"), Some("restore")), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, true, false), schema: "maint.admin.doh.restore.v1"),
    op_desc!(code: 0x060B, id: "admin.doh.nudge", cli: (Some("doh"), Some("nudge")), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, true, false), schema: "maint.admin.doh.nudge.v1"),
    op_desc!(code: 0x060C, id: "admin.harden", cli: (Some("harden"), None), mcp: (None, None, None), http: None, tier: (AccessTier::ElevatedBatch, "elevated_batch"), flags: (true, false, false, true), schema: "maint.admin.harden.v1"),
];

const OP_COUNT: usize = OPERATION_REGISTRY.len();

const fn build_sorted_code_index() -> [(u16, u16); OP_COUNT] {
    let mut arr = [(0u16, 0u16); OP_COUNT];
    let mut i = 0usize;
    while i < OP_COUNT {
        arr[i] = (OPERATION_REGISTRY[i].op_code.0, i as u16);
        i += 1;
    }
    let mut a = 1usize;
    while a < OP_COUNT {
        let key = arr[a];
        let mut b = a;
        while b > 0 && arr[b - 1].0 > key.0 {
            arr[b] = arr[b - 1];
            b -= 1;
        }
        arr[b] = key;
        a += 1;
    }
    arr
}

const fn build_sorted_name_hash_index() -> [(u64, u16); OP_COUNT] {
    let mut arr = [(0u64, 0u16); OP_COUNT];
    let mut i = 0usize;
    while i < OP_COUNT {
        arr[i] = (OPERATION_REGISTRY[i].id_hash, i as u16);
        i += 1;
    }
    let mut a = 1usize;
    while a < OP_COUNT {
        let key = arr[a];
        let mut b = a;
        while b > 0 && arr[b - 1].0 > key.0 {
            arr[b] = arr[b - 1];
            b -= 1;
        }
        arr[b] = key;
        a += 1;
    }
    arr
}

const OP_BY_CODE_SORTED: [(u16, u16); OP_COUNT] = build_sorted_code_index();
const OP_BY_HASH_SORTED: [(u64, u16); OP_COUNT] = build_sorted_name_hash_index();

// Compile-time bijection invariant: all numeric opcodes are non-zero and strictly unique.
const _: () = {
    let mut i = 0usize;
    while i < OP_COUNT {
        assert!(OP_BY_CODE_SORTED[i].0 != 0);
        if i > 0 {
            assert!(OP_BY_CODE_SORTED[i].0 > OP_BY_CODE_SORTED[i - 1].0);
        }
        i += 1;
    }
};

/// Zero-allocation O(log N) lookup by numeric [`OperationId`] (<= 7 comparisons).
#[inline]
#[must_use]
pub fn lookup_operation_by_id(op_id: OperationId) -> Option<&'static OperationDescriptor> {
    let pos = OP_BY_CODE_SORTED
        .binary_search_by_key(&op_id.0, |&(code, _)| code)
        .ok()?;
    Some(&OPERATION_REGISTRY[OP_BY_CODE_SORTED[pos].1 as usize])
}

/// Zero-allocation O(log N) lookup by canonical string operation ID (e.g. `"observe.capabilities"`).
#[inline]
#[must_use]
pub fn lookup_operation_by_name(id: &str) -> Option<&'static OperationDescriptor> {
    let h = fnv1a64_str(id);
    let mut pos = OP_BY_HASH_SORTED.partition_point(|&(hash, _)| hash < h);
    while pos < OP_COUNT && OP_BY_HASH_SORTED[pos].0 == h {
        let desc = &OPERATION_REGISTRY[OP_BY_HASH_SORTED[pos].1 as usize];
        if desc.id == id {
            return Some(desc);
        }
        pos += 1;
    }
    None
}
