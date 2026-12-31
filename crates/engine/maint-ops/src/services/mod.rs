//! Typed application service traits, runtime bootstrap, and facade boundaries owned by `maint-ops`.
//! Keeps transport frontends (`maint-cli`) strictly decoupled from `maint-win32`, `maint-sessions`,
//! `maint-observe`, and `maint-remediate`.

mod ops_impl;
pub mod peer_federation;
pub mod runtime;

pub use maint_observe as observe_api;
pub use maint_remediate as remediate_api;
pub use peer_federation::{
    PeerDispatchReq, PeerWakeReq, dispatch_peer_mcp_call, emit_local_wake_event,
    probe_all_peers_telemetry, run_peer_reverse_sse_listener, wake_peer_node,
};
pub use runtime::{
    DohServiceAction, DohServiceResult, HostOpsRuntime, cleanup_disabled_network_artifacts,
    decode_win_cli_bytes_with_codepages, flush_governance_caches, init_host_runtime,
    is_current_process_admin, is_refs_volume_path, parse_volume_scan_backend,
    query_recent_system_events, read_latest_push_seq, run_doh_service_action, run_harden_service,
    run_token_ledger_sync, scan_path_executable_collisions, signal_daemons_reload, stop_requested,
    trigger_daemon_reload_and_verify, with_named_mutex,
};

use maint_core::ExecutionContext;
use maint_core::config::Policy;
use maint_core::error::Result;
pub use maint_governance::GovernanceLedgerRepairReport;
use maint_governance::{GovernancePresetId, SecurityGovernanceProfile};
use serde_json::Value;
use std::path::Path;

/// Resolve a candidate [`SecurityGovernanceProfile`] from CLI/MCP inputs (`preset`, JSON file, or inline JSON).
pub fn resolve_gov_profile_input(
    preset: Option<&str>,
    profile_file: Option<&Path>,
    profile_json: Option<&str>,
) -> Result<SecurityGovernanceProfile> {
    if let Some(p) = profile_file {
        let raw = maint_core::read_utf8_no_bom(p)?;
        return Ok(maint_core::from_json_bytes::<SecurityGovernanceProfile>(
            raw.as_bytes(),
        )?);
    }
    if let Some(js) = profile_json {
        return Ok(maint_core::from_json_bytes::<SecurityGovernanceProfile>(
            js.as_bytes(),
        )?);
    }
    if let Some(preset_raw) = preset {
        let id = GovernancePresetId::parse(preset_raw).ok_or_else(|| {
            let valid: Vec<&str> = GovernancePresetId::ALL.iter().map(|g| g.as_str()).collect();
            maint_core::MaintError::InvalidConfig(format!(
                "unknown gov preset `{preset_raw}` (expected {})",
                valid.join("|")
            ))
        })?;
        return Ok(SecurityGovernanceProfile::from_preset(id));
    }
    Err(maint_core::MaintError::InvalidConfig(
        "governance command requires --preset, --profile-file, or --profile-json".to_owned(),
    ))
}

/// Quarantine a corrupt `governance-decisions.jsonl` ledger with a SHA-256 manifest so subsequent
/// governance receipts start a fresh verifiable Merkle chain (`maint gov repair-ledger`).
pub fn repair_governance_ledger(
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<GovernanceLedgerRepairReport> {
    maint_governance::repair_rotate_governance_ledger(out_dir, dry_run, approve)
}

/// Permit-gated variant of [`repair_governance_ledger`] requiring an `ElevatedSystem` permit.
pub fn repair_governance_ledger_with_ctx(
    exec_ctx: &ExecutionContext<'_>,
    main_dir: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<GovernanceLedgerRepairReport> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    maint_governance::repair_rotate_governance_ledger_governed(
        exec_ctx,
        policy.as_ref(),
        &policy.governance_runtime,
        out_dir,
        dry_run,
        approve,
    )
}

/// Standardized T0 read-only observation service boundary.
pub trait ObserveService: Send + Sync {
    fn capabilities(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn net_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value>;

    fn tz_probe(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
        out_dir: &Path,
        deep: bool,
    ) -> Result<Value>;

    fn docs_verify(
        &self,
        ctx: &mut ExecutionContext<'_>,
        setup_dir: &Path,
        main_dir: &Path,
    ) -> Result<Value>;

    fn daemon_status(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn sample_live_memory_file_cache(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
    ) -> Result<Value>;
}

/// Standardized T1 reversible remediation service boundary.
pub trait RemediateService: Send + Sync {
    fn apply_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn rollback_plan(
        &self,
        ctx: &mut ExecutionContext<'_>,
        plan_path: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn run_dedup(
        &self,
        ctx: &mut ExecutionContext<'_>,
        pol: &Policy,
        opts: &maint_remediate::dedup::DedupOpts,
    ) -> Result<maint_remediate::dedup::DedupReport>;
}

/// Standardized T1/T2 control-plane service boundary.
pub trait ControlPlaneService: Send + Sync {
    fn daemon_reload(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn config_domains(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn config_inventory(&self, ctx: &mut ExecutionContext<'_>, main_dir: &Path) -> Result<Value>;

    fn gov_presets(&self, ctx: &mut ExecutionContext<'_>) -> Result<Value>;

    fn gov_inspect(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn gov_export_cedar(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
    ) -> Result<Value>;

    fn gov_plan_apply(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
    ) -> Result<Value>;

    fn gov_apply(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        candidate: &SecurityGovernanceProfile,
        expected_etag: Option<&str>,
    ) -> Result<Value>;

    fn gov_rollback(
        &self,
        ctx: &mut ExecutionContext<'_>,
        main_dir: &Path,
        out_dir: &Path,
        generation: Option<usize>,
    ) -> Result<Value>;
}
