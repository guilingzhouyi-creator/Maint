//! Lightweight governor directory caching and governance ledger helpers.

use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{AccessTier, ExecutionContext, ExposurePolicy};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub(super) fn ensure_gov_dirs(log_dir: &Path, rep_dir: &Path) -> Result<()> {
    static ENSURED_DIRS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let set_mtx = ENSURED_DIRS.get_or_init(|| Mutex::new(HashSet::new()));
    let (mut need_log, mut need_rep) = (true, true);
    if let Ok(guard) = set_mtx.lock() {
        need_log = !guard.contains(log_dir);
        need_rep = !guard.contains(rep_dir);
    }
    if need_log {
        std::fs::create_dir_all(log_dir)?;
    }
    if need_rep {
        std::fs::create_dir_all(rep_dir)?;
    }
    if (need_log || need_rep)
        && let Ok(mut guard) = set_mtx.lock()
    {
        guard.insert(log_dir.to_path_buf());
        guard.insert(rep_dir.to_path_buf());
    }
    Ok(())
}

pub(super) fn enter_gov_context<'a>() -> ExecutionContext<'a> {
    ExecutionContext::enter(
        None,
        None,
        None,
        ExposurePolicy {
            tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            ..Default::default()
        },
        None,
    )
}

pub(super) fn authorize_gov_tick(
    gov_ctx: &ExecutionContext<'_>,
    policy: &Policy,
    op_id: &str,
) -> Result<()> {
    // Enforce policy/tier/approval/cancellation gates fail-closed every tick without fsyncing
    // `governance-decisions.jsonl` on read-only no-op ticks; mutations persist below.
    let _receipt = crate::authorize_remediate_and_consume(
        Some(gov_ctx),
        policy,
        None,
        &maint_governance::GovernanceRequest {
            op_id,
            action_name: "governor.tick_apply",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: &[],
            requires_safelist: false,
            requires_delete_tree_guard: false,
        },
    )?;
    Ok(())
}

pub(super) fn record_gov_mutation_receipt(
    gov_ctx: &ExecutionContext<'_>,
    policy: &Policy,
    out_dir: &Path,
    op_id: &str,
) {
    let _ = crate::authorize_remediate_and_consume(
        Some(gov_ctx),
        policy,
        Some(out_dir),
        &maint_governance::GovernanceRequest {
            op_id,
            action_name: "governor.tick_mutate",
            required_tier: AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: &[],
            requires_safelist: false,
            requires_delete_tree_guard: false,
        },
    );
}
