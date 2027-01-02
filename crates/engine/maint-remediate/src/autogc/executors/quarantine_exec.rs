//! Dedicated `GovernancePermit`-gated executor for `PlanQuarantine` AutoGC candidates.

use super::super::append_gc_log;
use super::super::runner::{AutoGcCandidate, AutoGcExecutedEntry};
use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_observe::storage_reclaim::{ReclaimLedgerItem, volume_key};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct QuarantineLedgerCtx<'a> {
    pub log_file: &'a Path,
    pub total_reclaimed_mb: &'a mut f64,
    pub by_drive: &'a mut BTreeMap<String, f64>,
    pub by_cat: &'a mut BTreeMap<String, f64>,
    pub ledger_items: &'a mut Vec<ReclaimLedgerItem>,
    pub executed: &'a mut Vec<AutoGcExecutedEntry>,
}

pub(super) fn run_and_record_plan_quarantine_candidate(
    policy: &Policy,
    out_dir: &Path,
    cand: &mut AutoGcCandidate,
    lctx: &mut QuarantineLedgerCtx<'_>,
) {
    let qres = execute_plan_quarantine_candidate(policy, out_dir, cand);
    if qres.executed_ok {
        cand.executed = true;
        cand.reclaimable_bytes = 0;
        cand.reclaimable_mb = 0.0;
        cand.reclaimable_gb = 0.0;
    } else {
        cand.executed = false;
    }
    if let Some(ref note) = qres.note
        && !cand.reason.contains(note.as_str())
    {
        cand.reason.push_str(&format!(" [{note}]"));
    }
    let st_str = qres.entry.status.clone();
    let mb = qres.reclaimed_mb;
    lctx.executed.push(qres.entry);
    append_gc_log(
        lctx.log_file,
        &format!(
            "{st_str} [{}] {} | {:.1} -> {:.1} MB (reclaimed={mb:.1} MB)",
            cand.id,
            cand.title,
            cand.total_mb,
            (cand.total_mb - mb).max(0.0),
        ),
    );
    if mb > 0.0 {
        let drv = volume_key(&cand.path, "");
        let cn = cand.category.clone();
        *lctx.total_reclaimed_mb += mb;
        *lctx.by_drive.entry(drv.clone()).or_insert(0.0) += mb;
        *lctx.by_cat.entry(cn.clone()).or_insert(0.0) += mb;
        lctx.ledger_items.push(ReclaimLedgerItem {
            id: cand.id.clone(),
            category: cn,
            volume_id: drv,
            mib: mb,
            target: cand.path.clone(),
        });
    }
}

pub(super) struct QuarantineExecResult {
    pub entry: AutoGcExecutedEntry,
    pub reclaimed_mb: f64,
    pub executed_ok: bool,
    pub note: Option<String>,
}

pub(super) fn execute_plan_quarantine_candidate(
    policy: &Policy,
    out_dir: &Path,
    cand: &AutoGcCandidate,
) -> QuarantineExecResult {
    let dir = Path::new(&cand.path);
    let exec_ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: maint_core::AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            ..Default::default()
        },
        None,
    );
    let op_id = maint_core::new_op_id("agcqpurge");
    let target_paths: Vec<PathBuf> = vec![dir.to_path_buf()];
    let permit = match crate::authorize_remediate_permit(
        Some(&exec_ctx),
        policy,
        Some(out_dir),
        &maint_governance::GovernanceRequest {
            op_id: &op_id,
            action_name: "plan.purge_quarantine",
            required_tier: maint_core::AccessTier::ReversibleLocal,
            dry_run: false,
            approve: true,
            target_paths: &target_paths,
            requires_safelist: false,
            requires_delete_tree_guard: true,
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("permit_denied: {e}");
            return QuarantineExecResult {
                entry: AutoGcExecutedEntry {
                    id: cand.id.clone(),
                    status: "NO_OP".to_owned(),
                    reclaimed_mb: 0.0,
                    reason: Some(msg.clone()),
                    bytes_before: None,
                    bytes_after: None,
                    skipped_count: None,
                },
                reclaimed_mb: 0.0,
                executed_ok: false,
                note: Some(msg),
            };
        }
    };

    if let Err(e) = permit.verify_target_item("plan.purge_quarantine", dir) {
        let _ = permit.consume_once("plan.purge_quarantine");
        let msg = format!("target_denied: {e}");
        return QuarantineExecResult {
            entry: AutoGcExecutedEntry {
                id: cand.id.clone(),
                status: "NO_OP".to_owned(),
                reclaimed_mb: 0.0,
                reason: Some(msg.clone()),
                bytes_before: None,
                bytes_after: None,
                skipped_count: None,
            },
            reclaimed_mb: 0.0,
            executed_ok: false,
            note: Some(msg),
        };
    }

    let plan_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let outcome = if plan_name.starts_with("plan-") {
        crate::quarantine_placement::remove_plan_with_external_roots(out_dir, dir, plan_name)
    } else {
        crate::quarantine_placement::remove_quarantine_dir_with_report(dir)
    };
    let _ = permit.consume_once("plan.purge_quarantine");
    let freed_b = outcome.bytes_before.saturating_sub(outcome.bytes_after);
    let recl_mb = round_n(freed_b as f64 / maint_core::math::BYTES_PER_MIB, 1);

    if outcome.removed_completely {
        let reason = (recl_mb == 0.0).then(|| "purged_sub_threshold_dir".to_owned());
        QuarantineExecResult {
            entry: AutoGcExecutedEntry {
                id: cand.id.clone(),
                status: "EXECUTED".to_owned(),
                reclaimed_mb: recl_mb,
                reason: reason.clone(),
                bytes_before: Some(outcome.bytes_before),
                bytes_after: Some(outcome.bytes_after),
                skipped_count: Some(0),
            },
            reclaimed_mb: recl_mb,
            executed_ok: true,
            note: reason,
        }
    } else {
        let status = if recl_mb > 0.0 { "PARTIAL" } else { "NO_OP" };
        let msg = outcome
            .error
            .unwrap_or_else(|| format!("dir_remained_bytes={}", outcome.bytes_after));
        QuarantineExecResult {
            entry: AutoGcExecutedEntry {
                id: cand.id.clone(),
                status: status.to_owned(),
                reclaimed_mb: recl_mb,
                reason: Some(msg.clone()),
                bytes_before: Some(outcome.bytes_before),
                bytes_after: Some(outcome.bytes_after),
                skipped_count: Some(outcome.skipped_count),
            },
            reclaimed_mb: recl_mb,
            executed_ok: false,
            note: Some(msg),
        }
    }
}
