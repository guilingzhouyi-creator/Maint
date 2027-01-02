//! Adaptive quarantine step execution with pre-delete rollback receipt checkpointing.

use super::placement::{
    HostVolumeProbe, PlacementDecision, PlacementMode, PlacementRequest,
    select_quarantine_placement,
};
use super::placement_roots::register_quarantine_root;
use super::{PLAN_SCHEMA_VERSION, RollbackItem, RollbackReceipt};
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use maint_win32::filesystem_ntfs::{
    QuarantineTransferReport, copy_tree_verified_and_delete, rename_posix_or_std,
};
use std::fs;
use std::path::{Path, PathBuf};

pub struct QuarantineTransferOutcome {
    pub decision: PlacementDecision,
    pub dst_path: PathBuf,
    pub report: QuarantineTransferReport,
}

/// Optional receipt metadata recorded atomically during pre-delete checkpointing.
#[derive(Debug, Clone, Copy, Default)]
pub struct AdaptiveStepMeta<'a> {
    pub maint_home: Option<&'a Path>,
    pub orphan_wal_opt_in_bypass: bool,
    pub rule_id: Option<&'a str>,
}

fn write_rollback_checkpoint(
    receipt_path: &Path,
    plan_id: &str,
    maint_home: Option<&Path>,
    items: &[RollbackItem],
) -> std::io::Result<()> {
    let receipt = RollbackReceipt {
        schema_version: PLAN_SCHEMA_VERSION,
        plan_id: plan_id.to_owned(),
        applied_at_utc: UtcTimestamp::now().to_rfc3339(),
        maint_home: maint_home.map(|p| p.display().to_string()),
        items: items.to_vec(),
    };
    let mut s =
        maint_core::to_pretty_json(&receipt).map_err(|e| std::io::Error::other(e.to_string()))?;
    s.push('\n');
    if let Some(par) = receipt_path.parent() {
        fs::create_dir_all(par)?;
    }
    write_atomic_utf8(receipt_path, &s).map_err(|e| std::io::Error::other(e.to_string()))
}

fn make_item(
    step_id: &str,
    target: &Path,
    dst: &Path,
    decision: &PlacementDecision,
    sha256: Option<String>,
    meta: Option<AdaptiveStepMeta<'_>>,
) -> RollbackItem {
    let orphan = meta.is_some_and(|m| m.orphan_wal_opt_in_bypass);
    let rule_id = meta.and_then(|m| m.rule_id).map(str::to_owned);
    RollbackItem {
        step_id: step_id.to_owned(),
        item_kind: "quarantine".to_owned(),
        original_path: target.display().to_string(),
        quarantined_path: dst.display().to_string(),
        archive_id: String::new(),
        state_undo: None,
        placement_mode: Some(decision.mode.as_str().to_owned()),
        quarantine_root: Some(decision.plan_dir.display().to_string()),
        volume_id: Some(decision.volume_id.clone()),
        sha256,
        orphan_wal_opt_in_bypass: orphan.then_some(true),
        rule_id,
    }
}

/// Execute a single quarantine step using adaptive placement, pre-delete receipt checkpointing,
/// and automatic fallback from same-volume rename failures to cross-volume copy-verify-delete.
pub fn execute_quarantine_step_adaptive(
    req: &PlacementRequest<'_>,
    policy: &Policy,
    step_id: &str,
    receipt_path: &Path,
    rollback_items: &mut Vec<RollbackItem>,
) -> Result<QuarantineTransferOutcome> {
    execute_quarantine_step_adaptive_with_meta(
        req,
        policy,
        step_id,
        receipt_path,
        rollback_items,
        None,
    )
}

/// Variant of [`execute_quarantine_step_adaptive`] that attaches caller receipt metadata
/// (e.g. `maintHome` and orphan-WAL opt-in audit flags) atomically before deletion.
pub fn execute_quarantine_step_adaptive_with_meta(
    req: &PlacementRequest<'_>,
    policy: &Policy,
    step_id: &str,
    receipt_path: &Path,
    rollback_items: &mut Vec<RollbackItem>,
    meta: Option<AdaptiveStepMeta<'_>>,
) -> Result<QuarantineTransferOutcome> {
    let probe = HostVolumeProbe;
    let maint_home = meta.and_then(|m| m.maint_home);
    let mut decision = select_quarantine_placement(req, policy, &probe)?;
    register_quarantine_root(
        req.out_dir,
        req.main_dir,
        &decision.container_root,
        &decision.volume_id,
    )?;

    if matches!(
        decision.mode,
        PlacementMode::SameVolumeAtomic | PlacementMode::LegacyOutDir
    ) {
        let dst = decision.plan_dir.join("items").join(step_id);
        if let Some(par) = dst.parent() {
            fs::create_dir_all(par)?;
        }
        match rename_posix_or_std(req.target_path, &dst) {
            Ok(()) => {
                rollback_items.push(make_item(
                    step_id,
                    req.target_path,
                    &dst,
                    &decision,
                    None,
                    meta,
                ));
                write_rollback_checkpoint(receipt_path, req.plan_id, maint_home, rollback_items)?;
                return Ok(QuarantineTransferOutcome {
                    decision,
                    dst_path: dst,
                    report: QuarantineTransferReport {
                        moved_files: 1,
                        skipped_locked: Vec::new(),
                    },
                });
            }
            Err(e)
                if decision.mode == PlacementMode::SameVolumeAtomic
                    && matches!(e.raw_os_error(), Some(5 | 17 | 32)) =>
            {
                let fb = PlacementRequest {
                    main_dir: req.main_dir,
                    out_dir: req.out_dir,
                    plan_id: req.plan_id,
                    target_path: req.target_path,
                    estimated_bytes: req.estimated_bytes,
                    allow_same_volume: false,
                };
                decision = select_quarantine_placement(&fb, policy, &probe)?;
                register_quarantine_root(
                    req.out_dir,
                    req.main_dir,
                    &decision.container_root,
                    &decision.volume_id,
                )?;
            }
            Err(e) => return Err(e.into()),
        }
    }

    let dst = decision.plan_dir.join("items").join(step_id);
    let mut staged = rollback_items.clone();
    let (report, agg_sha) = copy_tree_verified_and_delete(req.target_path, &dst, &mut |sha| {
        staged.push(make_item(
            step_id,
            req.target_path,
            &dst,
            &decision,
            Some(sha.to_owned()),
            meta,
        ));
        write_rollback_checkpoint(receipt_path, req.plan_id, maint_home, &staged)
    })?;
    if report.moved_files > 0 || dst.exists() {
        rollback_items.push(make_item(
            step_id,
            req.target_path,
            &dst,
            &decision,
            agg_sha,
            meta,
        ));
    }
    Ok(QuarantineTransferOutcome {
        decision,
        dst_path: dst,
        report,
    })
}
