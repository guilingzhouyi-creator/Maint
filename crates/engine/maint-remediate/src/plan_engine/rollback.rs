use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_utf8;
use maint_core::{is_safe_op_id, lexically_normalize_abs};
use maint_sessions::archive::restore_cold_session;
use maint_win32::move_cross_volume_safe;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

use super::apply::RollbackReceipt;
use super::builder::quarantine_root;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanHeaderRef {
    plan_id: Option<String>,
    maint_home: Option<String>,
}

fn is_path_within_dir(candidate: &Path, root: &Path) -> bool {
    let Ok(cand_abs) = lexically_normalize_abs(candidate) else {
        return false;
    };
    let Ok(root_abs) = lexically_normalize_abs(root) else {
        return false;
    };
    let cand_norm = maint_core::config::normalize_win_path(&cand_abs).to_ascii_lowercase();
    let root_norm = maint_core::config::normalize_win_path(&root_abs).to_ascii_lowercase();
    if cand_norm.is_empty() || root_norm.is_empty() || cand_norm == root_norm {
        return false;
    }
    let prefix = format!("{}\\", root_norm.trim_end_matches('\\'));
    cand_norm.starts_with(&prefix)
}

/// Restore quarantined items from a plan's `rollback.json` receipt.
pub fn rollback_plan_file(plan_path: &Path, out_dir: &Path, dry_run: bool) -> Result<Value> {
    let raw = fs::read_to_string(plan_path).map_err(|source| MaintError::IoPath {
        path: plan_path.to_path_buf(),
        source,
    })?;
    let hdr: PlanHeaderRef =
        maint_core::from_json_bytes(maint_core::strip_utf8_bom(&raw).as_bytes())?;
    let plan_id = hdr
        .plan_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MaintError::InvalidConfig("missing planId".to_owned()))?;
    if !is_safe_op_id(plan_id) {
        return Err(MaintError::InvalidConfig(format!(
            "disallowed planId `{plan_id}`"
        )));
    }
    let home_dir_str = hdr
        .maint_home
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig("missing maintHome in rollback plan".to_owned())
        })?;
    let policy = (*maint_core::pool::global_policy_pool()
        .snapshot_for(Path::new(home_dir_str))?
        .policy)
        .clone();
    policy.require_mutation_safelist()?;
    if !dry_run {
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            &policy,
            Some(out_dir),
            &maint_governance::GovernanceRequest {
                op_id: plan_id,
                action_name: "plan.rollback",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &[],
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }

    let q_root = quarantine_root(out_dir, plan_id);
    let receipt_path = q_root.join(FILE_ROLLBACK_JSON);
    if !receipt_path.is_file() {
        return Ok(json!({
            "ok": true,
            "planId": plan_id,
            "status": "NO_ROLLBACK_ITEMS",
            "restored": 0,
        }));
    }
    let rec_raw = fs::read_to_string(&receipt_path)?;
    let receipt: RollbackReceipt =
        maint_core::from_json_bytes(maint_core::strip_utf8_bom(&rec_raw).as_bytes())?;
    let mut results = Vec::new();
    let mut restored_cnt = 0usize;
    let mut remaining = Vec::new();

    for item in receipt.items {
        if item.item_kind == "sealed_archive" {
            if item.archive_id.is_empty() {
                results.push(json!({ "stepId": item.step_id, "status": "MISSING_ARCHIVE_ID" }));
                continue;
            }
            let rec = restore_cold_session(out_dir, &item.archive_id, dry_run, true, |p| {
                policy.is_protected_path(p)
            })?;
            if dry_run {
                results.push(json!({
                    "stepId": item.step_id,
                    "status": "DRYRUN_RESTORE_ARCHIVE",
                    "archiveId": rec.archive_id,
                    "restoredPaths": rec.restored_paths,
                }));
                remaining.push(item);
            } else {
                restored_cnt += rec.files_restored.max(1);
                results.push(json!({
                    "stepId": item.step_id,
                    "status": "RESTORED_ARCHIVE",
                    "archiveId": rec.archive_id,
                    "filesRestored": rec.files_restored,
                    "verifiedSha256": rec.verified_sha256,
                    "restoredPaths": rec.restored_paths,
                }));
            }
            continue;
        }
        let orig = Path::new(&item.original_path);
        let quar = Path::new(&item.quarantined_path);
        policy.ensure_safe_to_delete_tree(orig)?;
        if !is_path_within_dir(quar, &q_root) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantinedPath escapes plan quarantine root: {}",
                    item.quarantined_path
                ),
            });
        }
        if !quar.exists() {
            results.push(json!({ "stepId": item.step_id, "status": "MISSING_QUARANTINE" }));
            continue;
        }
        let quar_meta = fs::symlink_metadata(quar)?;
        if maint_win32::metadata_is_reparse_or_symlink(&quar_meta) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantinedPath is a reparse point/symlink: {}",
                    item.quarantined_path
                ),
            });
        }
        if orig.exists() {
            results.push(json!({ "stepId": item.step_id, "status": "SKIPPED_TARGET_EXISTS" }));
            remaining.push(item);
            continue;
        }
        if dry_run {
            results.push(json!({ "stepId": item.step_id, "status": "DRYRUN_RESTORE", "target": item.original_path }));
            remaining.push(item);
            continue;
        }
        move_cross_volume_safe(quar, orig, false)?;
        restored_cnt += 1;
        results.push(
            json!({ "stepId": item.step_id, "status": "RESTORED", "target": item.original_path }),
        );
    }

    if !dry_run {
        if remaining.is_empty() {
            let _ = fs::remove_dir_all(quarantine_root(out_dir, plan_id));
        } else {
            let updated = RollbackReceipt {
                schema_version: receipt.schema_version,
                plan_id: receipt.plan_id,
                applied_at_utc: receipt.applied_at_utc,
                items: remaining,
            };
            let _ = write_atomic_utf8(&receipt_path, &maint_core::to_pretty_json(&updated)?);
        }
    }

    Ok(json!({
        "ok": true,
        "planId": plan_id,
        "dryRun": dry_run,
        "restored": restored_cnt,
        "items": results,
    }))
}
