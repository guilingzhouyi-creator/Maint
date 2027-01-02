use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_utf8;
use maint_core::{is_safe_op_id, lexically_normalize_abs};
use maint_sessions::archive::restore_cold_session;
use maint_win32::move_cross_volume_safe;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

use super::{RollbackItem, RollbackReceipt, quarantine_root};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanHeaderRef {
    plan_id: Option<String>,
    maint_home: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RollbackItemResult {
    step_id: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files_restored: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_sha256: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restored_paths: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl RollbackItemResult {
    fn status(step_id: String, status: &'static str) -> Self {
        Self {
            step_id,
            status,
            target: None,
            archive_id: None,
            files_restored: None,
            verified_sha256: None,
            restored_paths: None,
            error: None,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RollbackReport<'a> {
    ok: bool,
    plan_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dry_run: Option<bool>,
    restored: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Vec<RollbackItemResult>>,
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

fn is_state_undo_item(item: &RollbackItem) -> bool {
    matches!(item.item_kind.as_str(), "registry_state" | "service_state")
}

fn rollback_state_item(item: &RollbackItem, dry_run: bool) -> (RollbackItemResult, bool) {
    let Some(entry) = item.state_undo.as_ref() else {
        return (
            RollbackItemResult::status(item.step_id.clone(), "MISSING_STATE_UNDO"),
            false,
        );
    };
    if let Err(msg) = entry.validate() {
        return (
            RollbackItemResult {
                error: Some(msg.to_owned()),
                ..RollbackItemResult::status(item.step_id.clone(), "INVALID_STATE_UNDO")
            },
            false,
        );
    }
    if dry_run {
        return (
            RollbackItemResult {
                target: Some(entry.target_key().1),
                ..RollbackItemResult::status(item.step_id.clone(), "DRYRUN_RESTORE_STATE")
            },
            true,
        );
    }
    match maint_win32::replay_state_undo_entry(entry) {
        Ok(maint_core::StateRestoreStatus::Restored) => (
            RollbackItemResult {
                target: Some(entry.target_key().1),
                ..RollbackItemResult::status(item.step_id.clone(), "RESTORED_STATE")
            },
            false,
        ),
        Ok(maint_core::StateRestoreStatus::AlreadyRestored) => (
            RollbackItemResult {
                target: Some(entry.target_key().1),
                ..RollbackItemResult::status(item.step_id.clone(), "ALREADY_RESTORED_STATE")
            },
            false,
        ),
        Ok(maint_core::StateRestoreStatus::AbsentSkipped) => (
            RollbackItemResult {
                target: Some(entry.target_key().1),
                ..RollbackItemResult::status(item.step_id.clone(), "ABSENT_STATE_SKIPPED")
            },
            false,
        ),
        Err(e) => (
            RollbackItemResult {
                target: Some(entry.target_key().1),
                error: Some(e.to_string()),
                ..RollbackItemResult::status(item.step_id.clone(), "FAILED_STATE_UNDO")
            },
            true,
        ),
    }
}

/// Restore quarantined, archived, and reversible state-undo items from `rollback.json`.
pub fn rollback_plan_file(plan_path: &Path, out_dir: &Path, dry_run: bool) -> Result<Value> {
    rollback_plan_file_with_approval(plan_path, out_dir, dry_run, !dry_run)
}

/// Restore quarantined, archived, and reversible state-undo items with explicit `--approve` gate.
pub fn rollback_plan_file_with_approval(
    plan_path: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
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

    let q_root = quarantine_root(out_dir, plan_id);
    let receipt_path = q_root.join(FILE_ROLLBACK_JSON);
    if !receipt_path.is_file() {
        return Ok(maint_core::to_json_value(RollbackReport {
            ok: true,
            plan_id,
            status: Some("NO_ROLLBACK_ITEMS"),
            dry_run: None,
            restored: 0,
            items: None,
        })?);
    }
    let rec_raw = fs::read_to_string(&receipt_path)?;
    let receipt: RollbackReceipt =
        maint_core::from_json_bytes(maint_core::strip_utf8_bom(&rec_raw).as_bytes())?;

    let needs_elevated = receipt.items.iter().any(|it| {
        it.item_kind == "service_state"
            || it
                .state_undo
                .as_ref()
                .is_some_and(|e| e.requires_elevation())
    });
    let effective_dry_run = dry_run || !approve;
    if !effective_dry_run {
        let required_tier = if needs_elevated {
            maint_core::AccessTier::ElevatedSystem
        } else {
            maint_core::AccessTier::ReversibleLocal
        };
        let target_paths: Vec<std::path::PathBuf> = receipt
            .items
            .iter()
            .filter(|it| !it.original_path.trim().is_empty())
            .map(|it| std::path::PathBuf::from(&it.original_path))
            .collect();
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            &policy,
            Some(out_dir),
            &maint_governance::GovernanceRequest {
                op_id: plan_id,
                action_name: "plan.rollback",
                required_tier,
                dry_run: false,
                approve,
                target_paths: &target_paths,
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }

    let dry_run = effective_dry_run;

    let mut results = Vec::new();
    let mut restored_cnt = 0usize;
    let mut remaining = Vec::new();

    // Replay reversible state-undo entries in reverse (newest mutation undone first).
    for item in receipt
        .items
        .iter()
        .rev()
        .filter(|it| is_state_undo_item(it))
    {
        let (res, keep) = rollback_state_item(item, dry_run);
        if matches!(
            res.status,
            "RESTORED_STATE" | "ALREADY_RESTORED_STATE" | "ABSENT_STATE_SKIPPED"
        ) {
            restored_cnt += 1;
        }
        results.push(res);
        if keep {
            remaining.push(item.clone());
        }
    }
    remaining.reverse();

    for item in receipt
        .items
        .into_iter()
        .filter(|it| !is_state_undo_item(it))
    {
        if item.item_kind == "sealed_archive" {
            if item.archive_id.is_empty() {
                results.push(RollbackItemResult::status(
                    item.step_id,
                    "MISSING_ARCHIVE_ID",
                ));
                continue;
            }
            let rec = restore_cold_session(out_dir, &item.archive_id, dry_run, true, |p| {
                policy.is_protected_path(p)
            })?;
            if dry_run {
                results.push(RollbackItemResult {
                    archive_id: Some(rec.archive_id),
                    restored_paths: Some(rec.restored_paths),
                    ..RollbackItemResult::status(item.step_id.clone(), "DRYRUN_RESTORE_ARCHIVE")
                });
                remaining.push(item);
            } else {
                restored_cnt += rec.files_restored.max(1);
                results.push(RollbackItemResult {
                    archive_id: Some(rec.archive_id),
                    files_restored: Some(rec.files_restored),
                    verified_sha256: Some(rec.verified_sha256),
                    restored_paths: Some(rec.restored_paths),
                    ..RollbackItemResult::status(item.step_id, "RESTORED_ARCHIVE")
                });
            }
            continue;
        }
        let orig = Path::new(&item.original_path);
        let quar = Path::new(&item.quarantined_path);
        policy.ensure_safe_to_delete_tree(orig)?;
        let item_q_root = item
            .quarantine_root
            .as_deref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| q_root.clone());
        let home_path = Path::new(home_dir_str);
        if !super::placement_roots::is_authorized_plan_quarantine_root(
            out_dir,
            Some(home_path),
            plan_id,
            &item_q_root,
        ) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "unauthorized quarantineRoot in rollback receipt: {}",
                    item_q_root.display()
                ),
            });
        }
        if !is_path_within_dir(quar, &item_q_root) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantinedPath escapes plan quarantine root: {}",
                    item.quarantined_path
                ),
            });
        }
        if !quar.exists() {
            results.push(RollbackItemResult::status(
                item.step_id,
                "MISSING_QUARANTINE",
            ));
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
            results.push(RollbackItemResult::status(
                item.step_id.clone(),
                "SKIPPED_TARGET_EXISTS",
            ));
            remaining.push(item);
            continue;
        }
        if dry_run {
            results.push(RollbackItemResult {
                target: Some(item.original_path.clone()),
                ..RollbackItemResult::status(item.step_id.clone(), "DRYRUN_RESTORE")
            });
            remaining.push(item);
            continue;
        }
        move_cross_volume_safe(quar, orig, false)?;
        restored_cnt += 1;
        results.push(RollbackItemResult {
            target: Some(item.original_path),
            ..RollbackItemResult::status(item.step_id, "RESTORED")
        });
    }

    if !dry_run {
        if remaining.is_empty() {
            let local_plan = quarantine_root(out_dir, plan_id);
            let _ = super::placement_roots::remove_plan_with_external_roots(
                out_dir,
                &local_plan,
                plan_id,
            );
        } else {
            let updated = RollbackReceipt {
                schema_version: receipt.schema_version,
                plan_id: receipt.plan_id,
                applied_at_utc: receipt.applied_at_utc,
                maint_home: receipt.maint_home,
                items: remaining,
            };
            let _ = write_atomic_utf8(&receipt_path, &maint_core::to_pretty_json(&updated)?);
        }
    }

    Ok(maint_core::to_json_value(RollbackReport {
        ok: true,
        plan_id,
        status: None,
        dry_run: Some(dry_run),
        restored: restored_cnt,
        items: Some(results),
    })?)
}
