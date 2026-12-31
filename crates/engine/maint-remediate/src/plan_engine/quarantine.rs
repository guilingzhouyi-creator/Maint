use maint_core::OutPaths;
use maint_core::config::Policy;
use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use maint_core::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use super::builder::DEFAULT_TTL_MINUTES;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinePurgeItem {
    pub plan_id: String,
    pub path: String,
    pub age_days: f64,
    pub bytes: u64,
    pub mb: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinePurgeReport {
    pub ok: bool,
    pub dry_run: bool,
    pub ttl_days: u32,
    pub scanned_plans: usize,
    pub eligible_plans: usize,
    pub purged_plans: usize,
    pub skipped_active_plans: usize,
    pub reclaimed_bytes: u64,
    pub reclaimed_mb: f64,
    pub remaining_bytes: u64,
    pub remaining_mb: f64,
    pub items: Vec<QuarantinePurgeItem>,
}

/// Measure total `plan-*` quarantine directory count and size in bytes under `<out_dir>/quarantine`.
#[must_use]
pub fn measure_quarantine_usage(out_dir: &Path) -> (usize, u64) {
    let q_base = OutPaths::new(out_dir).quarantine_dir();
    let Ok(rd) = fs::read_dir(&q_base) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut total = 0u64;
    for ent in rd.flatten() {
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        count += 1;
        let name = ent.file_name().to_string_lossy().into_owned();
        let p = ent.path();
        let bytes = if name.starts_with("plan-") {
            super::placement_roots::measure_plan_total_quarantine_bytes(out_dir, &p, &name)
        } else {
            measure_quarantine_dir_bytes(&p)
        };
        total = total.saturating_add(bytes);
    }
    (count, total)
}

/// Safely clear read-only attributes inside a permit-authorized quarantine directory
/// via [`maint_core::FsVolumePort`] (never traversing symlinks or reparse points).
fn clear_readonly_attrs_recursive(root: &Path, depth: u32) {
    if depth >= 32 {
        return;
    }
    let fs_vol = maint_core::platform_ports().fs_volume;
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() || fs_vol.is_reparse_or_symlink(root) {
            return;
        }
        let _ = fs_vol.clear_readonly_attr(root);
        if meta.is_dir()
            && let Ok(rd) = fs::read_dir(root)
        {
            for ent in rd.flatten() {
                clear_readonly_attrs_recursive(&ent.path(), depth + 1);
            }
        }
    }
}

fn remove_quarantine_dir_checked(plan_dir: &Path) -> Result<()> {
    match fs::remove_dir_all(plan_dir) {
        Ok(()) => Ok(()),
        Err(first_err) if first_err.kind() == std::io::ErrorKind::PermissionDenied => {
            clear_readonly_attrs_recursive(plan_dir, 0);
            fs::remove_dir_all(plan_dir).map_err(MaintError::from)
        }
        Err(e) => Err(MaintError::from(e)),
    }
}

#[derive(Debug, Clone)]
pub struct QuarantineRemovalOutcome {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub skipped_count: u32,
    pub removed_completely: bool,
    pub error: Option<String>,
}

/// Measure directory footprint using physical cluster bytes on NTFS/ReFS (matching AutoGC execution).
#[must_use]
pub fn measure_quarantine_dir_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple(path, true).physical_bytes
}

/// Remove a quarantine directory clearing read-only attributes without traversing symlinks,
/// returning before/after physical byte counts and structured failure diagnostics.
#[must_use]
pub fn remove_quarantine_dir_with_report(plan_dir: &Path) -> QuarantineRemovalOutcome {
    let bytes_before = measure_quarantine_dir_bytes(plan_dir);
    if !plan_dir.exists() {
        return QuarantineRemovalOutcome {
            bytes_before: 0,
            bytes_after: 0,
            skipped_count: 0,
            removed_completely: true,
            error: None,
        };
    }
    match remove_quarantine_dir_checked(plan_dir) {
        Ok(()) => {
            let still_exists = plan_dir.exists();
            let bytes_after = if still_exists {
                measure_quarantine_dir_bytes(plan_dir)
            } else {
                0
            };
            QuarantineRemovalOutcome {
                bytes_before,
                bytes_after,
                skipped_count: u32::from(still_exists),
                removed_completely: !still_exists,
                error: None,
            }
        }
        Err(e) => {
            let bytes_after = measure_quarantine_dir_bytes(plan_dir);
            QuarantineRemovalOutcome {
                bytes_before,
                bytes_after,
                skipped_count: 1,
                removed_completely: false,
                error: Some(e.to_string()),
            }
        }
    }
}

/// Remove a single expired `plan-*` quarantine directory strictly by consuming a linear [`maint_governance::GovernancePermit`].
pub fn purge_quarantine_dir_with_permit(
    plan_dir: &Path,
    permit: maint_governance::GovernancePermit,
) -> Result<()> {
    let _receipt = permit.consume_for_execution("plan.purge_quarantine", None, Some(plan_dir))?;
    remove_quarantine_dir_checked(plan_dir)
}

/// Inspect or purge expired `plan-*` quarantine directories older than `ttl_days` (min 1 day),
/// loading host [`Policy`] strictly from the caller-provided `main_dir`.
/// Never removes directories younger than `ttl_days` or with an active rollback receipt younger than 30 minutes.
pub fn purge_expired_plan_quarantines_for_home(
    main_dir: &Path,
    out_dir: &Path,
    ttl_days: u32,
    dry_run: bool,
) -> Result<QuarantinePurgeReport> {
    let host_policy_arc = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy)
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    purge_expired_plan_quarantines_with_policy(out_dir, &host_policy_arc, ttl_days, dry_run)
}

/// Inspect or purge expired `plan-*` quarantine directories older than `ttl_days` (min 1 day).
/// Resolves `main_dir` from `MAINT_HOME` / platform default; callers with an explicit `--home`
/// should prefer [`purge_expired_plan_quarantines_for_home`] or [`purge_expired_plan_quarantines_with_policy`].
pub fn purge_expired_plan_quarantines(
    out_dir: &Path,
    ttl_days: u32,
    dry_run: bool,
) -> Result<QuarantinePurgeReport> {
    let resolved_home = maint_core::resolve_maint_home(None, None).main_dir;
    purge_expired_plan_quarantines_for_home(&resolved_home, out_dir, ttl_days, dry_run)
}

/// Inspect or purge expired `plan-*` quarantine directories against an explicit host [`Policy`].
pub fn purge_expired_plan_quarantines_with_policy(
    out_dir: &Path,
    policy: &Policy,
    ttl_days: u32,
    dry_run: bool,
) -> Result<QuarantinePurgeReport> {
    let eff_ttl_days = ttl_days.max(1);
    let keep_secs = u64::from(eff_ttl_days) * 86_400;
    let max_budget_bytes = policy
        .clean_behavior
        .resolved_quarantine_max_total_mb()
        .saturating_mul(1_048_576);
    let target_budget_bytes = max_budget_bytes.saturating_mul(80) / 100;
    let q_base = OutPaths::new(out_dir).quarantine_dir();
    let exec_ctx = maint_core::ExecutionContext::enter(
        None,
        None,
        None,
        maint_core::ExposurePolicy {
            tier: maint_core::AccessTier::ReversibleLocal,
            dry_run,
            approve: !dry_run,
            ..Default::default()
        },
        None,
    );
    let mut scanned = 0usize;
    let mut eligible = 0usize;
    let mut purged = 0usize;
    let mut skipped_active = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut remaining_bytes = 0u64;
    let mut items = Vec::new();

    struct ScannedQuarantinePlan {
        name: String,
        path: PathBuf,
        bytes: u64,
        age_secs: u64,
        age_days: f64,
    }

    if let Ok(rd) = fs::read_dir(&q_base) {
        let mut plans = Vec::new();
        let mut total_quarantine_bytes = 0u64;
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.starts_with("plan-") {
                continue;
            }
            let p = ent.path();
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            scanned += 1;
            let bytes =
                super::placement_roots::measure_plan_total_quarantine_bytes(out_dir, &p, &name);
            total_quarantine_bytes = total_quarantine_bytes.saturating_add(bytes);
            let receipt_mt = p
                .join(FILE_ROLLBACK_JSON)
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok());
            let ref_mt = receipt_mt.or_else(|| meta.modified().ok());
            let age_secs = ref_mt
                .and_then(|t| t.elapsed().ok())
                .map_or(0, |d| d.as_secs());
            let age_days = maint_core::math::round_n(age_secs as f64 / 86_400.0, 2);
            plans.push(ScannedQuarantinePlan {
                name,
                path: p,
                bytes,
                age_secs,
                age_days,
            });
        }

        // Oldest-first FIFO ordering so budget eviction always retires the stalest plans first.
        plans.sort_by(|a, b| {
            b.age_secs
                .cmp(&a.age_secs)
                .then_with(|| a.name.cmp(&b.name))
        });
        let mut projected_bytes = total_quarantine_bytes;

        let mut eligible_plans: Vec<ScannedQuarantinePlan> = Vec::new();
        for plan_item in plans {
            let rollback_protected = plan_item.age_secs < (DEFAULT_TTL_MINUTES as u64) * 60;
            let ttl_expired = plan_item.age_secs >= keep_secs;
            let fifo_budget_evict =
                total_quarantine_bytes > max_budget_bytes && projected_bytes > target_budget_bytes;

            // Fail-closed guard: unconditionally protect active 30m rollback window; otherwise evict on TTL or FIFO budget overrun.
            if rollback_protected || (!ttl_expired && !fifo_budget_evict) {
                skipped_active += 1;
                remaining_bytes = remaining_bytes.saturating_add(plan_item.bytes);
                continue;
            }
            projected_bytes = projected_bytes.saturating_sub(plan_item.bytes);
            eligible += 1;
            eligible_plans.push(plan_item);
        }

        if dry_run {
            for item in eligible_plans {
                remaining_bytes = remaining_bytes.saturating_add(item.bytes);
                let status = match policy.ensure_safe_to_delete_tree(&item.path) {
                    Ok(()) => "DRYRUN_WOULD_PURGE".to_owned(),
                    Err(e) => format!("ERROR:{e}"),
                };
                items.push(QuarantinePurgeItem {
                    plan_id: item.name,
                    path: item.path.display().to_string(),
                    age_days: item.age_days,
                    bytes: item.bytes,
                    mb: maint_core::math::round_n(item.bytes as f64 / 1_048_576.0, 2),
                    status,
                });
            }
        } else if !eligible_plans.is_empty() {
            // Issue a single batch-scoped GovernancePermit + single ledger receipt for all eligible quarantine dirs.
            let target_paths: Vec<PathBuf> =
                eligible_plans.iter().map(|it| it.path.clone()).collect();
            let op_id = maint_core::new_op_id("qpurge");
            let permit_res = crate::authorize_remediate_permit(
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
            );
            match permit_res {
                Ok(permit) => {
                    for item in eligible_plans {
                        let res = permit
                            .verify_target_item("plan.purge_quarantine", &item.path)
                            .map(|()| {
                                super::placement_roots::remove_plan_with_external_roots(
                                    out_dir, &item.path, &item.name,
                                )
                            });
                        let status = match res {
                            Ok(rm) if rm.removed_completely => {
                                purged += 1;
                                reclaimed_bytes = reclaimed_bytes.saturating_add(item.bytes);
                                "PURGED".to_owned()
                            }
                            Ok(rm) => {
                                remaining_bytes = remaining_bytes.saturating_add(rm.bytes_after);
                                format!(
                                    "ERROR:{}",
                                    rm.error.unwrap_or_else(|| "entries_remained".to_owned())
                                )
                            }
                            Err(e) => {
                                remaining_bytes = remaining_bytes.saturating_add(item.bytes);
                                format!("ERROR:{e}")
                            }
                        };
                        items.push(QuarantinePurgeItem {
                            plan_id: item.name,
                            path: item.path.display().to_string(),
                            age_days: item.age_days,
                            bytes: item.bytes,
                            mb: maint_core::math::round_n(item.bytes as f64 / 1_048_576.0, 2),
                            status,
                        });
                    }
                    let _ = permit.consume_once("plan.purge_quarantine");
                }
                Err(auth_err) => {
                    let status = format!("ERROR:{auth_err}");
                    for item in eligible_plans {
                        remaining_bytes = remaining_bytes.saturating_add(item.bytes);
                        items.push(QuarantinePurgeItem {
                            plan_id: item.name,
                            path: item.path.display().to_string(),
                            age_days: item.age_days,
                            bytes: item.bytes,
                            mb: maint_core::math::round_n(item.bytes as f64 / 1_048_576.0, 2),
                            status: status.clone(),
                        });
                    }
                }
            }
        }
    }

    let dry_run_reclaim_bytes: u64 = if dry_run {
        items
            .iter()
            .filter(|i| i.status == "DRYRUN_WOULD_PURGE")
            .map(|i| i.bytes)
            .sum()
    } else {
        reclaimed_bytes
    };
    Ok(QuarantinePurgeReport {
        ok: true,
        dry_run,
        ttl_days: eff_ttl_days,
        scanned_plans: scanned,
        eligible_plans: eligible,
        purged_plans: purged,
        skipped_active_plans: skipped_active,
        reclaimed_bytes: dry_run_reclaim_bytes,
        reclaimed_mb: maint_core::math::round_n(dry_run_reclaim_bytes as f64 / 1_048_576.0, 2),
        remaining_bytes,
        remaining_mb: maint_core::math::round_n(remaining_bytes as f64 / 1_048_576.0, 2),
        items,
    })
}
