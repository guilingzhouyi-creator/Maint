mod git_exec;
mod lzx_matcher;
mod quarantine_exec;
mod sessions_exec;
mod wof;

pub use lzx_matcher::{
    LzxPolicyMatcher, classify_lzx_source_with_policy, is_system_blocked_for_lzx,
};
pub(crate) use sessions_exec::session_reclaim_category_for;
pub(crate) use wof::{LzxCompactStats, compact_paths_lzx_detailed};
pub use wof::{can_execute_candidate, cargo_sweep_args};

use super::append_gc_log;
use super::rules::AutoGcAction;
use super::runner::{AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts};
use maint_core::FastHashSet;
use maint_core::config::Policy;
use maint_core::math::{BYTES_PER_MIB_U64, bytes_to_mb, round_n};
use maint_observe::storage_reclaim::{ReclaimLedgerItem, volume_key};
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel_simple, punch_zero_ranges_sparse, remove_tree_safe,
};
use maint_win32::ntfs_dedup::{NtfsImmutableLinkOutcome, link_immutable_duplicate_ntfs};
use maint_win32::os_env::run_command_in_bounded;
use maint_win32::refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
use maint_win32::sys_info::find_path_executables;
use rayon::prelude::*;
use sessions_exec::{SessionExecInput, SessionExecState, execute_ai_session_pipeline};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration as StdDuration;

pub(super) struct ExecOutcome {
    pub executed: Vec<AutoGcExecutedEntry>,
    pub ledger_items: Vec<ReclaimLedgerItem>,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub total_reclaimed_mb: f64,
    pub probe_sessions_ms: u64,
    pub execute_ms: u64,
}

pub(super) struct AutoGcExecCtx<'a> {
    pub opts: &'a AutoGcOpts<'a>,
    pub policy: &'a Policy,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub log_file: &'a Path,
    pub active_zone_ids: &'a FastHashSet<String>,
}

pub(super) fn execute_candidates_and_lzx(
    ctx: &AutoGcExecCtx<'_>,
    candidates: &mut Vec<AutoGcCandidate>,
    sidecar: &mut BTreeMap<String, Vec<String>>,
    alloc_id: &mut impl FnMut() -> String,
) -> ExecOutcome {
    let AutoGcExecCtx {
        opts,
        policy,
        home,
        out_dir,
        log_file,
        active_zone_ids,
    } = *ctx;
    let exec_sw = std::time::Instant::now();
    let mut executed: Vec<AutoGcExecutedEntry> = Vec::new();
    let mut ledger_items: Vec<ReclaimLedgerItem> = Vec::new();
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut total_reclaimed_mb = 0.0_f64;

    for cand in &mut *candidates {
        if !can_execute_candidate(opts, policy, cand) {
            continue;
        }
        let action = AutoGcAction::from_candidate(cand, policy);
        let action_is_vhdx = matches!(action, AutoGcAction::VhdxCompact);
        if cand.category == "PlanQuarantine" && matches!(action, AutoGcAction::RemoveDir) {
            let mut lctx = quarantine_exec::QuarantineLedgerCtx {
                log_file,
                total_reclaimed_mb: &mut total_reclaimed_mb,
                by_drive: &mut by_drive,
                by_cat: &mut by_cat,
                ledger_items: &mut ledger_items,
                executed: &mut executed,
            };
            quarantine_exec::run_and_record_plan_quarantine_candidate(
                policy, out_dir, cand, &mut lctx,
            );
            continue;
        }
        let mut exec_reason: Option<String> = None;
        let mut exec_skipped: Option<u32> = None;
        let mut exec_before: Option<u64> = None;
        let mut exec_after: Option<u64> = None;
        let recl_mb: f64 = match action {
            AutoGcAction::CargoSweep(cs) => {
                let maint_observe::autogc_scan::rules::CargoSweepAction {
                    manifest_dir: mf_dir,
                    cap_mb,
                    days,
                    keep_incremental,
                    force_sweep,
                    preserve_binaries,
                } = *cs;
                let bkt = Path::new(&cand.path);
                if policy.ensure_unprotected(bkt).is_err() {
                    continue;
                }
                let before_b = get_dir_stats_kernel_simple(bkt, true).physical_bytes;
                if !force_sweep && cap_mb > 0 && before_b <= cap_mb * BYTES_PER_MIB_U64 {
                    cand.reason = "增量会话裁枝后已低于桶上限，跳过 Cargo 裁枝".to_owned();
                    continue;
                } else {
                    let use_external =
                        policy.autogc.resolved_cargo_pruner_mode() == "external_sweep";
                    let mut ran_external = false;
                    if use_external {
                        let sweep_exes = find_path_executables(&["cargo-sweep"]);
                        if let Some(sweep_exe) =
                            sweep_exes.get("cargo-sweep").and_then(|v| v.first())
                        {
                            let arg_owned = cargo_sweep_args(cap_mb, days, force_sweep);
                            let arg_refs: Vec<&str> =
                                arg_owned.iter().map(String::as_str).collect();
                            let _ = run_command_in_bounded(
                                Path::new(sweep_exe),
                                &arg_refs,
                                (!mf_dir.is_empty()).then_some(Path::new(mf_dir.as_ref())),
                                &[("CARGO_TARGET_DIR", bkt)],
                                StdDuration::from_secs(
                                    maint_core::config::catalog::DEFAULT_CARGO_SWEEP_TIMEOUT_SEC,
                                ),
                            );
                            ran_external = true;
                        }
                    }
                    if !ran_external {
                        let _ = super::cargo_pruner::prune_cargo_target_native(
                            policy,
                            bkt,
                            super::cargo_pruner::NativeCargoPruneOpts {
                                cap_mb,
                                max_age_days: days,
                                force_age_prune: force_sweep || cap_mb == 0,
                                preserve_binaries,
                                keep_incremental_sessions: keep_incremental,
                                dry_run: false,
                            },
                        );
                    }
                    let after_b = get_dir_stats_kernel_simple(bkt, true).physical_bytes;
                    round_n(
                        before_b.saturating_sub(after_b) as f64 / maint_core::math::BYTES_PER_MIB,
                        1,
                    )
                }
            }
            AutoGcAction::RemoveDir => {
                let dir = Path::new(&cand.path);
                let before_b = get_dir_stats_kernel_simple(dir, true).physical_bytes;
                exec_before = Some(before_b);
                if policy.ensure_unprotected(dir).is_ok() {
                    match remove_tree_safe(policy, dir, false) {
                        Ok(skipped) => {
                            let after_b = if dir.exists() {
                                get_dir_stats_kernel_simple(dir, true).physical_bytes
                            } else {
                                0
                            };
                            exec_after = Some(after_b);
                            exec_skipped = Some(skipped);
                            if skipped > 0 && before_b.saturating_sub(after_b) == 0 {
                                exec_reason =
                                    Some(format!("no-op: 0 MB reclaimed; skipped={skipped}"));
                            }
                            round_n(
                                before_b.saturating_sub(after_b) as f64
                                    / maint_core::math::BYTES_PER_MIB,
                                1,
                            )
                        }
                        Err(e) => {
                            exec_reason = Some(format!("remove_failed: {e}"));
                            0.0
                        }
                    }
                } else {
                    exec_reason = Some("protected_path".to_owned());
                    0.0
                }
            }
            AutoGcAction::TrimSccacheLru | AutoGcAction::RemovePathsSidecar => {
                let freed_b = AtomicU64::new(0);
                if let Some(paths) = sidecar.get(&cand.id) {
                    maint_observe::pool::run_in_default_bounded_pool(|| {
                        paths.par_iter().for_each(|raw| {
                            let p = Path::new(raw);
                            if policy.ensure_unprotected(p).is_ok() {
                                if p.is_file() {
                                    let b = p.metadata().map(|m| m.len()).unwrap_or(0);
                                    if fs::remove_file(p).is_ok() {
                                        freed_b.fetch_add(b, Ordering::Relaxed);
                                    }
                                } else if p.is_dir() {
                                    let b = get_dir_stats_kernel_simple(p, true).physical_bytes;
                                    if remove_tree_safe(policy, p, false).is_ok() {
                                        freed_b.fetch_add(b, Ordering::Relaxed);
                                    }
                                }
                            }
                        });
                    });
                }
                bytes_to_mb(freed_b.load(Ordering::Relaxed), 1)
            }
            AutoGcAction::CompactNtfsPaths => {
                let target_list: Vec<String> = sidecar
                    .get(&cand.id)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec![cand.path.clone()]);
                let stats = compact_paths_lzx_detailed(
                    policy,
                    opts.main_dir,
                    home,
                    Some(out_dir),
                    &target_list,
                    log_file,
                );
                exec_before = Some(stats.bytes_before);
                exec_after = Some(stats.bytes_after);
                exec_skipped =
                    u32::try_from(stats.skipped_files.saturating_add(stats.skipped_protected)).ok();
                let mb = bytes_to_mb(stats.bytes_before.saturating_sub(stats.bytes_after), 1);
                if mb == 0.0 {
                    exec_reason = Some(wof::format_wof_noop_reason(&stats));
                }
                mb
            }
            AutoGcAction::RefsBlockClone => {
                let mut pairs_reclaimed = 0u64;
                if let Some(paths) = sidecar.get(&cand.id)
                    && let Some(src_s) = paths.first()
                {
                    let src_p = Path::new(src_s);
                    if policy.ensure_unprotected(src_p).is_ok() {
                        for dst_s in paths.iter().skip(1) {
                            let dst_p = Path::new(dst_s);
                            if policy.ensure_unprotected(dst_p).is_ok()
                                && let Ok(RefsCloneOutcome::Cloned { logical_bytes, .. }) =
                                    clone_file_extents_refs(src_p, dst_p)
                            {
                                pairs_reclaimed = pairs_reclaimed.saturating_add(logical_bytes);
                            }
                        }
                    }
                }
                bytes_to_mb(pairs_reclaimed, 1)
            }
            AutoGcAction::NtfsImmutableHardlink => {
                let mut pairs_reclaimed = 0u64;
                if let Some(paths) = sidecar.get(&cand.id)
                    && let Some(src_s) = paths.first()
                {
                    let src_p = Path::new(src_s);
                    if policy.ensure_unprotected(src_p).is_ok() {
                        for dst_s in paths.iter().skip(1) {
                            let dst_p = Path::new(dst_s);
                            if policy.ensure_unprotected(dst_p).is_ok()
                                && let Ok(NtfsImmutableLinkOutcome::Linked { saved_bytes }) =
                                    link_immutable_duplicate_ntfs(src_p, dst_p)
                            {
                                pairs_reclaimed = pairs_reclaimed.saturating_add(saved_bytes);
                            }
                        }
                    }
                }
                bytes_to_mb(pairs_reclaimed, 1)
            }
            AutoGcAction::SparseZeroPunch => {
                let target_list: Vec<String> = sidecar
                    .get(&cand.id)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec![cand.path.clone()]);
                let mut saved = 0u64;
                for raw in target_list {
                    let p = Path::new(&raw);
                    if policy.ensure_unprotected(p).is_ok()
                        && p.is_file()
                        && let Ok(freed) = punch_zero_ranges_sparse(
                            p,
                            maint_core::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_ZERO_RUN_BYTES,
                        )
                    {
                        saved = saved.saturating_add(freed);
                    }
                }
                bytes_to_mb(saved, 1)
            }
            AutoGcAction::VhdxCompact => {
                let p = Path::new(&cand.path);
                if policy.ensure_unprotected(p).is_ok()
                    && p.is_file()
                    && !maint_win32::filesystem_ntfs::is_file_locked(p)
                {
                    let Ok(freed) = punch_zero_ranges_sparse(
                        p,
                        maint_core::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_ZERO_RUN_BYTES,
                    ) else {
                        continue;
                    };
                    bytes_to_mb(freed, 1)
                } else {
                    continue;
                }
            }
            AutoGcAction::SqliteVacuum => {
                #[cfg(feature = "sqlite-sessions")]
                match maint_sessions::sqlite_maint::inspect_and_vacuum_sqlite(
                    &maint_sessions::sqlite_maint::SqliteMaintOpts {
                        db_path: Path::new(&cand.path).to_path_buf(),
                        min_freelist_pct: policy.autogc.resolved_sqlite_vacuum_min_freelist_pct(),
                        min_wal_bytes: policy.autogc.resolved_sqlite_vacuum_min_wal_bytes(),
                        dry_run: false,
                    },
                ) {
                    Ok(rep) if rep.vacuumed => round_n(
                        rep.reclaimed_bytes as f64 / maint_core::math::BYTES_PER_MIB,
                        2,
                    ),
                    _ => continue,
                }
                #[cfg(not(feature = "sqlite-sessions"))]
                continue;
            }
            AutoGcAction::GitMaintain(gm) => {
                let maint_observe::autogc_scan::rules::GitMaintainAction { repo_root, mode } = *gm;
                let Some(mb) =
                    git_exec::execute_git_maintain(policy, cand, repo_root.as_ref(), mode.as_ref())
                else {
                    continue;
                };
                mb
            }
            AutoGcAction::None => continue,
        };
        let status = if recl_mb > 0.0 {
            cand.executed = true;
            cand.reclaimable_bytes = 0;
            cand.reclaimable_mb = 0.0;
            cand.reclaimable_gb = 0.0;
            "EXECUTED"
        } else {
            cand.executed = false;
            let note = if let Some(ref r) = exec_reason {
                format!(" [no-op: {r}]")
            } else if action_is_vhdx {
                " [no-op: sparse punch freed 0 MB; run Optimize-VHD after wsl --shutdown]"
                    .to_owned()
            } else {
                " [no-op: 0 MB reclaimed]".to_owned()
            };
            if !cand.reason.contains("[no-op:") {
                cand.reason.push_str(&note);
            }
            "NO_OP"
        };
        executed.push(AutoGcExecutedEntry {
            id: cand.id.clone(),
            status: status.to_owned(),
            reclaimed_mb: recl_mb,
            reason: (recl_mb == 0.0).then_some(exec_reason).flatten(),
            bytes_before: exec_before,
            bytes_after: exec_after,
            skipped_count: exec_skipped,
        });
        append_gc_log(
            log_file,
            &format!(
                "{status} [{}] {} | {:.1} -> {:.1} MB (reclaimed={:.1} MB)",
                cand.id,
                cand.title,
                cand.total_mb,
                (cand.total_mb - recl_mb).max(0.0),
                recl_mb
            ),
        );
        if recl_mb > 0.0 {
            let drv = volume_key(&cand.path, "");
            let cn = if cand.category.trim().is_empty() {
                cand.id.clone()
            } else {
                cand.category.clone()
            };
            total_reclaimed_mb += recl_mb;
            *by_drive.entry(drv.clone()).or_insert(0.0) += recl_mb;
            *by_cat.entry(cn.clone()).or_insert(0.0) += recl_mb;
            ledger_items.push(ReclaimLedgerItem {
                id: cand.id.clone(),
                category: cn,
                volume_id: drv,
                mib: recl_mb,
                target: cand.path.clone(),
            });
        }
    }
    let items_exec_ms = exec_sw.elapsed().as_millis() as u64;

    let mut st = SessionExecState {
        candidates,
        sidecar,
        executed: &mut executed,
        ledger_items: &mut ledger_items,
        by_drive: &mut by_drive,
        by_cat: &mut by_cat,
        total_reclaimed_mb: &mut total_reclaimed_mb,
    };
    let (probe_sessions_ms, lzx_exec_ms) = execute_ai_session_pipeline(
        &SessionExecInput {
            opts,
            policy,
            home,
            out_dir,
            log_file,
            active_zone_ids,
        },
        &mut st,
        alloc_id,
    );

    ExecOutcome {
        executed,
        ledger_items,
        by_drive,
        by_cat,
        total_reclaimed_mb,
        probe_sessions_ms,
        execute_ms: items_exec_ms.saturating_add(lzx_exec_ms),
    }
}
