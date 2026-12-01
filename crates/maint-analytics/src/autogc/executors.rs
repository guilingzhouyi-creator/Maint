use super::runner::{AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts};
use super::scanners::append_gc_log;
use crate::gc::{gc_category_from_title, gc_drive_key, GcLedgerItem};
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::Policy;
use maint_core::sync::read_json_no_bom;
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, remove_tree_safe};
use maint_win32::memory_pdh::round_n;
use maint_win32::os_env::run_command_in_bounded;
use maint_win32::sys_info::find_path_executables;
use maint_win32::wof::{compress_file_lzx, compress_path_tree_lzx};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration as StdDuration;

pub(crate) fn cargo_sweep_args(cap_mb: u64, days: u64, force_sweep: bool) -> Vec<String> {
    if !force_sweep && cap_mb > 0 {
        vec![
            "sweep".to_owned(),
            "--maxsize".to_owned(),
            cap_mb.to_string(),
        ]
    } else {
        vec!["sweep".to_owned(), "--time".to_owned(), days.to_string()]
    }
}

pub(super) fn compact_paths_lzx(policy: &Policy, paths: &[String], log_path: &Path) -> u64 {
    if paths.is_empty() {
        return 0;
    }
    let mut before_total = 0u64;
    let mut after_total = 0u64;
    for raw in paths {
        let p = Path::new(raw);
        if !p.exists() || policy.is_protected_path(p) {
            continue;
        }
        let b = get_dir_stats_fast(p, true).physical_bytes;
        before_total = before_total.saturating_add(b);
        if p.is_dir() {
            let sum = compress_path_tree_lzx(p, 4096);
            append_gc_log(
                log_path,
                &format!(
                    "compact_lzx dir={raw} compressed={} skipped={}",
                    sum.files_compressed, sum.files_skipped
                ),
            );
        } else if p.is_file() {
            if let Err(e) = compress_file_lzx(p) {
                append_gc_log(log_path, &format!("WARN compact_lzx path={raw} err={e}"));
            }
        }
        let a = get_dir_stats_fast(p, true).physical_bytes;
        after_total = after_total.saturating_add(a);
    }
    before_total.saturating_sub(after_total)
}

pub(super) struct ExecOutcome {
    pub executed: Vec<AutoGcExecutedEntry>,
    pub ledger_items: Vec<GcLedgerItem>,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub total_reclaimed_mb: f64,
}

pub(super) fn can_execute_candidate(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    cand: &AutoGcCandidate,
) -> bool {
    let allow_exec =
        !opts.dry_run && (opts.approve || opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1);
    let id_match = opts.ids.is_empty() || opts.ids.iter().any(|i| i.eq_ignore_ascii_case(&cand.id));
    let cat_match = opts.categories.is_empty()
        || opts
            .categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&cand.category));
    let soft_ok = !cand.soft_locked || opts.include_soft_locked;
    allow_exec
        && !opts.compact_only
        && id_match
        && cat_match
        && !cand.locked
        && soft_ok
        && cand.reclaimable_bytes > 0
        && (cand.safe_auto || opts.approve)
}

pub(super) struct AutoGcExecCtx<'a> {
    pub opts: &'a AutoGcOpts<'a>,
    pub policy: &'a Policy,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub log_file: &'a Path,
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
    } = *ctx;
    // 6. Execute approved/safe candidates FIRST for Cargo/Sccache/ToolLogs, then run multi-agent session pipeline
    let mut executed: Vec<AutoGcExecutedEntry> = Vec::new();
    let mut ledger_items: Vec<GcLedgerItem> = Vec::new();
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut total_reclaimed_mb = 0.0_f64;

    for cand in &mut *candidates {
        if !can_execute_candidate(opts, policy, cand) {
            continue;
        }
        let recl_mb: f64 = match cand.action_kind.as_str() {
            "CargoSweep" => {
                let bkt = Path::new(&cand.path);
                if policy.ensure_unprotected(bkt).is_err() {
                    continue;
                }
                let mf_dir = cand
                    .action_meta
                    .get("manifestDir")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let cap_mb = cand
                    .action_meta
                    .get("capMb")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let days = cand
                    .action_meta
                    .get("days")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(14);
                let force_sweep = cand
                    .action_meta
                    .get("forceSweep")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let before_b = get_dir_stats_fast(bkt, true).physical_bytes;
                let sweep_exes = find_path_executables(&["cargo-sweep"]);
                if let Some(sweep_exe) = sweep_exes.get("cargo-sweep").and_then(|v| v.first()) {
                    let arg_owned = cargo_sweep_args(cap_mb, days, force_sweep);
                    let arg_refs: Vec<&str> = arg_owned.iter().map(String::as_str).collect();
                    let _ = run_command_in_bounded(
                        Path::new(sweep_exe),
                        &arg_refs,
                        (!mf_dir.is_empty()).then_some(Path::new(mf_dir)),
                        &[("CARGO_TARGET_DIR", bkt)],
                        StdDuration::from_secs(90),
                    );
                } else {
                    // Fallback: prune incremental shards > N days cleanly
                    let incr = bkt.join("debug").join("incremental");
                    if incr.is_dir() && policy.ensure_unprotected(&incr).is_ok() {
                        let cut = Utc::now() - Duration::days(days as i64);
                        if let Ok(rd) = fs::read_dir(&incr) {
                            for ent in rd.flatten() {
                                let p = ent.path();
                                if let Ok(mt) = ent.metadata().and_then(|m| m.modified()) {
                                    if DateTime::<Utc>::from(mt) < cut {
                                        let _ = remove_tree_safe(policy, &p, false);
                                    }
                                }
                            }
                        }
                    }
                }
                let after_b = get_dir_stats_fast(bkt, true).physical_bytes;
                round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 1)
            }
            "RemoveDir" => {
                let dir = Path::new(&cand.path);
                let before_b = get_dir_stats_fast(dir, true).physical_bytes;
                if policy.ensure_unprotected(dir).is_ok()
                    && remove_tree_safe(policy, dir, false).is_ok()
                {
                    let after_b = if dir.exists() {
                        get_dir_stats_fast(dir, true).physical_bytes
                    } else {
                        0
                    };
                    round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 1)
                } else {
                    0.0
                }
            }
            "TrimSccacheLru" | "RemovePathsSidecar" => {
                let mut freed_b = 0u64;
                if let Some(paths) = sidecar.get(&cand.id) {
                    for raw in paths {
                        let p = Path::new(raw);
                        if policy.ensure_unprotected(p).is_ok() {
                            if p.is_file() {
                                let b = p.metadata().map(|m| m.len()).unwrap_or(0);
                                if fs::remove_file(p).is_ok() {
                                    freed_b = freed_b.saturating_add(b);
                                }
                            } else if p.is_dir() {
                                let b = get_dir_stats_fast(p, true).physical_bytes;
                                if remove_tree_safe(policy, p, false).is_ok() {
                                    freed_b = freed_b.saturating_add(b);
                                }
                            }
                        }
                    }
                }
                round_n(freed_b as f64 / 1_048_576.0, 1)
            }
            "SqliteVacuum" => {
                match crate::sqlite_maint::inspect_and_vacuum_sqlite(
                    &crate::sqlite_maint::SqliteMaintOpts {
                        db_path: Path::new(&cand.path).to_path_buf(),
                        min_freelist_pct: 20.0,
                        min_wal_bytes: 4 * 1024 * 1024,
                        dry_run: false,
                    },
                ) {
                    Ok(rep) if rep.vacuumed => round_n(rep.reclaimed_bytes as f64 / 1_048_576.0, 2),
                    _ => continue,
                }
            }
            "LegacyLedgerDuplicate" => {
                let p = Path::new(&cand.path);
                let out_root = p.parent().and_then(|d| d.parent());
                let freed = out_root
                    .map(crate::usage_ledger::cleanup_superseded_legacy_ledger)
                    .unwrap_or(0);
                if freed == 0 {
                    continue;
                }
                round_n(freed as f64 / 1_048_576.0, 2)
            }
            _ => continue,
        };
        cand.executed = true;
        executed.push(AutoGcExecutedEntry {
            id: cand.id.clone(),
            status: "EXECUTED".to_owned(),
            reclaimed_mb: recl_mb,
        });
        if recl_mb > 0.0 {
            let drv = gc_drive_key(&cand.path, "");
            let cn = gc_category_from_title(&cand.title, &cand.category);
            total_reclaimed_mb += recl_mb;
            *by_drive.entry(drv.clone()).or_insert(0.0) += recl_mb;
            *by_cat.entry(cn.clone()).or_insert(0.0) += recl_mb;
            ledger_items.push(GcLedgerItem {
                id: cand.id.clone(),
                cat: cn,
                drive: drv,
                mb: recl_mb,
                target: cand.path.clone(),
            });
        }
    }

    // 7. Run unified multi-agent session clean + NTFS LZX compression
    let pipe_mode = if !opts.dry_run && (opts.approve || opts.auto_compact_cold) {
        "clean"
    } else {
        "audit-only"
    };
    let pipe_res = run_unified_pipeline(&UnifiedPipelineOpts {
        mode: pipe_mode,
        home,
        out_dir,
        policy_cfg: &policy.gemini_governance,
        main_dir: Some(opts.main_dir),
        policy: Some(policy),
        skip_magpie: false,
        magpie_csv_file: None,
        full_ledger_sync: false,
    });
    if let Ok(ref pr) = pipe_res {
        let mut paths = pr.lzx_pending_paths.clone();
        if paths.is_empty() {
            let sess_json = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
            if let Ok(sv) = read_json_no_bom::<Value>(&sess_json) {
                if let Some(arr) = sv.get("lzxPendingPaths").and_then(|v| v.as_array()) {
                    paths = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                        .collect();
                }
            }
        }
        if !paths.is_empty() {
            let est_mb = round_n(pr.lzx_est_saved_mb.max(pr.other_compact_est_save_mb), 1);
            let id = alloc_id();
            sidecar.insert(id.clone(), paths.clone());
            let mut ex = false;
            let mut saved_mb = 0.0;
            if !opts.dry_run && (opts.approve || opts.auto_compact_cold) {
                let saved_b = compact_paths_lzx(policy, &paths, log_file);
                saved_mb = round_n(saved_b as f64 / 1_048_576.0, 1);
                ex = true;
                executed.push(AutoGcExecutedEntry {
                    id: id.clone(),
                    status: "EXECUTED".to_owned(),
                    reclaimed_mb: saved_mb,
                });
                if saved_mb > 0.0 {
                    total_reclaimed_mb += saved_mb;
                    *by_drive.entry("LZX".to_owned()).or_insert(0.0) += saved_mb;
                    *by_cat.entry("LZX Compact".to_owned()).or_insert(0.0) += saved_mb;
                }
            }
            let show_mb = if ex { saved_mb } else { est_mb };
            candidates.push(AutoGcCandidate {
                id: id.clone(),
                category: "MagpieArchiveCompact".to_owned(),
                title: format!("冷会话/存档 LZX 无损压缩 ({} 文件)", paths.len()),
                path: home
                    .join(r".config\magpie\request-archive")
                    .display()
                    .to_string(),
                total_bytes: None,
                total_gb: round_n(show_mb / 1024.0, 2),
                total_mb: show_mb,
                reclaimable_bytes: if ex {
                    0
                } else {
                    (show_mb * 1_048_576.0) as u64
                },
                reclaimable_gb: if ex {
                    0.0
                } else {
                    round_n(show_mb / 1024.0, 2)
                },
                reclaimable_mb: if ex { 0.0 } else { show_mb },
                safe_auto: true,
                locked: false,
                soft_locked: false,
                reason: "原位 NTFS LZX 透明压缩冷数据，兼顾回溯与空间".to_owned(),
                action_kind: "CompactNtfsPaths".to_owned(),
                action_meta: json!({
                    "pathCount": paths.len(),
                    "samplePaths": paths.iter().take(3).cloned().collect::<Vec<_>>(),
                    "sidecarRef": format!("autogc-paths.json#{id}"),
                }),
                executed: ex,
            });
        }
    }
    ExecOutcome {
        executed,
        ledger_items,
        by_drive,
        by_cat,
        total_reclaimed_mb,
    }
}
