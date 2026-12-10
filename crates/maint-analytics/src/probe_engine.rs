//! Host probe engine implementing `RuleEvaluatorPort`, generic projections, and AutoGC path candidate discovery.

use crate::audit_findings::AuditFinding;
use crate::autogc::rules::{build_candidate, CandidateSpec};
use crate::autogc::runner::AutoGcCandidate;
use crate::autogc::scanners::scan_dormant_tools;
use crate::clean_catalog::build_host_path_env;
use maint_core::config::catalog::{
    ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_NONE, ACTION_KIND_REMOVE_DIR,
    ACTION_KIND_REMOVE_PATHS_SIDECAR,
};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::rules::resolve_origin_path;
use maint_core::{
    evaluate_rule_matcher_pure_with_opts, AutoGcPathRuleSpec, HostPathEnv, MatchedLeaf,
    PathOriginSpec, ProbeEvaluation, ProbeProjection, RegisteredRuleSpec, RuleEvalOpts,
    RuleEvaluatorPort, RuleMatcherSpec, SystemClockPort, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE,
};
use maint_win32::filesystem_ntfs::{
    filetime_to_datetime_utc, get_dir_stats_kernel, probe_dir_hotspot_tree,
    query_recycle_bin_bytes, select_adaptive_hotspot_nodes, walk_kernel_tree_with, DirVisitSink,
    HotspotScanOpts, KernelDirScanOpts, KernelEntryRef, Win32KernelFsPort,
};
use maint_win32::memory_pdh::round_n;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Host-native Win32 evaluator backed by `get_dir_stats_kernel` (with `FileId` hardlink dedup) and `ProbeEvaluation`.
#[derive(Debug, Clone, Copy)]
pub struct HostRuleEvaluator {
    pub sys_drive_len_probe: bool,
    pub compute_physical: bool,
    pub probe_wof_physical: bool,
    pub dedup_hardlinks: bool,
    pub include_total_bytes: bool,
}

impl Default for HostRuleEvaluator {
    fn default() -> Self {
        Self {
            sys_drive_len_probe: true,
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            include_total_bytes: true,
        }
    }
}

impl HostRuleEvaluator {
    fn kernel_opts(&self) -> KernelDirScanOpts {
        KernelDirScanOpts {
            compute_physical: self.compute_physical,
            probe_wof_physical: self.probe_wof_physical,
            dedup_hardlinks: self.dedup_hardlinks,
            max_tracked_file_ids: 250_000,
            max_depth: None,
        }
    }

    #[cfg(feature = "sqlite-sessions")]
    fn eval_sqlite_matcher(
        resolved: &Path,
        table: Option<&str>,
        count_sql: Option<&str>,
        min_size_mb: f64,
    ) -> ProbeEvaluation {
        let sw = Instant::now();
        let mut eval = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.is_file(),
            is_dir: false,
            ..Default::default()
        };
        if !eval.exists {
            eval.eval_ms = sw.elapsed().as_millis() as u64;
            return eval;
        }
        let sz = resolved.metadata().map(|m| m.len()).unwrap_or(0);
        eval.total_bytes = sz;
        if (sz as f64 / 1_048_576.0) < min_size_mb {
            eval.eval_ms = sw.elapsed().as_millis() as u64;
            return eval;
        }
        let matched = if let Some(sql_txt) = count_sql.filter(|s| !s.trim().is_empty()) {
            maint_sessions::sessions_core::open_readonly_sqlite(resolved, 400)
                .ok()
                .and_then(|con| con.query_row(sql_txt, [], |r| r.get::<_, i64>(0)).ok())
                .unwrap_or(0)
                > 0
        } else if let Some(tbl) = table.filter(|s| !s.trim().is_empty()) {
            maint_sessions::sessions_core::open_readonly_sqlite(resolved, 400)
                .ok()
                .and_then(|con| {
                    con.query_row(&format!("SELECT COUNT(*) FROM \"{tbl}\""), [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .ok()
                })
                .unwrap_or(0)
                > 0
        } else {
            true
        };
        if matched {
            eval.matched_logical_bytes = sz;
            eval.matched_physical_bytes = sz;
            eval.hit_count = 1;
            let p_str = resolved.display().to_string();
            eval.sample_targets.push(MatchedLeaf {
                path: p_str.clone(),
                is_dir: false,
                logical_bytes: sz,
                physical_bytes: sz,
                age_days: 0.0,
            });
            eval.victim_paths.push(p_str);
        }
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        eval
    }

    #[cfg(not(feature = "sqlite-sessions"))]
    fn eval_sqlite_matcher(
        resolved: &Path,
        _table: Option<&str>,
        _count_sql: Option<&str>,
        min_size_mb: f64,
    ) -> ProbeEvaluation {
        let sz = resolved.metadata().map(|m| m.len()).unwrap_or(0);
        ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.is_file(),
            total_bytes: sz,
            matched_logical_bytes: if (sz as f64 / 1_048_576.0) >= min_size_mb {
                sz
            } else {
                0
            },
            matched_physical_bytes: if (sz as f64 / 1_048_576.0) >= min_size_mb {
                sz
            } else {
                0
            },
            ..Default::default()
        }
    }
}

impl RuleEvaluatorPort for HostRuleEvaluator {
    fn evaluate_rule(
        &self,
        origin: Option<&PathOriginSpec>,
        matcher: &RuleMatcherSpec,
        env: &HostPathEnv,
        is_protected: &dyn Fn(&Path) -> bool,
    ) -> Result<ProbeEvaluation> {
        let sw = Instant::now();
        if matches!(matcher, RuleMatcherSpec::RecycleBinQuery) {
            let vols = maint_win32::filesystem_ntfs::query_fixed_volumes();
            let mut tot_bytes = 0u64;
            let mut tot_count = 0u64;
            let mut active_bins = Vec::new();
            let roots: Vec<String> = if vols.is_empty() {
                vec![env.sys_drive.clone()]
            } else {
                vols.into_iter().map(|v| v.drive).collect()
            };
            for drv in roots {
                let rb_path = format!("{drv}\\$Recycle.Bin");
                if is_protected(Path::new(&rb_path)) {
                    continue;
                }
                let root = format!("{drv}\\");
                if let Some((bytes, count)) = query_recycle_bin_bytes(Some(&root)) {
                    tot_bytes = tot_bytes.saturating_add(bytes);
                    tot_count = tot_count.saturating_add(count);
                    if bytes > 0 {
                        active_bins.push(rb_path);
                    }
                }
            }
            let mut ev = ProbeEvaluation {
                resolved_path: Some(if active_bins.is_empty() {
                    format!("{}\\$Recycle.Bin", env.sys_drive)
                } else {
                    active_bins.join(", ")
                }),
                exists: true,
                is_dir: true,
                total_bytes: tot_bytes,
                matched_logical_bytes: tot_bytes,
                matched_physical_bytes: tot_bytes,
                hit_count: tot_count as usize,
                ..Default::default()
            };
            ev.eval_ms = sw.elapsed().as_millis() as u64;
            return Ok(ev);
        }

        let Some(ori) = origin else {
            return Ok(ProbeEvaluation::default());
        };
        let Some(resolved) = resolve_origin_path(ori, env) else {
            return Ok(ProbeEvaluation::default());
        };
        if is_protected(&resolved) {
            return Ok(ProbeEvaluation {
                resolved_path: Some(resolved.display().to_string()),
                exists: resolved.exists(),
                is_dir: resolved.is_dir(),
                is_protected: true,
                skipped_protected: 1,
                eval_ms: sw.elapsed().as_millis() as u64,
                ..Default::default()
            });
        }

        match matcher {
            RuleMatcherSpec::AgedLogsAndBackups {
                extensions,
                min_size_bytes,
                min_age_days,
                exclude_path_regex,
            } => Ok(self.eval_aged_logs_kernel(
                &resolved,
                extensions,
                *min_size_bytes,
                *min_age_days,
                exclude_path_regex,
                is_protected,
                sw,
            )?),
            RuleMatcherSpec::GlobFiles {
                patterns,
                exclude_patterns,
                min_age_days,
                recursive,
            } => Ok(self.eval_glob_files_kernel(
                &resolved,
                patterns,
                exclude_patterns,
                *min_age_days,
                *recursive,
                is_protected,
                sw,
            )),
            RuleMatcherSpec::SqliteTablePrune { table, .. } => Ok(Self::eval_sqlite_matcher(
                &resolved,
                Some(table.as_str()),
                None,
                0.0,
            )),
            RuleMatcherSpec::SqliteHealth {
                table,
                count_sql,
                min_size_mb,
                ..
            } => Ok(Self::eval_sqlite_matcher(
                &resolved,
                table.as_deref(),
                count_sql.as_deref(),
                *min_size_mb,
            )),
            RuleMatcherSpec::DirSize
            | RuleMatcherSpec::ReadOnlyNotice
            | RuleMatcherSpec::OrphanRegistryAndPathAudit
            | RuleMatcherSpec::StaleVscodeWorkspaces => {
                let mut ev = ProbeEvaluation {
                    resolved_path: Some(resolved.display().to_string()),
                    exists: resolved.exists(),
                    is_dir: resolved.is_dir(),
                    ..Default::default()
                };
                if !ev.exists {
                    ev.eval_ms = sw.elapsed().as_millis() as u64;
                    return Ok(ev);
                }
                let stats = get_dir_stats_kernel(&resolved, self.kernel_opts());
                ev.total_bytes = stats.logical_bytes;
                ev.matched_logical_bytes = stats.logical_bytes;
                ev.matched_physical_bytes = stats.physical_bytes;
                ev.hardlink_dedup_saved_bytes = stats.hardlink_saved_bytes;
                ev.hit_count = usize::from(stats.physical_bytes > 0 || stats.file_count > 0);
                if ev.hit_count > 0 {
                    let p_str = resolved.display().to_string();
                    ev.sample_targets.push(MatchedLeaf {
                        path: p_str.clone(),
                        is_dir: ev.is_dir,
                        logical_bytes: stats.logical_bytes,
                        physical_bytes: stats.physical_bytes,
                        age_days: 0.0,
                    });
                    ev.victim_paths.push(p_str);
                }
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
            _ => {
                let mut ev = evaluate_rule_matcher_pure_with_opts(
                    &Win32KernelFsPort,
                    &SystemClockPort,
                    Some(ori),
                    matcher,
                    env,
                    is_protected,
                    RuleEvalOpts {
                        compute_total_bytes: false,
                        compute_victim_sizes: false,
                    },
                )?;
                let kopts = self.kernel_opts();
                // Upgrade directory leaf physical sizes using Win32 kernel FileId dedup stats when victims are directories,
                // reusing already-fetched Win32KernelFsPort file sizes when victims are files.
                if ev.is_dir
                    && !ev.victim_paths.is_empty()
                    && matches!(
                        matcher,
                        RuleMatcherSpec::KeepNewestSubdirs { .. }
                            | RuleMatcherSpec::VersionedSubdirs { .. }
                            | RuleMatcherSpec::AgedEntries { .. }
                    )
                {
                    use rayon::prelude::*;
                    let per_victim: Vec<(u64, u64, u64)> = if ev.victim_paths.len() >= 4 {
                        maint_sessions::pool::run_in_default_bounded_pool(|| {
                            ev.victim_paths
                                .par_iter()
                                .enumerate()
                                .map(|(idx, vp)| {
                                    let sample_is_dir =
                                        ev.sample_targets.get(idx).map(|s| s.is_dir);
                                    let is_dir_victim =
                                        sample_is_dir.unwrap_or_else(|| Path::new(vp).is_dir());
                                    if is_dir_victim {
                                        let st = get_dir_stats_kernel(Path::new(vp), kopts);
                                        (
                                            st.logical_bytes,
                                            st.physical_bytes,
                                            st.hardlink_saved_bytes,
                                        )
                                    } else if let Some(sample) = ev.sample_targets.get(idx) {
                                        (sample.logical_bytes, sample.physical_bytes, 0)
                                    } else if let Some(pb) =
                                        maint_win32::filesystem_ntfs::get_physical_file_size(
                                            Path::new(vp),
                                        )
                                    {
                                        let lb = Path::new(vp).metadata().map_or(pb, |m| m.len());
                                        (lb, pb, 0)
                                    } else {
                                        (0, 0, 0)
                                    }
                                })
                                .collect()
                        })
                    } else {
                        ev.victim_paths
                            .iter()
                            .enumerate()
                            .map(|(idx, vp)| {
                                let sample_is_dir = ev.sample_targets.get(idx).map(|s| s.is_dir);
                                let is_dir_victim =
                                    sample_is_dir.unwrap_or_else(|| Path::new(vp).is_dir());
                                if is_dir_victim {
                                    let st = get_dir_stats_kernel(Path::new(vp), kopts);
                                    (st.logical_bytes, st.physical_bytes, st.hardlink_saved_bytes)
                                } else if let Some(sample) = ev.sample_targets.get(idx) {
                                    (sample.logical_bytes, sample.physical_bytes, 0)
                                } else if let Some(pb) =
                                    maint_win32::filesystem_ntfs::get_physical_file_size(Path::new(
                                        vp,
                                    ))
                                {
                                    let lb = Path::new(vp).metadata().map_or(pb, |m| m.len());
                                    (lb, pb, 0)
                                } else {
                                    (0, 0, 0)
                                }
                            })
                            .collect()
                    };
                    let mut log_sum = 0u64;
                    let mut phys_sum = 0u64;
                    let mut dedup_saved = 0u64;
                    for (idx, (lb, pb, ds)) in per_victim.into_iter().enumerate() {
                        log_sum = log_sum.saturating_add(lb);
                        phys_sum = phys_sum.saturating_add(pb);
                        dedup_saved = dedup_saved.saturating_add(ds);
                        if let Some(sample) = ev.sample_targets.get_mut(idx) {
                            sample.logical_bytes = lb;
                            sample.physical_bytes = pb;
                        }
                    }
                    ev.matched_logical_bytes = log_sum;
                    ev.matched_physical_bytes = phys_sum;
                    ev.hardlink_dedup_saved_bytes = dedup_saved;
                }
                if self.include_total_bytes && ev.is_dir && ev.total_bytes == 0 {
                    ev.total_bytes = get_dir_stats_kernel(&resolved, kopts).logical_bytes;
                }
                ev.eval_ms = sw.elapsed().as_millis() as u64;
                Ok(ev)
            }
        }
    }
}

impl HostRuleEvaluator {
    #[allow(clippy::too_many_arguments)]
    fn eval_aged_logs_kernel(
        &self,
        resolved: &Path,
        extensions: &[String],
        min_size_bytes: u64,
        min_age_days: u32,
        exclude_path_regex: &str,
        is_protected: &dyn Fn(&Path) -> bool,
        sw: Instant,
    ) -> Result<ProbeEvaluation> {
        let mut ev = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.exists(),
            is_dir: resolved.is_dir(),
            ..Default::default()
        };
        if !ev.exists || !ev.is_dir {
            ev.eval_ms = sw.elapsed().as_millis() as u64;
            return Ok(ev);
        }
        let rx_opt = if exclude_path_regex.trim().is_empty() {
            None
        } else {
            Some(maint_core::global_regex_pool().get_or_compile(exclude_path_regex)?)
        };
        let now = chrono::Utc::now();
        let cutoff_unix = now
            .timestamp()
            .saturating_sub(i64::from(min_age_days) * 86_400)
            .max(0) as u64;
        let cutoff_ft = cutoff_unix
            .saturating_add(11_644_473_600)
            .saturating_mul(10_000_000);
        let exts_clean: Vec<String> = extensions
            .iter()
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();

        #[derive(Default)]
        struct AgedLogsLocal {
            total_bytes: u64,
            hits: Vec<(PathBuf, u64, u64, u64)>,
        }
        struct AgedLogsSink<'a> {
            exts_clean: &'a [String],
            min_size_bytes: u64,
            cutoff_ft: u64,
            exclude_rx: Option<&'a regex::Regex>,
            out: std::sync::Mutex<AgedLogsLocal>,
        }
        impl DirVisitSink for AgedLogsSink<'_> {
            type Local = AgedLogsLocal;
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                local.total_bytes = local.total_bytes.saturating_add(entry.logical_eof);
                if entry.logical_eof < self.min_size_bytes || entry.last_write_ft >= self.cutoff_ft
                {
                    return;
                }
                let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
                let ext_ok = Path::new(cname.as_str())
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| self.exts_clean.iter().any(|w| w.eq_ignore_ascii_case(ext)));
                if !ext_ok {
                    return;
                }
                let p = entry.parent_dir.join(cname.as_str());
                if let Some(rx) = self.exclude_rx {
                    let s = p.to_string_lossy();
                    if rx.is_match(&s) {
                        return;
                    }
                }
                local.hits.push((
                    p,
                    entry.logical_eof,
                    entry.physical_bytes,
                    entry.last_write_ft,
                ));
            }
            fn merge(&self, locals: Vec<Self::Local>) {
                if let Ok(mut g) = self.out.lock() {
                    for l in locals {
                        g.total_bytes = g.total_bytes.saturating_add(l.total_bytes);
                        g.hits.extend(l.hits);
                    }
                }
            }
        }

        let sink = AgedLogsSink {
            exts_clean: &exts_clean,
            min_size_bytes,
            cutoff_ft,
            exclude_rx: rx_opt.as_deref(),
            out: std::sync::Mutex::new(AgedLogsLocal::default()),
        };
        walk_kernel_tree_with(
            resolved,
            KernelDirScanOpts {
                compute_physical: self.compute_physical,
                probe_wof_physical: self.probe_wof_physical,
                dedup_hardlinks: false,
                max_tracked_file_ids: 0,
                max_depth: None,
            },
            0,
            true,
            &sink,
        );
        let agg = sink.out.into_inner().unwrap_or_default();
        ev.total_bytes = agg.total_bytes;
        for (p, lb, pb, write_ft) in agg.hits {
            if is_protected(&p) {
                ev.skipped_protected += 1;
                continue;
            }
            ev.matched_logical_bytes = ev.matched_logical_bytes.saturating_add(lb);
            ev.matched_physical_bytes = ev.matched_physical_bytes.saturating_add(pb);
            ev.hit_count += 1;
            let p_str = p.display().to_string();
            if ev.sample_targets.len() < 10 {
                let dt = filetime_to_datetime_utc(write_ft);
                let age_days = round_n(((now - dt).num_seconds().max(0) as f64) / 86_400.0, 1);
                ev.sample_targets.push(MatchedLeaf {
                    path: p_str.clone(),
                    is_dir: false,
                    logical_bytes: lb,
                    physical_bytes: pb,
                    age_days,
                });
            }
            ev.victim_paths.push(p_str);
        }
        ev.eval_ms = sw.elapsed().as_millis() as u64;
        Ok(ev)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_glob_files_kernel(
        &self,
        resolved: &Path,
        patterns: &[String],
        exclude_patterns: &[String],
        min_age_days: u32,
        recursive: bool,
        is_protected: &dyn Fn(&Path) -> bool,
        sw: Instant,
    ) -> ProbeEvaluation {
        let mut ev = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.exists(),
            is_dir: resolved.is_dir(),
            ..Default::default()
        };
        if !ev.exists || !ev.is_dir {
            ev.eval_ms = sw.elapsed().as_millis() as u64;
            return ev;
        }
        let now = chrono::Utc::now();
        let cutoff_ft = if min_age_days > 0 {
            let cutoff_unix = now
                .timestamp()
                .saturating_sub(i64::from(min_age_days) * 86_400)
                .max(0) as u64;
            cutoff_unix
                .saturating_add(11_644_473_600)
                .saturating_mul(10_000_000)
        } else {
            u64::MAX
        };

        #[derive(Default)]
        struct GlobLocal {
            total_bytes: u64,
            hits: Vec<(PathBuf, u64, u64, u64)>,
        }
        struct GlobSink<'a> {
            patterns: &'a [String],
            exclude_patterns: &'a [String],
            cutoff_ft: u64,
            min_age_days: u32,
            out: std::sync::Mutex<GlobLocal>,
        }
        impl DirVisitSink for GlobSink<'_> {
            type Local = GlobLocal;
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                local.total_bytes = local.total_bytes.saturating_add(entry.logical_eof);
                if self.min_age_days > 0 && entry.last_write_ft >= self.cutoff_ft {
                    return;
                }
                let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
                let nm = cname.as_str();
                if !self
                    .patterns
                    .iter()
                    .any(|pat| maint_core::rules::glob_match_ci(pat, nm))
                {
                    return;
                }
                if self
                    .exclude_patterns
                    .iter()
                    .any(|excl| maint_core::rules::glob_match_ci(excl, nm))
                {
                    return;
                }
                local.hits.push((
                    entry.parent_dir.join(nm),
                    entry.logical_eof,
                    entry.physical_bytes,
                    entry.last_write_ft,
                ));
            }
            fn merge(&self, locals: Vec<Self::Local>) {
                if let Ok(mut g) = self.out.lock() {
                    for l in locals {
                        g.total_bytes = g.total_bytes.saturating_add(l.total_bytes);
                        g.hits.extend(l.hits);
                    }
                }
            }
        }

        let sink = GlobSink {
            patterns,
            exclude_patterns,
            cutoff_ft,
            min_age_days,
            out: std::sync::Mutex::new(GlobLocal::default()),
        };
        walk_kernel_tree_with(
            resolved,
            KernelDirScanOpts {
                compute_physical: self.compute_physical,
                probe_wof_physical: self.probe_wof_physical,
                dedup_hardlinks: false,
                max_tracked_file_ids: 0,
                max_depth: (!recursive).then_some(0),
            },
            if recursive { 0 } else { 1 },
            true,
            &sink,
        );
        let agg = sink.out.into_inner().unwrap_or_default();
        ev.total_bytes = agg.total_bytes;
        for (p, lb, pb, write_ft) in agg.hits {
            if is_protected(&p) {
                ev.skipped_protected += 1;
                continue;
            }
            ev.matched_logical_bytes = ev.matched_logical_bytes.saturating_add(lb);
            ev.matched_physical_bytes = ev.matched_physical_bytes.saturating_add(pb);
            ev.hit_count += 1;
            let p_str = p.display().to_string();
            if ev.sample_targets.len() < 10 {
                let dt = filetime_to_datetime_utc(write_ft);
                let age_days = round_n(((now - dt).num_seconds().max(0) as f64) / 86_400.0, 1);
                ev.sample_targets.push(MatchedLeaf {
                    path: p_str.clone(),
                    is_dir: false,
                    logical_bytes: lb,
                    physical_bytes: pb,
                    age_days,
                });
            }
            ev.victim_paths.push(p_str);
        }
        ev.eval_ms = sw.elapsed().as_millis() as u64;
        ev
    }
}

/// Context for projecting a [`ProbeEvaluation`] + [`RegisteredRuleSpec`] into an [`AuditFinding`].
pub struct AuditFindingProjCtx {
    pub cleanable_eff: bool,
    pub running_lock: bool,
    pub fallback_recycle_root: String,
}

impl ProbeProjection<AuditFindingProjCtx> for RegisteredRuleSpec {
    type Output = AuditFinding;

    fn project(&self, eval: &ProbeEvaluation, ctx: &AuditFindingProjCtx) -> AuditFinding {
        let bytes = eval.matched_physical_bytes;
        AuditFinding {
            id: self.id.clone(),
            name: self.name.clone(),
            path: eval
                .resolved_path
                .clone()
                .unwrap_or_else(|| ctx.fallback_recycle_root.clone()),
            bytes,
            gb: round_n(bytes as f64 / 1_073_741_824.0, 2),
            mb: round_n(bytes as f64 / 1_048_576.0, 1),
            approval: self.approval.clone(),
            elevate: self.elevate,
            cleanable: ctx.cleanable_eff,
            running_lock: ctx.running_lock,
            note: self.note.clone(),
        }
    }
}

/// Context for projecting a [`ProbeEvaluation`] + [`AutoGcPathRuleSpec`] into an [`AutoGcCandidate`].
pub struct AutoGcCandProjCtx {
    pub allocated_id: String,
    pub watermark_ok: bool,
    pub locked: bool,
}

impl ProbeProjection<AutoGcCandProjCtx> for AutoGcPathRuleSpec {
    type Output = AutoGcCandidate;

    fn project(&self, eval: &ProbeEvaluation, ctx: &AutoGcCandProjCtx) -> AutoGcCandidate {
        let path_str = eval.resolved_path.as_deref().unwrap_or("");
        let safe_auto = self.safe_auto
            && !self.action_kind.eq_ignore_ascii_case("None")
            && self.action_tier == "T1_USER_AUTO_SAFE"
            && !eval.is_protected
            && !ctx.locked
            && ctx.watermark_ok;
        let reason = if eval.is_protected {
            "命中受保护前缀，拒绝执行".to_owned()
        } else if !ctx.watermark_ok {
            format!("当前未达触发水位({})，仅统计观测", self.trigger_watermark)
        } else if self.note.trim().is_empty() {
            format!(
                "自定义 AutoGC 路径规则 ({}, 命中 {} 项)",
                self.id, eval.hit_count
            )
        } else {
            self.note.clone()
        };
        let samples: Vec<String> = eval.sample_targets.iter().map(|s| s.path.clone()).collect();
        let meta = if self.action_kind == ACTION_KIND_REMOVE_PATHS_SIDECAR
            || self.action_kind == ACTION_KIND_COMPACT_NTFS_PATHS
        {
            json!({
                "customRuleId": self.id,
                "pathCount": eval.victim_paths.len(),
                "samplePaths": samples,
                "sidecarRef": format!("autogc-paths.json#{}", ctx.allocated_id),
            })
        } else {
            json!({
                "customRuleId": self.id,
                "targetDir": path_str,
                "samplePaths": samples,
            })
        };
        let c = build_candidate(CandidateSpec {
            id: ctx.allocated_id.clone(),
            category: &self.category,
            title: if self.title.trim().is_empty() {
                format!("自定义路径: {}", self.id)
            } else {
                self.title.clone()
            },
            path: Path::new(path_str),
            total_bytes_for_display: eval.total_bytes.max(eval.matched_physical_bytes),
            reclaimable_bytes: eval.matched_physical_bytes,
            safe_auto,
            locked: ctx.locked,
            reason,
            action_kind: match self.action_kind.as_str() {
                "RemoveDir" => ACTION_KIND_REMOVE_DIR,
                "RemovePathsSidecar" => ACTION_KIND_REMOVE_PATHS_SIDECAR,
                "CompactNtfsPaths" => ACTION_KIND_COMPACT_NTFS_PATHS,
                _ => ACTION_KIND_NONE,
            },
            action_meta: meta,
        });
        c
    }
}

/// Read-only preview returned by MCP `probe_candidate`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpProbePreview {
    pub ok: bool,
    pub mode: String,
    pub evaluation: ProbeEvaluation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_finding_preview: Option<AuditFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autogc_candidate_preview: Option<AutoGcCandidate>,
}

/// Discovered AutoGC path suggestion emitted by MCP `discover_autogc_paths` & CLI `maint zones discover-autogc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredAutoGcSuggestion {
    pub label: String,
    pub scope: String,
    pub path: String,
    pub bytes: u64,
    pub mb: f64,
    pub age_days: f64,
    pub suggested_rule: AutoGcPathRuleSpec,
}

/// Evaluate a declarative [`RegisteredRuleSpec`] with full `HostRuleEvaluator` accuracy.
pub fn evaluate_registered_rule_host(
    rule: &RegisteredRuleSpec,
    env: &HostPathEnv,
    policy: &Policy,
    full_scan: bool,
) -> Result<ProbeEvaluation> {
    let eval = HostRuleEvaluator {
        sys_drive_len_probe: true,
        compute_physical: true,
        probe_wof_physical: rule.use_phys && full_scan,
        dedup_hardlinks: true,
        include_total_bytes: false,
    };
    let trie = policy.compiled_protected_trie();
    eval.evaluate_rule(rule.origin.as_ref(), &rule.matcher, env, &|p| {
        trie.contains_or_is_descendant(p)
    })
}

/// Evaluate an arbitrary MCP dry-run probe for either an audit rule or an AutoGC custom path rule.
pub fn preview_mcp_probe(
    policy: &Policy,
    mode: &str,
    rule_opt: Option<&RegisteredRuleSpec>,
    autogc_opt: Option<&AutoGcPathRuleSpec>,
    ad_hoc_path: Option<&str>,
    ad_hoc_matcher: Option<&RuleMatcherSpec>,
) -> Result<McpProbePreview> {
    let env = build_host_path_env(policy);
    let evaluator = HostRuleEvaluator::default();
    let norm_mode = mode.trim().to_ascii_lowercase();

    let trie = policy.compiled_protected_trie();

    if let Some(ar) = autogc_opt {
        let eval = evaluator.evaluate_rule(Some(&ar.origin), &ar.matcher, &env, &|p| {
            trie.contains_or_is_descendant(p)
        })?;
        let cand = ar.project(
            &eval,
            &AutoGcCandProjCtx {
                allocated_id: format!("PREVIEW-{}", ar.id),
                watermark_ok: true,
                locked: false,
            },
        );
        return Ok(McpProbePreview {
            ok: true,
            mode: "autogc".to_owned(),
            evaluation: eval,
            audit_finding_preview: None,
            autogc_candidate_preview: Some(cand),
        });
    }

    if let Some(r) = rule_opt {
        let eval = evaluator.evaluate_rule(r.origin.as_ref(), &r.matcher, &env, &|p| {
            trie.contains_or_is_descendant(p)
        })?;
        let finding = r.project(
            &eval,
            &AuditFindingProjCtx {
                cleanable_eff: r.cleanable && eval.matched_physical_bytes > 0 && !eval.is_protected,
                running_lock: false,
                fallback_recycle_root: format!("{}\\$Recycle.Bin", env.sys_drive),
            },
        );
        return Ok(McpProbePreview {
            ok: true,
            mode: "audit".to_owned(),
            evaluation: eval,
            audit_finding_preview: Some(finding),
            autogc_candidate_preview: None,
        });
    }

    let raw_p = ad_hoc_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "probe_candidate requires `rule`, `autogcRule`, or `path`".to_owned(),
            )
        })?;
    let ori = PathOriginSpec::Absolute {
        path: raw_p.to_owned(),
    };
    let matcher = ad_hoc_matcher.cloned().unwrap_or(RuleMatcherSpec::DirSize);
    let eval = evaluator.evaluate_rule(Some(&ori), &matcher, &env, &|p| {
        trie.contains_or_is_descendant(p)
    })?;
    Ok(McpProbePreview {
        ok: true,
        mode: if norm_mode == "autogc" {
            "autogc".to_owned()
        } else {
            "audit".to_owned()
        },
        evaluation: eval,
        audit_finding_preview: None,
        autogc_candidate_preview: None,
    })
}

fn sanitize_id_slug(raw: &str) -> String {
    let mut out = String::from("AG-CUSTOM-");
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if matches!(ch, '-' | '_') {
            out.push(ch);
        }
        if out.len() >= 28 {
            break;
        }
    }
    if out == "AG-CUSTOM-" {
        out.push_str("DIR");
    }
    out
}

const SAFE_PROGRAM_CACHE_SUBDIRS: &[&str] = &[
    r"Cache\Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "CachedData",
    "cache",
    "logs",
    r"Crashpad\reports",
];

fn is_safe_cache_leaf_name(rel_path: &str) -> bool {
    let low = rel_path
        .rsplit('\\')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    matches!(
        low.as_str(),
        "cache"
            | "caches"
            | "cache_data"
            | "code cache"
            | "gpucache"
            | "dawngraphitecache"
            | "dawnwebgpucache"
            | "cacheddata"
            | "logs"
            | "tmp"
            | "temp"
            | "reports"
            | "shadercache"
    )
}

fn find_safe_program_cache_subdir(root: &Path, policy: &Policy) -> Option<(PathBuf, u64)> {
    const MIN_CACHE_BYTES: u64 = 32 * 1_048_576;
    let mut best_cache: Option<(PathBuf, u64)> = None;
    for sub in SAFE_PROGRAM_CACHE_SUBDIRS {
        let cand = root.join(sub);
        if cand.is_dir() && !policy.is_protected_path(&cand) {
            let b = get_dir_stats_kernel(&cand, HostRuleEvaluator::default().kernel_opts())
                .physical_bytes;
            if b >= MIN_CACHE_BYTES && best_cache.as_ref().is_none_or(|(_, bb)| b > *bb) {
                best_cache = Some((cand, b));
            }
        }
    }
    if best_cache.is_some() {
        return best_cache;
    }
    let nodes = probe_dir_hotspot_tree(
        root,
        HotspotScanOpts {
            max_hotspot_depth: 4,
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            workers: 2,
            bg_priority: true,
            ..Default::default()
        },
    );
    let drilled = select_adaptive_hotspot_nodes(
        &nodes,
        MIN_CACHE_BYTES,
        8,
        |n| !is_safe_cache_leaf_name(&n.rel_path),
        |n| is_safe_cache_leaf_name(&n.rel_path),
    );
    drilled
        .into_iter()
        .find(|n| is_safe_cache_leaf_name(&n.rel_path) && !policy.is_protected_path(&n.path))
        .map(|n| (n.path, n.physical_bytes))
}

/// Discover unmanaged dormant tool/cache directories suitable for user registration into `policy.registered_autogc_paths`.
/// Never recommends `aged_entries` deletion on `%LOCALAPPDATA%\Programs\<App>` binary roots; instead drills into verified cache subdirs or emits `T0_REPORT`.
#[must_use]
pub fn discover_autogc_candidate_paths(
    policy: &Policy,
    limit: usize,
) -> Vec<DiscoveredAutoGcSuggestion> {
    let env = build_host_path_env(policy);
    let mut registered_paths: BTreeSet<String> = BTreeSet::new();
    for ar in &policy.registered_autogc_paths {
        if let Some(p) = resolve_origin_path(&ar.origin, &env) {
            registered_paths.insert(p.to_string_lossy().to_ascii_lowercase());
        }
    }
    let localapp = env.local_app.to_string_lossy().into_owned();
    let appdata = env.app_data.to_string_lossy().into_owned();
    let dormant = scan_dormant_tools(
        &env.home,
        &localapp,
        &appdata,
        env.dev_root.as_deref(),
        policy,
    );
    let mut out = Vec::new();
    for d in dormant {
        if policy.is_protected_path(&d.path) {
            continue;
        }
        let mut target_path = d.path.clone();
        let mut target_bytes = d.logical_bytes;
        let mut is_uninstall_advisory = d.scope == "Programs";
        if d.scope == "Programs" || d.scope == "AppData" {
            if let Some((cp, cb)) = find_safe_program_cache_subdir(&d.path, policy) {
                target_path = cp;
                target_bytes = cb;
                is_uninstall_advisory = false;
            }
        }
        let low = target_path.to_string_lossy().to_ascii_lowercase();
        if registered_paths.contains(&low) {
            continue;
        }
        let leaf = d
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cache");
        let origin = PathOriginSpec::Absolute {
            path: target_path.display().to_string(),
        };
        let (matcher, action_tier, action_kind, title, note, scope_label) = if is_uninstall_advisory
        {
            (
                RuleMatcherSpec::DirSize,
                "T0_REPORT".to_owned(),
                "None".to_owned(),
                format!("闲置应用评估(勿直接删文件): {}", d.label),
                format!(
                    "由 discover_autogc_paths 发现的程序安装目录（已闲置 {} 天），仅建议核对后正规卸载，严禁按文件寿命直删",
                    d.age_days
                ),
                "ProgramsAdvisory".to_owned(),
            )
        } else {
            (
                RuleMatcherSpec::AgedEntries {
                    min_age_days: 14,
                    exclude_regex: String::new(),
                    stale_swap_vhdx_hours: None,
                },
                "T2_CONFIRM".to_owned(),
                "RemovePathsSidecar".to_owned(),
                format!("自动探测建议: {}", d.label),
                format!(
                    "由 discover_autogc_paths 自动发现（已闲置 {} 天），默认需确认后按旧条目清理",
                    d.age_days
                ),
                d.scope.to_owned(),
            )
        };
        let suggested_rule = AutoGcPathRuleSpec {
            id: sanitize_id_slug(leaf),
            zone_id: if d.scope == "DevDrive" {
                ZONE_DEV_DRIVE.to_owned()
            } else {
                ZONE_CACHES_BLINDSPOT.to_owned()
            },
            category: "CustomAutoGc".to_owned(),
            title,
            origin,
            matcher,
            action_tier,
            action_kind,
            safe_auto: false,
            min_reclaim_mb: 32,
            trigger_watermark: "YELLOW".to_owned(),
            lock_procs: Vec::new(),
            wof_compress_only: false,
            min_age_days: None,
            note,
            enabled: true,
        };
        out.push(DiscoveredAutoGcSuggestion {
            label: d.label,
            scope: scope_label,
            path: target_path.display().to_string(),
            bytes: target_bytes,
            mb: round_n(target_bytes as f64 / 1_048_576.0, 1),
            age_days: d.age_days,
            suggested_rule,
        });
        if out.len() >= limit.clamp(1, 50) {
            break;
        }
    }
    // Also surface dormant non-Rust project build artifacts from `code_roots` for declarative rule registration.
    if out.len() < limit.clamp(1, 50) {
        let min_days = policy.autogc.resolved_dormant_min_age_days();
        let min_bytes = policy.autogc.resolved_dormant_artifact_min_mb() * 1_048_576;
        let (eco_hits, _) = crate::autogc::evaluate_ecosystem_artifacts(
            policy, &env.home, min_days, min_bytes, true,
        );
        for h in eco_hits {
            let low = h.path.to_string_lossy().to_ascii_lowercase();
            if registered_paths.contains(&low)
                || out
                    .iter()
                    .any(|s| s.path.eq_ignore_ascii_case(&h.path.display().to_string()))
            {
                continue;
            }
            let slug = sanitize_id_slug(&format!("{}_{}", h.ecosystem, h.pkg_name));
            let is_rust_target = h.ecosystem == "rust-target";
            let suggested_rule = AutoGcPathRuleSpec {
                id: slug,
                zone_id: ZONE_DEV_DRIVE.to_owned(),
                category: if is_rust_target {
                    "IncrementalPrune".to_owned()
                } else {
                    "DormantProjectArtifact".to_owned()
                },
                title: format!("{} 沉睡构建产物 ({})", h.ecosystem, h.pkg_name),
                origin: PathOriginSpec::Absolute {
                    path: h.path.display().to_string(),
                },
                matcher: RuleMatcherSpec::DirSize,
                action_tier: if is_rust_target {
                    "T1_USER_AUTO_SAFE".to_owned()
                } else {
                    "T2_CONFIRM".to_owned()
                },
                action_kind: if is_rust_target {
                    "CargoSweep".to_owned()
                } else {
                    "RemoveDir".to_owned()
                },
                safe_auto: h.safe_auto,
                min_reclaim_mb: (h.effective_reclaimable_bytes / 1_048_576).max(32),
                trigger_watermark: "YELLOW".to_owned(),
                lock_procs: Vec::new(),
                wof_compress_only: false,
                min_age_days: Some(min_days.round().max(1.0) as u32),
                note: h.reason,
                enabled: true,
            };
            out.push(DiscoveredAutoGcSuggestion {
                label: format!("{} ({})", h.pkg_name, h.ecosystem),
                scope: "CodeRootArtifact".to_owned(),
                path: h.path.display().to_string(),
                bytes: h.effective_reclaimable_bytes,
                mb: round_n(h.effective_reclaimable_bytes as f64 / 1_048_576.0, 1),
                age_days: (h.age_days * 10.0).round() / 10.0,
                suggested_rule,
            });
            if out.len() >= limit.clamp(1, 50) {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{find_safe_program_cache_subdir, Policy};

    #[test]
    fn programs_binary_root_helper_emits_only_advisory_or_safe_cache_subdir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let app_root = td.path().join("DummyApp");
        let cache_dir = app_root.join(r"Cache\Cache_Data");
        assert!(std::fs::create_dir_all(&cache_dir).is_ok());
        assert!(std::fs::write(app_root.join("DummyApp.exe"), vec![0u8; 64 * 1024]).is_ok());
        let big_cache = cache_dir.join("data_1");
        assert!(std::fs::write(&big_cache, vec![1u8; 34 * 1024 * 1024]).is_ok());

        let pol = Policy::default();
        let hit = find_safe_program_cache_subdir(&app_root, &pol);
        assert!(hit.is_some());
        if let Some((p, bytes)) = hit {
            assert!(p.ends_with(r"Cache\Cache_Data"));
            assert!(bytes >= 32 * 1024 * 1024);
        }

        let no_cache_root = td.path().join("PureApp");
        assert!(std::fs::create_dir_all(&no_cache_root).is_ok());
        assert!(find_safe_program_cache_subdir(&no_cache_root, &pol).is_none());
    }
}
