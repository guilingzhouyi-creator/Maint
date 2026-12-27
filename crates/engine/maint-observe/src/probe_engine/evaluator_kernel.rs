use super::HostRuleEvaluator;
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::{MatchedLeaf, ProbeEvaluation};
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, filetime_to_datetime_utc,
    walk_kernel_tree_with,
};
use std::path::{Path, PathBuf};

impl HostRuleEvaluator {
    pub(super) fn eval_aged_logs_kernel(
        &self,
        resolved: &Path,
        extensions: &[String],
        min_size_bytes: u64,
        min_age_days: u32,
        exclude_path_regex: &str,
        is_protected: &dyn Fn(&Path) -> bool,
    ) -> Result<ProbeEvaluation> {
        let mut ev = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.exists(),
            is_dir: resolved.is_dir(),
            ..Default::default()
        };
        if !ev.exists || !ev.is_dir {
            return Ok(ev);
        }
        let rx_opt = if exclude_path_regex.trim().is_empty() {
            None
        } else {
            Some(maint_core::global_regex_pool().get_or_compile(exclude_path_regex)?)
        };
        let now = maint_core::UtcTimestamp::now();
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
            exclude_rx: Option<&'a maint_core::CompiledRegex>,
            out: std::sync::Mutex<AgedLogsLocal>,
        }
        impl DirVisitSink for AgedLogsSink<'_> {
            type Local = AgedLogsLocal;
            const NEEDS_PARENT_DIR: bool = false;
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                local.total_bytes = local.total_bytes.saturating_add(entry.logical_eof);
                if entry.logical_eof < self.min_size_bytes || entry.last_write_ft >= self.cutoff_ft
                {
                    return;
                }
                if !self
                    .exts_clean
                    .iter()
                    .any(|ext| entry.ext_eq_ascii_icase(ext))
                {
                    return;
                }
                let p = entry.materialize_child_path();
                if let Some(rx) = self.exclude_rx
                    && rx.is_match(&p.to_string_lossy())
                {
                    return;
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
            exclude_rx: rx_opt.as_ref(),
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
        record_file_hits(&mut ev, agg.hits, now, is_protected);
        Ok(ev)
    }

    pub(super) fn eval_glob_files_kernel(
        &self,
        resolved: &Path,
        patterns: &[String],
        exclude_patterns: &[String],
        min_age_days: u32,
        recursive: bool,
        is_protected: &dyn Fn(&Path) -> bool,
    ) -> ProbeEvaluation {
        let mut ev = ProbeEvaluation {
            resolved_path: Some(resolved.display().to_string()),
            exists: resolved.exists(),
            is_dir: resolved.is_dir(),
            ..Default::default()
        };
        if !ev.exists || !ev.is_dir {
            return ev;
        }
        let now = maint_core::UtcTimestamp::now();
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
            const NEEDS_PARENT_DIR: bool = false;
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
                    || self
                        .exclude_patterns
                        .iter()
                        .any(|excl| maint_core::rules::glob_match_ci(excl, nm))
                {
                    return;
                }
                let mut child = entry.materialize_parent_dir();
                child.push(nm);
                local.hits.push((
                    child,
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
        record_file_hits(&mut ev, agg.hits, now, is_protected);
        ev
    }
}

fn record_file_hits<F: Fn(&Path) -> bool>(
    ev: &mut ProbeEvaluation,
    hits: Vec<(PathBuf, u64, u64, u64)>,
    now: maint_core::UtcTimestamp,
    is_protected: F,
) {
    for (p, lb, pb, write_ft) in hits {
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
}
