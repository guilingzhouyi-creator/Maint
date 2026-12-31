use super::super::append_gc_log;
use super::super::runner::{AutoGcCandidate, AutoGcOpts};
use super::lzx_matcher::LzxPolicyMatcher;
use maint_core::config::Policy;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use maint_win32::wof::{
    DEFAULT_LZX_MIN_BYTES, WofAlgorithm, WofCompressOpts, compress_file_wof,
    compress_tree_wof_with_skip_extensions, should_skip_wof_file_with_entropy,
};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[doc(hidden)]
pub fn cargo_sweep_args(cap_mb: u64, days: u64, force_sweep: bool) -> Vec<String> {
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

#[derive(Debug, Default)]
pub(crate) struct LzxCompactStats {
    pub saved_bytes: u64,
    pub compressed_files: u64,
    pub skipped_files: u64,
    pub skipped_protected: u64,
    pub skip_cached: u64,
    pub skip_entropy_or_attr: u64,
    pub skip_low_gain: u64,
    pub skip_missing: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub by_source: BTreeMap<String, usize>,
}

pub(crate) fn compact_paths_lzx_detailed(
    policy: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: Option<&Path>,
    paths: &[String],
    log_path: &Path,
) -> LzxCompactStats {
    let mut stats = LzxCompactStats::default();
    if paths.is_empty() {
        return stats;
    }
    let matcher = LzxPolicyMatcher::new(policy, main_dir, home);
    let sources: Vec<String> = paths
        .iter()
        .map(|raw| matcher.classify_source(raw))
        .collect();
    for src in &sources {
        *stats.by_source.entry(src.clone()).or_insert(0) += 1;
    }
    #[cfg(feature = "sqlite-sessions")]
    let mut skip_db =
        out_dir.and_then(|od| maint_sessions::catalog::open_sessions_catalog(od).ok());
    #[cfg(feature = "sqlite-sessions")]
    let skip_known: Vec<bool> = paths
        .iter()
        .map(|raw| {
            let p = Path::new(raw);
            let Some(ref con) = skip_db else {
                return false;
            };
            if !p.is_file() {
                return false;
            }
            let Ok(meta) = fs::symlink_metadata(p) else {
                return false;
            };
            let mt_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_nanos()).ok())
                .unwrap_or(0);
            let sz = i64::try_from(meta.len()).unwrap_or(0);
            mt_ns > 0 && maint_sessions::catalog::is_wof_skip_cached(con, p, mt_ns, sz)
        })
        .collect();
    #[cfg(not(feature = "sqlite-sessions"))]
    let skip_known: Vec<bool> = {
        let _ = out_dir;
        vec![false; paths.len()]
    };
    struct PerPathOut {
        compressed: u64,
        skipped: u64,
        protected: u64,
        skip_cached: u64,
        skip_entropy_or_attr: u64,
        skip_low_gain: u64,
        skip_missing: u64,
        before: u64,
        after: u64,
        log_line: Option<String>,
        // ALLOW_REASON: PerPathOut.record_skip is consumed only when sqlite-sessions persists WOF skip records.
        #[cfg_attr(not(feature = "sqlite-sessions"), allow(dead_code))]
        record_skip: Option<(String, i64, i64, &'static str)>,
    }
    impl PerPathOut {
        fn empty_skip(skip_cached: u64, skip_missing: u64, protected: u64) -> Self {
            Self {
                compressed: 0,
                skipped: u64::from(protected == 0),
                protected,
                skip_cached,
                skip_entropy_or_attr: 0,
                skip_low_gain: 0,
                skip_missing,
                before: 0,
                after: 0,
                log_line: None,
                record_skip: None,
            }
        }
    }
    let wof_mode = policy.autogc.resolved_wof_algorithm();
    let entropy_th = policy.autogc.resolved_wof_entropy_threshold();
    let (max_threads, bg_prio) = maint_observe::pool::active_guard_pool_hints();
    let per_path: Vec<PerPathOut> =
        maint_observe::pool::run_in_bounded_pool(max_threads, bg_prio, || {
            paths
                .par_iter()
                .enumerate()
                .map(|(i, raw)| {
                    if skip_known[i] {
                        return PerPathOut::empty_skip(1, 0, 0);
                    }
                    let p = Path::new(raw);
                    if !p.exists() {
                        return PerPathOut::empty_skip(0, 1, 0);
                    }
                    if matcher.is_blocked(p) {
                        return PerPathOut::empty_skip(0, 0, 1);
                    }
                    let src = &sources[i];
                    let algo = if wof_mode == "adaptive" {
                        let is_db = p.extension().and_then(|s| s.to_str()).is_some_and(|e| {
                            e.eq_ignore_ascii_case("db")
                                || e.eq_ignore_ascii_case("sqlite")
                                || e.eq_ignore_ascii_case("sqlite3")
                        });
                        if is_db {
                            WofAlgorithm::Xpress4k
                        } else if !p.is_dir() {
                            WofAlgorithm::Lzx
                        } else {
                            let _ = src;
                            WofAlgorithm::Xpress8k
                        }
                    } else {
                        WofAlgorithm::from_name(wof_mode)
                    };
                    let b = get_dir_stats_kernel_simple(p, true).physical_bytes;
                    let (
                        mut compressed,
                        mut skipped,
                        mut skip_entropy_or_attr,
                        mut skip_low_gain,
                        mut log_line,
                        mut record_skip,
                    ) = (0u64, 0u64, 0u64, 0u64, None, None);
                    if p.is_dir() {
                        let sum = compress_tree_wof_with_skip_extensions(
                            p,
                            &WofCompressOpts {
                                algo,
                                min_bytes: DEFAULT_LZX_MIN_BYTES,
                                min_age_days: policy.autogc.resolved_wof_cold_min_age_days(),
                                prefilter_incompressible: true,
                                entropy_threshold: Some(entropy_th),
                                min_savings_pct: Some(policy.autogc.resolved_wof_min_savings_pct()),
                            },
                            &policy.autogc.wof_skip_extensions_extra,
                        );
                        compressed = sum.files_compressed;
                        skipped = sum.files_skipped;
                        log_line = Some(format!(
                            "compact_wof algo={algo:?} dir={raw} compressed={} skipped={}",
                            sum.files_compressed, sum.files_skipped
                        ));
                    } else if p.is_file() {
                        let meta = fs::symlink_metadata(p).ok();
                        let len = meta.as_ref().map_or(0, fs::Metadata::len);
                        let mt_ns = meta
                            .as_ref()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .and_then(|d| i64::try_from(d.as_nanos()).ok())
                            .unwrap_or(0);
                        let attrs = {
                            #[cfg(windows)]
                            {
                                use std::os::windows::fs::MetadataExt;
                                meta.as_ref().map_or(0, MetadataExt::file_attributes)
                            }
                            #[cfg(not(windows))]
                            {
                                0u32
                            }
                        };
                        let extra_skip =
                            p.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                                policy.autogc.wof_skip_extensions_extra.iter().any(|w| {
                                    let t = w.trim().trim_start_matches('.');
                                    !t.is_empty() && ext.eq_ignore_ascii_case(t)
                                })
                            });
                        if len >= DEFAULT_LZX_MIN_BYTES
                            && !extra_skip
                            && !should_skip_wof_file_with_entropy(
                                p,
                                len,
                                attrs,
                                DEFAULT_LZX_MIN_BYTES,
                                Some(entropy_th),
                            )
                        {
                            let min_pct = policy.autogc.resolved_wof_min_savings_pct();
                            match compress_file_wof(p, algo, Some(min_pct)) {
                                Ok(out) if out.compressed => compressed = 1,
                                Ok(out) => {
                                    skipped = 1;
                                    skip_low_gain = 1;
                                    if mt_ns > 0 {
                                        let reason = if out.reverted_low_gain {
                                            "low_savings_reverted"
                                        } else {
                                            "not_beneficial"
                                        };
                                        record_skip = Some((
                                            raw.clone(),
                                            mt_ns,
                                            i64::try_from(len).unwrap_or(0),
                                            reason,
                                        ));
                                    }
                                }
                                Err(e) => {
                                    skipped = 1;
                                    log_line = Some(format!("WARN compact_wof path={raw} err={e}"));
                                }
                            }
                        } else {
                            skipped = 1;
                            skip_entropy_or_attr = 1;
                            if mt_ns > 0 && len >= DEFAULT_LZX_MIN_BYTES {
                                record_skip = Some((
                                    raw.clone(),
                                    mt_ns,
                                    i64::try_from(len).unwrap_or(0),
                                    "high_entropy_or_attr",
                                ));
                            }
                        }
                    }
                    let a = if compressed > 0 {
                        get_dir_stats_kernel_simple(p, true).physical_bytes
                    } else {
                        b
                    };
                    PerPathOut {
                        compressed,
                        skipped,
                        protected: 0,
                        skip_cached: 0,
                        skip_entropy_or_attr,
                        skip_low_gain,
                        skip_missing: 0,
                        before: b,
                        after: a,
                        log_line,
                        record_skip,
                    }
                })
                .collect()
        });

    #[cfg(feature = "sqlite-sessions")]
    let mut pending_skips: Vec<(String, i64, i64, &'static str)> = Vec::new();
    for r in per_path {
        stats.compressed_files += r.compressed;
        stats.skipped_files += r.skipped;
        stats.skipped_protected += r.protected;
        stats.skip_cached += r.skip_cached;
        stats.skip_entropy_or_attr += r.skip_entropy_or_attr;
        stats.skip_low_gain += r.skip_low_gain;
        stats.skip_missing += r.skip_missing;
        stats.bytes_before = stats.bytes_before.saturating_add(r.before);
        stats.bytes_after = stats.bytes_after.saturating_add(r.after);
        if let Some(ln) = r.log_line {
            append_gc_log(log_path, &ln);
        }
        #[cfg(feature = "sqlite-sessions")]
        if let Some(skip_item) = r.record_skip {
            pending_skips.push(skip_item);
        }
    }
    #[cfg(feature = "sqlite-sessions")]
    if let Some(ref mut con) = skip_db
        && !pending_skips.is_empty()
    {
        let batch: Vec<(&Path, i64, i64, &str)> = pending_skips
            .iter()
            .map(|(sp, mt_ns, sz, rsn)| (Path::new(sp.as_str()), *mt_ns, *sz, *rsn))
            .collect();
        maint_sessions::catalog::record_wof_skips_batch(con, &batch);
    }
    stats.saved_bytes = stats.bytes_before.saturating_sub(stats.bytes_after);
    stats
}

pub(crate) fn format_wof_noop_reason(stats: &LzxCompactStats) -> String {
    format!(
        "compressed={} skipped={} skipCached={} protected={} lowGain={} entropyOrAttr={} missing={}",
        stats.compressed_files,
        stats.skipped_files,
        stats.skip_cached,
        stats.skipped_protected,
        stats.skip_low_gain,
        stats.skip_entropy_or_attr,
        stats.skip_missing
    )
}

#[doc(hidden)]
pub fn can_execute_candidate(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    cand: &AutoGcCandidate,
) -> bool {
    let allow_exec =
        !opts.dry_run && (opts.approve || opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1);
    let id_match = opts.ids.is_empty() || opts.ids.iter().any(|i| i.eq_ignore_ascii_case(&cand.id));
    let rule_match = opts.rule_ids.is_empty()
        || cand
            .action_meta
            .get("customRuleId")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|rid| opts.rule_ids.iter().any(|w| w.eq_ignore_ascii_case(rid)));
    let cat_match = opts.categories.is_empty()
        || opts
            .categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&cand.category));
    let soft_ok = !cand.soft_locked || opts.include_soft_locked;
    allow_exec
        && !opts.compact_only
        && id_match
        && rule_match
        && cat_match
        && !cand.locked
        && soft_ok
        && cand.reclaimable_bytes > 0
        && (cand.safe_auto || opts.approve)
}
