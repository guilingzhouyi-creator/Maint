use super::analytics_extra::{
    collect_correlated_spikes, collect_external_anomalies, read_recent_incidents,
};
use super::analytics_ingest::LogIngestAcc;
use super::tail_reader::resolve_log_dirs;
use super::types::{LogAnalyticsReport, LogFilterOpts, LogHealthSnapshot};
use maint_core::error::Result;
use maint_core::logging::{
    for_each_any_log_line, get_line_utc as core_get_line_utc, log_metrics_snapshot,
};
use maint_core::math::round_n;
use maint_core::redaction::{
    anomaly_domain as core_anomaly_domain, domain_hint_cmd as core_domain_hint_cmd,
    event_signature as core_event_signature, sha1_hex8 as core_sha1_hex8,
};
use maint_core::{FastHashMap, StringInterner, TimeDelta, UtcTimestamp};
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub(super) fn get_line_utc(line: &str, now_fallback: UtcTimestamp) -> UtcTimestamp {
    core_get_line_utc(line, now_fallback)
}

pub(super) fn anomaly_domain(comp: &str, msg: &str) -> &'static str {
    core_anomaly_domain(comp, msg)
}

pub(super) fn domain_hint_cmd(domain: &str) -> String {
    core_domain_hint_cmd(domain)
}

pub(super) fn event_signature(comp: &str, evt: &str, msg: &str) -> String {
    core_event_signature(comp, evt, msg)
}

pub(super) fn sha1_hex8(input: &str) -> String {
    core_sha1_hex8(input)
}

pub(super) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

/// Compute disk usage, budget ratio, pending compression shards, and live runtime counters for `logs/`.
#[must_use]
pub fn build_log_health_snapshot(out_dir: Option<&Path>, main_dir: &Path) -> LogHealthSnapshot {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, _rep_dir, _inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let mut total_bytes = 0u64;
    let mut pending_files = 0usize;
    let central_jsonl_bytes = std::fs::metadata(log_dir.join(&cfg.central_jsonl))
        .map(|m| m.len())
        .unwrap_or(0);
    for dir in [
        log_dir.clone(),
        log_dir.join(maint_core::config::catalog::DIR_ARCHIVE),
    ] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(md) = ent.metadata() else { continue };
            if !md.is_file() {
                continue;
            }
            total_bytes = total_bytes.saturating_add(md.len());
            if ent.path().extension().is_some_and(|e| e == "pending") {
                pending_files += 1;
            }
        }
    }
    let total_mb = round_n(total_bytes as f64 / (1024.0 * 1024.0), 2);
    let mut third_party_bytes = 0u64;
    let mut third_party_files = 0usize;
    let sep = cfg.third_party.separate_dir.trim();
    if !sep.is_empty() && !sep.contains("..") && !sep.contains(['/', '\\']) {
        let tp_dir = log_dir.join(sep);
        if let Ok(rd) = std::fs::read_dir(&tp_dir) {
            for ent in rd.flatten() {
                let Ok(md) = ent.metadata() else { continue };
                if !md.is_file() {
                    continue;
                }
                third_party_files += 1;
                third_party_bytes = third_party_bytes.saturating_add(md.len());
            }
        }
    }
    let tp_mb = round_n(third_party_bytes as f64 / (1024.0 * 1024.0), 2);
    let budget_mb = cfg.lifecycle.max_total_storage_mb;
    let budget_pct = if budget_mb > 0.0 {
        round_n((total_mb / budget_mb) * 100.0, 1)
    } else {
        0.0
    };
    let mut runtime_metrics = log_metrics_snapshot();
    let eff_out_root = out_dir.map_or_else(
        || maint_core::discovery::resolve_out_dir_from_home(main_dir, None),
        Path::to_path_buf,
    );
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct DaemonLogMetricsOverlay {
        #[serde(rename = "logMetrics")]
        log_metrics: Option<maint_core::logging::LogRuntimeSnapshot>,
    }
    let eff_op = maint_core::OutPaths::new(&eff_out_root);
    for p in [eff_op.daemon_user_state(), eff_op.daemon_sys_state()] {
        if p.is_file()
            && let Ok(ov) = maint_core::sync::read_json_no_bom::<DaemonLogMetricsOverlay>(&p)
            && let Some(dm) = ov.log_metrics
        {
            runtime_metrics.merge_add(&dm);
        }
    }
    LogHealthSnapshot {
        total_storage_mb: total_mb,
        budget_mb,
        budget_used_pct: budget_pct,
        central_jsonl_bytes,
        pending_compress_files: pending_files,
        third_party_storage_mb: tp_mb,
        third_party_log_files: third_party_files,
        runtime_metrics,
    }
}

/// Pure read-only structured log clustering, external anomaly scanner & spike correlation.
pub fn get_maint_log_analytics(
    out_dir: Option<&Path>,
    main_dir: &Path,
    opts: &LogFilterOpts,
) -> Result<LogAnalyticsReport> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, _rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let s_idx_path = inc_dir.join(maint_core::config::catalog::FILE_INCIDENTS_INDEX_JSON);
    let hours = if opts.hours <= 0 { 24 } else { opts.hours };
    let cutoff_utc = UtcTimestamp::now() - TimeDelta::hours(hours);

    let mut arena = StringInterner::with_capacity(4096, 64);
    let mut by_level_id = FastHashMap::default();
    for init_lv in ["ERROR", "INFO", "WARN"] {
        by_level_id.insert(arena.intern(init_lv), 0);
    }
    let mut by_scope_id = FastHashMap::default();
    for init_sc in ["core", "third_party"] {
        by_scope_id.insert(arena.intern(init_sc), 0);
    }
    let scope_filter = opts
        .source_scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_ascii_lowercase);

    let j_base = Path::new(&cfg.central_jsonl)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("maintenance");
    let j_ext = Path::new(&cfg.central_jsonl)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{s}"))
        .unwrap_or_default();
    let mut sources: Vec<PathBuf> = Vec::new();
    let mut arch_hits: Vec<(UtcTimestamp, PathBuf)> = Vec::new();
    for scan_dir in [
        &log_dir,
        &log_dir.join(maint_core::config::catalog::DIR_ARCHIVE),
    ] {
        let Ok(rd) = std::fs::read_dir(scan_dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if !md.is_file() {
                continue;
            }
            let p = e.path();
            let Some(nm) = p.file_name().map(|s| s.to_string_lossy()) else {
                continue;
            };
            if !maint_core::logging::matches_rotated_archive_name(&nm, j_base, &j_ext, false) {
                continue;
            }
            let mt = md
                .modified()
                .ok()
                .map(UtcTimestamp::from)
                .unwrap_or_else(UtcTimestamp::now);
            if !opts.op_id.is_empty() || !opts.trace_id.is_empty() || mt >= cutoff_utc {
                arch_hits.push((mt, p));
            }
        }
    }
    let max_arch = if opts.op_id.is_empty() && opts.trace_id.is_empty() {
        6
    } else {
        16
    };
    let mut arch = maint_core::select_top_k_unstable_by(arch_hits, max_arch, |a, b| b.0.cmp(&a.0));
    arch.sort_by_key(|a| a.0);
    sources.extend(arch.into_iter().map(|(_, p)| p));
    if jsonl_path.is_file() {
        sources.push(jsonl_path);
    }

    let lv_filters: maint_core::FastHashSet<String> =
        opts.levels.iter().map(|s| s.to_ascii_uppercase()).collect();
    let cp_filters: maint_core::FastHashSet<String> = opts.components.iter().cloned().collect();
    let dm_filters: maint_core::FastHashSet<String> = opts
        .domains
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    let mut acc = LogIngestAcc {
        arena,
        by_level_id,
        by_comp_id: FastHashMap::default(),
        by_dom_id: FastHashMap::default(),
        by_scope_id,
        last_by_comp_id: FastHashMap::default(),
        cluster_map: FastHashMap::default(),
        warn_err: maint_core::BoundedRing::new(),
        op_trace_list: Vec::new(),
        matched_lines: 0,
        opts,
        cutoff_utc,
        scope_filter,
        lv_filters,
        cp_filters,
        dm_filters: dm_filters.clone(),
    };
    for src in sources {
        let src_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("maintenance.jsonl")
            .to_owned();
        let _ = for_each_any_log_line(&src, |ln| acc.ingest_line(ln, &src_name));
    }

    let out_root = out_dir.map_or_else(
        || maint_core::discovery::resolve_out_dir_from_home(main_dir, None),
        Path::to_path_buf,
    );
    let mut rep = acc.finalize(
        &cfg,
        opts,
        cutoff_utc,
        &dm_filters,
        &log_dir,
        &s_idx_path,
        &out_root,
        main_dir,
        hours,
    );
    rep.correlated_spikes = collect_correlated_spikes(&log_dir, cutoff_utc, &dm_filters);
    rep.external_anomalies = collect_external_anomalies(&cfg, opts, cutoff_utc, &dm_filters);
    rep.recent_incidents = read_recent_incidents(&s_idx_path);
    Ok(rep)
}
