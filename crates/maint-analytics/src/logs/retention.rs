use super::distill::invoke_maint_log_distill;
use super::helpers::resolve_log_dirs;
use super::types::{BootSnapshotSaveResult, RetentionSummary};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use maint_core::error::Result;
use maint_core::logging::{
    compress_file_to_gz, for_each_any_log_line, get_line_utc, parse_utc_datetime as parse_utc_flex,
    rotate_log_file, utc_compact_iso_stamp,
};
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::sync::with_named_mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct BootSnapshotRow {
    boot_time_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    captured_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uptime_hours: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_boot_priv_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    early_app_priv_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    free_zero_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standby_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compressed_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    non_paged_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paged_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pagefile_peak_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hiberboot_enabled: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sys_main_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    core_top_families: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    early_top_families: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_used_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_commit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_compressed_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_boot_cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_handle_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle_count: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    startup_offenders: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_samples_count: Option<u64>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

pub(super) fn parse_boot_dt_iso(raw: &str) -> Option<(DateTime<Utc>, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let dt = parse_utc_flex(s)?;
    Some((dt, dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
}

pub(super) fn format_boot_iso(raw: &str) -> String {
    parse_boot_dt_iso(raw).map(|(_, s)| s).unwrap_or_default()
}

fn max_opt_f64(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Merge two boot snapshot entries for the same `bootTimeUtc`, keeping earliest baseline + running peak envelopes.
fn merge_boot_snapshot_rows(
    existing: BootSnapshotRow,
    incoming: BootSnapshotRow,
) -> BootSnapshotRow {
    let cur_up = existing.uptime_hours.unwrap_or(f64::MAX);
    let new_up = incoming.uptime_hours.unwrap_or(f64::MAX);

    let peak_used = max_opt_f64(
        max_opt_f64(existing.peak_used_gb, existing.used_gb),
        max_opt_f64(incoming.peak_used_gb, incoming.used_gb),
    );
    let peak_commit = max_opt_f64(
        max_opt_f64(existing.peak_commit_pct, existing.commit_pct),
        max_opt_f64(incoming.peak_commit_pct, incoming.commit_pct),
    );
    let peak_comp = max_opt_f64(
        max_opt_f64(existing.peak_compressed_mb, existing.compressed_mb),
        max_opt_f64(incoming.peak_compressed_mb, incoming.compressed_mb),
    );
    let peak_cpu = max_opt_f64(existing.peak_boot_cpu_pct, incoming.peak_boot_cpu_pct);
    let peak_handles = max_opt_f64(
        max_opt_f64(
            existing.peak_handle_count.map(|v| v as f64),
            existing.handle_count.map(|v| v as f64),
        ),
        max_opt_f64(
            incoming.peak_handle_count.map(|v| v as f64),
            incoming.handle_count.map(|v| v as f64),
        ),
    );
    let early_app = if cur_up <= 0.25 && new_up <= 0.25 {
        max_opt_f64(existing.early_app_priv_gb, incoming.early_app_priv_gb)
    } else {
        None
    };

    let mut offenders: Vec<String> = Vec::new();
    for item in existing
        .startup_offenders
        .iter()
        .chain(incoming.startup_offenders.iter())
    {
        if !offenders.iter().any(|x| x == item) {
            offenders.push(item.clone());
        }
    }
    let c1 = existing.boot_samples_count.unwrap_or(1);
    let c2 = incoming.boot_samples_count.unwrap_or(1);

    let (mut base, other) = if new_up < cur_up {
        (incoming, existing)
    } else {
        (existing, incoming)
    };

    if base.used_gb.is_none_or(|x| x <= 0.0) && other.used_gb.is_some() {
        base.used_gb = other.used_gb;
    }
    macro_rules! backfill_opt {
        ($field:ident) => {
            if base.$field.is_none() && other.$field.is_some() {
                base.$field = other.$field;
            }
        };
    }
    backfill_opt!(available_gb);
    backfill_opt!(free_zero_gb);
    backfill_opt!(standby_gb);
    backfill_opt!(compressed_mb);
    backfill_opt!(commit_pct);
    backfill_opt!(non_paged_gb);
    backfill_opt!(paged_gb);
    backfill_opt!(pagefile_peak_mb);
    backfill_opt!(hiberboot_enabled);
    if base.sys_main_state.as_deref().is_none_or(str::is_empty) {
        if let Some(s) = other.sys_main_state.filter(|s| !s.is_empty()) {
            base.sys_main_state = Some(s);
        }
    }
    if base.core_top_families.as_ref().is_none_or(Vec::is_empty) {
        if let Some(v) = other.core_top_families.filter(|v| !v.is_empty()) {
            base.core_top_families = Some(v);
        }
    }
    if base.early_top_families.as_ref().is_none_or(Vec::is_empty) {
        if let Some(v) = other.early_top_families.filter(|v| !v.is_empty()) {
            base.early_top_families = Some(v);
        }
    }
    for (k, v) in other.extra {
        base.extra.entry(k).or_insert(v);
    }

    if let Some(v) = peak_used {
        base.peak_used_gb = Some(v);
    }
    if let Some(v) = peak_commit {
        base.peak_commit_pct = Some(v);
    }
    if let Some(v) = peak_comp {
        base.peak_compressed_mb = Some(v);
    }
    if let Some(v) = peak_cpu {
        base.peak_boot_cpu_pct = Some(v);
    }
    if let Some(v) = peak_handles {
        base.peak_handle_count = Some(v as u64);
    }
    if let Some(e) = early_app {
        base.early_app_priv_gb = Some(e);
    }
    if !offenders.is_empty() {
        offenders.truncate(8);
        base.startup_offenders = offenders;
    }
    base.boot_samples_count = Some(c1.saturating_add(c2).min(30));
    base
}

/// Deduplicate & bound `boot-snapshots.jsonl` keyed by `bootTimeUtc` keeping earliest baseline + running peak envelopes.
pub fn save_maint_boot_snapshot_entry(
    boot_snap_path: &Path,
    new_entry: Option<&Value>,
    max_rows: usize,
    keep_days: i64,
) -> Result<BootSnapshotSaveResult> {
    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_BOOT_SNAPSHOTS);
    with_named_mutex(&mtx_name, 1500, || {
        let mut raw_lines: Vec<String> = Vec::new();
        let mut by_boot: BTreeMap<i64, (String, BootSnapshotRow)> = BTreeMap::new();

        let mut insert_row = |mut row: BootSnapshotRow| {
            let Some((b_dt, b_iso)) = parse_boot_dt_iso(&row.boot_time_utc) else {
                return;
            };
            let ts = b_dt.timestamp();
            // Cluster +/-60s bootTimeUtc jitter (GetTickCount64 / fast-startup variance) in O(log N) via BTreeMap range.
            let existing_ts = by_boot.range((ts - 60)..=(ts + 60)).next().map(|(&k, _)| k);
            let cluster_ts = existing_ts.unwrap_or(ts);
            let target_iso = existing_ts
                .and_then(|k| by_boot.get(&k).map(|(iso, _)| iso.clone()))
                .unwrap_or(b_iso);
            row.boot_time_utc = target_iso.clone();
            if let Some(ref mut cap) = row.captured_at {
                let cap_iso = format_boot_iso(cap);
                if !cap_iso.is_empty() {
                    *cap = cap_iso;
                }
            }
            match by_boot.remove(&cluster_ts) {
                Some((iso, cur)) => {
                    by_boot.insert(cluster_ts, (iso, merge_boot_snapshot_rows(cur, row)));
                }
                None => {
                    by_boot.insert(cluster_ts, (target_iso, row));
                }
            }
        };

        let _ = for_each_any_log_line(boot_snap_path, |bl| {
            if bl.trim().is_empty() {
                return;
            }
            if let Ok(bo) = serde_json::from_str::<BootSnapshotRow>(bl) {
                raw_lines.push(bl.to_owned());
                insert_row(bo);
            } else {
                raw_lines.push(bl.to_owned());
            }
        });
        if let Some(ent) = new_entry {
            if let Ok(parsed) = serde_json::from_value::<BootSnapshotRow>(ent.clone()) {
                insert_row(parsed);
            }
        }

        let mut ordered: Vec<(String, BootSnapshotRow)> = by_boot.into_values().collect();
        if keep_days > 0 && ordered.len() > max_rows {
            let cut_iso = (Utc::now() - Duration::days(keep_days))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            ordered.retain(|(b, _)| b.as_str() >= cut_iso.as_str());
        }
        if max_rows > 0 && ordered.len() > max_rows {
            ordered = ordered.split_off(ordered.len() - max_rows);
        }
        let out_lines: Vec<String> = ordered
            .iter()
            .filter_map(|(_, v)| serde_json::to_string(v).ok())
            .collect();
        let changed = new_entry.is_some() || out_lines != raw_lines;
        let written_rows = if changed {
            maint_core::write_capped_lines(boot_snap_path, &out_lines, max_rows)?
        } else {
            ordered.len()
        };
        Ok(BootSnapshotSaveResult {
            changed,
            rows: written_rows,
            before: raw_lines.len(),
        })
    })
}

pub(super) fn trim_stream_older_than_days(
    path: &Path,
    days: i64,
    archive_sub_dir: &Path,
) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 4096 {
        return None;
    }
    let fallback_utc = meta
        .modified()
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now());
    let cutoff = Utc::now() - Duration::days(days);
    let mut old_lines = Vec::new();
    let mut keep_lines = Vec::new();
    let mut total_lines = 0usize;
    for_each_any_log_line(path, |ln| {
        total_lines += 1;
        if get_line_utc(ln, fallback_utc) < cutoff {
            old_lines.push(ln.to_owned());
        } else {
            keep_lines.push(ln.to_owned());
        }
    })
    .ok()?;
    if total_lines <= 40 || old_lines.len() < 20 {
        return None;
    }
    let _ = std::fs::create_dir_all(archive_sub_dir);
    let base = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("log");
    let stamp = utc_compact_iso_stamp();
    let mut idx = 0usize;
    let arch_txt = loop {
        let cand_name = if idx == 0 {
            format!("{base}-{stamp}.{ext}")
        } else {
            format!("{base}-{stamp}-{idx}.{ext}")
        };
        let cand_txt = archive_sub_dir.join(&cand_name);
        let cand_gz = archive_sub_dir.join(format!("{cand_name}.gz"));
        if !cand_txt.exists() && !cand_gz.exists() {
            break cand_txt;
        }
        idx += 1;
    };
    let old_txt = format!("{}\n", old_lines.join("\n"));
    write_atomic_utf8(&arch_txt, &old_txt).ok()?;
    let saved = compress_file_to_gz(&arch_txt, true)
        .ok()
        .flatten()
        .map(|(_, s)| s)
        .unwrap_or(0);
    let keep_txt = if keep_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", keep_lines.join("\n"))
    };
    write_atomic_utf8(path, &keep_txt).ok()?;
    Some(saved)
}

/// Lifecycle retention engine v3 (`Invoke-MaintLogRetention`).
pub fn invoke_maint_log_retention(
    out_dir: Option<&Path>,
    main_dir: &Path,
    skip_external: bool,
) -> Result<RetentionSummary> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let arch_sub_dir = log_dir.join(maint_core::config::catalog::DIR_ARCHIVE);

    let distill_stat = invoke_maint_log_distill(out_dir, main_dir, skip_external)?;
    let mut compressed = 0usize;
    let mut reclaimed = 0usize;
    let mut saved_bytes = 0u64;

    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_RETENTION);
    with_named_mutex(&mtx_name, 2000, || {
        compressed = compressed.saturating_add(
            maint_core::logging::flush_pending_rotated_archives(&log_dir),
        );
        let lc = &cfg.lifecycle;
        let comp_secs = lc.compress_after_days * 86_400;
        let rec_gz_secs = lc.reclaim_compressed_after_days * 86_400;
        let rec_plain_secs = lc.reclaim_stale_plain_logs_after_days * 86_400;
        let large_bytes = lc.compress_large_closed_logs_bytes.max(1024);
        let large_secs = lc.compress_large_closed_logs_after_hours * 3600;
        let now_utc = Utc::now();

        let never_set: HashSet<String> = lc
            .never_delete
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let prot_rxs: Vec<maint_core::CompiledRegex> = lc
            .protected_patterns
            .iter()
            .filter_map(|p| maint_core::global_regex_pool().get_or_compile(p).ok())
            .collect();
        let is_prot = |name: &str| -> bool {
            never_set.contains(&name.to_ascii_lowercase())
                || prot_rxs.iter().any(|rx| rx.is_match(name))
        };

        for main_stream in [
            log_dir.join(&cfg.central_jsonl),
            log_dir.join(&cfg.central_text),
            log_dir.join(maint_core::config::catalog::FILE_AUDIT_LOG),
        ] {
            if main_stream.is_file() {
                let _ = rotate_log_file(&main_stream, cfg.max_file_bytes, cfg.keep_archives, false);
                if let Some(saved) =
                    trim_stream_older_than_days(&main_stream, lc.compress_after_days, &arch_sub_dir)
                {
                    compressed += 1;
                    saved_bytes += saved;
                }
            }
        }

        let rb_keep_secs = cfg.rollback_backup_keep_days * 86_400;
        let hot_gz_secs = 86_400i64;
        let mut loose_root_gzs: Vec<(PathBuf, String, u64, DateTime<Utc>)> = Vec::new();
        for (dir_idx, dir_path) in [&log_dir, &rep_dir].into_iter().enumerate() {
            let is_root_log = dir_idx == 0;
            let Ok(rd) = std::fs::read_dir(dir_path) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let Ok(meta) = ent.metadata() else { continue };
                let mt_utc = meta
                    .modified()
                    .map(DateTime::<Utc>::from)
                    .unwrap_or(now_utc);
                let age_secs = (now_utc - mt_utc).num_seconds();
                let f_len = meta.len();

                if is_root_log && name.starts_with("boot-opt-backup-") {
                    if ext == "json" && age_secs > comp_secs {
                        if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                            compressed += 1;
                            saved_bytes += sv;
                        }
                    } else if ext == "gz"
                        && age_secs > rb_keep_secs
                        && std::fs::remove_file(&p).is_ok()
                    {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                    continue;
                }

                if is_prot(name) {
                    continue;
                }

                if is_root_log && ext == "gz" {
                    if age_secs > hot_gz_secs {
                        let name_owned = name.to_owned();
                        loose_root_gzs.push((p, name_owned, f_len, mt_utc));
                    }
                    continue;
                }

                if !matches!(ext, "log" | "md" | "txt" | "json" | "jsonl") {
                    continue;
                }
                if rec_plain_secs > 0 && age_secs > rec_plain_secs && ext == "txt" {
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                    continue;
                }
                let is_large_closed =
                    ext == "log" && f_len >= large_bytes && age_secs >= large_secs;
                if age_secs > comp_secs || is_large_closed {
                    if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                        compressed += 1;
                        saved_bytes += sv;
                    }
                }
            }
        }

        // Bounded boot-snapshots.jsonl deduplication
        let boot_snap_path = log_dir.join(maint_core::config::catalog::FILE_BOOT_SNAPSHOTS_JSONL);
        if boot_snap_path.is_file() {
            if let Ok(bs_res) = save_maint_boot_snapshot_entry(
                &boot_snap_path,
                None,
                cfg.boot_snapshots_max_rows,
                cfg.boot_snapshot_keep_days,
            ) {
                if bs_res.changed {
                    reclaimed += 1;
                }
            }
        }

        // Consolidate loose rotated/compressed .gz shards from root logs/ (>1d old) into logs/archive/
        if !loose_root_gzs.is_empty() {
            let _ = std::fs::create_dir_all(&arch_sub_dir);
            for (p, name, src_len, mt_utc) in loose_root_gzs {
                let dest = arch_sub_dir.join(&name);
                if dest.exists() {
                    let dest_meta = std::fs::metadata(&dest).ok();
                    let dest_mt = dest_meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .map(DateTime::<Utc>::from);
                    let dest_nonempty = dest_meta.as_ref().is_some_and(|m| m.len() > 0);
                    if dest_nonempty && dest_mt.is_none_or(|d| d >= mt_utc) {
                        if std::fs::remove_file(&p).is_ok() {
                            reclaimed += 1;
                            saved_bytes += src_len;
                        }
                    } else if src_len > 0 && std::fs::rename(&p, &dest).is_ok() {
                        reclaimed += 1;
                    }
                } else if std::fs::rename(&p, &dest).is_err() && std::fs::copy(&p, &dest).is_ok() {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }

        // Single-pass: reclaim expired .gz (7d normal eviction; preserve +-adjacent_days) + collect storage cap state
        let seal_windows = collect_anomaly_seal_windows(&inc_dir, cfg.distill.adjacent_days);
        let seal_ceil_secs = cfg
            .rollback_backup_keep_days
            .max(lc.reclaim_compressed_after_days)
            * 86_400;
        let max_cap_bytes = (lc.max_total_storage_mb * 1_048_576.0) as u64;
        let mut all_stored: Vec<(bool, std::time::SystemTime, u64, PathBuf)> = Vec::new();
        let mut cur_sum = 0u64;
        for d in [&log_dir, &arch_sub_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let len = meta.len();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_gz = p.extension().and_then(|s| s.to_str()) == Some("gz");
                if is_gz && !is_prot(name) {
                    let mt = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    let mt_utc = DateTime::<Utc>::from(mt);
                    let file_day = parse_log_utc_date(&p, mt_utc);
                    let sealed = is_date_sealed_by_anomaly(file_day, &seal_windows);
                    if !name.starts_with("boot-opt-backup-") {
                        let age_secs = (now_utc - mt_utc).num_seconds();
                        let expired = if sealed {
                            age_secs > seal_ceil_secs
                        } else {
                            age_secs > rec_gz_secs
                        };
                        if expired {
                            if std::fs::remove_file(&p).is_ok() {
                                reclaimed += 1;
                                saved_bytes += len;
                            }
                            continue;
                        }
                    }
                    cur_sum = cur_sum.saturating_add(len);
                    all_stored.push((sealed, mt, len, p));
                } else {
                    cur_sum = cur_sum.saturating_add(len);
                }
            }
        }
        if cur_sum > max_cap_bytes {
            all_stored.sort_by_key(|a| (a.0, a.1));
            for (_, _, len, p) in all_stored {
                if cur_sum <= max_cap_bytes {
                    break;
                }
                if std::fs::remove_file(&p).is_ok() {
                    cur_sum = cur_sum.saturating_sub(len);
                    reclaimed += 1;
                    saved_bytes += len;
                }
            }
        }

        // Bounded state/dedup-edge-cache-blake3.bin lifecycle: cap stale index (>30d or >32MiB).
        if let Some(base_out) = log_dir.parent() {
            let state_dir = maint_core::OutPaths::new(base_out).state_dir();
            const MAX_DEDUP_CACHE_BIN_BYTES: u64 = 32 * 1024 * 1024;
            let bp = state_dir.join(maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN);
            if let Ok(meta) = bp.metadata() {
                if meta.is_file() {
                    let sz = meta.len();
                    let expired = meta
                        .modified()
                        .map(|t| (now_utc - DateTime::<Utc>::from(t)).num_seconds() > 30 * 86_400)
                        .unwrap_or(false);
                    if (expired || sz > MAX_DEDUP_CACHE_BIN_BYTES)
                        && std::fs::remove_file(&bp).is_ok()
                    {
                        reclaimed += 1;
                        saved_bytes += sz;
                    }
                }
            }
        }

        Ok(())
    })?;

    Ok(RetentionSummary {
        distilled_bundles: distill_stat.bundles_created,
        compressed,
        reclaimed,
        saved_kb: round_n(saved_bytes as f64 / 1024.0, 1),
    })
}

pub(super) fn collect_anomaly_seal_windows(
    inc_dir: &Path,
    adjacent_days: i64,
) -> Vec<(NaiveDate, NaiveDate)> {
    let mut days: HashSet<NaiveDate> = HashSet::new();
    let idx_path = inc_dir.join(maint_core::config::catalog::FILE_INCIDENTS_INDEX_JSON);
    if let Ok(val) = maint_core::sync::read_json_no_bom::<Value>(&idx_path) {
        if let Some(arr) = val.get("incidents").and_then(Value::as_array) {
            for item in arr {
                if let Some(d_str) = item.get("day").and_then(Value::as_str) {
                    if let Ok(d) = NaiveDate::parse_from_str(d_str, "%Y-%m-%d") {
                        days.insert(d);
                    }
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(inc_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with("incident-") && name.ends_with(".md") {
                if let Some(day_slice) = name.get(9..19) {
                    if let Ok(d) = NaiveDate::parse_from_str(day_slice, "%Y-%m-%d") {
                        days.insert(d);
                    }
                }
            }
        }
    }
    let adj = adjacent_days.max(0);
    days.into_iter()
        .map(|d| (d - Duration::days(adj), d + Duration::days(adj)))
        .collect()
}

pub(super) fn parse_log_utc_date(path: &Path, mtime_utc: DateTime<Utc>) -> NaiveDate {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let bs = name.as_bytes();
    for i in 0..bs.len().saturating_sub(7) {
        if i > 0 && bs[i - 1].is_ascii_digit() {
            continue;
        }
        if bs[i..i + 2] == *b"20" && bs[i + 2..i + 8].iter().all(u8::is_ascii_digit) {
            let after_ok = match bs.get(i + 8) {
                None => true,
                Some(b'-' | b'T') => bs
                    .get(i + 9..i + 15)
                    .is_some_and(|t| t.iter().all(u8::is_ascii_digit)),
                Some(b) => {
                    !b.is_ascii_digit()
                        || bs
                            .get(i + 8..i + 14)
                            .is_some_and(|t| t.iter().all(u8::is_ascii_digit))
                }
            };
            if after_ok {
                if let (Ok(y), Ok(m), Ok(d)) = (
                    name[i..i + 4].parse::<i32>(),
                    name[i + 4..i + 6].parse::<u32>(),
                    name[i + 6..i + 8].parse::<u32>(),
                ) {
                    if let Some(nd) = NaiveDate::from_ymd_opt(y, m, d) {
                        return nd;
                    }
                }
            }
        }
    }
    mtime_utc.date_naive()
}

pub(super) fn is_date_sealed_by_anomaly(
    day: NaiveDate,
    seal_windows: &[(NaiveDate, NaiveDate)],
) -> bool {
    seal_windows
        .iter()
        .any(|&(start, end)| day >= start && day <= end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn boot_snapshots_merge_backfills_fields_and_preserves_peak_envelopes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let p = td.path().join("boot-snapshots.jsonl");
        let early_sparse = json!({
            "bootTimeUtc": "2026-12-01T01:02:46Z",
            "capturedAt": "2026-12-01T01:04:00Z",
            "uptimeHours": 0.02,
            "coreBootPrivGb": 1.05,
            "earlyAppPrivGb": 0.04,
            "usedGb": 0.0
        });
        let spike_frame = json!({
            "bootTimeUtc": "2026-12-01T01:02:45Z",
            "capturedAt": "2026-12-01T01:08:00Z",
            "uptimeHours": 0.09,
            "usedGb": 11.8,
            "commitPct": 34.5,
            "standbyGb": 7.2,
            "earlyAppPrivGb": 2.4,
            "peakUsedGb": 11.8,
            "peakCommitPct": 34.5,
            "startupOffenders": ["MsMpEng#120(25s):850M", "Antigravity#99(110s):1200M"],
            "coreTopFamilies": [{"family": "MsMpEng", "privMb": 510.0}],
            "hiberbootEnabled": 0,
            "sysMainState": "Running/Automatic"
        });
        assert!(save_maint_boot_snapshot_entry(&p, Some(&early_sparse), 10, 30).is_ok());
        let r2 = save_maint_boot_snapshot_entry(&p, Some(&spike_frame), 10, 30);
        assert!(r2.is_ok());
        if let Ok(res) = r2 {
            assert_eq!(res.rows, 1);
        }

        let raw = std::fs::read_to_string(&p).ok();
        assert!(raw.is_some());
        let rows: Vec<Value> = raw
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["uptimeHours"], json!(0.02));
        assert_eq!(row["coreBootPrivGb"], json!(1.05));
        assert_eq!(row["earlyAppPrivGb"], json!(2.4));
        assert_eq!(row["usedGb"], json!(11.8));
        assert_eq!(row["peakUsedGb"], json!(11.8));
        assert_eq!(row["peakCommitPct"], json!(34.5));
        assert_eq!(row["sysMainState"], json!("Running/Automatic"));
        assert_eq!(row["bootSamplesCount"], json!(2));
    }

    #[test]
    fn anomaly_seal_windows_preserve_plus_minus_adjacent_days() {
        let Ok(td) = tempfile::tempdir() else { return };
        let inc_dir = td.path().join("incidents");
        let _ = std::fs::create_dir_all(&inc_dir);
        let idx = json!({
            "incidents": [
                {"day": "2026-12-10", "id": "2026-12-10|maint"}
            ]
        });
        let _ = std::fs::write(inc_dir.join("incidents-index.json"), idx.to_string());
        let windows = collect_anomaly_seal_windows(&inc_dir, 3);
        let fallback = Utc::now();

        let inside_before =
            parse_log_utc_date(Path::new("auto-gc-20261207T010203Z.log.gz"), fallback);
        let inside_after =
            parse_log_utc_date(Path::new("maintenance-20261213T000000Z.jsonl.gz"), fallback);
        let outside_old = parse_log_utc_date(Path::new("auto-gc-20261206-235959.log.gz"), fallback);
        let outside_future =
            parse_log_utc_date(Path::new("clean-20261214T000000Z.log.gz"), fallback);

        assert!(is_date_sealed_by_anomaly(inside_before, &windows));
        assert!(is_date_sealed_by_anomaly(inside_after, &windows));
        assert!(!is_date_sealed_by_anomaly(outside_old, &windows));
        assert!(!is_date_sealed_by_anomaly(outside_future, &windows));
    }

    #[test]
    fn trim_stream_preserves_jsonl_extension_with_compact_iso() {
        let Ok(td) = tempfile::tempdir() else { return };
        let stream = td.path().join("maintenance.jsonl");
        let arch = td.path().join("archive");
        let old_ts = (Utc::now() - Duration::days(10))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let new_ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut lines = Vec::new();
        for i in 0..30 {
            lines.push(format!(
                r#"{{"ts":"{old_ts}","level":"INFO","message":"old payload padding line index {i} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}}"#
            ));
        }
        for i in 0..15 {
            lines.push(format!(
                r#"{{"ts":"{new_ts}","level":"INFO","message":"fresh payload padding line index {i} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}}"#
            ));
        }
        let _ = std::fs::write(&stream, format!("{}\n", lines.join("\n")));
        let res = trim_stream_older_than_days(&stream, 3, &arch);
        assert!(res.is_some());
        let mut names = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&arch) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    names.push(n.to_owned());
                }
            }
        }
        assert!(names.iter().any(|n| n.starts_with("maintenance-")
            && n.ends_with(".jsonl.gz")
            && n.contains('T')
            && n.contains("Z.jsonl.gz")));
    }

    #[test]
    fn retention_consolidates_loose_gz_and_evicts_7d_unsealed_only() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let rep_dir = td.path().join("reports");
        let inc_dir = log_dir.join("incidents");
        let arch_dir = log_dir.join("archive");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::create_dir_all(&rep_dir);
        let _ = std::fs::create_dir_all(&inc_dir);
        let _ = std::fs::create_dir_all(&main_dir);

        let now = Utc::now();
        let day_10_ago = now - Duration::days(10);
        let day_10_str = day_10_ago.format("%Y%m%d").to_string();
        let inc_day_str = (now - Duration::days(10)).format("%Y-%m-%d").to_string();
        // Record incident 10 days ago so logs around day_10_ago are sealed (+-3d)
        let _ = std::fs::write(
            inc_dir.join(format!("incident-{inc_day_str}-maint.md")),
            "# incident bundle\n",
        );
        let _ = std::fs::write(
            inc_dir.join("incidents-index.json"),
            json!({"incidents": [{"day": inc_day_str}]}).to_string(),
        );
        // Loose 2d old gz in root -> should be consolidated to archive/ and kept
        let loose_2d = log_dir.join(format!(
            "auto-gc-{}T000000Z.log.gz",
            (now - Duration::days(2)).format("%Y%m%d")
        ));
        let _ = std::fs::write(&loose_2d, b"gz-2d");
        let ft_2d = std::time::SystemTime::from(now - Duration::days(2));
        if let Ok(f) = std::fs::File::options().write(true).open(&loose_2d) {
            let _ = f.set_modified(ft_2d);
        }
        // Sealed 10d old gz matching incident day -> should survive 7d eviction and land in archive/
        let sealed_10d = log_dir.join(format!("auto-gc-{day_10_str}T000000Z.log.gz"));
        let _ = std::fs::write(&sealed_10d, b"gz-sealed");
        let ft_10d = std::time::SystemTime::from(day_10_ago);
        if let Ok(f) = std::fs::File::options().write(true).open(&sealed_10d) {
            let _ = f.set_modified(ft_10d);
        }
        // Normal 10d old gz (different day far outside +-3d) -> should be evicted (>7d unsealed)
        let normal_20d_ago = now - Duration::days(20);
        let unsealed_20d = log_dir.join(format!(
            "clean-{}T000000Z.log.gz",
            normal_20d_ago.format("%Y%m%d")
        ));
        let _ = std::fs::write(&unsealed_20d, b"gz-old-normal");
        let ft_20d = std::time::SystemTime::from(normal_20d_ago);
        if let Ok(f) = std::fs::File::options().write(true).open(&unsealed_20d) {
            let _ = f.set_modified(ft_20d);
        }

        let res = invoke_maint_log_retention(Some(td.path()), &main_dir, true);
        assert!(res.is_ok());
        assert!(!loose_2d.exists());
        assert!(arch_dir
            .join(loose_2d.file_name().unwrap_or_default())
            .is_file());
        assert!(!sealed_10d.exists());
        assert!(arch_dir
            .join(sealed_10d.file_name().unwrap_or_default())
            .is_file());
        assert!(!unsealed_20d.exists());
        assert!(!arch_dir
            .join(unsealed_20d.file_name().unwrap_or_default())
            .exists());
    }
}
