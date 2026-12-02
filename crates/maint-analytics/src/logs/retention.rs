use super::distill::invoke_maint_log_distill;
use super::helpers::{junk_legacy_rx, resolve_log_dirs};
use super::types::{BootSnapshotSaveResult, RetentionSummary};
use crate::charts::{parse_utc_flex, val_f64};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::LoggingPolicy;
use maint_core::error::Result;
use maint_core::logging::{compress_file_to_gz, get_line_utc, read_any_log_lines, rotate_log_file};
use maint_core::store::RollingStore;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::sync::with_named_mutex;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) fn format_boot_iso(raw: Option<&Value>) -> String {
    let Some(s) = raw.and_then(Value::as_str).map(str::trim) else {
        return String::new();
    };
    parse_utc_flex(s)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Merge two boot snapshot entries for the same `bootTimeUtc`, keeping earliest baseline + running peak envelopes.
fn merge_boot_snapshot_rows(existing: Value, incoming: Value) -> Value {
    let cur_up = val_f64(&existing, "uptimeHours").unwrap_or(f64::MAX);
    let new_up = val_f64(&incoming, "uptimeHours").unwrap_or(f64::MAX);
    let (mut base, other) = if new_up < cur_up {
        (incoming.clone(), existing.clone())
    } else {
        (existing.clone(), incoming.clone())
    };
    let Some(base_obj) = base.as_object_mut() else {
        return incoming;
    };

    // Backfill core baseline fields if the earlier row omitted them (e.g. legacy sparse row)
    for k in [
        "usedGb",
        "availableGb",
        "freeZeroGb",
        "standbyGb",
        "compressedMb",
        "commitPct",
        "nonPagedGb",
        "pagedGb",
        "pagefilePeakMb",
        "hiberbootEnabled",
        "sysMainState",
        "coreTopFamilies",
        "earlyTopFamilies",
    ] {
        let missing = match base_obj.get(k) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.is_empty(),
            Some(Value::Array(a)) => a.is_empty(),
            Some(v) if k == "usedGb" => v.as_f64().is_some_and(|x| x <= 0.0),
            _ => false,
        };
        if missing {
            if let Some(ov) = other.get(k) {
                base_obj.insert(k.to_owned(), ov.clone());
            }
        }
    }

    // Track peak envelopes across the boot window (up to ~15m uptime)
    let max_f = |k1: &str, k2: &str| -> Option<f64> {
        let a = val_f64(&existing, k1).or_else(|| val_f64(&existing, k2));
        let b = val_f64(&incoming, k1).or_else(|| val_f64(&incoming, k2));
        match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    };
    if let Some(v) = max_f("peakUsedGb", "usedGb") {
        base_obj.insert("peakUsedGb".to_owned(), serde_json::json!(v));
    }
    if let Some(v) = max_f("peakCommitPct", "commitPct") {
        base_obj.insert("peakCommitPct".to_owned(), serde_json::json!(v));
    }
    if let Some(v) = max_f("peakCompressedMb", "compressedMb") {
        base_obj.insert("peakCompressedMb".to_owned(), serde_json::json!(v));
    }
    if let Some(v) = max_f("peakBootCpuPct", "peakBootCpuPct") {
        base_obj.insert("peakBootCpuPct".to_owned(), serde_json::json!(v));
    }
    if let Some(v) = max_f("peakHandleCount", "handleCount") {
        base_obj.insert("peakHandleCount".to_owned(), serde_json::json!(v as u64));
    }
    // Delayed session auto-starts inside 0..10m update earlyAppPrivGb if higher
    if cur_up <= 0.25 && new_up <= 0.25 {
        if let Some(e) = max_f("earlyAppPrivGb", "earlyAppPrivGb") {
            base_obj.insert("earlyAppPrivGb".to_owned(), serde_json::json!(e));
        }
    }

    // Union startup offenders keeping unique PIDs/entries up to 8
    let mut offenders: Vec<String> = Vec::new();
    for src in [&existing, &incoming] {
        if let Some(arr) = src.get("startupOffenders").and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if !offenders.iter().any(|x| x == item) {
                    offenders.push(item.to_owned());
                }
            }
        }
    }
    if !offenders.is_empty() {
        offenders.truncate(8);
        base_obj.insert("startupOffenders".to_owned(), serde_json::json!(offenders));
    }

    let c1 = existing
        .get("bootSamplesCount")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let c2 = incoming
        .get("bootSamplesCount")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    base_obj.insert(
        "bootSamplesCount".to_owned(),
        serde_json::json!(c1.saturating_add(c2).min(30)),
    );
    base
}

/// Deduplicate & bound `boot-snapshots.jsonl` keyed by `bootTimeUtc` keeping earliest baseline + running peak envelopes.
pub fn save_maint_boot_snapshot_entry(
    boot_snap_path: &Path,
    new_entry: Option<&Value>,
    max_rows: usize,
    keep_days: i64,
) -> Result<BootSnapshotSaveResult> {
    let mtx_name = named_mutex_key("BootSnapshots");
    with_named_mutex(&mtx_name, 1500, || {
        let mut raw_lines: Vec<String> = Vec::new();
        let mut by_boot: BTreeMap<String, Value> = BTreeMap::new();

        let mut insert_row = |mut row: Value| {
            let b_iso = format_boot_iso(row.get("bootTimeUtc"));
            if b_iso.is_empty() {
                return;
            }
            let b_dt = parse_utc_flex(&b_iso);
            // Cluster +/-60s bootTimeUtc jitter (GetTickCount64 / fast-startup variance) into a single canonical row.
            let existing_key = b_dt.and_then(|dt| {
                by_boot.keys().find_map(|k| {
                    let kdt = parse_utc_flex(k)?;
                    let diff = (dt - kdt).num_seconds().abs();
                    (diff <= 60).then(|| k.clone())
                })
            });
            let target_key = existing_key.unwrap_or_else(|| b_iso.clone());
            if let Some(obj) = row.as_object_mut() {
                obj.insert("bootTimeUtc".to_owned(), Value::String(target_key.clone()));
                if obj.contains_key("capturedAt") {
                    let cap_iso = format_boot_iso(obj.get("capturedAt"));
                    if !cap_iso.is_empty() {
                        obj.insert("capturedAt".to_owned(), Value::String(cap_iso));
                    }
                }
            }
            match by_boot.remove(&target_key) {
                Some(cur) => {
                    by_boot.insert(target_key, merge_boot_snapshot_rows(cur, row));
                }
                None => {
                    by_boot.insert(target_key, row);
                }
            }
        };

        if let Ok(lines) = read_any_log_lines(boot_snap_path) {
            for bl in lines {
                if bl.trim().is_empty() {
                    continue;
                }
                raw_lines.push(bl.clone());
                if let Ok(bo) = serde_json::from_str::<Value>(&bl) {
                    insert_row(bo);
                }
            }
        }
        if let Some(ent) = new_entry {
            insert_row(ent.clone());
        }

        let mut ordered: Vec<(String, Value)> = by_boot.into_iter().collect();
        if keep_days > 0 && ordered.len() > max_rows {
            let cut_iso = (Utc::now() - Duration::days(keep_days))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            ordered.retain(|(b, _)| b.as_str() >= cut_iso.as_str());
        }
        if max_rows > 0 && ordered.len() > max_rows {
            ordered = ordered.split_off(ordered.len() - max_rows);
        }
        let out_vals: Vec<Value> = ordered.into_iter().map(|(_, v)| v).collect();
        let out_lines: Vec<String> = out_vals
            .iter()
            .filter_map(|v| serde_json::to_string(v).ok())
            .collect();
        let changed = new_entry.is_some() || out_lines != raw_lines;
        let written_rows = if changed {
            RollingStore::<Value>::new(boot_snap_path, max_rows).write_capped(&out_vals)?
        } else {
            out_vals.len()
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
    let all_lines = read_any_log_lines(path).ok()?;
    if all_lines.len() <= 40 {
        return None;
    }
    let cutoff = Utc::now() - Duration::days(days);
    let mut old_lines = Vec::new();
    let mut keep_lines = Vec::new();
    for ln in all_lines {
        if get_line_utc(&ln, fallback_utc) < cutoff {
            old_lines.push(ln);
        } else {
            keep_lines.push(ln);
        }
    }
    if old_lines.len() < 20 {
        return None;
    }
    let _ = std::fs::create_dir_all(archive_sub_dir);
    let base = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
    let arch_txt = archive_sub_dir.join(format!(
        "{base}-{}Z.log",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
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
    let cfg = LoggingPolicy::load_or_default(main_dir);
    let (log_dir, rep_dir, _) = resolve_log_dirs(out_dir, &cfg);
    let arch_sub_dir = log_dir.join("archive");

    let distill_stat = invoke_maint_log_distill(out_dir, main_dir, skip_external)?;
    let mut compressed = 0usize;
    let mut reclaimed = 0usize;
    let mut saved_bytes = 0u64;

    let mtx_name = named_mutex_key("Retention");
    with_named_mutex(&mtx_name, 2000, || {
        let lc = &cfg.lifecycle;
        let comp_secs = lc.compress_after_days * 86_400;
        let rec_gz_secs = lc.reclaim_compressed_after_days * 86_400;
        let rec_leg_secs = lc.reclaim_legacy_uncompressed_after_days * 86_400;
        let large_bytes = lc.compress_large_closed_logs_bytes.max(1024);
        let large_secs = lc.compress_large_closed_logs_after_hours * 3600;
        let now_utc = Utc::now();

        let never_set: HashSet<String> = lc
            .never_delete
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let prot_rxs: Vec<std::sync::Arc<Regex>> = lc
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
            log_dir.join("audit.log"),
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

        let junk_rx = junk_legacy_rx();
        for dir_path in [&log_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(dir_path) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(ext, "log" | "md" | "txt" | "json" | "jsonl") {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if is_prot(name) {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let mt_utc = meta
                    .modified()
                    .map(DateTime::<Utc>::from)
                    .unwrap_or(now_utc);
                let age_secs = (now_utc - mt_utc).num_seconds();
                let f_len = meta.len();
                if name == "junk-latest.md" || (age_secs > rec_leg_secs && junk_rx.is_match(name)) {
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

        // boot-opt-backup-* retention
        let rb_keep_secs = cfg.rollback_backup_keep_days * 86_400;
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !name.starts_with("boot-opt-backup-") {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let Ok(meta) = ent.metadata() else { continue };
                let age_secs = (now_utc
                    - meta
                        .modified()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or(now_utc))
                .num_seconds();
                if ext == "json" && age_secs > comp_secs {
                    if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                        compressed += 1;
                        saved_bytes += sv;
                    }
                } else if ext == "gz" && age_secs > rb_keep_secs {
                    let f_len = meta.len();
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                }
            }
        }

        // Bounded boot-snapshots.jsonl deduplication
        let boot_snap_path = log_dir.join("boot-snapshots.jsonl");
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

        // Prune retired legacy gemini analytics once unified sessions analytics is active
        if let Some(root_base) = log_dir.parent() {
            let uni_json = root_base
                .join("analytics")
                .join("sessions")
                .join("sessions-analytics-latest.json");
            let gem_legacy_dir = root_base.join("analytics").join("gemini");
            if uni_json.is_file() && gem_legacy_dir.is_dir() {
                for leg in [
                    "db-metrics-cache.json",
                    "gemini-analytics-latest.md",
                    "gemini-analytics-latest.json",
                    "sessions-index.jsonl",
                ] {
                    let lp = gem_legacy_dir.join(leg);
                    if let Ok(len) = std::fs::metadata(&lp).map(|m| m.len()) {
                        if std::fs::remove_file(&lp).is_ok() {
                            reclaimed += 1;
                            saved_bytes += len;
                        }
                    }
                }
                if std::fs::read_dir(&gem_legacy_dir)
                    .ok()
                    .is_some_and(|mut it| it.next().is_none())
                {
                    let _ = std::fs::remove_dir(&gem_legacy_dir);
                }
            }
        }

        // Reclaim expired .gz
        for gz_dir in [&log_dir, &arch_sub_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(gz_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("gz") {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let age_secs = (now_utc
                    - meta
                        .modified()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or(now_utc))
                .num_seconds();
                if age_secs > rec_gz_secs {
                    let f_len = meta.len();
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += f_len;
                    }
                }
            }
        }

        // Storage cap enforcement on non-protected .gz archives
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
                cur_sum = cur_sum.saturating_add(len);
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_gz = p.extension().and_then(|s| s.to_str()) == Some("gz");
                if is_gz && !is_prot(name) {
                    let mt = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    all_stored.push((true, mt, len, p));
                }
            }
        }
        if cur_sum > max_cap_bytes {
            all_stored.sort_by_key(|a| a.1);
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

        Ok(())
    })?;

    Ok(RetentionSummary {
        distilled_bundles: distill_stat.bundles_created,
        compressed,
        reclaimed,
        saved_kb: crate::charts::round_n(saved_bytes as f64 / 1024.0, 1),
    })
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
}
