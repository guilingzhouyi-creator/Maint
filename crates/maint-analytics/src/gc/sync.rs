use super::ledger_io::read_maint_gc_ledger;
use super::types::{GcLedgerEvent, GcLedgerItem};
use crate::shared::{val_f64, val_i64, val_str};
use maint_core::error::Result;
use maint_core::logging::{parse_utc_datetime as parse_utc_flex, read_any_log_lines};
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::sync::with_named_mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct GcSyncSummary {
    pub added: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct GcSyncState {
    schema: u32,
    updated: String,
    archives: BTreeMap<String, String>,
    live_offsets: BTreeMap<String, (u64, u64)>,
}

fn read_jsonl_incremental(
    path: &Path,
    fname: &str,
    live_offsets: &mut BTreeMap<String, (u64, u64)>,
) -> Vec<String> {
    let Ok(f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    let start_off = match live_offsets.get(fname).copied() {
        Some((_, prev_off)) if prev_off <= file_len => prev_off,
        _ => 0,
    };
    if start_off == file_len && file_len > 0 {
        return Vec::new();
    }
    let mut reader = BufReader::new(f);
    if start_off > 0 && reader.seek(SeekFrom::Start(start_off)).is_err() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut consumed = start_off;
    let mut buf = String::new();
    while let Ok(n) = reader.read_line(&mut buf) {
        if n == 0 {
            break;
        }
        if buf.ends_with('\n') {
            consumed += n as u64;
            let trimmed = buf.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
        }
        buf.clear();
    }
    live_offsets.insert(fname.to_owned(), (file_len, consumed));
    lines
}

/// Incrementally ingest structured `maintenance*.jsonl*` GC/memory events into `gc-ledger.jsonl`.
pub fn sync_maint_gc_history(
    out_dir: &Path,
    main_dir: &Path,
    force_rescan: bool,
) -> Result<GcSyncSummary> {
    let op = maint_core::OutPaths::new(out_dir);
    let log_dir = op.logs_dir();
    let lp = op.gc_ledger();
    if !log_dir.is_dir() {
        return Ok(GcSyncSummary { added: 0, total: 0 });
    }

    let sync_state_path = op.gc_sync_state();
    let mut archive_fps: BTreeMap<String, String> = BTreeMap::new();
    let mut live_offsets: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    if !force_rescan {
        if let Ok(ss) = maint_core::sync::read_json_no_bom::<GcSyncState>(&sync_state_path) {
            archive_fps = ss.archives;
            live_offsets = ss.live_offsets;
        }
    }

    struct SyncDedup {
        seen_evt: HashSet<String>,
        seen_op: HashSet<String>,
        pending: Vec<GcLedgerEvent>,
    }
    impl SyncDedup {
        fn push(&mut self, rec: GcLedgerEvent) {
            let eid = rec.event_id.to_ascii_lowercase();
            let opk = if rec.op_id.is_empty() {
                String::new()
            } else {
                format!("{}|{}|{}", rec.source, rec.mode, rec.op_id).to_ascii_lowercase()
            };
            if self.seen_evt.contains(&eid) || (!opk.is_empty() && self.seen_op.contains(&opk)) {
                return;
            }
            self.seen_evt.insert(eid);
            if !opk.is_empty() {
                self.seen_op.insert(opk);
            }
            self.pending.push(rec);
        }
    }

    let mut dedup = SyncDedup {
        seen_evt: HashSet::new(),
        seen_op: HashSet::new(),
        pending: Vec::new(),
    };
    let current_rows = read_maint_gc_ledger(out_dir);
    for o in &current_rows {
        if !o.event_id.is_empty() {
            dedup.seen_evt.insert(o.event_id.to_ascii_lowercase());
        }
        if !o.op_id.is_empty() {
            dedup
                .seen_op
                .insert(format!("{}|{}|{}", o.source, o.mode, o.op_id).to_ascii_lowercase());
        }
    }

    let files_by_prefix = |prefix: &str| -> Vec<PathBuf> {
        let mut v: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        for dir in [
            &log_dir,
            &log_dir.join(maint_core::config::catalog::DIR_ARCHIVE),
        ] {
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                let Some(name) = p.file_name().map(|s| s.to_string_lossy().into_owned()) else {
                    continue;
                };
                if p.is_file() && name.starts_with(prefix) {
                    let mt = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    v.push((mt, p));
                }
            }
        }
        v.sort_by_key(|a| a.0);
        v.into_iter().map(|(_, p)| p).collect()
    };

    // Structured maintenance*.jsonl* stream (incremental cursor on uncompressed live stream, fingerprint cache on `.gz`).
    let mut maint_scanned = false;
    for mf in files_by_prefix("maintenance") {
        let fname = mf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !fname.contains(".jsonl") {
            continue;
        }
        maint_scanned = true;
        let is_gz = mf.extension().and_then(|s| s.to_str()) == Some("gz");
        let Ok(meta) = std::fs::metadata(&mf) else {
            continue;
        };
        let mt_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let fp_sig = format!("{}|{mt_nanos}", meta.len());
        if is_gz && archive_fps.get(fname).is_some_and(|v| v == &fp_sig) {
            continue;
        }
        let lines = if is_gz {
            read_any_log_lines(&mf).unwrap_or_default()
        } else {
            read_jsonl_incremental(&mf, fname, &mut live_offsets)
        };
        for ln in lines {
            let Ok(jo) = serde_json::from_str::<Value>(&ln) else {
                continue;
            };
            let Some(ev) = val_str(&jo, "event") else {
                continue;
            };
            if !matches!(
                ev.as_str(),
                "temp_micro_hygiene"
                    | "inference_idle_unloaded"
                    | "inference_bloat_exit"
                    | "wsl_idle_shutdown"
                    | "orphan_procs_pruned"
            ) {
                continue;
            }
            let Some(u_ts) = val_str(&jo, "ts").and_then(|s| parse_utc_flex(&s)) else {
                continue;
            };
            let oid = val_str(&jo, "opId").unwrap_or_default();
            let d_obj = jo.get("data");
            let rel_log = format!(r"logs\{fname}");
            let eid = format!("backfill|gov|{}|{oid}|{ev}", u_ts.format("%Y%m%d%H%M%S"));
            let ts_s = u_ts.format("%Y-%m-%dT%H:%M:%SZ").to_string();
            let day_s = u_ts.format("%Y-%m-%d").to_string();

            match ev.as_str() {
                "temp_micro_hygiene" => {
                    let f_mb = d_obj.and_then(|d| val_f64(d, "freedMb")).unwrap_or(0.0);
                    if f_mb > 0.0 {
                        let rmb = round_n(f_mb, 2);
                        dedup.push(GcLedgerEvent {
                            schema: 1,
                            event_id: eid,
                            ts: ts_s,
                            day: day_s,
                            source: "runtime-governor".to_owned(),
                            mode: "AUTO_TEMP_HYGIENE".to_owned(),
                            op_id: oid,
                            log_ref: rel_log,
                            realm: "DISK".to_owned(),
                            disk_reclaimed_mb: rmb,
                            by_drive_mb: BTreeMap::from([("C".to_owned(), rmb)]),
                            by_category_mb: BTreeMap::from([("TempMicroHygiene".to_owned(), rmb)]),
                            items: vec![GcLedgerItem {
                                id: "TH".to_owned(),
                                cat: "TempMicroHygiene".to_owned(),
                                drive: "C".to_owned(),
                                mb: rmb,
                                target: "Temp(proc-macro/scoped)".to_owned(),
                            }],
                            backfilled: true,
                            ..Default::default()
                        });
                    }
                }
                "inference_idle_unloaded" => {
                    let m_free = d_obj
                        .and_then(|d| {
                            Some((val_f64(d, "privMb")? - val_f64(d, "postPrivMb")?).max(0.0))
                        })
                        .unwrap_or(0.0);
                    let v_free = d_obj
                        .and_then(|d| {
                            let r = val_f64(d, "vramResMb")?;
                            let a = val_f64(d, "vramAllocMb").unwrap_or(0.0);
                            Some(r.max(a))
                        })
                        .unwrap_or(0.0);
                    if m_free + v_free > 1.0 {
                        dedup.push(GcLedgerEvent {
                            schema: 1,
                            event_id: eid,
                            ts: ts_s,
                            day: day_s,
                            source: "runtime-governor".to_owned(),
                            mode: "IDLE_UNLOAD".to_owned(),
                            op_id: oid,
                            log_ref: rel_log,
                            realm: "MEM".to_owned(),
                            by_category_mb: BTreeMap::from([(
                                "InferenceUnload".to_owned(),
                                round_n(m_free + v_free, 2),
                            )]),
                            mem_reclaimed_mb: round_n(m_free, 2),
                            vram_reclaimed_mb: round_n(v_free, 2),
                            backfilled: true,
                            ..Default::default()
                        });
                    }
                }
                "inference_bloat_exit" => {
                    let m_free = d_obj.and_then(|d| val_f64(d, "freedPrivMb")).unwrap_or(0.0);
                    if m_free > 1.0 {
                        dedup.push(GcLedgerEvent {
                            schema: 1,
                            event_id: eid,
                            ts: ts_s,
                            day: day_s,
                            source: "runtime-governor".to_owned(),
                            mode: "BLOAT_EXIT".to_owned(),
                            op_id: oid,
                            log_ref: rel_log,
                            realm: "MEM".to_owned(),
                            by_category_mb: BTreeMap::from([(
                                "InferenceBloatExit".to_owned(),
                                round_n(m_free, 2),
                            )]),
                            mem_reclaimed_mb: round_n(m_free, 2),
                            backfilled: true,
                            ..Default::default()
                        });
                    }
                }
                "wsl_idle_shutdown" => {
                    let m_free = d_obj
                        .and_then(|d| val_f64(d, "freedVmmemMb"))
                        .unwrap_or(0.0);
                    if m_free > 1.0 {
                        dedup.push(GcLedgerEvent {
                            schema: 1,
                            event_id: eid,
                            ts: ts_s,
                            day: day_s,
                            source: "runtime-governor".to_owned(),
                            mode: "WSL_SHUTDOWN".to_owned(),
                            op_id: oid,
                            log_ref: rel_log,
                            realm: "MEM".to_owned(),
                            by_category_mb: BTreeMap::from([(
                                "WslIdleShutdown".to_owned(),
                                round_n(m_free, 2),
                            )]),
                            mem_reclaimed_mb: round_n(m_free, 2),
                            backfilled: true,
                            ..Default::default()
                        });
                    }
                }
                "orphan_procs_pruned" => {
                    let m_free = d_obj.and_then(|d| val_f64(d, "freedMb")).unwrap_or(0.0);
                    let cnt_o = d_obj.and_then(|d| val_i64(d, "count")).unwrap_or(0);
                    if cnt_o > 0 {
                        dedup.push(GcLedgerEvent {
                            schema: 1,
                            event_id: eid,
                            ts: ts_s,
                            day: day_s,
                            source: "runtime-governor".to_owned(),
                            mode: "ORPHAN_PRUNE".to_owned(),
                            op_id: oid,
                            log_ref: rel_log,
                            realm: "MEM".to_owned(),
                            by_category_mb: BTreeMap::from([(
                                "OrphanProcPruned".to_owned(),
                                round_n(m_free, 2),
                            )]),
                            mem_reclaimed_mb: round_n(m_free, 2),
                            orphans_pruned: cnt_o,
                            backfilled: true,
                            ..Default::default()
                        });
                    }
                }
                _ => {}
            }
        }
        if is_gz {
            archive_fps.insert(fname.to_owned(), fp_sig);
        }
    }

    if maint_scanned || !sync_state_path.is_file() {
        let ss = GcSyncState {
            schema: 2,
            updated: maint_core::now_iso_utc(),
            archives: archive_fps,
            live_offsets,
        };
        if let Ok(js) = serde_json::to_string(&ss) {
            let _ = write_atomic_utf8(&sync_state_path, &format!("{js}\n"));
        }
    }

    let pending = dedup.pending;
    let added = pending.len();
    let mut final_total = current_rows.len();
    if added > 0 {
        let max_rows = maint_core::cached_logging_policy(main_dir)
            .gc_ledger_max_rows
            .max(100);
        let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_GC_LEDGER);
        with_named_mutex(&mtx, 1500, || {
            let mut all = read_maint_gc_ledger(out_dir);
            let mut kset: HashSet<String> = all
                .iter()
                .map(|r| r.event_id.to_ascii_lowercase())
                .collect();
            for p in pending {
                if kset.insert(p.event_id.to_ascii_lowercase()) {
                    all.push(p);
                }
            }
            all.sort_by(|a, b| a.ts.cmp(&b.ts));
            final_total =
                maint_core::RollingStore::<GcLedgerEvent>::new(&lp, max_rows).write_capped(&all)?;
            Ok(())
        })?;
    }

    Ok(GcSyncSummary {
        added,
        total: final_total,
    })
}
