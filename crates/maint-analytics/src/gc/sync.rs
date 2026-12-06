use super::ledger_io::{
    backfill_rxs, gc_category_from_title, gc_clean_category_name, gc_drive_key, log_base_name,
    normalize_double_map, parse_gc_num, read_maint_gc_ledger, resolve_log_ts, single_run_log_ref,
};
use super::types::{GcLedgerEvent, GcLedgerItem};
use crate::charts::{parse_utc_flex, round_n, val_f64, val_str};
use maint_core::error::Result;
use maint_core::logging::read_any_log_lines;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_win32::sync::with_named_mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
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
}

/// Idempotently backfill `clean-*`, `auto-gc-*`, `uac-*`, and `maintenance*.jsonl*` into `gc-ledger.jsonl`.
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
    if !force_rescan {
        if let Ok(ss) = maint_core::sync::read_json_no_bom::<GcSyncState>(&sync_state_path) {
            archive_fps = ss.archives;
        }
    }

    struct SyncDedup {
        seen_evt: HashSet<String>,
        seen_op: HashSet<String>,
        seen_log: HashSet<String>,
        pending: Vec<GcLedgerEvent>,
    }
    impl SyncDedup {
        fn has_log(&self, base_lower: &str) -> bool {
            self.seen_log.contains(base_lower)
        }
        fn push(&mut self, rec: GcLedgerEvent) {
            let eid = rec.event_id.to_ascii_lowercase();
            let opk = if rec.op_id.is_empty() {
                String::new()
            } else {
                format!("{}|{}|{}", rec.source, rec.mode, rec.op_id).to_ascii_lowercase()
            };
            let lbn = log_base_name(&rec.log_ref);
            let lbn_low = lbn.to_ascii_lowercase();
            if self.seen_evt.contains(&eid)
                || (!opk.is_empty() && self.seen_op.contains(&opk))
                || (single_run_log_ref(&lbn) && self.seen_log.contains(&lbn_low))
            {
                return;
            }
            self.seen_evt.insert(eid);
            if !opk.is_empty() {
                self.seen_op.insert(opk);
            }
            if single_run_log_ref(&lbn) {
                self.seen_log.insert(lbn_low);
            }
            self.pending.push(rec);
        }
    }

    let mut dedup = SyncDedup {
        seen_evt: HashSet::new(),
        seen_op: HashSet::new(),
        seen_log: HashSet::new(),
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
        if !o.log_ref.is_empty() {
            let lb = log_base_name(&o.log_ref);
            if single_run_log_ref(&lb) {
                dedup.seen_log.insert(lb.to_ascii_lowercase());
            }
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

    let rx = backfill_rxs();

    // 1. clean-*.log*
    for cf in files_by_prefix("clean-") {
        let fname = cf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let base_name = fname.strip_suffix(".gz").unwrap_or(fname);
        if dedup.has_log(&base_name.to_ascii_lowercase()) {
            continue;
        }
        let Ok(ls) = read_any_log_lines(&cf) else {
            continue;
        };
        let Some(hdr) = ls.first() else { continue };
        if !hdr.contains("mode=EXECUTE") {
            continue;
        }
        let c_b = rx
            .clean_hdr_m1
            .captures(hdr)
            .and_then(|c| c.get(1))
            .map(|m| round_n(parse_gc_num(m.as_str()), 2));
        let mut c_a = None;
        let mut done_ts = String::new();
        let mut cur_cat = "A1".to_owned();
        let mut by_drv: BTreeMap<String, f64> = BTreeMap::new();
        let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
        let mut items: Vec<GcLedgerItem> = Vec::new();
        let mut tot_mb = 0.0;
        for l in &ls {
            if let Some(c) = rx.clean_cat.captures(l) {
                cur_cat = c[1].to_owned();
            } else if let Some(c) = rx.clean_res.captures(l) {
                let b = parse_gc_num(&c[1]);
                let a = parse_gc_num(&c[2]);
                let target_p = c[3].trim().to_owned();
                let d_mb = round_n((b - a).max(0.0), 2);
                if d_mb > 0.0 {
                    let drv = gc_drive_key(&target_p, "");
                    let cat = gc_clean_category_name(&cur_cat, &target_p);
                    tot_mb += d_mb;
                    *by_drv.entry(drv.clone()).or_insert(0.0) += d_mb;
                    *by_cat.entry(cat.clone()).or_insert(0.0) += d_mb;
                    items.push(GcLedgerItem {
                        id: cur_cat.clone(),
                        cat,
                        drive: drv,
                        mb: d_mb,
                        target: target_p,
                    });
                }
            } else if let Some(c) = rx.clean_done.captures(l) {
                done_ts = c[1].to_owned();
                c_a = Some(round_n(parse_gc_num(&c[2]), 2));
            }
        }
        if tot_mb <= 0.0 {
            if let (Some(cb), Some(ca)) = (c_b, c_a) {
                if ca > cb {
                    tot_mb = round_n((ca - cb) * 1024.0, 2);
                    by_drv.insert("C".to_owned(), tot_mb);
                    by_cat.insert("ToolchainOrTemp".to_owned(), tot_mb);
                }
            }
        }
        if tot_mb > 0.0 {
            let ts_utc = resolve_log_ts(&done_ts, &cf);
            maint_core::sort_by_f64_key(&mut items, true, |x| x.mb);
            items.truncate(12);
            dedup.push(GcLedgerEvent {
                schema: 1,
                event_id: format!("backfill|clean|{base_name}"),
                ts: ts_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: ts_utc.format("%Y-%m-%d").to_string(),
                source: "clean".to_owned(),
                mode: "EXECUTE".to_owned(),
                op_id: String::new(),
                log_ref: format!(r"logs\{fname}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: normalize_double_map(&by_drv),
                by_category_mb: normalize_double_map(&by_cat),
                system_free_before_gb: c_b,
                system_free_after_gb: c_a,
                items,
                backfilled: true,
                ..Default::default()
            });
        }
    }

    // 2. auto-gc-*.log*
    for gf in files_by_prefix("auto-gc-") {
        let fname = gf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let base_name = fname.strip_suffix(".gz").unwrap_or(fname);
        if dedup.has_log(&base_name.to_ascii_lowercase()) {
            continue;
        }
        let Ok(ls) = read_any_log_lines(&gf) else {
            continue;
        };
        if ls.is_empty() {
            continue;
        }
        let (mut c_b, mut r_b) = (None, None);
        let mut mode_str = "DETECT_ONLY".to_owned();
        let mut done_ts = String::new();
        let mut by_drv: BTreeMap<String, f64> = BTreeMap::new();
        let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
        let mut items: Vec<GcLedgerItem> = Vec::new();
        let mut tot_mb = 0.0;
        for l in &ls {
            if let Some(c) = rx.ag_start.captures(l) {
                c_b = Some(round_n(parse_gc_num(&c[1]), 2));
                r_b = Some(round_n(parse_gc_num(&c[2]), 2));
            } else if let Some(c) = rx.ag_exec.captures(l) {
                let cid = c[1].trim().to_owned();
                let title = c[2].trim().to_owned();
                let r_mb = round_n(parse_gc_num(&c[5]), 2);
                if r_mb > 0.0 {
                    let drv = gc_drive_key("", &title);
                    let cat = gc_category_from_title(&title, "AutoGc");
                    tot_mb += r_mb;
                    *by_drv.entry(drv.clone()).or_insert(0.0) += r_mb;
                    *by_cat.entry(cat.clone()).or_insert(0.0) += r_mb;
                    items.push(GcLedgerItem {
                        id: cid,
                        cat,
                        drive: drv,
                        mb: r_mb,
                        target: title,
                    });
                }
            } else if let Some(c) = rx.ag_done.captures(l) {
                done_ts = c[1].to_owned();
                mode_str = c[2].trim().to_owned();
            }
        }
        if tot_mb > 0.0 && !items.is_empty() {
            let ts_utc = resolve_log_ts(&done_ts, &gf);
            maint_core::sort_by_f64_key(&mut items, true, |x| x.mb);
            items.truncate(12);
            dedup.push(GcLedgerEvent {
                schema: 1,
                event_id: format!("backfill|autogc|{base_name}"),
                ts: ts_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: ts_utc.format("%Y-%m-%d").to_string(),
                source: "autogc".to_owned(),
                mode: mode_str,
                log_ref: format!(r"logs\{fname}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: normalize_double_map(&by_drv),
                by_category_mb: normalize_double_map(&by_cat),
                system_free_before_gb: c_b,
                dev_free_before_gb: r_b,
                items,
                backfilled: true,
                ..Default::default()
            });
        }
    }

    // 3. uac-*.log*
    for uf in files_by_prefix("uac-") {
        let fname = uf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let base_name = fname.strip_suffix(".gz").unwrap_or(fname);
        if dedup.has_log(&base_name.to_ascii_lowercase()) {
            continue;
        }
        let Ok(ls) = read_any_log_lines(&uf) else {
            continue;
        };
        let mut u_op_id = String::new();
        let mut u_ts = String::new();
        let mut c_a = None;
        let mut by_drv: BTreeMap<String, f64> = BTreeMap::new();
        let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
        let mut items: Vec<GcLedgerItem> = Vec::new();
        let mut tot_mb = 0.0;
        for l in &ls {
            if let Some(c) = rx.uac_start.captures(l) {
                if let Some(m) = c.get(1) {
                    u_op_id = m.as_str().trim().to_owned();
                }
            } else if let Some(c) = rx.uac_item.captures(l) {
                let tag = c[1].trim().to_owned();
                let b = parse_gc_num(&c[2]);
                let a = parse_gc_num(&c[3]);
                let d_mb = round_n((b - a).max(0.0), 2);
                if d_mb >= 0.1 {
                    let cat = if tag == "SysTemp" {
                        "SysTemp"
                    } else if tag == "WinUpdate" {
                        "WinUpdateCache"
                    } else {
                        "NvidiaInstallerCache"
                    }
                    .to_owned();
                    tot_mb += d_mb;
                    *by_drv.entry("C".to_owned()).or_insert(0.0) += d_mb;
                    *by_cat.entry(cat.clone()).or_insert(0.0) += d_mb;
                    items.push(GcLedgerItem {
                        id: "UAC".to_owned(),
                        cat,
                        drive: "C".to_owned(),
                        mb: d_mb,
                        target: tag,
                    });
                }
            } else if let Some(c) = rx.uac_post_m1.captures(l) {
                c_a = Some(round_n(parse_gc_num(&c[1]), 2));
            } else if let Some(c) = rx.uac_done.captures(l) {
                u_ts = c[1].trim().to_owned();
            }
        }
        if tot_mb >= 0.5 {
            let ts_utc = resolve_log_ts(&u_ts, &uf);
            dedup.push(GcLedgerEvent {
                schema: 1,
                event_id: format!("backfill|uac|{base_name}"),
                ts: ts_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: ts_utc.format("%Y-%m-%d").to_string(),
                source: "uac-worker".to_owned(),
                mode: "UAC_CLEAN".to_owned(),
                op_id: u_op_id,
                log_ref: format!(r"logs\{fname}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: normalize_double_map(&by_drv),
                by_category_mb: normalize_double_map(&by_cat),
                system_free_after_gb: c_a,
                items,
                backfilled: true,
                ..Default::default()
            });
        }
    }

    // 4. maintenance*.jsonl*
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
        if let Ok(ls) = read_any_log_lines(&mf) {
            for ln in ls {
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
                                by_category_mb: BTreeMap::from([(
                                    "TempMicroHygiene".to_owned(),
                                    rmb,
                                )]),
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
                        let cnt_o = d_obj
                            .and_then(|d| crate::charts::val_i64(d, "count"))
                            .unwrap_or(0);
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
        }
        if is_gz {
            archive_fps.insert(fname.to_owned(), fp_sig);
        }
    }

    if maint_scanned || !sync_state_path.is_file() {
        let ss = GcSyncState {
            schema: 1,
            updated: maint_core::now_iso_utc(),
            archives: archive_fps,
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
