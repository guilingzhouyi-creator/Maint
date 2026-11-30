use crate::charts::{
    ascii_bar, ascii_line_chart, parse_utc_flex, round_n, val_f64, val_str, AsciiLineChartOpts,
};
use chrono::{DateTime, Utc};
use maint_core::config::LoggingPolicy;
use maint_core::error::Result;
use maint_core::logging::read_any_log_lines;
use maint_core::sync::{named_mutex_key, with_named_mutex, write_atomic_utf8};
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GcLedgerItem {
    pub id: String,
    pub cat: String,
    pub drive: String,
    pub mb: f64,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GcLedgerEvent {
    pub schema: u32,
    #[serde(rename = "eventId")]
    pub event_id: String,
    pub ts: String,
    pub day: String,
    pub source: String,
    pub mode: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "logRef")]
    pub log_ref: String,
    pub realm: String,
    #[serde(rename = "diskReclaimedMb")]
    pub disk_reclaimed_mb: f64,
    #[serde(rename = "byDriveMb")]
    pub by_drive_mb: BTreeMap<String, f64>,
    #[serde(rename = "byCategoryMb")]
    pub by_category_mb: BTreeMap<String, f64>,
    #[serde(rename = "memReclaimedMb")]
    pub mem_reclaimed_mb: f64,
    #[serde(rename = "vramReclaimedMb")]
    pub vram_reclaimed_mb: f64,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: i64,
    #[serde(rename = "cFreeBeforeGb")]
    pub c_free_before_gb: Option<f64>,
    #[serde(rename = "cFreeAfterGb")]
    pub c_free_after_gb: Option<f64>,
    #[serde(rename = "rFreeBeforeGb")]
    pub r_free_before_gb: Option<f64>,
    #[serde(rename = "rFreeAfterGb")]
    pub r_free_after_gb: Option<f64>,
    pub items: Vec<GcLedgerItem>,
    pub backfilled: bool,
}

impl Default for GcLedgerEvent {
    fn default() -> Self {
        Self {
            schema: 1,
            event_id: String::new(),
            ts: String::new(),
            day: String::new(),
            source: String::new(),
            mode: String::new(),
            op_id: String::new(),
            log_ref: String::new(),
            realm: "DISK".to_owned(),
            disk_reclaimed_mb: 0.0,
            by_drive_mb: BTreeMap::new(),
            by_category_mb: BTreeMap::new(),
            mem_reclaimed_mb: 0.0,
            vram_reclaimed_mb: 0.0,
            orphans_pruned: 0,
            c_free_before_gb: None,
            c_free_after_gb: None,
            r_free_before_gb: None,
            r_free_after_gb: None,
            items: Vec::new(),
            backfilled: false,
        }
    }
}

#[must_use]
pub fn gc_ledger_path(out_dir: &Path) -> PathBuf {
    out_dir.join("logs").join("gc-ledger.jsonl")
}

fn single_run_log_ref(log_name: &str) -> bool {
    log_name.starts_with("clean-")
        || log_name.starts_with("auto-gc-")
        || log_name.starts_with("uac-")
}

fn log_base_name(log_ref: &str) -> String {
    let fname = Path::new(log_ref)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    fname.strip_suffix(".gz").unwrap_or(fname).to_owned()
}

/// Drive bucket classification matching `Get-MaintGcDriveKey`.
#[must_use]
pub fn gc_drive_key(path: &str, hint: &str) -> String {
    let p = path.trim();
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let ch = (bytes[0] as char).to_ascii_uppercase();
        return match ch {
            'C' => "C",
            'R' => "R",
            'E' => "E",
            'D' => "D",
            _ => "OTHER",
        }
        .to_owned();
    }
    let hl = hint.to_ascii_lowercase();
    if hint.contains("R盘")
        || hl.contains("[r:]")
        || hl.contains(r"r:\")
        || hint.contains("cargo构建裁枝")
        || hint.contains("增量会话裁枝")
        || hint.contains("Nightly隔离桶")
        || hint.contains("uv 缓存")
    {
        return "R".to_owned();
    }
    if hl.contains("[c:]")
        || hl.contains(r"c:\")
        || hint.contains("多助手冷库")
        || hint.contains("浏览器/诊断")
        || hint.contains("临时包")
        || hint.contains("空壳")
        || hint.contains("swap残留")
        || [
            "temp",
            "crashdumps",
            "gemini",
            "zcode",
            ".workbuddy",
            "openviking",
            "_npx",
            "scoop",
            "vs code",
            "antigravity",
            "systemp",
            "winupdate",
            "nvidia",
        ]
        .iter()
        .any(|k| hl.contains(k))
        || hint.contains("Cargo已解压源码")
    {
        return "C".to_owned();
    }
    "OTHER".to_owned()
}

/// Category inference matching `Get-MaintGcCategoryFromTitle`.
#[must_use]
pub fn gc_category_from_title(title: &str, fallback: &str) -> String {
    let contains_any = |needles: &[&str]| needles.iter().any(|n| title.contains(n));
    if title.contains("Cargo构建裁枝") {
        return "CargoSweep".to_owned();
    }
    if title.contains("增量会话裁枝") {
        return "IncrementalPrune".to_owned();
    }
    if contains_any(&["孤儿", "Orphan"]) && (title.contains("桶") || title.contains("Orphan")) {
        return "OrphanBucket".to_owned();
    }
    if title.contains("Nightly") {
        return "NightlyCache".to_owned();
    }
    if title.contains("proc-macro-srv") {
        return "ProcMacroSrv".to_owned();
    }
    if (title.contains("Gemini") && title.contains("LZX")) || title.contains("Gemini >3d 冷会话")
    {
        return "GeminiNtfsCompact".to_owned();
    }
    if title.contains("多助手冷库") && title.contains("LZX") {
        return "AgentNtfsCompact".to_owned();
    }
    if title.contains("Gemini scratch Rust target") {
        return "GeminiBuildTarget".to_owned();
    }
    if title.contains("Gemini") && title.contains("transcript_full") {
        return "GeminiTranscriptFull".to_owned();
    }
    if title.contains("Gemini") && title.contains("步骤分片") {
        return "GeminiSysGenShards".to_owned();
    }
    if title.contains("Gemini") && title.contains("scratch 临时") {
        return "GeminiScratch".to_owned();
    }
    if title.contains("Gemini CLI 旧升级包") {
        return "GeminiOldBin".to_owned();
    }
    if title.contains("Gemini 孤儿临时文件") {
        return "GeminiTmpOrphans".to_owned();
    }
    if title.contains("OpenViking") {
        return "OpenVikingPending".to_owned();
    }
    if title.contains("ZCode") {
        return "ZCodeCacheAndRollout".to_owned();
    }
    if (title.contains("sccache") && title.contains("裁枝")) || title.contains("SccacheTrim") {
        return "SccacheTrim".to_owned();
    }
    if (title.contains("Gradle") && title.contains("缓存")) || title.contains("GradleCache") {
        return "GradleCache".to_owned();
    }
    if contains_any(&["Cargo已解压源码", "npm _npx", "Scoop", "uv 缓存"]) {
        return "ToolchainCache".to_owned();
    }
    if title.contains("VS Code") {
        return "ToolExt".to_owned();
    }
    if contains_any(&[".workbuddy", "Antigravity 旧运行日志"]) {
        return "ToolLogs".to_owned();
    }
    if contains_any(&["Temp", "swap残留", "CrashDumps", "空壳"]) {
        return "Temp".to_owned();
    }
    fallback.to_owned()
}

/// Category mapping for Invoke-Clean log backfill (`Get-MaintGcCleanCategoryName`).
#[must_use]
pub fn gc_clean_category_name(cat_code: &str, path: &str) -> String {
    let low = path.to_ascii_lowercase();
    if low.contains("proc-macro-srv") {
        return "ProcMacroSrv".to_owned();
    }
    if low.contains(r"\cargo-build\")
        || low.ends_with(r"\cargo-build")
        || low.contains(r"\cargo-build-nightly\")
        || low.ends_with(r"\cargo-build-nightly")
        || low.contains(r"\target\")
        || low.ends_with(r"\target")
    {
        return "CargoBuildTarget".to_owned();
    }
    match cat_code.to_ascii_uppercase().as_str() {
        "A1" | "A15" => "Temp".to_owned(),
        "A3" => "VSCodeCacheExt".to_owned(),
        "A4" => "ToolchainCache".to_owned(),
        "A8" => "AppUpdaterCache".to_owned(),
        "A10" => "IdeServerCache".to_owned(),
        "A12" => "CrashDumpTmp".to_owned(),
        "A13" => "BrowserElectronCache".to_owned(),
        "B4" => "CodexTempCache".to_owned(),
        _ => {
            if low.contains(r"\.codex\") {
                "CodexTempCache".to_owned()
            } else if low.contains(r"\temp\") {
                "Temp".to_owned()
            } else {
                "ExplicitPathClean".to_owned()
            }
        }
    }
}

fn parse_gc_num(s: &str) -> f64 {
    s.trim().replace(',', "").parse::<f64>().unwrap_or(0.0)
}

fn normalize_double_map(src: &BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for (k, &v) in src {
        let rv = round_n(v, 2);
        if rv > 0.0 {
            out.insert(k.clone(), rv);
        }
    }
    out
}

/// Append a single deduplicated GC event into `logs\gc-ledger.jsonl` under `GcLedger` mutex (`Write-MaintGcEvent`).
pub fn write_maint_gc_event(
    out_dir: &Path,
    main_dir: &Path,
    mut ev: GcLedgerEvent,
) -> Result<bool> {
    let lp = gc_ledger_path(out_dir);
    let dt = parse_utc_flex(&ev.ts).unwrap_or_else(Utc::now);
    ev.schema = 1;
    ev.ts = dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    ev.day = dt.format("%Y-%m-%d").to_string();
    ev.disk_reclaimed_mb = round_n(ev.disk_reclaimed_mb.max(0.0), 2);
    ev.mem_reclaimed_mb = round_n(ev.mem_reclaimed_mb.max(0.0), 2);
    ev.vram_reclaimed_mb = round_n(ev.vram_reclaimed_mb.max(0.0), 2);
    ev.by_drive_mb = normalize_double_map(&ev.by_drive_mb);
    ev.by_category_mb = normalize_double_map(&ev.by_category_mb);
    ev.items.truncate(16);
    for it in &mut ev.items {
        it.mb = round_n(it.mb, 2);
        if it.cat.is_empty() {
            it.cat = "Other".to_owned();
        }
        if it.drive.is_empty() {
            it.drive = "C".to_owned();
        }
    }

    let max_rows = LoggingPolicy::load_or_default(main_dir)
        .gc_ledger_max_rows
        .max(100);
    let log_base = log_base_name(&ev.log_ref);
    let mtx = named_mutex_key("GcLedger");

    with_named_mutex(&mtx, 1500, || {
        let mut existing: Vec<String> = Vec::new();
        let mut seen_evt: HashSet<String> = HashSet::new();
        let mut seen_op: HashSet<String> = HashSet::new();
        let mut seen_log: HashSet<String> = HashSet::new();

        if let Ok(lines) = read_any_log_lines(&lp) {
            for ln in lines {
                if ln.trim().is_empty() {
                    continue;
                }
                if let Ok(o) = serde_json::from_str::<GcLedgerEvent>(&ln) {
                    if !o.event_id.is_empty() {
                        seen_evt.insert(o.event_id.to_ascii_lowercase());
                    }
                    if !o.op_id.is_empty() {
                        seen_op.insert(
                            format!("{}|{}|{}", o.source, o.mode, o.op_id).to_ascii_lowercase(),
                        );
                    }
                    if !o.log_ref.is_empty() {
                        let lb = log_base_name(&o.log_ref);
                        if single_run_log_ref(&lb) {
                            seen_log.insert(lb.to_ascii_lowercase());
                        }
                    }
                }
                existing.push(ln);
            }
        }
        let op_key = if ev.op_id.is_empty() {
            String::new()
        } else {
            format!("{}|{}|{}", ev.source, ev.mode, ev.op_id).to_ascii_lowercase()
        };
        if seen_evt.contains(&ev.event_id.to_ascii_lowercase())
            || (!op_key.is_empty() && seen_op.contains(&op_key))
            || (single_run_log_ref(&log_base) && seen_log.contains(&log_base.to_ascii_lowercase()))
        {
            return Ok(false);
        }

        existing.push(serde_json::to_string(&ev)?);
        if existing.len() > max_rows {
            existing = existing.split_off(existing.len() - max_rows);
        }
        write_atomic_utf8(&lp, &format!("{}\n", existing.join("\n")))?;
        Ok(true)
    })
}

fn read_maint_gc_ledger(out_dir: &Path) -> Vec<GcLedgerEvent> {
    let lp = gc_ledger_path(out_dir);
    let Ok(lines) = read_any_log_lines(&lp) else {
        return Vec::new();
    };
    let mut rows: Vec<GcLedgerEvent> = lines
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<GcLedgerEvent>(&l).ok())
        .filter(|e| !e.ts.is_empty())
        .collect();
    rows.sort_by(|a, b| a.ts.cmp(&b.ts));
    rows
}

struct BackfillRegexes {
    clean_hdr_m1: Regex,
    clean_cat: Regex,
    clean_res: Regex,
    clean_done: Regex,
    ag_start: Regex,
    ag_exec: Regex,
    ag_done: Regex,
    uac_start: Regex,
    uac_item: Regex,
    uac_post_m1: Regex,
    uac_done: Regex,
}

fn backfill_rxs() -> &'static BackfillRegexes {
    static RX: OnceLock<BackfillRegexes> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| BackfillRegexes {
        clean_hdr_m1: Regex::new(r"M1_before=([\d.]+)\s*GB").expect("static regex"),
        clean_cat: Regex::new(r"---\s*Category\s+([A-Za-z0-9_]+)\s*---").expect("static regex"),
        clean_res: Regex::new(r"RESULT\s+([\d,.]+)\s+->\s+([\d,.]+)\s+MB\s+\(skipped=\d+\)\s+(.+)$")
            .expect("static regex"),
        clean_done: Regex::new(r"^\[([^\]]+)\].*DONE\s+M1_after=([\d.]+)\s*GB").expect("static regex"),
        ag_start: Regex::new(r"Auto-GC START.*C_Free=([\d.]+)\s*GB,\s*R_Free=([\d.]+)\s*GB")
            .expect("static regex"),
        ag_exec: Regex::new(
            r"EXECUTED\s+\[([^\]]+)\]\s+([^|]+)\|\s*([\d,.]+)\s*->\s*([\d,.]+)\s*MB\s*\(reclaimed=([\d,.]+)\s*MB\)",
        )
        .expect("static regex"),
        ag_done: Regex::new(r"^\[([^\]]+)\].*Auto-GC DONE\s*\(Mode=([^,)]+)").expect("static regex"),
        uac_start: Regex::new(r"^UAC_START\s+\S+(?:\s+opId=(\S+))?").expect("static regex"),
        uac_item: Regex::new(r"^(SysTemp|WinUpdate|NV\s+\S+):\s*([\d,.]+)->([\d,.]+)MB")
            .expect("static regex"),
        uac_post_m1: Regex::new(r"^M1_POST_UAC=([\d.]+)\s*GB").expect("static regex"),
        uac_done: Regex::new(r"^UAC_DONE\s+(\S+)").expect("static regex"),
    })
}

fn resolve_log_ts(line_ts: &str, path: &Path) -> DateTime<Utc> {
    if let Some(dt) = parse_utc_flex(line_ts) {
        return dt;
    }
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(Utc::now)
}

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
    _main_dir: &Path,
    force_rescan: bool,
) -> Result<GcSyncSummary> {
    let log_dir = out_dir.join("logs");
    let lp = gc_ledger_path(out_dir);
    if !log_dir.is_dir() {
        return Ok(GcSyncSummary { added: 0, total: 0 });
    }

    let sync_state_path = log_dir.join("gc-sync-state.json");
    let mut archive_fps: BTreeMap<String, String> = BTreeMap::new();
    if !force_rescan {
        if let Ok(raw) = std::fs::read_to_string(&sync_state_path) {
            let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
            if let Ok(ss) = serde_json::from_str::<GcSyncState>(trimmed) {
                archive_fps = ss.archives;
            }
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
        let mut v: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&log_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_string_lossy().into_owned();
                if p.is_file() && name.starts_with(prefix) {
                    let mt = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    Some((mt, p))
                } else {
                    None
                }
            })
            .collect();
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
            items.sort_by(|a, b| b.mb.total_cmp(&a.mb));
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
                c_free_before_gb: c_b,
                c_free_after_gb: c_a,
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
            items.sort_by(|a, b| b.mb.total_cmp(&a.mb));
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
                c_free_before_gb: c_b,
                r_free_before_gb: r_b,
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
                c_free_after_gb: c_a,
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
            updated: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            archives: archive_fps,
        };
        if let Ok(js) = serde_json::to_string(&ss) {
            let _ = write_atomic_utf8(&sync_state_path, &format!("{js}\n"));
        }
    }

    let pending = dedup.pending;
    let added = pending.len();
    if added > 0 {
        let mtx = named_mutex_key("GcLedger");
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
            let lines: Vec<String> = all
                .iter()
                .filter_map(|e| serde_json::to_string(e).ok())
                .collect();
            write_atomic_utf8(&lp, &format!("{}\n", lines.join("\n")))?;
            Ok(())
        })?;
    }

    Ok(GcSyncSummary {
        added,
        total: current_rows.len() + added,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct GcDriveTotals {
    #[serde(rename = "C_Gb")]
    pub c_gb: f64,
    #[serde(rename = "R_Gb")]
    pub r_gb: f64,
    #[serde(rename = "Other_Gb")]
    pub other_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcSourceSummary {
    pub source: String,
    pub runs: usize,
    #[serde(rename = "diskGb")]
    pub disk_gb: f64,
    #[serde(rename = "cGb")]
    pub c_gb: f64,
    #[serde(rename = "rGb")]
    pub r_gb: f64,
    #[serde(rename = "memGb")]
    pub mem_gb: f64,
    #[serde(rename = "vramGb")]
    pub vram_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcCategorySummary {
    pub category: String,
    pub realm: String,
    pub drives: Vec<String>,
    pub mb: f64,
    pub gb: f64,
    #[serde(rename = "sharePct")]
    pub share_pct: f64,
    pub count: usize,
    #[serde(rename = "maxMb")]
    pub max_mb: f64,
    #[serde(rename = "lastTs")]
    pub last_ts: String,
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcDailyPoint {
    pub day: String,
    #[serde(rename = "diskRuns")]
    pub disk_runs: usize,
    #[serde(rename = "memRuns")]
    pub mem_runs: usize,
    #[serde(rename = "diskGb")]
    pub disk_gb: f64,
    #[serde(rename = "diskMb")]
    pub disk_mb: f64,
    #[serde(rename = "cGb")]
    pub c_gb: f64,
    #[serde(rename = "rGb")]
    pub r_gb: f64,
    #[serde(rename = "lzxMb")]
    pub lzx_mb: f64,
    #[serde(rename = "cumDiskGb")]
    pub cum_disk_gb: f64,
    #[serde(rename = "cumCGb")]
    pub cum_c_gb: f64,
    #[serde(rename = "cumRGb")]
    pub cum_r_gb: f64,
    #[serde(rename = "cumLzxGb")]
    pub cum_lzx_gb: f64,
    #[serde(rename = "memMb")]
    pub mem_mb: f64,
    #[serde(rename = "vramMb")]
    pub vram_mb: f64,
    #[serde(rename = "cumMemVramGb")]
    pub cum_mem_vram_gb: f64,
    pub orphans: i64,
    #[serde(rename = "cFreeEndGb")]
    pub c_free_end_gb: Option<f64>,
    #[serde(rename = "rFreeEndGb")]
    pub r_free_end_gb: Option<f64>,
    pub traces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcRecentRun {
    pub ts: String,
    pub source: String,
    pub mode: String,
    pub realm: String,
    pub drives: String,
    #[serde(rename = "diskMb")]
    pub disk_mb: f64,
    #[serde(rename = "memMb")]
    pub mem_mb: f64,
    #[serde(rename = "vramMb")]
    pub vram_mb: f64,
    #[serde(rename = "cFree")]
    pub c_free: String,
    #[serde(rename = "rFree")]
    pub r_free: String,
    #[serde(rename = "topItems")]
    pub top_items: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "logRef")]
    pub log_ref: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcInsight {
    pub code: String,
    pub sev: String,
    pub msg: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcSummary {
    #[serde(rename = "daysObserved")]
    pub days_observed: usize,
    #[serde(rename = "firstDay")]
    pub first_day: Option<String>,
    #[serde(rename = "lastDay")]
    pub last_day: Option<String>,
    #[serde(rename = "totalEvents")]
    pub total_events: usize,
    #[serde(rename = "diskRuns")]
    pub disk_runs: usize,
    #[serde(rename = "memRuns")]
    pub mem_runs: usize,
    #[serde(rename = "cumDiskGb")]
    pub cum_disk_gb: f64,
    #[serde(rename = "cumDiskMb")]
    pub cum_disk_mb: f64,
    #[serde(rename = "cumCGb")]
    pub cum_c_gb: f64,
    #[serde(rename = "cumRGb")]
    pub cum_r_gb: f64,
    #[serde(rename = "cumOtherGb")]
    pub cum_other_gb: f64,
    #[serde(rename = "cumLzxGb")]
    pub cum_lzx_gb: f64,
    #[serde(rename = "cumMemGb")]
    pub cum_mem_gb: f64,
    #[serde(rename = "cumVramGb")]
    pub cum_vram_gb: f64,
    #[serde(rename = "orphansPruned")]
    pub orphans_pruned: i64,
    #[serde(rename = "last24hDiskGb")]
    pub last_24h_disk_gb: f64,
    #[serde(rename = "last7dDiskGb")]
    pub last_7d_disk_gb: f64,
    #[serde(rename = "avgDaily7dGb")]
    pub avg_daily_7d_gb: f64,
    #[serde(rename = "last24hMemGb")]
    pub last_24h_mem_gb: f64,
    #[serde(rename = "last7dMemGb")]
    pub last_7d_mem_gb: f64,
    #[serde(rename = "liveCFreeGb")]
    pub live_c_free_gb: Option<f64>,
    #[serde(rename = "liveRFreeGb")]
    pub live_r_free_gb: Option<f64>,
    pub watermark: String,
    #[serde(rename = "pendingSafeGb")]
    pub pending_safe_gb: Option<f64>,
    #[serde(rename = "pendingTotalGb")]
    pub pending_total_gb: Option<f64>,
    #[serde(rename = "autoGcUpdatedAt")]
    pub auto_gc_updated_at: Option<String>,
    #[serde(rename = "rBurnRateGbDay")]
    pub r_burn_rate_gb_day: Option<f64>,
    #[serde(rename = "rDaysToYellow")]
    pub r_days_to_yellow: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GcAnalytics {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub contract: String,
    pub summary: GcSummary,
    #[serde(rename = "byDrive")]
    pub by_drive: GcDriveTotals,
    #[serde(rename = "bySource")]
    pub by_source: Vec<GcSourceSummary>,
    #[serde(rename = "byCategory")]
    pub by_category: Vec<GcCategorySummary>,
    #[serde(rename = "dailySeries")]
    pub daily_series: Vec<GcDailyPoint>,
    #[serde(rename = "recentRuns")]
    pub recent_runs: Vec<GcRecentRun>,
    pub insights: Vec<GcInsight>,
}

/// Compute multi-day GC analytics across disk, LZX, RAM & VRAM (`Get-MaintGcAnalytics`).
pub fn get_maint_gc_analytics(
    out_dir: &Path,
    main_dir: &Path,
    sync_history: bool,
    recent_limit: usize,
) -> Result<GcAnalytics> {
    if sync_history || !gc_ledger_path(out_dir).is_file() {
        sync_maint_gc_history(out_dir, main_dir, false)?;
    }

    let rep_dir = out_dir.join("reports");
    let rows = read_maint_gc_ledger(out_dir);
    let now_utc = Utc::now();
    let cut_24h = now_utc - chrono::Duration::hours(24);
    let cut_7d = now_utc - chrono::Duration::days(7);

    struct VolDaySnap {
        ts: String,
        c: Option<f64>,
        r: Option<f64>,
    }
    struct VolPt {
        ts: String,
        dt: DateTime<Utc>,
        r_free: Option<f64>,
    }
    let mut vol_by_day: BTreeMap<String, VolDaySnap> = BTreeMap::new();
    let mut vol_series: Vec<VolPt> = Vec::new();
    let mut add_vol_snap = |ts_raw: &str, c_free: Option<f64>, r_free: Option<f64>| {
        let Some(dt) = parse_utc_flex(ts_raw) else {
            return;
        };
        let ts_iso = dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let day = dt.format("%Y-%m-%d").to_string();
        let cur = vol_by_day.entry(day).or_insert_with(|| VolDaySnap {
            ts: ts_iso.clone(),
            c: c_free,
            r: r_free,
        });
        if ts_iso >= cur.ts {
            cur.ts = ts_iso.clone();
            if c_free.is_some() {
                cur.c = c_free;
            }
            if r_free.is_some() {
                cur.r = r_free;
            }
        } else {
            if cur.c.is_none() && c_free.is_some() {
                cur.c = c_free;
            }
            if cur.r.is_none() && r_free.is_some() {
                cur.r = r_free;
            }
        }
        vol_series.push(VolPt {
            ts: ts_iso,
            dt,
            r_free,
        });
    };

    for e in &rows {
        let c_v = e.c_free_after_gb.or(e.c_free_before_gb);
        let r_v = e.r_free_after_gb.or(e.r_free_before_gb);
        if c_v.is_some() || r_v.is_some() {
            add_vol_snap(&e.ts, c_v, r_v);
        }
    }
    for fname in ["history-metrics.jsonl", "runtime-trend.jsonl"] {
        if let Ok(lines) = read_any_log_lines(&rep_dir.join(fname)) {
            for ln in lines {
                let Ok(jo) = serde_json::from_str::<Value>(&ln) else {
                    continue;
                };
                let Some(ts_s) = val_str(&jo, "ts") else {
                    continue;
                };
                let cf = val_f64(&jo, "cFreeGb");
                let rf = val_f64(&jo, "rFreeGb");
                if cf.is_some() || rf.is_some() {
                    add_vol_snap(&ts_s, cf, rf);
                }
            }
        }
    }

    let live_c = query_drive_free_gb("C:\\");
    let live_r = query_drive_free_gb("R:\\");
    if live_c.is_some() || live_r.is_some() {
        add_vol_snap(
            &now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            live_c,
            live_r,
        );
    }

    #[derive(Default)]
    struct DayAcc {
        disk_runs: usize,
        mem_runs: usize,
        disk_mb: f64,
        c_mb: f64,
        r_mb: f64,
        lzx_mb: f64,
        mem_mb: f64,
        vram_mb: f64,
        orphans: i64,
        traces: BTreeSet<String>,
    }
    #[derive(Default)]
    struct SrcAcc {
        source: String,
        runs: usize,
        disk_mb: f64,
        c_mb: f64,
        r_mb: f64,
        mem_mb: f64,
        vram_mb: f64,
    }
    struct CatAcc {
        category: String,
        realm: String,
        mb: f64,
        count: usize,
        max_mb: f64,
        last_ts: String,
        drives: BTreeSet<String>,
        samples: Vec<String>,
    }

    let mut day_map: BTreeMap<String, DayAcc> = BTreeMap::new();
    let mut drive_acc: HashMap<String, f64> = HashMap::new();
    let mut cat_acc: HashMap<String, CatAcc> = HashMap::new();
    let mut src_acc: HashMap<String, SrcAcc> = HashMap::new();
    let (mut tot_disk_mb, mut tot_lzx_mb, mut tot_mem_mb, mut tot_vram_mb) = (0.0, 0.0, 0.0, 0.0);
    let mut tot_orphans = 0i64;
    let (mut last24_disk_mb, mut last7d_disk_mb, mut last24_mem_mb, mut last7d_mem_mb) =
        (0.0, 0.0, 0.0, 0.0);
    let (mut disk_runs, mut mem_runs) = (0usize, 0usize);
    let mut last_r_gc_ts: Option<DateTime<Utc>> = None;

    for e in &rows {
        let dm = day_map.entry(e.day.clone()).or_default();
        let trace_ref = if !e.op_id.is_empty() {
            e.op_id.clone()
        } else if !e.log_ref.is_empty() {
            Path::new(&e.log_ref)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned()
        } else {
            e.source.clone()
        };
        if !trace_ref.is_empty() {
            dm.traces.insert(trace_ref);
        }
        let sa = src_acc.entry(e.source.clone()).or_insert_with(|| SrcAcc {
            source: e.source.clone(),
            ..Default::default()
        });
        sa.runs += 1;

        let dt = parse_utc_flex(&e.ts);
        let ts_iso = dt
            .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(|| e.ts.clone());

        if e.disk_reclaimed_mb > 0.0 || e.realm == "DISK" {
            disk_runs += 1;
            dm.disk_runs += 1;
            tot_disk_mb += e.disk_reclaimed_mb;
            dm.disk_mb += e.disk_reclaimed_mb;
            sa.disk_mb += e.disk_reclaimed_mb;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    last24_disk_mb += e.disk_reclaimed_mb;
                }
                if d_utc >= cut_7d {
                    last7d_disk_mb += e.disk_reclaimed_mb;
                }
            }
            for (dk, &dv) in &e.by_drive_mb {
                *drive_acc.entry(dk.clone()).or_insert(0.0) += dv;
                if dk == "C" {
                    dm.c_mb += dv;
                    sa.c_mb += dv;
                } else if dk == "R" {
                    dm.r_mb += dv;
                    sa.r_mb += dv;
                    if dv >= 50.0 {
                        if let Some(d_utc) = dt {
                            last_r_gc_ts = Some(d_utc);
                        }
                    }
                }
            }
            for (ck, &cv) in &e.by_category_mb {
                if ck.contains("NtfsCompact") {
                    tot_lzx_mb += cv;
                    dm.lzx_mb += cv;
                }
                let ca = cat_acc.entry(ck.clone()).or_insert_with(|| CatAcc {
                    category: ck.clone(),
                    realm: "DISK".to_owned(),
                    mb: 0.0,
                    count: 0,
                    max_mb: 0.0,
                    last_ts: ts_iso.clone(),
                    drives: BTreeSet::new(),
                    samples: Vec::new(),
                });
                ca.mb += cv;
                ca.count += 1;
                if cv > ca.max_mb {
                    ca.max_mb = cv;
                }
                if ts_iso > ca.last_ts {
                    ca.last_ts = ts_iso.clone();
                }
            }
            for it in &e.items {
                let ck = if it.cat.is_empty() {
                    "Other"
                } else {
                    it.cat.as_str()
                };
                if let Some(ca) = cat_acc.get_mut(ck) {
                    if !it.drive.is_empty() {
                        ca.drives.insert(it.drive.clone());
                    }
                    if !it.target.is_empty()
                        && ca.samples.len() < 2
                        && !ca.samples.contains(&it.target)
                    {
                        ca.samples.push(it.target.clone());
                    }
                }
            }
        }
        if e.mem_reclaimed_mb > 0.0
            || e.vram_reclaimed_mb > 0.0
            || e.orphans_pruned > 0
            || e.realm == "MEM"
        {
            mem_runs += 1;
            dm.mem_runs += 1;
            tot_mem_mb += e.mem_reclaimed_mb;
            tot_vram_mb += e.vram_reclaimed_mb;
            tot_orphans += e.orphans_pruned;
            dm.mem_mb += e.mem_reclaimed_mb;
            dm.vram_mb += e.vram_reclaimed_mb;
            dm.orphans += e.orphans_pruned;
            sa.mem_mb += e.mem_reclaimed_mb;
            sa.vram_mb += e.vram_reclaimed_mb;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    last24_mem_mb += e.mem_reclaimed_mb + e.vram_reclaimed_mb;
                }
                if d_utc >= cut_7d {
                    last7d_mem_mb += e.mem_reclaimed_mb + e.vram_reclaimed_mb;
                }
            }
            for (ck, &cv) in &e.by_category_mb {
                let ca = cat_acc.entry(ck.clone()).or_insert_with(|| CatAcc {
                    category: ck.clone(),
                    realm: "MEM".to_owned(),
                    mb: 0.0,
                    count: 0,
                    max_mb: 0.0,
                    last_ts: ts_iso.clone(),
                    drives: BTreeSet::new(),
                    samples: Vec::new(),
                });
                ca.mb += cv;
                ca.count += 1;
                if cv > ca.max_mb {
                    ca.max_mb = cv;
                }
                if ts_iso > ca.last_ts {
                    ca.last_ts = ts_iso.clone();
                }
            }
        }
    }

    for vd in vol_by_day.keys() {
        day_map.entry(vd.clone()).or_insert_with(|| DayAcc {
            traces: BTreeSet::from(["audit/trend".to_owned()]),
            ..Default::default()
        });
    }

    let (mut cum_disk, mut cum_c, mut cum_r, mut cum_lzx, mut cum_mem, mut cum_vram) =
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut daily_series = Vec::new();
    for (day, dm) in &day_map {
        cum_disk += dm.disk_mb;
        cum_c += dm.c_mb;
        cum_r += dm.r_mb;
        cum_lzx += dm.lzx_mb;
        cum_mem += dm.mem_mb;
        cum_vram += dm.vram_mb;
        let vs = vol_by_day.get(day);
        daily_series.push(GcDailyPoint {
            day: day.clone(),
            disk_runs: dm.disk_runs,
            mem_runs: dm.mem_runs,
            disk_gb: round_n(dm.disk_mb / 1024.0, 2),
            disk_mb: round_n(dm.disk_mb, 1),
            c_gb: round_n(dm.c_mb / 1024.0, 2),
            r_gb: round_n(dm.r_mb / 1024.0, 2),
            lzx_mb: round_n(dm.lzx_mb, 1),
            cum_disk_gb: round_n(cum_disk / 1024.0, 2),
            cum_c_gb: round_n(cum_c / 1024.0, 2),
            cum_r_gb: round_n(cum_r / 1024.0, 2),
            cum_lzx_gb: round_n(cum_lzx / 1024.0, 2),
            mem_mb: round_n(dm.mem_mb, 1),
            vram_mb: round_n(dm.vram_mb, 1),
            cum_mem_vram_gb: round_n((cum_mem + cum_vram) / 1024.0, 2),
            orphans: dm.orphans,
            c_free_end_gb: vs.and_then(|s| s.c),
            r_free_end_gb: vs.and_then(|s| s.r),
            traces: dm.traces.iter().take(4).cloned().collect(),
        });
    }

    // R:\ burn rate & days to YELLOW (35 GB)
    let mut ordered_vol: Vec<&VolPt> = vol_series
        .iter()
        .filter(|v| v.r_free.is_some() && (now_utc - v.dt).num_seconds() <= 7 * 86_400)
        .collect();
    ordered_vol.sort_by(|a, b| a.ts.cmp(&b.ts));
    let mut r_burn_per_day = None;
    let mut r_days_to_yellow = None;
    if ordered_vol.len() >= 2 {
        if let Some(live_r_v) = live_r {
            let mut used_post_gc = false;
            if let Some(lgc) = last_r_gc_ts {
                if let Some(anchor) = ordered_vol.iter().find(|v| v.dt >= lgc) {
                    let post_days = (now_utc - anchor.dt).num_seconds() as f64 / 86_400.0;
                    let post_drop = anchor.r_free.unwrap_or(0.0) - live_r_v;
                    if post_days >= 0.25 && post_drop > 0.3 {
                        r_burn_per_day = Some(round_n(post_drop / post_days, 2));
                        used_post_gc = true;
                    }
                }
            }
            if !used_post_gc {
                let obs_days = (now_utc - ordered_vol[0].dt).num_seconds() as f64 / 86_400.0;
                if obs_days >= 0.25 {
                    let mut net_consume = 0.0;
                    let mut active_span = 0.0;
                    for pair in ordered_vol.windows(2) {
                        let dt_step = (pair[1].dt - pair[0].dt).num_seconds() as f64 / 86_400.0;
                        if dt_step <= 0.0 {
                            continue;
                        }
                        let d_r = pair[0].r_free.unwrap_or(0.0) - pair[1].r_free.unwrap_or(0.0);
                        if d_r < -0.25 {
                            continue;
                        }
                        net_consume += d_r;
                        active_span += dt_step;
                    }
                    if active_span >= 0.25 && net_consume > 0.3 {
                        r_burn_per_day = Some(round_n(net_consume / active_span, 2));
                    }
                }
            }
            if let Some(burn) = r_burn_per_day {
                if burn > 0.01 {
                    let headroom = live_r_v - 35.0;
                    r_days_to_yellow = Some(if headroom <= 0.0 {
                        0.0
                    } else {
                        round_n(headroom / burn, 1)
                    });
                }
            }
        }
    }

    let (mut pending_safe_gb, mut pending_total_gb, mut watermark, mut ag_gen) =
        (None, None, "UNKNOWN".to_owned(), None);
    if let Ok(ag_raw) = std::fs::read_to_string(rep_dir.join("autogc-latest.json")) {
        if let Ok(ag) =
            serde_json::from_str::<Value>(ag_raw.strip_prefix('\u{FEFF}').unwrap_or(&ag_raw))
        {
            if let Some(sum) = ag.get("summary") {
                pending_safe_gb = val_f64(sum, "safeImmediateGb");
                pending_total_gb = val_f64(sum, "reclaimableGb");
            }
            if let Some(w) = val_str(&ag, "watermark") {
                watermark = w;
            }
            ag_gen = val_str(&ag, "generatedAt")
                .and_then(|s| parse_utc_flex(&s))
                .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        }
    }

    let mut cats: Vec<CatAcc> = cat_acc.into_values().collect();
    cats.sort_by(|a, b| b.mb.total_cmp(&a.mb));
    let by_category: Vec<GcCategorySummary> = cats
        .into_iter()
        .map(|c| {
            let denom = if c.realm == "DISK" {
                tot_disk_mb
            } else {
                (tot_mem_mb + tot_vram_mb).max(1.0)
            };
            GcCategorySummary {
                category: c.category,
                realm: c.realm,
                drives: c.drives.into_iter().collect(),
                mb: round_n(c.mb, 1),
                gb: round_n(c.mb / 1024.0, 2),
                share_pct: if denom > 0.0 {
                    round_n(c.mb / denom * 100.0, 1)
                } else {
                    0.0
                },
                count: c.count,
                max_mb: round_n(c.max_mb, 1),
                last_ts: c.last_ts,
                samples: c.samples,
            }
        })
        .collect();

    let mut srcs: Vec<SrcAcc> = src_acc.into_values().collect();
    srcs.sort_by(|a, b| {
        b.disk_mb
            .total_cmp(&a.disk_mb)
            .then_with(|| b.mem_mb.total_cmp(&a.mem_mb))
    });
    let by_source: Vec<GcSourceSummary> = srcs
        .into_iter()
        .map(|s| GcSourceSummary {
            source: s.source,
            runs: s.runs,
            disk_gb: round_n(s.disk_mb / 1024.0, 2),
            c_gb: round_n(s.c_mb / 1024.0, 2),
            r_gb: round_n(s.r_mb / 1024.0, 2),
            mem_gb: round_n(s.mem_mb / 1024.0, 2),
            vram_gb: round_n(s.vram_mb / 1024.0, 2),
        })
        .collect();

    let skip_r = rows.len().saturating_sub(recent_limit);
    let mut recent_runs: Vec<GcRecentRun> = rows[skip_r..]
        .iter()
        .map(|e| {
            let drv_txt = if !e.by_drive_mb.is_empty() {
                e.by_drive_mb
                    .iter()
                    .map(|(k, v)| format!("{k}:{}M", round_n(*v, 1)))
                    .collect::<Vec<_>>()
                    .join(",")
            } else if e.realm == "MEM" {
                "MEM".to_owned()
            } else {
                "-".to_owned()
            };
            let top_txt = if !e.items.is_empty() {
                e.items
                    .iter()
                    .take(2)
                    .map(|it| format!("{}:{}M", it.cat, round_n(it.mb, 1)))
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                "-".to_owned()
            };
            let fmt_pair = |before: Option<f64>, after: Option<f64>| -> String {
                match (before, after) {
                    (Some(b), Some(a)) => format!("{b}->{a}G"),
                    (None, Some(a)) => format!("->{a}G"),
                    (Some(b), None) => format!("{b}G"),
                    _ => "-".to_owned(),
                }
            };
            GcRecentRun {
                ts: e.ts.clone(),
                source: e.source.clone(),
                mode: e.mode.clone(),
                realm: e.realm.clone(),
                drives: drv_txt,
                disk_mb: e.disk_reclaimed_mb,
                mem_mb: e.mem_reclaimed_mb,
                vram_mb: e.vram_reclaimed_mb,
                c_free: fmt_pair(e.c_free_before_gb, e.c_free_after_gb),
                r_free: fmt_pair(e.r_free_before_gb, e.r_free_after_gb),
                top_items: top_txt,
                op_id: e.op_id.clone(),
                log_ref: e.log_ref.clone(),
            }
        })
        .collect();
    recent_runs.sort_by(|a, b| b.ts.cmp(&a.ts));

    let mut insights = Vec::new();
    if let Some(days) = r_days_to_yellow {
        if days <= 2.0 {
            insights.push(GcInsight {
                code: "GC-RDRIVE-RUNWAY".to_owned(),
                sev: "S2_MEDIUM".to_owned(),
                msg: format!(
                    "R: Dev Drive 当前可用 {}GB（近期净耗 {}GB/d），预计 {days} 天触发 35GB YELLOW 水位",
                    live_r.unwrap_or(0.0),
                    r_burn_per_day.unwrap_or(0.0)
                ),
                cmd: r#"pwsh -NoProfile -File "$env:LOCALAPPDATA\PC-Maintenance\Invoke-AutoGc.ps1" -AgentSummary"#.to_owned(),
            });
        }
    }
    if let Some(safe) = pending_safe_gb {
        if safe > 0.5 {
            insights.push(GcInsight {
                code: "GC-SAFE-PENDING".to_owned(),
                sev: "S1_LOW".to_owned(),
                msg: format!(
                    "当前存在可直接清理的安全待回收缓存 {safe}GB（总可回收 {}GB）",
                    pending_total_gb.unwrap_or(safe)
                ),
                cmd: r#"pwsh -NoProfile -File "$env:LOCALAPPDATA\PC-Maintenance\Invoke-AutoGc.ps1" -AllSafe -Approve -AgentSummary"#.to_owned(),
            });
        }
    }
    if tot_lzx_mb >= 500.0 {
        insights.push(GcInsight {
            code: "GC-LZX-EFFICIENCY".to_owned(),
            sev: "S0_INFO".to_owned(),
            msg: format!(
                "NTFS LZX 无损透明压缩已累计净省 C: 盘 {} GB（零信息损失）",
                round_n(tot_lzx_mb / 1024.0, 2)
            ),
            cmd: String::new(),
        });
    }

    let c_mb_tot = *drive_acc.get("C").unwrap_or(&0.0);
    let r_mb_tot = *drive_acc.get("R").unwrap_or(&0.0);
    let e_mb_tot = *drive_acc.get("E").unwrap_or(&0.0);
    let d_mb_tot = *drive_acc.get("D").unwrap_or(&0.0);
    let oth_mb_tot = *drive_acc.get("OTHER").unwrap_or(&0.0);

    Ok(GcAnalytics {
        schema_version: "1.0".to_owned(),
        generated_at: now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        contract: "tz=UTC-ISO8601; units=GB/MB; dedup=eventId+opId+logRef; realms=DISK+MEM; traceableTo=gc-ledger.jsonl+rawLogs".to_owned(),
        summary: GcSummary {
            days_observed: daily_series.len(),
            first_day: daily_series.first().map(|d| d.day.clone()),
            last_day: daily_series.last().map(|d| d.day.clone()),
            total_events: rows.len(),
            disk_runs,
            mem_runs,
            cum_disk_gb: round_n(tot_disk_mb / 1024.0, 2),
            cum_disk_mb: round_n(tot_disk_mb, 1),
            cum_c_gb: round_n(c_mb_tot / 1024.0, 2),
            cum_r_gb: round_n(r_mb_tot / 1024.0, 2),
            cum_other_gb: round_n((e_mb_tot + d_mb_tot + oth_mb_tot) / 1024.0, 2),
            cum_lzx_gb: round_n(tot_lzx_mb / 1024.0, 2),
            cum_mem_gb: round_n(tot_mem_mb / 1024.0, 2),
            cum_vram_gb: round_n(tot_vram_mb / 1024.0, 2),
            orphans_pruned: tot_orphans,
            last_24h_disk_gb: round_n(last24_disk_mb / 1024.0, 2),
            last_7d_disk_gb: round_n(last7d_disk_mb / 1024.0, 2),
            avg_daily_7d_gb: round_n((last7d_disk_mb / 1024.0) / 7.0, 2),
            last_24h_mem_gb: round_n(last24_mem_mb / 1024.0, 2),
            last_7d_mem_gb: round_n(last7d_mem_mb / 1024.0, 2),
            live_c_free_gb: live_c,
            live_r_free_gb: live_r,
            watermark,
            pending_safe_gb,
            pending_total_gb,
            auto_gc_updated_at: ag_gen,
            r_burn_rate_gb_day: r_burn_per_day,
            r_days_to_yellow,
        },
        by_drive: GcDriveTotals {
            c_gb: round_n(c_mb_tot / 1024.0, 2),
            r_gb: round_n(r_mb_tot / 1024.0, 2),
            other_gb: round_n((e_mb_tot + d_mb_tot + oth_mb_tot) / 1024.0, 2),
        },
        by_source,
        by_category,
        daily_series,
        recent_runs,
        insights,
    })
}

pub struct BuiltGcTrendReport {
    pub analytics: GcAnalytics,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
    pub ledger_path: PathBuf,
}

/// Write `reports\gc-trend-latest.{json,md}` (`Build-MaintGcTrendReport`).
pub fn build_maint_gc_trend_report(
    out_dir: &Path,
    main_dir: &Path,
    sync_history: bool,
) -> Result<BuiltGcTrendReport> {
    let analytics = get_maint_gc_analytics(out_dir, main_dir, sync_history, 20)?;
    let rep_dir = out_dir.join("reports");
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let json_path = rep_dir.join("gc-trend-latest.json");
    let md_path = rep_dir.join("gc-trend-latest.md");
    let ledger_path = gc_ledger_path(out_dir);
    write_atomic_utf8(&json_path, &serde_json::to_string(&analytics)?)?;

    let s = &analytics.summary;
    let mut md = Vec::new();
    md.push(format!(
        "# 自动化 GC 累计回收与磁盘趋势分析报告 (v{} · UTC)",
        analytics.schema_version
    ));
    let first_d = s.first_day.as_deref().unwrap_or("-");
    let last_d = s.last_day.as_deref().unwrap_or("-");
    md.push(format!(
        "- 生成时间：{} ｜ 观测区间：**{first_d} .. {last_d}**（共 **{}** 天 · 有效台账 **{}** 笔：磁盘 `{}` 次 / 运行时内存 `{}` 次）",
        analytics.generated_at, s.days_observed, s.total_events, s.disk_runs, s.mem_runs
    ));
    md.push(format!("- 契约与口径：`{}`", analytics.contract));
    md.push(String::new());

    md.push("## 1. 核心累计指标总览 (Executive KPIs)".to_owned());
    md.push("| 维度 | 累计总回收 | C: 系统盘 | R: Dev Drive | 其他 / LZX无损 | 近 24h | 近 7d | 当前实时水位 / 预测 |".to_owned());
    md.push("|---|---:|---:|---:|---:|---:|---:|---|".to_owned());
    let mut live_disk_note = format!(
        "C={}GB · R={}GB ({})",
        s.live_c_free_gb
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.live_r_free_gb
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.watermark
    );
    if let Some(days) = s.r_days_to_yellow {
        live_disk_note.push_str(&format!(
            " · R耗率={}G/d, 预计{days}d触35G黄线",
            s.r_burn_rate_gb_day.unwrap_or(0.0)
        ));
    }
    md.push(format!(
        "| **磁盘空间 GC** | **{} GB** | {} GB | {} GB | NTFS LZX省 {} GB | {} GB | {} GB | {live_disk_note} |",
        s.cum_disk_gb, s.cum_c_gb, s.cum_r_gb, s.cum_lzx_gb, s.last_24h_disk_gb, s.last_7d_disk_gb
    ));
    md.push(format!(
        "| **内存 / 显存 GC** | **{} GB RAM + {} GB VRAM** | - | - | 孤儿进程={}个 | {} GB | {} GB | 待清理 Safe={}GB / 总={}GB |",
        s.cum_mem_gb,
        s.cum_vram_gb,
        s.orphans_pruned,
        s.last_24h_mem_gb,
        s.last_7d_mem_gb,
        s.pending_safe_gb.map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.pending_total_gb.map_or_else(|| "-".to_owned(), |v| v.to_string())
    ));
    md.push(String::new());

    let d14_skip = analytics.daily_series.len().saturating_sub(14);
    let daily14 = &analytics.daily_series[d14_skip..];
    if !daily14.is_empty() {
        let lbls: Vec<String> = daily14.iter().map(|d| d.day.clone()).collect();
        let cum_v: Vec<f64> = daily14.iter().map(|d| d.cum_disk_gb).collect();
        let c_fr_v: Vec<f64> = daily14.iter().filter_map(|d| d.c_free_end_gb).collect();
        let c_fr_l: Vec<String> = daily14
            .iter()
            .filter(|d| d.c_free_end_gb.is_some())
            .map(|d| d.day.clone())
            .collect();
        let r_fr_v: Vec<f64> = daily14.iter().filter_map(|d| d.r_free_end_gb).collect();
        let r_fr_l: Vec<String> = daily14
            .iter()
            .filter(|d| d.r_free_end_gb.is_some())
            .map(|d| d.day.clone())
            .collect();

        md.push("## 2. 趋势曲线与构成可视化 (Trend Curves & Attribution)".to_owned());
        md.push("```text".to_owned());
        md.extend(ascii_line_chart(&AsciiLineChartOpts {
            title: "【曲线 A】累计磁盘空间 GC 回收增长曲线 (Cumulative Disk Reclaimed GB)",
            labels: &lbls,
            values: &cum_v,
            unit: "GB",
            min_val: 0.0,
            threshold_val: None,
            threshold_label: "",
            height: 7,
        }));
        md.push(String::new());
        let max_daily = daily14.iter().map(|d| d.disk_gb).fold(1.0_f64, f64::max);
        md.push("【柱图 B】按日磁盘回收增量对比 (Daily Reclaimed GB: C盘 vs R盘)".to_owned());
        for row in daily14 {
            let bar = ascii_bar(row.disk_gb, max_daily, 24);
            md.push(format!(
                "{} │ {bar} {:6.2} GB  (C:{:5.2}G | R:{:5.2}G | LZX:{:6.1}M)",
                row.day, row.disk_gb, row.c_gb, row.r_gb, row.lzx_mb
            ));
        }
        if r_fr_v.len() >= 2 {
            md.push(String::new());
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title: "【曲线 C】R: Dev Drive 可用空间趋势 (R_Free GB · 黄线预警 35 GB)",
                labels: &r_fr_l,
                values: &r_fr_v,
                unit: "GB",
                min_val: 0.0,
                threshold_val: Some(35.0),
                threshold_label: "YELLOW_35G",
                height: 7,
            }));
        }
        if c_fr_v.len() >= 2 {
            md.push(String::new());
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title: "【曲线 D】C: 系统盘可用空间趋势 (C_Free GB · 健康线 100 GB)",
                labels: &c_fr_l,
                values: &c_fr_v,
                unit: "GB",
                min_val: 0.0,
                threshold_val: Some(100.0),
                threshold_label: "HEALTHY_100G",
                height: 6,
            }));
        }
        md.push("```".to_owned());
        md.push(String::new());
    }

    md.push("## 3. 可追溯统计表 (Traceable Analytics Tables)".to_owned());
    md.push("### 3.1 按日磁盘与内存 GC 累计统计表".to_owned());
    md.push("| 日期 (UTC) | 当日磁盘回收 | C盘回收 | R盘回收 | LZX无损省 | 累计磁盘GC | 内存/VRAM释放 | 当日收尾可用 (C:/R:) | 次数(D/M) | 追溯标识 |".to_owned());
    md.push("|---|---:|---:|---:|---:|---:|---:|:---:|:---:|---|".to_owned());
    for d in analytics.daily_series.iter().rev() {
        let mv_txt = if d.mem_mb > 0.0 || d.vram_mb > 0.0 {
            format!(
                "{}M / {}M",
                d.mem_mb.round() as i64,
                d.vram_mb.round() as i64
            )
        } else {
            "-".to_owned()
        };
        let cf_t = d
            .c_free_end_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v}G"));
        let rf_t = d
            .r_free_end_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v}G"));
        let tr_t = d
            .traces
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        md.push(format!(
            "| {} | {} GB | {} GB | {} GB | {} MB | **{} GB** | {mv_txt} | {cf_t} / {rf_t} | {}/{} | `{tr_t}` |",
            d.day, d.disk_gb, d.c_gb, d.r_gb, d.lzx_mb, d.cum_disk_gb, d.disk_runs, d.mem_runs
        ));
    }
    md.push(String::new());

    md.push("### 3.2 按清理类别与驱动器归因表".to_owned());
    md.push(
        "| 清理类别 | 领域 | 驱动器 | 累计回收 | 占比 | 次数 | 单次峰值 | 典型目标路径样本 |"
            .to_owned(),
    );
    md.push("|---|---|---|---:|---:|---:|---:|---|".to_owned());
    for c in analytics.by_category.iter().take(18) {
        let drv_s = if !c.drives.is_empty() {
            c.drives.join(",")
        } else if c.realm == "MEM" {
            "MEM".to_owned()
        } else {
            "-".to_owned()
        };
        let sz_s = if c.gb >= 0.1 {
            format!("{} GB", c.gb)
        } else {
            format!("{} MB", c.mb)
        };
        let smp = c
            .samples
            .first()
            .map_or_else(|| "-".to_owned(), |x| format!("`{}`", x.replace('|', "/")));
        md.push(format!(
            "| {} | {} | {drv_s} | **{sz_s}** | {}% | {} | {} MB | {smp} |",
            c.category, c.realm, c.share_pct, c.count, c.max_mb
        ));
    }
    md.push(String::new());

    md.push("### 3.3 按执行器来源分层统计表".to_owned());
    md.push(
        "| 执行来源 | 台账笔数 | 累计磁盘回收 | C盘 | R盘 | 累计内存回收 | 累计VRAM回收 |"
            .to_owned(),
    );
    md.push("|---|---:|---:|---:|---:|---:|---:|".to_owned());
    for sr in &analytics.by_source {
        md.push(format!(
            "| `{}` | {} | **{} GB** | {} GB | {} GB | {} GB | {} GB |",
            sr.source, sr.runs, sr.disk_gb, sr.c_gb, sr.r_gb, sr.mem_gb, sr.vram_gb
        ));
    }
    md.push(String::new());

    md.push("### 3.4 最近 20 次可执行追溯明细（精确关联 OpId 与原始日志）".to_owned());
    md.push("| UTC 时间 | 来源 / 模式 | 驱动器/域 | 磁盘回收 | 内存/VRAM | 卷水位变化 (C / R) | Top 清理项 | OpId / 原始日志 |".to_owned());
    md.push("|---|---|---|---:|---:|---|---|---|".to_owned());
    for rr in &analytics.recent_runs {
        let d_val = if rr.disk_mb > 0.0 {
            format!("{:.1} MB", rr.disk_mb)
        } else {
            "-".to_owned()
        };
        let m_val = if rr.mem_mb > 0.0 || rr.vram_mb > 0.0 {
            format!("{:.1}M / {:.1}M", rr.mem_mb, rr.vram_mb)
        } else {
            "-".to_owned()
        };
        let vol_s = format!(r"C:{} \| R:{}", rr.c_free, rr.r_free);
        let mut ref_s = if rr.op_id.is_empty() {
            String::new()
        } else {
            format!("`{}`", rr.op_id)
        };
        if !rr.log_ref.is_empty() {
            ref_s = format!("{ref_s} `{}`", rr.log_ref).trim().to_owned();
        }
        md.push(format!(
            "| {} | `{}/{}` | {} | {d_val} | {m_val} | {vol_s} | {} | {ref_s} |",
            rr.ts, rr.source, rr.mode, rr.drives, rr.top_items
        ));
    }
    md.push(String::new());

    md.push("## 4. 趋势结论与 Agent 解析契约 (Insights & Machine Contract)".to_owned());
    if analytics.insights.is_empty() {
        md.push(
            "- **[S0_INFO | GC-OK]** 当前累计统计与卷水位健康，无待紧急干预的溢出风险。".to_owned(),
        );
    } else {
        for ins in &analytics.insights {
            let cp = if ins.cmd.is_empty() {
                String::new()
            } else {
                format!(" ｜ 命令：`{}`", ins.cmd)
            };
            md.push(format!(
                "- **[{} | {}]** {}{cp}",
                ins.sev, ins.code, ins.msg
            ));
        }
    }
    md.push(format!(
        "- **机读契约与产物**：紧凑 CLI 入口 `pwsh -NoProfile -File C:\\Maintenance\\actions\\Invoke-GcReport.ps1 -AgentSummary` ｜ JSON `{}` ｜ 台账 `{}`",
        json_path.display(),
        ledger_path.display()
    ));
    write_atomic_utf8(&md_path, &format!("{}\n", md.join("\n")))?;

    Ok(BuiltGcTrendReport {
        analytics,
        json_path,
        md_path,
        ledger_path,
    })
}

/// Compact JSON summary matching `Invoke-GcReport.ps1 -AgentSummary`.
#[must_use]
pub fn format_gc_agent_summary(built: &BuiltGcTrendReport) -> String {
    let an = &built.analytics;
    let d14_skip = an.daily_series.len().saturating_sub(14);
    let daily: Vec<Value> = an.daily_series[d14_skip..]
        .iter()
        .map(|d| {
            json!({
                "day": d.day, "diskGb": d.disk_gb, "cGb": d.c_gb, "rGb": d.r_gb,
                "lzxMb": d.lzx_mb, "cumGb": d.cum_disk_gb, "memVramG": d.cum_mem_vram_gb,
                "cFreeG": d.c_free_end_gb, "rFreeG": d.r_free_end_gb,
            })
        })
        .collect();
    let top_cats: Vec<Value> = an
        .by_category
        .iter()
        .take(8)
        .map(|c| {
            json!({
                "cat": c.category, "realm": c.realm, "gb": c.gb, "pct": c.share_pct, "cnt": c.count
            })
        })
        .collect();
    serde_json::to_string(&json!({
        "v": an.schema_version,
        "ts": an.generated_at,
        "contract": an.contract,
        "summary": an.summary,
        "byDrive": an.by_drive,
        "bySource": an.by_source,
        "topCats": top_cats,
        "daily": daily,
        "insights": an.insights,
        "reports": {
            "json": built.json_path.display().to_string(),
            "md": built.md_path.display().to_string(),
            "ledger": built.ledger_path.display().to_string(),
        }
    }))
    .unwrap_or_default()
}
