use super::types::GcLedgerEvent;
use chrono::{DateTime, Utc};
use maint_core::error::Result;
use maint_core::logging::{parse_utc_datetime as parse_utc_flex, read_any_log_lines};
use maint_core::math::round_n;
use maint_core::sync::named_mutex_key;
use maint_win32::sync::with_named_mutex;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[must_use]
pub fn gc_ledger_path(out_dir: &Path) -> PathBuf {
    maint_core::OutPaths::new(out_dir).gc_ledger()
}

pub(super) fn single_run_log_ref(log_name: &str) -> bool {
    log_name.starts_with("clean-")
        || log_name.starts_with("auto-gc-")
        || log_name.starts_with("uac-")
}

pub(super) fn log_base_name(log_ref: &str) -> String {
    let fname = Path::new(log_ref)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    fname.strip_suffix(".gz").unwrap_or(fname).to_owned()
}

/// Derive normalized uppercase ASCII drive letter from a path or explicit `X:\` / `[X:]` hint.
#[must_use]
pub fn gc_drive_key(path: &str, hint: &str) -> String {
    for raw in [path, hint] {
        let trimmed = raw.trim();
        let p = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        let bytes = p.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return (bytes[0] as char).to_ascii_uppercase().to_string();
        }
        for w in bytes.windows(3) {
            if w[0] == b'[' && w[1].is_ascii_alphabetic() && w[2] == b':' {
                return (w[1] as char).to_ascii_uppercase().to_string();
            }
            if w[0].is_ascii_alphabetic() && w[1] == b':' && (w[2] == b'\\' || w[2] == b'/') {
                return (w[0] as char).to_ascii_uppercase().to_string();
            }
        }
    }
    "OTHER".to_owned()
}

/// Category inference matching `Get-MaintGcCategoryFromTitle`.
/// Resolve GC category label from human-readable title, checking user `custom_ledger_category_rules` first.
#[must_use]
pub fn gc_category_from_title_with_rules(
    title: &str,
    fallback: &str,
    extra_rules: &[maint_core::config::LedgerCategoryRuleSpec],
) -> String {
    let title_low = title.to_ascii_lowercase();
    for rule in extra_rules {
        if !rule.enabled {
            continue;
        }
        let pat = rule.pattern.trim();
        let cat = rule.category.trim();
        if !pat.is_empty() && !cat.is_empty() && title_low.contains(&pat.to_ascii_lowercase()) {
            return cat.to_owned();
        }
    }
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

#[must_use]
pub fn gc_category_from_title(title: &str, fallback: &str) -> String {
    gc_category_from_title_with_rules(title, fallback, &[])
}

/// Category mapping for Invoke-Clean log backfill with configurable pattern overrides.
#[must_use]
pub fn gc_clean_category_name_with_rules(
    cat_code: &str,
    path: &str,
    extra_rules: &[maint_core::config::LedgerCategoryRuleSpec],
) -> String {
    let low = path.to_ascii_lowercase();
    for rule in extra_rules {
        if !rule.enabled {
            continue;
        }
        let pat = rule.pattern.trim();
        let cat = rule.category.trim();
        if !pat.is_empty() && !cat.is_empty() && low.contains(&pat.to_ascii_lowercase()) {
            return cat.to_owned();
        }
    }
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

/// Category mapping for Invoke-Clean log backfill (`Get-MaintGcCleanCategoryName`).
#[must_use]
pub fn gc_clean_category_name(cat_code: &str, path: &str) -> String {
    gc_clean_category_name_with_rules(cat_code, path, &[])
}

pub(super) fn parse_gc_num(s: &str) -> f64 {
    s.trim().replace(',', "").parse::<f64>().unwrap_or(0.0)
}

pub(super) fn normalize_double_map(src: &BTreeMap<String, f64>) -> BTreeMap<String, f64> {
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

    let max_rows = maint_core::cached_logging_policy(main_dir)
        .gc_ledger_max_rows
        .max(100);
    let log_base = log_base_name(&ev.log_ref);
    let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_GC_LEDGER);

    let slack = if max_rows >= 8 {
        (max_rows / 4).max(32)
    } else {
        0
    };
    let store =
        maint_core::RollingStore::<GcLedgerEvent>::new(&lp, max_rows).with_compaction_slack(slack);
    with_named_mutex(&mtx, 1500, || {
        let ev_key = ev.event_id.to_ascii_lowercase();
        let op_key = if ev.op_id.is_empty() {
            String::new()
        } else {
            format!("{}|{}|{}", ev.source, ev.mode, ev.op_id).to_ascii_lowercase()
        };
        let log_key = if single_run_log_ref(&log_base) {
            log_base.to_ascii_lowercase()
        } else {
            String::new()
        };

        let mut duplicate = false;
        if let Ok(lines) = read_any_log_lines(&lp) {
            for ln in lines {
                if ln.trim().is_empty() {
                    continue;
                }
                if let Ok(o) = serde_json::from_str::<GcLedgerEvent>(&ln) {
                    if !o.event_id.is_empty() && o.event_id.eq_ignore_ascii_case(&ev_key) {
                        duplicate = true;
                        break;
                    }
                    if !op_key.is_empty()
                        && !o.op_id.is_empty()
                        && format!("{}|{}|{}", o.source, o.mode, o.op_id)
                            .eq_ignore_ascii_case(&op_key)
                    {
                        duplicate = true;
                        break;
                    }
                    if !log_key.is_empty() && !o.log_ref.is_empty() {
                        let lb = log_base_name(&o.log_ref);
                        if single_run_log_ref(&lb) && lb.eq_ignore_ascii_case(&log_key) {
                            duplicate = true;
                            break;
                        }
                    }
                }
            }
        }
        if duplicate {
            return Ok(false);
        }

        let _ = store.append_capped(&ev)?;
        Ok(true)
    })
}

pub fn read_maint_gc_ledger(out_dir: &Path) -> Vec<GcLedgerEvent> {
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

pub(super) struct BackfillRegexes {
    pub(super) clean_hdr_m1: Regex,
    pub(super) clean_cat: Regex,
    pub(super) clean_res: Regex,
    pub(super) clean_done: Regex,
    pub(super) ag_start: Regex,
    pub(super) ag_exec: Regex,
    pub(super) ag_done: Regex,
    pub(super) uac_start: Regex,
    pub(super) uac_item: Regex,
    pub(super) uac_post_m1: Regex,
    pub(super) uac_done: Regex,
}

pub(super) fn backfill_rxs() -> &'static BackfillRegexes {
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

pub(super) fn resolve_log_ts(line_ts: &str, path: &Path) -> DateTime<Utc> {
    if let Some(dt) = parse_utc_flex(line_ts) {
        return dt;
    }
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(Utc::now)
}
