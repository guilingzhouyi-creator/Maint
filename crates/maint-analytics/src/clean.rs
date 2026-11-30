use crate::gc::{
    build_maint_gc_trend_report, gc_clean_category_name, gc_drive_key, write_maint_gc_event,
    GcLedgerEvent, GcLedgerItem,
};
use crate::logs::invoke_maint_log_retention;
use chrono::{Duration, Utc};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, rotate_log_file, write_maint_event, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_fast, is_file_locked, query_drive_free_gb, remove_tree_safe,
};
use maint_win32::memory_pdh::round_n;
use maint_win32::snapshot_processes;
use regex::Regex;
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode a local VS Code `file:///` URI (`file:///c%3A/...`) into a Windows `PathBuf`, ignoring remote/virtual URIs.
#[must_use]
pub fn decode_vscode_file_uri(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    let prefix = trimmed.get(..8)?;
    if !prefix.eq_ignore_ascii_case("file:///") {
        return None;
    }
    let decoded = percent_decode_utf8(&trimmed[8..]);
    let rel = decoded.trim_start_matches('/');
    let win_p = rel.replace('/', "\\");
    let b = win_p.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    if b.len() > 2 && b[2] != b'\\' {
        return None;
    }
    Some(PathBuf::from(win_p))
}

#[derive(Debug, Clone)]
pub struct CleanOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub categories: Vec<String>,
    pub paths: Vec<String>,
    pub approve: bool,
    pub max_temp_days: i64,
    pub include_protected_exceptions: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanActionResult {
    pub category: String,
    pub target: String,
    #[serde(rename = "beforeMb")]
    pub before_mb: f64,
    #[serde(rename = "afterMb")]
    pub after_mb: f64,
    #[serde(rename = "freedMb")]
    pub freed_mb: f64,
    pub skipped: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "m1BeforeGb")]
    pub m1_before_gb: f64,
    #[serde(rename = "m1AfterGb")]
    pub m1_after_gb: f64,
    #[serde(rename = "deltaGb")]
    pub delta_gb: f64,
    #[serde(rename = "measuredFreedMb")]
    pub measured_freed_mb: f64,
    #[serde(rename = "logPath")]
    pub log_path: String,
    pub actions: Vec<CleanActionResult>,
}

fn is_ascii_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &ch)| match i {
        8 | 13 | 18 | 23 => ch == b'-',
        _ => ch.is_ascii_hexdigit(),
    })
}

fn dir_or_file_bytes(p: &Path) -> u64 {
    if p.is_file() {
        return p.metadata().map(|m| m.len()).unwrap_or(0);
    }
    if p.is_dir() {
        return get_dir_stats_fast(p, false).logical_bytes;
    }
    0
}

fn is_dir_locked(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let pm_exe = dir.join("rust-analyzer-proc-macro-srv.exe");
    if pm_exe.is_file() && is_file_locked(&pm_exe) {
        return true;
    }
    for ent in walkdir::WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .flatten()
    {
        let p = ent.path();
        if p.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(ext.as_str(), "exe" | "dll" | "vhdx" | "lock" | "pid") && is_file_locked(p)
            {
                return true;
            }
        }
    }
    false
}

fn append_line(log_file: &Path, line: &str) {
    let ts = Utc::now().format("%H:%M:%S").to_string();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_file) {
        let _ = writeln!(f, "[{ts}] {line}");
    }
}

/// Serial user-tier cleanup (`Invoke-Clean` parity) honoring `Policy::ensure_unprotected` strictly.
pub fn run_clean(opts: CleanOpts<'_>) -> Result<CleanReport> {
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    fs::create_dir_all(&log_dir)?;

    let op_id = new_op_id("clean");
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let log_file = log_dir.join(format!("clean-{stamp}.log"));
    let _ = rotate_log_file(&log_file, 2 * 1024 * 1024, 10, false);
    let _ = write_atomic_utf8(&log_file, "");

    let dry_run = !opts.approve;
    let m1_before = query_drive_free_gb("C:").unwrap_or(0.0);
    let r_before = query_drive_free_gb("R:");
    append_line(
        &log_file,
        &format!(
            "=== Invoke-Clean mode={} M1_before={m1_before} GB ===",
            if dry_run { "DRYRUN" } else { "EXECUTE" }
        ),
    );

    let procs = snapshot_processes(false);
    let mut running_lower: HashSet<String> = HashSet::new();
    for p in &procs {
        running_lower.insert(p.name_lower.trim_end_matches(".exe").to_owned());
    }
    let is_cargo = running_lower.contains("cargo") || running_lower.contains("rustc");

    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut items: Vec<GcLedgerItem> = Vec::new();
    let mut actions: Vec<CleanActionResult> = Vec::new();
    let mut tot_mb = 0.0_f64;

    let mut remove_safe = |cur_cat: &str, target: &Path, contents_only: bool| {
        if target.as_os_str().is_empty() || !target.exists() {
            return;
        }
        if policy.is_protected_path(target) {
            append_line(
                &log_file,
                &format!("REFUSED_PROTECTED: {}", target.display()),
            );
            return;
        }
        let b_bytes = dir_or_file_bytes(target);
        let b_mb = round_n(b_bytes as f64 / 1_048_576.0, 2);
        if b_bytes == 0 {
            return;
        }
        let target_str = target.display().to_string();
        if dry_run {
            append_line(&log_file, &format!("DRYRUN {b_mb:>8.1} MB  {target_str}"));
            actions.push(CleanActionResult {
                category: cur_cat.to_owned(),
                target: target_str,
                before_mb: b_mb,
                after_mb: b_mb,
                freed_mb: 0.0,
                skipped: 0,
                status: "DRYRUN".to_owned(),
            });
            return;
        }
        let res = remove_tree_safe(&policy, target, contents_only);
        let a_bytes = dir_or_file_bytes(target);
        let a_mb = round_n(a_bytes as f64 / 1_048_576.0, 2);
        let freed_bytes = b_bytes.saturating_sub(a_bytes);
        let freed_mb = round_n(freed_bytes as f64 / 1_048_576.0, 2);
        let skipped = res.unwrap_or(1) as usize;
        append_line(
            &log_file,
            &format!("RESULT {b_mb:>8.1} -> {a_mb:>8.1} MB (skipped={skipped})  {target_str}"),
        );
        if freed_mb > 0.0 {
            let drv = gc_drive_key(&target_str, "");
            let cn = gc_clean_category_name(cur_cat, &target_str);
            tot_mb += freed_mb;
            *by_drive.entry(drv.clone()).or_insert(0.0) += freed_mb;
            *by_cat.entry(cn.clone()).or_insert(0.0) += freed_mb;
            items.push(GcLedgerItem {
                id: cur_cat.to_owned(),
                cat: cn,
                drive: drv,
                mb: freed_mb,
                target: target_str.clone(),
            });
        }
        actions.push(CleanActionResult {
            category: cur_cat.to_owned(),
            target: target_str,
            before_mb: b_mb,
            after_mb: a_mb,
            freed_mb,
            skipped,
            status: "EXECUTED".to_owned(),
        });
    };

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let temp_dir = std::env::temp_dir();
    let excl_rx = Regex::new(&policy.a1_temp_exclude_regex).ok();

    for cat in &opts.categories {
        append_line(&log_file, &format!("--- Category {cat} ---"));
        match cat.as_str() {
            "A1" => {
                let cut_days = Utc::now() - Duration::days(opts.max_temp_days.max(1));
                let cut_swap = Utc::now() - Duration::hours(24);
                let guid_rx_check = |nm: &str| is_ascii_guid(nm);

                if let Ok(entries) = fs::read_dir(&temp_dir) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if nm.starts_with("proc-macro-srv") && p.is_dir() {
                            continue;
                        }
                        if excl_rx.as_ref().is_some_and(|r| r.is_match(nm)) {
                            continue;
                        }
                        let mt = ent
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(chrono::DateTime::<Utc>::from)
                            .unwrap_or_else(Utc::now);
                        if p.is_dir() && guid_rx_check(nm) && mt < cut_swap {
                            let sf = p.join("swap.vhdx");
                            if sf.is_file() && !is_file_locked(&sf) {
                                remove_safe("A1", &p, false);
                            }
                            continue;
                        }
                        if mt < cut_days {
                            remove_safe("A1", &p, false);
                        }
                    }
                }
            }
            "A3" => {
                let ws_dir = Path::new(&appdata).join(r"Code\User\workspaceStorage");
                if let Ok(entries) = fs::read_dir(&ws_dir) {
                    for ent in entries.flatten() {
                        let d = ent.path();
                        let wj = d.join("workspace.json");
                        if wj.is_file() {
                            if let Ok(raw) = fs::read_to_string(&wj) {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(
                                    raw.strip_prefix('\u{FEFF}').unwrap_or(&raw),
                                ) {
                                    let uri_opt = v
                                        .get("folder")
                                        .and_then(|x| x.as_str())
                                        .or_else(|| v.get("workspace").and_then(|x| x.as_str()));
                                    if let Some(uri) = uri_opt {
                                        if let Some(target_path) = decode_vscode_file_uri(uri) {
                                            let drive_ok = target_path
                                                .to_str()
                                                .and_then(|s| s.get(..2))
                                                .map(|drv| PathBuf::from(format!("{drv}\\")).is_dir())
                                                .unwrap_or(false);
                                            if drive_ok && !target_path.exists() {
                                                remove_safe("A3", &d, false);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                remove_safe(
                    "A3",
                    &Path::new(&appdata).join(r"Code\CachedExtensionVSIXs"),
                    true,
                );
                let cd_dir = Path::new(&appdata).join(r"Code\CachedData");
                if let Ok(entries) = fs::read_dir(&cd_dir) {
                    let mut dirs: Vec<_> = entries
                        .flatten()
                        .filter(|e| e.path().is_dir())
                        .map(|e| {
                            let mt = e
                                .metadata()
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                            (mt, e.path())
                        })
                        .collect();
                    dirs.sort_by_key(|a| std::cmp::Reverse(a.0));
                    for (_, old_d) in dirs.into_iter().skip(1) {
                        remove_safe("A3", &old_d, false);
                    }
                }
            }
            "A4" => {
                let npm_cache = std::env::var("npm_config_cache")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r"R:\npm-cache".to_owned());
                let uv_cache = std::env::var("UV_CACHE_DIR")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r"R:\uv-cache".to_owned());
                let pip_dir = Path::new(&localapp).join(r"pip\cache");
                if dry_run {
                    remove_safe("A4", Path::new(&npm_cache), true);
                    remove_safe("A4", &pip_dir, true);
                    remove_safe("A4", Path::new(&uv_cache), true);
                } else {
                    let _ = Command::new("npm").args(["cache", "verify"]).output();
                    remove_safe("A4", &Path::new(&npm_cache).join("_npx"), true);
                    let _ = Command::new("uv").args(["cache", "prune"]).output();
                    if !is_cargo {
                        let _ = Command::new("cargo-cache").arg("-a").output();
                    }
                }
                remove_safe("A4", &Path::new(&home).join(r"scoop\cache"), true);
            }
            "A8" => {
                if let Ok(entries) = fs::read_dir(&localapp) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if p.is_dir()
                            && (nm.ends_with("-updater") || nm.starts_with("app_shell_cache_"))
                        {
                            remove_safe("A8", &p, true);
                        }
                    }
                }
            }
            "A10" => {
                remove_safe(
                    "A10",
                    &Path::new(&localapp).join(r"Microsoft\vscode-cpptools\ipch"),
                    true,
                );
            }
            "A12" => {
                let cd_dir = Path::new(&localapp).join("CrashDumps");
                if let Ok(entries) = fs::read_dir(&cd_dir) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("dmp") {
                            remove_safe("A12", &p, false);
                        }
                    }
                }
                let agy_bin = Path::new(&home).join(r".gemini\bin");
                let cut30 = Utc::now() - Duration::minutes(30);
                if let Ok(entries) = fs::read_dir(&agy_bin) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if nm.starts_with("agy.tmp.") && p.is_file() {
                            let mt = ent
                                .metadata()
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .map(chrono::DateTime::<Utc>::from)
                                .unwrap_or_else(Utc::now);
                            if mt < cut30 {
                                remove_safe("A12", &p, false);
                            }
                        }
                    }
                }
            }
            "A13" => {
                remove_safe("A13", &Path::new(&home).join(r".rustup\tmp"), true);
                if !dry_run {
                    let _ = Command::new("pnpm").args(["store", "prune"]).output();
                }
                let _ = &running_lower;
            }
            "B4" => {
                for sub in [".tmp", "cache"] {
                    remove_safe("B4", &Path::new(&home).join(".codex").join(sub), true);
                }
            }
            "A15" => {
                if let Ok(entries) = fs::read_dir(&temp_dir) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if p.is_dir() && nm.starts_with("scoped_dir") && !is_dir_locked(&p) {
                            remove_safe("A15", &p, false);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for raw_p in &opts.paths {
        let exp = expand_env_vars(raw_p);
        let low = exp.to_ascii_lowercase();
        if is_cargo && (low.contains("target") || low.contains("cargo")) {
            append_line(&log_file, &format!("SKIP_RUNNING_CARGO: {exp}"));
            continue;
        }
        remove_safe("EXPLICIT", Path::new(&exp), false);
    }

    let m1_after = query_drive_free_gb("C:").unwrap_or(0.0);
    let r_after = query_drive_free_gb("R:");
    let delta_gb = round_n(m1_after - m1_before, 2);

    let ev_data = if dry_run {
        None
    } else {
        Some(json!({
            "dryRun": false,
            "diskReclaimedMb": round_n(tot_mb, 2),
            "byDriveMb": by_drive,
            "byCategoryMb": by_cat,
            "cDeltaGb": delta_gb,
        }))
    };
    let msg = format!(
        "dryRun={dry_run} M1_after={m1_after} delta=+{delta_gb} GB measured={:.1}MB",
        tot_mb
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: opts.main_dir,
        component: "clean",
        event: "clean_done",
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: ev_data.as_ref(),
    });

    if !dry_run && tot_mb >= 0.1 {
        items.sort_by(|a, b| b.mb.total_cmp(&a.mb));
        items.truncate(12);
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("clean.log");
        let _ = write_maint_gc_event(
            &out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("clean|{op_id}"),
                ts: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "clean".to_owned(),
                mode: "EXECUTE".to_owned(),
                op_id: op_id.clone(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                c_free_before_gb: Some(m1_before),
                c_free_after_gb: Some(m1_after),
                r_free_before_gb: r_before,
                r_free_after_gb: r_after,
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(&out_dir, opts.main_dir, false);
    }
    let _ = invoke_maint_log_retention(Some(&out_dir), opts.main_dir, false);
    append_line(
        &log_file,
        &format!("=== DONE M1_after={m1_after} GB (delta=+{delta_gb} GB) ==="),
    );
    let _ = opts.include_protected_exceptions;
    Ok(CleanReport {
        dry_run,
        op_id,
        m1_before_gb: m1_before,
        m1_after_gb: m1_after,
        delta_gb,
        measured_freed_mb: round_n(tot_mb, 2),
        log_path: log_file.display().to_string(),
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_vscode_file_uri_handles_percent_encoding_and_ignores_remote() {
        assert_eq!(
            decode_vscode_file_uri("file:///c%3A/CODE_game-development/Small_WarThunder"),
            Some(PathBuf::from(r"c:\CODE_game-development\Small_WarThunder"))
        );
        assert_eq!(
            decode_vscode_file_uri("file:///d%3A/my%20docs/%E4%B8%AD%E6%96%87"),
            Some(PathBuf::from("d:\\my docs\\中文"))
        );
        assert_eq!(
            decode_vscode_file_uri("vscode-remote://wsl+Ubuntu/home/guiling/dev"),
            None
        );
        assert_eq!(decode_vscode_file_uri("untitled:workspace"), None);
    }
}
