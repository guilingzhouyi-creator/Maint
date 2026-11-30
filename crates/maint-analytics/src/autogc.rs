use crate::context_telemetry::invoke_context_audit;
use crate::gc::{
    build_maint_gc_trend_report, gc_category_from_title, gc_drive_key, write_maint_gc_event,
    GcLedgerEvent, GcLedgerItem,
};
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::{expand_env_vars, AutoGcCfg, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, write_maint_event, LogLevel, MaintEvent};
use maint_core::sync::{named_mutex_key, with_named_mutex, write_atomic_utf8};
use maint_win32::filesystem_ntfs::{
    get_dir_stats_fast, is_file_locked, query_drive_free_gb, query_fixed_volumes, remove_tree_safe,
};
use maint_win32::memory_pdh::{round_n, snapshot_processes};
use maint_win32::sys_info::find_path_executables;
use rayon::prelude::*;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct AutoGcOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub approve: bool,
    pub dry_run: bool,
    pub include_dormant_scan: bool,
    pub force_cargo_sweep: bool,
    pub auto_compact_cold: bool,
    pub skip_context_audit: bool,
    pub ids: Vec<String>,
    pub categories: Vec<String>,
    pub compact_only: bool,
    pub include_soft_locked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcCandidate {
    pub id: String,
    pub category: String,
    pub title: String,
    pub path: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: Option<u64>,
    #[serde(rename = "totalGb")]
    pub total_gb: f64,
    #[serde(rename = "totalMb")]
    pub total_mb: f64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableGb")]
    pub reclaimable_gb: f64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    pub locked: bool,
    #[serde(rename = "softLocked")]
    pub soft_locked: bool,
    pub reason: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "actionMeta")]
    pub action_meta: Value,
    pub executed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcExecutedEntry {
    pub id: String,
    pub status: String,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub mode: String,
    #[serde(rename = "durationSec")]
    pub duration_sec: f64,
    pub watermark: String,
    #[serde(rename = "activeProcesses")]
    pub active_processes: Value,
    pub drives: Value,
    #[serde(rename = "rDriveBreakdownGb")]
    pub r_drive_breakdown_gb: BTreeMap<String, f64>,
    #[serde(rename = "totalReclaimableGb")]
    pub total_reclaimable_gb: f64,
    #[serde(rename = "preScanSummary")]
    pub pre_scan_summary: Value,
    pub triage: Value,
    pub summary: Value,
    #[serde(rename = "contextAudit")]
    pub context_audit: Option<Value>,
    #[serde(rename = "sidecarPaths")]
    pub sidecar_paths: String,
    pub candidates: Vec<AutoGcCandidate>,
    pub executed: Vec<AutoGcExecutedEntry>,
}

/// Evaluate R: drive watermark level against configured Yellow/Red thresholds.
#[must_use]
pub fn evaluate_r_watermark(r_free_gb: Option<f64>, cfg: &AutoGcCfg) -> &'static str {
    let yellow = if cfg.watermark_yellow_gb > 0.0 {
        cfg.watermark_yellow_gb
    } else {
        35.0
    };
    let red = if cfg.watermark_red_gb > 0.0 {
        cfg.watermark_red_gb
    } else {
        22.0
    };
    match r_free_gb {
        Some(r) if r < red => "RED",
        Some(r) if r < yellow => "YELLOW",
        _ => "GREEN",
    }
}

fn sccache_cap_for_watermark(watermark: &str, cfg: &AutoGcCfg) -> f64 {
    match watermark {
        "RED" => {
            if cfg.sccache_cap_red_gb > 0.0 {
                cfg.sccache_cap_red_gb
            } else {
                4.0
            }
        }
        "YELLOW" => {
            if cfg.sccache_cap_yellow_gb > 0.0 {
                cfg.sccache_cap_yellow_gb
            } else {
                8.0
            }
        }
        _ => {
            if cfg.sccache_cap_green_gb > 0.0 {
                cfg.sccache_cap_green_gb
            } else {
                12.0
            }
        }
    }
}

fn append_gc_log(log_path: &Path, line: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(f, "{}Z {line}", Utc::now().format("%Y-%m-%dT%H:%M:%S"));
    }
}

fn scan_r_drive_breakdown(dev_root: &Path) -> BTreeMap<String, f64> {
    let folders = [
        ".vscode",
        "cargo-build",
        "cargo-build-nightly",
        "CODE",
        "dev-memory",
        "electron-cache",
        "go",
        "go-build",
        "gradle",
        "node-gyp",
        "npm-cache",
        "playwright",
        "pnpm-store",
        "sccache",
        "uv-cache",
    ];
    let pairs: Vec<(String, f64)> = folders
        .par_iter()
        .map(|name| {
            let p = dev_root.join(name);
            let gb = if p.is_dir() {
                round_n(
                    get_dir_stats_fast(&p, true).physical_bytes as f64 / 1_073_741_824.0,
                    3,
                )
            } else {
                0.0
            };
            ((*name).to_owned(), gb)
        })
        .collect();
    pairs.into_iter().collect()
}

fn discover_live_cargo_roots(policy: &Policy, home: &Path) -> Vec<(String, PathBuf)> {
    let mut manifests: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut scan_roots: Vec<(PathBuf, usize)> = policy
        .code_roots
        .iter()
        .map(|r| (PathBuf::from(expand_env_vars(r)), 6usize))
        .collect();
    let worktrees = home.join(r".gemini\antigravity\worktrees");
    if worktrees.is_dir() {
        scan_roots.push((worktrees, 6usize));
    }
    for (root, depth) in scan_roots {
        if !root.is_dir() {
            continue;
        }
        let it = WalkDir::new(&root)
            .max_depth(depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let nm = e.file_name().to_str().unwrap_or("");
                !matches!(nm, "target" | "node_modules" | ".git" | ".venv" | "dist")
            });
        for ent in it.flatten() {
            if !ent.file_type().is_file() {
                continue;
            }
            if ent
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("Cargo.toml"))
            {
                let p = ent.path().to_path_buf();
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    manifests.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    for mf in manifests {
        let Some(parent) = mf.parent() else {
            continue;
        };
        if let Ok(raw) = fs::read_to_string(&mf) {
            let mut in_pkg = false;
            let mut pkg_name = parent
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("cargo")
                .to_owned();
            for line in raw.lines() {
                let tr = line.trim();
                if tr.starts_with('[') {
                    in_pkg = tr == "[package]";
                    continue;
                }
                if in_pkg && tr.starts_with("name") {
                    if let Some((_, rhs)) = tr.split_once('=') {
                        let clean = rhs.trim().trim_matches('"').trim_matches('\'');
                        if !clean.is_empty() {
                            pkg_name = clean.to_owned();
                            break;
                        }
                    }
                }
            }
            out.push((pkg_name, parent.to_path_buf()));
        }
    }
    out
}

fn bucket_top_level_crates(bucket: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for profile in ["debug", "release"] {
        let fp = bucket.join(profile).join(".fingerprint");
        if let Ok(rd) = fs::read_dir(&fp) {
            for ent in rd.flatten() {
                if !ent.path().is_dir() {
                    continue;
                }
                let nm = ent.file_name().to_string_lossy().into_owned();
                if let Some((stem, _)) = nm.rsplit_once('-') {
                    if !stem.is_empty() && !names.contains(&stem.to_owned()) {
                        names.push(stem.to_owned());
                    }
                }
            }
        }
        let deps_dir = bucket.join(profile).join("deps");
        if let Ok(rd) = fs::read_dir(&deps_dir) {
            for ent in rd.flatten() {
                let nm = ent.file_name().to_string_lossy().into_owned();
                if (nm.ends_with(".pdb") || nm.ends_with(".exe")) && !nm.starts_with("lib") {
                    if let Some((stem, _)) = nm.rsplit_once('-') {
                        if !stem.is_empty() && !names.contains(&stem.to_owned()) {
                            names.push(stem.to_owned());
                        }
                    }
                }
            }
        }
    }
    names
}

fn match_bucket_manifest<'a>(
    bucket: &Path,
    live_roots: &'a [(String, PathBuf)],
) -> Option<&'a (String, PathBuf)> {
    // 1. Check `.cargo_vcs_info` / `debug/.fingerprint` crate names against live `[package] name`
    let crates = bucket_top_level_crates(bucket);
    for (pkg, mf_dir) in live_roots {
        let norm_pkg = pkg.replace('-', "_");
        if crates.iter().any(|c| c == pkg || c == &norm_pkg) {
            return Some(
                live_roots
                    .iter()
                    .find(|x| &x.1 == mf_dir)
                    .unwrap_or(&live_roots[0]),
            );
        }
    }
    None
}

fn latest_write_age_days(dir: &Path, max_depth: usize) -> (f64, DateTime<Utc>) {
    let mut newest: Option<DateTime<Utc>> = None;
    for ent in WalkDir::new(dir).max_depth(max_depth).into_iter().flatten() {
        if let Ok(m) = ent.metadata() {
            if let Ok(t) = m.modified() {
                let dt: DateTime<Utc> = t.into();
                if newest.is_none_or(|prev| dt > prev) {
                    newest = Some(dt);
                }
            }
        }
    }
    let dt = newest.unwrap_or_else(Utc::now);
    let age_days = ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
    (round_n(age_days, 1), dt)
}

fn is_bucket_locked(dir: &Path, cargo_busy: bool) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let lock_f = dir.join(".cargo-lock");
    if lock_f.is_file() && is_file_locked(&lock_f) {
        return true;
    }
    let pm = dir.join("debug").join("rust-analyzer-proc-macro-srv.exe");
    if pm.is_file() && is_file_locked(&pm) {
        return true;
    }
    cargo_busy
}

/// Collect redundant per-crate Rust incremental sessions (keeping newest N + recent active window) and stale `tmp/` entries.
#[must_use]
pub fn collect_redundant_incremental_sessions(
    bucket: &Path,
    min_age_hours: f64,
    keep_per_crate: usize,
) -> (u64, Vec<PathBuf>) {
    let mut victims: Vec<PathBuf> = Vec::new();
    let keep_n = keep_per_crate.max(1);
    let cutoff = Utc::now() - Duration::seconds((min_age_hours.max(0.0) * 3600.0) as i64);
    let tmp_cutoff = Utc::now() - Duration::hours(24);

    if let Ok(rd_prof) = fs::read_dir(bucket) {
        for prof_ent in rd_prof.flatten() {
            let prof_p = prof_ent.path();
            if prof_ent.file_type().map_or(true, |t| !t.is_dir() || t.is_symlink()) {
                continue;
            }
            let incr_dir = prof_p.join("incremental");
            if incr_dir.is_dir() {
                let mut by_crate: BTreeMap<String, Vec<(DateTime<Utc>, PathBuf)>> =
                    BTreeMap::new();
                if let Ok(rd_sess) = fs::read_dir(&incr_dir) {
                    for ent in rd_sess.flatten() {
                        if ent.file_type().map_or(true, |t| !t.is_dir() || t.is_symlink()) {
                            continue;
                        }
                        let sp = ent.path();
                        let nm = ent.file_name().to_string_lossy().into_owned();
                        let stem = nm
                            .rsplit_once('-')
                            .map_or(nm.as_str(), |(s, _)| s)
                            .to_owned();
                        let dt = ent
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(DateTime::<Utc>::from)
                            .unwrap_or_else(Utc::now);
                        by_crate.entry(stem).or_default().push((dt, sp));
                    }
                }
                for mut list in by_crate.into_values() {
                    list.sort_by_key(|a| std::cmp::Reverse(a.0));
                    for (dt, sp) in list.into_iter().skip(keep_n) {
                        if dt < cutoff {
                            victims.push(sp);
                        }
                    }
                }
            }
        }
    }

    let tmp_dir = bucket.join("tmp");
    if tmp_dir.is_dir() {
        if let Ok(rd_tmp) = fs::read_dir(&tmp_dir) {
            for ent in rd_tmp.flatten() {
                if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                    continue;
                }
                let dt = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                if dt < tmp_cutoff {
                    victims.push(ent.path());
                }
            }
        }
    }

    let mut freed = 0u64;
    for v in &victims {
        freed = freed.saturating_add(get_dir_stats_fast(v, true).physical_bytes);
    }
    (freed, victims)
}

/// Discover all active `Cargo\registry\src` unpacked source caches (`CARGO_HOME`, `R:\cargo`, `%USERPROFILE%\.cargo`).
#[must_use]
pub fn discover_cargo_registry_src_roots(home: &Path, dev_root: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(ch) = std::env::var_os("CARGO_HOME") {
        let p = PathBuf::from(ch);
        if !p.as_os_str().is_empty() {
            candidates.push(p.join(r"registry\src"));
        }
    }
    candidates.push(dev_root.join(r"cargo\registry\src"));
    candidates.push(home.join(r".cargo\registry\src"));

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for p in candidates {
        if !p.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let key = canon.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn collect_sccache_lru_candidates(
    root: &Path,
    cap_gb: f64,
    min_age_hours: f64,
) -> (u64, u64, Vec<PathBuf>) {
    if !root.is_dir() {
        return (0, 0, Vec::new());
    }
    let mut total_bytes = 0u64;
    let cutoff = Utc::now() - Duration::seconds((min_age_hours * 3600.0) as i64);
    let mut cold_files: Vec<(i64, u64, PathBuf)> = Vec::new();
    for ent in WalkDir::new(root).into_iter().flatten() {
        if !ent.file_type().is_file() {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        let len = meta.len();
        total_bytes = total_bytes.saturating_add(len);
        if let Ok(mt) = meta.modified() {
            let dt: DateTime<Utc> = mt.into();
            if dt < cutoff {
                cold_files.push((dt.timestamp(), len, ent.path().to_path_buf()));
            }
        }
    }
    let cap_bytes = (cap_gb * 1_073_741_824.0) as u64;
    if total_bytes <= cap_bytes {
        return (total_bytes, 0, Vec::new());
    }
    cold_files.sort_by_key(|x| x.0);
    let need_free = total_bytes.saturating_sub(cap_bytes);
    let mut freed = 0u64;
    let mut victims = Vec::new();
    for (_, sz, p) in cold_files {
        if freed >= need_free {
            break;
        }
        freed = freed.saturating_add(sz);
        victims.push(p);
    }
    (total_bytes, freed, victims)
}

fn prune_gradle_old_versions(dir: &Path, keep_n: usize) -> (u64, Vec<PathBuf>) {
    if !dir.is_dir() {
        return (0, Vec::new());
    }
    let mut subs: Vec<(DateTime<Utc>, u64, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let (_, dt) = latest_write_age_days(&p, 2);
                let b = get_dir_stats_fast(&p, true).physical_bytes;
                subs.push((dt, b, p));
            }
        }
    }
    if subs.len() <= keep_n {
        return (0, Vec::new());
    }
    subs.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut bytes = 0u64;
    let mut victims = Vec::new();
    for (_, b, p) in subs.into_iter().skip(keep_n) {
        bytes = bytes.saturating_add(b);
        victims.push(p);
    }
    (bytes, victims)
}

fn compact_paths_lzx(policy: &Policy, paths: &[String], log_path: &Path) -> u64 {
    if paths.is_empty() {
        return 0;
    }
    let mut before_total = 0u64;
    let mut after_total = 0u64;
    for raw in paths {
        let p = Path::new(raw);
        if !p.exists() || policy.is_protected_path(p) {
            continue;
        }
        let b = get_dir_stats_fast(p, true).physical_bytes;
        before_total = before_total.saturating_add(b);
        let mut args = vec!["/c", "/exe:lzx", "/q"];
        if p.is_dir() {
            args.push("/s");
        }
        let p_str = p.to_string_lossy().into_owned();
        args.push(&p_str);
        if let Ok(out) = Command::new("compact.exe").args(&args).output() {
            if !out.status.success() {
                append_gc_log(
                    log_path,
                    &format!("WARN compact_lzx exit={:?} path={raw}", out.status.code()),
                );
            }
        }
        let a = get_dir_stats_fast(p, true).physical_bytes;
        after_total = after_total.saturating_add(a);
    }
    before_total.saturating_sub(after_total)
}

struct DormantToolEntry {
    label: String,
    path: PathBuf,
    logical_bytes: u64,
    age_days: f64,
    dt: DateTime<Utc>,
    scope: &'static str,
}

fn scan_dormant_tools(
    home: &Path,
    localapp: &str,
    appdata: &str,
    dev_root: &Path,
) -> Vec<DormantToolEntry> {
    let min_bytes: u64 = 64 * 1024 * 1024;
    let min_age_days = 30.0_f64;
    let skip_dot: HashSet<&'static str> = [
        ".cargo",
        ".rustup",
        ".gemini",
        ".codex",
        ".claude",
        ".config",
        ".local",
        ".vscode",
        ".ssh",
        ".gnupg",
        ".cache",
        ".git",
        ".npm",
        ".pnpm-store",
    ]
    .into_iter()
    .collect();
    let skip_appdata: HashSet<&'static str> = [
        "microsoft",
        "windows",
        "temp",
        "packages",
        "programs",
        "d3dscache",
        "crashdumps",
        "antigravityproxypair",
        "pc-maintenance",
        "wsl",
        "nvidia",
        "nvidia corporation",
        "squirreltemp",
        "peerdistrep",
        "antigravity",
        "code",
        "qq",
        "tencent",
        "bilibili",
    ]
    .into_iter()
    .collect();
    let skip_r: HashSet<&'static str> = [
        "code",
        "dev-memory",
        "cargo-build",
        "cargo-build-nightly",
        "sccache",
        "uv-cache",
        "npm-cache",
        "pnpm-store",
        "gradle",
        "$recycle.bin",
        "system volume information",
    ]
    .into_iter()
    .collect();

    let mut check_dirs: Vec<(String, PathBuf, &'static str)> = Vec::new();
    if let Ok(rd) = fs::read_dir(home) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            let low = nm.to_ascii_lowercase();
            if nm.starts_with('.') && !skip_dot.contains(low.as_str()) {
                check_dirs.push((format!("~\\{nm}"), p, "DotRoot"));
            }
        }
    }
    for (base, prefix, scope) in [
        (
            PathBuf::from(localapp).join("Programs"),
            "Programs\\",
            "Programs",
        ),
        (PathBuf::from(localapp), "LocalAppData\\", "AppData"),
        (PathBuf::from(appdata), "Roaming\\", "AppData"),
        (dev_root.to_path_buf(), "R:\\", "DevDrive"),
    ] {
        if let Ok(rd) = fs::read_dir(&base) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                let nm = ent.file_name().to_string_lossy().into_owned();
                let low = nm.to_ascii_lowercase();
                if (scope == "DevDrive" && skip_r.contains(low.as_str()))
                    || (scope != "DevDrive" && skip_appdata.contains(low.as_str()))
                {
                    continue;
                }
                check_dirs.push((format!("{prefix}{nm}"), p, scope));
            }
        }
    }

    let mut out: Vec<DormantToolEntry> = check_dirs
        .into_par_iter()
        .filter_map(|(label, p, scope)| {
            let stats = get_dir_stats_fast(&p, false);
            if stats.logical_bytes < min_bytes {
                return None;
            }
            let (age_days, dt) = latest_write_age_days(&p, 3);
            if age_days < min_age_days {
                return None;
            }
            Some(DormantToolEntry {
                label,
                path: p,
                logical_bytes: stats.logical_bytes,
                age_days,
                dt,
                scope,
            })
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.logical_bytes));
    out
}

/// Complete Rust equivalent of `actions\Invoke-AutoGc.ps1` (Schema 2.2 + sidecar + ledger).
pub fn run_auto_gc(opts: &AutoGcOpts<'_>) -> Result<AutoGcReport> {
    let sw = Instant::now();
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    let rep_dir = out_dir.join("reports");
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let mtx = named_mutex_key("AutoGc");
    with_named_mutex(&mtx, 120_000, || {
        run_auto_gc_inner(opts, &policy, &out_dir, &log_dir, &rep_dir, sw)
    })
}

#[allow(clippy::too_many_lines)]
fn run_auto_gc_inner(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    out_dir: &Path,
    log_dir: &Path,
    rep_dir: &Path,
    sw: Instant,
) -> Result<AutoGcReport> {
    let op_id = new_op_id("autogc");
    let log_file = log_dir.join(format!(
        "auto-gc-{}.log",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let _ = write_atomic_utf8(&log_file, "");
    let mode_str = if opts.dry_run {
        "DRY_RUN"
    } else if opts.approve {
        "APPROVE_EXEC"
    } else {
        "AUTO_SAFE"
    };

    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let dev_root_str = expand_env_vars(&policy.dev_drive_root);
    let dev_root = if dev_root_str.trim().is_empty() {
        PathBuf::from("R:\\")
    } else {
        PathBuf::from(&dev_root_str)
    };

    let procs = snapshot_processes(false);
    let cargo_busy = procs.iter().any(|p| {
        matches!(
            p.name_lower.as_str(),
            "cargo" | "cargo.exe" | "rustc" | "rustc.exe"
        )
    });
    let ra_busy = procs.iter().any(|p| {
        matches!(
            p.name_lower.as_str(),
            "rust-analyzer"
                | "rust-analyzer.exe"
                | "rust-analyzer-proc-macro-srv"
                | "rust-analyzer-proc-macro-srv.exe"
        )
    });

    let c_free = query_drive_free_gb("C:").unwrap_or(0.0);
    let r_free = query_drive_free_gb("R:");
    let vols = query_fixed_volumes();
    let r_used = vols
        .iter()
        .find(|v| v.drive.eq_ignore_ascii_case("R:"))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let watermark = evaluate_r_watermark(r_free, &policy.autogc).to_owned();
    let r_breakdown = scan_r_drive_breakdown(&dev_root);

    append_gc_log(
        &log_file,
        &format!(
            "=== AutoGc start mode={mode_str} watermark={watermark} cFree={c_free} rFree={:?} ===",
            r_free
        ),
    );

    let mut candidates: Vec<AutoGcCandidate> = Vec::new();
    let mut sidecar: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut next_id = 1usize;
    let mut alloc_id = || {
        let id = format!("GC-{next_id:02}");
        next_id += 1;
        id
    };

    // 1. Cargo buckets under R:\cargo-build\*\*
    let live_roots = discover_live_cargo_roots(policy, &home);
    let cargo_build_root = dev_root.join("cargo-build");
    if cargo_build_root.is_dir() {
        let cap_mb = match watermark.as_str() {
            "RED" => 4096u64,
            "YELLOW" => 6144u64,
            _ => 8192u64,
        };
        let sweep_days = if watermark == "GREEN" && !opts.force_cargo_sweep {
            14
        } else {
            7
        };
        let mut buckets: Vec<PathBuf> = Vec::new();
        if let Ok(l1) = fs::read_dir(&cargo_build_root) {
            for e1 in l1.flatten() {
                if !e1.path().is_dir() {
                    continue;
                }
                if let Ok(l2) = fs::read_dir(e1.path()) {
                    for e2 in l2.flatten() {
                        if e2.path().is_dir() {
                            buckets.push(e2.path());
                        }
                    }
                }
            }
        }
        for bkt in buckets {
            let b_stats = get_dir_stats_fast(&bkt, true);
            if b_stats.physical_bytes < 512 * 1024 * 1024 {
                continue;
            }
            let locked = is_bucket_locked(&bkt, cargo_busy);
            let rel_tag = bkt
                .strip_prefix(&cargo_build_root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| bkt.display().to_string());
            let tot_gb = round_n(b_stats.physical_bytes as f64 / 1_073_741_824.0, 2);
            let tot_mb = round_n(b_stats.physical_bytes as f64 / 1_048_576.0, 1);
            let matched = match_bucket_manifest(&bkt, &live_roots);
            let (age_days, _) = latest_write_age_days(&bkt, 2);

            if let Some((pkg, mf_dir)) = matched {
                let cap_bytes = cap_mb * 1_048_576;
                let excess_bytes = b_stats.physical_bytes.saturating_sub(cap_bytes);
                if excess_bytes > 0 || opts.force_cargo_sweep {
                    let id = alloc_id();
                    candidates.push(AutoGcCandidate {
                        id,
                        category: "CargoSweep".to_owned(),
                        title: format!("Cargo构建裁枝: {pkg} [R:]"),
                        path: bkt.display().to_string(),
                        total_bytes: None,
                        total_gb: tot_gb,
                        total_mb: tot_mb,
                        reclaimable_bytes: excess_bytes,
                        reclaimable_gb: round_n(excess_bytes as f64 / 1_073_741_824.0, 2),
                        reclaimable_mb: round_n(excess_bytes as f64 / 1_048_576.0, 1),
                        safe_auto: !locked,
                        locked,
                        soft_locked: false,
                        reason: format!(
                            "{}; 源码={}",
                            if excess_bytes > 0 {
                                format!(
                                    "超上限({}GB)可裁 {:.2}GB",
                                    cap_mb / 1024,
                                    excess_bytes as f64 / 1_073_741_824.0
                                )
                            } else {
                                "强制 Cargo sweep".to_owned()
                            },
                            mf_dir.display()
                        ),
                        action_kind: "CargoSweep".to_owned(),
                        action_meta: json!({
                            "manifestDir": mf_dir.display().to_string(),
                            "capMb": cap_mb,
                            "targetDir": bkt.display().to_string(),
                            "days": sweep_days,
                        }),
                        executed: false,
                    });
                }
                let (inc_recl, inc_victims) =
                    collect_redundant_incremental_sessions(&bkt, 6.0, 1);
                if inc_recl >= 64 * 1024 * 1024 && !inc_victims.is_empty() {
                    let id = alloc_id();
                    let samples: Vec<String> = inc_victims
                        .iter()
                        .take(3)
                        .map(|p| p.display().to_string())
                        .collect();
                    sidecar.insert(
                        id.clone(),
                        inc_victims
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect(),
                    );
                    candidates.push(AutoGcCandidate {
                        id: id.clone(),
                        category: "IncrementalPrune".to_owned(),
                        title: format!("Rust冗余增量会话裁枝: {pkg} [R:]"),
                        path: bkt.display().to_string(),
                        total_bytes: None,
                        total_gb: tot_gb,
                        total_mb: tot_mb,
                        reclaimable_bytes: inc_recl,
                        reclaimable_gb: round_n(inc_recl as f64 / 1_073_741_824.0, 2),
                        reclaimable_mb: round_n(inc_recl as f64 / 1_048_576.0, 1),
                        safe_auto: !locked,
                        locked,
                        soft_locked: false,
                        reason: format!(
                            "保留每crate最新增量会话及<6h活跃分片，安全裁枝 {} 个历史副本",
                            inc_victims.len()
                        ),
                        action_kind: "RemovePathsSidecar".to_owned(),
                        action_meta: json!({
                            "pathCount": inc_victims.len(),
                            "samplePaths": samples,
                            "sidecarRef": format!("autogc-paths.json#{id}"),
                        }),
                        executed: false,
                    });
                }
            } else {
                let is_orphan = age_days >= 3.0;
                let recl_b = if is_orphan { b_stats.physical_bytes } else { 0 };
                let id = alloc_id();
                let crates = bucket_top_level_crates(&bkt);
                candidates.push(AutoGcCandidate {
                    id,
                    category: if is_orphan {
                        "OrphanBucket".to_owned()
                    } else {
                        "UnindexedProject".to_owned()
                    },
                    title: format!("未纳管Cargo项目桶: {rel_tag}"),
                    path: bkt.display().to_string(),
                    total_bytes: None,
                    total_gb: tot_gb,
                    total_mb: tot_mb,
                    reclaimable_bytes: recl_b,
                    reclaimable_gb: round_n(recl_b as f64 / 1_073_741_824.0, 2),
                    reclaimable_mb: round_n(recl_b as f64 / 1_048_576.0, 1),
                    safe_auto: is_orphan && !locked && (recl_b as f64 / 1_073_741_824.0) <= policy.autogc.tier1_max_item_gb.max(2.0),
                    locked,
                    soft_locked: false,
                    reason: format!("闲置{age_days}天; 特征crate=[{}]", crates.into_iter().take(6).collect::<Vec<_>>().join(", ")),
                    action_kind: if is_orphan { "RemoveDir".to_owned() } else { "None".to_owned() },
                    action_meta: json!({ "targetDir": bkt.display().to_string(), "ageDays": age_days }),
                    executed: false,
                });
                if !is_orphan {
                    let (inc_recl, inc_victims) =
                        collect_redundant_incremental_sessions(&bkt, 6.0, 1);
                    if inc_recl >= 64 * 1024 * 1024 && !inc_victims.is_empty() {
                        let sid = alloc_id();
                        sidecar.insert(
                            sid.clone(),
                            inc_victims
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect(),
                        );
                        candidates.push(AutoGcCandidate {
                            id: sid.clone(),
                            category: "IncrementalPrune".to_owned(),
                            title: format!("Rust冗余增量会话裁枝: {rel_tag} [R:]"),
                            path: bkt.display().to_string(),
                            total_bytes: None,
                            total_gb: tot_gb,
                            total_mb: tot_mb,
                            reclaimable_bytes: inc_recl,
                            reclaimable_gb: round_n(inc_recl as f64 / 1_073_741_824.0, 2),
                            reclaimable_mb: round_n(inc_recl as f64 / 1_048_576.0, 1),
                            safe_auto: !locked,
                            locked,
                            soft_locked: false,
                            reason: format!(
                                "保留最新增量会话及<6h活跃分片，安全裁枝 {} 个历史副本",
                                inc_victims.len()
                            ),
                            action_kind: "RemovePathsSidecar".to_owned(),
                            action_meta: json!({
                                "pathCount": inc_victims.len(),
                                "sidecarRef": format!("autogc-paths.json#{sid}"),
                            }),
                            executed: false,
                        });
                    }
                }
            }
        }
    }

    // 2. Cargo registry\src unpacked cache across CARGO_HOME, R:\cargo, and ~/.cargo
    for reg_src in discover_cargo_registry_src_roots(&home, &dev_root) {
        let b = get_dir_stats_fast(&reg_src, true).physical_bytes;
        if b > 50 * 1024 * 1024 {
            let id = alloc_id();
            candidates.push(AutoGcCandidate {
                id,
                category: "ToolchainCache".to_owned(),
                title: format!("Cargo已解压源码缓存(registry\\src: {})", reg_src.display()),
                path: reg_src.display().to_string(),
                total_bytes: None,
                total_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                total_mb: round_n(b as f64 / 1_048_576.0, 1),
                reclaimable_bytes: b,
                reclaimable_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                reclaimable_mb: round_n(b as f64 / 1_048_576.0, 1),
                safe_auto: !cargo_busy,
                locked: cargo_busy,
                soft_locked: false,
                reason: "可由 .crate 压缩包即时重解压，安全删除".to_owned(),
                action_kind: "RemoveDir".to_owned(),
                action_meta: json!({ "targetDir": reg_src.display().to_string() }),
                executed: false,
            });
        }
    }

    // 3. sccache LRU trim
    let sccache_dir = dev_root.join("sccache");
    let sccache_cap = sccache_cap_for_watermark(&watermark, &policy.autogc);
    let min_age_h = if policy.autogc.sccache_min_file_age_hours > 0.0 {
        policy.autogc.sccache_min_file_age_hours
    } else {
        12.0
    };
    let (sc_tot, sc_recl, sc_victims) =
        collect_sccache_lru_candidates(&sccache_dir, sccache_cap, min_age_h);
    if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
        let id = alloc_id();
        let samples: Vec<String> = sc_victims
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect();
        let all_paths: Vec<String> = sc_victims.iter().map(|p| p.display().to_string()).collect();
        sidecar.insert(id.clone(), all_paths);
        candidates.push(AutoGcCandidate {
            id: id.clone(),
            category: "SccacheTrim".to_owned(),
            title: format!("R盘 sccache LRU冷缓存裁枝 (目标<={sccache_cap}GB)"),
            path: sccache_dir.display().to_string(),
            total_bytes: None,
            total_gb: round_n(sc_tot as f64 / 1_073_741_824.0, 2),
            total_mb: round_n(sc_tot as f64 / 1_048_576.0, 1),
            reclaimable_bytes: sc_recl,
            reclaimable_gb: round_n(sc_recl as f64 / 1_073_741_824.0, 2),
            reclaimable_mb: round_n(sc_recl as f64 / 1_048_576.0, 1),
            safe_auto: true,
            locked: false,
            soft_locked: false,
            reason: format!(
                "当前{:.2}GB超{watermark}上限({sccache_cap}GB), 按最旧(>{min_age_h}h)LRU淘汰 {} 个冷对象",
                sc_tot as f64 / 1_073_741_824.0,
                sc_victims.len()
            ),
            action_kind: "TrimSccacheLru".to_owned(),
            action_meta: json!({
                "capGb": sccache_cap,
                "targetDir": sccache_dir.display().to_string(),
                "minAgeHours": min_age_h,
                "pathCount": sc_victims.len(),
                "samplePaths": samples,
                "sidecarRef": format!("autogc-paths.json#{id}"),
            }),
            executed: false,
        });
    }

    // 4. Gradle old dists/caches + stale tool logs (`.workbuddy/logs`)
    let gradle_dists = dev_root.join(r"gradle\wrapper\dists");
    let keep_gradle = policy.autogc.gradle_keep_versions.max(2);
    let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
    if gr_recl > 32 * 1024 * 1024 {
        let id = alloc_id();
        let all_p: Vec<String> = gr_victims.iter().map(|p| p.display().to_string()).collect();
        sidecar.insert(id.clone(), all_p);
        candidates.push(AutoGcCandidate {
            id: id.clone(),
            category: "GradleCache".to_owned(),
            title: format!("Gradle 陈旧版本发行包 (保留最新 {keep_gradle} 版)"),
            path: gradle_dists.display().to_string(),
            total_bytes: None,
            total_gb: round_n(gr_recl as f64 / 1_073_741_824.0, 2),
            total_mb: round_n(gr_recl as f64 / 1_048_576.0, 1),
            reclaimable_bytes: gr_recl,
            reclaimable_gb: round_n(gr_recl as f64 / 1_073_741_824.0, 2),
            reclaimable_mb: round_n(gr_recl as f64 / 1_048_576.0, 1),
            safe_auto: true,
            locked: false,
            soft_locked: false,
            reason: format!("可淘汰 {} 个历史 Gradle wrapper 发行目录", gr_victims.len()),
            action_kind: "RemovePathsSidecar".to_owned(),
            action_meta: json!({ "pathCount": gr_victims.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
            executed: false,
        });
    }

    let wb_logs = home.join(r".workbuddy\logs");
    if wb_logs.is_dir() {
        let (age, dt) = latest_write_age_days(&wb_logs, 2);
        let b = get_dir_stats_fast(&wb_logs, false).logical_bytes;
        if age >= 14.0 && b > 5 * 1024 * 1024 {
            let id = alloc_id();
            candidates.push(AutoGcCandidate {
                id,
                category: "ToolLogs".to_owned(),
                title: ".workbuddy 陈旧日志 (>14d)".to_owned(),
                path: wb_logs.display().to_string(),
                total_bytes: None,
                total_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                total_mb: round_n(b as f64 / 1_048_576.0, 1),
                reclaimable_bytes: b,
                reclaimable_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                reclaimable_mb: round_n(b as f64 / 1_048_576.0, 1),
                safe_auto: true,
                locked: false,
                soft_locked: false,
                reason: format!("已停用工具日志(最近写入: {})", dt.format("%Y-%m-%dZ")),
                action_kind: "RemoveDir".to_owned(),
                action_meta: json!({ "targetDir": wb_logs.display().to_string() }),
                executed: false,
            });
        }
    }

    // 5. Dormant tool directories scan
    if opts.include_dormant_scan {
        for d in scan_dormant_tools(
            &home,
            &localapp,
            &std::env::var("APPDATA").unwrap_or_default(),
            &dev_root,
        ) {
            let id = alloc_id();
            candidates.push(AutoGcCandidate {
                id,
                category: "DormantTool".to_owned(),
                title: format!("休眠目录: {}", d.label),
                path: d.path.display().to_string(),
                total_bytes: None,
                total_gb: round_n(d.logical_bytes as f64 / 1_073_741_824.0, 2),
                total_mb: round_n(d.logical_bytes as f64 / 1_048_576.0, 1),
                reclaimable_bytes: 0,
                reclaimable_gb: 0.0,
                reclaimable_mb: 0.0,
                safe_auto: false,
                locked: false,
                soft_locked: false,
                reason: format!(
                    "只报不自动删; 已闲置 {} 天(最近写入: {})",
                    d.age_days,
                    d.dt.format("%Y-%m-%dZ")
                ),
                action_kind: "None".to_owned(),
                action_meta: json!({ "scope": d.scope, "ageDays": d.age_days }),
                executed: false,
            });
        }
    }

    // 6. Execute approved/safe candidates FIRST for Cargo/Sccache/ToolLogs, then run multi-agent session pipeline
    let mut executed: Vec<AutoGcExecutedEntry> = Vec::new();
    let mut ledger_items: Vec<GcLedgerItem> = Vec::new();
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut total_reclaimed_mb = 0.0_f64;

    let allow_exec = !opts.dry_run && (opts.approve || policy.autogc.auto_safe_tier1);
    for cand in &mut candidates {
        let id_match =
            opts.ids.is_empty() || opts.ids.iter().any(|i| i.eq_ignore_ascii_case(&cand.id));
        let cat_match = opts.categories.is_empty()
            || opts
                .categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&cand.category));
        let soft_ok = !cand.soft_locked || opts.include_soft_locked;
        let can_run = allow_exec
            && !opts.compact_only
            && id_match
            && cat_match
            && !cand.locked
            && soft_ok
            && cand.reclaimable_bytes > 0
            && (cand.safe_auto || opts.approve || !opts.ids.is_empty());
        if !can_run {
            continue;
        }
        let recl_mb: f64 = match cand.action_kind.as_str() {
            "CargoSweep" => {
                let bkt = Path::new(&cand.path);
                if policy.ensure_unprotected(bkt).is_err() {
                    continue;
                }
                let mf_dir = cand
                    .action_meta
                    .get("manifestDir")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let days = cand
                    .action_meta
                    .get("days")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(14);
                let before_b = get_dir_stats_fast(bkt, true).physical_bytes;
                let sweep_exes = find_path_executables(&["cargo-sweep"]);
                if let Some(sweep_exe) = sweep_exes.get("cargo-sweep").and_then(|v| v.first()) {
                    let _ = Command::new(sweep_exe)
                        .current_dir(mf_dir)
                        .env("CARGO_TARGET_DIR", bkt)
                        .args(["sweep", "--time", &days.to_string()])
                        .output();
                } else {
                    // Fallback: prune incremental shards > N days cleanly
                    let incr = bkt.join("debug").join("incremental");
                    if incr.is_dir() && policy.ensure_unprotected(&incr).is_ok() {
                        let cut = Utc::now() - Duration::days(days as i64);
                        if let Ok(rd) = fs::read_dir(&incr) {
                            for ent in rd.flatten() {
                                let p = ent.path();
                                if let Ok(mt) = ent.metadata().and_then(|m| m.modified()) {
                                    if DateTime::<Utc>::from(mt) < cut {
                                        let _ = remove_tree_safe(policy, &p, false);
                                    }
                                }
                            }
                        }
                    }
                }
                let after_b = get_dir_stats_fast(bkt, true).physical_bytes;
                round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 1)
            }
            "RemoveDir" => {
                let dir = Path::new(&cand.path);
                let before_b = get_dir_stats_fast(dir, true).physical_bytes;
                if policy.ensure_unprotected(dir).is_ok()
                    && remove_tree_safe(policy, dir, false).is_ok()
                {
                    let after_b = if dir.exists() {
                        get_dir_stats_fast(dir, true).physical_bytes
                    } else {
                        0
                    };
                    round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 1)
                } else {
                    0.0
                }
            }
            "TrimSccacheLru" | "RemovePathsSidecar" => {
                let mut freed_b = 0u64;
                if let Some(paths) = sidecar.get(&cand.id) {
                    for raw in paths {
                        let p = Path::new(raw);
                        if policy.ensure_unprotected(p).is_ok() {
                            if p.is_file() {
                                let b = p.metadata().map(|m| m.len()).unwrap_or(0);
                                if fs::remove_file(p).is_ok() {
                                    freed_b = freed_b.saturating_add(b);
                                }
                            } else if p.is_dir() {
                                let b = get_dir_stats_fast(p, true).physical_bytes;
                                if remove_tree_safe(policy, p, false).is_ok() {
                                    freed_b = freed_b.saturating_add(b);
                                }
                            }
                        }
                    }
                }
                round_n(freed_b as f64 / 1_048_576.0, 1)
            }
            _ => continue,
        };
        cand.executed = true;
        executed.push(AutoGcExecutedEntry {
            id: cand.id.clone(),
            status: "EXECUTED".to_owned(),
            reclaimed_mb: recl_mb,
        });
        if recl_mb > 0.0 {
            let drv = gc_drive_key(&cand.path, "");
            let cn = gc_category_from_title(&cand.title, &cand.category);
            total_reclaimed_mb += recl_mb;
            *by_drive.entry(drv.clone()).or_insert(0.0) += recl_mb;
            *by_cat.entry(cn.clone()).or_insert(0.0) += recl_mb;
            ledger_items.push(GcLedgerItem {
                id: cand.id.clone(),
                cat: cn,
                drive: drv,
                mb: recl_mb,
                target: cand.path.clone(),
            });
        }
    }

    // 7. Run unified multi-agent session clean + NTFS LZX compression
    let pipe_mode = if !opts.dry_run && (opts.approve || opts.auto_compact_cold) {
        "clean"
    } else {
        "audit-only"
    };
    let pipe_res = run_unified_pipeline(&UnifiedPipelineOpts {
        mode: pipe_mode,
        home: &home,
        out_dir,
        policy_cfg: &policy.gemini_governance,
        skip_magpie: false,
        magpie_csv_file: None,
        full_ledger_sync: false,
    });
    if let Ok(ref pr) = pipe_res {
        // Check generated `sessions-analytics-latest.json` for pending reclaim / LZX paths
        let sess_json = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
        if let Ok(raw) = fs::read_to_string(&sess_json) {
            if let Ok(sv) =
                serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
            {
                if let Some(arr) = sv.get("lzxPendingPaths").and_then(|v| v.as_array()) {
                    let paths: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                        .collect();
                    if !paths.is_empty() {
                        let est_mb = round_n(pr.other_compact_est_save_mb, 1);
                        let id = alloc_id();
                        sidecar.insert(id.clone(), paths.clone());
                        let mut ex = false;
                        let mut saved_mb = 0.0;
                        if !opts.dry_run && (opts.approve || opts.auto_compact_cold) {
                            let saved_b = compact_paths_lzx(policy, &paths, &log_file);
                            saved_mb = round_n(saved_b as f64 / 1_048_576.0, 1);
                            ex = true;
                            executed.push(AutoGcExecutedEntry {
                                id: id.clone(),
                                status: "EXECUTED".to_owned(),
                                reclaimed_mb: saved_mb,
                            });
                            if saved_mb > 0.0 {
                                total_reclaimed_mb += saved_mb;
                                *by_drive.entry("LZX".to_owned()).or_insert(0.0) += saved_mb;
                                *by_cat.entry("LZX Compact".to_owned()).or_insert(0.0) += saved_mb;
                            }
                        }
                        let show_mb = if ex { saved_mb } else { est_mb };
                        candidates.push(AutoGcCandidate {
                            id: id.clone(),
                            category: "MagpieArchiveCompact".to_owned(),
                            title: format!("冷会话/存档 LZX 无损压缩 ({} 文件)", paths.len()),
                            path: home
                                .join(r".config\magpie\request-archive")
                                .display()
                                .to_string(),
                            total_bytes: None,
                            total_gb: round_n(show_mb / 1024.0, 2),
                            total_mb: show_mb,
                            reclaimable_bytes: if ex {
                                0
                            } else {
                                (show_mb * 1_048_576.0) as u64
                            },
                            reclaimable_gb: if ex {
                                0.0
                            } else {
                                round_n(show_mb / 1024.0, 2)
                            },
                            reclaimable_mb: if ex { 0.0 } else { show_mb },
                            safe_auto: true,
                            locked: false,
                            soft_locked: false,
                            reason: "原位 NTFS LZX 透明压缩冷数据，兼顾回溯与空间".to_owned(),
                            action_kind: "CompactNtfsPaths".to_owned(),
                            action_meta: json!({
                                "pathCount": paths.len(),
                                "samplePaths": paths.iter().take(3).cloned().collect::<Vec<_>>(),
                                "sidecarRef": format!("autogc-paths.json#{id}"),
                            }),
                            executed: ex,
                        });
                    }
                }
            }
        }
    }

    // 8. Optional Context Audit summary
    let ctx_summary = if !opts.skip_context_audit {
        if let Ok(ca) = invoke_context_audit(&home, out_dir, opts.main_dir, policy, false, &op_id) {
            serde_json::from_str::<Value>(&ca.agent_summary_json).ok()
        } else {
            None
        }
    } else {
        None
    };

    let c_after = query_drive_free_gb("C:").unwrap_or(c_free);
    let r_after = query_drive_free_gb("R:").or(r_free);

    let pending_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_now_ids: Vec<String> = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked && c.reclaimable_bytes > 0)
        .map(|c| c.id.clone())
        .collect();
    let dormant_items: Vec<&AutoGcCandidate> = candidates
        .iter()
        .filter(|c| c.category == "DormantTool")
        .collect();
    let dormant_gb = round_n(dormant_items.iter().map(|c| c.total_gb).sum(), 2);
    let unindexed_cnt = candidates
        .iter()
        .filter(|c| matches!(c.category.as_str(), "UnindexedProject" | "OrphanBucket"))
        .count();

    let sidecar_path = rep_dir.join("autogc-paths.json");
    write_atomic_utf8(&sidecar_path, &serde_json::to_string_pretty(&sidecar)?)?;

    let report = AutoGcReport {
        schema_version: "2.2".to_owned(),
        generated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        mode: mode_str.to_owned(),
        duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
        watermark: watermark.clone(),
        active_processes: json!({
            "cargoOrRustc": cargo_busy,
            "rustAnalyzer": ra_busy,
        }),
        drives: json!({
            "cFreeGb": c_after,
            "rFreeGb": r_after.unwrap_or(0.0),
            "rUsedGb": r_used,
        }),
        r_drive_breakdown_gb: r_breakdown,
        total_reclaimable_gb: round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
        pre_scan_summary: json!({
            "reclaimableGb": round_n((pending_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
            "safeImmediateGb": round_n((safe_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
        }),
        triage: json!({
            "safeNowIds": safe_now_ids,
            "softLockedIds": Value::Array(Vec::new()),
            "safeNowGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "dormantCount": dormant_items.len(),
            "dormantTotalGb": dormant_gb,
        }),
        summary: json!({
            "totalItems": candidates.len(),
            "reclaimableGb": round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
            "safeImmediateGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "orphanCount": candidates.iter().filter(|c| c.category == "OrphanBucket").count(),
            "unindexedCount": unindexed_cnt,
            "dormantCount": dormant_items.len(),
        }),
        context_audit: ctx_summary,
        sidecar_paths: "autogc-paths.json".to_owned(),
        candidates,
        executed,
    };

    write_atomic_utf8(
        &rep_dir.join("autogc-latest.json"),
        &serde_json::to_string(&report)?,
    )?;

    let mut md = vec![
        format!("# R:/Dev 自动化 GC 报告 (Schema {} · {})", report.schema_version, report.generated_at),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ C: 可用 **{c_after} GB** ｜ R: 可用 **{:.2} GB** ｜ 本次实收：**{:.1} MB**",
            report.mode,
            report.watermark,
            r_after.unwrap_or(0.0),
            total_reclaimed_mb
        ),
        String::new(),
        "| ID | 类别 | 标题 | 体积(MB) | 可收(MB) | 已执行 | 说明 |".to_owned(),
        "|---|---|---|---:|---:|:---:|---|".to_owned(),
    ];
    for c in &report.candidates {
        md.push(format!(
            "| {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            c.id,
            c.category,
            c.title,
            c.total_mb,
            c.reclaimable_mb,
            if c.executed { "YES" } else { "-" },
            c.reason
        ));
    }
    write_atomic_utf8(
        &rep_dir.join("autogc-latest.md"),
        &format!("{}\n", md.join("\n")),
    )?;

    if !opts.dry_run && total_reclaimed_mb >= 0.1 {
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("auto-gc.log");
        let _ = write_maint_gc_event(
            out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("autogc|{op_id}"),
                ts: report.generated_at.clone(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "autogc".to_owned(),
                mode: mode_str.to_owned(),
                op_id: op_id.clone(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(total_reclaimed_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                c_free_before_gb: Some(c_free),
                c_free_after_gb: Some(c_after),
                r_free_before_gb: r_free,
                r_free_after_gb: r_after,
                items: ledger_items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(out_dir, opts.main_dir, false);
    }

    let msg = format!(
        "mode={mode_str} watermark={watermark} reclaimedMb={:.1} pendingGb={}",
        total_reclaimed_mb, report.total_reclaimable_gb
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir: opts.main_dir,
        component: "autogc",
        event: "autogc_done",
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermark_thresholds_classify_green_yellow_red() {
        let cfg = AutoGcCfg {
            watermark_yellow_gb: 35.0,
            watermark_red_gb: 22.0,
            ..Default::default()
        };
        assert_eq!(evaluate_r_watermark(Some(43.0), &cfg), "GREEN");
        assert_eq!(evaluate_r_watermark(Some(28.0), &cfg), "YELLOW");
        assert_eq!(evaluate_r_watermark(Some(19.5), &cfg), "RED");
        assert_eq!(evaluate_r_watermark(None, &cfg), "GREEN");
    }

    #[test]
    fn dry_run_auto_gc_on_isolated_temp_out_dir_does_not_mutate() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let main_dir = Path::new(r"C:\Maintenance");
            if main_dir.join(r"config\policy.json").is_file() {
                let res = run_auto_gc(&AutoGcOpts {
                    main_dir,
                    out_dir_override: Some(dir.path()),
                    approve: false,
                    dry_run: true,
                    include_dormant_scan: false,
                    force_cargo_sweep: false,
                    auto_compact_cold: false,
                    skip_context_audit: true,
                    ids: Vec::new(),
                    categories: Vec::new(),
                    compact_only: false,
                    include_soft_locked: false,
                });
                assert!(res.is_ok());
                if let Ok(rep) = res {
                    assert_eq!(rep.schema_version, "2.2");
                    assert_eq!(rep.mode, "DRY_RUN");
                    assert!(rep.executed.is_empty());
                    assert!(dir.path().join(r"reports\autogc-latest.json").is_file());
                }
            }
        }
    }

    #[test]
    fn incremental_session_dedup_keeps_newest_and_prunes_older_duplicates() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let incr = dir.path().join(r"debug\incremental");
            let old_s = incr.join("my_crate-old00001");
            let new_s = incr.join("my_crate-new00002");
            let _ = fs::create_dir_all(&old_s);
            let _ = fs::create_dir_all(&new_s);
            let payload = vec![0u8; 4096];
            let _ = fs::write(old_s.join("dep.bin"), &payload);
            std::thread::sleep(std::time::Duration::from_millis(25));
            let _ = fs::write(new_s.join("dep.bin"), &payload);
            let (bytes, victims) = collect_redundant_incremental_sessions(dir.path(), 0.0, 1);
            assert!(bytes >= 4096);
            assert_eq!(victims, vec![old_s]);
        }
    }
}
