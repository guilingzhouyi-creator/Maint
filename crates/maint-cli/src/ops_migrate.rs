use crate::ops_tasks::build_default_task_specs;
use crate::uac_worker::{launch_uac_batch, SyncPair, UacPlan};
use anyhow::Context as _;
use maint_analytics::sessions_catalog::import_parse_cache_json_file;
use maint_analytics::usage_ledger::{checkpoint_sqlite_wal_file, merge_usage_ledger_sqlite};
use maint_core::config::{Policy, RepoPaths};
use maint_core::discovery::MaintHomeResolution;
use maint_core::logging::new_op_id;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, sha256_hex_file, write_atomic_utf8};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::sync::NamedEvent;
use maint_win32::win_tasks::{
    build_task_xml, delete_scheduled_task, query_all_tasks, register_task_xml,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const LEGACY_APP_DIR_PRIMARY: &str = "PC-Maintenance";
const LEGACY_APP_DIR_ALT: &str = "pc-maintenance";
const CANONICAL_APP_DIR: &str = "Maint";

const LEGACY_TASK_PATHS: &[&str] = &[
    r"\PC-Maintenance-RuntimeGovernor",
    r"\PC-Maintenance-BootMemProbe",
    r"\PC-Maintenance-RustWorkerGC",
    r"\PC-Maintenance-JunkScan",
];

const LEGACY_CONFIG_IPC_REPLACEMENTS: &[(&str, &str)] = &[
    (
        r"Local\PCMaintUserDaemonReload",
        r"Local\MaintUserDaemonReload",
    ),
    (r"Local\PCMaintUserDaemonWake", r"Local\MaintUserDaemonWake"),
    (r"Local\PCMaintUserDaemonStop", r"Local\MaintUserDaemonStop"),
    (r"Local\PCMaintUserDaemon", r"Local\MaintUserDaemon"),
    (r"Local\PCMaintStopFallback", r"Local\MaintStopFallback"),
    (r"Local\PCMaintWakeFallback", r"Local\MaintWakeFallback"),
    (r"Local\PCMaintReloadFallback", r"Local\MaintReloadFallback"),
    ("PC-Maintenance-Rust/1.0", "Maint/1.0"),
    (
        r"\PC-Maintenance-RuntimeGovernor",
        r"\Maint-RuntimeGovernor",
    ),
    (r"\PC-Maintenance-BootMemProbe", r"\Maint-BootMemProbe"),
    (r"\PC-Maintenance-RustWorkerGC", r"\Maint-RustWorkerGC"),
    (r"\PC-Maintenance-JunkScan", r"\Maint-JunkScan"),
];

const LEGACY_AUTOGC_KEY_RENAMES: &[(&str, &str)] = &[
    (
        "auto_prune_r_drive_below_gb",
        "auto_prune_dev_drive_below_gb",
    ),
    ("autoPruneRDriveBelowGb", "auto_prune_dev_drive_below_gb"),
    (
        "governor_r_yellow_cooldown_hours",
        "governor_dev_yellow_cooldown_hours",
    ),
    (
        "governorRYellowCooldownHours",
        "governor_dev_yellow_cooldown_hours",
    ),
    (
        "governor_c_low_cooldown_hours",
        "governor_system_low_cooldown_hours",
    ),
    (
        "governorCLowCooldownHours",
        "governor_system_low_cooldown_hours",
    ),
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MigrateStepItem {
    pub kind: &'static str,
    pub source: String,
    pub target: String,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MigrateReport {
    pub ok: bool,
    pub dry_run: bool,
    pub idempotent_clean: bool,
    pub target_home: String,
    pub target_out_dir: String,
    pub legacy_sources_found: Vec<String>,
    pub files_copied: usize,
    pub sqlite_checkpointed: usize,
    pub ledger_rows_merged: usize,
    pub parse_cache_imported: usize,
    pub configs_rewritten: usize,
    pub gc_ledger_normalized: usize,
    pub tasks_upgraded: Vec<String>,
    pub legacy_tasks_removed: Vec<String>,
    pub steps: Vec<MigrateStepItem>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

fn default_canonical_out_dir(main_dir: &Path, policy: Option<&Policy>) -> PathBuf {
    if let Some(localapp) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(localapp);
        if !p.as_os_str().is_empty() {
            return p.join(CANONICAL_APP_DIR);
        }
    }
    if let Some(pol) = policy {
        let resolved = pol.resolved_output_dir();
        let lower = resolved.to_string_lossy().to_ascii_lowercase();
        if !lower.contains("pc-maintenance") {
            return resolved;
        }
    }
    main_dir.join("data")
}

fn discover_legacy_out_dirs(target_out: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let target_low = target_out.to_string_lossy().to_ascii_lowercase();
    let mut push_if_new = |cand: PathBuf| {
        let key = cand.to_string_lossy().to_ascii_lowercase();
        if key != target_low && cand.is_dir() && seen.insert(key) {
            found.push(cand);
        }
    };
    if let Some(localapp) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(localapp);
        for name in [LEGACY_APP_DIR_PRIMARY, LEGACY_APP_DIR_ALT] {
            push_if_new(base.join(name));
        }
    }
    if let Some(parent) = target_out.parent() {
        for name in [LEGACY_APP_DIR_PRIMARY, LEGACY_APP_DIR_ALT] {
            push_if_new(parent.join(name));
        }
    }
    found
}

fn signal_resident_daemons_to_stop(policy: Option<&Policy>) {
    let mut events = vec![
        r"Local\PCMaintUserDaemonStop".to_owned(),
        r"Local\MaintUserDaemonStop".to_owned(),
        r"Local\PCMaintStopFallback".to_owned(),
        r"Local\MaintStopFallback".to_owned(),
        r"Global\MaintSysStop".to_owned(),
        r"Local\MaintSysStopFallback".to_owned(),
    ];
    if let Some(p) = policy {
        let cfg_user = p.network_profile.resolved_user_stop_event().to_owned();
        if !events.contains(&cfg_user) {
            events.push(cfg_user);
        }
        let cfg_sys = p.network_profile.resolved_sys_stop_event().to_owned();
        if !events.contains(&cfg_sys) {
            events.push(cfg_sys);
        }
    }
    let mut signaled = false;
    for ev in events {
        if NamedEvent::signal_existing(&ev) {
            signaled = true;
        }
    }
    if signaled {
        thread::sleep(Duration::from_millis(650));
    }
}

fn replace_legacy_brand_preserving_repo_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.to_ascii_lowercase().find(LEGACY_APP_DIR_ALT) {
        out.push_str(&rest[..idx]);
        let matched = &rest[idx..idx + LEGACY_APP_DIR_ALT.len()];
        let after = &rest[idx + LEGACY_APP_DIR_ALT.len()..];
        if let Some(after_rs) = after.strip_prefix("-rs") {
            out.push_str(matched);
            out.push_str("-rs");
            rest = after_rs;
        } else if matched == LEGACY_APP_DIR_PRIMARY {
            out.push_str(CANONICAL_APP_DIR);
            rest = after;
        } else {
            out.push_str("maint");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn rewrite_legacy_string(s: &str) -> String {
    let mut cur = s.to_owned();
    for (from, to) in LEGACY_CONFIG_IPC_REPLACEMENTS {
        if cur.contains(from) {
            cur = cur.replace(from, to);
        }
    }
    replace_legacy_brand_preserving_repo_slug(&cur)
}

fn camel_to_snake_key(raw: &str) -> String {
    if raw.contains('_') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + 6);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn transform_policy_json_value(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = rewrite_legacy_string(s);
        }
        Value::Array(arr) => {
            for item in arr {
                transform_policy_json_value(item);
            }
        }
        Value::Object(map) => {
            // Migrate renamed autogc keys if this map has `autogc` child.
            if let Some(Value::Object(ag)) = map.get_mut("autogc") {
                let mut rewrites = Vec::new();
                for (old_k, new_k) in LEGACY_AUTOGC_KEY_RENAMES {
                    if let Some(v) = ag.remove(*old_k) {
                        rewrites.push(((*new_k).to_owned(), v));
                    }
                }
                let old_keys: Vec<String> = ag.keys().cloned().collect();
                for k in old_keys {
                    let snake = camel_to_snake_key(&k);
                    if snake != k {
                        if let Some(v) = ag.remove(&k) {
                            ag.entry(snake).or_insert(v);
                        }
                    }
                }
                for (k, v) in rewrites {
                    ag.entry(k).or_insert(v);
                }
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                if let Some(child) = map.get_mut(&k) {
                    transform_policy_json_value(child);
                }
            }
        }
        _ => {}
    }
}

fn copy_file_with_sha256_verify(src: &Path, dst: &Path) -> anyhow::Result<bool> {
    if dst.is_file() {
        let s_hash = sha256_hex_file(src)?;
        let d_hash = sha256_hex_file(dst)?;
        if s_hash == d_hash {
            return Ok(false);
        }
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)?;
    let (s_hash, _) = sha256_hex_file(src)?;
    let (d_hash, _) = sha256_hex_file(dst)?;
    if s_hash != d_hash {
        anyhow::bail!(
            "SHA-256 mismatch migrating {} -> {} ({s_hash} != {d_hash})",
            src.display(),
            dst.display()
        );
    }
    Ok(true)
}

fn collect_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(name, ".pre-migrate.bak" | ".deploy-backup") {
                    stack.push(p);
                }
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn is_sqlite_main_file(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("sqlite" | "db")
    )
}

fn is_sqlite_sidecar(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase();
    s.ends_with("-wal") || s.ends_with("-shm") || s.ends_with("-journal")
}

fn is_legacy_root_script(rel: &Path) -> bool {
    if rel.components().count() != 1 {
        return false;
    }
    matches!(
        rel.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("ps1")
    ) || rel
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("README.md"))
}

const LEGACY_GC_LEDGER_KEY_RENAMES: &[(&str, &str)] = &[
    ("cFreeBeforeGb", "systemFreeBeforeGb"),
    ("cFreeAfterGb", "systemFreeAfterGb"),
    ("rFreeBeforeGb", "devFreeBeforeGb"),
    ("rFreeAfterGb", "devFreeAfterGb"),
];

fn normalize_gc_ledger_file(path: &Path, dry_run: bool) -> anyhow::Result<usize> {
    if !path.is_file() {
        return Ok(0);
    }
    let raw = read_utf8_no_bom(path)?;
    let mut changed = 0usize;
    let mut out_lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(obj) = v.as_object_mut() {
                for (old_k, new_k) in LEGACY_GC_LEDGER_KEY_RENAMES {
                    if let Some(val) = obj.remove(*old_k) {
                        obj.entry((*new_k).to_owned()).or_insert(val);
                        changed += 1;
                    }
                }
                let cur_drv = obj.get("drive").and_then(Value::as_str).unwrap_or("");
                if cur_drv.is_empty() || cur_drv == "OTHER" {
                    let path_s = obj.get("path").and_then(Value::as_str).unwrap_or("");
                    let title_s = obj.get("title").and_then(Value::as_str).unwrap_or("");
                    let inferred = maint_analytics::gc::gc_drive_key(path_s, title_s);
                    if !inferred.is_empty() && inferred != "OTHER" {
                        obj.insert("drive".to_owned(), Value::String(inferred));
                        changed += 1;
                    }
                }
            }
            out_lines.push(serde_json::to_string(&v)?);
        } else {
            out_lines.push(trimmed.to_owned());
        }
    }
    if changed > 0 && !dry_run {
        let bak = PathBuf::from(format!("{}.pre-migrate.bak", path.display()));
        if !bak.is_file() {
            fs::copy(path, &bak)?;
        }
        let mut rendered = out_lines.join("\n");
        if !rendered.is_empty() {
            rendered.push('\n');
        }
        write_atomic_utf8(path, &rendered)?;
    }
    Ok(changed)
}

fn plan_config_rewrite(path: &Path) -> anyhow::Result<Option<(String, String)>> {
    if !path.is_file() {
        return Ok(None);
    }
    let before =
        read_utf8_no_bom(path).with_context(|| format!("reading config {}", path.display()))?;
    let mut val: Value = read_json_no_bom(path)
        .with_context(|| format!("parsing JSON config {}", path.display()))?;
    transform_policy_json_value(&mut val);
    let mut after = serde_json::to_string_pretty(&val)?;
    after.push('\n');
    if before == after {
        return Ok(None);
    }
    Ok(Some((before, after)))
}

fn try_write_config_pair(path: &Path, before: &str, after: &str) -> anyhow::Result<bool> {
    let bak = PathBuf::from(format!("{}.pre-migrate.bak", path.display()));
    if !bak.is_file() {
        if let Err(e) = fs::write(&bak, before) {
            if e.kind() == std::io::ErrorKind::PermissionDenied && !is_current_process_admin() {
                return Ok(false);
            }
            return Err(e).with_context(|| format!("writing backup {}", bak.display()));
        }
    }
    match write_atomic_utf8(path, after) {
        Ok(()) => Ok(true),
        Err(maint_core::error::MaintError::IoPath { ref source, .. })
            if source.kind() == std::io::ErrorKind::PermissionDenied
                && !is_current_process_admin() =>
        {
            Ok(false)
        }
        Err(e) => Err(e).with_context(|| format!("writing migrated config {}", path.display())),
    }
}

pub(crate) fn run_migrate(
    home_res: &MaintHomeResolution,
    policy: Option<&Policy>,
    target_out_override: Option<&Path>,
    explicit_legacy_dirs: Option<&[PathBuf]>,
    skip_tasks: bool,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<MigrateReport> {
    let effective_dry_run = dry_run || !approve;
    let target_home = home_res.main_dir.clone();
    let target_out = target_out_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_canonical_out_dir(&target_home, policy));
    let legacy_out_dirs = match explicit_legacy_dirs {
        Some(dirs) => dirs
            .iter()
            .filter(|d| d.as_path() != target_out.as_path() && d.is_dir())
            .cloned()
            .collect(),
        None => discover_legacy_out_dirs(&target_out),
    };
    let legacy_sources_found: Vec<String> = legacy_out_dirs
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    let mut report = MigrateReport {
        ok: true,
        dry_run: effective_dry_run,
        idempotent_clean: false,
        target_home: target_home.display().to_string(),
        target_out_dir: target_out.display().to_string(),
        legacy_sources_found,
        files_copied: 0,
        sqlite_checkpointed: 0,
        ledger_rows_merged: 0,
        parse_cache_imported: 0,
        configs_rewritten: 0,
        gc_ledger_normalized: 0,
        tasks_upgraded: Vec::new(),
        legacy_tasks_removed: Vec::new(),
        steps: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
    };

    if !effective_dry_run {
        signal_resident_daemons_to_stop(policy);
        fs::create_dir_all(&target_out)?;
    }

    let backup_root = target_out.join(".pre-migrate.bak");

    // 1. Copy files from each legacy out_dir -> target_out with WAL checkpoint & SHA-256 verification.
    for leg_out in &legacy_out_dirs {
        let src_files = collect_files_recursive(leg_out);
        for src_p in src_files {
            if is_sqlite_sidecar(&src_p) {
                continue;
            }
            let Ok(rel) = src_p.strip_prefix(leg_out) else {
                continue;
            };
            if is_legacy_root_script(rel) {
                let arch_dst = backup_root.join("legacy-scripts").join(rel);
                if !arch_dst.is_file() {
                    report.steps.push(MigrateStepItem {
                        kind: "archive_legacy_script",
                        source: src_p.display().to_string(),
                        target: arch_dst.display().to_string(),
                        status: if effective_dry_run { "PLANNED" } else { "DONE" },
                        detail: "Move retired PowerShell/README shim out of runtime root"
                            .to_owned(),
                    });
                    if !effective_dry_run {
                        let _ = copy_file_with_sha256_verify(&src_p, &arch_dst)?;
                    }
                }
                continue;
            }
            // Legacy flat `analytics/usage-ledger.sqlite` & `extraction-cache.json` are merged below.
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            if rel_norm.eq_ignore_ascii_case("analytics/usage-ledger.sqlite")
                || rel_norm.eq_ignore_ascii_case("analytics/sessions/extraction-cache.json")
            {
                continue;
            }

            let dst_p = target_out.join(rel);
            if is_sqlite_main_file(&src_p) && !effective_dry_run {
                if let Err(e) = checkpoint_sqlite_wal_file(&src_p) {
                    report.warnings.push(format!(
                        "WAL checkpoint skipped on {}: {e}",
                        src_p.display()
                    ));
                } else {
                    report.sqlite_checkpointed += 1;
                }
            }
            let needs_copy = if dst_p.is_file() {
                sha256_hex_file(&src_p).ok() != sha256_hex_file(&dst_p).ok()
            } else {
                true
            };
            if needs_copy {
                report.steps.push(MigrateStepItem {
                    kind: "copy_data_file",
                    source: src_p.display().to_string(),
                    target: dst_p.display().to_string(),
                    status: if effective_dry_run {
                        "PLANNED"
                    } else {
                        "COPIED"
                    },
                    detail: "Lossless SHA-256 verified file transfer".to_owned(),
                });
                if !effective_dry_run && copy_file_with_sha256_verify(&src_p, &dst_p)? {
                    report.files_copied += 1;
                }
            }
        }
    }

    // 2. Merge flat `analytics/usage-ledger.sqlite` -> canonical `analytics/sessions/usage-ledger.sqlite`.
    let canonical_ledger = maint_core::OutPaths::new(&target_out).usage_ledger_sqlite();
    let mut flat_ledger_candidates: Vec<PathBuf> = legacy_out_dirs
        .iter()
        .map(|d| d.join("analytics").join("usage-ledger.sqlite"))
        .collect();
    flat_ledger_candidates.push(target_out.join("analytics").join("usage-ledger.sqlite"));
    for flat_db in flat_ledger_candidates {
        if flat_db.is_file() {
            report.steps.push(MigrateStepItem {
                kind: "merge_usage_ledger",
                source: flat_db.display().to_string(),
                target: canonical_ledger.display().to_string(),
                status: if effective_dry_run {
                    "PLANNED"
                } else {
                    "MERGED"
                },
                detail: "Checkpoint WAL and merge unique api_calls / daily_totals rows".to_owned(),
            });
            if !effective_dry_run {
                let merged = merge_usage_ledger_sqlite(&flat_db, &canonical_ledger)?;
                report.ledger_rows_merged += merged;
                let bak = PathBuf::from(format!("{}.migrated.bak", flat_db.display()));
                let _ = fs::rename(&flat_db, bak);
            }
        }
    }

    // 3. Merge legacy `extraction-cache.json` -> `sessions-catalog.sqlite::session_parse_cache`.
    let mut cache_candidates: Vec<PathBuf> = legacy_out_dirs
        .iter()
        .map(|d| {
            d.join("analytics")
                .join("sessions")
                .join("extraction-cache.json")
        })
        .collect();
    cache_candidates.push(
        target_out
            .join("analytics")
            .join("sessions")
            .join("extraction-cache.json"),
    );
    let max_entries = policy
        .map(|p| p.session_governance.parse_cache_max_entries)
        .unwrap_or(16_384);
    for leg_cache in cache_candidates {
        if leg_cache.is_file() {
            report.steps.push(MigrateStepItem {
                kind: "import_parse_cache",
                source: leg_cache.display().to_string(),
                target: maint_core::OutPaths::new(&target_out)
                    .sessions_catalog_sqlite()
                    .display()
                    .to_string(),
                status: if effective_dry_run {
                    "PLANNED"
                } else {
                    "IMPORTED"
                },
                detail: "Import parse cache JSON into sessions-catalog.sqlite".to_owned(),
            });
            if !effective_dry_run {
                let imported = import_parse_cache_json_file(&leg_cache, &target_out, max_entries)?;
                report.parse_cache_imported += imported;
                let bak = PathBuf::from(format!("{}.migrated.bak", leg_cache.display()));
                let _ = fs::rename(&leg_cache, bak);
            }
        }
    }

    // 4. Normalize gc-ledger.jsonl drive labels.
    let gc_ledger_p = maint_core::OutPaths::new(&target_out).gc_ledger();
    if gc_ledger_p.is_file() {
        let changed = normalize_gc_ledger_file(&gc_ledger_p, effective_dry_run)?;
        if changed > 0 {
            report.gc_ledger_normalized += changed;
            report.steps.push(MigrateStepItem {
                kind: "normalize_gc_ledger",
                source: gc_ledger_p.display().to_string(),
                target: gc_ledger_p.display().to_string(),
                status: if effective_dry_run {
                    "PLANNED"
                } else {
                    "NORMALIZED"
                },
                detail: format!("Backfilled {changed} legacy GC event drive letters"),
            });
        }
    }

    // 5. Rewrite legacy brand / IPC / key names in `<target_home>\config\*.json`.
    let cfg_dir = target_home.join("config");
    let mut uac_config_writes: Vec<(PathBuf, String, String)> = Vec::new();
    for fname in [
        "policy.json",
        "policy.local.json",
        "logging-policy.json",
        "logging-policy.local.json",
        "elevation-registry.json",
    ] {
        let cfg_p = cfg_dir.join(fname);
        if let Some((before, after)) = plan_config_rewrite(&cfg_p)? {
            let mut status = if effective_dry_run {
                "PLANNED"
            } else {
                "REWRITTEN"
            };
            if !effective_dry_run {
                if try_write_config_pair(&cfg_p, &before, &after)? {
                    report.configs_rewritten += 1;
                } else {
                    status = "QUEUED_UAC";
                    uac_config_writes.push((cfg_p.clone(), before, after));
                }
            } else {
                report.configs_rewritten += 1;
            }
            report.steps.push(MigrateStepItem {
                kind: "rewrite_config",
                source: cfg_p.display().to_string(),
                target: cfg_p.display().to_string(),
                status,
                detail:
                    "Updated legacy paths, IPC prefixes, and schema keys (with .pre-migrate.bak)"
                        .to_owned(),
            });
        }
    }

    // 6. Archive legacy `%LOCALAPPDATA%\PC-Maintenance` source directory out of `%LOCALAPPDATA%` once copied.
    for leg_out in &legacy_out_dirs {
        let Some(name) = leg_out.file_name() else {
            continue;
        };
        let base_archive = backup_root.join(name);
        let archived_dir = if !base_archive.exists() {
            base_archive
        } else {
            backup_root.join(format!(
                "{}_{}",
                name.to_string_lossy(),
                new_op_id("legacy")
            ))
        };
        if effective_dry_run {
            report.steps.push(MigrateStepItem {
                kind: "archive_legacy_dir",
                source: leg_out.display().to_string(),
                target: archived_dir.display().to_string(),
                status: "PLANNED",
                detail: "Archive legacy output directory out of LOCALAPPDATA".to_owned(),
            });
            continue;
        }
        if let Some(parent) = archived_dir.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut archived_target = None;
        if fs::rename(leg_out, &archived_dir).is_ok() {
            archived_target = Some(archived_dir.clone());
        } else {
            let fallback = PathBuf::from(format!("{}.migrated.bak", leg_out.display()));
            let fallback_target = if !fallback.exists() {
                fallback
            } else {
                PathBuf::from(format!(
                    "{}.{}.migrated.bak",
                    leg_out.display(),
                    new_op_id("legacy")
                ))
            };
            if let Err(e) = fs::rename(leg_out, &fallback_target) {
                report.warnings.push(format!(
                    "legacy dir {} remains due to open handle ({e}); close readers and re-run `maint migrate --approve`",
                    leg_out.display()
                ));
            } else {
                archived_target = Some(fallback_target);
            }
        }
        if let Some(target_path) = archived_target {
            report.steps.push(MigrateStepItem {
                kind: "archive_legacy_dir",
                source: leg_out.display().to_string(),
                target: target_path.display().to_string(),
                status: "ARCHIVED",
                detail: "Archived legacy output directory out of LOCALAPPDATA".to_owned(),
            });
        }
    }

    // 7. Upgrade Windows Scheduled Tasks (`\PC-Maintenance-*` -> `\Maint-*`).
    if !skip_tasks {
        let eff_pol = Policy::load_from_main_dir(&target_home)
            .ok()
            .or_else(|| policy.cloned())
            .unwrap_or_default();
        let is_admin = is_current_process_admin();
        let specs = build_default_task_specs(&target_home, &eff_pol, is_admin);
        let existing_tasks = query_all_tasks().unwrap_or_default();
        let existing_map: std::collections::BTreeMap<
            String,
            &maint_win32::win_tasks::ScheduledTaskInfo,
        > = existing_tasks
            .iter()
            .map(|t| (t.uri.to_ascii_lowercase(), t))
            .collect();
        let existing_paths: BTreeSet<String> = existing_map.keys().cloned().collect();

        for spec in &specs {
            let already_matches = existing_map
                .get(&spec.task_path.to_ascii_lowercase())
                .is_some_and(|t| {
                    t.enabled
                        && (t.highest_run_level || !spec.highest_run_level)
                        && t.exec_command.as_deref().is_some_and(|c| {
                            c.trim()
                                .trim_matches('"')
                                .eq_ignore_ascii_case(spec.command.trim().trim_matches('"'))
                        })
                        && t.exec_arguments.as_deref().unwrap_or("").trim() == spec.arguments.trim()
                });
            if already_matches {
                continue;
            }
            report.steps.push(MigrateStepItem {
                kind: "install_task",
                source: "TasksCatalogCfg".to_owned(),
                target: spec.task_path.clone(),
                status: if effective_dry_run {
                    "PLANNED"
                } else {
                    "REGISTERED"
                },
                detail: format!("Ensure windowless Maint task ({})", spec.command),
            });
            if !effective_dry_run {
                let xml = build_task_xml(spec);
                match register_task_xml(&spec.task_path, &xml) {
                    Ok(()) => report.tasks_upgraded.push(spec.task_path.clone()),
                    Err(e) => report
                        .warnings
                        .push(format!("failed to register {}: {e}", spec.task_path)),
                }
            }
        }

        for old_task in LEGACY_TASK_PATHS {
            if existing_paths.contains(&old_task.to_ascii_lowercase()) {
                report.steps.push(MigrateStepItem {
                    kind: "retire_legacy_task",
                    source: (*old_task).to_owned(),
                    target: "REMOVED".to_owned(),
                    status: if effective_dry_run {
                        "PLANNED"
                    } else {
                        "REMOVED"
                    },
                    detail: "Retire legacy PC-Maintenance scheduled task".to_owned(),
                });
                if !effective_dry_run {
                    match delete_scheduled_task(old_task) {
                        Ok(()) => report.legacy_tasks_removed.push((*old_task).to_owned()),
                        Err(e) => report
                            .warnings
                            .push(format!("failed to delete legacy task {old_task}: {e}")),
                    }
                }
            }
        }
    }

    // Execute elevated UAC batch for ACL-protected home config writes & task cleanup if needed.
    if !effective_dry_run && !uac_config_writes.is_empty() {
        let op_id = new_op_id("migrate");
        let stage_dir = std::env::temp_dir().join(format!("maint_migrate_{op_id}"));
        fs::create_dir_all(&stage_dir)
            .with_context(|| format!("creating migrate staging dir {}", stage_dir.display()))?;
        let mut sync_pairs = Vec::new();
        for (idx, (dst, before, after)) in uac_config_writes.iter().enumerate() {
            let bak = PathBuf::from(format!("{}.pre-migrate.bak", dst.display()));
            if !bak.is_file() {
                let bak_src = stage_dir.join(format!("bak_{idx}.json"));
                write_atomic_utf8(&bak_src, before)?;
                sync_pairs.push(SyncPair {
                    src: bak_src.display().to_string(),
                    dst: bak.display().to_string(),
                });
            }
            let cfg_src = stage_dir.join(format!("cfg_{idx}.json"));
            write_atomic_utf8(&cfg_src, after)?;
            sync_pairs.push(SyncPair {
                src: cfg_src.display().to_string(),
                dst: dst.display().to_string(),
            });
        }
        let uac_plan_p = stage_dir.join("uac-migrate-plan.json");
        let uac_plan = UacPlan {
            schema: 2,
            op_id,
            main_dir: target_home.display().to_string(),
            out_dir_override: Some(target_out.display().to_string()),
            sync_pairs,
            remove_tasks: if skip_tasks {
                Vec::new()
            } else {
                LEGACY_TASK_PATHS.iter().map(|s| (*s).to_owned()).collect()
            },
            install_tasks: !skip_tasks,
            install_elevated_tasks: !skip_tasks,
            ..Default::default()
        };
        write_atomic_utf8(&uac_plan_p, &serde_json::to_string_pretty(&uac_plan)?)?;
        let uac_res = launch_uac_batch(&uac_plan_p, 120);
        let _ = fs::remove_dir_all(&stage_dir);
        let uac_done = uac_res?;
        if uac_done.ok {
            report.configs_rewritten += uac_config_writes.len();
        } else {
            report.ok = false;
            report.errors.extend(uac_done.errors);
        }
    }

    report.idempotent_clean = report.steps.is_empty();
    let _ = RepoPaths::new(&target_home);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::sync::TempSandboxDir;

    #[test]
    fn migrate_transfers_wal_ledger_parse_cache_configs_and_stays_idempotent() {
        let Ok(sb) = TempSandboxDir::create("maint_migrate_e2e") else {
            return;
        };
        let root = sb.path();
        let legacy_out = root.join(LEGACY_APP_DIR_PRIMARY);
        let target_out = root.join(CANONICAL_APP_DIR);
        let main_dir = root.join("MaintHome");
        assert!(fs::create_dir_all(legacy_out.join("analytics").join("sessions")).is_ok());
        assert!(fs::create_dir_all(legacy_out.join("logs")).is_ok());
        assert!(fs::create_dir_all(main_dir.join("config")).is_ok());

        // Legacy loose PS1 shim at root + flat usage-ledger + extraction-cache.json + gc-ledger.jsonl
        assert!(fs::write(legacy_out.join("Setup-DevDrive.ps1"), b"Write-Host 'old'").is_ok());
        let flat_ledger = legacy_out.join("analytics").join("usage-ledger.sqlite");
        let Ok(con) = maint_analytics::usage_ledger::open_ledger(&flat_ledger) else {
            return;
        };
        drop(con);
        assert!(fs::write(
            legacy_out
                .join("analytics")
                .join("sessions")
                .join("extraction-cache.json"),
            r#"{"s1":{"ver":3},"s2":{"ver":3}}"#,
        )
        .is_ok());
        assert!(fs::write(
            legacy_out.join("logs").join("gc-ledger.jsonl"),
            "{\"ts\":\"2026-01-01T00:00:00Z\",\"path\":\"R:\\\\cargo-build\",\"title\":\"old\"}\n",
        )
        .is_ok());
        assert!(fs::write(
            main_dir.join("config").join("policy.local.json"),
            r#"{
  "autogc": { "auto_prune_r_drive_below_gb": 42.0 },
  "network_profile": {
    "user_daemon_mutex": "Local\\PCMaintUserDaemon",
    "http_client": { "user_agent": "PC-Maintenance-Rust/1.0" }
  }
}"#,
        )
        .is_ok());

        let home_res = MaintHomeResolution {
            main_dir: main_dir.clone(),
            source: "cli_arg",
            out_dir: target_out.clone(),
            initialized: true,
        };

        // Run migration with --approve (isolated to sandbox legacy dir; skip COM Task Scheduler calls).
        let rep = run_migrate(
            &home_res,
            None,
            Some(&target_out),
            Some(std::slice::from_ref(&legacy_out)),
            true,
            false,
            true,
        );
        assert!(rep.is_ok(), "migrate failed: {rep:?}");
        if let Ok(r) = rep {
            assert!(r.ok);
            assert_eq!(r.parse_cache_imported, 2);
            assert_eq!(r.configs_rewritten, 1);
            assert_eq!(r.gc_ledger_normalized, 1);
        }

        // Verify new outputs exist & old keys rewritten cleanly.
        assert!(maint_core::OutPaths::new(&target_out)
            .sessions_catalog_sqlite()
            .is_file());
        assert!(maint_core::OutPaths::new(&target_out)
            .usage_ledger_sqlite()
            .is_file());
        let rewritten = fs::read_to_string(main_dir.join("config").join("policy.local.json"))
            .unwrap_or_default();
        assert!(rewritten.contains("auto_prune_dev_drive_below_gb"));
        assert!(rewritten.contains("MaintUserDaemon"));
        assert!(rewritten.contains("Maint/1.0"));
        assert!(!rewritten.contains("auto_prune_r_drive_below_gb"));

        // Verify gc-ledger drive backfill and archived legacy dir removal.
        let gc_txt = fs::read_to_string(maint_core::OutPaths::new(&target_out).gc_ledger())
            .unwrap_or_default();
        assert!(gc_txt.contains("\"drive\":\"R\""));
        assert!(!legacy_out.exists(), "legacy source dir should be archived");

        // Recreate leftover legacy file after backup already exists, then verify repeat archival clears it cleanly.
        assert!(fs::create_dir_all(legacy_out.join("state")).is_ok());
        assert!(fs::write(legacy_out.join("state").join("residual.json"), b"{}").is_ok());
        let rep_leftover = run_migrate(
            &home_res,
            None,
            Some(&target_out),
            Some(std::slice::from_ref(&legacy_out)),
            true,
            false,
            true,
        );
        assert!(
            rep_leftover.is_ok(),
            "residual archival failed: {rep_leftover:?}"
        );
        assert!(
            !legacy_out.exists(),
            "leftover legacy dir must be archived even when base backup exists"
        );

        // Next run with zero legacy dirs remaining must be 100% idempotent no-op!
        let rep2 = run_migrate(
            &home_res,
            None,
            Some(&target_out),
            Some(&[legacy_out]),
            true,
            false,
            true,
        );
        assert!(rep2.is_ok());
        if let Ok(r2) = rep2 {
            assert!(r2.ok);
            assert!(r2.idempotent_clean);
            assert_eq!(r2.files_copied, 0);
            assert_eq!(r2.parse_cache_imported, 0);
            assert_eq!(r2.configs_rewritten, 0);
        }
    }
}
