use crate::ops_tasks::build_default_task_specs;
use anyhow::Context as _;
use maint_analytics::usage_ledger::checkpoint_sqlite_wal_file;
use maint_core::config::{Policy, RepoPaths};
use maint_core::discovery::MaintHomeResolution;
use maint_core::sync::sha256_hex_file;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::win_tasks::{build_task_xml, query_all_tasks, register_task_xml};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const CANONICAL_APP_DIR: &str = "Maint";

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
    pub tasks_upgraded: Vec<String>,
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
        let out = pol.resolved_output_dir();
        if !out.as_os_str().is_empty() {
            return out;
        }
    }
    main_dir.join("data")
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
    fs::copy(src, dst)
        .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
    let s_hash = sha256_hex_file(src)?;
    let d_hash = sha256_hex_file(dst)?;
    if s_hash != d_hash {
        anyhow::bail!(
            "SHA-256 verification mismatch after copy ({} != {})",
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
                stack.push(p);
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

/// Best-effort checkpoint of canonical SQLite WAL sidecars before binary/schema upgrades.
pub(crate) fn checkpoint_canonical_wal_stores(out_dir: &Path) -> Vec<String> {
    let out_paths = maint_core::OutPaths::new(out_dir);
    let mut warnings = Vec::new();
    for db_p in [
        out_paths.sessions_catalog_sqlite(),
        out_paths.usage_ledger_sqlite(),
    ] {
        let wal_p = PathBuf::from(format!("{}-wal", db_p.display()));
        if db_p.is_file() && wal_p.is_file() && wal_p.metadata().map_or(0, |m| m.len()) > 0 {
            if let Err(e) = checkpoint_sqlite_wal_file(&db_p) {
                warnings.push(format!("WAL checkpoint skipped on {}: {e}", db_p.display()));
            }
        }
    }
    warnings
}

/// Reconcile host Maint runtime stores (WAL checkpoint + COM task convergence + optional SHA-256 directory merge).
pub(crate) fn run_migrate(
    home_res: &MaintHomeResolution,
    policy: Option<&Policy>,
    target_out_override: Option<&Path>,
    explicit_source_dirs: Option<&[PathBuf]>,
    skip_tasks: bool,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<MigrateReport> {
    let effective_dry_run = dry_run || !approve;
    let target_home = home_res.main_dir.clone();
    let target_out = target_out_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_canonical_out_dir(&target_home, policy));
    let source_dirs: Vec<PathBuf> = explicit_source_dirs
        .unwrap_or(&[])
        .iter()
        .filter(|d| d.as_path() != target_out.as_path() && d.is_dir())
        .cloned()
        .collect();
    let legacy_sources_found: Vec<String> = source_dirs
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
        tasks_upgraded: Vec::new(),
        steps: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
    };

    if !effective_dry_run {
        fs::create_dir_all(&target_out)?;
    }

    // 1. Optional operator-supplied source directory merge (SHA-256 verified + SQLite WAL checkpoint).
    for src_out in &source_dirs {
        for src_p in collect_files_recursive(src_out) {
            if is_sqlite_sidecar(&src_p) {
                continue;
            }
            let Ok(rel) = src_p.strip_prefix(src_out) else {
                continue;
            };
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

    // 2. Checkpoint canonical SQLite WAL sidecars when non-empty.
    let out_paths = maint_core::OutPaths::new(&target_out);
    for db_p in [
        out_paths.sessions_catalog_sqlite(),
        out_paths.usage_ledger_sqlite(),
    ] {
        let wal_p = PathBuf::from(format!("{}-wal", db_p.display()));
        if db_p.is_file() && wal_p.is_file() && wal_p.metadata().map_or(0, |m| m.len()) > 0 {
            report.steps.push(MigrateStepItem {
                kind: "checkpoint_sqlite_wal",
                source: wal_p.display().to_string(),
                target: db_p.display().to_string(),
                status: if effective_dry_run {
                    "PLANNED"
                } else {
                    "CHECKPOINTED"
                },
                detail: "Flush non-empty canonical SQLite WAL into main database".to_owned(),
            });
            if !effective_dry_run {
                match checkpoint_sqlite_wal_file(&db_p) {
                    Ok(()) => report.sqlite_checkpointed += 1,
                    Err(e) => report
                        .warnings
                        .push(format!("WAL checkpoint skipped on {}: {e}", db_p.display())),
                }
            }
        }
    }

    // 3. Reconcile windowless Maint Scheduled Tasks.
    if !skip_tasks {
        let eff_pol = Policy::load_from_main_dir(&target_home)
            .ok()
            .or_else(|| policy.cloned())
            .unwrap_or_default();
        let is_admin = is_current_process_admin();
        let specs = build_default_task_specs(&target_home, &eff_pol, is_admin);
        let existing_tasks = query_all_tasks().unwrap_or_default();
        let existing_map: BTreeMap<String, &maint_win32::win_tasks::ScheduledTaskInfo> =
            existing_tasks
                .iter()
                .map(|t| (t.uri.to_ascii_lowercase(), t))
                .collect();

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
    fn migrate_transfers_verified_files_and_stays_idempotent() {
        let Ok(sb) = TempSandboxDir::create("maint_migrate_e2e") else {
            return;
        };
        let root = sb.path();
        let src_out = root.join("SourceData");
        let target_out = root.join(CANONICAL_APP_DIR);
        let main_dir = root.join("MaintHome");
        assert!(fs::create_dir_all(src_out.join("logs")).is_ok());
        assert!(fs::create_dir_all(main_dir.join("config")).is_ok());
        assert!(fs::write(src_out.join("logs").join("sample.jsonl"), "{\"ok\":true}\n").is_ok());

        let home_res = MaintHomeResolution {
            main_dir,
            source: "cli_arg",
            out_dir: target_out.clone(),
            initialized: true,
        };

        let rep = run_migrate(
            &home_res,
            None,
            Some(&target_out),
            Some(std::slice::from_ref(&src_out)),
            true,
            false,
            true,
        );
        assert!(rep.is_ok(), "migrate failed: {rep:?}");
        if let Ok(r) = rep {
            assert!(r.ok);
            assert_eq!(r.files_copied, 1);
            assert!(!r.idempotent_clean);
        }
        assert!(target_out.join("logs").join("sample.jsonl").is_file());

        // Repeat run must be 100% idempotent with zero duplicate copies.
        let rep2 = run_migrate(
            &home_res,
            None,
            Some(&target_out),
            Some(&[src_out]),
            true,
            false,
            true,
        );
        assert!(rep2.is_ok());
        if let Ok(r2) = rep2 {
            assert!(r2.ok);
            assert!(r2.idempotent_clean);
            assert_eq!(r2.files_copied, 0);
        }
    }
}
