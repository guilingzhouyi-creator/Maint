use chrono::Utc;
use maint_analytics::gc::{
    build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent, GcLedgerItem,
};
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::discovery::resolve_maint_home;
use maint_core::error::{MaintError, Result};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::doh::apply_proxy_hardening;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_fast, get_physical_file_size, query_drive_free_gb, remove_tree_safe,
};
use maint_win32::memory_pdh::{round_n, snapshot_process_names, terminate_process_pid};
use maint_win32::os_env::{decode_win_cli_bytes, is_current_process_admin, write_maint_event};
use maint_win32::sys_info::{query_defender_telemetry, shell_execute_elevated};
use maint_win32::win_tasks::{
    delete_scheduled_task, run_scheduled_task, set_scheduled_task_enabled, stop_scheduled_task,
};
use maint_win32::wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_volumes_devdrive_info,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SyncPair {
    pub src: String,
    pub dst: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UacPlan {
    pub schema: u32,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "mainDir")]
    pub main_dir: String,
    #[serde(rename = "sysTemp")]
    pub sys_temp: bool,
    #[serde(rename = "winUpdate")]
    pub win_update: bool,
    #[serde(rename = "nvidiaCache")]
    pub nvidia_cache: bool,
    #[serde(rename = "removeTasks")]
    pub remove_tasks: Vec<String>,
    #[serde(rename = "disableTasks")]
    pub disable_tasks: Vec<String>,
    #[serde(rename = "uninstallMsiCodes")]
    pub uninstall_msi_codes: Vec<String>,
    #[serde(rename = "pruneDeadHklm")]
    pub prune_dead_hklm: Vec<String>,
    #[serde(rename = "vssCheck")]
    pub vss_check: bool,
    #[serde(rename = "optimizeDevDriveDefender")]
    pub optimize_dev_drive_defender: bool,
    #[serde(rename = "extraExclusions")]
    pub extra_exclusions: Vec<String>,
    #[serde(rename = "tuneMemoryAgent")]
    pub tune_memory_agent: bool,
    #[serde(rename = "systemHygiene")]
    pub system_hygiene: bool,
    #[serde(rename = "vhdxPaths")]
    pub vhdx_paths: Vec<String>,
    #[serde(rename = "proxyHardening")]
    pub proxy_hardening: bool,
    #[serde(rename = "syncPairs")]
    pub sync_pairs: Vec<SyncPair>,
    #[serde(rename = "removeFiles")]
    pub remove_files: Vec<String>,
    #[serde(rename = "removeDirs")]
    pub remove_dirs: Vec<String>,
    #[serde(rename = "restartDaemons")]
    pub restart_daemons: bool,
    #[serde(rename = "installTasks")]
    pub install_tasks: bool,
    #[serde(rename = "installElevatedTasks")]
    pub install_elevated_tasks: bool,
    #[serde(rename = "manualLogNote")]
    pub manual_log_note: Option<String>,
    #[serde(rename = "gitCommits")]
    pub git_commits: Vec<GitCommitSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GitCommitSpec {
    #[serde(rename = "repoDir")]
    pub repo_dir: String,
    pub message: String,
    #[serde(rename = "addAll", alias = "add_all")]
    pub add_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UacDoneReport {
    pub ok: bool,
    #[serde(rename = "opId")]
    pub op_id: String,
    pub executed: Vec<String>,
    pub errors: Vec<String>,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
    #[serde(rename = "finishedAt")]
    pub finished_at: String,
}

fn is_valid_msi_guid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    let inner = &b[1..37];
    inner.iter().enumerate().all(|(i, &ch)| match i {
        8 | 13 | 18 | 23 => ch == b'-',
        _ => ch.is_ascii_hexdigit(),
    })
}

fn is_safe_task_name(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 200
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | '-' | '_' | '.' | ' '))
}

fn is_safe_defender_exclusion(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() >= 4
        && s.len() <= 260
        && !s.contains(['\'', '"', '`', ';', '|', '&', '$', '\r', '\n', '*', '?'])
        && !matches!(s.trim_end_matches(['\\', '/']).len(), 0..=2)
}

fn is_allowed_git_repo(repo_dir: &Path, main_dir: &Path, policy: &Policy) -> bool {
    let norm_target = maint_core::config::normalize_win_path(repo_dir).to_ascii_lowercase();
    if norm_target.is_empty() {
        return false;
    }
    let norm_main = maint_core::config::normalize_win_path(main_dir).to_ascii_lowercase();
    if norm_target == norm_main {
        return true;
    }
    for raw_root in &policy.code_roots {
        let exp = expand_env_vars(raw_root);
        let root_norm =
            maint_core::config::normalize_win_path(Path::new(&exp)).to_ascii_lowercase();
        if root_norm.is_empty() {
            continue;
        }
        if norm_target == root_norm || norm_target.starts_with(&format!("{root_norm}\\")) {
            return true;
        }
    }
    false
}

fn clean_tree_mb(policy: &Policy, p: &Path) -> f64 {
    if !p.is_dir() {
        return 0.0;
    }
    let before = get_dir_stats_fast(p, false).logical_bytes;
    let _ = remove_tree_safe(policy, p, true);
    let after = get_dir_stats_fast(p, false).logical_bytes;
    round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2)
}

fn sync_file_pair(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_file() {
        return Err(MaintError::IoPath {
            path: src.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "sync source missing"),
        });
    }
    if let Some(par) = dst.parent() {
        fs::create_dir_all(par)?;
    }
    let old = dst.with_extension("old-sync");
    let mut old_target = old.clone();
    if fs::symlink_metadata(&old).is_ok() {
        if let Err(err) = fs::remove_file(&old) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let _ = maint_win32::schedule_delete_on_reboot(&old);
                old_target = dst.with_extension(format!("{}.old-sync", std::process::id()));
                let _ = fs::remove_file(&old_target);
            }
        }
    }
    let tmp = dst.with_extension("tmp-sync");
    if let Err(err) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if dst.exists() {
        if let Err(err) = fs::rename(dst, &old_target) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        if let Err(e) = fs::rename(&tmp, dst) {
            let _ = fs::rename(&old_target, dst);
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(err) = fs::remove_file(&old_target) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let _ = maint_win32::schedule_delete_on_reboot(&old_target);
            }
        }
    } else if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn wait_stop_resident_daemons(bin_dir: &Path, user_task: &str, sup_task: Option<&str>) {
    let mut tasks = Vec::new();
    if is_safe_task_name(user_task) {
        tasks.push(user_task.trim());
    }
    if let Some(st) = sup_task
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_task_name(s))
    {
        tasks.insert(0, st);
    }
    for tn in tasks {
        let _ = stop_scheduled_task(tn);
    }
    for attempt in 0..30 {
        let procs = snapshot_process_names();
        let alive: Vec<u32> = procs
            .iter()
            .filter(|p| {
                matches!(
                    p.name_lower.as_str(),
                    "maintd-sys" | "maintd-sys.exe" | "maintd-user" | "maintd-user.exe"
                )
            })
            .map(|p| p.pid)
            .collect();
        if alive.is_empty() {
            break;
        }
        if attempt == 12 {
            for pid in alive {
                let _ = terminate_process_pid(pid);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    std::thread::sleep(std::time::Duration::from_millis(250));
    let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
        bin_dir,
        std::time::Duration::from_secs(60),
    );
}

fn ensure_start_resident_daemons(
    executed: &mut Vec<String>,
    user_task: &str,
    sup_task: Option<&str>,
) {
    let mut tasks = Vec::new();
    if is_safe_task_name(user_task) {
        tasks.push((user_task.trim(), "maintd-user"));
    }
    if let Some(st) = sup_task
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_task_name(s))
    {
        tasks.insert(0, (st, "maintd-sys"));
    }
    for (tn, stem) in tasks {
        let mut alive = false;
        for try_idx in 0..3 {
            let _ = run_scheduled_task(tn);
            for _ in 0..8 {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if snapshot_process_names()
                    .iter()
                    .any(|p| p.name_lower.trim_end_matches(".exe") == stem)
                {
                    alive = true;
                    break;
                }
            }
            if alive {
                break;
            }
            if try_idx < 2 {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
        executed.push(format!("RestartDaemon:{tn}={alive}"));
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.file_type().is_symlink()
}

fn fold_cur_dir_only(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp);
        }
    }
    out
}

fn check_inner_remove_guards(
    base_lower: &str,
    target_lower: &str,
    policy: &Policy,
    raw: &str,
) -> Result<()> {
    let base_prefix = format!("{base_lower}\\");
    if target_lower == base_lower || !target_lower.starts_with(&base_prefix) {
        return Err(MaintError::ProtectedPath {
            path: format!("remove path outside main_dir refused: {raw}"),
        });
    }

    let rel_lower = &target_lower[base_prefix.len()..];
    if rel_lower.is_empty()
        || rel_lower
            .split('\\')
            .any(|seg| seg.trim_end_matches(['.', ' ']) == ".git")
    {
        return Err(MaintError::ProtectedPath {
            path: format!("refusing .git removal inside main_dir: {raw}"),
        });
    }

    for raw_pref in &policy.protected_prefixes {
        let exp_pref = expand_env_vars(raw_pref);
        let pref_path = Path::new(&exp_pref);
        let pref_lower = normalize_win_path(pref_path).to_ascii_lowercase();
        let mut pref_candidates = Vec::with_capacity(2);
        if !pref_lower.is_empty() && pref_lower.len() > 3 {
            pref_candidates.push(pref_lower);
        }
        if let Ok(canon_pref) = fs::canonicalize(pref_path) {
            let canon_pref_lower = normalize_win_path(&canon_pref).to_ascii_lowercase();
            if !canon_pref_lower.is_empty()
                && canon_pref_lower.len() > 3
                && !pref_candidates.contains(&canon_pref_lower)
            {
                pref_candidates.push(canon_pref_lower);
            }
        }
        for pref in pref_candidates {
            if pref == base_lower || base_lower.starts_with(&format!("{pref}\\")) {
                continue;
            }
            if pref.starts_with(&base_prefix)
                && (target_lower == pref
                    || target_lower.starts_with(&format!("{pref}\\"))
                    || pref.starts_with(&format!("{target_lower}\\")))
            {
                return Err(MaintError::ProtectedPath {
                    path: format!("remove path conflicts with inner protected prefix: {raw}"),
                });
            }
        }
    }

    Ok(())
}

fn validate_scoped_remove_path(main_dir: &Path, policy: &Policy, raw: &str) -> Result<PathBuf> {
    let expanded = expand_env_vars(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Err(MaintError::ProtectedPath {
            path: "empty remove path refused".to_owned(),
        });
    }
    let raw_path = Path::new(trimmed);
    let mut has_prefix = false;
    let mut has_root = false;
    for comp in raw_path.components() {
        match comp {
            Component::ParentDir => {
                return Err(MaintError::ProtectedPath {
                    path: format!("parent traversal refused: {raw}"),
                });
            }
            Component::Prefix(p) => {
                if !matches!(p.kind(), std::path::Prefix::Disk(_)) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("non-disk path prefix refused: {raw}"),
                    });
                }
                has_prefix = true;
            }
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s == ".."
                    || s.contains(':')
                    || s.trim_end_matches(['.', ' ']) != s
                {
                    return Err(MaintError::ProtectedPath {
                        path: format!("unsafe path segment refused: {raw}"),
                    });
                }
            }
        }
    }
    if has_prefix != has_root {
        return Err(MaintError::ProtectedPath {
            path: format!("ambiguous rooted/drive-relative path refused: {raw}"),
        });
    }

    let main_abs = fold_cur_dir_only(&std::path::absolute(main_dir)?);
    let cand_abs = if raw_path.is_absolute() {
        fold_cur_dir_only(&std::path::absolute(raw_path)?)
    } else {
        fold_cur_dir_only(&main_abs.join(raw_path))
    };

    let norm_main = normalize_win_path(&main_abs);
    let norm_target = normalize_win_path(&cand_abs);
    if norm_main.len() <= 3 {
        return Err(MaintError::ProtectedPath {
            path: format!("refusing scoped removal under root main_dir: {norm_main}"),
        });
    }
    let main_lower = norm_main.to_ascii_lowercase();
    let target_lower = norm_target.to_ascii_lowercase();
    check_inner_remove_guards(&main_lower, &target_lower, policy, raw)?;

    let main_exists = match fs::symlink_metadata(&main_abs) {
        Ok(main_meta) => {
            if is_reparse_or_symlink(&main_meta) {
                return Err(MaintError::ProtectedPath {
                    path: format!(
                        "reparse point/symlink main_dir refused: {}",
                        main_abs.display()
                    ),
                });
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };

    if !main_exists {
        return Ok(cand_abs);
    }

    let rel_lower = &target_lower[main_lower.len() + 1..];
    let mut walk = main_abs.clone();
    let mut deepest_existing = main_abs.clone();
    let mut missing_tail: Vec<&str> = Vec::new();
    let mut hit_missing = false;
    for seg in rel_lower.split('\\').filter(|s| !s.is_empty()) {
        if hit_missing {
            missing_tail.push(seg);
            continue;
        }
        walk.push(seg);
        match fs::symlink_metadata(&walk) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(MaintError::ProtectedPath {
                        path: format!("reparse point/symlink refused: {}", walk.display()),
                    });
                }
                deepest_existing = walk.clone();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                hit_missing = true;
                missing_tail.push(seg);
            }
            Err(e) => return Err(e.into()),
        }
    }

    let canon_main = fs::canonicalize(&main_abs)?;
    let canon_main_lower = normalize_win_path(&canon_main).to_ascii_lowercase();

    if !hit_missing && fs::symlink_metadata(&cand_abs).is_ok() {
        let canon_target = fs::canonicalize(&cand_abs)?;
        let canon_target_lower = normalize_win_path(&canon_target).to_ascii_lowercase();
        check_inner_remove_guards(&canon_main_lower, &canon_target_lower, policy, raw)?;
        return Ok(canon_target);
    }

    let canon_anc = fs::canonicalize(&deepest_existing)?;
    let canon_anc_lower = normalize_win_path(&canon_anc).to_ascii_lowercase();
    let canon_main_prefix = format!("{canon_main_lower}\\");
    if canon_anc_lower != canon_main_lower && !canon_anc_lower.starts_with(&canon_main_prefix) {
        return Err(MaintError::ProtectedPath {
            path: format!("canonical ancestor escapes main_dir: {raw}"),
        });
    }
    let mut canon_virtual = canon_anc;
    for seg in missing_tail {
        canon_virtual.push(seg);
    }
    let canon_virtual_lower = normalize_win_path(&canon_virtual).to_ascii_lowercase();
    check_inner_remove_guards(&canon_main_lower, &canon_virtual_lower, policy, raw)?;
    Ok(canon_virtual)
}

fn is_forbidden_remove_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    let trimmed = s.trim_end_matches(['.', ' ']);
    trimmed.len() != s.len() || trimmed.eq_ignore_ascii_case(".git")
}

fn remove_dir_no_reparse(dir: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("reparse point/symlink refused: {}", dir.display()),
        ));
    }
    let Some(dir_name) = dir.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("root directory refused: {}", dir.display()),
        ));
    };
    if is_forbidden_remove_name(dir_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "protected or trailing-dot/space directory refused: {}",
                dir.display()
            ),
        ));
    }
    for ent_res in fs::read_dir(dir)? {
        let ent = ent_res?;
        let child = ent.path();
        let cmeta = fs::symlink_metadata(&child)?;
        if is_reparse_or_symlink(&cmeta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("reparse point/symlink refused: {}", child.display()),
            ));
        }
        if is_forbidden_remove_name(&ent.file_name()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "protected or trailing-dot/space entry refused: {}",
                    child.display()
                ),
            ));
        }
        if cmeta.is_dir() {
            remove_dir_no_reparse(&child)?;
        } else {
            fs::remove_file(&child)?;
        }
    }
    fs::remove_dir(dir)
}

fn execute_scoped_removals(
    main_dir: &Path,
    policy: &Policy,
    remove_files: &[String],
    remove_dirs: &[String],
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    for raw in remove_files {
        let target = match validate_scoped_remove_path(main_dir, policy, raw) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("RemoveFile {raw}: {e}"));
                continue;
            }
        };
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                executed.push(format!("RemoveFile:{}=absent", target.display()));
            }
            Err(e) => errors.push(format!("RemoveFile {}: {e}", target.display())),
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    errors.push(format!(
                        "RemoveFile {}: target is not a regular file",
                        target.display()
                    ));
                } else if let Err(e) = fs::remove_file(&target) {
                    errors.push(format!("RemoveFile {}: {e}", target.display()));
                } else {
                    executed.push(format!("RemoveFile:{}=ok", target.display()));
                }
            }
        }
    }

    for raw in remove_dirs {
        let target = match validate_scoped_remove_path(main_dir, policy, raw) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("RemoveDir {raw}: {e}"));
                continue;
            }
        };
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                executed.push(format!("RemoveDir:{}=absent", target.display()));
            }
            Err(e) => errors.push(format!("RemoveDir {}: {e}", target.display())),
            Ok(meta) => {
                if !meta.is_dir() {
                    errors.push(format!(
                        "RemoveDir {}: target is not a directory",
                        target.display()
                    ));
                } else if let Err(e) = remove_dir_no_reparse(&target) {
                    errors.push(format!("RemoveDir {}: {e}", target.display()));
                } else {
                    executed.push(format!("RemoveDir:{}=ok", target.display()));
                }
            }
        }
    }
}

fn git_output_indicates_clean(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("nothing to commit")
        || combined.contains("nothing added to commit")
        || combined.contains("no changes added to commit")
        || combined.contains("working tree clean")
}

fn execute_git_commit(
    gc: &GitCommitSpec,
    main_dir: &Path,
    policy: &Policy,
) -> std::result::Result<Option<String>, String> {
    let repo = PathBuf::from(expand_env_vars(&gc.repo_dir));
    if !is_allowed_git_repo(&repo, main_dir, policy) {
        return Err(format!(
            "Rejected disallowed git repo outside code_roots: {}",
            gc.repo_dir
        ));
    }
    let repo_str = repo.display().to_string();
    if !repo.join(".git").is_dir() || gc.message.trim().is_empty() {
        return Ok(None);
    }
    if gc.add_all {
        match Command::new("git.exe")
            .args(["-C", &repo_str, "add", "-A"])
            .env("LC_ALL", "C")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                return Err(format!(
                    "GitAdd {repo_str}: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                ));
            }
            Err(e) => return Err(format!("GitAdd {repo_str}: {e}")),
        }
    }
    if let Ok(st) = Command::new("git.exe")
        .args(["-C", &repo_str, "status", "--porcelain"])
        .env("LC_ALL", "C")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if st.status.success() && decode_win_cli_bytes(&st.stdout).trim().is_empty() {
            return Ok(Some(format!("GitCommit:{repo_str}=clean")));
        }
    }
    let out = Command::new("git.exe")
        .args(["-C", &repo_str, "commit", "-m", &gc.message])
        .env("LC_ALL", "C")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(Some(format!("GitCommit:{repo_str}=ok"))),
        Ok(o) => {
            let stdout_s = decode_win_cli_bytes(&o.stdout);
            let stderr_s = decode_win_cli_bytes(&o.stderr);
            if git_output_indicates_clean(&stdout_s, &stderr_s) {
                Ok(Some(format!("GitCommit:{repo_str}=clean")))
            } else {
                let detail = if stderr_s.trim().is_empty() {
                    stdout_s.trim().to_owned()
                } else {
                    stderr_s.trim().to_owned()
                };
                Err(format!("GitCommit {repo_str}: {detail}"))
            }
        }
        Err(e) => Err(format!("GitCommit {repo_str}: {e}")),
    }
}

/// Execute allowlisted elevated plan (`maint.exe uac-worker --plan <json>`). Requires Administrator token.
pub fn run_uac_worker(plan_path: &Path) -> Result<UacDoneReport> {
    if !is_current_process_admin() {
        return Err(MaintError::Win32 {
            api: "CheckTokenMembership",
            code: 5,
            detail: "uac-worker requires Administrator token".to_owned(),
        });
    }
    execute_uac_plan_inner(plan_path)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_uac_plan_inner(plan_path: &Path) -> Result<UacDoneReport> {
    let raw = fs::read_to_string(plan_path)?;
    let plan: UacPlan = serde_json::from_str(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))?;
    let main_dir = if plan.main_dir.trim().is_empty() {
        resolve_maint_home(None, std::env::current_exe().ok().as_deref()).main_dir
    } else {
        PathBuf::from(&plan.main_dir)
    };
    let mut policy = Policy::load_from_main_dir(&main_dir).unwrap_or_default();
    let mut out_dir = policy.resolved_output_dir();
    let op_id = if plan.op_id.trim().is_empty() {
        new_op_id("uac")
    } else {
        plan.op_id.clone()
    };

    let sys_drv = policy.resolved_system_drive();
    let sys_key = sys_drv.trim_end_matches(':').to_owned();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let c_before = query_drive_free_gb(&sys_drv);
    let r_before = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let mut executed = Vec::new();
    let mut errors = Vec::new();
    let mut tot_mb = 0.0_f64;
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut items: Vec<GcLedgerItem> = Vec::new();

    let mut rec_reclaim = |id: &str, cat: &str, path: &Path, mb: f64| {
        if mb >= 0.05 {
            tot_mb += mb;
            *by_drive.entry(sys_key.clone()).or_insert(0.0) += mb;
            *by_cat.entry(cat.to_owned()).or_insert(0.0) += mb;
            items.push(GcLedgerItem {
                id: id.to_owned(),
                cat: cat.to_owned(),
                drive: sys_key.clone(),
                mb,
                target: path.display().to_string(),
            });
        }
    };

    if plan.sys_temp {
        let stp = Path::new(r"C:\Windows\Temp");
        let mb = clean_tree_mb(&policy, stp);
        rec_reclaim("A1-SYS", "System Temp", stp, mb);
        executed.push(format!("SysTemp:{mb}MB"));
    }

    if plan.win_update {
        let wud = Path::new(r"C:\Windows\SoftwareDistribution\Download");
        let mb = clean_tree_mb(&policy, wud);
        rec_reclaim("A8-WUD", "Windows Update", wud, mb);
        executed.push(format!("WinUpdate:{mb}MB"));
    }

    if plan.nvidia_cache {
        let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        for p in [
            Path::new(&localapp).join(r"NVIDIA\DXCache"),
            Path::new(&appdata).join(r"NVIDIA\ComputeCache"),
        ] {
            let mb = clean_tree_mb(&policy, &p);
            rec_reclaim("A2-NV", "NVIDIA Cache", &p, mb);
            executed.push(format!("NvidiaCache:{mb}MB"));
        }
    }

    for tn in &plan.disable_tasks {
        if is_safe_task_name(tn) {
            let ok = set_scheduled_task_enabled(tn.trim(), false).is_ok();
            executed.push(format!("DisableTask:{tn}={ok}"));
        } else {
            errors.push(format!("Rejected unsafe task name: {tn}"));
        }
    }

    for tn in &plan.remove_tasks {
        if is_safe_task_name(tn) {
            let ok = delete_scheduled_task(tn.trim()).is_ok();
            executed.push(format!("RemoveTask:{tn}={ok}"));
        } else {
            errors.push(format!("Rejected unsafe task name: {tn}"));
        }
    }

    for code in &plan.uninstall_msi_codes {
        if is_valid_msi_guid(code) {
            let ok = Command::new("msiexec.exe")
                .args(["/x", code.trim(), "/qn", "/norestart"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            executed.push(format!("UninstallMsi:{code}={ok}"));
        } else {
            errors.push(format!("Invalid MSI GUID: {code}"));
        }
    }

    if !plan.prune_dead_hklm.is_empty() {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for sub in &plan.prune_dead_hklm {
            if sub.starts_with(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\")
                || sub.starts_with(
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\",
                )
            {
                match hklm.delete_subkey_all(sub) {
                    Ok(()) => executed.push(format!("PruneDeadHklm:{sub}")),
                    Err(e) => errors.push(format!("PruneDeadHklm {sub}: {e}")),
                }
            } else {
                errors.push(format!("Disallowed HKLM uninstall path: {sub}"));
            }
        }
    }

    if plan.vss_check {
        let ok = Command::new("vssadmin.exe")
            .args(["list", "shadowstorage"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            executed.push("VssCheck:ok".to_owned());
        } else {
            errors.push("VssCheck failed".to_owned());
        }
    }

    let snap_path = out_dir.join(r"reports\elevated-system-snapshot.json");
    let mut snap_obj = fs::read_to_string(&snap_path)
        .ok()
        .and_then(|raw| {
            serde_json::from_str::<serde_json::Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
                .ok()
        })
        .unwrap_or_else(|| json!({ "schema": 1 }));
    let mut snap_touched = false;

    if plan.optimize_dev_drive_defender || !plan.extra_exclusions.is_empty() {
        let mut excls: Vec<String> = Vec::new();
        for raw_ex in &policy.system_tuning.defender_dev_exclusions {
            let ex = expand_env_vars(raw_ex);
            if is_safe_defender_exclusion(&ex) && !excls.contains(&ex) {
                excls.push(ex);
            }
        }
        for x in &plan.extra_exclusions {
            let ex = expand_env_vars(x);
            if !is_safe_defender_exclusion(&ex) {
                errors.push(format!("Rejected unsafe Defender exclusion: {x}"));
            } else if !excls.contains(&ex) {
                excls.push(ex);
            }
        }
        if !excls.is_empty() {
            let factor = policy.system_tuning.defender_scan_cpu_factor.clamp(10, 50) as u8;
            if let Err(e) = configure_defender_exclusions_and_cpu(&excls, factor) {
                errors.push(format!("Defender preference update failed: {e}"));
            }
        }
        let mut dev_drives = serde_json::Map::new();
        for v in query_volumes_devdrive_info() {
            dev_drives.insert(
                v.drive_letter.clone(),
                json!({
                    "filesystem": v.filesystem,
                    "fileSystemType": v.file_system_type,
                    "volumeFlags": v.volume_flags,
                    "healthStatus": v.health_status,
                    "isDevDrive": v.is_dev_drive,
                }),
            );
        }
        let def = query_defender_telemetry();
        if let Some(m) = snap_obj.as_object_mut() {
            m.insert("schema".to_owned(), json!(1));
            m.insert(
                "ts".to_owned(),
                json!(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            );
            m.insert(
                "devDrives".to_owned(),
                serde_json::Value::Object(dev_drives),
            );
            m.insert(
                "defender".to_owned(),
                json!({
                    "rtpEnabled": def.rtp_enabled,
                    "devDriveProtection": def.dev_drive_protection,
                    "scanAvgCpuLoadFactor": def.scan_avg_cpu_factor,
                    "exclusionPathCount": def.exclusion_paths_count,
                    "addedThisRun": excls,
                }),
            );
        }
        snap_touched = true;
        executed.push(format!("OptimizeDevDriveDefender:count={}", excls.len()));
    }

    if plan.tune_memory_agent || plan.system_hygiene {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut mm_reg_val = serde_json::Value::Null;
        match hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(mm) => {
                let dpe = u32::from(policy.system_tuning.disable_paging_executive);
                if let Err(e) = mm.set_value("DisablePagingExecutive", &dpe) {
                    errors.push(format!("Set DisablePagingExecutive: {e}"));
                }
                if let Err(e) = mm.set_value("LargeSystemCache", &0u32) {
                    errors.push(format!("Set LargeSystemCache: {e}"));
                }
                mm_reg_val = json!({
                    "disablePagingExecutive": mm.get_value::<u32, _>("DisablePagingExecutive").ok(),
                    "largeSystemCache": mm.get_value::<u32, _>("LargeSystemCache").ok(),
                    "clearPageFileAtShutdown": mm.get_value::<u32, _>("ClearPageFileAtShutdown").ok(),
                    "pagingFiles": mm.get_value::<Vec<String>, _>("PagingFiles").unwrap_or_default(),
                });
            }
            Err(e) => errors.push(format!("Open Memory Management registry failed: {e}")),
        }
        match hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(pwr) => {
                if let Err(e) = pwr.set_value("HiberbootEnabled", &0u32) {
                    errors.push(format!("Set HiberbootEnabled: {e}"));
                }
            }
            Err(e) => errors.push(format!("Open Power registry failed: {e}")),
        }
        if plan.tune_memory_agent {
            let mm_agent_val = query_mmagent_status();
            if let Some(m) = snap_obj.as_object_mut() {
                m.insert("schema".to_owned(), json!(1));
                m.insert(
                    "ts".to_owned(),
                    json!(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                );
                if let Some(ma) = mm_agent_val {
                    m.insert(
                        "mmAgent".to_owned(),
                        json!({
                            "memoryCompression": ma.memory_compression,
                            "pageCombining": ma.page_combining,
                            "applicationLaunchPrefetching": ma.application_launch_prefetching,
                            "operationAPI": ma.operation_api,
                            "maxOperationAPIFiles": ma.max_operation_api_files,
                        }),
                    );
                }
                if !mm_reg_val.is_null() {
                    m.insert("mmReg".to_owned(), mm_reg_val);
                }
            }
            snap_touched = true;
        }
        executed.push("TuneMemoryAgent+SystemHygiene:ok".to_owned());
    }
    if snap_touched {
        let mut s = serde_json::to_string_pretty(&snap_obj)?;
        s.push('\n');
        let _ = write_atomic_utf8(&snap_path, &s);
    }

    for raw_v in &plan.vhdx_paths {
        let vp = PathBuf::from(expand_env_vars(raw_v));
        if vp.is_file()
            && vp
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
        {
            match Command::new("wsl.exe")
                .arg("--shutdown")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(o) => errors.push(format!(
                    "wsl --shutdown failed: {}",
                    decode_win_cli_bytes(&o.stderr).trim()
                )),
                Err(e) => errors.push(format!("wsl --shutdown spawn failed: {e}")),
            }
            let before_b = get_physical_file_size(&vp).unwrap_or(0);
            let script = format!(
                "select vdisk file=\"{}\"\nattach vdisk readonly\ncompact vdisk\ndetach vdisk\n",
                vp.display()
            );
            let tmp_s = out_dir.join("logs").join("diskpart-compact.txt");
            if let Err(e) = write_atomic_utf8(&tmp_s, &script) {
                errors.push(format!("Write diskpart script failed: {e}"));
            } else {
                match Command::new("diskpart.exe")
                    .args(["/s", &tmp_s.to_string_lossy()])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => errors.push(format!(
                        "diskpart compact failed: {}",
                        decode_win_cli_bytes(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("diskpart spawn failed: {e}")),
                }
                let _ = fs::remove_file(&tmp_s);
            }
            let after_b = get_physical_file_size(&vp).unwrap_or(before_b);
            let mb = round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 2);
            rec_reclaim("M2-VHDX", "WSL VHDX Compact", &vp, mb);
            executed.push(format!("VhdxCompact:{mb}MB"));
        }
    }

    if plan.proxy_hardening {
        match apply_proxy_hardening() {
            Ok(msgs) => executed.push(format!("ProxyHardening:{}", msgs.join(","))),
            Err(e) => errors.push(format!("ProxyHardening failed: {e}")),
        }
    }

    if plan.restart_daemons {
        let sup_task_opt = policy
            .network_profile
            .enabled
            .then_some(policy.network_profile.supervisor_task_name.as_str());
        wait_stop_resident_daemons(
            &main_dir.join("bin"),
            &policy.daemon_schedule.user_daemon_task_name,
            sup_task_opt,
        );
    }

    for sp in &plan.sync_pairs {
        let src = PathBuf::from(expand_env_vars(&sp.src));
        let dst = PathBuf::from(expand_env_vars(&sp.dst));
        match sync_file_pair(&src, &dst) {
            Ok(()) => executed.push(format!("Sync:{}->{}", src.display(), dst.display())),
            Err(e) => errors.push(format!(
                "Sync failed {}->{}: {e}",
                src.display(),
                dst.display()
            )),
        }
    }

    if !plan.sync_pairs.is_empty() {
        if let Ok(reloaded) = Policy::load_from_main_dir(&main_dir) {
            policy = reloaded;
            out_dir = policy.resolved_output_dir();
        }
    }

    if !plan.remove_files.is_empty() || !plan.remove_dirs.is_empty() {
        execute_scoped_removals(
            &main_dir,
            &policy,
            &plan.remove_files,
            &plan.remove_dirs,
            &mut executed,
            &mut errors,
        );
    }

    if plan.install_tasks {
        match crate::ops_tasks::run_tasks_install(
            &main_dir,
            &policy,
            plan.install_elevated_tasks,
            false,
        ) {
            Ok(tr) => {
                for r in tr.registered {
                    executed.push(format!("InstallTask:{r}"));
                }
                for s in tr.skipped {
                    executed.push(format!("SkipTask:{s}"));
                }
                for e in tr.errors {
                    errors.push(format!("InstallTask:{e}"));
                }
            }
            Err(e) => errors.push(format!("InstallTasks failed: {e}")),
        }
    }

    if plan.restart_daemons {
        let sup_task_opt = policy
            .network_profile
            .enabled
            .then_some(policy.network_profile.supervisor_task_name.as_str());
        ensure_start_resident_daemons(
            &mut executed,
            &policy.daemon_schedule.user_daemon_task_name,
            sup_task_opt,
        );
    }

    if let Some(ref note) = plan.manual_log_note {
        let man = PathBuf::from(expand_env_vars(&policy.manual_path));
        if man.is_file() && !note.trim().is_empty() {
            match fs::read_to_string(&man) {
                Ok(cur) => {
                    let stamp = Utc::now().format("%Y-%m-%d").to_string();
                    let updated = format!("<!-- maint-update: {stamp} {note} -->\n{cur}");
                    match write_atomic_utf8(&man, &updated) {
                        Ok(()) => executed.push("ManualLog:updated".to_owned()),
                        Err(e) => errors.push(format!("ManualLog write failed: {e}")),
                    }
                }
                Err(e) => errors.push(format!("ManualLog read failed: {e}")),
            }
        }
    }

    for gc in &plan.git_commits {
        match execute_git_commit(gc, &main_dir, &policy) {
            Ok(Some(msg)) => executed.push(msg),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
    }

    let c_after = query_drive_free_gb(&sys_drv);
    let r_after = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    if tot_mb >= 0.1 {
        let _ = write_maint_gc_event(
            &out_dir,
            &main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("uac|{op_id}"),
                ts: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "uac".to_owned(),
                mode: "ELEVATED".to_owned(),
                op_id: op_id.clone(),
                log_ref: r"logs\maintenance.jsonl".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                c_free_before_gb: c_before,
                c_free_after_gb: c_after,
                r_free_before_gb: r_before,
                r_free_after_gb: r_after,
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(&out_dir, &main_dir, false);
    }

    let summary_msg = format!(
        "uac-worker op={op_id} ok={} exec={} errs={} reclaimed={}MB",
        errors.is_empty(),
        executed.len(),
        errors.len(),
        round_n(tot_mb, 1)
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: &main_dir,
        component: "uac-worker",
        event: "uac_done",
        message: &summary_msg,
        level: if errors.is_empty() {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        op_id: &op_id,
        data: None,
    });

    let done = UacDoneReport {
        ok: errors.is_empty(),
        op_id,
        executed,
        errors,
        reclaimed_mb: round_n(tot_mb, 2),
        finished_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    let done_path = plan_path.with_extension("done");
    write_atomic_utf8(&done_path, &serde_json::to_string_pretty(&done)?)?;
    Ok(done)
}

/// Launch single-UAC `maint.exe uac-worker` cleanly via `ShellExecuteExW(runas)`.
pub fn launch_uac_batch(plan_path: &Path, timeout_sec: u32) -> Result<UacDoneReport> {
    let cur_exe = std::env::current_exe()?;
    let abs_plan = std::path::absolute(plan_path)?;
    if is_current_process_admin() {
        return run_uac_worker(&abs_plan);
    }
    let done_path = abs_plan.with_extension("done");
    let _ = fs::remove_file(&done_path);
    let args = format!("uac-worker --plan \"{}\"", abs_plan.display());
    let exit = shell_execute_elevated(&cur_exe, &args, timeout_sec.saturating_mul(1000))?;
    if !done_path.is_file() {
        return Err(MaintError::Win32 {
            api: "ShellExecuteExW",
            code: exit as u32,
            detail: format!("uac-worker exited code={exit} without .done file"),
        });
    }
    let raw = fs::read_to_string(&done_path)?;
    Ok(serde_json::from_str::<UacDoneReport>(&raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_validators_block_injections() {
        assert!(is_valid_msi_guid("{12345678-1234-ABCD-EF01-1234567890AB}"));
        assert!(!is_valid_msi_guid("bad & whoami"));
        assert!(is_safe_task_name(r"\ProxyBridge-Supervisor"));
        assert!(!is_safe_task_name("task & cmd /c calc"));
        assert!(is_safe_defender_exclusion(r"R:\CODE\repo"));
        assert!(!is_safe_defender_exclusion(r"C:\"));
        assert!(!is_safe_defender_exclusion("bad';rm -rf"));

        let policy = Policy {
            code_roots: vec![r"R:\CODE".to_owned()],
            ..Default::default()
        };
        assert!(is_allowed_git_repo(
            Path::new(r"R:\CODE\pc-maintenance-rs"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
        assert!(is_allowed_git_repo(
            Path::new(r"C:\Maintenance"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
        assert!(!is_allowed_git_repo(
            Path::new(r"C:\Windows\System32"),
            Path::new(r"C:\Maintenance"),
            &policy
        ));
    }

    #[test]
    fn execute_uac_plan_inner_handles_missing_initial_policy_and_syncs_pairs() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let stage_dir = root.join("stage");
        let main_dir = root.join("fresh_home");
        let out_dir = root.join("data");
        assert!(fs::create_dir_all(&stage_dir).is_ok());
        assert!(fs::create_dir_all(&main_dir).is_ok());
        assert!(fs::create_dir_all(&out_dir).is_ok());

        let staged_pol = stage_dir.join("policy.json");
        let target_pol = main_dir.join("config").join("policy.json");
        let pol_json = serde_json::json!({
            "output_dir": out_dir.display().to_string(),
            "protected_prefixes": [main_dir.display().to_string()]
        });
        assert!(fs::write(&staged_pol, pol_json.to_string()).is_ok());

        let plan_path = root.join("uac-plan.json");
        let plan_json = serde_json::json!({
            "schema": 1,
            "opId": "test-fresh-sync",
            "mainDir": main_dir.display().to_string(),
            "syncPairs": [
                {
                    "src": staged_pol.display().to_string(),
                    "dst": target_pol.display().to_string()
                }
            ]
        });
        assert!(fs::write(&plan_path, plan_json.to_string()).is_ok());

        let rep = execute_uac_plan_inner(&plan_path);
        assert!(rep.is_ok(), "execute_uac_plan_inner failed: {rep:?}");
        if let Ok(done) = rep {
            assert!(done.ok, "unexpected errors: {:?}", done.errors);
            assert!(done.errors.is_empty());
        }
        assert!(target_pol.is_file());
        assert!(plan_path.with_extension("done").is_file());
    }

    #[test]
    fn remove_files_and_dirs_respect_main_dir_scope_protected_prefixes_and_junctions() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("maint_home");
        let bin_dir = main_dir.join("bin");
        let tests_dir = main_dir.join("tests");
        let inner_keep = main_dir.join("config");
        let sub_dir = main_dir.join("sub");
        let sub_keep = sub_dir.join("keep");
        let git_dir = main_dir.join(".git");
        let outside_dir = root.join("outside_secret");
        let junction_target = root.join("junction_real");

        assert!(fs::create_dir_all(&bin_dir).is_ok());
        assert!(fs::create_dir_all(tests_dir.join("sub")).is_ok());
        assert!(fs::create_dir_all(&inner_keep).is_ok());
        assert!(fs::create_dir_all(&sub_keep).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());
        assert!(fs::create_dir_all(&outside_dir).is_ok());
        assert!(fs::create_dir_all(&junction_target).is_ok());

        let old_sync = bin_dir.join("maint.old-sync");
        assert!(fs::write(&old_sync, b"stale").is_ok());
        assert!(fs::write(tests_dir.join("Test.ps1"), b"test").is_ok());
        assert!(fs::write(inner_keep.join("policy.json"), b"{}").is_ok());
        assert!(fs::write(sub_keep.join("keep.txt"), b"subkeep").is_ok());
        assert!(fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").is_ok());
        assert!(fs::write(outside_dir.join("keep.txt"), b"keep").is_ok());
        assert!(fs::write(junction_target.join("real.txt"), b"real").is_ok());

        let junc_path = main_dir.join("link_out");
        let mk = Command::new("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &junc_path.to_string_lossy(),
                &junction_target.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let junction_created = mk.is_ok_and(|o| o.status.success());

        // main_dir itself is inside protected_prefixes (matching production Policy)
        let policy = Policy {
            protected_prefixes: vec![
                main_dir.display().to_string(),
                inner_keep.display().to_string(),
                sub_keep.display().to_string(),
            ],
            ..Default::default()
        };

        let verbatim_outside = format!(r"\\?\{}\..\outside_secret", main_dir.display());
        let verbatim_outside_file =
            format!(r"\\?\{}\..\outside_secret\keep.txt", main_dir.display());

        for bad in [
            ".git.",
            r".git.\HEAD",
            r".git \HEAD",
            "config.",
            r"config.\policy.json",
            r"config \policy.json",
            "sub.",
            verbatim_outside.as_str(),
            verbatim_outside_file.as_str(),
        ] {
            let res = validate_scoped_remove_path(&main_dir, &policy, bad);
            assert!(res.is_err(), "expected rejection for {bad}: {res:?}");
        }

        let mut executed = Vec::new();
        let mut errors = Vec::new();
        execute_scoped_removals(
            &main_dir,
            &policy,
            &[
                r"bin\maint.old-sync".to_owned(),
                "absent.txt".to_owned(),
                "tests".to_owned(), // type mismatch: dir given to removeFiles
                r"..\outside_secret\keep.txt".to_owned(),
                r"\Windows\System32\drivers\etc\hosts".to_owned(),
                r"C:\Windows\System32\cmd.exe".to_owned(),
                r"config\policy.json".to_owned(),
                r".git\HEAD".to_owned(),
                r".git.\HEAD".to_owned(),
                r".git \HEAD".to_owned(),
                r"config.\policy.json".to_owned(),
                r"config \policy.json".to_owned(),
                verbatim_outside_file,
            ],
            &[
                tests_dir.display().to_string(),
                "absent_dir".to_owned(),
                ".".to_owned(),
                ".git".to_owned(),
                ".git.".to_owned(),
                "config".to_owned(),
                "config.".to_owned(),
                "sub.".to_owned(),
                verbatim_outside,
                r"..\outside_secret".to_owned(),
                junc_path.display().to_string(),
            ],
            &mut executed,
            &mut errors,
        );

        assert!(!old_sync.exists());
        assert!(!tests_dir.exists());
        assert!(inner_keep.join("policy.json").is_file());
        assert!(sub_keep.join("keep.txt").is_file());
        assert!(git_dir.join("HEAD").is_file());
        assert!(outside_dir.join("keep.txt").is_file());
        assert!(junction_target.join("real.txt").is_file());
        assert!(executed.iter().any(|s| s.ends_with("=absent")));
        assert!(executed.iter().any(|s| s.ends_with("=ok")));
        assert!(errors.iter().any(|s| s.contains("not a regular file")));
        assert!(errors.iter().any(|s| s.contains("outside_secret")));
        assert!(errors.iter().any(|s| s.contains("System32")));
        assert!(errors.iter().any(|s| s.contains(".git")));
        assert!(errors.iter().any(|s| s.contains("inner protected prefix")));
        assert!(errors.iter().any(|s| s.contains("non-disk path prefix")));
        assert!(errors.iter().any(|s| s.contains("unsafe path segment")));
        if junction_created {
            assert!(errors.iter().any(|s| s.contains("reparse point")));
        }

        // Also confirm remove_dir_no_reparse independently rejects trailing-dot/space aliases
        // even if called directly without validate_scoped_remove_path.
        assert!(remove_dir_no_reparse(&main_dir.join(".git.")).is_err());
        assert!(remove_dir_no_reparse(&main_dir.join("config.")).is_err());
        assert!(git_dir.join("HEAD").is_file());
        assert!(inner_keep.join("policy.json").is_file());
    }

    #[test]
    fn git_commit_spec_serializes_add_all_camel_case_and_accepts_both_aliases() {
        let spec = GitCommitSpec {
            repo_dir: r"C:\Maintenance".to_owned(),
            message: "sync".to_owned(),
            add_all: true,
        };
        let ser = serde_json::to_string(&spec);
        assert!(ser.is_ok());
        if let Ok(json_str) = ser {
            assert!(json_str.contains(r#""addAll":true"#));
            assert!(json_str.contains(r#""repoDir":"#));
            let de_camel = serde_json::from_str::<GitCommitSpec>(&json_str);
            assert!(de_camel.is_ok_and(|g| g.add_all));
        }
        let de_snake = serde_json::from_str::<GitCommitSpec>(
            r#"{"repoDir":"C:\\Maintenance","message":"sync","add_all":true}"#,
        );
        assert!(de_snake.is_ok_and(|g| g.add_all));
    }

    #[test]
    fn execute_git_commit_handles_clean_dirty_unstaged_and_disallowed_repos() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("maint_home");
        let repo = root.join("repo");
        assert!(fs::create_dir_all(&main_dir).is_ok());
        assert!(fs::create_dir_all(&repo).is_ok());

        let init_out = Command::new("git.exe")
            .args(["init", &repo.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(init_res) = init_out else {
            return;
        };
        if !init_res.status.success() {
            return;
        }
        let _ = Command::new("git.exe")
            .args([
                "-C",
                &repo.to_string_lossy(),
                "config",
                "user.email",
                "test@example.com",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let _ = Command::new("git.exe")
            .args([
                "-C",
                &repo.to_string_lossy(),
                "config",
                "user.name",
                "Maint Test",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        assert!(fs::write(repo.join("README.md"), "init\n").is_ok());
        let policy = Policy {
            code_roots: vec![root.display().to_string()],
            ..Default::default()
        };

        // 1. Dirty repo with add_all: true -> =ok
        let r1 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "initial".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r1.is_ok(), "initial commit failed: {r1:?}");
        assert!(r1.ok().flatten().is_some_and(|s| s.ends_with("=ok")));

        // 2. Clean repo with add_all: true -> =clean
        let r2 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "noop".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r2.ok().flatten().is_some_and(|s| s.ends_with("=clean")));

        // 3. Unstaged modification with add_all: false -> =clean (no changes added to commit)
        assert!(fs::write(repo.join("README.md"), "modified-unstaged\n").is_ok());
        let r3 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "unstaged".to_owned(),
                add_all: false,
            },
            &main_dir,
            &policy,
        );
        assert!(r3.is_ok(), "unstaged commit returned err: {r3:?}");
        assert!(r3.ok().flatten().is_some_and(|s| s.ends_with("=clean")));

        // 4. Disallowed repo outside code_roots -> Err
        let r4 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: r"C:\Windows\System32".to_owned(),
                message: "bad".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r4.is_err());
    }
}
