use super::UacPlan;
use maint_analytics::gc::GcLedgerItem;
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::error::{MaintError, Result};
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, remove_tree_safe};
use maint_win32::memory_pdh::{round_n, snapshot_process_names, terminate_process_pid};
use maint_win32::win_tasks::{run_scheduled_task, stop_scheduled_task};
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Validate scheduled task identifier to prevent command/path injection.
pub(super) fn is_safe_task_name(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 200
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | '-' | '_' | '.' | ' '))
}

/// Record reclaimed disk space into aggregated GC summary buckets.
pub(super) struct ReclaimAccumulator<'a> {
    pub sys_key: &'a str,
    pub tot_mb: &'a mut f64,
    pub by_drive: &'a mut BTreeMap<String, f64>,
    pub by_cat: &'a mut BTreeMap<String, f64>,
    pub items: &'a mut Vec<GcLedgerItem>,
}

impl ReclaimAccumulator<'_> {
    pub(super) fn record(&mut self, id: &str, cat: &str, path: &Path, mb: f64) {
        if mb >= 0.05 {
            *self.tot_mb += mb;
            *self.by_drive.entry(self.sys_key.to_owned()).or_insert(0.0) += mb;
            *self.by_cat.entry(cat.to_owned()).or_insert(0.0) += mb;
            self.items.push(GcLedgerItem {
                id: id.to_owned(),
                cat: cat.to_owned(),
                drive: self.sys_key.to_owned(),
                mb,
                target: path.display().to_string(),
            });
        }
    }
}

pub(super) fn clean_tree_mb(policy: &Policy, p: &Path) -> f64 {
    if !p.is_dir() {
        return 0.0;
    }
    let before = get_dir_stats_fast(p, false).logical_bytes;
    let _ = remove_tree_safe(policy, p, true);
    let after = get_dir_stats_fast(p, false).logical_bytes;
    round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2)
}

/// Clean elevated OS/driver temporary caches resolved dynamically from `%SystemRoot%` / `%LOCALAPPDATA%` / `%APPDATA%`.
pub(super) fn execute_elevated_cache_cleanup(
    plan: &UacPlan,
    policy: &Policy,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
) {
    if plan.sys_temp {
        let stp = PathBuf::from(expand_env_vars(r"%SystemRoot%\Temp"));
        let mb = clean_tree_mb(policy, &stp);
        reclaim.record("A1-SYS", "System Temp", &stp, mb);
        executed.push(format!("SysTemp:{mb}MB"));
    }

    if plan.win_update {
        let wud = PathBuf::from(expand_env_vars(
            r"%SystemRoot%\SoftwareDistribution\Download",
        ));
        let mb = clean_tree_mb(policy, &wud);
        reclaim.record("A8-WUD", "Windows Update", &wud, mb);
        executed.push(format!("WinUpdate:{mb}MB"));
    }

    if plan.nvidia_cache {
        let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        for p in [
            Path::new(&localapp).join(r"NVIDIA\DXCache"),
            Path::new(&appdata).join(r"NVIDIA\ComputeCache"),
        ] {
            let mb = clean_tree_mb(policy, &p);
            reclaim.record("A2-NV", "NVIDIA Cache", &p, mb);
            executed.push(format!("NvidiaCache:{mb}MB"));
        }
    }
}

/// Atomically swap a binary/config pair, staging `.old-sync` with reboot-delete fallback on locked Windows binaries.
pub(super) fn sync_file_pair(src: &Path, dst: &Path) -> Result<()> {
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

/// Stop scheduled daemon tasks cleanly, wait for exit, force-terminate stragglers, and sweep `.old-sync` leftovers.
pub(super) fn wait_stop_resident_daemons(bin_dir: &Path, user_task: &str, sup_task: Option<&str>) {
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

/// Start supervisor and user resident daemons via scheduled tasks and verify processes appear.
pub(super) fn ensure_start_resident_daemons(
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

/// Verify removal target lies strictly inside `main_dir` without traversal, `.git` touch, protected prefixes, or junctions.
pub(super) fn validate_scoped_remove_path(
    main_dir: &Path,
    policy: &Policy,
    raw: &str,
) -> Result<PathBuf> {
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

/// Recursively remove directory contents while refusing reparse points, symlinks, `.git`, and trailing dot/space names.
pub(super) fn remove_dir_no_reparse(dir: &Path) -> std::io::Result<()> {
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

/// Execute allowlisted scoped file and directory removals requested by the UAC plan.
pub(super) fn execute_scoped_removals(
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
