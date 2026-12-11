use super::UacPlan;
use maint_analytics::gc::GcLedgerItem;
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, remove_tree_safe};
use maint_win32::memory_pdh::{snapshot_processes_soa, terminate_process_pid};
use maint_win32::network_win::ScopedServicePauseGuard;
use maint_win32::tasks::{run_scheduled_task, stop_scheduled_task};
use std::collections::BTreeMap;
use std::fs;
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

pub fn clean_tree_mb(policy: &Policy, p: &Path) -> f64 {
    if !p.is_dir() {
        return 0.0;
    }
    let before = get_dir_stats_kernel_simple(p, false).logical_bytes;
    let skipped = remove_tree_safe(policy, p, true).unwrap_or(0);
    if skipped > 0 && policy.clean_behavior.delay_delete_on_reboot {
        for ent in fs::read_dir(p).ok().into_iter().flatten().flatten() {
            let child = ent.path();
            if child.is_file() && !policy.is_protected_path(&child) {
                let _ = maint_win32::schedule_delete_on_reboot(&child);
            }
        }
    }
    let after = get_dir_stats_kernel_simple(p, false).logical_bytes;
    round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2)
}

/// Clean elevated OS/driver temporary caches resolved dynamically from `policy.deploy_pipeline` and env vars.
pub(super) fn execute_elevated_cache_cleanup(
    plan: &UacPlan,
    policy: &Policy,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
) {
    if plan.sys_temp {
        for raw in policy.deploy_pipeline.resolved_elevated_temp_paths() {
            let stp = PathBuf::from(expand_env_vars(&raw));
            let mb = clean_tree_mb(policy, &stp);
            reclaim.record("A1-SYS", "System Temp", &stp, mb);
            executed.push(format!("SysTemp:{mb}MB"));
        }
    }

    if plan.win_update {
        let _wu_guard = if policy.clean_behavior.coordinate_update_services {
            ScopedServicePauseGuard::pause_allowlisted(
                "wuauserv",
                std::time::Duration::from_secs(5),
            )
        } else {
            None
        };
        for raw in policy.deploy_pipeline.resolved_elevated_update_paths() {
            let wud = PathBuf::from(expand_env_vars(&raw));
            let _do_guard = if policy.clean_behavior.coordinate_update_services
                && raw.to_ascii_lowercase().contains("deliveryoptimization")
            {
                ScopedServicePauseGuard::pause_allowlisted(
                    "DoSvc",
                    std::time::Duration::from_secs(4),
                )
            } else {
                None
            };
            let mb = clean_tree_mb(policy, &wud);
            reclaim.record("A8-WUD", "Windows Update", &wud, mb);
            executed.push(format!("WinUpdate:{mb}MB"));
        }
    }

    if plan.nvidia_cache {
        for raw in policy.deploy_pipeline.resolved_elevated_nvidia_paths() {
            let p = PathBuf::from(expand_env_vars(&raw));
            let mb = clean_tree_mb(policy, &p);
            reclaim.record("A2-NV", "NVIDIA Cache", &p, mb);
            executed.push(format!("NvidiaCache:{mb}MB"));
        }
    }
}

/// Atomically swap a binary/config pair, isolating displaced locked files in `purgatory_dir` on the same volume.
pub(super) fn sync_file_pair_with_purgatory(
    src: &Path,
    dst: &Path,
    purgatory_dir: Option<&Path>,
) -> Result<()> {
    if !src.is_file() {
        return Err(MaintError::IoPath {
            path: src.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "sync source missing"),
        });
    }
    if let Some(par) = dst.parent() {
        fs::create_dir_all(par)?;
    }
    fn normalized_volume_key(path: &Path) -> Option<String> {
        if let Some(std::path::Component::Prefix(pfx)) = path.components().next() {
            let s = pfx.as_os_str().to_string_lossy();
            let stripped = s
                .strip_prefix(r"\\?\UNC\")
                .map(|rest| format!(r"\\{rest}"))
                .unwrap_or_else(|| s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned());
            return Some(stripped.to_ascii_lowercase());
        }
        None
    }

    let old = dst.with_extension("old-sync");
    let mut old_target = if let Some(pdir) = purgatory_dir {
        let same_drive = normalized_volume_key(pdir)
            .zip(normalized_volume_key(dst))
            .is_some_and(|(a, b)| a == b);
        if same_drive && fs::create_dir_all(pdir).is_ok() {
            let leaf = dst
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("bin.exe");
            pdir.join(format!("{leaf}.{}.old-sync", std::process::id()))
        } else {
            old.clone()
        }
    } else {
        old.clone()
    };
    if fs::symlink_metadata(&old).is_ok() {
        if let Err(err) = fs::remove_file(&old) {
            if err.kind() != std::io::ErrorKind::NotFound {
                let _ = maint_win32::schedule_delete_on_reboot(&old);
                if old_target == old {
                    old_target = dst.with_extension(format!("{}.old-sync", std::process::id()));
                    let _ = fs::remove_file(&old_target);
                }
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

fn autogc_lock_is_alive(out_dir: &Path) -> bool {
    let p = out_dir.join(maint_core::config::catalog::REL_AUTOGC_ACTIVE_LOCK);
    if !p.is_file() {
        return false;
    }
    let Ok(val) = maint_core::sync::read_json_no_bom::<serde_json::Value>(&p) else {
        return false;
    };
    let pid = val
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;
    pid > 4 && snapshot_processes_soa().contains_pid(pid)
}

/// Gracefully signal stop events, respect active AutoGC lock within budget, stop tasks, and sweep leftovers.
pub(super) fn wait_stop_resident_daemons(
    bin_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    user_task: &str,
    sup_task: Option<&str>,
) {
    let dp = &policy.deploy_pipeline;
    let poll_ms = dp.resolved_daemon_stop_poll_ms().max(50);
    let max_wait_ms = dp.resolved_daemon_stop_wait_ms().max(1000);
    let kill_after_ms = dp.resolved_daemon_force_kill_after_ms();
    let purgatory_dir = bin_dir
        .parent()
        .map(|home| home.join(maint_core::config::catalog::REL_PURGATORY_BACKUP));

    // Respect active AutoGC lock and transient `--bg-*` workers within bounded drain budget.
    let gc_grace_iters = 10u32;
    for _ in 0..gc_grace_iters {
        if !autogc_lock_is_alive(out_dir) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(poll_ms));
    }
    if dp.drain_bg_workers_on_deploy {
        if let Some(home_dir) = bin_dir.parent() {
            let drain_iters = (dp.resolved_drain_wait_ms() / poll_ms).max(1) as u32;
            for _ in 0..drain_iters {
                let snap = maint_win32::discover_resident_daemons(home_dir, net_profile);
                if snap.bg_worker_pids.is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(poll_ms));
            }
        }
    }

    // 1. Signal clean in-process shutdown via NamedEvent first and wait before calling Task Scheduler Stop,
    //    because IRegisteredTask::Stop immediately hard-terminates active task processes.
    let _ = maint_win32::sync::NamedEvent::signal_existing(net_profile.resolved_sys_stop_event());
    let _ = maint_win32::sync::NamedEvent::signal_existing(net_profile.resolved_user_stop_event());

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

    let max_attempts = (max_wait_ms / poll_ms).max(1) as u32;
    let task_stop_attempt = ((kill_after_ms.min(1800)) / poll_ms).max(4) as u32;
    let kill_attempt = ((kill_after_ms / poll_ms) as u32).max(task_stop_attempt + 2);
    let mut task_stopped_once = false;
    let mut terminated_once = false;
    for attempt in 0..max_attempts {
        let procs = snapshot_processes_soa();
        let alive: Vec<u32> = procs
            .iter()
            .filter(|p| maint_win32::canonical_daemon_bin_name(p.name_lower).is_some())
            .filter(|p| {
                let cmd = maint_win32::query_process_command_line(p.pid)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                !cmd.contains("--bg-exec") && !cmd.contains("--bg-doh-nudge")
            })
            .map(|p| p.pid)
            .collect();
        if alive.is_empty() {
            break;
        }
        if !task_stopped_once && attempt >= task_stop_attempt {
            task_stopped_once = true;
            for tn in &tasks {
                let _ = stop_scheduled_task(tn);
            }
        }
        if !terminated_once && attempt >= kill_attempt {
            terminated_once = true;
            for pid in alive {
                let _ = terminate_process_pid(pid);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(poll_ms));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
        bin_dir,
        std::time::Duration::from_secs(60),
    );
    if let Some(ref pdir) = purgatory_dir {
        let _ = maint_core::sync::sweep_stale_sync_artifacts_in(
            pdir,
            std::time::Duration::from_secs(1),
        );
    }
}

/// Start supervisor and user resident daemons via scheduled tasks and verify processes appear.
pub(super) fn ensure_start_resident_daemons(
    executed: &mut Vec<String>,
    policy: &Policy,
    user_task: &str,
    sup_task: Option<&str>,
) {
    let dp = &policy.deploy_pipeline;
    let retries = dp.resolved_daemon_start_retries().max(5);
    let probe_attempts = dp.resolved_daemon_start_probe_attempts();
    let probe_ms = dp.resolved_daemon_start_probe_ms();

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
        for try_idx in 0..retries {
            if let Err(_e) = run_scheduled_task(tn) {
                std::thread::sleep(std::time::Duration::from_millis(350));
                let _ = run_scheduled_task(tn);
            }
            for _ in 0..probe_attempts {
                std::thread::sleep(std::time::Duration::from_millis(probe_ms));
                if snapshot_processes_soa().any_name_lower(|nl| nl.trim_end_matches(".exe") == stem)
                {
                    alive = true;
                    break;
                }
            }
            if alive {
                break;
            }
            if try_idx + 1 < retries {
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
        }
        executed.push(format!("RestartDaemon:{tn}={alive}"));
    }
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    maint_win32::metadata_is_reparse_or_symlink(meta)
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

/// Strictly validate that `raw` is a direct `.msi`/`.msp` child inside `<win_dir>\Installer` without traversal.
pub(super) fn validate_installer_msi_path(raw: &str, win_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return None;
    }
    let p = Path::new(trimmed);
    let leaf = p.file_name()?.to_str()?;
    let ext = p.extension()?.to_str()?;
    if !ext.eq_ignore_ascii_case("msi") && !ext.eq_ignore_ascii_case("msp") {
        return None;
    }
    let installer_dir = win_dir.join("Installer");
    let expected = installer_dir.join(leaf);
    let p_norm = normalize_win_path(p).to_ascii_lowercase();
    let exp_norm = normalize_win_path(&expected).to_ascii_lowercase();
    (p_norm == exp_norm).then_some(expected)
}

/// Move verified orphaned `.msi`/`.msp` packages into a reversible `quarantine/<op_id>/msi` directory with JSON receipt.
pub(super) fn quarantine_orphaned_msi_files(
    plan: &UacPlan,
    out_dir: &Path,
    op_id: &str,
    reclaim: &mut ReclaimAccumulator<'_>,
    executed: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if plan.quarantine_orphan_msi.is_empty() {
        return;
    }
    let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| {
        let drv = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        format!(r"{}\Windows", drv.trim_end_matches(['\\', '/']))
    }));
    let registered = maint_win32::collect_registered_msi_packages();
    if registered.is_empty() {
        errors.push("QuarantineOrphanMsi refused: empty active MSI registry".to_owned());
        return;
    }
    let q_dir = out_dir.join("quarantine").join(op_id).join("msi");
    if let Err(e) = fs::create_dir_all(&q_dir) {
        errors.push(format!("Create MSI quarantine dir failed: {e}"));
        return;
    }

    let mut receipt_items: Vec<serde_json::Value> = Vec::new();
    for raw in &plan.quarantine_orphan_msi {
        let Some(src) = validate_installer_msi_path(raw, &sys_root) else {
            errors.push(format!("Rejected unsafe Installer path: {raw}"));
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let leaf_low = src
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let src_low = src.to_string_lossy().to_ascii_lowercase();
        if registered.contains(&src_low) || registered.contains(&leaf_low) {
            errors.push(format!("Refused registered MSI package: {}", src.display()));
            continue;
        }
        let Some(leaf) = src.file_name() else {
            continue;
        };
        let dst = q_dir.join(leaf);
        let bytes = meta.len();
        let moved = if fs::rename(&src, &dst).is_ok() {
            true
        } else if fs::copy(&src, &dst).is_ok() {
            fs::remove_file(&src).is_ok()
        } else {
            false
        };
        if moved {
            let mb = round_n(bytes as f64 / 1_048_576.0, 2);
            reclaim.record("A17-MSI", "Windows Installer Quarantine", &src, mb);
            executed.push(format!("QuarantineMsi:{}=ok({mb}MB)", src.display()));
            receipt_items.push(serde_json::json!({
                "originalPath": src.display().to_string(),
                "quarantinedPath": dst.display().to_string(),
                "bytes": bytes,
            }));
        } else {
            errors.push(format!("QuarantineMsi move failed: {}", src.display()));
        }
    }
    if !receipt_items.is_empty() {
        let rec_path = q_dir.join("quarantine-msi-receipt.json");
        let payload = serde_json::json!({
            "schema": 1,
            "opId": op_id,
            "items": receipt_items,
        });
        if let Ok(mut raw_json) = maint_core::to_pretty_json(&payload) {
            raw_json.push('\n');
            let _ = maint_core::sync::write_atomic_utf8(&rec_path, &raw_json);
        }
    }
}
