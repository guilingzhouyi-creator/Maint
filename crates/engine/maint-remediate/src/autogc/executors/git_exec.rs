//! Bounded Git maintenance executor: incremental repack and TOCTOU-guarded `worktree remove`.

use crate::autogc::runner::AutoGcCandidate;
use maint_core::config::Policy;
use maint_core::math::bytes_to_mb;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use maint_win32::git_probe::{
    WorktreeMergeState, has_active_git_process_for_repo, verify_worktree_merged_and_clean,
};
use maint_win32::os_env::run_command_in_bounded;
use maint_win32::sys_info::find_path_executables;
use std::path::Path;
use std::time::Duration as StdDuration;

const GIT_LOCK_FILES: &[&str] = &[
    "index.lock",
    "MERGE_HEAD",
    "REBASE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
];
const BASE_REFS: &[&str] = &["refs/remotes/origin/main", "refs/heads/main"];

fn repo_has_lock_files(git_dir: &Path) -> bool {
    GIT_LOCK_FILES.iter().any(|rel| git_dir.join(rel).exists())
}

pub(super) fn execute_git_maintain(
    policy: &Policy,
    cand: &AutoGcCandidate,
    repo_root: &str,
    mode: &str,
) -> Option<f64> {
    let git_exes = find_path_executables(&["git"]);
    let git_exe = git_exes.get("git").and_then(|v| v.first())?;
    let timeout =
        StdDuration::from_secs(maint_core::config::catalog::DEFAULT_GIT_MAINT_TIMEOUT_SEC);

    if mode == "remove_worktree" {
        let repo_dir = Path::new(repo_root.trim());
        let wt_dir = Path::new(&cand.path);
        if repo_root.trim().is_empty()
            || !repo_dir.is_dir()
            || !wt_dir.is_dir()
            || policy.ensure_unprotected(wt_dir).is_err()
            || policy.ensure_unprotected(repo_dir).is_err()
            || repo_has_lock_files(&repo_dir.join(".git"))
            || has_active_git_process_for_repo(repo_dir)
            || has_active_git_process_for_repo(wt_dir)
        {
            return None;
        }
        // Re-verify cleanliness and main ancestry immediately before removal (TOCTOU guard).
        let state = verify_worktree_merged_and_clean(repo_dir, wt_dir, BASE_REFS);
        if !matches!(state, WorktreeMergeState::CleanMerged { .. }) {
            return None;
        }
        let before_b = get_dir_stats_kernel_simple(wt_dir, true).physical_bytes;
        let wt_str = wt_dir.to_string_lossy().into_owned();
        // Never pass --force when removing a live registered worktree.
        let removed = run_command_in_bounded(
            Path::new(git_exe),
            &["worktree", "remove", &wt_str],
            Some(repo_dir),
            &[],
            timeout,
        );
        if removed != Some(true) {
            return None;
        }
        let _ = run_command_in_bounded(
            Path::new(git_exe),
            &["worktree", "prune"],
            Some(repo_dir),
            &[],
            StdDuration::from_secs(15),
        );
        let after_b = if wt_dir.exists() {
            get_dir_stats_kernel_simple(wt_dir, true).physical_bytes
        } else {
            0
        };
        return Some(bytes_to_mb(before_b.saturating_sub(after_b), 1));
    }

    if mode != "incremental_repack" {
        return None;
    }
    let repo_dir = if !repo_root.trim().is_empty() {
        Path::new(repo_root).to_path_buf()
    } else {
        Path::new(&cand.path)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    };
    let git_dir = Path::new(&cand.path);
    if !repo_dir.is_dir()
        || !git_dir.is_dir()
        || policy.ensure_unprotected(&repo_dir).is_err()
        || repo_has_lock_files(git_dir)
        || has_active_git_process_for_repo(&repo_dir)
    {
        return None;
    }
    let obj_dir = git_dir.join("objects");
    let before_b = get_dir_stats_kernel_simple(&obj_dir, true).physical_bytes;
    let m_res = run_command_in_bounded(
        Path::new(git_exe),
        &[
            "maintenance",
            "run",
            "--task=loose-objects",
            "--task=incremental-repack",
        ],
        Some(&repo_dir),
        &[],
        timeout,
    );
    let res = if m_res == Some(true) {
        m_res
    } else {
        run_command_in_bounded(
            Path::new(git_exe),
            &["repack", "-d", "-l"],
            Some(&repo_dir),
            &[],
            timeout,
        )
    };
    if res != Some(true) {
        return None;
    }
    let after_b = get_dir_stats_kernel_simple(&obj_dir, true).physical_bytes;
    Some(bytes_to_mb(before_b.saturating_sub(after_b), 1))
}
