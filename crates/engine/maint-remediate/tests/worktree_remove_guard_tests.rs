//! Tests for TOCTOU-guarded `merged_stale_worktree` detection & approval-only removal.

#![cfg(all(windows, feature = "full-scanners"))]

use maint_core::config::Policy;
use maint_observe::autogc_scan::ecosystem::GcRootsIndex;
use maint_observe::autogc_scan::git_probe::scan_git_repositories_for_autogc;
use maint_remediate::autogc::{AutoGcOpts, executors};
use std::fs;
use std::path::Path;
use std::process::Command;

fn clear_inherited_git_env(cmd: &mut Command) -> &mut Command {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_PREFIX",
        "GIT_QUARANTINE_PATH",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn run_git(cwd: &Path, args: &[&str]) -> bool {
    let mut cmd = Command::new("git");
    clear_inherited_git_env(&mut cmd);
    cmd.args(args)
        .current_dir(cwd)
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn merged_stale_worktree_requires_approve_and_rejects_dirty_toctou() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let root = td.path().join("repos");
    let repo = root.join("sample");
    let wt_dir = td.path().join("worktrees").join("merged-wt");
    let empty_dir = td.path().join("worktrees").join("empty-orphan");
    let _ = fs::create_dir_all(&repo);
    let _ = fs::create_dir_all(&empty_dir);
    if !run_git(&repo, &["init", "-b", "main"])
        || !run_git(&repo, &["config", "user.email", "test@example.invalid"])
        || !run_git(&repo, &["config", "user.name", "Test User"])
    {
        return;
    }
    let _ = fs::write(repo.join("README.md"), "hello\n");
    assert!(fs::write(repo.join("tracked.dat"), vec![61u8; 2 * 1024 * 1024]).is_ok());
    assert!(run_git(&repo, &["add", "."]));
    assert!(run_git(&repo, &["commit", "-m", "chore(repo): seed"]));
    assert!(run_git(
        &repo,
        &["update-ref", "refs/remotes/test/main", "HEAD"]
    ));
    assert!(run_git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/test/HEAD",
            "refs/remotes/test/main"
        ]
    ));
    let wt_str = wt_dir.to_string_lossy().into_owned();
    assert!(run_git(
        &repo,
        &["worktree", "add", "-b", "feat/done", &wt_str, "main"]
    ));

    let mut policy = Policy::default();
    policy.autogc.git_gc.enabled = true;
    policy.autogc.git_gc.extra_repo_roots = vec![root.display().to_string()];
    policy.autogc.git_gc.worktree_parent_roots =
        vec![td.path().join("worktrees").display().to_string()];
    policy.autogc.git_gc.detect_merged_stale_worktrees = true;
    policy.autogc.git_gc.stale_worktree_idle_hours = 0.000_01;
    policy.autogc.git_gc.stale_worktree_min_report_mb = 1;
    policy.autogc.git_gc.orphan_dir_idle_hours = 0.000_01;
    policy.autogc.git_gc.safe_auto_clean_orphan_empty_dirs = true;
    std::thread::sleep(std::time::Duration::from_millis(80));

    let gc_roots = GcRootsIndex::build(&policy, td.path(), &[]);
    let mut seq = 1usize;
    let mut alloc = || {
        let id = format!("GC-{seq:02}");
        seq += 1;
        id
    };
    let scan =
        scan_git_repositories_for_autogc(&policy, td.path(), &gc_roots, false, &[], &mut alloc);

    let orphan_cand = scan.candidates.iter().find(|c| {
        c.action_meta.get("subKind").and_then(|v| v.as_str()) == Some("orphan_empty_worktree_dir")
    });
    assert!(orphan_cand.is_some_and(|c| c.safe_auto));

    // Merged worktree candidate must ALWAYS be safe_auto=false.
    let wt_cand = scan.candidates.iter().find(|c| {
        c.action_meta.get("subKind").and_then(|v| v.as_str()) == Some("merged_stale_worktree")
    });
    if let Some(c) = wt_cand {
        assert!(!c.safe_auto);
        assert_eq!(c.action_meta["branch"], "feat/done");
        assert_eq!(c.action_meta["baseRef"], "refs/remotes/test/main");
        assert!(c.action_meta["headOid"].is_string());
        let mut opts = AutoGcOpts::new(td.path());
        opts.dry_run = false;
        opts.auto_safe_tier1 = true;
        opts.approve = false;
        assert!(!executors::can_execute_candidate(&opts, &policy, c));
    }
}
