//! Unit tests for zero-subprocess Git ref resolution and bounded worktree merge verification.

#![cfg(windows)]

use maint_win32::git_probe::{
    WorktreeMergeState, read_repo_ref_oid, verify_worktree_merged_and_clean,
};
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
fn read_repo_ref_oid_handles_loose_symbolic_packed_and_rejects_traversal() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let git_dir = td.path().join(".git");
    let refs_heads = git_dir.join("refs").join("heads");
    let refs_rem = git_dir.join("refs").join("remotes").join("origin");
    if fs::create_dir_all(&refs_heads).is_err() || fs::create_dir_all(&refs_rem).is_err() {
        return;
    }
    let oid_a = "0123456789abcdef0123456789abcdef01234567";
    let oid_b = "fedcba9876543210fedcba9876543210fedcba98";
    let _ = fs::write(refs_heads.join("main"), format!("{oid_a}\n"));
    let _ = fs::write(refs_rem.join("HEAD"), "ref: refs/heads/main\n");
    let _ = fs::write(
        git_dir.join("packed-refs"),
        format!("# pack-refs with: peeled\n{oid_b} refs/heads/packed\n"),
    );

    assert_eq!(
        read_repo_ref_oid(&git_dir, "refs/heads/main").as_deref(),
        Some(oid_a)
    );
    assert_eq!(
        read_repo_ref_oid(&git_dir, "refs/remotes/origin/HEAD").as_deref(),
        Some(oid_a)
    );
    assert_eq!(
        read_repo_ref_oid(&git_dir, "refs/heads/packed").as_deref(),
        Some(oid_b)
    );
    assert!(read_repo_ref_oid(&git_dir, "../escape").is_none());
}

#[test]
fn verify_worktree_merged_and_clean_distinguishes_merged_unmerged_and_dirty() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let repo = td.path().join("repo");
    let wt_merged = td.path().join("wt-merged");
    let wt_unmerged = td.path().join("wt-unmerged");
    if fs::create_dir_all(&repo).is_err() {
        return;
    }
    if !run_git(&repo, &["init", "-b", "main"])
        || !run_git(&repo, &["config", "user.email", "test@example.invalid"])
        || !run_git(&repo, &["config", "user.name", "Test User"])
    {
        return;
    }
    let _ = fs::write(repo.join("README.md"), "init\n");
    assert!(run_git(&repo, &["add", "."]));
    assert!(run_git(
        &repo,
        &["commit", "-m", "chore(repo): initial commit"]
    ));

    let wt_m_str = wt_merged.to_string_lossy().into_owned();
    let wt_u_str = wt_unmerged.to_string_lossy().into_owned();
    assert!(run_git(
        &repo,
        &["worktree", "add", "-b", "feat/merged", &wt_m_str, "main"]
    ));
    assert!(run_git(
        &repo,
        &["worktree", "add", "-b", "feat/unmerged", &wt_u_str, "main"]
    ));

    let merged_state = verify_worktree_merged_and_clean(&repo, &wt_merged, &["refs/heads/main"]);
    assert_eq!(
        merged_state,
        WorktreeMergeState::CleanMerged {
            base_ref: "refs/heads/main".to_owned()
        }
    );

    let _ = fs::write(wt_merged.join("dirty.txt"), "wip\n");
    assert_eq!(
        verify_worktree_merged_and_clean(&repo, &wt_merged, &["refs/heads/main"]),
        WorktreeMergeState::Dirty
    );

    let _ = fs::write(wt_unmerged.join("extra.txt"), "commit-me\n");
    assert!(run_git(&wt_unmerged, &["add", "."]));
    assert!(run_git(
        &wt_unmerged,
        &["commit", "-m", "feat(repo): unmerged work"]
    ));
    assert_eq!(
        verify_worktree_merged_and_clean(&repo, &wt_unmerged, &["refs/heads/main"]),
        WorktreeMergeState::CleanUnmerged
    );
}
