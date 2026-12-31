//! Unit tests for zero-subprocess Git ref resolution and bounded worktree merge verification.

#![cfg(windows)]

use maint_win32::git_probe::{
    WorktreeMergeState, maintenance_base, maintenance_binding, read_repo_ref_oid,
    verify_worktree_merged_and_clean,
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
    assert!(fs::write(git_dir.join("refs/heads/a"), "ref: refs/heads/b").is_ok());
    assert!(fs::write(git_dir.join("refs/heads/b"), "ref: refs/heads/a").is_ok());
    assert!(read_repo_ref_oid(&git_dir, "refs/heads/a").is_none());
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

    let policy = maint_core::Policy::default();
    assert!(maintenance_base(&repo, &policy).is_none());
    // Decoupled `autogc.git_gc.base_ref` resolves without `git_probe` or remote HEAD.
    let mut gc_base_policy = maint_core::Policy::default();
    gc_base_policy.autogc.git_gc.base_ref = Some("refs/heads/main".to_owned());
    assert_eq!(
        maintenance_base(&repo, &gc_base_policy).as_deref(),
        Some("refs/heads/main")
    );
    assert!(gc_base_policy.autogc.git_gc.validate().is_ok());
    gc_base_policy.autogc.git_gc.base_ref = Some("refs/heads/HEAD".to_owned());
    assert!(gc_base_policy.autogc.git_gc.validate().is_err());

    assert!(run_git(
        &repo,
        &["update-ref", "refs/remotes/upstream/main", "HEAD"]
    ));
    assert!(run_git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/upstream/HEAD",
            "refs/remotes/upstream/main"
        ]
    ));
    let base = "refs/remotes/upstream/main";
    assert_eq!(maintenance_base(&repo, &policy).as_deref(), Some(base));
    let binding = || maintenance_binding(&repo, &wt_merged, "wt-merged", base, &policy);
    assert!(binding().is_some_and(|(branch, _)| branch == "feat/merged"));
    // Case-swapped Windows paths still validate canonically.
    let upper_repo = Path::new(&repo.display().to_string().to_ascii_uppercase()).to_path_buf();
    let lower_wt = Path::new(&wt_merged.display().to_string().to_ascii_lowercase()).to_path_buf();
    assert!(
        maintenance_binding(&upper_repo, &lower_wt, "wt-merged", base, &policy)
            .is_some_and(|(branch, _)| branch == "feat/merged")
    );
    // Tampering with the reverse `.git` pointer inside the linked worktree must fail closed.
    let wt_git_file = wt_merged.join(".git");
    let orig_ptr = fs::read_to_string(&wt_git_file).unwrap_or_default();
    assert!(
        fs::write(
            &wt_git_file,
            format!("gitdir: {}\n", repo.join(".git").display())
        )
        .is_ok()
    );
    assert!(binding().is_none());
    assert!(fs::write(&wt_git_file, orig_ptr).is_ok());
    assert!(binding().is_some());
    assert!(
        maintenance_binding(
            &repo,
            &wt_merged,
            "wt-merged",
            "refs/heads/feat/merged",
            &policy
        )
        .is_none()
    );
    assert!(run_git(&repo, &["worktree", "lock", &wt_m_str]));
    assert!(binding().is_none());
    assert!(run_git(&repo, &["worktree", "unlock", &wt_m_str]));
    assert!(fs::write(repo.join(".git/info/exclude"), "/ignored.txt\n").is_ok());
    assert!(fs::write(wt_merged.join("ignored.txt"), "cache").is_ok());
    assert_eq!(
        verify_worktree_merged_and_clean(&repo, &wt_merged, &[base]),
        WorktreeMergeState::Dirty
    );
    assert!(fs::remove_file(wt_merged.join("ignored.txt")).is_ok());
    assert!(run_git(
        &wt_merged,
        &["update-index", "--assume-unchanged", "README.md"]
    ));
    assert_eq!(
        verify_worktree_merged_and_clean(&repo, &wt_merged, &[base]),
        WorktreeMergeState::Unknown
    );
    assert!(run_git(
        &wt_merged,
        &["update-index", "--no-assume-unchanged", "README.md"]
    ));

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
