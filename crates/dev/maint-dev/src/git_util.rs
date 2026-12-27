use crate::hidden_command;
use std::path::Path;

/// Validate that a user/CI-supplied git ref is safe to pass to `git` without flag/range injection.
#[must_use]
pub fn is_safe_git_ref(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b'^')
        })
}

/// Strict branch/tag ref validator disallowing wildcard/space/colon characters.
#[must_use]
pub fn is_safe_git_ref_name(name: &str) -> bool {
    let t = name.trim();
    is_safe_git_ref(t) && !t.contains('~') && !t.contains('^')
}

/// Repository-location variables Git exports into hook subprocesses (`git rev-parse --local-env-vars`).
/// Stripping them prevents fixture/target-repo commands from silently mutating a parent repository.
pub const INHERITED_GIT_REPO_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_QUARANTINE_PATH",
];

/// Strip inherited Git repository-location variables from `cmd`.
pub fn clear_inherited_git_repo_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
    for var in INHERITED_GIT_REPO_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd
}

/// Run `git.exe` in `repo_root` with fixed `LC_ALL=C` locale and capture trimmed stdout on exit 0.
pub fn git_stdout_trim_in(repo_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let mut cmd = hidden_command(maint_core::config::catalog::EXE_GIT);
    clear_inherited_git_repo_env(&mut cmd);
    let out = cmd
        .current_dir(repo_root)
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "git {} failed (exit={}): {}",
            args.join(" "),
            out.status.code().unwrap_or(1),
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
