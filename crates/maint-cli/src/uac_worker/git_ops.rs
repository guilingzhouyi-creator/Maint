use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_win32::os_env::decode_win_cli_bytes;
use serde::{Deserialize, Serialize};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GitCommitSpec {
    #[serde(rename = "repoDir")]
    pub repo_dir: String,
    pub message: String,
    #[serde(rename = "addAll", alias = "add_all")]
    pub add_all: bool,
}

/// Allow committing only inside `main_dir` or configured `policy.code_roots`.
pub(super) fn is_allowed_git_repo(repo_dir: &Path, main_dir: &Path, policy: &Policy) -> bool {
    let norm_target = normalize_win_path(repo_dir).to_ascii_lowercase();
    if norm_target.is_empty() {
        return false;
    }
    let norm_main = normalize_win_path(main_dir).to_ascii_lowercase();
    if norm_target == norm_main {
        return true;
    }
    for raw_root in &policy.code_roots {
        let exp = expand_env_vars(raw_root);
        let root_norm = normalize_win_path(Path::new(&exp)).to_ascii_lowercase();
        if root_norm.is_empty() {
            continue;
        }
        if norm_target == root_norm || norm_target.starts_with(&format!("{root_norm}\\")) {
            return true;
        }
    }
    false
}

fn git_output_indicates_clean(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("nothing to commit")
        || combined.contains("nothing added to commit")
        || combined.contains("no changes added to commit")
        || combined.contains("working tree clean")
}

/// Execute allowlisted git staging and commit for a single repository inside `main_dir` or `code_roots`.
pub(super) fn execute_git_commit(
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
