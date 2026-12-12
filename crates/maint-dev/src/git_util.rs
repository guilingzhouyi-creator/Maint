use maint_win32::hidden_command;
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

/// Run `git.exe` in `repo_root` with fixed `LC_ALL=C` locale and capture trimmed stdout on exit 0.
pub fn git_stdout_trim_in(repo_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_ref_validators_reject_flags_and_ranges() {
        assert!(is_safe_git_ref("HEAD~1"));
        assert!(is_safe_git_ref("origin/main"));
        assert!(!is_safe_git_ref(""));
        assert!(!is_safe_git_ref("--upload-pack=bad"));
        assert!(!is_safe_git_ref("a..b"));
        assert!(is_safe_git_ref_name("v2.5.0"));
        assert!(!is_safe_git_ref_name("HEAD~1"));
        assert!(!is_safe_git_ref_name("HEAD^2"));
    }
}
