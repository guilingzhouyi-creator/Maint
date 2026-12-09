use crate::ops_deploy::resolve_repo_root;
use maint_core::config::RepoPaths;
use maint_core::error::MaintError;
use maint_core::{
    evaluate_compat_workspace_for_paths, read_workspace_version, render_compat_markdown,
    render_compat_sarif, CompatAuditReport,
};
use maint_win32::hidden_command;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn is_safe_git_ref(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b'^')
        })
}

fn collect_changed_paths(repo_root: &Path, base_ref: &str) -> anyhow::Result<BTreeSet<String>> {
    if !is_safe_git_ref(base_ref) {
        return Err(MaintError::InvalidConfig(format!("unsafe git base ref `{base_ref}`")).into());
    }
    let mut paths = BTreeSet::new();
    let has_base = hidden_command("git")
        .current_dir(repo_root)
        .args(["rev-parse", "--verify", "--quiet", base_ref])
        .output()
        .is_ok_and(|o| o.status.success());

    if has_base {
        let range = format!("{base_ref}...HEAD");
        let out = hidden_command("git")
            .current_dir(repo_root)
            .args(["diff", "--name-only", &range])
            .output()?;
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let rel = line.trim().replace('\\', "/");
                if !rel.is_empty() {
                    paths.insert(rel);
                }
            }
        }
    }

    // Include staged and unstaged working-tree edits for local preflight / PR checks.
    if let Ok(st) = hidden_command("git")
        .current_dir(repo_root)
        .args(["status", "--porcelain=v1", "-uall"])
        .output()
    {
        if st.status.success() {
            for line in String::from_utf8_lossy(&st.stdout).lines() {
                if line.len() <= 3 {
                    continue;
                }
                let raw_path = line[3..].trim();
                let target = raw_path
                    .rsplit(" -> ")
                    .next()
                    .unwrap_or(raw_path)
                    .trim_matches('"')
                    .replace('\\', "/");
                if !target.is_empty() {
                    paths.insert(target);
                }
            }
        }
    }

    Ok(paths)
}

pub(crate) fn run_compat_audit_with_opts(
    fail_on_breach: bool,
    base_ref: Option<&str>,
    sarif_out: Option<&Path>,
    markdown_out: Option<&Path>,
) -> anyhow::Result<(i32, CompatAuditReport)> {
    let root = resolve_repo_root()?;
    let ver = read_workspace_version(&RepoPaths::new(&root).cargo_toml())?;
    let changed = match base_ref {
        Some(r) => Some(collect_changed_paths(&root, r)?),
        None => None,
    };
    let report = evaluate_compat_workspace_for_paths(&root, ver, changed.as_ref())?;
    if let Some(p) = sarif_out {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let sarif = render_compat_sarif(&report);
        fs::write(p, format!("{}\n", serde_json::to_string_pretty(&sarif)?))?;
    }
    if let Some(p) = markdown_out {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let md = render_compat_markdown(&report);
        fs::write(p, md)?;
    }
    let code = if !fail_on_breach || report.ok { 0 } else { 30 };
    Ok((code, report))
}

// ALLOW_REASON: retained convenience wrapper for default zero-arg compat callers.
#[allow(dead_code)]
pub(crate) fn run_compat_audit(fail_on_breach: bool) -> anyhow::Result<(i32, CompatAuditReport)> {
    run_compat_audit_with_opts(fail_on_breach, None, None, None)
}
