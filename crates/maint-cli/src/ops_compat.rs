use crate::ops_deploy::resolve_repo_root;
use maint_core::config::RepoPaths;
use maint_core::{evaluate_compat_workspace, read_workspace_version, CompatAuditReport};

pub(crate) fn run_compat_audit(fail_on_breach: bool) -> anyhow::Result<(i32, CompatAuditReport)> {
    let root = resolve_repo_root()?;
    let ver = read_workspace_version(&RepoPaths::new(&root).cargo_toml())?;
    let report = evaluate_compat_workspace(&root, ver)?;
    let code = if !fail_on_breach || report.ok { 0 } else { 30 };
    Ok((code, report))
}
