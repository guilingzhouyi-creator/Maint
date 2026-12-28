//! Workspace discovery shared by developer tooling and platform deploy adapters.
use maint_core::{MaintError, find_repo_root_near};
use std::path::PathBuf;

pub fn resolve_repo_root() -> anyhow::Result<PathBuf> {
    if let Ok(cwd) = std::env::current_dir()
        && let Some(r) = find_repo_root_near(&cwd)
    {
        return Ok(r);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(r) = find_repo_root_near(&exe)
    {
        return Ok(r);
    }
    Err(
        MaintError::InvalidConfig("cannot locate workspace Cargo.toml repository root".to_owned())
            .into(),
    )
}
