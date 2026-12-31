//! Explicit authority for read-only local Git queries. No command arguments
//! or search paths are accepted from the wire.
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitProbe {
    pub executable: PathBuf,
    pub root_indices: Vec<usize>,
    pub base_ref: Option<String>,
    pub protected_branches: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub max_depth: usize,
    pub max_entries: usize,
    pub max_repositories: usize,
    pub max_branches: usize,
    pub max_commands: usize,
    pub output_kib: usize,
    pub timeout_ms: u64,
    pub stale_days: u32,
}
impl Default for GitProbe {
    fn default() -> Self {
        Self {
            executable: PathBuf::new(),
            root_indices: Vec::new(),
            base_ref: None,
            protected_branches: Vec::new(),
            exclude_dirs: Vec::new(),
            max_depth: 2,
            max_entries: 20_000,
            max_repositories: 16,
            max_branches: 1024,
            max_commands: 128,
            output_kib: 1024,
            timeout_ms: 5_000,
            stale_days: 30,
        }
    }
}

pub fn valid_branch(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('-')
        && !name.ends_with('.')
        && !name.contains("..")
        && !name.contains("@{")
        && !name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
        && !name.chars().any(char::is_control)
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

pub fn valid_base_ref(r: &str) -> bool {
    (r.starts_with("refs/heads/") || r.starts_with("refs/remotes/"))
        && valid_branch(r)
        && trunk_name(r).is_some_and(|name| name != "HEAD")
}

impl GitProbe {
    pub fn validate(&self, root_count: usize) -> Result<()> {
        let mut seen = BTreeSet::new();
        let binary = self
            .executable
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !self.executable.is_absolute()
            || !(binary.eq_ignore_ascii_case("git") || binary.eq_ignore_ascii_case("git.exe"))
            || self.executable.to_string_lossy().starts_with("//")
            || self.executable.to_string_lossy().starts_with(r"\\")
            || self
                .executable
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || !(1..=64).contains(&self.root_indices.len())
            || self
                .root_indices
                .iter()
                .any(|&n| n >= root_count || !seen.insert(n))
            || self.base_ref.as_deref().is_some_and(|r| !valid_base_ref(r))
            || self.protected_branches.len() > 64
            || self.protected_branches.iter().any(|s| !valid_branch(s))
            || self.exclude_dirs.len() > 64
            || self.exclude_dirs.iter().any(|s| {
                s.is_empty()
                    || s.len() > 128
                    || s.contains(['/', '\\'])
                    || s.chars().any(char::is_control)
            })
            || self.max_depth > 16
            || !(1..=500_000).contains(&self.max_entries)
            || !(1..=64).contains(&self.max_repositories)
            || !(1..=4096).contains(&self.max_branches)
            || !(1..=512).contains(&self.max_commands)
            || !(4..=4096).contains(&self.output_kib)
            || !(1..=30_000).contains(&self.timeout_ms)
            || !(1..=36500).contains(&self.stale_days)
        {
            return Err(MaintError::InvalidConfig(
                "invalid git_probe executable, roots, references or budget".into(),
            ));
        }
        Ok(())
    }
}

/// Only one symbolic remote HEAD is sufficient evidence without an explicit base.
pub fn select_base<'a>(
    explicit: Option<&'a str>,
    mut defaults: impl Iterator<Item = &'a str>,
) -> Option<&'a str> {
    explicit.or_else(|| {
        let first = defaults.next()?;
        (defaults.next().is_none() && first.starts_with("refs/remotes/") && valid_branch(first))
            .then_some(first)
    })
}
pub fn trunk_name(base: &str) -> Option<&str> {
    base.strip_prefix("refs/heads/").or_else(|| {
        base.strip_prefix("refs/remotes/")?
            .split_once('/')
            .map(|pair| pair.1)
    })
}
