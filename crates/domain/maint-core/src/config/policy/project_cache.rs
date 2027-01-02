//! Declarative, read-only project cache evidence. These rules cannot grant cleanup rights.
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_CACHE_ROWS: usize = 500;
pub const DEFAULT_CACHE_ROWS: usize = 100;
pub const MAX_RULES: usize = u64::BITS as usize;
const MAX_NAMES: usize = 16;
const MAX_NAME_BYTES: usize = 128;

/// Hardlink verification strategy for incremental watch refreshes when a platform lacks
/// O(1) `cheap_file_links` metadata (e.g., Windows NTFS/ReFS).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchAliasPolicy {
    /// Conservative default: keep zero-I/O `Quiet` hits, fall back to full `Reset` on changes.
    #[default]
    ResetOnChange,
    /// Opt-in: allow incremental unit refresh and verify `file_links` on touched dirty units.
    VerifyDirtyUnit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectCacheProbe {
    pub rules: Vec<CacheRule>,
    pub exclude_dirs: Vec<String>,
    pub max_depth: usize,
    pub max_entries: usize,
    pub timeout_ms: u64,
    /// Zero disables event-backed reuse. Snapshots for paging are separate.
    pub watch_ttl_ms: u64,
    pub snapshot_rows: usize,
    pub max_watch_dirs: usize,
    pub memory_budget_kib: usize,
    pub check_links: bool,
    pub check_active: bool,
    pub watch_alias_policy: WatchAliasPolicy,
}
impl Default for ProjectCacheProbe {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            exclude_dirs: Vec::new(),
            max_depth: 8,
            max_entries: 50_000,
            timeout_ms: 2_000,
            watch_ttl_ms: 0,
            snapshot_rows: 2048,
            max_watch_dirs: 2048,
            memory_budget_kib: 4096,
            check_links: false,
            check_active: false,
            watch_alias_policy: WatchAliasPolicy::ResetOnChange,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheRule {
    pub id: String,
    /// At least one regular marker file must be present in the project.
    pub markers: Vec<String>,
    /// A single child directory, never a glob or an absolute path.
    pub artifact_dir: String,
    /// All listed regular files must exist at the root of the artifact.
    pub evidence_files: Vec<String>,
    /// When set, score each direct child directory independently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_dir: Option<String>,
    pub idle_days: u32,
    #[serde(default)]
    pub min_bytes: u64,
    /// Require at least this many regular files, including evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_files: Option<u32>,
    /// A single larger file disqualifies the whole unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_bytes: Option<u64>,
    #[serde(default)]
    pub protect_if_present: Vec<String>,
    /// Required project files. Recently modified inputs defer the entire artifact.
    #[serde(default)]
    pub dependency_files: Vec<String>,
}

fn leaf(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME_BYTES
        && s.trim() == s
        && !s.ends_with('.')
        && !s.contains(['/', '\\', ':', '*', '?', '<', '>', '|', '"'])
        && !s.chars().any(char::is_control)
}
fn names(v: &[String], max: usize) -> bool {
    let mut seen = BTreeSet::new();
    v.len() <= max && v.iter().all(|s| leaf(s) && seen.insert(s))
}
impl ProjectCacheProbe {
    pub fn validate(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        if self.rules.is_empty()
            || self.rules.len() > MAX_RULES
            || self.max_depth > 32
            || !(1..=500_000).contains(&self.max_entries)
            || !(1..=30_000).contains(&self.timeout_ms)
            || !(1..=4096).contains(&self.snapshot_rows)
            || self.watch_ttl_ms > 30_000
            || !(1..=4096).contains(&self.max_watch_dirs)
            || !(64..=16384).contains(&self.memory_budget_kib)
            || !names(&self.exclude_dirs, 64)
        {
            return Err(MaintError::InvalidConfig(
                "project_cache_probe: invalid rules, exclusions or scan budget".into(),
            ));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if !crate::rules::is_valid_registry_id(&rule.id)
                || rule.id.trim() != rule.id
                || !ids.insert(rule.id.to_ascii_lowercase())
                || !leaf(&rule.artifact_dir)
                || !dirs.insert(rule.artifact_dir.to_ascii_lowercase())
                || self
                    .exclude_dirs
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(&rule.artifact_dir))
                || rule.markers.is_empty()
                || !names(&rule.markers, MAX_NAMES)
                || rule.evidence_files.is_empty()
                || !names(&rule.evidence_files, MAX_NAMES)
                || !names(&rule.dependency_files, MAX_NAMES)
                || !names(&rule.protect_if_present, MAX_NAMES)
                || rule
                    .min_files
                    .is_some_and(|n| n == 0 || n as usize > self.max_entries)
                || rule.max_file_bytes == Some(0)
                || !(1..=36500).contains(&rule.idle_days)
                || rule
                    .partition_dir
                    .as_ref()
                    .is_some_and(|s| s.split('/').count() > 8 || !s.split('/').all(leaf))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "project_cache_probe.rules[{index}]: invalid names, duplicate id or artifact, or invalid idle_days"
                )));
            }
        }
        Ok(())
    }
}
