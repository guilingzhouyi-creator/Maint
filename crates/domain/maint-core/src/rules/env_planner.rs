use super::types::{
    HostAnchorTable, PathOriginSpec, RuleMatcherSpec, SemanticAnchor, ZONE_CACHES_BLINDSPOT,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Unified declarative probe + safe remediation rule specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RegisteredRuleSpec {
    pub id: String,
    #[serde(rename = "zoneId")]
    pub zone_id: String,
    pub name: String,
    pub origin: Option<PathOriginSpec>,
    pub matcher: RuleMatcherSpec,
    pub approval: String,
    #[serde(rename = "actionTier")]
    pub action_tier: String,
    pub elevate: bool,
    pub cleanable: bool,
    #[serde(rename = "usePhys")]
    pub use_phys: bool,
    #[serde(rename = "minReportBytes")]
    pub min_report_bytes: u64,
    #[serde(rename = "triggerGb")]
    pub trigger_gb: Option<f64>,
    #[serde(rename = "lockProcs")]
    pub lock_procs: Vec<String>,
    #[serde(rename = "requiresCapabilities")]
    pub requires_capabilities: Vec<String>,
    /// Optional existence prerequisites (`winapp2`-style `DetectFile`): rule stays dormant unless any anchor exists.
    #[serde(rename = "detectPaths", default)]
    pub detect_paths: Vec<PathOriginSpec>,
    /// Optional Windows services checked/coordinated safely around elevated cleanup (e.g., `wuauserv`, `DoSvc`).
    #[serde(rename = "serviceDeps", default)]
    pub service_deps: Vec<String>,
    pub note: String,
    pub enabled: bool,
}

impl Default for RegisteredRuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: String::new(),
            origin: None,
            matcher: RuleMatcherSpec::DirSize,
            approval: maint_primitives::ApprovalMode::PolicyRule
                .as_str()
                .to_owned(),
            action_tier: crate::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
            elevate: false,
            cleanable: false,
            use_phys: false,
            min_report_bytes: 1_048_576,
            trigger_gb: None,
            lock_procs: Vec::new(),
            requires_capabilities: Vec::new(),
            detect_paths: Vec::new(),
            service_deps: Vec::new(),
            note: String::new(),
            enabled: true,
        }
    }
}

/// Injected host directory roots and discovered toolchain cache paths for pure origin resolution.
#[derive(Debug, Clone, Default)]
pub struct HostPathEnv {
    pub anchors: HostAnchorTable,
    pub env_vars: BTreeMap<String, String>,
    pub tool_cache_paths: BTreeMap<String, String>,
}

impl HostPathEnv {
    /// Build a [`HostPathEnv`] from the active platform's [`crate::pal::HostPathsPort`] anchor table.
    #[must_use]
    pub fn from_platform_ports(dev_workspace: Option<PathBuf>) -> Self {
        let mut anchors = crate::pal::platform_ports()
            .host_paths
            .resolve_anchor_table();
        if let Some(dev) = dev_workspace
            && !dev.as_os_str().is_empty()
        {
            anchors.set(SemanticAnchor::DevWorkspace, dev);
        }
        let mut env = Self {
            anchors,
            env_vars: BTreeMap::new(),
            tool_cache_paths: BTreeMap::new(),
        };
        env.populate_tool_cache_from_env();
        env
    }

    #[inline]
    #[must_use]
    pub fn anchor(&self, anchor: SemanticAnchor) -> Option<&Path> {
        self.anchors.get(anchor)
    }

    #[inline]
    pub fn set_anchor(&mut self, anchor: SemanticAnchor, path: impl Into<PathBuf>) {
        self.anchors.set(anchor, path);
    }

    #[inline]
    #[must_use]
    pub fn home(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::UserHome)
    }

    #[inline]
    #[must_use]
    pub fn user_config(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::UserConfig)
    }

    #[inline]
    #[must_use]
    pub fn user_data(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::UserData)
    }

    #[inline]
    #[must_use]
    pub fn user_cache(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::UserCache)
    }

    #[inline]
    #[must_use]
    pub fn system_root(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::SystemRoot)
    }

    #[inline]
    #[must_use]
    pub fn system_data(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::SystemData)
    }

    #[inline]
    #[must_use]
    pub fn system_temp(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::SystemTemp)
    }

    #[inline]
    #[must_use]
    pub fn dev_workspace(&self) -> Option<&Path> {
        self.anchor(SemanticAnchor::DevWorkspace)
    }

    /// Derive the volume/root prefix (`"C:"` on drive-letter systems, `"/"` on POSIX) from `SystemRoot` or PAL.
    #[must_use]
    pub fn system_drive_prefix(&self) -> String {
        if let Some(sr) = self.system_root() {
            let s = sr.to_string_lossy();
            let b = s.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                return s[..2].to_ascii_uppercase();
            }
            if s.starts_with('/') {
                return "/".to_owned();
            }
        }
        crate::pal::platform_ports()
            .host_paths
            .default_system_root()
    }

    /// Populate `env_vars` and `tool_cache_paths` from canonical [`crate::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS`].
    pub fn populate_tool_cache_from_env(&mut self) {
        for spec in crate::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS {
            if let Ok(val) = std::env::var(spec.env_var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    self.env_vars
                        .insert(spec.env_var.to_owned(), trimmed.to_owned());
                    self.tool_cache_paths
                        .insert(spec.cache_key.to_owned(), trimmed.to_owned());
                }
            }
        }
    }
}

/// Reusable single-pass SIMD/DFA case-insensitive ASCII multi-pattern matcher backed by `aho-corasick`.
pub struct AcPatternMatcher<T: Copy> {
    ac: aho_corasick::AhoCorasick,
    tags: Vec<T>,
}

impl<T: Copy> AcPatternMatcher<T> {
    fn build_with<'a>(
        items: impl IntoIterator<Item = (&'a str, T)>,
        ascii_ci: bool,
    ) -> Option<Self> {
        let mut patterns = Vec::new();
        let mut tags = Vec::new();
        for (pat, tag) in items {
            if !pat.is_empty() {
                patterns.push(pat);
                tags.push(tag);
            }
        }
        let ac = aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(ascii_ci)
            .build(patterns)
            .ok()?;
        Some(Self { ac, tags })
    }

    /// Build a case-sensitive exact automaton pairing each needle with its metadata tag.
    pub fn build_exact<'a>(items: impl IntoIterator<Item = (&'a str, T)>) -> Option<Self> {
        Self::build_with(items, false)
    }

    /// Build an ASCII case-insensitive automaton pairing each needle with its metadata tag.
    pub fn build_ascii_ci<'a>(items: impl IntoIterator<Item = (&'a str, T)>) -> Option<Self> {
        Self::build_with(items, true)
    }

    /// Return `true` when any compiled pattern matches inside `haystack`.
    #[inline]
    #[must_use]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.ac.is_match(haystack)
    }

    /// Find the first matching pattern starting from `offset` in `haystack`, returning `(abs_start, abs_end, tag)`.
    #[inline]
    #[must_use]
    pub fn find_first_from(&self, haystack: &[u8], offset: usize) -> Option<(usize, usize, T)> {
        let sub = haystack.get(offset..)?;
        let mat = self.ac.find(sub)?;
        let tag = *self.tags.get(mat.pattern().as_usize())?;
        Some((offset + mat.start(), offset + mat.end(), tag))
    }

    /// Iterate all non-overlapping matches `(start, end, tag)` across `haystack` in a single SIMD/DFA scan.
    #[inline]
    pub fn find_iter_tags<'a>(
        &'a self,
        haystack: &'a [u8],
    ) -> impl Iterator<Item = (usize, usize, T)> + 'a {
        self.ac.find_iter(haystack).filter_map(|mat| {
            self.tags
                .get(mat.pattern().as_usize())
                .map(|&tag| (mat.start(), mat.end(), tag))
        })
    }
    /// Fold all overlapping pattern tags matched in a single zero-allocation scan over `haystack`.
    #[inline]
    pub fn fold_overlapping<A>(
        &self,
        haystack: &[u8],
        mut init: A,
        mut f: impl FnMut(A, T) -> A,
    ) -> A {
        for mat in self.ac.find_overlapping_iter(haystack) {
            if let Some(&tag) = self.tags.get(mat.pattern().as_usize()) {
                init = f(init, tag);
            }
        }
        init
    }
}
