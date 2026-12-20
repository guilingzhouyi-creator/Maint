use super::env_planner::HostPathEnv;
use super::types::{PathOriginSpec, SemanticAnchor};
use std::path::{Path, PathBuf};

fn join_rel_segments(base: &Path, rel: &str) -> PathBuf {
    rel.split(['/', '\\'])
        .filter(|seg| !seg.trim().is_empty())
        .fold(base.to_path_buf(), |acc, seg| acc.join(seg.trim()))
}

/// Resolve a [`PathOriginSpec`] purely against an injected [`HostPathEnv`].
#[must_use]
pub fn resolve_origin_path(spec: &PathOriginSpec, env: &HostPathEnv) -> Option<PathBuf> {
    match spec {
        PathOriginSpec::Anchor { anchor, rel } => {
            env.anchor(*anchor).map(|base| join_rel_segments(base, rel))
        }
        PathOriginSpec::ToolCache { key, fallback, sub } => {
            if let Some(hit) = env
                .tool_cache_paths
                .get(key)
                .filter(|s| !s.trim().is_empty())
            {
                let base = PathBuf::from(hit.trim());
                return Some(if sub.trim().is_empty() {
                    base
                } else {
                    join_rel_segments(&base, sub)
                });
            }
            fallback
                .as_deref()
                .and_then(|fb| resolve_origin_path(fb, env))
                .map(|b| {
                    if sub.trim().is_empty() {
                        b
                    } else {
                        join_rel_segments(&b, sub)
                    }
                })
        }
        PathOriginSpec::EnvVar { key, sub, fallback } => {
            let found = env.env_vars.iter().find_map(|(k, v)| {
                (k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
                    .then(|| PathBuf::from(v.trim()))
            });
            if let Some(base) = found {
                return Some(if sub.trim().is_empty() {
                    base
                } else {
                    join_rel_segments(&base, sub)
                });
            }
            fallback
                .as_deref()
                .and_then(|fb| resolve_origin_path(fb, env))
                .map(|b| {
                    if sub.trim().is_empty() {
                        b
                    } else {
                        join_rel_segments(&b, sub)
                    }
                })
        }
        PathOriginSpec::LogicalUri { uri } => {
            let trimmed = uri.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(rest) = trimmed.strip_prefix("anchor://") {
                let (seg, rel) = rest.split_once('/').unwrap_or((rest, ""));
                let anchor = SemanticAnchor::from_uri_segment(seg)?;
                return env.anchor(anchor).map(|base| join_rel_segments(base, rel));
            }
            if trimmed.contains("://") {
                return Some(PathBuf::from(trimmed));
            }
            None
        }
        PathOriginSpec::Absolute { path } => {
            let t = path.trim();
            (!t.is_empty()).then(|| PathBuf::from(t))
        }
    }
}

pub(super) fn resolve_origin_for_validation(
    spec: &PathOriginSpec,
    env: Option<&HostPathEnv>,
) -> Option<PathBuf> {
    if let Some(env_ref) = env {
        return resolve_origin_path(spec, env_ref);
    }
    let fallback_env = HostPathEnv::from_platform_ports(None);
    match spec {
        PathOriginSpec::Absolute { path } => {
            let t = path.trim();
            (!t.is_empty()).then(|| PathBuf::from(crate::config::expand_env_vars(t)))
        }
        PathOriginSpec::EnvVar { key, sub, fallback } => {
            let from_env = std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let base = from_env.or_else(|| {
                fallback
                    .as_deref()
                    .and_then(|fb| resolve_origin_for_validation(fb, None))
            })?;
            Some(if sub.trim().is_empty() {
                base
            } else {
                join_rel_segments(&base, sub)
            })
        }
        _ => resolve_origin_path(spec, &fallback_env),
    }
}

pub(super) fn origin_has_parent_dir(spec: &PathOriginSpec) -> bool {
    let check_str = |s: &str| {
        s.split(['/', '\\']).any(|seg| seg.trim() == "..")
            || Path::new(s)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    };
    match spec {
        PathOriginSpec::Anchor { rel, .. } => check_str(rel),
        PathOriginSpec::ToolCache { fallback, sub, .. }
        | PathOriginSpec::EnvVar { fallback, sub, .. } => {
            check_str(sub) || fallback.as_deref().is_some_and(origin_has_parent_dir)
        }
        PathOriginSpec::LogicalUri { uri } => check_str(uri),
        PathOriginSpec::Absolute { path } => {
            check_str(path) || check_str(&crate::config::expand_env_vars(path))
        }
    }
}

/// One deduplicated walk root produced by [`AnchorGroupedWalkPlanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWalkRoot {
    pub anchor: Option<SemanticAnchor>,
    pub root_path: PathBuf,
    pub rule_indices: Vec<usize>,
}

/// Single-pass Prefix Containment Forest & ART-inspired branch-and-bound directory walk planner.
///
/// Groups rules by [`SemanticAnchor`] and folds overlapping paths so nested rule targets share
/// one filesystem traversal instead of repeating directory walks, while exposing O(L)
/// [`Self::should_descend`] pruning via [`maint_primitives::CompactUriRadixTrie`].
#[derive(Debug, Clone)]
pub struct AnchorGroupedWalkPlanner {
    style: maint_primitives::PathStyle,
    roots: Vec<PlannedWalkRoot>,
    root_trie: maint_primitives::CompactUriRadixTrie<usize>,
    target_trie: maint_primitives::CompactUriRadixTrie<()>,
    total_resolved_rules: usize,
}

impl AnchorGroupedWalkPlanner {
    fn normalize_key(path: &Path, style: maint_primitives::PathStyle) -> String {
        let raw = path.to_string_lossy();
        let trimmed = raw.trim();
        let replaced = if style.sep == '\\' {
            trimmed.replace('/', "\\")
        } else {
            trimmed.replace('\\', "/")
        };
        let stripped = if style.sep == '\\' {
            replaced.strip_prefix(r"\\?\").unwrap_or(&replaced)
        } else {
            &replaced
        };
        let norm = if stripped.len() > 1 {
            stripped.trim_end_matches(style.sep)
        } else {
            stripped
        };
        if style.case_sensitive {
            norm.to_owned()
        } else {
            norm.to_ascii_lowercase()
        }
    }

    fn extract_anchor(spec: &PathOriginSpec) -> Option<SemanticAnchor> {
        match spec {
            PathOriginSpec::Anchor { anchor, .. } => Some(*anchor),
            PathOriginSpec::LogicalUri { uri } => {
                uri.trim().strip_prefix("anchor://").and_then(|rest| {
                    SemanticAnchor::from_uri_segment(rest.split('/').next().unwrap_or(""))
                })
            }
            PathOriginSpec::ToolCache { fallback, .. }
            | PathOriginSpec::EnvVar { fallback, .. } => {
                fallback.as_deref().and_then(Self::extract_anchor)
            }
            PathOriginSpec::Absolute { .. } => None,
        }
    }

    /// Compile a slice of `(rule_index, &PathOriginSpec)` entries into a deduplicated walk plan.
    #[must_use]
    pub fn compile(specs: &[(usize, &PathOriginSpec)], env: &HostPathEnv) -> Self {
        Self::compile_with_style(specs, env, crate::pal::platform_ports().identity.path_style)
    }

    /// Compile a walk plan using an explicit [`maint_primitives::PathStyle`] (deterministic in tests).
    #[must_use]
    pub fn compile_with_style(
        specs: &[(usize, &PathOriginSpec)],
        env: &HostPathEnv,
        style: maint_primitives::PathStyle,
    ) -> Self {
        let mut resolved: Vec<(usize, Option<SemanticAnchor>, PathBuf, String)> =
            Vec::with_capacity(specs.len());
        for &(rule_idx, spec) in specs {
            if let Some(path) = resolve_origin_path(spec, env) {
                let key = Self::normalize_key(&path, style);
                if !key.is_empty() {
                    resolved.push((rule_idx, Self::extract_anchor(spec), path, key));
                }
            }
        }
        let total_resolved_rules = resolved.len();
        // Sort shortest-first so ancestor roots are inserted into the containment forest before descendants.
        resolved.sort_by(|a, b| {
            a.3.len()
                .cmp(&b.3.len())
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut roots: Vec<PlannedWalkRoot> = Vec::new();
        let mut root_keys: Vec<(String, usize)> = Vec::new();
        let mut target_builder = maint_primitives::CompactUriRadixBuilder::new(style);

        for (rule_idx, anchor, path, key) in resolved {
            target_builder.insert(&key, ());
            // Check if any already-selected shorter root covers `key` at a segment boundary.
            let mut covered_by: Option<usize> = None;
            for (rk, r_slot) in &root_keys {
                if rk == &key {
                    covered_by = Some(*r_slot);
                    break;
                }
                if key.len() > rk.len()
                    && key.starts_with(rk.as_str())
                    && (rk.ends_with(style.sep)
                        || key.as_bytes().get(rk.len()) == Some(&(style.sep as u8)))
                {
                    covered_by = Some(*r_slot);
                    break;
                }
            }
            if let Some(slot) = covered_by {
                if !roots[slot].rule_indices.contains(&rule_idx) {
                    roots[slot].rule_indices.push(rule_idx);
                }
            } else {
                let slot = roots.len();
                roots.push(PlannedWalkRoot {
                    anchor,
                    root_path: path,
                    rule_indices: vec![rule_idx],
                });
                root_keys.push((key, slot));
            }
        }

        let mut root_builder = maint_primitives::CompactUriRadixBuilder::new(style);
        for (rk, slot) in root_keys {
            root_builder.insert(&rk, slot);
        }

        Self {
            style,
            roots,
            root_trie: root_builder.build(),
            target_trie: target_builder.build(),
            total_resolved_rules,
        }
    }

    #[must_use]
    pub fn roots(&self) -> &[PlannedWalkRoot] {
        &self.roots
    }

    #[must_use]
    pub fn deduped_walk_count(&self) -> usize {
        self.roots.len()
    }

    #[must_use]
    pub fn total_resolved_rules(&self) -> usize {
        self.total_resolved_rules
    }

    /// Return the owning [`PlannedWalkRoot`] index if `path` falls under a planned root (`O(L)`).
    #[must_use]
    pub fn matching_root_index(&self, path: &Path) -> Option<usize> {
        let key = Self::normalize_key(path, self.style);
        self.root_trie
            .longest_prefix_match(&key, self.style)
            .copied()
    }

    /// O(L) branch-and-bound pruning test: `true` iff `dir` is either an ancestor of a target rule
    /// or inside a planned rule target subtree.
    #[must_use]
    pub fn should_descend(&self, dir: &Path) -> bool {
        let key = Self::normalize_key(dir, self.style);
        self.target_trie
            .longest_prefix_match(&key, self.style)
            .is_some()
            || self.target_trie.subtree_may_contain_match(&key, self.style)
    }
}
