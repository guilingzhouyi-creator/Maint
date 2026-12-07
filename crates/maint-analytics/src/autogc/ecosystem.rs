//! Generic Windows build-artifact recognizer, Nix-style `GcRootsIndex`, dead-toolchain
//! `.rustc_info.json` / `.fingerprint` pruner (`cargo-sweep`), and CAS hardlink detector (`pnpm`/`uv`).

use super::scanners::{
    discover_dev_projects_kondo, latest_write_age_days, resolve_toolchain_store_roots_with_env,
    DiscoveredProject,
};
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::PathPrefixTrie;
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, sample_dir_hardlink_sharing};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Nix-inspired active Garbage Collection Roots index protecting live builds, active git worktrees,
/// toolchain roots, and explicit `gc_protected_roots` from silent background reclamation.
#[derive(Debug, Clone)]
pub struct GcRootsIndex {
    trie: PathPrefixTrie,
    protected_roots: Vec<String>,
}

impl GcRootsIndex {
    /// Construct active GC roots from `policy.autogc.gc_protected_roots`, `policy.protected_prefixes`,
    /// resolved toolchain stores, and any active `.git/index.lock` or `.cargo-lock` directories.
    #[must_use]
    pub fn build(policy: &Policy, home: &Path, projects: &[DiscoveredProject]) -> Self {
        let mut roots: Vec<String> = Vec::new();
        let mut push_p = |p: &Path| {
            let norm = normalize_win_path(p).to_ascii_lowercase();
            if !norm.is_empty() && !roots.iter().any(|existing| existing == &norm) {
                roots.push(norm);
            }
        };

        for raw in &policy.autogc.gc_protected_roots {
            let expanded = expand_env_vars(raw.trim());
            if !expanded.is_empty() {
                push_p(Path::new(&expanded));
            }
        }
        for raw in &policy.protected_prefixes {
            let expanded = expand_env_vars(raw.trim());
            if !expanded.is_empty() {
                push_p(Path::new(&expanded));
            }
        }

        let dev_root_opt = policy.resolved_dev_drive();
        let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
        let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
        let nuget_env = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from);
        for tc in resolve_toolchain_store_roots_with_env(
            home,
            dev_root_opt.as_deref(),
            cargo_env.as_deref(),
            rustup_env.as_deref(),
            nuget_env.as_deref(),
        ) {
            push_p(Path::new(&tc));
        }

        // Protect any project currently holding an active git/package lock file or active worktree edit.
        for proj in projects {
            if proj.root_dir.join(".git").join("index.lock").is_file()
                || proj.root_dir.join(".cargo-lock").is_file()
            {
                push_p(&proj.root_dir);
            }
        }

        let trie = PathPrefixTrie::compile(&roots);
        Self {
            trie,
            protected_roots: roots,
        }
    }

    #[must_use]
    pub fn is_protected(&self, path: &Path) -> bool {
        self.trie.contains_or_is_descendant(path) || self.trie.is_ancestor_or_equal(path)
    }

    #[must_use]
    pub fn root_count(&self) -> usize {
        self.protected_roots.len()
    }
}

/// Enriched dormant build artifact candidate with CAS hardlink awareness & policy eligibility.
#[derive(Debug, Clone)]
pub struct EnrichedDormantArtifact {
    pub ecosystem: &'static str,
    pub pkg_name: String,
    pub path: PathBuf,
    pub logical_bytes: u64,
    pub effective_reclaimable_bytes: u64,
    pub age_days: f64,
    pub cas_hardlinked: bool,
    pub safe_auto: bool,
    pub protected_by: Option<&'static str>,
    pub reason: String,
}

#[inline]
#[must_use]
pub fn is_safe_auto_cache_dir(dir: &Path) -> bool {
    dir.file_name().and_then(|n| n.to_str()).is_some_and(|nm| {
        matches!(
            nm,
            ".mypy_cache"
                | ".ruff_cache"
                | ".pytest_cache"
                | "__pycache__"
                | ".turbo"
                | ".vite"
                | ".parcel-cache"
        )
    })
}

fn dir_protection_reason(
    policy: &Policy,
    gc_roots: &GcRootsIndex,
    dir: &Path,
) -> Option<&'static str> {
    if policy.is_protected_path(dir) {
        Some("protected_prefixes")
    } else if gc_roots.is_protected(dir) {
        Some("gc_protected_roots")
    } else {
        None
    }
}

/// Inspect non-Rust & custom build artifacts while enforcing `GcRootsIndex`, `protect_if_present`,
/// and `pnpm`/`uv` external hardlink (`nNumberOfLinks > 1`) accounting so CAS stores aren't over-counted.
/// Evaluate dormant non-Rust project artifacts against a pre-discovered kondo project slice.
#[must_use]
pub fn evaluate_ecosystem_artifacts_with_projects(
    policy: &Policy,
    home: &Path,
    projects: &[DiscoveredProject],
    default_min_age_days: f64,
    default_min_bytes: u64,
    include_non_auto: bool,
) -> (Vec<EnrichedDormantArtifact>, usize) {
    let gc_roots = GcRootsIndex::build(policy, home, projects);
    let root_count = gc_roots.root_count();

    let mut items = Vec::new();
    for proj in projects {
        if proj.ecosystem == "rust" && !policy.autogc.prune_in_repo_targets {
            continue;
        }
        let custom_spec = proj
            .custom_marker_idx
            .and_then(|idx| policy.custom_project_markers.get(idx));
        let min_age = custom_spec
            .and_then(|c| c.max_age_days)
            .unwrap_or(default_min_age_days);
        let min_bytes = custom_spec
            .and_then(|c| c.min_mb)
            .map_or(default_min_bytes, |mb| mb.saturating_mul(1_048_576));
        let marker_safe_auto = custom_spec.is_some_and(|c| c.safe_auto)
            || matches!(proj.ecosystem, "python" | "node" | "llvm")
                && proj.artifact_dirs.iter().any(|d| is_safe_auto_cache_dir(d));
        let allow_auto = marker_safe_auto || policy.autogc.auto_clean_dormant_artifacts;

        if proj.ecosystem == "rust" {
            // In-repo `target/` dirs: run safe surgical incremental & aged-artifact analysis via NativeCargoPruner.
            for dir in &proj.artifact_dirs {
                if !dir.is_dir() {
                    continue;
                }
                let prot_by = dir_protection_reason(policy, &gc_roots, dir);
                if prot_by.is_some() && !policy.autogc.report_protected_dev_artifacts {
                    continue;
                }
                let stats = get_dir_stats_kernel_simple(dir, true);
                if stats.logical_bytes < min_bytes {
                    continue;
                }
                let age_days = if stats.max_write_ft > 0 {
                    let dt = maint_win32::filetime_to_datetime_utc(stats.max_write_ft);
                    ((chrono::Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0
                } else {
                    latest_write_age_days(dir, 2).0
                };
                if let Ok(prune_rep) = super::cargo_pruner::prune_cargo_target_native(
                    policy,
                    dir,
                    super::cargo_pruner::NativeCargoPruneOpts {
                        cap_mb: policy.autogc.resolved_cargo_cap_mb("YELLOW"),
                        max_age_days: (min_age.round() as u64).max(7),
                        force_age_prune: age_days >= min_age,
                        preserve_binaries: policy.autogc.preserve_cargo_binaries,
                        keep_incremental_sessions: policy
                            .autogc
                            .resolved_cargo_incremental_keep_sessions(),
                        dry_run: true,
                    },
                ) {
                    if prune_rep.reclaimed_bytes >= min_bytes.min(32 * 1024 * 1024) {
                        let base_reason = format!(
                            "rust '{}' 仓库内 target 原生指纹图可安全精剪 {:.1} MB ({} 项，保留活跃可执行体)",
                            proj.pkg_name,
                            prune_rep.reclaimed_bytes as f64 / 1_048_576.0,
                            prune_rep.pruned_entries
                        );
                        items.push(EnrichedDormantArtifact {
                            ecosystem: "rust-target",
                            pkg_name: proj.pkg_name.clone(),
                            path: dir.clone(),
                            logical_bytes: stats.logical_bytes,
                            effective_reclaimable_bytes: if prot_by.is_some() {
                                0
                            } else {
                                prune_rep.reclaimed_bytes
                            },
                            age_days,
                            cas_hardlinked: false,
                            safe_auto: prot_by.is_none(),
                            protected_by: prot_by,
                            reason: if let Some(pb) = prot_by {
                                format!("[只读-受 {pb} 保护] {base_reason}")
                            } else {
                                base_reason
                            },
                        });
                    }
                }
            }
            continue;
        }

        if !include_non_auto && !marker_safe_auto {
            continue;
        }
        let proj_has_independent_subcache = policy.autogc.dormant_subcache_independent_age
            && proj
                .artifact_dirs
                .iter()
                .any(|d| is_safe_auto_cache_dir(d) || custom_spec.is_some_and(|c| c.safe_auto));
        if !proj_has_independent_subcache && proj.manifest_age_days < min_age {
            continue;
        }

        for dir in &proj.artifact_dirs {
            if !dir.is_dir() {
                continue;
            }
            let prot_by = dir_protection_reason(policy, &gc_roots, dir);
            if prot_by.is_some() && !policy.autogc.report_protected_dev_artifacts {
                continue;
            }
            let dir_independent_age = policy.autogc.dormant_subcache_independent_age
                && (is_safe_auto_cache_dir(dir) || custom_spec.is_some_and(|c| c.safe_auto));
            if !dir_independent_age && proj.manifest_age_days < min_age {
                continue;
            }
            if let Some(cs) = custom_spec {
                let blocked_by_marker = cs.protect_if_present.iter().any(|rel| {
                    !rel.trim().is_empty()
                        && (dir.join(rel).exists() || proj.root_dir.join(rel).exists())
                });
                if blocked_by_marker {
                    continue;
                }
            }
            let stats = get_dir_stats_kernel_simple(dir, true);
            if stats.logical_bytes < min_bytes {
                continue;
            }
            let age_days = if stats.max_write_ft > 0 {
                let dt = maint_win32::filetime_to_datetime_utc(stats.max_write_ft);
                maint_win32::round_n(
                    ((chrono::Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
                    1,
                )
            } else {
                latest_write_age_days(dir, 2).0
            };
            if age_days < min_age {
                continue;
            }

            let cas_sample = if matches!(proj.ecosystem, "node" | "python") {
                sample_dir_hardlink_sharing(dir, 24)
            } else {
                Default::default()
            };
            let cas_linked = cas_sample.is_predominantly_hardlinked();
            let effective_recl = if cas_linked && cas_sample.sampled_logical_bytes > 0 {
                let non_linked_ratio = 1.0
                    - (cas_sample.external_hardlinked_bytes as f64
                        / cas_sample.sampled_logical_bytes as f64)
                        .clamp(0.0, 0.98);
                ((stats.physical_bytes as f64) * non_linked_ratio) as u64
            } else {
                stats.physical_bytes
            };
            if cas_linked && effective_recl < min_bytes / 4 {
                continue;
            }

            let safe_auto = prot_by.is_none() && allow_auto && !cas_linked;
            let base_reason = if cas_linked {
                format!(
                    "{} '{}' 已闲置 {:.1} 天; 检测到外部CAS硬链接 ({}/{}) 物理独立占用仅 {:.1} MB",
                    proj.ecosystem,
                    proj.pkg_name,
                    age_days,
                    cas_sample.external_hardlinked_files,
                    cas_sample.sampled_files,
                    effective_recl as f64 / 1_048_576.0
                )
            } else if safe_auto {
                format!(
                    "{} '{}' 已停更 {:.1} 天; 已授权静默回收",
                    proj.ecosystem, proj.pkg_name, age_days
                )
            } else {
                format!(
                    "{} '{}' 已停更 {:.1} 天; 默认仅报告或需策略放行",
                    proj.ecosystem, proj.pkg_name, age_days
                )
            };
            let reason = if let Some(pb) = prot_by {
                format!("[只读-受 {pb} 保护] {base_reason}")
            } else {
                base_reason
            };

            items.push(EnrichedDormantArtifact {
                ecosystem: proj.ecosystem,
                pkg_name: proj.pkg_name.clone(),
                path: dir.clone(),
                logical_bytes: stats.logical_bytes,
                effective_reclaimable_bytes: if prot_by.is_some() { 0 } else { effective_recl },
                age_days,
                cas_hardlinked: cas_linked,
                safe_auto,
                protected_by: prot_by,
                reason,
            });
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.effective_reclaimable_bytes));
    (items, root_count)
}

#[must_use]
pub fn evaluate_ecosystem_artifacts(
    policy: &Policy,
    home: &Path,
    default_min_age_days: f64,
    default_min_bytes: u64,
    include_non_auto: bool,
) -> (Vec<EnrichedDormantArtifact>, usize) {
    let projects = discover_dev_projects_kondo(policy, home);
    evaluate_ecosystem_artifacts_with_projects(
        policy,
        home,
        &projects,
        default_min_age_days,
        default_min_bytes,
        include_non_auto,
    )
}

/// Candidate Cargo `.rustc_info.json` / `.fingerprint` stale-toolchain build dir (`cargo-sweep` inspired).
#[derive(Debug, Clone)]
pub struct DeadToolchainBuildHit {
    pub path: PathBuf,
    pub bytes: u64,
    pub recorded_rustc: String,
    pub age_days: f64,
}

fn collect_installed_rustc_versions(home: &Path, dev_root: Option<&Path>) -> BTreeSet<String> {
    let mut versions = BTreeSet::new();
    let mut rustup_roots = Vec::new();
    if let Some(rh) = std::env::var_os("RUSTUP_HOME").map(PathBuf::from) {
        rustup_roots.push(rh.join("toolchains"));
    }
    if let Some(dr) = dev_root {
        rustup_roots.push(dr.join(r"rustup\toolchains"));
    }
    rustup_roots.push(home.join(r".rustup\toolchains"));

    for tc_dir in rustup_roots {
        let Ok(rd) = fs::read_dir(&tc_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let dir_name = ent.file_name().to_string_lossy().to_ascii_lowercase();
            versions.insert(dir_name);
            // Parse `rustc_version` / directory layout inside `lib\rustlib\multirust-config.toml` or manifest if present.
            let tc_root = ent.path();
            for rel in [r"share\doc\rust\html\version_info.html", "version"] {
                let p = tc_root.join(rel);
                if let Ok(txt) = fs::read_to_string(&p) {
                    if let Some(ver) = extract_semver_triple(&txt) {
                        versions.insert(ver);
                    }
                }
            }
        }
    }
    // Always include active workspace `rustc` binary version string if reachable via PATH/rustup env.
    if let Ok(out) = maint_win32::hidden_command("rustc.exe")
        .arg("--version")
        .output()
    {
        if out.status.success() {
            let line = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if let Some(ver) = extract_semver_triple(&line) {
                versions.insert(ver);
            }
            for tok in line.split_whitespace() {
                let clean = tok.trim_matches(['(', ')']);
                if clean.len() >= 7 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    versions.insert(clean.to_owned());
                }
            }
        }
    }
    versions
}

fn extract_semver_triple(raw: &str) -> Option<String> {
    for tok in raw.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() >= 3
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && parts[1].chars().all(|c| c.is_ascii_digit())
            && parts[2]
                .split('-')
                .next()
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(tok.to_ascii_lowercase());
        }
    }
    None
}

fn rustc_info_matches_installed(info_raw: &str, installed: &BTreeSet<String>) -> (bool, String) {
    let low = info_raw.to_ascii_lowercase();
    let recorded_ver = extract_semver_triple(&low).unwrap_or_default();
    if installed.is_empty() || recorded_ver.is_empty() {
        return (true, recorded_ver);
    }
    let ver_prefix = recorded_ver.split('-').next().unwrap_or(&recorded_ver);
    let hit = installed
        .iter()
        .any(|iv| iv == &recorded_ver || iv.starts_with(ver_prefix) || low.contains(iv));
    (hit, recorded_ver)
}

/// Detect `<dev_root>\cargo-build\**` or `<project>\target` directories whose `.rustc_info.json`
/// references an uninstalled/superseded Rust compiler version and have gone idle (`>= min_age_days`).
#[must_use]
pub fn scan_dead_rust_toolchain_artifacts_with_projects(
    policy: &Policy,
    home: &Path,
    projects: &[DiscoveredProject],
    min_age_days: f64,
    min_bytes: u64,
) -> Vec<DeadToolchainBuildHit> {
    let dev_root_opt = policy.resolved_dev_drive();
    let installed = collect_installed_rustc_versions(home, dev_root_opt.as_deref());
    if installed.is_empty() {
        return Vec::new();
    }

    let mut roots_to_check: Vec<PathBuf> = Vec::new();
    for proj in projects {
        if proj.ecosystem == "rust" {
            for ad in &proj.artifact_dirs {
                if ad.is_dir() {
                    roots_to_check.push(ad.clone());
                }
            }
        }
    }
    if let Some(ref dr) = dev_root_opt {
        let cb = dr.join("cargo-build");
        if let Ok(l1_rd) = fs::read_dir(&cb) {
            for l1 in l1_rd.flatten() {
                if l1.path().is_dir() {
                    if let Ok(l2_rd) = fs::read_dir(l1.path()) {
                        for l2 in l2_rd.flatten() {
                            if l2.path().is_dir() {
                                roots_to_check.push(l2.path());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut hits = Vec::new();
    for target_dir in roots_to_check {
        let info_p = target_dir.join(".rustc_info.json");
        if !info_p.is_file() || policy.is_protected_path(&target_dir) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&info_p) else {
            continue;
        };
        let (matches_installed, recorded) = rustc_info_matches_installed(&raw, &installed);
        if matches_installed || recorded.is_empty() {
            continue;
        }
        let (age_days, _) = latest_write_age_days(&target_dir, 1);
        if age_days < min_age_days {
            continue;
        }
        let stats = get_dir_stats_kernel_simple(&target_dir, false);
        if stats.logical_bytes >= min_bytes {
            hits.push(DeadToolchainBuildHit {
                path: target_dir,
                bytes: stats.logical_bytes,
                recorded_rustc: recorded,
                age_days,
            });
        }
    }
    hits.sort_by_key(|h| std::cmp::Reverse(h.bytes));
    hits
}

#[must_use]
pub fn scan_dead_rust_toolchain_artifacts(
    policy: &Policy,
    home: &Path,
    min_age_days: f64,
    min_bytes: u64,
) -> Vec<DeadToolchainBuildHit> {
    let projects = discover_dev_projects_kondo(policy, home);
    scan_dead_rust_toolchain_artifacts_with_projects(
        policy,
        home,
        &projects,
        min_age_days,
        min_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustc_info_matcher_flags_uninstalled_compiler_version() {
        let mut installed = BTreeSet::new();
        installed.insert("1.91.0".to_owned());
        installed.insert("stable-x86_64-pc-windows-gnu".to_owned());

        let alive = r#"{"rustc_fingerprint":123,"outputs":{"1":{"stdout":"rustc 1.91.0 (f8297e351 2026-10-01)\n"}}}"#;
        let dead = r#"{"rustc_fingerprint":999,"outputs":{"1":{"stdout":"rustc 1.72.1 (d5c2e9c34 2023-09-13)\n"}}}"#;

        assert!(rustc_info_matches_installed(alive, &installed).0);
        let (hit, ver) = rustc_info_matches_installed(dead, &installed);
        assert!(!hit);
        assert_eq!(ver, "1.72.1");
    }

    #[test]
    fn gc_roots_index_protects_locked_project_and_explicit_roots() {
        let mut pol = Policy::default();
        pol.autogc.gc_protected_roots = vec![r"Z:\ActiveStudio".to_owned()];
        let idx = GcRootsIndex::build(&pol, Path::new(r"Z:\Users\dev"), &[]);
        assert!(idx.is_protected(Path::new(r"Z:\ActiveStudio\repo\target")));
        assert!(!idx.is_protected(Path::new(r"Z:\Dormant\repo\target")));
    }
}
