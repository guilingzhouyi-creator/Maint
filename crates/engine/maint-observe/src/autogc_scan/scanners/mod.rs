mod cache_probes;
mod cargo_buckets;
mod isolated_targets;
mod kondo;
mod kondo_collect;

pub use super::dormant_scan::scan_dormant_tools;
pub use crate::clean_catalog::resolve_toolchain_store_roots_with_env;
pub use crate::json_extract::{evaluate_dev_watermark, evaluate_watched_data_drives};
pub use cache_probes::{
    collect_redundant_incremental_sessions, collect_sccache_lru_candidates,
    discover_cargo_registry_src_roots, is_bucket_locked, latest_write_age_days,
    prune_gradle_old_versions,
};
pub use cargo_buckets::{
    bucket_top_level_crates, build_live_cargo_projects_from, discover_cargo_build_buckets,
    discover_live_cargo_projects, resolve_bucket_workspace_hint,
    resolve_bucket_workspace_hint_with_crates,
};
pub use isolated_targets::{
    IsolatedCargoTargetHit, IsolatedTargetsScan, scan_isolated_cargo_targets,
};
pub use kondo::{
    discover_dev_projects_in_roots, discover_dev_projects_kondo, discover_dev_projects_kondo_in,
    discover_dev_projects_kondo_with_opts, is_kondo_skip_dir_public, is_toolchain_store_root,
};

use maint_core::config::{AutoGcCfg, Policy};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{KernelDirScanOpts, get_dir_stats_kernel};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[must_use]
pub fn sccache_cap_for_watermark(watermark: &str, cfg: &AutoGcCfg) -> f64 {
    cfg.resolved_sccache_cap_gb(watermark)
}

#[must_use]
pub fn scan_r_drive_breakdown_skip(
    dev_root: Option<&Path>,
    skip_folders: &[&str],
) -> BTreeMap<String, f64> {
    let Some(dev_root) = dev_root else {
        return BTreeMap::new();
    };
    let mut dirs: Vec<(String, PathBuf)> =
        maint_win32::filesystem_ntfs::list_top_level_entries_win32(dev_root)
            .into_iter()
            .filter(|ent| {
                if !ent.is_dir {
                    return false;
                }
                let low = ent.name.to_ascii_lowercase();
                !matches!(low.as_str(), "$recycle.bin" | "system volume information")
                    && !skip_folders
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&ent.name))
            })
            .map(|ent| {
                let p = dev_root.join(&ent.name);
                (ent.name, p)
            })
            .collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let pairs: Vec<(String, f64)> = crate::pool::run_in_default_bounded_pool(|| {
        dirs.into_par_iter()
            .filter_map(|(name, p)| {
                let st = get_dir_stats_kernel(
                    &p,
                    KernelDirScanOpts {
                        compute_physical: true,
                        probe_wof_physical: false,
                        dedup_hardlinks: true,
                        max_tracked_file_ids:
                            maint_core::config::catalog::DEFAULT_MAX_HARDLINK_TRACK_IDS,
                        max_depth: None,
                    },
                );
                let gb = round_n(st.physical_bytes as f64 / 1_073_741_824.0, 3);
                (gb >= 0.01).then_some((name, gb))
            })
            .collect()
    });
    pairs.into_iter().collect()
}

/// Single-pass multi-level adaptive hotspot probe on `dev_root` identifying bloated subdirectories.
#[must_use]
pub fn discover_dev_hotspots(
    dev_root: &Path,
    policy: &Policy,
    min_bytes: u64,
    top_k: usize,
) -> Vec<maint_win32::DirHotspotNode> {
    if !dev_root.is_dir() {
        return Vec::new();
    }
    let nodes = maint_win32::probe_dir_hotspot_tree(
        dev_root,
        maint_win32::HotspotScanOpts {
            max_hotspot_depth: policy.autogc.resolved_hotspot_drilldown_depth(),
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            ..Default::default()
        },
    );
    let mut selected = maint_win32::select_adaptive_hotspot_nodes(
        &nodes,
        min_bytes,
        top_k.saturating_mul(2).max(16),
        |n| {
            let low = n
                .rel_path
                .rsplit('\\')
                .next()
                .unwrap_or(&n.rel_path)
                .to_ascii_lowercase();
            n.depth <= 1
                || policy
                    .autogc
                    .atomic_cache_leaf_dirs
                    .iter()
                    .any(|d| d.trim().eq_ignore_ascii_case(&low))
                || policy.code_roots.iter().any(|r| {
                    Path::new(r.trim())
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(&low))
                })
        },
        |n| {
            let low = n
                .rel_path
                .rsplit('\\')
                .next()
                .unwrap_or(&n.rel_path)
                .to_ascii_lowercase();
            matches!(
                low.as_str(),
                "target"
                    | "node_modules"
                    | ".venv"
                    | "venv"
                    | ".git"
                    | "sccache"
                    | "uv-cache"
                    | "npm-cache"
                    | "pnpm-store"
                    | "gradle"
            )
        },
    );
    selected.retain(|n| !policy.is_protected_path(&n.path));
    if top_k > 0 && selected.len() > top_k {
        selected.truncate(top_k);
    }
    selected
}

#[derive(Debug, Clone, Copy)]
pub struct ProjectMarkerSpec {
    pub ecosystem: &'static str,
    pub manifest_names: &'static [&'static str],
    pub manifest_exts: &'static [&'static str],
    pub artifact_dirs: &'static [&'static str],
}

pub const PROJECT_MARKERS: &[ProjectMarkerSpec] = &[
    ProjectMarkerSpec {
        ecosystem: "rust",
        manifest_names: &["Cargo.toml"],
        manifest_exts: &[],
        artifact_dirs: &["target"],
    },
    ProjectMarkerSpec {
        ecosystem: "node",
        manifest_names: &["package.json"],
        manifest_exts: &[],
        artifact_dirs: &[
            "node_modules",
            ".next",
            "dist",
            ".nuxt",
            ".turbo",
            ".vite",
            ".parcel-cache",
            ".svelte-kit",
            ".astro",
            ".nx",
            ".angular",
            ".rspack",
        ],
    },
    ProjectMarkerSpec {
        ecosystem: "python",
        manifest_names: &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
        manifest_exts: &[],
        artifact_dirs: &[
            ".venv",
            "venv",
            ".pytest_cache",
            "__pycache__",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
            ".nox",
            "dist",
        ],
    },
    ProjectMarkerSpec {
        ecosystem: "gradle",
        manifest_names: &["build.gradle", "build.gradle.kts"],
        manifest_exts: &[],
        artifact_dirs: &["build", ".gradle"],
    },
    ProjectMarkerSpec {
        ecosystem: "go",
        manifest_names: &["go.mod"],
        manifest_exts: &[],
        artifact_dirs: &[],
    },
    ProjectMarkerSpec {
        ecosystem: "swift",
        manifest_names: &["Package.swift"],
        manifest_exts: &[],
        artifact_dirs: &[".build"],
    },
    ProjectMarkerSpec {
        ecosystem: "dotnet",
        manifest_names: &["global.json", "Directory.Build.props"],
        manifest_exts: &["csproj", "fsproj", "vbproj", "sln"],
        artifact_dirs: &["bin", "obj"],
    },
    ProjectMarkerSpec {
        ecosystem: "cmake",
        manifest_names: &["CMakeLists.txt", "CMakePresets.json"],
        manifest_exts: &[],
        artifact_dirs: &["build", "out", "cmake-build-debug", "cmake-build-release"],
    },
    ProjectMarkerSpec {
        ecosystem: "bazel",
        manifest_names: &["WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"],
        manifest_exts: &[],
        artifact_dirs: &["bazel-bin", "bazel-out", "bazel-testlogs"],
    },
    ProjectMarkerSpec {
        ecosystem: "unreal",
        manifest_names: &[],
        manifest_exts: &["uproject"],
        artifact_dirs: &["Intermediate", "Binaries", "Saved", "DerivedDataCache"],
    },
    ProjectMarkerSpec {
        ecosystem: "maven",
        manifest_names: &["pom.xml"],
        manifest_exts: &[],
        artifact_dirs: &["target"],
    },
    ProjectMarkerSpec {
        ecosystem: "zig",
        manifest_names: &["build.zig"],
        manifest_exts: &[],
        artifact_dirs: &[".zig-cache", "zig-out"],
    },
    ProjectMarkerSpec {
        ecosystem: "godot",
        manifest_names: &["project.godot"],
        manifest_exts: &[],
        artifact_dirs: &[".godot"],
    },
];

#[derive(Debug, Clone)]
pub struct DiscoveredProject {
    pub ecosystem: &'static str,
    pub pkg_name: String,
    pub root_dir: PathBuf,
    pub artifact_dirs: Vec<PathBuf>,
    pub manifest_age_days: f64,
    pub is_workspace: bool,
    pub custom_marker_idx: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct LiveCargoProject {
    pub pkg_name: String,
    pub root_dir: PathBuf,
    pub norm_root_lower: String,
    pub is_workspace: bool,
    pub member_crates: maint_core::FastHashSet<String>,
    pub member_subpaths: Vec<String>,
}
