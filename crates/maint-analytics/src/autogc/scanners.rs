use crate::clean_catalog::resolve_toolchain_store_dirs_with_env;
pub(crate) use crate::clean_catalog::resolve_toolchain_store_roots_with_env;
use chrono::{DateTime, Duration, Utc};
use maint_core::config::{expand_env_vars, AutoGcCfg, Policy};
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    filetime_to_datetime_utc, get_dir_stats_kernel, get_dir_stats_kernel_simple, is_file_locked,
    list_top_level_entries_win32, walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts,
    KernelEntryRef,
};
use maint_win32::memory_pdh::round_n;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Evaluate Dev Drive watermark level against configured `gb` or volume-`pct` thresholds.
#[must_use]
pub fn evaluate_dev_watermark(
    dev_free_gb: Option<f64>,
    dev_size_gb: Option<f64>,
    cfg: &AutoGcCfg,
) -> &'static str {
    let Some(free_gb) = dev_free_gb else {
        return "GREEN";
    };
    if cfg.normalized_watermark_mode() == "pct" {
        if let Some(size_gb) = dev_size_gb.filter(|&s| s > 0.0) {
            let free_pct = (free_gb / size_gb) * 100.0;
            let red_pct = cfg.resolved_watermark_red_pct();
            let yellow_pct = cfg.resolved_watermark_yellow_pct().max(red_pct);
            return if free_pct < red_pct {
                "RED"
            } else if free_pct < yellow_pct {
                "YELLOW"
            } else {
                "GREEN"
            };
        }
    }
    let red = cfg.resolved_watermark_red_gb();
    let yellow = cfg.resolved_watermark_yellow_gb().max(red);
    if free_gb < red {
        "RED"
    } else if free_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    }
}

/// Evaluate watched non-system data drives (`watched_data_drives`, e.g. `D:`) returning `(min_free_gb, watermark)`.
#[must_use]
pub fn evaluate_watched_data_drives(
    vols: &[maint_win32::filesystem_ntfs::VolumeSpaceInfo],
    cfg: &AutoGcCfg,
) -> (Option<f64>, &'static str) {
    let drives = cfg.resolved_watched_data_drives();
    if drives.is_empty() {
        return (None, "GREEN");
    }
    let mut min_free: Option<f64> = None;
    for drv in drives {
        let free_opt = vols
            .iter()
            .find(|v| {
                v.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&drv)
            })
            .map(|v| v.free_gb)
            .or_else(|| maint_win32::filesystem_ntfs::query_drive_free_gb(&drv));
        if let Some(fg) = free_opt {
            min_free = Some(min_free.map_or(fg, |cur| cur.min(fg)));
        }
    }
    let Some(min_gb) = min_free else {
        return (None, "GREEN");
    };
    let red = cfg.resolved_data_drive_red_gb();
    let yellow = cfg.resolved_data_drive_yellow_gb().max(red);
    let wm = if min_gb < red {
        "RED"
    } else if min_gb < yellow {
        "YELLOW"
    } else {
        "GREEN"
    };
    (Some(round_n(min_gb, 2)), wm)
}

pub(super) fn sccache_cap_for_watermark(watermark: &str, cfg: &AutoGcCfg) -> f64 {
    cfg.resolved_sccache_cap_gb(watermark)
}

pub(super) fn append_gc_log(log_path: &Path, line: &str) {
    maint_core::logging::append_rotating_component_lines_locked(
        log_path,
        "autogc",
        "INFO",
        std::iter::once(line),
        1_048_576,
        5,
        &maint_win32::sync::Win32LockPort,
    );
}

pub(super) fn scan_r_drive_breakdown_skip(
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
                        max_tracked_file_ids: 250_000,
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

/// Single-pass multi-level adaptive hotspot probe on `dev_root` identifying specific deep bloated subdirectories
/// (e.g. `<dev_root>\CODE\<repo>\target`, `<dev_root>\devtools\<tool>\...`) without losing intermediate wrappers.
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
                || matches!(
                    low.as_str(),
                    "code" | "devtools" | "tools" | "cargo-build" | "vscode-extensions"
                )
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
pub(super) struct LiveCargoProject {
    pub pkg_name: String,
    pub root_dir: PathBuf,
    pub norm_root_lower: String,
    pub is_workspace: bool,
    pub member_crates: FastHashSet<String>,
    pub member_subpaths: Vec<String>,
}

pub(super) fn is_kondo_skip_dir_public(name: &str) -> bool {
    is_kondo_skip_dir(name)
}

fn dir_has_pyinstaller_spec(dir: &Path) -> bool {
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.flatten().any(|e| {
            e.path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("spec"))
        })
    })
}

fn u16_eq_ascii_exact(slice: &[u16], ascii: &str) -> bool {
    let ab = ascii.as_bytes();
    slice.len() == ab.len()
        && slice
            .iter()
            .zip(ab.iter())
            .all(|(&w, &b)| w == u16::from(b))
}

fn is_kondo_skip_dir_entry(entry: &maint_win32::filesystem_ntfs::KernelEntryRef<'_>) -> bool {
    if PROJECT_MARKERS.iter().any(|spec| {
        spec.artifact_dirs
            .iter()
            .any(|d| u16_eq_ascii_exact(entry.name_u16, d))
    }) {
        return true;
    }
    if maint_core::config::catalog::SYSTEM_VOLUME_RESERVED_DIRS
        .iter()
        .any(|r| entry.name_eq_ascii_icase(r))
    {
        return true;
    }
    [
        ".git",
        ".idea",
        ".vs",
        ".cargo",
        ".rustup",
        ".nuget",
        "site-packages",
        "fuzz",
    ]
    .iter()
    .any(|d| u16_eq_ascii_exact(entry.name_u16, d))
}

fn ecosystem_for_nested_safe_cache_entry(
    entry: &maint_win32::filesystem_ntfs::KernelEntryRef<'_>,
) -> Option<&'static str> {
    if entry.name_eq_ascii_icase(".mypy_cache")
        || entry.name_eq_ascii_icase(".ruff_cache")
        || entry.name_eq_ascii_icase(".pytest_cache")
        || entry.name_eq_ascii_icase("__pycache__")
    {
        Some("python")
    } else if entry.name_eq_ascii_icase(".turbo")
        || entry.name_eq_ascii_icase(".vite")
        || entry.name_eq_ascii_icase(".parcel-cache")
    {
        Some("node")
    } else {
        None
    }
}

fn is_kondo_skip_dir(name: &str) -> bool {
    if PROJECT_MARKERS
        .iter()
        .any(|spec| spec.artifact_dirs.contains(&name))
    {
        return true;
    }
    if maint_core::config::catalog::SYSTEM_VOLUME_RESERVED_DIRS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
    {
        return true;
    }
    matches!(
        name,
        ".git" | ".idea" | ".vs" | ".cargo" | ".rustup" | ".nuget" | "site-packages" | "fuzz"
    )
}

fn is_toolchain_store_root(path: &Path, toolchain_roots: &FastHashSet<String>) -> bool {
    let norm = maint_core::config::normalize_win_path(path).to_ascii_lowercase();
    !norm.is_empty() && toolchain_roots.contains(&norm)
}

fn is_kondo_monorepo_frontend_src(dir: &Path) -> bool {
    let Some(nm) = dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let is_noise_sub = matches!(
        nm,
        "src"
            | "test"
            | "tests"
            | "__tests__"
            | "docs"
            | "assets"
            | "public"
            | "static"
            | "locales"
            | "fixtures"
            | "examples"
            | "scripts"
    );
    is_noise_sub
        && dir
            .parent()
            .is_some_and(|p| p.join("package.json").is_file() || p.join("pyproject.toml").is_file())
}

fn file_prefix_contains(path: &Path, needle: &[u8], ascii_ci: bool) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 32_768];
    let mut n = 0usize;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let slice = &buf[..n];
    if ascii_ci {
        slice
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    } else {
        slice.windows(needle.len()).any(|w| w == needle)
    }
}

fn dir_has_leaf_project_marker(dir: &Path) -> bool {
    // Allow workspace/solution/multi-module parent containers to keep descending for nested subprojects.
    let cargo = dir.join("Cargo.toml");
    if cargo.is_file() {
        return !file_prefix_contains(&cargo, b"[workspace]", false);
    }
    if dir.join("settings.gradle").is_file()
        || dir.join("settings.gradle.kts").is_file()
        || dir.join("global.json").is_file()
        || dir.join("Directory.Build.props").is_file()
    {
        return false;
    }
    let pom = dir.join("pom.xml");
    if pom.is_file() {
        return !file_prefix_contains(&pom, b"<modules>", false);
    }
    let cmake = dir.join("CMakeLists.txt");
    if cmake.is_file() {
        return !file_prefix_contains(&cmake, b"add_subdirectory", true);
    }
    PROJECT_MARKERS
        .iter()
        .filter(|spec| !matches!(spec.ecosystem, "rust" | "node" | "python" | "bazel"))
        .any(|spec| {
            spec.manifest_names.iter().any(|m| {
                !matches!(*m, "global.json" | "Directory.Build.props") && dir.join(m).is_file()
            })
        })
}

fn parse_cargo_manifest_info(mf: &Path, fallback: &str) -> (String, bool) {
    let Ok(raw) = fs::read_to_string(mf) else {
        return (fallback.to_owned(), false);
    };
    let is_ws = raw.contains("[workspace]");
    let mut in_pkg = false;
    for line in raw.lines() {
        let tr = line.trim();
        if tr.starts_with('[') {
            in_pkg = tr == "[package]";
            continue;
        }
        if in_pkg && tr.starts_with("name") {
            if let Some((_, rhs)) = tr.split_once('=') {
                let clean = rhs.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    return (clean.to_owned(), is_ws);
                }
            }
        }
    }
    (fallback.to_owned(), is_ws)
}

fn file_age_days(p: &Path) -> f64 {
    let dt = p
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(Utc::now);
    round_n(
        ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
        1,
    )
}

/// Declarative `tbillington/kondo`-inspired project discovery with kernel `DirVisitSink` prune-on-match.
#[must_use]
pub fn discover_dev_projects_kondo(policy: &Policy, home: &Path) -> Vec<DiscoveredProject> {
    discover_dev_projects_kondo_with_opts(
        policy,
        home,
        policy.autogc.dormant_include_nested_artifacts,
    )
}

#[must_use]
pub(super) fn discover_dev_projects_kondo_with_opts(
    policy: &Policy,
    home: &Path,
    include_nested_artifacts: bool,
) -> Vec<DiscoveredProject> {
    let mut scan_roots: Vec<PathBuf> = policy
        .code_roots
        .iter()
        .map(|r| PathBuf::from(expand_env_vars(r)))
        .collect();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    let adapters =
        crate::discovery::resolve_effective_adapters_for_home(Some(policy), home, &roam_app, None);
    for ad in &adapters {
        if !ad.enabled {
            continue;
        }
        for raw_wt in &ad.worktree_dirs {
            let wt_p = maint_core::expand_home_and_env(raw_wt, home);
            if wt_p.is_dir() && !scan_roots.iter().any(|existing| existing == &wt_p) {
                scan_roots.push(wt_p);
            }
        }
    }
    discover_dev_projects_in_roots(policy, home, &scan_roots, include_nested_artifacts)
}

#[must_use]
pub(super) fn discover_dev_projects_in_roots(
    policy: &Policy,
    home: &Path,
    roots_in: &[PathBuf],
    include_nested_artifacts: bool,
) -> Vec<DiscoveredProject> {
    let max_depth = policy.autogc.resolved_project_discovery_max_depth();
    let scan_roots: Vec<(PathBuf, usize)> =
        roots_in.iter().cloned().map(|r| (r, max_depth)).collect();

    let dev_root_opt = policy.resolved_dev_drive();
    let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    let nuget_env = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from);
    let toolchain_roots = resolve_toolchain_store_roots_with_env(
        home,
        dev_root_opt.as_deref(),
        cargo_env.as_deref(),
        rustup_env.as_deref(),
        nuget_env.as_deref(),
    );
    let toolchain_trie_srcs: Vec<String> = toolchain_roots.into_iter().collect();
    let toolchain_trie = maint_core::PathPrefixTrie::compile(&toolchain_trie_srcs);

    let mut level_dirs: Vec<(PathBuf, usize)> = Vec::new();
    let mut direct_roots: Vec<PathBuf> = Vec::new();
    for (root, depth) in scan_roots {
        if !root.is_dir() || toolchain_trie.contains_or_is_descendant(&root) {
            continue;
        }
        direct_roots.push(root.clone());
        if depth > 1 {
            for ent in maint_win32::filesystem_ntfs::list_top_level_entries_win32(&root) {
                if !ent.is_dir || is_kondo_skip_dir(&ent.name) {
                    continue;
                }
                let sub = root.join(&ent.name);
                if toolchain_trie.contains_or_is_descendant(&sub) {
                    continue;
                }
                level_dirs.push((sub, depth - 1));
            }
        }
    }

    let mut candidate_manifests: Vec<(PathBuf, &'static ProjectMarkerSpec)> = Vec::new();
    for root in &direct_roots {
        for spec in PROJECT_MARKERS {
            for mf_name in spec.manifest_names {
                let p = root.join(mf_name);
                if p.is_file() {
                    candidate_manifests.push((p, spec));
                }
            }
        }
    }

    let custom_markers = &policy.custom_project_markers;
    let mut custom_direct_hits: Vec<(PathBuf, usize)> = Vec::new();
    if !custom_markers.is_empty() {
        for root in &direct_roots {
            for (c_idx, cm) in custom_markers.iter().enumerate() {
                let mf = cm.marker_file.trim();
                if mf.is_empty() || cm.artifact_dir.trim().is_empty() {
                    continue;
                }
                let p = root.join(mf);
                if p.is_file() {
                    custom_direct_hits.push((p, c_idx));
                }
            }
        }
    }

    type MarkerHit = (PathBuf, &'static ProjectMarkerSpec);
    type CustomMarkerHit = (PathBuf, usize);
    type NestedCacheHit = (PathBuf, &'static str);
    #[derive(Default)]
    struct KondoWalkHits {
        found: Vec<MarkerHit>,
        custom_found: Vec<CustomMarkerHit>,
        nested_caches: Vec<NestedCacheHit>,
    }
    #[derive(Default)]
    struct KondoLocal {
        leaf_memo: maint_core::FastHashMap<u64, bool>,
        found: Vec<MarkerHit>,
        custom_found: Vec<CustomMarkerHit>,
        nested_caches: Vec<NestedCacheHit>,
    }
    struct KondoProjectSink<'a> {
        toolchain_trie: &'a maint_core::PathPrefixTrie,
        custom_markers: &'a [maint_core::config::CustomProjectMarkerSpec],
        include_nested_artifacts: bool,
        out: std::sync::Mutex<KondoWalkHits>,
    }
    impl DirVisitSink for KondoProjectSink<'_> {
        type Local = KondoLocal;

        fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
            use std::os::windows::ffi::OsStringExt;
            if is_kondo_skip_dir_entry(entry) {
                if self.include_nested_artifacts {
                    if let Some(eco) = ecosystem_for_nested_safe_cache_entry(entry) {
                        let name_os = std::ffi::OsString::from_wide(entry.name_u16);
                        local
                            .nested_caches
                            .push((entry.parent_dir.join(&name_os), eco));
                    }
                }
                return false;
            }
            let name_os = std::ffi::OsString::from_wide(entry.name_u16);
            let dir_path = entry.parent_dir.join(&name_os);
            if self.toolchain_trie.contains_or_is_descendant(&dir_path)
                || is_kondo_monorepo_frontend_src(&dir_path)
            {
                return false;
            }
            if self.include_nested_artifacts {
                return true;
            }
            let parent_hash = entry.parent_path_hash();
            let is_leaf = *local
                .leaf_memo
                .entry(parent_hash)
                .or_insert_with(|| dir_has_leaf_project_marker(entry.parent_dir));
            !is_leaf
        }

        fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            use std::os::windows::ffi::OsStringExt;
            let mut materialized: Option<PathBuf> = None;
            let mut materialize = || -> PathBuf {
                materialized
                    .get_or_insert_with(|| {
                        let name_os = std::ffi::OsString::from_wide(entry.name_u16);
                        entry.parent_dir.join(&name_os)
                    })
                    .clone()
            };
            for spec in PROJECT_MARKERS {
                let name_hit = spec
                    .manifest_names
                    .iter()
                    .any(|m| entry.name_eq_ascii_icase(m));
                let ext_hit = spec
                    .manifest_exts
                    .iter()
                    .any(|e| entry.ext_eq_ascii_icase(e));
                if name_hit || ext_hit {
                    local.found.push((materialize(), spec));
                }
            }
            for (c_idx, cm) in self.custom_markers.iter().enumerate() {
                let mf = cm.marker_file.trim();
                if !mf.is_empty()
                    && !cm.artifact_dir.trim().is_empty()
                    && entry.name_eq_ascii_icase(mf)
                {
                    local.custom_found.push((materialize(), c_idx));
                }
            }
        }

        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for l in locals {
                    g.found.extend(l.found);
                    g.custom_found.extend(l.custom_found);
                    g.nested_caches.extend(l.nested_caches);
                }
            }
        }
    }
    let KondoWalkHits {
        found: parallel_hits,
        custom_found: custom_parallel_hits,
        nested_caches: nested_cache_hits,
    } = crate::pool::run_in_default_bounded_pool(|| {
        level_dirs
            .into_par_iter()
            .map(|(sub_root, sub_depth)| {
                if sub_depth == 0 {
                    return KondoWalkHits::default();
                }
                let sink = KondoProjectSink {
                    toolchain_trie: &toolchain_trie,
                    custom_markers,
                    include_nested_artifacts,
                    out: std::sync::Mutex::new(KondoWalkHits::default()),
                };
                walk_kernel_tree_with(
                    &sub_root,
                    KernelDirScanOpts {
                        max_depth: Some(sub_depth.saturating_sub(1)),
                        ..Default::default()
                    },
                    1,
                    true,
                    &sink,
                );
                sink.out.into_inner().unwrap_or_default()
            })
            .reduce(KondoWalkHits::default, |mut acc, cur| {
                acc.found.extend(cur.found);
                acc.custom_found.extend(cur.custom_found);
                acc.nested_caches.extend(cur.nested_caches);
                acc
            })
    });

    let mut extra_custom_projects: Vec<DiscoveredProject> = Vec::new();
    let mut seen_custom: FastHashSet<String> = FastHashSet::default();
    for (mpath, c_idx) in custom_direct_hits.into_iter().chain(custom_parallel_hits) {
        let Some(cm) = custom_markers.get(c_idx) else {
            continue;
        };
        let adir = cm.artifact_dir.trim();
        let Some(proj_root) = mpath.parent() else {
            continue;
        };
        let apath = proj_root.join(adir);
        if !apath.is_dir() {
            continue;
        }
        let key = format!(
            "custom:{c_idx}:{}",
            proj_root.to_string_lossy().to_ascii_lowercase()
        );
        if !seen_custom.insert(key) {
            continue;
        }
        let pkg = proj_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("custom")
            .to_owned();
        extra_custom_projects.push(DiscoveredProject {
            ecosystem: "custom",
            pkg_name: pkg,
            root_dir: proj_root.to_path_buf(),
            artifact_dirs: vec![apath],
            manifest_age_days: file_age_days(&mpath),
            is_workspace: false,
            custom_marker_idx: Some(c_idx),
        });
    }

    let mut all_hits_depth: Vec<(usize, PathBuf, &'static ProjectMarkerSpec)> = candidate_manifests
        .into_iter()
        .chain(parallel_hits)
        .map(|(p, spec)| (p.components().count(), p, spec))
        .collect();
    all_hits_depth.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let all_hits = all_hits_depth.into_iter().map(|(_, p, spec)| (p, spec));

    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut non_ws_node_roots: Vec<PathBuf> = Vec::new();
    let mut py_roots: Vec<PathBuf> = Vec::new();
    let mut projects = Vec::new();
    for (mf_path, spec) in all_hits {
        let Some(parent) = mf_path.parent() else {
            continue;
        };
        if !include_nested_artifacts
            && spec.ecosystem == "node"
            && non_ws_node_roots
                .iter()
                .any(|r| parent != r.as_path() && parent.starts_with(r))
        {
            continue;
        }
        if !include_nested_artifacts
            && spec.ecosystem == "python"
            && py_roots
                .iter()
                .any(|r| parent != r.as_path() && parent.starts_with(r))
        {
            continue;
        }
        let key = format!(
            "{}:{}",
            spec.ecosystem,
            parent.to_string_lossy().to_ascii_lowercase()
        );
        if !seen.insert(key) {
            continue;
        }
        if spec.ecosystem == "node" {
            let is_ws = fs::read_to_string(&mf_path)
                .map(|s| s.contains("\"workspaces\""))
                .unwrap_or(false);
            if !is_ws {
                non_ws_node_roots.push(parent.to_path_buf());
            }
        } else if spec.ecosystem == "python" {
            py_roots.push(parent.to_path_buf());
        }
        let fallback = parent
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(spec.ecosystem);
        let (pkg_name, is_ws) = if spec.ecosystem == "rust" {
            parse_cargo_manifest_info(&mf_path, fallback)
        } else {
            (fallback.to_owned(), false)
        };
        let mut artifact_dirs: Vec<PathBuf> = spec
            .artifact_dirs
            .iter()
            .map(|d| parent.join(d))
            .filter(|p| p.is_dir())
            .collect();
        if include_nested_artifacts
            && spec.ecosystem == "python"
            && (parent.join("dist").is_dir() || dir_has_pyinstaller_spec(parent))
        {
            let py_build = parent.join("build");
            if py_build.is_dir() && !artifact_dirs.contains(&py_build) {
                artifact_dirs.push(py_build);
            }
        }
        projects.push(DiscoveredProject {
            ecosystem: spec.ecosystem,
            pkg_name,
            root_dir: parent.to_path_buf(),
            artifact_dirs,
            manifest_age_days: file_age_days(&mf_path),
            is_workspace: is_ws,
            custom_marker_idx: None,
        });
    }
    if include_nested_artifacts && !nested_cache_hits.is_empty() {
        let mut known_art_dirs: FastHashSet<String> = FastHashSet::default();
        for p in &projects {
            for ad in &p.artifact_dirs {
                known_art_dirs
                    .insert(maint_core::config::normalize_win_path(ad).to_ascii_lowercase());
            }
        }
        for (cache_dir, eco) in nested_cache_hits {
            let norm = maint_core::config::normalize_win_path(&cache_dir).to_ascii_lowercase();
            if norm.is_empty() || !known_art_dirs.insert(norm) || !cache_dir.is_dir() {
                continue;
            }
            let Some(parent) = cache_dir.parent() else {
                continue;
            };
            let pkg_name = parent
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(eco)
                .to_owned();
            let age = file_age_days(&cache_dir);
            projects.push(DiscoveredProject {
                ecosystem: eco,
                pkg_name,
                root_dir: parent.to_path_buf(),
                artifact_dirs: vec![cache_dir],
                manifest_age_days: age,
                is_workspace: false,
                custom_marker_idx: None,
            });
        }
    }
    projects.extend(extra_custom_projects);
    projects
}

pub(super) fn build_live_cargo_projects_from(
    discovered: &[DiscoveredProject],
) -> Vec<LiveCargoProject> {
    let mut out: Vec<LiveCargoProject> = discovered
        .iter()
        .filter(|p| p.ecosystem == "rust")
        .map(|p| {
            let norm = maint_core::config::normalize_win_path(&p.root_dir).to_ascii_lowercase();
            let mut members = FastHashSet::default();
            members.insert(p.pkg_name.clone());
            members.insert(p.pkg_name.replace('-', "_"));
            LiveCargoProject {
                pkg_name: p.pkg_name.clone(),
                root_dir: p.root_dir.clone(),
                norm_root_lower: norm,
                is_workspace: p.is_workspace,
                member_crates: members,
                member_subpaths: Vec::new(),
            }
        })
        .collect();
    // Attach child member crate names and relative subpaths to enclosing `[workspace]` roots so shared/relative `build-dir`s resolve to workspace names cleanly.
    let child_pairs: Vec<(String, String)> = out
        .iter()
        .filter(|p| !p.is_workspace)
        .map(|p| (p.norm_root_lower.clone(), p.pkg_name.clone()))
        .collect();
    for ws in out.iter_mut().filter(|p| p.is_workspace) {
        let pfx = format!("{}\\", ws.norm_root_lower.trim_end_matches('\\'));
        for (child_norm, child_pkg) in &child_pairs {
            if let Some(rel) = child_norm.strip_prefix(&pfx) {
                ws.member_crates.insert(child_pkg.clone());
                ws.member_crates.insert(child_pkg.replace('-', "_"));
                let clean_rel = rel.trim_matches('\\');
                if !clean_rel.is_empty() {
                    ws.member_subpaths.push(format!("{clean_rel}\\"));
                }
            }
        }
    }
    out
}

pub(super) fn discover_live_cargo_projects(policy: &Policy, home: &Path) -> Vec<LiveCargoProject> {
    build_live_cargo_projects_from(&discover_dev_projects_kondo(policy, home))
}

fn collect_crates_from_profile_dir(profile_dir: &Path, seen: &mut FastHashSet<String>) {
    let fp = profile_dir.join(".fingerprint");
    if let Ok(rd) = fs::read_dir(&fp) {
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if let Some((stem, _)) = nm.rsplit_once('-') {
                if !stem.is_empty() {
                    seen.insert(stem.to_owned());
                }
            }
        }
    }
    let deps_dir = profile_dir.join("deps");
    if let Ok(rd) = fs::read_dir(&deps_dir) {
        for ent in rd.flatten() {
            let nm = ent.file_name().to_string_lossy().into_owned();
            if (nm.ends_with(".pdb") || nm.ends_with(".exe")) && !nm.starts_with("lib") {
                if let Some((stem, _)) = nm.rsplit_once('-') {
                    if !stem.is_empty() {
                        seen.insert(stem.to_owned());
                    }
                }
            }
        }
    }
}

pub(crate) fn bucket_top_level_crates(bucket: &Path) -> Vec<String> {
    let mut seen = FastHashSet::default();
    for prof in super::cargo_pruner::collect_cargo_profile_dirs(bucket) {
        collect_crates_from_profile_dir(&prof, &mut seen);
    }
    let mut names: Vec<String> = seen.into_iter().collect();
    names.sort();
    names
}

fn is_cargo_profile_marker_dir(dir: &Path) -> bool {
    dir.join(".fingerprint").is_dir()
        || dir.join("deps").is_dir()
        || dir.join("incremental").is_dir()
}

fn looks_like_rust_target_triple(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let low = name.to_ascii_lowercase();
    low.contains("-windows-")
        || low.contains("-unknown-")
        || low.contains("-pc-")
        || low.contains("-linux-")
        || low.contains("-apple-")
        || low.contains("-android")
        || low.contains("-wasi")
}

/// Discover Cargo `target` / build bucket roots under `<dev_root>\cargo-build` across arbitrary nesting depths (`1..=6`),
/// supporting `<group>\<crate_bucket>`, single-level, `<target-triple>\<profile>`, and deeper custom layouts.
#[must_use]
pub(crate) fn discover_cargo_build_buckets(cargo_build_root: &Path) -> Vec<PathBuf> {
    const MAX_BUCKET_SCAN_DEPTH: usize = 6;
    if !cargo_build_root.is_dir() {
        return Vec::new();
    }
    let mut buckets = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(cargo_build_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = maint_win32::filesystem_ntfs::list_top_level_entries_win32(&dir);
        let child_dirs: Vec<PathBuf> = entries
            .into_iter()
            .filter(|e| e.is_dir)
            .map(|e| dir.join(e.name))
            .collect();
        if depth > 0 {
            let has_root_marker = dir.join(".cargo-lock").is_file()
                || dir.join(".rustc_info.json").is_file()
                || dir.join("CACHEDIR.TAG").is_file();
            let has_profile_child = child_dirs.iter().any(|c| {
                is_cargo_profile_marker_dir(c)
                    || (looks_like_rust_target_triple(c)
                        && list_top_level_entries_win32(c)
                            .into_iter()
                            .any(|gc| gc.is_dir && is_cargo_profile_marker_dir(&c.join(gc.name))))
            });
            if has_root_marker || has_profile_child || (depth == 2 && child_dirs.is_empty()) {
                buckets.push(dir);
                continue;
            }
        }
        if depth >= MAX_BUCKET_SCAN_DEPTH {
            if depth >= 2 {
                buckets.push(dir);
            }
            continue;
        }
        for c in child_dirs {
            stack.push((c, depth + 1));
        }
    }
    buckets.sort();
    buckets
}

fn match_root_from_dep_files(
    bucket: &Path,
    projects: &[LiveCargoProject],
    dev_drive_low: Option<&str>,
) -> Option<(String, PathBuf)> {
    let mut visited = 0usize;
    let mut checked = 0usize;
    let mut buf = [0u8; 2048];
    let mut rel_scores: Vec<usize> = vec![0; projects.len()];

    let mut profile_dirs = super::cargo_pruner::collect_cargo_profile_dirs(bucket);
    for std_prof in ["debug", "release"] {
        let cand = bucket.join(std_prof);
        if cand.is_dir() && !profile_dirs.contains(&cand) {
            profile_dirs.push(cand);
        }
    }
    for prof_dir in profile_dirs {
        let deps_dir = prof_dir.join("deps");
        let Ok(rd) = fs::read_dir(&deps_dir) else {
            continue;
        };
        for ent in rd.flatten() {
            visited += 1;
            if visited >= 400 || checked >= 32 {
                break;
            }
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("d") {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with("build_script_") {
                continue;
            }
            let Ok(mut f) = fs::File::open(&p) else {
                continue;
            };
            let Ok(n) = f.read(&mut buf) else {
                continue;
            };
            let raw_header = String::from_utf8_lossy(&buf[..n]);
            let header = raw_header.replace('/', "\\").to_ascii_lowercase();
            let body = header
                .split_once(':')
                .map_or(header.as_str(), |(_, rhs)| rhs);
            if body.trim().is_empty() {
                continue;
            }
            checked += 1;

            let mut best_ws: Option<(usize, &LiveCargoProject)> = None;
            let mut best_leaf: Option<(usize, &LiveCargoProject)> = None;
            for (idx, proj) in projects.iter().enumerate() {
                let needle = format!("{}\\", proj.norm_root_lower.trim_end_matches('\\'));
                if body.contains(&needle) {
                    let score = proj.norm_root_lower.len();
                    if proj.is_workspace {
                        if best_ws.is_none_or(|(bs, _)| score < bs) {
                            best_ws = Some((score, proj));
                        }
                    } else if best_leaf.is_none_or(|(bs, _)| score > bs) {
                        best_leaf = Some((score, proj));
                    }
                } else if proj.member_subpaths.iter().any(|sub| body.contains(sub)) {
                    rel_scores[idx] += 1;
                }
            }
            if let Some((_, ws)) = best_ws {
                return Some((ws.pkg_name.clone(), ws.root_dir.clone()));
            }
            if let Some((_, leaf)) = best_leaf {
                return Some((leaf.pkg_name.clone(), leaf.root_dir.clone()));
            }
        }
    }

    rel_scores
        .iter()
        .enumerate()
        .filter(|(_, &cnt)| cnt > 0)
        .max_by(|(ia, ca), (ib, cb)| {
            let pa = &projects[*ia];
            let pb = &projects[*ib];
            let ra = dev_drive_low.is_some_and(|dd| pa.norm_root_lower.starts_with(dd));
            let rb = dev_drive_low.is_some_and(|dd| pb.norm_root_lower.starts_with(dd));
            ca.cmp(cb)
                .then_with(|| pa.is_workspace.cmp(&pb.is_workspace))
                .then_with(|| ra.cmp(&rb))
        })
        .map(|(idx, _)| {
            let p = &projects[idx];
            (p.pkg_name.clone(), p.root_dir.clone())
        })
}

pub(super) fn resolve_bucket_workspace_hint_with_crates(
    bucket: &Path,
    projects: &[LiveCargoProject],
    dev_drive_low: Option<&str>,
) -> (Option<(String, PathBuf)>, Vec<String>) {
    if projects.is_empty() {
        return (None, bucket_top_level_crates(bucket));
    }
    if let Some(hit) = match_root_from_dep_files(bucket, projects, dev_drive_low) {
        return (Some(hit), Vec::new());
    }
    let crates_vec = bucket_top_level_crates(bucket);
    if crates_vec.is_empty() {
        return (None, Vec::new());
    }
    let crates_set: FastHashSet<&str> = crates_vec.iter().map(String::as_str).collect();
    let matched = projects
        .iter()
        .filter_map(|proj| {
            let hits = proj
                .member_crates
                .iter()
                .filter(|c| crates_set.contains(c.as_str()))
                .count();
            (hits > 0).then_some((hits, proj.is_workspace, proj))
        })
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
        .map(|(_, _, p)| (p.pkg_name.clone(), p.root_dir.clone()));
    if matched.is_some() {
        (matched, Vec::new())
    } else {
        (None, crates_vec)
    }
}

#[cfg(test)]
pub(super) fn resolve_bucket_workspace_hint(
    bucket: &Path,
    projects: &[LiveCargoProject],
    dev_drive_low: Option<&str>,
) -> Option<(String, PathBuf)> {
    resolve_bucket_workspace_hint_with_crates(bucket, projects, dev_drive_low).0
}

pub(super) fn latest_write_age_days(dir: &Path, max_depth: usize) -> (f64, DateTime<Utc>) {
    let mut newest: Option<DateTime<Utc>> = dir
        .symlink_metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from);
    if max_depth > 0 {
        struct MaxWriteSink {
            max_ft: std::sync::atomic::AtomicU64,
        }
        impl DirVisitSink for MaxWriteSink {
            type Local = u64;
            fn should_enter_dir(
                &self,
                local: &mut Self::Local,
                entry: &KernelEntryRef<'_>,
            ) -> bool {
                *local = (*local).max(entry.last_write_ft);
                true
            }
            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                *local = (*local).max(entry.last_write_ft);
            }
            fn merge(&self, locals: Vec<Self::Local>) {
                let best = locals.into_iter().max().unwrap_or(0);
                self.max_ft
                    .fetch_max(best, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let sink = MaxWriteSink {
            max_ft: std::sync::atomic::AtomicU64::new(0),
        };
        walk_kernel_tree_with(
            dir,
            KernelDirScanOpts {
                max_depth: Some(max_depth.saturating_sub(1)),
                ..Default::default()
            },
            1,
            true,
            &sink,
        );
        let best_ft = sink.max_ft.load(std::sync::atomic::Ordering::Relaxed);
        if best_ft > 0 {
            let ft_dt = filetime_to_datetime_utc(best_ft);
            if newest.is_none_or(|prev| ft_dt > prev) {
                newest = Some(ft_dt);
            }
        }
    }
    let dt = newest.unwrap_or_else(Utc::now);
    let age_days = ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
    (round_n(age_days, 1), dt)
}

pub(super) fn is_bucket_locked(dir: &Path, cargo_busy: bool) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let lock_f = dir.join(".cargo-lock");
    if lock_f.is_file() && is_file_locked(&lock_f) {
        return true;
    }
    let pm = dir.join("debug").join("rust-analyzer-proc-macro-srv.exe");
    if pm.is_file() && is_file_locked(&pm) {
        return true;
    }
    cargo_busy
}

/// Collect redundant per-crate Rust incremental sessions (keeping newest N + recent active window) and stale `tmp/` entries.
#[must_use]
pub fn collect_redundant_incremental_sessions(
    bucket: &Path,
    min_age_hours: f64,
    keep_per_crate: usize,
) -> (u64, Vec<PathBuf>) {
    let mut victims: Vec<PathBuf> = Vec::new();
    let keep_n = keep_per_crate.max(1);
    let cutoff = Utc::now() - Duration::seconds((min_age_hours.max(0.0) * 3600.0) as i64);
    let tmp_cutoff = Utc::now() - Duration::hours(24);

    fn collect_incremental_from_dir(
        incr_dir: &Path,
        cutoff: DateTime<Utc>,
        keep_n: usize,
        victims: &mut Vec<PathBuf>,
    ) {
        if !incr_dir.is_dir() {
            return;
        }
        let mut by_crate: BTreeMap<String, Vec<(DateTime<Utc>, PathBuf)>> = BTreeMap::new();
        if let Ok(rd_sess) = fs::read_dir(incr_dir) {
            for ent in rd_sess.flatten() {
                if ent
                    .file_type()
                    .map_or(true, |t| !t.is_dir() || t.is_symlink())
                {
                    continue;
                }
                let sp = ent.path();
                let nm = ent.file_name().to_string_lossy().into_owned();
                let stem = nm
                    .rsplit_once('-')
                    .map_or(nm.as_str(), |(s, _)| s)
                    .to_owned();
                let dt = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                by_crate.entry(stem).or_default().push((dt, sp));
            }
        }
        for (_stem, mut list) in by_crate {
            list.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (dt, sp) in list.into_iter().skip(keep_n) {
                if dt < cutoff {
                    victims.push(sp);
                }
            }
        }
    }

    for prof in super::cargo_pruner::collect_cargo_profile_dirs(bucket) {
        let incr_dir = prof.join("incremental");
        collect_incremental_from_dir(&incr_dir, cutoff, keep_n, &mut victims);
    }

    let tmp_dir = bucket.join("tmp");
    if tmp_dir.is_dir() {
        if let Ok(rd_tmp) = fs::read_dir(&tmp_dir) {
            for ent in rd_tmp.flatten() {
                if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                    continue;
                }
                let dt = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                if dt < tmp_cutoff {
                    victims.push(ent.path());
                }
            }
        }
    }

    let freed: u64 = crate::pool::run_in_default_bounded_pool(|| {
        victims
            .par_iter()
            .map(|v| get_dir_stats_kernel_simple(v, true).physical_bytes)
            .sum()
    });
    (freed, victims)
}

/// Discover active `Cargo\registry\src` unpacked source caches (`CARGO_HOME`, `<dev_root>\cargo`, `%USERPROFILE%\.cargo`).
#[must_use]
pub fn discover_cargo_registry_src_roots(home: &Path, dev_root: Option<&Path>) -> Vec<PathBuf> {
    let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let dirs =
        resolve_toolchain_store_dirs_with_env(home, dev_root, cargo_env.as_deref(), None, None);

    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut out = Vec::new();
    for base in dirs.cargo {
        let p = base.join(r"registry\src");
        if !p.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let key = canon.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

pub(super) fn collect_sccache_lru_candidates(
    root: &Path,
    cap_gb: f64,
    min_age_hours: f64,
) -> (u64, u64, Vec<PathBuf>) {
    if !root.is_dir() {
        return (0, 0, Vec::new());
    }
    let cutoff = Utc::now() - Duration::seconds((min_age_hours * 3600.0) as i64);
    let cutoff_ft = maint_core::unix_secs_to_filetime_100ns(cutoff.timestamp().max(0));
    let mut total_bytes = 0u64;
    let mut top_cold: Vec<(i64, u64, PathBuf)> = Vec::new();
    let mut subdirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                subdirs.push(p);
            } else if ft.is_file() {
                if let Ok(meta) = ent.metadata() {
                    let len = meta.len();
                    total_bytes = total_bytes.saturating_add(len);
                    if let Ok(mt) = meta.modified() {
                        let dt: DateTime<Utc> = mt.into();
                        if dt < cutoff {
                            top_cold.push((dt.timestamp(), len, p));
                        }
                    }
                }
            }
        }
    }

    type SccacheShardScan = (u64, Vec<(i64, u64, PathBuf)>);
    struct SccacheWalkSink {
        cutoff_ft: u64,
        out: std::sync::Mutex<SccacheShardScan>,
    }
    impl DirVisitSink for SccacheWalkSink {
        type Local = SccacheShardScan;
        fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            use std::os::windows::ffi::OsStringExt;
            let len = entry.logical_eof;
            local.0 = local.0.saturating_add(len);
            if entry.last_write_ft > 0 && entry.last_write_ft < self.cutoff_ft {
                let dt = filetime_to_datetime_utc(entry.last_write_ft);
                let p = entry
                    .parent_dir
                    .join(std::ffi::OsString::from_wide(entry.name_u16));
                local.1.push((dt.timestamp(), len, p));
            }
        }
        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for (tot, cold) in locals {
                    g.0 = g.0.saturating_add(tot);
                    g.1.extend(cold);
                }
            }
        }
    }
    let shard_results: Vec<SccacheShardScan> = crate::pool::run_in_default_bounded_pool(|| {
        subdirs
            .into_par_iter()
            .map(|sub| {
                let sink = SccacheWalkSink {
                    cutoff_ft,
                    out: std::sync::Mutex::new((0, Vec::new())),
                };
                walk_kernel_tree_with(&sub, KernelDirScanOpts::default(), 1, true, &sink);
                sink.out.into_inner().unwrap_or_default()
            })
            .collect()
    });

    let mut cold_files = top_cold;
    for (st, sc) in shard_results {
        total_bytes = total_bytes.saturating_add(st);
        cold_files.extend(sc);
    }
    let cap_bytes = (cap_gb * 1_073_741_824.0) as u64;
    if total_bytes <= cap_bytes {
        return (total_bytes, 0, Vec::new());
    }
    cold_files.sort_by_key(|x| x.0);
    let need_free = total_bytes.saturating_sub(cap_bytes);
    let mut freed = 0u64;
    let mut victims = Vec::new();
    for (_, sz, p) in cold_files {
        if freed >= need_free {
            break;
        }
        freed = freed.saturating_add(sz);
        victims.push(p);
    }
    (total_bytes, freed, victims)
}

pub(super) fn prune_gradle_old_versions(dir: &Path, keep_n: usize) -> (u64, Vec<PathBuf>) {
    if !dir.is_dir() {
        return (0, Vec::new());
    }
    let mut subs: Vec<(u64, u64, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let st = get_dir_stats_kernel_simple(&p, true);
                subs.push((st.max_write_ft, st.physical_bytes, p));
            }
        }
    }
    if subs.len() <= keep_n {
        return (0, Vec::new());
    }
    subs.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    let mut bytes = 0u64;
    let mut victims = Vec::new();
    for (_, b, p) in subs.into_iter().skip(keep_n) {
        bytes = bytes.saturating_add(b);
        victims.push(p);
    }
    (bytes, victims)
}

pub(crate) struct DormantToolEntry {
    pub(crate) label: String,
    pub(crate) path: PathBuf,
    pub(crate) logical_bytes: u64,
    pub(crate) age_days: f64,
    pub(crate) dt: DateTime<Utc>,
    pub(crate) scope: &'static str,
}

pub(crate) fn scan_dormant_tools(
    home: &Path,
    localapp: &str,
    appdata: &str,
    dev_root: Option<&Path>,
    policy: &Policy,
) -> Vec<DormantToolEntry> {
    let cfg = &policy.autogc;
    let min_bytes: u64 = cfg.resolved_dormant_tool_min_mb() * 1_048_576;
    let min_age_days = cfg.resolved_dormant_min_age_days();
    let mut skip_dot: FastHashSet<String> = [
        ".cargo",
        ".rustup",
        ".nuget",
        ".gemini",
        ".codex",
        ".claude",
        ".config",
        ".local",
        ".vscode",
        ".ssh",
        ".gnupg",
        ".cache",
        ".git",
        ".npm",
        ".pnpm-store",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut skip_appdata: FastHashSet<String> = [
        "microsoft",
        "windows",
        "temp",
        "packages",
        "programs",
        "d3dscache",
        "crashdumps",
        "maint",
        "wsl",
        "nvidia",
        "nvidia corporation",
        "squirreltemp",
        "peerdistrep",
        "code",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut skip_r: FastHashSet<String> = [
        "code",
        "cargo",
        "cargo-build",
        "cargo-build-nightly",
        "rustup",
        "nuget",
        "sccache",
        "uv-cache",
        "npm-cache",
        "pnpm-store",
        "gradle",
    ]
    .into_iter()
    .chain(
        maint_core::config::catalog::SYSTEM_VOLUME_RESERVED_DIRS
            .iter()
            .copied(),
    )
    .map(str::to_owned)
    .collect();
    let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    let nuget_env = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from);
    let toolchain_roots = resolve_toolchain_store_roots_with_env(
        home,
        dev_root,
        cargo_env.as_deref(),
        rustup_env.as_deref(),
        nuget_env.as_deref(),
    );
    for env_p in [&cargo_env, &rustup_env, &nuget_env].into_iter().flatten() {
        if let Some(leaf) = env_p.file_name().and_then(|s| s.to_str()) {
            let low = leaf.trim().to_ascii_lowercase();
            if !low.is_empty() {
                if low.starts_with('.') {
                    skip_dot.insert(low.clone());
                }
                skip_appdata.insert(low.clone());
                skip_r.insert(low);
            }
        }
    }
    if let Some(leaf) = maint_core::global_config_plane_pool()
        .snapshot_for(&maint_core::resolve_maint_home(None, None).main_dir)
        .ok()
        .and_then(|s| {
            PathBuf::from(expand_env_vars(&s.network.profile.proxy_root))
                .file_name()
                .map(std::ffi::OsStr::to_os_string)
        })
        .and_then(|s| s.to_str().map(ToOwned::to_owned))
    {
        let low = leaf.trim().to_ascii_lowercase();
        if !low.is_empty() {
            skip_appdata.insert(low);
        }
    }
    let home_dir = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
    let adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &home_dir,
        &roam_app,
        None,
    );
    for ad in &adapters {
        if !ad.enabled {
            continue;
        }
        let id_low = ad.id.trim().to_ascii_lowercase();
        if !id_low.is_empty() {
            skip_appdata.insert(id_low);
        }
        for raw in ad.store_paths.iter().chain(ad.extra_cache_dirs.iter()) {
            let exp = expand_env_vars(raw.trim());
            if let Some(leaf) = Path::new(&exp).file_name().and_then(|s| s.to_str()) {
                let low = leaf.trim().to_ascii_lowercase();
                if low.starts_with('.') {
                    skip_dot.insert(low.clone());
                }
                if !low.is_empty() {
                    skip_appdata.insert(low.clone());
                    skip_r.insert(low);
                }
            }
        }
    }
    for raw in cfg
        .dormant_skip_extra
        .iter()
        .chain(policy.dev_drive_skip_dirs_extra.iter())
    {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if low.starts_with('.') {
            skip_dot.insert(low.clone());
        }
        skip_appdata.insert(low.clone());
        skip_r.insert(low);
    }

    let mut check_dirs: Vec<(String, PathBuf, &'static str)> = Vec::new();
    for ent in list_top_level_entries_win32(home) {
        if !ent.is_dir {
            continue;
        }
        let low = ent.name.to_ascii_lowercase();
        if ent.name.starts_with('.') && !skip_dot.contains(low.as_str()) {
            let p = home.join(&ent.name);
            if !is_toolchain_store_root(&p, &toolchain_roots) {
                check_dirs.push((format!("~\\{}", ent.name), p, "DotRoot"));
            }
        }
    }
    let mut scan_roots: Vec<(PathBuf, String, &'static str)> = vec![
        (
            PathBuf::from(localapp).join("Programs"),
            "Programs\\".to_owned(),
            "Programs",
        ),
        (
            PathBuf::from(localapp),
            "LocalAppData\\".to_owned(),
            "AppData",
        ),
        (PathBuf::from(appdata), "Roaming\\".to_owned(), "AppData"),
    ];
    if let Some(dr) = dev_root {
        let p = dr.to_string_lossy();
        let pfx = format!("{}\\", p.trim_end_matches(['\\', '/']));
        scan_roots.push((dr.to_path_buf(), pfx, "DevDrive"));
    }
    for (base, prefix, scope) in scan_roots {
        for ent in list_top_level_entries_win32(&base) {
            if !ent.is_dir {
                continue;
            }
            let low = ent.name.to_ascii_lowercase();
            let p = base.join(&ent.name);
            if is_toolchain_store_root(&p, &toolchain_roots) {
                continue;
            }
            if (scope == "DevDrive" && skip_r.contains(low.as_str()))
                || (scope != "DevDrive" && skip_appdata.contains(low.as_str()))
            {
                // Vendor/container wrappers may still house dormant tool/cache subdirectories at deeper levels.
                let is_container = (scope == "AppData"
                    && matches!(
                        low.as_str(),
                        "microsoft" | "google" | "adobe" | "jetbrains" | "tencent"
                    ))
                    || (scope == "DevDrive" && matches!(low.as_str(), "devtools" | "tools"));
                if is_container {
                    for sub in list_top_level_entries_win32(&p) {
                        if !sub.is_dir {
                            continue;
                        }
                        let sub_low = sub.name.to_ascii_lowercase();
                        if skip_appdata.contains(sub_low.as_str())
                            || skip_r.contains(sub_low.as_str())
                        {
                            continue;
                        }
                        let sp = p.join(&sub.name);
                        if !is_toolchain_store_root(&sp, &toolchain_roots) {
                            check_dirs.push((
                                format!("{prefix}{}\\{}", ent.name, sub.name),
                                sp,
                                scope,
                            ));
                        }
                    }
                }
                continue;
            }
            check_dirs.push((format!("{prefix}{}", ent.name), p, scope));
        }
    }

    let mut out: Vec<DormantToolEntry> = crate::pool::run_in_default_bounded_pool(|| {
        check_dirs
            .into_par_iter()
            .filter_map(|(label, p, scope)| {
                let stats = get_dir_stats_kernel(
                    &p,
                    KernelDirScanOpts {
                        compute_physical: false,
                        probe_wof_physical: false,
                        dedup_hardlinks: true,
                        ..Default::default()
                    },
                );
                if stats.logical_bytes < min_bytes {
                    return None;
                }
                let dt = if stats.max_write_ft > 0 {
                    maint_win32::filetime_to_datetime_utc(stats.max_write_ft)
                } else {
                    latest_write_age_days(&p, 3).1
                };
                let age_days = maint_win32::round_n(
                    ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
                    1,
                );
                if age_days < min_age_days {
                    return None;
                }
                Some(DormantToolEntry {
                    label,
                    path: p,
                    logical_bytes: stats.logical_bytes,
                    age_days,
                    dt,
                    scope,
                })
            })
            .collect()
    });
    out.sort_by_key(|a| std::cmp::Reverse(a.logical_bytes));
    out
}
