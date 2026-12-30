use super::kondo_collect::{
    CustomMarkerHit, MarkerHit, NestedCacheHit, collect_discovered_projects,
};
use super::{DiscoveredProject, PROJECT_MARKERS, resolve_toolchain_store_roots_with_env};
use maint_core::FastHashSet;
use maint_core::config::{Policy, expand_env_vars};
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, walk_kernel_tree_with,
};
use rayon::prelude::*;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[must_use]
pub fn is_kondo_skip_dir_public(name: &str) -> bool {
    is_kondo_skip_dir(name)
}

fn u16_eq_ascii_exact(slice: &[u16], ascii: &str) -> bool {
    let ab = ascii.as_bytes();
    slice.len() == ab.len()
        && slice
            .iter()
            .zip(ab.iter())
            .all(|(&w, &b)| w == u16::from(b))
}

const KONDO_STATIC_SKIP_DIRS: &[&str] = &[
    ".git",
    ".idea",
    ".vs",
    ".cargo",
    ".rustup",
    ".nuget",
    "site-packages",
];

fn is_kondo_skip_dir_entry(entry: &KernelEntryRef<'_>) -> bool {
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
    KONDO_STATIC_SKIP_DIRS
        .iter()
        .any(|d| u16_eq_ascii_exact(entry.name_u16, d))
}

fn ecosystem_for_nested_safe_cache_entry(entry: &KernelEntryRef<'_>) -> Option<&'static str> {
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
    KONDO_STATIC_SKIP_DIRS.contains(&name)
}

#[must_use]
pub fn is_toolchain_store_root(path: &Path, toolchain_roots: &FastHashSet<String>) -> bool {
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
    let mut pooled = maint_core::global_io_buffer_pool().acquire();
    let cap = pooled.len().min(32_768);
    let buf = &mut pooled[..cap];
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

/// Declarative `kondo`-inspired project discovery with kernel `DirVisitSink` prune-on-match.
#[must_use]
pub fn discover_dev_projects_kondo(policy: &Policy, home: &Path) -> Vec<DiscoveredProject> {
    discover_dev_projects_kondo_in(policy, home, None)
}

#[must_use]
pub fn discover_dev_projects_kondo_in(
    policy: &Policy,
    home: &Path,
    main_dir: Option<&Path>,
) -> Vec<DiscoveredProject> {
    discover_dev_projects_kondo_with_opts(
        policy,
        home,
        policy.autogc.dormant_include_nested_artifacts,
        main_dir,
    )
}

#[must_use]
pub fn discover_dev_projects_kondo_with_opts(
    policy: &Policy,
    home: &Path,
    include_nested_artifacts: bool,
    main_dir: Option<&Path>,
) -> Vec<DiscoveredProject> {
    let mut scan_roots: Vec<PathBuf> = policy
        .code_roots
        .iter()
        .map(|r| PathBuf::from(expand_env_vars(r)))
        .collect();
    let roam_app = maint_core::host_user_dirs().config_dir;
    let adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home,
        &roam_app,
        main_dir,
    );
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

#[derive(Default)]
struct KondoWalkHits {
    found: Vec<MarkerHit>,
    custom_found: Vec<CustomMarkerHit>,
    nested_caches: Vec<NestedCacheHit>,
}

#[derive(Default)]
struct KondoLocal {
    matched: Vec<usize>,
    leaf_memo: maint_core::FastHashMap<u64, bool>,
    found: Vec<MarkerHit>,
    custom_found: Vec<CustomMarkerHit>,
    nested_caches: Vec<NestedCacheHit>,
}

struct KondoProjectSink<'a> {
    toolchain_trie: &'a maint_core::PathPrefixTrie,
    index: &'a crate::marker_index::MarkerIndex<'a>,
    include_nested_artifacts: bool,
    out: std::sync::Mutex<KondoWalkHits>,
}

impl DirVisitSink for KondoProjectSink<'_> {
    type Local = KondoLocal;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        if is_kondo_skip_dir_entry(entry) {
            if self.include_nested_artifacts
                && let Some(eco) = ecosystem_for_nested_safe_cache_entry(entry)
            {
                local.nested_caches.push((entry.full_path(), eco));
            }
            return false;
        }
        let dir_path = entry.full_path();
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
        let mut materialized: Option<PathBuf> = None;
        let mut materialize = || {
            materialized
                .get_or_insert_with(|| entry.full_path())
                .clone()
        };
        self.index.resolve(entry.name_u16, &mut local.matched);
        for &id in &local.matched {
            if let Some(spec) = PROJECT_MARKERS.get(id) {
                local.found.push((materialize(), spec));
            } else {
                local
                    .custom_found
                    .push((materialize(), id - PROJECT_MARKERS.len()));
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

#[must_use]
pub fn discover_dev_projects_in_roots(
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

    let mut candidate_manifests: Vec<MarkerHit> = Vec::new();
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
    let mut custom_direct_hits: Vec<CustomMarkerHit> = Vec::new();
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

    let mut index = crate::marker_index::MarkerIndex::default();
    for (id, spec) in PROJECT_MARKERS.iter().enumerate() {
        for name in spec.manifest_names {
            index.add_name(name, id);
        }
        for ext in spec.manifest_exts {
            index.add_extension(ext, id);
        }
    }
    for (id, marker) in custom_markers.iter().enumerate() {
        if !marker.artifact_dir.trim().is_empty() {
            index.add_name(marker.marker_file.trim(), PROJECT_MARKERS.len() + id);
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
                    index: &index,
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

    collect_discovered_projects(
        candidate_manifests,
        parallel_hits,
        custom_direct_hits,
        custom_parallel_hits,
        nested_cache_hits,
        custom_markers,
        include_nested_artifacts,
    )
}
