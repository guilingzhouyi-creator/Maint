use super::{DiscoveredProject, ProjectMarkerSpec};
use maint_core::FastHashSet;
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) type MarkerHit = (PathBuf, &'static ProjectMarkerSpec);
pub(super) type CustomMarkerHit = (PathBuf, usize);
pub(super) type NestedCacheHit = (PathBuf, &'static str);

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

fn read_head_utf8(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read;
    let mut f = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; cap];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_cargo_manifest_info(mf: &Path, fallback: &str) -> (String, bool) {
    let Some(raw) = read_head_utf8(mf, 16 * 1024) else {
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
        if in_pkg
            && tr.starts_with("name")
            && let Some((_, rhs)) = tr.split_once('=')
        {
            let clean = rhs.trim().trim_matches('"').trim_matches('\'');
            if !clean.is_empty() {
                return (clean.to_owned(), is_ws);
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
        .map(UtcTimestamp::from)
        .unwrap_or_else(UtcTimestamp::now);
    round_n(
        ((UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
        1,
    )
}

pub(super) fn collect_discovered_projects(
    candidate_manifests: Vec<MarkerHit>,
    parallel_hits: Vec<MarkerHit>,
    custom_direct_hits: Vec<CustomMarkerHit>,
    custom_parallel_hits: Vec<CustomMarkerHit>,
    nested_cache_hits: Vec<NestedCacheHit>,
    custom_markers: &[maint_core::config::CustomProjectMarkerSpec],
    include_nested_artifacts: bool,
) -> Vec<DiscoveredProject> {
    let mut extra_custom_projects: Vec<DiscoveredProject> = Vec::new();
    let mut seen_custom: FastHashSet<String> = FastHashSet::default();
    for (mpath, c_idx) in custom_direct_hits.into_iter().chain(custom_parallel_hits) {
        let Some(cm) = custom_markers.get(c_idx) else {
            continue;
        };
        let Some(proj_root) = mpath.parent() else {
            continue;
        };
        let apath = proj_root.join(cm.artifact_dir.trim());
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

    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut non_ws_node_roots: Vec<PathBuf> = Vec::new();
    let mut py_roots: Vec<PathBuf> = Vec::new();
    let mut projects = Vec::new();
    for (_, mf_path, spec) in all_hits_depth {
        let Some(parent) = mf_path.parent() else {
            continue;
        };
        if (!include_nested_artifacts
            && spec.ecosystem == "node"
            && non_ws_node_roots
                .iter()
                .any(|r| parent != r.as_path() && parent.starts_with(r)))
            || (!include_nested_artifacts
                && spec.ecosystem == "python"
                && py_roots
                    .iter()
                    .any(|r| parent != r.as_path() && parent.starts_with(r)))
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
            let is_ws =
                read_head_utf8(&mf_path, 16 * 1024).is_some_and(|s| s.contains("\"workspaces\""));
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
