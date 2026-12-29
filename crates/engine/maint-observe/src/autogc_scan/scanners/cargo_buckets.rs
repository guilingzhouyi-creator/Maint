use super::super::cargo_pruner;
use super::{DiscoveredProject, LiveCargoProject, discover_dev_projects_kondo};
use maint_core::FastHashSet;
use maint_core::config::Policy;
use maint_win32::filesystem_ntfs::list_top_level_entries_win32;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[must_use]
pub fn build_live_cargo_projects_from(discovered: &[DiscoveredProject]) -> Vec<LiveCargoProject> {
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

#[must_use]
pub fn discover_live_cargo_projects(policy: &Policy, home: &Path) -> Vec<LiveCargoProject> {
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
            if let Some((stem, _)) = nm.rsplit_once('-')
                && !stem.is_empty()
            {
                seen.insert(stem.to_owned());
            }
        }
    }
    let deps_dir = profile_dir.join("deps");
    if let Ok(rd) = fs::read_dir(&deps_dir) {
        for ent in rd.flatten() {
            let nm = ent.file_name().to_string_lossy().into_owned();
            if (nm.ends_with(".pdb") || nm.ends_with(".exe"))
                && !nm.starts_with("lib")
                && let Some((stem, _)) = nm.rsplit_once('-')
                && !stem.is_empty()
            {
                seen.insert(stem.to_owned());
            }
        }
    }
    // Cargo's newer `build-dir` layout places crate folders directly under `<profile>/build/<crate>/<hash>/`.
    let build_dir = profile_dir.join("build");
    if let Ok(rd) = fs::read_dir(&build_dir) {
        for ent in rd.flatten() {
            if !ent.path().is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if !nm.is_empty() {
                seen.insert(nm);
            }
        }
    }
}

#[must_use]
pub fn bucket_top_level_crates(bucket: &Path) -> Vec<String> {
    let mut seen = FastHashSet::default();
    for prof in cargo_pruner::collect_cargo_profile_dirs(bucket) {
        collect_crates_from_profile_dir(&prof, &mut seen);
    }
    let mut names: Vec<String> = seen.into_iter().collect();
    names.sort();
    names
}

fn is_cargo_profile_marker_dir(dir: &Path) -> bool {
    dir.join(".fingerprint").is_dir()
        || dir.join("deps").is_dir()
        || dir.join("build").is_dir()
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

/// Discover Cargo `target` / build bucket roots under `<dev_root>\cargo-build` across nesting depths (`1..=6`).
#[must_use]
pub fn discover_cargo_build_buckets(cargo_build_root: &Path) -> Vec<PathBuf> {
    const MAX_BUCKET_SCAN_DEPTH: usize = 6;
    if !cargo_build_root.is_dir() {
        return Vec::new();
    }
    let mut buckets = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(cargo_build_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = list_top_level_entries_win32(&dir);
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

    let mut profile_dirs = cargo_pruner::collect_cargo_profile_dirs(bucket);
    for std_prof in ["debug", "release"] {
        let cand = bucket.join(std_prof);
        if cand.is_dir() && !profile_dirs.contains(&cand) {
            profile_dirs.push(cand);
        }
    }
    for prof_dir in profile_dirs {
        let mut dep_files: Vec<PathBuf> = Vec::new();
        let deps_dir = prof_dir.join("deps");
        if let Ok(rd) = fs::read_dir(&deps_dir) {
            for ent in rd.flatten() {
                if dep_files.len() >= 64 {
                    break;
                }
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("d") {
                    dep_files.push(p);
                }
            }
        }
        // Fallback for Cargo's newer `build-dir` layout (`<profile>/build/<crate>/<hash>/out/*.d`).
        if dep_files.is_empty()
            && let Ok(crates_rd) = fs::read_dir(prof_dir.join("build"))
        {
            for crate_ent in crates_rd.flatten() {
                if dep_files.len() >= 64 {
                    break;
                }
                let crate_dir = crate_ent.path();
                if !crate_dir.is_dir() {
                    continue;
                }
                let Ok(hash_rd) = fs::read_dir(&crate_dir) else {
                    continue;
                };
                for hash_ent in hash_rd.flatten() {
                    if dep_files.len() >= 64 {
                        break;
                    }
                    let out_dir = hash_ent.path().join("out");
                    let Ok(out_rd) = fs::read_dir(&out_dir) else {
                        continue;
                    };
                    for out_ent in out_rd.flatten() {
                        let p = out_ent.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("d") {
                            dep_files.push(p);
                            if dep_files.len() >= 64 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        for p in dep_files {
            visited += 1;
            if visited >= 400 || checked >= 32 {
                break;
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
        .filter(|&(_, &cnt)| cnt > 0)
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

#[must_use]
pub fn resolve_bucket_workspace_hint_with_crates(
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

#[must_use]
pub fn resolve_bucket_workspace_hint(
    bucket: &Path,
    projects: &[LiveCargoProject],
    dev_drive_low: Option<&str>,
) -> Option<(String, PathBuf)> {
    resolve_bucket_workspace_hint_with_crates(bucket, projects, dev_drive_low).0
}
