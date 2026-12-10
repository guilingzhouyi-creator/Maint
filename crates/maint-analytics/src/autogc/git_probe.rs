//! Opt-in Win32 kernel `.git` repository bloat probe and safe incremental maintenance planner.

use super::ecosystem::GcRootsIndex;
use super::rules::{build_candidate, CandidateSpec};
use super::runner::AutoGcCandidate;
use super::scanners::{
    discover_dev_projects_in_roots, is_kondo_skip_dir_public, DiscoveredProject,
};
use maint_core::config::catalog::{
    ACTION_KIND_GIT_MAINTAIN, ACTION_KIND_NONE, ACTION_KIND_REMOVE_PATHS_SIDECAR,
};
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel_simple, walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts,
    KernelEntryRef,
};
use maint_win32::git_probe::{
    current_windows_filetime, filetime_age_hours, has_active_git_process_for_repo,
    probe_git_dir_kernel, GitDirKernelStats,
};
use maint_win32::memory_pdh::round_n;
use rayon::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct GitRepoDiscoverySink<'a> {
    vcs_dirs: &'a [String],
    scan_nested_repos: bool,
    out: Mutex<Vec<(PathBuf, PathBuf)>>,
}

#[derive(Default)]
struct GitRepoDiscoveryLocal {
    found: Vec<(PathBuf, PathBuf)>,
    repo_parents: FastHashSet<PathBuf>,
}

impl DirVisitSink for GitRepoDiscoverySink<'_> {
    type Local = GitRepoDiscoveryLocal;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let name_os = OsString::from_wide(entry.name_u16);
        let nm = name_os.to_string_lossy();
        if self.vcs_dirs.iter().any(|v| nm.eq_ignore_ascii_case(v)) {
            let vcs_dir = entry.parent_dir.join(&name_os);
            if !self.scan_nested_repos {
                local.repo_parents.insert(entry.parent_dir.to_path_buf());
            }
            local.found.push((entry.parent_dir.to_path_buf(), vcs_dir));
            return false;
        }
        if !self.scan_nested_repos && local.repo_parents.contains(entry.parent_dir) {
            return false;
        }
        !is_kondo_skip_dir_public(&nm)
    }

    fn on_file(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) {}

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut g) = self.out.lock() {
            for l in locals {
                g.extend(l.found);
            }
        }
    }
}

/// Discover Git repositories (`<repo_root>`, `<repo_root>/.git`) beneath configured `code_roots`
/// and optional `autogc.git_gc.extra_repo_roots` without traversing build artifacts.
#[must_use]
pub fn discover_git_repositories(policy: &Policy) -> Vec<(PathBuf, PathBuf)> {
    let vcs_dirs = policy.autogc.git_gc.resolved_vcs_dirs();
    let max_depth = policy.autogc.git_gc.resolved_max_discovery_depth();
    let scan_nested_repos = policy.autogc.git_gc.scan_nested_repos;
    let mut roots: Vec<PathBuf> = Vec::new();
    for raw in policy
        .code_roots
        .iter()
        .chain(policy.autogc.git_gc.extra_repo_roots.iter())
    {
        let p = PathBuf::from(expand_env_vars(raw.trim()));
        if p.is_dir() && !roots.iter().any(|existing| existing == &p) {
            roots.push(p);
        }
    }

    let raw_hits: Vec<(PathBuf, PathBuf)> =
        maint_sessions::pool::run_in_default_bounded_pool(|| {
            roots
                .into_par_iter()
                .flat_map(|root| {
                    let sink = GitRepoDiscoverySink {
                        vcs_dirs: &vcs_dirs,
                        scan_nested_repos,
                        out: Mutex::new(Vec::new()),
                    };
                    walk_kernel_tree_with(
                        &root,
                        KernelDirScanOpts {
                            compute_physical: false,
                            probe_wof_physical: false,
                            dedup_hardlinks: false,
                            max_tracked_file_ids: 0,
                            max_depth: Some(max_depth),
                        },
                        1,
                        true,
                        &sink,
                    );
                    sink.out.into_inner().unwrap_or_default()
                })
                .collect()
        });

    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut repos = Vec::with_capacity(raw_hits.len());
    for (repo_root, vcs_dir) in raw_hits {
        let key = normalize_win_path(&vcs_dir).to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            repos.push((repo_root, vcs_dir));
        }
    }
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    repos
}

#[derive(Debug, Default)]
pub(super) struct GitAutoGcScan {
    pub candidates: Vec<AutoGcCandidate>,
    pub sidecar: BTreeMap<String, Vec<String>>,
    pub linked_worktree_projects: Vec<DiscoveredProject>,
}

/// Probe discovered Git repositories and translate bloat/dead-worktree/temp-pack findings into `AutoGcCandidate`s.
#[must_use]
pub(super) fn scan_git_repositories_for_autogc(
    policy: &Policy,
    home: &Path,
    gc_roots: &GcRootsIndex,
    include_protected_readonly: bool,
    existing_projects: &[DiscoveredProject],
    alloc_id: &mut impl FnMut() -> String,
) -> GitAutoGcScan {
    let git_cfg = &policy.autogc.git_gc;
    let repos = discover_git_repositories(policy);
    if repos.is_empty() {
        return GitAutoGcScan::default();
    }

    let now_ft = current_windows_filetime();
    let stats_list: Vec<GitDirKernelStats> =
        maint_sessions::pool::run_in_default_bounded_pool(|| {
            repos
                .into_par_iter()
                .map(|(repo_root, git_dir)| probe_git_dir_kernel(&repo_root, &git_dir, now_ft))
                .collect()
        });

    let loose_thresh = git_cfg.resolved_loose_object_threshold();
    let pack_thresh = git_cfg.resolved_pack_fragment_threshold();
    let min_idle_h = git_cfg.resolved_min_idle_hours();
    let tmp_min_age_h = git_cfg.resolved_tmp_min_age_hours();
    let min_report_bytes = git_cfg.resolved_min_report_bytes();

    let mut out = GitAutoGcScan::default();
    let mut alive_worktree_roots: Vec<PathBuf> = Vec::new();
    let existing_roots: FastHashSet<String> = existing_projects
        .iter()
        .map(|p| normalize_win_path(&p.root_dir).to_ascii_lowercase())
        .collect();

    for st in stats_list {
        let prot_by: Option<&'static str> = if policy.is_protected_path(&st.repo_root) {
            Some("protected_prefixes")
        } else if gc_roots.is_protected(&st.repo_root) {
            Some("gc_protected_roots")
        } else {
            None
        };
        if prot_by.is_some() && !include_protected_readonly {
            continue;
        }

        let is_protected = prot_by.is_some();
        let active_tmp_in_flight = st
            .tmp_pack_entries
            .iter()
            .chain(st.lfs_tmp_entries.iter())
            .any(|e| e.age_hours < 0.25);
        let locked_by_git = st.lock_reason.is_some()
            || active_tmp_in_flight
            || has_active_git_process_for_repo(&st.repo_root);
        let idle_hours = filetime_age_hours(now_ft, st.latest_write_ft);
        let repo_name = st
            .repo_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo");

        // 1. Collect alive external linked worktree roots for optional artifact probing
        if git_cfg.scan_linked_worktree_artifacts {
            for wt in &st.worktrees {
                if wt.target_alive && !wt.unsafe_target {
                    if let Some(ref wt_root) = wt.worktree_root {
                        let key = normalize_win_path(wt_root).to_ascii_lowercase();
                        if !key.is_empty()
                            && !existing_roots.contains(&key)
                            && wt_root.is_dir()
                            && !alive_worktree_roots
                                .iter()
                                .any(|p| normalize_win_path(p).eq_ignore_ascii_case(&key))
                        {
                            alive_worktree_roots.push(wt_root.clone());
                        }
                    }
                }
            }
        }

        // 2. Dead linked worktree admin dirs
        let dead_wts: Vec<&maint_win32::git_probe::GitWorktreeEntry> = st
            .worktrees
            .iter()
            .filter(|w| !w.target_alive && !w.locked && !w.unsafe_target)
            .collect();
        if !dead_wts.is_empty() {
            let mut dead_bytes = 0u64;
            let mut dead_paths = Vec::with_capacity(dead_wts.len());
            let mut dead_names = Vec::with_capacity(dead_wts.len());
            let wt_parent = st.git_dir.join("worktrees");
            for w in &dead_wts {
                if w.admin_dir.starts_with(&wt_parent) && w.admin_dir.is_dir() {
                    dead_bytes = dead_bytes.saturating_add(
                        get_dir_stats_kernel_simple(&w.admin_dir, true)
                            .physical_bytes
                            .max(4096),
                    );
                    dead_paths.push(w.admin_dir.display().to_string());
                    dead_names.push(w.name.clone());
                }
            }
            if !dead_paths.is_empty() {
                let id = alloc_id();
                let safe_auto =
                    !is_protected && !locked_by_git && git_cfg.safe_auto_prune_dead_worktrees;
                let action_kind = if is_protected {
                    ACTION_KIND_NONE
                } else {
                    sidecar_insert(&mut out.sidecar, &id, dead_paths);
                    ACTION_KIND_REMOVE_PATHS_SIDECAR
                };
                out.candidates.push(build_candidate(CandidateSpec {
                    id,
                    category: "GitRepoBloat",
                    title: format!("Git 死链 Worktree ({}): {}", dead_names.len(), repo_name),
                    path: &st.git_dir,
                    total_bytes_for_display: dead_bytes,
                    reclaimable_bytes: if is_protected { 0 } else { dead_bytes },
                    safe_auto,
                    locked: is_protected || locked_by_git,
                    reason: format_git_reason(
                        prot_by,
                        st.lock_reason.as_deref(),
                        format!(
                            "检测到 {} 个目标目录已不存在的死链 worktree: {}",
                            dead_names.len(),
                            dead_names.join(", ")
                        ),
                    ),
                    action_kind,
                    action_meta: json!({
                        "subKind": "dead_worktrees",
                        "repoRoot": st.repo_root.display().to_string(),
                        "deadWorktrees": dead_names,
                        "protectedBy": prot_by,
                    }),
                }));
            }
        }

        // 3. Stale interrupted tmp_pack_* / lfs/tmp files
        let stale_tmps: Vec<&maint_win32::git_probe::GitTempFileEntry> = st
            .tmp_pack_entries
            .iter()
            .chain(st.lfs_tmp_entries.iter())
            .filter(|e| e.age_hours >= tmp_min_age_h)
            .collect();
        if !stale_tmps.is_empty() {
            let stale_bytes: u64 = stale_tmps.iter().map(|e| e.bytes).sum();
            let stale_paths: Vec<String> = stale_tmps
                .iter()
                .map(|e| e.path.display().to_string())
                .collect();
            let id = alloc_id();
            let safe_auto = !is_protected && !locked_by_git && git_cfg.safe_auto_clean_tmp_objects;
            let action_kind = if is_protected {
                ACTION_KIND_NONE
            } else {
                sidecar_insert(&mut out.sidecar, &id, stale_paths);
                ACTION_KIND_REMOVE_PATHS_SIDECAR
            };
            out.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "GitRepoBloat",
                title: format!("Git 中断临时对象 ({}): {}", stale_tmps.len(), repo_name),
                path: &st.git_dir,
                total_bytes_for_display: stale_bytes,
                reclaimable_bytes: if is_protected { 0 } else { stale_bytes },
                safe_auto,
                locked: is_protected || locked_by_git,
                reason: format_git_reason(
                    prot_by,
                    st.lock_reason.as_deref(),
                    format!(
                        "发现 {} 个超 {:.1}h 未更新的 tmp_pack/lfs 临时对象",
                        stale_tmps.len(),
                        tmp_min_age_h
                    ),
                ),
                action_kind,
                action_meta: json!({
                    "subKind": "stale_tmp_objects",
                    "repoRoot": st.repo_root.display().to_string(),
                    "fileCount": stale_tmps.len(),
                    "protectedBy": prot_by,
                }),
            }));
        }

        // 4. Excessive loose objects or fragmented multi-packs -> safe incremental repack
        let obj_bytes = st.loose_bytes.saturating_add(st.pack_bytes);
        let needs_repack = st.loose_objects >= loose_thresh
            || (st.pack_files >= pack_thresh && obj_bytes >= min_report_bytes);
        if needs_repack {
            let gc_log_blocked = st.gc_log_bytes > 0;
            let idle_ready = idle_hours >= min_idle_h;
            let can_mutate = !is_protected && !locked_by_git && !gc_log_blocked;
            let safe_auto = can_mutate && idle_ready && git_cfg.safe_auto_repack_loose;
            let est_reclaim = if can_mutate { st.loose_bytes / 2 } else { 0 };
            let id = alloc_id();
            out.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "GitRepoBloat",
                title: format!(
                    "Git 松散对象/碎片 Pack ({} loose, {} packs): {}",
                    st.loose_objects, st.pack_files, repo_name
                ),
                path: &st.git_dir,
                total_bytes_for_display: obj_bytes,
                reclaimable_bytes: est_reclaim,
                safe_auto,
                locked: is_protected || locked_by_git || gc_log_blocked,
                reason: format_git_reason(
                    prot_by,
                    st.lock_reason.as_deref(),
                    if gc_log_blocked {
                        format!(
                            "objects 累计 {} 松散对象 / {} packs，但存在 gc.log 异常，仅报告不自动 repack",
                            st.loose_objects, st.pack_files
                        )
                    } else {
                        format!(
                            "objects 含 {} 个松散对象 ({:.1} MB) 与 {} 个 pack，最近空闲 {:.1}h (安全增量 repack，不使用 --prune=now)",
                            st.loose_objects,
                            st.loose_bytes as f64 / 1_048_576.0,
                            st.pack_files,
                            round_n(idle_hours, 1)
                        )
                    },
                ),
                action_kind: if can_mutate {
                    ACTION_KIND_GIT_MAINTAIN
                } else {
                    ACTION_KIND_NONE
                },
                action_meta: json!({
                    "subKind": "incremental_repack",
                    "repoRoot": st.repo_root.display().to_string(),
                    "mode": "incremental_repack",
                    "looseObjects": st.loose_objects,
                    "looseMb": round_n(st.loose_bytes as f64 / 1_048_576.0, 1),
                    "packFiles": st.pack_files,
                    "idleHours": round_n(idle_hours, 1),
                    "hasGcLog": gc_log_blocked,
                    "protectedBy": prot_by,
                }),
            }));
        }

        // 5. Large LFS object store advisory (never auto-deleted)
        if st.lfs_objects_bytes >= min_report_bytes {
            let id = alloc_id();
            out.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "GitRepoBloat",
                title: format!(
                    "Git LFS 对象缓存 ({:.1} MB): {}",
                    st.lfs_objects_bytes as f64 / 1_048_576.0,
                    repo_name
                ),
                path: &st.git_dir,
                total_bytes_for_display: st.lfs_objects_bytes,
                reclaimable_bytes: 0,
                safe_auto: false,
                locked: true,
                reason: format_git_reason(
                    prot_by,
                    st.lock_reason.as_deref(),
                    format!(
                        "只报不自动删; .git/lfs/objects 占用 {:.1} MB ({} 文件)，确认远程同步后可手动执行 git lfs prune --verify-remote",
                        st.lfs_objects_bytes as f64 / 1_048_576.0,
                        st.lfs_objects_count
                    ),
                ),
                action_kind: ACTION_KIND_NONE,
                action_meta: json!({
                    "subKind": "lfs_objects_advisory",
                    "repoRoot": st.repo_root.display().to_string(),
                    "lfsObjectsCount": st.lfs_objects_count,
                    "lfsObjectsMb": round_n(st.lfs_objects_bytes as f64 / 1_048_576.0, 1),
                    "protectedBy": prot_by,
                }),
            }));
        }
    }

    if !alive_worktree_roots.is_empty() {
        out.linked_worktree_projects =
            discover_dev_projects_in_roots(policy, home, &alive_worktree_roots, false);
    }
    out
}

fn sidecar_insert(sidecar: &mut BTreeMap<String, Vec<String>>, id: &str, paths: Vec<String>) {
    sidecar.insert(id.to_owned(), paths);
}

fn format_git_reason(prot_by: Option<&str>, lock_reason: Option<&str>, base: String) -> String {
    if let Some(pb) = prot_by {
        format!("[只读-受 {pb} 保护] {base}")
    } else if let Some(lk) = lock_reason {
        format!("[已锁定: {lk}] {base}")
    } else {
        base
    }
}
