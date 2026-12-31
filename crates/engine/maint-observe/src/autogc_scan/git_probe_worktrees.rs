//! Merged stale linked worktree & orphan empty worktree directory collectors.

use super::git_probe::{GitAutoGcScan, format_git_reason, sidecar_insert};
use super::git_probe_items::GitProbeRepoCtx;
use super::rules::{CandidateSpec, build_candidate};
use maint_core::FastHashSet;
use maint_core::config::catalog::{
    ACTION_KIND_GIT_MAINTAIN, ACTION_KIND_NONE, ACTION_KIND_REMOVE_PATHS_SIDECAR,
};
use maint_core::config::{Policy, expand_env_vars, normalize_win_path};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, list_top_level_entries_win32};
use maint_win32::git_probe::{
    WorktreeMergeState, current_windows_filetime, filetime_age_hours, maintenance_base,
    maintenance_binding, path_last_write_ft, read_repo_ref_oid, resolve_git_executable,
    verify_worktree_merged_and_clean_with_exe,
};
use maint_win32::os_env::metadata_is_reparse_or_symlink;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

/// Two-stage probe for clean linked worktrees already merged into the verified base and idle beyond threshold.
/// Always emits `safe_auto: false` so removing a live worktree requires explicit `--approve`.
pub(super) fn collect_merged_stale_worktrees(
    ctx: &GitProbeRepoCtx<'_>,
    policy: &Policy,
    now_ft: u64,
    out: &mut GitAutoGcScan,
    alloc_id: &mut impl FnMut() -> String,
) {
    let GitProbeRepoCtx {
        st,
        is_protected,
        locked_by_git,
        prot_by,
        repo_name,
    } = *ctx;
    if locked_by_git || is_protected {
        return;
    }
    let git_cfg = &policy.autogc.git_gc;
    let min_idle_h = git_cfg.resolved_stale_worktree_idle_hours();
    let min_report_bytes = git_cfg.resolved_stale_worktree_min_report_bytes();
    if st.worktrees.is_empty() {
        return;
    }
    let Some(git_exe) = resolve_git_executable(policy) else {
        return;
    };
    let Some(base) = maintenance_base(&st.repo_root, policy) else {
        return;
    };
    let base_oid = read_repo_ref_oid(&st.git_dir, &base);
    for wt in &st.worktrees {
        if !wt.target_alive || wt.locked || wt.unsafe_target {
            continue;
        }
        let Some(ref wt_root) = wt.worktree_root else {
            continue;
        };
        if !wt_root.is_dir() {
            continue;
        }
        let idle_h = filetime_age_hours(now_ft, wt.latest_write_ft);
        if idle_h < min_idle_h {
            continue;
        }
        let bytes = get_dir_stats_kernel_simple(wt_root, true).physical_bytes;
        if bytes < min_report_bytes {
            continue;
        }
        let Some((branch, oid)) =
            maintenance_binding(&st.repo_root, wt_root, &wt.name, &base, policy)
        else {
            continue;
        };
        let fast_tip_match = base_oid.as_ref() == Some(&oid);
        let merge_state =
            verify_worktree_merged_and_clean_with_exe(&git_exe, &st.repo_root, wt_root, &[&base]);
        let WorktreeMergeState::CleanMerged { base_ref } = merge_state else {
            continue;
        };
        let id = alloc_id();
        out.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "GitRepoBloat",
            path: wt_root,
            total_bytes_for_display: bytes,
            title: format!("Git Merged Stale Worktree ({}): {repo_name}", wt.name),
            reclaimable_bytes: bytes,
            safe_auto: false,
            locked: false,
            action_kind: if is_protected {
                ACTION_KIND_NONE
            } else {
                ACTION_KIND_GIT_MAINTAIN
            },
            reason: format_git_reason(
                prot_by,
                st.lock_reason.as_deref(),
                format!(
                    "Clean worktree merged into {base_ref}{} and idle {:.1}h ({:.1} MiB); requires --approve",
                    if fast_tip_match { " (exact tip)" } else { "" },
                    round_n(idle_h, 1),
                    bytes as f64 / 1_048_576.0
                ),
            ),
            action_meta: json!({
                "subKind": "merged_stale_worktree",
                "mode": "remove_worktree",
                "repoRoot": st.repo_root.display().to_string(),
                "worktreeRoot": wt_root.display().to_string(),
                "worktreeName": wt.name,
                "baseRef": base_ref,
                "headOid":oid,"branch":branch,
                "idleHours": round_n(idle_h, 1),
                "protectedBy": prot_by,
            }),
        }));
    }
}

/// Scan `git_gc.worktree_parent_roots` one level deep for empty, unregistered orphan directories.
pub(super) fn collect_orphan_empty_worktree_dirs(
    policy: &Policy,
    registered_roots_lower: &FastHashSet<String>,
    out: &mut GitAutoGcScan,
    alloc_id: &mut impl FnMut() -> String,
) {
    let git_cfg = &policy.autogc.git_gc;
    if git_cfg.worktree_parent_roots.is_empty() {
        return;
    }
    let min_idle_h = git_cfg.resolved_orphan_dir_idle_hours();
    let now_ft = current_windows_filetime();
    let mut orphan_paths: Vec<String> = Vec::new();
    let mut seen: FastHashSet<String> = FastHashSet::default();

    for raw_root in &git_cfg.worktree_parent_roots {
        let t = raw_root.trim();
        if t.is_empty() {
            continue;
        }
        let parent = PathBuf::from(expand_env_vars(t));
        if !parent.is_dir() {
            continue;
        }
        if fs::symlink_metadata(&parent)
            .map(|m| metadata_is_reparse_or_symlink(&m))
            .unwrap_or(true)
        {
            continue;
        }
        for ent in list_top_level_entries_win32(&parent) {
            if !ent.is_dir {
                continue;
            }
            let child = parent.join(&ent.name);
            if policy.is_protected_path(&child) {
                continue;
            }
            if fs::symlink_metadata(&child)
                .map(|m| metadata_is_reparse_or_symlink(&m))
                .unwrap_or(true)
            {
                continue;
            }
            let norm = normalize_win_path(&child).to_ascii_lowercase();
            if norm.is_empty() || registered_roots_lower.contains(&norm) || !seen.insert(norm) {
                continue;
            }
            if child.join(".git").exists() {
                continue;
            }
            let is_empty = fs::read_dir(&child)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false);
            if !is_empty {
                continue;
            }
            let idle_h = filetime_age_hours(now_ft, path_last_write_ft(&child));
            if idle_h < min_idle_h {
                continue;
            }
            orphan_paths.push(child.display().to_string());
        }
    }

    if orphan_paths.is_empty() {
        return;
    }
    orphan_paths.sort();
    let count = orphan_paths.len();
    let display_bytes = (count as u64).saturating_mul(4096);
    let anchor = PathBuf::from(&orphan_paths[0]);
    let id = alloc_id();
    sidecar_insert(&mut out.sidecar, &id, orphan_paths);
    out.candidates.push(build_candidate(CandidateSpec {
        id: id.clone(),
        category: "GitRepoBloat",
        path: &anchor,
        total_bytes_for_display: display_bytes,
        title: format!("Orphan Empty Worktree Dirs ({count})"),
        reclaimable_bytes: display_bytes,
        safe_auto: git_cfg.safe_auto_clean_orphan_empty_dirs,
        locked: false,
        action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        reason: format!(
            "Detected {count} empty unregistered directory(ies) under worktree_parent_roots idle >= {min_idle_h:.1}h"
        ),
        action_meta: json!({
            "subKind": "orphan_empty_worktree_dir",
            "dirCount": count,
            "sidecarRef": format!("autogc-paths.json#{id}"),
        }),
    }));
}
