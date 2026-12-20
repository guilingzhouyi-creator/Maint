//! Single-level scanner for isolated Cargo target directories (e.g. `<parent>/target-*`).

use maint_core::FastHashSet;
use maint_core::config::{Policy, expand_env_vars, normalize_win_path};
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, is_file_locked, list_top_level_entries_win32,
    walk_kernel_tree_with,
};
use maint_win32::git_probe::{
    current_windows_filetime, filetime_age_hours, has_active_cargo_process_for_path,
    path_last_write_ft,
};
use maint_win32::os_env::metadata_is_reparse_or_symlink;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct IsolatedCargoTargetHit {
    pub path: PathBuf,
    pub parent: PathBuf,
    pub physical_bytes: u64,
    pub idle_hours: f64,
    pub is_empty: bool,
    pub has_cargo_marker: bool,
    pub locked: bool,
    pub is_active_env_target: bool,
    pub eligible_by_size_or_empty: bool,
    pub safe_auto: bool,
}

#[derive(Debug, Default)]
pub struct IsolatedTargetsScan {
    pub hits: Vec<IsolatedCargoTargetHit>,
    pub total_bytes: u64,
    pub min_report_bytes: u64,
    pub total_warn_bytes: u64,
    pub total_warn_triggered: bool,
}

#[derive(Default)]
struct TargetStatsLocal {
    physical_bytes: u64,
    latest_write_ft: u64,
    seen_ids: FastHashSet<(u32, u128)>,
}

struct TargetStatsSink {
    out: Mutex<(u64, u64)>,
}

impl DirVisitSink for TargetStatsSink {
    type Local = TargetStatsLocal;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        if entry.last_write_ft > local.latest_write_ft {
            local.latest_write_ft = entry.last_write_ft;
        }
        (entry.attributes & maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32) == 0
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if entry.last_write_ft > local.latest_write_ft {
            local.latest_write_ft = entry.last_write_ft;
        }
        if entry.file_id_128 != 0
            && local.seen_ids.len() < 250_000
            && !local
                .seen_ids
                .insert((entry.volume_serial, entry.file_id_128))
        {
            return;
        }
        let eff = if entry.physical_bytes > 0 {
            entry.physical_bytes
        } else {
            entry.logical_eof
        };
        local.physical_bytes = local.physical_bytes.saturating_add(eff);
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut g) = self.out.lock() {
            for l in locals {
                g.0 = g.0.saturating_add(l.physical_bytes);
                if l.latest_write_ft > g.1 {
                    g.1 = l.latest_write_ft;
                }
            }
        }
    }
}

fn is_profile_marker_dir(dir: &Path) -> bool {
    dir.join(".fingerprint").is_dir()
        || dir.join("deps").is_dir()
        || dir.join("incremental").is_dir()
}

fn looks_like_triple_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("-windows-")
        || low.contains("-unknown-")
        || low.contains("-pc-")
        || low.contains("-linux-")
        || low.contains("-apple-")
        || low.contains("-android")
        || low.contains("-wasi")
}

fn dir_has_cargo_marker(dir: &Path) -> bool {
    if dir.join(".cargo-lock").is_file()
        || dir.join(".rustc_info.json").is_file()
        || dir.join("CACHEDIR.TAG").is_file()
    {
        return true;
    }
    for ent in list_top_level_entries_win32(dir) {
        if !ent.is_dir {
            continue;
        }
        let child = dir.join(&ent.name);
        if is_profile_marker_dir(&child) {
            return true;
        }
        if looks_like_triple_name(&ent.name)
            && list_top_level_entries_win32(&child)
                .into_iter()
                .any(|gc| gc.is_dir && is_profile_marker_dir(&child.join(&gc.name)))
        {
            return true;
        }
    }
    false
}

/// Scan `policy.autogc.extra_cargo_target_parents` one level deep for isolated Cargo target directories.
#[must_use]
pub fn scan_isolated_cargo_targets(policy: &Policy) -> IsolatedTargetsScan {
    let cfg = &policy.autogc;
    if cfg.extra_cargo_target_parents.is_empty() {
        return IsolatedTargetsScan::default();
    }
    let prefixes = cfg.resolved_isolated_target_prefixes();
    let min_idle_h = cfg.resolved_isolated_target_min_idle_hours();
    let empty_idle_h = cfg.resolved_isolated_target_empty_idle_hours();
    let min_report_bytes = cfg.resolved_isolated_target_min_report_bytes();
    let total_warn_bytes = cfg.resolved_isolated_target_total_warn_bytes();
    let active_env_norm = std::env::var("CARGO_TARGET_DIR")
        .ok()
        .map(|v| normalize_win_path(Path::new(v.trim())).to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen_norm: FastHashSet<String> = FastHashSet::default();
    for raw_parent in &cfg.extra_cargo_target_parents {
        let t = raw_parent.trim();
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
            let name_low = ent.name.to_ascii_lowercase();
            if !prefixes
                .iter()
                .any(|pfx| name_low.starts_with(&pfx.to_ascii_lowercase()))
            {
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
            let key = normalize_win_path(&child).to_ascii_lowercase();
            if !key.is_empty() && seen_norm.insert(key) {
                candidates.push((parent.clone(), child));
            }
        }
    }

    if candidates.is_empty() {
        return IsolatedTargetsScan {
            min_report_bytes,
            total_warn_bytes,
            ..Default::default()
        };
    }

    let now_ft = current_windows_filetime();
    let mut hits: Vec<IsolatedCargoTargetHit> = crate::pool::run_in_default_bounded_pool(|| {
        candidates
            .into_par_iter()
            .filter_map(|(parent, path)| {
                let is_empty = fs::read_dir(&path)
                    .map(|mut rd| rd.next().is_none())
                    .unwrap_or(false);
                let has_cargo_marker = !is_empty && dir_has_cargo_marker(&path);
                if !is_empty && !has_cargo_marker {
                    return None;
                }
                let root_ft = path_last_write_ft(&path);
                let (physical_bytes, latest_ft) = if is_empty {
                    (0u64, root_ft)
                } else {
                    let sink = TargetStatsSink {
                        out: Mutex::new((0, root_ft)),
                    };
                    walk_kernel_tree_with(
                        &path,
                        KernelDirScanOpts {
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 250_000,
                            max_depth: None,
                        },
                        1,
                        true,
                        &sink,
                    );
                    sink.out.into_inner().unwrap_or((0, root_ft))
                };
                let idle_hours = filetime_age_hours(now_ft, latest_ft);
                let norm = normalize_win_path(&path).to_ascii_lowercase();
                let is_active_env_target = active_env_norm
                    .as_deref()
                    .is_some_and(|env_n| norm == env_n || norm.starts_with(&format!("{env_n}\\")));
                let lock_busy = is_file_locked(&path.join(".cargo-lock"))
                    || has_active_cargo_process_for_path(&path);
                let locked = is_active_env_target || lock_busy;
                let eligible_empty = is_empty && idle_hours >= empty_idle_h;
                let eligible_cargo = has_cargo_marker && idle_hours >= min_idle_h;
                Some(IsolatedCargoTargetHit {
                    path,
                    parent,
                    physical_bytes,
                    idle_hours,
                    is_empty,
                    has_cargo_marker,
                    locked,
                    is_active_env_target,
                    eligible_by_size_or_empty: eligible_empty
                        || (eligible_cargo && physical_bytes >= min_report_bytes),
                    safe_auto: !locked && (eligible_empty || eligible_cargo),
                })
            })
            .collect()
    });
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    let total_bytes: u64 = hits.iter().map(|h| h.physical_bytes).sum();
    let total_warn_triggered = total_warn_bytes > 0 && total_bytes >= total_warn_bytes;
    let allow_auto = cfg.safe_auto_clean_isolated_targets;
    for h in &mut hits {
        let size_or_total = h.eligible_by_size_or_empty
            || (total_warn_triggered && h.has_cargo_marker && h.idle_hours >= min_idle_h);
        h.safe_auto = allow_auto && h.safe_auto && size_or_total;
        h.eligible_by_size_or_empty = size_or_total;
    }
    IsolatedTargetsScan {
        hits,
        total_bytes,
        min_report_bytes,
        total_warn_bytes,
        total_warn_triggered,
    }
}
