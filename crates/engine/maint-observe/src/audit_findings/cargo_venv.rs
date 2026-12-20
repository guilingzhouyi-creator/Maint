use super::{FindingInput, ZoneBuckets, dir_finding_bytes, make_finding};
use crate::clean_catalog::CleanRuleApproval;
use crate::json_extract::AuditFinding;
use maint_core::config::Policy;
use maint_core::rules::ZONE_DEV_DRIVE;
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, get_dir_stats_kernel, get_dir_stats_parallel,
    is_file_locked, walk_kernel_tree_with,
};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

fn dir_finding_bytes_parallel(p: &Path, use_phys: bool) -> u64 {
    if !p.exists() {
        return 0;
    }
    super::dir_stats_session_cached(p, use_phys, || {
        let st = get_dir_stats_parallel(p, use_phys);
        if use_phys && st.physical_bytes > 0 {
            st.physical_bytes
        } else {
            st.logical_bytes
        }
    })
}

pub(super) fn collect_dev_workspace_cargo_zone(
    policy: &Policy,
    dev_root_opt: Option<&Path>,
    by_zone: &mut ZoneBuckets,
) {
    let policy_tag = CleanRuleApproval::PolicyRule.as_str();
    let min_bucket_bytes = policy
        .autogc
        .resolved_cargo_bucket_min_report_mb()
        .saturating_mul(1_048_576);
    let dev_cargo_dir = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|cb| cb.is_dir());
    if let Some(ref cb) = dev_cargo_dir {
        let buckets = crate::autogc_scan::scanners::discover_cargo_build_buckets(cb);
        let bucket_items: Vec<AuditFinding> = crate::pool::run_in_default_bounded_pool(|| {
            buckets
                .into_par_iter()
                .filter_map(|bkt| {
                    let b = get_dir_stats_kernel(
                        &bkt,
                        KernelDirScanOpts {
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 250_000,
                            max_depth: None,
                        },
                    )
                    .physical_bytes;
                    if b < min_bucket_bytes {
                        return None;
                    }
                    let rel = bkt
                        .strip_prefix(cb)
                        .map(|r| r.display().to_string())
                        .unwrap_or_default();
                    let locked = is_file_locked(&bkt.join(".cargo-lock"));
                    let title = format!("Shared Cargo build-dir ({rel})");
                    Some(make_finding(FindingInput {
                        id: "storage.cargo_build_bucket",
                        name: &title,
                        path: &bkt,
                        bytes: b,
                        approval: policy_tag,
                        elevate: false,
                        cleanable: false,
                        running_lock: locked,
                        note: "Prunable via storage_reclaim or cargo-sweep",
                    }))
                })
                .collect()
        });
        by_zone.extend(ZONE_DEV_DRIVE, bucket_items);
    }
    if let Ok(ctd) = std::env::var("CARGO_TARGET_DIR") {
        let ctd_trim = ctd.trim();
        if !ctd_trim.is_empty() {
            let ctd_p = PathBuf::from(ctd_trim);
            let ctd_low = ctd_p.to_string_lossy().to_ascii_lowercase();
            let covered_by_dev = dev_cargo_dir.as_ref().is_some_and(|cb| {
                let cb_low = cb.to_string_lossy().to_ascii_lowercase();
                ctd_low == cb_low || ctd_low.starts_with(&format!("{cb_low}\\"))
            });
            if !covered_by_dev && ctd_p.is_dir() {
                let b = dir_finding_bytes_parallel(&ctd_p, true);
                if b >= min_bucket_bytes {
                    let locked = is_file_locked(&ctd_p.join(".cargo-lock"));
                    let f = make_finding(FindingInput {
                        id: "storage.cargo_target_dir",
                        name: "CARGO_TARGET_DIR",
                        path: &ctd_p,
                        bytes: b,
                        approval: policy_tag,
                        elevate: false,
                        cleanable: false,
                        running_lock: locked,
                        note: "Shared CARGO_TARGET_DIR; prunable via storage_reclaim",
                    });
                    by_zone.push(ZONE_DEV_DRIVE, f);
                }
            }
        }
    }
    let isolated = crate::autogc_scan::scanners::scan_isolated_cargo_targets(policy);
    for hit in isolated.hits {
        if !hit.eligible_by_size_or_empty && !isolated.total_warn_triggered {
            continue;
        }
        let name = hit
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target-*");
        let title = if hit.is_empty {
            format!("Empty isolated Cargo target ({name})")
        } else {
            format!(
                "Isolated Cargo target ({name}, idle {:.1}h)",
                hit.idle_hours
            )
        };
        let note = if hit.locked {
            "Active or locked isolated target directory (skip cleanup)"
        } else if isolated.total_warn_triggered && hit.physical_bytes < isolated.min_report_bytes {
            "Aggregate isolated target size exceeded warning threshold; prunable via storage_reclaim"
        } else {
            "Idle isolated Cargo target directory; prunable via storage_reclaim"
        };
        by_zone.push(
            ZONE_DEV_DRIVE,
            make_finding(FindingInput {
                id: "storage.isolated_cargo_target",
                name: &title,
                path: &hit.path,
                bytes: hit.physical_bytes.max(4096),
                approval: policy_tag,
                elevate: false,
                cleanable: hit.safe_auto,
                running_lock: hit.locked,
                note,
            }),
        );
    }
}

#[must_use]
#[doc(hidden)]
pub fn collect_dev_stale_venvs(policy: &Policy) -> Vec<AuditFinding> {
    struct VenvWalkSink {
        out: std::sync::Mutex<Vec<PathBuf>>,
    }
    impl DirVisitSink for VenvWalkSink {
        type Local = Vec<PathBuf>;

        fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
            let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
            let nm = cname.as_str();
            if nm.eq_ignore_ascii_case(".venv") || nm.eq_ignore_ascii_case("venv") {
                let venv = entry.parent_dir.join(nm);
                if venv.join("pyvenv.cfg").is_file() {
                    local.push(venv);
                }
                return false;
            }
            !matches!(
                nm.to_ascii_lowercase().as_str(),
                ".git"
                    | "node_modules"
                    | "target"
                    | ".cargo"
                    | ".rustup"
                    | ".nuget"
                    | "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".next"
                    | ".turbo"
                    | "dist"
                    | "build"
                    | "out"
                    | "bin"
                    | "obj"
            )
        }

        fn on_file(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) {}

        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for l in locals {
                    g.extend(l);
                }
            }
        }
    }

    let max_depth = policy.autogc.resolved_project_discovery_max_depth();
    let mut venv_dirs: Vec<PathBuf> = Vec::new();
    for raw_root in &policy.code_roots {
        let root = PathBuf::from(maint_core::expand_env_vars(raw_root));
        if !root.is_dir() {
            continue;
        }
        let sink = VenvWalkSink {
            out: std::sync::Mutex::new(Vec::new()),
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
            2,
            true,
            &sink,
        );
        if let Ok(found) = sink.out.into_inner() {
            venv_dirs.extend(found);
        }
    }
    venv_dirs.sort();
    venv_dirs.dedup();

    let policy_tag = CleanRuleApproval::PolicyRule.as_str();
    let mut out = Vec::new();
    for venv in venv_dirs {
        let cfg = venv.join("pyvenv.cfg");
        if let Ok(raw) = fs::read_to_string(&cfg) {
            for ln in raw.lines() {
                if let Some((k, v)) = ln.split_once('=')
                    && k.trim().eq_ignore_ascii_case("home")
                {
                    let base = Path::new(v.trim());
                    if !base.exists() {
                        let b = dir_finding_bytes(&venv, false);
                        out.push(make_finding(FindingInput {
                            id: "storage.stale_python_venv",
                            name: "Orphaned Python Virtual Environment",
                            path: &venv,
                            bytes: b.max(4096),
                            approval: policy_tag,
                            elevate: false,
                            cleanable: false,
                            running_lock: false,
                            note: "pyvenv.cfg references missing Python interpreter; rebuild virtualenv",
                        }));
                    }
                    break;
                }
            }
        }
    }
    out
}
