use super::rules::{build_candidate, CandidateSpec};
use super::runner::{AutoGcCandidate, AutoGcOpts};
use super::scanners::{
    build_live_cargo_projects_from, collect_redundant_incremental_sessions,
    discover_live_cargo_projects, is_bucket_locked, latest_write_age_days,
    resolve_bucket_workspace_hint_with_crates, DiscoveredProject,
};
use maint_core::config::catalog::{
    ACTION_KIND_CARGO_SWEEP, ACTION_KIND_NONE, ACTION_KIND_REMOVE_DIR,
    ACTION_KIND_REMOVE_PATHS_SIDECAR,
};
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::math::{
    bytes_to_gb, bytes_to_mb, round_n, BYTES_PER_GIB, BYTES_PER_GIB_U64, BYTES_PER_KIB_U64,
    BYTES_PER_MIB_U64, SECS_PER_DAY_F64,
};
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel, KernelDirScanOpts};
use rayon::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct CargoBucketScanCtx<'a> {
    pub policy: &'a Policy,
    pub autogc: &'a AutoGcCfg,
    pub opts: &'a AutoGcOpts<'a>,
    pub home: &'a Path,
    pub dev_root_opt: Option<&'a Path>,
    pub dev_tag: &'a str,
    pub watermark: &'a str,
    pub cargo_busy: bool,
    pub shared_kondo_projects: Option<&'a [DiscoveredProject]>,
    pub usn_dirty_prefixes: &'a [String],
    pub cached_dev_zone: Option<&'a crate::scan_zones::ZoneAutoGcCacheEntry>,
}

pub(super) struct CargoBucketScanOut<'a> {
    pub dev_breakdown: &'a mut BTreeMap<String, f64>,
    pub bucket_bytes: &'a mut BTreeMap<String, u64>,
    pub candidates: &'a mut Vec<AutoGcCandidate>,
    pub sidecar: &'a mut BTreeMap<String, Vec<String>>,
}

fn volume_drive_key(path: &Path) -> Option<String> {
    let norm = maint_core::config::normalize_win_path(path);
    let trimmed = norm.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn usn_covers_root_volume(root: &Path, dirty_prefixes: &[String]) -> bool {
    let Some(root_drv) = volume_drive_key(root) else {
        return false;
    };
    dirty_prefixes
        .iter()
        .any(|raw| volume_drive_key(Path::new(raw.trim())).is_some_and(|drv| drv == root_drv))
}

fn can_reuse_clean_dev_bucket(
    bkt: &Path,
    cached_bytes: u64,
    soft_trim_cap_bytes: u64,
    ent: &crate::scan_zones::ZoneAutoGcCacheEntry,
) -> bool {
    if cached_bytes <= soft_trim_cap_bytes.saturating_add(64 * BYTES_PER_MIB_U64) {
        return true;
    }
    ent.candidates.iter().any(|c| {
        Path::new(&c.path)
            .to_string_lossy()
            .eq_ignore_ascii_case(&bkt.to_string_lossy())
            && matches!(c.category.as_str(), "CargoSweep" | "OrphanBucket")
    })
}

/// Scan Dev Drive `cargo-build/` buckets for cap trimming, orphaned buckets, and incremental session pruning.
pub(super) fn scan_cargo_buckets_into(
    ctx: &CargoBucketScanCtx<'_>,
    out: &mut CargoBucketScanOut<'_>,
    alloc_id: &mut impl FnMut() -> String,
) {
    let CargoBucketScanCtx {
        policy,
        autogc,
        opts,
        home,
        dev_root_opt,
        dev_tag,
        watermark,
        cargo_busy,
        shared_kondo_projects,
        usn_dirty_prefixes,
        cached_dev_zone,
    } = *ctx;
    let dev_breakdown = &mut *out.dev_breakdown;
    let bucket_bytes_out = &mut *out.bucket_bytes;
    let candidates = &mut *out.candidates;
    let sidecar = &mut *out.sidecar;
    let live_projects = shared_kondo_projects
        .map(build_live_cargo_projects_from)
        .unwrap_or_else(|| discover_live_cargo_projects(policy, home));
    let Some(cargo_build_root) = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|p| p.is_dir())
    else {
        if dev_root_opt.is_some() {
            dev_breakdown.entry("cargo-build".to_owned()).or_insert(0.0);
        }
        return;
    };

    let base_cap_mb = autogc.resolved_cargo_cap_mb(watermark);
    let sweep_days = autogc.resolved_cargo_sweep_days(watermark, opts.force_cargo_sweep);
    let min_report_bytes = autogc.resolved_cargo_bucket_min_report_mb() * BYTES_PER_MIB_U64;
    let inc_window_h = autogc.resolved_cargo_incremental_window_hours();
    let inc_keep = autogc.resolved_cargo_incremental_keep_sessions();
    let red_soft_cap_mb = autogc.resolved_cargo_cap_mb("RED");
    let mut buckets: Vec<PathBuf> = Vec::new();
    if let Ok(l1) = fs::read_dir(&cargo_build_root) {
        for e1 in l1.flatten() {
            if !e1.path().is_dir() {
                continue;
            }
            if let Ok(l2) = fs::read_dir(e1.path()) {
                for e2 in l2.flatten() {
                    if e2.path().is_dir() {
                        buckets.push(e2.path());
                    }
                }
            }
        }
    }
    let usn_covers_root = usn_covers_root_volume(&cargo_build_root, usn_dirty_prefixes);
    let can_reuse_clean_buckets = !opts.force_cargo_sweep
        && watermark == "GREEN"
        && usn_covers_root
        && cached_dev_zone.is_some_and(|ent| {
            !ent.cargo_bucket_bytes.is_empty()
                && chrono::DateTime::parse_from_rfc3339(&ent.scanned_utc).is_ok_and(|dt| {
                    (chrono::Utc::now() - dt.with_timezone(&chrono::Utc)).num_hours() < 12
                })
        });
    let reuse_soft_cap_bytes = base_cap_mb
        .min(red_soft_cap_mb)
        .saturating_mul(BYTES_PER_MIB_U64);
    let mut dirty_buckets: Vec<PathBuf> = Vec::with_capacity(buckets.len());
    let mut cached_reused_bytes = 0u64;
    for bkt in buckets {
        let key = maint_core::config::normalize_win_path(&bkt).to_ascii_lowercase();
        if can_reuse_clean_buckets
            && !crate::scan_zones::is_bucket_dirty_by_usn(&bkt, usn_dirty_prefixes)
        {
            if let Some((ent, cached_b)) = cached_dev_zone
                .and_then(|ent| ent.cargo_bucket_bytes.get(&key).map(|b| (ent, *b)))
                .filter(|(ent, b)| can_reuse_clean_dev_bucket(&bkt, *b, reuse_soft_cap_bytes, ent))
            {
                cached_reused_bytes = cached_reused_bytes.saturating_add(cached_b);
                bucket_bytes_out.insert(key, cached_b);
                for cached_c in &ent.candidates {
                    if Path::new(&cached_c.path)
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&bkt.to_string_lossy())
                    {
                        let mut cloned = cached_c.clone();
                        let old_id = cloned.id.clone();
                        let new_id = alloc_id();
                        cloned.id = new_id.clone();
                        cloned.locked = cargo_busy;
                        if cargo_busy {
                            cloned.safe_auto = false;
                        }
                        if let Some(paths) = ent.sidecar.get(&old_id) {
                            sidecar.insert(new_id.clone(), paths.clone());
                            if let Some(meta_obj) = cloned.action_meta.as_object_mut() {
                                if meta_obj.contains_key("sidecarRef") {
                                    meta_obj.insert(
                                        "sidecarRef".to_owned(),
                                        json!(format!("autogc-paths.json#{new_id}")),
                                    );
                                }
                            }
                        }
                        candidates.push(cloned);
                    }
                }
                continue;
            }
        }
        dirty_buckets.push(bkt);
    }
    let hw = crate::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        watermark == "RED",
    );
    let dev_low = policy
        .resolved_dev_drive_prefix()
        .map(|s| s.to_ascii_lowercase());
    let scanned_buckets: Vec<_> = maint_sessions::pool::run_in_bounded_pool(
        hw.effective_threads,
        hw.background_io_priority,
        || {
            dirty_buckets
                .into_par_iter()
                .map(|bkt| {
                    let b_stats = get_dir_stats_kernel(
                        &bkt,
                        KernelDirScanOpts {
                            compute_physical: true,
                            probe_wof_physical: false,
                            dedup_hardlinks: true,
                            max_tracked_file_ids: 250_000,
                            max_depth: None,
                        },
                    );
                    if b_stats.physical_bytes < min_report_bytes {
                        return (b_stats.physical_bytes, None);
                    }
                    let locked = is_bucket_locked(&bkt, cargo_busy);
                    let rel_tag = bkt
                        .strip_prefix(&cargo_build_root)
                        .map(|r| r.display().to_string())
                        .unwrap_or_else(|_| bkt.display().to_string());
                    let (matched, crates_list) = resolve_bucket_workspace_hint_with_crates(
                        &bkt,
                        &live_projects,
                        dev_low.as_deref(),
                    );
                    let age_days = if b_stats.max_write_ft > 0 {
                        let dt = maint_win32::filetime_to_datetime_utc(b_stats.max_write_ft);
                        round_n(
                            ((chrono::Utc::now() - dt).num_seconds().max(0) as f64)
                                / SECS_PER_DAY_F64,
                            1,
                        )
                    } else {
                        latest_write_age_days(&bkt, 2).0
                    };
                    let is_orphan = matched.is_none() && age_days >= 3.0;
                    let inc_res = if !is_orphan {
                        collect_redundant_incremental_sessions(&bkt, inc_window_h, inc_keep)
                    } else {
                        (0, Vec::new())
                    };
                    (
                        b_stats.physical_bytes,
                        Some((
                            bkt,
                            b_stats,
                            locked,
                            rel_tag,
                            matched,
                            age_days,
                            inc_res,
                            crates_list,
                        )),
                    )
                })
                .collect()
        },
    );

    let cargo_build_tot_bytes: u64 = cached_reused_bytes
        .saturating_add(scanned_buckets.iter().map(|(phys, _)| *phys).sum::<u64>());
    // Apply soft 4 GiB per-bucket target when cumulative cargo-build exceeds 16 GiB across buckets.
    let cap_mb = if cargo_build_tot_bytes > 16 * BYTES_PER_GIB_U64 {
        base_cap_mb.min(red_soft_cap_mb)
    } else {
        base_cap_mb
    };

    for (_, entry_opt) in scanned_buckets {
        let Some((bkt, b_stats, locked, rel_tag, matched_owned, age_days, inc_res, crates_list)) =
            entry_opt
        else {
            continue;
        };
        let bkt_key = maint_core::config::normalize_win_path(&bkt).to_ascii_lowercase();
        bucket_bytes_out.insert(bkt_key, b_stats.physical_bytes);
        let tot_gb = bytes_to_gb(b_stats.physical_bytes, 2);
        let tot_mb = bytes_to_mb(b_stats.physical_bytes, 1);

        if let Some((pkg, mf_dir)) = matched_owned.as_ref() {
            let inc_recl_b = inc_res.0;
            // Emit IncrementalPrune first and deduct from CargoSweep excess to prevent overlap double-counting.
            push_incremental_prune_candidate(
                IncrementalPruneInput {
                    bkt: &bkt,
                    label: &format!("{pkg} [{dev_tag}]"),
                    total_bytes: b_stats.physical_bytes,
                    locked,
                    inc_res,
                    inc_window_h,
                },
                candidates,
                sidecar,
                alloc_id,
            );
            let cap_bytes = cap_mb * BYTES_PER_MIB_U64;
            let post_inc_bytes = b_stats.physical_bytes.saturating_sub(inc_recl_b);
            let excess_bytes = post_inc_bytes.saturating_sub(cap_bytes);
            if excess_bytes > 0 || opts.force_cargo_sweep {
                let id = alloc_id();
                candidates.push(AutoGcCandidate {
                    id,
                    category: "CargoSweep".to_owned(),
                    title: format!("Cargo构建裁枝: {pkg} [{dev_tag}]"),
                    path: bkt.display().to_string(),
                    total_bytes: None,
                    total_gb: tot_gb,
                    total_mb: tot_mb,
                    reclaimable_bytes: excess_bytes,
                    reclaimable_gb: bytes_to_gb(excess_bytes, 2),
                    reclaimable_mb: bytes_to_mb(excess_bytes, 1),
                    safe_auto: !locked,
                    locked,
                    soft_locked: false,
                    reason: format!(
                        "{}; 源码={}",
                        if excess_bytes > 0 {
                            format!(
                                "扣除增量后超上限({}GB)可裁 {:.2}GB",
                                cap_mb / BYTES_PER_KIB_U64,
                                excess_bytes as f64 / BYTES_PER_GIB
                            )
                        } else {
                            "强制 Cargo sweep".to_owned()
                        },
                        mf_dir.display()
                    ),
                    action_kind: ACTION_KIND_CARGO_SWEEP.to_owned(),
                    action_meta: json!({
                        "manifestDir": mf_dir.display().to_string(),
                        "capMb": cap_mb,
                        "targetDir": bkt.display().to_string(),
                        "days": sweep_days,
                        "forceSweep": opts.force_cargo_sweep,
                        "preserveBinaries": autogc.preserve_cargo_binaries,
                        "keepIncremental": inc_keep,
                    }),
                    executed: false,
                });
            }
        } else {
            let is_orphan = age_days >= 3.0;
            let recl_b = if is_orphan { b_stats.physical_bytes } else { 0 };
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: if is_orphan {
                    "OrphanBucket"
                } else {
                    "UnindexedProject"
                },
                title: format!("未纳管Cargo项目桶: {rel_tag}"),
                path: &bkt,
                total_bytes_for_display: b_stats.physical_bytes,
                reclaimable_bytes: recl_b,
                safe_auto: is_orphan
                    && !locked
                    && autogc
                        .resolved_tier1_max_item_gb()
                        .is_none_or(|cap| (recl_b as f64 / BYTES_PER_GIB) <= cap),
                locked,
                reason: format!(
                    "闲置{age_days}天; 特征crate=[{}]",
                    crates_list
                        .into_iter()
                        .take(6)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                action_kind: if is_orphan {
                    ACTION_KIND_REMOVE_DIR
                } else {
                    ACTION_KIND_NONE
                },
                action_meta: json!({ "targetDir": bkt.display().to_string(), "ageDays": age_days }),
            }));
            if !is_orphan {
                push_incremental_prune_candidate(
                    IncrementalPruneInput {
                        bkt: &bkt,
                        label: &format!("{rel_tag} [{dev_tag}]"),
                        total_bytes: b_stats.physical_bytes,
                        locked,
                        inc_res,
                        inc_window_h,
                    },
                    candidates,
                    sidecar,
                    alloc_id,
                );
            }
        }
    }
    dev_breakdown.insert(
        "cargo-build".to_owned(),
        round_n(cargo_build_tot_bytes as f64 / BYTES_PER_GIB, 3),
    );
}

struct IncrementalPruneInput<'a> {
    bkt: &'a Path,
    label: &'a str,
    total_bytes: u64,
    locked: bool,
    inc_res: (u64, Vec<PathBuf>),
    inc_window_h: f64,
}

fn push_incremental_prune_candidate(
    spec: IncrementalPruneInput<'_>,
    candidates: &mut Vec<AutoGcCandidate>,
    sidecar: &mut BTreeMap<String, Vec<String>>,
    alloc_id: &mut impl FnMut() -> String,
) {
    let IncrementalPruneInput {
        bkt,
        label,
        total_bytes,
        locked,
        inc_res,
        inc_window_h,
    } = spec;
    let (inc_recl, inc_victims) = inc_res;
    if inc_recl < 64 * 1024 * 1024 || inc_victims.is_empty() {
        return;
    }
    let id = alloc_id();
    let samples: Vec<String> = inc_victims
        .iter()
        .take(3)
        .map(|p| p.display().to_string())
        .collect();
    sidecar.insert(
        id.clone(),
        inc_victims
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
    );
    candidates.push(build_candidate(CandidateSpec {
        id: id.clone(),
        category: "IncrementalPrune",
        title: format!("Rust冗余增量会话裁枝: {label}"),
        path: bkt,
        total_bytes_for_display: total_bytes,
        reclaimable_bytes: inc_recl,
        safe_auto: !locked,
        locked,
        reason: format!(
            "保留每crate最新增量会话及<{inc_window_h:.0}h活跃分片，安全裁枝 {} 个历史副本",
            inc_victims.len()
        ),
        action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        action_meta: json!({
            "pathCount": inc_victims.len(),
            "samplePaths": samples,
            "sidecarRef": format!("autogc-paths.json#{id}"),
        }),
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autogc::scanners::{resolve_bucket_workspace_hint, LiveCargoProject};
    use maint_core::FastHashSet;

    #[test]
    fn resolve_bucket_prefers_enclosing_workspace_via_dep_info_and_majority_vote() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let ws_root = td.path().join("pc-maintenance-rs");
        let sub_root = ws_root.join("crates").join("maint-analytics");
        let bucket = td.path().join("cargo-build").join("47").join("deadbeef");
        let deps = bucket.join("debug").join("deps");
        let fp = bucket.join("debug").join(".fingerprint");
        if fs::create_dir_all(&ws_root).is_err()
            || fs::create_dir_all(&sub_root).is_err()
            || fs::create_dir_all(&deps).is_err()
            || fs::create_dir_all(fp.join("maint_analytics-123")).is_err()
            || fs::create_dir_all(fp.join("maint_core-456")).is_err()
        {
            return;
        }
        let dep_line = format!(
            "{}: {} {}",
            deps.join("maint.d").display(),
            sub_root.join("src").join("lib.rs").display(),
            ws_root.join("Cargo.toml").display()
        );
        if fs::write(deps.join("maint.d"), dep_line).is_err() {
            return;
        }
        let projs = vec![
            LiveCargoProject {
                pkg_name: "maint-analytics".to_owned(),
                root_dir: sub_root.clone(),
                norm_root_lower: maint_core::config::normalize_win_path(&sub_root)
                    .to_ascii_lowercase(),
                is_workspace: false,
                member_crates: FastHashSet::from_iter([
                    "maint-analytics".to_owned(),
                    "maint_analytics".to_owned(),
                ]),
                member_subpaths: Vec::new(),
            },
            LiveCargoProject {
                pkg_name: "pc-maintenance-rs".to_owned(),
                root_dir: ws_root.clone(),
                norm_root_lower: maint_core::config::normalize_win_path(&ws_root)
                    .to_ascii_lowercase(),
                is_workspace: true,
                member_crates: FastHashSet::from_iter([
                    "maint-analytics".to_owned(),
                    "maint_analytics".to_owned(),
                    "maint_core".to_owned(),
                ]),
                member_subpaths: Vec::new(),
            },
        ];
        let matched = resolve_bucket_workspace_hint(&bucket, &projs, None);
        assert_eq!(
            matched.as_ref().map(|(n, _)| n.as_str()),
            Some("pc-maintenance-rs")
        );
    }

    #[test]
    fn discover_monorepo_nested_cargo_workspace_and_relative_dep_attribution() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let code_root = td.path().join("CODE");
        let monorepo = code_root.join("vscode-extensions");
        let ws_root = monorepo.join("fractal-git");
        let member = ws_root.join("crates").join("fg-algorithms");
        if fs::create_dir_all(&member).is_err() {
            return;
        }
        if fs::write(monorepo.join("package.json"), "{}").is_err()
            || fs::write(
                ws_root.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/fg-algorithms\"]\n",
            )
            .is_err()
            || fs::write(
                member.join("Cargo.toml"),
                "[package]\nname = \"fg-algorithms\"\nversion = \"0.1.0\"\n",
            )
            .is_err()
        {
            return;
        }
        let pol = Policy {
            code_roots: vec![code_root.display().to_string()],
            ..Default::default()
        };
        let live = discover_live_cargo_projects(&pol, td.path());
        assert!(
            live.iter()
                .any(|p| p.pkg_name == "fractal-git" && p.is_workspace),
            "expected nested workspace inside package.json monorepo: {live:?}"
        );

        let bkt = td.path().join("cargo-build").join("ca").join("8801e1d4");
        let deps = bkt.join("debug").join("deps");
        if fs::create_dir_all(&deps).is_err() {
            return;
        }
        // First 8 alphabetical build_script_*.d point to external registry; relative crate .d appears alongside.
        for i in 0..8usize {
            let _ = fs::write(
                deps.join(format!("build_script_build-{i:02}.d")),
                r"target\build.d: C:\Users\demo\.cargo\registry\src\a\build.rs",
            );
        }
        let _ = fs::write(
            deps.join("corrected_date_index.d"),
            r"R:/cargo-build/deps/corrected_date_index.d: crates\fg-algorithms\tests\unit.rs",
        );
        let matched = resolve_bucket_workspace_hint(&bkt, &live, None);
        assert_eq!(
            matched.as_ref().map(|(n, _)| n.as_str()),
            Some("fractal-git")
        );
    }

    #[test]
    fn cross_volume_usn_blindspot_never_skips_refs_dev_drive_buckets() {
        let c_dirty = vec![r"C:\Users\demo\AppData\Local\Temp\pkg".to_owned()];
        assert!(!usn_covers_root_volume(
            Path::new(r"R:\cargo-build"),
            &c_dirty
        ));
        assert!(usn_covers_root_volume(
            Path::new(r"C:\cargo-build"),
            &c_dirty
        ));
        let r_dirty = vec![r"R:\cargo-build\47\c1462c5cad47e9\debug".to_owned()];
        assert!(usn_covers_root_volume(
            Path::new(r"R:\cargo-build"),
            &r_dirty
        ));

        let bkt = Path::new(r"R:\cargo-build\47\c1462c5cad47e9");
        let empty_cache = crate::scan_zones::ZoneAutoGcCacheEntry::default();
        assert!(!can_reuse_clean_dev_bucket(
            bkt,
            79 * BYTES_PER_GIB_U64,
            4096 * BYTES_PER_MIB_U64,
            &empty_cache,
        ));
    }
}
