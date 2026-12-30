use super::cargo_buckets_budget::{
    IncrementalPruneInput, compute_total_budget_excess, format_cargo_sweep_title,
    push_incremental_prune_candidate,
};
use super::rules::{CandidateSpec, build_candidate};
use super::runner::{AutoGcCandidate, AutoGcOpts};
use super::scanners::{
    DiscoveredProject, build_live_cargo_projects_from, collect_redundant_incremental_sessions,
    discover_live_cargo_projects, is_bucket_locked, latest_write_age_days,
    resolve_bucket_workspace_hint_with_crates,
};
use maint_core::config::catalog::{
    ACTION_KIND_CARGO_SWEEP, ACTION_KIND_NONE, ACTION_KIND_REMOVE_DIR,
};
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::math::{
    BYTES_PER_GIB, BYTES_PER_GIB_U64, BYTES_PER_KIB_U64, BYTES_PER_MIB_U64, SECS_PER_DAY_F64,
    bytes_to_gb, bytes_to_mb, round_n,
};
use maint_win32::filesystem_ntfs::{KernelDirScanOpts, get_dir_stats_kernel};
use rayon::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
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
    pub cached_dev_zone: Option<&'a maint_observe::scan_zones::ZoneAutoGcCacheEntry>,
}

pub(super) struct CargoBucketScanOut<'a> {
    pub dev_breakdown: &'a mut BTreeMap<String, f64>,
    pub bucket_bytes: &'a mut BTreeMap<String, u64>,
    pub candidates: &'a mut Vec<AutoGcCandidate>,
    pub sidecar: &'a mut BTreeMap<String, Vec<String>>,
}

#[doc(hidden)]
pub fn usn_covers_root_volume(root: &Path, dirty_prefixes: &[String]) -> bool {
    let drv_key = |p: &Path| {
        let norm = maint_core::config::normalize_win_path(p);
        let b = norm.trim().as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    };
    let Some(root_drv) = drv_key(root) else {
        return false;
    };
    dirty_prefixes
        .iter()
        .any(|raw| drv_key(Path::new(raw.trim())).is_some_and(|drv| drv == root_drv))
}

#[doc(hidden)]
pub fn can_reuse_clean_dev_bucket(
    bkt: &Path,
    cached_bytes: u64,
    soft_trim_cap_bytes: u64,
    ent: &maint_observe::scan_zones::ZoneAutoGcCacheEntry,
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
    let (policy, autogc, opts, home) = (ctx.policy, ctx.autogc, ctx.opts, ctx.home);
    let (dev_root_opt, dev_tag, watermark, cargo_busy) =
        (ctx.dev_root_opt, ctx.dev_tag, ctx.watermark, ctx.cargo_busy);
    let (shared_kondo_projects, usn_dirty_prefixes, cached_dev_zone) = (
        ctx.shared_kondo_projects,
        ctx.usn_dirty_prefixes,
        ctx.cached_dev_zone,
    );
    let (dev_breakdown, bucket_bytes_out, candidates, sidecar) = (
        &mut *out.dev_breakdown,
        &mut *out.bucket_bytes,
        &mut *out.candidates,
        &mut *out.sidecar,
    );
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
    let buckets = super::scanners::discover_cargo_build_buckets(&cargo_build_root);
    let usn_covers_root = usn_covers_root_volume(&cargo_build_root, usn_dirty_prefixes);
    let can_reuse_clean_buckets = !opts.force_cargo_sweep
        && watermark == "GREEN"
        && usn_covers_root
        && cached_dev_zone.is_some_and(|ent| {
            !ent.cargo_bucket_bytes.is_empty()
                && maint_core::parse_rfc3339(&ent.scanned_utc).is_some_and(|dt| {
                    (maint_core::UtcTimestamp::now() - dt).num_hours()
                        < maint_core::config::catalog::DEFAULT_CARGO_CLEAN_BUCKET_REUSE_HOURS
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
            && !maint_observe::scan_zones::is_bucket_dirty_by_usn(&bkt, usn_dirty_prefixes)
            && let Some((ent, cached_b)) = cached_dev_zone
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
                        if let Some(meta_obj) = cloned.action_meta.as_object_mut()
                            && meta_obj.contains_key("sidecarRef")
                        {
                            meta_obj.insert(
                                "sidecarRef".to_owned(),
                                json!(format!("autogc-paths.json#{new_id}")),
                            );
                        }
                    }
                    candidates.push(cloned);
                }
            }
            continue;
        }
        dirty_buckets.push(bkt);
    }
    let hw = maint_observe::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        watermark == "RED",
    );
    let dev_low = policy
        .resolved_dev_drive_prefix()
        .map(|s| s.to_ascii_lowercase());
    let scanned_buckets: Vec<_> = maint_observe::pool::run_in_bounded_pool(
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
                            ((maint_core::UtcTimestamp::now() - dt).num_seconds().max(0) as f64)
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

    let cargo_build_tot_bytes = cached_reused_bytes
        .saturating_add(scanned_buckets.iter().map(|(phys, _)| *phys).sum::<u64>());
    let cap_mb = if cargo_build_tot_bytes > 16 * BYTES_PER_GIB_U64 {
        base_cap_mb.min(red_soft_cap_mb)
    } else {
        base_cap_mb
    };

    let cap_bytes = cap_mb * BYTES_PER_MIB_U64;
    let total_cap_b = autogc
        .cargo_build_total_cap_gb
        .filter(|&g| g > 0)
        .map(|g| g.saturating_mul(BYTES_PER_GIB_U64));
    let combined_excess = compute_total_budget_excess(
        &scanned_buckets
            .iter()
            .map(|(_, e_opt)| match e_opt {
                Some((_, bs, lck, _, m, _, inc, _)) if m.is_some() => {
                    let post = bs.physical_bytes.saturating_sub(inc.0);
                    (post.saturating_sub(cap_bytes), post, *lck, bs.max_write_ft)
                }
                _ => (0, 0, true, u64::MAX),
            })
            .collect::<Vec<_>>(),
        total_cap_b,
    );
    for (bkt_idx, (_, entry_opt)) in scanned_buckets.into_iter().enumerate() {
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
            let _ = inc_recl_b;
            let excess_bytes = combined_excess[bkt_idx];
            if excess_bytes > 0 || opts.force_cargo_sweep {
                let id = alloc_id();
                candidates.push(AutoGcCandidate {
                    id,
                    category: "CargoSweep".to_owned(),
                    title: format_cargo_sweep_title(pkg, dev_tag, &rel_tag),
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
