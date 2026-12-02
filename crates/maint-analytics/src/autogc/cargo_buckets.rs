use super::rules::{build_candidate, CandidateSpec};
use super::runner::{AutoGcCandidate, AutoGcOpts};
use super::scanners::{
    bucket_top_level_crates, collect_redundant_incremental_sessions, discover_live_cargo_roots,
    is_bucket_locked, latest_write_age_days, match_bucket_manifest,
};
use maint_core::config::{AutoGcCfg, Policy};
use maint_win32::filesystem_ntfs::get_dir_stats_fast;
use maint_win32::memory_pdh::round_n;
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
}

pub(super) struct CargoBucketScanOut<'a> {
    pub r_breakdown: &'a mut BTreeMap<String, f64>,
    pub candidates: &'a mut Vec<AutoGcCandidate>,
    pub sidecar: &'a mut BTreeMap<String, Vec<String>>,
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
    } = *ctx;
    let r_breakdown = &mut *out.r_breakdown;
    let candidates = &mut *out.candidates;
    let sidecar = &mut *out.sidecar;
    let live_roots = discover_live_cargo_roots(policy, home);
    let Some(cargo_build_root) = dev_root_opt
        .map(|d| d.join("cargo-build"))
        .filter(|p| p.is_dir())
    else {
        if dev_root_opt.is_some() {
            r_breakdown.entry("cargo-build".to_owned()).or_insert(0.0);
        }
        return;
    };

    let base_cap_mb = autogc.resolved_cargo_cap_mb(watermark);
    let sweep_days = autogc.resolved_cargo_sweep_days(watermark, opts.force_cargo_sweep);
    let min_report_bytes = autogc.resolved_cargo_bucket_min_report_mb() * 1_048_576;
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
    let scanned_buckets: Vec<_> = buckets
        .into_par_iter()
        .map(|bkt| {
            let b_stats = get_dir_stats_fast(&bkt, true);
            if b_stats.physical_bytes < min_report_bytes {
                return (b_stats.physical_bytes, None);
            }
            let locked = is_bucket_locked(&bkt, cargo_busy);
            let rel_tag = bkt
                .strip_prefix(&cargo_build_root)
                .map(|r| r.display().to_string())
                .unwrap_or_else(|_| bkt.display().to_string());
            let matched = match_bucket_manifest(&bkt, &live_roots).cloned();
            let (age_days, _) = latest_write_age_days(&bkt, 2);
            let is_orphan = matched.is_none() && age_days >= 3.0;
            let inc_res = if !is_orphan {
                collect_redundant_incremental_sessions(&bkt, inc_window_h, inc_keep)
            } else {
                (0, Vec::new())
            };
            let crates_list = if matched.is_none() {
                bucket_top_level_crates(&bkt)
            } else {
                Vec::new()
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
        .collect();

    let cargo_build_tot_bytes: u64 = scanned_buckets.iter().map(|(phys, _)| *phys).sum();
    // Apply soft 4 GiB per-bucket target when cumulative cargo-build exceeds 16 GiB across buckets.
    let cap_mb = if cargo_build_tot_bytes > 16 * 1_073_741_824 {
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
        let tot_gb = round_n(b_stats.physical_bytes as f64 / 1_073_741_824.0, 2);
        let tot_mb = round_n(b_stats.physical_bytes as f64 / 1_048_576.0, 1);

        if let Some((pkg, mf_dir)) = matched_owned.as_ref() {
            let cap_bytes = cap_mb * 1_048_576;
            let excess_bytes = b_stats.physical_bytes.saturating_sub(cap_bytes);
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
                    reclaimable_gb: round_n(excess_bytes as f64 / 1_073_741_824.0, 2),
                    reclaimable_mb: round_n(excess_bytes as f64 / 1_048_576.0, 1),
                    safe_auto: !locked,
                    locked,
                    soft_locked: false,
                    reason: format!(
                        "{}; 源码={}",
                        if excess_bytes > 0 {
                            format!(
                                "超上限({}GB)可裁 {:.2}GB",
                                cap_mb / 1024,
                                excess_bytes as f64 / 1_073_741_824.0
                            )
                        } else {
                            "强制 Cargo sweep".to_owned()
                        },
                        mf_dir.display()
                    ),
                    action_kind: "CargoSweep".to_owned(),
                    action_meta: json!({
                        "manifestDir": mf_dir.display().to_string(),
                        "capMb": cap_mb,
                        "targetDir": bkt.display().to_string(),
                        "days": sweep_days,
                        "forceSweep": opts.force_cargo_sweep,
                    }),
                    executed: false,
                });
            }
            push_incremental_prune_candidate(
                IncrementalPruneInput {
                    bkt: &bkt,
                    label: &format!("{pkg} [{dev_tag}]"),
                    total_bytes: b_stats.physical_bytes,
                    locked,
                    inc_res,
                },
                candidates,
                sidecar,
                alloc_id,
            );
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
                        .is_none_or(|cap| (recl_b as f64 / 1_073_741_824.0) <= cap),
                locked,
                reason: format!(
                    "闲置{age_days}天; 特征crate=[{}]",
                    crates_list
                        .into_iter()
                        .take(6)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                action_kind: if is_orphan { "RemoveDir" } else { "None" },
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
                    },
                    candidates,
                    sidecar,
                    alloc_id,
                );
            }
        }
    }
    r_breakdown.insert(
        "cargo-build".to_owned(),
        round_n(cargo_build_tot_bytes as f64 / 1_073_741_824.0, 3),
    );
}

struct IncrementalPruneInput<'a> {
    bkt: &'a Path,
    label: &'a str,
    total_bytes: u64,
    locked: bool,
    inc_res: (u64, Vec<PathBuf>),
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
            "保留每crate最新增量会话及<6h活跃分片，安全裁枝 {} 个历史副本",
            inc_victims.len()
        ),
        action_kind: "RemovePathsSidecar",
        action_meta: json!({
            "pathCount": inc_victims.len(),
            "samplePaths": samples,
            "sidecarRef": format!("autogc-paths.json#{id}"),
        }),
    }));
}
