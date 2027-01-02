use super::AutoGcOpts;
use super::collectors::CollectedCandidates;
use super::preflight::AutoGcScanCtx;
use super::report_types::{PlanQuarantineMeta, SidecarCountMeta, TargetDirMeta, VhdxMeta, to_val};
use crate::autogc::rules::{CandidateSpec, build_candidate};
use crate::autogc::scanners::prune_gradle_old_versions;
use maint_core::UtcTimestamp;
use maint_core::config::catalog::{
    ACCESS_TIER_ELEVATED_BATCH, ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_REMOVE_DIR,
    ACTION_KIND_REMOVE_PATHS_SIDECAR, ACTION_KIND_VHDX_COMPACT,
};
#[cfg(feature = "dedup")]
use maint_core::config::catalog::{
    ACTION_KIND_NTFS_IMMUTABLE_HARDLINK, ACTION_KIND_REFS_BLOCK_CLONE,
};
use maint_core::config::{AutoGcCfg, Policy, or_pos_usize};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(super) use super::collectors_wof::collect_cold_wof_and_sparse;
#[cfg(feature = "sqlite-sessions")]
pub(super) use super::collectors_wof::collect_sqlite_vacuum_candidate;

pub(super) fn collect_blindspot_candidates(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    let gradle_home_opt = std::env::var_os("GRADLE_USER_HOME")
        .and_then(|s| (!s.is_empty()).then(|| PathBuf::from(s).join("wrapper").join("dists")))
        .filter(|p| p.is_dir())
        .or_else(|| {
            let user_gradle = ctx.home.join(".gradle").join("wrapper").join("dists");
            user_gradle.is_dir().then_some(user_gradle)
        })
        .or_else(|| {
            ctx.dev_root_opt
                .as_ref()
                .map(|d| d.join(r"gradle\wrapper\dists"))
                .filter(|p| p.is_dir())
        });
    if let Some(gradle_dists) = gradle_home_opt {
        let keep_gradle = or_pos_usize(policy.autogc.gradle_keep_versions, 2);
        let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
        if gr_recl > 32 * 1024 * 1024 {
            let id = state.alloc_id();
            let all_p: Vec<String> = gr_victims.iter().map(|p| p.display().to_string()).collect();
            state.sidecar.insert(id.clone(), all_p);
            state.candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "GradleCache",
                title: format!("Gradle 陈旧版本发行包 (保留最新 {keep_gradle} 版)"),
                path: &gradle_dists,
                total_bytes_for_display: gr_recl,
                reclaimable_bytes: gr_recl,
                safe_auto: true,
                locked: false,
                reason: format!("可淘汰 {} 个历史 Gradle wrapper 发行目录", gr_victims.len()),
                action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
                action_meta: to_val(&SidecarCountMeta {
                    path_count: gr_victims.len(),
                    sidecar_ref: format!("autogc-paths.json#{id}"),
                }),
            }));
        }
    }

    collect_cold_wof_and_sparse(ctx, policy, eff_autogc, out_dir, state);
    collect_dedup_candidates(ctx, policy, eff_autogc, out_dir, state);
    collect_vhdx_candidates(ctx, policy, state);
}

fn collect_dedup_candidates(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    if ctx.cargo_busy || (!eff_autogc.auto_dedup_ntfs_hardlink && !eff_autogc.auto_dedup_refs_clone)
    {
        return;
    }
    let mut dedup_targets: Vec<PathBuf> = Vec::new();
    if eff_autogc.auto_dedup_ntfs_hardlink {
        for raw in &eff_autogc.immutable_dedup_roots {
            let exp = maint_core::config::expand_env_vars(raw.trim());
            if !exp.is_empty() {
                let p = PathBuf::from(exp);
                if p.is_dir() && !dedup_targets.contains(&p) {
                    dedup_targets.push(p);
                }
            }
        }
    }
    #[cfg(feature = "dedup")]
    {
        if eff_autogc.auto_dedup_refs_clone
            && let Some(ref dr) = ctx.dev_root_opt
            && maint_win32::filesystem_ntfs::is_refs_volume_path(dr)
            && !dedup_targets.contains(dr)
        {
            dedup_targets.push(dr.clone());
        }
        for target_root in dedup_targets {
            if let Ok(drep) = crate::dedup::run_dedup(
                policy,
                &crate::dedup::DedupOpts {
                    root: target_root,
                    min_kb: 256,
                    dry_run: true,
                    cache_dir: Some(maint_core::OutPaths::new(out_dir).state_dir()),
                    ..Default::default()
                },
            ) {
                if drep.reclaimable_bytes == 0 {
                    continue;
                }
                for grp in drep.groups.into_iter().take(12) {
                    if grp.paths.len() < 2 {
                        continue;
                    }
                    let is_refs = drep.is_refs_volume;
                    let id = state.alloc_id();
                    let count = grp.paths.len();
                    let first_path = grp.paths[0].clone();
                    state.sidecar.insert(id.clone(), grp.paths);
                    state.candidates.push(build_candidate(CandidateSpec {
                        id: id.clone(),
                        category: if is_refs {
                            "RefsBlockClone"
                        } else {
                            "NtfsImmutableHardlink"
                        },
                        title: format!(
                            "{} 重复资产去重 ({count} 副本)",
                            if is_refs {
                                "ReFS CoW"
                            } else {
                                "NTFS只读硬链接"
                            }
                        ),
                        path: Path::new(&first_path),
                        total_bytes_for_display: grp.file_bytes,
                        reclaimable_bytes: grp.reclaimable_bytes,
                        safe_auto: is_refs || eff_autogc.auto_dedup_ntfs_hardlink,
                        locked: false,
                        reason: format!(
                            "{} 命中 {count} 份完全一致副本 ({:.2} MB 可节省)",
                            drep.digest_algo,
                            grp.reclaimable_bytes as f64 / 1_048_576.0
                        ),
                        action_kind: if is_refs {
                            ACTION_KIND_REFS_BLOCK_CLONE
                        } else {
                            ACTION_KIND_NTFS_IMMUTABLE_HARDLINK
                        },
                        action_meta: to_val(&SidecarCountMeta {
                            path_count: count,
                            sidecar_ref: format!("autogc-paths.json#{id}"),
                        }),
                    }));
                }
            }
        }
    }
    #[cfg(not(feature = "dedup"))]
    let _ = (&dedup_targets, policy, out_dir, state);
}

fn collect_vhdx_candidates(ctx: &AutoGcScanCtx, policy: &Policy, state: &mut CollectedCandidates) {
    let (vhdx_list, _) =
        maint_observe::json_extract::discover_host_vhdx_and_largest_wsl(&ctx.localapp);
    for v in vhdx_list {
        let Some(vp_str) = v.get("path").and_then(Value::as_str) else {
            continue;
        };
        let vp = Path::new(vp_str);
        if !vp.is_file() || policy.is_protected_path(vp) {
            continue;
        }
        let phy_b = vp.metadata().map_or(0, |m| {
            maint_win32::filesystem_ntfs::get_physical_file_size(vp).unwrap_or(m.len())
        });
        if phy_b < 512 * 1024 * 1024 {
            continue;
        }
        let alloc_sum = maint_win32::query_file_allocated_ranges(vp, phy_b)
            .map_or(phy_b, |ranges| ranges.into_iter().map(|(_, l)| l).sum());
        let est_hole = phy_b.saturating_sub(alloc_sum).max(phy_b / 10);
        let locked = maint_win32::filesystem_ntfs::is_file_locked(vp);
        let kind_lbl = v.get("kind").and_then(Value::as_str).unwrap_or("vhdx");
        let id = state.alloc_id();
        state.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "VhdxCompact",
            title: format!(
                "虚拟磁盘膨胀观测 ({kind_lbl}: {})",
                vp.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("ext4.vhdx")
            ),
            path: vp,
            total_bytes_for_display: phy_b,
            reclaimable_bytes: est_hole,
            safe_auto: false,
            locked,
            reason: if locked {
                "虚拟磁盘正在使用中，需先执行 `wsl --shutdown` 后再压缩或稀疏释放".to_owned()
            } else {
                "手动确认项: 可在 `wsl --shutdown` 后执行稀疏打洞 / Optimize-VHD 收缩".to_owned()
            },
            action_kind: ACTION_KIND_VHDX_COMPACT,
            action_meta: to_val(&VhdxMeta {
                kind: kind_lbl,
                physical_gb: round_n(phy_b as f64 / 1_073_741_824.0, 2),
                allocated_bytes: alloc_sum,
                tier: ACCESS_TIER_ELEVATED_BATCH,
            }),
        }));
    }
}

pub(super) fn collect_custom_registered_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    if policy.registered_autogc_paths.is_empty() {
        return;
    }
    use maint_core::{ProbeProjection, RuleEvaluatorPort};
    use maint_observe::probe_engine::{AutoGcCandProjCtx, HostRuleEvaluator};
    let host_env = maint_observe::clean_catalog::build_host_path_env(policy);
    let evaluator = HostRuleEvaluator::default();
    let protected_trie = policy.compiled_protected_trie();
    let live_procs = ctx.procs.collect_running_names_lower();
    let wof_prefilter = crate::autogc::wof_prefilter::WofDiscoveryPrefilter::new(
        policy,
        opts.main_dir,
        &ctx.home,
        out_dir,
    );
    for ar in &policy.registered_autogc_paths {
        if !ar.enabled || ar.id.trim().is_empty() {
            continue;
        }
        if !opts.rule_ids.is_empty()
            && !opts.rule_ids.iter().any(|w| w.eq_ignore_ascii_case(&ar.id))
        {
            continue;
        }
        let z_id = if ar.zone_id.trim().is_empty() {
            maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
        } else {
            ar.zone_id.trim().to_ascii_lowercase()
        };
        if !ctx.want_zone(&z_id) {
            continue;
        }
        let trig = ar.trigger_watermark.trim().to_ascii_uppercase();
        let wm_ok = match trig.as_str() {
            "RED" => ctx.watermark == "RED",
            "YELLOW" => matches!(ctx.watermark.as_str(), "YELLOW" | "RED"),
            _ => true,
        };
        let locked = ar
            .lock_procs
            .iter()
            .any(|lp| live_procs.contains(lp.to_ascii_lowercase().as_str()));
        if let Ok(mut eval) =
            evaluator.evaluate_rule(Some(&ar.origin), &ar.matcher, &host_env, &|p| {
                protected_trie.contains_or_is_descendant(p)
            })
        {
            let is_wof_rule =
                ar.wof_compress_only || ar.action_kind == ACTION_KIND_COMPACT_NTFS_PATHS;
            if is_wof_rule && !eval.victim_paths.is_empty() {
                let (kept, bytes) =
                    wof_prefilter.filter_paths_with_bytes(std::mem::take(&mut eval.victim_paths));
                eval.hit_count = kept.len();
                eval.matched_physical_bytes = bytes;
                eval.victim_paths = kept;
            }
            let min_b = ar.min_reclaim_mb.saturating_mul(1_048_576);
            if eval.matched_physical_bytes >= min_b && eval.hit_count > 0 {
                let id = state.alloc_id();
                if !eval.victim_paths.is_empty() {
                    state.sidecar.insert(id.clone(), eval.victim_paths.clone());
                }
                let mut cand = ar.project(
                    &eval,
                    &AutoGcCandProjCtx {
                        allocated_id: id,
                        watermark_ok: wm_ok,
                        locked,
                    },
                );
                if ar.wof_compress_only && cand.action_kind != ACTION_KIND_COMPACT_NTFS_PATHS {
                    cand.action_kind = ACTION_KIND_COMPACT_NTFS_PATHS.to_owned();
                }
                let cand_idx = state.candidates.len();
                state.candidates.push(cand);
                state.custom_zone_tags.insert(cand_idx, z_id);
            }
        }
    }
}

pub(super) fn collect_ai_agent_log_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    state: &mut CollectedCandidates,
) {
    let roam_app = maint_core::host_user_dirs().config_dir;
    let adapters = maint_observe::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &ctx.home,
        &roam_app,
        Some(opts.main_dir),
    );
    for ad in &adapters {
        if !ad.enabled || ad.log_dirs.is_empty() {
            continue;
        }
        let min_days = f64::from(if ad.log_prune_days > 0 {
            ad.log_prune_days
        } else {
            14
        });
        for raw_dir in &ad.log_dirs {
            let log_dir = maint_core::expand_home_and_env(raw_dir, &ctx.home);
            if !log_dir.is_dir() {
                continue;
            }
            let st = get_dir_stats_kernel_simple(&log_dir, false);
            let b = st.logical_bytes;
            let (age, dt) = if st.max_write_ft > 0 {
                let dt = maint_win32::filetime_to_datetime_utc(st.max_write_ft);
                let age = ((UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
                (age, dt)
            } else {
                (0.0, UtcTimestamp::now())
            };
            if age >= min_days && b > 5 * 1024 * 1024 {
                let id = state.alloc_id();
                let label = if ad.label.trim().is_empty() {
                    ad.id.as_str()
                } else {
                    ad.label.as_str()
                };
                state.candidates.push(build_candidate(CandidateSpec {
                    id,
                    category: "ToolLogs",
                    title: format!("{label} 陈旧日志 (>{}d)", min_days as u32),
                    path: &log_dir,
                    total_bytes_for_display: b,
                    reclaimable_bytes: b,
                    safe_auto: true,
                    locked: false,
                    reason: format!("已停用工具日志(最近写入: {})", dt.to_date_z()),
                    action_kind: ACTION_KIND_REMOVE_DIR,
                    action_meta: to_val(&TargetDirMeta {
                        target_dir: log_dir.display().to_string(),
                    }),
                }));
            }
        }
    }
}

pub(super) fn collect_expired_plan_quarantine_candidates(
    policy: &Policy,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    let ttl_days = policy.clean_behavior.resolved_quarantine_plan_ttl_days();
    let Ok(rep) = crate::quarantine_placement::purge_expired_plan_quarantines_with_policy(
        out_dir, policy, ttl_days, true,
    ) else {
        return;
    };
    for item in rep.items {
        if item.status.starts_with("ERROR:") || item.bytes < 1024 * 1024 {
            continue;
        }
        let p = Path::new(&item.path);
        let id = state.alloc_id();
        state.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "PlanQuarantine",
            title: format!("过期清理计划隔离区 ({})", item.plan_id),
            path: p,
            total_bytes_for_display: item.bytes,
            reclaimable_bytes: item.bytes,
            safe_auto: true,
            locked: false,
            reason: format!(
                "已超过 {} 天回滚保留期（已存放 {:.1} 天，占用 {:.1} MB）",
                ttl_days, item.age_days, item.mb
            ),
            action_kind: ACTION_KIND_REMOVE_DIR,
            action_meta: to_val(&PlanQuarantineMeta {
                plan_id: &item.plan_id,
                age_days: item.age_days,
                ttl_days,
            }),
        }));
    }
}

pub(super) fn hydrate_cached_zone_candidates(ctx: &AutoGcScanCtx, state: &mut CollectedCandidates) {
    for z in &ctx.cached_zones_vec {
        let Some(ent) = ctx.zone_store.autogc.get(z.as_str()) else {
            continue;
        };
        for cached_c in &ent.candidates {
            if !Path::new(&cached_c.path).exists() {
                continue;
            }
            let mut cloned = cached_c.clone();
            let old_id = cloned.id.clone();
            let new_id = state.alloc_id();
            cloned.id = new_id.clone();
            if let Some(paths) = ent.sidecar.get(&old_id) {
                state.sidecar.insert(new_id.clone(), paths.clone());
                if let Some(meta_obj) = cloned.action_meta.as_object_mut()
                    && meta_obj.contains_key("sidecarRef")
                {
                    meta_obj.insert(
                        "sidecarRef".to_owned(),
                        Value::String(format!("autogc-paths.json#{new_id}")),
                    );
                }
            }
            state.candidates.push(cloned);
        }
    }
}
