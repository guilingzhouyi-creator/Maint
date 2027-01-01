use super::preflight::AutoGcScanCtx;
use super::report_types::{
    DormantMeta, EcosystemRemoveMeta, OrphanMeta, RustSurgicalMeta, SccacheMeta, to_val,
};
use super::{AutoGcCandidate, AutoGcOpts};
use crate::autogc::ecosystem::{GcRootsIndex, evaluate_ecosystem_artifacts_with_projects};
use crate::autogc::git_probe::scan_git_repositories_for_autogc;
use crate::autogc::rules::{CandidateSpec, build_candidate};
use crate::autogc::scanners::{
    DiscoveredProject, collect_sccache_lru_candidates, scan_dormant_tools,
    sccache_cap_for_watermark,
};
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::collectors_extra::{
    collect_blindspot_candidates, collect_custom_registered_candidates,
    collect_expired_plan_quarantine_candidates, hydrate_cached_zone_candidates,
};

#[cfg(feature = "sqlite-sessions")]
use super::collectors_extra::collect_sqlite_vacuum_candidate;

pub(super) struct CollectedCandidates {
    pub candidates: Vec<AutoGcCandidate>,
    pub sidecar: BTreeMap<String, Vec<String>>,
    pub dev_breakdown: BTreeMap<String, f64>,
    pub cargo_bucket_bytes_map: BTreeMap<String, u64>,
    pub dev_split_idx: usize,
    pub ai_split_idx: usize,
    pub custom_zone_tags: BTreeMap<usize, String>,
    pub live_scanned_len: usize,
    pub cand_zones: Vec<String>,
    pub next_id: usize,
}

impl CollectedCandidates {
    pub(super) fn alloc_id(&mut self) -> String {
        let id = format!("GC-{:02}", self.next_id);
        self.next_id += 1;
        id
    }
}

pub(super) fn alloc_gc_id(next_id: &mut usize) -> String {
    let id = format!("GC-{next_id:02}");
    *next_id += 1;
    id
}

pub(super) fn collect_all_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
) -> CollectedCandidates {
    let mut state = CollectedCandidates {
        candidates: Vec::new(),
        sidecar: BTreeMap::new(),
        dev_breakdown: BTreeMap::new(),
        cargo_bucket_bytes_map: ctx.cargo_bucket_bytes_map.clone(),
        dev_split_idx: 0,
        ai_split_idx: 0,
        custom_zone_tags: BTreeMap::new(),
        live_scanned_len: 0,
        cand_zones: Vec::new(),
        next_id: 1,
    };

    if ctx.want_zone(maint_core::rules::ZONE_DEV_DRIVE) {
        super::collectors_wof::collect_dev_drive_candidates(
            ctx, opts, policy, eff_autogc, &mut state,
        );
        collect_isolated_target_candidates(policy, eff_autogc, &mut state);
    } else {
        state.dev_breakdown = ctx.cached_dev_breakdown.clone();
    }
    state.dev_split_idx = state.candidates.len();

    if ctx.want_zone(maint_core::rules::ZONE_CACHES_BLINDSPOT) {
        collect_blindspot_candidates(ctx, policy, eff_autogc, out_dir, &mut state);
    }

    collect_custom_registered_candidates(ctx, opts, policy, out_dir, &mut state);

    state.ai_split_idx = state.candidates.len();
    if ctx.want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        super::collectors_extra::collect_ai_agent_log_candidates(ctx, opts, policy, &mut state);
    }

    if !opts.cache_zone_only() {
        collect_dormant_and_ecosystem_candidates(ctx, opts, policy, eff_autogc, &mut state);
    }

    #[cfg(feature = "sqlite-sessions")]
    if ctx.want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        collect_sqlite_vacuum_candidate(eff_autogc, out_dir, &mut state);
    }

    if ctx.want_zone(maint_core::rules::ZONE_CACHES_BLINDSPOT) {
        collect_expired_plan_quarantine_candidates(policy, out_dir, &mut state);
    }

    state.cand_zones = (0..state.candidates.len())
        .map(|idx| {
            if let Some(z) = state.custom_zone_tags.get(&idx) {
                z.clone()
            } else if idx < state.dev_split_idx {
                maint_core::rules::ZONE_DEV_DRIVE.to_owned()
            } else if idx >= state.ai_split_idx {
                maint_core::rules::ZONE_AI_AGENTS.to_owned()
            } else {
                maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
            }
        })
        .collect();
    state.live_scanned_len = state.candidates.len();
    hydrate_cached_zone_candidates(ctx, &mut state);
    state
}

fn collect_isolated_target_candidates(
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    if eff_autogc.extra_cargo_target_parents.is_empty() {
        return;
    }
    let mut eff_policy = policy.clone();
    eff_policy.autogc = eff_autogc.clone();
    let scan = crate::autogc::scanners::scan_isolated_cargo_targets(&eff_policy);
    for hit in scan.hits {
        if !hit.eligible_by_size_or_empty && !scan.total_warn_triggered {
            continue;
        }
        let p_str = hit.path.display().to_string();
        if state
            .candidates
            .iter()
            .any(|c| c.path.eq_ignore_ascii_case(&p_str))
        {
            continue;
        }
        let name = hit
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target-*");
        let display_b = hit.physical_bytes.max(4096);
        let id = state.alloc_id();
        state.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "IsolatedCargoTarget",
            title: if hit.is_empty {
                format!("Empty Isolated Cargo Target ({name})")
            } else {
                format!("Isolated Cargo Target ({name}, idle {:.1}h)", hit.idle_hours)
            },
            path: &hit.path,
            total_bytes_for_display: display_b,
            reclaimable_bytes: if hit.locked { 0 } else { display_b },
            safe_auto: hit.safe_auto,
            locked: hit.locked,
            reason: if hit.locked {
                "Active CARGO_TARGET_DIR or locked/in-use isolated target directory".to_owned()
            } else if scan.total_warn_triggered && hit.physical_bytes < scan.min_report_bytes {
                format!(
                    "Aggregate isolated target size ({:.1} MiB) reached warning threshold ({:.1} MiB); idle {:.1}h",
                    scan.total_bytes as f64 / 1_048_576.0,
                    scan.total_warn_bytes as f64 / 1_048_576.0,
                    hit.idle_hours
                )
            } else {
                format!(
                    "Idle isolated Cargo target ({:.1}h >= threshold); {}",
                    hit.idle_hours,
                    if hit.is_empty { "empty directory" } else { "Cargo build markers verified" }
                )
            },
            action_kind: if hit.locked {
                maint_core::config::catalog::ACTION_KIND_NONE
            } else {
                maint_core::config::catalog::ACTION_KIND_REMOVE_DIR
            },
            action_meta: to_val(&OrphanMeta {
                parent: hit.parent.display().to_string(),
                idle_hours: round_n(hit.idle_hours, 1),
                is_empty: hit.is_empty,
                total_isolated_bytes: scan.total_bytes,
                total_warn_triggered: scan.total_warn_triggered,
            }),
        }));
    }
}

pub(super) fn collect_sccache_candidate(
    ctx: &AutoGcScanCtx,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    let sccache_dir_opt = std::env::var_os("SCCACHE_DIR")
        .and_then(|s| (!s.is_empty()).then(|| PathBuf::from(s)))
        .filter(|p| p.is_dir())
        .or_else(|| {
            ctx.dev_root_opt
                .as_ref()
                .map(|d| d.join("sccache"))
                .filter(|p| p.is_dir())
        });
    let sccache_cap = sccache_cap_for_watermark(&ctx.watermark, eff_autogc);
    let min_age_h = eff_autogc.resolved_sccache_min_age_hours();
    let Some(sccache_dir) = sccache_dir_opt.filter(|p| p.is_dir()) else {
        return;
    };
    let (sc_tot, sc_recl, sc_victims) =
        collect_sccache_lru_candidates(&sccache_dir, sccache_cap, min_age_h);
    if ctx
        .dev_root_opt
        .as_ref()
        .is_some_and(|d| d.join("sccache") == sccache_dir)
    {
        state.dev_breakdown.insert(
            "sccache".to_owned(),
            round_n(sc_tot as f64 / 1_073_741_824.0, 3),
        );
    } else if let Some(ref d) = ctx.dev_root_opt {
        let sub_sc = d.join("sccache");
        if !state.dev_breakdown.contains_key("sccache") {
            let gb = if sub_sc.is_dir() {
                round_n(
                    get_dir_stats_kernel_simple(&sub_sc, true).physical_bytes as f64
                        / 1_073_741_824.0,
                    3,
                )
            } else {
                0.0
            };
            state.dev_breakdown.insert("sccache".to_owned(), gb);
        }
    }
    if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
        let id = state.alloc_id();
        let samples: Vec<String> = sc_victims
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect();
        let all_paths: Vec<String> = sc_victims.iter().map(|p| p.display().to_string()).collect();
        state.sidecar.insert(id.clone(), all_paths);
        state.candidates.push(build_candidate(CandidateSpec {
            id: id.clone(),
            category: "SccacheTrim",
            title: format!(
                "{} sccache LRU冷缓存裁枝 (目标<={sccache_cap}GB)",
                ctx.dev_tag
            ),
            path: &sccache_dir,
            total_bytes_for_display: sc_tot,
            reclaimable_bytes: sc_recl,
            safe_auto: true,
            locked: false,
            reason: format!(
                "当前{:.2}GB超{}上限({sccache_cap}GB), 按最旧(>{min_age_h}h)LRU淘汰 {} 个冷对象",
                sc_tot as f64 / 1_073_741_824.0,
                ctx.watermark,
                sc_victims.len()
            ),
            action_kind: maint_core::config::catalog::ACTION_KIND_TRIM_SCCACHE_LRU,
            action_meta: to_val(&SccacheMeta {
                cap_gb: sccache_cap,
                target_dir: sccache_dir.display().to_string(),
                min_age_hours: min_age_h,
                path_count: sc_victims.len(),
                sample_paths: &samples,
                sidecar_ref: format!("autogc-paths.json#{id}"),
            }),
        }));
    }
}

fn collect_dormant_and_ecosystem_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    if opts.include_dormant_scan {
        for d in scan_dormant_tools(
            &ctx.main_dir,
            &ctx.home,
            &ctx.localapp,
            &maint_core::host_user_dirs().config_dir.to_string_lossy(),
            ctx.dev_root_opt.as_deref(),
            policy,
        ) {
            let id = state.alloc_id();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "DormantTool",
                title: format!("休眠目录: {}", d.label),
                path: &d.path,
                total_bytes_for_display: d.logical_bytes,
                reclaimable_bytes: 0,
                safe_auto: false,
                locked: false,
                reason: format!(
                    "只报不自动删; 已闲置 {} 天(最近写入: {})",
                    d.age_days,
                    d.dt.to_date_z()
                ),
                action_kind: maint_core::config::catalog::ACTION_KIND_NONE,
                action_meta: to_val(&DormantMeta {
                    scope: d.scope,
                    age_days: d.age_days,
                }),
            }));
        }
    }
    let mut extra_worktree_projects: Vec<DiscoveredProject> = Vec::new();
    if ctx.want_git {
        let mut eff_policy_git = policy.clone();
        eff_policy_git.autogc = eff_autogc.clone();
        let gc_roots = GcRootsIndex::build(&eff_policy_git, &ctx.home, &ctx.shared_kondo_projects);
        let include_prot_git = eff_autogc.report_protected_dev_artifacts || opts.include_git;
        let mut next_id = state.next_id;
        let mut alloc = || alloc_gc_id(&mut next_id);
        let git_scan = scan_git_repositories_for_autogc(
            &eff_policy_git,
            &ctx.home,
            &gc_roots,
            include_prot_git,
            &ctx.shared_kondo_projects,
            &mut alloc,
        );
        state.next_id = next_id;
        state.candidates.extend(git_scan.candidates);
        state.sidecar.extend(git_scan.sidecar);
        extra_worktree_projects = git_scan.linked_worktree_projects;
    }
    if ctx.want_eco {
        let include_non_auto = opts.include_dormant_scan;
        let mut combined_projects: Vec<DiscoveredProject>;
        let eco_projects: &[DiscoveredProject] = if extra_worktree_projects.is_empty() {
            &ctx.shared_kondo_projects
        } else {
            combined_projects = ctx.shared_kondo_projects.clone();
            combined_projects.extend(extra_worktree_projects);
            &combined_projects
        };
        let (eco_hits, _) = evaluate_ecosystem_artifacts_with_projects(
            policy,
            &ctx.home,
            eco_projects,
            eff_autogc.resolved_dormant_min_age_days(),
            eff_autogc.resolved_dormant_artifact_min_mb() * 1_048_576,
            include_non_auto,
        );
        for h in eco_hits {
            let id = state.alloc_id();
            let is_rust_surgical = h.ecosystem == "rust-target";
            let is_protected = h.protected_by.is_some();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: if is_rust_surgical {
                    "IncrementalPrune"
                } else {
                    "DormantProjectArtifact"
                },
                title: if is_rust_surgical {
                    format!(
                        "仓库内 target 原生精剪: {}",
                        h.path
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .unwrap_or(&h.pkg_name)
                    )
                } else {
                    format!(
                        "休眠项目依赖 ({}): {}",
                        h.ecosystem,
                        h.path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&h.pkg_name)
                    )
                },
                path: &h.path,
                total_bytes_for_display: h.logical_bytes,
                reclaimable_bytes: if is_protected {
                    0
                } else {
                    h.effective_reclaimable_bytes
                },
                safe_auto: if is_protected {
                    false
                } else if is_rust_surgical {
                    !ctx.cargo_busy && h.safe_auto
                } else {
                    h.safe_auto
                },
                locked: is_protected || (is_rust_surgical && ctx.cargo_busy),
                reason: h.reason,
                action_kind: if is_protected {
                    maint_core::config::catalog::ACTION_KIND_NONE
                } else if is_rust_surgical {
                    maint_core::config::catalog::ACTION_KIND_CARGO_SWEEP
                } else {
                    maint_core::config::catalog::ACTION_KIND_REMOVE_DIR
                },
                action_meta: if is_rust_surgical {
                    to_val(&RustSurgicalMeta {
                        ecosystem: h.ecosystem,
                        package: &h.pkg_name,
                        age_days: h.age_days,
                        cap_mb: eff_autogc.resolved_cargo_cap_mb(&ctx.watermark),
                        days: (eff_autogc.resolved_dormant_min_age_days().round() as u64).max(7),
                        force_sweep: h.age_days >= eff_autogc.resolved_dormant_min_age_days(),
                        preserve_binaries: eff_autogc.preserve_cargo_binaries,
                        keep_incremental: eff_autogc.resolved_cargo_incremental_keep_sessions(),
                        protected_by: &h.protected_by,
                    })
                } else {
                    to_val(&EcosystemRemoveMeta {
                        ecosystem: h.ecosystem,
                        package: &h.pkg_name,
                        age_days: h.age_days,
                        cas_hardlinked: h.cas_hardlinked,
                        protected_by: &h.protected_by,
                    })
                },
            }));
        }
    }
}
