use super::report_types::{
    AutoGcDeferredDrives, AutoGcDeferredSummary, AutoGcTotalMs, empty_obj, to_val,
};
use super::{
    AutoGcCandidate, AutoGcOpts, AutoGcReport, dev_vol_free_from_list, dev_vol_size_from_list,
};
use crate::autogc::scanners::{
    DiscoveredProject, evaluate_dev_watermark, evaluate_watched_data_drives,
};
use maint_core::FastHashSet;
use maint_core::UtcTimestamp;
use maint_core::config::{AutoGcCfg, Policy};
use maint_core::logging::write_maint_event;
use maint_core::logging::{LogLevel, MaintEvent};
use maint_core::math::round_n;
use maint_observe::scan_zones::{
    ScanZoneCacheStore, ZoneAutoGcCacheEntry, ZoneProbeInput, build_usn_dirty_zone_mask,
    normalize_volume_usn_key, resolve_system_usn_dirty_prefixes, resolve_system_usn_head,
    resolve_volume_usn_heads, select_dynamic_zones_with_dirty_prefixes_and_volumes,
};
use maint_win32::filesystem_ntfs::{VolumeSpaceInfo, query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::{
    ProcessTableSoA, query_power_and_idle_status, snapshot_processes_soa,
};
use maint_win32::usn_journal::UsnJournalHead;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(super) struct AutoGcScanCtx {
    pub main_dir: PathBuf,
    pub home: PathBuf,
    pub localapp: String,
    pub sys_drv: String,
    pub dev_root_opt: Option<PathBuf>,
    pub dev_drv_opt: Option<String>,
    pub dev_tag: String,
    pub procs: ProcessTableSoA,
    pub cargo_busy: bool,
    pub ra_busy: bool,
    pub c_free: f64,
    pub r_free: Option<f64>,
    pub r_size: Option<f64>,
    pub r_used: f64,
    pub watermark: String,
    pub data_free: Option<f64>,
    pub data_watermark: String,
    pub zone_store: ScanZoneCacheStore,
    pub vol_usn_heads: BTreeMap<String, UsnJournalHead>,
    pub sys_usn_head: Option<UsnJournalHead>,
    pub dirty_prefixes: Vec<String>,
    pub active_zone_ids: FastHashSet<String>,
    pub active_zones_vec: Vec<String>,
    pub cached_zones_vec: Vec<String>,
    pub cached_dev_breakdown: BTreeMap<String, f64>,
    pub shared_kondo_projects: Vec<DiscoveredProject>,
    pub prev_dev_zone: Option<ZoneAutoGcCacheEntry>,
    pub cargo_bucket_bytes_map: BTreeMap<String, u64>,
    pub want_git: bool,
    pub want_eco: bool,
}

impl AutoGcScanCtx {
    pub fn want_zone(&self, zid: &str) -> bool {
        self.active_zone_ids.contains(zid)
    }
}

pub(super) enum HwGuardOutcome {
    Proceed(usize),
    Deferred(Box<AutoGcReport>),
}

pub(super) fn check_boot_quiet_or_hw_guard(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    op_id: &str,
    sw: Instant,
) -> HwGuardOutcome {
    let mut hw_eval = maint_observe::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        false,
    );
    if !opts.dry_run && !opts.approve && (!opts.ignore_boot_quiet || !opts.ignore_hw_guard) {
        let quiet_min = policy.autogc.boot_quiet_minutes.unwrap_or(15.0).max(0.0);
        let (_, up_min, _) = if !opts.ignore_boot_quiet && quiet_min > 0.0 {
            maint_win32::sys_info::query_os_boot_and_uptime()
        } else {
            (UtcTimestamp::now(), quiet_min + 1.0, 0.0)
        };
        let in_boot_quiet = !opts.ignore_boot_quiet && quiet_min > 0.0 && up_min < quiet_min;
        let want_hw_defer = !opts.ignore_hw_guard && hw_eval.defer_autogc;
        if in_boot_quiet || want_hw_defer {
            let sys_drv = policy.resolved_system_drive();
            let vols_q = query_fixed_volumes();
            let c_free = dev_vol_free_from_list(&vols_q, &sys_drv)
                .or_else(|| query_drive_free_gb(&sys_drv))
                .unwrap_or(0.0);
            let dev_drv_opt = policy.resolved_dev_drive_prefix();
            let r_free = dev_drv_opt.as_deref().and_then(|dd| {
                dev_vol_free_from_list(&vols_q, dd).or_else(|| query_drive_free_gb(dd))
            });
            let r_size = dev_drv_opt
                .as_deref()
                .and_then(|dd| dev_vol_size_from_list(&vols_q, dd));
            let r_used = dev_used_gb_from_list(&vols_q, dev_drv_opt.as_deref());
            let watermark = evaluate_dev_watermark(r_free, r_size, eff_autogc).to_owned();
            let c_red_lim = policy.thresholds.resolved_system_volume_free_critical_gib();
            let is_red = watermark == "RED" || c_free < c_red_lim;
            if is_red {
                hw_eval = maint_observe::compute_guard::evaluate_hardware_guard(
                    &policy.hardware_guard,
                    opts.ignore_hw_guard,
                    true,
                );
            } else {
                let (ev_name, mode_tag, reason_str, msg) = if in_boot_quiet {
                    (
                        "autogc_deferred_boot_quiet",
                        "DEFERRED_BOOT_QUIET",
                        format!("boot_quiet_window(uptime={up_min:.1}m<{quiet_min:.1}m)"),
                        format!(
                            "deferred_boot_quiet uptimeMin={up_min:.1}<{quiet_min:.1} cFree={c_free:.2} devFree={:?} watermark={watermark}",
                            r_free
                        ),
                    )
                } else {
                    let r = hw_eval
                        .defer_reason
                        .clone()
                        .unwrap_or_else(|| "hardware_guard".to_owned());
                    (
                        "autogc_deferred_hw_guard",
                        "DEFERRED_HW_GUARD",
                        r.clone(),
                        format!(
                            "deferred_hw_guard reason={r} cFree={c_free:.2} devFree={:?} watermark={watermark} nvmeMaxC={:?}",
                            r_free, hw_eval.nvme_max_c
                        ),
                    )
                };
                let _ = write_maint_event(MaintEvent {
                    out_dir: Some(out_dir),
                    main_dir: opts.main_dir,
                    component: "autogc",
                    event: ev_name,
                    message: &msg,
                    level: LogLevel::Info,
                    op_id,
                    data: None,
                });
                return HwGuardOutcome::Deferred(Box::new(AutoGcReport {
                    schema_version: "2.2".to_owned(),
                    generated_at: maint_core::now_iso_utc(),
                    mode: mode_tag.to_owned(),
                    duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
                    watermark,
                    active_processes: empty_obj(),
                    drives: to_val(&AutoGcDeferredDrives {
                        system_free_gib: c_free,
                        dev_free_gib: r_free.unwrap_or(0.0),
                        dev_used_gib: r_used,
                    }),
                    dev_drive_breakdown_gb: BTreeMap::new(),
                    total_reclaimable_gb: 0.0,
                    pre_scan_summary: empty_obj(),
                    triage: empty_obj(),
                    summary: to_val(&AutoGcDeferredSummary { deferred: true }),
                    context_audit: None,
                    sidecar_paths: String::new(),
                    timings_ms: to_val(&AutoGcTotalMs {
                        total_ms: sw.elapsed().as_millis() as u64,
                    }),
                    reconcile: None,
                    deferred_reason: Some(reason_str),
                    candidates: Vec::new(),
                    executed: Vec::new(),
                }));
            }
        }
    }
    HwGuardOutcome::Proceed(hw_eval.effective_threads)
}

pub(super) fn dev_used_gb_from_list(vols: &[VolumeSpaceInfo], dev_drv_opt: Option<&str>) -> f64 {
    dev_drv_opt
        .and_then(|dd| vols.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0)
}

pub(super) fn prepare_scan_context(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
) -> AutoGcScanCtx {
    let udirs = maint_core::host_user_dirs();
    let home = udirs.home;
    let localapp = udirs.data_dir.to_string_lossy().into_owned();
    let sys_drv = policy.resolved_system_drive();
    let dev_root_opt = policy.resolved_dev_drive();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let dev_tag = dev_drv_opt.as_deref().unwrap_or("DevDrive").to_owned();

    let procs = snapshot_processes_soa();
    let cargo_busy = procs.any_name_lower(maint_observe::compute_guard::is_rust_compiler_or_cargo);
    let ra_busy = procs.any_name_lower(|nl| nl.contains("rust-analyzer"));

    let vols = query_fixed_volumes();
    let c_free = dev_vol_free_from_list(&vols, &sys_drv)
        .or_else(|| query_drive_free_gb(&sys_drv))
        .unwrap_or(0.0);
    let r_free = dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_free_from_list(&vols, dd).or_else(|| query_drive_free_gb(dd)));
    let r_size = dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_size_from_list(&vols, dd));
    let r_used = dev_used_gb_from_list(&vols, dev_drv_opt.as_deref());
    let watermark = evaluate_dev_watermark(r_free, r_size, eff_autogc).to_owned();
    let (data_free, data_watermark) = evaluate_watched_data_drives(&vols, eff_autogc);

    let pwr_idle = query_power_and_idle_status();
    let defer_heavy = cargo_busy
        || (policy.scan_zones.defer_on_battery && !pwr_idle.on_ac_power)
        || (policy.scan_zones.defer_on_active_fullscreen && pwr_idle.foreground_fullscreen);
    let mut zone_store = ScanZoneCacheStore::load(out_dir);
    let vol_drives: Vec<String> = vols.iter().map(|v| v.drive.clone()).collect();
    let vol_usn_heads = resolve_volume_usn_heads(&vol_drives, &sys_drv, out_dir);
    let sys_usn_head = vol_usn_heads
        .get(&normalize_volume_usn_key(&sys_drv))
        .copied()
        .or_else(|| resolve_system_usn_head(&sys_drv, out_dir));
    let dirty_prefixes = resolve_system_usn_dirty_prefixes(out_dir);
    let dirty_zone_mask = build_usn_dirty_zone_mask(&dirty_prefixes, policy);
    let zones = maint_observe::clean_catalog::effective_recognition_zones(policy);
    let has_explicit_zones = !opts.only_zones.is_empty() || !opts.only_zone_ids.is_empty();
    let use_interleaved = opts.interleaved
        && !has_explicit_zones
        && !opts.all_zones
        && watermark == "GREEN"
        && data_watermark == "GREEN"
        && !opts.force_cargo_sweep
        && !opts.include_dormant_scan;
    let zone_sel = select_dynamic_zones_with_dirty_prefixes_and_volumes(
        &zone_store.autogc,
        &mut zone_store.next_autogc_cursor,
        &zones,
        None,
        &ZoneProbeInput {
            cfg: &policy.scan_zones,
            now_utc: UtcTimestamp::now(),
            system_free_gb: c_free,
            dev_free_gb: r_free,
            force_all: !use_interleaved,
            emergency: watermark != "GREEN" || data_watermark != "GREEN",
            defer_heavy,
            has_dev_drive: dev_root_opt.is_some(),
            system_usn_head: sys_usn_head,
        },
        &maint_observe::scan_zones::DynamicZoneSignals {
            dirty_zone_mask,
            dirty_prefixes: &dirty_prefixes,
            volume_usn_heads: Some(&vol_usn_heads),
        },
    );
    let active_zone_ids: FastHashSet<String> = if has_explicit_zones {
        opts.only_zones
            .iter()
            .map(|z| z.as_str().to_owned())
            .chain(
                opts.only_zone_ids
                    .iter()
                    .map(|id| id.trim().to_ascii_lowercase())
                    .filter(|id| !id.is_empty()),
            )
            .collect()
    } else {
        zone_sel.scan_id_set().into_iter().collect()
    };
    let active_zones_vec: Vec<String> = if has_explicit_zones {
        let mut ordered: Vec<String> = opts
            .only_zones
            .iter()
            .map(|z| z.as_str().to_owned())
            .collect();
        for zid in &opts.only_zone_ids {
            let norm = zid.trim().to_ascii_lowercase();
            if !norm.is_empty() && !ordered.contains(&norm) {
                ordered.push(norm);
            }
        }
        ordered
    } else {
        zone_sel.scan_zone_ids.clone()
    };
    let cached_zones_vec = if !has_explicit_zones {
        zone_sel.cached_zone_ids
    } else {
        Vec::new()
    };
    let cached_dev_breakdown = (!active_zone_ids.contains(maint_core::rules::ZONE_DEV_DRIVE))
        .then(|| {
            zone_store
                .autogc
                .get(maint_core::rules::ZONE_DEV_DRIVE)
                .map(|e| e.dev_breakdown.clone())
        })
        .flatten()
        .unwrap_or_default();

    let has_safe_custom_markers = policy.custom_project_markers.iter().any(|m| m.safe_auto);
    let want_git = eff_autogc.git_gc.enabled
        || eff_autogc.git_gc.detect_merged_stale_worktrees
        || !eff_autogc.git_gc.worktree_parent_roots.is_empty()
        || opts.include_git;
    let want_eco = opts.include_dormant_scan
        || eff_autogc.auto_clean_dormant_artifacts
        || eff_autogc.report_protected_dev_artifacts
        || eff_autogc.dormant_subcache_independent_age
        || eff_autogc.dormant_include_nested_artifacts
        || (want_git && eff_autogc.git_gc.scan_linked_worktree_artifacts)
        || has_safe_custom_markers;
    let shared_kondo_projects = if active_zone_ids.contains(maint_core::rules::ZONE_DEV_DRIVE)
        || want_eco
    {
        crate::autogc::scanners::discover_dev_projects_kondo_in(policy, &home, Some(opts.main_dir))
    } else {
        Vec::new()
    };
    let prev_dev_zone = zone_store
        .autogc
        .get(maint_core::rules::ZONE_DEV_DRIVE)
        .cloned();
    let cargo_bucket_bytes_map = prev_dev_zone
        .as_ref()
        .map(|z| z.cargo_bucket_bytes.clone())
        .unwrap_or_default();

    AutoGcScanCtx {
        main_dir: opts.main_dir.to_path_buf(),
        home,
        localapp,
        sys_drv,
        dev_root_opt,
        dev_drv_opt,
        dev_tag,
        procs,
        cargo_busy,
        ra_busy,
        c_free,
        r_free,
        r_size,
        r_used,
        watermark,
        data_free,
        data_watermark: data_watermark.to_owned(),
        zone_store,
        vol_usn_heads,
        sys_usn_head,
        dirty_prefixes,
        active_zone_ids,
        active_zones_vec,
        cached_zones_vec,
        cached_dev_breakdown,
        shared_kondo_projects,
        prev_dev_zone,
        cargo_bucket_bytes_map,
        want_git,
        want_eco,
    }
}

pub(super) struct ZoneCachePersistInput<'a> {
    pub out_dir: &'a Path,
    pub candidates: &'a [AutoGcCandidate],
    pub live_scanned_len: usize,
    pub cand_zones: &'a [String],
    pub sidecar: &'a BTreeMap<String, Vec<String>>,
    pub dev_breakdown: &'a BTreeMap<String, f64>,
    pub cargo_bucket_bytes_map: &'a BTreeMap<String, u64>,
    pub now_zone_iso: &'a str,
    pub z_dur_ms: u64,
}

pub(super) fn persist_zone_cache(ctx: &mut AutoGcScanCtx, input: ZoneCachePersistInput<'_>) {
    let ZoneCachePersistInput {
        out_dir,
        candidates,
        live_scanned_len,
        cand_zones,
        sidecar,
        dev_breakdown,
        cargo_bucket_bytes_map,
        now_zone_iso,
        z_dur_ms,
    } = input;
    if ctx.active_zones_vec.is_empty() {
        return;
    }
    let c_free_post = query_drive_free_gb(&ctx.sys_drv).unwrap_or(ctx.c_free);
    let r_free_post = ctx
        .dev_drv_opt
        .as_deref()
        .and_then(query_drive_free_gb)
        .or(ctx.r_free);
    for z in &ctx.active_zones_vec {
        let mut z_cands = Vec::new();
        let mut z_sidecar = BTreeMap::new();
        for (idx, c) in candidates[..live_scanned_len].iter().enumerate() {
            if cand_zones.get(idx).is_some_and(|cz| cz == z) && !c.executed {
                z_cands.push(c.clone());
                if let Some(paths) = sidecar.get(&c.id) {
                    z_sidecar.insert(c.id.clone(), paths.clone());
                }
            }
        }
        ctx.zone_store.autogc.insert(
            z.clone(),
            ZoneAutoGcCacheEntry {
                scanned_utc: now_zone_iso.to_owned(),
                duration_ms: z_dur_ms,
                system_free_gb: Some(c_free_post),
                dev_free_gb: r_free_post,
                usn_journal_id: ctx.sys_usn_head.map(|u| u.journal_id),
                usn_next: ctx.sys_usn_head.map(|u| u.next_usn),
                usn_lowest_valid: ctx.sys_usn_head.map(|u| u.lowest_valid_usn),
                volume_usn_heads: ctx.vol_usn_heads.clone(),
                dev_breakdown: if z == maint_core::rules::ZONE_DEV_DRIVE {
                    dev_breakdown.clone()
                } else {
                    BTreeMap::new()
                },
                cargo_bucket_bytes: if z == maint_core::rules::ZONE_DEV_DRIVE {
                    cargo_bucket_bytes_map.clone()
                } else {
                    BTreeMap::new()
                },
                candidates: z_cands,
                sidecar: z_sidecar,
                ..Default::default()
            },
        );
    }
    let _ = crate::autogc::save_zone_cache_atomic(&ctx.zone_store, out_dir);
}
