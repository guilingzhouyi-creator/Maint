use super::cargo_buckets::{scan_cargo_buckets_into, CargoBucketScanCtx, CargoBucketScanOut};
use super::ecosystem::{
    evaluate_ecosystem_artifacts_with_projects, scan_dead_rust_toolchain_artifacts_with_projects,
};
use super::rules::{build_candidate, CandidateSpec};
use super::scanners::{
    append_gc_log, collect_sccache_lru_candidates, discover_cargo_registry_src_roots,
    discover_dev_projects_kondo, evaluate_dev_watermark, evaluate_watched_data_drives,
    prune_gradle_old_versions, scan_dormant_tools, scan_r_drive_breakdown_skip,
    sccache_cap_for_watermark, DiscoveredProject,
};
#[cfg(feature = "sqlite-sessions")]
use crate::context_telemetry::invoke_context_audit;
use crate::gc::{build_maint_gc_trend_report, write_maint_gc_event, GcLedgerEvent};
use crate::scan_zones::{
    build_usn_dirty_zone_mask, resolve_system_usn_dirty_prefixes, resolve_volume_usn_heads,
    select_dynamic_zones_with_dirty_prefixes_and_volumes, ScanZone, ScanZoneCacheStore,
    ZoneAutoGcCacheEntry, ZoneProbeInput,
};
use chrono::Utc;
use maint_core::config::catalog::{
    ACTION_KIND_CARGO_SWEEP, ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_REMOVE_DIR,
};
use maint_core::config::{or_pos_f64, or_pos_usize, AutoGcCfg, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent, MaintEventMeta};
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel_simple, query_drive_free_gb, query_fixed_volumes,
};
use maint_win32::memory_pdh::{query_power_and_idle_status, round_n, snapshot_processes_soa};
use maint_win32::os_env::{write_maint_event, write_maint_event_meta};
use maint_win32::sync::NamedMutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct AutoGcOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub approve: bool,
    pub auto_safe_tier1: bool,
    pub dry_run: bool,
    pub include_dormant_scan: bool,
    pub include_git: bool,
    pub force_cargo_sweep: bool,
    pub auto_compact_cold: bool,
    pub skip_context_audit: bool,
    pub ids: Vec<String>,
    pub categories: Vec<String>,
    pub compact_only: bool,
    pub include_soft_locked: bool,
    pub interleaved: bool,
    pub all_zones: bool,
    pub ignore_boot_quiet: bool,
    pub ignore_hw_guard: bool,
    pub include_wsl: bool,
    pub only_zones: Vec<ScanZone>,
    pub only_zone_ids: Vec<String>,
    pub watermark_mode_override: Option<&'a str>,
    pub yellow_gb_override: Option<f64>,
    pub red_gb_override: Option<f64>,
    pub yellow_pct_override: Option<f64>,
    pub red_pct_override: Option<f64>,
}

impl<'a> AutoGcOpts<'a> {
    /// Default safe options anchored to `main_dir` (DRY_RUN must still be opted in explicitly).
    #[must_use]
    pub fn new(main_dir: &'a Path) -> Self {
        Self {
            main_dir,
            out_dir_override: None,
            approve: false,
            auto_safe_tier1: false,
            dry_run: false,
            include_dormant_scan: false,
            include_git: false,
            force_cargo_sweep: false,
            auto_compact_cold: false,
            skip_context_audit: true,
            ids: Vec::new(),
            categories: Vec::new(),
            compact_only: false,
            include_soft_locked: false,
            interleaved: false,
            all_zones: false,
            ignore_boot_quiet: false,
            ignore_hw_guard: false,
            include_wsl: false,
            only_zones: Vec::new(),
            only_zone_ids: Vec::new(),
            watermark_mode_override: None,
            yellow_gb_override: None,
            red_gb_override: None,
            yellow_pct_override: None,
            red_pct_override: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoGcCandidate {
    pub id: String,
    pub category: String,
    pub title: String,
    pub path: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: Option<u64>,
    #[serde(rename = "totalGb")]
    pub total_gb: f64,
    #[serde(rename = "totalMb")]
    pub total_mb: f64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableGb")]
    pub reclaimable_gb: f64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    pub locked: bool,
    #[serde(rename = "softLocked")]
    pub soft_locked: bool,
    pub reason: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "actionMeta")]
    pub action_meta: Value,
    pub executed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcExecutedEntry {
    pub id: String,
    pub status: String,
    #[serde(rename = "reclaimedMb")]
    pub reclaimed_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoGcReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub mode: String,
    #[serde(rename = "durationSec")]
    pub duration_sec: f64,
    pub watermark: String,
    #[serde(rename = "activeProcesses")]
    pub active_processes: Value,
    pub drives: Value,
    #[serde(rename = "devDriveBreakdownGb")]
    pub dev_drive_breakdown_gb: BTreeMap<String, f64>,
    #[serde(rename = "totalReclaimableGb")]
    pub total_reclaimable_gb: f64,
    #[serde(rename = "preScanSummary")]
    pub pre_scan_summary: Value,
    pub triage: Value,
    pub summary: Value,
    #[serde(rename = "contextAudit")]
    pub context_audit: Option<Value>,
    #[serde(rename = "sidecarPaths")]
    pub sidecar_paths: String,
    #[serde(rename = "timingsMs")]
    pub timings_ms: Value,
    #[serde(rename = "deferredReason", skip_serializing_if = "Option::is_none")]
    pub deferred_reason: Option<String>,
    pub candidates: Vec<AutoGcCandidate>,
    pub executed: Vec<AutoGcExecutedEntry>,
}

struct ActiveLockFileGuard(PathBuf);

impl Drop for ActiveLockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn resolve_effective_mode_str(opts: &AutoGcOpts<'_>, policy: &Policy) -> &'static str {
    if opts.dry_run {
        "DRY_RUN"
    } else if opts.approve {
        "APPROVE_EXEC"
    } else if opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1 || opts.auto_compact_cold {
        "AUTO_SAFE"
    } else {
        "AUDIT_ONLY"
    }
}

fn resolve_effective_autogc(base: &AutoGcCfg, opts: &AutoGcOpts<'_>) -> Result<AutoGcCfg> {
    let mut cfg = base.clone();
    if let Some(m) = opts.watermark_mode_override {
        let trimmed = m.trim();
        if !trimmed.is_empty() {
            cfg.watermark_mode = trimmed.to_owned();
        }
    }
    if let Some(y) = opts.yellow_gb_override {
        cfg.watermark_yellow_gb = y;
    }
    if let Some(r) = opts.red_gb_override {
        cfg.watermark_red_gb = r;
    }
    if let Some(yp) = opts.yellow_pct_override {
        cfg.watermark_yellow_pct = yp;
    }
    if let Some(rp) = opts.red_pct_override {
        cfg.watermark_red_pct = rp;
    }
    if opts.include_git {
        cfg.git_gc.enabled = true;
    }
    cfg.validate()?;
    Ok(cfg)
}

fn dev_vol_size_from_list(
    vols: &[maint_win32::filesystem_ntfs::VolumeSpaceInfo],
    drive: &str,
) -> Option<f64> {
    let want = drive.trim_end_matches(['\\', '/']);
    vols.iter()
        .find(|v| {
            v.drive
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(want)
        })
        .map(|v| v.size_gb)
}

/// Complete Rust equivalent of `actions\Invoke-AutoGc.ps1` (Schema 2.2 + sidecar + ledger).
pub fn run_auto_gc(opts: &AutoGcOpts<'_>) -> Result<AutoGcReport> {
    let sw = Instant::now();
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let eff_autogc = resolve_effective_autogc(&policy.autogc, opts)?;
    if !opts.dry_run
        && (opts.approve
            || opts.auto_safe_tier1
            || eff_autogc.auto_safe_tier1
            || opts.auto_compact_cold)
    {
        policy.require_mutation_safelist()?;
    }
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let outp = maint_core::OutPaths::new(&out_dir);
    let log_dir = outp.logs_dir();
    let rep_dir = outp.reports_dir();
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let op_id = new_op_id("autogc");
    let mode_str = resolve_effective_mode_str(opts, &policy);

    // Boot-quiet & hardware-guard gates: avoid competing with boot/battery/fullscreen/hot NVMe unless disk hits RED emergency
    let mut hw_eval = crate::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        false,
    );
    if !opts.dry_run && !opts.approve && (!opts.ignore_boot_quiet || !opts.ignore_hw_guard) {
        let quiet_min = policy.autogc.boot_quiet_minutes.unwrap_or(15.0).max(0.0);
        let (_, up_min, _) = if !opts.ignore_boot_quiet && quiet_min > 0.0 {
            maint_win32::sys_info::query_os_boot_and_uptime()
        } else {
            (Utc::now(), quiet_min + 1.0, 0.0)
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
            let r_used = dev_drv_opt
                .as_deref()
                .and_then(|dd| vols_q.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
                .map(|v| round_n(v.size_gb - v.free_gb, 2))
                .unwrap_or(0.0);
            let watermark = evaluate_dev_watermark(r_free, r_size, &eff_autogc).to_owned();
            let c_red_lim = or_pos_f64(policy.thresholds.m1_full_gb, 80.0);
            let is_red = watermark == "RED" || c_free < c_red_lim;
            if is_red {
                hw_eval = crate::compute_guard::evaluate_hardware_guard(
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
                    out_dir: Some(&out_dir),
                    main_dir: opts.main_dir,
                    component: "autogc",
                    event: ev_name,
                    message: &msg,
                    level: LogLevel::Info,
                    op_id: &op_id,
                    data: None,
                });
                return Ok(AutoGcReport {
                    schema_version: "2.2".to_owned(),
                    generated_at: maint_core::now_iso_utc(),
                    mode: mode_tag.to_owned(),
                    duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
                    watermark,
                    active_processes: json!({}),
                    drives: json!({
                        "systemFreeGb": c_free,
                        "devFreeGb": r_free.unwrap_or(0.0),
                        "devUsedGb": r_used,
                    }),
                    dev_drive_breakdown_gb: BTreeMap::new(),
                    total_reclaimable_gb: 0.0,
                    pre_scan_summary: json!({}),
                    triage: json!({}),
                    summary: json!({ "deferred": true }),
                    context_audit: None,
                    sidecar_paths: String::new(),
                    timings_ms: json!({ "totalMs": sw.elapsed().as_millis() as u64 }),
                    deferred_reason: Some(reason_str),
                    candidates: Vec::new(),
                    executed: Vec::new(),
                });
            }
        }
    }
    let _hw_threads = hw_eval.effective_threads;

    let lock_sw = Instant::now();
    let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_AUTOGC);
    let active_lock_path = maint_core::OutPaths::new(&out_dir).autogc_active_lock();
    let _mtx_guard = if let Some(g) = NamedMutex::acquire(&mtx, 2_500)? {
        g
    } else {
        if let Ok(holder) = maint_core::sync::read_json_no_bom::<Value>(&active_lock_path) {
            let pid = holder.get("pid").and_then(Value::as_u64).unwrap_or(0);
            let h_mode = holder.get("mode").and_then(Value::as_str).unwrap_or("?");
            let h_op = holder.get("opId").and_then(Value::as_str).unwrap_or("?");
            let started = holder
                .get("startedUtc")
                .and_then(Value::as_str)
                .unwrap_or("?");
            eprintln!(
                "[maint autogc] waiting on busy mutex held by pid={pid} mode={h_mode} opId={h_op} started={started}"
            );
        }
        NamedMutex::acquire(&mtx, 117_500)?.ok_or_else(|| {
            maint_core::error::MaintError::LockTimeout {
                name: mtx.clone(),
                timeout_ms: 120_000,
            }
        })?
    };
    let lock_wait_ms = lock_sw.elapsed().as_millis() as u64;
    let _ = write_atomic_utf8(
        &active_lock_path,
        &format!(
            "{}\n",
            json!({
                "pid": std::process::id(),
                "opId": op_id,
                "mode": mode_str,
                "startedUtc": maint_core::now_iso_utc(),
            })
        ),
    );
    let _active_guard = ActiveLockFileGuard(active_lock_path);
    run_auto_gc_inner(
        opts,
        &policy,
        &eff_autogc,
        &out_dir,
        &log_dir,
        &rep_dir,
        sw,
        &op_id,
        mode_str,
        lock_wait_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_auto_gc_inner(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    log_dir: &Path,
    _rep_dir: &Path,
    sw: Instant,
    op_id: &str,
    mode_str: &str,
    lock_wait_ms: u64,
) -> Result<AutoGcReport> {
    let log_file = log_dir.join(maint_core::config::catalog::FILE_AUTOGC_ROTATING_LOG);

    let home_str = std::env::var("USERPROFILE").unwrap_or_default();
    let home = PathBuf::from(&home_str);
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let sys_drv = policy.resolved_system_drive();
    let dev_root_opt = policy.resolved_dev_drive();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let dev_tag = dev_drv_opt.as_deref().unwrap_or("DevDrive");

    let procs = snapshot_processes_soa();
    let cargo_busy = procs.any_name_lower(|nl| {
        matches!(
            nl.trim_end_matches(".exe"),
            "cargo" | "rustc" | "cargo-clippy" | "clippy-driver"
        )
    });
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
    let r_used = dev_drv_opt
        .as_deref()
        .and_then(|dd| vols.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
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
        .get(&crate::scan_zones::normalize_volume_usn_key(&sys_drv))
        .copied()
        .or_else(|| crate::scan_zones::resolve_system_usn_head(&sys_drv, out_dir));
    let dirty_prefixes = resolve_system_usn_dirty_prefixes(out_dir);
    let dirty_zone_mask = build_usn_dirty_zone_mask(&dirty_prefixes, policy);
    let zones = crate::clean_catalog::effective_recognition_zones(policy);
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
            now_utc: Utc::now(),
            system_free_gb: c_free,
            dev_free_gb: r_free,
            force_all: !use_interleaved,
            emergency: watermark != "GREEN" || data_watermark != "GREEN",
            defer_heavy,
            has_dev_drive: dev_root_opt.is_some(),
            system_usn_head: sys_usn_head,
        },
        dirty_zone_mask,
        &dirty_prefixes,
        Some(&vol_usn_heads),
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
    let cached_zones_vec: Vec<String> = if !has_explicit_zones {
        zone_sel.cached_zone_ids.clone()
    } else {
        Vec::new()
    };
    let want_zone = |zid: &str| active_zone_ids.contains(zid);

    let zone_sw = Instant::now();
    let mut dev_breakdown: BTreeMap<String, f64>;
    let cached_dev_breakdown = (!want_zone(maint_core::rules::ZONE_DEV_DRIVE))
        .then(|| {
            zone_store
                .autogc
                .get(maint_core::rules::ZONE_DEV_DRIVE)
                .map(|e| e.dev_breakdown.clone())
        })
        .flatten()
        .unwrap_or_default();

    append_gc_log(
        &log_file,
        &format!(
            "[{}] Auto-GC START mode={mode_str} watermark={watermark} C_Free={c_free:.2} GB, R_Free={:.2} GB zonesScanned={:?} zonesCached={:?}",
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
            r_free.unwrap_or(0.0),
            active_zones_vec,
            cached_zones_vec,
        ),
    );

    let mut candidates: Vec<AutoGcCandidate> = Vec::new();
    let mut sidecar: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut next_id = 1usize;
    let mut alloc_id = || {
        let id = format!("GC-{next_id:02}");
        next_id += 1;
        id
    };

    let has_safe_custom_markers = policy.custom_project_markers.iter().any(|m| m.safe_auto);
    let want_git = eff_autogc.git_gc.enabled || opts.include_git;
    let want_eco = opts.include_dormant_scan
        || eff_autogc.auto_clean_dormant_artifacts
        || eff_autogc.report_protected_dev_artifacts
        || eff_autogc.dormant_subcache_independent_age
        || eff_autogc.dormant_include_nested_artifacts
        || (want_git && eff_autogc.git_gc.scan_linked_worktree_artifacts)
        || has_safe_custom_markers;
    let shared_kondo_projects: Vec<DiscoveredProject> =
        if want_zone(maint_core::rules::ZONE_DEV_DRIVE) || want_eco {
            discover_dev_projects_kondo(policy, &home)
        } else {
            Vec::new()
        };

    let prev_dev_zone = zone_store
        .autogc
        .get(maint_core::rules::ZONE_DEV_DRIVE)
        .cloned();
    let mut cargo_bucket_bytes_map: BTreeMap<String, u64> = prev_dev_zone
        .as_ref()
        .map(|z| z.cargo_bucket_bytes.clone())
        .unwrap_or_default();

    // 1. Cargo buckets + parallel DevDrive breakdown + dead compiler fingerprint check
    if want_zone(maint_core::rules::ZONE_DEV_DRIVE) {
        let dev_opt_ref = dev_root_opt.as_deref();
        let dirty_ref = dirty_prefixes.as_slice();
        let prev_dev_ref = prev_dev_zone.as_ref();
        let (bd_map, (bucket_cands, bucket_sidecar, cargo_bd, bucket_bytes_fresh)) =
            std::thread::scope(|s| {
                let h_bd = s.spawn(move || {
                    scan_r_drive_breakdown_skip(dev_opt_ref, &["cargo-build", "sccache"])
                });
                let mut local_bd = BTreeMap::new();
                let mut local_bucket_bytes = BTreeMap::new();
                let mut local_cands = Vec::new();
                let mut local_sidecar = BTreeMap::new();
                let scan_ctx = CargoBucketScanCtx {
                    policy,
                    autogc: eff_autogc,
                    opts,
                    home: &home,
                    dev_root_opt: dev_opt_ref,
                    dev_tag,
                    watermark: &watermark,
                    cargo_busy,
                    shared_kondo_projects: Some(&shared_kondo_projects),
                    usn_dirty_prefixes: dirty_ref,
                    cached_dev_zone: prev_dev_ref,
                };
                let mut scan_out = CargoBucketScanOut {
                    dev_breakdown: &mut local_bd,
                    bucket_bytes: &mut local_bucket_bytes,
                    candidates: &mut local_cands,
                    sidecar: &mut local_sidecar,
                };
                scan_cargo_buckets_into(&scan_ctx, &mut scan_out, &mut alloc_id);
                (
                    h_bd.join().unwrap_or_default(),
                    (local_cands, local_sidecar, local_bd, local_bucket_bytes),
                )
            });
        cargo_bucket_bytes_map = bucket_bytes_fresh;
        dev_breakdown = bd_map;
        for (k, v) in cargo_bd {
            dev_breakdown.insert(k, v);
        }
        candidates.extend(bucket_cands);
        sidecar.extend(bucket_sidecar);

        // 2. Cargo registry\src unpacked cache across CARGO_HOME, <dev_root>\cargo, and ~/.cargo
        for reg_src in discover_cargo_registry_src_roots(&home, dev_root_opt.as_deref()) {
            let b = get_dir_stats_kernel_simple(&reg_src, true).physical_bytes;
            if b > 50 * 1024 * 1024 {
                let id = alloc_id();
                candidates.push(AutoGcCandidate {
                    id,
                    category: "ToolchainCache".to_owned(),
                    title: format!("Cargo已解压源码缓存(registry\\src: {})", reg_src.display()),
                    path: reg_src.display().to_string(),
                    total_bytes: None,
                    total_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                    total_mb: round_n(b as f64 / 1_048_576.0, 1),
                    reclaimable_bytes: b,
                    reclaimable_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                    reclaimable_mb: round_n(b as f64 / 1_048_576.0, 1),
                    safe_auto: !cargo_busy,
                    locked: cargo_busy,
                    soft_locked: false,
                    reason: "可由 .crate 压缩包即时重解压，安全删除".to_owned(),
                    action_kind: "RemoveDir".to_owned(),
                    action_meta: json!({ "targetDir": reg_src.display().to_string() }),
                    executed: false,
                });
            }
        }

        // 3. sccache LRU trim
        let sccache_dir_opt = std::env::var("SCCACHE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dev_root_opt.as_ref().map(|d| d.join("sccache")));
        let sccache_cap = sccache_cap_for_watermark(&watermark, eff_autogc);
        let min_age_h = eff_autogc.resolved_sccache_min_age_hours();
        if let Some(sccache_dir) = sccache_dir_opt.filter(|p| p.is_dir()) {
            let (sc_tot, sc_recl, sc_victims) =
                collect_sccache_lru_candidates(&sccache_dir, sccache_cap, min_age_h);
            if dev_root_opt
                .as_ref()
                .is_some_and(|d| d.join("sccache") == sccache_dir)
            {
                dev_breakdown.insert(
                    "sccache".to_owned(),
                    round_n(sc_tot as f64 / 1_073_741_824.0, 3),
                );
            } else if let Some(ref d) = dev_root_opt {
                let sub_sc = d.join("sccache");
                if !dev_breakdown.contains_key("sccache") {
                    let gb = if sub_sc.is_dir() {
                        round_n(
                            get_dir_stats_kernel_simple(&sub_sc, true).physical_bytes as f64
                                / 1_073_741_824.0,
                            3,
                        )
                    } else {
                        0.0
                    };
                    dev_breakdown.insert("sccache".to_owned(), gb);
                }
            }
            if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
                let id = alloc_id();
                let samples: Vec<String> = sc_victims
                    .iter()
                    .take(3)
                    .map(|p| p.display().to_string())
                    .collect();
                let all_paths: Vec<String> =
                    sc_victims.iter().map(|p| p.display().to_string()).collect();
                sidecar.insert(id.clone(), all_paths);
                candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "SccacheTrim",
                title: format!("{dev_tag} sccache LRU冷缓存裁枝 (目标<={sccache_cap}GB)"),
                path: &sccache_dir,
                total_bytes_for_display: sc_tot,
                reclaimable_bytes: sc_recl,
                safe_auto: true,
                locked: false,
                reason: format!(
                    "当前{:.2}GB超{watermark}上限({sccache_cap}GB), 按最旧(>{min_age_h}h)LRU淘汰 {} 个冷对象",
                    sc_tot as f64 / 1_073_741_824.0,
                    sc_victims.len()
                ),
                action_kind: "TrimSccacheLru",
                action_meta: json!({
                    "capGb": sccache_cap,
                    "targetDir": sccache_dir.display().to_string(),
                    "minAgeHours": min_age_h,
                    "pathCount": sc_victims.len(),
                    "samplePaths": samples,
                    "sidecarRef": format!("autogc-paths.json#{id}"),
                }),
            }));
            }
        }

        // 3b. Dead uninstalled Rust compiler `.rustc_info.json` artifact detection (`cargo-sweep` inspired)
        let min_tc_days =
            eff_autogc.resolved_cargo_sweep_days(&watermark, opts.force_cargo_sweep) as f64;
        for dead_tc in scan_dead_rust_toolchain_artifacts_with_projects(
            policy,
            &home,
            &shared_kondo_projects,
            min_tc_days,
            128 * 1_048_576,
        ) {
            let p_str = dead_tc.path.display().to_string();
            if candidates
                .iter()
                .any(|c| c.path.eq_ignore_ascii_case(&p_str))
            {
                continue;
            }
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
                id,
                category: "DeadToolchainFingerprint",
                title: format!(
                    "已卸载工具链产物 (rustc {}): {}",
                    dead_tc.recorded_rustc,
                    dead_tc
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("target")
                ),
                path: &dead_tc.path,
                total_bytes_for_display: dead_tc.bytes,
                reclaimable_bytes: dead_tc.bytes,
                safe_auto: !cargo_busy,
                locked: cargo_busy,
                reason: format!(
                    "该构建目录绑定 rustc {} (未在本机已装工具链列表中) 且已闲置 {:.1} 天",
                    dead_tc.recorded_rustc, dead_tc.age_days
                ),
                action_kind: "RemoveDir",
                action_meta: json!({
                    "recordedRustc": dead_tc.recorded_rustc,
                    "ageDays": dead_tc.age_days,
                }),
            }));
        }
    } else {
        dev_breakdown = cached_dev_breakdown;
    } // end DevDrive (#1 + #2 + #3)

    let dev_split_idx = candidates.len();

    // 4. Gradle old dists/caches (CachesBlindspot) + stale tool logs `.workbuddy/logs` (AiAgents)
    if want_zone(maint_core::rules::ZONE_CACHES_BLINDSPOT) {
        if let Some(gradle_dists) = dev_root_opt
            .as_ref()
            .map(|d| d.join(r"gradle\wrapper\dists"))
            .filter(|p| p.is_dir())
        {
            let keep_gradle = or_pos_usize(policy.autogc.gradle_keep_versions, 2);
            let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
            if gr_recl > 32 * 1024 * 1024 {
                let id = alloc_id();
                let all_p: Vec<String> =
                    gr_victims.iter().map(|p| p.display().to_string()).collect();
                sidecar.insert(id.clone(), all_p);
                candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "GradleCache",
                title: format!("Gradle 陈旧版本发行包 (保留最新 {keep_gradle} 版)"),
                path: &gradle_dists,
                total_bytes_for_display: gr_recl,
                reclaimable_bytes: gr_recl,
                safe_auto: true,
                locked: false,
                reason: format!("可淘汰 {} 个历史 Gradle wrapper 发行目录", gr_victims.len()),
                action_kind: "RemovePathsSidecar",
                action_meta: json!({ "pathCount": gr_victims.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
            }));
            }
        }

        // 4c. General cold WOF compression & sparse zero punching for explicit cold roots
        let min_cold_age_days = eff_autogc.resolved_wof_cold_min_age_days();
        let min_sparse_bytes = eff_autogc.resolved_sparse_punch_min_bytes();
        for raw_root in &eff_autogc.wof_cold_compress_roots {
            let root_exp = maint_core::config::expand_env_vars(raw_root.trim());
            if root_exp.is_empty() {
                continue;
            }
            let root_p = PathBuf::from(&root_exp);
            if !root_p.is_dir() || policy.is_protected_path(&root_p) {
                continue;
            }
            #[derive(Default)]
            struct ColdAssetLocal {
                cold_wof_files: Vec<String>,
                sparse_files: Vec<(PathBuf, u64)>,
                total_cold_bytes: u64,
            }
            struct ColdAssetSink<'a> {
                policy: &'a Policy,
                cutoff_ft: u64,
                min_sparse_bytes: u64,
                auto_sparse: bool,
                root_is_refs: bool,
                root_comps: usize,
                out: std::sync::Mutex<ColdAssetLocal>,
            }
            impl maint_win32::DirVisitSink for ColdAssetSink<'_> {
                type Local = ColdAssetLocal;

                fn should_enter_dir(
                    &self,
                    _local: &mut Self::Local,
                    entry: &maint_win32::KernelEntryRef<'_>,
                ) -> bool {
                    use std::os::windows::ffi::OsStringExt;
                    if (entry.attributes & maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32) != 0
                    {
                        return false;
                    }
                    let p = entry
                        .parent_dir
                        .join(std::ffi::OsString::from_wide(entry.name_u16));
                    let depth = p.components().count().saturating_sub(self.root_comps);
                    depth <= 6 && !self.policy.is_protected_path(&p)
                }

                fn on_file(
                    &self,
                    local: &mut Self::Local,
                    entry: &maint_win32::KernelEntryRef<'_>,
                ) {
                    use std::os::windows::ffi::OsStringExt;
                    if entry.last_write_ft == 0 || entry.last_write_ft > self.cutoff_ft {
                        return;
                    }
                    let p = entry
                        .parent_dir
                        .join(std::ffi::OsString::from_wide(entry.name_u16));
                    if self.policy.is_protected_path(&p) {
                        return;
                    }
                    let len = entry.logical_eof;
                    if self.auto_sparse
                        && len >= self.min_sparse_bytes
                        && matches!(
                            p.extension()
                                .and_then(|s| s.to_str())
                                .map(|s| s.to_ascii_lowercase())
                                .as_deref(),
                            Some("vhdx" | "img" | "log" | "raw" | "bak")
                        )
                        && !maint_win32::filesystem_ntfs::is_file_locked(&p)
                    {
                        local.sparse_files.push((p.clone(), len));
                    }
                    let already_packed = (entry.attributes
                        & (maint_win32::constants::FILE_ATTR_COMPRESSED_U32
                            | maint_win32::constants::FILE_ATTR_ENCRYPTED_U32))
                        != 0
                        || entry.reparse_tag == maint_win32::constants::IO_REPARSE_TAG_WOF_U32;
                    if !self.root_is_refs
                        && !already_packed
                        && len >= maint_win32::wof::DEFAULT_LZX_MIN_BYTES
                        && !maint_win32::wof::should_skip_lzx_file(
                            &p,
                            len,
                            entry.attributes,
                            maint_win32::wof::DEFAULT_LZX_MIN_BYTES,
                        )
                        && !maint_win32::filesystem_ntfs::is_file_locked(&p)
                    {
                        local.total_cold_bytes = local.total_cold_bytes.saturating_add(len);
                        local.cold_wof_files.push(p.display().to_string());
                    }
                }

                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for item in locals {
                            g.cold_wof_files.extend(item.cold_wof_files);
                            g.sparse_files.extend(item.sparse_files);
                            g.total_cold_bytes =
                                g.total_cold_bytes.saturating_add(item.total_cold_bytes);
                        }
                    }
                }
            }
            let cutoff_ft = if min_cold_age_days <= 0.0 {
                u64::MAX
            } else {
                let cutoff_unix =
                    Utc::now().timestamp() - (min_cold_age_days * 86_400.0).round().max(0.0) as i64;
                (cutoff_unix.max(0) as u64)
                    .saturating_add(11_644_473_600)
                    .saturating_mul(10_000_000)
            };
            let sink = ColdAssetSink {
                policy,
                cutoff_ft,
                min_sparse_bytes,
                auto_sparse: eff_autogc.auto_sparse_punch_cold,
                root_is_refs: maint_win32::filesystem_ntfs::is_refs_volume_path(&root_p),
                root_comps: root_p.components().count(),
                out: std::sync::Mutex::new(ColdAssetLocal::default()),
            };
            maint_win32::walk_kernel_tree_with(
                &root_p,
                maint_win32::filesystem_ntfs::KernelDirScanOpts {
                    compute_physical: false,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 100_000,
                    max_depth: None,
                },
                0,
                true,
                &sink,
            );
            let collected = sink.out.into_inner().unwrap_or_default();
            let cold_wof_files = collected.cold_wof_files;
            let sparse_files = collected.sparse_files;
            let total_cold_bytes = collected.total_cold_bytes;
            if !cold_wof_files.is_empty() {
                let id = alloc_id();
                sidecar.insert(id.clone(), cold_wof_files.clone());
                candidates.push(build_candidate(CandidateSpec {
                    id: id.clone(),
                    category: "ColdWofCompress",
                    title: format!("冷静态资产自适应 WOF 无损压缩 ({} 文件)", cold_wof_files.len()),
                    path: &root_p,
                    total_bytes_for_display: total_cold_bytes,
                    reclaimable_bytes: total_cold_bytes / 4,
                    safe_auto: !cargo_busy,
                    locked: cargo_busy,
                    reason: format!(
                        "冷静态根目录超过 {:.1} 天未修改且具备 WOF 压缩空间",
                        min_cold_age_days
                    ),
                    action_kind: "CompactNtfsPaths",
                    action_meta: json!({ "pathCount": cold_wof_files.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
                }));
            }
            if !sparse_files.is_empty() {
                let total_sp: u64 = sparse_files.iter().map(|(_, l)| *l).sum();
                let sp_paths: Vec<String> = sparse_files
                    .iter()
                    .map(|(p, _)| p.display().to_string())
                    .collect();
                let id = alloc_id();
                sidecar.insert(id.clone(), sp_paths.clone());
                candidates.push(build_candidate(CandidateSpec {
                    id: id.clone(),
                    category: "SparseZeroPunch",
                    title: format!("冷大文件零块稀疏打洞 ({} 文件)", sp_paths.len()),
                    path: &root_p,
                    total_bytes_for_display: total_sp,
                    reclaimable_bytes: total_sp / 10,
                    safe_auto: !cargo_busy,
                    locked: cargo_busy,
                    reason: "通过 NTFS FSCTL_SET_ZERO_DATA 释放空洞簇而不改逻辑视图".to_owned(),
                    action_kind: "SparseZeroPunch",
                    action_meta: json!({ "pathCount": sp_paths.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
                }));
            }
        }

        // 4d. Opt-in content deduplication (immutable NTFS hardlinks on explicit roots / ReFS CoW clone)
        if !cargo_busy && (eff_autogc.auto_dedup_ntfs_hardlink || eff_autogc.auto_dedup_refs_clone)
        {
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
            if eff_autogc.auto_dedup_refs_clone {
                if let Some(ref dr) = dev_root_opt {
                    if maint_win32::filesystem_ntfs::is_refs_volume_path(dr)
                        && !dedup_targets.contains(dr)
                    {
                        dedup_targets.push(dr.clone());
                    }
                }
            }
            for target_root in dedup_targets {
                if let Ok(drep) = crate::dedup::run_dedup(
                    policy,
                    &crate::dedup::DedupOpts {
                        root: target_root.clone(),
                        min_kb: 256,
                        dry_run: true,
                        cache_dir: Some(out_dir.join("state")),
                        ..Default::default()
                    },
                ) {
                    if drep.reclaimable_bytes > 0 {
                        for grp in drep.groups.into_iter().take(12) {
                            if grp.paths.len() < 2 {
                                continue;
                            }
                            let is_refs = drep.is_refs_volume;
                            let id = alloc_id();
                            sidecar.insert(id.clone(), grp.paths.clone());
                            candidates.push(build_candidate(CandidateSpec {
                                id: id.clone(),
                                category: if is_refs {
                                    "RefsBlockClone"
                                } else {
                                    "NtfsImmutableHardlink"
                                },
                                title: format!(
                                    "{} 重复资产去重 ({} 副本)",
                                    if is_refs { "ReFS CoW" } else { "NTFS只读硬链接" },
                                    grp.paths.len()
                                ),
                                path: Path::new(&grp.paths[0]),
                                total_bytes_for_display: grp.file_bytes,
                                reclaimable_bytes: grp.reclaimable_bytes,
                                safe_auto: is_refs || eff_autogc.auto_dedup_ntfs_hardlink,
                                locked: false,
                                reason: format!(
                                    "{} 命中 {} 份完全一致副本 ({:.2} MB 可节省)",
                                    drep.digest_algo,
                                    grp.paths.len(),
                                    grp.reclaimable_bytes as f64 / 1_048_576.0
                                ),
                                action_kind: if is_refs {
                                    "RefsBlockClone"
                                } else {
                                    "NtfsImmutableHardlink"
                                },
                                action_meta: json!({ "pathCount": grp.paths.len(), "sidecarRef": format!("autogc-paths.json#{id}") }),
                            }));
                        }
                    }
                }
            }
        }

        // 4c-2. Docker Desktop & WSL2 `.vhdx` virtual disk sparse/compaction visibility (T3 elevated batch advisory)
        let (vhdx_list, _) = crate::audit::net_sec::discover_host_vhdx_and_largest_wsl(&localapp);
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
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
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
                    "T3 手动确认项: 可在 `wsl --shutdown` 后执行稀疏打洞 / Optimize-VHD 收缩"
                        .to_owned()
                },
                action_kind: "VhdxCompact",
                action_meta: json!({
                    "kind": kind_lbl,
                    "physicalGb": round_n(phy_b as f64 / 1_073_741_824.0, 2),
                    "allocatedBytes": alloc_sum,
                    "tier": "T3_ELEVATED_BATCH",
                }),
            }));
        }
    }

    // 4b. Evaluate user-registered AutoGC custom path rules (`policy.registered_autogc_paths`)
    let mut custom_zone_tags: BTreeMap<usize, String> = BTreeMap::new();
    if !policy.registered_autogc_paths.is_empty() {
        use crate::probe_engine::{AutoGcCandProjCtx, HostRuleEvaluator};
        use maint_core::{ProbeProjection, RuleEvaluatorPort};
        let host_env = crate::clean_catalog::build_host_path_env(policy);
        let evaluator = HostRuleEvaluator::default();
        let live_procs = procs.collect_running_names_lower();
        for ar in &policy.registered_autogc_paths {
            if !ar.enabled || ar.id.trim().is_empty() {
                continue;
            }
            let z_id = if ar.zone_id.trim().is_empty() {
                maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
            } else {
                ar.zone_id.trim().to_ascii_lowercase()
            };
            if !want_zone(&z_id) {
                continue;
            }
            let trig = ar.trigger_watermark.trim().to_ascii_uppercase();
            let wm_ok = match trig.as_str() {
                "RED" => watermark == "RED",
                "YELLOW" => matches!(watermark.as_str(), "YELLOW" | "RED"),
                _ => true,
            };
            let locked = ar
                .lock_procs
                .iter()
                .any(|lp| live_procs.contains(lp.to_ascii_lowercase().as_str()));
            if let Ok(eval) =
                evaluator.evaluate_rule(Some(&ar.origin), &ar.matcher, &host_env, &|p| {
                    policy.is_protected_path(p)
                })
            {
                let min_b = ar.min_reclaim_mb.saturating_mul(1_048_576);
                if eval.matched_physical_bytes >= min_b && eval.hit_count > 0 {
                    let id = alloc_id();
                    if !eval.victim_paths.is_empty() {
                        sidecar.insert(id.clone(), eval.victim_paths.clone());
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
                    let cand_idx = candidates.len();
                    candidates.push(cand);
                    custom_zone_tags.insert(cand_idx, z_id);
                }
            }
        }
    }

    let ai_split_idx = candidates.len();
    if want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        let roam_app = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
        let adapters = crate::discovery::resolve_effective_adapters_for_home(
            Some(policy),
            &home,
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
                let log_dir = maint_core::expand_home_and_env(raw_dir, &home);
                if !log_dir.is_dir() {
                    continue;
                }
                let st = get_dir_stats_kernel_simple(&log_dir, false);
                let b = st.logical_bytes;
                let (age, dt) = if st.max_write_ft > 0 {
                    let dt = maint_win32::filetime_to_datetime_utc(st.max_write_ft);
                    let age = ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
                    (age, dt)
                } else {
                    (0.0, Utc::now())
                };
                if age >= min_days && b > 5 * 1024 * 1024 {
                    let id = alloc_id();
                    let label = if ad.label.trim().is_empty() {
                        ad.id.as_str()
                    } else {
                        ad.label.as_str()
                    };
                    candidates.push(build_candidate(CandidateSpec {
                        id,
                        category: "ToolLogs",
                        title: format!("{label} 陈旧日志 (>{}d)", min_days as u32),
                        path: &log_dir,
                        total_bytes_for_display: b,
                        reclaimable_bytes: b,
                        safe_auto: true,
                        locked: false,
                        reason: format!("已停用工具日志(最近写入: {})", dt.format("%Y-%m-%dZ")),
                        action_kind: "RemoveDir",
                        action_meta: json!({ "targetDir": log_dir.display().to_string() }),
                    }));
                }
            }
        }
    }

    // 5. Dormant tool directories + generic CAS-aware ecosystem artifacts
    if opts.include_dormant_scan {
        for d in scan_dormant_tools(
            &home,
            &localapp,
            &std::env::var("APPDATA").unwrap_or_default(),
            dev_root_opt.as_deref(),
            policy,
        ) {
            let id = alloc_id();
            candidates.push(build_candidate(CandidateSpec {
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
                    d.dt.format("%Y-%m-%dZ")
                ),
                action_kind: "None",
                action_meta: json!({ "scope": d.scope, "ageDays": d.age_days }),
            }));
        }
    }
    let mut extra_worktree_projects: Vec<DiscoveredProject> = Vec::new();
    if want_git {
        let mut eff_policy_git = (*policy).clone();
        eff_policy_git.autogc = eff_autogc.clone();
        let gc_roots =
            super::ecosystem::GcRootsIndex::build(&eff_policy_git, &home, &shared_kondo_projects);
        let include_prot_git = eff_autogc.report_protected_dev_artifacts || opts.include_git;
        let git_scan = super::git_probe::scan_git_repositories_for_autogc(
            &eff_policy_git,
            &home,
            &gc_roots,
            include_prot_git,
            &shared_kondo_projects,
            &mut alloc_id,
        );
        candidates.extend(git_scan.candidates);
        sidecar.extend(git_scan.sidecar);
        extra_worktree_projects = git_scan.linked_worktree_projects;
    }
    if want_eco {
        let include_non_auto = opts.include_dormant_scan;
        let mut combined_projects: Vec<DiscoveredProject>;
        let eco_projects: &[DiscoveredProject] = if extra_worktree_projects.is_empty() {
            &shared_kondo_projects
        } else {
            combined_projects = shared_kondo_projects.clone();
            combined_projects.extend(extra_worktree_projects);
            &combined_projects
        };
        let (eco_hits, _gc_roots_cnt) = evaluate_ecosystem_artifacts_with_projects(
            policy,
            &home,
            eco_projects,
            eff_autogc.resolved_dormant_min_age_days(),
            eff_autogc.resolved_dormant_artifact_min_mb() * 1_048_576,
            include_non_auto,
        );
        for h in eco_hits {
            let id = alloc_id();
            let is_rust_surgical = h.ecosystem == "rust-target";
            let is_protected = h.protected_by.is_some();
            candidates.push(build_candidate(CandidateSpec {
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
                    !cargo_busy && h.safe_auto
                } else {
                    h.safe_auto
                },
                locked: is_protected || (is_rust_surgical && cargo_busy),
                reason: h.reason,
                action_kind: if is_protected {
                    maint_core::config::catalog::ACTION_KIND_NONE
                } else if is_rust_surgical {
                    ACTION_KIND_CARGO_SWEEP
                } else {
                    ACTION_KIND_REMOVE_DIR
                },
                action_meta: if is_rust_surgical {
                    json!({
                        "ecosystem": h.ecosystem,
                        "package": h.pkg_name,
                        "ageDays": h.age_days,
                        "capMb": eff_autogc.resolved_cargo_cap_mb(&watermark),
                        "days": (eff_autogc.resolved_dormant_min_age_days().round() as u64).max(7),
                        "forceSweep": h.age_days >= eff_autogc.resolved_dormant_min_age_days(),
                        "preserveBinaries": eff_autogc.preserve_cargo_binaries,
                        "keepIncremental": eff_autogc.resolved_cargo_incremental_keep_sessions(),
                        "protectedBy": h.protected_by,
                    })
                } else {
                    json!({
                        "ecosystem": h.ecosystem,
                        "package": h.pkg_name,
                        "ageDays": h.age_days,
                        "casHardlinked": h.cas_hardlinked,
                        "protectedBy": h.protected_by,
                    })
                },
            }));
        }
    }

    #[cfg(feature = "sqlite-sessions")]
    if want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        let ledger_db = crate::usage_ledger::usage_ledger_db_path(out_dir);
        let sql_min_freelist = eff_autogc.resolved_sqlite_vacuum_min_freelist_pct();
        let sql_min_wal = eff_autogc.resolved_sqlite_vacuum_min_wal_bytes();
        if let Ok(sql_rep) =
            crate::sqlite_maint::inspect_and_vacuum_sqlite(&crate::sqlite_maint::SqliteMaintOpts {
                db_path: ledger_db.clone(),
                min_freelist_pct: sql_min_freelist,
                min_wal_bytes: sql_min_wal,
                dry_run: true,
            })
        {
            let needs_maint =
                sql_rep.before_freelist_pct >= sql_min_freelist || sql_rep.wal_bytes >= sql_min_wal;
            if needs_maint {
                let est_recl = ((sql_rep.before_bytes as f64)
                    * (sql_rep.before_freelist_pct / 100.0)) as u64
                    + sql_rep.wal_bytes;
                let id = alloc_id();
                candidates.push(build_candidate(CandidateSpec {
                    id,
                    category: "SqliteVacuum",
                    title: "SQLite 账本 WAL CheckPoint + VACUUM".to_owned(),
                    path: &ledger_db,
                    total_bytes_for_display: sql_rep.before_bytes + sql_rep.wal_bytes,
                    reclaimable_bytes: est_recl.max(1024),
                    safe_auto: true,
                    locked: false,
                    reason: format!(
                        "碎片率 {:.1}%, WAL {:.1} MB, 执行无锁 VACUUM",
                        sql_rep.before_freelist_pct,
                        sql_rep.wal_bytes as f64 / 1_048_576.0
                    ),
                    action_kind: "SqliteVacuum",
                    action_meta: json!({
                        "freelistPct": sql_rep.before_freelist_pct,
                        "walBytes": sql_rep.wal_bytes,
                    }),
                }));
            }
        }
    }

    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    let now_zone_iso = maint_core::now_iso_utc();
    let cand_zones: Vec<String> = (0..candidates.len())
        .map(|idx| {
            if let Some(z) = custom_zone_tags.get(&idx) {
                z.clone()
            } else if idx < dev_split_idx {
                maint_core::rules::ZONE_DEV_DRIVE.to_owned()
            } else if idx >= ai_split_idx {
                maint_core::rules::ZONE_AI_AGENTS.to_owned()
            } else {
                maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
            }
        })
        .collect();
    let live_scanned_len = candidates.len();
    for z in &cached_zones_vec {
        if let Some(ent) = zone_store.autogc.get(z.as_str()) {
            for cached_c in &ent.candidates {
                if !Path::new(&cached_c.path).exists() {
                    continue;
                }
                let mut cloned = cached_c.clone();
                let old_id = cloned.id.clone();
                let new_id = alloc_id();
                cloned.id = new_id.clone();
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
    }

    let exec_ctx = super::executors::AutoGcExecCtx {
        opts,
        policy,
        home: &home,
        out_dir,
        log_file: &log_file,
        active_zone_ids: &active_zone_ids,
    };
    let scan_zone_ms = zone_sw.elapsed().as_millis() as u64;
    let exec_out = super::executors::execute_candidates_and_lzx(
        &exec_ctx,
        &mut candidates,
        &mut sidecar,
        &mut alloc_id,
    );
    // Persist zone cache AFTER execution with post-execution free space and only unexecuted candidates.
    if !active_zones_vec.is_empty() {
        let c_free_post = query_drive_free_gb(&sys_drv).unwrap_or(c_free);
        let r_free_post = dev_drv_opt
            .as_deref()
            .and_then(query_drive_free_gb)
            .or(r_free);
        for z in &active_zones_vec {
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
            zone_store.autogc.insert(
                z.clone(),
                ZoneAutoGcCacheEntry {
                    scanned_utc: now_zone_iso.clone(),
                    duration_ms: z_dur_ms,
                    system_free_gb: Some(c_free_post),
                    dev_free_gb: r_free_post,
                    usn_journal_id: sys_usn_head.map(|u| u.journal_id),
                    usn_next: sys_usn_head.map(|u| u.next_usn),
                    usn_lowest_valid: sys_usn_head.map(|u| u.lowest_valid_usn),
                    volume_usn_heads: vol_usn_heads.clone(),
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
        let _ = zone_store.save_atomic(out_dir);
    }
    let mut executed = exec_out.executed;
    let mut ledger_items = exec_out.ledger_items;
    let mut by_drive = exec_out.by_drive;
    let mut by_cat = exec_out.by_cat;
    let mut total_reclaimed_mb = exec_out.total_reclaimed_mb;
    let probe_sessions_ms = exec_out.probe_sessions_ms;
    let execute_ms = exec_out.execute_ms;

    if (opts.include_wsl || policy.wsl_clean.include_in_autogc) && !opts.compact_only {
        let wsl_dry = opts.dry_run
            || !(opts.approve || opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1);
        if let Ok(wsl_rep) =
            crate::wsl_clean::run_wsl_safe_clean(policy, out_dir, wsl_dry, !opts.include_wsl)
        {
            if !wsl_rep.skipped {
                for act in wsl_rep.actions {
                    let cid = alloc_id();
                    let act_bytes = (act.freed_mb * 1_048_576.0) as u64;
                    let did_clean = !wsl_dry && act.status == "CLEANED";
                    candidates.push(AutoGcCandidate {
                        id: cid.clone(),
                        category: format!("Wsl{}", act.id),
                        title: format!("WSL {}: {}", act.id, act.note),
                        path: act.target.clone(),
                        total_bytes: Some(act_bytes),
                        total_gb: round_n(act_bytes as f64 / 1_073_741_824.0, 2),
                        total_mb: act.freed_mb,
                        reclaimable_bytes: act_bytes,
                        reclaimable_gb: round_n(act_bytes as f64 / 1_073_741_824.0, 2),
                        reclaimable_mb: act.freed_mb,
                        safe_auto: true,
                        locked: false,
                        soft_locked: false,
                        reason: act.note,
                        action_kind: "WslSafeClean".to_owned(),
                        action_meta: json!({ "distro": wsl_rep.distro }),
                        executed: did_clean,
                    });
                    if did_clean && act.freed_mb >= 0.05 {
                        total_reclaimed_mb += act.freed_mb;
                        *by_drive
                            .entry(format!("WSL:{}", wsl_rep.distro))
                            .or_insert(0.0) += act.freed_mb;
                        *by_cat.entry(format!("WSL {}", act.id)).or_insert(0.0) += act.freed_mb;
                        ledger_items.push(crate::gc::GcLedgerItem {
                            id: cid.clone(),
                            cat: format!("WSL {}", act.id),
                            drive: format!("WSL:{}", wsl_rep.distro),
                            mb: act.freed_mb,
                            target: act.target,
                        });
                        executed.push(AutoGcExecutedEntry {
                            id: cid,
                            status: "CLEANED".to_owned(),
                            reclaimed_mb: act.freed_mb,
                        });
                    }
                }
            }
        }
    }

    for cm in crate::shared::execute_custom_measures_for_phase(
        policy,
        "autogc",
        opts.dry_run,
        opts.approve,
    ) {
        let cid = alloc_id();
        let did_exec = !opts.dry_run && cm.status == "EXECUTED" && cm.exit_ok;
        candidates.push(AutoGcCandidate {
            id: cid.clone(),
            category: format!("Custom:{}", cm.id),
            title: if cm.label.is_empty() {
                cm.id.clone()
            } else {
                cm.label.clone()
            },
            path: cm.zone_id.clone(),
            total_bytes: None,
            total_gb: 0.0,
            total_mb: 0.0,
            reclaimable_bytes: 0,
            reclaimable_gb: 0.0,
            reclaimable_mb: 0.0,
            safe_auto: !opts.dry_run,
            locked: false,
            soft_locked: false,
            reason: if cm.output_excerpt.is_empty() {
                cm.status.clone()
            } else {
                format!("{}: {}", cm.status, cm.output_excerpt)
            },
            action_kind: "CustomMeasure".to_owned(),
            action_meta: json!({ "measureId": cm.id, "phase": cm.phase }),
            executed: did_exec,
        });
        if did_exec {
            executed.push(AutoGcExecutedEntry {
                id: cid,
                status: "EXECUTED".to_owned(),
                reclaimed_mb: 0.0,
            });
        }
    }

    // 8. Optional Context Audit summary
    #[cfg(feature = "sqlite-sessions")]
    let ctx_summary = if !opts.skip_context_audit {
        if let Ok(ca) = invoke_context_audit(&home, out_dir, opts.main_dir, policy, false, op_id) {
            serde_json::from_str::<Value>(&ca.agent_summary_json).ok()
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(not(feature = "sqlite-sessions"))]
    let ctx_summary: Option<Value> = None;

    let vols_after = query_fixed_volumes();
    let c_after = dev_vol_free_from_list(&vols_after, &sys_drv)
        .or_else(|| query_drive_free_gb(&sys_drv))
        .unwrap_or(c_free);
    let r_after = dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_free_from_list(&vols_after, dd).or_else(|| query_drive_free_gb(dd)))
        .or(r_free);
    let r_size_after = dev_drv_opt
        .as_deref()
        .and_then(|dd| dev_vol_size_from_list(&vols_after, dd))
        .or(r_size);
    let r_used_after = dev_drv_opt
        .as_deref()
        .and_then(|dd| vols_after.iter().find(|v| v.drive.eq_ignore_ascii_case(dd)))
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(r_used);
    let watermark_after = evaluate_dev_watermark(r_after, r_size_after, eff_autogc).to_owned();

    let pending_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_bytes: u64 = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked)
        .map(|c| c.reclaimable_bytes)
        .sum();
    let safe_now_ids: Vec<String> = candidates
        .iter()
        .filter(|c| !c.executed && c.safe_auto && !c.locked && c.reclaimable_bytes > 0)
        .map(|c| c.id.clone())
        .collect();
    let dormant_items: Vec<&AutoGcCandidate> = candidates
        .iter()
        .filter(|c| c.category == "DormantTool")
        .collect();
    let dormant_gb = round_n(dormant_items.iter().map(|c| c.total_gb).sum(), 2);
    let unindexed_cnt = candidates
        .iter()
        .filter(|c| matches!(c.category.as_str(), "UnindexedProject" | "OrphanBucket"))
        .count();

    let sidecar_path = maint_core::OutPaths::new(out_dir).autogc_paths_json();
    write_atomic_utf8(&sidecar_path, &serde_json::to_string_pretty(&sidecar)?)?;

    let report = AutoGcReport {
        schema_version: "2.2".to_owned(),
        generated_at: maint_core::now_iso_utc(),
        mode: mode_str.to_owned(),
        duration_sec: round_n(sw.elapsed().as_secs_f64(), 1),
        watermark: watermark_after.clone(),
        active_processes: json!({
            "cargoOrRustc": cargo_busy,
            "rustAnalyzer": ra_busy,
        }),
        drives: json!({
            "systemFreeBeforeGb": c_free,
            "systemFreeGb": c_after,
            "devFreeBeforeGb": r_free.unwrap_or(0.0),
            "devFreeGb": r_after.unwrap_or(0.0),
            "devUsedGb": r_used_after,
            "devSizeGb": r_size_after.unwrap_or(0.0),
            "dataDriveFreeGb": data_free,
            "dataWatermark": data_watermark,
            "watermarkMode": eff_autogc.normalized_watermark_mode(),
            "watermarkBefore": watermark,
            "watermarkAfter": watermark_after,
        }),
        dev_drive_breakdown_gb: dev_breakdown,
        total_reclaimable_gb: round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
        pre_scan_summary: json!({
            "reclaimableGb": round_n((pending_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
            "safeImmediateGb": round_n((safe_bytes as f64 / 1_073_741_824.0) + total_reclaimed_mb / 1024.0, 2),
        }),
        triage: json!({
            "safeNowIds": safe_now_ids,
            "softLockedIds": Value::Array(Vec::new()),
            "safeNowGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "dormantCount": dormant_items.len(),
            "dormantTotalGb": dormant_gb,
        }),
        summary: json!({
            "totalItems": candidates.len(),
            "reclaimableGb": round_n(pending_bytes as f64 / 1_073_741_824.0, 2),
            "safeImmediateGb": round_n(safe_bytes as f64 / 1_073_741_824.0, 2),
            "orphanCount": candidates.iter().filter(|c| c.category == "OrphanBucket").count(),
            "unindexedCount": unindexed_cnt,
            "dormantCount": dormant_items.len(),
        }),
        context_audit: ctx_summary,
        sidecar_paths: maint_core::config::catalog::FILE_AUTOGC_PATHS_JSON.to_owned(),
        timings_ms: json!({
            "lockWaitMs": lock_wait_ms,
            "scanZoneMs": scan_zone_ms,
            "probeSessionsMs": probe_sessions_ms,
            "executeMs": execute_ms,
            "totalMs": sw.elapsed().as_millis() as u64,
        }),
        deferred_reason: None,
        candidates,
        executed,
    };

    let outp = maint_core::OutPaths::new(out_dir);
    write_atomic_utf8(&outp.autogc_latest_json(), &serde_json::to_string(&report)?)?;

    let dev_free_display = if dev_drv_opt.is_some() {
        format!("{dev_tag} 可用 **{:.2} GB**", r_after.unwrap_or(0.0))
    } else {
        "DevDrive 未配置".to_owned()
    };
    let mut md = vec![
        format!(
            "# {dev_tag} 自动化 GC 报告 (Schema {} · {})",
            report.schema_version, report.generated_at
        ),
        format!(
            "- 模式：**{}** ｜ 水位：**{}** ｜ {sys_drv} 可用 **{c_after} GB** ｜ {dev_free_display} ｜ 本次实收：**{:.1} MB**",
            report.mode,
            report.watermark,
            total_reclaimed_mb
        ),
        String::new(),
        "| ID | 类别 | 标题 | 体积(MB) | 可收(MB) | 已执行 | 说明 |".to_owned(),
        "|---|---|---|---:|---:|:---:|---|".to_owned(),
    ];
    for c in &report.candidates {
        md.push(format!(
            "| {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            c.id,
            c.category,
            c.title,
            c.total_mb,
            c.reclaimable_mb,
            if c.executed { "YES" } else { "-" },
            c.reason
        ));
    }
    write_atomic_utf8(&outp.autogc_latest_md(), &format!("{}\n", md.join("\n")))?;

    if !opts.dry_run && total_reclaimed_mb >= 0.1 {
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("auto-gc.log");
        let _ = write_maint_gc_event(
            out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("autogc|{op_id}"),
                ts: report.generated_at.clone(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "autogc".to_owned(),
                mode: mode_str.to_owned(),
                op_id: op_id.to_owned(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(total_reclaimed_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                system_free_before_gb: Some(c_free),
                system_free_after_gb: Some(c_after),
                dev_free_before_gb: r_free,
                dev_free_after_gb: r_after,
                items: ledger_items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(out_dir, opts.main_dir, false);
        #[cfg(feature = "telemetry-digest")]
        if policy.telemetry_digest.enabled && policy.telemetry_digest.push.enabled {
            let _ = crate::telemetry_digest::emit_lifecycle_cloud_event(
                out_dir,
                opts.main_dir,
                "dev.maint.telemetry.gc.completed.v1",
                mode_str,
                vec![
                    format!("reclaimedMb={total_reclaimed_mb:.1}"),
                    format!("watermark={watermark_after}"),
                ],
                &policy.telemetry_digest,
            );
        }
    }

    append_gc_log(
        &log_file,
        &format!(
            "[{}] Auto-GC DONE (Mode={mode_str}, Watermark={watermark_after}, WatermarkBefore={watermark}, Reclaimed={total_reclaimed_mb:.1}MB, Duration={:.1}s)",
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
            report.duration_sec
        ),
    );
    let msg = format!(
        "mode={mode_str} watermarkAfter={watermark_after} watermarkBefore={watermark} reclaimedMb={:.1} pendingGb={}",
        total_reclaimed_mb, report.total_reclaimable_gb
    );
    let outcome_str = if opts.dry_run { "dry_run" } else { "success" };
    let dur_ms = sw.elapsed().as_millis() as u64;
    let _ = write_maint_event_meta(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir: opts.main_dir,
            component: "autogc",
            event: "autogc_done",
            message: &msg,
            level: LogLevel::Info,
            op_id,
            data: None,
        },
        MaintEventMeta {
            domain: Some("disk_gc"),
            outcome: Some(outcome_str),
            duration_ms: Some(dur_ms),
            ..Default::default()
        },
    );

    Ok(report)
}

fn dev_vol_free_from_list(
    vols: &[maint_win32::filesystem_ntfs::VolumeSpaceInfo],
    drv: &str,
) -> Option<f64> {
    vols.iter()
        .find(|v| v.drive.eq_ignore_ascii_case(drv))
        .map(|v| v.free_gb)
}
