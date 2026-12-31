use super::runtime_guards::{
    GovernorOpts, GovernorSpikeInput, GovernorState, build_governor_spike_record, minutes_since,
};
use super::trend_write::save_maint_runtime_trend_entry;
use crate::log_retention::invoke_maint_log_retention;
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::logging::{LogLevel, MaintEvent, write_maint_event};
use maint_core::math::round_n;
use maint_core::with_named_lock;
use maint_data::save_boot_snapshot_entry;
#[cfg(feature = "memory-file-cache-report")]
use maint_observe::memory_file_cache::build_maint_memory_file_cache_report;
use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};
use maint_win32::sys_info::{query_hiberboot_enabled, query_sysmain_state};
use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Serialize)]
struct RuntimeTrendEntry<'a> {
    ts: &'a str,
    reason: &'a str,
    #[serde(rename = "usedGb")]
    used_gb: f64,
    #[serde(rename = "freeGb")]
    free_gb: f64,
    #[serde(rename = "freeZeroGb")]
    free_zero_gb: f64,
    #[serde(rename = "standbyGb")]
    standby_gb: f64,
    #[serde(rename = "standbyCoreMb")]
    standby_core_mb: f64,
    #[serde(rename = "standbySqueezed")]
    standby_squeezed: bool,
    #[serde(rename = "modifiedMb")]
    modified_mb: f64,
    #[serde(rename = "sysCacheMb")]
    sys_cache_mb: f64,
    #[serde(rename = "sysCacheGb")]
    sys_cache_gb: f64,
    #[serde(rename = "compMb")]
    comp_mb: f64,
    #[serde(rename = "commitPct")]
    commit_pct: f64,
    #[serde(rename = "commitPeakGb")]
    commit_peak_gb: f64,
    #[serde(rename = "nonPagedGb")]
    non_paged_gb: f64,
    #[serde(rename = "kernelTotGb")]
    kernel_tot_gb: f64,
    #[serde(rename = "poolNpMb")]
    pool_np_mb: f64,
    #[serde(rename = "poolPgMb")]
    pool_pg_mb: f64,
    #[serde(rename = "osProcs")]
    os_procs: u32,
    #[serde(rename = "osHandles")]
    os_handles: u32,
    #[serde(rename = "osThreads")]
    os_threads: u32,
    #[serde(rename = "pfUsedMb")]
    pf_used_mb: u64,
    #[serde(rename = "pfPeakMb")]
    pf_peak_mb: u64,
    #[serde(rename = "pagesInSec")]
    pages_in_sec: f64,
    #[serde(rename = "repurposedSec")]
    repurposed_sec: f64,
    #[serde(rename = "wcopySec")]
    wcopy_sec: f64,
    #[serde(rename = "cpuPct")]
    cpu_pct: Option<f64>,
    #[serde(rename = "gpuDedMb")]
    gpu_ded_mb: f64,
    #[serde(rename = "gpuShrMb")]
    gpu_shr_mb: f64,
    #[serde(rename = "onAc")]
    on_ac: bool,
    #[serde(rename = "battPct")]
    batt_pct: Option<u8>,
    #[serde(rename = "pwrSaver")]
    pwr_saver: bool,
    #[serde(rename = "idleSec")]
    idle_sec: Option<u64>,
    fullscreen: bool,
    #[serde(rename = "copyActive")]
    copy_active: bool,
    #[serde(rename = "copyHitPct")]
    copy_hit_pct: Option<f64>,
    #[serde(rename = "copyHitDeltaPct")]
    copy_hit_delta_pct: Option<f64>,
    #[serde(rename = "copyBootPct")]
    copy_boot_pct: Option<f64>,
    #[serde(rename = "copyOpsSec")]
    copy_ops_sec: f64,
    #[serde(rename = "softHitPct")]
    soft_hit_pct: Option<f64>,
    #[serde(rename = "softBootPct")]
    soft_boot_pct: Option<f64>,
    regime: &'a str,
    #[serde(rename = "infState")]
    inf_state: &'a str,
    #[serde(rename = "vramResMb")]
    vram_res_mb: f64,
    #[serde(rename = "leakCnt")]
    leak_cnt: usize,
    #[serde(rename = "staticCnt")]
    static_cnt: usize,
    orphans: usize,
    #[serde(rename = "tempCleanMb")]
    temp_clean_mb: f64,
    #[serde(rename = "msMpPrivMb")]
    ms_mp_priv_mb: f64,
    #[serde(rename = "systemFreeGib")]
    system_free_gb: Option<f64>,
    #[serde(rename = "devFreeGib")]
    dev_free_gb: Option<f64>,
    #[serde(rename = "dataDriveFreeGib")]
    data_drive_free_gib: Option<f64>,
    #[serde(rename = "dataWatermark")]
    data_watermark: &'a str,
    #[serde(rename = "diskWatermark")]
    disk_watermark: &'a str,
    top3: &'a [String],
    #[serde(rename = "topFam3")]
    top_fam3: &'a [String],
    #[serde(rename = "topIo3")]
    top_io3: &'a [String],
    #[serde(rename = "topCpu3")]
    top_cpu3: &'a [String],
    #[serde(rename = "topFaults3")]
    top_faults3: &'a [String],
    #[serde(rename = "topGui3")]
    top_gui3: &'a [String],
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: String,
    #[serde(rename = "uptimeHours")]
    uptime_hours: f64,
}

pub(super) struct GovTrendCtx<'a> {
    pub opts: &'a GovernorOpts<'a>,
    pub policy: &'a Policy,
    pub out_dir: &'a Path,
    pub outp: &'a maint_core::OutPaths<'a>,
    pub op_id: &'a str,
    pub now_iso: &'a str,
    pub os_mem: &'a OsMemoryQuick,
    pub delta: &'a MemCacheDelta,
    pub procs_soa: &'a ProcessTableSoA,
    pub pwr_idle: &'a maint_win32::memory_pdh::PowerAndIdleStatus,
    pub boot_utc: UtcTimestamp,
    pub up_min: f64,
    pub up_hr: f64,
    pub pf_used_mb: u64,
    pub pf_peak_mb: u64,
    pub comp_mb: f64,
    pub msmp_priv_mb: f64,
    pub static_cnt: usize,
    pub by_priv_desc_idx: &'a [usize],
    pub top3: &'a [String],
    pub top_fam3: &'a [String],
    pub top_io3: &'a [String],
    pub top_cpu3: &'a [String],
    pub top_faults3: &'a [String],
    pub top_gui3: &'a [String],
    pub inf_action: &'a str,
    pub inf_vram_res_mb: f64,
    pub leak_cnt: usize,
    pub orphans_pruned: usize,
    pub temp_hyg_mb: f64,
    pub c_free: Option<f64>,
    pub r_free: Option<f64>,
    pub data_free_gb: Option<f64>,
    pub data_watermark: &'a str,
    pub spike_triggers: &'a [String],
}

pub(super) fn persist_boot_trend_and_periodic_jobs(
    ctx: &GovTrendCtx<'_>,
    state: &mut GovernorState,
) -> (usize, bool, bool) {
    let boot_win_max = ctx.policy.daemon_schedule.boot_spike_window_min as f64;
    if !ctx.opts.dry_run && super::runner::in_boot_spike_window(boot_win_max, ctx.up_min) {
        let hib = query_hiberboot_enabled().unwrap_or(0);
        let sysm = query_sysmain_state();
        let boot_payload = maint_observe::json_extract::build_boot_snapshot_payload(
            &maint_observe::json_extract::BootSnapshotInput {
                policy: ctx.policy,
                procs: ctx.procs_soa,
                os_mem: ctx.os_mem,
                mc_delta: ctx.delta,
                boot_utc: ctx.boot_utc,
                now_iso: ctx.now_iso,
                uptime_hours: ctx.up_hr,
                pagefile_used_mb: ctx.pf_used_mb,
                pagefile_peak_mb: ctx.pf_peak_mb,
                hiberboot: hib,
                sysmain: &sysm,
                cpu_pct: ctx.delta.cpu_util_pct,
                boot_win_max_min: boot_win_max,
            },
        );
        let lp = maint_core::cached_logging_policy(ctx.opts.main_dir);
        let _ = save_boot_snapshot_entry(
            &ctx.outp.boot_snapshots(),
            Some(&boot_payload),
            lp.boot_snapshots_max_rows.max(1),
            lp.boot_snapshot_keep_days.max(1),
        );
    }

    let trend_val = maint_core::to_json_value(RuntimeTrendEntry {
        ts: ctx.now_iso,
        reason: ctx.opts.reason,
        used_gb: ctx.os_mem.used_gb,
        free_gb: ctx.os_mem.available_gb,
        free_zero_gb: ctx.delta.free_zero_gb,
        standby_gb: ctx.delta.standby_gb,
        standby_core_mb: ctx.delta.standby_core_mb,
        standby_squeezed: ctx.delta.standby_squeezed,
        modified_mb: ctx.delta.modified_mb,
        sys_cache_mb: ctx.delta.sys_cache_mb,
        sys_cache_gb: ctx.os_mem.system_cache_gb,
        comp_mb: ctx.comp_mb,
        commit_pct: ctx.os_mem.commit_pct,
        commit_peak_gb: ctx.os_mem.commit_peak_gb,
        non_paged_gb: ctx.os_mem.non_paged_gb,
        kernel_tot_gb: ctx.os_mem.kernel_total_gb,
        pool_np_mb: ctx.delta.pool_nonpaged_mb,
        pool_pg_mb: ctx.delta.pool_paged_mb,
        os_procs: ctx.os_mem.process_count,
        os_handles: ctx.os_mem.handle_count,
        os_threads: ctx.os_mem.thread_count,
        pf_used_mb: ctx.pf_used_mb,
        pf_peak_mb: ctx.pf_peak_mb,
        pages_in_sec: ctx.delta.pages_input_per_sec,
        repurposed_sec: ctx.delta.repurposed_per_sec,
        wcopy_sec: ctx.delta.write_copies_per_sec,
        cpu_pct: ctx.delta.cpu_util_pct,
        gpu_ded_mb: ctx.delta.gpu_dedicated_mb,
        gpu_shr_mb: ctx.delta.gpu_shared_mb,
        on_ac: ctx.pwr_idle.on_ac_power,
        batt_pct: ctx.pwr_idle.battery_pct,
        pwr_saver: ctx.pwr_idle.power_saver,
        idle_sec: ctx.pwr_idle.user_idle_sec,
        fullscreen: ctx.pwr_idle.foreground_fullscreen,
        copy_active: ctx.delta.copy_read_active,
        copy_hit_pct: ctx.delta.copy_read_hit_pct,
        copy_hit_delta_pct: ctx.delta.copy_read_hit_delta_pct,
        copy_boot_pct: ctx.delta.copy_read_boot_pct,
        copy_ops_sec: ctx.delta.copy_read_ops_per_sec,
        soft_hit_pct: ctx.delta.soft_fault_hit_pct,
        soft_boot_pct: ctx.delta.soft_fault_boot_pct,
        regime: &ctx.delta.cache_regime,
        inf_state: ctx.inf_action,
        vram_res_mb: round_n(ctx.inf_vram_res_mb, 1),
        leak_cnt: ctx.leak_cnt,
        static_cnt: ctx.static_cnt,
        orphans: ctx.orphans_pruned,
        temp_clean_mb: ctx.temp_hyg_mb,
        ms_mp_priv_mb: round_n(ctx.msmp_priv_mb, 1),
        system_free_gb: ctx.c_free,
        dev_free_gb: ctx.r_free,
        data_drive_free_gib: ctx.data_free_gb,
        data_watermark: ctx.data_watermark,
        disk_watermark: maint_observe::json_extract::evaluate_dev_watermark(
            ctx.r_free,
            None,
            &ctx.policy.autogc,
        ),
        top3: ctx.top3,
        top_fam3: ctx.top_fam3,
        top_io3: ctx.top_io3,
        top_cpu3: ctx.top_cpu3,
        top_faults3: ctx.top_faults3,
        top_gui3: ctx.top_gui3,
        boot_time_utc: ctx.boot_utc.to_iso_z(),
        uptime_hours: ctx.up_hr,
    });

    let trend_rows = if !ctx.opts.dry_run
        && let Ok(ref tv) = trend_val
    {
        let obs_cfg = maint_core::cached_logging_policy(ctx.opts.main_dir);
        let max_r = obs_cfg.resolved_trend_max_rows();
        let min_iv = obs_cfg.resolved_trend_min_interval_sec();
        save_maint_runtime_trend_entry(&ctx.outp.runtime_trend(), tv, max_r, min_iv)
            .map(|r| r.rows)
            .unwrap_or(0)
    } else {
        0
    };

    if !ctx.opts.dry_run && !ctx.spike_triggers.is_empty() {
        let cool_m = if ctx.policy.runtime_monitoring.spike_alert_cooldown_minutes > 0.0 {
            ctx.policy.runtime_monitoring.spike_alert_cooldown_minutes
        } else {
            15.0
        };
        let cooled =
            minutes_since(state.last_spike_alert_utc.as_deref()).is_none_or(|m| m >= cool_m);
        if cooled {
            let spike_rec = build_governor_spike_record(&GovernorSpikeInput {
                now_iso: ctx.now_iso,
                triggers: ctx.spike_triggers,
                os_mem: ctx.os_mem,
                delta: ctx.delta,
                comp_mb: ctx.comp_mb,
                pf_used_mb: ctx.pf_used_mb,
                procs: ctx.procs_soa,
                by_priv_desc_idx: ctx.by_priv_desc_idx,
                top_fam3: ctx.top_fam3,
                top_io3: ctx.top_io3,
                spike_free_gb: ctx.policy.inference_governance.governor_spike_free_gb,
            });
            let lp = maint_core::cached_logging_policy(ctx.opts.main_dir);
            let spike_store = maint_core::store::RollingStore::new(
                ctx.outp.resource_spikes(),
                lp.resource_spikes_max_rows.max(1),
            );
            let lock_key = spike_store.lock_key();
            let _ = with_named_lock(&lock_key, 1500, || spike_store.append_capped(&spike_rec));
            let spike_msg = format!(
                "triggers=[{}] commit={}% used={}G standby={}G regime={}",
                ctx.spike_triggers.join(","),
                ctx.os_mem.commit_pct,
                ctx.os_mem.used_gb,
                ctx.delta.standby_gb,
                ctx.delta.cache_regime
            );
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(ctx.out_dir),
                main_dir: ctx.opts.main_dir,
                component: "resource_guard",
                event: "spike_alert",
                message: &spike_msg,
                level: LogLevel::Warn,
                op_id: ctx.op_id,
                data: None,
            });
            state.last_spike_alert_utc = Some(ctx.now_iso.to_owned());
        }
    }

    #[cfg(feature = "memory-file-cache-report")]
    let memory_file_cache_rebuilt = {
        let mc_path = ctx.outp.memory_file_cache_trend_latest();
        let mc_iv_m = if ctx
            .policy
            .runtime_monitoring
            .memory_file_cache_report_interval_minutes
            > 0.0
        {
            ctx.policy
                .runtime_monitoring
                .memory_file_cache_report_interval_minutes
        } else {
            15.0
        };
        let need_mc = ctx.opts.force_memory_file_cache_report
            || !mc_path.is_file()
            || fs::metadata(&mc_path)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (UtcTimestamp::now() - UtcTimestamp::from(mt)).num_minutes() as f64 >= mc_iv_m
                });
        if !ctx.opts.dry_run
            && need_mc
            && let Ok(ref tv) = trend_val
        {
            build_maint_memory_file_cache_report(ctx.out_dir, ctx.opts.main_dir, 48, Some(tv))
                .is_ok()
        } else {
            false
        }
    };
    #[cfg(not(feature = "memory-file-cache-report"))]
    let memory_file_cache_rebuilt = false;

    static LAST_DISTILL_STAT: std::sync::OnceLock<std::sync::Mutex<Option<std::time::Instant>>> =
        std::sync::OnceLock::new();
    let ld_iv_h = if ctx.policy.runtime_monitoring.log_distill_interval_hours > 0.0 {
        ctx.policy.runtime_monitoring.log_distill_interval_hours
    } else {
        6.0
    };
    let check_distill_stat = ctx.opts.force_log_distill
        || LAST_DISTILL_STAT
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .ok()
            .is_none_or(|g| g.is_none_or(|t| t.elapsed().as_secs() >= 900));
    let need_ld = if check_distill_stat {
        if let Ok(mut g) = LAST_DISTILL_STAT
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
        {
            *g = Some(std::time::Instant::now());
        }
        let inc_idx = ctx.outp.incidents_index();
        ctx.opts.force_log_distill
            || !inc_idx.is_file()
            || fs::metadata(&inc_idx)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (UtcTimestamp::now() - UtcTimestamp::from(mt)).num_minutes() as f64
                        >= ld_iv_h * 60.0
                })
    } else {
        false
    };
    let log_distill_ran = if !ctx.opts.dry_run && need_ld {
        let _ = invoke_maint_log_retention(Some(ctx.out_dir), ctx.opts.main_dir, false);
        true
    } else {
        false
    };

    (trend_rows, memory_file_cache_rebuilt, log_distill_ran)
}
