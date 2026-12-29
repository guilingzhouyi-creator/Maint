use super::runtime_guards::{
    GovernorOpts, GovernorState, GovernorTickReport, WslHostContext, govern_inference_daemon,
    govern_wsl_idle, minutes_since,
};
use maint_core::UtcTimestamp;
use maint_core::config::{Policy, or_pos_u32, or_pos_u64};
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent, write_maint_event};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_win32::memory_pdh::{
    MemCacheDelta, OsMemoryQuick, PdhSampler, PowerAndIdleStatus, ProcPerfRates, ProcessTableSoA,
    compute_mem_cache_delta, compute_proc_perf_deltas_soa, evaluate_low_priority_standby_rescue,
    query_os_memory_quick, query_power_and_idle_status, query_system_memory_lists,
    snapshot_proc_perf_baseline, snapshot_processes_soa,
};
use maint_win32::sync::NamedEvent;
use maint_win32::sys_info::{query_os_boot_and_uptime, query_pagefile_usage};
use std::path::Path;
use std::time::Instant;

pub(super) struct PdhWindowSample {
    pub os_mem: OsMemoryQuick,
    pub pwr_idle: PowerAndIdleStatus,
    pub boot_utc: UtcTimestamp,
    pub up_min: f64,
    pub up_hr: f64,
    pub pf_used_mb: u64,
    pub pf_peak_mb: u64,
    pub post_wake: bool,
    pub defer_autogc: bool,
    pub procs_soa: ProcessTableSoA,
    pub delta: MemCacheDelta,
    pub perf_rates: ProcPerfRates,
}

pub(super) fn run_targeted_tick(
    opts: &GovernorOpts<'_>,
    policy: &Policy,
    state_path: &Path,
    op_id: String,
    state: &mut GovernorState,
) -> Result<GovernorTickReport> {
    let procs_soa = snapshot_processes_soa();
    let os_mem = query_os_memory_quick()?;
    let now_iso = maint_core::now_iso_utc();
    let inf_action = if opts.inference_only {
        govern_inference_daemon(policy, os_mem.commit_pct, &procs_soa, state, opts.dry_run).0
    } else {
        "skipped".to_owned()
    };
    let wsl_action = if opts.wsl_only && !opts.skip_wsl {
        if opts.immediate_if_idle {
            state.wsl_idle_streak = or_pos_u32(policy.wsl_governor.min_consecutive_idle_probes, 3);
            state.wsl_last_active_utc = None;
        }
        govern_wsl_idle(
            policy,
            &procs_soa,
            WslHostContext {
                standby_pressured: false,
                host_commit_pct: os_mem.commit_pct,
            },
            state,
            &now_iso,
            opts.dry_run,
        )
    } else {
        ("skipped".to_owned(), 0.0)
    };
    state.last_checked_utc = Some(now_iso.clone());
    if !opts.dry_run {
        let mut s_json = serde_json::to_string(state)?;
        s_json.push('\n');
        write_atomic_utf8(state_path, &s_json)?;
    }
    Ok(GovernorTickReport {
        ts: now_iso,
        op_id,
        reason: opts.reason.to_owned(),
        dry_run: opts.dry_run,
        commit_pct: os_mem.commit_pct,
        used_gb: os_mem.used_gb,
        standby_gb: 0.0,
        copy_hit_delta_pct: None,
        soft_hit_pct: None,
        cache_regime: "TARGETED_TICK".to_owned(),
        inf_action,
        wsl_action: wsl_action.0,
        orphans_pruned: 0,
        ws_trimmed_count: 0,
        ws_trimmed_mb: 0.0,
        eco_throttled_count: 0,
        eco_restored_count: 0,
        wsl_reclaimed_mb: wsl_action.1,
        mem_rescue_signaled: false,
        temp_hygiene_mb: 0.0,
        leak_alerts: Vec::new(),
        spike_triggers: Vec::new(),
        trend_rows: 0,
        memory_file_cache_rebuilt: false,
        log_distill_ran: false,
        auto_gc_triggered: false,
        recommended_next_sec: or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300),
        on_ac_power: query_power_and_idle_status().on_ac_power,
        user_idle_sec: None,
        cpu_util_pct: None,
    })
}

pub(super) fn sample_pdh_and_proc_window(policy: &Policy) -> Result<PdhWindowSample> {
    static GOV_PDH_SAMPLER: std::sync::OnceLock<std::sync::Mutex<Option<PdhSampler>>> =
        std::sync::OnceLock::new();
    let sampler_mtx = GOV_PDH_SAMPLER.get_or_init(|| std::sync::Mutex::new(None));
    let mut sampler = sampler_mtx
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .or_else(|| PdhSampler::open_system_monitor(false).ok());
    let io_t0 = Instant::now();
    let t0 = match sampler.as_ref().and_then(|s| s.collect().ok()) {
        Some(v) => Some(v),
        None => {
            sampler = PdhSampler::open_system_monitor(false).ok();
            sampler.as_ref().and_then(|s| s.collect().ok())
        }
    };
    let win_start = Instant::now();
    let pwr_idle = query_power_and_idle_status();
    let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
    let (pf_used_mb, pf_peak_mb) = query_pagefile_usage();
    let post_wake = maint_win32::sys_info::query_power_transition()
        .since_wake_sec
        .is_some_and(|sec| sec < maint_core::config::catalog::DEFAULT_GOVERNOR_WAKE_GUARD_SEC);
    let perf_pre = snapshot_proc_perf_baseline();
    let os_mem = query_os_memory_quick()?;
    if t0.is_some() {
        let target = std::time::Duration::from_millis(
            maint_core::config::catalog::DEFAULT_PDH_FAST_SAMPLE_WINDOW_MS,
        );
        let elapsed = win_start.elapsed();
        if elapsed < target {
            std::thread::sleep(target - elapsed);
        }
    }
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let procs_soa = {
        static GOV_SOA: std::sync::OnceLock<std::sync::Mutex<maint_win32::ProcessTableSoA>> =
            std::sync::OnceLock::new();
        let mtx = GOV_SOA.get_or_init(|| {
            std::sync::Mutex::new(maint_win32::ProcessTableSoA::with_capacity(384))
        });
        if let Ok(mut guard) = mtx.lock() {
            guard.refresh_from_kernel();
            guard.clone()
        } else {
            snapshot_processes_soa()
        }
    };
    let active_build = maint_observe::compute_guard::is_active_build_workload_soa(&procs_soa);
    let hw_eval = maint_observe::compute_guard::evaluate_hardware_guard_with_build(
        &policy.hardware_guard,
        false,
        os_mem.commit_pct >= maint_core::config::catalog::DEFAULT_GOVERNOR_COMMIT_GUARD_PCT,
        maint_observe::compute_guard::HardwareGuardMode::FullThermal,
        Some(active_build),
    );
    let t1 = sampler.as_ref().and_then(|smp| smp.collect().ok());
    if let (Some(smp), Ok(mut g)) = (sampler, sampler_mtx.lock())
        && g.is_none()
    {
        *g = Some(smp);
    }
    let io_elapsed_sec = io_t0.elapsed().as_secs_f64();

    let delta = match (&t0, &t1) {
        (Some(s0), Some(s1)) => compute_mem_cache_delta(
            s0,
            s1,
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
        _ => compute_mem_cache_delta(
            &Default::default(),
            &Default::default(),
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
    };

    let empty_io = maint_core::FastHashMap::default();
    let perf_rates = compute_proc_perf_deltas_soa(
        &perf_pre,
        &procs_soa,
        &empty_io,
        io_elapsed_sec,
        logical_cores,
    );
    Ok(PdhWindowSample {
        os_mem,
        pwr_idle,
        boot_utc,
        up_min,
        up_hr,
        pf_used_mb,
        pf_peak_mb,
        post_wake,
        defer_autogc: hw_eval.defer_autogc,
        procs_soa,
        delta,
        perf_rates,
    })
}

pub(super) struct StandbyRescueCtx<'a> {
    pub opts: &'a GovernorOpts<'a>,
    pub policy: &'a Policy,
    pub out_dir: &'a Path,
    pub op_id: &'a str,
    pub now_iso: &'a str,
    pub post_wake: bool,
    pub os_mem: &'a OsMemoryQuick,
    pub delta: &'a MemCacheDelta,
}

pub(super) fn evaluate_standby_rescue(
    ctx: &StandbyRescueCtx<'_>,
    state: &mut GovernorState,
    spike_triggers: &mut Vec<String>,
) -> bool {
    let StandbyRescueCtx {
        opts,
        policy,
        out_dir,
        op_id,
        now_iso,
        post_wake,
        os_mem,
        delta,
    } = *ctx;
    let max_fz = maint_core::config::or_pos_f64(
        policy.runtime_monitoring.standby_squeeze_max_free_zero_gb,
        2.0,
    );
    let rescue_cool_m = policy
        .runtime_monitoring
        .resolved_standby_rescue_cooldown_minutes();
    let rescue_cooled = minutes_since(state.last_mem_rescue_signal_utc.as_deref())
        .is_none_or(|m| m >= rescue_cool_m);
    if opts.dry_run
        || post_wake
        || !policy.runtime_monitoring.enable_low_priority_standby_rescue
        || !rescue_cooled
        || delta.free_zero_gb >= max_fz
        || (os_mem.commit_pct
            < policy
                .runtime_monitoring
                .resolved_standby_rescue_commit_pct()
            && !delta.standby_squeezed)
    {
        return false;
    }

    if maint_core::privilege_port().is_elevated() {
        if let Some(lists) = query_system_memory_lists() {
            let dec = evaluate_low_priority_standby_rescue(
                &lists,
                os_mem.commit_pct,
                &policy.runtime_monitoring,
                None,
                None,
            );
            if dec.should_purge
                && matches!(maint_win32::purge_low_priority_standby_list(), Ok(true))
            {
                state.last_mem_rescue_signal_utc = Some(now_iso.to_owned());
                let after_low_gb = query_system_memory_lists()
                    .map_or(dec.low_prio_gb, |a| a.low_priority_standby_gb);
                let purged_mb = round_n(((dec.low_prio_gb - after_low_gb).max(0.0)) * 1024.0, 1);
                spike_triggers.push(format!(
                    "STANDBY_LOW_PRIO_PURGE({}MB)",
                    round_n(purged_mb, 0)
                ));
                let msg = format!(
                    "commit={}% lowPrioBefore={}G lowPrioAfter={}G purgedMb={}",
                    os_mem.commit_pct, dec.low_prio_gb, after_low_gb, purged_mb
                );
                let _ = write_maint_event(MaintEvent {
                    out_dir: Some(out_dir),
                    main_dir: opts.main_dir,
                    component: "resource_guard",
                    event: "standby_low_prio_purge",
                    message: &msg,
                    level: LogLevel::Info,
                    op_id,
                    data: None,
                });
                return true;
            }
        }
    } else if NamedEvent::signal_existing(policy.runtime_monitoring.resolved_sys_mem_rescue_event())
        || NamedEvent::signal_existing(maint_win32::constants::EVENT_SYS_MEM_RESCUE_FALLBACK)
    {
        state.last_mem_rescue_signal_utc = Some(now_iso.to_owned());
        spike_triggers.push("MEM_RESCUE_SIGNALED".to_owned());
        return true;
    }
    false
}

pub(super) fn collect_spike_triggers(
    policy: &Policy,
    os_mem: &OsMemoryQuick,
    delta: &MemCacheDelta,
    leak_alerts: &[String],
    post_wake: bool,
) -> Vec<String> {
    let mut triggers = Vec::new();
    let commit_warn = policy.thresholds.resolved_commit_warn_percent();
    if os_mem.commit_pct >= commit_warn {
        triggers.push(format!("HIGH_COMMIT({}%)", os_mem.commit_pct));
    }
    if os_mem.available_gb < 1.5 && os_mem.commit_pct >= 65.0 {
        triggers.push(format!("LOW_PHYS_AVAIL({:.2}GB)", os_mem.available_gb));
    }
    let non_paged_gb = delta.pool_nonpaged_mb / 1024.0;
    if non_paged_gb >= policy.thresholds.resolved_nonpaged_pool_warn_gib() {
        triggers.push(format!("HIGH_NONPAGED({non_paged_gb:.2}GB)"));
    }
    if delta.standby_squeezed && !post_wake {
        triggers.push(format!("STANDBY_SQUEEZE({}GB)", delta.standby_gb));
    }
    if !post_wake
        && matches!(
            delta.cache_regime.as_str(),
            "HARD_FAULT_BURST" | "REPURPOSE_THRASH"
        )
    {
        triggers.push(delta.cache_regime.clone());
    }
    if !leak_alerts.is_empty() && !post_wake {
        let lead = leak_alerts
            .first()
            .cloned()
            .unwrap_or_else(|| leak_alerts.len().to_string());
        triggers.push(format!("PID_GROWTH({}:{})", leak_alerts.len(), lead));
    }
    triggers
}

pub(super) fn compute_recommended_next_sec(
    policy: &Policy,
    pwr_idle: &PowerAndIdleStatus,
    os_mem: &OsMemoryQuick,
    delta: &MemCacheDelta,
    spike_triggers: &[String],
    inf_action: &str,
) -> u64 {
    let normal_iv = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
    let idle_iv = or_pos_u64(policy.daemon_schedule.governor_idle_interval_sec, 600);
    let pressure_iv = or_pos_u64(policy.daemon_schedule.governor_pressure_interval_sec, 120);
    let non_leak_spike = spike_triggers.iter().any(|t| !t.starts_with("PID_GROWTH("));
    if !pwr_idle.on_ac_power
        || pwr_idle.power_saver
        || (pwr_idle.foreground_fullscreen && os_mem.commit_pct < 75.0 && !non_leak_spike)
    {
        idle_iv
    } else if os_mem.commit_pct >= 75.0
        || non_leak_spike
        || (!spike_triggers.is_empty() && os_mem.commit_pct >= 70.0)
        || inf_action == "active_busy"
        || matches!(
            delta.cache_regime.as_str(),
            "HARD_FAULT_BURST" | "REPURPOSE_THRASH" | "STANDBY_SQUEEZE" | "COLD_SCAN_LOW_HIT"
        )
    {
        pressure_iv
    } else if os_mem.commit_pct < 60.0
        && delta.cache_regime == "HEALTHY_WARM"
        && pwr_idle.user_idle_sec.is_some_and(|s| s >= 180)
    {
        idle_iv
    } else {
        normal_iv
    }
}
