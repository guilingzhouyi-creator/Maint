use super::runtime_guards::{
    build_governor_spike_record, govern_idle_eco_qos, govern_inference_daemon, govern_wsl_idle,
    hours_since, load_state, minutes_since, process_age_minutes, prune_orphans_and_idle_daemons,
    reclaim_idle_working_sets, run_temp_micro_hygiene, update_pid_trackers, GovRuntimeEnv,
    GovernorOpts, GovernorSpikeInput, GovernorTickReport, WsTrimExecCtx, WslHostContext,
};
#[cfg(feature = "full-scanners")]
use crate::autogc::{run_auto_gc, AutoGcOpts};
use crate::gc::{write_maint_gc_event, GcLedgerEvent};
use crate::logs::{invoke_maint_log_retention, save_maint_boot_snapshot_entry};
use crate::memcache::{build_maint_mem_cache_report, save_maint_runtime_trend_entry};
use maint_core::config::{or_pos_f64, or_pos_u32, or_pos_u64};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::UtcTimestamp;
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use maint_win32::memory_pdh::query_visible_window_pids;
use maint_win32::memory_pdh::{
    compute_mem_cache_delta, compute_proc_perf_deltas_soa, evaluate_low_priority_standby_rescue,
    query_os_memory_quick, query_power_and_idle_status, query_system_memory_lists,
    snapshot_proc_perf_baseline, snapshot_processes_soa, PdhSampler,
};
use maint_win32::os_env::{is_current_process_admin, write_maint_event};
use maint_win32::sync::{with_named_mutex, NamedEvent};
use maint_win32::sys_info::{
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

pub fn run_runtime_governor(opts: &GovernorOpts<'_>) -> Result<GovernorTickReport> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let outp = maint_core::OutPaths::new(&out_dir);
    let log_dir = outp.logs_dir();
    let rep_dir = outp.reports_dir();
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let run_inner = || -> Result<GovernorTickReport> {
        let op_id = new_op_id("gov");
        let state_path = outp.runtime_governor_state();
        let mut state = load_state(&state_path);

        if opts.wsl_only || opts.inference_only {
            let procs_soa = snapshot_processes_soa();
            let os_mem = query_os_memory_quick()?;
            let now_iso = maint_core::now_iso_utc();
            let inf_action = if opts.inference_only {
                govern_inference_daemon(
                    &policy,
                    os_mem.commit_pct,
                    &procs_soa,
                    &mut state,
                    opts.dry_run,
                )
                .0
            } else {
                "skipped".to_owned()
            };
            let wsl_action = if opts.wsl_only && !opts.skip_wsl {
                if opts.immediate_if_idle {
                    state.wsl_idle_streak =
                        or_pos_u32(policy.wsl_governor.min_consecutive_idle_probes, 3);
                    state.wsl_last_active_utc = None;
                }
                govern_wsl_idle(
                    &policy,
                    &procs_soa,
                    WslHostContext {
                        standby_pressured: false,
                        host_commit_pct: os_mem.commit_pct,
                    },
                    &mut state,
                    &now_iso,
                    opts.dry_run,
                )
            } else {
                ("skipped".to_owned(), 0.0)
            };
            state.last_checked_utc = Some(now_iso.clone());
            if !opts.dry_run {
                let mut s_json = serde_json::to_string(&state)?;
                s_json.push('\n');
                write_atomic_utf8(&state_path, &s_json)?;
            }
            return Ok(GovernorTickReport {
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
                memcache_rebuilt: false,
                log_distill_ran: false,
                auto_gc_triggered: false,
                recommended_next_sec: or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300),
                on_ac_power: query_power_and_idle_status().on_ac_power,
                user_idle_sec: None,
                cpu_util_pct: None,
            });
        }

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
        // Run lightweight Win32 probes directly instead of spawning OS threads, overlapping heavier snapshot calls with the 500ms PDH delta window.
        let pwr_idle = query_power_and_idle_status();
        let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
        let (pf_used_mb, pf_peak_mb) = query_pagefile_usage();
        let post_wake = maint_win32::sys_info::query_power_transition()
            .since_wake_sec
            .is_some_and(|sec| sec < maint_core::config::catalog::DEFAULT_GOVERNOR_WAKE_GUARD_SEC);
        let perf_pre = snapshot_proc_perf_baseline();
        let os_mem = query_os_memory_quick()?;
        let hw_eval = crate::compute_guard::evaluate_hardware_guard(
            &policy.hardware_guard,
            false,
            os_mem.commit_pct >= maint_core::config::catalog::DEFAULT_GOVERNOR_COMMIT_GUARD_PCT,
        );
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
        let procs_soa = snapshot_processes_soa();
        let t1 = sampler.as_ref().and_then(|smp| smp.collect().ok());
        if let (Some(smp), Ok(mut g)) = (sampler, sampler_mtx.lock()) {
            if g.is_none() {
                *g = Some(smp);
            }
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
            _ => {
                // Fallback synthetic delta when PDH unavailable
                compute_mem_cache_delta(
                    &Default::default(),
                    &Default::default(),
                    os_mem.available_gb,
                    os_mem.commit_pct,
                    &policy.runtime_monitoring,
                )
            }
        };

        let empty_io = maint_core::FastHashMap::default();
        let perf_rates = compute_proc_perf_deltas_soa(
            &perf_pre,
            &procs_soa,
            &empty_io,
            io_elapsed_sec,
            logical_cores,
        );

        let now_iso = maint_core::now_iso_utc();
        let suppress_heavy = post_wake
            || hw_eval.defer_autogc
            || pwr_idle.foreground_fullscreen
            || (!pwr_idle.on_ac_power && os_mem.commit_pct < 92.0);
        let (inf_action, vram_recl_mb, inf_vram_res_mb) = govern_inference_daemon(
            &policy,
            os_mem.commit_pct,
            &procs_soa,
            &mut state,
            opts.dry_run,
        );
        let visible_pids = query_visible_window_pids();
        let gov_env = GovRuntimeEnv {
            policy: &policy,
            main_dir: opts.main_dir,
            procs: &procs_soa,
            proc_activity: &perf_rates.activity_by_pid,
            foreground_pid: pwr_idle.foreground_pid,
            visible_pids: &visible_pids,
            dry_run: opts.dry_run,
        };
        let (orphans_pruned, mem_recl_mb, orphan_labels) =
            prune_orphans_and_idle_daemons(&gov_env, suppress_heavy);
        if !opts.dry_run && orphans_pruned > 0 {
            let msg = format!(
                "pruned={} freedMb={} targets=[{}]",
                orphans_pruned,
                mem_recl_mb,
                orphan_labels.join(", ")
            );
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: opts.main_dir,
                component: "governor",
                event: "orphan_pruned",
                message: &msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }
        let sb_warn_gb = or_pos_f64(policy.runtime_monitoring.standby_warn_gb, 4.0);
        let standby_pressured = delta.standby_squeezed || delta.standby_gb < sb_warn_gb;
        let ws_pressure = standby_pressured
            || os_mem.commit_pct >= policy.runtime_monitoring.resolved_ws_trim_commit_pct();
        let (ws_trimmed_count, ws_trimmed_mb, ws_trim_labels) = reclaim_idle_working_sets(
            &policy,
            &procs_soa,
            &perf_rates.activity_by_pid,
            &mut state,
            WsTrimExecCtx {
                main_dir: opts.main_dir,
                foreground_pid: pwr_idle.foreground_pid,
                visible_pids: &visible_pids,
                now_iso: &now_iso,
                pressure_active: ws_pressure,
                commit_pct: os_mem.commit_pct,
                suppress_ws_trim: suppress_heavy,
                dry_run: opts.dry_run,
            },
        );
        if !opts.dry_run && ws_trimmed_count > 0 {
            let trim_msg = format!(
                "trimmed={} freedMb={} targets=[{}]",
                ws_trimmed_count,
                ws_trimmed_mb,
                ws_trim_labels.join(", ")
            );
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: opts.main_dir,
                component: "governor",
                event: "ws_trim_applied",
                message: &trim_msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }
        let (eco_throttled_count, eco_restored_count) = govern_idle_eco_qos(&gov_env, &mut state);
        let temp_hyg_mb = run_temp_micro_hygiene(&policy, &procs_soa, &mut state, opts.dry_run);
        let leak_alerts = update_pid_trackers(&policy, &procs_soa, &mut state, &now_iso);
        let (wsl_action, wsl_reclaimed_mb) = if opts.skip_wsl {
            ("skipped".to_owned(), 0.0)
        } else {
            if opts.immediate_if_idle {
                state.wsl_idle_streak = state.wsl_idle_streak.max(or_pos_u32(
                    policy.wsl_governor.min_consecutive_idle_probes,
                    3,
                ));
                state.wsl_last_active_utc = None;
            }
            govern_wsl_idle(
                &policy,
                &procs_soa,
                WslHostContext {
                    standby_pressured,
                    host_commit_pct: os_mem.commit_pct,
                },
                &mut state,
                &now_iso,
                opts.dry_run,
            )
        };
        if !opts.dry_run && wsl_reclaimed_mb > 0.0 {
            let wsl_msg = format!("action={wsl_action} reclaimedMb={wsl_reclaimed_mb}");
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: opts.main_dir,
                component: "governor",
                event: "wsl_drop_caches",
                message: &wsl_msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }

        let mut spike_triggers: Vec<String> = Vec::new();
        let commit_warn = policy.thresholds.resolved_m6_commit_warn_pct();
        if os_mem.commit_pct >= commit_warn {
            spike_triggers.push(format!("HIGH_COMMIT({}%)", os_mem.commit_pct));
        }
        if os_mem.available_gb < 1.5 && os_mem.commit_pct >= 65.0 {
            spike_triggers.push(format!("LOW_PHYS_AVAIL({:.2}GB)", os_mem.available_gb));
        }
        let non_paged_gb = delta.pool_nonpaged_mb / 1024.0;
        if non_paged_gb >= policy.thresholds.resolved_m6_nonpaged_warn_gb() {
            spike_triggers.push(format!("HIGH_NONPAGED({non_paged_gb:.2}GB)"));
        }
        let mut mem_rescue_signaled = false;
        let mut standby_purged_mb = 0.0_f64;
        let max_fz = or_pos_f64(
            policy.runtime_monitoring.standby_squeeze_max_free_zero_gb,
            2.0,
        );
        let rescue_cool_m = policy
            .runtime_monitoring
            .resolved_standby_rescue_cooldown_minutes();
        let rescue_cooled = minutes_since(state.last_mem_rescue_signal_utc.as_deref())
            .is_none_or(|m| m >= rescue_cool_m);
        if !opts.dry_run
            && !post_wake
            && policy.runtime_monitoring.enable_low_priority_standby_rescue
            && rescue_cooled
            && delta.free_zero_gb < max_fz
            && (os_mem.commit_pct
                >= policy
                    .runtime_monitoring
                    .resolved_standby_rescue_commit_pct()
                || delta.standby_squeezed)
        {
            if is_current_process_admin() {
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
                        mem_rescue_signaled = true;
                        state.last_mem_rescue_signal_utc = Some(now_iso.clone());
                        let after_low_gb = query_system_memory_lists()
                            .map_or(dec.low_prio_gb, |a| a.low_priority_standby_gb);
                        standby_purged_mb =
                            round_n(((dec.low_prio_gb - after_low_gb).max(0.0)) * 1024.0, 1);
                        spike_triggers.push(format!(
                            "STANDBY_LOW_PRIO_PURGE({}MB)",
                            round_n(standby_purged_mb, 0)
                        ));
                        let msg = format!(
                            "commit={}% lowPrioBefore={}G lowPrioAfter={}G purgedMb={}",
                            os_mem.commit_pct, dec.low_prio_gb, after_low_gb, standby_purged_mb
                        );
                        let _ = write_maint_event(MaintEvent {
                            out_dir: Some(&out_dir),
                            main_dir: opts.main_dir,
                            component: "governor",
                            event: "standby_low_prio_purge",
                            message: &msg,
                            level: LogLevel::Info,
                            op_id: &op_id,
                            data: None,
                        });
                    }
                }
            } else if NamedEvent::signal_existing(
                policy.runtime_monitoring.resolved_sys_mem_rescue_event(),
            ) || NamedEvent::signal_existing(
                maint_core::config::catalog::EVENT_SYS_MEM_RESCUE_FALLBACK,
            ) {
                mem_rescue_signaled = true;
                state.last_mem_rescue_signal_utc = Some(now_iso.clone());
                spike_triggers.push("MEM_RESCUE_SIGNALED".to_owned());
            }
        }
        let _ = standby_purged_mb;
        if delta.standby_squeezed && !post_wake {
            spike_triggers.push(format!("STANDBY_SQUEEZE({}GB)", delta.standby_gb));
        }
        if !post_wake
            && matches!(
                delta.cache_regime.as_str(),
                "HARD_FAULT_BURST" | "REPURPOSE_THRASH"
            )
        {
            spike_triggers.push(delta.cache_regime.clone());
        }
        if !leak_alerts.is_empty() && !post_wake {
            let lead = leak_alerts
                .first()
                .cloned()
                .unwrap_or_else(|| leak_alerts.len().to_string());
            spike_triggers.push(format!("PID_GROWTH({}:{})", leak_alerts.len(), lead));
        }

        let sys_drv = policy.resolved_system_drive();
        let dev_drv_opt = policy.resolved_dev_drive_prefix();
        let fixed_vols = if !policy.autogc.watched_data_drives.is_empty()
            || policy.autogc.normalized_watermark_mode() == "pct"
        {
            maint_win32::filesystem_ntfs::query_fixed_volumes()
        } else {
            Vec::new()
        };
        let c_free = query_drive_free_gb(&sys_drv);
        let r_free = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
        let (data_free_gb, data_watermark) =
            crate::shared::evaluate_watched_data_drives(&fixed_vols, &policy.autogc);
        let mut comp_mb = 0.0_f64;
        let mut msmp_priv_mb = 0.0_f64;
        let mut static_cnt = 0usize;
        let mut fam_map: BTreeMap<String, f64> = BTreeMap::new();
        for i in 0..procs_soa.len() {
            let nl = procs_soa.names_lower[i].as_str();
            let priv_mb = f64::from(procs_soa.private_kb[i]) / 1024.0;
            if comp_mb == 0.0 && nl.starts_with("memory compression") {
                comp_mb = round_n(f64::from(procs_soa.working_set_kb[i]) / 1024.0, 1);
            }
            if nl.starts_with("msmpeng") && priv_mb > msmp_priv_mb {
                msmp_priv_mb = priv_mb;
            }
            let cft = procs_soa.create_filetime_100ns[i];
            if cft != 0 && process_age_minutes(cft) >= up_min * 0.9 {
                static_cnt += 1;
            }
            let fam = crate::shared::classify_process_family_with(
                procs_soa.names[i].as_str(),
                &policy.process_families,
            )
            .to_owned();
            *fam_map.entry(fam).or_insert(0.0) += priv_mb;
        }
        let by_priv_desc_idx: Vec<usize> =
            maint_core::select_top_k_unstable_by(0..procs_soa.len(), 12, |&a, &b| {
                procs_soa.private_kb[b]
                    .cmp(&procs_soa.private_kb[a])
                    .then_with(|| procs_soa.pids[a].cmp(&procs_soa.pids[b]))
            });
        let top3: Vec<String> = by_priv_desc_idx
            .iter()
            .take(3)
            .map(|&i| {
                format!(
                    "{}#{}:{}M",
                    procs_soa.names[i].as_str().trim_end_matches(".exe"),
                    procs_soa.pids[i],
                    round_n(f64::from(procs_soa.private_kb[i]) / 1024.0, 1)
                )
            })
            .collect();
        let fam_vec: Vec<(String, f64)> =
            maint_core::select_top_k_unstable_by(fam_map, 3, |a, b| b.1.total_cmp(&a.1));
        let top_fam3: Vec<String> = fam_vec
            .into_iter()
            .map(|(f, m)| format!("{f}:{}M", round_n(m, 1)))
            .collect();

        let top_io3 = perf_rates.top_io3;

        let boot_win_max = policy.daemon_schedule.boot_spike_window_min as f64;
        if !opts.dry_run && in_boot_spike_window(boot_win_max, up_min) {
            let hib = query_hiberboot_enabled().unwrap_or(0);
            let sysm = query_sysmain_state();
            let boot_payload =
                crate::shared::build_boot_snapshot_payload(&crate::shared::BootSnapshotInput {
                    policy: &policy,
                    procs: &procs_soa,
                    os_mem: &os_mem,
                    mc_delta: &delta,
                    boot_utc,
                    now_iso: &now_iso,
                    uptime_hours: up_hr,
                    pagefile_used_mb: pf_used_mb,
                    pagefile_peak_mb: pf_peak_mb,
                    hiberboot: hib,
                    sysmain: &sysm,
                    cpu_pct: delta.cpu_util_pct,
                    boot_win_max_min: boot_win_max,
                });
            let lp = maint_core::cached_logging_policy(opts.main_dir);
            let _ = save_maint_boot_snapshot_entry(
                &outp.boot_snapshots(),
                Some(&boot_payload),
                lp.boot_snapshots_max_rows.max(1),
                lp.boot_snapshot_keep_days.max(1),
            );
        }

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
            #[serde(rename = "systemFreeGb")]
            system_free_gb: Option<f64>,
            #[serde(rename = "devFreeGb")]
            dev_free_gb: Option<f64>,
            #[serde(rename = "dataDriveFreeGb")]
            data_drive_free_gb: Option<f64>,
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

        let trend_entry = serde_json::to_value(RuntimeTrendEntry {
            ts: &now_iso,
            reason: opts.reason,
            used_gb: os_mem.used_gb,
            free_gb: os_mem.available_gb,
            free_zero_gb: delta.free_zero_gb,
            standby_gb: delta.standby_gb,
            standby_core_mb: delta.standby_core_mb,
            standby_squeezed: delta.standby_squeezed,
            modified_mb: delta.modified_mb,
            sys_cache_mb: delta.sys_cache_mb,
            sys_cache_gb: os_mem.system_cache_gb,
            comp_mb,
            commit_pct: os_mem.commit_pct,
            commit_peak_gb: os_mem.commit_peak_gb,
            non_paged_gb: os_mem.non_paged_gb,
            kernel_tot_gb: os_mem.kernel_total_gb,
            pool_np_mb: delta.pool_nonpaged_mb,
            pool_pg_mb: delta.pool_paged_mb,
            os_procs: os_mem.process_count,
            os_handles: os_mem.handle_count,
            os_threads: os_mem.thread_count,
            pf_used_mb,
            pf_peak_mb,
            pages_in_sec: delta.pages_input_per_sec,
            repurposed_sec: delta.repurposed_per_sec,
            wcopy_sec: delta.write_copies_per_sec,
            cpu_pct: delta.cpu_util_pct,
            gpu_ded_mb: delta.gpu_dedicated_mb,
            gpu_shr_mb: delta.gpu_shared_mb,
            on_ac: pwr_idle.on_ac_power,
            batt_pct: pwr_idle.battery_pct,
            pwr_saver: pwr_idle.power_saver,
            idle_sec: pwr_idle.user_idle_sec,
            fullscreen: pwr_idle.foreground_fullscreen,
            copy_active: delta.copy_read_active,
            copy_hit_pct: delta.copy_read_hit_pct,
            copy_hit_delta_pct: delta.copy_read_hit_delta_pct,
            copy_boot_pct: delta.copy_read_boot_pct,
            copy_ops_sec: delta.copy_read_ops_per_sec,
            soft_hit_pct: delta.soft_fault_hit_pct,
            soft_boot_pct: delta.soft_fault_boot_pct,
            regime: &delta.cache_regime,
            inf_state: &inf_action,
            vram_res_mb: round_n(inf_vram_res_mb, 1),
            leak_cnt: leak_alerts.len(),
            static_cnt,
            orphans: orphans_pruned,
            temp_clean_mb: temp_hyg_mb,
            ms_mp_priv_mb: round_n(msmp_priv_mb, 1),
            system_free_gb: c_free,
            dev_free_gb: r_free,
            data_drive_free_gb: data_free_gb,
            data_watermark,
            disk_watermark: crate::shared::evaluate_dev_watermark(r_free, None, &policy.autogc),
            top3: &top3,
            top_fam3: &top_fam3,
            top_io3: &top_io3,
            top_cpu3: &perf_rates.top_cpu3,
            top_faults3: &perf_rates.top_faults3,
            top_gui3: &perf_rates.top_gui3,
            boot_time_utc: boot_utc.to_iso_z(),
            uptime_hours: up_hr,
        })?;

        let trend_rows = if !opts.dry_run {
            let obs_cfg = maint_core::cached_logging_policy(opts.main_dir);
            let max_r = obs_cfg.resolved_trend_max_rows();
            let min_iv = obs_cfg.resolved_trend_min_interval_sec();
            save_maint_runtime_trend_entry(&outp.runtime_trend(), &trend_entry, max_r, min_iv)
                .map(|r| r.rows)
                .unwrap_or(0)
        } else {
            0
        };

        if !opts.dry_run && !spike_triggers.is_empty() {
            let cool_m = if policy.runtime_monitoring.spike_alert_cooldown_minutes > 0.0 {
                policy.runtime_monitoring.spike_alert_cooldown_minutes
            } else {
                15.0
            };
            let cooled =
                minutes_since(state.last_spike_alert_utc.as_deref()).is_none_or(|m| m >= cool_m);
            if cooled {
                let spike_rec = build_governor_spike_record(&GovernorSpikeInput {
                    now_iso: &now_iso,
                    triggers: &spike_triggers,
                    os_mem: &os_mem,
                    delta: &delta,
                    comp_mb,
                    pf_used_mb,
                    procs: &procs_soa,
                    by_priv_desc_idx: &by_priv_desc_idx,
                    top_fam3: &top_fam3,
                    top_io3: &top_io3,
                    spike_free_gb: policy.inference_governance.governor_spike_free_gb,
                });
                let lp = maint_core::cached_logging_policy(opts.main_dir);
                let spike_store = maint_core::store::RollingStore::new(
                    outp.resource_spikes(),
                    lp.resource_spikes_max_rows.max(1),
                );
                let lock_key = spike_store.lock_key();
                let _ = with_named_mutex(&lock_key, 1500, || spike_store.append_capped(&spike_rec));
                let spike_msg = format!(
                    "triggers=[{}] commit={}% used={}G standby={}G regime={}",
                    spike_triggers.join(","),
                    os_mem.commit_pct,
                    os_mem.used_gb,
                    delta.standby_gb,
                    delta.cache_regime
                );
                let _ = write_maint_event(MaintEvent {
                    out_dir: Some(&out_dir),
                    main_dir: opts.main_dir,
                    component: "governor",
                    event: "spike_alert",
                    message: &spike_msg,
                    level: LogLevel::Warn,
                    op_id: &op_id,
                    data: None,
                });
                state.last_spike_alert_utc = Some(now_iso.clone());
            }
        }

        let total_mem_recl_mb = round_n(mem_recl_mb + ws_trimmed_mb + wsl_reclaimed_mb, 1);
        if !opts.dry_run
            && (total_mem_recl_mb > 0.0
                || vram_recl_mb > 0.0
                || orphans_pruned > 0
                || ws_trimmed_count > 0
                || temp_hyg_mb >= 0.1)
        {
            let _ = write_maint_gc_event(
                &out_dir,
                opts.main_dir,
                GcLedgerEvent {
                    schema: 1,
                    event_id: format!("governor|{op_id}"),
                    ts: now_iso.clone(),
                    day: UtcTimestamp::now().to_ymd(),
                    source: "governor".to_owned(),
                    mode: "AUTO".to_owned(),
                    op_id: op_id.clone(),
                    log_ref: maint_core::config::catalog::REL_MAINT_EVENTS_JSONL.to_owned(),
                    realm: if temp_hyg_mb >= 0.1 && total_mem_recl_mb == 0.0 {
                        "DISK".to_owned()
                    } else {
                        "MEM".to_owned()
                    },
                    disk_reclaimed_mb: temp_hyg_mb,
                    mem_reclaimed_mb: total_mem_recl_mb,
                    vram_reclaimed_mb: vram_recl_mb,
                    orphans_pruned: orphans_pruned as i64,
                    ..Default::default()
                },
            );
        }

        // Periodic MemCache trend rebuild (15m) & Log distill (6h)
        let mc_path = outp.memcache_trend_latest();
        let mc_iv_m = if policy.runtime_monitoring.memcache_report_interval_minutes > 0.0 {
            policy.runtime_monitoring.memcache_report_interval_minutes
        } else {
            15.0
        };
        let need_mc = opts.force_memcache_report
            || !mc_path.is_file()
            || fs::metadata(&mc_path)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (UtcTimestamp::now() - UtcTimestamp::from(mt)).num_minutes() as f64 >= mc_iv_m
                });
        let memcache_rebuilt = if !opts.dry_run && need_mc {
            build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, Some(&trend_entry)).is_ok()
        } else {
            false
        };

        let inc_idx = outp.incidents_index();
        let ld_iv_h = if policy.runtime_monitoring.log_distill_interval_hours > 0.0 {
            policy.runtime_monitoring.log_distill_interval_hours
        } else {
            6.0
        };
        let need_ld = opts.force_log_distill
            || !inc_idx.is_file()
            || fs::metadata(&inc_idx)
                .and_then(|m| m.modified())
                .is_ok_and(|mt| {
                    (UtcTimestamp::now() - UtcTimestamp::from(mt)).num_minutes() as f64
                        >= ld_iv_h * 60.0
                });
        let log_distill_ran = if !opts.dry_run && need_ld {
            let _ = invoke_maint_log_retention(Some(&out_dir), opts.main_dir, false);
            true
        } else {
            false
        };

        // Multi-volume EWMA burn-rate tracking (`C:` system + DevDrive + watched_data_drives)
        let sys_drv_key = policy.resolved_system_drive();
        let update_vol_ema = |state: &mut super::runtime_guards::GovernorState,
                              key: &str,
                              cur_free: f64|
         -> Option<f64> {
            match state.last_volume_free_gb.get(key).cloned() {
                Some((prev_free, prev_ts)) => {
                    if let Some(dh) = hours_since(Some(prev_ts.as_str())) {
                        if dh >= (10.0 / 60.0) {
                            let inst_burn =
                                (((prev_free - cur_free) / dh) * 24.0).clamp(0.0, 500.0);
                            let next_ema = match state.volume_burn_emas.get(key).copied() {
                                Some(old) => 0.35 * inst_burn + 0.65 * old,
                                None => inst_burn,
                            };
                            let rounded = (next_ema * 100.0).round() / 100.0;
                            state.volume_burn_emas.insert(key.to_owned(), rounded);
                            state
                                .last_volume_free_gb
                                .insert(key.to_owned(), (cur_free, now_iso.clone()));
                            return Some(rounded);
                        }
                    }
                    state.volume_burn_emas.get(key).copied()
                }
                None => {
                    state
                        .last_volume_free_gb
                        .insert(key.to_owned(), (cur_free, now_iso.clone()));
                    state.volume_burn_emas.get(key).copied()
                }
            }
        };
        let c_burn_gb_day = c_free.and_then(|cf| update_vol_ema(&mut state, &sys_drv_key, cf));
        for wd in policy.autogc.resolved_watched_data_drives() {
            if let Some(vol) = fixed_vols.iter().find(|v| {
                v.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&wd)
            }) {
                let _ = update_vol_ema(&mut state, &wd, vol.free_gb);
            }
        }

        // Watermark AutoGc trigger (aligned with AutoGc watermark + smoothed EWMA burn-rate awareness)
        let mut auto_gc_triggered = false;
        if let Some(cur_r) = r_free {
            if let Some(dd_key) = policy.resolved_dev_drive_prefix() {
                let _ = update_vol_ema(&mut state, &dd_key, cur_r);
            }
            match (
                state.last_dev_free_gb,
                hours_since(state.last_dev_free_ts_utc.as_deref()),
            ) {
                (Some(prev_r), Some(dh)) if dh >= (10.0 / 60.0) => {
                    let inst_burn = (((prev_r - cur_r) / dh) * 24.0).clamp(0.0, 500.0);
                    let next_ema = match state.dev_burn_ema_gb_day {
                        Some(old) => 0.35 * inst_burn + 0.65 * old,
                        None => inst_burn,
                    };
                    state.dev_burn_ema_gb_day = Some((next_ema * 100.0).round() / 100.0);
                    state.last_dev_free_gb = Some(cur_r);
                    state.last_dev_free_ts_utc = Some(now_iso.clone());
                }
                (None, _) => {
                    state.last_dev_free_gb = Some(cur_r);
                    state.last_dev_free_ts_utc = Some(now_iso.clone());
                }
                _ => {}
            }
        }
        let r_burn_gb_day = state.dev_burn_ema_gb_day;
        let build_busy_now = crate::compute_guard::is_active_build_workload_soa(&procs_soa);
        if !opts.dry_run && policy.autogc.governor_auto_trigger && !hw_eval.defer_autogc {
            let c_free_val = c_free.unwrap_or(999.0);
            let r_size_opt = if policy.autogc.normalized_watermark_mode() == "pct" {
                policy.resolved_dev_drive_prefix().and_then(|dd| {
                    let want = dd.trim_end_matches(['\\', '/']);
                    fixed_vols
                        .iter()
                        .find(|v| {
                            v.drive
                                .trim_end_matches(['\\', '/'])
                                .eq_ignore_ascii_case(want)
                        })
                        .map(|v| v.size_gb)
                })
            } else {
                None
            };
            let r_yellow_gb = if policy.autogc.normalized_watermark_mode() == "pct" {
                if let Some(sz) = r_size_opt.filter(|&s| s > 0.0) {
                    sz * (policy.autogc.resolved_watermark_yellow_pct() / 100.0)
                } else {
                    policy.autogc.resolved_watermark_yellow_gb()
                }
            } else {
                policy.autogc.resolved_watermark_yellow_gb()
            };
            let r_yellow_lim = or_pos_f64(policy.autogc.auto_prune_dev_drive_below_gb, r_yellow_gb);
            let r_below_yellow =
                crate::shared::evaluate_dev_watermark(r_free, r_size_opt, &policy.autogc)
                    != "GREEN"
                    || r_free.is_some_and(|r| r < r_yellow_lim);
            let r_burn_projected = match (r_free, r_burn_gb_day) {
                (Some(r), Some(burn)) if burn >= 12.0 => {
                    let days_to_yellow = (r - r_yellow_lim).max(0.0) / burn;
                    days_to_yellow <= 0.5
                }
                _ => false,
            };
            let c_burn_projected = match (c_free, c_burn_gb_day) {
                (Some(cf), Some(burn)) if burn >= 8.0 => {
                    let c_healthy = policy.thresholds.resolved_m1_healthy_gb();
                    (cf - c_healthy).max(0.0) / burn <= 0.5
                }
                _ => false,
            };
            let r_trig = r_below_yellow || r_burn_projected;
            let c_trig =
                c_free_val < policy.thresholds.resolved_m1_healthy_gb() || c_burn_projected;
            let data_trig = data_watermark != "GREEN";
            let is_red_emergency =
                crate::shared::evaluate_dev_watermark(r_free, r_size_opt, &policy.autogc) == "RED"
                    || c_free_val < policy.thresholds.resolved_m1_full_gb()
                    || data_watermark == "RED";
            let cool_h = if r_trig || data_trig {
                policy.autogc.resolved_gov_dev_yellow_cooldown_hours()
            } else {
                policy.autogc.resolved_gov_system_low_cooldown_hours()
            };
            let cooled = hours_since(state.last_auto_gc_utc.as_deref()).is_none_or(|h| h >= cool_h);
            // Silent zero-impact envelope: defer non-emergency AutoGC while user builds are compiling unless critical RED.
            if (r_trig || c_trig || data_trig) && cooled && (!build_busy_now || is_red_emergency) {
                let proactive_dev_only =
                    r_burn_projected && !r_below_yellow && !c_trig && !data_trig;
                let data_only = data_trig && !r_trig && !c_trig;
                #[cfg(feature = "full-scanners")]
                {
                    let mut ag_opts = AutoGcOpts::new(opts.main_dir);
                    ag_opts.out_dir_override = Some(&out_dir);
                    ag_opts.auto_safe_tier1 = true;
                    ag_opts.auto_compact_cold = !proactive_dev_only;
                    ag_opts.interleaved = !r_below_yellow && !proactive_dev_only && !data_only;
                    if proactive_dev_only {
                        ag_opts.only_zones = vec![crate::scan_zones::ScanZone::DevDrive];
                    } else if data_only {
                        ag_opts.only_zones = vec![crate::scan_zones::ScanZone::CachesBlindspot];
                    }
                    let _ = run_auto_gc(&ag_opts);
                }
                #[cfg(not(feature = "full-scanners"))]
                {
                    if let Some(maint_exe) = std::env::current_exe()
                        .ok()
                        .and_then(|p| {
                            p.parent()
                                .map(|d| d.join(maint_core::config::catalog::BIN_MAINT_EXE))
                        })
                        .filter(|p| p.is_file())
                    {
                        let mut cmd = maint_win32::os_env::hidden_command(&maint_exe);
                        cmd.arg("--home")
                            .arg(opts.main_dir)
                            .arg("--out")
                            .arg(&out_dir)
                            .arg("--approve")
                            .arg("autogc")
                            .arg("--auto-safe-tier1")
                            .arg("--quiet");
                        if !proactive_dev_only {
                            cmd.arg("--auto-compact-cold");
                        }
                        if !r_below_yellow && !proactive_dev_only && !data_only {
                            cmd.arg("--interleaved");
                        }
                        if proactive_dev_only {
                            cmd.args(["--only-zones", maint_core::rules::ZONE_DEV_DRIVE]);
                        } else if data_only {
                            cmd.args(["--only-zones", maint_core::rules::ZONE_CACHES_BLINDSPOT]);
                        }
                        let _ = cmd
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                }
                state.last_auto_gc_utc = Some(now_iso.clone());
                auto_gc_triggered = true;
            }
        }

        state.last_checked_utc = Some(now_iso.clone());
        if !opts.dry_run {
            let mut s_json = serde_json::to_string(&state)?;
            s_json.push('\n');
            write_atomic_utf8(&state_path, &s_json)?;
        }

        let summary_msg = format!(
            "reason={} dryRun={} commit={}% used={}G standby={}G regime={} inf={} wsl={} wsTrim={}/{}M rescue={}",
            opts.reason,
            opts.dry_run,
            os_mem.commit_pct,
            os_mem.used_gb,
            delta.standby_gb,
            delta.cache_regime,
            inf_action,
            wsl_action,
            ws_trimmed_count,
            ws_trimmed_mb,
            mem_rescue_signaled
        );
        if !opts.dry_run {
            let _ = write_maint_event(MaintEvent {
                out_dir: Some(&out_dir),
                main_dir: opts.main_dir,
                component: "governor",
                event: "governor_tick",
                message: &summary_msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }

        let normal_iv = or_pos_u64(policy.daemon_schedule.governor_interval_sec, 300);
        let idle_iv = or_pos_u64(policy.daemon_schedule.governor_idle_interval_sec, 600);
        let pressure_iv = or_pos_u64(policy.daemon_schedule.governor_pressure_interval_sec, 120);
        let recommended_next_sec = if !pwr_idle.on_ac_power
            || pwr_idle.power_saver
            || (pwr_idle.foreground_fullscreen
                && os_mem.commit_pct < 75.0
                && spike_triggers.is_empty())
        {
            idle_iv
        } else if os_mem.commit_pct >= 75.0
            || !spike_triggers.is_empty()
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
        };

        Ok(GovernorTickReport {
            ts: now_iso,
            op_id,
            reason: opts.reason.to_owned(),
            dry_run: opts.dry_run,
            commit_pct: os_mem.commit_pct,
            used_gb: os_mem.used_gb,
            standby_gb: delta.standby_gb,
            copy_hit_delta_pct: delta.copy_read_hit_delta_pct,
            soft_hit_pct: delta.soft_fault_hit_pct,
            cache_regime: delta.cache_regime,
            inf_action,
            wsl_action,
            orphans_pruned,
            ws_trimmed_count,
            ws_trimmed_mb,
            eco_throttled_count,
            eco_restored_count,
            wsl_reclaimed_mb,
            mem_rescue_signaled,
            temp_hygiene_mb: temp_hyg_mb,
            leak_alerts,
            spike_triggers,
            trend_rows,
            memcache_rebuilt,
            log_distill_ran,
            auto_gc_triggered,
            recommended_next_sec,
            on_ac_power: pwr_idle.on_ac_power,
            user_idle_sec: pwr_idle.user_idle_sec,
            cpu_util_pct: delta.cpu_util_pct,
        })
    };
    if opts.dry_run {
        run_inner()
    } else {
        let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_RUNTIME_GOVERNOR);
        with_named_mutex(&mtx, 15_000, run_inner)
    }
}

/// Return `true` when OS uptime is within the configured boot spike capture window (`0..=boot_spike_window_min`).
#[must_use]
pub fn in_boot_spike_window(boot_spike_window_min: f64, uptime_min: f64) -> bool {
    boot_spike_window_min > 0.0 && uptime_min >= 0.0 && uptime_min <= boot_spike_window_min
}

#[cfg(test)]
mod tests {
    use super::in_boot_spike_window;

    #[test]
    fn boot_spike_window_respects_lower_upper_and_disabled_bounds() {
        assert!(in_boot_spike_window(15.0, 0.0));
        assert!(in_boot_spike_window(15.0, 14.99));
        assert!(in_boot_spike_window(15.0, 15.0));
        assert!(!in_boot_spike_window(15.0, 15.01));
        assert!(!in_boot_spike_window(0.0, 5.0));
        assert!(!in_boot_spike_window(15.0, -0.1));
    }
}
