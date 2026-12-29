use super::eco_qos::summarize_procs_mem;
use super::gov_io::{
    authorize_gov_tick, ensure_gov_dirs, enter_gov_context, record_gov_mutation_receipt,
};
use super::runtime_guards::{
    GovRuntimeEnv, GovernorOpts, GovernorTickReport, WsTrimExecCtx, WslHostContext,
    govern_idle_eco_qos, govern_inference_daemon, govern_wsl_idle, load_state,
    prune_orphans_and_idle_daemons, reclaim_idle_working_sets, run_temp_micro_hygiene,
    update_pid_trackers,
};
use super::telemetry::{GovTrendCtx, persist_boot_trend_and_periodic_jobs};
use super::tick_helpers::{
    PdhWindowSample, StandbyRescueCtx, collect_spike_triggers, compute_recommended_next_sec,
    evaluate_standby_rescue, run_targeted_tick, sample_pdh_and_proc_window,
};
use super::volume_burn::{VolumeBurnInput, evaluate_volume_burn_and_autogc_trigger};
use crate::reclaim_ledger::write_reclaim_event;
use maint_core::UtcTimestamp;
use maint_core::config::{or_pos_f64, or_pos_u32};
use maint_core::error::Result;
use maint_core::logging::{
    LogLevel, MaintEvent, MaintEventMeta, new_op_id, write_maint_event, write_maint_event_meta,
};
use maint_core::math::round_n;
use maint_core::sync::{named_mutex_key, write_atomic_utf8};
use maint_core::with_named_lock;
use maint_observe::storage_reclaim::ReclaimLedgerEvent;
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use maint_win32::memory_pdh::query_visible_window_pids;
use std::path::PathBuf;
use std::time::Instant;

pub fn run_runtime_governor(opts: &GovernorOpts<'_>) -> Result<GovernorTickReport> {
    let tick_started = Instant::now();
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
    ensure_gov_dirs(&log_dir, &rep_dir)?;

    let run_inner = || -> Result<GovernorTickReport> {
        let op_id = new_op_id("gov");
        let state_path = outp.runtime_governor_state();
        let gov_ctx = enter_gov_context();
        if !opts.dry_run {
            authorize_gov_tick(&gov_ctx, &policy, &op_id)?;
        }
        let mut state = load_state(&state_path);

        if opts.wsl_only || opts.inference_only {
            return run_targeted_tick(opts, &policy, &state_path, op_id, &mut state);
        }

        let PdhWindowSample {
            os_mem,
            pwr_idle,
            boot_utc,
            up_min,
            up_hr,
            pf_used_mb,
            pf_peak_mb,
            post_wake,
            defer_autogc,
            procs_soa,
            delta,
            perf_rates,
        } = sample_pdh_and_proc_window(&policy)?;

        let now_iso = maint_core::now_iso_utc();
        let suppress_heavy = post_wake
            || defer_autogc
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
                component: "resource_guard",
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
                component: "resource_guard",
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
                component: "resource_guard",
                event: "wsl_drop_caches",
                message: &wsl_msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
        }

        let mut spike_triggers =
            collect_spike_triggers(&policy, &os_mem, &delta, &leak_alerts, post_wake);
        let mem_rescue_signaled = evaluate_standby_rescue(
            &StandbyRescueCtx {
                opts,
                policy: &policy,
                out_dir: &out_dir,
                op_id: &op_id,
                now_iso: &now_iso,
                post_wake,
                os_mem: &os_mem,
                delta: &delta,
            },
            &mut state,
            &mut spike_triggers,
        );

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
            maint_observe::json_extract::evaluate_watched_data_drives(&fixed_vols, &policy.autogc);
        let (comp_mb, msmp_priv_mb, static_cnt, by_priv_desc_idx, top3, top_fam3) =
            summarize_procs_mem(&procs_soa, &policy, up_min, opts.main_dir);
        let top_io3 = perf_rates.top_io3;

        let (trend_rows, memory_file_cache_rebuilt, log_distill_ran) =
            persist_boot_trend_and_periodic_jobs(
                &GovTrendCtx {
                    opts,
                    policy: &policy,
                    out_dir: &out_dir,
                    outp: &outp,
                    op_id: &op_id,
                    now_iso: &now_iso,
                    os_mem: &os_mem,
                    delta: &delta,
                    procs_soa: &procs_soa,
                    pwr_idle: &pwr_idle,
                    boot_utc,
                    up_min,
                    up_hr,
                    pf_used_mb,
                    pf_peak_mb,
                    comp_mb,
                    msmp_priv_mb,
                    static_cnt,
                    by_priv_desc_idx: &by_priv_desc_idx,
                    top3: &top3,
                    top_fam3: &top_fam3,
                    top_io3: &top_io3,
                    top_cpu3: &perf_rates.top_cpu3,
                    top_faults3: &perf_rates.top_faults3,
                    top_gui3: &perf_rates.top_gui3,
                    inf_action: &inf_action,
                    inf_vram_res_mb,
                    leak_cnt: leak_alerts.len(),
                    orphans_pruned,
                    temp_hyg_mb,
                    c_free,
                    r_free,
                    data_free_gb,
                    data_watermark,
                    spike_triggers: &spike_triggers,
                },
                &mut state,
            );

        let total_mem_recl_mb = round_n(mem_recl_mb + ws_trimmed_mb + wsl_reclaimed_mb, 1);
        let mutated_host = orphans_pruned > 0
            || ws_trimmed_count > 0
            || wsl_reclaimed_mb > 0.0
            || temp_hyg_mb >= 0.1
            || mem_rescue_signaled
            || vram_recl_mb > 0.0;
        if !opts.dry_run && mutated_host {
            record_gov_mutation_receipt(&gov_ctx, &policy, &out_dir, &op_id);
        }
        if !opts.dry_run
            && (total_mem_recl_mb > 0.0
                || vram_recl_mb > 0.0
                || orphans_pruned > 0
                || ws_trimmed_count > 0
                || temp_hyg_mb >= 0.1)
        {
            let _ = write_reclaim_event(
                &out_dir,
                opts.main_dir,
                ReclaimLedgerEvent {
                    schema: 2,
                    event_id: format!("resource_guard|{op_id}"),
                    ts: now_iso.clone(),
                    day: UtcTimestamp::now().to_ymd(),
                    source: "resource_guard".to_owned(),
                    mode: "AUTO".to_owned(),
                    op_id: op_id.clone(),
                    log_ref: maint_core::config::catalog::REL_MAINT_EVENTS_JSONL.to_owned(),
                    realm: if temp_hyg_mb >= 0.1 && total_mem_recl_mb == 0.0 {
                        "DISK".to_owned()
                    } else {
                        "MEM".to_owned()
                    },
                    disk_reclaimed_mib: temp_hyg_mb,
                    mem_reclaimed_mib: total_mem_recl_mb,
                    vram_reclaimed_mib: vram_recl_mb,
                    orphans_pruned: orphans_pruned as i64,
                    ..Default::default()
                },
            );
        }

        let auto_gc_triggered = evaluate_volume_burn_and_autogc_trigger(
            &VolumeBurnInput {
                opts,
                policy: &policy,
                out_dir: &out_dir,
                procs_soa: &procs_soa,
                fixed_vols: &fixed_vols,
                c_free,
                r_free,
                data_watermark,
                defer_autogc,
                now_iso: &now_iso,
            },
            &mut state,
        );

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
            let outcome = if spike_triggers.is_empty() && !mem_rescue_signaled {
                "ok"
            } else {
                "mitigated"
            };
            let _ = write_maint_event_meta(
                MaintEvent {
                    out_dir: Some(&out_dir),
                    main_dir: opts.main_dir,
                    component: "resource_guard",
                    event: "resource_guard_tick",
                    message: &summary_msg,
                    level: LogLevel::Info,
                    op_id: &op_id,
                    data: None,
                },
                MaintEventMeta {
                    domain: Some("MEM"),
                    outcome: Some(outcome),
                    duration_ms: Some(tick_started.elapsed().as_millis() as u64),
                    ..Default::default()
                },
            );
        }

        let recommended_next_sec = compute_recommended_next_sec(
            &policy,
            &pwr_idle,
            &os_mem,
            &delta,
            &spike_triggers,
            &inf_action,
        );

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
            memory_file_cache_rebuilt,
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
        with_named_lock(&mtx, 15_000, run_inner)
    }
}

/// Return `true` when OS uptime is within the configured boot spike capture window (`0..=boot_spike_window_min`).
#[must_use]
pub fn in_boot_spike_window(boot_spike_window_min: f64, uptime_min: f64) -> bool {
    boot_spike_window_min > 0.0 && uptime_min >= 0.0 && uptime_min <= boot_spike_window_min
}
