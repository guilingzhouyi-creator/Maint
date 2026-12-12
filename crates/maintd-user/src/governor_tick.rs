use super::cli::run_windowless_maint_exec;
use super::companion_loop::{tick_companions, CompanionTickCtx};
use super::compute_boot_adaptive_interval_sec;
use super::state::DaemonRuntimeState;
use super::task_watch::{tick_monitored_tasks, TaskWatchCtx};
use maint_analytics::governor::{run_runtime_governor, GovernorOpts};
use maint_core::config::catalog::DEFAULT_USER_SESSION_LC_DEBOUNCE_SEC;
use maint_core::logging::MaintEvent;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_win32::network_win::append_user_log_cfg;
use maint_win32::os_env::write_maint_event;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

pub(crate) fn tick_background_workers(
    st: &mut DaemonRuntimeState,
    power_resumed: bool,
    state_changed: &mut bool,
) {
    if st.gov_done_flag.swap(0, Ordering::AcqRel) != 0 {
        let (_, up_min_now, _) = maint_win32::sys_info::query_os_boot_and_uptime();
        let up_sec_now = (up_min_now * 60.0).max(0.0) as u64;
        let rec_sec = st.gov_rec_sec.load(Ordering::Acquire).max(30);
        st.active_gov_iv_sec = compute_boot_adaptive_interval_sec(
            st.boot_spike_win_sec,
            up_sec_now,
            st.boot_spike_iv,
            rec_sec,
        );
        let step = std::time::Duration::from_secs(st.active_gov_iv_sec);
        let after_tick = Instant::now();
        st.next_gov_at = if after_tick.saturating_duration_since(st.next_gov_at) >= step {
            after_tick + step
        } else {
            st.next_gov_at + step
        };
        st.wall_next_gov_at = UtcTimestamp::now() + TimeDelta::seconds(st.active_gov_iv_sec as i64);
        *state_changed = true;
    }

    let wake_triggered = std::mem::take(&mut st.external_wake_requested) && !power_resumed;
    let now_tick = Instant::now();
    let now_gov_wall = UtcTimestamp::now();
    if !st.skip_governor
        && !st.gov_in_flight.load(Ordering::Acquire)
        && (wake_triggered || now_tick >= st.next_gov_at || now_gov_wall >= st.wall_next_gov_at)
        && maint_core::HomePaths::new(&st.main_dir).policy().is_file()
    {
        let gov_reason = if wake_triggered {
            "wake"
        } else if power_resumed {
            "power_resume"
        } else {
            "scheduled"
        };
        st.gov_in_flight.store(true, Ordering::Release);
        let g_main_dir = st.main_dir.clone();
        let g_dry = st.dry_run;
        let g_fallback_iv = st.gov_interval_sec;
        let g_in_flight = Arc::clone(&st.gov_in_flight);
        let g_done = Arc::clone(&st.gov_done_flag);
        let g_rec = Arc::clone(&st.gov_rec_sec);
        let spawn_res = std::thread::Builder::new()
            .name("maint-gov-tick".to_owned())
            .spawn(move || {
                let rep_res = run_runtime_governor(&GovernorOpts {
                    main_dir: &g_main_dir,
                    out_dir_override: None,
                    reason: gov_reason,
                    dry_run: g_dry,
                    force_memcache_report: false,
                    force_log_distill: false,
                    skip_wsl: false,
                    wsl_only: false,
                    inference_only: false,
                    immediate_if_idle: false,
                });
                let rec = rep_res
                    .as_ref()
                    .map_or(g_fallback_iv, |r| r.recommended_next_sec.max(30));
                g_rec.store(rec, Ordering::Release);
                g_done.store(1, Ordering::Release);
                g_in_flight.store(false, Ordering::Release);
            });
        if spawn_res.is_err() {
            st.gov_in_flight.store(false, Ordering::Release);
        } else {
            // Advance next_gov_at tentatively while async worker executes.
            let step = std::time::Duration::from_secs(st.active_gov_iv_sec);
            st.next_gov_at = Instant::now() + step;
            st.wall_next_gov_at =
                UtcTimestamp::now() + TimeDelta::seconds(st.active_gov_iv_sec as i64);
        }
    }

    if !st.dry_run
        && !st.skip_governor
        && (st.policy.session_governance.auto_lifecycle.enabled
            || st.policy.session_governance.subagent_gc.enabled)
        && !st.session_lc_in_flight.load(Ordering::Acquire)
        && st
            .last_session_lc_check
            .is_none_or(|t| t.elapsed().as_secs() >= 60)
        && st
            .last_session_lc_spawn
            .is_none_or(|t| t.elapsed().as_secs() >= DEFAULT_USER_SESSION_LC_DEBOUNCE_SEC)
        && maint_core::HomePaths::new(&st.main_dir).policy().is_file()
    {
        st.last_session_lc_check = Some(Instant::now());
        let due_st = maint_analytics::session_lifecycle::evaluate_session_lifecycle_due(
            &st.out_dir,
            &st.policy,
        );
        if due_st.due {
            let busy = if st.policy.session_governance.auto_lifecycle.defer_when_busy {
                let pwr = maint_win32::memory_pdh::query_power_and_idle_status();
                let procs = maint_win32::memory_pdh::snapshot_processes_soa();
                !pwr.on_ac_power
                    || pwr.power_saver
                    || pwr.foreground_fullscreen
                    || maint_analytics::compute_guard::is_active_build_workload_soa(&procs)
            } else {
                false
            };
            if !busy {
                st.last_session_lc_spawn = Some(Instant::now());
                st.session_lc_in_flight.store(true, Ordering::Release);
                let lc_exe = st.exe_p.clone();
                let lc_main = st.main_dir.clone();
                let lc_flag = Arc::clone(&st.session_lc_in_flight);
                let spawn_lc = std::thread::Builder::new()
                    .name("maint-session-lc".to_owned())
                    .spawn(move || {
                        let args_vec = vec![
                            "--approve".to_owned(),
                            "distill".to_owned(),
                            "--lifecycle-auto".to_owned(),
                            "--quiet".to_owned(),
                        ];
                        let _ = run_windowless_maint_exec(lc_exe.as_deref(), &lc_main, &args_vec);
                        lc_flag.store(false, Ordering::Release);
                    });
                if spawn_lc.is_err() {
                    st.session_lc_in_flight.store(false, Ordering::Release);
                }
            }
        }
    }

    if Instant::now() >= st.next_task_watch_at {
        st.next_task_watch_at =
            Instant::now() + std::time::Duration::from_secs(st.task_watch_iv_sec);
        tick_monitored_tasks(
            &mut st.monitored_task_slots,
            &mut st.monitored_task_snaps,
            &TaskWatchCtx {
                main_dir: &st.main_dir,
                out_dir: &st.out_dir,
                tz_log: &st.tz_log,
                policy: &st.policy,
                network: &st.network,
                observability: &st.observability,
                extension_dag: st.extension_dag.as_ref(),
                companion_slots: &st.companion_slots,
                network_stacks: &st.network_stacks,
                op_id: &st.op_id,
                dry_run: st.dry_run,
            },
            state_changed,
        );
    }
    tick_companions(
        &mut st.companion_slots,
        &CompanionTickCtx {
            main_dir: &st.main_dir,
            out_dir: &st.out_dir,
            policy: &st.policy,
            network_stacks: &st.network_stacks,
            pre_resolved_envs: &st.pre_resolved_envs,
            extension_dag: st.extension_dag.as_ref(),
            monitored_task_snaps: &st.monitored_task_snaps,
            worker_pool: &st.companion_pool,
            upstream_port: st.upstream_port,
            op_id: &st.op_id,
            dry_run: st.dry_run,
        },
        state_changed,
        &mut st.pending_companion_down,
    );
}

pub(crate) fn tick_probes_and_telemetry(
    st: &mut DaemonRuntimeState,
    cfg_generation: u64,
    power_resumed: bool,
    port_alive: bool,
    state_changed: &mut bool,
) -> u32 {
    let probe_cfg = &st.network.profile.https_probe;
    let enabled_probe =
        (!st.dry_run && st.network.profile.enabled && probe_cfg.enabled).then_some(probe_cfg);
    let probe_timeout_ms = st.network.profile.resolved_probe_timeout_ms().max(8_000);
    let ua = st.network.profile.http_client.user_agent.as_str();
    *state_changed |= st.https_probe.tick_with_http_policy(
        enabled_probe,
        cfg_generation,
        power_resumed,
        probe_timeout_ms,
        ua,
        |transitions, target| {
            let rotate_bytes = st.observability.resolved_daemon_log_rotate_bytes();
            let keep_files = st.observability.resolved_daemon_log_keep_files();
            if let Some(sample) = target.log_sample() {
                append_user_log_cfg(&st.tz_log, "INFO", &sample, rotate_bytes, keep_files);
            }
            for transition in transitions.into_iter().flatten() {
                let event = transition.event();
                let level = transition.level();
                let data = serde_json::to_value(target).ok();
                let message = format!("event={event} target={}", target.id());
                append_user_log_cfg(
                    &st.tz_log,
                    level.as_str(),
                    &message,
                    rotate_bytes,
                    keep_files,
                );
                let _ = write_maint_event(MaintEvent {
                    out_dir: Some(&st.out_dir),
                    main_dir: &st.main_dir,
                    component: "maintd-user",
                    event,
                    message: &message,
                    level,
                    op_id: &st.op_id,
                    data: data.as_ref(),
                });
            }
        },
    );

    if *state_changed || st.last_snap.elapsed().as_secs() >= st.snap_interval_sec {
        #[cfg(feature = "telemetry-digest")]
        st.push_bus
            .maybe_refresh_digest_async(maint_core::CLOUD_EVENT_DIGEST_READY);
        st.emit_snapshot("online", st.last_proxy_state, false, None);
        st.last_snap = Instant::now();
    }

    if st.last_hb.elapsed().as_secs() >= st.hb_interval_sec {
        let bridge_ok = st.bridge_port > 0
            && maint_win32::network_win::tcp_connect_probe(
                maint_core::config::catalog::LOOPBACK_IPV4,
                st.bridge_port,
                st.network.profile.resolved_probe_timeout_ms(),
            )
            .0;
        append_user_log_cfg(
            &st.tz_log,
            "INFO",
            &format!(
                "event=heartbeat uptime_min={} proxy_active={} proxy_up={port_alive} bridge={bridge_ok} gov_iv_sec={} gen={cfg_generation} exit_ip='{}' tz={}",
                st.started_at.elapsed().as_secs() / 60,
                st.proxy_active,
                st.active_gov_iv_sec,
                st.last_exit_ip,
                maint_win32::tz_lookup::query_current_windows_tz()
            ),
            st.observability.resolved_daemon_log_rotate_bytes(),
            st.observability.resolved_daemon_log_keep_files(),
        );
        st.last_hb = Instant::now();
    }

    if *state_changed || st.down_count > 0 || !port_alive {
        st.steady_polls = 0;
    } else {
        st.steady_polls = st.steady_polls.saturating_add(1);
    }
    let mut wait_ms = if !st.proxy_active {
        st.stable_poll_ms
            .max(maint_core::config::catalog::DEFAULT_IDLE_POLL_FLOOR_MS as u32)
    } else if st.steady_polls >= st.stable_req {
        st.stable_poll_ms
    } else {
        st.poll_sleep_ms
    };
    if st.pending_tz_stabilizing {
        let confirm_ms = u32::try_from(
            st.network
                .profile
                .resolved_tz_confirm_interval_sec()
                .saturating_mul(1000),
        )
        .unwrap_or(u32::MAX);
        wait_ms = wait_ms.min(confirm_ms.max(1000));
    }
    if !st.skip_governor && !st.gov_in_flight.load(Ordering::Acquire) {
        let rem_ms = st
            .next_gov_at
            .saturating_duration_since(Instant::now())
            .as_millis();
        let clamped = u32::try_from(rem_ms).unwrap_or(u32::MAX).max(500);
        wait_ms = wait_ms.min(clamped);
    }
    let wait_ms = st.https_probe.clamp_wait(wait_ms);
    if st.pending_companion_down {
        wait_ms.min(2500)
    } else {
        wait_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governor_tick_and_probe_wait_clamping_respect_dry_run_and_idle_floor() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let mut st = crate::state::init_sandbox_state_for_test(sb.path());
        let mut changed = false;
        st.next_task_watch_at = Instant::now() + std::time::Duration::from_secs(600);
        tick_background_workers(&mut st, false, &mut changed);
        assert!(!changed);

        st.proxy_active = false;
        st.steady_polls = 2;
        let wait_ms = tick_probes_and_telemetry(&mut st, 1, false, false, &mut changed);
        assert!(
            wait_ms >= maint_core::config::catalog::DEFAULT_IDLE_POLL_FLOOR_MS as u32,
            "idle wait_ms={wait_ms} should honor idle floor"
        );
        assert_eq!(st.steady_polls, 0);

        let _ = tick_probes_and_telemetry(&mut st, 1, false, true, &mut changed);
        assert_eq!(st.steady_polls, 1);

        st.pending_companion_down = true;
        let fast_wait = tick_probes_and_telemetry(&mut st, 1, false, false, &mut changed);
        assert!(fast_wait <= 2500);
    }
}
