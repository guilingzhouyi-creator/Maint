#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod companion_loop;
#[doc(hidden)]
pub mod deferred_gc_tick;
mod gov_gate;
#[doc(hidden)]
pub mod governor_tick;
#[doc(hidden)]
pub mod state;
#[doc(hidden)]
pub mod task_watch;
mod tz_proxy_geo;
#[doc(hidden)]
pub mod tz_proxy_tick;

use cli::{Args, run_windowless_maint_exec};
use governor_tick::{tick_background_workers, tick_probes_and_telemetry};
use maint_core::config::catalog::DEFAULT_USER_BOOT_GOV_DELAY_SEC;
use maint_core::discovery::resolve_maint_home;
use maint_core::now_iso_utc;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_remediate::governor::{GovernorOpts, run_runtime_governor};
use maint_win32::constants::{
    EVENT_USER_RELOAD_FALLBACK, EVENT_USER_STOP_FALLBACK, EVENT_USER_WAKE_FALLBACK,
    IPC_EVENT_USER_NET_CHANGE_PREFIX, IPC_EVENT_USER_POWER_WAKE_PREFIX,
};
use maint_win32::daemon_rt::create_named_event_or_exit;
use maint_win32::network_win::{
    IpInterfaceWatcher, append_user_log_for_home, invalidate_winhttp_sessions,
};
use maint_win32::sync::{DirChangeWatcher, NamedEvent, NamedMutex};
use maint_win32::sys_info::{
    enable_ctrl_c_handler, install_lifecycle_message_pump, mark_shutdown_flushed, request_stop,
    stop_requested, take_wake_requested,
};
use state::{DaemonBootstrapConfig, DaemonRuntimeState};
use std::sync::Arc;
use std::time::Instant;
use tz_proxy_tick::tick_proxy_and_tz;

pub(crate) fn trim_user_daemon_idle_memory(st: &mut DaemonRuntimeState) {
    let _ = maint_observe::shrink_idle_caches();
    let _ = maint_remediate::shrink_idle_caches();
    let _ = maint_core::pool::shrink_idle_caches();
    #[cfg(feature = "telemetry-digest")]
    let _ = st.push_bus.shrink_idle_caches();
    let _ = maint_win32::drop_idle_dfs_scratch();
    st.monitored_task_snaps.shrink_to(32);
    let _ = maint_win32::trim_current_process_idle_memory();
    st.last_mem_trim = Instant::now();
}

pub fn run_daemon() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let exe_p = std::env::current_exe().ok();
    let main_dir = resolve_maint_home(args.main_dir.as_deref(), exe_p.as_deref()).main_dir;
    if args.bg_exec {
        let code = run_windowless_maint_exec(exe_p.as_deref(), &main_dir, &args.bg_args);
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }

    let boot = DaemonBootstrapConfig::load(&args, &main_dir);

    let Ok(Some(_tz_mtx)) = NamedMutex::acquire_single_instance(&boot.tz_mutex_name) else {
        return;
    };
    let Ok(Some(_usr_mtx)) = NamedMutex::acquire_single_instance(&boot.user_mutex_name) else {
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = create_named_event_or_exit(&boot.stop_ev_name, EVENT_USER_STOP_FALLBACK, false);
    let wake_ev = create_named_event_or_exit(&boot.wake_ev_name, EVENT_USER_WAKE_FALLBACK, false);
    let reload_ev =
        create_named_event_or_exit(&boot.reload_ev_name, EVENT_USER_RELOAD_FALLBACK, false);
    let power_resumed_wake = create_named_event_or_exit(
        &format!("{}{}", IPC_EVENT_USER_POWER_WAKE_PREFIX, std::process::id()),
        EVENT_USER_WAKE_FALLBACK,
        false,
    );
    let net_change_wake = create_named_event_or_exit(
        &format!("{}{}", IPC_EVENT_USER_NET_CHANGE_PREFIX, std::process::id()),
        EVENT_USER_WAKE_FALLBACK,
        false,
    );
    let _ip_watcher = IpInterfaceWatcher::register(Arc::clone(&net_change_wake)).ok();
    install_lifecycle_message_pump(Arc::clone(&stop_ev), Some(Arc::clone(&power_resumed_wake)));

    if args.once {
        if !args.skip_resource_guard && maint_core::HomePaths::new(&main_dir).policy().is_file() {
            let _ = run_runtime_governor(&GovernorOpts {
                main_dir: &main_dir,
                out_dir_override: None,
                reason: "daemon_once",
                dry_run: args.dry_run,
                force_memory_file_cache_report: false,
                force_log_distill: false,
                skip_wsl: false,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
        }
        return;
    }

    maint_win32::init_win32_pal_ports();
    let mut st = DaemonRuntimeState::init(boot, &args, main_dir, exe_p);
    let mut main_cfg_watch =
        DirChangeWatcher::start(&maint_core::HomePaths::new(&st.main_dir).config_dir());
    let mut ext_cfg_watch =
        DirChangeWatcher::start(&maint_core::OutPaths::new(&st.out_dir).config_dir());
    st.has_dir_watch = main_cfg_watch.is_some();
    st.has_ext_dir_watch = ext_cfg_watch.is_some();
    maint_win32::os_env::enable_daemon_async_logging_with(&st.observability);
    let mut prev_session_lc_in_flight = false;
    while !stop_requested() {
        let now_wall = UtcTimestamp::now();
        let wall_jump_sec = (now_wall - st.last_loop_wall).num_seconds();
        st.last_loop_wall = now_wall;
        let wall_wake = wall_jump_sec
            >= st
                .policy
                .daemon_schedule
                .resolved_power_resume_wall_jump_sec();
        if wall_wake {
            maint_win32::sys_info::record_power_wake_now();
        }
        let power_resumed = take_wake_requested() || wall_wake;
        let mut state_changed = power_resumed;

        tick_background_workers(&mut st, power_resumed, &mut state_changed);
        st.check_hot_reload(&mut state_changed);
        if power_resumed {
            let w_iso = now_iso_utc();
            st.last_wake_utc = Some(w_iso.clone());
            append_user_log_for_home(
                &st.main_dir,
                Some(&st.out_dir),
                &st.tz_log,
                "INFO",
                &format!("power_resume reconciled jump_sec={wall_jump_sec} wake_ts={w_iso}"),
            );
            st.last_geo_wall = now_wall - TimeDelta::seconds(st.geo_poll_sec as i64 + 1);
            st.wall_next_gov_at =
                now_wall + TimeDelta::seconds(DEFAULT_USER_BOOT_GOV_DELAY_SEC as i64);
            st.next_gov_at =
                Instant::now() + std::time::Duration::from_secs(DEFAULT_USER_BOOT_GOV_DELAY_SEC);
        }
        let net_changed = std::mem::take(&mut st.net_change_requested);
        if net_changed {
            invalidate_winhttp_sessions();
            state_changed = true;
        }

        let port_alive = tick_proxy_and_tz(
            &mut st,
            now_wall,
            power_resumed,
            net_changed,
            &mut state_changed,
        );
        let cfg_gen = st.cfg_generation;
        let wait_ms = tick_probes_and_telemetry(
            &mut st,
            cfg_gen,
            power_resumed,
            port_alive,
            &mut state_changed,
        );
        let session_lc_now = st
            .session_lc_in_flight
            .load(std::sync::atomic::Ordering::Acquire);
        let session_lc_finished = prev_session_lc_in_flight && !session_lc_now;
        prev_session_lc_in_flight = session_lc_now;
        if !session_lc_now && !st.gov_in_flight.load(std::sync::atomic::Ordering::Acquire) {
            let idle_secs = st.last_mem_trim.elapsed().as_secs();
            let pressure = st.policy.resource_gc.is_some_and(|gc| {
                idle_secs >= gc.pressure_trim_secs && matches!(maint_core::platform_ports().host_telemetry.physical_memory(), maint_core::PortOutcome::Ok(sample) if gc.memory_low(&sample))
            });
            if pressure {
                let _ = maint_core::pool::shrink_idle_caches_aggressive();
            }
            if pressure || session_lc_finished || idle_secs >= 600 {
                trim_user_daemon_idle_memory(&mut st);
            }
        }
        let _keep_eco_qos = &st.eco_qos;
        let mut extra_handles = [0isize; 3];
        let mut extra_len = 0usize;
        if let Some(ref ev) = st.geo_done_ev {
            extra_handles[extra_len] = ev.raw_handle();
            extra_len += 1;
        }
        let main_watch_idx = main_cfg_watch.as_ref().map(|w| {
            let idx = 5 + extra_len;
            extra_handles[extra_len] = w.raw_handle();
            extra_len += 1;
            idx
        });
        let ext_watch_idx = ext_cfg_watch.as_ref().map(|w| {
            let idx = 5 + extra_len;
            extra_handles[extra_len] = w.raw_handle();
            extra_len += 1;
            idx
        });
        match NamedEvent::wait_any_with_extra(
            &[
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &power_resumed_wake,
                &net_change_wake,
            ],
            &extra_handles[..extra_len],
            wait_ms,
        ) {
            Some(0) => {
                request_stop();
                break;
            }
            Some(1) => st.external_wake_requested = true,
            Some(2) => st.reload_requested = true,
            Some(4) => st.net_change_requested = true,
            Some(idx) if main_watch_idx == Some(idx) => {
                if let Some(w) = main_cfg_watch.as_mut()
                    && !w.rearm()
                {
                    main_cfg_watch = None;
                    st.has_dir_watch = false;
                }
                st.reload_requested = true;
            }
            Some(idx) if ext_watch_idx == Some(idx) => {
                if let Some(w) = ext_cfg_watch.as_mut()
                    && !w.rearm()
                {
                    ext_cfg_watch = None;
                    st.has_ext_dir_watch = false;
                }
                st.reload_requested = true;
            }
            _ => {}
        }
    }

    st.shutdown();
    maint_win32::os_env::shutdown_daemon_async_logging();
    mark_shutdown_flushed();
}

pub fn should_nudge_supervisor_on_boot<FReach, FMutex>(
    proxy_proc: bool,
    started_elapsed_sec: u64,
    last_poke_elapsed_sec: u64,
    dry_run: bool,
    bridge_reachable: FReach,
    sup_mutex_alive: FMutex,
) -> bool
where
    FReach: FnOnce() -> bool,
    FMutex: FnOnce() -> bool,
{
    proxy_proc
        && started_elapsed_sec >= maint_core::config::catalog::DEFAULT_USER_DAEMON_BOOT_GRACE_SEC
        && last_poke_elapsed_sec >= maint_core::config::catalog::DEFAULT_USER_DAEMON_BOOT_GRACE_SEC
        && !dry_run
        && !bridge_reachable()
        && !sup_mutex_alive()
}

pub fn compute_boot_adaptive_interval_sec(
    boot_spike_win_sec: u64,
    up_sec_now: u64,
    boot_spike_iv: u64,
    recommended_sec: u64,
) -> u64 {
    maint_core::config::DaemonScheduleCfg::compute_boot_adaptive_interval_sec(
        boot_spike_win_sec,
        up_sec_now,
        boot_spike_iv,
        recommended_sec,
    )
}
