#![windows_subsystem = "windows"]

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cli;
mod rescue;
mod state;

#[cfg(feature = "testing")]
use cli::SelfTestResult;
use cli::{resolve_main_dir, resolve_proxy_root, verify_admin_or_exit, Args};
use maint_core::config::{NetworkConfig, Policy};
use maint_core::config_plane::{global_config_plane_pool, DomainGenerationSet};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
#[cfg(test)]
use maint_core::sha256_hex_file;
#[cfg(test)]
use maint_core::sync::write_atomic_utf8;
use maint_win32::daemon_rt::{create_named_event_or_exit, read_prev_daemon_meta};
use maint_win32::doh::{apply_proxy_hardening_with, ensure_doh_tick_for_network, DohPaths};
#[cfg(feature = "testing")]
use maint_win32::network_win::query_service_state;
#[cfg(feature = "testing")]
use maint_win32::network_win::resolve_bridge_exe;
use maint_win32::network_win::{
    append_svc_log, append_svc_log_for_home, compute_bridge_profile_sha256_validated,
    detect_conflict_av_processes, ensure_packet_driver_running, forward_engine_errors_for_home,
    optimize_tcp_stack_once, resolve_bridge_profile, set_winhttp_session_pool_max_entries,
    spawn_bridge_with_spec, spawn_doh_guard_thread, stop_all_bridges, tcp_connect_probe,
    test_socks5_upstream, verify_bridge_integrity,
};
use maint_win32::os_env::{is_current_process_admin, write_maint_event};
use maint_win32::sync::{DirChangeWatcher, NamedEvent, NamedMutex};
use maint_win32::sys_info::{
    enable_ctrl_c_handler, install_lifecycle_message_pump, mark_shutdown_flushed,
    query_os_boot_and_uptime, request_stop, stop_requested, take_wake_requested,
};
use maint_win32::usn_journal::UsnDirtyTracker;
use maint_win32::{find_matching_process_pids_ci, terminate_process_pid};
use rescue::{
    cleanup_wsl_portproxy_for_setup, maybe_handle_standby_rescue, maybe_handle_sys_tz_sync,
};
#[cfg(test)]
use state::wait_sys_events;
#[cfg(test)]
use state::SysWaitOutcome;
use state::{
    generic_upstream_fallbacks_cached, wait_sys_events_with_watchers, write_sys_state_snapshot,
    SysEventHandles, SysStateSnap,
};
use std::fs;
#[cfg(feature = "testing")]
use std::io::Write;
use std::process::Child;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
#[cfg(test)]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant};

fn wait_sys_cycle(
    handles: SysEventHandles<'_>,
    dir_watch: &mut Option<DirChangeWatcher>,
    refs_handles: &[isize],
    wait_ms: u32,
    out_flags: (&mut bool, &mut bool, &mut bool, &mut bool),
) -> bool {
    let wait_out = wait_sys_events_with_watchers(handles, dir_watch, refs_handles, wait_ms);
    if wait_out.stop {
        request_stop();
        return true;
    }
    *out_flags.0 = wait_out.reload;
    *out_flags.1 = wait_out.mem_rescue;
    *out_flags.2 = wait_out.tz_sync;
    *out_flags.3 = wait_out.usn_dirty;
    false
}

fn epoch_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn record_sys_failure(
    cb: &mut maint_core::CircuitBreaker,
    pol: &maint_core::CircuitBreakerPolicyCfg,
    bridge_port: u16,
) -> u32 {
    let now_sec = epoch_sec();
    let _ = cb.record_failure(pol, now_sec, now_sec ^ u64::from(bridge_port));
    cb.consecutive_failures
}

fn main() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let main_dir = resolve_main_dir(args.main_dir);
    let initial_snap = global_config_plane_pool().snapshot_for(&main_dir).ok();
    let (mut policy, mut network, observability, mut generations) =
        initial_snap.as_ref().map_or_else(
            || {
                (
                    Arc::new(Policy::default()),
                    Arc::new(NetworkConfig::default()),
                    Arc::new(maint_core::LoggingPolicy::default()),
                    DomainGenerationSet::default(),
                )
            },
            |s| {
                (
                    Arc::clone(&s.policy),
                    Arc::clone(&s.network),
                    Arc::clone(&s.observability),
                    s.generations,
                )
            },
        );
    let mut cfg_generation = generations.core;
    let mut hot_reload_lkg = false;
    let root = resolve_proxy_root(args.root_dir.clone(), &network);
    let proxy_paths = maint_core::ProxySetupPaths::new(&root);
    let mut setup_dir = if args.root_dir.is_some() {
        proxy_paths.setup_dir()
    } else {
        network.resolved_proxy_setup_dir_in(&main_dir)
    };
    let archive_dir = setup_dir.join(maint_core::config::catalog::DIR_ARCHIVE);
    let net_cfg_path = maint_core::HomePaths::new(&main_dir).network();
    let svc_log = proxy_paths.service_log();

    if args.bg_doh_nudge {
        let wake_name = network.profile.resolved_sys_wake_event();
        let signaled = NamedEvent::signal_existing(wake_name);
        if !signaled && is_current_process_admin() && network.profile.enabled {
            let paths =
                DohPaths::with_files(&setup_dir, &archive_dir, &net_cfg_path, &net_cfg_path);
            let _ = ensure_doh_tick_for_network(&paths, &network, true, true);
        }
        return;
    }

    #[cfg(feature = "testing")]
    let allow_run = verify_admin_or_exit(args.self_test);
    #[cfg(not(feature = "testing"))]
    let allow_run = verify_admin_or_exit();
    if !allow_run {
        append_svc_log(
            &svc_log,
            "ERROR",
            "maintd-sys started without Administrator token; exit=2",
        );
        std::process::exit(2);
    }

    #[cfg(feature = "testing")]
    if args.self_test {
        let sup_pol = &network.profile.supervisor_policy;
        let ports_ok = network.is_ports_configured();
        let exe_ok = resolve_bridge_exe(&root, &setup_dir, sup_pol).is_some();
        let prof_ok = resolve_bridge_profile(&root, &setup_dir, sup_pol).is_some();
        let drv = sup_pol.packet_driver_service.trim();
        let wd = if drv.is_empty() {
            "NotConfigured".to_owned()
        } else {
            format!("{:?}", query_service_state(drv))
        };
        let res = SelfTestResult {
            ok: ports_ok && exe_ok && prof_ok,
            is_admin: is_current_process_admin(),
            root_dir: root.display().to_string(),
            ports_valid: ports_ok,
            bridge_exe_present: exe_ok,
            bridge_profile_present: prof_ok,
            windivert_state: wd,
            supervisor_mutex_held: NamedMutex::is_existing(
                network.profile.resolved_supervisor_mutex(),
            ),
        };
        if let Ok(js) = serde_json::to_string(&res) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let sup_mutex_name = network.profile.resolved_supervisor_mutex();
    let wake_ev_name = network.profile.resolved_sys_wake_event();
    let stop_ev_name = network.profile.resolved_sys_stop_event();

    let Ok(Some(_sup_mtx)) = NamedMutex::acquire_single_instance(sup_mutex_name) else {
        append_svc_log(
            &svc_log,
            "INFO",
            "Supervisor mutex already held; exiting cleanly.",
        );
        return;
    };

    maint_win32::init_win32_pal_ports();
    enable_ctrl_c_handler();
    let _mem_prio = maint_win32::ProcessMemoryPriorityGuard::enter(true);
    let stop_ev = create_named_event_or_exit(
        stop_ev_name,
        maint_core::config::catalog::EVENT_SYS_STOP_FALLBACK,
        false,
    );
    let doh_wake_ev = create_named_event_or_exit(
        wake_ev_name,
        maint_core::config::catalog::EVENT_SYS_DOH_FALLBACK,
        false,
    );
    let power_wake_name = format!(
        "{}{}",
        maint_core::config::catalog::IPC_EVENT_SYS_POWER_WAKE_PREFIX,
        std::process::id()
    );
    let wake_ev = create_named_event_or_exit(
        &power_wake_name,
        maint_core::config::catalog::EVENT_SYS_DOH_FALLBACK,
        false,
    );
    let reload_ev_name = policy.hot_reload.resolved_sys_reload_event().to_owned();
    let reload_ev = create_named_event_or_exit(
        &reload_ev_name,
        maint_core::config::catalog::EVENT_SYS_RELOAD_FALLBACK,
        true,
    );
    let mem_rescue_ev_name = policy
        .runtime_monitoring
        .resolved_sys_mem_rescue_event()
        .to_owned();
    let mem_rescue_ev = create_named_event_or_exit(
        &mem_rescue_ev_name,
        maint_core::config::catalog::EVENT_SYS_MEM_RESCUE_FALLBACK,
        true,
    );
    let tz_sync_ev_name = network.profile.resolved_sys_tz_sync_event().to_owned();
    let tz_sync_ev = create_named_event_or_exit(
        &tz_sync_ev_name,
        maint_core::config::catalog::EVENT_SYS_TZ_SYNC_FALLBACK,
        true,
    );
    let doh_wait_ms_cfg = Arc::new(AtomicU32::new(
        policy.daemon_schedule.resolved_doh_guard_wait_ms(),
    ));
    let default_bridge_fallback = maint_core::config::catalog::default_bridge_process_names();
    let default_bridge_fallback = default_bridge_fallback.as_slice();

    if args.once {
        if network.profile.enabled {
            let paths =
                DohPaths::with_files(&setup_dir, &archive_dir, &net_cfg_path, &net_cfg_path);
            let _ = ensure_doh_tick_for_network(&paths, &network, true, true);
        }
        return;
    }

    install_lifecycle_message_pump(Arc::clone(&stop_ev), Some(Arc::clone(&wake_ev)));
    maint_win32::os_env::enable_daemon_async_logging_with(&observability);

    if network.profile.enabled {
        let _ = apply_proxy_hardening_with(&network.profile);
        optimize_tcp_stack_once(&network.profile.supervisor_policy, &svc_log);
    } else {
        cleanup_wsl_portproxy_for_setup(&network, &network.profile.supervisor_policy, &svc_log);
    }
    let doh_thread = if !args.skip_doh {
        Some(spawn_doh_guard_thread(
            main_dir.clone(),
            setup_dir.clone(),
            archive_dir,
            Arc::clone(&doh_wake_ev),
            Arc::clone(&doh_wait_ms_cfg),
        ))
    } else {
        None
    };

    let op_id = new_op_id("sysd");
    let _ = write_maint_event(MaintEvent {
        out_dir: None,
        main_dir: &main_dir,
        component: "maintd-sys",
        event: "daemon_start",
        message: "Elevated ProxyBridge + DoH Guard supervisor online",
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });
    append_svc_log_for_home(
        &main_dir,
        None,
        &svc_log,
        "INFO",
        "maintd-sys supervisor online",
    );

    let (mut upstream_port, mut bridge_port) = if network.is_ports_configured() {
        network
            .ports
            .resolve_proxy_ports(&network.profile.upstream_role, &network.profile.bridge_role)
    } else {
        (0, 0)
    };
    let mut bridge_enabled = network.profile.enabled && upstream_port > 0 && bridge_port > 0;
    if !bridge_enabled {
        append_svc_log(
            &svc_log,
            "INFO",
            "ProxyBridge supervision disabled (network profile disabled or ports missing)",
        );
    }

    fn build_bridge_cb_policy(sched: &[u64], cb_after: u32) -> maint_core::CircuitBreakerPolicyCfg {
        let base = sched.first().copied().unwrap_or(5);
        let max_s = sched.last().copied().unwrap_or(60).max(base);
        maint_core::CircuitBreakerPolicyCfg {
            enabled: true,
            failure_threshold: cb_after.max(1),
            cooldown_base_sec: base,
            cooldown_max_sec: max_s,
            backoff_factor: 2,
            half_open_success_threshold: 1,
            success_reset_sec: 120,
            jitter_pct: 10,
        }
    }
    let mut backoff_sched: Vec<u64> = policy.daemon_schedule.resolved_backoff_schedule();
    let mut stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
    let mut cb_after = policy.daemon_schedule.resolved_circuit_break_after();
    let mut bridge_cb_policy = build_bridge_cb_policy(&backoff_sched, cb_after);
    let mut bridge_cb = maint_core::CircuitBreaker::default();
    let mut hb_sec = policy.daemon_schedule.resolved_sys_heartbeat_sec();
    let mut base_poll_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
    let mut stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
    let mut snap_interval_sec = policy
        .daemon_schedule
        .resolved_state_snapshot_interval_sec();
    set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

    let bridge_log = proxy_paths.bridge_log();
    let bridge_err = proxy_paths.bridge_error_log();
    let mut err_offset = fs::metadata(&bridge_err).map(|m| m.len()).unwrap_or(0);
    let mut child: Option<Child> = None;
    let mut rapid_fails = 0u32;
    let mut fault_notified = false;
    let mut port_down_streak = 0u32;
    let mut stable_hits = 0u32;
    let mut bridge_retry_not_before: Option<Instant> = None;
    let mut last_port_ready: Option<bool> = None;
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut last_cfg_poll = Instant::now();
    let mut reload_requested = false;
    let mut mem_rescue_requested = false;
    let mut tz_sync_requested = false;
    let out_dir = resolve_out_dir_from_home(&main_dir, None);
    let mut last_mem_rescue_at: Option<Instant> = None;
    let mut last_mem_rescue_utc: Option<String> = None;
    let mut mem_rescue_count = 0u32;
    let mut last_reload_err: Option<String> = None;
    let mut last_profile_sha256: Option<String> = None;
    let started_at = Instant::now();
    let state_path = out_dir.join(maint_core::config::catalog::REL_DAEMON_SYS_STATE);
    let (boot_dt, _, _) = query_os_boot_and_uptime();
    let boot_time_utc = boot_dt.to_iso_z();
    let prev_sys = read_prev_daemon_meta(&state_path);
    let last_clean_shutdown_utc = prev_sys.last_clean_shutdown_utc;
    if prev_sys.clean_shutdown == Some(false) {
        append_svc_log(
            &svc_log,
            "WARN",
            &format!(
                "daemon_unclean_restart prevBoot={} prevTs={} curBoot={boot_time_utc}",
                prev_sys.boot_time_utc, prev_sys.ts
            ),
        );
    }
    let mut last_wake_utc: Option<String> = None;
    let mut usn_tracker = UsnDirtyTracker::new();
    usn_tracker.set_noise_substrings(policy.scan_zones.resolved_usn_noise_substrings());
    let mut dir_watch =
        DirChangeWatcher::start(&maint_core::HomePaths::new(&main_dir).config_dir());
    let mut usn_wake_requested = false;
    let mut ports_generation: u64 = generations.network.max(1);
    let mut aux_sig = maint_core::aux_configs_sig(&main_dir);
    let mut aux_generation: u64 = generations
        .observability
        .saturating_add(generations.catalog_overrides)
        .max(1);
    let mut last_aux_poll = Instant::now();
    let mut last_usn_micro = Instant::now();
    const USN_MICRO_POLL_SEC: u64 = maint_core::config::catalog::DEFAULT_SYS_USN_MICRO_POLL_SEC;
    let init_telem = usn_tracker.collect(&policy.resolved_system_drive());

    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: 0,
            status: if bridge_enabled {
                "online"
            } else {
                "idle_disabled"
            },
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: None,
            rapid_fails: 0,
            fault_notified: false,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
            last_wake_utc: None,
            last_mem_rescue_utc: None,
            mem_rescue_count: 0,
            config_generation: cfg_generation,
            ports_generation,
            aux_generation,
            hot_reload_lkg,
            last_reload_error: None,
            circuit_state: bridge_cb.state,
            observed_profile_sha256: last_profile_sha256.as_deref(),
            telemetry: &init_telem,
        },
    );

    while !stop_requested() {
        let mut state_changed = false;
        let explicit_reload = std::mem::take(&mut reload_requested);
        let reload_iv = policy.hot_reload.resolved_check_interval_sec();
        if explicit_reload
            || (policy.hot_reload.enabled && last_cfg_poll.elapsed().as_secs() >= reload_iv)
        {
            last_cfg_poll = Instant::now();
            let snap_res = if explicit_reload {
                global_config_plane_pool().force_reload(&main_dir)
            } else {
                global_config_plane_pool().snapshot_for(&main_dir)
            };
            let cur_aux_sig = if explicit_reload || last_aux_poll.elapsed().as_secs() >= 30 {
                last_aux_poll = Instant::now();
                maint_core::aux_configs_sig(&main_dir)
            } else {
                aux_sig
            };
            if let Ok(snap) = snap_res {
                hot_reload_lkg = snap.loaded_from_lkg;
                if let Some(ref err_s) = snap.last_error {
                    if last_reload_err.as_deref() != Some(err_s.as_str()) {
                        append_svc_log_for_home(
                            &main_dir,
                            Some(&out_dir),
                            &svc_log,
                            "WARN",
                            &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generations.core),
                        );
                        last_reload_err = Some(err_s.clone());
                    }
                    if explicit_reload {
                        state_changed = true;
                    }
                } else {
                    last_reload_err = None;
                }
                if snap.generations != generations || cur_aux_sig != aux_sig || explicit_reload {
                    let prev_up = upstream_port;
                    let prev_br = bridge_port;
                    let prev_en = bridge_enabled;
                    let prev_net_gen = generations.network;
                    let prev_obs_gen = generations.observability;
                    let prev_cat_gen = generations.catalog_overrides;
                    policy = snap.policy;
                    network = snap.network;
                    generations = snap.generations;
                    cfg_generation = generations.core;
                    if args.root_dir.is_none() {
                        let next_setup_dir = network.resolved_proxy_setup_dir_in(&main_dir);
                        if next_setup_dir != setup_dir {
                            setup_dir = next_setup_dir;
                        }
                    }
                    usn_tracker
                        .set_noise_substrings(policy.scan_zones.resolved_usn_noise_substrings());
                    if cur_aux_sig != aux_sig
                        || generations.observability != prev_obs_gen
                        || generations.catalog_overrides != prev_cat_gen
                        || explicit_reload
                    {
                        maint_core::invalidate_aux_config_caches(&main_dir);
                        aux_sig = cur_aux_sig;
                        aux_generation = generations
                            .observability
                            .saturating_add(generations.catalog_overrides)
                            .max(aux_generation.saturating_add(1));
                    }
                    if generations.network != prev_net_gen || explicit_reload {
                        ports_generation = generations.network.max(ports_generation);
                    }
                    (upstream_port, bridge_port) = if network.is_ports_configured() {
                        network.ports.resolve_proxy_ports(
                            &network.profile.upstream_role,
                            &network.profile.bridge_role,
                        )
                    } else {
                        (0, 0)
                    };
                    bridge_enabled =
                        network.profile.enabled && upstream_port > 0 && bridge_port > 0;
                    backoff_sched = policy.daemon_schedule.resolved_backoff_schedule();
                    stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
                    cb_after = policy.daemon_schedule.resolved_circuit_break_after();
                    bridge_cb_policy = build_bridge_cb_policy(&backoff_sched, cb_after);
                    hb_sec = policy.daemon_schedule.resolved_sys_heartbeat_sec();
                    base_poll_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
                    stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
                    snap_interval_sec = policy
                        .daemon_schedule
                        .resolved_state_snapshot_interval_sec();
                    doh_wait_ms_cfg.store(
                        policy.daemon_schedule.resolved_doh_guard_wait_ms(),
                        Ordering::Relaxed,
                    );
                    set_winhttp_session_pool_max_entries(
                        policy.runtime_pools.http_session_pool_max_entries,
                    );
                    maint_core::global_io_buffer_pool()
                        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);
                    if prev_up != upstream_port
                        || prev_br != bridge_port
                        || (prev_en && !bridge_enabled)
                    {
                        let cur_pids = find_matching_process_pids_ci(
                            &network.profile.bridge_process_names,
                            default_bridge_fallback,
                        );
                        stop_all_bridges(&mut child, &cur_pids);
                        last_profile_sha256 = None;
                        bridge_retry_not_before = None;
                        if prev_en && !bridge_enabled {
                            cleanup_wsl_portproxy_for_setup(
                                &network,
                                &network.profile.supervisor_policy,
                                &svc_log,
                            );
                        }
                        last_port_ready = None;
                        port_down_streak = 0;
                        stable_hits = 0;
                    } else if bridge_enabled {
                        if let Some(next_sha) = resolve_bridge_profile(
                            &root,
                            &setup_dir,
                            &network.profile.supervisor_policy,
                        )
                        .and_then(|p| compute_bridge_profile_sha256_validated(&p))
                        {
                            if let Some(ref prev_sha) = last_profile_sha256 {
                                if prev_sha != &next_sha {
                                    let cur_pids = find_matching_process_pids_ci(
                                        &network.profile.bridge_process_names,
                                        default_bridge_fallback,
                                    );
                                    if !cur_pids.is_empty() || child.is_some() {
                                        stop_all_bridges(&mut child, &cur_pids);
                                        bridge_retry_not_before = None;
                                        last_port_ready = None;
                                        port_down_streak = 0;
                                        stable_hits = 0;
                                        append_svc_log(
                                            &svc_log,
                                            "INFO",
                                            "[PROFILE_RELOAD] ProxyBridge profile sha256 changed; restarting bridge",
                                        );
                                    }
                                    last_profile_sha256 = None;
                                }
                            }
                        }
                    }
                    state_changed = true;
                    let _ = doh_wake_ev.signal();
                    usn_tracker.record_event(
                        maint_win32::KernelEventKind::ConfigHotReload,
                        cfg_generation.min(u32::MAX as u64) as u32,
                    );
                    append_svc_log(
                        &svc_log,
                        "INFO",
                        &format!(
                            "[HOT_RELOAD] gen={cfg_generation} enabled={bridge_enabled} upstream={upstream_port} bridge={bridge_port}"
                        ),
                    );
                }
            }
        }
        if take_wake_requested() {
            let w_iso = now_iso_utc();
            last_wake_utc = Some(w_iso.clone());
            append_svc_log(&svc_log, "INFO", &format!("power_resume wake_ts={w_iso}"));
        }
        if std::mem::take(&mut mem_rescue_requested)
            && maybe_handle_standby_rescue(
                &policy,
                &main_dir,
                &svc_log,
                &mut last_mem_rescue_at,
                &mut last_mem_rescue_utc,
                &mut mem_rescue_count,
            )
        {
            state_changed = true;
        }
        if std::mem::take(&mut tz_sync_requested)
            && maybe_handle_sys_tz_sync(&main_dir, &out_dir, &svc_log)
        {
            state_changed = true;
        }
        if !bridge_enabled {
            let idle_usn_sec = snap_interval_sec.max(USN_MICRO_POLL_SEC);
            let need_micro_usn = std::mem::take(&mut usn_wake_requested)
                || last_usn_micro.elapsed().as_secs() >= idle_usn_sec;
            if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || need_micro_usn
            {
                let (telem, dirty_hit) =
                    usn_tracker.collect_with_delta(&policy.resolved_system_drive());
                last_usn_micro = Instant::now();
                if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || dirty_hit
                {
                    write_sys_state_snapshot(
                        &state_path,
                        &SysStateSnap {
                            uptime_sec: started_at.elapsed().as_secs(),
                            status: "idle_disabled",
                            bridge_enabled: false,
                            bridge_port,
                            upstream_port,
                            port_ready: None,
                            rapid_fails: 0,
                            fault_notified: false,
                            boot_time_utc: &boot_time_utc,
                            clean_shutdown: false,
                            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                            last_wake_utc: last_wake_utc.as_deref(),
                            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                            mem_rescue_count,
                            config_generation: cfg_generation,
                            ports_generation,
                            aux_generation,
                            hot_reload_lkg,
                            last_reload_error: last_reload_err.as_deref(),
                            circuit_state: maint_core::CircuitStateKind::Closed,
                            observed_profile_sha256: None,
                            telemetry: &telem,
                        },
                    );
                    last_snap = Instant::now();
                }
            }
            if last_hb.elapsed().as_secs() >= hb_sec {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} proxy_supervision=SKIPPED",
                        started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            let idle_wait_ms =
                stable_poll_ms.min(idle_usn_sec.saturating_mul(1000).min(u32::MAX as u64) as u32);
            let refs_handles = usn_tracker.refs_wait_handles();
            if wait_sys_cycle(
                SysEventHandles {
                    stop_ev: &stop_ev,
                    wake_ev: &wake_ev,
                    reload_ev: &reload_ev,
                    mem_rescue_ev: &mem_rescue_ev,
                    tz_sync_ev: &tz_sync_ev,
                },
                &mut dir_watch,
                &refs_handles,
                idle_wait_ms,
                (
                    &mut reload_requested,
                    &mut mem_rescue_requested,
                    &mut tz_sync_requested,
                    &mut usn_wake_requested,
                ),
            ) {
                break;
            }
            continue;
        }
        let generic_upstream_fallbacks = generic_upstream_fallbacks_cached();
        let (upstream_gui_running, bridge_pids) =
            maint_win32::memory_pdh::match_process_names_dual_ci(
                &network.profile.upstream_process_names,
                generic_upstream_fallbacks,
                &network.profile.bridge_process_names,
                default_bridge_fallback,
            );

        if !upstream_gui_running {
            if !bridge_pids.is_empty() || child.is_some() {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    "Upstream proxy GUI exited; waiting grace before stopping bridge",
                );
                let _ = stop_ev.wait(policy.daemon_schedule.resolved_clash_exit_grace_ms());
                let (still_up, cur_pids) = maint_win32::memory_pdh::match_process_names_dual_ci(
                    &network.profile.upstream_process_names,
                    generic_upstream_fallbacks,
                    &network.profile.bridge_process_names,
                    default_bridge_fallback,
                );
                if !still_up {
                    stop_all_bridges(&mut child, &cur_pids);
                    last_profile_sha256 = None;
                    last_port_ready = Some(false);
                    port_down_streak = 0;
                    stable_hits = 0;
                    state_changed = true;
                    append_svc_log(
                        &svc_log,
                        "INFO",
                        "ProxyBridge stopped after upstream proxy exit",
                    );
                }
            }
            if state_changed
                || std::mem::take(&mut usn_wake_requested)
                || last_snap.elapsed().as_secs() >= snap_interval_sec
            {
                let telem = usn_tracker.collect(&policy.resolved_system_drive());
                write_sys_state_snapshot(
                    &state_path,
                    &SysStateSnap {
                        uptime_sec: started_at.elapsed().as_secs(),
                        status: "online",
                        bridge_enabled,
                        bridge_port,
                        upstream_port,
                        port_ready: last_port_ready,
                        rapid_fails,
                        fault_notified,
                        boot_time_utc: &boot_time_utc,
                        clean_shutdown: false,
                        last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                        last_wake_utc: last_wake_utc.as_deref(),
                        last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                        mem_rescue_count,
                        config_generation: cfg_generation,
                        ports_generation,
                        aux_generation,
                        hot_reload_lkg,
                        last_reload_error: last_reload_err.as_deref(),
                        circuit_state: bridge_cb.state,
                        observed_profile_sha256: last_profile_sha256.as_deref(),
                        telemetry: &telem,
                    },
                );
                last_snap = Instant::now();
            }
            if last_hb.elapsed().as_secs() >= hb_sec {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} bridge_port={bridge_port} upstream_gui_running=false",
                        started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            let refs_handles = usn_tracker.refs_wait_handles();
            if wait_sys_cycle(
                SysEventHandles {
                    stop_ev: &stop_ev,
                    wake_ev: &wake_ev,
                    reload_ev: &reload_ev,
                    mem_rescue_ev: &mem_rescue_ev,
                    tz_sync_ev: &tz_sync_ev,
                },
                &mut dir_watch,
                &refs_handles,
                stable_poll_ms.max(maint_core::config::catalog::DEFAULT_IDLE_POLL_FLOOR_MS as u32),
                (
                    &mut reload_requested,
                    &mut mem_rescue_requested,
                    &mut tz_sync_requested,
                    &mut usn_wake_requested,
                ),
            ) {
                break;
            }
            continue;
        }

        if let Some(ref mut ch) = child {
            match ch.try_wait() {
                Ok(Some(st)) => {
                    let c_disp = st
                        .code()
                        .map_or_else(|| "none".to_owned(), |c| c.to_string());
                    let bridge_label = network.profile.supervisor_policy.resolved_bridge_label();
                    append_svc_log(
                        &svc_log,
                        "WARN",
                        &format!("{bridge_label} exited code={c_disp}"),
                    );
                    child = None;
                    rapid_fails =
                        record_sys_failure(&mut bridge_cb, &bridge_cb_policy, bridge_port);
                }
                Ok(None) => {}
                Err(_) => {
                    child = None;
                }
            }
        }

        forward_engine_errors_for_home(
            Some(&main_dir),
            Some(&out_dir),
            &bridge_err,
            &mut err_offset,
            &svc_log,
            policy.daemon_schedule.resolved_engine_error_chunk_bytes(),
        );
        let probe_timeout = network.profile.resolved_probe_timeout_ms();
        let (port_ready, probe_ms) = maint_win32::network_win::tcp_connect_probe(
            maint_core::config::catalog::LOOPBACK_IPV4,
            bridge_port,
            probe_timeout,
        );
        if last_port_ready != Some(port_ready) {
            append_svc_log(
                &svc_log,
                if port_ready { "INFO" } else { "WARN" },
                &format!(
                    "[STATE] port={bridge_port} ready={port_ready} probe_ms={probe_ms} inst={} pids={bridge_pids:?}",
                    bridge_pids.len()
                ),
            );
            last_port_ready = Some(port_ready);
            state_changed = true;
        }

        let mut next_wait_ms = base_poll_ms;
        if port_ready {
            if last_profile_sha256.is_none() {
                last_profile_sha256 =
                    resolve_bridge_profile(&root, &setup_dir, &network.profile.supervisor_policy)
                        .and_then(|p| compute_bridge_profile_sha256_validated(&p));
            }
            port_down_streak = 0;
            bridge_retry_not_before = None;
            stable_hits = stable_hits.saturating_add(1);
            if stable_hits >= stable_req && (rapid_fails > 0 || fault_notified) {
                let bridge_label = network.profile.supervisor_policy.resolved_bridge_label();
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!("{bridge_label} stabilized after {stable_hits} polls; reset backoff"),
                );
                let now_sec = epoch_sec();
                let _ = bridge_cb.record_success(&bridge_cb_policy, now_sec);
                bridge_cb.reset();
                rapid_fails = 0;
                fault_notified = false;
            }
            if stable_hits >= stable_req && rapid_fails == 0 && !state_changed {
                next_wait_ms = stable_poll_ms;
            }
            if bridge_pids.len() > 1 {
                let keep_pid = child
                    .as_ref()
                    .map(Child::id)
                    .unwrap_or_else(|| *bridge_pids.last().unwrap_or(&0));
                for &pid in &bridge_pids {
                    if pid != keep_pid {
                        let _ = terminate_process_pid(pid);
                    }
                }
                let bridge_label = network.profile.supervisor_policy.resolved_bridge_label();
                append_svc_log(
                    &svc_log,
                    "WARN",
                    &format!("Terminated extra {bridge_label} instances; kept pid={keep_pid}"),
                );
            }
        } else {
            stable_hits = 0;
            port_down_streak = port_down_streak.saturating_add(1);
            if bridge_pids.is_empty()
                || port_down_streak >= policy.daemon_schedule.resolved_port_down_grace_polls()
            {
                if !bridge_pids.is_empty() {
                    rapid_fails =
                        record_sys_failure(&mut bridge_cb, &bridge_cb_policy, bridge_port);
                    stop_all_bridges(&mut child, &bridge_pids);
                    std::thread::sleep(Duration::from_millis(
                        maint_core::config::catalog::DEFAULT_SYS_CHILD_POLL_MS,
                    ));
                }
                let backoff_ready = bridge_retry_not_before.is_none_or(|t| Instant::now() >= t);
                if backoff_ready
                    && test_socks5_upstream(
                        maint_core::config::catalog::LOOPBACK_IPV4,
                        upstream_port,
                        probe_timeout,
                    )
                {
                    if let (Some(exe), Some(prof)) = (
                        verify_bridge_integrity(
                            &root,
                            &setup_dir,
                            &network.profile.supervisor_policy,
                            &svc_log,
                        ),
                        resolve_bridge_profile(
                            &root,
                            &setup_dir,
                            &network.profile.supervisor_policy,
                        ),
                    ) {
                        ensure_packet_driver_running(
                            &exe,
                            &network.profile.supervisor_policy,
                            &svc_log,
                        );
                        optimize_tcp_stack_once(&network.profile.supervisor_policy, &svc_log);
                        err_offset = 0;
                        let start_ts = Instant::now();
                        last_profile_sha256 = compute_bridge_profile_sha256_validated(&prof);
                        child = spawn_bridge_with_spec(
                            &exe,
                            &prof,
                            &root,
                            &bridge_log,
                            &bridge_err,
                            &network.profile.supervisor_policy,
                        );
                        let mut bound = false;
                        if child.is_some() {
                            let bind_attempts =
                                policy.daemon_schedule.resolved_bridge_bind_probe_attempts();
                            let bind_ms = policy.daemon_schedule.resolved_bridge_bind_probe_ms();
                            for _ in 0..bind_attempts {
                                std::thread::sleep(Duration::from_millis(bind_ms));
                                if tcp_connect_probe(
                                    maint_core::config::catalog::LOOPBACK_IPV4,
                                    bridge_port,
                                    400,
                                )
                                .0
                                {
                                    bound = true;
                                    break;
                                }
                            }
                        }
                        append_svc_log(
                            &svc_log,
                            if bound { "INFO" } else { "WARN" },
                            &format!(
                                "bridge start exe={} profile={} port={bridge_port} upstream={upstream_port} bound={bound} elapsed_ms={}",
                                exe.file_name().and_then(|s| s.to_str()).unwrap_or("bridge"),
                                prof.display(),
                                start_ts.elapsed().as_millis()
                            ),
                        );
                        if bound {
                            port_down_streak = 0;
                            bridge_retry_not_before = None;
                            last_port_ready = Some(true);
                            let bridge_pid = child.as_ref().map_or(0, std::process::Child::id);
                            usn_tracker.record_event(
                                maint_win32::KernelEventKind::BridgeRestart,
                                bridge_pid,
                            );
                        } else {
                            let now_sec = epoch_sec();
                            rapid_fails =
                                record_sys_failure(&mut bridge_cb, &bridge_cb_policy, bridge_port);
                            let idx = (rapid_fails.saturating_sub(1) as usize)
                                .min(backoff_sched.len() - 1);
                            let wait_sec = bridge_cb
                                .remaining_cooldown_sec(now_sec)
                                .max(backoff_sched[idx]);
                            if (rapid_fails >= cb_after
                                || bridge_cb.state == maint_core::CircuitStateKind::Open)
                                && !fault_notified
                            {
                                fault_notified = true;
                                let av_conflict = detect_conflict_av_processes(
                                    &network.profile.supervisor_policy.conflict_av_processes,
                                );
                                let drv_label = network
                                    .profile
                                    .supervisor_policy
                                    .packet_driver_sys_file
                                    .trim();
                                append_svc_log(
                                    &svc_log,
                                    "WARN",
                                    &format!(
                                        "Circuit-break after {rapid_fails} failures (av_conflict={av_conflict}). Check packet driver: {}",
                                        if drv_label.is_empty() { "configured_driver" } else { drv_label }
                                    ),
                                );
                            }
                            next_wait_ms = (wait_sec * 1000) as u32;
                            bridge_retry_not_before =
                                Some(Instant::now() + Duration::from_secs(wait_sec));
                        }
                    } else {
                        let bridge_label =
                            network.profile.supervisor_policy.resolved_bridge_label();
                        append_svc_log(
                            &svc_log,
                            "ERROR",
                            &format!(
                                "Missing configured bridge executable ({bridge_label}) or profile"
                            ),
                        );
                        let retry_sec = maint_core::config::catalog::DEFAULT_SYS_BRIDGE_RETRY_SEC;
                        next_wait_ms = (retry_sec * 1000) as u32;
                        bridge_retry_not_before =
                            Some(Instant::now() + Duration::from_secs(retry_sec));
                    }
                }
            }
        }

        let need_micro_usn = std::mem::take(&mut usn_wake_requested)
            || last_usn_micro.elapsed().as_secs() >= USN_MICRO_POLL_SEC;
        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || need_micro_usn {
            let (telem, dirty_hit) =
                usn_tracker.collect_with_delta(&policy.resolved_system_drive());
            last_usn_micro = Instant::now();
            if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || dirty_hit {
                write_sys_state_snapshot(
                    &state_path,
                    &SysStateSnap {
                        uptime_sec: started_at.elapsed().as_secs(),
                        status: "online",
                        bridge_enabled,
                        bridge_port,
                        upstream_port,
                        port_ready: last_port_ready,
                        rapid_fails,
                        fault_notified,
                        boot_time_utc: &boot_time_utc,
                        clean_shutdown: false,
                        last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                        last_wake_utc: last_wake_utc.as_deref(),
                        last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                        mem_rescue_count,
                        config_generation: cfg_generation,
                        ports_generation,
                        aux_generation,
                        hot_reload_lkg,
                        last_reload_error: last_reload_err.as_deref(),
                        circuit_state: bridge_cb.state,
                        observed_profile_sha256: last_profile_sha256.as_deref(),
                        telemetry: &telem,
                    },
                );
                last_snap = Instant::now();
            }
        }
        if last_hb.elapsed().as_secs() >= hb_sec {
            let up_ok = test_socks5_upstream(
                maint_core::config::catalog::LOOPBACK_IPV4,
                upstream_port,
                probe_timeout,
            );
            append_svc_log(
                &svc_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} bridge_port={bridge_port} bridge_ready={port_ready} upstream_port={upstream_port} upstream_ok={up_ok} inst={} rapid_fails={rapid_fails}",
                    started_at.elapsed().as_secs() / 60,
                    bridge_pids.len()
                ),
            );
            last_hb = Instant::now();
        }

        let refs_handles = usn_tracker.refs_wait_handles();
        if wait_sys_cycle(
            SysEventHandles {
                stop_ev: &stop_ev,
                wake_ev: &wake_ev,
                reload_ev: &reload_ev,
                mem_rescue_ev: &mem_rescue_ev,
                tz_sync_ev: &tz_sync_ev,
            },
            &mut dir_watch,
            &refs_handles,
            next_wait_ms.min((USN_MICRO_POLL_SEC * 1000) as u32),
            (
                &mut reload_requested,
                &mut mem_rescue_requested,
                &mut tz_sync_requested,
                &mut usn_wake_requested,
            ),
        ) {
            break;
        }
    }

    let _ = doh_wake_ev.signal();
    let _ = wake_ev.signal();
    if let Some(jh) = doh_thread {
        let _ = jh.join();
    }
    let final_pids = find_matching_process_pids_ci(
        &network.profile.bridge_process_names,
        default_bridge_fallback,
    );
    stop_all_bridges(&mut child, &final_pids);
    if !bridge_enabled {
        cleanup_wsl_portproxy_for_setup(&network, &network.profile.supervisor_policy, &svc_log);
    }
    let clean_ts = now_iso_utc();
    let telem = usn_tracker.collect(&policy.resolved_system_drive());
    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: Some(false),
            rapid_fails,
            fault_notified,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: true,
            last_clean_shutdown_utc: Some(&clean_ts),
            last_wake_utc: last_wake_utc.as_deref(),
            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
            mem_rescue_count,
            config_generation: cfg_generation,
            ports_generation,
            aux_generation,
            hot_reload_lkg,
            last_reload_error: last_reload_err.as_deref(),
            circuit_state: bridge_cb.state,
            observed_profile_sha256: last_profile_sha256.as_deref(),
            telemetry: &telem,
        },
    );
    append_svc_log_for_home(
        &main_dir,
        None,
        &svc_log,
        "INFO",
        "maintd-sys shutdown complete",
    );
    maint_win32::os_env::shutdown_daemon_async_logging();
    mark_shutdown_flushed();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "testing")]
    #[test]
    fn non_admin_guard_contract_blocks_unprivileged_daemon_unless_self_test() {
        assert!(verify_admin_or_exit(true));
        assert_eq!(verify_admin_or_exit(false), is_current_process_admin());
    }

    #[cfg(not(feature = "testing"))]
    #[test]
    fn non_admin_guard_contract_requires_admin_without_testing_feature() {
        assert_eq!(verify_admin_or_exit(), is_current_process_admin());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--self-test"]);
        #[cfg(feature = "testing")]
        assert!(parsed.is_ok());
        #[cfg(not(feature = "testing"))]
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_bg_doh_nudge_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--bg-doh-nudge"]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_doh_nudge);
        }
    }

    #[test]
    fn sha256_integrity_helper_rejects_tampered_or_empty_manifest_fail_closed() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let root = dir.path();
            let setup = root.join("setup");
            let arch = setup.join("archive");
            let _ = fs::create_dir_all(&arch);
            let exe = setup.join("ProxyBridge_CLI.exe");
            let log = root.join("service.log");
            let _ = write_atomic_utf8(&exe, "good-binary-bytes");
            let sup = maint_core::config::SupervisorPolicyCfg {
                bridge_exe_candidates: vec![exe.display().to_string()],
                bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
                ..Default::default()
            };

            let hash_file = arch.join("proxybridge-cli.sha256");
            // Mismatched hash rejects
            let _ = write_atomic_utf8(&hash_file, "deadbeef\n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Empty manifest must Fail-Closed rather than bypass verification
            let _ = write_atomic_utf8(&hash_file, "   \n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Exact matching SHA-256 passes
            let actual = sha256_hex_file(&exe).map(|(h, _)| h).unwrap_or_default();
            let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
            assert_eq!(verify_bridge_integrity(root, &setup, &sup, &log), Some(exe));
        }
    }

    #[test]
    fn usn_tracker_ring_records_and_drains_lifecycle_events() {
        let mut tracker = UsnDirtyTracker::new();
        tracker.record_event(maint_win32::KernelEventKind::ConfigHotReload, 42);
        tracker.record_event(maint_win32::KernelEventKind::BridgeRestart, 9001);
        let (drained, last_kind, last_qpc) = tracker.drain_telemetry();
        assert_eq!(drained, 2);
        assert_eq!(last_kind, Some("BridgeRestart"));
        assert!(last_qpc > 0);
        let (drained2, last_kind2, last_qpc2) = tracker.drain_telemetry();
        assert_eq!(drained2, 0);
        assert_eq!(last_kind2, None);
        assert_eq!(last_qpc2, 0);
    }

    #[test]
    fn medium_signallable_named_event_accepts_signal_and_wakes_wait_sys_events() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let mk = |tag: &str| {
            NamedEvent::create_auto_reset_medium_signallable(&format!(
                r"Local\MaintSysTest_{tag}_{suffix}"
            ))
        };
        let r_stop = mk("stop");
        let r_wake = mk("wake");
        let r_reload = mk("reload");
        let r_rescue = mk("rescue");
        let r_tz = mk("tz");
        assert!(
            r_stop.is_ok()
                && r_wake.is_ok()
                && r_reload.is_ok()
                && r_rescue.is_ok()
                && r_tz.is_ok()
        );
        if let (Ok(stop_ev), Ok(wake_ev), Ok(reload_ev), Ok(mem_rescue_ev), Ok(tz_sync_ev)) =
            (r_stop, r_wake, r_reload, r_rescue, r_tz)
        {
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_rescue_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    mem_rescue: true,
                    ..Default::default()
                }
            );
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_tz_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    tz_sync: true,
                    ..Default::default()
                }
            );
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_stop_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                SysWaitOutcome {
                    stop: true,
                    ..Default::default()
                }
            );
        }
    }
}
