#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod cli;
mod elevation;
mod gov_gate;
mod ipc_loop;
mod policy_reload;
#[doc(hidden)]
pub mod rescue;
#[doc(hidden)]
pub mod state;
mod watchdog;
mod watchdog_spawn;

use cli::{Args, resolve_main_dir, resolve_proxy_root};
use elevation::{
    apply_initial_network_hardening, init_elevated_ipc, require_admin_or_exit,
    run_apply_dns_over_https_check,
};
use ipc_loop::{SysLoopRuntime, run_event_loop};
use maint_core::config::{NetworkConfig, Policy};
use maint_core::config_plane::{DomainGenerationSet, global_config_plane_pool};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id};
use maint_core::now_iso_utc;
use maint_win32::daemon_rt::read_prev_daemon_meta;
use maint_win32::doh::{DohPaths, ensure_doh_tick_for_network};
use maint_win32::find_matching_process_pids_ci;
use maint_win32::network_win::{
    append_svc_log, append_svc_log_for_home, set_winhttp_session_pool_max_entries,
    spawn_doh_guard_thread, stop_all_bridges,
};
use maint_win32::os_env::write_maint_event;
use maint_win32::sync::DirChangeWatcher;
use maint_win32::sys_info::{
    install_lifecycle_message_pump, mark_shutdown_flushed, query_os_boot_and_uptime,
};
use maint_win32::usn_journal::UsnDirtyTracker;
use policy_reload::SysPolicyState;
use rescue::cleanup_wsl_portproxy_for_setup;
use state::{SysStateSnap, write_sys_state_snapshot};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Instant;
use watchdog::BridgeWatchdogState;

pub fn run_daemon() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let main_dir = resolve_main_dir(args.main_dir);
    let initial_snap = global_config_plane_pool().snapshot_for(&main_dir).ok();
    let (policy, network, observability, generations) = initial_snap.as_ref().map_or_else(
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
    let cfg_generation = generations.core;
    let root = resolve_proxy_root(args.root_dir.clone(), &network);
    let proxy_paths = maint_core::ProxySetupPaths::new(&root);
    let setup_dir = if args.root_dir.is_some() {
        proxy_paths.setup_dir()
    } else {
        network.resolved_proxy_setup_dir_in(&main_dir)
    };
    let archive_dir = setup_dir.join(maint_core::config::catalog::DIR_ARCHIVE);
    let net_cfg_path = maint_core::HomePaths::new(&main_dir).network();
    let svc_log = proxy_paths.service_log();

    if args.apply_dns_over_https_check {
        run_apply_dns_over_https_check(
            &policy,
            &main_dir,
            cfg_generation,
            &setup_dir,
            &archive_dir,
            &net_cfg_path,
            &network,
        );
        return;
    }

    require_admin_or_exit(&svc_log);
    let Some(ipc) = init_elevated_ipc(&policy, &network, &svc_log) else {
        return;
    };

    let doh_wait_ms_cfg = Arc::new(AtomicU32::new(
        policy.daemon_schedule.resolved_doh_guard_wait_ms(),
    ));
    let default_bridge_fallback = maint_core::config::catalog::DEFAULT_BRIDGE_PROCESS_NAMES;

    if args.once {
        if network.profile.enabled {
            let paths =
                DohPaths::with_files(&setup_dir, &archive_dir, &net_cfg_path, &net_cfg_path);
            let _ = ensure_doh_tick_for_network(&paths, &network, true, true);
        }
        return;
    }

    install_lifecycle_message_pump(Arc::clone(&ipc.stop_ev), Some(Arc::clone(&ipc.wake_ev)));
    maint_win32::os_env::enable_daemon_async_logging_with(&observability);
    apply_initial_network_hardening(&policy, &main_dir, cfg_generation, &network, &svc_log);

    let doh_thread = if !args.skip_doh {
        Some(spawn_doh_guard_thread(
            main_dir.clone(),
            setup_dir.clone(),
            archive_dir,
            Arc::clone(&ipc.doh_wake_ev),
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
        message: "Elevated network bridge + DoH Guard supervisor online",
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

    let (upstream_port, bridge_port) = if network.is_ports_configured() {
        network
            .ports
            .resolve_proxy_ports(&network.profile.upstream_role, &network.profile.bridge_role)
    } else {
        (0, 0)
    };
    let bridge_enabled = network.profile.enabled && upstream_port > 0 && bridge_port > 0;
    if !bridge_enabled {
        append_svc_log(
            &svc_log,
            "INFO",
            &format!(
                "{} supervision disabled (network profile disabled or ports missing)",
                network.profile.supervisor_policy.resolved_bridge_label()
            ),
        );
    }

    set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

    let out_dir = resolve_out_dir_from_home(&main_dir, None);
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

    let mut usn_tracker = UsnDirtyTracker::new();
    usn_tracker.set_noise_substrings(policy.scan_zones.resolved_usn_noise_substrings());
    let mut dir_watch =
        DirChangeWatcher::start(&maint_core::HomePaths::new(&main_dir).config_dir());
    let ports_generation = generations.network.max(1);
    let aux_sig = maint_core::aux_configs_sig(&main_dir);
    let aux_generation = generations
        .observability
        .saturating_add(generations.catalog_overrides)
        .max(1);
    let init_telem = usn_tracker.collect(&policy.resolved_system_drive());

    let wd = BridgeWatchdogState::new(
        &policy,
        upstream_port,
        bridge_port,
        bridge_enabled,
        proxy_paths.bridge_log(),
        proxy_paths.bridge_error_log(),
    );
    let cfg = SysPolicyState {
        main_dir,
        out_dir,
        root,
        root_dir_override: args.root_dir.is_some(),
        setup_dir,
        svc_log,
        policy,
        network,
        generations,
        cfg_generation,
        ports_generation,
        aux_generation,
        aux_sig,
        hot_reload_lkg: false,
        last_reload_err: None,
        last_cfg_poll: Instant::now(),
        last_aux_poll: Instant::now(),
        has_dir_watch: dir_watch.is_some(),
    };

    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: 0,
            status: if wd.bridge_enabled {
                "online"
            } else {
                "idle_disabled"
            },
            bridge_enabled: wd.bridge_enabled,
            bridge_port: wd.bridge_port,
            upstream_port: wd.upstream_port,
            port_ready: None,
            rapid_fails: 0,
            fault_notified: false,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
            last_wake_utc: None,
            last_mem_rescue_utc: None,
            mem_rescue_count: 0,
            config_generation: cfg.cfg_generation,
            ports_generation: cfg.ports_generation,
            aux_generation: cfg.aux_generation,
            hot_reload_lkg: cfg.hot_reload_lkg,
            last_reload_error: None,
            circuit_state: wd.bridge_cb.state,
            observed_profile_sha256: None,
            telemetry: &init_telem,
        },
    );

    let mut rt = SysLoopRuntime {
        cfg,
        wd,
        ipc: &ipc,
        doh_wait_ms_cfg: &doh_wait_ms_cfg,
        state_path: &state_path,
        started_at,
        boot_time_utc: &boot_time_utc,
        last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
    };
    let (last_wake_utc, last_mem_rescue_utc, mem_rescue_count) =
        run_event_loop(&mut rt, &mut usn_tracker, &mut dir_watch);

    let _ = ipc.doh_wake_ev.signal();
    let _ = ipc.wake_ev.signal();
    if let Some(jh) = doh_thread {
        let _ = jh.join();
    }
    let final_pids = find_matching_process_pids_ci(
        &rt.cfg.network.profile.bridge_process_names,
        default_bridge_fallback,
    );
    stop_all_bridges(&mut rt.wd.child, &final_pids);
    if !rt.wd.bridge_enabled {
        cleanup_wsl_portproxy_for_setup(
            &rt.cfg.policy,
            &rt.cfg.main_dir,
            rt.cfg.cfg_generation,
            &rt.cfg.network,
            &rt.cfg.network.profile.supervisor_policy,
            &rt.cfg.svc_log,
        );
    }
    let clean_ts = now_iso_utc();
    let telem = usn_tracker.collect(&rt.cfg.policy.resolved_system_drive());
    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            bridge_enabled: rt.wd.bridge_enabled,
            bridge_port: rt.wd.bridge_port,
            upstream_port: rt.wd.upstream_port,
            port_ready: Some(false),
            rapid_fails: rt.wd.rapid_fails,
            fault_notified: rt.wd.fault_notified,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: true,
            last_clean_shutdown_utc: Some(&clean_ts),
            last_wake_utc: last_wake_utc.as_deref(),
            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
            mem_rescue_count,
            config_generation: rt.cfg.cfg_generation,
            ports_generation: rt.cfg.ports_generation,
            aux_generation: rt.cfg.aux_generation,
            hot_reload_lkg: rt.cfg.hot_reload_lkg,
            last_reload_error: rt.cfg.last_reload_err.as_deref(),
            circuit_state: rt.wd.bridge_cb.state,
            observed_profile_sha256: rt.wd.last_profile_sha256.as_deref(),
            telemetry: &telem,
        },
    );
    append_svc_log_for_home(
        &rt.cfg.main_dir,
        None,
        &rt.cfg.svc_log,
        "INFO",
        "maintd-sys shutdown complete",
    );
    maint_win32::os_env::shutdown_daemon_async_logging();
    mark_shutdown_flushed();
}
