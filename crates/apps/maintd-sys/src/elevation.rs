use crate::cli::verify_admin_or_exit;
use crate::gov_gate::{OP_SYS_DOH_TICK, OP_SYS_PROXY_HARDEN, authorize_sys_numeric_op};
use maint_core::config::{NetworkConfig, Policy};
use maint_win32::constants::{
    EVENT_SYS_DOH_FALLBACK, EVENT_SYS_MEM_RESCUE_FALLBACK, EVENT_SYS_RELOAD_FALLBACK,
    EVENT_SYS_STOP_FALLBACK, EVENT_SYS_TZ_SYNC_FALLBACK, IPC_EVENT_SYS_POWER_WAKE_PREFIX,
};
use maint_win32::daemon_rt::create_named_event_or_exit;
use maint_win32::doh::{DohPaths, apply_proxy_hardening_with, ensure_doh_tick_for_network};
use maint_win32::network_win::{append_svc_log, optimize_tcp_stack_once};
use maint_win32::os_env::is_current_process_admin;
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::enable_ctrl_c_handler;
use std::path::Path;
use std::sync::Arc;

use crate::rescue::cleanup_wsl_portproxy_for_setup;

pub(crate) struct ElevatedIpcGuards {
    pub _sup_mtx: NamedMutex,
    pub _mem_prio: maint_win32::ProcessMemoryPriorityGuard,
    pub stop_ev: Arc<NamedEvent>,
    pub doh_wake_ev: Arc<NamedEvent>,
    pub wake_ev: Arc<NamedEvent>,
    pub reload_ev: Arc<NamedEvent>,
    pub mem_rescue_ev: Arc<NamedEvent>,
    pub tz_sync_ev: Arc<NamedEvent>,
}

pub(crate) fn run_apply_dns_over_https_check(
    policy: &Policy,
    main_dir: &Path,
    policy_epoch: u64,
    setup_dir: &Path,
    archive_dir: &Path,
    net_cfg_path: &Path,
    network: &NetworkConfig,
) {
    let wake_name = network.profile.resolved_sys_wake_event();
    let signaled = NamedEvent::signal_existing(wake_name);
    if !signaled
        && is_current_process_admin()
        && network.profile.enabled
        && authorize_sys_numeric_op(
            policy,
            main_dir,
            None,
            policy_epoch,
            OP_SYS_DOH_TICK,
            "sys.doh_check",
            "sys://network/doh",
        )
    {
        let paths = DohPaths::with_files(setup_dir, archive_dir, net_cfg_path, net_cfg_path);
        let _ = ensure_doh_tick_for_network(&paths, network, true, true);
    }
}

pub(crate) fn require_admin_or_exit(svc_log: &Path) {
    if !verify_admin_or_exit() {
        append_svc_log(
            svc_log,
            "ERROR",
            "maintd-sys started without Administrator token; exit=2",
        );
        std::process::exit(2);
    }
}

pub(crate) fn init_elevated_ipc(
    policy: &Policy,
    network: &NetworkConfig,
    svc_log: &Path,
) -> Option<ElevatedIpcGuards> {
    let sup_mutex_name = network.profile.resolved_supervisor_mutex();
    let wake_ev_name = network.profile.resolved_sys_wake_event();
    let stop_ev_name = network.profile.resolved_sys_stop_event();

    let Ok(Some(sup_mtx)) = NamedMutex::acquire_single_instance(sup_mutex_name) else {
        append_svc_log(
            svc_log,
            "INFO",
            "Supervisor mutex already held; exiting cleanly.",
        );
        return None;
    };

    maint_win32::init_win32_pal_ports();
    enable_ctrl_c_handler();
    let mem_prio = maint_win32::ProcessMemoryPriorityGuard::enter(true);
    let stop_ev = create_named_event_or_exit(stop_ev_name, EVENT_SYS_STOP_FALLBACK, false);
    let doh_wake_ev = create_named_event_or_exit(wake_ev_name, EVENT_SYS_DOH_FALLBACK, false);
    let power_wake_name = format!("{IPC_EVENT_SYS_POWER_WAKE_PREFIX}{}", std::process::id());
    let wake_ev = create_named_event_or_exit(&power_wake_name, EVENT_SYS_DOH_FALLBACK, false);
    let reload_ev_name = policy.hot_reload.resolved_sys_reload_event().to_owned();
    let reload_ev = create_named_event_or_exit(&reload_ev_name, EVENT_SYS_RELOAD_FALLBACK, true);
    let mem_rescue_ev_name = policy
        .runtime_monitoring
        .resolved_sys_mem_rescue_event()
        .to_owned();
    let mem_rescue_ev =
        create_named_event_or_exit(&mem_rescue_ev_name, EVENT_SYS_MEM_RESCUE_FALLBACK, true);
    let tz_sync_ev_name = network.profile.resolved_sys_tz_sync_event().to_owned();
    let tz_sync_ev = create_named_event_or_exit(&tz_sync_ev_name, EVENT_SYS_TZ_SYNC_FALLBACK, true);

    Some(ElevatedIpcGuards {
        _sup_mtx: sup_mtx,
        _mem_prio: mem_prio,
        stop_ev,
        doh_wake_ev,
        wake_ev,
        reload_ev,
        mem_rescue_ev,
        tz_sync_ev,
    })
}

pub(crate) fn apply_initial_network_hardening(
    policy: &Policy,
    main_dir: &Path,
    policy_epoch: u64,
    network: &NetworkConfig,
    svc_log: &Path,
) {
    if network.profile.enabled {
        if authorize_sys_numeric_op(
            policy,
            main_dir,
            None,
            policy_epoch,
            OP_SYS_PROXY_HARDEN,
            "sys.network_hardening",
            "sys://network/proxy-tcp",
        ) {
            let _ = apply_proxy_hardening_with(&network.profile);
            optimize_tcp_stack_once(&network.profile.supervisor_policy, svc_log);
        }
    } else {
        cleanup_wsl_portproxy_for_setup(
            policy,
            main_dir,
            policy_epoch,
            network,
            &network.profile.supervisor_policy,
            svc_log,
        );
    }
}
