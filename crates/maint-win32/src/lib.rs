pub mod doh;
pub mod filesystem_ntfs;
pub mod memory_pdh;
pub mod network_win;
pub mod nvml;
pub mod os_env;
pub mod reg_helpers;
pub mod sync;
pub mod sys_info;
pub mod tz_lookup;
pub mod win_tasks;
pub mod wmi_storage;
pub mod wof;

pub use doh::{
    apply_proxy_hardening, doh_guard_decision, ensure_doh_tick, restore_dns_baseline,
    set_doh_resolver, verify_ports_contract, DohApplyOpts, DohGuardReport, DohRestoreOpts,
    PortsVerifyReport,
};
pub use filesystem_ntfs::{
    get_dir_stats_fast, get_physical_file_size, is_file_locked, is_ntfs_or_wof_compressed,
    query_drive_free_gb, query_fixed_volumes, remove_tree_safe, DirStats, VolumeSpaceInfo,
};
pub use memory_pdh::{
    compute_mem_cache_delta, compute_top_io_rates, query_cpu_hardware_info, query_os_memory_quick,
    query_process_command_line, query_visible_window_pids, round_n, snapshot_process_io_bytes,
    snapshot_processes, terminate_process_pid, CpuHwInfo, DiskRawSample, MemCacheDelta,
    OsMemoryQuick, PdhSampler, PerfSnapshot, WinProcessInfo,
};
pub use network_win::{
    adapter_dns_by_family, flush_dns_resolver_cache, set_interface_dns_servers,
    set_service_demand_start,
    base64url_no_pad, broadcast_setting_change, build_dns_a_query, is_clash_gui_proc,
    notify_wininet_proxy_changed, probe_dns_udp_server, query_active_adapters,
    query_best_ipv4_interface_index, query_default_routes, query_listening_port_set,
    query_service_state, query_tcp_table, query_udp_v4_table, start_service_by_name,
    tcp_connect_probe, test_doh_template_endpoint, test_socks5_upstream, winhttp_request,
    DefaultRouteRow, HttpResponse, IpInterfaceWatcher, NetworkAdapterInfo, TcpRow, TcpStatsSummary,
    UdpEndpointRow, WinServiceState,
};
pub use nvml::{query_nvidia_nvml, NvidiaTelemetry};
pub use os_env::{
    decode_win_cli_bytes, enable_utf8_console, is_current_process_admin, write_maint_event,
    Win32PrivilegePort,
};
pub use reg_helpers::{
    reg_del_if_present, reg_set_str_if_diff, reg_set_u32_if_diff, reg_set_u64_if_diff,
};
pub use sync::{with_named_mutex, NamedEvent, NamedMutex, Win32LockPort};
pub use sys_info::{
    enable_ctrl_c_handler, find_path_executables, install_shutdown_event, query_defender_telemetry,
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
    shell_execute_elevated, stop_requested, DefenderTelemetry,
};
pub use tz_lookup::{iana_to_windows_tz, query_current_windows_tz, set_windows_tz};
pub use win_tasks::{
    delete_scheduled_task, query_all_tasks, run_scheduled_task, set_scheduled_task_enabled,
    stop_scheduled_task, ScheduledTaskInfo,
};
pub use wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_physical_disks_health,
    query_video_controllers, query_volumes_devdrive_info, MmAgentStatus, PhysicalDiskHealth,
    VideoAdapterStatus, VolumeDevDriveInfo,
};
pub use wof::{
    compress_file_lzx, compress_path_tree_lzx, query_volume_fs_flags_by_handle, LzxCompressSummary,
};

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::RuntimeMonCfg;

    #[test]
    fn memory_and_cpu_win32_queries_return_valid_live_host_values() {
        let mem = query_os_memory_quick();
        assert!(mem.is_ok());
        if let Ok(m) = mem {
            assert!(m.total_gb >= 4.0);
            assert!(m.commit_pct > 0.0 && m.commit_pct <= 100.0);
        }
        let cpu = query_cpu_hardware_info();
        assert!(cpu.logical_procs >= 1);
        assert!(cpu.cores >= 1);
    }

    #[test]
    fn pdh_english_counters_sample_without_wmi_errors() {
        let pdh = PdhSampler::open_system_monitor(true);
        assert!(pdh.is_ok());
        if let Ok(sampler) = pdh {
            let s0 = sampler.collect();
            assert!(s0.is_ok());
            std::thread::sleep(std::time::Duration::from_millis(120));
            let s1 = sampler.collect();
            assert!(s1.is_ok());
            if let (Ok(t0), Ok(t1)) = (s0, s1) {
                let delta =
                    compute_mem_cache_delta(&t0, &t1, 10.0, 50.0, &RuntimeMonCfg::default());
                assert!(delta.standby_gb >= 0.0);
                assert!(!delta.cache_regime.is_empty());
            }
        }
    }

    #[test]
    fn process_snapshot_sees_current_pid_and_windows_paths() {
        let procs = snapshot_processes(false);
        let me = std::process::id();
        assert!(procs.iter().any(|p| p.pid == me));
        let vols = query_fixed_volumes();
        assert!(vols.iter().any(|v| v.drive.eq_ignore_ascii_case("C:")));
    }

    #[test]
    fn network_iphlpapi_and_tz_lookup_work() {
        let (tcp, stats) = query_tcp_table();
        assert!(stats.total == tcp.len());
        let adapters = query_active_adapters();
        assert!(!adapters.is_empty());
        assert_eq!(
            iana_to_windows_tz("Asia/Shanghai"),
            Some("China Standard Time")
        );
        assert_eq!(
            iana_to_windows_tz("America/Chicago"),
            Some("Central Standard Time")
        );
        let cur_tz = query_current_windows_tz();
        assert!(!cur_tz.is_empty());
    }

    #[test]
    fn doh_decision_and_sys_info_contracts_hold() {
        assert_eq!(doh_guard_decision(false, true, true), "cooldown");
        assert_eq!(doh_guard_decision(true, false, false), "failopen");
        assert_eq!(doh_guard_decision(false, false, false), "skip");
        assert_eq!(doh_guard_decision(true, true, false), "continue");

        let (_boot, up_min, up_hr) = query_os_boot_and_uptime();
        assert!(up_min >= 0.0 && up_hr >= 0.0);
        let (pf_cur, pf_peak) = query_pagefile_usage();
        assert!(pf_peak >= pf_cur);
    }

    #[test]
    fn compute_top_io_rates_ranks_delta_mb_per_sec() {
        let mut pre = std::collections::HashMap::new();
        pre.insert(10, 10 * 1_048_576);
        pre.insert(20, 500 * 1_048_576);
        let procs = vec![
            WinProcessInfo {
                pid: 10,
                name: "rustc".to_owned(),
                io_read_bytes: 35 * 1_048_576,
                io_write_bytes: 0,
                ..Default::default()
            },
            WinProcessInfo {
                pid: 20,
                name: "idle_huge_total".to_owned(),
                io_read_bytes: 500 * 1_048_576,
                io_write_bytes: 0,
                ..Default::default()
            },
        ];
        let rates = compute_top_io_rates(&pre, &procs, 0.5);
        assert_eq!(rates, vec!["rustc#10:50MBs".to_owned()]);
    }
}
