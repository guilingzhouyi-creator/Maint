pub mod companion;
pub mod constants;
pub mod daemon_rt;
pub mod doh;
#[cfg(feature = "win32-admin-com")]
pub mod dxgi_gpu;
pub mod event_ring;
pub mod filesystem_ntfs;
pub mod fs_watch;
pub mod git_probe;
pub mod hw_guard;
pub mod job_supervisor;
pub mod lock_probe;
pub mod memory_pdh;
pub mod network_win;
pub mod ntfs_dedup;
pub mod nvml;
pub mod os_env;
pub mod pal_ports;
pub mod pe_audit;
pub mod refs_clone;
pub mod reg_helpers;
pub mod simd_utf16;
pub mod sync;
pub mod sys_info;
pub mod sys_store_audit;
#[cfg(feature = "win32-tasks")]
pub mod tasks;
pub mod tz_lookup;
pub mod usn_journal;
pub mod vhd_compact;
pub mod win_event_log;
#[cfg(feature = "win32-admin-com")]
pub mod wmi_storage;
pub mod wof;

pub use companion::{
    ensure_process_aliases, evaluate_liveness_response, exec_companion_command,
    exec_companion_command_with_env, probe_companion_health_in,
    probe_companion_health_with_liveness_in, probe_companion_liveness_check, snapshot_watch_tree,
    split_cli_args, validate_json_watch_files, CompanionLiveProbe, CompanionLivenessLive,
    CompanionProbeContext, CompanionSpawnEnv, ProcessAliasSyncItem, WatchTreeSnapshot,
    Win32ProbeRunner,
};
pub use daemon_rt::{
    build_daemon_status_payload, canonical_daemon_bin_name, create_named_event_or_exit,
    discover_resident_daemons, read_prev_daemon_meta, trigger_daemon_reload_and_verify,
    write_daemon_state_json, PrevDaemonStateMeta, ResidentDaemonsSnapshot,
};
pub use doh::{
    apply_proxy_hardening, apply_proxy_hardening_with, apply_reg_policy_batch, doh_guard_decision,
    ensure_doh_tick_for_network, remove_wsl_portproxy_with, restore_dns_baseline_with,
    set_doh_resolver_with, verify_ports_contract_for_cfg_with_tcp, DohApplyOpts, DohGuardReport,
    DohPaths, DohRestoreOpts, PortsVerifyReport, RegPolicyVal,
};
#[cfg(feature = "win32-admin-com")]
pub use dxgi_gpu::query_video_adapters_fast;
pub use event_ring::{
    query_qpc_ticks, KernelEventKind, KernelEventSample, LockFreeRing, RingConsumer, RingProducer,
};
pub use filesystem_ntfs::{
    align_up_cluster, check_no_pdbs_in, collect_pdb_files_in, delete_path_posix_or_clear_readonly,
    empty_recycle_bin_safe, files_share_same_extents, filetime_to_datetime_utc,
    find_dangling_reparse_points, get_dir_stats_kernel, get_dir_stats_kernel_simple,
    get_dir_stats_parallel, get_physical_file_size, is_file_locked, is_ntfs_or_wof_compressed,
    is_ntfs_or_wof_compressed_with_attrs, is_refs_volume_path, is_rotational_disk,
    move_cross_volume_safe, move_to_quarantine_resilient, normalized_drive_prefix_upper,
    normalized_drive_root_upper, open_file_sequential_read, open_unbuffered_sequential_reader,
    probe_binary_version, probe_cli_version, probe_dir_hotspot_tree, punch_zero_ranges_sparse,
    query_drive_free_gb, query_file_allocated_ranges, query_file_extents_lcns,
    query_file_first_lcn, query_file_sparse_flag, query_fixed_volumes, query_recycle_bin_bytes,
    query_volume_cluster_bytes, query_volume_serial, remove_tree_safe, rename_posix_or_std,
    sample_dir_hardlink_sharing, schedule_delete_on_reboot, select_adaptive_hotspot_nodes,
    stat_file_physical, trim_file_allocated_ranges, walk_files_worksteal, walk_kernel_tree_dyn,
    walk_kernel_tree_with, CasLinkSample, DirFilterPredicate, DirHotspotNode, DirStats,
    DirVisitSink, FileExtentSlice, HotspotScanOpts, KernelDirScanOpts, KernelEntryRef,
    PhysicalFileStat, QuarantineLockedItem, QuarantineTransferReport, UnbufferedSequentialReader,
    VolumeSpaceInfo, WalkFileMeta, Win32KernelFsPort,
};
pub use fs_watch::{NativeDirWatcher, NativeWatchPollResult};
pub use hw_guard::{
    apply_file_very_low_io_priority, parse_nvme_health_info_log, probe_nvme_smart_ioctl_by_drive,
    query_max_nvme_temp_c_cached, set_process_eco_qos_and_mem_priority, update_win32_scan_hints,
    win32_scan_hints, BackgroundThreadPriorityGuard, NvmeSmartHealthSample, ProcessEcoQosGuard,
    ProcessMemoryPriorityGuard,
};
pub use job_supervisor::{
    exec_companion_command_isolated, CompanionExecOpts, CompanionWorkerPool, JobAccountingSnapshot,
    JobObjectConfig, Win32JobGuard,
};
pub use lock_probe::{query_locking_processes, LockingProcessInfo};
pub use memory_pdh::{
    any_process_matches_ci, combine_physical_memory_pages, compute_mem_cache_delta,
    compute_proc_perf_deltas_soa, evaluate_low_priority_standby_rescue,
    find_matching_process_pids_ci, is_pid_alive_fast, match_process_names_dual_ci,
    purge_low_priority_standby_list, query_cpu_hardware_info, query_cpu_perf_nt,
    query_os_memory_quick, query_pid_exe_path, query_power_and_idle_status,
    query_process_command_line, query_system_memory_lists, query_visible_window_pids,
    read_kuser_interrupt_time_ms, snapshot_proc_perf_baseline, snapshot_process_io_bytes,
    snapshot_processes_soa, terminate_process_pid, trim_process_working_set,
    trim_process_working_set_measured, CpuHwInfo, DiskRawSample, MemCacheDelta, NtCpuPerfTotals,
    OsMemoryQuick, PdhSampler, PerfSnapshot, PowerAndIdleStatus, ProcActivity, ProcPerfBaseline,
    ProcPerfRates, ProcessRowRef, ProcessTableSoA, StandbyRescueDecision, StandbyRescueSkipReason,
    SystemMemoryListStats,
};
pub use network_win::{
    adapter_dns_by_family, base64url_no_pad, broadcast_setting_change, build_dns_a_query,
    classify_tun_adapter_name, classify_tun_adapter_name_with, cleanup_cascade_proxy_artifacts,
    cleanup_dead_wininet_entries, discover_active_proxy_runtime,
    discover_active_proxy_runtime_with_overrides, evaluate_proxy_hygiene, flush_dns_resolver_cache,
    invalidate_winhttp_sessions, is_http_proxy_connect_response, is_known_proxy_process_lower,
    is_known_proxy_process_lower_with_overrides, is_loopback_http_reachable,
    notify_wininet_proxy_changed, parse_curlrc_loopback_proxy, parse_loopback_http_port,
    parse_loopback_proxy_port, probe_dns_udp_server, probe_proxy_hygiene,
    probe_proxy_port_protocol, query_active_adapters, query_best_ipv4_interface_index,
    query_best_ipv4_interface_index_for, query_default_routes, query_listening_port_set,
    query_service_state, query_tcp_listener_rows, query_tcp_table, query_udp_v4_table,
    read_cascade_proxy_state, set_interface_dns_servers, set_service_demand_start,
    set_winhttp_session_pool_max_entries, socks5_http_get, start_service_by_name,
    tcp_connect_probe, test_doh_template_endpoint_for, test_http_proxy_connect,
    test_socks5_upstream, winhttp_download_to_file, winhttp_post_json, winhttp_request,
    write_cascade_proxy_state, ActiveProxyRuntime, CascadeCleanupReport, CascadeProxyState,
    DefaultRouteRow, HttpResponse, IpInterfaceWatcher, NetworkAdapterInfo, ProxyHygieneReport,
    ProxyHygieneSnapshot, ScopedServicePauseGuard, TcpRow, TcpStatsSummary, UdpEndpointRow,
    WinServiceState,
};
pub use ntfs_dedup::{
    link_immutable_duplicate_ntfs, link_immutable_duplicate_ntfs_preverified,
    NtfsImmutableLinkOutcome,
};
pub use nvml::{query_nvidia_nvml, query_nvidia_nvml_with_thresholds, NvidiaTelemetry};
pub use os_env::{
    decode_win_cli_bytes, decode_win_cli_bytes_with_codepages, enable_utf8_console,
    fill_csprng_bytes, hidden_command, is_current_process_admin, metadata_is_reparse_or_symlink,
    resolve_known_folder_path, run_command_bounded, run_command_capture_bounded,
    run_command_in_bounded, run_hidden_capture, set_dir_modified, to_wide_nul, write_maint_event,
    write_maint_event_meta, write_third_party_component_log_file_only, WinKnownFolder,
    CREATE_NO_WINDOW_FLAG,
};
pub use pal_ports::{init_win32_pal_ports, Win32KernelProbePort, WIN32_KERNEL_PROBE_PORT};
pub use pe_audit::{
    inspect_pe_bytes, inspect_prod_pe_markers, read_pe_file_version, verify_pe_execution_level,
    verify_prod_pe_hygiene, verify_stripped_pe32_plus, PeAuditInfo,
};
pub use refs_clone::{clone_file_extents_refs, RefsCloneOutcome};
pub use reg_helpers::{
    apply_memory_mgmt_and_hiberboot_tuning, enable_win32_long_paths, export_hklm_subkey_backup,
    list_installed_app_footprints, list_installed_display_names, prune_dead_hklm_uninstall_subkey,
    reg_del_if_present, reg_set_str_if_diff, reg_set_u32_if_diff, reg_set_u64_if_diff,
    scan_orphan_registry_and_path, OrphanAuditSummary, OrphanSystemEntry,
};
#[cfg(feature = "win32-tasks")]
pub use reg_helpers::{scan_orphan_registry_tasks_and_path, scan_task_script_orphans};
pub use simd_utf16::{
    active_simd_isa, current_simd_mode, set_global_simd_mode, utf16_ascii_lower_to_stack,
    utf16_decode_with_lower, utf16_ends_with_ascii_lower, utf16_eq_ignore_ascii_case,
    utf16_is_ascii, utf16_push_lower_lossy, SimdDispatchMode,
};
pub use sync::{
    with_named_mutex, DirChangeWatcher, NamedEvent, NamedMutex, TelemetryPipeListener,
    Win32LockPort,
};
pub use sys_info::{
    canonical_power_scheme_label, discover_wsl_distros, enable_ctrl_c_handler,
    find_path_executables, install_shutdown_event, list_wsl_distro_vhdx_paths,
    parse_wsl_distro_list, query_active_power_scheme_name, query_defender_telemetry,
    query_hiberboot_enabled, query_os_boot_and_uptime, query_os_readiness_telemetry,
    query_pagefile_usage, query_recent_system_events, query_sysmain_state,
    query_system_events_with, request_stop, resolve_wsl_distro, scan_path_executable_collisions,
    scan_path_executable_collisions_with, shell_execute_elevated, stop_requested,
    DefenderTelemetry, EventChannelQuerySpec, EventLogSample, OsReadinessTelemetry,
    PathCollisionGroup, PathShadowAudit, ReliabilityEventSummary,
};
pub use sys_store_audit::{
    collect_active_class_inf_names, collect_registered_msi_packages, diff_orphaned_msi_files,
    query_driver_store_pkg_folder, scan_orphaned_msi_packages, scan_stale_driver_packages,
    DriverStoreAuditReport, MsiAuditReport, OrphanedMsiItem, StaleDriverPkg,
};
#[cfg(feature = "win32-tasks")]
pub use tasks::{
    build_default_task_specs, build_task_specs_with_digest, build_task_xml, delete_scheduled_task,
    ole_date_to_rfc3339, query_all_tasks, query_task, query_tasks_batch,
    query_user_and_custom_tasks, register_task_xml, resolve_catalog_templates, run_scheduled_task,
    set_scheduled_task_enabled, stop_scheduled_task, template_to_task_spec, MaintTaskSpec,
    MaintTaskTrigger, ScheduledTaskInfo, TaskRunState,
};
pub use tz_lookup::{
    apply_hkcu_env_tz, apply_locale_and_geo, country_code_to_region_info, evaluate_tz_conflicts,
    iana_to_windows_tz, probe_toolchain_timezone, probe_toolchain_timezone_with_runtimes,
    probe_toolchain_timezone_with_specs, query_current_tz_utc_bias_minutes,
    query_current_windows_tz, read_env_tz_baseline, read_hkcu_env_tz, read_tz_sync_request,
    resolve_country_geo_id_win32, resolve_country_region_info, resolve_iana_to_windows_tz,
    restore_env_tz_from_baseline, set_windows_tz, snapshot_current_env_tz_baseline,
    windows_tz_to_iana, write_env_tz_baseline, write_tz_sync_request, CountryRegionInfo,
    CountryRegionSpec, EnvTzBaseline, RuntimeTzCheckItem, ToolchainTzProbeReport, TzSyncRequest,
};
pub use usn_journal::{
    enum_ntfs_mft_arena_with_opts, peek_cached_ntfs_mft_arena, query_dir_children_meta_batch,
    query_ntfs_usn_head, stat_mft_parent_dirs_batch, DirChildMeta, MftArenaEntry, MftArenaIndex,
    MftEnumOptions, RefsDirWatcher, UsnDirtySummary, UsnDirtyTracker, UsnJournalHead,
    UsnTelemetryBatch, VolumeScanBackend,
};
pub use vhd_compact::{compact_vhdx_native, VhdCompactResult};
#[cfg(feature = "win32-admin-com")]
pub use wmi_storage::{
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_physical_disks_health,
    query_video_controllers, query_volumes_devdrive_info, MmAgentStatus, PhysicalDiskHealth,
    VideoAdapterStatus, VolumeDevDriveInfo,
};
pub use wof::{
    compress_file_wof, compress_tree_wof, compress_tree_wof_with_skip_extensions,
    query_compact_os_status, query_volume_fs_flags_by_handle, query_wof_backing_state,
    sample_shannon_entropy_windows, should_skip_lzx_file, should_skip_lzx_file_with_extra,
    should_skip_wof_file_with_entropy, sqlite_has_active_sidecar, LzxCompressSummary, WofAlgorithm,
    WofBackingState, WofCompressOpts, WofCompressOutcome, DEFAULT_LZX_MIN_BYTES,
    DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD,
};

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::RuntimeMonCfg;

    #[test]
    fn loopback_http_port_parser_distinguishes_local_and_remote_urls() {
        assert_eq!(
            parse_loopback_http_port("http://127.0.0.1:3435/health"),
            Some(3435)
        );
        assert_eq!(
            parse_loopback_http_port("http://localhost:8080"),
            Some(8080)
        );
        assert_eq!(
            parse_loopback_http_port("https://[::1]:8443/v1"),
            Some(8443)
        );
        assert_eq!(
            parse_loopback_http_port("https://api.example.com:443"),
            None
        );
        assert!(is_loopback_http_reachable("https://api.example.com/health"));
    }

    #[test]
    fn memory_and_cpu_win32_queries_return_valid_live_host_values() {
        let mem = query_os_memory_quick();
        assert!(mem.is_ok());
        if let Ok(m) = mem {
            assert!(m.total_gb >= 4.0);
            assert!(m.commit_pct > 0.0 && m.commit_pct <= 100.0);
            assert!(m.handle_count > 0 && m.process_count > 0 && m.thread_count > 0);
        }
        let pwr = query_power_and_idle_status();
        assert!(pwr.battery_pct.is_none_or(|b| b <= 100));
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
        let procs = snapshot_processes_soa();
        let me = std::process::id();
        assert!(procs.contains_pid(me));
        let vols = query_fixed_volumes();
        assert!(vols.iter().any(|v| v.drive.eq_ignore_ascii_case("C:")));
    }

    #[test]
    fn dir_stats_parallel_matches_single_threaded_stats() {
        let Ok(td) = tempfile::tempdir() else { return };
        let sub1 = td.path().join("alpha");
        let sub2 = td.path().join("beta").join("nested");
        assert!(std::fs::create_dir_all(&sub1).is_ok());
        assert!(std::fs::create_dir_all(&sub2).is_ok());
        assert!(std::fs::write(td.path().join("root.bin"), [1u8; 512]).is_ok());
        assert!(std::fs::write(sub1.join("a.bin"), [2u8; 2048]).is_ok());
        assert!(std::fs::write(sub2.join("b.bin"), [3u8; 10240]).is_ok());

        let seq = get_dir_stats_kernel_simple(td.path(), true);
        let par = get_dir_stats_parallel(td.path(), true);
        assert_eq!(seq.file_count, 3);
        assert_eq!(par.file_count, seq.file_count);
        assert_eq!(par.logical_bytes, seq.logical_bytes);
        assert_eq!(par.physical_bytes, seq.physical_bytes);
        assert_eq!(par.max_write_ft, seq.max_write_ft);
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
    fn compute_proc_perf_deltas_soa_ranks_delta_rates() {
        let mut pbase = maint_core::FastHashMap::default();
        pbase.insert(
            10u32,
            ProcPerfBaseline {
                cpu_total_ms: 100.0,
                page_faults: 500,
                io_bytes: 0,
            },
        );
        let mut cur = ProcessTableSoA::with_capacity(2);
        cur.pids.push(10);
        cur.ppids.push(1);
        cur.names
            .push(maint_core::CompactName::from_str_slice("alpha"));
        cur.names_lower
            .push(maint_core::CompactName::from_str_slice("alpha.exe"));
        cur.private_kb.push(1024);
        cur.working_set_kb.push(1024);
        cur.peak_ws_kb.push(1024);
        cur.handle_counts.push(10);
        cur.threads.push(1);
        cur.page_faults.push(1500);
        cur.create_filetime_100ns.push(0);
        cur.cpu_total_ms.push(500.0);
        cur.io_read_bytes.push(1_048_576);
        cur.io_write_bytes.push(0);
        let empty_io = maint_core::FastHashMap::default();
        let deltas = compute_proc_perf_deltas_soa(&pbase, &cur, &empty_io, 1.0, 2);
        assert_eq!(deltas.top_io3, vec!["alpha#10:1MBs"]);
        assert_eq!(deltas.top_cpu3, vec!["alpha#10:20%"]);
        assert_eq!(deltas.top_faults3, vec!["alpha#10:1000/s"]);
    }
}
