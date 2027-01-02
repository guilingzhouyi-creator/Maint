//! Windows platform boundary crate (`maint-win32`).
//!
//! Standardized public API surface grouped by governance capability:
//! - **Perception & Topology**: [`memory_pdh`], [`win11_perception_ext`], [`pcw_clock`],
//!   [`disk_counters_24h2`], [`pnp_watch`], [`storage_safety`], [`hw_guard`].
//! - **Recovery & Integrity**: [`state_undo_win32`], [`signatures`], [`lock_probe`],
//!   [`handle_scan`], [`handle_scan_host`].
//! - **Constants (SSOT)**: [`constants`], [`nt_constants`].

pub mod cache_watch;
pub mod companion;
pub mod constants;
pub mod daemon_rt;
pub mod disk_counters_24h2;
pub mod doh;
#[cfg(feature = "win32-admin-com")]
pub mod dxgi_gpu;
pub mod event_ring;
pub mod filesystem_ntfs;
pub mod fs_watch;
pub mod git_probe;
pub mod handle_scan;
pub mod handle_scan_host;
pub mod handles;
pub mod hv_clock;
pub mod hw_guard;
pub mod job_supervisor;
pub mod lock_probe;
pub mod memory_pdh;
pub mod network_win;
pub mod nt_constants;
pub mod ntfs_dedup;
pub mod nvml;
pub mod os_env;
pub mod pal_ports;
pub mod pcw_clock;
pub mod pe_audit;
pub mod pipe_auth;
pub mod pnp_watch;
pub mod refs_clone;
pub mod reg_helpers;
pub mod signatures;
pub mod simd_crc32c;
pub mod simd_utf16;
pub mod state_undo_win32;
pub mod storage_safety;
pub mod sync;
pub mod sys_info;
pub mod sys_store_audit;
#[cfg(feature = "win32-tasks")]
pub mod tasks;
pub mod tasks_lite;
#[cfg(not(feature = "win32-tasks"))]
pub mod tasks {
    pub use crate::tasks_lite::*;
}
pub mod tz_lookup;
pub mod usn_journal;
pub mod vhd_compact;
pub mod win11_perception_ext;
pub mod win_event_log;
#[cfg(feature = "win32-admin-com")]
pub mod wmi_storage;
pub mod wof;

pub use companion::{
    CREATE_NEW_PROCESS_GROUP_FLAG, CompanionExecOutcome, CompanionLiveProbe, CompanionLivenessLive,
    CompanionProbeContext, CompanionSpawnEnv, DetachedSpawnHandle, MAX_COMPANION_STDERR_TAIL_BYTES,
    PortlessReadinessOutcome, ProcessAliasSyncItem, WatchTreeSnapshot, Win32ProbeRunner,
    check_heartbeat_file_at, check_readiness_ports_excluded, ensure_process_aliases,
    evaluate_liveness_response, evaluate_portless_readiness, exec_companion_command,
    exec_companion_command_with_env, format_excluded_port_warnings, format_stderr_tail_redacted,
    parse_pid_file_text, probe_companion_health_in, probe_companion_health_with_liveness_in,
    probe_companion_liveness_check, push_bounded_tail, snapshot_watch_tree,
    spawn_companion_detached, split_cli_args, validate_json_watch_files,
};
pub use constants::Win32IntegrityLevel;
pub use daemon_rt::{
    PrevDaemonStateMeta, ResidentDaemonsSnapshot, build_daemon_status_payload,
    canonical_daemon_bin_name, create_named_event_or_exit, discover_resident_daemons,
    read_prev_daemon_meta, trigger_daemon_reload_and_verify, write_daemon_state_json,
};
pub use disk_counters_24h2::{
    process_disk_counters_24h2_supported, query_process_disk_counters_24h2,
};
pub use doh::{
    DohApplyOpts, DohGuardReport, DohPaths, DohRestoreOpts, PortsVerifyReport, RegPolicyVal,
    apply_proxy_hardening, apply_proxy_hardening_with, apply_reg_policy_batch, doh_guard_decision,
    ensure_doh_tick_for_network, find_excluded_port_range, remove_wsl_portproxy_with,
    restore_dns_baseline_with, set_doh_resolver_with, verify_ports_contract_for_cfg_with_tcp,
};
#[cfg(feature = "win32-admin-com")]
pub use dxgi_gpu::query_video_adapters_fast;
pub use event_ring::{
    KernelEventKind, KernelEventSample, LockFreeRing, RingConsumer, RingProducer, query_qpc_ticks,
};
pub use filesystem_ntfs::{
    CasLinkSample, DirFilterPredicate, DirHotspotNode, DirStats, DirVisitSink, FileExtentSlice,
    HotspotScanOpts, KernelDirScanOpts, KernelEntryRef, PhysicalFileStat, QuarantineLockedItem,
    QuarantineTransferReport, UnbufferedSequentialReader, VolumeSpaceInfo, WalkFileMeta,
    Win32KernelFsPort, align_up_cluster, check_no_pdbs_in, collect_pdb_files_in,
    delete_path_posix_or_clear_readonly, drop_idle_dfs_scratch, empty_recycle_bin_safe,
    files_share_same_extents, filetime_to_datetime_utc, find_dangling_reparse_points,
    get_dir_stats_kernel, get_dir_stats_kernel_simple, get_dir_stats_parallel,
    get_physical_file_size, is_file_locked, is_ntfs_or_wof_compressed,
    is_ntfs_or_wof_compressed_with_attrs, is_refs_volume_path, is_rotational_disk,
    move_cross_volume_safe, move_to_quarantine_resilient, normalized_drive_prefix_upper,
    normalized_drive_root_upper, open_file_sequential_read, open_unbuffered_sequential_reader,
    probe_binary_version, probe_cli_version, probe_dir_hotspot_tree, punch_zero_ranges_sparse,
    query_drive_free_gb, query_file_allocated_ranges, query_file_extents_lcns,
    query_file_first_lcn, query_file_sparse_flag, query_fixed_volumes, query_recycle_bin_bytes,
    query_volume_cluster_bytes, query_volume_serial, remove_tree_safe, rename_posix_or_std,
    sample_dir_hardlink_sharing, schedule_delete_on_reboot, select_adaptive_hotspot_nodes,
    stat_file_physical, trim_file_allocated_ranges, walk_files_worksteal, walk_kernel_tree_dyn,
    walk_kernel_tree_with,
};
pub use fs_watch::{NativeDirWatcher, NativeWatchPollResult};
pub use handle_scan::{probe_file_type_index, run_worker_stdio, scan_handles_with_callback};
pub use handle_scan_host::scan_locking_handles_isolated;
pub use hv_clock::{
    HvClockReading, HvClockSampler, HvLpRawCounter, compute_hv_clocks, derive_tsc_mhz,
};
pub use hw_guard::{
    BackgroundThreadPriorityGuard, NvmeSmartHealthSample, ProcessEcoQosGuard,
    ProcessMemoryPriorityGuard, apply_file_very_low_io_priority, parse_nvme_health_info_log,
    probe_nvme_smart_ioctl_by_drive, probe_nvme_smart_ioctl_by_drive_with_allowlist,
    probe_nvme_temp_ioctl_with_allowlist, query_max_nvme_temp_c_cached,
    query_max_nvme_temp_c_cached_with_allowlist, set_process_eco_qos_and_mem_priority,
    update_win32_scan_hints, win32_scan_hints,
};
pub use job_supervisor::{
    CompanionExecOpts, CompanionWorkerPool, JobAccountingSnapshot, JobObjectConfig, Win32JobGuard,
    exec_companion_command_isolated, exec_companion_command_isolated_with_stderr,
};
pub use lock_probe::{
    LockProbeError, LockingProcessInfo, query_locking_processes, try_query_locking_processes,
    try_query_locking_processes_with_fallback,
};
pub use memory_pdh::{
    BasicProcessRosterEntry, CpuHwInfo, DiskRawSample, HostPerceptionSnapshot, MemCacheDelta,
    MemoryCompressionStats, NtCpuPerfTotals, OsMemoryQuick, PdhSampler, PerfSnapshot,
    PowerAndIdleStatus, ProcActivity, ProcPerfBaseline, ProcPerfRates, ProcessRowRef,
    ProcessTableSoA, StandbyRescueDecision, StandbyRescueSkipReason, SystemMemoryListStats,
    any_process_matches_ci, check_process_instance_alive, combine_physical_memory_pages,
    compute_mem_cache_delta, compute_proc_perf_deltas_soa, evaluate_low_priority_standby_rescue,
    find_matching_process_pids_ci, is_pid_alive_fast, match_process_names_dual_ci,
    purge_low_priority_standby_list, query_basic_process_roster, query_cpu_hardware_info,
    query_cpu_perf_nt, query_handle_birth_ticks, query_host_perception_snapshot,
    query_hybrid_cpu_topology, query_memory_compression_stats, query_os_memory_quick,
    query_pid_exe_path, query_power_and_idle_status, query_process_command_line,
    query_process_image_path_no_handle, query_process_is_frozen, query_process_power_state,
    query_qpc_uses_invariant_tsc, query_system_memory_lists, query_visible_window_pids,
    query_windows_build, read_kuser_interrupt_time_ms, snapshot_proc_perf_baseline,
    snapshot_process_io_bytes, snapshot_processes_soa, terminate_process_instance,
    terminate_process_pid, trim_process_working_set, trim_process_working_set_measured,
};
pub use network_win::{
    ActiveProxyRuntime, CascadeCleanupReport, CascadeProxyState, DefaultRouteRow, DohProbeSample,
    HttpResponse, IpInterfaceWatcher, NetworkAdapterInfo, ProxyHygieneReport, ProxyHygieneSnapshot,
    ScopedServicePauseGuard, TcpRow, TcpStatsSummary, UdpEndpointRow, WinServiceState,
    adapter_dns_by_family, base64url_no_pad, broadcast_setting_change, build_dns_a_query,
    classify_tun_adapter_name, classify_tun_adapter_name_with, cleanup_cascade_proxy_artifacts,
    cleanup_dead_wininet_entries, discover_active_proxy_runtime,
    discover_active_proxy_runtime_with_overrides, evaluate_proxy_hygiene, flush_dns_resolver_cache,
    invalidate_winhttp_sessions, is_http_proxy_connect_response, is_known_proxy_process_lower,
    is_known_proxy_process_lower_with_overrides, is_loopback_http_reachable,
    notify_wininet_proxy_changed, parse_curlrc_loopback_proxy, parse_loopback_http_port,
    parse_loopback_proxy_port, probe_dns_udp_server, probe_doh_template_endpoint_for,
    probe_proxy_hygiene, probe_proxy_port_protocol, query_active_adapters,
    query_best_ipv4_interface_index, query_best_ipv4_interface_index_for, query_default_routes,
    query_listening_port_set, query_service_state, query_tcp_listener_rows, query_tcp_table,
    query_udp_v4_table, read_cascade_proxy_state, set_interface_dns_servers,
    set_service_demand_start, set_winhttp_session_pool_max_entries, socks5_http_get,
    start_service_by_name, tcp_connect_probe, test_doh_template_endpoint_for,
    test_http_proxy_connect, test_socks5_upstream, winhttp_download_to_file, winhttp_post_json,
    winhttp_request, write_cascade_proxy_state,
};
pub use ntfs_dedup::{
    NtfsImmutableLinkOutcome, link_immutable_duplicate_ntfs,
    link_immutable_duplicate_ntfs_preverified,
};
pub use nvml::{
    NvidiaTelemetry, is_nvml_load_allowed, nvml_dll_version_allowed, nvml_drivers_supported,
    query_nvidia_nvml, query_nvidia_nvml_with_opts, query_nvidia_nvml_with_thresholds,
};
pub use os_env::{
    CREATE_NO_WINDOW_FLAG, WinKnownFolder, cached_program_files_dir, cached_program_files_x86_dir,
    cached_system_root, decode_win_cli_bytes, decode_win_cli_bytes_with_codepages,
    enable_utf8_console, fill_csprng_bytes, hidden_command, is_current_process_admin,
    metadata_is_reparse_or_symlink, resolve_known_folder_path, run_command_bounded,
    run_command_capture_bounded, run_command_in_bounded, run_hidden_capture, set_dir_modified,
    to_wide_nul, write_maint_event, write_maint_event_meta,
    write_third_party_component_log_file_only,
};
pub use pal_ports::{WIN32_KERNEL_PROBE_PORT, Win32KernelProbePort, init_win32_pal_ports};
pub use pcw_clock::PcwCpuFreqSampler;
pub use pe_audit::{
    PeAuditInfo, dev_docs_hooks_marker_needle, dev_jargon_check_marker_needle, inspect_pe_bytes,
    inspect_prod_pe_markers, read_pe_file_version, self_test_marker_needle,
    verify_pe_execution_level, verify_prod_pe_hygiene, verify_stripped_pe32_plus,
};
pub use pipe_auth::{
    ImageDigestAnchor, VerifiedPipeClients, is_file_mapped_to_process,
    is_valid_local_nt_image_path, open_mapped_process_image,
};
pub use pnp_watch::{DiskInterfaceWatcher, disk_interface_generation, take_disk_interface_dirty};
pub use refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
#[cfg(feature = "win32-tasks")]
pub use reg_helpers::scan_task_script_orphans;
pub use reg_helpers::{
    OrphanAuditSummary, OrphanSystemEntry, TargetExistence, apply_memory_mgmt_and_hiberboot_tuning,
    classify_metadata_result, classify_target_existence, enable_win32_long_paths,
    export_hklm_subkey_backup, list_installed_app_footprints, list_installed_display_names,
    prune_dead_hklm_uninstall_subkey, reg_del_if_present, reg_set_str_if_diff, reg_set_u32_if_diff,
    reg_set_u64_if_diff, scan_orphan_registry_and_path,
};
pub use signatures::verify_file_signature_offline;
pub use simd_utf16::{
    SimdDispatchMode, active_simd_isa, current_simd_mode, set_global_simd_mode,
    utf16_ascii_lower_to_stack, utf16_decode_with_lower, utf16_ends_with_ascii_lower,
    utf16_eq_ignore_ascii_case, utf16_is_ascii, utf16_push_lower_lossy,
};
pub use state_undo_win32::{
    query_service_start_mode, replay_state_undo_entry, restore_registry_value,
    restore_service_start_mode, snapshot_registry_value,
};
pub use storage_safety::{
    DEFAULT_ALLOWED_NVME_DRIVERS, DEFAULT_ALLOWED_TEMP_DRIVERS, query_drive_driver_safety,
    query_gpu_power_states, query_physical_drive_controller_service,
};
pub use sync::{
    DirChangeWatcher, NamedEvent, NamedMutex, TelemetryPipeListener, Win32LockPort,
    with_named_mutex,
};
pub use sys_info::{
    DefenderTelemetry, EventChannelQuerySpec, EventLogSample, OsReadinessTelemetry,
    PathCollisionGroup, PathShadowAudit, ReliabilityEventSummary, canonical_power_scheme_label,
    discover_wsl_distros, enable_ctrl_c_handler, find_path_executables, install_shutdown_event,
    list_wsl_distro_vhdx_paths, parse_wsl_distro_list, query_active_power_scheme_name,
    query_defender_telemetry, query_hiberboot_enabled, query_os_boot_and_uptime,
    query_os_readiness_telemetry, query_pagefile_usage, query_process_resources_by_pid,
    query_recent_system_events, query_self_process_resources, query_sysmain_state,
    query_system_events_with, request_stop, resolve_wsl_distro, scan_path_executable_collisions,
    scan_path_executable_collisions_with, shell_execute_elevated, stop_requested,
    trim_current_process_idle_memory,
};
pub use sys_store_audit::{
    DriverStoreAuditReport, MsiAuditReport, OrphanedMsiItem, StaleDriverPkg,
    collect_active_class_inf_names, collect_registered_msi_packages, diff_orphaned_msi_files,
    query_driver_store_pkg_folder, scan_orphaned_msi_packages, scan_stale_driver_packages,
};
#[cfg(feature = "win32-tasks")]
pub use tasks::{
    MaintTaskSpec, MaintTaskTrigger, ScheduledTaskInfo, TaskRunState, build_default_task_specs,
    build_task_specs_with_digest, build_task_xml, delete_scheduled_task, ole_date_to_rfc3339,
    query_all_tasks, query_task, query_tasks_batch, query_user_and_custom_tasks, register_task_xml,
    resolve_catalog_templates, run_scheduled_task, set_scheduled_task_enabled, stop_scheduled_task,
    template_to_task_spec,
};
#[cfg(not(feature = "win32-tasks"))]
pub use tasks_lite::{
    ScheduledTaskInfo, TaskRunState, ole_date_to_rfc3339, query_tasks_batch,
    resolve_catalog_templates, run_scheduled_task,
};
pub use tz_lookup::{
    CountryRegionInfo, CountryRegionSpec, EnvTzBaseline, RuntimeTzCheckItem,
    ToolchainTzProbeReport, TzSyncRequest, apply_hkcu_env_tz, apply_locale_and_geo,
    country_code_to_region_info, evaluate_tz_conflicts, iana_to_windows_tz,
    probe_toolchain_timezone, probe_toolchain_timezone_with_runtimes,
    probe_toolchain_timezone_with_specs, query_current_tz_utc_bias_minutes,
    query_current_windows_tz, read_env_tz_baseline, read_hkcu_env_tz, read_tz_sync_request,
    resolve_country_geo_id_win32, resolve_country_region_info, resolve_iana_to_windows_tz,
    restore_env_tz_from_baseline, set_windows_tz, snapshot_current_env_tz_baseline,
    windows_tz_to_iana, write_env_tz_baseline, write_tz_sync_request,
};
pub use usn_journal::{
    DirChildMeta, MftArenaEntry, MftArenaIndex, MftEnumOptions, RefsDirWatcher, UsnDirtySummary,
    UsnDirtyTracker, UsnJournalHead, UsnTelemetryBatch, VolumeScanBackend,
    collapse_transient_dirty_prefix, enum_ntfs_mft_arena_with_opts, peek_cached_ntfs_mft_arena,
    query_dir_children_meta_batch, query_ntfs_usn_head, stat_mft_parent_dirs_batch,
};
pub use vhd_compact::{VhdCompactResult, compact_vhdx_native};
pub use win11_perception_ext::{
    VolumeTopologyCache, is_exclusive_fullscreen_active, is_racy_file_stamp,
    query_process_sequence_number,
};
#[cfg(feature = "win32-admin-com")]
pub use wmi_storage::{
    MmAgentStatus, PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo,
    configure_defender_exclusions_and_cpu, query_mmagent_status, query_physical_disks_health,
    query_video_controllers, query_volumes_devdrive_info,
};
pub use wof::{
    DEFAULT_LZX_MIN_BYTES, DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD, LzxCompressSummary, WofAlgorithm,
    WofBackingState, WofCompressOpts, WofCompressOutcome, compress_file_wof, compress_tree_wof,
    compress_tree_wof_with_skip_extensions, query_compact_os_status,
    query_volume_fs_flags_by_handle, query_wof_backing_state, sample_shannon_entropy_windows,
    should_skip_lzx_file, should_skip_lzx_file_with_extra, should_skip_wof_file_with_entropy,
    sqlite_has_active_sidecar,
};
