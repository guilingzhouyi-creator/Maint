pub mod basic_roster;
pub mod os_cpu;
pub mod os_cpu_lists;
pub mod os_cpu_power;
pub mod pdh_sampler;
pub mod proc_identity;
pub mod processes;
pub mod win11_sense;

pub use basic_roster::{
    BasicProcessRosterEntry, HostPerceptionSnapshot, query_basic_process_roster,
    query_host_perception_snapshot,
};
pub use os_cpu::{
    CpuHwInfo, NtCpuPerfTotals, OsMemoryQuick, PowerAndIdleStatus, StandbyRescueDecision,
    StandbyRescueSkipReason, SystemMemoryListStats, combine_physical_memory_pages,
    evaluate_low_priority_standby_rescue, purge_low_priority_standby_list, query_cpu_hardware_info,
    query_cpu_perf_nt, query_os_memory_quick, query_power_and_idle_status,
    query_system_memory_lists, read_kuser_interrupt_time_ms, trim_process_working_set,
    trim_process_working_set_measured,
};
pub use pdh_sampler::{
    DiskRawSample, MemCacheDelta, PdhSampler, PerfSnapshot, RawCounterSample,
    compute_engine_max_pct_with, compute_gpu_engine_max_pct,
    compute_gpu_engine_max_pct_excluding_luids, compute_mem_cache_delta,
    compute_npu_engine_max_pct_for_luids, parse_engine_bucket_luid,
};
pub use proc_identity::{
    MemoryCompressionStats, check_process_instance_alive, query_handle_birth_ticks,
    query_memory_compression_stats, terminate_process_instance,
};
pub use processes::{
    ProcActivity, ProcPerfBaseline, ProcPerfRates, ProcessRowRef, ProcessTableSoA,
    any_process_matches_ci, compute_proc_perf_deltas_soa, find_matching_process_pids_ci,
    is_pid_alive_fast, match_process_names_dual_ci, query_pid_exe_path, query_process_command_line,
    query_visible_window_pids, snapshot_proc_perf_baseline, snapshot_process_io_bytes,
    snapshot_processes_soa, terminate_process_pid,
};
pub use win11_sense::{
    query_hybrid_cpu_topology, query_process_image_path_no_handle, query_process_is_frozen,
    query_process_power_state, query_qpc_uses_invariant_tsc, query_windows_build,
};
