use super::HardwareSample;
use super::process_telemetry::{
    GhostCommitRow, HandleLeakRow, HeavyWorkerDetailRow, HeavyWorkerFamilyRow,
    ProcessTelemetrySummary, RuntimeFamilyRow,
};
use maint_core::math::round_n;
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
struct MemoryStandbyLists {
    #[serde(rename = "standbyPriorityMb")]
    standby_priority_mb: [f64; 8],
    #[serde(rename = "lowPriorityStandbyGb")]
    low_priority_standby_gb: f64,
    #[serde(rename = "highPriorityStandbyGb")]
    high_priority_standby_gb: f64,
}

#[derive(Serialize)]
struct CompressionStorePayload {
    #[serde(rename = "storePid")]
    store_pid: u32,
    #[serde(rename = "totalDataCompressedMb")]
    total_data_compressed_mb: f64,
    #[serde(rename = "totalCompressedSizeMb")]
    total_compressed_size_mb: f64,
    #[serde(rename = "compressionRatio")]
    compression_ratio: Option<f64>,
}

#[derive(Serialize)]
struct Win11PerceptionPayload {
    #[serde(rename = "osBuild")]
    os_build: Option<u32>,
    #[serde(rename = "qpcInvariantTsc")]
    qpc_invariant_tsc: Option<bool>,
    #[serde(rename = "hybridCpu")]
    hybrid_cpu: maint_core::HybridCpuTopology,
    #[serde(rename = "dgpuSleepSkipped")]
    dgpu_sleep_skipped: bool,
    #[serde(rename = "compressionStore", skip_serializing_if = "Option::is_none")]
    compression_store: Option<CompressionStorePayload>,
}

#[derive(Serialize)]
struct MemoryAuditTelemetry<'a> {
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: String,
    #[serde(rename = "uptimeHours")]
    uptime_hours: f64,
    #[serde(rename = "totalGb")]
    total_gb: f64,
    #[serde(rename = "usedGb")]
    used_gb: f64,
    #[serde(rename = "freeGb")]
    free_gb: f64,
    #[serde(rename = "availableGb")]
    available_gb: f64,
    #[serde(rename = "standbyGb")]
    standby_gb: f64,
    #[serde(rename = "standbyCoreMb")]
    standby_core_mb: f64,
    #[serde(rename = "standbySqueezed")]
    standby_squeezed: bool,
    #[serde(rename = "freeZeroGb")]
    free_zero_gb: f64,
    #[serde(rename = "modifiedMb")]
    modified_mb: f64,
    #[serde(rename = "sysCacheMb")]
    sys_cache_mb: f64,
    #[serde(rename = "compMb")]
    comp_mb: f64,
    #[serde(rename = "pagesInputPerSec")]
    pages_input_per_sec: f64,
    #[serde(rename = "pagesOutputPerSec")]
    pages_output_per_sec: f64,
    #[serde(rename = "pageReadsPerSec")]
    page_reads_per_sec: f64,
    #[serde(rename = "transFaultsPerSec")]
    trans_faults_per_sec: f64,
    #[serde(rename = "repurposedPerSec")]
    repurposed_per_sec: f64,
    #[serde(rename = "softFaultHitPct")]
    soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "softFaultBootPct")]
    soft_fault_boot_pct: Option<f64>,
    #[serde(rename = "copyReadHitPct")]
    copy_read_hit_pct: Option<f64>,
    #[serde(rename = "copyReadHitDeltaPct")]
    copy_read_hit_delta_pct: Option<f64>,
    #[serde(rename = "copyReadBootPct")]
    copy_read_boot_pct: Option<f64>,
    #[serde(rename = "copyReadActive")]
    copy_read_active: bool,
    #[serde(rename = "copyReadOpsPerSec")]
    copy_read_ops_per_sec: f64,
    #[serde(rename = "cacheRegime")]
    cache_regime: &'a str,
    #[serde(rename = "pagefileUsedMb")]
    pagefile_used_mb: u64,
    #[serde(rename = "pagefilePeakMb")]
    pagefile_peak_mb: u64,
    #[serde(rename = "sysMainState")]
    sys_main_state: &'a str,
    #[serde(rename = "commitGb")]
    commit_gb: f64,
    #[serde(rename = "commitLimitGb")]
    commit_limit_gb: f64,
    #[serde(rename = "commitPct")]
    commit_pct: f64,
    #[serde(rename = "nonPagedGb")]
    non_paged_gb: f64,
    #[serde(rename = "pagedGb")]
    paged_gb: f64,
    #[serde(rename = "procPrivSumGb")]
    proc_priv_sum_gb: f64,
    #[serde(rename = "procWsSumGb")]
    proc_ws_sum_gb: f64,
    #[serde(rename = "hiberbootEnabled")]
    hiberboot_enabled: u32,
    #[serde(rename = "totalProcs")]
    total_procs: usize,
    #[serde(rename = "bootWinProcs")]
    boot_win_procs: usize,
    #[serde(rename = "coreBootPrivGb")]
    core_boot_priv_gb: f64,
    #[serde(rename = "earlyAppPrivGb")]
    early_app_priv_gb: f64,
    #[serde(rename = "bootWinPrivGb")]
    boot_win_priv_gb: f64,
    #[serde(rename = "bootWinWsGb")]
    boot_win_ws_gb: f64,
    #[serde(rename = "runtimeTopFamilies")]
    runtime_top_families: &'a [RuntimeFamilyRow],
    #[serde(rename = "heavyWorkerFamilies")]
    heavy_worker_families: &'a [HeavyWorkerFamilyRow],
    #[serde(rename = "heavyWorkerDetails")]
    heavy_worker_details: &'a [HeavyWorkerDetailRow],
    #[serde(rename = "ghostCommits")]
    ghost_commits: &'a [GhostCommitRow],
    #[serde(rename = "handleLeaks")]
    handle_leaks: &'a [HandleLeakRow],
    healthy: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    standby_lists: Option<MemoryStandbyLists>,
    #[serde(rename = "win11Perception", skip_serializing_if = "Option::is_none")]
    win11_perception: Option<Win11PerceptionPayload>,
}

/// Build the memory/boot telemetry JSON object for the audit report.
pub(in crate::audit) fn build_memory_telemetry_value(
    hw: &HardwareSample,
    pt: &ProcessTelemetrySummary,
    total_procs: usize,
) -> Value {
    let payload = MemoryAuditTelemetry {
        boot_time_utc: hw.boot_utc.to_iso_z(),
        uptime_hours: hw.up_hr,
        total_gb: hw.os_mem.total_gb,
        used_gb: hw.os_mem.used_gb,
        free_gb: hw.os_mem.available_gb,
        available_gb: hw.mc_delta.available_gb,
        standby_gb: hw.mc_delta.standby_gb,
        standby_core_mb: hw.mc_delta.standby_core_mb,
        standby_squeezed: hw.mc_delta.standby_squeezed,
        free_zero_gb: hw.mc_delta.free_zero_gb,
        modified_mb: hw.mc_delta.modified_mb,
        sys_cache_mb: hw.mc_delta.sys_cache_mb,
        comp_mb: pt.comp_mb,
        pages_input_per_sec: hw.mc_delta.pages_input_per_sec,
        pages_output_per_sec: hw.mc_delta.pages_output_per_sec,
        page_reads_per_sec: hw.mc_delta.page_reads_per_sec,
        trans_faults_per_sec: hw.mc_delta.trans_faults_per_sec,
        repurposed_per_sec: hw.mc_delta.repurposed_per_sec,
        soft_fault_hit_pct: hw.mc_delta.soft_fault_hit_pct,
        soft_fault_boot_pct: hw.mc_delta.soft_fault_boot_pct,
        copy_read_hit_pct: hw.mc_delta.copy_read_hit_pct,
        copy_read_hit_delta_pct: hw.mc_delta.copy_read_hit_delta_pct,
        copy_read_boot_pct: hw.mc_delta.copy_read_boot_pct,
        copy_read_active: hw.mc_delta.copy_read_active,
        copy_read_ops_per_sec: hw.mc_delta.copy_read_ops_per_sec,
        cache_regime: &hw.mc_delta.cache_regime,
        pagefile_used_mb: hw.pf_used_mb,
        pagefile_peak_mb: hw.pf_peak_mb,
        sys_main_state: &hw.sysmain,
        commit_gb: hw.os_mem.commit_gb,
        commit_limit_gb: hw.os_mem.commit_limit_gb,
        commit_pct: hw.os_mem.commit_pct,
        non_paged_gb: hw.os_mem.non_paged_gb,
        paged_gb: hw.os_mem.paged_gb,
        proc_priv_sum_gb: round_n(pt.proc_priv_sum / 1024.0, 2),
        proc_ws_sum_gb: round_n(pt.proc_ws_sum / 1024.0, 2),
        hiberboot_enabled: hw.hiberboot,
        total_procs,
        boot_win_procs: pt.boot_cnt,
        core_boot_priv_gb: pt.core_boot_gb,
        early_app_priv_gb: pt.early_app_gb,
        boot_win_priv_gb: round_n(pt.core_boot_gb + pt.early_app_gb, 2),
        boot_win_ws_gb: round_n(pt.boot_ws / 1024.0, 2),
        runtime_top_families: &pt.rt_families,
        heavy_worker_families: &pt.heavy_worker_families,
        heavy_worker_details: &pt.heavy_worker_details,
        ghost_commits: &pt.ghost_commits,
        handle_leaks: &pt.handle_leaks,
        healthy: true,
        standby_lists: hw.mem_lists.as_ref().map(|ml| MemoryStandbyLists {
            standby_priority_mb: ml.standby_priority_mb,
            low_priority_standby_gb: ml.low_priority_standby_gb,
            high_priority_standby_gb: ml.high_priority_standby_gb,
        }),
        win11_perception: hw.os_build.map(|_| Win11PerceptionPayload {
            os_build: hw.os_build,
            qpc_invariant_tsc: hw.qpc_invariant_tsc,
            hybrid_cpu: hw.hybrid_cpu,
            dgpu_sleep_skipped: hw.dgpu_sleep_skipped,
            compression_store: hw.compression.map(|c| CompressionStorePayload {
                store_pid: c.store_pid,
                total_data_compressed_mb: round_n(
                    c.total_data_compressed_bytes as f64 / 1_048_576.0,
                    1,
                ),
                total_compressed_size_mb: round_n(
                    c.total_compressed_size_bytes as f64 / 1_048_576.0,
                    1,
                ),
                compression_ratio: c.compression_ratio.map(|r| round_n(r, 3)),
            }),
        }),
    };
    maint_core::to_json_value(&payload).unwrap_or_default()
}
