mod memory_payload;
mod process_telemetry;

use super::runner::AuditScope;
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_win32::memory_pdh::{
    CpuHwInfo, MemCacheDelta, MemoryCompressionStats, OsMemoryQuick, PdhSampler, PerfSnapshot,
    ProcessTableSoA, SystemMemoryListStats, compute_mem_cache_delta, query_cpu_hardware_info,
    query_hybrid_cpu_topology, query_memory_compression_stats, query_os_memory_quick,
    query_qpc_uses_invariant_tsc, query_system_memory_lists, query_windows_build,
    snapshot_processes_soa,
};
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::sys_info::{
    query_hiberboot_enabled, query_os_boot_and_uptime, query_pagefile_usage, query_sysmain_state,
};
use maint_win32::wmi_storage::{
    PhysicalDiskHealth, VideoAdapterStatus, query_physical_disks_health,
};
use maint_win32::{query_gpu_power_states, query_video_adapters_fast};
use std::time::{Duration, Instant};

pub(in crate::audit) use memory_payload::build_memory_telemetry_value;
pub use process_telemetry::{GhostCommitRow, HandleLeakRow};
pub(in crate::audit) use process_telemetry::{
    ProcessTelemetrySummary, summarize_process_telemetry,
};

/// Raw + sampled hardware and PDH counter snapshot collected concurrently.
pub(super) struct HardwareSample {
    pub procs_soa: ProcessTableSoA,
    pub cpu_hw: CpuHwInfo,
    pub adapters_v: Vec<VideoAdapterStatus>,
    pub phys_disks: Vec<PhysicalDiskHealth>,
    pub nv: Option<NvidiaTelemetry>,
    pub metrics: CpuDiskMetrics,
    pub os_mem: OsMemoryQuick,
    pub mem_lists: Option<SystemMemoryListStats>,
    pub boot_utc: UtcTimestamp,
    pub up_hr: f64,
    pub pf_used_mb: u64,
    pub pf_peak_mb: u64,
    pub hiberboot: u32,
    pub sysmain: String,
    pub mc_delta: MemCacheDelta,
    pub os_build: Option<u32>,
    pub qpc_invariant_tsc: Option<bool>,
    pub hybrid_cpu: maint_core::HybridCpuTopology,
    pub compression: Option<MemoryCompressionStats>,
    pub dgpu_sleep_skipped: bool,
}

/// CPU, DPC/interrupt, context-switch, and disk latency summary computed from PDH deltas.
pub(super) struct CpuDiskMetrics {
    pub load_pct: f64,
    pub kernel_pct: f64,
    pub intr_pct: f64,
    pub dpc_pct: f64,
    pub q_len: i64,
    pub ctx_s: u64,
    pub cur_mhz: u32,
    pub clk_ratio: f64,
    pub max_busy: f64,
    pub max_q: u32,
    pub max_lat: f64,
}

struct RawProbeBundle {
    t0: Option<PerfSnapshot>,
    t1: Option<PerfSnapshot>,
    procs_soa: ProcessTableSoA,
    cpu_hw: CpuHwInfo,
    adapters_v: Vec<VideoAdapterStatus>,
    phys_disks: Vec<PhysicalDiskHealth>,
    nv: Option<NvidiaTelemetry>,
    mem_lists: Option<SystemMemoryListStats>,
    os_build: Option<u32>,
    qpc_invariant_tsc: Option<bool>,
    hybrid_cpu: maint_core::HybridCpuTopology,
    compression: Option<MemoryCompressionStats>,
    dgpu_sleep_skipped: bool,
}

pub(super) fn collect_hardware_telemetry(
    scope: AuditScope,
    is_focused_domain: bool,
    policy: &Policy,
) -> maint_core::error::Result<HardwareSample> {
    let probe = if is_focused_domain {
        let p = if scope == AuditScope::Network {
            snapshot_processes_soa()
        } else {
            ProcessTableSoA::default()
        };
        RawProbeBundle {
            t0: None,
            t1: None,
            procs_soa: p,
            cpu_hw: CpuHwInfo::default(),
            adapters_v: Vec::new(),
            phys_disks: Vec::new(),
            nv: None,
            mem_lists: None,
            os_build: None,
            qpc_invariant_tsc: None,
            hybrid_cpu: maint_core::HybridCpuTopology::default(),
            compression: None,
            dgpu_sleep_skipped: false,
        }
    } else {
        sample_full_or_quick_parallel(
            scope == AuditScope::Full,
            policy.thresholds.resolved_gpu_temp_warn_celsius().max(1.0) as u32,
            policy.thresholds.resolved_vram_warn_percent(),
            policy.hardware_guard.skip_sleeping_dgpu_probes,
        )
    };

    let os_mem = query_os_memory_quick()?;
    let (boot_utc, _up_min, up_hr) = query_os_boot_and_uptime();
    let (pf_used_mb, pf_peak_mb, hiberboot, sysmain) = if is_focused_domain {
        (0u64, 0u64, 0u32, String::new())
    } else {
        let (pu, pp) = query_pagefile_usage();
        (
            pu,
            pp,
            query_hiberboot_enabled().unwrap_or(0),
            query_sysmain_state(),
        )
    };

    let mc_delta = match (&probe.t0, &probe.t1) {
        (Some(s0), Some(s1)) => compute_mem_cache_delta(
            s0,
            s1,
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
        _ => compute_mem_cache_delta(
            &PerfSnapshot::default(),
            &PerfSnapshot::default(),
            os_mem.available_gb,
            os_mem.commit_pct,
            &policy.runtime_monitoring,
        ),
    };
    let metrics = compute_cpu_disk_metrics(probe.t0.as_ref(), probe.t1.as_ref(), &probe.cpu_hw);

    Ok(HardwareSample {
        procs_soa: probe.procs_soa,
        cpu_hw: probe.cpu_hw,
        adapters_v: probe.adapters_v,
        phys_disks: probe.phys_disks,
        nv: probe.nv,
        metrics,
        os_mem,
        mem_lists: probe.mem_lists,
        boot_utc,
        up_hr,
        pf_used_mb,
        pf_peak_mb,
        hiberboot,
        sysmain,
        mc_delta,
        os_build: probe.os_build,
        qpc_invariant_tsc: probe.qpc_invariant_tsc,
        hybrid_cpu: probe.hybrid_cpu,
        compression: probe.compression,
        dgpu_sleep_skipped: probe.dgpu_sleep_skipped,
    })
}

fn sample_full_or_quick_parallel(
    is_full: bool,
    nvml_warn_temp_c: u32,
    nvml_warn_vram_pct: f64,
    skip_sleeping_dgpu_probes: bool,
) -> RawProbeBundle {
    let sample_ms = if is_full {
        maint_core::config::catalog::DEFAULT_PDH_SAMPLE_WINDOW_MS
    } else {
        maint_core::config::catalog::DEFAULT_PDH_FAST_SAMPLE_WINDOW_MS
    };
    let sys_dir = maint_win32::cached_system_root().to_path_buf();
    let nvml_present = sys_dir
        .join(maint_win32::constants::DLL_SYSTEM32_NVML)
        .is_file();
    let all_gpus_sleeping = if skip_sleeping_dgpu_probes {
        let states = query_gpu_power_states();
        !states.is_empty()
            && states
                .iter()
                .all(|(_, st)| *st == maint_core::GpuPowerState::LowPowerSleep)
    } else {
        false
    };
    let sampler = PdhSampler::open_system_monitor_with_opts(
        true,
        (is_full || !nvml_present) && !all_gpus_sleeping,
    )
    .ok();
    let t0 = sampler.as_ref().and_then(|s| s.collect().ok());
    let window_start = Instant::now();
    let (procs_soa, cpu_hw, adapters_v, phys_disks, nv, mem_lists, compression) =
        std::thread::scope(|scope| {
            let h_procs = scope.spawn(snapshot_processes_soa);
            let h_cpu = scope.spawn(query_cpu_hardware_info);
            let h_vid = scope.spawn(query_video_adapters_fast);
            let h_disk = scope.spawn(query_physical_disks_health);
            let h_nv = scope.spawn(move || {
                if all_gpus_sleeping {
                    None
                } else {
                    maint_win32::nvml::query_nvidia_nvml_with_thresholds(
                        nvml_warn_temp_c,
                        nvml_warn_vram_pct,
                    )
                }
            });
            let h_lists = scope.spawn(query_system_memory_lists);
            let h_comp = scope.spawn(query_memory_compression_stats);
            (
                h_procs.join().unwrap_or_default(),
                h_cpu.join().unwrap_or_default(),
                h_vid.join().unwrap_or_default(),
                h_disk.join().unwrap_or_default(),
                h_nv.join().unwrap_or(None),
                h_lists.join().unwrap_or(None),
                h_comp.join().unwrap_or(None),
            )
        });
    let os_build = query_windows_build();
    let qpc_invariant_tsc = query_qpc_uses_invariant_tsc();
    let hybrid_cpu = query_hybrid_cpu_topology();

    if t0.is_some() {
        let target = Duration::from_millis(sample_ms);
        let elapsed = window_start.elapsed();
        if elapsed < target {
            std::thread::sleep(target - elapsed);
        }
    }
    let t1 = sampler.as_ref().and_then(|s| s.collect().ok());
    RawProbeBundle {
        t0,
        t1,
        procs_soa,
        cpu_hw,
        adapters_v,
        phys_disks,
        nv,
        mem_lists,
        os_build,
        qpc_invariant_tsc,
        hybrid_cpu,
        compression,
        dgpu_sleep_skipped: all_gpus_sleeping,
    }
}

fn compute_cpu_disk_metrics(
    t0: Option<&PerfSnapshot>,
    t1: Option<&PerfSnapshot>,
    cpu_hw: &CpuHwInfo,
) -> CpuDiskMetrics {
    let (Some(s0), Some(s1)) = (t0, t1) else {
        return CpuDiskMetrics {
            load_pct: 0.0,
            kernel_pct: 0.0,
            intr_pct: 0.0,
            dpc_pct: 0.0,
            q_len: 0,
            ctx_s: 0,
            cur_mhz: cpu_hw.max_mhz,
            clk_ratio: round_n(
                f64::from(cpu_hw.max_mhz) / f64::from(cpu_hw.max_mhz.max(1)),
                2,
            ),
            max_busy: 0.0,
            max_q: 0,
            max_lat: 0.0,
        };
    };
    if s1.cpu_ts_100ns <= s0.cpu_ts_100ns {
        return CpuDiskMetrics {
            load_pct: 0.0,
            kernel_pct: 0.0,
            intr_pct: 0.0,
            dpc_pct: 0.0,
            q_len: 0,
            ctx_s: 0,
            cur_mhz: cpu_hw.max_mhz,
            clk_ratio: 1.0,
            max_busy: 0.0,
            max_q: 0,
            max_lat: 0.0,
        };
    }

    let dt_100ns = (s1.cpu_ts_100ns - s0.cpu_ts_100ns) as f64;
    let dt_s = dt_100ns / 10_000_000.0;
    let load_pct = round_n(
        (100.0 * (1.0 - (s1.proc_time - s0.proc_time).max(0) as f64 / dt_100ns)).clamp(0.0, 100.0),
        1,
    );
    let kernel_pct = round_n(
        ((s1.priv_time - s0.priv_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let intr_pct = round_n(
        ((s1.int_time - s0.int_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let dpc_pct = round_n(
        ((s1.dpc_time - s0.dpc_time).max(0) as f64 / dt_100ns * 100.0).clamp(0.0, 100.0),
        1,
    );
    let cur_mhz = s1.pcw_cur_mhz.unwrap_or_else(|| {
        let perf_b = (s1.proc_perf_base - s0.proc_perf_base).max(0) as f64;
        let perf_n = (s1.proc_perf - s0.proc_perf).max(0) as f64;
        if perf_b > 0.0 {
            ((perf_n / perf_b / 100.0) * f64::from(cpu_hw.max_mhz)) as u32
        } else {
            cpu_hw.max_mhz
        }
    });
    let ctx_s =
        ((s1.ctx_switches.max(s0.ctx_switches) - s0.ctx_switches) as f64 / dt_s.max(0.05)) as u64;

    let mut max_busy = 0.0_f64;
    let mut max_q = 0u32;
    let mut max_lat = 0.0_f64;
    for (dname, d1) in &s1.disks {
        if let Some(d0) = s0.disks.get(dname) {
            let d_ts = d1.ts_100ns.saturating_sub(d0.ts_100ns) as f64;
            if d_ts > 0.0 {
                let idle_d = (d1.idle_100ns - d0.idle_100ns).max(0) as f64;
                let busy = round_n((100.0 * (1.0 - idle_d / d_ts)).clamp(0.0, 100.0), 1);
                max_busy = max_busy.max(busy);
            }
            let rb = (d1.avg_read_base - d0.avg_read_base).max(0) as f64;
            let wb = (d1.avg_write_base - d0.avg_write_base).max(0) as f64;
            let r_ms = if rb > 0.0 {
                (d1.avg_read_ticks - d0.avg_read_ticks).max(0) as f64 / rb / 10_000.0
            } else {
                0.0
            };
            let w_ms = if wb > 0.0 {
                (d1.avg_write_ticks - d0.avg_write_ticks).max(0) as f64 / wb / 10_000.0
            } else {
                0.0
            };
            max_lat = max_lat.max(round_n(r_ms.max(w_ms), 2));
        }
        max_q = max_q.max(d1.queue_len.max(0) as u32);
    }

    CpuDiskMetrics {
        load_pct,
        kernel_pct,
        intr_pct,
        dpc_pct,
        q_len: s1.proc_queue_len.max(0),
        ctx_s,
        cur_mhz,
        clk_ratio: round_n(f64::from(cur_mhz) / f64::from(cpu_hw.max_mhz.max(1)), 2),
        max_busy,
        max_q,
        max_lat,
    }
}
