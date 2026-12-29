mod arrays;
mod delta;
mod disk_ioctl;

use crate::os_env::with_wide_nul;
pub use delta::{MemCacheDelta, compute_mem_cache_delta};
pub use disk_ioctl::{DiskRawSample, discover_physical_drive_indices};
use disk_ioctl::{
    fill_native_mem_quick, open_physical_drive_handles, query_cached_disks_ioctl_into,
};
use maint_core::FastHashMap;
use maint_core::error::{MaintError, Result};
use windows_sys::Win32::System::Performance::{
    PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA, PDH_HCOUNTER, PDH_HQUERY, PDH_RAW_COUNTER,
    PdhAddEnglishCounterW, PdhCollectQueryData, PdhGetRawCounterValue, PdhOpenQueryW,
};

#[doc(hidden)]
pub use arrays::gpu_engine_bucket;
pub use arrays::{
    compute_engine_max_pct_with, compute_gpu_engine_max_pct,
    compute_gpu_engine_max_pct_excluding_luids, compute_npu_engine_max_pct_for_luids,
    parse_engine_bucket_luid,
};
pub(crate) use arrays::{decode_wide_ptr_ascii_or_string, fetch_pdh_array_into};

#[derive(Debug, Clone, Copy, Default)]
pub struct RawCounterSample {
    pub ts_100ns: u64,
    pub first: i64,
    pub second: i64,
    pub valid: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PerfSnapshot {
    pub mem_ts_100ns: u64,
    pub avail_bytes: f64,
    pub standby_norm_bytes: f64,
    pub standby_res_bytes: f64,
    pub standby_core_bytes: f64,
    pub modified_bytes: f64,
    pub free_zero_bytes: f64,
    pub sys_cache_res_bytes: f64,
    pub pool_nonpaged_bytes: f64,
    pub pool_paged_bytes: f64,
    pub write_copies: i64,
    pub pages_input: i64,
    pub pages_output: i64,
    pub page_reads: i64,
    pub transition_faults: i64,
    pub cache_faults: i64,
    pub demand_zero_faults: i64,
    pub repurposed_pages: i64,
    pub copy_read_hits: i64,
    pub copy_read_base: i64,
    pub cpu_ts_100ns: u64,
    pub proc_time: i64,
    pub priv_time: i64,
    pub int_time: i64,
    pub dpc_time: i64,
    pub proc_perf: i64,
    pub proc_perf_base: i64,
    pub pcw_cur_mhz: Option<u32>,
    pub proc_queue_len: i64,
    pub ctx_switches: i64,
    pub gpu_dedicated_bytes: i64,
    pub gpu_shared_bytes: i64,
    pub gpu_engine_ticks: FastHashMap<String, (i64, u64)>,
    pub disks: FastHashMap<String, DiskRawSample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PdhCounterKey {
    SbNorm,
    SbRes,
    SbCore,
    ModList,
    FreeZero,
    Pin,
    Pout,
    Pread,
    Trans,
    Cfault,
    Dzfault,
    Repurp,
    Wcopy,
    CopyHit,
    CpuTime,
    CpuPriv,
    CpuInt,
    CpuDpc,
    CpuPerf,
    QLen,
    CtxSw,
    GpuDed,
    GpuShr,
    GpuEngineUtil,
    DiskIdle,
    DiskReadBytes,
    DiskWriteBytes,
    DiskReadLat,
    DiskWriteLat,
    DiskQueueLen,
}

const BASE_COUNTERS: &[(PdhCounterKey, &str, bool)] = &[
    (
        PdhCounterKey::SbNorm,
        r"\Memory\Standby Cache Normal Priority Bytes",
        false,
    ),
    (
        PdhCounterKey::SbRes,
        r"\Memory\Standby Cache Reserve Bytes",
        false,
    ),
    (
        PdhCounterKey::SbCore,
        r"\Memory\Standby Cache Core Bytes",
        false,
    ),
    (
        PdhCounterKey::ModList,
        r"\Memory\Modified Page List Bytes",
        false,
    ),
    (
        PdhCounterKey::FreeZero,
        r"\Memory\Free & Zero Page List Bytes",
        false,
    ),
    (PdhCounterKey::Pin, r"\Memory\Pages Input/sec", false),
    (PdhCounterKey::Pout, r"\Memory\Pages Output/sec", false),
    (PdhCounterKey::Pread, r"\Memory\Page Reads/sec", false),
    (
        PdhCounterKey::Trans,
        r"\Memory\Transition Faults/sec",
        false,
    ),
    (PdhCounterKey::Cfault, r"\Memory\Cache Faults/sec", false),
    (
        PdhCounterKey::Dzfault,
        r"\Memory\Demand Zero Faults/sec",
        false,
    ),
    (
        PdhCounterKey::Repurp,
        r"\Memory\Transition Pages RePurposed/sec",
        false,
    ),
    (PdhCounterKey::Wcopy, r"\Memory\Write Copies/sec", false),
    (PdhCounterKey::CopyHit, r"\Cache\Copy Read Hits %", false),
    (
        PdhCounterKey::GpuDed,
        r"\GPU Adapter Memory(*)\Dedicated Usage",
        true,
    ),
    (
        PdhCounterKey::GpuShr,
        r"\GPU Adapter Memory(*)\Shared Usage",
        true,
    ),
];
const CPU_TIME_COUNTER: (PdhCounterKey, &str, bool) = (
    PdhCounterKey::CpuTime,
    r"\Processor Information(_Total)\% Processor Time",
    false,
);
const CPU_CORE_COUNTERS: &[(PdhCounterKey, &str, bool)] = &[
    (
        PdhCounterKey::CpuPriv,
        r"\Processor Information(_Total)\% Privileged Time",
        false,
    ),
    (
        PdhCounterKey::CpuInt,
        r"\Processor Information(_Total)\% Interrupt Time",
        false,
    ),
    (
        PdhCounterKey::CpuDpc,
        r"\Processor Information(_Total)\% DPC Time",
        false,
    ),
];
const CPU_PERF_COUNTERS: &[(PdhCounterKey, &str, bool)] = &[
    (
        PdhCounterKey::CpuPerf,
        r"\Processor Information(_Total)\% Processor Performance",
        false,
    ),
    (
        PdhCounterKey::QLen,
        r"\System\Processor Queue Length",
        false,
    ),
    (PdhCounterKey::CtxSw, r"\System\Context Switches/sec", false),
];
const DISK_COUNTERS: &[(PdhCounterKey, &str, bool)] = &[
    (
        PdhCounterKey::DiskIdle,
        r"\PhysicalDisk(*)\% Idle Time",
        true,
    ),
    (
        PdhCounterKey::DiskReadBytes,
        r"\PhysicalDisk(*)\Disk Read Bytes/sec",
        true,
    ),
    (
        PdhCounterKey::DiskWriteBytes,
        r"\PhysicalDisk(*)\Disk Write Bytes/sec",
        true,
    ),
    (
        PdhCounterKey::DiskReadLat,
        r"\PhysicalDisk(*)\Avg. Disk sec/Read",
        true,
    ),
    (
        PdhCounterKey::DiskWriteLat,
        r"\PhysicalDisk(*)\Avg. Disk sec/Write",
        true,
    ),
    (
        PdhCounterKey::DiskQueueLen,
        r"\PhysicalDisk(*)\Current Disk Queue Length",
        true,
    ),
];
const GPU_ENGINE_COUNTER: (PdhCounterKey, &str, bool) = (
    PdhCounterKey::GpuEngineUtil,
    r"\GPU Engine(*)\Utilization Percentage",
    true,
);

/// RAII PDH Query wrapper calling `PdhOpenQueryW` + `PdhAddEnglishCounterW` (locale-independent),
/// paired with direct NT syscall CPU (`NtQuerySystemInformation(8)`), `GetPerformanceInfo`/`GlobalMemoryStatusEx`
/// memory counters, and `IOCTL_DISK_PERFORMANCE` (when permitted at current IL) to eliminate heavy PDH lookups.
pub struct PdhSampler {
    query: PDH_HQUERY,
    counters: Vec<(PdhCounterKey, PDH_HCOUNTER, bool)>,
    native_cpu: bool,
    native_disks: Vec<(u32, crate::os_env::OwnedWinHandle)>,
    pcw_freq: Option<std::sync::Mutex<crate::pcw_clock::PcwCpuFreqSampler>>,
}

// SAFETY: `PDH_HQUERY`/`PDH_HCOUNTER` handles are valid across threads when access is strictly
// serialized behind a `Mutex` (caller synchronization guaranteed by `Mutex<Option<PdhSampler>>`).
unsafe impl Send for PdhSampler {}

impl Drop for PdhSampler {
    fn drop(&mut self) {
        crate::handles::close_pdh_query(self.query);
    }
}

impl PdhSampler {
    pub fn open_system_monitor(include_cpu_and_disk: bool) -> Result<Self> {
        Self::open_system_monitor_with_opts(include_cpu_and_disk, false)
    }

    /// Open a PDH monitor query with optional on-demand `\GPU Engine(*)\Utilization Percentage` counters.
    pub fn open_system_monitor_with_opts(
        include_cpu_and_disk: bool,
        include_gpu_engine: bool,
    ) -> Result<Self> {
        let mut query: PDH_HQUERY = std::ptr::null_mut();
        // SAFETY: output pointer is valid stack location; null datasource selects live system.
        let status = unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) };
        if status != 0 || query.is_null() {
            return Err(MaintError::Win32 {
                api: "PdhOpenQueryW",
                code: status,
                detail: "failed to open PDH query".to_owned(),
            });
        }
        let native_cpu = super::os_cpu::query_cpu_perf_nt().is_some();
        let native_disks_vec = if include_cpu_and_disk {
            let indices = discover_physical_drive_indices();
            open_physical_drive_handles(&indices)
        } else {
            Vec::new()
        };
        let native_disks = !native_disks_vec.is_empty();

        let pcw_freq = if include_cpu_and_disk {
            crate::pcw_clock::PcwCpuFreqSampler::open().map(std::sync::Mutex::new)
        } else {
            None
        };
        let mut paths: Vec<(PdhCounterKey, &'static str, bool)> = Vec::with_capacity(
            BASE_COUNTERS.len()
                + 1
                + CPU_CORE_COUNTERS.len()
                + CPU_PERF_COUNTERS.len()
                + DISK_COUNTERS.len()
                + 1,
        );
        paths.extend_from_slice(BASE_COUNTERS);
        if !native_cpu {
            paths.push(CPU_TIME_COUNTER);
        }
        if include_cpu_and_disk {
            if !native_cpu {
                paths.extend_from_slice(CPU_CORE_COUNTERS);
            }
            for item in CPU_PERF_COUNTERS {
                if item.0 == PdhCounterKey::CpuPerf && pcw_freq.is_some() {
                    continue;
                }
                paths.push(*item);
            }
            if !native_disks {
                paths.extend_from_slice(DISK_COUNTERS);
            }
        }
        if include_gpu_engine {
            paths.push(GPU_ENGINE_COUNTER);
        }

        let mut counters = Vec::with_capacity(paths.len());
        for (key, path, is_arr) in paths {
            let mut ch: PDH_HCOUNTER = std::ptr::null_mut();
            let rc = with_wide_nul(path, |wp| {
                // SAFETY: valid query handle and NUL-terminated English counter path.
                unsafe { PdhAddEnglishCounterW(query, wp, 0, &mut ch) }
            });
            if rc == 0 && !ch.is_null() {
                counters.push((key, ch, is_arr));
            }
        }
        Ok(Self {
            query,
            counters,
            native_cpu,
            native_disks: native_disks_vec,
            pcw_freq,
        })
    }

    pub fn collect(&self) -> Result<PerfSnapshot> {
        // SAFETY: `self.query` is a valid open `PDH_HQUERY`.
        let rc = unsafe { PdhCollectQueryData(self.query) };
        if rc != 0 {
            return Err(MaintError::Win32 {
                api: "PdhCollectQueryData",
                code: rc,
                detail: "collect failed".to_owned(),
            });
        }
        let mut snap = PerfSnapshot::default();
        if self.native_cpu
            && let Some(cpu) = super::os_cpu::query_cpu_perf_nt()
        {
            snap.cpu_ts_100ns = cpu.ts_100ns;
            snap.proc_time = cpu.idle_100ns;
            snap.priv_time = cpu.priv_100ns;
            snap.int_time = cpu.int_100ns;
            snap.dpc_time = cpu.dpc_100ns;
        }
        if !self.native_disks.is_empty() {
            query_cached_disks_ioctl_into(&self.native_disks, &mut snap.disks);
        }
        if let Some(ref mtx) = self.pcw_freq
            && let Ok(mut pcw) = mtx.lock()
        {
            snap.pcw_cur_mhz = pcw.sample_total_mhz();
        }
        let mut scratch = maint_core::global_aligned_u64_pool().acquire();
        for &(key, ch, is_arr) in &self.counters {
            if is_arr {
                match key {
                    PdhCounterKey::GpuDed => {
                        snap.gpu_dedicated_bytes = arrays::collect_sum_array(ch, &mut scratch)
                    }
                    PdhCounterKey::GpuShr => {
                        snap.gpu_shared_bytes = arrays::collect_sum_array(ch, &mut scratch)
                    }
                    PdhCounterKey::GpuEngineUtil => arrays::collect_gpu_engine_array(
                        ch,
                        &mut scratch,
                        &mut snap.gpu_engine_ticks,
                    ),
                    _ => arrays::collect_disk_array(key, ch, &mut scratch, &mut snap.disks),
                }
                continue;
            }
            let r = read_raw_scalar(ch);
            if !r.valid {
                continue;
            }
            match key {
                PdhCounterKey::SbNorm => {
                    snap.standby_norm_bytes = r.first as f64;
                    if snap.mem_ts_100ns == 0 {
                        snap.mem_ts_100ns = r.ts_100ns;
                    }
                }
                PdhCounterKey::SbRes => snap.standby_res_bytes = r.first as f64,
                PdhCounterKey::SbCore => snap.standby_core_bytes = r.first as f64,
                PdhCounterKey::ModList => snap.modified_bytes = r.first as f64,
                PdhCounterKey::FreeZero => snap.free_zero_bytes = r.first as f64,
                PdhCounterKey::Pin => snap.pages_input = r.first,
                PdhCounterKey::Pout => snap.pages_output = r.first,
                PdhCounterKey::Pread => snap.page_reads = r.first,
                PdhCounterKey::Trans => snap.transition_faults = r.first,
                PdhCounterKey::Cfault => snap.cache_faults = r.first,
                PdhCounterKey::Dzfault => snap.demand_zero_faults = r.first,
                PdhCounterKey::Repurp => snap.repurposed_pages = r.first,
                PdhCounterKey::Wcopy => snap.write_copies = r.first,
                PdhCounterKey::CopyHit => {
                    snap.copy_read_hits = r.first;
                    snap.copy_read_base = r.second;
                }
                PdhCounterKey::CpuTime => {
                    snap.proc_time = r.first;
                    snap.cpu_ts_100ns = r.ts_100ns;
                }
                PdhCounterKey::CpuPriv => snap.priv_time = r.first,
                PdhCounterKey::CpuInt => snap.int_time = r.first,
                PdhCounterKey::CpuDpc => snap.dpc_time = r.first,
                PdhCounterKey::CpuPerf => {
                    snap.proc_perf = r.first;
                    snap.proc_perf_base = r.second;
                }
                PdhCounterKey::QLen => snap.proc_queue_len = r.first,
                PdhCounterKey::CtxSw => snap.ctx_switches = r.first,
                _ => {}
            }
        }
        fill_native_mem_quick(&mut snap);
        Ok(snap)
    }
}

fn read_raw_scalar(ch: PDH_HCOUNTER) -> RawCounterSample {
    let mut ctype = 0u32;
    // SAFETY: `PDH_RAW_COUNTER` is a plain C struct safely zero-initialized before FFI write.
    let mut raw: PDH_RAW_COUNTER = unsafe { std::mem::zeroed() };
    // SAFETY: `ch` is a valid counter handle belonging to active query.
    let rc = unsafe { PdhGetRawCounterValue(ch, &mut ctype, &mut raw) };
    if rc != 0 || (raw.CStatus != PDH_CSTATUS_VALID_DATA && raw.CStatus != PDH_CSTATUS_NEW_DATA) {
        return RawCounterSample::default();
    }
    let ts = ((raw.TimeStamp.dwHighDateTime as u64) << 32) | (raw.TimeStamp.dwLowDateTime as u64);
    RawCounterSample {
        ts_100ns: ts,
        first: raw.FirstValue,
        second: raw.SecondValue,
        valid: true,
    }
}
