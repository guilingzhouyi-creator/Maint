use maint_core::config::RuntimeMonCfg;
use maint_core::error::{MaintError, Result};
use std::collections::HashMap;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetRawCounterArrayW,
    PdhGetRawCounterValue, PdhOpenQueryW, PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA, PDH_RAW_COUNTER,
    PDH_RAW_COUNTER_ITEM_W,
};
use windows_sys::Win32::System::ProcessStatus::{
    GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLogicalProcessorInformation, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessIoCounters, GetProcessTimes, OpenProcess,
    QueryFullProcessImageNameW, TerminateProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

#[inline]
pub fn round_n(val: f64, digits: i32) -> f64 {
    let f = 10f64.powi(digits);
    (val * f).round() / f
}

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

#[derive(Debug, Clone, Default)]
pub struct OsMemoryQuick {
    pub total_gb: f64,
    pub available_gb: f64,
    pub used_gb: f64,
    pub commit_gb: f64,
    pub commit_limit_gb: f64,
    pub commit_pct: f64,
    pub non_paged_gb: f64,
    pub paged_gb: f64,
    pub pagefile_alloc_mb: u64,
    pub pagefile_used_mb: u64,
}

pub fn query_os_memory_quick() -> Result<OsMemoryQuick> {
    let mut ms = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `dwLength` initialized to exact struct size before calling `GlobalMemoryStatusEx`.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } == 0 {
        // SAFETY: immediate error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "GlobalMemoryStatusEx",
            code,
            detail: String::new(),
        });
    }

    let mut pi = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: `cb` initialized to exact `PERFORMANCE_INFORMATION` byte size.
    let pi_ok = unsafe { GetPerformanceInfo(&mut pi, pi.cb) } != 0;

    let g = 1073741824.0_f64;
    let total_gb = round_n(ms.ullTotalPhys as f64 / g, 2);
    let available_gb = round_n(ms.ullAvailPhys as f64 / g, 2);
    let used_gb = round_n((total_gb - available_gb).max(0.0), 2);
    let (commit_gb, commit_limit_gb, non_paged_gb, paged_gb) = if pi_ok && pi.PageSize > 0 {
        let ps = pi.PageSize as f64;
        (
            round_n((pi.CommitTotal as f64 * ps) / g, 2),
            round_n((pi.CommitLimit as f64 * ps) / g, 2),
            round_n((pi.KernelNonpaged as f64 * ps) / g, 2),
            round_n((pi.KernelPaged as f64 * ps) / g, 2),
        )
    } else {
        let tot_c = round_n(ms.ullTotalPageFile as f64 / g, 2);
        let avail_c = round_n(ms.ullAvailPageFile as f64 / g, 2);
        (round_n((tot_c - avail_c).max(0.0), 2), tot_c, 0.0, 0.0)
    };
    let commit_pct = if commit_limit_gb > 0.0 {
        round_n((commit_gb / commit_limit_gb) * 100.0, 1)
    } else {
        0.0
    };
    let pf_alloc_mb = if ms.ullTotalPageFile >= ms.ullTotalPhys {
        (ms.ullTotalPageFile - ms.ullTotalPhys) / (1024 * 1024)
    } else {
        0
    };

    Ok(OsMemoryQuick {
        total_gb,
        available_gb,
        used_gb,
        commit_gb,
        commit_limit_gb,
        commit_pct,
        non_paged_gb,
        paged_gb,
        pagefile_alloc_mb: pf_alloc_mb,
        pagefile_used_mb: 0,
    })
}

#[derive(Debug, Clone, Default)]
pub struct CpuHwInfo {
    pub name: String,
    pub cores: u32,
    pub logical_procs: u32,
    pub max_mhz: u32,
}

#[must_use]
pub fn query_cpu_hardware_info() -> CpuHwInfo {
    let mut name = "CPU".to_owned();
    let mut max_mhz = 0u32;
    if let Ok(hklm) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
    {
        if let Ok(s) = hklm.get_value::<String, _>("ProcessorNameString") {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                name = trimmed.to_owned();
            }
        }
        if let Ok(m) = hklm.get_value::<u32, _>("~MHz") {
            max_mhz = m;
        }
    }

    let (mut cores, mut logical) = (0u32, 0u32);
    let mut len = 0u32;
    // SAFETY: first call probes required byte buffer length.
    unsafe {
        let _ = GetLogicalProcessorInformation(std::ptr::null_mut(), &mut len);
    }
    if len > 0 {
        let elem_sz = std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>();
        let cap = (len as usize) / elem_sz.max(1) + 1;
        let mut buf: Vec<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> =
            vec![unsafe { std::mem::zeroed() }; cap];
        // SAFETY: `buf` holds `cap` zeroed `SYSTEM_LOGICAL_PROCESSOR_INFORMATION` structs and `len` matches byte capacity.
        if unsafe { GetLogicalProcessorInformation(buf.as_mut_ptr(), &mut len) } != 0 {
            let count = (len as usize) / elem_sz;
            for item in buf.iter().take(count) {
                if item.Relationship == 0 {
                    cores += 1;
                    logical += item.ProcessorMask.count_ones();
                }
            }
        }
    }
    let fallback_lp = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    if cores == 0 {
        cores = fallback_lp;
    }
    if logical == 0 {
        logical = fallback_lp;
    }
    CpuHwInfo {
        name,
        cores,
        logical_procs: logical,
        max_mhz,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RawCounterSample {
    pub ts_100ns: u64,
    pub first: i64,
    pub second: i64,
    pub valid: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DiskRawSample {
    pub name: String,
    pub idle_100ns: i64,
    pub ts_100ns: u64,
    pub read_bytes: i64,
    pub write_bytes: i64,
    pub avg_read_ticks: i64,
    pub avg_read_base: i64,
    pub avg_write_ticks: i64,
    pub avg_write_base: i64,
    pub queue_len: i64,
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
    pub proc_queue_len: i64,
    pub ctx_switches: i64,
    pub disks: HashMap<String, DiskRawSample>,
}

/// RAII PDH Query wrapper calling `PdhOpenQueryW` + `PdhAddEnglishCounterW` (locale-independent).
pub struct PdhSampler {
    query: PDH_HQUERY,
    counters: Vec<(&'static str, PDH_HCOUNTER, bool)>,
}

impl PdhSampler {
    pub fn open_system_monitor(include_cpu_and_disk: bool) -> Result<Self> {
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
        let mut paths: Vec<(&'static str, &'static str, bool)> = vec![
            ("avail", r"\Memory\Available Bytes", false),
            (
                "sb_norm",
                r"\Memory\Standby Cache Normal Priority Bytes",
                false,
            ),
            ("sb_res", r"\Memory\Standby Cache Reserve Bytes", false),
            ("sb_core", r"\Memory\Standby Cache Core Bytes", false),
            ("mod_list", r"\Memory\Modified Page List Bytes", false),
            ("free_zero", r"\Memory\Free & Zero Page List Bytes", false),
            ("sys_cache", r"\Memory\System Cache Resident Bytes", false),
            ("pin", r"\Memory\Pages Input/sec", false),
            ("pout", r"\Memory\Pages Output/sec", false),
            ("pread", r"\Memory\Page Reads/sec", false),
            ("trans", r"\Memory\Transition Faults/sec", false),
            ("cfault", r"\Memory\Cache Faults/sec", false),
            ("dzfault", r"\Memory\Demand Zero Faults/sec", false),
            ("repurp", r"\Memory\Transition Pages RePurposed/sec", false),
            ("copy_hit", r"\Cache\Copy Read Hits %", false),
        ];
        if include_cpu_and_disk {
            paths.extend_from_slice(&[
                (
                    "cpu_time",
                    r"\Processor Information(_Total)\% Processor Time",
                    false,
                ),
                (
                    "cpu_priv",
                    r"\Processor Information(_Total)\% Privileged Time",
                    false,
                ),
                (
                    "cpu_int",
                    r"\Processor Information(_Total)\% Interrupt Time",
                    false,
                ),
                (
                    "cpu_dpc",
                    r"\Processor Information(_Total)\% DPC Time",
                    false,
                ),
                (
                    "cpu_perf",
                    r"\Processor Information(_Total)\% Processor Performance",
                    false,
                ),
                ("q_len", r"\System\Processor Queue Length", false),
                ("ctx_sw", r"\System\Context Switches/sec", false),
                ("d_idle", r"\PhysicalDisk(*)\% Idle Time", true),
                ("d_rbytes", r"\PhysicalDisk(*)\Disk Read Bytes/sec", true),
                ("d_wbytes", r"\PhysicalDisk(*)\Disk Write Bytes/sec", true),
                ("d_rlat", r"\PhysicalDisk(*)\Avg. Disk sec/Read", true),
                ("d_wlat", r"\PhysicalDisk(*)\Avg. Disk sec/Write", true),
                (
                    "d_qlen",
                    r"\PhysicalDisk(*)\Current Disk Queue Length",
                    true,
                ),
            ]);
        }

        let mut counters = Vec::with_capacity(paths.len());
        for (key, path, is_arr) in paths {
            let wpath = to_wide_null(path);
            let mut ch: PDH_HCOUNTER = std::ptr::null_mut();
            // SAFETY: valid query handle and NUL-terminated English counter path.
            let rc = unsafe { PdhAddEnglishCounterW(query, wpath.as_ptr(), 0, &mut ch) };
            if rc == 0 && !ch.is_null() {
                counters.push((key, ch, is_arr));
            }
        }
        Ok(Self { query, counters })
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
        for &(key, ch, is_arr) in &self.counters {
            if is_arr {
                collect_disk_array(key, ch, &mut snap.disks);
                continue;
            }
            let r = read_raw_scalar(ch);
            if !r.valid {
                continue;
            }
            match key {
                "avail" => {
                    snap.avail_bytes = r.first as f64;
                    snap.mem_ts_100ns = r.ts_100ns;
                }
                "sb_norm" => snap.standby_norm_bytes = r.first as f64,
                "sb_res" => snap.standby_res_bytes = r.first as f64,
                "sb_core" => snap.standby_core_bytes = r.first as f64,
                "mod_list" => snap.modified_bytes = r.first as f64,
                "free_zero" => snap.free_zero_bytes = r.first as f64,
                "sys_cache" => snap.sys_cache_res_bytes = r.first as f64,
                "pin" => snap.pages_input = r.first,
                "pout" => snap.pages_output = r.first,
                "pread" => snap.page_reads = r.first,
                "trans" => snap.transition_faults = r.first,
                "cfault" => snap.cache_faults = r.first,
                "dzfault" => snap.demand_zero_faults = r.first,
                "repurp" => snap.repurposed_pages = r.first,
                "copy_hit" => {
                    snap.copy_read_hits = r.first;
                    snap.copy_read_base = r.second;
                }
                "cpu_time" => {
                    snap.proc_time = r.first;
                    snap.cpu_ts_100ns = r.ts_100ns;
                }
                "cpu_priv" => snap.priv_time = r.first,
                "cpu_int" => snap.int_time = r.first,
                "cpu_dpc" => snap.dpc_time = r.first,
                "cpu_perf" => {
                    snap.proc_perf = r.first;
                    snap.proc_perf_base = r.second;
                }
                "q_len" => snap.proc_queue_len = r.first,
                "ctx_sw" => snap.ctx_switches = r.first,
                _ => {}
            }
        }
        Ok(snap)
    }
}

impl Drop for PdhSampler {
    fn drop(&mut self) {
        if !self.query.is_null() {
            // SAFETY: closes valid PDH query handle opened in `open_system_monitor`.
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
    }
}

fn read_raw_scalar(ch: PDH_HCOUNTER) -> RawCounterSample {
    let mut ctype = 0u32;
    let mut raw: PDH_RAW_COUNTER = unsafe { std::mem::zeroed() };
    // SAFETY: `ch` is a valid counter handle belonging to active query.
    let rc = unsafe { PdhGetRawCounterValue(ch, &mut ctype, &mut raw) };
    if rc != 0 {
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

fn collect_disk_array(key: &str, ch: PDH_HCOUNTER, disks: &mut HashMap<String, DiskRawSample>) {
    let mut buf_sz = 0u32;
    let mut item_cnt = 0u32;
    // SAFETY: probe buffer size for wildcard PDH counter array.
    let rc =
        unsafe { PdhGetRawCounterArrayW(ch, &mut buf_sz, &mut item_cnt, std::ptr::null_mut()) };
    if rc != PDH_MORE_DATA || buf_sz == 0 {
        return;
    }
    let elem_sz = std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
    let len = (buf_sz as usize) / elem_sz + 8;
    let mut raw_bytes: Vec<u8> = vec![0u8; len * elem_sz];
    let mut act_sz = raw_bytes.len() as u32;
    // SAFETY: `raw_bytes` buffer is aligned/sized generously >= requested `buf_sz`.
    let rc2 = unsafe {
        PdhGetRawCounterArrayW(
            ch,
            &mut act_sz,
            &mut item_cnt,
            raw_bytes.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
        )
    };
    if rc2 != 0 || item_cnt == 0 {
        return;
    }
    let items_ptr = raw_bytes.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>();
    // SAFETY: `PdhGetRawCounterArrayW` populated `item_cnt` valid items inside `raw_bytes`.
    let slice = unsafe { std::slice::from_raw_parts(items_ptr, item_cnt as usize) };
    for it in slice {
        if it.szName.is_null() {
            continue;
        }
        // SAFETY: `szName` points to NUL-terminated UTF-16 string stored inside `raw_bytes`.
        let name = unsafe { wide_ptr_to_string(it.szName) };
        if name.is_empty() || name == "_Total" {
            continue;
        }
        let ts = ((it.RawValue.TimeStamp.dwHighDateTime as u64) << 32)
            | (it.RawValue.TimeStamp.dwLowDateTime as u64);
        let entry = disks.entry(name.clone()).or_insert_with(|| DiskRawSample {
            name,
            ..Default::default()
        });
        entry.ts_100ns = ts;
        match key {
            "d_idle" => entry.idle_100ns = it.RawValue.FirstValue,
            "d_rbytes" => entry.read_bytes = it.RawValue.FirstValue,
            "d_wbytes" => entry.write_bytes = it.RawValue.FirstValue,
            "d_rlat" => {
                entry.avg_read_ticks = it.RawValue.FirstValue;
                entry.avg_read_base = it.RawValue.SecondValue;
            }
            "d_wlat" => {
                entry.avg_write_ticks = it.RawValue.FirstValue;
                entry.avg_write_base = it.RawValue.SecondValue;
            }
            "d_qlen" => entry.queue_len = it.RawValue.FirstValue,
            _ => {}
        }
    }
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: caller guarantees `ptr` is valid NUL-terminated UTF-16 string.
    while unsafe { *ptr.add(len) } != 0 && len < 1024 {
        len += 1;
    }
    // SAFETY: slice length computed up to NUL terminator.
    let s = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(s)
}

#[derive(Debug, Clone, Default)]
pub struct MemCacheDelta {
    pub window_sec: f64,
    pub available_gb: f64,
    pub standby_gb: f64,
    pub standby_normal_gb: f64,
    pub standby_core_mb: f64,
    pub standby_squeezed: bool,
    pub modified_mb: f64,
    pub free_zero_gb: f64,
    pub sys_cache_mb: f64,
    pub pages_input_per_sec: f64,
    pub pages_output_per_sec: f64,
    pub page_reads_per_sec: f64,
    pub trans_faults_per_sec: f64,
    pub cache_faults_per_sec: f64,
    pub demand_zero_per_sec: f64,
    pub repurposed_per_sec: f64,
    pub soft_fault_active: bool,
    pub soft_fault_hit_pct: Option<f64>,
    pub soft_fault_boot_pct: Option<f64>,
    pub copy_read_active: bool,
    pub copy_read_ops_per_sec: f64,
    pub copy_read_hit_delta_pct: Option<f64>,
    pub copy_read_hit_pct: Option<f64>,
    pub copy_read_boot_pct: Option<f64>,
    pub cache_regime: String,
}

/// Exact parity with `Get-MaintPerfOsMemoryCacheDelta` + `Get-MaintCacheRegime`.
#[must_use]
pub fn compute_mem_cache_delta(
    t0: &PerfSnapshot,
    t1: &PerfSnapshot,
    free_gb: f64,
    commit_pct: f64,
    cfg: &RuntimeMonCfg,
) -> MemCacheDelta {
    let g = 1073741824.0_f64;
    let m = 1048576.0_f64;
    let standby_gb = round_n(
        (t1.standby_norm_bytes + t1.standby_res_bytes + t1.standby_core_bytes) / g,
        2,
    );
    let standby_normal_gb = round_n(t1.standby_norm_bytes / g, 2);
    let standby_core_mb = round_n(t1.standby_core_bytes / m, 1);
    let modified_mb = round_n(t1.modified_bytes / m, 1);
    let free_zero_gb = round_n(t1.free_zero_bytes / g, 2);
    let available_gb = round_n(t1.avail_bytes / g, 2);
    let sys_cache_mb = round_n(t1.sys_cache_res_bytes / m, 1);

    let b_trans = t1.transition_faults as f64;
    let b_pr = t1.page_reads as f64;
    let soft_fault_boot_pct = if (b_trans + b_pr) > 0.0 {
        Some(round_n((b_trans / (b_trans + b_pr)) * 100.0, 1))
    } else {
        None
    };

    let win_sec = if t1.mem_ts_100ns > t0.mem_ts_100ns {
        (t1.mem_ts_100ns - t0.mem_ts_100ns) as f64 / 10_000_000.0
    } else {
        0.0
    };

    let (
        mut pages_in_sec,
        mut pages_out_sec,
        mut page_reads_sec,
        mut trans_sec,
        mut cache_f_sec,
        mut dz_sec,
        mut rep_sec,
    ) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut soft_active = false;
    let mut soft_hit_pct = None;

    if win_sec > 0.05 {
        let d_pin = (t1.pages_input - t0.pages_input).max(0) as f64;
        let d_pout = (t1.pages_output - t0.pages_output).max(0) as f64;
        let d_pr = (t1.page_reads - t0.page_reads).max(0) as f64;
        let d_tr = (t1.transition_faults - t0.transition_faults).max(0) as f64;
        let d_cf = (t1.cache_faults - t0.cache_faults).max(0) as f64;
        let d_dz = (t1.demand_zero_faults - t0.demand_zero_faults).max(0) as f64;
        let d_rep = (t1.repurposed_pages - t0.repurposed_pages).max(0) as f64;

        pages_in_sec = round_n(d_pin / win_sec, 1);
        pages_out_sec = round_n(d_pout / win_sec, 1);
        page_reads_sec = round_n(d_pr / win_sec, 1);
        trans_sec = round_n(d_tr / win_sec, 1);
        cache_f_sec = round_n(d_cf / win_sec, 1);
        dz_sec = round_n(d_dz / win_sec, 1);
        rep_sec = round_n(d_rep / win_sec, 1);

        if (d_tr + d_pr) >= 5.0 {
            soft_active = true;
            soft_hit_pct = Some(round_n(
                ((d_tr / (d_tr + d_pr)) * 100.0).clamp(0.0, 100.0),
                1,
            ));
        }
    }

    let copy_read_boot_pct = if t1.copy_read_base > 0 {
        Some(round_n(
            (t1.copy_read_hits as f64 / t1.copy_read_base as f64) * 100.0,
            1,
        ))
    } else {
        None
    };

    let mut copy_read_active = false;
    let mut copy_ops_sec = 0.0;
    let mut copy_hit_delta_pct = None;
    let copy_hit_pct;
    let d_ch = (t1.copy_read_hits - t0.copy_read_hits) as f64;
    let d_ch_b = (t1.copy_read_base - t0.copy_read_base) as f64;
    if d_ch_b > 0.0 {
        copy_read_active = true;
        let val = round_n(((d_ch / d_ch_b) * 100.0).clamp(0.0, 100.0), 1);
        copy_hit_delta_pct = Some(val);
        copy_hit_pct = Some(val);
        if win_sec > 0.05 {
            copy_ops_sec = round_n(d_ch_b / win_sec, 1);
        }
    } else {
        copy_hit_pct = copy_read_boot_pct;
    }

    let sb_warn = nz(cfg.standby_warn_gb, 4.0);
    let sb_max_fz = nz(cfg.standby_squeeze_max_free_zero_gb, 2.0);
    let sb_max_av = nz(cfg.standby_squeeze_max_avail_gb, 8.0);
    let cm_pages = nz(cfg.cache_miss_pages_warn, 5000.0);
    let cm_sev = nz(cfg.cache_miss_severe_pages, 15000.0);
    let cm_floor = if cfg.cache_miss_copy_hit_floor_pct > 0.0 {
        cfg.cache_miss_copy_hit_floor_pct
    } else {
        5.0
    };
    let soft_warn = nz(cfg.soft_fault_warn_pct, 80.0);
    let rep_thrash = nz(cfg.repurpose_thrash_per_sec, 5000.0);
    let cold_sb_min = nz(cfg.cold_media_standby_min_gb, 8.0);
    let sb_pin = nz(cfg.standby_pages_in_warn, 500.0);
    let copy_warn = nz(cfg.copy_hit_warn_pct, 70.0);

    let sb_squeezed = standby_gb < sb_warn && free_zero_gb < sb_max_fz && free_gb < sb_max_av;
    let under_pressure = free_gb < 6.0 || commit_pct >= 80.0 || sb_squeezed;
    let standby_tight = standby_gb < cold_sb_min && free_gb < 10.0;
    let ample_standby = standby_gb >= cold_sb_min && free_gb >= cold_sb_min && commit_pct < 80.0;
    let cold_no_pressure = free_gb >= 12.0 && commit_pct < 55.0 && free_zero_gb >= 6.0;
    let severe_copy_miss = !cold_no_pressure
        && !ample_standby
        && copy_read_active
        && copy_hit_delta_pct.is_some_and(|v| v <= cm_floor)
        && pages_in_sec >= cm_sev;

    let is_rep_thrash = rep_sec >= rep_thrash
        && (sb_squeezed
            || ((under_pressure || standby_tight) && soft_hit_pct.is_some_and(|s| s < soft_warn)));
    let is_hard_fault = pages_in_sec >= cm_pages && (under_pressure || severe_copy_miss);

    let cache_regime = if is_rep_thrash {
        "REPURPOSE_THRASH"
    } else if is_hard_fault {
        "HARD_FAULT_BURST"
    } else if sb_squeezed && pages_in_sec >= sb_pin {
        "STANDBY_SQUEEZE"
    } else if rep_sec >= rep_thrash {
        "WORKLOAD_ALLOC_BURST"
    } else if pages_in_sec >= cm_pages && ample_standby {
        "COLD_MEDIA_LOAD"
    } else if copy_read_active && copy_hit_delta_pct.is_some_and(|v| v < copy_warn) {
        if copy_ops_sec >= 20.0 {
            "COLD_SCAN_LOW_HIT"
        } else {
            "LOW_VOL_COLD_READ"
        }
    } else if !copy_read_active && pages_in_sec < sb_pin {
        "IDLE_NO_COPYREAD"
    } else {
        "HEALTHY_WARM"
    }
    .to_owned();

    MemCacheDelta {
        window_sec: round_n(win_sec, 3),
        available_gb,
        standby_gb,
        standby_normal_gb,
        standby_core_mb,
        standby_squeezed: sb_squeezed,
        modified_mb,
        free_zero_gb,
        sys_cache_mb,
        pages_input_per_sec: pages_in_sec,
        pages_output_per_sec: pages_out_sec,
        page_reads_per_sec: page_reads_sec,
        trans_faults_per_sec: trans_sec,
        cache_faults_per_sec: cache_f_sec,
        demand_zero_per_sec: dz_sec,
        repurposed_per_sec: rep_sec,
        soft_fault_active: soft_active,
        soft_fault_hit_pct: soft_hit_pct,
        soft_fault_boot_pct,
        copy_read_active,
        copy_read_ops_per_sec: copy_ops_sec,
        copy_read_hit_delta_pct: copy_hit_delta_pct,
        copy_read_hit_pct: copy_hit_pct,
        copy_read_boot_pct,
        cache_regime,
    }
}

#[inline]
fn nz(v: f64, fallback: f64) -> f64 {
    if v > 0.0 {
        v
    } else {
        fallback
    }
}

#[derive(Debug, Clone, Default)]
pub struct WinProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub name_lower: String,
    pub private_mb: f64,
    pub working_set_mb: f64,
    pub peak_ws_mb: f64,
    pub handle_count: u32,
    pub threads: u32,
    pub create_filetime_100ns: u64,
    pub cpu_total_ms: f64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub exe_path: String,
}

/// Fast single-pass kernel + ToolHelp snapshot covering Protected/System processes plus I/O & paths.
pub fn snapshot_processes(include_io_and_paths: bool) -> Vec<WinProcessInfo> {
    let mut ppid_map: HashMap<u32, (u32, String)> = HashMap::with_capacity(384);
    // SAFETY: snapshot read-only process list; closed at end of block.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if !snap.is_null() && snap != (-1isize as HANDLE) {
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `pe.dwSize` set to struct size; `snap` valid.
        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let nm = String::from_utf16_lossy(&pe.szExeFile[..end]);
                ppid_map.insert(pe.th32ProcessID, (pe.th32ParentProcessID, nm));
                // SAFETY: `pe` continues iteration on valid snapshot.
                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: valid handle returned by `CreateToolhelp32Snapshot`.
        unsafe {
            let _ = CloseHandle(snap);
        }
    }

    let mut out = query_nt_processes(&ppid_map);
    if out.is_empty() {
        for (&pid, &(ppid, ref nm)) in &ppid_map {
            out.push(WinProcessInfo {
                pid,
                ppid,
                name: nm.clone(),
                name_lower: nm.to_ascii_lowercase(),
                private_mb: 0.0,
                working_set_mb: 0.0,
                peak_ws_mb: 0.0,
                handle_count: 0,
                threads: 0,
                create_filetime_100ns: 0,
                cpu_total_ms: 0.0,
                io_read_bytes: 0,
                io_write_bytes: 0,
                exe_path: String::new(),
            });
        }
    }

    if include_io_and_paths {
        let mut path_buf = [0u16; 512];
        for p in &mut out {
            if p.pid <= 4 {
                continue;
            }
            // SAFETY: requests query-limited info only (no write/VM rights).
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid) };
            if h.is_null() {
                continue;
            }
            let mut io = IO_COUNTERS::default();
            // SAFETY: `h` is open valid process handle, `io` is stack-allocated.
            if unsafe { GetProcessIoCounters(h, &mut io) } != 0 {
                p.io_read_bytes = io.ReadTransferCount;
                p.io_write_bytes = io.WriteTransferCount;
            }
            let mut plen = path_buf.len() as u32;
            // SAFETY: `h` valid, `path_buf` mutable slice of `plen` elements.
            if unsafe { QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut plen) } != 0 {
                p.exe_path = String::from_utf16_lossy(&path_buf[..plen as usize]);
            }
            // Fill CPU/memory if NtQuery fell back.
            if p.cpu_total_ms <= 0.0 {
                let (mut ct, mut et, mut kt, mut ut) = unsafe {
                    (
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                    )
                };
                // SAFETY: `h` valid, all FILETIME out pointers initialized on stack.
                if unsafe { GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) } != 0 {
                    let k100 = ((kt.dwHighDateTime as u64) << 32) | (kt.dwLowDateTime as u64);
                    let u100 = ((ut.dwHighDateTime as u64) << 32) | (ut.dwLowDateTime as u64);
                    p.cpu_total_ms = (k100 + u100) as f64 / 10_000.0;
                    if p.create_filetime_100ns == 0 {
                        p.create_filetime_100ns =
                            ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64);
                    }
                }
            }
            if p.private_mb <= 0.0 {
                let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
                    cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                    ..Default::default()
                };
                // SAFETY: `pmc.cb` equals `PROCESS_MEMORY_COUNTERS_EX` size.
                if unsafe {
                    GetProcessMemoryInfo(
                        h,
                        (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                        pmc.cb,
                    )
                } != 0
                {
                    p.private_mb = round_n(pmc.PrivateUsage as f64 / 1_048_576.0, 1);
                    p.working_set_mb = round_n(pmc.WorkingSetSize as f64 / 1_048_576.0, 1);
                    p.peak_ws_mb = round_n(pmc.PeakWorkingSetSize as f64 / 1_048_576.0, 1);
                }
            }
            if p.handle_count == 0 {
                let mut hc = 0u32;
                // SAFETY: `h` valid handle, `hc` stack pointer.
                if unsafe { GetProcessHandleCount(h, &mut hc) } != 0 {
                    p.handle_count = hc;
                }
            }
            // SAFETY: closes handle acquired from `OpenProcess`.
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
    out
}

fn query_nt_processes(ppid_map: &HashMap<u32, (u32, String)>) -> Vec<WinProcessInfo> {
    let mut cap = 512usize * 1024;
    let mut buf: Vec<u8> = vec![0u8; cap];
    let mut ret_len = 0u32;
    loop {
        // SAFETY: `buf` holds `cap` writable bytes; `SystemProcessInformation` writes linked records.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buf.as_mut_ptr().cast(),
                cap as u32,
                &mut ret_len,
            )
        };
        if status == 0 {
            break;
        }
        // STATUS_INFO_LENGTH_MISMATCH = 0xC0000004 (i32 = -1073741820)
        if status == -1_073_741_820i32 && (ret_len as usize) > cap {
            cap = (ret_len as usize) + 65_536;
            buf.resize(cap, 0);
            continue;
        }
        return Vec::new();
    }

    let mut result = Vec::with_capacity(384);
    let mut off = 0usize;
    while off + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() <= buf.len() {
        // SAFETY: alignment and bounds verified above; `read_unaligned` prevents unaligned UB on arbitrary offsets.
        let spi = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<SYSTEM_PROCESS_INFORMATION>())
        };
        let pid = spi.UniqueProcessId as usize as u32;
        let (ppid, fallback_name) = ppid_map
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| (spi.Reserved2 as usize as u32, String::new()));

        let name = if !spi.ImageName.Buffer.is_null() && spi.ImageName.Length >= 2 {
            let bptr = spi.ImageName.Buffer as usize;
            let base_ptr = buf.as_ptr() as usize;
            let wchar_cnt = (spi.ImageName.Length as usize) / 2;
            if bptr >= base_ptr && bptr + wchar_cnt * 2 <= base_ptr + buf.len() {
                // SAFETY: `ImageName.Buffer` points inside our live `buf` within checked bounds.
                let slice = unsafe { std::slice::from_raw_parts(spi.ImageName.Buffer, wchar_cnt) };
                String::from_utf16_lossy(slice)
            } else {
                fallback_name
            }
        } else if pid == 0 {
            "Idle".to_owned()
        } else {
            fallback_name
        };

        // NT `SYSTEM_PROCESS_INFORMATION` Reserved1[24..48]: CreateTime(24..32), UserTime(32..40), KernelTime(40..48).
        let create_ft = i64::from_le_bytes([
            spi.Reserved1[24],
            spi.Reserved1[25],
            spi.Reserved1[26],
            spi.Reserved1[27],
            spi.Reserved1[28],
            spi.Reserved1[29],
            spi.Reserved1[30],
            spi.Reserved1[31],
        ])
        .max(0) as u64;
        let user_100 = i64::from_le_bytes([
            spi.Reserved1[32],
            spi.Reserved1[33],
            spi.Reserved1[34],
            spi.Reserved1[35],
            spi.Reserved1[36],
            spi.Reserved1[37],
            spi.Reserved1[38],
            spi.Reserved1[39],
        ])
        .max(0);
        let kern_100 = i64::from_le_bytes([
            spi.Reserved1[40],
            spi.Reserved1[41],
            spi.Reserved1[42],
            spi.Reserved1[43],
            spi.Reserved1[44],
            spi.Reserved1[45],
            spi.Reserved1[46],
            spi.Reserved1[47],
        ])
        .max(0);

        let stem = name.strip_suffix(".exe").unwrap_or(&name);
        result.push(WinProcessInfo {
            pid,
            ppid,
            name_lower: name.to_ascii_lowercase(),
            name: stem.to_owned(),
            private_mb: round_n(spi.PrivatePageCount as f64 / 1_048_576.0, 1),
            working_set_mb: round_n(spi.WorkingSetSize as f64 / 1_048_576.0, 1),
            peak_ws_mb: round_n(spi.PeakWorkingSetSize as f64 / 1_048_576.0, 1),
            handle_count: spi.HandleCount,
            threads: spi.NumberOfThreads,
            create_filetime_100ns: create_ft,
            cpu_total_ms: (user_100 + kern_100) as f64 / 10_000.0,
            io_read_bytes: 0,
            io_write_bytes: 0,
            exe_path: String::new(),
        });

        if spi.NextEntryOffset == 0 {
            break;
        }
        off = off.saturating_add(spi.NextEntryOffset as usize);
    }
    result
}

/// Enumerate PIDs owning at least one visible top-level window (fast `MainWindowHandle != 0` equivalent).
#[must_use]
pub fn query_visible_window_pids() -> std::collections::HashSet<u32> {
    let mut set = std::collections::HashSet::with_capacity(64);
    unsafe extern "system" fn enum_cb(
        hwnd: windows_sys::Win32::Foundation::HWND,
        lparam: windows_sys::Win32::Foundation::LPARAM,
    ) -> i32 {
        // SAFETY: callback lparam passes non-null `&mut HashSet<u32>` owned by stack frame above.
        unsafe {
            if IsWindowVisible(hwnd) != 0 {
                let mut pid = 0u32;
                let _ = GetWindowThreadProcessId(hwnd, &mut pid);
                if pid > 4 {
                    let set_ref = &mut *(lparam as *mut std::collections::HashSet<u32>);
                    set_ref.insert(pid);
                }
            }
        }
        1
    }
    // SAFETY: `set` lives on stack for entire synchronous `EnumWindows` execution.
    unsafe {
        let _ = EnumWindows(
            Some(enum_cb),
            (&mut set as *mut std::collections::HashSet<u32>) as isize,
        );
    }
    set
}

/// Lazily retrieve a process's command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`.
#[must_use]
pub fn query_process_command_line(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` works without VM read rights on Win8.1+.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u8; 8192];
    let mut ret_len = 0u32;
    // SAFETY: `h` valid handle; `buf` large enough for `UNICODE_STRING` + command line.
    let status = unsafe {
        NtQueryInformationProcess(
            h,
            ProcessCommandLineInformation,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: always close handle immediately.
    unsafe {
        let _ = CloseHandle(h);
    }
    if status != 0 || ret_len < 16 {
        return None;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeStrPrefix {
        len: u16,
        max_len: u16,
        _pad: u32,
        buf_ptr: usize,
    }
    // SAFETY: at least `size_of::<UnicodeStrPrefix>()` bytes validated via `ret_len >= 16`.
    let hdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<UnicodeStrPrefix>()) };
    let base = buf.as_ptr() as usize;
    let wchars = (hdr.len as usize) / 2;
    if hdr.buf_ptr >= base && hdr.buf_ptr + wchars * 2 <= base + buf.len() {
        // SAFETY: validated `buf_ptr` lies entirely inside `buf`.
        let slice = unsafe { std::slice::from_raw_parts(hdr.buf_ptr as *const u16, wchars) };
        Some(String::from_utf16_lossy(slice))
    } else {
        None
    }
}

/// Force-terminate a single process PID (best-effort, returns true on TerminateProcess success).
#[must_use]
pub fn terminate_process_pid(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    // SAFETY: requests terminate right only; closed before return.
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        return false;
    }
    // SAFETY: `h` valid `PROCESS_TERMINATE` handle.
    unsafe {
        let ok = TerminateProcess(h, 1) != 0;
        let _ = CloseHandle(h);
        ok
    }
}

/// Fast snapshot of cumulative per-PID I/O transfer bytes (`ReadTransferCount + WriteTransferCount`).
#[must_use]
pub fn snapshot_process_io_bytes() -> HashMap<u32, u64> {
    let mut map = HashMap::with_capacity(256);
    // SAFETY: read-only process enumeration snapshot closed immediately below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || snap.is_null() {
        return map;
    }
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `pe.dwSize` initialized; `snap` valid.
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let pid = pe.th32ProcessID;
            if pid > 4 {
                // SAFETY: limited query-only handle closed immediately.
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !h.is_null() {
                    let mut io = IO_COUNTERS::default();
                    // SAFETY: `h` open handle and `io` stack struct.
                    if unsafe { GetProcessIoCounters(h, &mut io) } != 0 {
                        map.insert(
                            pid,
                            io.ReadTransferCount.saturating_add(io.WriteTransferCount),
                        );
                    }
                    // SAFETY: closes handle opened above.
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                }
            }
            // SAFETY: continues iteration over valid snapshot.
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    // SAFETY: closes snapshot handle acquired above.
    unsafe {
        let _ = CloseHandle(snap);
    }
    map
}

/// Compute top 3 per-process delta I/O transfer rates (`Name#pid:XX.XMBs`) across an elapsed sample interval.
#[must_use]
pub fn compute_top_io_rates(
    pre_bytes: &HashMap<u32, u64>,
    procs: &[WinProcessInfo],
    elapsed_sec: f64,
) -> Vec<String> {
    let dt = elapsed_sec.max(0.05);
    let mut rates: Vec<(f64, u32, &str)> = procs
        .iter()
        .filter_map(|p| {
            let prev = pre_bytes.get(&p.pid).copied()?;
            let cur = p.io_read_bytes.saturating_add(p.io_write_bytes);
            let delta = cur.saturating_sub(prev);
            let mb_sec = round_n((delta as f64 / 1_048_576.0) / dt, 1);
            if mb_sec >= 0.1 {
                Some((mb_sec, p.pid, p.name.trim_end_matches(".exe")))
            } else {
                None
            }
        })
        .collect();
    rates.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    rates
        .into_iter()
        .take(3)
        .map(|(rate, pid, name)| format!("{name}#{pid}:{rate}MBs"))
        .collect()
}
