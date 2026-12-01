use maint_core::config::RuntimeMonCfg;
use maint_core::error::{MaintError, Result};
pub use maint_core::math::round_n;
use std::collections::HashMap;
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetRawCounterArrayW,
    PdhGetRawCounterValue, PdhOpenQueryW, PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA, PDH_RAW_COUNTER,
    PDH_RAW_COUNTER_ITEM_W,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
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
    pub proc_queue_len: i64,
    pub ctx_switches: i64,
    pub gpu_dedicated_bytes: i64,
    pub gpu_shared_bytes: i64,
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
            ("pool_np", r"\Memory\Pool Nonpaged Bytes", false),
            ("pool_pg", r"\Memory\Pool Paged Bytes", false),
            ("pin", r"\Memory\Pages Input/sec", false),
            ("pout", r"\Memory\Pages Output/sec", false),
            ("pread", r"\Memory\Page Reads/sec", false),
            ("trans", r"\Memory\Transition Faults/sec", false),
            ("cfault", r"\Memory\Cache Faults/sec", false),
            ("dzfault", r"\Memory\Demand Zero Faults/sec", false),
            ("repurp", r"\Memory\Transition Pages RePurposed/sec", false),
            ("wcopy", r"\Memory\Write Copies/sec", false),
            ("copy_hit", r"\Cache\Copy Read Hits %", false),
            (
                "cpu_time",
                r"\Processor Information(_Total)\% Processor Time",
                false,
            ),
            ("gpu_ded", r"\GPU Adapter Memory(*)\Dedicated Usage", true),
            ("gpu_shr", r"\GPU Adapter Memory(*)\Shared Usage", true),
        ];
        if include_cpu_and_disk {
            paths.extend_from_slice(&[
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
                match key {
                    "gpu_ded" => snap.gpu_dedicated_bytes = collect_sum_array(ch),
                    "gpu_shr" => snap.gpu_shared_bytes = collect_sum_array(ch),
                    _ => collect_disk_array(key, ch, &mut snap.disks),
                }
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
                "pool_np" => snap.pool_nonpaged_bytes = r.first as f64,
                "pool_pg" => snap.pool_paged_bytes = r.first as f64,
                "pin" => snap.pages_input = r.first,
                "pout" => snap.pages_output = r.first,
                "pread" => snap.page_reads = r.first,
                "trans" => snap.transition_faults = r.first,
                "cfault" => snap.cache_faults = r.first,
                "dzfault" => snap.demand_zero_faults = r.first,
                "repurp" => snap.repurposed_pages = r.first,
                "wcopy" => snap.write_copies = r.first,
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

fn collect_sum_array(ch: PDH_HCOUNTER) -> i64 {
    let mut buf_sz = 0u32;
    let mut item_cnt = 0u32;
    // SAFETY: probe buffer size for wildcard PDH counter array.
    let rc =
        unsafe { PdhGetRawCounterArrayW(ch, &mut buf_sz, &mut item_cnt, std::ptr::null_mut()) };
    if rc != PDH_MORE_DATA || buf_sz == 0 {
        return 0;
    }
    let elem_sz = std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
    let len = (buf_sz as usize) / elem_sz + 8;
    let mut raw_bytes: Vec<u8> = vec![0u8; len * elem_sz];
    let mut act_sz = raw_bytes.len() as u32;
    // SAFETY: `raw_bytes` buffer is sized generously >= requested `buf_sz`.
    let rc2 = unsafe {
        PdhGetRawCounterArrayW(
            ch,
            &mut act_sz,
            &mut item_cnt,
            raw_bytes.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
        )
    };
    if rc2 != 0 || item_cnt == 0 {
        return 0;
    }
    let items_ptr = raw_bytes.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>();
    // SAFETY: `PdhGetRawCounterArrayW` populated `item_cnt` valid items inside `raw_bytes`.
    let slice = unsafe { std::slice::from_raw_parts(items_ptr, item_cnt as usize) };
    let mut sum = 0i64;
    for it in slice {
        sum = sum.saturating_add(it.RawValue.FirstValue.max(0));
    }
    sum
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
    pub cpu_util_pct: Option<f64>,
    pub write_copies_per_sec: f64,
    pub pool_nonpaged_mb: f64,
    pub pool_paged_mb: f64,
    pub gpu_dedicated_mb: f64,
    pub gpu_shared_mb: f64,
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
        mut wcopy_sec,
    ) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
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
        let d_wc = (t1.write_copies - t0.write_copies).max(0) as f64;

        pages_in_sec = round_n(d_pin / win_sec, 1);
        pages_out_sec = round_n(d_pout / win_sec, 1);
        page_reads_sec = round_n(d_pr / win_sec, 1);
        trans_sec = round_n(d_tr / win_sec, 1);
        cache_f_sec = round_n(d_cf / win_sec, 1);
        dz_sec = round_n(d_dz / win_sec, 1);
        rep_sec = round_n(d_rep / win_sec, 1);
        wcopy_sec = round_n(d_wc / win_sec, 1);

        if (d_tr + d_pr) >= 5.0 {
            soft_active = true;
            soft_hit_pct = Some(round_n(
                ((d_tr / (d_tr + d_pr)) * 100.0).clamp(0.0, 100.0),
                1,
            ));
        }
    }
    let cpu_util_pct = if t1.cpu_ts_100ns > t0.cpu_ts_100ns {
        let dt_100ns = (t1.cpu_ts_100ns - t0.cpu_ts_100ns) as f64;
        Some(round_n(
            (100.0 * (1.0 - (t1.proc_time - t0.proc_time).max(0) as f64 / dt_100ns))
                .clamp(0.0, 100.0),
            1,
        ))
    } else {
        None
    };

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
        cpu_util_pct,
        write_copies_per_sec: wcopy_sec,
        pool_nonpaged_mb: round_n(t1.pool_nonpaged_bytes / m, 1),
        pool_paged_mb: round_n(t1.pool_paged_bytes / m, 1),
        gpu_dedicated_mb: round_n(t1.gpu_dedicated_bytes as f64 / m, 1),
        gpu_shared_mb: round_n(t1.gpu_shared_bytes as f64 / m, 1),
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
