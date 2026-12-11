use crate::os_env::with_wide_nul;
use maint_core::config::RuntimeMonCfg;
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_core::FastHashMap;
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetRawCounterArrayW,
    PdhGetRawCounterValue, PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA,
    PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA, PDH_RAW_COUNTER, PDH_RAW_COUNTER_ITEM_W,
};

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
    pub gpu_engine_ticks: FastHashMap<String, (i64, u64)>,
    pub disks: FastHashMap<String, DiskRawSample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdhCounterKey {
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

/// RAII PDH Query wrapper calling `PdhOpenQueryW` + `PdhAddEnglishCounterW` (locale-independent),
/// paired with direct NT syscall CPU (`NtQuerySystemInformation(8)`), `GetPerformanceInfo`/`GlobalMemoryStatusEx`
/// memory counters, and `IOCTL_DISK_PERFORMANCE` (when permitted at current IL) to eliminate heavy PDH lookups.
pub struct PdhSampler {
    query: PDH_HQUERY,
    counters: Vec<(PdhCounterKey, PDH_HCOUNTER, bool)>,
    native_cpu: bool,
    native_disks: Vec<(u32, crate::os_env::OwnedWinHandle)>,
}

/// Discover present online `PhysicalDriveN` indices via SetupAPI (`GUID_DEVINTERFACE_DISK` + `IOCTL_STORAGE_GET_DEVICE_NUMBER`).
#[must_use]
pub fn discover_physical_drive_indices() -> Vec<u32> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInterfaceDetailW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
        SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    };
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // SAFETY: `SetupDiGetClassDevsW` enumerates active disk device interfaces into an HDEVINFO list.
    let h_dev = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if h_dev == -1 || h_dev == 0 {
        return (0..16).collect();
    }
    struct DevInfoGuard(windows_sys::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO);
    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned valid by `SetupDiGetClassDevsW`.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    let _guard = DevInfoGuard(h_dev);

    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut detail_buf = vec![0u8; 1024];
    loop {
        let mut if_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `h_dev` valid, `if_data.cbSize` initialized.
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                h_dev,
                std::ptr::null(),
                &GUID_DEVINTERFACE_DISK,
                idx,
                &mut if_data,
            )
        };
        if ok == 0 {
            break;
        }
        idx = idx.saturating_add(1);
        let mut req_bytes = 0u32;
        // SAFETY: probe required buffer size for detail data.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                std::ptr::null_mut(),
                0,
                &mut req_bytes,
                std::ptr::null_mut(),
            );
        }
        let need = req_bytes as usize;
        if need < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() || need > 16_384 {
            continue;
        }
        if detail_buf.len() < need {
            detail_buf.resize(need, 0);
        }
        detail_buf[..need].fill(0);
        // SAFETY: `detail_buf` is large enough for `SP_DEVICE_INTERFACE_DETAIL_DATA_W` and aligned as header writes `cbSize`.
        unsafe {
            let ptr = detail_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            (*ptr).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(
                h_dev,
                &if_data,
                ptr,
                req_bytes,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0
            {
                continue;
            }
            let path_ptr = (&raw const (*ptr).DevicePath).cast::<u16>();
            let h = CreateFileW(
                path_ptr,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                let mut dev_num = STORAGE_DEVICE_NUMBER::default();
                let mut ret = 0u32;
                let got = DeviceIoControl(
                    h,
                    IOCTL_STORAGE_GET_DEVICE_NUMBER,
                    std::ptr::null(),
                    0,
                    (&raw mut dev_num).cast(),
                    std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                );
                let _ = windows_sys::Win32::Foundation::CloseHandle(h);
                if got != 0 && !out.contains(&dev_num.DeviceNumber) {
                    out.push(dev_num.DeviceNumber);
                }
            }
        }
    }
    out.sort_unstable();
    if out.is_empty() {
        (0..16).collect()
    } else {
        out
    }
}

fn open_physical_drive_handles(indices: &[u32]) -> Vec<(u32, crate::os_env::OwnedWinHandle)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let mut handles = Vec::new();
    for &idx in indices {
        let dev = format!("\\\\.\\PhysicalDrive{idx}");
        let h_opt = with_wide_nul(&dev, |wp| {
            // SAFETY: NUL-terminated device path opened with 0 data access for `IOCTL_DISK_PERFORMANCE`.
            let h = unsafe {
                CreateFileW(
                    wp,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let mut dp = DISK_PERFORMANCE::default();
            let mut ret = 0u32;
            // SAFETY: probes whether `IOCTL_DISK_PERFORMANCE` is supported before caching handle.
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_DISK_PERFORMANCE,
                    std::ptr::null(),
                    0,
                    (&raw mut dp).cast(),
                    std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                )
            };
            if ok != 0 && ret as usize >= std::mem::size_of::<DISK_PERFORMANCE>() {
                Some(crate::os_env::OwnedWinHandle(h))
            } else {
                // SAFETY: closes handle when `IOCTL_DISK_PERFORMANCE` is unsupported.
                unsafe {
                    let _ = windows_sys::Win32::Foundation::CloseHandle(h);
                }
                None
            }
        });
        if let Some(owned) = h_opt {
            handles.push((idx, owned));
        }
    }
    handles
}

fn query_cached_disks_ioctl_into(
    handles: &[(u32, crate::os_env::OwnedWinHandle)],
    disks: &mut FastHashMap<String, DiskRawSample>,
) {
    use windows_sys::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    for (idx, owned) in handles {
        let mut dp = DISK_PERFORMANCE::default();
        let mut ret = 0u32;
        // SAFETY: `owned.0` is an open persistent `PhysicalDriveN` metadata handle; `dp` is `#[repr(C)]`.
        let ioctl_ok = unsafe {
            DeviceIoControl(
                owned.0,
                IOCTL_DISK_PERFORMANCE,
                std::ptr::null(),
                0,
                (&raw mut dp).cast(),
                std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ioctl_ok != 0 && ret as usize >= std::mem::size_of::<DISK_PERFORMANCE>() {
            let name = idx.to_string();
            disks.insert(
                name.clone(),
                DiskRawSample {
                    name,
                    idle_100ns: dp.IdleTime,
                    ts_100ns: u64::try_from(dp.QueryTime).unwrap_or(0),
                    read_bytes: dp.BytesRead,
                    write_bytes: dp.BytesWritten,
                    avg_read_ticks: dp.ReadTime,
                    avg_read_base: i64::from(dp.ReadCount),
                    avg_write_ticks: dp.WriteTime,
                    avg_write_base: i64::from(dp.WriteCount),
                    queue_len: i64::from(dp.QueueDepth),
                },
            );
        }
    }
}

fn fill_native_mem_quick(snap: &mut PerfSnapshot) {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemTimeAsFileTime, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    };

    let mut ms = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `dwLength` initialized to struct byte size.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
        snap.avail_bytes = ms.ullAvailPhys as f64;
    }
    let mut pi = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: `cb` initialized to struct byte size.
    if unsafe { GetPerformanceInfo(&mut pi, pi.cb) } != 0 && pi.PageSize > 0 {
        let ps = pi.PageSize as f64;
        snap.pool_nonpaged_bytes = pi.KernelNonpaged as f64 * ps;
        snap.pool_paged_bytes = pi.KernelPaged as f64 * ps;
        snap.sys_cache_res_bytes = pi.SystemCache as f64 * ps;
    }
    if snap.mem_ts_100ns == 0 {
        let mut ft = FILETIME::default();
        // SAFETY: valid stack `FILETIME`.
        unsafe { GetSystemTimeAsFileTime(&mut ft) };
        snap.mem_ts_100ns = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    }
}

// SAFETY: `PDH_HQUERY`/`PDH_HCOUNTER` handles are valid across threads when access is strictly
// serialized behind a `Mutex` (caller synchronization guaranteed by `Mutex<Option<PdhSampler>>`).
unsafe impl Send for PdhSampler {}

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

        let mut paths: Vec<(PdhCounterKey, &'static str, bool)> = vec![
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
        if !native_cpu {
            paths.push((
                PdhCounterKey::CpuTime,
                r"\Processor Information(_Total)\% Processor Time",
                false,
            ));
        }
        if include_cpu_and_disk {
            if !native_cpu {
                paths.extend_from_slice(&[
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
                ]);
            }
            paths.extend_from_slice(&[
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
            ]);
            if !native_disks {
                paths.extend_from_slice(&[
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
                ]);
            }
        }
        if include_gpu_engine {
            paths.push((
                PdhCounterKey::GpuEngineUtil,
                r"\GPU Engine(*)\Utilization Percentage",
                true,
            ));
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
        if self.native_cpu {
            if let Some(cpu) = super::os_cpu::query_cpu_perf_nt() {
                snap.cpu_ts_100ns = cpu.ts_100ns;
                snap.proc_time = cpu.idle_100ns;
                snap.priv_time = cpu.priv_100ns;
                snap.int_time = cpu.int_100ns;
                snap.dpc_time = cpu.dpc_100ns;
            }
        }
        if !self.native_disks.is_empty() {
            query_cached_disks_ioctl_into(&self.native_disks, &mut snap.disks);
        }
        let mut scratch = maint_core::global_aligned_u64_pool().acquire();
        for &(key, ch, is_arr) in &self.counters {
            if is_arr {
                match key {
                    PdhCounterKey::GpuDed => {
                        snap.gpu_dedicated_bytes = collect_sum_array(ch, &mut scratch)
                    }
                    PdhCounterKey::GpuShr => {
                        snap.gpu_shared_bytes = collect_sum_array(ch, &mut scratch)
                    }
                    PdhCounterKey::GpuEngineUtil => {
                        collect_gpu_engine_array(ch, &mut scratch, &mut snap.gpu_engine_ticks)
                    }
                    _ => collect_disk_array(key, ch, &mut scratch, &mut snap.disks),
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

fn fetch_pdh_array_into(ch: PDH_HCOUNTER, scratch: &mut Vec<u64>) -> &[PDH_RAW_COUNTER_ITEM_W] {
    let mut buf_sz = (scratch.len() * std::mem::size_of::<u64>()) as u32;
    let mut item_cnt = 0u32;
    if buf_sz > 0 {
        // SAFETY: `scratch` is 8-byte aligned and sized for `buf_sz` bytes.
        let rc = unsafe {
            PdhGetRawCounterArrayW(
                ch,
                &mut buf_sz,
                &mut item_cnt,
                scratch.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
            )
        };
        if rc == 0 {
            if item_cnt == 0 {
                return &[];
            }
            let max_items = (scratch.len() * std::mem::size_of::<u64>())
                / std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
            let n = (item_cnt as usize).min(max_items);
            // SAFETY: `PdhGetRawCounterArrayW` populated `n` valid items inside `scratch`.
            return unsafe {
                std::slice::from_raw_parts(scratch.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(), n)
            };
        }
        if rc != PDH_MORE_DATA || buf_sz == 0 {
            return &[];
        }
    } else {
        // SAFETY: probe buffer size for wildcard PDH counter array.
        let rc =
            unsafe { PdhGetRawCounterArrayW(ch, &mut buf_sz, &mut item_cnt, std::ptr::null_mut()) };
        if rc != PDH_MORE_DATA || buf_sz == 0 {
            return &[];
        }
    }

    let need_u64 = (buf_sz as usize).div_ceil(8) + 32;
    if scratch.len() < need_u64 {
        scratch.resize(need_u64, 0);
    }
    let mut act_sz = (scratch.len() * std::mem::size_of::<u64>()) as u32;
    item_cnt = 0;
    // SAFETY: `scratch` is 8-byte aligned and resized >= requested `buf_sz`.
    let rc2 = unsafe {
        PdhGetRawCounterArrayW(
            ch,
            &mut act_sz,
            &mut item_cnt,
            scratch.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
        )
    };
    if rc2 != 0 || item_cnt == 0 {
        return &[];
    }
    let max_items = (scratch.len() * std::mem::size_of::<u64>())
        / std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
    let n = (item_cnt as usize).min(max_items);
    // SAFETY: `PdhGetRawCounterArrayW` populated `n` valid items inside `scratch`.
    unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(), n) }
}

fn collect_sum_array(ch: PDH_HCOUNTER, scratch: &mut Vec<u64>) -> i64 {
    let mut sum = 0i64;
    for it in fetch_pdh_array_into(ch, scratch) {
        sum = sum.saturating_add(it.RawValue.FirstValue.max(0));
    }
    sum
}

/// Group per-PID WDDM GPU engine instances by physical engine (`luid_..._phys_..._eng_..._engtype_...`).
pub(crate) fn gpu_engine_bucket(instance_name: &str) -> &str {
    if let Some(after_pid) = instance_name.strip_prefix("pid_") {
        if let Some((_, rest)) = after_pid.split_once('_') {
            return rest;
        }
    }
    instance_name
}

fn decode_wide_ptr_ascii_or_string(
    ptr: *const u16,
    ascii_buf: &mut [u8; 256],
) -> std::result::Result<&str, String> {
    if ptr.is_null() {
        return Ok("");
    }
    let mut len = 0usize;
    let mut is_ascii = true;
    while len < 1024 {
        // SAFETY: `ptr` points to NUL-terminated UTF-16 string inside PDH scratch buffer.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        if ch < 0x80 && len < ascii_buf.len() {
            ascii_buf[len] = ch as u8;
        } else {
            is_ascii = false;
            break;
        }
        len += 1;
    }
    if is_ascii && len < ascii_buf.len() {
        // Guarantee: all bytes copied into `ascii_buf[..len]` are `< 0x80` (valid ASCII/UTF-8).
        if let Ok(s) = std::str::from_utf8(&ascii_buf[..len]) {
            return Ok(s);
        }
    }
    // SAFETY: fallback to full UTF-16 decoding for non-ASCII or `>=256` length names.
    Err(unsafe { crate::os_env::wide_ptr_to_string(ptr, 1024) })
}

fn collect_gpu_engine_array(
    ch: PDH_HCOUNTER,
    scratch: &mut Vec<u64>,
    engines: &mut FastHashMap<String, (i64, u64)>,
) {
    let mut ascii_buf = [0u8; 256];
    for it in fetch_pdh_array_into(ch, scratch) {
        if it.szName.is_null() {
            continue;
        }
        let owned_name;
        let raw_name = match decode_wide_ptr_ascii_or_string(it.szName, &mut ascii_buf) {
            Ok(s) => s,
            Err(s) => {
                owned_name = s;
                &owned_name
            }
        };
        if raw_name.is_empty() {
            continue;
        }
        let bucket = gpu_engine_bucket(raw_name);
        let ts = ((it.RawValue.TimeStamp.dwHighDateTime as u64) << 32)
            | (it.RawValue.TimeStamp.dwLowDateTime as u64);
        let v = it.RawValue.FirstValue.max(0);
        if let Some(entry) = engines.get_mut(bucket) {
            entry.0 = entry.0.saturating_add(v);
            if ts > entry.1 {
                entry.1 = ts;
            }
        } else {
            engines.insert(bucket.to_owned(), (v, ts));
        }
    }
}

/// Compute max utilization (%) across active WDDM GPU engine buckets from two `PerfSnapshot` samples.
#[must_use]
pub fn compute_gpu_engine_max_pct(t0: &PerfSnapshot, t1: &PerfSnapshot) -> Option<f64> {
    if t0.gpu_engine_ticks.is_empty() || t1.gpu_engine_ticks.is_empty() {
        return None;
    }
    let mut max_pct: Option<f64> = None;
    for (eng, &(v1, ts1)) in &t1.gpu_engine_ticks {
        let Some(&(v0, ts0)) = t0.gpu_engine_ticks.get(eng) else {
            continue;
        };
        if ts1 <= ts0 || v1 < v0 {
            continue;
        }
        let pct = ((v1 - v0) as f64 / (ts1 - ts0) as f64) * 100.0;
        let clamped = round_n(pct.clamp(0.0, 100.0), 1);
        max_pct = Some(max_pct.map_or(clamped, |prev| prev.max(clamped)));
    }
    max_pct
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

fn collect_disk_array(
    key: PdhCounterKey,
    ch: PDH_HCOUNTER,
    scratch: &mut Vec<u64>,
    disks: &mut FastHashMap<String, DiskRawSample>,
) {
    let mut ascii_buf = [0u8; 256];
    for it in fetch_pdh_array_into(ch, scratch) {
        if it.szName.is_null() {
            continue;
        }
        let owned_name;
        let name = match decode_wide_ptr_ascii_or_string(it.szName, &mut ascii_buf) {
            Ok(s) => s,
            Err(s) => {
                owned_name = s;
                &owned_name
            }
        };
        if name.is_empty() || name == "_Total" {
            continue;
        }
        let ts = ((it.RawValue.TimeStamp.dwHighDateTime as u64) << 32)
            | (it.RawValue.TimeStamp.dwLowDateTime as u64);
        if !disks.contains_key(name) {
            let owned = name.to_owned();
            disks.insert(
                owned.clone(),
                DiskRawSample {
                    name: owned,
                    ..Default::default()
                },
            );
        }
        let Some(entry) = disks.get_mut(name) else {
            continue;
        };
        entry.ts_100ns = ts;
        match key {
            PdhCounterKey::DiskIdle => entry.idle_100ns = it.RawValue.FirstValue,
            PdhCounterKey::DiskReadBytes => entry.read_bytes = it.RawValue.FirstValue,
            PdhCounterKey::DiskWriteBytes => entry.write_bytes = it.RawValue.FirstValue,
            PdhCounterKey::DiskReadLat => {
                entry.avg_read_ticks = it.RawValue.FirstValue;
                entry.avg_read_base = it.RawValue.SecondValue;
            }
            PdhCounterKey::DiskWriteLat => {
                entry.avg_write_ticks = it.RawValue.FirstValue;
                entry.avg_write_base = it.RawValue.SecondValue;
            }
            PdhCounterKey::DiskQueueLen => entry.queue_len = it.RawValue.FirstValue,
            _ => {}
        }
    }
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
    pub gpu_engine_max_pct: Option<f64>,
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

    let tot_gb = {
        static TOTAL_GB: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
        *TOTAL_GB.get_or_init(|| {
            if let Ok(mem) = super::os_cpu::query_os_memory_quick() {
                if mem.total_gb > 0.5 {
                    return mem.total_gb;
                }
            }
            32.0
        })
    };
    let press_free_lim = (tot_gb * 0.12).clamp(1.5, 6.0);
    let tight_free_lim = (tot_gb * 0.20).clamp(2.5, 10.0);
    let cold_free_lim = (tot_gb * 0.24).clamp(3.0, 12.0);
    let cold_fz_lim = (tot_gb * 0.12).clamp(1.5, 6.0);

    let sb_squeezed = standby_gb < sb_warn && free_zero_gb < sb_max_fz && free_gb < sb_max_av;
    let under_pressure = free_gb < press_free_lim || commit_pct >= 80.0 || sb_squeezed;
    let standby_tight = standby_gb < cold_sb_min && free_gb < tight_free_lim;
    let ample_standby = standby_gb >= cold_sb_min && free_gb >= cold_sb_min && commit_pct < 80.0;
    let cold_no_pressure =
        free_gb >= cold_free_lim && commit_pct < 55.0 && free_zero_gb >= cold_fz_lim;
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
        gpu_engine_max_pct: compute_gpu_engine_max_pct(t0, t1),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_engine_bucket_and_utilization_compute_cleanly() {
        assert_eq!(
            gpu_engine_bucket("pid_1234_luid_0x00000000_0x00010A4F_phys_0_eng_0_engtype_3D"),
            "luid_0x00000000_0x00010A4F_phys_0_eng_0_engtype_3D"
        );
        let mut t0 = PerfSnapshot::default();
        t0.gpu_engine_ticks.insert(
            "luid_0_phys_0_eng_0_engtype_3D".to_owned(),
            (1_000_000, 10_000_000),
        );
        let mut t1 = PerfSnapshot::default();
        t1.gpu_engine_ticks.insert(
            "luid_0_phys_0_eng_0_engtype_3D".to_owned(),
            (3_500_000, 20_000_000),
        );
        assert_eq!(compute_gpu_engine_max_pct(&t0, &t1), Some(25.0));
        assert_eq!(
            compute_gpu_engine_max_pct(&PerfSnapshot::default(), &t1),
            None
        );
    }
}
