use maint_core::error::{MaintError, Result};
pub use maint_core::math::round_n;
use std::sync::OnceLock;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION,
    PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLogicalProcessorInformationEx, GetSystemInfo, GetTickCount64, GlobalMemoryStatusEx,
    RelationProcessorCore, MEMORYSTATUSEX, SYSTEM_INFO, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId,
    SM_CXSCREEN, SM_CYSCREEN,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

#[derive(Debug, Clone, Default)]
pub struct OsMemoryQuick {
    pub total_gb: f64,
    pub available_gb: f64,
    pub used_gb: f64,
    pub commit_gb: f64,
    pub commit_limit_gb: f64,
    pub commit_peak_gb: f64,
    pub commit_pct: f64,
    pub non_paged_gb: f64,
    pub paged_gb: f64,
    pub kernel_total_gb: f64,
    pub system_cache_gb: f64,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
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
    let (
        commit_gb,
        commit_limit_gb,
        commit_peak_gb,
        non_paged_gb,
        paged_gb,
        kernel_total_gb,
        system_cache_gb,
        handle_count,
        process_count,
        thread_count,
    ) = if pi_ok && pi.PageSize > 0 {
        let ps = pi.PageSize as f64;
        (
            round_n((pi.CommitTotal as f64 * ps) / g, 2),
            round_n((pi.CommitLimit as f64 * ps) / g, 2),
            round_n((pi.CommitPeak as f64 * ps) / g, 2),
            round_n((pi.KernelNonpaged as f64 * ps) / g, 2),
            round_n((pi.KernelPaged as f64 * ps) / g, 2),
            round_n((pi.KernelTotal as f64 * ps) / g, 2),
            round_n((pi.SystemCache as f64 * ps) / g, 2),
            pi.HandleCount,
            pi.ProcessCount,
            pi.ThreadCount,
        )
    } else {
        let tot_c = round_n(ms.ullTotalPageFile as f64 / g, 2);
        let avail_c = round_n(ms.ullAvailPageFile as f64 / g, 2);
        (
            round_n((tot_c - avail_c).max(0.0), 2),
            tot_c,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
            0,
            0,
            0,
        )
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
        commit_peak_gb,
        commit_pct,
        non_paged_gb,
        paged_gb,
        kernel_total_gb,
        system_cache_gb,
        handle_count,
        process_count,
        thread_count,
        pagefile_alloc_mb: pf_alloc_mb,
        pagefile_used_mb: 0,
    })
}

#[derive(Debug, Clone, Default)]
pub struct PowerAndIdleStatus {
    pub on_ac_power: bool,
    pub battery_pct: Option<u8>,
    pub power_saver: bool,
    pub user_idle_sec: Option<u64>,
    pub foreground_fullscreen: bool,
    pub foreground_pid: Option<u32>,
}

#[inline]
fn eq_utf16_ascii(wide: &[u16], ascii: &str) -> bool {
    wide.len() == ascii.len()
        && wide
            .iter()
            .zip(ascii.bytes())
            .all(|(&w, b)| w == u16::from(b))
}

/// Query AC/battery state, user keyboard/mouse idle seconds, and non-desktop fullscreen foreground activity.
#[must_use]
pub fn query_power_and_idle_status() -> PowerAndIdleStatus {
    let mut sps = SYSTEM_POWER_STATUS::default();
    let mut on_ac_power = true;
    let mut battery_pct = None;
    let mut power_saver = false;
    // SAFETY: `sps` is stack-allocated `SYSTEM_POWER_STATUS`.
    if unsafe { GetSystemPowerStatus(&mut sps) } != 0 {
        on_ac_power = sps.ACLineStatus != 0;
        if sps.BatteryLifePercent <= 100 {
            battery_pct = Some(sps.BatteryLifePercent);
        }
        power_saver = (sps.SystemStatusFlag & 1) != 0;
    }

    let mut lii = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `lii.cbSize` initialized; `GetTickCount64` monotonic since boot.
    let user_idle_sec = if unsafe { GetLastInputInfo(&mut lii) } != 0 {
        // SAFETY: `GetTickCount64` reads monotonic ms since boot without preconditions.
        let now_ticks = unsafe { GetTickCount64() } as u32;
        Some(u64::from(now_ticks.wrapping_sub(lii.dwTime)) / 1000)
    } else {
        None
    };

    let mut foreground_fullscreen = false;
    let mut foreground_pid = None;
    // SAFETY: read-only window & screen metrics queries.
    let hwnd = unsafe { GetForegroundWindow() };
    if !hwnd.is_null() {
        let mut fg_pid = 0u32;
        // SAFETY: `hwnd` non-null; `fg_pid` is initialized stack out pointer.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut fg_pid);
        }
        let mut cls = [0u16; 64];
        // SAFETY: `cls` buffer holds 64 UTF-16 code units.
        let clen = unsafe { GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) };
        let cls_slice = if clen > 0 {
            &cls[..(clen as usize).min(cls.len())]
        } else {
            &[]
        };
        let is_shell_surface = eq_utf16_ascii(cls_slice, "Progman")
            || eq_utf16_ascii(cls_slice, "WorkerW")
            || eq_utf16_ascii(cls_slice, "Shell_TrayWnd")
            || eq_utf16_ascii(cls_slice, "Shell_SecondaryTrayWnd");
        if !is_shell_surface {
            if fg_pid > 4 {
                foreground_pid = Some(fg_pid);
            }
            let mut rc = RECT::default();
            // SAFETY: `rc` is stack-allocated `RECT`.
            if unsafe { GetWindowRect(hwnd, &mut rc) } != 0 {
                let (mon_left, mon_top, mon_right, mon_bottom) = {
                    // SAFETY: `hwnd` is a foreground HWND; `MONITORINFO` cbSize is properly set.
                    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
                    let mut mi = MONITORINFO {
                        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                        ..Default::default()
                    };
                    // SAFETY: `hmon` was validated non-null and `mi.cbSize` is initialized.
                    if !hmon.is_null() && unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
                        (
                            mi.rcMonitor.left,
                            mi.rcMonitor.top,
                            mi.rcMonitor.right,
                            mi.rcMonitor.bottom,
                        )
                    } else {
                        // SAFETY: metric indices are standard constants.
                        (0, 0, unsafe { GetSystemMetrics(SM_CXSCREEN) }, unsafe {
                            GetSystemMetrics(SM_CYSCREEN)
                        })
                    }
                };
                if (mon_right - mon_left) > 0
                    && (mon_bottom - mon_top) > 0
                    && rc.left <= mon_left
                    && rc.top <= mon_top
                    && rc.right >= mon_right
                    && rc.bottom >= mon_bottom
                {
                    foreground_fullscreen = true;
                }
            }
        }
    }

    PowerAndIdleStatus {
        on_ac_power,
        battery_pct,
        power_saver,
        user_idle_sec,
        foreground_fullscreen,
        foreground_pid,
    }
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
    static CPU_HW_CACHE: OnceLock<CpuHwInfo> = OnceLock::new();
    CPU_HW_CACHE
        .get_or_init(|| {
            let mut name = "CPU".to_owned();
            let mut max_mhz = 0u32;
            if let Ok(hklm) =
                RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(crate::constants::REG_CPU_0_SUBKEY)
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
            // SAFETY: first call probes required byte buffer length for multi-group topology (`>64` CPUs).
            unsafe {
                let _ = GetLogicalProcessorInformationEx(
                    RelationProcessorCore,
                    std::ptr::null_mut(),
                    &mut len,
                );
            }
            if len > 0 {
                let mut buf = vec![0u8; len as usize];
                // SAFETY: `buf` holds `len` writable bytes matching `GetLogicalProcessorInformationEx`.
                if unsafe {
                    GetLogicalProcessorInformationEx(
                        RelationProcessorCore,
                        buf.as_mut_ptr().cast(),
                        &mut len,
                    )
                } != 0
                {
                    let valid = (len as usize).min(buf.len());
                    let hdr_sz = std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
                    let mask_sz = std::mem::size_of::<
                        windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY,
                    >();
                    let mut off = 0usize;
                    while off + hdr_sz <= valid {
                        // SAFETY: alignment-safe copy of fixed `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` header.
                        let rec = unsafe {
                            std::ptr::read_unaligned(
                                buf.as_ptr()
                                    .add(off)
                                    .cast::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(),
                            )
                        };
                        let rec_sz = rec.Size as usize;
                        if rec_sz < hdr_sz || off + rec_sz > valid {
                            break;
                        }
                        if rec.Relationship == RelationProcessorCore {
                            cores += 1;
                            // SAFETY: `Anonymous.Processor` valid when `Relationship == RelationProcessorCore`.
                            let group_cnt = unsafe { rec.Anonymous.Processor.GroupCount as usize };
                            let masks_base = off
                                + std::mem::offset_of!(
                                    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
                                    Anonymous
                                )
                                + std::mem::offset_of!(
                                    windows_sys::Win32::System::SystemInformation::PROCESSOR_RELATIONSHIP,
                                    GroupMask
                                );
                            for g in 0..group_cnt {
                                let m_off = masks_base + g * mask_sz;
                                if m_off + mask_sz > off + rec_sz {
                                    break;
                                }
                                // SAFETY: `m_off + mask_sz <= valid`; unaligned read avoids alignment UB.
                                let ga = unsafe {
                                    std::ptr::read_unaligned(
                                        buf.as_ptr().add(m_off).cast::<windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY>(),
                                    )
                                };
                                logical += ga.Mask.count_ones();
                            }
                        }
                        off += rec_sz;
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
        })
        .clone()
}

/// Gently trim working set pages of an idle non-system user process (`EmptyWorkingSet`) and
/// return the measured working-set reduction in MiB when successful.
/// Never targets `pid <= 4` and degrades gracefully (`None`) on protected processes.
#[must_use]
pub fn trim_process_working_set_measured(pid: u32) -> Option<f64> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: requests only quota-trim + limited query rights.
    let h = unsafe {
        OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if h.is_null() {
        return None;
    }
    let read_ws_bytes = |proc_h: HANDLE| -> Option<usize> {
        let mut pmc = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `proc_h` valid handle with `PROCESS_QUERY_LIMITED_INFORMATION`; `pmc.cb` initialized.
        if unsafe { GetProcessMemoryInfo(proc_h, &raw mut pmc, pmc.cb) } != 0 {
            Some(pmc.WorkingSetSize)
        } else {
            None
        }
    };
    let before_ws = read_ws_bytes(h);
    // SAFETY: valid process handle with `PROCESS_SET_QUOTA`.
    let ok = unsafe { EmptyWorkingSet(h) != 0 };
    let after_ws = if ok { read_ws_bytes(h) } else { None };
    // SAFETY: closes handle returned by `OpenProcess`.
    unsafe {
        let _ = CloseHandle(h);
    }
    if !ok {
        return None;
    }
    let freed_mb = match (before_ws, after_ws) {
        (Some(b), Some(a)) => round_n(b.saturating_sub(a) as f64 / 1_048_576.0, 1),
        _ => 0.0,
    };
    Some(freed_mb)
}

/// Gently trim working set pages of an idle non-system user process (`EmptyWorkingSet`).
/// Never targets `pid <= 4` and degrades gracefully (`false`) on protected processes.
#[must_use]
pub fn trim_process_working_set(pid: u32) -> bool {
    trim_process_working_set_measured(pid).is_some()
}

fn enable_profile_single_process_privilege() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: opens current process token with privilege adjust access.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut tok,
            )
        } == 0
            || tok.is_null()
        {
            return false;
        }
        let priv_w: Vec<u16> = "SeProfileSingleProcessPrivilege\0".encode_utf16().collect();
        let mut luid = LUID::default();
        // SAFETY: valid NUL-terminated privilege name and mutable `LUID`.
        let ok_lookup =
            unsafe { LookupPrivilegeValueW(std::ptr::null(), priv_w.as_ptr(), &mut luid) != 0 };
        let mut ok_adjust = false;
        if ok_lookup {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // SAFETY: `tok` valid, `tp` sized to single `LUID_AND_ATTRIBUTES`.
            unsafe {
                if AdjustTokenPrivileges(
                    tok,
                    0,
                    &tp,
                    std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) != 0
                {
                    ok_adjust = GetLastError() == 0;
                }
            }
        }
        // SAFETY: closes token handle.
        unsafe {
            let _ = CloseHandle(tok);
        }
        ok_lookup && ok_adjust
    })
}

/// Aggregated mean CPU time counters across all logical processors (`NtQuerySystemInformation(8)`),
/// expressed in 100-nanosecond ticks matching PDH `_Total` semantics alongside current FILETIME `ts_100ns`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NtCpuPerfTotals {
    pub ts_100ns: u64,
    pub idle_100ns: i64,
    pub priv_100ns: i64,
    pub int_100ns: i64,
    pub dpc_100ns: i64,
    pub cpu_count: usize,
}

/// Query per-logical-CPU idle/privileged/interrupt/DPC ticks via
/// `NtQuerySystemInformation(SystemProcessorPerformanceInformation = 8)` in a single syscall.
#[must_use]
pub fn query_cpu_perf_nt() -> Option<NtCpuPerfTotals> {
    use windows_sys::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessorPerformanceInformation,
    };
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION;

    let mut ft = FILETIME::default();
    // SAFETY: `ft` is valid stack storage for current UTC FILETIME (100ns ticks).
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    let ts_100ns = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);

    let mut buf = [SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION::default(); 256];
    let max_bytes = std::mem::size_of_val(&buf) as u32;
    let mut ret_len = 0u32;
    // SAFETY: `buf` is contiguous writable array for up to 256 logical CPUs; `ret_len` receives written bytes.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemProcessorPerformanceInformation,
            buf.as_mut_ptr().cast(),
            max_bytes,
            &mut ret_len,
        )
    };
    let elem_sz = std::mem::size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>();
    if status != crate::constants::NT_STATUS_SUCCESS || (ret_len as usize) < elem_sz {
        return None;
    }
    let count = ((ret_len as usize) / elem_sz).min(buf.len());
    if count == 0 {
        return None;
    }
    let (mut sum_idle, mut sum_priv, mut sum_dpc, mut sum_int) = (0i128, 0i128, 0i128, 0i128);
    for cpu in &buf[..count] {
        let idle = i128::from(cpu.IdleTime);
        let kernel_excl_idle = i128::from(cpu.KernelTime).saturating_sub(idle).max(0);
        sum_idle += idle;
        sum_priv += kernel_excl_idle;
        sum_dpc += i128::from(cpu.Reserved1[0]);
        sum_int += i128::from(cpu.Reserved1[1]);
    }
    let n = count as i128;
    Some(NtCpuPerfTotals {
        ts_100ns,
        idle_100ns: i64::try_from(sum_idle / n).unwrap_or(i64::MAX),
        priv_100ns: i64::try_from(sum_priv / n).unwrap_or(i64::MAX),
        int_100ns: i64::try_from(sum_int / n).unwrap_or(i64::MAX),
        dpc_100ns: i64::try_from(sum_dpc / n).unwrap_or(i64::MAX),
        cpu_count: count,
    })
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawMemoryCombineInfoEx {
    handle: usize,
    pages_combined: usize,
    flags: u32,
}

/// Request non-destructive physical page deduplication (`SystemCombinePhysicalMemoryInformation = 130`)
/// via `NtSetSystemInformation`. Requires `SeProfileSingleProcessPrivilege`; returns `Ok(None)` when unprivileged/unsupported.
pub fn combine_physical_memory_pages() -> Result<Option<u64>> {
    use crate::constants::{NT_STATUS_SUCCESS, SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS};
    type NtSetSysInfoMutFn = unsafe extern "system" fn(i32, *mut core::ffi::c_void, u32) -> i32;
    struct NtSetSysHolder {
        _lib: libloading::Library,
        func: NtSetSysInfoMutFn,
    }
    static NT_SET_SYS_COMBINE: OnceLock<
        std::result::Result<NtSetSysHolder, (&'static str, u32, String)>,
    > = OnceLock::new();

    if !enable_profile_single_process_privilege() {
        return Ok(None);
    }
    let holder = NT_SET_SYS_COMBINE
        .get_or_init(|| {
            // SAFETY: `ntdll.dll` stays resident for process lifetime.
            let lib = unsafe { libloading::Library::new("ntdll.dll") }
                .map_err(|e| ("LoadLibrary(ntdll.dll)", 126u32, e.to_string()))?;
            // SAFETY: `lib` (`ntdll.dll`) stays cached in `OnceLock`; lookup NUL-terminated proc.
            let sym = unsafe { lib.get::<NtSetSysInfoMutFn>(b"NtSetSystemInformation\0") }
                .map_err(|e| {
                    (
                        "GetProcAddress(NtSetSystemInformation)",
                        127u32,
                        e.to_string(),
                    )
                })?;
            let func = *sym;
            Ok(NtSetSysHolder { _lib: lib, func })
        })
        .as_ref()
        .map_err(|(api, code, detail)| MaintError::Win32 {
            api,
            code: *code,
            detail: detail.clone(),
        })?;

    let mut info = RawMemoryCombineInfoEx::default();
    // SAFETY: `info` is `#[repr(C)]` matching `MEMORY_COMBINE_INFORMATION_EX`.
    let status = unsafe {
        (holder.func)(
            SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS,
            (&raw mut info).cast(),
            std::mem::size_of::<RawMemoryCombineInfoEx>() as u32,
        )
    };
    if status == NT_STATUS_SUCCESS {
        Ok(Some(info.pages_combined as u64))
    } else {
        Ok(None)
    }
}

/// Purge only the **Low-Priority** Standby page list (`MemoryPurgeLowPriorityStandbyList = 5`) via `NtSetSystemInformation`.
/// Requires `SeProfileSingleProcessPrivilege` (typically Administrator/SYSTEM); returns `Ok(false)` on insufficient privilege.
pub fn purge_low_priority_standby_list() -> Result<bool> {
    use crate::constants::{
        MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST, NT_STATUS_ACCESS_DENIED,
        NT_STATUS_PRIVILEGE_NOT_HELD, NT_STATUS_SUCCESS, SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
    };
    type NtSetSysInfoFn = unsafe extern "system" fn(i32, *const i32, u32) -> i32;
    struct NtSetSysInfoHolder {
        _lib: libloading::Library,
        func: NtSetSysInfoFn,
    }
    static NT_SET_SYS_INFO: OnceLock<
        std::result::Result<NtSetSysInfoHolder, (&'static str, u32, String)>,
    > = OnceLock::new();
    if !enable_profile_single_process_privilege() {
        return Ok(false);
    }
    let holder = NT_SET_SYS_INFO
        .get_or_init(|| {
            // SAFETY: `ntdll.dll` stays resident for process lifetime; caches `NtSetSystemInformation`.
            let lib = unsafe { libloading::Library::new("ntdll.dll") }
                .map_err(|e| ("LoadLibrary(ntdll.dll)", 126u32, e.to_string()))?;
            // SAFETY: `lib` (`ntdll.dll`) stays cached in `OnceLock`; lookup NUL-terminated proc.
            let sym_ptr = unsafe { lib.get::<NtSetSysInfoFn>(b"NtSetSystemInformation\0") }
                .map_err(|e| {
                    (
                        "GetProcAddress(NtSetSystemInformation)",
                        127u32,
                        e.to_string(),
                    )
                })?;
            let func = *sym_ptr;
            Ok(NtSetSysInfoHolder { _lib: lib, func })
        })
        .as_ref()
        .map_err(|(api, code, detail)| MaintError::Win32 {
            api,
            code: *code,
            detail: detail.clone(),
        })?;
    let cmd = MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST;
    // SAFETY: cached Win32 `NtSetSystemInformation` proc pointer backed by living `_lib` with 4-byte command.
    let status = unsafe {
        (holder.func)(
            SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
            &raw const cmd,
            std::mem::size_of::<i32>() as u32,
        )
    };
    if status == NT_STATUS_SUCCESS {
        Ok(true)
    } else if status == NT_STATUS_PRIVILEGE_NOT_HELD || status == NT_STATUS_ACCESS_DENIED {
        Ok(false)
    } else {
        Err(MaintError::Win32 {
            api: "NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)",
            code: status as u32,
            detail: "kernel returned non-zero NTSTATUS".to_owned(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyRescueSkipReason {
    Disabled,
    PostWakeGrace,
    CooldownActive,
    TypeAFreeZeroSpike,
    HighCommitOrStandbyHealthy,
    InsufficientLowPriorityStandby,
    LowPriorityShareTooSmall,
}

#[derive(Debug, Clone, Copy)]
pub struct StandbyRescueDecision {
    pub should_purge: bool,
    pub skip_reason: Option<StandbyRescueSkipReason>,
    pub low_prio_gb: f64,
    pub high_prio_gb: f64,
    pub free_zero_gb: f64,
}

/// Host virtual memory page size queried once via `GetSystemInfo` (fallback 4096 bytes).
#[must_use]
pub fn system_page_size_bytes() -> u64 {
    static PAGE_SIZE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `SYSTEM_INFO` is POD zero-initialized and populated by `GetSystemInfo`.
        let mut info = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
        // SAFETY: `info` points to writable `SYSTEM_INFO` storage.
        unsafe { GetSystemInfo(&mut info) };
        if info.dwPageSize > 0 {
            u64::from(info.dwPageSize)
        } else {
            4096
        }
    })
}

/// Evaluate whether `NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)` should run
/// (distinguishing Type-B cold Standby bloat from Type-A working-set spikes).
#[must_use]
pub fn evaluate_low_priority_standby_rescue(
    lists: &SystemMemoryListStats,
    commit_pct: f64,
    cfg: &maint_core::RuntimeMonCfg,
    last_rescue_age_min: Option<f64>,
    since_wake_sec: Option<f64>,
) -> StandbyRescueDecision {
    let page_to_gb = system_page_size_bytes() as f64 / maint_core::math::BYTES_PER_GIB;
    let free_zero_gb = round_n(
        (lists.zero_page_count.saturating_add(lists.free_page_count)) as f64 * page_to_gb,
        2,
    );
    let low_prio_gb = lists.low_priority_standby_gb;
    let high_prio_gb = lists.high_priority_standby_gb;
    let mk = |should_purge, skip_reason| StandbyRescueDecision {
        should_purge,
        skip_reason,
        low_prio_gb,
        high_prio_gb,
        free_zero_gb,
    };
    if !cfg.enable_low_priority_standby_rescue {
        return mk(false, Some(StandbyRescueSkipReason::Disabled));
    }
    if since_wake_sec.is_some_and(|s| s < 90.0) {
        return mk(false, Some(StandbyRescueSkipReason::PostWakeGrace));
    }
    let cooldown_m = cfg.resolved_standby_rescue_cooldown_minutes();
    if last_rescue_age_min.is_some_and(|m| m < cooldown_m) {
        return mk(false, Some(StandbyRescueSkipReason::CooldownActive));
    }
    let max_fz = if cfg.standby_squeeze_max_free_zero_gb > 0.0 {
        cfg.standby_squeeze_max_free_zero_gb
    } else {
        2.0
    };
    if free_zero_gb >= max_fz {
        return mk(false, Some(StandbyRescueSkipReason::TypeAFreeZeroSpike));
    }
    let sb_warn = if cfg.standby_warn_gb > 0.0 {
        cfg.standby_warn_gb
    } else {
        4.0
    };
    let commit_trigger = commit_pct >= cfg.resolved_standby_rescue_commit_pct();
    let total_sb = (low_prio_gb + high_prio_gb).max(0.01);
    let share = low_prio_gb / total_sb;
    let effective_low_gb = if lists.standby_priority_pages.iter().any(|&p| p > 0) {
        let p0_gb = round_n(lists.standby_priority_pages[0] as f64 * page_to_gb, 3);
        if p0_gb > 0.0 {
            p0_gb.max(low_prio_gb * 0.5)
        } else {
            low_prio_gb
        }
    } else {
        low_prio_gb
    };
    // Guard narrow 2..4GB dead-zone by allowing cold Priority-0-dominated Type-B bloat when commit >= 72%.
    let cold_type_b_bloat = low_prio_gb >= sb_warn * 1.5
        && free_zero_gb < max_fz * 0.5
        && share >= 0.70
        && commit_pct >= 72.0;
    let standby_tight = lists.standby_total_gb < sb_warn || commit_trigger || cold_type_b_bloat;
    if !standby_tight {
        return mk(
            false,
            Some(StandbyRescueSkipReason::HighCommitOrStandbyHealthy),
        );
    }
    if effective_low_gb < cfg.resolved_standby_rescue_min_low_prio_gb() {
        return mk(
            false,
            Some(StandbyRescueSkipReason::InsufficientLowPriorityStandby),
        );
    }
    if share < 0.60 {
        return mk(
            false,
            Some(StandbyRescueSkipReason::LowPriorityShareTooSmall),
        );
    }
    mk(true, None)
}

/// Kernel physical memory page-list breakdown across Standby Priorities `0..=7` (`NtQuerySystemInformation(80)`).
#[derive(Debug, Clone, Default)]
pub struct SystemMemoryListStats {
    pub zero_page_count: u64,
    pub free_page_count: u64,
    pub modified_page_count: u64,
    pub modified_no_write_page_count: u64,
    pub bad_page_count: u64,
    pub standby_priority_pages: [u64; 8],
    pub repurposed_priority_pages: [u64; 8],
    pub standby_priority_mb: [f64; 8],
    pub low_priority_standby_gb: f64,
    pub high_priority_standby_gb: f64,
    pub standby_total_gb: f64,
    pub modified_gb: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSystemMemoryListInfoV1 {
    zero_page_count: usize,
    free_page_count: usize,
    modified_page_count: usize,
    modified_no_write_page_count: usize,
    bad_page_count: usize,
    page_count_by_priority: [usize; 8],
    repurposed_pages_by_priority: [usize; 8],
}

/// Query live Standby Priority 0..7, Modified, Zero, and Free page counts via `NtQuerySystemInformation(SystemMemoryListInformation = 80)`.
/// Returns `None` gracefully when `SeProfileSingleProcessPrivilege` is unavailable (non-elevated token).
#[must_use]
pub fn query_system_memory_lists() -> Option<SystemMemoryListStats> {
    use crate::constants::{
        NT_STATUS_INFO_LENGTH_MISMATCH, NT_STATUS_SUCCESS, SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
    };
    let _ = enable_profile_single_process_privilege();
    let mut raw_u64 = [0u64; 24]; // 192 bytes >= both 168B (Win10) and 176B (Win11) structs
    let mut ret_len = 0u32;
    let try_sizes = [
        std::mem::size_of::<RawSystemMemoryListInfoV1>() + std::mem::size_of::<usize>(),
        std::mem::size_of::<RawSystemMemoryListInfoV1>(),
    ];
    let mut succeeded = false;
    for sz in try_sizes {
        let mut try_len = sz as u32;
        // SAFETY: `raw_u64` holds >= `try_len` writable bytes for `SYSTEM_MEMORY_LIST_INFORMATION`.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                raw_u64.as_mut_ptr().cast(),
                try_len,
                &mut ret_len,
            )
        };
        if status == NT_STATUS_SUCCESS {
            succeeded = true;
            break;
        }
        if status == NT_STATUS_INFO_LENGTH_MISMATCH
            && (ret_len as usize) >= std::mem::size_of::<RawSystemMemoryListInfoV1>()
            && (ret_len as usize) <= raw_u64.len() * std::mem::size_of::<u64>()
        {
            try_len = ret_len;
            // SAFETY: `ret_len` fits inside `raw_u64` bounds validated above.
            let retry_status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                    raw_u64.as_mut_ptr().cast(),
                    try_len,
                    &mut ret_len,
                )
            };
            if retry_status == NT_STATUS_SUCCESS {
                succeeded = true;
                break;
            }
        }
    }
    if !succeeded {
        return None;
    }
    // SAFETY: first `size_of::<RawSystemMemoryListInfoV1>()` bytes populated by `NtQuerySystemInformation`.
    let raw =
        unsafe { std::ptr::read_unaligned(raw_u64.as_ptr().cast::<RawSystemMemoryListInfoV1>()) };
    let page_bytes = system_page_size_bytes() as f64;
    let to_mb = page_bytes / maint_core::math::BYTES_PER_MIB;
    let to_gb = page_bytes / maint_core::math::BYTES_PER_GIB;
    let mut standby_pages = [0u64; 8];
    let mut repurposed_pages = [0u64; 8];
    let mut standby_mb = [0.0f64; 8];
    let mut low_pages = 0u64;
    let mut high_pages = 0u64;
    for i in 0..8 {
        let sp = raw.page_count_by_priority[i] as u64;
        standby_pages[i] = sp;
        repurposed_pages[i] = raw.repurposed_pages_by_priority[i] as u64;
        standby_mb[i] = round_n(sp as f64 * to_mb, 1);
        if i <= 4 {
            low_pages = low_pages.saturating_add(sp);
        } else {
            high_pages = high_pages.saturating_add(sp);
        }
    }
    let total_standby_pages = low_pages.saturating_add(high_pages);
    Some(SystemMemoryListStats {
        zero_page_count: raw.zero_page_count as u64,
        free_page_count: raw.free_page_count as u64,
        modified_page_count: raw.modified_page_count as u64,
        modified_no_write_page_count: raw.modified_no_write_page_count as u64,
        bad_page_count: raw.bad_page_count as u64,
        standby_priority_pages: standby_pages,
        repurposed_priority_pages: repurposed_pages,
        standby_priority_mb: standby_mb,
        low_priority_standby_gb: round_n(low_pages as f64 * to_gb, 3),
        high_priority_standby_gb: round_n(high_pages as f64 * to_gb, 3),
        standby_total_gb: round_n(total_standby_pages as f64 * to_gb, 3),
        modified_gb: round_n(raw.modified_page_count as f64 * to_gb, 3),
    })
}

/// Zero-syscall kernel interrupt time in milliseconds read atomically via `KUSER_SHARED_DATA` (`0x7FFE0000 + 0x08`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[must_use]
#[inline]
pub fn read_kuser_interrupt_time_ms() -> u64 {
    let base = crate::constants::KUSER_SHARED_DATA_VA as *const u8;
    loop {
        // SAFETY: `KUSER_SHARED_DATA` is mapped read-only at `0x7FFE_0000` in every x86/x64 Windows process.
        // Retrying when `High1Time != High2Time` guarantees a torn-read-free 64-bit `KSYSTEM_TIME`.
        let (hi1, lo, hi2) = unsafe {
            let h1 = std::ptr::read_volatile(base.add(0x0C).cast::<i32>());
            let l = std::ptr::read_volatile(base.add(0x08).cast::<u32>());
            let h2 = std::ptr::read_volatile(base.add(0x10).cast::<i32>());
            (h1, l, h2)
        };
        if hi1 == hi2 {
            let ticks_100ns = ((hi1 as u32 as u64) << 32) | u64::from(lo);
            return ticks_100ns / 10_000;
        }
        std::hint::spin_loop();
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
#[must_use]
#[inline]
pub fn read_kuser_interrupt_time_ms() -> u64 {
    // SAFETY: Win32 monotonic millisecond tick count fallback on non-x86 architectures.
    unsafe { GetTickCount64() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_working_set_guards_system_pids() {
        assert!(!trim_process_working_set(0));
        assert!(!trim_process_working_set(4));
    }

    #[test]
    fn kuser_interrupt_time_is_monotonic_and_nonzero() {
        let t1 = read_kuser_interrupt_time_ms();
        let t2 = read_kuser_interrupt_time_ms();
        assert!(t1 > 0);
        assert!(t2 >= t1);
        if let Some(lists) = query_system_memory_lists() {
            assert!(lists.standby_total_gb >= 0.0);
        }
    }

    #[test]
    fn query_cpu_perf_nt_and_combine_memory_pages_behave_safely() {
        let cpu = query_cpu_perf_nt();
        assert!(cpu.is_some());
        if let Some(c) = cpu {
            assert!(c.cpu_count >= 1);
            assert!(c.ts_100ns > 0);
        }
        let comb = combine_physical_memory_pages();
        assert!(comb.is_ok());
    }
}
