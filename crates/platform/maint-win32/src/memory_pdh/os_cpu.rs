use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};

pub use super::os_cpu_lists::{
    StandbyRescueDecision, StandbyRescueSkipReason, SystemMemoryListStats,
    evaluate_low_priority_standby_rescue, query_system_memory_lists, read_kuser_interrupt_time_ms,
};
pub use super::os_cpu_power::{
    CpuHwInfo, OsMemoryQuick, PowerAndIdleStatus, query_cpu_hardware_info, query_os_memory_quick,
    query_power_and_idle_status,
};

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
    crate::handles::close_raw_handle(h);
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

pub(super) fn enable_profile_single_process_privilege() -> bool {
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
        crate::handles::close_raw_handle(tok);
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
