use maint_core::error::{MaintError, Result};
pub use maint_core::math::round_n;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID, RECT};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLogicalProcessorInformation, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetSystemMetrics, GetWindowRect, SM_CXSCREEN, SM_CYSCREEN,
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
        let now_ticks = unsafe { GetTickCount64() } as u32;
        Some(u64::from(now_ticks.wrapping_sub(lii.dwTime)) / 1000)
    } else {
        None
    };

    let mut foreground_fullscreen = false;
    // SAFETY: read-only window & screen metrics queries.
    let hwnd = unsafe { GetForegroundWindow() };
    if !hwnd.is_null() {
        let mut cls = [0u16; 64];
        // SAFETY: `cls` buffer holds 64 UTF-16 code units.
        let clen = unsafe { GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) };
        let cname = if clen > 0 {
            String::from_utf16_lossy(&cls[..clen as usize])
        } else {
            String::new()
        };
        if !matches!(
            cname.as_str(),
            "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
        ) {
            let mut rc = RECT::default();
            // SAFETY: `rc` is stack-allocated `RECT`.
            if unsafe { GetWindowRect(hwnd, &mut rc) } != 0 {
                // SAFETY: metric indices are standard constants.
                let sw = unsafe { GetSystemMetrics(SM_CXSCREEN) };
                let sh = unsafe { GetSystemMetrics(SM_CYSCREEN) };
                if sw > 0
                    && sh > 0
                    && rc.left <= 0
                    && rc.top <= 0
                    && rc.right >= sw
                    && rc.bottom >= sh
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

/// Gently trim working set pages of an idle non-system user process (`EmptyWorkingSet`).
/// Never targets `pid <= 4` and degrades gracefully (`false`) on protected processes.
#[must_use]
pub fn trim_process_working_set(pid: u32) -> bool {
    if pid <= 4 {
        return false;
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
        return false;
    }
    // SAFETY: valid process handle with `PROCESS_SET_QUOTA`.
    let ok = unsafe { EmptyWorkingSet(h) != 0 };
    // SAFETY: closes handle returned by `OpenProcess`.
    unsafe {
        let _ = CloseHandle(h);
    }
    ok
}

fn enable_profile_single_process_privilege() -> bool {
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
            let _ = AdjustTokenPrivileges(
                tok,
                0,
                &tp,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
    // SAFETY: closes token handle.
    unsafe {
        let _ = CloseHandle(tok);
    }
    ok_lookup
}

/// Purge only the **Low-Priority** Standby page list (`MemoryPurgeLowPriorityStandbyList = 5`) via `NtSetSystemInformation`.
/// Requires `SeProfileSingleProcessPrivilege` (typically Administrator/SYSTEM); returns `Ok(false)` on insufficient privilege.
pub fn purge_low_priority_standby_list() -> Result<bool> {
    const SYSTEM_MEMORY_LIST_INFORMATION: i32 = 80;
    const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;
    if !enable_profile_single_process_privilege() {
        return Ok(false);
    }
    // SAFETY: `ntdll.dll` is always loaded in Win32 user processes; resolves `NtSetSystemInformation`.
    let ntdll =
        unsafe { libloading::Library::new("ntdll.dll") }.map_err(|e| MaintError::Win32 {
            api: "LoadLibrary(ntdll.dll)",
            code: 126,
            detail: e.to_string(),
        })?;
    type NtSetSysInfoFn = unsafe extern "system" fn(i32, *const i32, u32) -> i32;
    // SAFETY: symbol matches Win32 native `NtSetSystemInformation(SYSTEM_INFORMATION_CLASS, PVOID, ULONG)`.
    let func: libloading::Symbol<'_, NtSetSysInfoFn> =
        unsafe { ntdll.get(b"NtSetSystemInformation\0") }.map_err(|e| MaintError::Win32 {
            api: "GetProcAddress(NtSetSystemInformation)",
            code: 127,
            detail: e.to_string(),
        })?;
    let cmd = MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST;
    // SAFETY: valid initialized stack `i32` command of length 4 bytes.
    let status = unsafe {
        func(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &raw const cmd,
            std::mem::size_of::<i32>() as u32,
        )
    };
    if status == 0 {
        Ok(true)
    } else if status == -1073741727_i32 || status == -1073741790_i32 {
        // STATUS_PRIVILEGE_NOT_HELD / STATUS_ACCESS_DENIED
        Ok(false)
    } else {
        Err(MaintError::Win32 {
            api: "NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)",
            code: status as u32,
            detail: "kernel returned non-zero NTSTATUS".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_working_set_guards_system_pids() {
        assert!(!trim_process_working_set(0));
        assert!(!trim_process_working_set(4));
    }
}
