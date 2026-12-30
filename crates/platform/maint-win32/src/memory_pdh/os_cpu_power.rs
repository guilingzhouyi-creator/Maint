use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{GetLastError, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows_sys::Win32::System::SystemInformation::{
    GetLogicalProcessorInformationEx, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    RelationProcessorCore, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId,
    SM_CXSCREEN, SM_CYSCREEN,
};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

pub use maint_core::platform_dto::OsMemoryQuick;

fn memory_status() -> Result<MEMORYSTATUSEX> {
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

    Ok(ms)
}

pub fn physical_memory() -> Result<maint_core::probes::PhysicalMemory> {
    let ms = memory_status()?;
    Ok(maint_core::probes::PhysicalMemory::checked(
        ms.ullTotalPhys,
        ms.ullAvailPhys,
    )?)
}

pub fn query_os_memory_quick() -> Result<OsMemoryQuick> {
    let ms = memory_status()?;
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
