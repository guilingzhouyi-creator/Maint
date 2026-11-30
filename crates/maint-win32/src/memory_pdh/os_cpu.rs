use maint_core::error::{MaintError, Result};
pub use maint_core::math::round_n;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::ProcessStatus::{
    GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLogicalProcessorInformation, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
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
