//! Windows 11 low-level host perception primitives (standard-user, zero WMI, zero shell-out).
//!
//! Covers:
//! - `RtlGetVersion` true OS build number (manifest-independent)
//! - `NtQuerySystemInformation(124)` invariant-TSC QPC fast-path check
//! - `SYSTEM_PROCESS_ID_INFORMATION(88)` zero-handle image path lookup (works on PPL/other users)
//! - `GetProcessInformation(ProcessPowerThrottling)` effective EcoQoS state (`ControlMask & StateMask`)
//! - `NtQueryInformationProcess(0)` extended 64B `IS_FROZEN` (PLM deep freeze) flag
//! - `GetLogicalProcessorInformationEx(RelationProcessorCore)` hybrid P/E-core topology
//! - `SystemBasicProcessInformation(252)` bounds-checked lightweight roster with permanent fallback

use maint_primitives::{HybridCpuTopology, ProcessPowerState};
use std::sync::OnceLock;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows_sys::Win32::System::SystemInformation::{
    GROUP_AFFINITY, GetLogicalProcessorInformationEx, PROCESSOR_RELATIONSHIP,
    RelationProcessorCore, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, OpenProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, ProcessPowerThrottling,
};

use crate::nt_constants::{
    PROCESS_EXTENDED_IS_FROZEN_FLAG, SYSTEM_PROCESS_ID_INFO_CLASS, SYSTEM_QPC_INFO_CLASS,
};
const SYSTEM_PROCESS_ID_INFORMATION_CLASS: SYSTEM_INFORMATION_CLASS = SYSTEM_PROCESS_ID_INFO_CLASS;
const SYSTEM_QPC_INFO_CLASS_VAL: SYSTEM_INFORMATION_CLASS = SYSTEM_QPC_INFO_CLASS;
const PROCESS_EXTENDED_IS_FROZEN: u32 = PROCESS_EXTENDED_IS_FROZEN_FLAG;

struct ProcGuard(HANDLE);

impl Drop for ProcGuard {
    fn drop(&mut self) {
        crate::handles::close_raw_handle(self.0);
    }
}

/// True Windows 10/11 OS build number via `ntdll!RtlGetVersion` (unaffected by app manifest).
#[must_use]
pub fn query_windows_build() -> Option<u32> {
    static BUILD: OnceLock<Option<u32>> = OnceLock::new();
    *BUILD.get_or_init(|| {
        #[repr(C)]
        struct RtlOsVersionInfoW {
            size: u32,
            major: u32,
            minor: u32,
            build: u32,
            platform: u32,
            service_pack: [u16; 128],
        }
        // ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
        #[allow(clippy::unnecessary_safety_comment)]
        // SAFETY: extern declaration matches documented Windows `ntdll.dll!RtlGetVersion` ABI.
        #[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
        unsafe extern "system" {
            fn RtlGetVersion(version: *mut RtlOsVersionInfoW) -> i32;
        }
        let mut info = RtlOsVersionInfoW {
            size: core::mem::size_of::<RtlOsVersionInfoW>() as u32,
            major: 0,
            minor: 0,
            build: 0,
            platform: 0,
            service_pack: [0; 128],
        };
        // SAFETY: `info.size` matches `size_of::<RtlOsVersionInfoW>()`.
        let status = unsafe { RtlGetVersion(&mut info) };
        (status >= 0 && info.major == 10).then_some(info.build)
    })
}

/// Check whether `QueryPerformanceCounter` uses an invariant TSC without kernel transitions
/// via `NtQuerySystemInformation(124)`.
#[must_use]
pub fn query_qpc_uses_invariant_tsc() -> Option<bool> {
    #[repr(C)]
    struct RawQpcInfo {
        version: u32,
        flags: u32,
        valid_flags: u32,
    }
    let mut info = RawQpcInfo {
        version: 1,
        flags: 0,
        valid_flags: 0,
    };
    let mut ret_len = 0u32;
    // SAFETY: `info` is valid writable storage for `SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION`.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_QPC_INFO_CLASS_VAL,
            (&raw mut info).cast(),
            core::mem::size_of::<RawQpcInfo>() as u32,
            &mut ret_len,
        )
    };
    if status != crate::constants::NT_STATUS_SUCCESS {
        return None;
    }
    ((info.valid_flags & 1) != 0).then_some((info.flags & 1) == 0)
}

/// Zero-handle NT image path lookup via `SYSTEM_PROCESS_ID_INFORMATION(88)`.
///
/// Succeeds even on PPL and other-user processes without calling `OpenProcess`.
#[must_use]
pub fn query_process_image_path_no_handle(pid: u32) -> Option<String> {
    #[repr(C)]
    struct RawSysProcIdInfo {
        process_id: *mut core::ffi::c_void,
        image_name: UNICODE_STRING,
    }
    let mut buf = vec![0u16; 260];
    for _ in 0..3 {
        let cap_bytes = (buf.len().saturating_mul(2)).min(u16::MAX as usize) as u16;
        let mut req = RawSysProcIdInfo {
            process_id: (pid as usize) as *mut core::ffi::c_void,
            image_name: UNICODE_STRING {
                Length: 0,
                MaximumLength: cap_bytes,
                Buffer: buf.as_mut_ptr(),
            },
        };
        let mut ret_len = 0u32;
        // SAFETY: `req.image_name.Buffer` points to `buf` holding `MaximumLength` writable bytes.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION_CLASS,
                (&raw mut req).cast(),
                core::mem::size_of::<RawSysProcIdInfo>() as u32,
                &mut ret_len,
            )
        };
        if status == crate::constants::NT_STATUS_SUCCESS {
            let units = (req.image_name.Length as usize / 2).min(buf.len());
            return (units > 0).then(|| String::from_utf16_lossy(&buf[..units]));
        }
        if status == crate::constants::NT_STATUS_INFO_LENGTH_MISMATCH {
            let need_u16 = (req.image_name.MaximumLength as usize).div_ceil(2);
            if need_u16 <= buf.len() || need_u16 > 16_384 {
                return None;
            }
            if buf.try_reserve_exact(need_u16 - buf.len()).is_err() {
                return None;
            }
            buf.resize(need_u16, 0);
            continue;
        }
        return None;
    }
    None
}

/// Query effective Windows 11 Efficiency Mode (EcoQoS) state for `pid`.
///
/// Distinguishes explicit EcoQoS (`ControlMask & StateMask & SPEED != 0`) from OS auto-throttling.
#[must_use]
pub fn query_process_power_state(pid: u32) -> ProcessPowerState {
    if pid <= 4 {
        return ProcessPowerState::Unknown;
    }
    // SAFETY: minimal query-limited handle; closed by `ProcGuard`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return ProcessPowerState::Unknown;
    }
    let guard = ProcGuard(raw);
    let mut state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    // SAFETY: `guard.0` is a valid process handle and `state` is stack-allocated.
    let ok = unsafe {
        GetProcessInformation(
            guard.0,
            ProcessPowerThrottling,
            (&raw mut state).cast(),
            core::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        ) != 0
    };
    if !ok {
        return ProcessPowerState::Unknown;
    }
    let speed = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    if (state.ControlMask & state.StateMask & speed) != 0 {
        ProcessPowerState::ExplicitEcoQos
    } else if (state.StateMask & speed) != 0 {
        ProcessPowerState::AutoThrottled
    } else {
        ProcessPowerState::Normal
    }
}

/// Detect Windows PLM deep-freeze state (`IS_FROZEN = 1 << 4`) via 64-byte `PROCESS_EXTENDED_BASIC_INFORMATION`.
#[must_use]
pub fn query_process_is_frozen(pid: u32) -> Option<bool> {
    if pid <= 4 {
        return Some(false);
    }
    #[repr(C)]
    struct ExtendedBasicInfo {
        size: usize,
        exit_status: i32,
        peb: usize,
        affinity_mask: usize,
        base_priority: i32,
        pid: usize,
        parent_pid: usize,
        flags: u32,
    }
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<ExtendedBasicInfo>() == 64);

    // SAFETY: minimal query-limited handle; closed by `ProcGuard`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let guard = ProcGuard(raw);
    let mut info = ExtendedBasicInfo {
        size: core::mem::size_of::<ExtendedBasicInfo>(),
        exit_status: 0,
        peb: 0,
        affinity_mask: 0,
        base_priority: 0,
        pid: 0,
        parent_pid: 0,
        flags: 0,
    };
    let mut ret_len = 0u32;
    // SAFETY: `info.size` selects extended layout and matches buffer length.
    let status = unsafe {
        NtQueryInformationProcess(
            guard.0,
            ProcessBasicInformation,
            (&raw mut info).cast(),
            core::mem::size_of::<ExtendedBasicInfo>() as u32,
            &mut ret_len,
        )
    };
    (status == crate::constants::NT_STATUS_SUCCESS)
        .then_some((info.flags & PROCESS_EXTENDED_IS_FROZEN) != 0)
}

/// Query hybrid P-core / E-core CPU topology using `GetLogicalProcessorInformationEx(RelationProcessorCore)`.
#[must_use]
pub fn query_hybrid_cpu_topology() -> HybridCpuTopology {
    static TOPO: OnceLock<HybridCpuTopology> = OnceLock::new();
    *TOPO.get_or_init(|| {
        let mut len = 0u32;
        // SAFETY: probe buffer length for `RelationProcessorCore`.
        unsafe {
            let _ = GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                std::ptr::null_mut(),
                &mut len,
            );
        }
        let mut class_counts: Vec<(u8, u32)> = Vec::new();
        let mut logical = 0u32;
        let mut max_class = 0u8;
        if len > 0 && len <= 4 * 1024 * 1024 {
            let mut buf = vec![0u8; len as usize];
            // SAFETY: `buf` holds `len` writable bytes matching probed size.
            if unsafe {
                GetLogicalProcessorInformationEx(
                    RelationProcessorCore,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            } != 0
            {
                let valid = (len as usize).min(buf.len());
                let min_hdr = 8usize; // Relationship (4) + Size (4)
                let mask_sz = core::mem::size_of::<GROUP_AFFINITY>();
                let proc_off =
                    core::mem::offset_of!(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Anonymous);
                let eff_off =
                    proc_off + core::mem::offset_of!(PROCESSOR_RELATIONSHIP, EfficiencyClass);
                let gcnt_off = proc_off + core::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
                let masks_rel = proc_off + core::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupMask);
                let mut off = 0usize;
                while off.saturating_add(min_hdr) <= valid {
                    let relationship =
                        i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                    let rec_sz = u32::from_le_bytes([
                        buf[off + 4],
                        buf[off + 5],
                        buf[off + 6],
                        buf[off + 7],
                    ]) as usize;
                    if rec_sz < min_hdr || off.saturating_add(rec_sz) > valid {
                        break;
                    }
                    if relationship == RelationProcessorCore
                        && rec_sz >= masks_rel.saturating_add(mask_sz)
                    {
                        let eff = buf[off + eff_off];
                        max_class = max_class.max(eff);
                        if let Some(entry) = class_counts.iter_mut().find(|(c, _)| *c == eff) {
                            entry.1 += 1;
                        } else {
                            class_counts.push((eff, 1));
                        }
                        let g_cnt =
                            u16::from_le_bytes([buf[off + gcnt_off], buf[off + gcnt_off + 1]])
                                as usize;
                        for g in 0..g_cnt.max(1) {
                            let m_off = off
                                .saturating_add(masks_rel)
                                .saturating_add(g.saturating_mul(mask_sz));
                            if m_off.saturating_add(mask_sz) > off + rec_sz {
                                break;
                            }
                            // SAFETY: `m_off + mask_sz <= off + rec_sz <= valid`; unaligned read avoids UB.
                            let ga = unsafe {
                                core::ptr::read_unaligned(
                                    buf.as_ptr().add(m_off).cast::<GROUP_AFFINITY>(),
                                )
                            };
                            logical = logical.saturating_add(ga.Mask.count_ones());
                        }
                    }
                    off = off.saturating_add(rec_sz);
                }
            }
        }
        let total_cores: u32 = class_counts.iter().map(|(_, c)| *c).sum();
        let (perf_cores, efficiency_cores) = if max_class > 0 {
            let p = class_counts
                .iter()
                .filter(|(c, _)| *c == max_class)
                .map(|(_, n)| *n)
                .sum();
            let e = total_cores.saturating_sub(p);
            (p, e)
        } else {
            (total_cores, 0)
        };
        HybridCpuTopology {
            total_cores,
            logical_procs: logical,
            max_efficiency_class: max_class,
            perf_cores,
            efficiency_cores,
        }
    })
}
