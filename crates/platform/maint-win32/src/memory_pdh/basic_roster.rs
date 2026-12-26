//! Bounds-checked `SystemBasicProcessInformation(252)` lightweight roster and consolidated
//! Win11 host perception snapshot (standard-user, zero WMI, config-driven allowlists).

use maint_primitives::{GpuPowerState, HybridCpuTopology, StorageDriverSafety};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
};
use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};

const SYSTEM_BASIC_PROCESS_INFO_CLASS: SYSTEM_INFORMATION_CLASS = 252;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;
const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003_u32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;

static BASIC_ROSTER_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// Entry decoded from `SystemBasicProcessInformation(252)` lightweight roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicProcessRosterEntry {
    pub pid: u32,
    pub ppid: u32,
    pub sequence: u64,
    pub name: String,
}

#[repr(C)]
struct RawBasicProcessInfo {
    next_entry_offset: u32,
    unique_process_id: HANDLE,
    inherited_from_pid: HANDLE,
    sequence_number: u64,
    image_name: UNICODE_STRING,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<RawBasicProcessInfo>() == 48);

/// Bounds-checked lightweight process roster via `SystemBasicProcessInformation(252)`.
///
/// Permanently disables itself and returns `None` on OS builds that return `NOT_IMPLEMENTED`,
/// `INVALID_INFO_CLASS`, or `NOT_SUPPORTED`.
#[must_use]
pub fn query_basic_process_roster() -> Option<Vec<BasicProcessRosterEntry>> {
    if BASIC_ROSTER_UNSUPPORTED.load(Ordering::Relaxed) {
        return None;
    }
    let mut u64_buf: Vec<u64> = vec![0u64; 16_384]; // 128 KiB aligned
    let mut ret_len = 0u32;
    let valid_bytes = {
        let mut ok = None;
        for _ in 0..4 {
            let cap_bytes = (u64_buf.len().saturating_mul(8)).min(16 * 1024 * 1024);
            // SAFETY: `u64_buf` holds `cap_bytes` writable 8-byte-aligned bytes.
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_BASIC_PROCESS_INFO_CLASS,
                    u64_buf.as_mut_ptr().cast(),
                    cap_bytes as u32,
                    &mut ret_len,
                )
            };
            if status == crate::constants::NT_STATUS_SUCCESS {
                ok = Some((ret_len as usize).min(cap_bytes));
                break;
            }
            if matches!(
                status,
                STATUS_NOT_IMPLEMENTED | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
            ) {
                BASIC_ROSTER_UNSUPPORTED.store(true, Ordering::Relaxed);
                return None;
            }
            if status == crate::constants::NT_STATUS_INFO_LENGTH_MISMATCH {
                let need = (ret_len as usize).max(cap_bytes.saturating_mul(2));
                if need > 16 * 1024 * 1024 {
                    return None;
                }
                let need_u64 = need.div_ceil(8);
                if need_u64 <= u64_buf.len()
                    || u64_buf.try_reserve_exact(need_u64 - u64_buf.len()).is_err()
                {
                    return None;
                }
                u64_buf.resize(need_u64, 0);
                continue;
            }
            return None;
        }
        ok?
    };

    // SAFETY: `u64_buf` is initialized for at least `valid_bytes` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(u64_buf.as_ptr().cast::<u8>(), valid_bytes) };
    let base = bytes.as_ptr() as usize;
    let hdr_sz = core::mem::size_of::<RawBasicProcessInfo>();
    let mut off = 0usize;
    let mut out = Vec::new();
    while off.is_multiple_of(8) && off.saturating_add(hdr_sz) <= valid_bytes {
        // SAFETY: `off` is 8-byte aligned and `off + hdr_sz <= valid_bytes`.
        let rec = unsafe {
            core::ptr::read_unaligned(bytes.as_ptr().add(off).cast::<RawBasicProcessInfo>())
        };
        let end = if rec.next_entry_offset == 0 {
            valid_bytes
        } else {
            let Some(next) = off.checked_add(rec.next_entry_offset as usize) else {
                break;
            };
            if next < off + hdr_sz || next > valid_bytes {
                break;
            }
            next
        };
        let pid_u = rec.unique_process_id as usize;
        let ppid_u = rec.inherited_from_pid as usize;
        if let (Ok(pid), Ok(ppid)) = (u32::try_from(pid_u), u32::try_from(ppid_u)) {
            let mut name = String::new();
            let bptr = rec.image_name.Buffer as usize;
            let len_b = rec.image_name.Length as usize;
            let max_b = rec.image_name.MaximumLength as usize;
            if bptr != 0
                && len_b.is_multiple_of(2)
                && len_b <= max_b
                && bptr >= base + off + hdr_sz
                && (bptr - base).is_multiple_of(2)
                && (bptr - base).saturating_add(len_b) <= end
            {
                let start_off = bptr - base;
                let units: Vec<u16> = bytes[start_off..start_off + len_b]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                name = String::from_utf16_lossy(&units);
            }
            out.push(BasicProcessRosterEntry {
                pid,
                ppid,
                sequence: rec.sequence_number,
                name,
            });
        }
        if rec.next_entry_offset == 0 {
            break;
        }
        off = end;
    }
    Some(out)
}

/// Consolidated lightweight Win11 host perception snapshot (standard-user, zero WMI).
#[derive(Debug, Clone)]
pub struct HostPerceptionSnapshot {
    pub os_build: Option<u32>,
    pub qpc_invariant_tsc: Option<bool>,
    pub cpu_topology: HybridCpuTopology,
    pub drive0_nvme_safety: StorageDriverSafety,
    pub drive0_temp_safety: StorageDriverSafety,
    pub gpu_power_states: Vec<(String, GpuPowerState)>,
    pub compression: Option<super::proc_identity::MemoryCompressionStats>,
}

/// Collect a single lightweight Win11 perception snapshot using config-driven storage allowlists.
#[must_use]
pub fn query_host_perception_snapshot(
    allowed_nvme_drivers: &[&str],
    allowed_temp_drivers: &[&str],
) -> HostPerceptionSnapshot {
    HostPerceptionSnapshot {
        os_build: super::win11_sense::query_windows_build(),
        qpc_invariant_tsc: super::win11_sense::query_qpc_uses_invariant_tsc(),
        cpu_topology: super::win11_sense::query_hybrid_cpu_topology(),
        drive0_nvme_safety: crate::storage_safety::query_drive_driver_safety(
            0,
            allowed_nvme_drivers,
        ),
        drive0_temp_safety: crate::storage_safety::query_drive_driver_safety(
            0,
            allowed_temp_drivers,
        ),
        gpu_power_states: crate::storage_safety::query_gpu_power_states(),
        compression: super::proc_identity::query_memory_compression_stats(),
    }
}
