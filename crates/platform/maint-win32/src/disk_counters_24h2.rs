//! Win11 24H2+ inline `PROCESS_DISK_COUNTERS` reader over `SystemProcessInformation(5)`.
//!
//! Zero extra syscalls on builds >= `26100`: reads the 40-byte trailer embedded between
//! thread records and `ImageName`, strictly validated via `#![no_std]` `decode_process_disk_counters_trailer`.

use crate::constants::{
    NT_PROC_MAX_QUERY_BYTES, NT_PROC_MAX_RETRIES, NT_STATUS_INFO_LENGTH_MISMATCH, NT_STATUS_SUCCESS,
};
use crate::memory_pdh::query_windows_build;
use crate::nt_constants::WIN11_24H2_BUILD;
use maint_core::{
    NtBirthTicks, ProcessDiskCounters, ProcessInstanceId, decode_process_disk_counters_trailer,
};
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Win32::System::WindowsProgramming::{
    SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION,
};

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() == 256);
    assert!(core::mem::size_of::<SYSTEM_THREAD_INFORMATION>() == 80);
};

/// True when the running Windows build exposes inline `PROCESS_DISK_COUNTERS` (Win11 24H2+).
#[inline]
#[must_use]
pub fn process_disk_counters_24h2_supported() -> bool {
    query_windows_build().is_some_and(|b| b >= WIN11_24H2_BUILD)
}

/// Snapshot `(ProcessInstanceId, ProcessDiskCounters)` for all active processes in one syscall.
///
/// Returns `None` on pre-24H2 builds or if the kernel buffer layout fails bounds verification.
#[must_use]
pub fn query_process_disk_counters_24h2() -> Option<Vec<(ProcessInstanceId, ProcessDiskCounters)>> {
    if !process_disk_counters_24h2_supported() {
        return None;
    }
    let mut u64_buf: Vec<u64> = vec![0u64; 32_768]; // 256 KiB aligned
    let valid_bytes = {
        let mut ret_len = 0u32;
        let mut ok = None;
        for _ in 0..=NT_PROC_MAX_RETRIES {
            let cap_bytes = (u64_buf.len().saturating_mul(8)).min(NT_PROC_MAX_QUERY_BYTES);
            // SAFETY: `u64_buf` holds `cap_bytes` writable 8-byte-aligned bytes.
            let st = unsafe {
                NtQuerySystemInformation(
                    SystemProcessInformation,
                    u64_buf.as_mut_ptr().cast(),
                    cap_bytes as u32,
                    &mut ret_len,
                )
            };
            if st == NT_STATUS_SUCCESS {
                ok = Some((ret_len as usize).min(cap_bytes));
                break;
            }
            if st != NT_STATUS_INFO_LENGTH_MISMATCH {
                return None;
            }
            let reported = ret_len as usize;
            let grow = if reported > cap_bytes {
                reported.saturating_add(reported / 8).saturating_add(16_384)
            } else {
                cap_bytes.saturating_mul(2)
            };
            if grow > NT_PROC_MAX_QUERY_BYTES {
                return None;
            }
            let need_u64 = grow.div_ceil(8);
            if need_u64 <= u64_buf.len()
                || u64_buf.try_reserve_exact(need_u64 - u64_buf.len()).is_err()
            {
                return None;
            }
            u64_buf.resize(need_u64, 0);
        }
        ok?
    };

    let bytes: &[u8] =
        // SAFETY: `NtQuerySystemInformation` populated `valid_bytes <= u64_buf.len() * 8`.
        unsafe { core::slice::from_raw_parts(u64_buf.as_ptr().cast::<u8>(), valid_bytes) };
    let header_bytes = core::mem::size_of::<SYSTEM_PROCESS_INFORMATION>();
    let thread_bytes = core::mem::size_of::<SYSTEM_THREAD_INFORMATION>();
    let base_addr = bytes.as_ptr() as usize;

    let mut out = Vec::new();
    let mut off = 0usize;
    while off.saturating_add(header_bytes) <= bytes.len() {
        // SAFETY: `off + header_bytes <= bytes.len()`, unaligned read avoids UB on offsets.
        let spi: SYSTEM_PROCESS_INFORMATION = unsafe {
            bytes
                .as_ptr()
                .add(off)
                .cast::<SYSTEM_PROCESS_INFORMATION>()
                .read_unaligned()
        };
        let rec_len = if spi.NextEntryOffset == 0 {
            bytes.len() - off
        } else {
            spi.NextEntryOffset as usize
        };
        if rec_len < header_bytes || off.saturating_add(rec_len) > bytes.len() {
            break;
        }
        let rec_slice = &bytes[off..off + rec_len];
        let name_addr = spi.ImageName.Buffer as usize;
        if let Some(name_rel) = name_addr.checked_sub(base_addr.saturating_add(off))
            && let Some(counters) = decode_process_disk_counters_trailer(
                rec_slice,
                header_bytes,
                spi.NumberOfThreads as usize,
                thread_bytes,
                name_rel,
                spi.ImageName.MaximumLength as usize,
            )
        {
            let pid = spi.UniqueProcessId as usize as u32;
            let low = u32::from_le_bytes([
                spi.Reserved1[24],
                spi.Reserved1[25],
                spi.Reserved1[26],
                spi.Reserved1[27],
            ]);
            let high = u32::from_le_bytes([
                spi.Reserved1[28],
                spi.Reserved1[29],
                spi.Reserved1[30],
                spi.Reserved1[31],
            ]);
            let birth_ticks = NtBirthTicks::from_filetime_parts(low, high);
            if birth_ticks.is_valid() {
                out.push((ProcessInstanceId::new(pid, birth_ticks), counters));
            }
        }
        if spi.NextEntryOffset == 0 {
            break;
        }
        off = off.saturating_add(rec_len);
    }
    Some(out)
}
