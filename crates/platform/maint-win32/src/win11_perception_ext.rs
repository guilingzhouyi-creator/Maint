//! Low-impact Win11 perception extensions using zero-wake kernel checks (`raw-dylib +verbatim`).
//!
//! - [`query_process_sequence_number`]: immutable 64-bit `ProcessSequenceNumber(92)`.
//! - [`is_exclusive_fullscreen_active`]: dual-source `D3DKMTCheckExclusiveOwnership` +
//!   `SHQueryUserNotificationState == QUNS_RUNNING_D3D_FULL_SCREEN` quiet gate.
//! - [`is_racy_file_stamp`]: 50 ms guard preventing same-tick cache poisoning when `usn == 0`.
//! - [`VolumeTopologyCache`]: lock-free seek-penalty + physical device ID cache driving
//!   HDD/SSD-aware I/O concurrency and safe `COPY_FILE_NO_BUFFERING` gating.

use crate::nt_constants::{
    PROCESS_SEQUENCE_NUMBER_INFO_CLASS, QUNS_RUNNING_D3D_FULL_SCREEN, RACY_FILE_STAMP_TICKS_100NS,
    UNBUFFERED_COPY_MIN_BYTES,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use windows_sys::Win32::Foundation::HANDLE;

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declaration matches documented `ntdll.dll!NtQueryInformationProcess` ABI.
#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        proc_handle: HANDLE,
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declaration matches documented `gdi32.dll!D3DKMTCheckExclusiveOwnership` ABI.
#[link(name = "gdi32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn D3DKMTCheckExclusiveOwnership() -> i32;
}

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declaration matches documented `shell32.dll!SHQueryUserNotificationState` ABI.
#[link(name = "shell32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
}

/// Query the immutable 64-bit kernel process sequence number (`PROCESSINFOCLASS = 92`).
///
/// # Safety
/// `process_handle` must be a valid open process handle with at least `PROCESS_QUERY_LIMITED_INFORMATION`.
#[must_use]
// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on unsafe fn (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: signature enforces caller-provided valid handle contract documented in `# Safety`.
pub unsafe fn query_process_sequence_number(process_handle: HANDLE) -> Option<u64> {
    if process_handle.is_null() {
        return None;
    }
    let mut sequence: u64 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: caller guarantees valid `process_handle`; `sequence` is 8B writable stack storage.
    let status = unsafe {
        NtQueryInformationProcess(
            process_handle,
            PROCESS_SEQUENCE_NUMBER_INFO_CLASS,
            (&raw mut sequence).cast(),
            core::mem::size_of::<u64>() as u32,
            &mut ret_len,
        )
    };
    (status >= 0 && sequence != 0).then_some(sequence)
}

/// Sub-microsecond zero-wake gate checking whether an exclusive fullscreen D3D app owns display output.
///
/// Deliberately ignores borderless `QUNS_BUSY` windows so normal desktop work never stalls checks.
#[must_use]
pub fn is_exclusive_fullscreen_active() -> bool {
    // SAFETY: zero-argument unprivileged display-ownership query exported by `gdi32.dll`.
    if unsafe { D3DKMTCheckExclusiveOwnership() } != 0 {
        return true;
    }
    let mut state: i32 = 0;
    // SAFETY: valid mutable `i32` output pointer for `SHQueryUserNotificationState`.
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    hr == 0 && state == QUNS_RUNNING_D3D_FULL_SCREEN
}

/// True when a file without a valid USN (`usn == 0`) was modified within the 50 ms racy window.
#[inline]
#[must_use]
pub const fn is_racy_file_stamp(usn: i64, change_time_100ns: i64, now_filetime_100ns: i64) -> bool {
    if usn != 0 {
        return false;
    }
    let age = now_filetime_100ns.saturating_sub(change_time_100ns);
    age < RACY_FILE_STAMP_TICKS_100NS
}

const SEEK_UNKNOWN: u8 = 0;
const SEEK_SSD: u8 = 1;
const SEEK_HDD: u8 = 2;
const DEVICE_UNKNOWN: u32 = u32::MAX;

/// Lock-free per-drive (`A:`..`Z:`) physical-disk topology cache for low-impact I/O scheduling.
pub struct VolumeTopologyCache {
    seek_penalty: [AtomicU8; 26],
    device_number: [AtomicU32; 26],
}

impl Default for VolumeTopologyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeTopologyCache {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seek_penalty: [const { AtomicU8::new(SEEK_UNKNOWN) }; 26],
            device_number: [const { AtomicU32::new(DEVICE_UNKNOWN) }; 26],
        }
    }

    #[inline]
    fn drive_slot(drive_letter: char) -> Option<usize> {
        let up = drive_letter.to_ascii_uppercase();
        up.is_ascii_uppercase()
            .then_some((up as u8 - b'A') as usize)
    }

    /// Record probed drive metadata (`has_seek_penalty`: `Some(true)` = HDD, `Some(false)` = SSD).
    pub fn record(
        &self,
        drive_letter: char,
        has_seek_penalty: Option<bool>,
        physical_device: Option<u32>,
    ) {
        let Some(slot) = Self::drive_slot(drive_letter) else {
            return;
        };
        let seek_code = match has_seek_penalty {
            Some(false) => SEEK_SSD,
            Some(true) => SEEK_HDD,
            None => SEEK_UNKNOWN,
        };
        self.seek_penalty[slot].store(seek_code, Ordering::Relaxed);
        if let Some(dev) = physical_device {
            self.device_number[slot].store(dev, Ordering::Relaxed);
        }
    }

    /// Invalidate cached entries (e.g., on PnP device arrival/removal).
    pub fn invalidate_all(&self) {
        for slot in 0..26 {
            self.seek_penalty[slot].store(SEEK_UNKNOWN, Ordering::Relaxed);
            self.device_number[slot].store(DEVICE_UNKNOWN, Ordering::Relaxed);
        }
    }

    /// Recommended I/O worker concurrency across `(src_drive, dst_drive)`:
    /// HDD = 1, unknown = 2, same physical SSD = 4, distinct physical SSDs = 8.
    #[must_use]
    pub fn recommended_io_concurrency(&self, src_drive: char, dst_drive: Option<char>) -> usize {
        let Some(s) = Self::drive_slot(src_drive) else {
            return 2;
        };
        let src_seek = self.seek_penalty[s].load(Ordering::Relaxed);
        if src_seek == SEEK_HDD {
            return 1;
        }
        let Some(d_letter) = dst_drive else {
            return if src_seek == SEEK_SSD { 4 } else { 2 };
        };
        let Some(d) = Self::drive_slot(d_letter) else {
            return 2;
        };
        let dst_seek = self.seek_penalty[d].load(Ordering::Relaxed);
        if dst_seek == SEEK_HDD {
            return 1;
        }
        if src_seek != SEEK_SSD || dst_seek != SEEK_SSD {
            return 2;
        }
        let src_dev = self.device_number[s].load(Ordering::Relaxed);
        let dst_dev = self.device_number[d].load(Ordering::Relaxed);
        if src_dev != DEVICE_UNKNOWN && dst_dev != DEVICE_UNKNOWN && src_dev != dst_dev {
            8
        } else {
            4
        }
    }

    /// True only when `file_bytes >= 256 MiB` AND both drives are known distinct physical SSDs.
    #[must_use]
    pub fn should_copy_unbuffered(
        &self,
        src_drive: char,
        dst_drive: char,
        file_bytes: u64,
    ) -> bool {
        file_bytes >= UNBUFFERED_COPY_MIN_BYTES
            && self.recommended_io_concurrency(src_drive, Some(dst_drive)) == 8
    }
}
