//! Birth-time-verified process identity operations and Windows compressed-memory telemetry.
//!
//! Uses `GetProcessTimes` (exact 100 ns `FILETIME`) while holding an open process handle so
//! the kernel pins the PID slot across verification and termination.

use maint_primitives::{
    NtBirthTicks, ProcessInstanceId, ProcessInstanceState, ProcessTerminateOutcome,
};
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE, STILL_ACTIVE,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, TerminateProcess,
};

struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        crate::handles::close_raw_handle(self.0);
    }
}

/// Read exact 100 ns creation timestamp from an already-open process handle.
///
/// # Safety
/// `handle` must be a valid open process handle with at least `PROCESS_QUERY_LIMITED_INFORMATION`
/// rights (or null, in which case `GetProcessTimes` fails and `None` is returned).
#[must_use]
// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on unsafe fn (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: signature enforces caller-provided valid handle contract documented in `# Safety`.
pub unsafe fn query_handle_birth_ticks(handle: HANDLE) -> Option<NtBirthTicks> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: caller guarantees `handle` is a valid process handle (or null); all four `FILETIME` outputs are valid stack locals.
    let ok = unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let ticks = NtBirthTicks::from_filetime_parts(created.dwLowDateTime, created.dwHighDateTime);
    ticks.is_valid().then_some(ticks)
}

/// Verify whether the exact process instance `(pid, birth_ticks)` is still alive.
///
/// Distinguishes `ERROR_ACCESS_DENIED` (`Unchecked`) from non-existent or reused PIDs (`Gone`).
#[must_use]
pub fn check_process_instance_alive(instance: ProcessInstanceId) -> ProcessInstanceState {
    if !instance.is_actionable_user_process() {
        return ProcessInstanceState::Unchecked;
    }
    // SAFETY: requests minimal query-limited rights; closed by `ProcessHandleGuard`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, instance.pid) };
    if raw.is_null() {
        // SAFETY: `GetLastError` read immediately after failed `OpenProcess`.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            ProcessInstanceState::Gone
        } else {
            ProcessInstanceState::Unchecked
        };
    }
    let guard = ProcessHandleGuard(raw);
    // SAFETY: `guard.0` was just returned by `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, ...)`.
    let Some(actual) = (unsafe { query_handle_birth_ticks(guard.0) }) else {
        return ProcessInstanceState::Unchecked;
    };
    if actual != instance.birth_ticks {
        return ProcessInstanceState::Gone;
    }
    let mut exit_code = 0u32;
    // SAFETY: `guard.0` is valid and `exit_code` is stack-allocated.
    let ok = unsafe { GetExitCodeProcess(guard.0, &mut exit_code) };
    if ok == 0 {
        ProcessInstanceState::Unchecked
    } else if exit_code == STILL_ACTIVE as u32 {
        ProcessInstanceState::Alive
    } else {
        ProcessInstanceState::Gone
    }
}

/// Terminate a process only after pinning its handle and confirming its exact 100 ns birth timestamp.
#[must_use]
pub fn terminate_process_instance(instance: ProcessInstanceId) -> ProcessTerminateOutcome {
    if !instance.is_actionable_user_process() {
        return ProcessTerminateOutcome::InvalidIdentity;
    }
    // SAFETY: requests query + terminate rights; holding this handle pins the PID slot until dropped.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            instance.pid,
        )
    };
    if raw.is_null() {
        // SAFETY: `GetLastError` read immediately after failed `OpenProcess`.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            ProcessTerminateOutcome::AlreadyGone
        } else {
            ProcessTerminateOutcome::DeniedOrFailed
        };
    }
    let guard = ProcessHandleGuard(raw);
    // SAFETY: `guard.0` was just returned by `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, ...)`.
    let Some(actual) = (unsafe { query_handle_birth_ticks(guard.0) }) else {
        return ProcessTerminateOutcome::DeniedOrFailed;
    };
    if actual != instance.birth_ticks {
        return ProcessTerminateOutcome::IdentityMismatch;
    }
    // SAFETY: `guard.0` holds `PROCESS_TERMINATE` and exact birth-time identity was just verified.
    if unsafe { TerminateProcess(guard.0, 1) } != 0 {
        ProcessTerminateOutcome::Terminated
    } else {
        ProcessTerminateOutcome::DeniedOrFailed
    }
}

#[repr(C)]
struct RawSystemStoreInformation {
    version: u32,
    command: u32,
    data: *mut core::ffi::c_void,
    length: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<RawSystemStoreInformation>() == 24);

#[repr(C)]
struct RawStoreCompressionInfo {
    version: u32,
    pid: u32,
    working_set: u32,
    total_data_compressed: usize,
    total_compressed_size: usize,
    total_unique_data_compressed: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<RawStoreCompressionInfo>() == 40);

/// Snapshot of Windows compressed-memory store counters (`SYSTEM_STORE_INFORMATION = 109`).
///
/// Readable with standard user rights. Note that Windows exposes `working_set_u32_bytes` as a
/// 32-bit counter that wraps above 4 GiB; cross-check the MemCompression PID's real working set
/// via `SystemProcessInformation` when precise >4 GiB accounting is required.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryCompressionStats {
    pub store_pid: u32,
    pub working_set_u32_bytes: u32,
    pub total_data_compressed_bytes: u64,
    pub total_compressed_size_bytes: u64,
    pub total_unique_data_compressed_bytes: u64,
    /// `total_compressed_size / total_data_compressed` (`None` when no data is compressed).
    pub compression_ratio: Option<f64>,
}

/// Query Windows Memory Compression store statistics via `NtQuerySystemInformation(109)`.
#[must_use]
pub fn query_memory_compression_stats() -> Option<MemoryCompressionStats> {
    use crate::constants::{
        MEM_COMPRESSION_INFO_REQUEST, NT_STATUS_SUCCESS, STORE_COMPRESSION_INFORMATION_VERSION,
        SYSTEM_STORE_INFORMATION_CLASS, SYSTEM_STORE_INFORMATION_VERSION,
    };

    let mut reply = RawStoreCompressionInfo {
        version: STORE_COMPRESSION_INFORMATION_VERSION,
        pid: 0,
        working_set: 0,
        total_data_compressed: 0,
        total_compressed_size: 0,
        total_unique_data_compressed: 0,
    };
    let mut req = RawSystemStoreInformation {
        version: SYSTEM_STORE_INFORMATION_VERSION,
        command: MEM_COMPRESSION_INFO_REQUEST,
        data: (&raw mut reply).cast(),
        length: core::mem::size_of::<RawStoreCompressionInfo>() as u32,
    };
    let mut returned = 0u32;
    // SAFETY: `req` references live `reply` of exact `req.length` bytes for `SystemStoreInformation`.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_STORE_INFORMATION_CLASS,
            (&raw mut req).cast(),
            core::mem::size_of::<RawSystemStoreInformation>() as u32,
            &mut returned,
        )
    };
    if status != NT_STATUS_SUCCESS {
        return None;
    }
    let total_data = reply.total_data_compressed as u64;
    let total_comp = reply.total_compressed_size as u64;
    let ratio = if total_data > 0 {
        Some(total_comp as f64 / total_data as f64)
    } else {
        None
    };
    Some(MemoryCompressionStats {
        store_pid: reply.pid,
        working_set_u32_bytes: reply.working_set,
        total_data_compressed_bytes: total_data,
        total_compressed_size_bytes: total_comp,
        total_unique_data_compressed_bytes: reply.total_unique_data_compressed as u64,
        compression_ratio: ratio,
    })
}
