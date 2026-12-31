use maint_core::error::{MaintError, Result};
use std::path::Path;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapCompact, SetProcessWorkingSetSizeEx};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Launch `exe` with `runas` UAC elevation via `ShellExecuteExW` and return child exit code after bounded wait.
pub fn shell_execute_elevated(exe: &Path, args: &str, timeout_ms: u32) -> Result<i32> {
    let mut wverb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let mut wexe: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut wargs: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lpVerb: wverb.as_mut_ptr(),
        lpFile: wexe.as_mut_ptr(),
        lpParameters: wargs.as_mut_ptr(),
        lpDirectory: std::ptr::null(),
        nShow: SW_SHOWNORMAL,
        // SAFETY: remaining optional `SHELLEXECUTEINFOW` POD fields are valid zero-initialized.
        ..unsafe { std::mem::zeroed() }
    };

    // SAFETY: `sei` fields point to live NUL-terminated UTF-16 vectors for duration of call.
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        // SAFETY: read Win32 error immediately.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "ShellExecuteExW",
            code,
            detail: exe.display().to_string(),
        });
    }
    if sei.hProcess.is_null() {
        return Ok(0);
    }
    // SAFETY: `sei.hProcess` returned with `SEE_MASK_NOCLOSEPROCESS`.
    let rc_wait = unsafe { WaitForSingleObject(sei.hProcess, timeout_ms) };
    let mut exit_code = 0u32;
    if rc_wait == 0 {
        // SAFETY: valid process handle.
        unsafe {
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
        }
    } else {
        exit_code = 124;
    }
    crate::handles::close_raw_handle(sei.hProcess);
    Ok(exit_code as i32)
}

/// Compact the process allocator (invoking `mi_collect(true)` when `mimalloc-purge` is linked,
/// plus NT `HeapCompact`) and gently trim the current daemon's idle working set.
/// Returns `true` if the OS accepted the working-set trim request.
pub fn trim_current_process_idle_memory() -> bool {
    #[cfg(feature = "mimalloc-purge")]
    {
        // Keep the optional mimalloc crate referenced so `mi_collect` links even in
        // standalone `maint-win32` test binaries under workspace feature unification.
        let _ = core::mem::size_of::<mimalloc::MiMalloc>();
        unsafe extern "C" {
            fn mi_collect(force: bool);
        }
        // SAFETY: `mi_collect(true)` is thread-safe in mimalloc and eagerly purges unused OS commit
        // segments back to the Windows kernel, lowering Private Bytes during daemon idle periods.
        unsafe {
            mi_collect(true);
        }
    }
    // SAFETY: `GetProcessHeap` returns the default process heap handle (or null);
    // `HeapCompact` with `flags = 0` safely coalesces free blocks and decommits unused pages.
    unsafe {
        let heap = GetProcessHeap();
        if !heap.is_null() {
            let _ = HeapCompact(heap, 0);
        }
        // Passing `usize::MAX` for both min and max asks Windows to trim the current process
        // working set cleanly without setting a hard working-set ceiling.
        SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0) != 0
    }
}

/// Query current process Private Bytes, Working Set, Peak Working Set, page faults, and open handle count.
#[must_use]
pub fn query_self_process_resources() -> maint_core::platform_dto::SelfProcessResourceSnapshot {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetProcessHandleCount;

    let mut snap = maint_core::platform_dto::SelfProcessResourceSnapshot::default();
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle requiring no close;
    // both output structs are zero-initialized with exact `cb` byte size.
    unsafe {
        let proc_h = GetCurrentProcess();
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        if GetProcessMemoryInfo(proc_h, (&raw mut pmc).cast(), pmc.cb) != 0 {
            snap.private_bytes = pmc.PrivateUsage as u64;
            snap.working_set_bytes = pmc.WorkingSetSize as u64;
            snap.peak_working_set_bytes = pmc.PeakWorkingSetSize as u64;
            snap.page_fault_count = u64::from(pmc.PageFaultCount);
        }
        let mut handles: u32 = 0;
        if GetProcessHandleCount(proc_h, &raw mut handles) != 0 {
            snap.handle_count = handles;
        }
    }
    snap
}

/// Query peak memory (`PrivateUsage`, `PeakWorkingSetSize`) and handle count for a live process by PID.
#[must_use]
pub fn query_process_resources_by_pid(
    pid: u32,
) -> Option<maint_core::platform_dto::SelfProcessResourceSnapshot> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessHandleCount, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only and wrapped in `OwnedWinHandle`.
    let owned = crate::handles::OwnedWinHandle::from_raw(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    })?;
    let mut snap = maint_core::platform_dto::SelfProcessResourceSnapshot::default();
    // SAFETY: `owned.as_raw()` is a live process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        if GetProcessMemoryInfo(owned.as_raw(), (&raw mut pmc).cast(), pmc.cb) != 0 {
            snap.private_bytes = pmc.PrivateUsage as u64;
            snap.working_set_bytes = pmc.WorkingSetSize as u64;
            snap.peak_working_set_bytes = pmc.PeakWorkingSetSize as u64;
            snap.page_fault_count = u64::from(pmc.PageFaultCount);
        }
        let mut handles: u32 = 0;
        if GetProcessHandleCount(owned.as_raw(), &raw mut handles) != 0 {
            snap.handle_count = handles;
        }
    }
    Some(snap)
}
