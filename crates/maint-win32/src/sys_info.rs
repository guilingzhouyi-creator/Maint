use crate::memory_pdh::round_n;
use crate::network_win::{query_service_state, WinServiceState};
use crate::sync::NamedEvent;
use chrono::{DateTime, Duration, Utc};
use maint_core::error::{MaintError, Result};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::core::BOOL;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, GetTickCount64, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW,
    TranslateMessage, MSG, SW_SHOWNORMAL, WM_ENDSESSION, WM_POWERBROADCAST, WM_QUERYENDSESSION,
    WNDCLASSEXW, WS_OVERLAPPED,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

const SYSTEM_PAGEFILE_INFORMATION_CLASS: SYSTEM_INFORMATION_CLASS = 18;
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
const PBT_APMSUSPEND_ID: u32 = 0x0004;
const PBT_APMRESUMESUSPEND_ID: u32 = 0x0007;
const PBT_APMRESUMEAUTOMATIC_ID: u32 = 0x0012;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct SystemPagefileInformation {
    next_entry_offset: u32,
    total_size: u32,
    total_in_use: u32,
    peak_usage: u32,
    page_file_name: UnicodeString,
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static WAKE_FLAG: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_FLUSHED: AtomicBool = AtomicBool::new(false);
static PUMP_STARTED: AtomicBool = AtomicBool::new(false);
static LAST_SUSPEND_EPOCH_MS: AtomicI64 = AtomicI64::new(0);
static LAST_WAKE_EPOCH_MS: AtomicI64 = AtomicI64::new(0);
static SHUTDOWN_EVENT: OnceLock<Arc<NamedEvent>> = OnceLock::new();
static WAKE_EVENT: OnceLock<Arc<NamedEvent>> = OnceLock::new();

#[derive(Debug, Clone, Copy, Default)]
pub struct PowerTransitionMeta {
    pub last_suspend_epoch_ms: i64,
    pub last_wake_epoch_ms: i64,
    pub since_wake_sec: Option<f64>,
}

pub fn install_shutdown_event(ev: Arc<NamedEvent>) {
    let _ = SHUTDOWN_EVENT.set(ev);
}

#[must_use]
pub fn stop_requested() -> bool {
    STOP_FLAG.load(Ordering::Relaxed)
}

#[must_use]
pub fn take_wake_requested() -> bool {
    WAKE_FLAG.swap(false, Ordering::SeqCst)
}

pub fn mark_shutdown_flushed() {
    SHUTDOWN_FLUSHED.store(true, Ordering::SeqCst);
}

#[must_use]
pub fn query_power_transition() -> PowerTransitionMeta {
    let susp = LAST_SUSPEND_EPOCH_MS.load(Ordering::Relaxed);
    let wake = LAST_WAKE_EPOCH_MS.load(Ordering::Relaxed);
    let since_wake_sec = if wake > 0 {
        let delta_ms = Utc::now().timestamp_millis().saturating_sub(wake).max(0);
        Some(round_n(delta_ms as f64 / 1000.0, 1))
    } else {
        None
    };
    PowerTransitionMeta {
        last_suspend_epoch_ms: susp,
        last_wake_epoch_ms: wake,
        since_wake_sec,
    }
}

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> BOOL {
    STOP_FLAG.store(true, Ordering::SeqCst);
    if let Some(ev) = SHUTDOWN_EVENT.get() {
        let _ = ev.signal();
    }
    1
}

unsafe extern "system" fn lifecycle_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                STOP_FLAG.store(true, Ordering::SeqCst);
                if let Some(ev) = SHUTDOWN_EVENT.get() {
                    let _ = ev.signal();
                }
                let start = std::time::Instant::now();
                while !SHUTDOWN_FLUSHED.load(Ordering::Acquire)
                    && start.elapsed() < std::time::Duration::from_millis(1200)
                {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
            0
        }
        WM_POWERBROADCAST => {
            let ev_id = wparam as u32;
            if ev_id == PBT_APMSUSPEND_ID {
                LAST_SUSPEND_EPOCH_MS.store(Utc::now().timestamp_millis(), Ordering::SeqCst);
            } else if ev_id == PBT_APMRESUMEAUTOMATIC_ID || ev_id == PBT_APMRESUMESUSPEND_ID {
                LAST_WAKE_EPOCH_MS.store(Utc::now().timestamp_millis(), Ordering::SeqCst);
                WAKE_FLAG.store(true, Ordering::SeqCst);
                if let Some(ev) = WAKE_EVENT.get() {
                    let _ = ev.signal();
                }
            }
            1
        }
        _ => {
            // SAFETY: default forwarding on non-owned Win32 messages from `GetMessageW`.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

/// Spawn a hidden top-level Win32 message-loop thread so `#![windows_subsystem = "windows"]`
/// daemons receive broadcast `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `WM_POWERBROADCAST`.
pub fn install_lifecycle_message_pump(stop_ev: Arc<NamedEvent>, wake_ev: Option<Arc<NamedEvent>>) {
    install_shutdown_event(stop_ev);
    if let Some(w) = wake_ev {
        let _ = WAKE_EVENT.set(w);
    }
    if PUMP_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("win32-lifecycle-pump".to_owned())
        .spawn(|| {
            let class_w: Vec<u16> = "PCMaintLifecycleHiddenWindow\0".encode_utf16().collect();
            let title_w: Vec<u16> = "PCMaintLifecycle\0".encode_utf16().collect();
            // SAFETY: `GetModuleHandleW(null)` returns current process module handle cleanly.
            let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(lifecycle_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_w.as_ptr(),
                hIconSm: std::ptr::null_mut(),
            };
            // SAFETY: `wc` is initialized with valid static `WndProc` and NUL-terminated class string.
            let _ = unsafe { RegisterClassExW(&wc) };
            // SAFETY: top-level hidden unshown overlapped window (NOT `HWND_MESSAGE`) receives session/power broadcasts.
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_w.as_ptr(),
                    title_w.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    hinst,
                    std::ptr::null(),
                )
            };
            if hwnd.is_null() {
                return;
            }
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            // SAFETY: thread-owned message queue pumped cleanly while process lives.
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                // SAFETY: `msg` populated by `GetMessageW`.
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
}

/// Register Win32 console/logoff/shutdown handler so resident daemons release mutexes cleanly.
pub fn enable_ctrl_c_handler() {
    // SAFETY: `ctrl_handler` follows Win32 `PHANDLER_ROUTINE` ABI with atomic/event ops only.
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(ctrl_handler), 1);
    }
}

/// Query boot UTC timestamp and system uptime via `GetTickCount64` (zero WMI overhead).
#[must_use]
pub fn query_os_boot_and_uptime() -> (DateTime<Utc>, f64, f64) {
    // SAFETY: `GetTickCount64` has no pointer preconditions.
    let ms = unsafe { GetTickCount64() };
    let now = Utc::now();
    let boot = now - Duration::milliseconds(ms as i64);
    let up_min = round_n(ms as f64 / 60_000.0, 1);
    let up_hr = round_n(ms as f64 / 3_600_000.0, 2);
    (boot, up_min, up_hr)
}

/// Query OS page size in bytes cleanly via `GetSystemInfo`.
fn os_page_size_bytes() -> u64 {
    let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer to `SYSTEM_INFO`.
    unsafe { GetSystemInfo(&mut si) };
    u64::from(si.dwPageSize.max(4096))
}

/// Query live Windows pagefile `(current_used_mb, peak_used_mb)` natively via `NtQuerySystemInformation(18)`.
#[must_use]
pub fn query_pagefile_usage() -> (u64, u64) {
    let page_sz = os_page_size_bytes();
    let mut sz = 4096u32;
    let mut buf = vec![0u8; sz as usize];
    for _ in 0..4 {
        let mut needed = 0u32;
        // SAFETY: `buf` holds at least `sz` bytes.
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PAGEFILE_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                sz,
                &mut needed,
            )
        };
        if st == STATUS_INFO_LENGTH_MISMATCH && needed > sz {
            sz = needed.saturating_add(1024);
            buf.resize(sz as usize, 0);
            continue;
        }
        if st < 0 {
            return (0, 0);
        }
        if needed == 0 || (needed as usize) < std::mem::size_of::<SystemPagefileInformation>() {
            return (0, 0);
        }
        let mut cur_pages = 0u64;
        let mut peak_pages = 0u64;
        let mut off = 0usize;
        while off + std::mem::size_of::<SystemPagefileInformation>() <= buf.len() {
            // SAFETY: bounds checked above against buffer length; read unaligned cleanly.
            let info = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<SystemPagefileInformation>())
            };
            cur_pages += u64::from(info.total_in_use);
            peak_pages += u64::from(info.peak_usage);
            if info.next_entry_offset == 0 {
                break;
            }
            off = off.saturating_add(info.next_entry_offset as usize);
        }
        return (
            (cur_pages * page_sz) / 1_048_576,
            (peak_pages * page_sz) / 1_048_576,
        );
    }
    (0, 0)
}

#[must_use]
pub fn query_hiberboot_enabled() -> Option<u32> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let k = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Power")
        .ok()?;
    k.get_value::<u32, _>("HiberbootEnabled").ok()
}

#[must_use]
pub fn query_sysmain_state() -> String {
    let svc = query_service_state("SysMain");
    let status = match svc {
        WinServiceState::Running => "Running",
        WinServiceState::Stopped => "Stopped",
        _ => svc.as_str(),
    };
    let start = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\SysMain")
        .ok()
        .and_then(|k| k.get_value::<u32, _>("Start").ok())
        .map(|s| match s {
            2 => "Automatic",
            3 => "Manual",
            4 => "Disabled",
            _ => "Other",
        })
        .unwrap_or("Unknown");
    format!("{status}/{start}")
}

/// Resolve executables in `PATH` without spawning `where.exe` (skips empty stubs & Store Python aliases).
#[must_use]
pub fn find_path_executables(commands: &[&str]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = commands
        .iter()
        .map(|&cmd| (cmd.to_owned(), Vec::new()))
        .collect();
    if commands.is_empty() {
        return out;
    }

    let raw_path = std::env::var("PATH").unwrap_or_default();
    let mut path_dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    for seg in raw_path.split(';') {
        let clean = seg.trim().trim_matches('"').trim_end_matches('\\');
        if clean.is_empty() {
            continue;
        }
        if seen_dirs.insert(clean.to_ascii_lowercase()) {
            path_dirs.push(clean.to_owned());
        }
    }

    let raw_ext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    let exts: Vec<String> = raw_ext
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut targets: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::with_capacity(commands.len() * exts.len().max(1));
    for (cmd_idx, &cmd) in commands.iter().enumerate() {
        let cmd_low = cmd.to_ascii_lowercase();
        for (ext_idx, ext) in exts.iter().enumerate() {
            targets
                .entry(format!("{cmd_low}{ext}"))
                .or_insert((cmd_idx, ext_idx));
        }
    }

    let mut per_cmd_hits: Vec<Vec<String>> = vec![Vec::new(); commands.len()];
    for dir in &path_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let dir_low = dir.to_ascii_lowercase();
        let is_windows_apps = dir_low.ends_with(r"\microsoft\windowsapps")
            || dir_low.contains(r"\microsoft\windowsapps\");
        let mut best_in_dir: Vec<Option<(usize, String)>> = vec![None; commands.len()];

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_low = fname.to_string_lossy().to_ascii_lowercase();
            let Some(&(cmd_idx, ext_idx)) = targets.get(&fname_low) else {
                continue;
            };
            if best_in_dir[cmd_idx]
                .as_ref()
                .is_some_and(|(cur_ext, _)| *cur_ext <= ext_idx)
            {
                continue;
            }
            if is_windows_apps && fname_low.starts_with("python") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() && meta.len() > 0 {
                let full_path = entry.path().to_string_lossy().into_owned();
                best_in_dir[cmd_idx] = Some((ext_idx, full_path));
            }
        }

        for (cmd_idx, hit) in best_in_dir.into_iter().enumerate() {
            if let Some((_, full_path)) = hit {
                per_cmd_hits[cmd_idx].push(full_path);
            }
        }
    }

    for (cmd_idx, &cmd) in commands.iter().enumerate() {
        out.insert(cmd.to_owned(), std::mem::take(&mut per_cmd_hits[cmd_idx]));
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct DefenderTelemetry {
    pub rtp_enabled: Option<bool>,
    pub dev_drive_protection: Option<bool>,
    pub scan_avg_cpu_factor: Option<u32>,
    pub exclusion_paths_count: usize,
    pub exclusion_procs_count: usize,
}

#[must_use]
pub fn query_defender_telemetry() -> DefenderTelemetry {
    let mut out = DefenderTelemetry::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(rtp) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection") {
        let dis = rtp
            .get_value::<u32, _>("DisableRealtimeMonitoring")
            .unwrap_or(0);
        out.rtp_enabled = Some(dis == 0);
        if let Ok(dd) = rtp.get_value::<u32, _>("EnableDevDriveProtection") {
            out.dev_drive_protection = Some(dd != 0);
        }
    }
    if let Ok(sc) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Scan") {
        if let Ok(v) = sc.get_value::<u32, _>("AvgCPULoadFactor") {
            out.scan_avg_cpu_factor = Some(v);
        }
    }
    if let Ok(ex) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths") {
        out.exclusion_paths_count = ex.enum_values().count();
    }
    if let Ok(ep) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes") {
        out.exclusion_procs_count = ep.enum_values().count();
    }
    out
}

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
    // SAFETY: balances `SEE_MASK_NOCLOSEPROCESS`.
    unsafe {
        let _ = CloseHandle(sei.hProcess);
    }
    Ok(exit_code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_transition_and_boot_uptime_helpers_return_valid_values() {
        let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
        assert!(boot_utc <= Utc::now() + Duration::seconds(2));
        assert!(up_min >= 0.0 && up_hr >= 0.0);
        let pwr = query_power_transition();
        assert!(pwr.last_suspend_epoch_ms >= 0);
        assert!(!take_wake_requested());
    }
}
