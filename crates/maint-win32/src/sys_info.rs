use crate::constants::{
    REG_APPMODEL_UNLOCK_SUBKEY, REG_CBS_REBOOT_PENDING_SUBKEY, REG_DEFENDER_EXCL_PATHS_SUBKEY,
    REG_DEFENDER_EXCL_PROCS_SUBKEY, REG_DEFENDER_RTP_SUBKEY, REG_DEFENDER_SCAN_SUBKEY,
    REG_FILESYSTEM_SUBKEY, REG_POWER_SCHEMES_SUBKEY, REG_SESSION_MANAGER_SUBKEY,
    REG_SESSION_POWER_SUBKEY, REG_SYSMAIN_SERVICE_SUBKEY, REG_WU_REBOOT_REQUIRED_SUBKEY,
};
use crate::network_win::{query_service_state, WinServiceState};
use crate::sync::NamedEvent;
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_core::{TimeDelta, UtcTimestamp};
use serde::Serialize;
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
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, GetTickCount64, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW,
    TranslateMessage, MSG, SW_SHOWNORMAL, WM_ENDSESSION, WM_POWERBROADCAST, WM_QUERYENDSESSION,
    WNDCLASSEXW, WS_OVERLAPPED,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

const SYSTEM_PAGEFILE_INFORMATION_CLASS: SYSTEM_INFORMATION_CLASS = 18;
const STATUS_INFO_LENGTH_MISMATCH: i32 = crate::constants::NT_STATUS_INFO_LENGTH_MISMATCH;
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

/// Signal an in-process graceful stop and wake the registered shutdown event (if installed).
pub fn request_stop() {
    STOP_FLAG.store(true, Ordering::SeqCst);
    if let Some(ev) = SHUTDOWN_EVENT.get() {
        let _ = ev.signal();
    }
}

#[must_use]
pub fn take_wake_requested() -> bool {
    WAKE_FLAG.swap(false, Ordering::SeqCst)
}

/// Record a resume/wake timestamp (e.g. Modern Standby wall-clock jump) for the post-wake 90s guard.
pub fn record_power_wake_now() {
    LAST_WAKE_EPOCH_MS.store(UtcTimestamp::now().timestamp_millis(), Ordering::SeqCst);
}

pub fn mark_shutdown_flushed() {
    SHUTDOWN_FLUSHED.store(true, Ordering::SeqCst);
}

#[must_use]
pub fn query_power_transition() -> PowerTransitionMeta {
    let susp = LAST_SUSPEND_EPOCH_MS.load(Ordering::Relaxed);
    let wake = LAST_WAKE_EPOCH_MS.load(Ordering::Relaxed);
    let since_wake_sec = if wake > 0 {
        let delta_ms = UtcTimestamp::now()
            .timestamp_millis()
            .saturating_sub(wake)
            .max(0);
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
                LAST_SUSPEND_EPOCH_MS
                    .store(UtcTimestamp::now().timestamp_millis(), Ordering::SeqCst);
            } else if ev_id == PBT_APMRESUMEAUTOMATIC_ID || ev_id == PBT_APMRESUMESUSPEND_ID {
                LAST_WAKE_EPOCH_MS.store(UtcTimestamp::now().timestamp_millis(), Ordering::SeqCst);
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
            let class_w: Vec<u16> = "MaintLifecycleHiddenWindow\0".encode_utf16().collect();
            let title_w: Vec<u16> = "MaintLifecycle\0".encode_utf16().collect();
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
            // SAFETY: Win32 `MSG` POD struct zero-initialized before message pump loop.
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
pub fn query_os_boot_and_uptime() -> (UtcTimestamp, f64, f64) {
    // SAFETY: `GetTickCount64` has no pointer preconditions.
    let ms = unsafe { GetTickCount64() };
    let now = UtcTimestamp::now();
    let boot = now - TimeDelta::milliseconds(ms as i64);
    let up_min = round_n(ms as f64 / 60_000.0, 1);
    let up_hr = round_n(ms as f64 / 3_600_000.0, 2);
    (boot, up_min, up_hr)
}

/// Query OS page size in bytes cleanly via `GetSystemInfo`.
fn os_page_size_bytes() -> u64 {
    // SAFETY: `SYSTEM_INFO` POD struct zero-initialized before `GetSystemInfo`.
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
    let k = hklm.open_subkey(REG_SESSION_POWER_SUBKEY).ok()?;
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
        .open_subkey(REG_SYSMAIN_SERVICE_SUBKEY)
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
    pub exclusion_paths_count: Option<usize>,
    pub exclusion_procs_count: Option<usize>,
}

#[must_use]
pub fn query_defender_telemetry() -> DefenderTelemetry {
    let mut out = DefenderTelemetry::default();
    let mut registry_denied = false;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    match hklm.open_subkey(REG_DEFENDER_RTP_SUBKEY) {
        Ok(rtp) => {
            let dis = rtp
                .get_value::<u32, _>("DisableRealtimeMonitoring")
                .unwrap_or(0);
            out.rtp_enabled = Some(dis == 0);
            if let Ok(dd) = rtp.get_value::<u32, _>("EnableDevDriveProtection") {
                out.dev_drive_protection = Some(dd != 0);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_SCAN_SUBKEY) {
        Ok(sc) => {
            if let Ok(v) = sc.get_value::<u32, _>("AvgCPULoadFactor") {
                out.scan_avg_cpu_factor = Some(v);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_EXCL_PATHS_SUBKEY) {
        Ok(ex) => out.exclusion_paths_count = Some(ex.enum_values().count()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    match hklm.open_subkey(REG_DEFENDER_EXCL_PROCS_SUBKEY) {
        Ok(ep) => out.exclusion_procs_count = Some(ep.enum_values().count()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => registry_denied = true,
        Err(_) => {}
    }
    #[cfg(feature = "win32-admin-com")]
    if registry_denied {
        if let Some(wmi) = crate::wmi_storage::query_defender_preference_wmi() {
            if out.rtp_enabled.is_none() {
                out.rtp_enabled = wmi.rtp_enabled;
            }
            if out.dev_drive_protection.is_none() {
                out.dev_drive_protection = wmi.dev_drive_protection;
            }
            if out.scan_avg_cpu_factor.is_none() {
                out.scan_avg_cpu_factor = wmi.scan_avg_cpu_factor;
            }
            if out.exclusion_paths_count.is_none() {
                out.exclusion_paths_count = wmi.exclusion_paths_count;
            }
            if out.exclusion_procs_count.is_none() {
                out.exclusion_procs_count = wmi.exclusion_procs_count;
            }
        }
    }
    #[cfg(not(feature = "win32-admin-com"))]
    let _ = registry_denied;
    out
}

/// Read-only OS developer & servicing readiness signals (LongPaths, Developer Mode, Pending Reboot).
#[derive(Debug, Clone, Default)]
pub struct OsReadinessTelemetry {
    pub long_paths_enabled: Option<bool>,
    pub developer_mode_enabled: Option<bool>,
    pub pending_reboot: bool,
}

#[must_use]
pub fn is_pending_file_rename_nonempty(entries: &[String]) -> bool {
    entries.iter().any(|s| !s.trim().is_empty())
}

/// Probe Win32 long paths, Developer Mode, and CBS/Windows Update/Session Manager pending reboot flags.
#[must_use]
pub fn query_os_readiness_telemetry() -> OsReadinessTelemetry {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let long_paths_enabled = hklm
        .open_subkey_with_flags(REG_FILESYSTEM_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| k.get_value::<u32, _>("LongPathsEnabled").ok())
        .map(|v| v != 0);
    let developer_mode_enabled = hklm
        .open_subkey_with_flags(REG_APPMODEL_UNLOCK_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| {
            k.get_value::<u32, _>("AllowDevelopmentWithoutDevLicense")
                .ok()
        })
        .map(|v| v != 0);
    let cbs_pending = hklm
        .open_subkey_with_flags(REG_CBS_REBOOT_PENDING_SUBKEY, KEY_READ)
        .is_ok();
    let wu_pending = hklm
        .open_subkey_with_flags(REG_WU_REBOOT_REQUIRED_SUBKEY, KEY_READ)
        .is_ok();
    let rename_pending = hklm
        .open_subkey_with_flags(REG_SESSION_MANAGER_SUBKEY, KEY_READ)
        .ok()
        .and_then(|k| {
            k.get_value::<Vec<String>, _>("PendingFileRenameOperations")
                .ok()
        })
        .is_some_and(|entries| is_pending_file_rename_nonempty(&entries));
    OsReadinessTelemetry {
        long_paths_enabled,
        developer_mode_enabled,
        pending_reboot: cbs_pending || wu_pending || rename_pending,
    }
}

/// Map canonical Windows Power Scheme GUIDs to concise human-readable scheme labels.
#[must_use]
pub fn canonical_power_scheme_label(guid: &str) -> String {
    let norm = guid.trim().trim_matches(['{', '}']).to_ascii_lowercase();
    match norm.as_str() {
        "381b4222-f694-41f0-9685-ff5bb260df2e" => "Balanced".to_owned(),
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => "HighPerformance".to_owned(),
        "a1841308-3541-4fab-bc81-f71556f20b4a" => "PowerSaver".to_owned(),
        "e9a42b02-d5df-448d-aa00-03f14749eb61" => "UltimatePerformance".to_owned(),
        other if !other.is_empty() => format!("Custom({other})"),
        _ => "Unknown".to_owned(),
    }
}

/// Read the active Windows power scheme name without spawning `powercfg.exe` or COM.
#[must_use]
pub fn query_active_power_scheme_name() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = hklm
        .open_subkey_with_flags(REG_POWER_SCHEMES_SUBKEY, KEY_READ)
        .ok()?;
    let guid: String = root.get_value("ActivePowerScheme").ok()?;
    if guid.trim().is_empty() {
        return None;
    }
    let label = canonical_power_scheme_label(&guid);
    if !label.starts_with("Custom(") {
        return Some(label);
    }
    let sub_name = guid.trim().trim_matches(['{', '}']);
    if let Ok(sub) = root.open_subkey_with_flags(sub_name, KEY_READ) {
        if let Ok(friendly) = sub.get_value::<String, _>("FriendlyName") {
            let trimmed = friendly.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('@') {
                return Some(trimmed.to_owned());
            }
        }
    }
    Some(label)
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
    // SAFETY: balances `SEE_MASK_NOCLOSEPROCESS`.
    unsafe {
        let _ = CloseHandle(sei.hProcess);
    }
    Ok(exit_code as i32)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogSample {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: u32,
    pub time_created: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReliabilityEventSummary {
    pub lookback_hours: u32,
    pub defender_threat_count: usize,
    pub app_crash_count: usize,
    pub kernel_power_count: usize,
    pub whea_error_count: usize,
    pub samples: Vec<EventLogSample>,
}

fn xml_attr_or_tag(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let Some(pos) = xml.find(&open) else {
        return String::new();
    };
    let rest = &xml[pos + open.len()..];
    if let Some(gt) = rest.find('>') {
        let end_tag = format!("</{tag}>");
        if let Some(close) = rest[gt + 1..].find(&end_tag) {
            return rest[gt + 1..gt + 1 + close].trim().to_owned();
        }
    }
    String::new()
}

fn xml_attr_val(xml: &str, element: &str, attr: &str) -> String {
    let open = format!("<{element}");
    let Some(pos) = xml.find(&open) else {
        return String::new();
    };
    let tail = &xml[pos..];
    let Some(gt) = tail.find('>') else {
        return String::new();
    };
    let header = &tail[..gt];
    for quote in ['\'', '"'] {
        let pat = format!("{attr}={quote}");
        if let Some(p) = header.find(&pat) {
            let s = &header[p + pat.len()..];
            if let Some(e) = s.find(quote) {
                return s[..e].to_owned();
            }
        }
    }
    String::new()
}

fn query_channel_events_xml(channel: &str, xpath: &str, limit: usize) -> Vec<String> {
    let mut w_ch: Vec<u16> = channel.encode_utf16().collect();
    w_ch.push(0);
    let mut w_q: Vec<u16> = xpath.encode_utf16().collect();
    w_q.push(0);

    // SAFETY: NUL-terminated UTF-16 channel and XPath query strings.
    let h_query = unsafe {
        EvtQuery(
            0,
            w_ch.as_ptr(),
            w_q.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if h_query == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut batch = [0isize; 16];
    let mut buf = maint_core::global_u16_scratch_pool().acquire();
    if buf.len() < 8192 {
        buf.resize(8192, 0);
    }
    while out.len() < limit {
        let want = (limit - out.len()).min(batch.len()) as u32;
        let mut returned = 0u32;
        // SAFETY: valid `h_query` handle and properly sized output slice.
        let ok = unsafe { EvtNext(h_query, want, batch.as_mut_ptr(), 400, 0, &mut returned) };
        if ok == 0 || returned == 0 {
            break;
        }
        for &h_ev in batch.iter().take(returned as usize) {
            if h_ev != 0 {
                let mut used = 0u32;
                let mut prop_cnt = 0u32;
                // SAFETY: renders UTF-16 event XML into `buf` (ignoring truncated events cleanly).
                let r_ok = unsafe {
                    EvtRender(
                        0,
                        h_ev,
                        EvtRenderEventXml,
                        (buf.len() * 2) as u32,
                        buf.as_mut_ptr().cast(),
                        &mut used,
                        &mut prop_cnt,
                    )
                };
                if r_ok != 0 && used >= 2 {
                    let units = ((used as usize) / 2).min(buf.len());
                    let s = String::from_utf16_lossy(&buf[..units]);
                    out.push(s.trim_end_matches('\0').to_owned());
                }
                // SAFETY: closes event handle yielded by `EvtNext`.
                unsafe {
                    let _ = EvtClose(h_ev);
                }
            }
        }
    }
    // SAFETY: closes `h_query` handle opened by `EvtQuery`.
    unsafe {
        let _ = EvtClose(h_query);
    }
    out
}

/// Parameterized Windows EventLog query descriptor for `query_system_events_with`.
#[derive(Debug, Clone)]
pub struct EventChannelQuerySpec<'a> {
    pub tag: &'a str,
    pub channel: &'a str,
    pub query_xpath: String,
}

/// Native Win32 EventLog reliability & Defender threat detector (`C1` + crash/reboot diagnostics) without spawning PowerShell.
#[must_use]
pub fn query_recent_system_events(
    lookback_hours: u32,
    max_samples: usize,
) -> ReliabilityEventSummary {
    let hrs = lookback_hours.clamp(1, 24 * 30);
    let ms_window = u64::from(hrs) * 3_600_000;
    let specs = [
        EventChannelQuerySpec {
            tag: "Defender",
            channel: "Microsoft-Windows-Windows Defender/Operational",
            query_xpath: format!("*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"),
        },
        EventChannelQuerySpec {
            tag: "Application",
            channel: "Application",
            query_xpath: format!("*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"),
        },
        EventChannelQuerySpec {
            tag: "System",
            channel: "System",
            query_xpath: format!("*[System[((Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='Microsoft-Windows-WHEA-Logger'] and (Level=1 or Level=2))) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"),
        },
    ];
    query_system_events_with(&specs, lookback_hours, max_samples)
}

/// Query arbitrary Windows EventLog channels/XPath predicates safely with bounded sampling and redaction.
#[must_use]
pub fn query_system_events_with(
    specs: &[EventChannelQuerySpec<'_>],
    lookback_hours: u32,
    max_samples: usize,
) -> ReliabilityEventSummary {
    let hrs = lookback_hours.clamp(1, 24 * 30);
    let mut sum = ReliabilityEventSummary {
        lookback_hours: hrs,
        ..Default::default()
    };

    for spec in specs {
        let xmls = query_channel_events_xml(
            spec.channel,
            &spec.query_xpath,
            crate::constants::EVENTLOG_PER_CHANNEL_LIMIT,
        );
        for xml in xmls {
            let ev_id = xml_attr_or_tag(&xml, "EventID").parse::<u32>().unwrap_or(0);
            let lvl = xml_attr_or_tag(&xml, "Level").parse::<u32>().unwrap_or(0);
            let provider = xml_attr_val(&xml, "Provider", "Name");
            let time_created = xml_attr_val(&xml, "TimeCreated", "SystemTime");
            match spec.tag {
                "Defender" => sum.defender_threat_count += 1,
                "Application" => sum.app_crash_count += 1,
                "System" => {
                    if provider.contains("WHEA") {
                        sum.whea_error_count += 1;
                    } else {
                        sum.kernel_power_count += 1;
                    }
                }
                _ => {}
            }
            if sum.samples.len() < max_samples {
                let raw_data = xml_attr_or_tag(&xml, "EventData");
                let cleaned: String = raw_data
                    .split('<')
                    .filter_map(|seg| seg.split_once('>').map(|(_, body)| body.trim()))
                    .filter(|s| !s.is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" | ");
                let redacted = maint_core::redact_text(&cleaned);
                let preview = if redacted.chars().count() > 160 {
                    format!("{}...", redacted.chars().take(157).collect::<String>())
                } else {
                    redacted
                };
                sum.samples.push(EventLogSample {
                    channel: spec.tag.to_owned(),
                    provider,
                    event_id: ev_id,
                    level: lvl,
                    time_created,
                    summary: preview,
                });
            }
        }
    }
    sum
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathCollisionGroup {
    pub command: String,
    pub active_path: String,
    pub shadowed_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathShadowAudit {
    pub path_dirs_scanned: usize,
    pub collision_count: usize,
    pub groups: Vec<PathCollisionGroup>,
}

/// Pure-Rust `PATH` precedence probe finding CLI/runtime commands shadowed by multiple distinct installations (`A6`/`B5`).
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> PathShadowAudit {
    scan_path_executable_collisions_with(
        maint_core::config::catalog::DEFAULT_PATH_FOCUS_CMDS,
        max_groups,
    )
}

/// Parameterized `PATH` executable precedence collision probe prioritizing an arbitrary `focus_cmds` list.
#[must_use]
pub fn scan_path_executable_collisions_with(
    focus_cmds: &[&str],
    max_groups: usize,
) -> PathShadowAudit {
    let raw_path = std::env::var("PATH").unwrap_or_default();
    let mut dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    for seg in raw_path.split(';') {
        let clean = seg.trim().trim_matches('"').trim_end_matches('\\');
        if clean.is_empty() {
            continue;
        }
        if seen_dirs.insert(clean.to_ascii_lowercase()) {
            dirs.push(clean.to_owned());
        }
    }

    let focus_set: HashSet<String> = focus_cmds.iter().map(|s| s.to_ascii_lowercase()).collect();

    let win_dir_low = crate::os_env::cached_system_root()
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let mut by_stem: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dir in &dirs {
        let dir_low = dir.to_ascii_lowercase();
        if dir_low.contains(r"\microsoft\windowsapps") || dir_low.contains(r"\system32\downlevel") {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let in_win = dir_low.starts_with(&win_dir_low);
        let mut seen_in_dir: maint_core::FastHashSet<String> = Default::default();
        for ent in entries.flatten() {
            let fname_os = ent.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            let Some((stem, ext)) = fname.rsplit_once('.') else {
                continue;
            };
            if !(ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("cmd")
                || ext.eq_ignore_ascii_case("bat")
                || ext.eq_ignore_ascii_case("com"))
            {
                continue;
            }
            let stem_low = stem.to_ascii_lowercase();
            if in_win && !focus_set.contains(stem_low.as_str()) {
                continue;
            }
            if seen_in_dir.insert(stem_low.clone()) {
                if let Ok(meta) = ent.metadata() {
                    if meta.is_file() && meta.len() > 0 {
                        by_stem
                            .entry(stem_low)
                            .or_default()
                            .push(ent.path().to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    let cands = by_stem.into_iter().filter_map(|(cmd, hits)| {
        (hits.len() >= 2).then(|| {
            let mut it = hits.into_iter();
            let active = it.next().unwrap_or_default();
            let shadowed: Vec<String> = it.collect();
            PathCollisionGroup {
                command: cmd,
                active_path: active,
                shadowed_paths: shadowed,
            }
        })
    });
    let collision_count_all: Vec<PathCollisionGroup> = cands.collect();
    let collision_count = collision_count_all.len();
    let groups = maint_core::select_top_k_unstable_by(collision_count_all, max_groups, |a, b| {
        usize::from(!focus_set.contains(a.command.as_str()))
            .cmp(&usize::from(!focus_set.contains(b.command.as_str())))
            .then_with(|| b.shadowed_paths.len().cmp(&a.shadowed_paths.len()))
            .then_with(|| a.command.cmp(&b.command))
    });

    PathShadowAudit {
        path_dirs_scanned: dirs.len(),
        collision_count,
        groups,
    }
}

/// Parse UTF-16LE (default `wsl.exe --list --quiet`) or UTF-8 stdout into clean distro names.
#[must_use]
pub fn parse_wsl_distro_list(raw: &[u8]) -> Vec<String> {
    let text = if raw.len() >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || raw.contains(&0)) {
        let slice = if raw.starts_with(&[0xFF, 0xFE]) {
            &raw[2..]
        } else {
            raw
        };
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        crate::os_env::decode_win_cli_bytes(raw)
    };
    text.lines()
        .map(|l| maint_core::strip_utf8_bom(l.trim()))
        .filter(|l| !l.is_empty() && !l.contains(char::is_whitespace) && !l.contains(':'))
        .map(ToOwned::to_owned)
        .collect()
}

/// Probe installed WSL distributions on this machine without hardcoding a default vendor name.
#[must_use]
pub fn discover_wsl_distros() -> Vec<String> {
    let Ok(out) = crate::os_env::run_hidden_capture(
        maint_core::config::catalog::EXE_WSL,
        &["--list", "--quiet"],
        None,
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_wsl_distro_list(&out.stdout)
}

/// Enumerate custom WSL2 distribution install paths (`ext4.vhdx`) via `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss\*`.
#[must_use]
pub fn list_wsl_distro_vhdx_paths() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok(lxss) = hkcu.open_subkey(crate::constants::REG_LXSS_SUBKEY) else {
        return out;
    };
    for sub in lxss.enum_keys().flatten() {
        let Ok(sk) = lxss.open_subkey(&sub) else {
            continue;
        };
        let Ok(base) = sk.get_value::<String, _>("BasePath") else {
            continue;
        };
        let tr = base
            .trim()
            .trim_start_matches(crate::constants::NT_EXTENDED_PREFIX);
        if tr.is_empty() {
            continue;
        }
        let p = std::path::PathBuf::from(tr).join(crate::constants::FILE_WSL_EXT4_VHDX);
        if p.is_file() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Resolve `"auto"` or empty WSL distro name against discovered installations.
#[must_use]
pub fn resolve_wsl_distro(configured: &str) -> Option<String> {
    let trimmed = configured.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        discover_wsl_distros().into_iter().next()
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_transition_and_boot_uptime_helpers_return_valid_values() {
        let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
        assert!(boot_utc <= UtcTimestamp::now() + TimeDelta::seconds(2));
        assert!(up_min >= 0.0 && up_hr >= 0.0);
        let pwr = query_power_transition();
        assert!(pwr.last_suspend_epoch_ms >= 0);
        assert!(!take_wake_requested());
        let shadows = scan_path_executable_collisions(8);
        assert_eq!(shadows.groups.len(), shadows.groups.len().min(8));
    }

    #[test]
    fn defender_telemetry_distinguishes_unknown_exclusions_from_zero() {
        let tel = query_defender_telemetry();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let reg_paths_readable = hklm.open_subkey(REG_DEFENDER_EXCL_PATHS_SUBKEY).is_ok();
        let reg_procs_readable = hklm.open_subkey(REG_DEFENDER_EXCL_PROCS_SUBKEY).is_ok();
        // When HKLM registry access is denied in Medium IL, exclusion counts must stay `None`
        // unless WMI returns unmasked non-"N/A:" entries, never silently coercing Access Denied -> 0.
        if !reg_paths_readable {
            assert_ne!(tel.exclusion_paths_count, Some(0));
        }
        if !reg_procs_readable {
            assert_ne!(tel.exclusion_procs_count, Some(0));
        }
    }

    #[test]
    fn os_readiness_telemetry_and_rename_helper_behave_deterministically() {
        assert!(!is_pending_file_rename_nonempty(&[]));
        assert!(!is_pending_file_rename_nonempty(&[
            "".to_owned(),
            "  ".to_owned()
        ]));
        assert!(is_pending_file_rename_nonempty(&[
            "".to_owned(),
            r"\??\C:\temp\old.dll".to_owned()
        ]));
        let _ = query_os_readiness_telemetry();
        assert_eq!(
            canonical_power_scheme_label("{381B4222-F694-41F0-9685-FF5BB260DF2E}"),
            "Balanced"
        );
        assert_eq!(
            canonical_power_scheme_label("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"),
            "HighPerformance"
        );
        let _ = query_active_power_scheme_name();
    }
}
