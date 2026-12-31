use crate::sync::NamedEvent;
use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassExW,
    TranslateMessage, WM_ENDSESSION, WM_POWERBROADCAST, WM_QUERYENDSESSION, WNDCLASSEXW,
    WS_OVERLAPPED,
};
use windows_sys::core::BOOL;

const PBT_APMSUSPEND_ID: u32 = 0x0004;
const PBT_APMRESUMESUSPEND_ID: u32 = 0x0007;
const PBT_APMRESUMEAUTOMATIC_ID: u32 = 0x0012;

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

/// # Safety
/// Registered with `SetConsoleCtrlHandler`; only accesses lock-free atomics and signals the initialized shutdown event.
unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> BOOL {
    STOP_FLAG.store(true, Ordering::SeqCst);
    if let Some(ev) = SHUTDOWN_EVENT.get() {
        let _ = ev.signal();
    }
    1
}

/// # Safety
/// Win32 window procedure callback invoked by the message pump on the owning thread; delegates unmatched messages to `DefWindowProcW`.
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
        .stack_size(256 * 1024)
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
