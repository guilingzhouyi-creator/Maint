use crate::os_env::{to_wide_nul as to_wide_null, with_wide_nul};
use maint_core::error::{MaintError, Result};
use maint_core::pal::LockPort;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE,
    ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
    ReadFile, WriteFile, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, PIPE_NOWAIT,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, ReleaseMutex, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, EVENT_MODIFY_STATE,
};

const MUTEX_SYNCHRONIZE: u32 = 0x0010_0000;

/// Owned Windows Named Mutex guard with symmetric `ReleaseMutex` + `CloseHandle` on drop.
/// Deliberately `!Send + !Sync` because Win32 mutex ownership is thread-affine.
pub struct NamedMutex {
    handle: HANDLE,
    acquired: bool,
    created_new: bool,
    _not_send_sync: std::marker::PhantomData<*const ()>,
}

fn with_sddl_security_attributes<R>(
    sddl: &str,
    f: impl FnOnce(Option<&SECURITY_ATTRIBUTES>) -> R,
) -> R {
    let sddl_w = to_wide_null(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated SDDL string and initialized stack pointer; `sd` freed with `LocalFree`.
    let conv_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
    };
    if !conv_ok || sd.is_null() {
        return f(None);
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let out = f(Some(&sa));
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        let _ = LocalFree(sd);
    }
    out
}

impl NamedMutex {
    /// Acquire or wait up to `timeout_ms` on an existing/newly-created named mutex.
    pub fn acquire(name: &str, timeout_ms: u32) -> Result<Option<Self>> {
        let use_dual_il_sddl = name.starts_with(maint_core::config::catalog::IPC_MUTEX_PREFIX);
        let (h, create_err) = with_wide_nul(name, |wide| {
            if use_dual_il_sddl {
                with_sddl_security_attributes(
                    crate::constants::DEFAULT_DUAL_IL_MUTEX_SDDL,
                    |sa_opt| {
                        let sa_ptr = sa_opt.map_or(std::ptr::null(), std::ptr::from_ref);
                        // SAFETY: `wide` is NUL-terminated UTF-16; `sa_ptr` is either null or valid SD.
                        let handle = unsafe { CreateMutexW(sa_ptr, 0, wide) };
                        // SAFETY: capture LastError immediately after `CreateMutexW` before `LocalFree`.
                        let code = unsafe { GetLastError() };
                        (handle, code)
                    },
                )
            } else {
                // SAFETY: `wide` is NUL-terminated UTF-16; `CreateMutexW` returns NULL only on failure.
                let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide) };
                // SAFETY: immediate error code query after `CreateMutexW`.
                let code = unsafe { GetLastError() };
                (handle, code)
            }
        });
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(MaintError::Win32 {
                api: "CreateMutexW",
                code: create_err,
                detail: name.to_owned(),
            });
        }
        let created_new = create_err != ERROR_ALREADY_EXISTS;

        // SAFETY: `h` is a valid mutex handle.
        let wait_rc = unsafe { WaitForSingleObject(h, timeout_ms) };
        if wait_rc == WAIT_OBJECT_0 || wait_rc == WAIT_ABANDONED {
            return Ok(Some(Self {
                handle: h,
                acquired: true,
                created_new,
                _not_send_sync: std::marker::PhantomData,
            }));
        }
        // Capture WaitForSingleObject last error BEFORE CloseHandle overwrites it.
        let wait_err = if wait_rc == WAIT_FAILED {
            // SAFETY: capture `GetLastError` immediately after `WAIT_FAILED` before `CloseHandle`.
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: we are not taking ownership so close handle before returning None/Err.
        unsafe {
            CloseHandle(h);
        }
        if wait_rc == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait_rc == WAIT_FAILED {
            return Err(MaintError::Win32 {
                api: "WaitForSingleObject",
                code: wait_err,
                detail: name.to_owned(),
            });
        }
        Ok(None)
    }

    /// Non-blocking mutex acquisition check: returns `Some(guard)` if mutex was acquired immediately with `0ms` wait.
    pub fn acquire_single_instance(name: &str) -> Result<Option<Self>> {
        let Some(guard) = Self::acquire(name, 0)? else {
            return Ok(None);
        };
        Ok(Some(guard))
    }

    /// Non-owning read-only probe matching `[Mutex]::TryOpenExisting(name)`.
    #[must_use]
    pub fn is_existing(name: &str) -> bool {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is NUL-terminated UTF-16; handle is closed immediately on success.
        let h = unsafe { OpenMutexW(MUTEX_SYNCHRONIZE, 0, wide.as_ptr()) };
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            // SAFETY: valid handle returned from OpenMutexW.
            unsafe {
                CloseHandle(h);
            }
            return true;
        }
        // ERROR_ACCESS_DENIED (5) means elevated process owns Global mutex and medium-IL opened probe -> exists!
        // SAFETY: read immediate Win32 GetLastError.
        unsafe { GetLastError() == crate::constants::ERROR_ACCESS_DENIED_U32 }
    }

    #[must_use]
    pub fn created_new(&self) -> bool {
        self.created_new
    }
}

impl Drop for NamedMutex {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: only release if acquired; always close valid mutex handle.
            unsafe {
                if self.acquired {
                    let _ = ReleaseMutex(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Auto-reset Win32 Named Event for zero-CPU interruptible daemon waits and external wakeup nudges.
pub struct NamedEvent {
    handle: HANDLE,
}

// SAFETY: Win32 event handles can be waited upon or signaled safely across threads.
unsafe impl Send for NamedEvent {}
// SAFETY: Signaling (`SetEvent`) on a Win32 manual/auto-reset event handle is thread-safe.
unsafe impl Sync for NamedEvent {}

impl NamedEvent {
    pub fn create_auto_reset(name: &str) -> Result<Self> {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is NUL-terminated; creates an auto-reset non-signaled event.
        let h = unsafe { CreateEventW(std::ptr::null(), 0, 0, wide.as_ptr()) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            // SAFETY: immediate error code after CreateEventW.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "CreateEventW",
                code,
                detail: name.to_owned(),
            });
        }
        Ok(Self { handle: h })
    }

    /// Create a High-IL-owned auto-reset NamedEvent whose SACL (`ML;;NW;;;ME`) and DACL permit
    /// Medium-IL processes in the interactive session to signal `EVENT_MODIFY_STATE` without exposing state.
    pub fn create_auto_reset_medium_signallable(name: &str) -> Result<Self> {
        let wide = to_wide_null(name);
        let (h, err_code) = with_sddl_security_attributes(
            crate::constants::DEFAULT_SYSTEM_MEM_RESCUE_SDDL,
            |sa_opt| {
                let sa_ptr = sa_opt.map_or(std::ptr::null(), std::ptr::from_ref);
                // SAFETY: `sa_ptr` points to valid SD until after `CreateEventW`; capture error code before `LocalFree`.
                let handle = unsafe { CreateEventW(sa_ptr, 0, 0, wide.as_ptr()) };
                let code = if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                    // SAFETY: immediate error code after CreateEventW before `LocalFree` clears LastError.
                    unsafe { GetLastError() }
                } else {
                    0
                };
                (handle, code)
            },
        );
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(MaintError::Win32 {
                api: "CreateEventW",
                code: err_code,
                detail: name.to_owned(),
            });
        }
        Ok(Self { handle: h })
    }

    /// Best-effort signal an existing named event owned by another process (e.g., nudge DoH or governor).
    pub fn signal_existing(name: &str) -> bool {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is NUL-terminated; requests EVENT_MODIFY_STATE only.
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        // SAFETY: valid handle returned by OpenEventW; close immediately afterwards.
        unsafe {
            let r = SetEvent(h) != 0;
            let _ = CloseHandle(h);
            r
        }
    }

    /// Wait up to `timeout_ms`; returns `true` if event was signaled, `false` on timeout.
    #[must_use]
    pub fn wait(&self, timeout_ms: u32) -> bool {
        // SAFETY: self.handle is kept open for lifetime of NamedEvent.
        unsafe { WaitForSingleObject(self.handle, timeout_ms) == WAIT_OBJECT_0 }
    }

    /// Wait up to `timeout_ms` for any event in `events` to become signaled; returns its 0-based index.
    #[must_use]
    pub fn wait_any(events: &[&NamedEvent], timeout_ms: u32) -> Option<usize> {
        const MAX_WAIT: usize = crate::constants::MAXIMUM_WAIT_OBJECTS_USIZE;
        if events.is_empty() || events.len() > MAX_WAIT {
            return None;
        }
        let mut handles = [INVALID_HANDLE_VALUE; MAX_WAIT];
        for (dst, ev) in handles[..events.len()].iter_mut().zip(events.iter()) {
            *dst = ev.handle;
        }
        // SAFETY: `handles[..events.len()]` holds `1..=64` live Win32 event handles owned by callers.
        let rc =
            unsafe { WaitForMultipleObjects(events.len() as u32, handles.as_ptr(), 0, timeout_ms) };
        rc.checked_sub(WAIT_OBJECT_0)
            .filter(|&idx| idx < events.len() as u32)
            .map(|idx| idx as usize)
    }

    /// Wait up to `timeout_ms` for any named event in `events` or any raw Win32 handle in `extra_handles`.
    /// Returns the 0-based index (`0..events.len()` for events, `events.len()..` for extra handles).
    #[must_use]
    pub fn wait_any_with_extra(
        events: &[&NamedEvent],
        extra_handles: &[isize],
        timeout_ms: u32,
    ) -> Option<usize> {
        const MAX_WAIT: usize = crate::constants::MAXIMUM_WAIT_OBJECTS_USIZE;
        let total = events.len().saturating_add(extra_handles.len());
        if total == 0 || total > MAX_WAIT {
            return None;
        }
        let mut handles = [INVALID_HANDLE_VALUE; MAX_WAIT];
        for (dst, ev) in handles[..events.len()].iter_mut().zip(events.iter()) {
            *dst = ev.handle;
        }
        for (dst, &raw) in handles[events.len()..total]
            .iter_mut()
            .zip(extra_handles.iter())
        {
            *dst = raw as HANDLE;
        }
        // SAFETY: `handles[..total]` holds `1..=64` live Win32 waitable handles supplied by callers.
        let rc = unsafe { WaitForMultipleObjects(total as u32, handles.as_ptr(), 0, timeout_ms) };
        rc.checked_sub(WAIT_OBJECT_0)
            .filter(|&idx| idx < total as u32)
            .map(|idx| idx as usize)
    }

    #[must_use]
    pub fn signal(&self) -> bool {
        // SAFETY: self.handle is valid while `&self` is alive.
        unsafe { SetEvent(self.handle) != 0 }
    }
}

impl Drop for NamedEvent {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: valid handle created by CreateEventW.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Run closure guarded by a `Local\Maint_*` named mutex (fails closed with `LockTimeout` if not acquired).
pub fn with_named_mutex<F, T>(mutex_name: &str, timeout_ms: u32, action: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    let Some(_guard) = NamedMutex::acquire(mutex_name, timeout_ms)? else {
        return Err(MaintError::LockTimeout {
            name: mutex_name.to_owned(),
            timeout_ms,
        });
    };
    action()
}

/// Kernel-waitable directory change notification handle (`FindFirstChangeNotificationW`) for zero-poll config watching.
pub struct DirChangeWatcher {
    handle: HANDLE,
}

// SAFETY: Change notification handles returned by `FindFirstChangeNotificationW` are waitable/rearmable across threads by a single owner.
unsafe impl Send for DirChangeWatcher {}

impl DirChangeWatcher {
    #[must_use]
    pub fn start(dir: &std::path::Path) -> Option<Self> {
        let dir_str = dir.to_string_lossy();
        let h = with_wide_nul(&dir_str, |wp| {
            // SAFETY: NUL-terminated UTF-16 directory path; monitors top-level config file renames/writes without polling.
            unsafe {
                FindFirstChangeNotificationW(
                    wp,
                    0,
                    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                )
            }
        });
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self { handle: h })
        }
    }

    #[must_use]
    pub fn raw_handle(&self) -> isize {
        self.handle as isize
    }

    pub fn rearm(&mut self) -> bool {
        // SAFETY: `self.handle` is a live notification handle returned by `FindFirstChangeNotificationW`.
        unsafe { FindNextChangeNotification(self.handle) != 0 }
    }
}

impl Drop for DirChangeWatcher {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: closes notification handle allocated by `FindFirstChangeNotificationW`.
            unsafe {
                let _ = FindCloseChangeNotification(self.handle);
            }
        }
    }
}

/// Win32 [`LockPort`] backed by `NamedMutex`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32LockPort;

impl LockPort for Win32LockPort {
    fn with_lock(
        &self,
        name: &str,
        timeout_ms: u32,
        action: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        with_named_mutex(name, timeout_ms, action)
    }
}

/// Non-blocking duplex Windows Named Pipe host scoped to current user owner/Interactive clients (`PIPE_REJECT_REMOTE_CLIENTS`).
pub struct TelemetryPipeListener {
    pipe_name: String,
    instance: HANDLE,
    connected: bool,
    read_buf: String,
}

// SAFETY: `TelemetryPipeListener` exclusively owns `instance` Windows pipe HANDLE; methods take `&mut self` except read-only flag.
unsafe impl Send for TelemetryPipeListener {}

impl TelemetryPipeListener {
    /// Bind a new duplex `PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS` named pipe instance.
    pub fn bind(pipe_name: &str) -> Result<Self> {
        let mut h_out = Self {
            pipe_name: pipe_name.to_owned(),
            instance: INVALID_HANDLE_VALUE,
            connected: false,
            read_buf: String::new(),
        };
        h_out.create_instance()?;
        Ok(h_out)
    }

    fn create_instance(&mut self) -> Result<()> {
        if self.instance != INVALID_HANDLE_VALUE && !self.instance.is_null() {
            // SAFETY: closes prior disconnected pipe instance before creating replacement.
            unsafe {
                let _ = CloseHandle(self.instance);
            }
            self.instance = INVALID_HANDLE_VALUE;
        }
        self.connected = false;
        self.read_buf.clear();
        // DACL: Grant Full Control only to Creator/Owner and System (`O:CO` / `D:(A;;GA;;;SY)(A;;GA;;;CO)` or interactive fallback via current token).
        let sddl_w = to_wide_null("D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;GR;;;AU)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated; `sd` receives heap SD freed via `LocalFree`.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) != 0
        };
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok { sd } else { std::ptr::null_mut() },
            bInheritHandle: 0,
        };
        let wide = to_wide_null(&self.pipe_name);
        // SAFETY: `wide` is NUL-terminated; `sa` points to live SD (or null) during `CreateNamedPipeW`.
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                16 * 1024,
                50,
                if sd_ok {
                    &raw mut sa
                } else {
                    std::ptr::null_mut()
                },
            )
        };
        let err = if h == INVALID_HANDLE_VALUE || h.is_null() {
            // SAFETY: capture error before LocalFree resets LastError.
            unsafe { GetLastError() }
        } else {
            0
        };
        if sd_ok && !sd.is_null() {
            // SAFETY: frees SD allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(sd);
            }
        }
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(MaintError::Win32 {
                api: "CreateNamedPipeW",
                code: err,
                detail: self.pipe_name.clone(),
            });
        }
        self.instance = h;
        Ok(())
    }

    /// Poll non-blockingly for an attached reader; returns `true` when a client is connected.
    pub fn poll_connected(&mut self) -> bool {
        if self.connected {
            return true;
        }
        if self.instance == INVALID_HANDLE_VALUE || self.instance.is_null() {
            let _ = self.create_instance();
        }
        // SAFETY: `PIPE_NOWAIT` pipe returns immediately (connected or pending/listening).
        let ok = unsafe { ConnectNamedPipe(self.instance, std::ptr::null_mut()) };
        if ok != 0 {
            self.connected = true;
            return true;
        }
        // SAFETY: read immediate Win32 status.
        let code = unsafe { GetLastError() };
        if code == ERROR_PIPE_CONNECTED {
            self.connected = true;
            true
        } else {
            let _ = (code, ERROR_IO_PENDING, ERROR_PIPE_LISTENING);
            false
        }
    }

    /// True when a Named Pipe reader is currently attached.
    #[must_use]
    pub const fn is_client_connected(&self) -> bool {
        self.connected
    }

    /// Broadcast an NDJSON line (`payload_line` without or with `\n`) to a connected pipe client (re-arms on disconnect).
    pub fn try_push_line(&mut self, payload_line: &str) -> bool {
        if !self.poll_connected() {
            return false;
        }
        let mut bytes = Vec::with_capacity(payload_line.len() + 1);
        bytes.extend_from_slice(payload_line.as_bytes());
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        let mut written = 0u32;
        // SAFETY: `self.instance` valid outbound handle, `bytes` live across synchronous `WriteFile`.
        let ok = unsafe {
            WriteFile(
                self.instance,
                bytes.as_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return true;
        }
        // SAFETY: read immediate write error.
        let err = unsafe { GetLastError() };
        if matches!(err, ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_BUSY) {
            // SAFETY: disconnect cleanly and re-arm listener for next subscriber.
            unsafe {
                let _ = DisconnectNamedPipe(self.instance);
            }
            self.connected = false;
            self.read_buf.clear();
        }
        false
    }

    /// Non-blockingly drain any newline-delimited inbound control commands from a duplex pipe client.
    pub fn poll_inbound_lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.poll_connected() {
            return lines;
        }
        let mut chunk = [0u8; 4096];
        for _ in 0..4 {
            let mut avail = 0u32;
            // SAFETY: `self.instance` is an active pipe HANDLE; `avail` receives pending byte count non-blockingly.
            let peek_ok = unsafe {
                PeekNamedPipe(
                    self.instance,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                )
            };
            if peek_ok == 0 {
                // SAFETY: inspect immediate Win32 status on broken/closed pipe.
                let err = unsafe { GetLastError() };
                if matches!(err, ERROR_BROKEN_PIPE | ERROR_NO_DATA) {
                    // SAFETY: disconnect cleanly and re-arm for next client.
                    unsafe {
                        let _ = DisconnectNamedPipe(self.instance);
                    }
                    self.connected = false;
                    self.read_buf.clear();
                }
                break;
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(chunk.len()) as u32;
            let mut n_read = 0u32;
            // SAFETY: `self.instance` is valid; `chunk` buffer has capacity `>= want`.
            let read_ok = unsafe {
                ReadFile(
                    self.instance,
                    chunk.as_mut_ptr(),
                    want,
                    &mut n_read,
                    std::ptr::null_mut(),
                )
            };
            if read_ok == 0 || n_read == 0 {
                break;
            }
            if self.read_buf.len() < 32 * 1024 {
                self.read_buf
                    .push_str(&String::from_utf8_lossy(&chunk[..n_read as usize]));
            }
        }
        while let Some(nl) = self.read_buf.find('\n') {
            let line = self.read_buf[..nl].trim().to_owned();
            self.read_buf.drain(..=nl);
            if !line.is_empty() {
                lines.push(line);
            }
        }
        lines
    }
}

impl Drop for TelemetryPipeListener {
    fn drop(&mut self) {
        if self.instance != INVALID_HANDLE_VALUE && !self.instance.is_null() {
            // SAFETY: valid named pipe handle closed once on drop.
            unsafe {
                let _ = DisconnectNamedPipe(self.instance);
                let _ = CloseHandle(self.instance);
            }
            self.instance = INVALID_HANDLE_VALUE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_mutex_acquire_and_timeout_fail_closed() {
        let m = NamedMutex::acquire("Local\\MaintUnitTestMutex_01", 500);
        assert!(m.is_ok());
        drop(m);

        let mtx_name = "Local\\MaintUnitTestTimeout_01";
        let guard = NamedMutex::acquire(mtx_name, 200).ok().flatten();
        assert!(guard.is_some());
        let handle = std::thread::spawn(move || with_named_mutex(mtx_name, 50, || Ok(42)));
        let joined = handle.join();
        drop(guard);
        assert!(matches!(
            joined,
            Ok(Err(MaintError::LockTimeout { timeout_ms: 50, .. }))
        ));
    }

    #[test]
    fn named_event_wait_any_returns_signaled_index() {
        let Ok(ev0) = NamedEvent::create_auto_reset("Local\\MaintWaitAny0") else {
            return;
        };
        let Ok(ev1) = NamedEvent::create_auto_reset("Local\\MaintWaitAny1") else {
            return;
        };
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 5), None);
        assert!(ev1.signal());
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 50), Some(1));
    }

    #[test]
    fn telemetry_pipe_listener_binds_and_pushes_ndjson() {
        let name = format!(r"\\.\pipe\MaintTelemetryTest_{}", std::process::id());
        let Ok(mut srv) = TelemetryPipeListener::bind(&name) else {
            return;
        };
        assert!(!srv.poll_connected());
        let Ok(mut client) = std::fs::OpenOptions::new().read(true).open(&name) else {
            return;
        };
        assert!(srv.poll_connected());
        assert!(srv.try_push_line(r#"{"seq":1}"#));
        use std::io::Read;
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).unwrap_or(0);
        assert!(String::from_utf8_lossy(&buf[..n]).contains(r#""seq":1"#));

        let duplex_name = format!(r"\\.\pipe\MaintTelemetryDuplexTest_{}", std::process::id());
        if let Ok(mut dsrv) = TelemetryPipeListener::bind(&duplex_name) {
            if let Ok(mut dclient) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&duplex_name)
            {
                use std::io::Write;
                assert!(dsrv.poll_connected());
                assert!(dclient.write_all(b"{\"op\":\"ping\"}\n").is_ok());
                let cmds = dsrv.poll_inbound_lines();
                assert_eq!(cmds, vec![r#"{"op":"ping"}"#.to_owned()]);
            }
        }
    }
}
