use crate::os_env::{to_wide_nul as to_wide_null, with_wide_nul};
use maint_core::error::{MaintError, Result};
use maint_core::pal::LockPort;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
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

impl NamedMutex {
    /// Acquire or wait up to `timeout_ms` on an existing/newly-created named mutex.
    pub fn acquire(name: &str, timeout_ms: u32) -> Result<Option<Self>> {
        let h = with_wide_nul(name, |wide| {
            // SAFETY: `wide` is NUL-terminated UTF-16; `CreateMutexW` returns NULL only on failure.
            unsafe { CreateMutexW(std::ptr::null(), 0, wide) }
        });
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local Win32 error code immediately after failed API call.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "CreateMutexW",
                code,
                detail: name.to_owned(),
            });
        }
        // SAFETY: immediate error query after CreateMutexW determines whether mutex pre-existed.
        let created_new = unsafe { GetLastError() } != ERROR_ALREADY_EXISTS;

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
        // SAFETY: we are not taking ownership so close handle before returning None/Err.
        unsafe {
            CloseHandle(h);
        }
        if wait_rc == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait_rc == WAIT_FAILED {
            // SAFETY: read last error for failed WaitForSingleObject.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "WaitForSingleObject",
                code,
                detail: name.to_owned(),
            });
        }
        Ok(None)
    }

    /// Non-blocking single-instance check: returns `Some(guard)` only if mutex did not exist and was acquired immediately.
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
        let sddl_w = to_wide_null(crate::constants::DEFAULT_SYSTEM_MEM_RESCUE_SDDL);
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
            return Self::create_auto_reset(name);
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide = to_wide_null(name);
        // SAFETY: `sa` points to valid SD until after `CreateEventW`; capture error code before `LocalFree`.
        let h = unsafe { CreateEventW(&raw const sa, 0, 0, wide.as_ptr()) };
        let err_code = if h.is_null() || h == INVALID_HANDLE_VALUE {
            // SAFETY: immediate error code after CreateEventW before `LocalFree` clears LastError.
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(sd);
        }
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

/// Run closure guarded by a `Local\PCMaint_*` named mutex (fails closed with `LockTimeout` if not acquired).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_mutex_acquire_and_timeout_fail_closed() {
        let m = NamedMutex::acquire("Local\\PCMaintUnitTestMutex_01", 500);
        assert!(m.is_ok());
        drop(m);

        let mtx_name = "Local\\PCMaintUnitTestTimeout_01";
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
        let Ok(ev0) = NamedEvent::create_auto_reset("Local\\PCMaintWaitAny0") else {
            return;
        };
        let Ok(ev1) = NamedEvent::create_auto_reset("Local\\PCMaintWaitAny1") else {
            return;
        };
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 5), None);
        assert!(ev1.signal());
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 50), Some(1));
    }
}
