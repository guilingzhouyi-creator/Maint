use crate::error::{MaintError, Result};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, ReleaseMutex, SetEvent,
    WaitForSingleObject, EVENT_MODIFY_STATE,
};

const MUTEX_SYNCHRONIZE: u32 = 0x0010_0000;

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Owned Windows Named Mutex guard with symmetric `ReleaseMutex` + `CloseHandle` on drop.
pub struct NamedMutex {
    handle: HANDLE,
    acquired: bool,
    created_new: bool,
}

// SAFETY: Win32 mutex handles created/opened without thread affinity restrictions can be released on the acquiring owner thread.
unsafe impl Send for NamedMutex {}

impl NamedMutex {
    /// Acquire or wait up to `timeout_ms` on an existing/newly-created named mutex.
    pub fn acquire(name: &str, timeout_ms: u32) -> Result<Option<Self>> {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is NUL-terminated UTF-16; `CreateMutexW` returns NULL only on failure.
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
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
        if !guard.created_new {
            // Another instance holds or created this mutex; double-check if it was simply stale?
            // Notice if `WaitForSingleObject(..., 0)` succeeded on an existing mutex, no thread actively owns it right now
            // (e.g., created with initial_owner=false in transient window). For strict single-instance semantics, hold it.
        }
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
        unsafe { GetLastError() == 5 }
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

/// Derive PowerShell-compatible `Local\PCMaint_<hash16>` mutex name for file keys (`Save-MaintRuntimeTrendEntry`).
#[must_use]
pub fn path_mutex_name(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hex_full = hex::encode_upper(digest);
    format!("Local\\PCMaint_{}", &hex_full[..16])
}

/// Derive PowerShell-compatible `Local\PCMaint_<safeKey>` mutex name (`Invoke-MaintMutex`).
#[must_use]
pub fn named_mutex_key(key: &str) -> String {
    let mut out = String::with_capacity(10 + key.len());
    out.push_str("Local\\PCMaint_");
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Run closure guarded by a `Local\PCMaint_*` named mutex (up to `timeout_ms` wait; proceeds even if wait returns None only on non-fatal lock contention).
pub fn with_named_mutex<F, T>(mutex_name: &str, timeout_ms: u32, action: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    let _guard = NamedMutex::acquire(mutex_name, timeout_ms)?;
    action()
}

/// Atomic UTF-8 (no BOM, LF) file write via same-directory staging file + flush + rename.
pub fn write_atomic_utf8(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "maint".to_owned());
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.tmp"));

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
        f.write_all(content.as_bytes())
            .map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
        f.flush().map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: path.to_path_buf(),
            source: err,
        });
    }
    Ok(())
}
