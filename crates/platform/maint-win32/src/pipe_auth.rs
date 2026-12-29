//! Native named-pipe peer executable authentication (`PROCESS_NAME_NATIVE` + `ProcessImageFileMapping`).
//!
//! Prevents path/TOCTOU spoofing by validating that the client's native NT image path is a local
//! `\Device\HarddiskVolume<N>\...\.exe`, opening it with `OBJ_DONT_REPARSE` and zero write-sharing,
//! proving via `NtQueryInformationProcess(ProcessImageFileMapping = 44)` that the exact open handle
//! backs the running client process, and comparing length + full SHA-256 against the trust anchor.
//! Verification results are cached per `(pid, process_handle)` via `CompareObjectHandles` (bounded
//! LRU, zero I/O under the cache mutex).

use crate::handles::OwnedWinHandle;
use crate::nt_constants::{
    FILE_EXECUTE_MASK, FILE_NON_DIRECTORY_FILE_OPT, FILE_OPEN_DISPOSITION,
    FILE_READ_ATTRIBUTES_MASK, FILE_READ_DATA_MASK, FILE_SHARE_READ_DELETE_MASK,
    FILE_SYNCHRONOUS_IO_NONALERT_OPT, NT_HARDDISK_VOLUME_PREFIX, OBJ_DONT_REPARSE_FLAG,
    PIPE_CLIENT_AUTH_CACHE_LIMIT, PROCESS_IMAGE_FILE_MAPPING_INFO_CLASS, SYNCHRONIZE_MASK,
};
use maint_core::error::{MaintError, Result};
use maint_core::sync::sha256_reader_raw;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
use windows_sys::Win32::Foundation::{
    CompareObjectHandles, GetLastError, HANDLE, UNICODE_STRING, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_INFORMATION,
    PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
};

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

/// Reject DOS-device translation, UNC/network paths, alternate data streams, and path traversal.
#[must_use]
pub fn is_valid_local_nt_image_path(name: &str) -> bool {
    let Some((volume, path)) = name
        .strip_prefix(NT_HARDDISK_VOLUME_PREFIX)
        .and_then(|rest| rest.split_once('\\'))
    else {
        return false;
    };
    !volume.is_empty()
        && volume.bytes().all(|b| b.is_ascii_digit())
        && !path.contains([':', '/', '\0'])
        && path.split('\\').all(|seg| !matches!(seg, "" | "." | ".."))
        && path
            .as_bytes()
            .last_chunk::<4>()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(b".exe"))
}

/// Check via `ProcessImageFileMapping` (44) that `file_handle` is the exact executable mapped
/// into `process_handle`, blocking rename/replace TOCTOU attacks.
///
/// # Safety
/// `process_handle` and `file_handle` must be valid live Windows handles (or null, which returns `false`).
#[must_use]
pub unsafe fn is_file_mapped_to_process(process_handle: HANDLE, mut file_handle: HANDLE) -> bool {
    if process_handle.is_null() || file_handle.is_null() {
        return false;
    }
    // SAFETY: `ProcessImageFileMapping` reads the input `HANDLE` and returns `0` iff it backs the process image.
    unsafe {
        NtQueryInformationProcess(
            process_handle,
            PROCESS_IMAGE_FILE_MAPPING_INFO_CLASS,
            (&raw mut file_handle).cast(),
            core::mem::size_of::<HANDLE>() as u32,
            std::ptr::null_mut(),
        ) == 0
    }
}

/// Open the verified local executable mapped into `process_handle` with `OBJ_DONT_REPARSE` and
/// `FILE_SHARE_READ | FILE_SHARE_DELETE` (no write sharing). Caller should drop the returned
/// `File` immediately after hashing so upgrades never wait for process exit.
///
/// # Safety
/// `process_handle` must be a valid live Windows process handle with query rights (or null).
pub unsafe fn open_mapped_process_image(process_handle: HANDLE) -> Result<File> {
    if process_handle.is_null() {
        return Err(MaintError::Win32 {
            api: "open_mapped_process_image",
            code: 87,
            detail: "null process handle".to_owned(),
        });
    }
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable UTF-16 buffer of `len` code units; `process_handle` is caller-owned.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process_handle,
            PROCESS_NAME_NATIVE,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if ok == 0 {
        // SAFETY: capture immediate Win32 error code.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "QueryFullProcessImageNameW",
            code,
            detail: "failed to resolve native process image path".to_owned(),
        });
    }
    let name = String::from_utf16(&buf[..len as usize]).map_err(|_| MaintError::Win32 {
        api: "QueryFullProcessImageNameW",
        code: 5,
        detail: "invalid UTF-16 native image path".to_owned(),
    })?;
    if !is_valid_local_nt_image_path(&name) {
        return Err(MaintError::Win32 {
            api: "is_valid_local_nt_image_path",
            code: 5,
            detail: "rejected non-local or malformed native image path".to_owned(),
        });
    }
    let byte_len = u16::try_from(len.saturating_mul(2)).map_err(|_| MaintError::Win32 {
        api: "NtCreateFile",
        code: 5,
        detail: "native image path exceeds UNICODE_STRING limit".to_owned(),
    })?;
    let mut us = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: buf.as_mut_ptr(),
    };
    let mut attrs = OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: std::ptr::null_mut(),
        ObjectName: &raw mut us,
        Attributes: OBJ_DONT_REPARSE_FLAG,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut raw_file: HANDLE = std::ptr::null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let desired =
        FILE_READ_DATA_MASK | FILE_READ_ATTRIBUTES_MASK | FILE_EXECUTE_MASK | SYNCHRONIZE_MASK;
    let create_opts = FILE_NON_DIRECTORY_FILE_OPT | FILE_SYNCHRONOUS_IO_NONALERT_OPT;
    // SAFETY: `attrs`, `us`, `buf`, `raw_file`, and `iosb` live across synchronous `NtCreateFile`.
    let status = unsafe {
        NtCreateFile(
            &mut raw_file,
            desired,
            &raw mut attrs,
            &mut iosb,
            std::ptr::null(),
            0,
            FILE_SHARE_READ_DELETE_MASK,
            FILE_OPEN_DISPOSITION,
            create_opts,
            std::ptr::null(),
            0,
        )
    };
    if status != 0 || raw_file.is_null() {
        return Err(MaintError::Win32 {
            api: "NtCreateFile",
            code: status as u32,
            detail: "failed to open native image handle without reparse/write-sharing".to_owned(),
        });
    }
    // SAFETY: `NtCreateFile` succeeded and returned a unique owned file handle.
    let file = unsafe { File::from_raw_handle(raw_file) };
    // SAFETY: `process_handle` validity is guaranteed by caller; `raw_file` is owned by `file`.
    if !unsafe { is_file_mapped_to_process(process_handle, raw_file) } {
        return Err(MaintError::Win32 {
            api: "NtQueryInformationProcess(ProcessImageFileMapping)",
            code: 5,
            detail: "opened file handle does not back target process image".to_owned(),
        });
    }
    Ok(file)
}

/// Exact length + SHA-256 identity anchor of a trusted local executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDigestAnchor {
    len: u64,
    digest: [u8; 32],
}

impl ImageDigestAnchor {
    /// Construct an anchor from an explicit expected length and SHA-256 digest.
    #[must_use]
    pub const fn from_parts(len: u64, digest: [u8; 32]) -> Self {
        Self { len, digest }
    }

    /// Expected image byte length.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// True when expected length is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Expected whole-file SHA-256 digest bytes.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Capture the trust anchor from the currently executing process image.
    pub fn from_current_process() -> Result<Self> {
        // SAFETY: `GetCurrentProcess` returns the pseudo-handle for this process.
        let file = unsafe { open_mapped_process_image(GetCurrentProcess()) }?;
        let expected_len = file
            .metadata()
            .map_err(|e| MaintError::Win32 {
                api: "File::metadata",
                code: e.raw_os_error().unwrap_or(5) as u32,
                detail: e.to_string(),
            })?
            .len();
        let (digest, actual_len) = sha256_reader_raw(file).map_err(|e| MaintError::Win32 {
            api: "sha256_reader_raw",
            code: e.raw_os_error().unwrap_or(5) as u32,
            detail: e.to_string(),
        })?;
        if actual_len != expected_len {
            return Err(MaintError::Win32 {
                api: "ImageDigestAnchor::from_current_process",
                code: 5,
                detail: "image length changed while hashing self".to_owned(),
            });
        }
        Ok(Self {
            len: expected_len,
            digest,
        })
    }

    /// Verify that `process_handle`'s mapped executable matches this exact length + SHA-256.
    ///
    /// # Safety
    /// `process_handle` must be a valid live Windows process handle with query rights (or null).
    pub unsafe fn matches_process(&self, process_handle: HANDLE) -> Result<bool> {
        // SAFETY: caller upholds `process_handle` validity.
        let file = unsafe { open_mapped_process_image(process_handle) }?;
        let file_len = file
            .metadata()
            .map_err(|e| MaintError::Win32 {
                api: "File::metadata",
                code: e.raw_os_error().unwrap_or(5) as u32,
                detail: e.to_string(),
            })?
            .len();
        if file_len != self.len {
            return Ok(false);
        }
        let (actual, hashed_len) = sha256_reader_raw(file).map_err(|e| MaintError::Win32 {
            api: "sha256_reader_raw",
            code: e.raw_os_error().unwrap_or(5) as u32,
            detail: e.to_string(),
        })?;
        Ok(hashed_len == self.len && actual == self.digest)
    }
}

struct VerifiedClientEntry {
    pid: u32,
    process: OwnedWinHandle,
    verified: OnceLock<std::result::Result<bool, u32>>,
}

#[inline]
fn process_alive(handle: HANDLE) -> bool {
    if handle.is_null() {
        return false;
    }
    // SAFETY: zero-timeout wait checks process termination state non-blockingly.
    unsafe { WaitForSingleObject(handle, 0) == WAIT_TIMEOUT }
}

/// Bounded LRU cache verifying that connected named-pipe peer processes match a pinned executable
/// digest (`ImageDigestAnchor`). Performs zero I/O under the cache lock and retries transient errors.
pub struct VerifiedPipeClients {
    anchor: ImageDigestAnchor,
    entries: Mutex<VecDeque<Arc<VerifiedClientEntry>>>,
}

// SAFETY: `VerifiedPipeClients` synchronizes its LRU entries via `Mutex`, `OnceLock` coordinates
// per-entry verification, and `OwnedWinHandle` is `Send`.
unsafe impl Sync for VerifiedPipeClients {}

impl VerifiedPipeClients {
    /// Initialize a verifier anchored to the currently executing binary image.
    pub fn new_matching_self() -> Result<Self> {
        Ok(Self::with_anchor(ImageDigestAnchor::from_current_process()?))
    }

    /// Initialize a verifier anchored to an explicit [`ImageDigestAnchor`].
    #[must_use]
    pub fn with_anchor(anchor: ImageDigestAnchor) -> Self {
        Self {
            anchor,
            entries: Mutex::new(VecDeque::with_capacity(PIPE_CLIENT_AUTH_CACHE_LIMIT)),
        }
    }

    /// Number of live cached entries (for observability and tests).
    #[must_use]
    pub fn cached_len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn get_or_insert(&self, pid: u32, process: OwnedWinHandle) -> Arc<VerifiedClientEntry> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| process_alive(e.process.0));
        if let Some(pos) = entries.iter().position(|e| {
            // SAFETY: both handles are live owned process handles during comparison.
            e.pid == pid && unsafe { CompareObjectHandles(e.process.0, process.0) != 0 }
        }) && let Some(existing) = entries.remove(pos)
        {
            entries.push_back(existing.clone());
            return existing;
        }
        if entries.len() == PIPE_CLIENT_AUTH_CACHE_LIMIT {
            entries.pop_front();
        }
        let entry = Arc::new(VerifiedClientEntry {
            pid,
            process,
            verified: OnceLock::new(),
        });
        entries.push_back(entry.clone());
        entry
    }

    /// Verify a peer process given its PID and an owned query/synchronize handle.
    ///
    /// Returns `Ok(true)` if the mapped executable matches the anchor, `Ok(false)` on real digest
    /// mismatch (cached sticky while the process lives), and `Err(_)` on I/O failure or exit.
    pub fn accepts_process(&self, pid: u32, process: OwnedWinHandle) -> Result<bool> {
        let entry = self.get_or_insert(pid, process);
        let outcome = entry.verified.get_or_init(|| {
            // SAFETY: `entry.process` is a live owned process handle kept alive by `Arc<VerifiedClientEntry>`.
            unsafe { self.anchor.matches_process(entry.process.0) }.map_err(|e| match e {
                MaintError::Win32 { code, .. } => code,
                _ => 5,
            })
        });
        if outcome.is_err() {
            // Evict transient I/O errors so the next connection retries.
            self.entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|e| !Arc::ptr_eq(e, &entry));
        }
        if !process_alive(entry.process.0) {
            return Err(MaintError::Win32 {
                api: "WaitForSingleObject",
                code: 5,
                detail: "peer process exited during image verification".to_owned(),
            });
        }
        match *outcome {
            Ok(matched) => Ok(matched),
            Err(code) => Err(MaintError::Win32 {
                api: "VerifiedPipeClients::accepts_process",
                code,
                detail: "failed to verify peer executable image".to_owned(),
            }),
        }
    }

    /// Open `pid` with `PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE` (required by
    /// `ProcessImageFileMapping`) and verify its mapped image.
    pub fn accepts_pid(&self, pid: u32) -> Result<bool> {
        // SAFETY: `OpenProcess` opens target PID for read-only image inspection and exit check;
        // `NtQueryInformationProcess(ProcessImageFileMapping = 44)` requires `PROCESS_QUERY_INFORMATION`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
        let Some(owned) = OwnedWinHandle::from_raw(raw) else {
            // SAFETY: capture immediate Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "OpenProcess",
                code,
                detail: format!("failed to open pipe client PID {pid}"),
            });
        };
        self.accepts_process(pid, owned)
    }

    /// Query the connected client PID of a Windows Named Pipe server handle and verify its image.
    ///
    /// # Safety
    /// `pipe_handle` must be a valid connected Windows Named Pipe server handle.
    pub unsafe fn accepts_pipe_handle(&self, pipe_handle: HANDLE) -> Result<bool> {
        let mut pid = 0u32;
        // SAFETY: `pipe_handle` is a connected named-pipe server handle; `pid` receives client PID.
        let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut pid) };
        if ok == 0 || pid == 0 {
            // SAFETY: capture immediate Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "GetNamedPipeClientProcessId",
                code,
                detail: "failed to retrieve connected pipe client PID".to_owned(),
            });
        }
        self.accepts_pid(pid)
    }
}
