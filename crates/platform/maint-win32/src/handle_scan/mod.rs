//! In-process handle scanner worker using NUL-probe `File` type index and `FILE_TYPE_DISK` gating.
//!
//! Designed to execute inside a Job-isolated child process (`maint.exe --internal-handle-scan`)
//! started with a 1-byte stdin gate. Emits `progress` strictly BEFORE any blocking OS call so
//! the host supervisor can advance the `(pid, handle)` cursor if a kernel driver hangs.

mod ffi;

use self::ffi::{
    DuplicateHandle, GetFileType, HandleGuard, NtCreateFile, NtQueryObject, QueryDosDeviceW,
    RawFileIdInfo, RawIoStatusBlock, RawObjectAttributes, RawProcessHandleEntry,
    RawSystemHandleEntryEx, RawUnicodeString, query_self_process_handles, query_system_handles_ex,
};
use crate::constants::{NT_DEVICE_PREFIX, OBJ_CASE_INSENSITIVE_U32};
use crate::nt_constants::{
    FILE_OPEN_DISPOSITION, FILE_READ_ATTRIBUTES_MASK, FILE_TYPE_DISK_ID, NT_HARDDISK_VOLUME_PREFIX,
    OBJ_DONT_REPARSE_FLAG, OBJECT_TYPE_INFO_CLASS,
};
use crate::os_env::to_wide_nul;
use maint_core::{
    HANDLE_SCAN_START_GATE, HandleScanCursor, HandleScanEvent, HandleScanHit, HandleScanRequest,
    MAX_HANDLE_SCAN_LINE_BYTES,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
};

/// Probe the live Windows `File` object type index dynamically by opening `NUL` with zero access.
pub fn probe_file_type_index() -> Result<u16, String> {
    let nul_w = to_wide_nul(Path::new(r"\\.\NUL"));
    // SAFETY: NUL-terminated UTF-16 device path; zero desired access avoids device side effects.
    let h_nul = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h_nul.is_null() || h_nul == INVALID_HANDLE_VALUE {
        return Err("failed to open NUL for file type probe".to_owned());
    }
    let _nul_guard = HandleGuard(h_nul);
    let target = h_nul as usize;
    let buf = query_self_process_handles()?;
    let hdr_sz = core::mem::size_of::<usize>() * 2;
    if buf.len() < hdr_sz {
        return Err("process handle table truncated".to_owned());
    }
    let count = usize::from_ne_bytes(buf[0..8].try_into().map_err(|_| "bad header")?);
    let ent_sz = core::mem::size_of::<RawProcessHandleEntry>();
    let avail = (buf.len() - hdr_sz) / ent_sz;
    let base = buf.as_ptr().wrapping_add(hdr_sz);
    for i in 0..count.min(avail) {
        // SAFETY: `i < count.min(avail)`, so unaligned read stays within `buf`.
        let entry = unsafe {
            base.wrapping_add(i * ent_sz)
                .cast::<RawProcessHandleEntry>()
                .read_unaligned()
        };
        if entry.handle_value == target {
            return u16::try_from(entry.object_type_index)
                .map_err(|_| "file object_type_index overflow".to_owned());
        }
    }
    Err("NUL handle not found in ProcessHandleInformation".to_owned())
}

fn is_harddisk_volume_drive(drive_colon: &str) -> bool {
    let dev_w = to_wide_nul(Path::new(drive_colon));
    let mut out = [0u16; 260];
    // SAFETY: `dev_w` is NUL-terminated e.g. `C:`; `out` holds 260 UTF-16 units.
    let n = unsafe { QueryDosDeviceW(dev_w.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if n == 0 {
        return false;
    }
    let cap = (n as usize).min(out.len());
    let end = out[..cap].iter().position(|&c| c == 0).unwrap_or(cap);
    let s = String::from_utf16_lossy(&out[..end]);
    s.strip_prefix(NT_HARDDISK_VOLUME_PREFIX)
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn read_file_id(handle: HANDLE) -> Option<RawFileIdInfo> {
    let mut id = RawFileIdInfo::default();
    // SAFETY: `handle` is an open file handle; `id` is 24B stack storage for `FileIdInfo (18)`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut id).cast(),
            core::mem::size_of::<RawFileIdInfo>() as u32,
        ) != 0
    };
    ok.then_some(id)
}

fn resolve_target_file_id(path_str: &str) -> Option<RawFileIdInfo> {
    let bytes = path_str.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    if path_str.split(['\\', '/']).any(|seg| seg == "..") {
        return None;
    }
    if !is_harddisk_volume_drive(&path_str[..2]) {
        return None;
    }
    let nt_path = format!("{NT_DEVICE_PREFIX}{path_str}");
    let mut nt_w: Vec<u16> = nt_path.encode_utf16().collect();
    let byte_len = u16::try_from(nt_w.len().checked_mul(2)?).ok()?;
    let us = RawUnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: nt_w.as_mut_ptr(),
    };
    let oa = RawObjectAttributes {
        length: core::mem::size_of::<RawObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: &us,
        attributes: OBJ_CASE_INSENSITIVE_U32 | OBJ_DONT_REPARSE_FLAG,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut io_status = RawIoStatusBlock {
        status_or_ptr: 0,
        information: 0,
    };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: `oa`, `us`, `nt_w`, and `io_status` are valid initialized stack storage for `NtCreateFile`.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            FILE_READ_ATTRIBUTES_MASK,
            &oa,
            &mut io_status,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_DISPOSITION,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    if st < 0 || h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let _g = HandleGuard(h);
    read_file_id(h)
}

fn is_file_object_type(handle: HANDLE) -> bool {
    let mut buf = [0u8; 512];
    let mut ret_len = 0u32;
    // SAFETY: `handle` is a duplicated local handle; `buf` is 512B stack storage.
    let st = unsafe {
        NtQueryObject(
            handle,
            OBJECT_TYPE_INFO_CLASS,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if st < 0 || (ret_len as usize) < core::mem::size_of::<RawUnicodeString>() {
        return false;
    }
    // SAFETY: `buf` holds at least `size_of::<RawUnicodeString>()` bytes from `NtQueryObject`.
    let us = unsafe { buf.as_ptr().cast::<RawUnicodeString>().read_unaligned() };
    if us.buffer.is_null() || !us.length.is_multiple_of(2) {
        return false;
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len();
    let str_start = us.buffer as usize;
    let Some(str_end) = str_start.checked_add(us.length as usize) else {
        return false;
    };
    if str_start < buf_start || str_end > buf_end {
        return false;
    }
    let chars = (us.length / 2) as usize;
    let mut units = Vec::with_capacity(chars);
    for i in 0..chars {
        let off = (str_start - buf_start) + i * 2;
        units.push(u16::from_le_bytes([buf[off], buf[off + 1]]));
    }
    crate::simd_utf16::utf16_eq_ignore_ascii_case(&units, b"file")
}

fn collect_candidates(file_type_idx: u16, cursor: HandleScanCursor) -> Vec<(u32, u64)> {
    let hdr_sz = core::mem::size_of::<usize>() * 2;
    let mut out = Vec::new();
    if let Ok(buf) = query_system_handles_ex()
        && buf.len() >= hdr_sz
        && let Ok(cnt_bytes) = buf[0..8].try_into()
    {
        let count = usize::from_ne_bytes(cnt_bytes);
        let ent_sz = core::mem::size_of::<RawSystemHandleEntryEx>();
        let avail = (buf.len() - hdr_sz) / ent_sz;
        let base = buf.as_ptr().wrapping_add(hdr_sz);
        for i in 0..count.min(avail) {
            // SAFETY: `i < count.min(avail)` bounds unaligned read inside `buf`.
            let e = unsafe {
                base.wrapping_add(i * ent_sz)
                    .cast::<RawSystemHandleEntryEx>()
                    .read_unaligned()
            };
            if e.object_type_index != file_type_idx {
                continue;
            }
            if let Ok(pid) = u32::try_from(e.unique_process_id) {
                let handle = e.handle_value as u64;
                if cursor.is_after(pid, handle) {
                    out.push((pid, handle));
                }
            }
        }
    } else if let Ok(buf) = query_self_process_handles()
        && buf.len() >= hdr_sz
        && let Ok(cnt_bytes) = buf[0..8].try_into()
    {
        // SAFETY: queries current process identifier (no handle dereference).
        let self_pid = unsafe { GetCurrentProcessId() };
        let count = usize::from_ne_bytes(cnt_bytes);
        let ent_sz = core::mem::size_of::<RawProcessHandleEntry>();
        let avail = (buf.len() - hdr_sz) / ent_sz;
        let base = buf.as_ptr().wrapping_add(hdr_sz);
        for i in 0..count.min(avail) {
            // SAFETY: `i < count.min(avail)` bounds unaligned read inside `buf`.
            let e = unsafe {
                base.wrapping_add(i * ent_sz)
                    .cast::<RawProcessHandleEntry>()
                    .read_unaligned()
            };
            let handle = e.handle_value as u64;
            if e.object_type_index == u32::from(file_type_idx) && cursor.is_after(self_pid, handle)
            {
                out.push((self_pid, handle));
            }
        }
    }
    out.sort_unstable();
    out
}

/// Core handle scanner routine shared by the worker entrypoint and live integration tests.
pub fn scan_handles_with_callback(
    req: &HandleScanRequest,
    mut on_event: impl FnMut(HandleScanEvent),
) -> Result<(Vec<HandleScanHit>, bool), String> {
    req.validate().map_err(str::to_owned)?;
    let file_type_idx = probe_file_type_index()?;
    let targets: Vec<(usize, RawFileIdInfo)> = req
        .paths
        .iter()
        .enumerate()
        .filter_map(|(idx, p)| resolve_target_file_id(p).map(|id| (idx, id)))
        .collect();
    if targets.is_empty() {
        on_event(HandleScanEvent::Done { truncated: false });
        return Ok((Vec::new(), false));
    }

    let candidates = collect_candidates(file_type_idx, req.cursor());
    // SAFETY: current process PID and pseudo-handle are valid for the lifetime of this process.
    let (self_pid, self_proc) = unsafe { (GetCurrentProcessId(), GetCurrentProcess()) };
    let mut cached_pid = 0u32;
    let mut cached_proc: Option<HandleGuard> = None;
    let mut hits = Vec::new();
    let mut truncated = false;

    for (pid, handle) in candidates {
        if hits.len() >= req.max_entries {
            truncated = true;
            break;
        }
        on_event(HandleScanEvent::Progress { pid, handle });
        let src_proc = if pid == self_pid {
            self_proc
        } else {
            if cached_pid != pid {
                cached_pid = pid;
                // SAFETY: request only `PROCESS_DUP_HANDLE` for duplicating candidate handles.
                let h = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
                cached_proc = (!h.is_null()).then_some(HandleGuard(h));
            }
            let Some(ref g) = cached_proc else {
                continue;
            };
            g.0
        };
        let mut dup: HANDLE = std::ptr::null_mut();
        // SAFETY: `src_proc` and `self_proc` are valid; `dup` receives local duplicated handle.
        let ok = unsafe {
            DuplicateHandle(
                src_proc,
                handle as HANDLE,
                self_proc,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ) != 0
        };
        if !ok || dup.is_null() {
            continue;
        }
        let _dup_guard = HandleGuard(dup);
        if !is_file_object_type(dup) {
            continue;
        }
        // SAFETY: `dup` is a verified `File` handle; skip pipes/char devices before reading metadata.
        if unsafe { GetFileType(dup) } != FILE_TYPE_DISK_ID {
            continue;
        }
        let Some(id) = read_file_id(dup) else {
            continue;
        };
        if let Some(&(path_index, _)) = targets.iter().find(|&&(_, t)| t == id) {
            hits.push(HandleScanHit {
                pid,
                handle,
                path_index,
            });
            on_event(HandleScanEvent::Hit {
                pid,
                handle,
                path_index,
            });
        }
    }
    on_event(HandleScanEvent::Done { truncated });
    Ok((hits, truncated))
}

/// Entrypoint for `maint.exe --internal-handle-scan` (1B stdin start gate + JSONL stdio).
pub fn run_worker_stdio() -> i32 {
    let mut stdin = std::io::stdin().lock();
    let mut gate = [0u8; 1];
    if stdin.read_exact(&mut gate).is_err() || gate[0] != HANDLE_SCAN_START_GATE {
        return 2;
    }
    let mut reader = BufReader::new(stdin.take(MAX_HANDLE_SCAN_LINE_BYTES as u64 + 1));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.len() > MAX_HANDLE_SCAN_LINE_BYTES {
        return 3;
    }
    let Ok(req) = maint_core::from_json_bytes::<HandleScanRequest>(line.trim().as_bytes()) else {
        return 4;
    };
    let mut stdout = std::io::stdout().lock();
    let res = scan_handles_with_callback(&req, |ev| {
        if let Ok(json) = serde_json::to_string(&ev) {
            let _ = writeln!(stdout, "{json}");
            let _ = stdout.flush();
        }
    });
    if res.is_ok() { 0 } else { 5 }
}
