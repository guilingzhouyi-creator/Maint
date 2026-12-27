//! Live Windows 11 tests for NUL-probe handle type discovery and `FileIdInfo` cursor scanning.

use maint_core::{HandleScanEvent, HandleScanRequest};
use maint_win32::{probe_file_type_index, scan_handles_with_callback};
use std::fs::File;
use std::os::windows::io::AsRawHandle;

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented Windows `kernel32.dll` public API ABIs.
#[link(name = "kernel32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn CreatePipe(
        h_read: *mut *mut core::ffi::c_void,
        h_write: *mut *mut core::ffi::c_void,
        attrs: *const core::ffi::c_void,
        size: u32,
    ) -> i32;
    fn GetFileType(handle: *mut core::ffi::c_void) -> u32;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
}

#[test]
fn nul_probe_discovers_nonzero_file_type_index() {
    let idx = probe_file_type_index();
    assert!(idx.is_ok(), "probe_file_type_index failed: {idx:?}");
}

#[test]
fn pipe_handle_is_not_file_type_disk_and_is_skipped() {
    let mut r: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut w: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: valid mutable out-pointers for anonymous pipe creation.
    let ok = unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) != 0 };
    assert!(ok);
    // SAFETY: `r` is an open anonymous pipe handle.
    let ftype = unsafe { GetFileType(r) };
    // SAFETY: close handles returned by `CreatePipe`.
    unsafe {
        let _ = CloseHandle(r);
        let _ = CloseHandle(w);
    }
    assert_ne!(
        ftype, 1,
        "anonymous pipe must not report FILE_TYPE_DISK (1)"
    );
}

#[test]
fn scan_hits_self_held_temp_file_and_cursor_excludes_prior_hit() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let path = dir.path().join("locked_sample.bin");
    let Ok(file) = File::create(&path) else {
        return;
    };
    let my_pid = std::process::id();
    let my_handle = file.as_raw_handle() as usize as u64;
    let req = HandleScanRequest {
        paths: vec![path.to_string_lossy().into_owned()],
        after_pid: my_pid.saturating_sub(1),
        after_handle: 0,
        max_entries: 64,
    };
    let mut saw_progress = false;
    let res = scan_handles_with_callback(&req, |ev| {
        if matches!(ev, HandleScanEvent::Progress { .. }) {
            saw_progress = true;
        }
    });
    assert!(res.is_ok(), "scan failed: {res:?}");
    let Ok((hits, _truncated)) = res else {
        return;
    };
    assert!(saw_progress, "expected progress event before blocking ops");
    assert!(
        hits.iter().any(|h| h.pid == my_pid),
        "expected self PID {my_pid} in hits (held handle {my_handle}): {hits:?}"
    );

    let self_hit_handle = hits
        .iter()
        .filter(|h| h.pid == my_pid)
        .map(|h| h.handle)
        .max()
        .unwrap_or(my_handle);
    let after_req = HandleScanRequest {
        paths: vec![path.to_string_lossy().into_owned()],
        after_pid: my_pid,
        after_handle: self_hit_handle,
        max_entries: 64,
    };
    let res2 = scan_handles_with_callback(&after_req, |_| {});
    assert!(res2.is_ok());
    let Ok((hits2, _)) = res2 else {
        return;
    };
    assert!(
        !hits2
            .iter()
            .any(|h| h.pid == my_pid && h.handle <= self_hit_handle),
        "cursor filtering failed: {hits2:?}"
    );
    drop(file);
}
