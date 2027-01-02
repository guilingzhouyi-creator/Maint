//! Handle-relative bulk staging cleanup for Windows (`FsVolumePort::sweep_staging`).
//!
//! Opens every directory component without following reparse points, enumerates the pinned
//! directory handle via `NtQueryDirectoryFileEx` (`Extd` -> `Full` -> `FindFirstFileExW`),
//! and deletes matching regular files relative to that exact directory handle via
//! `NtOpenFile` + `FileAttributeTagInformation` + `FileDispositionInfoEx`.

use super::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FIND_FIRST_EX_LARGE_FETCH, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, MAX_PATH, OPEN_EXISTING, OwnedWinHandle, SYNCHRONIZE, WIN32_FIND_DATAW,
    append_search_wildcard_from_wide, ft_to_u64, is_link_or_cloud_dehydrated, scan_dir_handle_nt,
    to_extended_wide,
};
use crate::constants::{
    FILE_DISPOSITION_UNSUPPORTED_ERRS, NT_STATUS_SUCCESS, OBJ_CASE_INSENSITIVE_U32,
};
use maint_core::sync::{StageAge, StageSweep};
use std::path::{Component, Path, Prefix};
use std::time::{Duration, UNIX_EPOCH};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_NON_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FileAttributeTagInfo, FileBasicInfo,
    FileDispositionInfo, FileDispositionInfoEx, GetFileInformationByHandleEx,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const STAGING_BUF_U64: usize = 8_192; // 64 KiB aligned scratch buffer

fn filetime_to_system_time(ft: u64) -> Option<std::time::SystemTime> {
    let ticks = ft.checked_sub(FILETIME_UNIX_EPOCH_TICKS)?;
    let secs = ticks / 10_000_000;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

fn select_u16_stage_age(policy: &StageSweep, name_u16: &[u16]) -> Option<StageAge> {
    let tail = name_u16.last_chunk::<9>()?;
    let mut ascii = [0u8; 9];
    for (dst, &w) in ascii.iter_mut().zip(tail.iter()) {
        if w > 0x7F {
            return None;
        }
        *dst = w as u8;
    }
    policy.select(&ascii)
}

fn open_root_no_follow(prefix_root: &str) -> Option<OwnedWinHandle> {
    let mut wide: Vec<u16> = prefix_root.encode_utf16().collect();
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated UTF-16 local disk root (`\\?\X:\`).
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    OwnedWinHandle::from_raw(h)
}

fn open_child_relative_nt(
    parent: HANDLE,
    name_u16: &[u16],
    desired_access: u32,
    open_opts: u32,
) -> Option<OwnedWinHandle> {
    if name_u16.is_empty() {
        return None;
    }
    let byte_len = u16::try_from(name_u16.len().checked_mul(2)?).ok()?;
    let mut uname = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: name_u16.as_ptr().cast_mut(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent,
        ObjectName: &raw mut uname,
        Attributes: OBJ_CASE_INSENSITIVE_U32,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `parent` is a live directory handle, `uname` points to `name_u16` of `byte_len` bytes.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            desired_access,
            &oa,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            open_opts,
        )
    };
    if status == NT_STATUS_SUCCESS {
        OwnedWinHandle::from_raw(handle)
    } else {
        None
    }
}

fn open_pinned_directory(dir: &Path) -> Option<OwnedWinHandle> {
    if dir.as_os_str().is_empty() || !dir.is_absolute() {
        return None;
    }
    let mut disk_root = None;
    let mut segs: Vec<Vec<u16>> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(pfx) => match pfx.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    let letter = char::from(drive);
                    disk_root = Some(format!(r"\\?\{letter}:\"));
                }
                _ => return None,
            },
            Component::RootDir => {}
            Component::Normal(s) => {
                use std::os::windows::ffi::OsStrExt;
                let w: Vec<u16> = s.encode_wide().collect();
                if w.is_empty()
                    || w.iter()
                        .any(|&c| c == 0 || c == b'\\' as u16 || c == b'/' as u16)
                {
                    return None;
                }
                segs.push(w);
            }
            Component::CurDir | Component::ParentDir => return None,
        }
    }
    let mut cur = open_root_no_follow(disk_root.as_deref()?)?;
    for seg in &segs {
        let dir_opts = windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_OPEN_FOR_BACKUP_INTENT
            | FILE_OPEN_REPARSE_POINT;
        cur = open_child_relative_nt(
            cur.as_raw(),
            seg,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            dir_opts,
        )?;
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `cur` is a live directory handle; `tag_info` is initialized stack storage.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                cur.as_raw(),
                FileAttributeTagInfo,
                (&raw mut tag_info).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0
            || (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || is_link_or_cloud_dehydrated(tag_info.FileAttributes, tag_info.ReparseTag)
        {
            return None;
        }
    }
    Some(cur)
}

fn delete_regular_child_relative(dir_handle: HANDLE, name_u16: &[u16]) -> bool {
    let file_opts = FILE_NON_DIRECTORY_FILE
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_OPEN_REPARSE_POINT;
    let Some(fh) = open_child_relative_nt(
        dir_handle,
        name_u16,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        file_opts,
    ) else {
        return false;
    };
    let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `fh` is a live non-directory handle opened without following reparse points.
    let ok_tag = unsafe {
        GetFileInformationByHandleEx(
            fh.as_raw(),
            FileAttributeTagInfo,
            (&raw mut tag_info).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok_tag == 0
        || (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || is_link_or_cloud_dehydrated(tag_info.FileAttributes, tag_info.ReparseTag)
    {
        return false;
    }

    let mut ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `fh` holds `DELETE` access; `ex` is `#[repr(C)]` `FILE_DISPOSITION_INFO_EX`.
    let ok = unsafe {
        SetFileInformationByHandle(
            fh.as_raw(),
            FileDispositionInfoEx,
            (&raw mut ex).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return true;
    }
    // SAFETY: capture Win32 error immediately after `SetFileInformationByHandle`.
    let err = unsafe { GetLastError() };
    if !FILE_DISPOSITION_UNSUPPORTED_ERRS.contains(&err) {
        return false;
    }

    // Legacy fallback on the exact same handle (requires `FILE_WRITE_ATTRIBUTES` if readonly).
    let target_fh = if (tag_info.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0 {
        const FILE_WRITE_ATTRIBUTES_U32: u32 = 0x0100;
        let Some(rw_fh) = open_child_relative_nt(
            dir_handle,
            name_u16,
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES_U32 | SYNCHRONIZE,
            file_opts,
        ) else {
            return false;
        };
        let mut basic = FILE_BASIC_INFO {
            FileAttributes: tag_info.FileAttributes & !FILE_ATTRIBUTE_READONLY,
            ..Default::default()
        };
        // SAFETY: `rw_fh` holds `FILE_WRITE_ATTRIBUTES`; clears only `FILE_ATTRIBUTE_READONLY`.
        let cleared = unsafe {
            SetFileInformationByHandle(
                rw_fh.as_raw(),
                FileBasicInfo,
                (&raw mut basic).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if cleared == 0 {
            return false;
        }
        rw_fh
    } else {
        fh
    };
    let mut disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `target_fh` holds `DELETE`; `disp` marks the handle for deletion on close.
    unsafe {
        SetFileInformationByHandle(
            target_fh.as_raw(),
            FileDispositionInfo,
            (&raw mut disp).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        ) != 0
    }
}

fn sweep_findfirst_fallback(dir: &Path, dir_handle: HANDLE, policy: &StageSweep) -> usize {
    let mut pat = Vec::new();
    let dir_wide = to_extended_wide(dir);
    append_search_wildcard_from_wide(&dir_wide, &mut pat);
    let mut fd = WIN32_FIND_DATAW::default();
    // SAFETY: `pat` is NUL-terminated UTF-16 wildcard; `fd` is initialized stack storage.
    let raw = unsafe {
        FindFirstFileExW(
            pat.as_ptr(),
            FindExInfoBasic,
            (&mut fd as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    let Some(search) = crate::handles::OwnedFindHandle::from_raw(raw) else {
        return 0;
    };
    let mut removed = 0usize;
    loop {
        let len = fd
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(MAX_PATH as usize);
        let name = &fd.cFileName[..len];
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
            && !is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0)
            && let Some(age) = select_u16_stage_age(policy, name)
            && age.permits(filetime_to_system_time(ft_to_u64(fd.ftLastWriteTime)))
            && delete_regular_child_relative(dir_handle, name)
        {
            removed += 1;
        }
        // SAFETY: continues enumeration on valid `search` handle.
        if unsafe { FindNextFileW(search.as_raw(), &mut fd) } == 0 {
            break;
        }
    }
    removed
}

/// Sweep stale `*.old-sync` and `*.tmp-sync` regular files inside `dir` using a pinned
/// directory handle, single-pass bulk enumeration, and handle-relative unlinking.
/// Always returns `Some(count)` semantics via `Win32FsVolumePort` (never falls back to path sweeping).
#[must_use]
pub fn sweep_staging_win32(dir: &Path, policy: &StageSweep) -> usize {
    let Some(dir_handle) = open_pinned_directory(dir) else {
        return 0;
    };
    let mut buf = Vec::<u64>::new();
    if buf.try_reserve_exact(STAGING_BUF_U64).is_err() {
        return 0;
    }
    buf.resize(STAGING_BUF_U64, 0);

    let mut removed = 0usize;
    let ok_nt = scan_dir_handle_nt(dir_handle.as_raw(), &mut buf, |meta| {
        if (meta.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return;
        }
        let Some(age) = select_u16_stage_age(policy, meta.name_u16) else {
            return;
        };
        if !age.permits(filetime_to_system_time(meta.write_ft)) {
            return;
        }
        if delete_regular_child_relative(dir_handle.as_raw(), meta.name_u16) {
            removed += 1;
        }
    });
    if !ok_nt {
        removed += sweep_findfirst_fallback(dir, dir_handle.as_raw(), policy);
    }
    removed
}
