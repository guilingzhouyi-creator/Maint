use crate::constants::{
    is_link_or_cloud_dehydrated, ERROR_SHARING_VIOLATION_U32, EXT_PATH_WIDE_CAP,
    FILE_ATTR_CLOUD_PLACEHOLDER_MASK, FILE_ATTR_REPARSE_POINT_U32, FILE_ATTR_SPARSE_U32,
    IO_REPARSE_TAG_WOF_U32, KERNEL_DIR_INFO_SLAB_U64, MAX_HARDLINK_TRACK_IDS, NT_EXTENDED_PREFIX,
    NT_EXTENDED_UNC_PREFIX, NT_STATUS_BUFFER_OVERFLOW, NT_STATUS_NO_MORE_FILES, NT_STATUS_SUCCESS,
    WOF_PROBE_MIN_BYTES,
};
use crate::os_env::{to_wide_nul, OwnedWinHandle};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use std::path::{Path, PathBuf};
use windows_sys::Wdk::Storage::FileSystem::{
    FileIdExtdDirectoryInformation, FileIdFullDirectoryInformation, NtQueryDirectoryFileEx,
    FILE_ID_EXTD_DIR_INFORMATION, FILE_ID_FULL_DIR_INFORMATION,
};
use windows_sys::Wdk::System::SystemServices::SL_RESTART_SCAN;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_MORE_DATA, FILETIME, GENERIC_READ, INVALID_HANDLE_VALUE,
    MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetDriveTypeW,
    GetLogicalDriveStringsW, GetVolumeInformationW, GetVolumePathNameW, MoveFileExW, ReadFile,
    SetFileAttributesW, SetFilePointerEx, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FIND_FIRST_EX_LARGE_FETCH, MOVEFILE_DELAY_UNTIL_REBOOT, OPEN_EXISTING, SYNCHRONIZE,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Ioctl::{
    FILE_ALLOCATED_RANGE_BUFFER, FILE_LEVEL_TRIM_OUTPUT, FILE_LEVEL_TRIM_RANGE,
    FILE_ZERO_DATA_INFORMATION, FSCTL_FILE_LEVEL_TRIM, FSCTL_GET_EXTERNAL_BACKING,
    FSCTL_GET_REPARSE_POINT, FSCTL_GET_RETRIEVAL_POINTERS, FSCTL_QUERY_ALLOCATED_RANGES,
    FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA, IOCTL_STORAGE_QUERY_PROPERTY,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::UI::Shell::{SHEmptyRecycleBinW, SHQueryRecycleBinW, SHQUERYRBINFO};

const DRIVE_FIXED_U32: u32 = 3;
const WOF_COMPRESSION_LZX: u32 = 1;

fn stat_root_file(
    root: &Path,
    meta: &std::fs::Metadata,
    compute_physical: bool,
    probe_wof_physical: bool,
    is_refs: bool,
) -> (DirStats, Option<WalkFileMeta>) {
    use std::os::windows::fs::MetadataExt;
    let mut stats = DirStats::default();
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
        stats.file_count = 1;
        return (stats, None);
    }
    let len = meta.len();
    stats.logical_bytes = len;
    stats.physical_bytes = if compute_physical {
        let need_wof = (attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTR_SPARSE_U32)) != 0
            || (probe_wof_physical && !is_refs && len >= WOF_PROBE_MIN_BYTES);
        if need_wof {
            get_physical_file_size(root).unwrap_or(len)
        } else {
            len
        }
    } else {
        len
    };
    stats.file_count = 1;
    let wf = WalkFileMeta {
        path: root.to_path_buf(),
        len,
        write_ft: meta.last_write_time(),
        file_id: 0,
        attributes: attrs,
    };
    (stats, Some(wf))
}

#[inline]
fn to_win32_search_pattern(dir: &Path) -> Vec<u16> {
    let mut wide = Vec::with_capacity(EXT_PATH_WIDE_CAP);
    to_win32_search_pattern_into(dir, &mut wide);
    wide
}

/// Write NUL-terminated Win32 `FindFirstFileExW` wildcard (`\\?\<dir>\*`) into caller scratch buffer.
#[inline]
pub fn to_win32_search_pattern_into(dir: &Path, out: &mut Vec<u16>) {
    to_extended_wide_into(dir, out);
    // Remove NUL terminator, trim trailing backslashes (preserve `X:\` or `\\?\X:\`), append `\*` + NUL.
    if out.last() == Some(&0) {
        out.pop();
    }
    let min_keep = if out.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]) {
        7 // `\\?\X:\`
    } else if out.len() >= 3 && out[1] == b':' as u16 {
        3 // `X:\`
    } else {
        1
    };
    while out.len() > min_keep && out.last() == Some(&(b'\\' as u16)) {
        out.pop();
    }
    if out.last() != Some(&(b'\\' as u16)) {
        out.push(b'\\' as u16);
    }
    out.push(b'*' as u16);
    out.push(0);
}

#[inline]
fn build_child_extended_wide_vec(dir_wide: &[u16], child_u16: &[u16]) -> Vec<u16> {
    let prefix_len = if dir_wide.last() == Some(&0) {
        dir_wide.len().saturating_sub(1)
    } else {
        dir_wide.len()
    };
    let need_slash = prefix_len > 0 && !dir_wide[..prefix_len].ends_with(&[b'\\' as u16]);
    let mut out = Vec::with_capacity(prefix_len + usize::from(need_slash) + child_u16.len() + 1);
    out.extend_from_slice(&dir_wide[..prefix_len]);
    if need_slash {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(child_u16);
    out.push(0);
    out
}

#[inline]
fn append_child_extended_wide(dir_wide: &[u16], child_u16: &[u16], out: &mut Vec<u16>) {
    let prefix_len = if dir_wide.last() == Some(&0) {
        dir_wide.len().saturating_sub(1)
    } else {
        dir_wide.len()
    };
    out.clear();
    out.extend_from_slice(&dir_wide[..prefix_len]);
    if !out.ends_with(&[b'\\' as u16]) {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(child_u16);
    out.push(0);
}

#[inline]
pub fn to_extended_wide_into(p: &Path, out: &mut Vec<u16>) {
    out.clear();
    let s = p.to_string_lossy();
    let normalized;
    let s_ref: &str = if s.contains('/') {
        normalized = s.replace('/', "\\");
        &normalized
    } else {
        &s
    };
    if let Some(unc_tail) = s_ref.strip_prefix(r"\\") {
        if s_ref.starts_with(NT_EXTENDED_PREFIX) {
            out.extend(s_ref.encode_utf16());
        } else {
            out.extend(NT_EXTENDED_UNC_PREFIX.encode_utf16());
            out.extend(unc_tail.encode_utf16());
        }
    } else {
        let needs_prefix = !s_ref.starts_with(NT_EXTENDED_PREFIX)
            && s_ref.len() >= 2
            && s_ref.as_bytes()[1] == b':';
        if needs_prefix {
            out.extend(NT_EXTENDED_PREFIX.encode_utf16());
        }
        out.extend(s_ref.encode_utf16());
    }
    out.push(0);
}

#[inline]
pub fn to_extended_wide(p: &Path) -> Vec<u16> {
    let mut v = Vec::with_capacity(p.as_os_str().len() + 8);
    to_extended_wide_into(p, &mut v);
    v
}

#[inline]
fn ft_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DirStats {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub max_write_ft: u64,
    pub file_count: u64,
    pub hardlink_dedup_skipped: usize,
    pub hardlink_saved_bytes: u64,
}

/// Fine-grained options for kernel-level directory statistics & hardlink deduplication.
#[derive(Debug, Clone, Copy)]
pub struct KernelDirScanOpts {
    pub compute_physical: bool,
    pub probe_wof_physical: bool,
    pub dedup_hardlinks: bool,
    pub max_tracked_file_ids: usize,
}

impl Default for KernelDirScanOpts {
    fn default() -> Self {
        Self {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
        }
    }
}

/// Public summary of physical/logical size, compression status, and UNIX mtime for a single file.
#[derive(Debug, Clone, Copy, Default)]
pub struct PhysicalFileStat {
    pub logical: u64,
    pub physical: u64,
    pub is_compressed: bool,
    pub mtime_secs: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileIdFullDirHeader {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    ea_size: u32,
    _pad: u32,
    file_id: i64,
}

const FILE_ID_FULL_HEADER_BYTES: usize =
    std::mem::offset_of!(FILE_ID_FULL_DIR_INFORMATION, FileName);
const _: () = assert!(std::mem::size_of::<FileIdFullDirHeader>() == FILE_ID_FULL_HEADER_BYTES);

#[repr(C)]
#[derive(Clone, Copy)]
struct FileIdExtdDirHeader {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    ea_size: u32,
    reparse_point_tag: u32,
    file_id: [u8; 16],
}

const FILE_ID_EXTD_HEADER_BYTES: usize =
    std::mem::offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
const _: () = assert!(std::mem::size_of::<FileIdExtdDirHeader>() == FILE_ID_EXTD_HEADER_BYTES);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NtDirQueryMode {
    Extd,
    Full,
}

#[inline]
fn nt_query_dir_batch(
    handle: windows_sys::Win32::Foundation::HANDLE,
    raw_buf: &mut [u64],
    first_scan: bool,
    mode: NtDirQueryMode,
) -> (bool, usize, bool) {
    let buf_bytes_len = std::mem::size_of_val(raw_buf);
    let query_flags = if first_scan { SL_RESTART_SCAN } else { 0 };
    let info_class = match mode {
        NtDirQueryMode::Extd => FileIdExtdDirectoryInformation,
        NtDirQueryMode::Full => FileIdFullDirectoryInformation,
    };
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` opened with `FILE_LIST_DIRECTORY | SYNCHRONIZE` (synchronous);
    // `raw_buf` is 8-byte aligned writable buffer of `buf_bytes_len` bytes.
    let status = unsafe {
        NtQueryDirectoryFileEx(
            handle,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &mut iosb,
            raw_buf.as_mut_ptr().cast(),
            buf_bytes_len as u32,
            info_class,
            query_flags,
            std::ptr::null(),
        )
    };
    let ok = status == NT_STATUS_SUCCESS
        || (status == NT_STATUS_BUFFER_OVERFLOW && iosb.Information > 0);
    if !ok {
        let unsupported = status != NT_STATUS_NO_MORE_FILES && first_scan;
        return (false, 0, unsupported);
    }
    let valid_bytes = iosb.Information.min(buf_bytes_len);
    (valid_bytes > 0, valid_bytes, false)
}

#[inline]
fn nt_query_dir_full_batch(
    handle: windows_sys::Win32::Foundation::HANDLE,
    raw_buf: &mut [u64],
    first_scan: bool,
) -> (bool, usize, bool) {
    nt_query_dir_batch(handle, raw_buf, first_scan, NtDirQueryMode::Full)
}

/// Convert a Win32 `FILETIME` (100ns ticks since 1601-01-01) to `chrono::DateTime<Utc>`.
#[inline]
#[must_use]
pub fn filetime_to_datetime_utc(ft: u64) -> chrono::DateTime<chrono::Utc> {
    const TICKS_PER_SEC: i64 = 10_000_000;
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return chrono::DateTime::<chrono::Utc>::UNIX_EPOCH;
    }
    let total_ticks = i64::try_from(ft).unwrap_or(i64::MAX);
    let secs = total_ticks / TICKS_PER_SEC - EPOCH_DIFF_SECS;
    let nanos = ((total_ticks % TICKS_PER_SEC) * 100) as u32;
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH)
}

/// Canonical uppercase drive prefix (`"C:"`) for local paths without duplicating drive parsing across modules.
#[must_use]
pub fn normalized_drive_prefix_upper(path: &Path) -> Option<String> {
    if let Some(s) = path.as_os_str().to_str() {
        let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(s);
        let b = clean.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return Some(format!("{}:", (b[0] as char).to_ascii_uppercase()));
        }
    }
    let abs = std::path::absolute(path).ok()?;
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Canonical uppercase drive root (`"C:\\"`) for local paths.
#[must_use]
pub fn normalized_drive_root_upper(path: &Path) -> Option<String> {
    normalized_drive_prefix_upper(path).map(|mut p| {
        p.push('\\');
        p
    })
}

/// Query NTFS/ReFS `dwVolumeSerialNumber` for the volume hosting `path` (`0` if unavailable).
#[must_use]
pub fn query_volume_serial(path: &Path) -> u32 {
    let Some(drv_root) = normalized_drive_root_upper(path) else {
        return 0;
    };
    let wide = to_wide_nul(&drv_root);
    let mut serial = 0u32;
    // SAFETY: NUL-terminated UTF-16 drive root and initialized `serial`.
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        ) != 0
    };
    if ok {
        serial
    } else {
        0
    }
}

fn query_reparse_tag_win32(path: &Path) -> u32 {
    let wide = to_extended_wide(path);
    // SAFETY: NUL-terminated UTF-16 path; opens reparse point itself with zero data rights.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return 0;
    }
    let _guard = OwnedWinHandle(h);
    let mut raw = [0u64; 64]; // ReparseTag sits at bytes [0..4]
    let mut ret = 0u32;
    // SAFETY: `h` valid reparse point handle; output buffer 8-byte aligned.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            raw.as_mut_ptr().cast(),
            std::mem::size_of_val(&raw) as u32,
            &mut ret,
            std::ptr::null_mut(),
        ) != 0
    };
    if (ok || unsafe { GetLastError() } == ERROR_MORE_DATA) && ret >= 4 {
        (raw[0] & 0xFFFF_FFFF) as u32
    } else {
        0
    }
}

fn is_root_reparse_blocked(path: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    if meta.file_type().is_symlink() {
        return true;
    }
    let attrs = meta.file_attributes();
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return false;
    }
    let tag = query_reparse_tag_win32(path);
    is_link_or_cloud_dehydrated(attrs, tag)
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn resolve_kernel_entry_sizes(
    attrs: u32,
    reparse_tag: u32,
    logical_eof: u64,
    alloc_size: u64,
    compute_physical: bool,
    probe_wof: bool,
    is_refs: bool,
    dir_wide: &[u16],
    name_u16: &[u16],
    child_wide: &mut Vec<u16>,
) -> (u64, u64) {
    let local_alloc = alloc_size.min(logical_eof);
    if (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
        // Never hydrate offline cloud placeholders (OneDrive/iCloud/ProjFS); report only local allocated footprint.
        return (local_alloc, local_alloc);
    }
    if !compute_physical {
        return (logical_eof, logical_eof);
    }
    let phys = if (attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTR_SPARSE_U32)) != 0
        || (alloc_size > 0 && alloc_size < logical_eof)
    {
        local_alloc
    } else if probe_wof
        && !is_refs
        && ((alloc_size == 0 && logical_eof >= WOF_PROBE_MIN_BYTES)
            || reparse_tag == IO_REPARSE_TAG_WOF_U32)
    {
        append_child_extended_wide(dir_wide, name_u16, child_wide);
        get_physical_file_size_wide(child_wide).unwrap_or(logical_eof)
    } else {
        logical_eof
    };
    (logical_eof, phys)
}

/// Read logical/physical size, compression status, and UNIX epoch seconds for `path` without leaking Win32 traits.
#[must_use]
pub fn stat_file_physical(path: &Path) -> PhysicalFileStat {
    use crate::constants::FILE_ATTR_COMPRESSED_U32;
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return PhysicalFileStat::default();
    };
    let logical = meta.len();
    let attrs = meta.file_attributes();
    let is_cloud = (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0;
    let physical = if is_cloud {
        get_physical_file_size(path).map_or(0, |p| p.min(logical))
    } else if (attrs & (FILE_ATTR_COMPRESSED_U32 | FILE_ATTR_SPARSE_U32)) != 0 || logical >= 8192 {
        get_physical_file_size(path).unwrap_or(logical)
    } else {
        logical
    };
    let is_compressed = !is_cloud
        && (((attrs & FILE_ATTR_COMPRESSED_U32) != 0)
            || (logical >= 8192 && physical.saturating_add(4096) < logical));
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64());
    PhysicalFileStat {
        logical,
        physical,
        is_compressed,
        mtime_secs,
    }
}

/// Direct child metadata returned from a single Win32 `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)` pass.
#[derive(Debug, Clone)]
pub struct Win32TopLevelEntry {
    pub name: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub write_ft: u64,
}

/// Enumerate direct non-reparse children of `dir` without issuing per-file `stat` syscalls.
#[must_use]
pub fn list_top_level_entries_win32(dir: &Path) -> Vec<Win32TopLevelEntry> {
    let mut out = Vec::new();
    let pat = to_win32_search_pattern(dir);
    let mut fd = WIN32_FIND_DATAW::default();
    // SAFETY: `pat` is NUL-terminated UTF-16 and `fd` is a stack struct; handle is closed before return.
    let h = unsafe {
        FindFirstFileExW(
            pat.as_ptr(),
            FindExInfoBasic,
            (&mut fd as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return out;
    }
    loop {
        let name_len = fd
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(MAX_PATH as usize);
        let nm_slice = &fd.cFileName[..name_len];
        let is_dot = (name_len == 1 && nm_slice[0] == 0x2e)
            || (name_len == 2 && nm_slice[0] == 0x2e && nm_slice[1] == 0x2e);
        if !is_dot && !is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0) {
            let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let logical_bytes = if is_dir {
                0
            } else {
                ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64)
            };
            out.push(Win32TopLevelEntry {
                name: String::from_utf16_lossy(nm_slice),
                is_dir,
                logical_bytes,
                write_ft: ft_to_u64(fd.ftLastWriteTime),
            });
        }
        // SAFETY: continues enumeration on valid `FindFirstFileExW` handle.
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    // SAFETY: `h` valid non-null handle returned by `FindFirstFileExW`.
    unsafe {
        let _ = FindClose(h);
    }
    out
}

/// Fast iterative Win32 `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)` tree traversal.
/// Skips reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) to avoid symlink/junction loops,
/// and prunes `GetCompressedFileSizeW` syscalls on uncompressed small files / ReFS volumes.
#[must_use]
pub fn get_dir_stats_fast(root: &Path, compute_physical: bool) -> DirStats {
    let is_refs = compute_physical && is_refs_volume_path(root);
    get_dir_stats_fast_with_fs(root, compute_physical, is_refs)
}

/// Single-pass `NtQueryDirectoryFileEx` directory stats with standard hardlink deduplication (`250_000` FileIds).
#[must_use]
pub fn get_dir_stats_kernel_simple(root: &Path, compute_physical: bool) -> DirStats {
    get_dir_stats_kernel(
        root,
        KernelDirScanOpts {
            compute_physical,
            probe_wof_physical: compute_physical,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
        },
    )
}

/// Kernel directory scanner using `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` with a native UTF-16 traversal stack, optional hardlink `FileId` deduplication, and automatic fallback to `FindFirstFileExW`.
#[must_use]
pub fn get_dir_stats_kernel(root: &Path, opts: KernelDirScanOpts) -> DirStats {
    use maint_core::FastHashSet;

    let is_refs = (opts.compute_physical || opts.probe_wof_physical) && is_refs_volume_path(root);
    let mut stats = DirStats::default();

    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return stats;
    };
    if is_root_reparse_blocked(root, &meta) {
        return stats;
    }
    if meta.is_file() {
        let (file_stats, _) = stat_root_file(
            root,
            &meta,
            opts.compute_physical,
            opts.probe_wof_physical,
            is_refs,
        );
        return file_stats;
    }
    if !meta.is_dir() {
        return stats;
    }

    let mut seen_file_ids: FastHashSet<u64> = if opts.dedup_hardlinks {
        FastHashSet::with_capacity_and_hasher(256, Default::default())
    } else {
        FastHashSet::default()
    };
    const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64; // 64 KiB strictly 8-byte aligned for `FILE_ID_FULL_DIR_INFORMATION`
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    if raw_buf.len() < SCAN_U64S {
        raw_buf.resize(SCAN_U64S, 0);
    }
    let mut stack: Vec<Vec<u16>> = Vec::with_capacity(64);
    let mut root_wide = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(root, &mut root_wide);
    stack.push(root_wide.clone());
    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();

    while let Some(dir_wide) = stack.pop() {
        // SAFETY: `dir_wide` is NUL-terminated UTF-16 path; handle is closed cleanly below.
        let handle = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_SEQUENTIAL_SCAN
                    | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let trimmed_len = dir_wide
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dir_wide.len());
            let cur_path = PathBuf::from(String::from_utf16_lossy(&dir_wide[..trimmed_len]));
            let sub = get_dir_stats_fast_with_fs(&cur_path, opts.compute_physical, is_refs);
            stats.logical_bytes = stats.logical_bytes.saturating_add(sub.logical_bytes);
            stats.physical_bytes = stats.physical_bytes.saturating_add(sub.physical_bytes);
            stats.max_write_ft = stats.max_write_ft.max(sub.max_write_ft);
            stats.file_count = stats.file_count.saturating_add(sub.file_count);
            continue;
        }

        let mut first_scan = true;
        let mut failed_unsupported = false;

        loop {
            let (has_entries, filled_len, unsupported) =
                nt_query_dir_full_batch(handle, &mut raw_buf[..SCAN_U64S], first_scan);
            if unsupported {
                failed_unsupported = true;
            }
            if !has_entries {
                break;
            }
            first_scan = false;

            let byte_view =
                // SAFETY: `raw_buf` is initialized `[u64; 8192]` with `filled_len <= SCAN_U64S * 8`.
                unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), filled_len) };
            let mut offset = 0usize;
            loop {
                if offset + FILE_ID_FULL_HEADER_BYTES > filled_len {
                    break;
                }
                // SAFETY: `offset + FILE_ID_FULL_HEADER_BYTES <= filled_len`; `read_unaligned` avoids unaligned ref UB.
                let entry = unsafe {
                    std::ptr::read_unaligned(
                        byte_view.as_ptr().add(offset).cast::<FileIdFullDirHeader>(),
                    )
                };
                let name_bytes = entry.file_name_length as usize;
                let name_start = offset + FILE_ID_FULL_HEADER_BYTES;
                let u16_count = name_bytes / 2;
                if name_start + name_bytes <= filled_len && u16_count > 0 {
                    // SAFETY: bounded inside `byte_view` aligned on u16 (FileName offset is even).
                    let u16_slice = unsafe {
                        std::slice::from_raw_parts(
                            byte_view.as_ptr().add(name_start).cast::<u16>(),
                            u16_count,
                        )
                    };
                    let is_dot = (u16_count == 1 && u16_slice[0] == 0x2e)
                        || (u16_count == 2 && u16_slice[0] == 0x2e && u16_slice[1] == 0x2e);
                    let skip_entry = (entry.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                        && is_link_or_cloud_dehydrated(entry.file_attributes, entry.ea_size);
                    let skip_file_link = (entry.file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
                        && (entry.file_attributes & FILE_ATTR_REPARSE_POINT_U32) != 0
                        && is_link_or_cloud_dehydrated(entry.file_attributes, entry.ea_size)
                        && (entry.file_attributes & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) == 0;
                    if !is_dot && !skip_entry && !skip_file_link {
                        if (entry.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                            stack.push(build_child_extended_wide_vec(&dir_wide, u16_slice));
                        } else {
                            let sz = u64::try_from(entry.end_of_file).unwrap_or(0);
                            let alloc = u64::try_from(entry.allocation_size).unwrap_or(sz);
                            let write_ft = u64::try_from(entry.last_write_time).unwrap_or(0);
                            if write_ft > stats.max_write_ft {
                                stats.max_write_ft = write_ft;
                            }
                            let (eff_logical, eff_phys) = resolve_kernel_entry_sizes(
                                entry.file_attributes,
                                entry.ea_size,
                                sz,
                                alloc,
                                opts.compute_physical,
                                opts.probe_wof_physical,
                                is_refs,
                                &dir_wide,
                                u16_slice,
                                &mut child_wide,
                            );
                            let fid = entry.file_id as u64;
                            let is_dup_hardlink = opts.dedup_hardlinks
                                && fid != 0
                                && fid != u64::MAX
                                && seen_file_ids.len() < opts.max_tracked_file_ids
                                && !seen_file_ids.insert(fid);
                            stats.file_count = stats.file_count.saturating_add(1);
                            if is_dup_hardlink {
                                stats.hardlink_dedup_skipped += 1;
                                stats.hardlink_saved_bytes =
                                    stats.hardlink_saved_bytes.saturating_add(eff_logical);
                            } else {
                                stats.logical_bytes =
                                    stats.logical_bytes.saturating_add(eff_logical);
                                if opts.compute_physical {
                                    stats.physical_bytes =
                                        stats.physical_bytes.saturating_add(eff_phys);
                                }
                            }
                        }
                    }
                }
                if entry.next_entry_offset == 0 {
                    break;
                }
                let next = offset.saturating_add(entry.next_entry_offset as usize);
                if next <= offset || next >= filled_len {
                    break;
                }
                offset = next;
            }
        }
        // SAFETY: valid directory handle opened via CreateFileW.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if failed_unsupported {
            let trimmed_len = dir_wide
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dir_wide.len());
            let cur_path = PathBuf::from(String::from_utf16_lossy(&dir_wide[..trimmed_len]));
            let sub = get_dir_stats_fast_with_fs(&cur_path, opts.compute_physical, is_refs);
            stats.logical_bytes = stats.logical_bytes.saturating_add(sub.logical_bytes);
            stats.physical_bytes = stats.physical_bytes.saturating_add(sub.physical_bytes);
            stats.max_write_ft = stats.max_write_ft.max(sub.max_write_ft);
            stats.file_count = stats.file_count.saturating_add(sub.file_count);
        }
    }

    if !opts.compute_physical {
        stats.physical_bytes = stats.logical_bytes;
    }
    stats
}

static REFS_DRIVE_CACHE: [std::sync::atomic::AtomicU8; 26] =
    [const { std::sync::atomic::AtomicU8::new(0) }; 26];

/// Query whether the volume hosting `path` formats as Windows ReFS (Copy-on-Write Block Cloning capable),
/// resolving mounted folder Dev Drives (`GetVolumePathNameW`) cleanly as well as drive letters.
#[must_use]
pub fn is_refs_volume_path(path: &Path) -> bool {
    use std::sync::atomic::Ordering;
    if let Some(s) = path.as_os_str().to_str() {
        let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(s);
        let b = clean.as_bytes();
        let is_plain_root = (b.len() == 2 || (b.len() == 3 && matches!(b[2], b'\\' | b'/')))
            && b[0].is_ascii_alphabetic()
            && b[1] == b':';
        if is_plain_root {
            let drv_upper = b[0].to_ascii_uppercase();
            let idx = (drv_upper - b'A') as usize;
            match REFS_DRIVE_CACHE[idx].load(Ordering::Relaxed) {
                1 => return false,
                2 => return true,
                _ => {}
            }
            let root_w = [u16::from(drv_upper), u16::from(b':'), u16::from(b'\\'), 0];
            let is_refs = query_vol_fs_is_refs(&root_w);
            REFS_DRIVE_CACHE[idx].store(if is_refs { 2 } else { 1 }, Ordering::Relaxed);
            return is_refs;
        }
    }

    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut path_w = maint_core::global_u16_scratch_pool().acquire();
    to_wide_nul_into(&abs.to_string_lossy(), &mut path_w);
    let mut vol_buf = [0u16; MAX_PATH as usize + 16];
    // SAFETY: `path_w` is NUL-terminated UTF-16 path; `vol_buf` receives volume mount root (including `C:\Mount\`).
    let vol_ok = unsafe {
        GetVolumePathNameW(path_w.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) != 0
    };
    drop(path_w);
    let vol_end = if vol_ok {
        vol_buf.iter().position(|&c| c == 0).unwrap_or(0)
    } else {
        0
    };
    if vol_ok && vol_end >= 3 {
        let is_plain_drive = vol_end == 3
            && vol_buf[0] < 128
            && (vol_buf[0] as u8).is_ascii_alphabetic()
            && vol_buf[1] == b':' as u16
            && vol_buf[2] == b'\\' as u16;
        let slot = if is_plain_drive {
            let idx = ((vol_buf[0] as u8).to_ascii_uppercase() - b'A') as usize;
            match REFS_DRIVE_CACHE[idx].load(Ordering::Relaxed) {
                1 => return false,
                2 => return true,
                _ => {}
            }
            Some(idx)
        } else {
            None
        };
        let is_refs = query_vol_fs_is_refs(&vol_buf[..=vol_end]);
        if let Some(slot_idx) = slot {
            REFS_DRIVE_CACHE[slot_idx].store(if is_refs { 2 } else { 1 }, Ordering::Relaxed);
        }
        return is_refs;
    }

    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(NT_EXTENDED_PREFIX).unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return false;
    }
    let drv_upper = b[0].to_ascii_uppercase();
    let slot_idx = (drv_upper - b'A') as usize;
    match REFS_DRIVE_CACHE[slot_idx].load(Ordering::Relaxed) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    let root_w = [u16::from(drv_upper), u16::from(b':'), u16::from(b'\\'), 0];
    let is_refs = query_vol_fs_is_refs(&root_w);
    REFS_DRIVE_CACHE[slot_idx].store(if is_refs { 2 } else { 1 }, Ordering::Relaxed);
    is_refs
}

#[inline]
fn query_vol_fs_is_refs(mount_wide_nul: &[u16]) -> bool {
    let mut fs_buf = [0u16; 32];
    // SAFETY: `mount_wide_nul` is NUL-terminated UTF-16 volume root/mount path; `fs_buf` receives filesystem name.
    let ok = unsafe {
        GetVolumeInformationW(
            mount_wide_nul.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        return false;
    }
    let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    crate::simd_utf16::utf16_eq_ignore_ascii_case(&fs_buf[..len], b"refs")
}

#[inline]
fn to_wide_nul_into(s: &str, out: &mut Vec<u16>) {
    out.clear();
    out.extend(s.encode_utf16());
    out.push(0);
}

fn get_dir_stats_fast_with_fs(root: &Path, compute_physical: bool, is_refs: bool) -> DirStats {
    let mut stats = DirStats::default();
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        if is_root_reparse_blocked(root, &meta) {
            return stats;
        }
        if meta.is_file() {
            use std::os::windows::fs::MetadataExt;
            let attrs = meta.file_attributes();
            if (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
                stats.file_count = 1;
                return stats;
            }
            stats.logical_bytes = meta.len();
            stats.physical_bytes = if compute_physical {
                let need_phys = if is_refs {
                    (attrs & FILE_ATTR_SPARSE_U32) != 0
                } else {
                    (attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTR_SPARSE_U32)) != 0
                        || stats.logical_bytes >= WOF_PROBE_MIN_BYTES
                };
                if need_phys {
                    get_physical_file_size(root).unwrap_or(meta.len())
                } else {
                    meta.len()
                }
            } else {
                meta.len()
            };
            stats.file_count = 1;
            return stats;
        }
        if !meta.is_dir() {
            return stats;
        }
    } else {
        return stats;
    }

    let mut stack = vec![root.to_path_buf()];
    let mut pat_wide = maint_core::global_u16_scratch_pool().acquire();
    let mut fd = WIN32_FIND_DATAW::default();
    while let Some(cur) = stack.pop() {
        to_win32_search_pattern_into(&cur, &mut pat_wide);
        // SAFETY: `pat_wide` NUL-terminated UTF-16; `fd` stack struct. Handle closed on drop/loop exit.
        let h = unsafe {
            FindFirstFileExW(
                pat_wide.as_ptr(),
                FindExInfoBasic,
                (&mut fd as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            continue;
        }
        loop {
            let name_len = fd
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(MAX_PATH as usize);
            let nm_slice = &fd.cFileName[..name_len];
            // Skip `.` (0x2e) and `..` without String alloc when short.
            let is_dot = (name_len == 1 && nm_slice[0] == 0x2e)
                || (name_len == 2 && nm_slice[0] == 0x2e && nm_slice[1] == 0x2e);
            if !is_dot && !is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    let nm = String::from_utf16_lossy(nm_slice);
                    stack.push(cur.join(nm));
                } else {
                    let sz = ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64);
                    let ft = ft_to_u64(fd.ftLastWriteTime);
                    let is_cloud = (fd.dwFileAttributes & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0;
                    if ft > stats.max_write_ft {
                        stats.max_write_ft = ft;
                    }
                    stats.file_count += 1;
                    if !is_cloud {
                        stats.logical_bytes = stats.logical_bytes.saturating_add(sz);
                        if compute_physical {
                            let need_phys = if is_refs {
                                (fd.dwFileAttributes & FILE_ATTR_SPARSE_U32) != 0
                            } else {
                                (fd.dwFileAttributes
                                    & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTR_SPARSE_U32))
                                    != 0
                                    || sz >= WOF_PROBE_MIN_BYTES
                            };
                            let phys = if need_phys {
                                let nm = crate::simd_utf16::utf16_decode_orig_lossy(nm_slice);
                                let fpath = cur.join(nm);
                                get_physical_file_size(&fpath).unwrap_or(sz)
                            } else {
                                sz
                            };
                            stats.physical_bytes = stats.physical_bytes.saturating_add(phys);
                        }
                    }
                }
            }
            // SAFETY: continues enumeration on valid `FindFirstFileExW` handle.
            if unsafe { FindNextFileW(h, &mut fd) } == 0 {
                break;
            }
        }
        // SAFETY: `h` valid non-null handle returned by `FindFirstFileExW`.
        unsafe {
            let _ = FindClose(h);
        }
    }
    if !compute_physical {
        stats.physical_bytes = stats.logical_bytes;
    }
    stats
}

/// File metadata entry emitted by [`walk_files_worksteal`].
#[derive(Debug, Clone)]
pub struct WalkFileMeta {
    pub path: PathBuf,
    pub len: u64,
    pub write_ft: u64,
    pub file_id: u64,
    pub attributes: u32,
}

impl WalkFileMeta {
    /// True when Cloud Files / NTFS attributes mark this entry as an offline / non-resident placeholder.
    #[must_use]
    #[inline]
    pub const fn is_cloud_placeholder(&self) -> bool {
        (self.attributes & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0
    }
}

/// Directory filter predicate invoked during work-stealing traversal (`(dir_name, dir_path) -> descend`).
pub type DirFilterPredicate<'a> = &'a (dyn Fn(&str, &Path) -> bool + Sync);

/// Borrowed kernel directory entry emitted without intermediate heap allocations during traversal.
pub struct KernelEntryRef<'a> {
    pub parent_dir: &'a Path,
    pub parent_wide: &'a [u16],
    pub name_u16: &'a [u16],
    pub is_dir: bool,
    pub attributes: u32,
    pub reparse_tag: u32,
    pub logical_eof: u64,
    pub allocation_size: u64,
    pub physical_bytes: u64,
    pub last_write_ft: u64,
    pub file_id_128: u128,
    pub volume_serial: u32,
}

/// Zero-cost monomorphizable visitor sink for [`walk_kernel_tree_with`].
pub trait DirVisitSink: Sync {
    type Local: Default + Send;

    fn should_enter_dir(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) -> bool {
        true
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>);

    fn merge(&self, locals: Vec<Self::Local>);
}

#[derive(Default)]
struct ParsedNtEntry<'a> {
    name_u16: &'a [u16],
    attributes: u32,
    reparse_tag: u32,
    end_of_file: u64,
    allocation_size: u64,
    write_ft: u64,
    file_id_128: u128,
    next_offset: usize,
}

#[inline]
fn decode_nt_dir_entry(
    byte_view: &[u8],
    offset: usize,
    mode: NtDirQueryMode,
) -> Option<ParsedNtEntry<'_>> {
    let filled_len = byte_view.len();
    match mode {
        NtDirQueryMode::Extd => {
            if offset + FILE_ID_EXTD_HEADER_BYTES > filled_len {
                return None;
            }
            // SAFETY: bounds checked above; `read_unaligned` handles arbitrary record alignment cleanly.
            let entry = unsafe {
                std::ptr::read_unaligned(
                    byte_view.as_ptr().add(offset).cast::<FileIdExtdDirHeader>(),
                )
            };
            let name_bytes = entry.file_name_length as usize;
            let name_start = offset + FILE_ID_EXTD_HEADER_BYTES;
            let u16_count = name_bytes / 2;
            let name_u16 = if name_start + name_bytes <= filled_len && u16_count > 0 {
                // SAFETY: bounded inside `byte_view`, FileName offset is even (`88`).
                unsafe {
                    std::slice::from_raw_parts(
                        byte_view.as_ptr().add(name_start).cast::<u16>(),
                        u16_count,
                    )
                }
            } else {
                &[]
            };
            Some(ParsedNtEntry {
                name_u16,
                attributes: entry.file_attributes,
                reparse_tag: entry.reparse_point_tag,
                end_of_file: u64::try_from(entry.end_of_file).unwrap_or(0),
                allocation_size: u64::try_from(entry.allocation_size).unwrap_or(0),
                write_ft: u64::try_from(entry.last_write_time).unwrap_or(0),
                file_id_128: u128::from_le_bytes(entry.file_id),
                next_offset: entry.next_entry_offset as usize,
            })
        }
        NtDirQueryMode::Full => {
            if offset + FILE_ID_FULL_HEADER_BYTES > filled_len {
                return None;
            }
            // SAFETY: bounds checked above; `read_unaligned` handles arbitrary record alignment cleanly.
            let entry = unsafe {
                std::ptr::read_unaligned(
                    byte_view.as_ptr().add(offset).cast::<FileIdFullDirHeader>(),
                )
            };
            let name_bytes = entry.file_name_length as usize;
            let name_start = offset + FILE_ID_FULL_HEADER_BYTES;
            let u16_count = name_bytes / 2;
            let name_u16 = if name_start + name_bytes <= filled_len && u16_count > 0 {
                // SAFETY: bounded inside `byte_view`, FileName offset is even.
                unsafe {
                    std::slice::from_raw_parts(
                        byte_view.as_ptr().add(name_start).cast::<u16>(),
                        u16_count,
                    )
                }
            } else {
                &[]
            };
            let end_of_file = u64::try_from(entry.end_of_file).unwrap_or(0);
            Some(ParsedNtEntry {
                name_u16,
                attributes: entry.file_attributes,
                reparse_tag: entry.ea_size,
                end_of_file,
                allocation_size: u64::try_from(entry.allocation_size).unwrap_or(end_of_file),
                write_ft: u64::try_from(entry.last_write_time).unwrap_or(0),
                file_id_128: u128::from(entry.file_id as u64),
                next_offset: entry.next_entry_offset as usize,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fallback_findfirst_into_sink<S: DirVisitSink>(
    cur: &Path,
    dir_wide: &[u16],
    opts: KernelDirScanOpts,
    is_refs: bool,
    vol_serial: u32,
    sink: &S,
    local_state: &mut S::Local,
    local_q: &crossbeam_deque::Worker<PathBuf>,
    pend: &std::sync::atomic::AtomicUsize,
) {
    use std::sync::atomic::Ordering;
    let mut fd = WIN32_FIND_DATAW::default();
    let pat = to_win32_search_pattern(cur);
    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
    // SAFETY: `pat` NUL-terminated UTF-16; `fd` stack struct. Handle closed below.
    let h = unsafe {
        FindFirstFileExW(
            pat.as_ptr(),
            FindExInfoBasic,
            (&mut fd as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return;
    }
    loop {
        let name_len = fd
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(MAX_PATH as usize);
        let nm_slice = &fd.cFileName[..name_len];
        let is_dot = (name_len == 1 && nm_slice[0] == 0x2e)
            || (name_len == 2 && nm_slice[0] == 0x2e && nm_slice[1] == 0x2e);
        if !is_dot && !is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0) {
            let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let sz = if is_dir {
                0
            } else {
                ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64)
            };
            let (eff_logical, eff_phys) = if is_dir {
                (0, 0)
            } else {
                resolve_kernel_entry_sizes(
                    fd.dwFileAttributes,
                    fd.dwReserved0,
                    sz,
                    sz,
                    opts.compute_physical,
                    opts.probe_wof_physical,
                    is_refs,
                    dir_wide,
                    nm_slice,
                    &mut child_wide,
                )
            };
            let kentry = KernelEntryRef {
                parent_dir: cur,
                parent_wide: dir_wide,
                name_u16: nm_slice,
                is_dir,
                attributes: fd.dwFileAttributes,
                reparse_tag: fd.dwReserved0,
                logical_eof: eff_logical,
                allocation_size: sz,
                physical_bytes: eff_phys,
                last_write_ft: ft_to_u64(fd.ftLastWriteTime),
                file_id_128: 0,
                volume_serial: vol_serial,
            };
            if is_dir {
                if sink.should_enter_dir(local_state, &kentry) {
                    let nm = crate::simd_utf16::utf16_decode_orig_lossy(nm_slice);
                    pend.fetch_add(1, Ordering::AcqRel);
                    local_q.push(cur.join(nm));
                }
            } else {
                sink.on_file(local_state, &kentry);
            }
        }
        // SAFETY: continues enumeration on valid `FindFirstFileExW` handle.
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    // SAFETY: valid handle returned by `FindFirstFileExW`.
    unsafe {
        let _ = FindClose(h);
    }
}

/// Parallel work-stealing kernel directory traversal backed by `NtQueryDirectoryFileEx`
/// (`FileIdExtdDirectoryInformation` 128-bit IDs -> `FileIdFullDirectoryInformation` -> `FindFirstFileExW`)
/// and monomorphized over a zero-allocation [`DirVisitSink`].
pub fn walk_kernel_tree_with<S: DirVisitSink>(
    root: &Path,
    opts: KernelDirScanOpts,
    workers: usize,
    bg_priority: bool,
    sink: &S,
) {
    use crossbeam_deque::{Injector, Steal, Worker};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if is_root_reparse_blocked(root, &meta) {
        return;
    }
    let is_refs = (opts.compute_physical || opts.probe_wof_physical) && is_refs_volume_path(root);
    let vol_serial = query_volume_serial(root);
    if meta.is_file() {
        let mut local_state = S::Local::default();
        let (st, _) = stat_root_file(
            root,
            &meta,
            opts.compute_physical,
            opts.probe_wof_physical,
            is_refs,
        );
        let parent = root.parent().unwrap_or(root);
        let name_str = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let name_u16: Vec<u16> = name_str.encode_utf16().collect();
        let parent_wide = to_extended_wide(parent);
        use std::os::windows::fs::MetadataExt;
        let kentry = KernelEntryRef {
            parent_dir: parent,
            parent_wide: &parent_wide,
            name_u16: &name_u16,
            is_dir: false,
            attributes: meta.file_attributes(),
            reparse_tag: 0,
            logical_eof: st.logical_bytes,
            allocation_size: st.logical_bytes,
            physical_bytes: st.physical_bytes,
            last_write_ft: meta.last_write_time(),
            file_id_128: 0,
            volume_serial: vol_serial,
        };
        sink.on_file(&mut local_state, &kentry);
        sink.merge(vec![local_state]);
        return;
    }
    if !meta.is_dir() {
        return;
    }

    let worker_cnt = workers.clamp(1, 8);
    let injector: Injector<PathBuf> = Injector::new();
    let pending = AtomicUsize::new(1);
    injector.push(root.to_path_buf());

    let mut local_queues: Vec<Worker<PathBuf>> =
        (0..worker_cnt).map(|_| Worker::new_lifo()).collect();
    let stealers: Vec<_> = local_queues.iter().map(Worker::stealer).collect();

    let worker_results: Vec<S::Local> = std::thread::scope(|scope| {
        let handles: Vec<_> = local_queues
            .drain(..)
            .enumerate()
            .map(|(wid, local_q)| {
                let inj = &injector;
                let all_stealers = &stealers;
                let pend = &pending;
                scope.spawn(move || {
                    let _bg = crate::hw_guard::BackgroundThreadPriorityGuard::enter(bg_priority);
                    const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
                    let mut local_state = S::Local::default();
                    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
                    if raw_buf.len() < SCAN_U64S {
                        raw_buf.resize(SCAN_U64S, 0);
                    }
                    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
                    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
                    let mut empty_spins = 0u32;

                    loop {
                        let task = local_q.pop().or_else(|| {
                            std::iter::repeat_with(|| {
                                inj.steal_batch_and_pop(&local_q).or_else(|| {
                                    all_stealers
                                        .iter()
                                        .enumerate()
                                        .filter(|(idx, _)| *idx != wid)
                                        .map(|(_, s)| s.steal())
                                        .collect()
                                })
                            })
                            .find(|s| !matches!(s, Steal::Retry))
                            .and_then(Steal::success)
                        });

                        let Some(cur) = task else {
                            if pend.load(Ordering::Acquire) == 0 {
                                break;
                            }
                            empty_spins = empty_spins.saturating_add(1);
                            if empty_spins <= 8 {
                                std::hint::spin_loop();
                            } else if empty_spins <= 32 {
                                std::thread::yield_now();
                            } else {
                                std::thread::sleep(std::time::Duration::from_micros(50));
                            }
                            continue;
                        };
                        empty_spins = 0;

                        to_extended_wide_into(&cur, &mut dir_wide);
                        // SAFETY: `dir_wide` is NUL-terminated UTF-16 path; handle closed before next iteration.
                        let handle = unsafe {
                            CreateFileW(
                                dir_wide.as_ptr(),
                                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                std::ptr::null(),
                                OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS
                                    | FILE_FLAG_SEQUENTIAL_SCAN
                                    | FILE_FLAG_OPEN_REPARSE_POINT,
                                std::ptr::null_mut(),
                            )
                        };
                        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                            fallback_findfirst_into_sink(
                                &cur,
                                &dir_wide,
                                opts,
                                is_refs,
                                vol_serial,
                                sink,
                                &mut local_state,
                                &local_q,
                                pend,
                            );
                            pend.fetch_sub(1, Ordering::Release);
                            continue;
                        }
                        if bg_priority {
                            let _ = crate::hw_guard::apply_handle_very_low_io_priority(handle);
                        }

                        let mut first_scan = true;
                        let mut mode = NtDirQueryMode::Extd;
                        let mut failed_unsupported = false;
                        loop {
                            let (has_entries, filled_len, unsupported) = nt_query_dir_batch(
                                handle,
                                &mut raw_buf[..SCAN_U64S],
                                first_scan,
                                mode,
                            );
                            if unsupported && mode == NtDirQueryMode::Extd {
                                mode = NtDirQueryMode::Full;
                                continue;
                            }
                            if unsupported {
                                failed_unsupported = true;
                            }
                            if !has_entries {
                                break;
                            }
                            first_scan = false;

                            // SAFETY: `raw_buf` initialized `[u64; 8192]` with `filled_len <= SCAN_U64S * 8`.
                            let byte_view = unsafe {
                                std::slice::from_raw_parts(
                                    raw_buf.as_ptr().cast::<u8>(),
                                    filled_len,
                                )
                            };
                            let mut offset = 0usize;
                            while let Some(parsed) = decode_nt_dir_entry(byte_view, offset, mode) {
                                let u16_count = parsed.name_u16.len();
                                if u16_count > 0 {
                                    let is_dot = (u16_count == 1 && parsed.name_u16[0] == 0x2e)
                                        || (u16_count == 2
                                            && parsed.name_u16[0] == 0x2e
                                            && parsed.name_u16[1] == 0x2e);
                                    if !is_dot
                                        && !is_link_or_cloud_dehydrated(
                                            parsed.attributes,
                                            parsed.reparse_tag,
                                        )
                                    {
                                        let is_dir =
                                            (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                                        let (eff_logical, eff_phys) = if is_dir {
                                            (0, 0)
                                        } else {
                                            resolve_kernel_entry_sizes(
                                                parsed.attributes,
                                                parsed.reparse_tag,
                                                parsed.end_of_file,
                                                parsed.allocation_size,
                                                opts.compute_physical,
                                                opts.probe_wof_physical,
                                                is_refs,
                                                &dir_wide,
                                                parsed.name_u16,
                                                &mut child_wide,
                                            )
                                        };
                                        let kentry = KernelEntryRef {
                                            parent_dir: &cur,
                                            parent_wide: &dir_wide,
                                            name_u16: parsed.name_u16,
                                            is_dir,
                                            attributes: parsed.attributes,
                                            reparse_tag: parsed.reparse_tag,
                                            logical_eof: eff_logical,
                                            allocation_size: parsed.allocation_size,
                                            physical_bytes: eff_phys,
                                            last_write_ft: parsed.write_ft,
                                            file_id_128: parsed.file_id_128,
                                            volume_serial: vol_serial,
                                        };
                                        if is_dir {
                                            if sink.should_enter_dir(&mut local_state, &kentry) {
                                                let nm = crate::simd_utf16::utf16_decode_orig_lossy(
                                                    parsed.name_u16,
                                                );
                                                pend.fetch_add(1, Ordering::AcqRel);
                                                local_q.push(cur.join(nm));
                                            }
                                        } else {
                                            sink.on_file(&mut local_state, &kentry);
                                        }
                                    }
                                }
                                if parsed.next_offset == 0 {
                                    break;
                                }
                                let next = offset.saturating_add(parsed.next_offset);
                                if next <= offset || next >= filled_len {
                                    break;
                                }
                                offset = next;
                            }
                        }
                        // SAFETY: valid directory handle opened above.
                        unsafe {
                            let _ = CloseHandle(handle);
                        }
                        if failed_unsupported {
                            fallback_findfirst_into_sink(
                                &cur,
                                &dir_wide,
                                opts,
                                is_refs,
                                vol_serial,
                                sink,
                                &mut local_state,
                                &local_q,
                                pend,
                            );
                        }
                        pend.fetch_sub(1, Ordering::Release);
                    }
                    local_state
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    sink.merge(worker_results);
}

#[derive(Default)]
struct FileCollectLocal {
    files: Vec<WalkFileMeta>,
}

struct FileCollectSink<'a> {
    dir_filter: Option<DirFilterPredicate<'a>>,
    out: std::sync::Mutex<Vec<WalkFileMeta>>,
}

impl DirVisitSink for FileCollectSink<'_> {
    type Local = FileCollectLocal;

    #[inline]
    fn should_enter_dir(&self, _local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let Some(f) = self.dir_filter else {
            return true;
        };
        let nm = crate::simd_utf16::utf16_decode_orig_lossy(entry.name_u16);
        let child_p = entry.parent_dir.join(&nm);
        f(&nm, &child_p)
    }

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        let nm = crate::simd_utf16::utf16_decode_orig_lossy(entry.name_u16);
        local.files.push(WalkFileMeta {
            path: entry.parent_dir.join(nm),
            len: entry.logical_eof,
            write_ft: entry.last_write_ft,
            file_id: entry.file_id_128 as u64,
            attributes: entry.attributes,
        });
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        let total: usize = locals.iter().map(|l| l.files.len()).sum();
        if let Ok(mut guard) = self.out.lock() {
            guard.reserve(total);
            for l in locals {
                guard.extend(l.files);
            }
        }
    }
}

#[derive(Default)]
struct ParallelStatsLocal {
    stats: DirStats,
    seen_ids: Vec<(u128, u64)>,
}

struct ParallelStatsSink {
    compute_physical: bool,
    dedup_hardlinks: bool,
    max_tracked_file_ids: usize,
    out: std::sync::Mutex<DirStats>,
}

impl DirVisitSink for ParallelStatsSink {
    type Local = ParallelStatsLocal;

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        local.stats.file_count = local.stats.file_count.saturating_add(1);
        if entry.last_write_ft > local.stats.max_write_ft {
            local.stats.max_write_ft = entry.last_write_ft;
        }
        if self.dedup_hardlinks
            && entry.file_id_128 != 0
            && entry.file_id_128 != u128::from(u64::MAX)
            && local.seen_ids.len() < self.max_tracked_file_ids
        {
            local.seen_ids.push((entry.file_id_128, entry.logical_eof));
        }
        local.stats.logical_bytes = local.stats.logical_bytes.saturating_add(entry.logical_eof);
        if self.compute_physical {
            local.stats.physical_bytes = local
                .stats
                .physical_bytes
                .saturating_add(entry.physical_bytes);
        } else {
            local.stats.physical_bytes = local.stats.logical_bytes;
        }
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        let mut total = DirStats::default();
        if self.dedup_hardlinks {
            let cap = locals
                .iter()
                .map(|l| l.seen_ids.len())
                .sum::<usize>()
                .min(self.max_tracked_file_ids);
            let mut seen =
                maint_core::FastHashSet::with_capacity_and_hasher(cap, Default::default());
            for l in &locals {
                total.logical_bytes = total.logical_bytes.saturating_add(l.stats.logical_bytes);
                total.physical_bytes = total.physical_bytes.saturating_add(l.stats.physical_bytes);
                total.max_write_ft = total.max_write_ft.max(l.stats.max_write_ft);
                total.file_count = total.file_count.saturating_add(l.stats.file_count);
                for &(fid, sz) in &l.seen_ids {
                    if seen.len() >= self.max_tracked_file_ids {
                        break;
                    }
                    if !seen.insert(fid) {
                        total.hardlink_dedup_skipped += 1;
                        total.hardlink_saved_bytes = total.hardlink_saved_bytes.saturating_add(sz);
                        total.logical_bytes = total.logical_bytes.saturating_sub(sz);
                        if self.compute_physical {
                            total.physical_bytes = total.physical_bytes.saturating_sub(sz);
                        }
                    }
                }
            }
        } else {
            for l in &locals {
                total.logical_bytes = total.logical_bytes.saturating_add(l.stats.logical_bytes);
                total.physical_bytes = total.physical_bytes.saturating_add(l.stats.physical_bytes);
                total.max_write_ft = total.max_write_ft.max(l.stats.max_write_ft);
                total.file_count = total.file_count.saturating_add(l.stats.file_count);
            }
        }
        if !self.compute_physical {
            total.physical_bytes = total.logical_bytes;
        }
        if let Ok(mut guard) = self.out.lock() {
            *guard = total;
        }
    }
}

/// Parallel work-stealing file walker backed by `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation`) + `crossbeam-deque`.
pub fn walk_files_worksteal(
    root: &Path,
    workers: usize,
    dir_filter: DirFilterPredicate<'_>,
) -> Vec<WalkFileMeta> {
    let (hint_workers, bg_priority) = crate::hw_guard::win32_scan_hints();
    let eff_workers = workers.min(hint_workers.max(1)).clamp(1, 8);
    let sink = FileCollectSink {
        dir_filter: Some(dir_filter),
        out: std::sync::Mutex::new(Vec::new()),
    };
    walk_kernel_tree_with(
        root,
        KernelDirScanOpts {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: false,
            max_tracked_file_ids: 0,
        },
        eff_workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}

/// Multi-threaded directory stats scanner backed by `NtQueryDirectoryFileEx(FileIdExtdDirectoryInformation)`
/// with 128-bit `FileId` hardlink deduplication across worker shards.
#[must_use]
pub fn get_dir_stats_parallel(root: &Path, compute_physical: bool) -> DirStats {
    let (hint_workers, bg_priority) = crate::hw_guard::win32_scan_hints();
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(1, 8))
        .min(hint_workers.max(1))
        .clamp(1, 8);
    let sink = ParallelStatsSink {
        compute_physical,
        dedup_hardlinks: true,
        max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
        out: std::sync::Mutex::new(DirStats::default()),
    };
    walk_kernel_tree_with(
        root,
        KernelDirScanOpts {
            compute_physical,
            probe_wof_physical: compute_physical,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
        },
        workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}

/// Read-only `maint_core::pal::FileSystemPort` backed directly by `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation`),
/// providing single-pass `physical_bytes`, `file_attributes`, `file_id_128`, and `modified_utc` without secondary stats.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32KernelFsPort;

impl maint_core::pal::FileSystemPort for Win32KernelFsPort {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn read_to_string(&self, path: &Path) -> Result<String> {
        std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<maint_core::pal::DirEntryMeta>> {
        let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
        to_extended_wide_into(path, &mut dir_wide);
        // SAFETY: `dir_wide` is NUL-terminated UTF-16 path; handle closed cleanly below.
        let handle = unsafe {
            CreateFileW(
                dir_wide.as_ptr(),
                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_SEQUENTIAL_SCAN
                    | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return maint_core::pal::StdFileSystemPort.read_dir_entries(path);
        }
        let _guard = OwnedWinHandle(handle);
        let is_refs = is_refs_volume_path(path);
        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
        if raw_buf.len() < SCAN_U64S {
            raw_buf.resize(SCAN_U64S, 0);
        }
        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
        let mut out = Vec::new();
        let mut first_scan = true;
        let mut mode = NtDirQueryMode::Extd;
        let mut failed_unsupported = false;

        loop {
            let (has_entries, filled_len, unsupported) =
                nt_query_dir_batch(handle, &mut raw_buf[..SCAN_U64S], first_scan, mode);
            if unsupported && mode == NtDirQueryMode::Extd {
                mode = NtDirQueryMode::Full;
                continue;
            }
            if unsupported {
                failed_unsupported = true;
            }
            if !has_entries {
                break;
            }
            first_scan = false;

            // SAFETY: `raw_buf` initialized up to `filled_len` bytes.
            let byte_view =
                unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), filled_len) };
            let mut offset = 0usize;
            while let Some(parsed) = decode_nt_dir_entry(byte_view, offset, mode) {
                let u16_count = parsed.name_u16.len();
                if u16_count > 0 {
                    let is_dot = (u16_count == 1 && parsed.name_u16[0] == 0x2e)
                        || (u16_count == 2
                            && parsed.name_u16[0] == 0x2e
                            && parsed.name_u16[1] == 0x2e);
                    if !is_dot
                        && !is_link_or_cloud_dehydrated(parsed.attributes, parsed.reparse_tag)
                    {
                        let is_dir = (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let (eff_log, eff_phys) = if is_dir {
                            (0, 0)
                        } else {
                            resolve_kernel_entry_sizes(
                                parsed.attributes,
                                parsed.reparse_tag,
                                parsed.end_of_file,
                                parsed.allocation_size,
                                true,
                                true,
                                is_refs,
                                &dir_wide,
                                parsed.name_u16,
                                &mut child_wide,
                            )
                        };
                        out.push(maint_core::pal::DirEntryMeta {
                            name: crate::simd_utf16::utf16_decode_orig_lossy(parsed.name_u16),
                            is_dir,
                            size_bytes: eff_log,
                            modified_utc: filetime_to_datetime_utc(parsed.write_ft),
                            physical_bytes: (!is_dir).then_some(eff_phys),
                            file_attributes: parsed.attributes,
                            file_id_128: parsed.file_id_128,
                        });
                    }
                }
                if parsed.next_offset == 0 {
                    break;
                }
                let next = offset.saturating_add(parsed.next_offset);
                if next <= offset || next >= filled_len {
                    break;
                }
                offset = next;
            }
        }
        if failed_unsupported {
            return maint_core::pal::StdFileSystemPort.read_dir_entries(path);
        }
        Ok(out)
    }
}

/// Bounded read-only scan for dangling NTFS symlinks/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) whose target does not exist (`czkawka` parity).
#[must_use]
pub fn find_dangling_reparse_points(
    root: &Path,
    max_depth: usize,
    max_hits: usize,
) -> Vec<PathBuf> {
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

    let mut hits = Vec::new();
    if !root.is_dir() || max_hits == 0 {
        return hits;
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut pat_w: Vec<u16> = Vec::with_capacity(260);
    while let Some((dir, depth)) = stack.pop() {
        if hits.len() >= max_hits {
            break;
        }
        to_win32_search_pattern_into(&dir, &mut pat_w);
        let mut fd = WIN32_FIND_DATAW::default();
        // SAFETY: `pat_w` is NUL-terminated UTF-16 pattern, `fd` is zero-initialized `WIN32_FIND_DATAW`.
        let h = unsafe {
            FindFirstFileExW(
                pat_w.as_ptr(),
                FindExInfoBasic,
                (&raw mut fd).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            continue;
        }
        loop {
            let is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let want_reparse = is_reparse
                && matches!(
                    fd.dwReserved0,
                    IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT
                );
            let want_dir = is_dir && !is_reparse && depth < max_depth;
            if (want_reparse || want_dir)
                && !((fd.cFileName[0] == b'.' as u16 && fd.cFileName[1] == 0)
                    || (fd.cFileName[0] == b'.' as u16
                        && fd.cFileName[1] == b'.' as u16
                        && fd.cFileName[2] == 0))
            {
                let len = fd
                    .cFileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(MAX_PATH as usize);
                let name = String::from_utf16_lossy(&fd.cFileName[..len]);
                let child = dir.join(&name);
                if want_reparse {
                    if let Ok(target) = std::fs::read_link(&child) {
                        let resolved = if target.is_absolute() {
                            target
                        } else {
                            dir.join(target)
                        };
                        if !resolved.exists() {
                            hits.push(child);
                            if hits.len() >= max_hits {
                                break;
                            }
                        }
                    }
                } else {
                    stack.push((child, depth + 1));
                }
            }
            // SAFETY: valid FindFirst handle and initialized `fd`.
            if unsafe { FindNextFileW(h, &raw mut fd) } == 0 {
                break;
            }
        }
        // SAFETY: closes handle opened by `FindFirstFileExW`.
        unsafe {
            let _ = FindClose(h);
        }
    }
    hits
}

/// Probe whether the underlying physical drive for `path` reports a seek penalty (rotational HDD = `true`, SSD/NVMe = `false`).
#[must_use]
pub fn is_rotational_disk(path: &Path) -> Option<bool> {
    static ROTATIONAL_CACHE: std::sync::OnceLock<std::sync::RwLock<[Option<Option<bool>>; 26]>> =
        std::sync::OnceLock::new();
    let abs = std::path::absolute(path).ok()?;
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let bytes = clean.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drv_upper = (bytes[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    let cache = ROTATIONAL_CACHE.get_or_init(|| std::sync::RwLock::new([None; 26]));
    if let Ok(guard) = cache.read() {
        if let Some(cached) = guard.get(slot).copied().flatten() {
            return cached;
        }
    }
    let vol_path = format!(r"\\.\{drv_upper}:");
    let wide = to_wide_nul(Path::new(&vol_path));
    // SAFETY: NUL-terminated volume device path opened with 0 access for read-only storage property IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }

    #[repr(C)]
    struct StoragePropertyQueryRaw {
        property_id: u32,
        query_type: u32,
        additional: [u8; 4],
    }
    #[repr(C)]
    struct DeviceSeekPenaltyRaw {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
        _pad: [u8; 3],
    }

    // StorageDeviceSeekPenaltyProperty = 7, PropertyStandardQuery = 0
    let query = StoragePropertyQueryRaw {
        property_id: 7,
        query_type: 0,
        additional: [0; 4],
    };
    let mut desc = DeviceSeekPenaltyRaw {
        version: 0,
        size: 0,
        incurs_seek_penalty: 0,
        _pad: [0; 3],
    };
    let mut ret = 0u32;
    // SAFETY: `query` and `desc` match Windows `STORAGE_PROPERTY_QUERY` and `DEVICE_SEEK_PENALTY_DESCRIPTOR`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<StoragePropertyQueryRaw>() as u32,
            (&raw mut desc).cast(),
            size_of::<DeviceSeekPenaltyRaw>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: closes valid handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    let res = (ok != 0 && ret >= 9).then_some(desc.incurs_seek_penalty != 0);
    if let Ok(mut guard) = cache.write() {
        if let Some(entry) = guard.get_mut(slot) {
            *entry = Some(res);
        }
    }
    res
}

/// Query first physical disk LCN via `FSCTL_GET_RETRIEVAL_POINTERS` for HDD LBA-order batching.
#[must_use]
pub fn query_file_first_lcn(path: &Path) -> Option<u64> {
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated path opened metadata-only for retrieval-pointer IOCTL.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }

    #[repr(C)]
    struct RetrievalOutRaw {
        extent_count: u32,
        _pad: u32,
        starting_vcn: i64,
        next_vcn: i64,
        lcn: i64,
        _extra: [u64; 4],
    }

    let start_vcn = 0i64;
    let mut out = RetrievalOutRaw {
        extent_count: 0,
        _pad: 0,
        starting_vcn: 0,
        next_vcn: 0,
        lcn: -1,
        _extra: [0; 4],
    };
    let mut ret = 0u32;
    // SAFETY: input `STARTING_VCN_INPUT_BUFFER` is 8-byte `i64`; output holds header + first extent (`lcn`).
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_RETRIEVAL_POINTERS,
            (&raw const start_vcn).cast(),
            size_of::<i64>() as u32,
            (&raw mut out).cast(),
            size_of::<RetrievalOutRaw>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: closes valid handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok == 0 && out.extent_count == 0 {
        return None;
    }
    (out.extent_count > 0 && out.lcn >= 0).then_some(out.lcn as u64)
}

/// Physical cluster allocation slice `(vcn, lcn, cluster_count)` from `FSCTL_GET_RETRIEVAL_POINTERS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileExtentSlice {
    pub vcn: i64,
    pub lcn: i64,
    pub cluster_count: i64,
}

/// Query physical cluster runs for `path` up to `max_extents`, returning `None` if unavailable/unsupported.
#[must_use]
pub fn query_file_extents_lcns(path: &Path, max_extents: usize) -> Option<Vec<FileExtentSlice>> {
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated extended path opened attributes-only.
    let h_raw = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h_raw == INVALID_HANDLE_VALUE || h_raw.is_null() {
        return None;
    }
    let h = OwnedWinHandle(h_raw);
    query_handle_extents_lcns(h.0, max_extents)
}

/// Query physical cluster runs on an open Win32 file `HANDLE` via `FSCTL_GET_RETRIEVAL_POINTERS`.
#[must_use]
pub(crate) fn query_handle_extents_lcns(
    h: windows_sys::Win32::Foundation::HANDLE,
    max_extents: usize,
) -> Option<Vec<FileExtentSlice>> {
    if h.is_null() || h == INVALID_HANDLE_VALUE || max_extents == 0 {
        return None;
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ExtentPairRaw {
        next_vcn: i64,
        lcn: i64,
    }
    #[repr(C)]
    struct RetrievalBuf {
        extent_count: u32,
        _pad: u32,
        starting_vcn: i64,
        extents: [ExtentPairRaw; 64],
    }

    let mut out = Vec::new();
    let mut start_vcn = 0i64;
    let cap = max_extents.min(4096);
    loop {
        let mut buf = RetrievalBuf {
            extent_count: 0,
            _pad: 0,
            starting_vcn: 0,
            extents: [ExtentPairRaw::default(); 64],
        };
        let mut ret = 0u32;
        // SAFETY: `h` valid open handle; `start_vcn` is `i64` `STARTING_VCN_INPUT_BUFFER`; `buf` matches `RETRIEVAL_POINTERS_BUFFER`.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_GET_RETRIEVAL_POINTERS,
                (&raw const start_vcn).cast(),
                size_of::<i64>() as u32,
                (&raw mut buf).cast(),
                size_of::<RetrievalBuf>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            ) != 0
        };
        let err = if ok {
            0
        } else {
            // SAFETY: immediate error check after IOCTL failure.
            unsafe { GetLastError() }
        };
        if !ok && err != ERROR_MORE_DATA && buf.extent_count == 0 {
            return (!out.is_empty()).then_some(out);
        }
        let n = (buf.extent_count as usize).min(buf.extents.len());
        if n == 0 {
            break;
        }
        let mut prev_vcn = buf.starting_vcn;
        for ext in &buf.extents[..n] {
            let clusters = ext.next_vcn.saturating_sub(prev_vcn);
            if clusters > 0 {
                out.push(FileExtentSlice {
                    vcn: prev_vcn,
                    lcn: ext.lcn,
                    cluster_count: clusters,
                });
                if out.len() >= cap {
                    return Some(out);
                }
            }
            prev_vcn = ext.next_vcn;
        }
        if ok || prev_vcn <= start_vcn {
            break;
        }
        start_vcn = prev_vcn;
    }
    Some(out)
}

/// True when two files (`a`, `b`) map all physical clusters to identical allocated LCNs (already ReFS CoW cloned).
#[must_use]
pub fn files_share_same_extents(a: &Path, b: &Path) -> bool {
    const EXTENT_COMPARE_CAP: usize = 1024;
    let Some(ext_a) = query_file_extents_lcns(a, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a.is_empty() || ext_a.len() >= EXTENT_COMPARE_CAP {
        return false;
    }
    let Some(ext_b) = query_file_extents_lcns(b, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a != ext_b {
        return false;
    }
    ext_a.iter().any(|e| e.lcn >= 0)
}

/// Query allocated non-zero byte ranges on `path` via `FSCTL_QUERY_ALLOCATED_RANGES` for sparse-aware hashing/reporting.
#[must_use]
pub fn query_file_allocated_ranges(path: &Path, total_len: u64) -> Option<Vec<(u64, u64)>> {
    let total_i64 = i64::try_from(total_len).ok()?;
    if total_i64 <= 0 {
        return Some(Vec::new());
    }
    let w = to_extended_wide(path);
    // SAFETY: NUL-terminated path opened attributes-only with low background I/O priority.
    let h_raw = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h_raw == INVALID_HANDLE_VALUE || h_raw.is_null() {
        return None;
    }
    let h = OwnedWinHandle(h_raw);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(h.0);

    let mut out = Vec::new();
    let mut alloc_ranges = [FILE_ALLOCATED_RANGE_BUFFER::default(); 64];
    let mut q_off = 0i64;
    while q_off < total_i64 {
        let query_range = FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: q_off,
            Length: total_i64 - q_off,
        };
        let mut bytes_out = 0u32;
        // SAFETY: `h.0` valid handle; initialized query and output buffers.
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                FSCTL_QUERY_ALLOCATED_RANGES,
                (&raw const query_range).cast(),
                size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                alloc_ranges.as_mut_ptr().cast(),
                std::mem::size_of_val(&alloc_ranges) as u32,
                &mut bytes_out,
                std::ptr::null_mut(),
            ) != 0
        };
        let err = if ok {
            0
        } else {
            // SAFETY: captures Win32 error after IOCTL failure.
            unsafe { GetLastError() }
        };
        if !ok && err != ERROR_MORE_DATA {
            return None;
        }
        let n_ranges = ((bytes_out as usize) / size_of::<FILE_ALLOCATED_RANGE_BUFFER>())
            .min(alloc_ranges.len());
        for r in &alloc_ranges[..n_ranges] {
            if r.FileOffset >= 0 && r.Length > 0 {
                out.push((r.FileOffset as u64, r.Length as u64));
            }
        }
        if ok || n_ranges == 0 {
            break;
        }
        let last = alloc_ranges[n_ranges - 1];
        let next_q = last.FileOffset.saturating_add(last.Length);
        if next_q <= q_off {
            break;
        }
        q_off = next_q;
    }
    Some(out)
}

/// Query volume cluster size (bytes per allocation unit) via `GetDiskFreeSpaceW`, defaulting to `4096`.
#[must_use]
pub fn query_volume_cluster_bytes(path: &Path) -> u64 {
    static CLUSTER_CACHE: std::sync::OnceLock<std::sync::RwLock<[u64; 26]>> =
        std::sync::OnceLock::new();
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return 4096;
    }
    let drv_upper = (b[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    let cache = CLUSTER_CACHE.get_or_init(|| std::sync::RwLock::new([0; 26]));
    if let Ok(guard) = cache.read() {
        if let Some(&cached) = guard.get(slot) {
            if cached > 0 {
                return cached;
            }
        }
    }
    let drv_root = format!("{drv_upper}:\\");
    let wide = to_wide_nul(&drv_root);
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_c = 0u32;
    let mut tot_c = 0u32;
    // SAFETY: NUL-terminated UTF-16 drive root and initialized integer pointers.
    let ok =
        unsafe { GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut tot_c) };
    if ok != 0 && spc > 0 && bps > 0 {
        let val = u64::from(spc) * u64::from(bps);
        if let Ok(mut guard) = cache.write() {
            if let Some(entry) = guard.get_mut(slot) {
                *entry = val;
            }
        }
        val
    } else {
        4096
    }
}

/// Round `bytes` up to the nearest `cluster_bytes` allocation unit cleanly.
#[inline]
#[must_use]
pub const fn align_up_cluster(bytes: u64, cluster_bytes: u64) -> u64 {
    if bytes == 0 || cluster_bytes <= 1 {
        return bytes;
    }
    let rem = bytes % cluster_bytes;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(cluster_bytes - rem)
    }
}

/// Open a read-only `File` with `FILE_FLAG_SEQUENTIAL_SCAN` so the Windows cache manager performs sequential read-ahead.
pub fn open_file_sequential_read(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)?;
    let _ = crate::hw_guard::apply_file_very_low_io_priority(&f);
    Ok(f)
}

#[inline]
fn get_physical_file_size_wide(wide_nul: &[u16]) -> Option<u64> {
    let mut high = 0u32;
    // SAFETY: `wide_nul` is NUL-terminated UTF-16 path; `high` receives upper 32 bits.
    let low = unsafe { GetCompressedFileSizeW(wide_nul.as_ptr(), &mut high) };
    if low == u32::MAX {
        // SAFETY: immediate error check disambiguates 0xFFFFFFFF size vs INVALID_FILE_SIZE error.
        if unsafe { GetLastError() } != 0 {
            return None;
        }
    }
    Some(((high as u64) << 32) | (low as u64))
}

/// Query compressed on-disk NTFS size via `GetCompressedFileSizeW` using a stack fast path for `<= 250` char paths.
#[must_use]
pub fn get_physical_file_size(path: &Path) -> Option<u64> {
    if let Some(s) = path.as_os_str().to_str() {
        if !s.contains('/') && s.len() <= 250 {
            let mut buf = [0u16; 260];
            let mut n = 0usize;
            let (prefix, tail) = if let Some(unc_tail) = s.strip_prefix(r"\\") {
                if s.starts_with(NT_EXTENDED_PREFIX) {
                    ("", s)
                } else {
                    (NT_EXTENDED_UNC_PREFIX, unc_tail)
                }
            } else if !s.starts_with(NT_EXTENDED_PREFIX) && s.len() >= 2 && s.as_bytes()[1] == b':'
            {
                (NT_EXTENDED_PREFIX, s)
            } else {
                ("", s)
            };
            let mut fit = true;
            for u in prefix.encode_utf16().chain(tail.encode_utf16()) {
                if n >= 259 {
                    fit = false;
                    break;
                }
                buf[n] = u;
                n += 1;
            }
            if fit {
                buf[n] = 0;
                return get_physical_file_size_wide(&buf[..=n]);
            }
        }
    }
    let mut w = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut w);
    get_physical_file_size_wide(&w)
}

/// Detect whether file uses NTFS compression or WOF using caller-provided `dwFileAttributes` to avoid extra `stat`.
#[must_use]
pub fn is_ntfs_or_wof_compressed_with_attrs(path: &Path, known_attrs: Option<u32>) -> bool {
    if known_attrs.is_some_and(|a| (a & FILE_ATTRIBUTE_COMPRESSED) != 0) {
        return true;
    }
    let w = to_extended_wide(path);
    // SAFETY: opens file metadata handle with zero data-lock share conflict.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return false;
    }
    let _guard = OwnedWinHandle(h);
    let mut out = crate::wof::WofBackingQueryOut::default();
    let mut bytes_ret = 0u32;
    // SAFETY: `h` valid handle; output buffer is exact 20-byte `WOF_EXTERNAL_INFO + FILE_PROVIDER_EXTERNAL_INFO_V1`.
    let wof_ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_EXTERNAL_BACKING,
            std::ptr::null(),
            0,
            (&raw mut out).cast(),
            std::mem::size_of::<crate::wof::WofBackingQueryOut>() as u32,
            &mut bytes_ret,
            std::ptr::null_mut(),
        ) != 0
    };
    if wof_ok
        && bytes_ret >= std::mem::size_of::<crate::wof::WofBackingQueryOut>() as u32
        && out.wof.Provider == crate::wof::WOF_PROVIDER_FILE
        && out.provider.Algorithm <= WOF_COMPRESSION_LZX + 3
    {
        return true;
    }
    if known_attrs.is_some() {
        return false;
    }
    std::fs::metadata(path)
        .map(|m| {
            use std::os::windows::fs::MetadataExt;
            (m.file_attributes() & FILE_ATTRIBUTE_COMPRESSED) != 0
        })
        .unwrap_or(false)
}

/// Detect whether file uses NTFS compression or WOF (`LZX` / compact.exe `/exe:*`) backing.
#[must_use]
pub fn is_ntfs_or_wof_compressed(path: &Path) -> bool {
    is_ntfs_or_wof_compressed_with_attrs(path, None)
}

fn lexically_normalize_abs(path: &Path) -> std::io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot schedule empty path for deletion",
        ));
    }
    let abs = std::path::absolute(path)?;
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => out.push(comp),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    Ok(out)
}

/// Schedule a locked file or empty directory for deletion on the next Windows reboot
/// via `MoveFileExW(..., NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`.
pub fn schedule_delete_on_reboot(path: &Path) -> std::io::Result<()> {
    let norm = lexically_normalize_abs(path)?;
    let wide = to_extended_wide(&norm);
    // SAFETY: `wide` is NUL-terminated UTF-16 path; `lpNewFileName` is NULL for `MOVEFILE_DELAY_UNTIL_REBOOT`.
    let ok = unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Check if an arbitrary file is currently held open by another running process (`ERROR_SHARING_VIOLATION`)
/// without misclassifying read-only files as locked or failing on `>260`-character paths.
#[must_use]
pub fn is_file_locked(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let wide = to_extended_wide(path);
    // SAFETY: NUL-terminated extended path opened read-only with `dwShareMode = 0`; closes immediately if unshared.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if !h.is_null() && h != INVALID_HANDLE_VALUE {
        // SAFETY: valid handle opened above.
        unsafe {
            let _ = CloseHandle(h);
        }
        return false;
    }
    // SAFETY: immediate error check after failed `CreateFileW`.
    unsafe { GetLastError() == ERROR_SHARING_VIOLATION_U32 }
}

pub(crate) fn clear_readonly_attr(p: &Path, cur_attrs: u32) {
    if (cur_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        let wide = to_extended_wide(p);
        let cleared = cur_attrs & !FILE_ATTRIBUTE_READONLY;
        // SAFETY: `wide` is NUL-terminated UTF-16 path.
        unsafe {
            let _ = SetFileAttributesW(wide.as_ptr(), cleared);
        }
    }
}

fn remove_file_clearing_readonly(p: &Path, attrs: u32) -> bool {
    if std::fs::remove_file(p).is_ok() {
        return true;
    }
    clear_readonly_attr(p, attrs);
    std::fs::remove_file(p).is_ok()
}

fn remove_dir_tree_clearing_readonly(policy: &Policy, dir: &Path) -> u32 {
    use std::os::windows::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 1;
    };
    let mut skipped = 0u32;
    for ent in rd {
        let Ok(de) = ent else {
            skipped += 1;
            continue;
        };
        let p = de.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            skipped += 1;
            continue;
        };
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || meta.file_type().is_symlink()
        {
            skipped += 1;
            continue;
        }
        if meta.is_dir() {
            if policy.ensure_safe_to_delete_tree(&p).is_err() {
                skipped += 1;
                continue;
            }
            skipped += remove_dir_tree_clearing_readonly(policy, &p);
        } else if !policy.is_protected_path(&p)
            && !remove_file_clearing_readonly(&p, meta.file_attributes())
        {
            skipped += 1;
        }
    }
    if std::fs::remove_dir(dir).is_err() {
        if let Ok(dmeta) = std::fs::symlink_metadata(dir) {
            clear_readonly_attr(dir, dmeta.file_attributes());
        }
        if std::fs::remove_dir(dir).is_err() {
            skipped += 1;
        }
    }
    skipped
}

/// Safe bounded removal matching `Remove-TreeFast`, guarded against protected prefixes,
/// ancestor directories of protected prefixes, and NTFS reparse points / symlinks.
pub fn remove_tree_safe(policy: &Policy, target: &Path, contents_only: bool) -> Result<u32> {
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        policy.ensure_unprotected(target)?;
        return Ok(0);
    };
    let is_reparse = (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || meta.file_type().is_symlink();
    if is_reparse {
        return Err(MaintError::ProtectedPath {
            path: format!("reparse point/symlink refused: {}", target.display()),
        });
    }
    if contents_only {
        policy.ensure_unprotected(target)?;
    } else if meta.is_dir() {
        policy.ensure_safe_to_delete_tree(target)?;
    } else {
        policy.ensure_unprotected(target)?;
    }

    let mut skipped = 0u32;
    if meta.is_file() {
        if !remove_file_clearing_readonly(target, meta.file_attributes()) {
            skipped += 1;
        }
        return Ok(skipped);
    }
    if contents_only {
        let entries = std::fs::read_dir(target).map_err(|source| MaintError::IoPath {
            path: target.to_path_buf(),
            source,
        })?;
        for ent in entries {
            let Ok(de) = ent else {
                skipped += 1;
                continue;
            };
            let p = de.path();
            let Ok(cmeta) = std::fs::symlink_metadata(&p) else {
                skipped += 1;
                continue;
            };
            let child_reparse = (cmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || cmeta.file_type().is_symlink();
            if child_reparse {
                skipped += 1;
                continue;
            }
            if cmeta.is_dir() {
                if policy.ensure_safe_to_delete_tree(&p).is_err() {
                    skipped += 1;
                    continue;
                }
                skipped += remove_dir_tree_clearing_readonly(policy, &p);
            } else {
                if policy.is_protected_path(&p) {
                    skipped += 1;
                    continue;
                }
                if !remove_file_clearing_readonly(&p, cmeta.file_attributes()) {
                    skipped += 1;
                }
            }
        }
        return Ok(skipped);
    }
    skipped += remove_dir_tree_clearing_readonly(policy, target);
    Ok(skipped)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VolumeSpaceInfo {
    pub drive: String,
    pub fs: String,
    pub size_gb: f64,
    pub free_gb: f64,
    pub free_pct: f64,
    pub used_pct: f64,
}

/// Enumerate all fixed local NTFS/ReFS volumes cleanly via Win32 `GetLogicalDriveStringsW`.
#[must_use]
pub fn query_fixed_volumes() -> Vec<VolumeSpaceInfo> {
    let mut buf = [0u16; 256];
    // SAFETY: `buf` fits all DOS drive letters cleanly (`A:\..Z:\` <= 104 chars).
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n > buf.len() {
        return Vec::new();
    }
    let mut vols = Vec::new();
    let mut idx = 0usize;
    while idx < n {
        let start = idx;
        while idx < n && buf[idx] != 0 {
            idx += 1;
        }
        if idx == start {
            break;
        }
        let drive_wide = &buf[start..=idx];
        idx += 1;
        // SAFETY: `drive_wide` is NUL-terminated root path (e.g. `C:\`).
        if unsafe { GetDriveTypeW(drive_wide.as_ptr()) } != DRIVE_FIXED_U32 {
            continue;
        }
        let (mut avail_b, mut tot_b, mut free_b) = (0u64, 0u64, 0u64);
        // SAFETY: valid root path and three output `u64` pointers.
        if unsafe {
            GetDiskFreeSpaceExW(drive_wide.as_ptr(), &mut avail_b, &mut tot_b, &mut free_b)
        } == 0
        {
            continue;
        }
        let mut fs_buf = [0u16; 64];
        // SAFETY: fetches filesystem name (`NTFS`/`ReFS`) cleanly into fixed stack buffer.
        let fs_ok = unsafe {
            GetVolumeInformationW(
                drive_wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            ) != 0
        };
        let fs_name = if fs_ok {
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
            String::from_utf16_lossy(&fs_buf[..end])
        } else {
            String::new()
        };
        let drive_s = String::from_utf16_lossy(&drive_wide[..drive_wide.len().saturating_sub(2)]);
        let size_gb = (tot_b as f64 / 1073741824.0 * 10.0).round() / 10.0;
        let free_gb = (avail_b as f64 / 1073741824.0 * 100.0).round() / 100.0;
        let free_pct = if tot_b > 0 {
            ((avail_b as f64 / tot_b as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        vols.push(VolumeSpaceInfo {
            drive: drive_s,
            fs: fs_name,
            size_gb,
            free_gb,
            free_pct,
            used_pct: ((100.0 - free_pct) * 10.0).round() / 10.0,
        });
    }
    vols
}

/// Convenience helper returning free space in GiB for one drive root like `C:\` or `R:\`.
#[must_use]
pub fn query_drive_free_gb(root: &str) -> Option<f64> {
    let mut v: Vec<u16> = root.encode_utf16().collect();
    if !root.ends_with('\\') {
        v.push(b'\\' as u16);
    }
    v.push(0);
    let (mut avail, mut tot, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: `v` NUL-terminated root path; three valid stack u64 outputs.
    if unsafe { GetDiskFreeSpaceExW(v.as_ptr(), &mut avail, &mut tot, &mut free) } != 0 {
        Some((avail as f64 / 1073741824.0 * 100.0).round() / 100.0)
    } else {
        None
    }
}

/// Empty the Windows Recycle Bin silently without UI confirmations (`SHEmptyRecycleBinW`).
pub fn empty_recycle_bin_safe(drive_root: Option<&str>) -> Result<()> {
    const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
    const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
    const SHERB_NOSOUND: u32 = 0x0000_0004;
    if let Some((bytes, items)) = query_recycle_bin_bytes(drive_root) {
        if bytes == 0 && items == 0 {
            return Ok(());
        }
    }
    let wide = drive_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let mut root = raw.replace('/', "\\");
            if !root.ends_with('\\') {
                root.push('\\');
            }
            to_wide_nul(&root)
        });
    let ptr = wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: null or NUL-terminated drive root; silent non-interactive flags.
    let hr = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            ptr,
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    if hr == 0 || hr == -2147418113_i32 {
        Ok(())
    } else {
        Err(MaintError::Win32 {
            api: "SHEmptyRecycleBinW",
            code: hr as u32,
            detail: drive_root.unwrap_or("all").to_owned(),
        })
    }
}

/// Convert zero-filled allocated byte runs `>= min_zero_run` inside an unlocked regular file into NTFS/ReFS
/// sparse holes via `FSCTL_SET_SPARSE` + `FSCTL_QUERY_ALLOCATED_RANGES` + `FSCTL_SET_ZERO_DATA`.
/// Returns reclaimed physical bytes.
pub fn punch_zero_ranges_sparse(path: &Path, min_zero_run: u64) -> Result<u64> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};

    let min_run = min_zero_run.max(65_536);
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() < min_run || is_file_locked(path) {
        return Ok(0);
    }
    let total_len = meta.len();
    let total_i64 = total_len.min(i64::MAX as u64) as i64;
    let before_phys = get_physical_file_size(path).unwrap_or(total_len);
    let wide = to_extended_wide(path);
    // SAFETY: NUL-terminated extended path opened exclusively and held across query, scan, and zero punch.
    let h_raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h_raw == INVALID_HANDLE_VALUE || h_raw.is_null() {
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "CreateFileW(sparse_punch)",
            code,
            detail: path.display().to_string(),
        });
    }
    let h = OwnedWinHandle(h_raw);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(h.0);

    let mut ranges_owned: Vec<(u64, u64)> = Vec::new();
    let mut alloc_ranges = [FILE_ALLOCATED_RANGE_BUFFER::default(); 64];
    let mut q_off = 0i64;
    let mut alloc_query_supported = true;
    while q_off < total_i64 {
        let query_range = FILE_ALLOCATED_RANGE_BUFFER {
            FileOffset: q_off,
            Length: total_i64 - q_off,
        };
        let mut bytes_out = 0u32;
        // SAFETY: `h.0` valid exclusive RW handle; initialized query/output buffers.
        let ok_q = unsafe {
            DeviceIoControl(
                h.0,
                FSCTL_QUERY_ALLOCATED_RANGES,
                (&raw const query_range).cast(),
                std::mem::size_of::<FILE_ALLOCATED_RANGE_BUFFER>() as u32,
                alloc_ranges.as_mut_ptr().cast(),
                std::mem::size_of_val(&alloc_ranges) as u32,
                &mut bytes_out,
                std::ptr::null_mut(),
            ) != 0
        };
        let err = if ok_q {
            0
        } else {
            // SAFETY: immediate Win32 error code after `DeviceIoControl`.
            unsafe { GetLastError() }
        };
        if !ok_q && err != ERROR_MORE_DATA {
            alloc_query_supported = false;
            break;
        }
        let n_ranges = ((bytes_out as usize) / std::mem::size_of::<FILE_ALLOCATED_RANGE_BUFFER>())
            .min(alloc_ranges.len());
        for r in &alloc_ranges[..n_ranges] {
            if r.FileOffset >= 0 && r.Length > 0 {
                ranges_owned.push((r.FileOffset as u64, r.Length as u64));
            }
        }
        if ok_q {
            break;
        }
        if let Some(last) = alloc_ranges[..n_ranges].last() {
            let next_q = last.FileOffset.saturating_add(last.Length);
            if next_q <= q_off {
                break;
            }
            q_off = next_q;
        } else {
            break;
        }
    }
    if !alloc_query_supported {
        ranges_owned.clear();
        ranges_owned.push((0, total_i64 as u64));
    }

    let mut zero_holes: Vec<(u64, u64)> = Vec::new();
    let mut chunk = [0u8; 65_536];
    for (start, len) in ranges_owned {
        if len < min_run || start >= total_len {
            continue;
        }
        let start_i64 = start.min(i64::MAX as u64) as i64;
        // SAFETY: `h.0` is an exclusively locked synchronous handle; seeks to `start_i64`.
        let seek_ok =
            unsafe { SetFilePointerEx(h.0, start_i64, std::ptr::null_mut(), FILE_BEGIN) != 0 };
        if !seek_ok {
            continue;
        }
        let mut cur_off = start;
        let end_off = start.saturating_add(len).min(total_len);
        let mut run_start: Option<u64> = None;
        while cur_off < end_off {
            let want = ((end_off - cur_off) as usize).min(chunk.len()) as u32;
            let mut nr = 0u32;
            // SAFETY: `h.0` valid exclusive handle; `chunk` writable up to `want` bytes.
            let rok = unsafe {
                ReadFile(
                    h.0,
                    chunk.as_mut_ptr().cast(),
                    want,
                    &mut nr,
                    std::ptr::null_mut(),
                ) != 0
            };
            if !rok || nr == 0 {
                break;
            }
            let nr_usize = nr as usize;
            let all_zero = chunk[..nr_usize].iter().all(|&b| b == 0);
            if all_zero {
                if run_start.is_none() {
                    run_start = Some(cur_off);
                }
            } else if let Some(rs) = run_start.take() {
                if cur_off - rs >= min_run {
                    zero_holes.push((rs, cur_off));
                }
            }
            cur_off += nr_usize as u64;
        }
        if let Some(rs) = run_start {
            if cur_off - rs >= min_run {
                zero_holes.push((rs, cur_off));
            }
        }
    }
    if zero_holes.is_empty() {
        return Ok(0);
    }

    let mut ret = 0u32;
    // SAFETY: only mark sparse after confirming reclaimable zero holes under exclusive lock.
    let ok_sparse = unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
        ) != 0
    };
    if !ok_sparse {
        let code = unsafe { GetLastError() };
        if matches!(code, 1 | 50) {
            return Ok(0);
        }
        return Err(MaintError::Win32 {
            api: "DeviceIoControl(FSCTL_SET_SPARSE)",
            code,
            detail: path.display().to_string(),
        });
    }

    let mut trimmed_ranges = Vec::with_capacity(zero_holes.len());
    for (zs, ze) in zero_holes {
        let zinfo = FILE_ZERO_DATA_INFORMATION {
            FileOffset: zs as i64,
            BeyondFinalZero: ze as i64,
        };
        let mut zret = 0u32;
        // SAFETY: `h.0` valid exclusive sparse RW handle, `zinfo` bounds initialized.
        unsafe {
            let _ = DeviceIoControl(
                h.0,
                FSCTL_SET_ZERO_DATA,
                (&raw const zinfo).cast(),
                std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
                std::ptr::null_mut(),
                0,
                &mut zret,
                std::ptr::null_mut(),
            );
        }
        trimmed_ranges.push((zs, ze));
    }
    if !trimmed_ranges.is_empty() {
        let _ = trim_handle_allocated_ranges(h.0, &trimmed_ranges);
    }
    drop(h);
    let after_phys = get_physical_file_size(path).unwrap_or(before_phys);
    Ok(before_phys.saturating_sub(after_phys))
}

fn trim_handle_allocated_ranges(
    handle: windows_sys::Win32::Foundation::HANDLE,
    ranges: &[(u64, u64)],
) -> u32 {
    use std::mem::size_of;
    #[repr(C)]
    struct FileLevelTrimHdr {
        key: u32,
        num_ranges: u32,
    }
    const PAGE_ALIGN: u64 = 4096;
    let aligned: Vec<FILE_LEVEL_TRIM_RANGE> = ranges
        .iter()
        .filter_map(|&(start, end)| {
            let s = (start.saturating_add(PAGE_ALIGN - 1)) & !(PAGE_ALIGN - 1);
            let e = end & !(PAGE_ALIGN - 1);
            (e > s).then_some(FILE_LEVEL_TRIM_RANGE {
                Offset: s,
                Length: e - s,
            })
        })
        .collect();
    if aligned.is_empty() {
        return 0;
    }
    let hdr_sz = size_of::<FileLevelTrimHdr>();
    let mut processed_total = 0u32;
    for chunk in aligned.chunks(64) {
        let payload_sz = std::mem::size_of_val(chunk);
        let mut buf = vec![0u8; hdr_sz + payload_sz];
        let hdr = FileLevelTrimHdr {
            key: 0,
            num_ranges: chunk.len() as u32,
        };
        // SAFETY: `buf` is freshly allocated with exact `hdr_sz + payload_sz` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping((&raw const hdr).cast::<u8>(), buf.as_mut_ptr(), hdr_sz);
            std::ptr::copy_nonoverlapping(
                chunk.as_ptr().cast::<u8>(),
                buf.as_mut_ptr().add(hdr_sz),
                payload_sz,
            );
        }
        let mut out = FILE_LEVEL_TRIM_OUTPUT {
            NumRangesProcessed: 0,
        };
        let mut ret = 0u32;
        // SAFETY: valid open file handle + aligned `FILE_LEVEL_TRIM` payload; unsupported FS degrades silently.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_FILE_LEVEL_TRIM,
                buf.as_ptr().cast(),
                buf.len() as u32,
                (&raw mut out).cast(),
                size_of::<FILE_LEVEL_TRIM_OUTPUT>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            ) != 0
        };
        if ok {
            processed_total = processed_total.saturating_add(out.NumRangesProcessed);
        }
    }
    processed_total
}

/// Issue `FSCTL_FILE_LEVEL_TRIM` over 4 KiB page-aligned `[start, end)` byte intervals on an open file.
/// Returns the number of ranges processed by the storage stack (`0` on compressed/EFS/unsupported handles).
pub fn trim_file_allocated_ranges(file: &std::fs::File, ranges: &[(u64, u64)]) -> u32 {
    use std::os::windows::io::AsRawHandle;
    trim_handle_allocated_ranges(
        file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
        ranges,
    )
}

/// Query Recycle Bin total bytes and item count via `SHQueryRecycleBinW` without enumerating `C:\$Recycle.Bin`.
#[must_use]
pub fn query_recycle_bin_bytes(drive_root: Option<&str>) -> Option<(u64, u64)> {
    let wide = drive_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let mut root = raw.replace('/', "\\");
            if !root.ends_with('\\') {
                root.push('\\');
            }
            to_wide_nul(&root)
        });
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    let ptr = wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: `info.cbSize` is initialized and `ptr` is either null or NUL-terminated UTF-16.
    let hr = unsafe { SHQueryRecycleBinW(ptr, &mut info) };
    if hr == 0 {
        Some((
            u64::try_from(info.i64Size).unwrap_or(0),
            u64::try_from(info.i64NumItems).unwrap_or(0),
        ))
    } else {
        None
    }
}

/// Normalize path list returned from `PathBuf` without panicking.
#[must_use]
pub fn join_nonempty_children(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect()
}

/// Query NTFS `FILE_ATTRIBUTE_SPARSE_FILE` flag on `path` without spawning `fsutil.exe`.
#[must_use]
pub fn query_file_sparse_flag(path: &Path) -> Option<bool> {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.file_attributes() & FILE_ATTR_SPARSE_U32) != 0)
}

/// Sampled hardlink sharing indicator (`BY_HANDLE_FILE_INFORMATION::nNumberOfLinks > 1`) for CAS-linked trees (`pnpm`/`uv`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CasLinkSample {
    pub sampled_files: usize,
    pub external_hardlinked_files: usize,
    pub sampled_logical_bytes: u64,
    pub external_hardlinked_bytes: u64,
    pub has_pnpm_store_layout: bool,
}

impl CasLinkSample {
    /// True when the majority of sampled bytes are externally hardlinked (e.g., pnpm/uv global CAS).
    #[must_use]
    pub fn is_predominantly_hardlinked(&self) -> bool {
        (self.sampled_files >= 4
            && self.external_hardlinked_bytes.saturating_mul(2)
                >= self.sampled_logical_bytes.max(1))
            || (self.has_pnpm_store_layout && self.external_hardlinked_files > 0)
    }
}

/// Fast bounded probe checking whether files inside `root` have `nNumberOfLinks > 1` (external CAS hardlinks).
#[must_use]
pub fn sample_dir_hardlink_sharing(root: &Path, max_samples: usize) -> CasLinkSample {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut out = CasLinkSample {
        has_pnpm_store_layout: root.join(".pnpm").is_dir(),
        ..Default::default()
    };
    let cap = max_samples.clamp(4, 128);
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.sampled_files >= cap {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if out.sampled_files >= cap {
                break;
            }
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
                continue;
            }
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let wide = to_extended_wide(&p);
            // SAFETY: read-attributes handle open to inspect `nNumberOfLinks` cleanly.
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                continue;
            }
            let _guard = OwnedWinHandle(h);
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: valid handle & output struct.
            let ok = unsafe { GetFileInformationByHandle(h, &mut info) != 0 };
            if ok {
                let len = meta.len();
                out.sampled_files += 1;
                out.sampled_logical_bytes = out.sampled_logical_bytes.saturating_add(len);
                if info.nNumberOfLinks > 1 {
                    out.external_hardlinked_files += 1;
                    out.external_hardlinked_bytes =
                        out.external_hardlinked_bytes.saturating_add(len);
                }
            }
        }
    }
    out
}

/// Query NTFS `(dwVolumeSerialNumber, FileIndex)` via `GetFileInformationByHandle` for O(1) hardlink equivalence.
#[must_use]
pub(crate) fn query_file_identity(path: &Path) -> Option<(u32, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let wide = to_extended_wide(path);
    // SAFETY: read-attributes handle query without modifying file contents or ShareMode blocking.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `h` valid open handle and `info` stack-allocated output struct.
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) != 0 };
    if ok {
        let fid = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Some((info.dwVolumeSerialNumber, fid))
    } else {
        None
    }
}

/// Move a file or directory safely across volumes with reparse-point / symlink refusal.
///
/// Only falls back to recursive copy + delete when `std::fs::rename` fails with
/// `ERROR_NOT_SAME_DEVICE` (Win32 error 17) unless `always_fallback` is true.
pub fn move_cross_volume_safe(
    src: &Path,
    dst: &Path,
    always_fallback: bool,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if crate::os_env::metadata_is_reparse_or_symlink(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink/reparse point",
        ));
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(src, dst) {
        Ok(()) => return Ok(()),
        Err(e) if !always_fallback && e.raw_os_error() != Some(17) => return Err(e),
        Err(_) => {}
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for ent in std::fs::read_dir(src)? {
            let ent = ent?;
            let em = std::fs::symlink_metadata(ent.path())?;
            if crate::os_env::metadata_is_reparse_or_symlink(&em) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing nested symlink/reparse point",
                ));
            }
            move_cross_volume_safe(&ent.path(), &dst.join(ent.file_name()), true)?;
        }
        std::fs::remove_dir_all(src)?;
    } else {
        std::fs::copy(src, dst)?;
        std::fs::remove_file(src)?;
    }
    Ok(())
}

/// Recursively collect `.pdb` symbol files beneath `dir` (skipping `.git` and optionally Cargo scratch subdirs).
pub fn collect_pdb_files_in(dir: &Path, allow_cargo_scratch: bool, hits: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let is_cargo_profile =
        allow_cargo_scratch && (dir.join("deps").is_dir() || dir.join(".cargo-lock").is_file());
    for ent in rd.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            let name_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if name_low == ".git" {
                continue;
            }
            if is_cargo_profile
                && matches!(
                    name_low.as_str(),
                    "build" | "deps" | "incremental" | ".fingerprint" | "examples"
                )
            {
                continue;
            }
            collect_pdb_files_in(&p, false, hits);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
        {
            hits.push(p.display().to_string());
        }
    }
}

/// Fail-closed check refusing any `.pdb` symbol file under `dir`.
pub fn check_no_pdbs_in(dir: &Path, allow_cargo_scratch: bool) -> Result<()> {
    let mut hits = Vec::new();
    collect_pdb_files_in(dir, allow_cargo_scratch, &mut hits);
    if let Some(first) = hits.first() {
        return Err(MaintError::InvalidConfig(format!(
            "refusing deployment containing .pdb symbol file: {first}"
        )));
    }
    Ok(())
}

/// Probe a CLI executable's `--version` token as a strict [`maint_core::SemVer3`].
pub fn probe_cli_version(exe: &Path) -> Result<maint_core::SemVer3> {
    let out = crate::os_env::hidden_command(exe)
        .arg("--version")
        .output()
        .map_err(|source| MaintError::IoPath {
            path: exe.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(MaintError::ExternalCommand {
            cmd: format!("{} --version", exe.display()),
            exit_code: out.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let token = txt.split_whitespace().last().unwrap_or("");
    maint_core::SemVer3::parse_strict(token).map_err(|e| {
        MaintError::InvalidConfig(format!(
            "invalid --version output from {}: {:?} ({e})",
            exe.display(),
            txt.trim()
        ))
    })
}

/// Probe a Windows PE binary's embedded `FileVersion` and verify CLI `--version` parity when executable at current IL.
pub fn probe_binary_version(exe: &Path) -> Result<maint_core::SemVer3> {
    if let Some(pe_ver_str) = crate::pe_audit::read_pe_file_version(exe) {
        let pe_ver = maint_core::SemVer3::parse_strict(&pe_ver_str).map_err(|e| {
            MaintError::InvalidConfig(format!(
                "invalid PE FileVersion resource in {}: {:?} ({e})",
                exe.display(),
                pe_ver_str
            ))
        })?;
        let is_sys_daemon = exe.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
            n.eq_ignore_ascii_case(maint_core::config::catalog::BIN_MAINTD_SYS_EXE)
        });
        if !is_sys_daemon || crate::os_env::is_current_process_admin() {
            let cli_ver = probe_cli_version(exe)?;
            if cli_ver != pe_ver {
                return Err(MaintError::InvalidConfig(format!(
                    "version drift inside {}: PE FileVersion={pe_ver}, CLI --version={cli_ver}",
                    exe.display()
                )));
            }
        }
        return Ok(pe_ver);
    }
    probe_cli_version(exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_tree_safe_blocks_ancestors_and_preserves_protected_descendants() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(root) = td {
            let parent = root.path().join("parent");
            let protected = parent.join("keep");
            let safe_sub = parent.join("temp_trash");
            assert!(std::fs::create_dir_all(&protected).is_ok());
            assert!(std::fs::create_dir_all(&safe_sub).is_ok());
            assert!(std::fs::write(protected.join("keep.txt"), "important").is_ok());
            assert!(std::fs::write(safe_sub.join("old.tmp"), "trash").is_ok());

            let policy = Policy {
                protected_prefixes: vec![protected.display().to_string()],
                ..Default::default()
            };
            // Recursive delete on ancestor dir must fail closed
            assert!(remove_tree_safe(&policy, &parent, false).is_err());
            assert!(protected.join("keep.txt").is_file());

            // Contents-only cleanup skips protected subdir but cleans safe sibling
            let res = remove_tree_safe(&policy, &parent, true);
            assert!(res.is_ok());
            assert!(protected.join("keep.txt").is_file());
            assert!(!safe_sub.exists());
        }
    }

    #[test]
    fn schedule_delete_on_reboot_rejects_empty_and_checks_privilege() {
        let empty_err = schedule_delete_on_reboot(Path::new(""));
        assert!(empty_err.is_err());
        if let Err(e) = empty_err {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        }

        if !crate::os_env::is_current_process_admin() {
            let Ok(td) = tempfile::tempdir() else {
                return;
            };
            let target = td.path().join("sub").join("..").join("locked.old-sync");
            assert!(std::fs::write(&target, b"x").is_ok());
            let res = schedule_delete_on_reboot(&target);
            assert!(res.is_err());
            if let Err(e) = res {
                assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
                assert_eq!(e.raw_os_error(), Some(5));
            }
        }
    }

    #[test]
    fn kernel_dir_stats_deduplicates_hardlinked_file_ids() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let orig = td.path().join("orig.bin");
        let link = td.path().join("link.bin");
        let payload = vec![0x5Au8; 65_536];
        if std::fs::write(&orig, &payload).is_err() {
            return;
        }
        if std::fs::hard_link(&orig, &link).is_err() {
            return;
        }
        let no_dedup = get_dir_stats_kernel(
            td.path(),
            KernelDirScanOpts {
                compute_physical: true,
                probe_wof_physical: false,
                dedup_hardlinks: false,
                max_tracked_file_ids: 1024,
            },
        );
        let dedup = get_dir_stats_kernel(
            td.path(),
            KernelDirScanOpts {
                compute_physical: true,
                probe_wof_physical: false,
                dedup_hardlinks: true,
                max_tracked_file_ids: 1024,
            },
        );
        assert_eq!(no_dedup.file_count, 2);
        assert_eq!(dedup.file_count, 2);
        assert_eq!(no_dedup.logical_bytes, 131_072);
        assert_eq!(dedup.logical_bytes, 65_536);
        assert_eq!(dedup.hardlink_dedup_skipped, 1);
        assert_eq!(dedup.hardlink_saved_bytes, 65_536);

        let par = get_dir_stats_parallel(td.path(), true);
        assert_eq!(par.file_count, 2);
        assert_eq!(par.logical_bytes, 65_536);
        assert_eq!(par.hardlink_dedup_skipped, 1);
        let walked = walk_files_worksteal(td.path(), 2, &|_, _| true);
        assert_eq!(walked.len(), 2);
        let _ = is_rotational_disk(td.path());
        let _ = query_file_first_lcn(&orig);

        let sparse_f = td.path().join("zero_heavy.log");
        let mut zdata = vec![0u8; 512 * 1024];
        zdata[0..4].copy_from_slice(b"HEAD");
        zdata[512 * 1024 - 4..].copy_from_slice(b"TAIL");
        if std::fs::write(&sparse_f, &zdata).is_ok() {
            let reclaimed = punch_zero_ranges_sparse(&sparse_f, 128 * 1024).unwrap_or(0);
            let _ = reclaimed;
        }

        // Dense non-zero file must NOT be stamped with sparse attribute needlessly
        let dense_f = td.path().join("dense.bin");
        let dense_data = vec![0xA5u8; 256 * 1024];
        if std::fs::write(&dense_f, &dense_data).is_ok() {
            assert_eq!(punch_zero_ranges_sparse(&dense_f, 65_536).ok(), Some(0));
            assert_eq!(query_file_sparse_flag(&dense_f), Some(false));
        }

        // Read-only file must NOT be misclassified as actively locked by another process
        let ro_f = td.path().join("readonly_probe.txt");
        if std::fs::write(&ro_f, b"read-only-probe").is_ok() {
            if let Ok(mut perm) = std::fs::metadata(&ro_f).map(|m| m.permissions()) {
                perm.set_readonly(true);
                let _ = std::fs::set_permissions(&ro_f, perm);
                assert!(!is_file_locked(&ro_f));
                assert_eq!(
                    remove_tree_safe(&Policy::default(), &ro_f, false).ok(),
                    Some(0)
                );
                assert!(!ro_f.exists());
            }
        }

        // UNC conversion + reparse tag separation tests
        let unc_wide = to_extended_wide(Path::new(r"\\server\share\dir\file.bin"));
        let unc_str = String::from_utf16_lossy(&unc_wide[..unc_wide.len().saturating_sub(1)]);
        assert_eq!(unc_str, r"\\?\UNC\server\share\dir\file.bin");
        assert!(crate::constants::is_link_or_cloud_dehydrated(
            crate::constants::FILE_ATTR_REPARSE_POINT_U32,
            crate::constants::IO_REPARSE_TAG_MOUNT_POINT_U32
        ));
        assert!(!crate::constants::is_link_or_cloud_dehydrated(
            crate::constants::FILE_ATTR_REPARSE_POINT_U32 | crate::constants::FILE_ATTR_PINNED_U32,
            crate::constants::IO_REPARSE_TAG_CLOUD_BASE
        ));
    }

    #[test]
    fn cloud_placeholder_mask_is_detected_on_walk_file_meta() {
        let local = WalkFileMeta {
            path: PathBuf::from("local.bin"),
            len: 4096,
            write_ft: 1,
            file_id: 1,
            attributes: 0x20,
        };
        assert!(!local.is_cloud_placeholder());

        let recall_open = WalkFileMeta {
            attributes: crate::constants::FILE_ATTR_RECALL_ON_OPEN_U32,
            ..local.clone()
        };
        assert!(recall_open.is_cloud_placeholder());

        let recall_data = WalkFileMeta {
            attributes: crate::constants::FILE_ATTR_RECALL_ON_DATA_ACCESS_U32,
            ..local.clone()
        };
        assert!(recall_data.is_cloud_placeholder());

        let offline = WalkFileMeta {
            attributes: crate::constants::FILE_ATTR_OFFLINE_U32,
            ..local
        };
        assert!(offline.is_cloud_placeholder());

        if let Ok(td) = tempfile::tempdir() {
            let sub = td.path().join("z");
            if std::fs::create_dir_all(&sub).is_ok() {
                let _ = std::fs::write(td.path().join("a"), b"123");
                let _ = std::fs::write(sub.join("x"), b"4567");
                let st = get_dir_stats_kernel(
                    td.path(),
                    KernelDirScanOpts {
                        compute_physical: false,
                        probe_wof_physical: false,
                        dedup_hardlinks: true,
                        max_tracked_file_ids: 64,
                    },
                );
                assert_eq!(st.file_count, 2);
                assert_eq!(st.logical_bytes, 7);
                let w = walk_files_worksteal(td.path(), 2, &|_, _| true);
                assert_eq!(w.len(), 2);

                let store_a = td.path().join("cas_pool.dat");
                let nm_dir = td.path().join("node_modules").join("dep");
                if std::fs::create_dir_all(&nm_dir).is_ok()
                    && std::fs::write(&store_a, vec![b'P'; 8192]).is_ok()
                {
                    let hl_created = std::fs::hard_link(&store_a, nm_dir.join("index.js")).is_ok();
                    let cas = sample_dir_hardlink_sharing(&td.path().join("node_modules"), 16);
                    assert_eq!(cas.sampled_files, 1);
                    if hl_created {
                        assert_eq!(cas.external_hardlinked_files, 1);
                    }
                }
            }
        }
    }

    #[test]
    fn kernel_entry_size_resolution_handles_wof_allocation_and_nested_utf16_stack() {
        let (log, phys_uncomp) = resolve_kernel_entry_sizes(
            0x20,
            0,
            65_536,
            65_536,
            true,
            true,
            false,
            &[],
            &[],
            &mut Vec::new(),
        );
        assert_eq!(log, 65_536);
        assert_eq!(phys_uncomp, 65_536);

        let (log2, phys_wof) = resolve_kernel_entry_sizes(
            0x20,
            crate::constants::IO_REPARSE_TAG_WOF_U32,
            754_790,
            229_376,
            true,
            true,
            false,
            &[],
            &[],
            &mut Vec::new(),
        );
        assert_eq!(log2, 754_790);
        assert_eq!(phys_wof, 229_376);

        assert!(!crate::constants::is_link_or_cloud_dehydrated(
            crate::constants::FILE_ATTR_REPARSE_POINT_U32,
            crate::constants::IO_REPARSE_TAG_WOF_U32
        ));
        assert!(!crate::constants::is_link_or_cloud_dehydrated(
            crate::constants::FILE_ATTR_REPARSE_POINT_U32,
            crate::constants::IO_REPARSE_TAG_DEDUP_U32
        ));
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let deep = td.path().join("lvl1").join("lvl2").join("lvl3_中文目录");
        if std::fs::create_dir_all(&deep).is_ok() {
            let p1 = deep.join("large.bin");
            let p2 = td.path().join("lvl1").join("small.bin");
            let _ = std::fs::write(&p1, vec![0x5Au8; 16_384]);
            let _ = std::fs::write(&p2, vec![0x11u8; 512]);
            let st = get_dir_stats_kernel_simple(td.path(), true);
            assert_eq!(st.file_count, 2);
            assert_eq!(st.logical_bytes, 16_896);
            assert!(st.physical_bytes > 0);
            use maint_core::pal::FileSystemPort;
            if let Ok(entries) = Win32KernelFsPort.read_dir_entries(&deep) {
                assert!(entries
                    .iter()
                    .any(|e| e.name == "large.bin" && e.physical_bytes.is_some()));
            }
        }
    }
}
