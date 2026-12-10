use super::*;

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

/// Compute logical and physical sizes for a file entry returned from kernel directory query.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_kernel_entry_sizes(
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
    } else if (attrs & (FILE_ATTR_COMPRESSED_U32 | FILE_ATTR_SPARSE_U32)) != 0
        || logical >= WOF_PROBE_MIN_BYTES
    {
        get_physical_file_size(path).unwrap_or(logical)
    } else {
        logical
    };
    let is_compressed = !is_cloud
        && (((attrs & FILE_ATTR_COMPRESSED_U32) != 0)
            || (logical >= WOF_PROBE_MIN_BYTES
                && physical.saturating_add(WOF_SIGNIFICANT_SAVINGS_DELTA_BYTES) < logical));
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
            max_depth: None,
        },
    )
}

/// Kernel directory scanner using `NtQueryDirectoryFileEx` via [`walk_kernel_tree_with`] with optional hardlink `FileId` deduplication and automatic fallback to `FindFirstFileExW`.
#[must_use]
pub fn get_dir_stats_kernel(root: &Path, opts: KernelDirScanOpts) -> DirStats {
    let sink = ParallelStatsSink {
        compute_physical: opts.compute_physical,
        dedup_hardlinks: opts.dedup_hardlinks,
        max_tracked_file_ids: opts.max_tracked_file_ids,
        out: std::sync::Mutex::new(DirStats::default()),
    };
    walk_kernel_tree_with(root, opts, 1, false, &sink);
    sink.out.into_inner().unwrap_or_default()
}

#[derive(Default)]
pub(crate) struct NtDirEntryMeta<'a> {
    pub(crate) name_u16: &'a [u16],
    pub(crate) attributes: u32,
    pub(crate) reparse_tag: u32,
    pub(crate) end_of_file: u64,
    pub(crate) allocation_size: u64,
    pub(crate) write_ft: u64,
    pub(crate) file_id_128: u128,
}

#[derive(Default)]
struct ParsedNtEntry<'a> {
    meta: NtDirEntryMeta<'a>,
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
                meta: NtDirEntryMeta {
                    name_u16,
                    attributes: entry.file_attributes,
                    reparse_tag: entry.reparse_point_tag,
                    end_of_file: u64::try_from(entry.end_of_file).unwrap_or(0),
                    allocation_size: u64::try_from(entry.allocation_size).unwrap_or(0),
                    write_ft: u64::try_from(entry.last_write_time).unwrap_or(0),
                    file_id_128: u128::from_le_bytes(entry.file_id),
                },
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
                meta: NtDirEntryMeta {
                    name_u16,
                    attributes: entry.file_attributes,
                    reparse_tag: entry.ea_size,
                    end_of_file,
                    allocation_size: u64::try_from(entry.allocation_size).unwrap_or(end_of_file),
                    write_ft: u64::try_from(entry.last_write_time).unwrap_or(0),
                    file_id_128: u128::from(entry.file_id as u64),
                },
                next_offset: entry.next_entry_offset as usize,
            })
        }
    }
}

/// Scan an open synchronous directory handle via `NtQueryDirectoryFileEx` (`Extd` -> `Full` fallback),
/// yielding each non-dot, non-link/dehydrated-cloud entry. Returns `false` if unsupported by filesystem.
pub(crate) fn scan_dir_handle_nt(
    handle: windows_sys::Win32::Foundation::HANDLE,
    raw_buf: &mut [u64],
    mut on_entry: impl FnMut(&NtDirEntryMeta<'_>),
) -> bool {
    let scan_len = raw_buf.len().min(KERNEL_DIR_INFO_SLAB_U64);
    let mut first_scan = true;
    let mut mode = NtDirQueryMode::Extd;
    loop {
        let (has_entries, filled_len, unsupported) =
            nt_query_dir_batch(handle, &mut raw_buf[..scan_len], first_scan, mode);
        if unsupported && mode == NtDirQueryMode::Extd {
            mode = NtDirQueryMode::Full;
            continue;
        }
        if unsupported {
            return false;
        }
        if !has_entries {
            break;
        }
        first_scan = false;

        // SAFETY: `raw_buf` initialized up to `filled_len` bytes (`filled_len <= scan_len * 8`).
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), filled_len) };
        let mut offset = 0usize;
        while let Some(parsed) = decode_nt_dir_entry(byte_view, offset, mode) {
            let u16_count = parsed.meta.name_u16.len();
            if u16_count > 0 {
                let is_dot = (u16_count == 1 && parsed.meta.name_u16[0] == 0x2e)
                    || (u16_count == 2
                        && parsed.meta.name_u16[0] == 0x2e
                        && parsed.meta.name_u16[1] == 0x2e);
                if !is_dot
                    && !is_link_or_cloud_dehydrated(parsed.meta.attributes, parsed.meta.reparse_tag)
                {
                    on_entry(&parsed.meta);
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
    true
}

pub(crate) fn for_each_nt_dir_entry_with_scratch(
    dir_wide_nul: &[u16],
    raw_buf: &mut [u64],
    on_entry: impl FnMut(&NtDirEntryMeta<'_>),
) -> bool {
    // SAFETY: `dir_wide_nul` is NUL-terminated UTF-16 path; handle closed cleanly by `_guard`.
    let handle = unsafe {
        CreateFileW(
            dir_wide_nul.as_ptr(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return false;
    }
    let _guard = OwnedWinHandle(handle);
    scan_dir_handle_nt(handle, raw_buf, on_entry)
}

#[inline]
fn root_has_extended_prefix(root: &Path) -> bool {
    root.to_string_lossy().starts_with(NT_EXTENDED_PREFIX)
}

fn wide_to_display_path(dir_wide_nul: &[u16], keep_ext_prefix: bool) -> PathBuf {
    let len = dir_wide_nul
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(dir_wide_nul.len());
    let slice = &dir_wide_nul[..len];
    if !keep_ext_prefix {
        const UNC_PFX: [u16; 8] = [
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ];
        const EXT_PFX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        if slice.starts_with(&UNC_PFX) {
            let mut s = String::with_capacity(slice.len().saturating_sub(4));
            s.push_str(r"\\");
            s.push_str(&crate::simd_utf16::utf16_decode_orig_lossy(&slice[8..]));
            return PathBuf::from(s);
        }
        if slice.starts_with(&EXT_PFX) {
            return PathBuf::from(crate::simd_utf16::utf16_decode_orig_lossy(&slice[4..]));
        }
    }
    PathBuf::from(crate::simd_utf16::utf16_decode_orig_lossy(slice))
}

#[allow(clippy::too_many_arguments)]
fn fallback_findfirst_into_sink<S: DirVisitSink>(
    cur: &Path,
    dir_wide: &[u16],
    depth: usize,
    opts: KernelDirScanOpts,
    is_refs: bool,
    vol_serial: u32,
    sink: &S,
    local_state: &mut S::Local,
    push_child: &mut impl FnMut(Box<[u16]>, usize),
) {
    let mut fd = WIN32_FIND_DATAW::default();
    let mut pat = maint_core::global_u16_scratch_pool().acquire();
    append_search_wildcard_from_wide(dir_wide, &mut pat);
    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
    let can_descend = opts.max_depth.is_none_or(|max_d| depth < max_d);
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
                if can_descend && sink.should_enter_dir(local_state, &kentry) {
                    append_child_extended_wide(dir_wide, nm_slice, &mut child_wide);
                    push_child(child_wide.as_slice().into(), depth + 1);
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

const MAX_OPEN_PARENT_HANDLES: usize = 512;

struct SharedDirHandle {
    handle: windows_sys::Win32::Foundation::HANDLE,
    active_counter: *const std::sync::atomic::AtomicUsize,
}

// SAFETY: read-only NT directory handles (`FILE_LIST_DIRECTORY | SYNCHRONIZE`) are kernel-thread-safe
// for relative `NtOpenFile` opens and closed once via `Arc` on last drop.
unsafe impl Send for SharedDirHandle {}
// SAFETY: handle ops are kernel-thread-safe and closed on last `Arc` drop.
unsafe impl Sync for SharedDirHandle {}

impl Drop for SharedDirHandle {
    fn drop(&mut self) {
        if !self.handle.is_null()
            && self.handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
        {
            // SAFETY: valid directory handle owned by this `SharedDirHandle`.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
        if !self.active_counter.is_null() {
            // SAFETY: `active_counter` points to stack-scoped `AtomicUsize` outliving all worker threads.
            unsafe {
                (*self.active_counter).fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

type WalkWorkItem = (
    Box<[u16]>,
    usize,
    Option<(std::sync::Arc<SharedDirHandle>, u16)>,
);

/// Open a direct child directory relative to an already-open parent directory handle
/// using `NtOpenFile` + `OBJECT_ATTRIBUTES.RootDirectory`, bypassing Object Manager root traversal
/// and path-concatenation TOCTOU windows.
fn open_dir_relative_nt(
    parent_handle: windows_sys::Win32::Foundation::HANDLE,
    child_name_u16: &[u16],
) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtOpenFile, FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::UNICODE_STRING;

    if child_name_u16.is_empty() {
        return None;
    }
    let byte_len = u16::try_from(child_name_u16.len().saturating_mul(2)).ok()?;
    let mut uname = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: child_name_u16.as_ptr().cast_mut(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent_handle,
        ObjectName: &raw mut uname,
        Attributes: crate::constants::OBJ_CASE_INSENSITIVE_U32,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let open_opts = FILE_DIRECTORY_FILE
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_OPEN_REPARSE_POINT;
    // SAFETY: `parent_handle` is a valid open directory handle, `uname` points to live UTF-16 slice
    // of `byte_len` bytes, and `handle`/`iosb` are valid writable stack outputs.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            &oa,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            open_opts,
        )
    };
    if status == NT_STATUS_SUCCESS && !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        Some(handle)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn visit_dir_into_sink<S: DirVisitSink>(
    dir_wide: &[u16],
    rel_open: Option<&(std::sync::Arc<SharedDirHandle>, u16)>,
    depth: usize,
    keep_ext_prefix: bool,
    opts: KernelDirScanOpts,
    is_refs: bool,
    vol_serial: u32,
    bg_priority: bool,
    active_parent_handles: &std::sync::atomic::AtomicUsize,
    sink: &S,
    local_state: &mut S::Local,
    raw_buf: &mut [u64],
    child_wide: &mut Vec<u16>,
    push_child: &mut impl FnMut(WalkWorkItem),
) {
    let cur = if S::NEEDS_PARENT_DIR {
        wide_to_display_path(dir_wide, keep_ext_prefix)
    } else {
        PathBuf::new()
    };
    let can_descend = opts.max_depth.is_none_or(|max_d| depth < max_d);
    let handle = rel_open
        .and_then(|(parent, name_len)| {
            let end = dir_wide.len().saturating_sub(1);
            let start = end.saturating_sub(usize::from(*name_len));
            open_dir_relative_nt(parent.handle, dir_wide.get(start..end)?)
        })
        .unwrap_or_else(|| {
            // SAFETY: `dir_wide` is NUL-terminated UTF-16 path; fallback open for root or stolen paths.
            unsafe {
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
            }
        });
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        fallback_findfirst_into_sink(
            &cur,
            dir_wide,
            depth,
            opts,
            is_refs,
            vol_serial,
            sink,
            local_state,
            &mut |next_wide, next_depth| push_child((next_wide, next_depth, None)),
        );
        return;
    }
    if bg_priority {
        let _ = crate::hw_guard::apply_handle_very_low_io_priority(handle);
    }

    let mut shared_self: Option<std::sync::Arc<SharedDirHandle>> = None;
    let ok_nt = scan_dir_handle_nt(handle, raw_buf, |parsed| {
        let is_dir = (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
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
                dir_wide,
                parsed.name_u16,
                child_wide,
            )
        };
        let kentry = KernelEntryRef {
            parent_dir: &cur,
            parent_wide: dir_wide,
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
            if can_descend && sink.should_enter_dir(local_state, &kentry) {
                append_child_extended_wide(dir_wide, parsed.name_u16, child_wide);
                if shared_self.is_none()
                    && active_parent_handles.load(std::sync::atomic::Ordering::Relaxed)
                        < MAX_OPEN_PARENT_HANDLES
                {
                    active_parent_handles.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    shared_self = Some(std::sync::Arc::new(SharedDirHandle {
                        handle,
                        active_counter: active_parent_handles,
                    }));
                }
                let rel = u16::try_from(parsed.name_u16.len()).ok().and_then(|nlen| {
                    shared_self
                        .as_ref()
                        .map(|arc| (std::sync::Arc::clone(arc), nlen))
                });
                push_child((child_wide.as_slice().into(), depth + 1, rel));
            }
        } else {
            sink.on_file(local_state, &kentry);
        }
    });
    if shared_self.is_none() {
        // SAFETY: `handle` was not transferred to `SharedDirHandle`; close it here.
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
    if !ok_nt {
        fallback_findfirst_into_sink(
            &cur,
            dir_wide,
            depth,
            opts,
            is_refs,
            vol_serial,
            sink,
            local_state,
            &mut |next_wide, next_depth| push_child((next_wide, next_depth, None)),
        );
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

    let keep_ext_prefix = root_has_extended_prefix(root);
    let active_parent_handles = std::sync::atomic::AtomicUsize::new(0);
    let worker_cnt = workers.clamp(1, 8);
    if worker_cnt <= 1 {
        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
        let _bg = crate::hw_guard::BackgroundThreadPriorityGuard::enter(bg_priority);
        let mut local_state = S::Local::default();
        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
        if raw_buf.len() < SCAN_U64S {
            raw_buf.resize(SCAN_U64S, 0);
        }
        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
        let mut stack: Vec<WalkWorkItem> = Vec::with_capacity(64);
        stack.push((to_extended_wide(root).into_boxed_slice(), 0, None));
        while let Some((dir_wide, depth, rel_open)) = stack.pop() {
            visit_dir_into_sink(
                &dir_wide,
                rel_open.as_ref(),
                depth,
                keep_ext_prefix,
                opts,
                is_refs,
                vol_serial,
                bg_priority,
                &active_parent_handles,
                sink,
                &mut local_state,
                &mut raw_buf[..SCAN_U64S],
                &mut child_wide,
                &mut |item| stack.push(item),
            );
        }
        sink.merge(vec![local_state]);
        return;
    }

    let injector: Injector<WalkWorkItem> = Injector::new();
    let pending = AtomicUsize::new(1);
    injector.push((to_extended_wide(root).into_boxed_slice(), 0, None));

    let mut local_queues: Vec<Worker<WalkWorkItem>> =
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
                let act_handles = &active_parent_handles;
                scope.spawn(move || {
                    let _bg = crate::hw_guard::BackgroundThreadPriorityGuard::enter(bg_priority);
                    const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
                    let mut local_state = S::Local::default();
                    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
                    if raw_buf.len() < SCAN_U64S {
                        raw_buf.resize(SCAN_U64S, 0);
                    }
                    let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
                    let mut empty_spins = 0u32;

                    loop {
                        let task = local_q.pop().or_else(|| {
                            let peer_cnt = all_stealers.len();
                            std::iter::repeat_with(|| {
                                inj.steal_batch_and_pop(&local_q).or_else(|| {
                                    (1..peer_cnt)
                                        .map(|off| all_stealers[(wid + off) % peer_cnt].steal())
                                        .collect()
                                })
                            })
                            .find(|s| !matches!(s, Steal::Retry))
                            .and_then(Steal::success)
                        });

                        let Some((dir_wide, depth, rel_open)) = task else {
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

                        visit_dir_into_sink(
                            &dir_wide,
                            rel_open.as_ref(),
                            depth,
                            keep_ext_prefix,
                            opts,
                            is_refs,
                            vol_serial,
                            bg_priority,
                            act_handles,
                            sink,
                            &mut local_state,
                            &mut raw_buf[..SCAN_U64S],
                            &mut child_wide,
                            &mut |item| {
                                pend.fetch_add(1, Ordering::AcqRel);
                                local_q.push(item);
                            },
                        );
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
    seen_set: maint_core::FastHashSet<u128>,
    seen_ids: Vec<(u128, u64, u64)>,
}

struct ParallelStatsSink {
    compute_physical: bool,
    dedup_hardlinks: bool,
    max_tracked_file_ids: usize,
    out: std::sync::Mutex<DirStats>,
}

impl DirVisitSink for ParallelStatsSink {
    type Local = ParallelStatsLocal;

    const NEEDS_PARENT_DIR: bool = false;

    #[inline]
    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        local.stats.file_count = local.stats.file_count.saturating_add(1);
        if entry.last_write_ft > local.stats.max_write_ft {
            local.stats.max_write_ft = entry.last_write_ft;
        }
        if self.dedup_hardlinks
            && entry.file_id_128 != 0
            && entry.file_id_128 != u128::from(u64::MAX)
            && local.seen_set.len() < self.max_tracked_file_ids
        {
            if !local.seen_set.insert(entry.file_id_128) {
                local.stats.hardlink_dedup_skipped += 1;
                local.stats.hardlink_saved_bytes = local
                    .stats
                    .hardlink_saved_bytes
                    .saturating_add(entry.logical_eof);
                return;
            }
            local
                .seen_ids
                .push((entry.file_id_128, entry.logical_eof, entry.physical_bytes));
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

    fn merge(&self, mut locals: Vec<Self::Local>) {
        let mut total = DirStats::default();
        if locals.len() == 1 {
            if let Some(only) = locals.first() {
                total = only.stats;
                if !self.compute_physical {
                    total.physical_bytes = total.logical_bytes;
                }
            }
            if let Ok(mut guard) = self.out.lock() {
                *guard = total;
            }
            return;
        }
        if self.dedup_hardlinks {
            // Reuse the largest worker's hash set instead of rebuilding from scratch.
            let max_idx = locals
                .iter()
                .enumerate()
                .max_by_key(|(_, l)| l.seen_set.len())
                .map_or(0, |(idx, _)| idx);
            let mut seen_set = if max_idx < locals.len() {
                std::mem::take(&mut locals[max_idx].seen_set)
            } else {
                maint_core::FastHashSet::default()
            };
            for (idx, l) in locals.iter().enumerate() {
                total.logical_bytes = total.logical_bytes.saturating_add(l.stats.logical_bytes);
                total.physical_bytes = total.physical_bytes.saturating_add(l.stats.physical_bytes);
                total.max_write_ft = total.max_write_ft.max(l.stats.max_write_ft);
                total.file_count = total.file_count.saturating_add(l.stats.file_count);
                total.hardlink_dedup_skipped = total
                    .hardlink_dedup_skipped
                    .saturating_add(l.stats.hardlink_dedup_skipped);
                total.hardlink_saved_bytes = total
                    .hardlink_saved_bytes
                    .saturating_add(l.stats.hardlink_saved_bytes);
                if idx == max_idx {
                    continue;
                }
                for &(fid, sz, phys) in &l.seen_ids {
                    if seen_set.len() >= self.max_tracked_file_ids {
                        break;
                    }
                    if !seen_set.insert(fid) {
                        total.hardlink_dedup_skipped += 1;
                        total.hardlink_saved_bytes = total.hardlink_saved_bytes.saturating_add(sz);
                        total.logical_bytes = total.logical_bytes.saturating_sub(sz);
                        if self.compute_physical {
                            total.physical_bytes = total.physical_bytes.saturating_sub(phys);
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
            max_depth: None,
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
            max_depth: None,
        },
        workers,
        bg_priority,
        &sink,
    );
    sink.out.into_inner().unwrap_or_default()
}

impl maint_core::pal::FileSystemPort for Win32KernelFsPort {
    fn exists(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some()
    }

    fn is_dir(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some_and(|a| (a & FILE_ATTRIBUTE_DIRECTORY) != 0)
    }

    fn is_file(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some_and(|a| (a & FILE_ATTRIBUTE_DIRECTORY) == 0)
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
        let is_refs = is_refs_volume_path(path);
        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
        if raw_buf.len() < SCAN_U64S {
            raw_buf.resize(SCAN_U64S, 0);
        }
        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
        let mut out = Vec::new();
        let ok_nt =
            for_each_nt_dir_entry_with_scratch(&dir_wide, &mut raw_buf[..SCAN_U64S], |parsed| {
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
            });
        if !ok_nt {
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
                let name = crate::simd_utf16::utf16_decode_compact(&fd.cFileName[..len]);
                let child = dir.join(name.as_str());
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
