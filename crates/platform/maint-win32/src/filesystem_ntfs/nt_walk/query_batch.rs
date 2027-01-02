use super::super::*;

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

/// Input metadata for [`resolve_kernel_entry_sizes`].
#[doc(hidden)]
pub struct KernelSizeQuery<'a> {
    pub attrs: u32,
    pub reparse_tag: u32,
    pub logical_eof: u64,
    pub alloc_size: u64,
    pub compute_physical: bool,
    pub probe_wof: bool,
    pub is_refs: bool,
    pub dir_wide: &'a [u16],
    pub name_u16: &'a [u16],
}

/// Compute logical and physical sizes for a file entry returned from kernel directory query.
#[doc(hidden)]
#[inline]
pub fn resolve_kernel_entry_sizes(
    q: &KernelSizeQuery<'_>,
    child_wide: &mut Vec<u16>,
) -> (u64, u64) {
    let local_alloc = q.alloc_size.min(q.logical_eof);
    if (q.attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
        // Never hydrate offline cloud placeholders (OneDrive/iCloud/ProjFS); report only local allocated footprint.
        return (local_alloc, local_alloc);
    }
    if !q.compute_physical {
        return (q.logical_eof, q.logical_eof);
    }
    let phys = if (q.attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTR_SPARSE_U32)) != 0
        || (q.alloc_size > 0 && q.alloc_size < q.logical_eof)
    {
        local_alloc
    } else if q.probe_wof
        && !q.is_refs
        && ((q.alloc_size == 0 && q.logical_eof >= WOF_PROBE_MIN_BYTES)
            || q.reparse_tag == IO_REPARSE_TAG_WOF_U32)
    {
        append_child_extended_wide(q.dir_wide, q.name_u16, child_wide);
        get_physical_file_size_wide(child_wide).unwrap_or(q.logical_eof)
    } else {
        q.logical_eof
    };
    (q.logical_eof, phys)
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
