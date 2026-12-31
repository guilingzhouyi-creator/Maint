use super::super::*;

#[inline]
fn slice_is_all_zero(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<16>();
    for &arr in chunks {
        if u128::from_ne_bytes(arr) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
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
        // SAFETY: reads thread-local error immediately after failed `CreateFileW`.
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
    let mut chunk = maint_core::global_io_buffer_pool().acquire();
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
            let all_zero = slice_is_all_zero(&chunk[..nr_usize]);
            if all_zero {
                if run_start.is_none() {
                    run_start = Some(cur_off);
                }
            } else if let Some(rs) = run_start.take()
                && cur_off - rs >= min_run
            {
                zero_holes.push((rs, cur_off));
            }
            cur_off += nr_usize as u64;
        }
        if let Some(rs) = run_start
            && cur_off - rs >= min_run
        {
            zero_holes.push((rs, cur_off));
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
        // SAFETY: reads thread-local error immediately after failed `DeviceIoControl`.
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

/// Query NTFS `(dwVolumeSerialNumber, FileIndex)` via `GetFileInformationByHandle` for O(1) hardlink equivalence.
#[must_use]
pub(crate) fn query_file_identity(path: &Path) -> Option<(u32, u64)> {
    file_info(path, 0).map(|info| (info.key.volume as u32, info.key.index))
}

pub(crate) fn query_cache_links(path: &Path) -> Option<maint_core::pal::cache::FileLinks> {
    file_info(
        path,
        windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
    )
}

fn file_info(path: &Path, flags: u32) -> Option<maint_core::pal::cache::FileLinks> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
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
            flags,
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
        Some(maint_core::pal::cache::FileLinks {
            key: maint_core::pal::cache::FileKey {
                volume: u64::from(info.dwVolumeSerialNumber),
                index: fid,
            },
            count: u64::from(info.nNumberOfLinks),
        })
    } else {
        None
    }
}
