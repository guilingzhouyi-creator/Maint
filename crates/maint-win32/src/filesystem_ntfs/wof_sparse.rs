use super::*;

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

/// Probe whether the underlying physical drive for `path` reports a seek penalty (rotational HDD = `true`, SSD/NVMe = `false`).
#[must_use]
pub fn is_rotational_disk(path: &Path) -> Option<bool> {
    use std::sync::atomic::{AtomicU8, Ordering};
    // 0 = uncached, 1 = Some(false), 2 = Some(true), 3 = None
    static ROTATIONAL_CACHE: [AtomicU8; 26] = [const { AtomicU8::new(0) }; 26];
    let abs = std::path::absolute(path).ok()?;
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let bytes = clean.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drv_upper = (bytes[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    match ROTATIONAL_CACHE[slot].load(Ordering::Relaxed) {
        1 => return Some(false),
        2 => return Some(true),
        3 => return None,
        _ => {}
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
    let encoded = match res {
        Some(false) => 1,
        Some(true) => 2,
        None => 3,
    };
    ROTATIONAL_CACHE[slot].store(encoded, Ordering::Relaxed);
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

/// True when two open Win32 file handles map all physical clusters to identical allocated LCNs (already ReFS CoW cloned).
#[must_use]
pub(crate) fn handles_share_same_extents(
    a: windows_sys::Win32::Foundation::HANDLE,
    b: windows_sys::Win32::Foundation::HANDLE,
) -> bool {
    const EXTENT_COMPARE_CAP: usize = 1024;
    let Some(ext_a) = query_handle_extents_lcns(a, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a.is_empty() || ext_a.len() >= EXTENT_COMPARE_CAP {
        return false;
    }
    let Some(ext_b) = query_handle_extents_lcns(b, EXTENT_COMPARE_CAP) else {
        return false;
    };
    if ext_a != ext_b {
        return false;
    }
    ext_a.iter().any(|e| e.lcn >= 0)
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
    use std::sync::atomic::{AtomicU64, Ordering};
    static CLUSTER_CACHE: [AtomicU64; 26] = [const { AtomicU64::new(0) }; 26];
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = clean.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return 4096;
    }
    let drv_upper = (b[0] as char).to_ascii_uppercase();
    let slot = (drv_upper as u8 - b'A') as usize;
    let cached = CLUSTER_CACHE[slot].load(Ordering::Relaxed);
    if cached > 0 {
        return cached;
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
        CLUSTER_CACHE[slot].store(val, Ordering::Relaxed);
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

const UNBUFFERED_CHUNK_BYTES: usize = 256 * 1024;
const UNBUFFERED_ALIGN_BYTES: usize = 4096;

struct PageAlignedChunk {
    ptr: std::ptr::NonNull<u8>,
    layout: std::alloc::Layout,
}

// SAFETY: `PageAlignedChunk` uniquely owns its 4 KiB-aligned 256 KiB heap buffer and has no thread affinity.
unsafe impl Send for PageAlignedChunk {}

static ALIGNED_CHUNK_POOL: std::sync::OnceLock<std::sync::Mutex<Vec<PageAlignedChunk>>> =
    std::sync::OnceLock::new();

impl PageAlignedChunk {
    fn acquire() -> std::io::Result<Self> {
        if let Ok(mut guard) = ALIGNED_CHUNK_POOL
            .get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(8)))
            .lock()
        {
            if let Some(chunk) = guard.pop() {
                return Ok(chunk);
            }
        }
        Self::new()
    }

    fn release(chunk: Self) {
        if let Ok(mut guard) = ALIGNED_CHUNK_POOL
            .get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(8)))
            .lock()
        {
            if guard.len() < 8 {
                guard.push(chunk);
            }
        }
    }

    fn new() -> std::io::Result<Self> {
        let layout =
            std::alloc::Layout::from_size_align(UNBUFFERED_CHUNK_BYTES, UNBUFFERED_ALIGN_BYTES)
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad align layout")
                })?;
        // SAFETY: `layout` has non-zero size (256 KiB) and power-of-two alignment (4096).
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(ptr) = std::ptr::NonNull::new(raw) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "failed to allocate 4 KiB-aligned unbuffered read buffer",
            ));
        };
        Ok(Self { ptr, layout })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `UNBUFFERED_CHUNK_BYTES` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), UNBUFFERED_CHUNK_BYTES) }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to uniquely owned `UNBUFFERED_CHUNK_BYTES` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), UNBUFFERED_CHUNK_BYTES) }
    }
}

impl Drop for PageAlignedChunk {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` in `PageAlignedChunk::new`.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// Cache-bypassing sequential Win32 reader (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN`)
/// backed by a pooled 4 KiB-aligned 256 KiB heap slab so bulk dedup hashing never evicts hot Standby pages.
pub struct UnbufferedSequentialReader {
    handle: OwnedWinHandle,
    buf: Option<PageAlignedChunk>,
    valid: usize,
    pos: usize,
    eof: bool,
}

impl Drop for UnbufferedSequentialReader {
    fn drop(&mut self) {
        if let Some(chunk) = self.buf.take() {
            PageAlignedChunk::release(chunk);
        }
    }
}

impl std::fmt::Debug for UnbufferedSequentialReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnbufferedSequentialReader")
            .field("valid", &self.valid)
            .field("pos", &self.pos)
            .field("eof", &self.eof)
            .finish()
    }
}

impl std::io::Read for UnbufferedSequentialReader {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.valid {
            if self.eof {
                return Ok(0);
            }
            let Some(chunk) = self.buf.as_mut() else {
                return Ok(0);
            };
            let mut got = 0u32;
            let raw_buf = chunk.as_mut_slice();
            // SAFETY: `raw_buf` is 4 KiB aligned and `UNBUFFERED_CHUNK_BYTES` (256 KiB, multiple of 4 KiB),
            // satisfying `FILE_FLAG_NO_BUFFERING` sector alignment requirements.
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    raw_buf.as_mut_ptr(),
                    raw_buf.len() as u32,
                    &mut got,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if got == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.valid = (got as usize).min(raw_buf.len());
            self.pos = 0;
        }
        let Some(chunk) = self.buf.as_ref() else {
            return Ok(0);
        };
        let avail = self.valid - self.pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&chunk.as_slice()[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Open a read-only stream with `FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN` and
/// `IoPriorityHintVeryLow` to prevent polluting the OS Standby File Cache during cold bulk scans.
pub fn open_unbuffered_sequential_reader(
    path: &Path,
) -> std::io::Result<UnbufferedSequentialReader> {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;
    let buf = PageAlignedChunk::acquire()?;
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is NUL-terminated extended UTF-16 path; opens read-only unbuffered stream.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        PageAlignedChunk::release(buf);
        return Err(std::io::Error::last_os_error());
    }
    let handle = OwnedWinHandle(h);
    let _ = crate::hw_guard::apply_handle_very_low_io_priority(handle.0);
    Ok(UnbufferedSequentialReader {
        handle,
        buf: Some(buf),
        valid: 0,
        pos: 0,
        eof: false,
    })
}

#[inline]
pub(super) fn get_physical_file_size_wide(wide_nul: &[u16]) -> Option<u64> {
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
    let mut w = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut w);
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
    if crate::wof::query_handle_wof_algo(h).is_some() {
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
            let all_zero = slice_is_all_zero(&chunk[..nr_usize]);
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

/// Query NTFS `FILE_ATTRIBUTE_SPARSE_FILE` flag on `path` without spawning `fsutil.exe`.
#[must_use]
pub fn query_file_sparse_flag(path: &Path) -> Option<bool> {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.file_attributes() & FILE_ATTR_SPARSE_U32) != 0)
}

/// Sampled hardlink sharing indicator (`BY_HANDLE_FILE_INFORMATION::nNumberOfLinks > 1`) for CAS-linked trees (`pnpm`/`uv`).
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
    const MAX_SAMPLE_DEPTH: usize = 256;
    let cap = max_samples.clamp(4, 128);
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if out.sampled_files >= cap {
            break;
        }
        let dir_fs = extended_path_if_long(&dir);
        let Ok(rd) = std::fs::read_dir(dir_fs.as_ref()) else {
            continue;
        };
        for ent in rd.flatten() {
            if out.sampled_files >= cap {
                break;
            }
            let p = ent.path();
            let Ok(meta) = symlink_metadata_long_safe(&p) else {
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_SAMPLE_DEPTH {
                    stack.push((p, depth + 1));
                }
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
