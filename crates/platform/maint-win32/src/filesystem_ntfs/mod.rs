use crate::constants::{
    ERROR_SHARING_VIOLATION_U32, EXT_PATH_WIDE_CAP, FILE_ATTR_CLOUD_PLACEHOLDER_MASK,
    FILE_ATTR_SPARSE_U32, IO_REPARSE_TAG_WOF_U32, KERNEL_DIR_INFO_SLAB_U64, MAX_HARDLINK_TRACK_IDS,
    NT_EXTENDED_PREFIX, NT_EXTENDED_UNC_PREFIX, NT_STATUS_BUFFER_OVERFLOW, NT_STATUS_NO_MORE_FILES,
    NT_STATUS_SUCCESS, WOF_PROBE_MIN_BYTES, is_link_or_cloud_dehydrated,
};
use crate::os_env::{OwnedWinHandle, to_wide_nul};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use std::path::{Path, PathBuf};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ID_EXTD_DIR_INFORMATION, FILE_ID_FULL_DIR_INFORMATION, FileIdExtdDirectoryInformation,
    FileIdFullDirectoryInformation, NtQueryDirectoryFileEx,
};
use windows_sys::Wdk::System::SystemServices::SL_RESTART_SCAN;
use windows_sys::Win32::Foundation::{
    ERROR_MORE_DATA, FILETIME, GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FIND_FIRST_EX_LARGE_FETCH, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    FindNextFileW, GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetDriveTypeW,
    GetFileAttributesW, GetLogicalDriveStringsW, GetVolumeInformationW, GetVolumePathNameW,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, OPEN_EXISTING, ReadFile,
    SYNCHRONIZE, SetFileAttributesW, SetFilePointerEx, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{
    FILE_ALLOCATED_RANGE_BUFFER, FILE_LEVEL_TRIM_OUTPUT, FILE_LEVEL_TRIM_RANGE,
    FILE_ZERO_DATA_INFORMATION, FSCTL_FILE_LEVEL_TRIM, FSCTL_GET_REPARSE_POINT,
    FSCTL_GET_RETRIEVAL_POINTERS, FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_SET_SPARSE,
    FSCTL_SET_ZERO_DATA, IOCTL_STORAGE_QUERY_PROPERTY,
};
use windows_sys::Win32::UI::Shell::{SHEmptyRecycleBinW, SHQUERYRBINFO, SHQueryRecycleBinW};

const DRIVE_FIXED_U32: u32 = 3;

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

#[inline]
fn finalize_search_wildcard(out: &mut Vec<u16>) {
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

/// Write NUL-terminated Win32 `FindFirstFileExW` wildcard (`\\?\<dir>\*`) into caller scratch buffer.
#[inline]
pub fn to_win32_search_pattern_into(dir: &Path, out: &mut Vec<u16>) {
    to_extended_wide_into(dir, out);
    finalize_search_wildcard(out);
}

#[inline]
fn append_search_wildcard_from_wide(dir_wide_nul: &[u16], out: &mut Vec<u16>) {
    out.clear();
    out.extend_from_slice(dir_wide_nul);
    finalize_search_wildcard(out);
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
    if prefix_len > 0 && !out.ends_with(&[b'\\' as u16]) {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(child_u16);
    out.push(0);
}

/// Convert NUL-terminated UTF-16 `\\?\` or `\\?\UNC\` slice back into display `PathBuf`.
#[doc(hidden)]
pub fn wide_to_display_path(dir_wide_nul: &[u16], keep_ext_prefix: bool) -> PathBuf {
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

/// Prefix `path` with `\\?\` when it approaches or exceeds `MAX_PATH` so `std::fs` calls remain safe on deep trees.
pub(crate) fn extended_path_if_long(path: &Path) -> std::borrow::Cow<'_, Path> {
    let raw = path.to_string_lossy();
    if raw.starts_with(NT_EXTENDED_PREFIX) || raw.len() < 240 {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut wide = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut wide);
    std::borrow::Cow::Owned(wide_to_display_path(&wide, true))
}

/// Query `symlink_metadata` transparently supporting `>260`-character unprefixed Windows paths.
#[inline]
pub(crate) fn symlink_metadata_long_safe(path: &Path) -> std::io::Result<std::fs::Metadata> {
    let eff = extended_path_if_long(path);
    match std::fs::symlink_metadata(eff.as_ref()) {
        Ok(m) => Ok(m),
        Err(e) if matches!(eff, std::borrow::Cow::Borrowed(_)) => {
            let mut wide = maint_core::global_u16_scratch_pool().acquire();
            to_extended_wide_into(path, &mut wide);
            let ext_p = wide_to_display_path(&wide, true);
            std::fs::symlink_metadata(&ext_p).map_err(|_| e)
        }
        Err(e) => Err(e),
    }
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
    pub max_depth: Option<usize>,
}

impl Default for KernelDirScanOpts {
    fn default() -> Self {
        Self {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            max_tracked_file_ids: MAX_HARDLINK_TRACK_IDS,
            max_depth: None,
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

/// Convert a Win32 `FILETIME` (100ns ticks since 1601-01-01) to [`maint_core::UtcTimestamp`].
#[inline]
#[must_use]
pub fn filetime_to_datetime_utc(ft: u64) -> maint_core::UtcTimestamp {
    const TICKS_PER_SEC: i64 = 10_000_000;
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return maint_core::UtcTimestamp::UNIX_EPOCH;
    }
    let total_ticks = i64::try_from(ft).unwrap_or(i64::MAX);
    let secs = total_ticks / TICKS_PER_SEC - EPOCH_DIFF_SECS;
    let nanos = ((total_ticks % TICKS_PER_SEC) * 100) as u32;
    maint_core::UtcTimestamp::from_timestamp(secs, nanos)
        .unwrap_or(maint_core::UtcTimestamp::UNIX_EPOCH)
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

static VOLUME_SERIAL_CACHE: [std::sync::atomic::AtomicU64; 26] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 26];

/// Query NTFS/ReFS `dwVolumeSerialNumber` for the volume hosting `path` (`0` if unavailable),
/// caching fixed-drive results atomically to eliminate repeated `GetVolumeInformationW` calls.
#[must_use]
pub fn query_volume_serial(path: &Path) -> u32 {
    let Some(drv_root) = normalized_drive_root_upper(path) else {
        return 0;
    };
    let cache_slot = drv_root
        .as_bytes()
        .first()
        .copied()
        .and_then(|b| b.is_ascii_uppercase().then_some(usize::from(b - b'A')));
    if let Some(slot) = cache_slot {
        let cached = VOLUME_SERIAL_CACHE[slot].load(std::sync::atomic::Ordering::Relaxed);
        if (cached >> 32) == 1 {
            return cached as u32;
        }
    }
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
    let out = if ok { serial } else { 0 };
    if let (true, Some(slot)) = (ok && out != 0, cache_slot) {
        VOLUME_SERIAL_CACHE[slot].store(
            (1u64 << 32) | u64::from(out),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    out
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
    // SAFETY: `GetLastError` reads thread-local error immediately after `DeviceIoControl`.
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

/// Minimum on-disk savings delta (bytes) treated as NTFS/WOF-compressed when file attributes omit `FILE_ATTRIBUTE_COMPRESSED`.
const WOF_SIGNIFICANT_SAVINGS_DELTA_BYTES: u64 = 4096;

/// Direct child metadata returned from a single Win32 `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)` pass.
#[derive(Debug, Clone)]
pub struct Win32TopLevelEntry {
    pub name: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub write_ft: u64,
}

/// Enumerate direct non-reparse children of `dir` without issuing per-file `stat` syscalls.
#[inline]
fn to_wide_nul_into(s: &str, out: &mut Vec<u16>) {
    out.clear();
    out.extend(s.encode_utf16());
    out.push(0);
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
    pub depth: usize,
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

#[inline]
fn u16_eq_ascii_icase(slice: &[u16], ascii: &str) -> bool {
    let ab = ascii.as_bytes();
    if slice.len() != ab.len() {
        return false;
    }
    slice
        .iter()
        .zip(ab.iter())
        .all(|(&w, &b)| w <= 0x7F && (w as u8).eq_ignore_ascii_case(&b))
}

impl KernelEntryRef<'_> {
    /// Zero-allocation case-insensitive ASCII exact comparison against `self.name_u16`.
    #[inline]
    #[must_use]
    pub fn name_eq_ascii_icase(&self, ascii: &str) -> bool {
        u16_eq_ascii_icase(self.name_u16, ascii)
    }

    /// Convert `name_u16` to a native `OsString` without requiring callers to import `std::os::windows`.
    #[inline]
    #[must_use]
    pub fn name_os_string(&self) -> std::ffi::OsString {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(self.name_u16)
    }

    /// Materialize `parent_dir.join(name_u16)` without leaking `std::os::windows` into upper crates.
    #[inline]
    #[must_use]
    pub fn full_path(&self) -> PathBuf {
        self.parent_dir.join(self.name_os_string())
    }

    /// Zero-allocation case-insensitive ASCII prefix check against `self.name_u16`.
    #[inline]
    #[must_use]
    pub fn name_starts_with_ascii_icase(&self, prefix: &str) -> bool {
        let pb = prefix.as_bytes();
        self.name_u16.len() >= pb.len() && u16_eq_ascii_icase(&self.name_u16[..pb.len()], prefix)
    }

    /// Zero-allocation case-insensitive ASCII suffix check against `self.name_u16`.
    #[inline]
    #[must_use]
    pub fn name_ends_with_ascii_icase(&self, suffix: &str) -> bool {
        let sb = suffix.as_bytes();
        self.name_u16.len() >= sb.len()
            && u16_eq_ascii_icase(&self.name_u16[self.name_u16.len() - sb.len()..], suffix)
    }

    /// Zero-allocation case-insensitive extension match (pass extension without leading `.`).
    #[inline]
    #[must_use]
    pub fn ext_eq_ascii_icase(&self, ext_no_dot: &str) -> bool {
        let eb = ext_no_dot.as_bytes();
        if eb.is_empty() || self.name_u16.len() <= eb.len() + 1 {
            return false;
        }
        let dot_pos = self.name_u16.len() - eb.len() - 1;
        self.name_u16[dot_pos] == u16::from(b'.')
            && u16_eq_ascii_icase(&self.name_u16[dot_pos + 1..], ext_no_dot)
    }

    /// Fast 64-bit FNV-1a hash of `parent_dir` raw OS bytes for zero-alloc memoization tables.
    #[inline]
    #[must_use]
    pub fn parent_path_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in self.parent_dir.as_os_str().as_encoded_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^ ((self.parent_dir.as_os_str().len() as u64) << 40)
    }

    /// Materialize the parent directory [`PathBuf`] from `parent_wide` (used on match when `NEEDS_PARENT_DIR = false`).
    #[inline]
    #[must_use]
    pub fn materialize_parent_dir(&self) -> PathBuf {
        if !self.parent_dir.as_os_str().is_empty() {
            return self.parent_dir.to_path_buf();
        }
        wide_to_display_path(self.parent_wide, false)
    }

    /// Materialize the full child path [`PathBuf`] (`parent_wide \ name_u16`) only when needed on a hit.
    #[inline]
    #[must_use]
    pub fn materialize_child_path(&self) -> PathBuf {
        use std::os::windows::ffi::OsStringExt as _;
        let mut p = self.materialize_parent_dir();
        p.push(std::ffi::OsString::from_wide(self.name_u16));
        p
    }
}

/// Zero-cost monomorphizable visitor sink for [`walk_kernel_tree_with`].
pub trait DirVisitSink: Sync {
    type Local: Default + Send;

    /// Set `false` when the visitor never inspects `KernelEntryRef::parent_dir`, skipping per-directory UTF-16 -> `PathBuf` decoding.
    const NEEDS_PARENT_DIR: bool = true;

    fn should_enter_dir(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) -> bool {
        true
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>);

    fn merge(&self, locals: Vec<Self::Local>);
}

#[inline]
fn query_win32_attrs(path: &Path) -> Option<u32> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let mut wide = maint_core::global_u16_scratch_pool().acquire();
    to_extended_wide_into(path, &mut wide);
    // SAFETY: `wide` is NUL-terminated UTF-16 path.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    (attrs != INVALID_FILE_ATTRIBUTES).then_some(attrs)
}

/// Read-only `maint_core::pal::FileSystemPort` backed directly by `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation`),
/// providing single-pass `physical_bytes`, `file_attributes`, `file_id_128`, and `modified_utc` without secondary stats.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32KernelFsPort;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileExtentSlice {
    pub vcn: i64,
    pub lcn: i64,
    pub cluster_count: i64,
}

pub use maint_core::platform_dto::VolumeSpaceInfo;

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

mod nt_walk;
mod ops;
mod quarantine_transfer;
mod staging_sweep;
mod wof_sparse;

pub use nt_walk::*;
pub use ops::*;
pub use quarantine_transfer::*;
pub use staging_sweep::sweep_staging_win32;
use wof_sparse::get_physical_file_size_wide;
pub use wof_sparse::*;
