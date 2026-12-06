use std::path::{Path, PathBuf};

use crate::filesystem_ntfs::{
    is_file_locked, is_ntfs_or_wof_compressed_with_attrs, is_refs_volume_path, to_extended_wide,
};
use crate::os_env::{cached_system_root, to_wide_nul, OwnedWinHandle};
use maint_core::error::{MaintError, Result};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_COMPRESSION_NOT_BENEFICIAL, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationByHandleW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FILE_PROVIDER_CURRENT_VERSION, FILE_PROVIDER_EXTERNAL_INFO_V1, FSCTL_DELETE_EXTERNAL_BACKING,
    FSCTL_GET_EXTERNAL_BACKING, FSCTL_SET_EXTERNAL_BACKING, WOF_CURRENT_VERSION, WOF_EXTERNAL_INFO,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

pub(crate) const WOF_PROVIDER_FILE: u32 = 2;
const FILE_PROVIDER_COMPRESSION_XPRESS4K: u32 = 0;
const FILE_PROVIDER_COMPRESSION_LZX: u32 = 1;
const FILE_PROVIDER_COMPRESSION_XPRESS8K: u32 = 2;
const FILE_PROVIDER_COMPRESSION_XPRESS16K: u32 = 3;
/// CompactGUI-aligned default cluster-worthwhile minimum (32 KiB) for WOF compression.
pub const DEFAULT_LZX_MIN_BYTES: u64 = 32_768;
/// Default Shannon entropy upper bound (`bits/byte`, max `8.0`): files at or above are skipped before WOF IOCTL.
pub const DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD: f64 = 7.6;

/// Supported Windows Overlay Filter (`wof.sys`) file compression algorithms (`FSCTL_SET_EXTERNAL_BACKING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WofAlgorithm {
    /// Fast random-read decompression (`XPRESS4K`), lowest CPU overhead for frequently read files.
    Xpress4k,
    /// Balanced speed & ratio (`XPRESS8K`), optimal default for active dev/tool caches.
    Xpress8k,
    /// Higher ratio with modest chunk size (`XPRESS16K`).
    Xpress16k,
    /// Highest density compression (`LZX`), optimal for cold logs & archived session data.
    #[default]
    Lzx,
}

impl WofAlgorithm {
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Xpress4k => FILE_PROVIDER_COMPRESSION_XPRESS4K,
            Self::Xpress8k => FILE_PROVIDER_COMPRESSION_XPRESS8K,
            Self::Xpress16k => FILE_PROVIDER_COMPRESSION_XPRESS16K,
            Self::Lzx => FILE_PROVIDER_COMPRESSION_LZX,
        }
    }

    #[must_use]
    pub fn from_name(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xpress4k" => Self::Xpress4k,
            "xpress8k" => Self::Xpress8k,
            "xpress16k" => Self::Xpress16k,
            _ => Self::Lzx,
        }
    }

    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            FILE_PROVIDER_COMPRESSION_XPRESS4K => Some(Self::Xpress4k),
            FILE_PROVIDER_COMPRESSION_LZX => Some(Self::Lzx),
            FILE_PROVIDER_COMPRESSION_XPRESS8K => Some(Self::Xpress8k),
            FILE_PROVIDER_COMPRESSION_XPRESS16K => Some(Self::Xpress16k),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xpress4k => "Xpress4k",
            Self::Xpress8k => "Xpress8k",
            Self::Xpress16k => "Xpress16k",
            Self::Lzx => "Lzx",
        }
    }
}

/// Real WOF / NTFS backing status returned by `FSCTL_GET_EXTERNAL_BACKING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WofBackingState {
    Uncompressed,
    WofBacked(WofAlgorithm),
    OtherCompressedOrSparse,
}

/// True when `path` is a `.db` / `.sqlite` / `.sqlite3` database that has active `-wal`/`-shm`/`-journal`
/// sidecars or an active OS handle lock (making in-place WOF compression unsafe or prone to thrashing).
#[must_use]
pub fn sqlite_has_active_sidecar(path: &Path) -> bool {
    let is_db = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        });
    if !is_db {
        return false;
    }
    let raw = path.as_os_str().to_string_lossy();
    for sfx in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{raw}{sfx}"));
        if sidecar.exists() {
            return true;
        }
    }
    is_file_locked(path)
}

const LZX_SKIP_EXTENSIONS: &[&str] = &[
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "avif",
    "mp4",
    "mkv",
    "webm",
    "avi",
    "mov",
    "mp3",
    "aac",
    "flac",
    "ogg",
    "opus",
    "zip",
    "7z",
    "rar",
    "gz",
    "zst",
    "xz",
    "bz2",
    "br",
    "woff2",
    "pdf",
    "sqlite-wal",
    "db-wal",
    "sqlite-shm",
    "db-shm",
];

/// CompactGUI-aligned prefilter: skip `< min_bytes`, compressed/sparse/reparse files, and high-entropy extensions.
#[must_use]
pub fn should_skip_lzx_file(path: &Path, len: u64, file_attrs: u32, min_bytes: u64) -> bool {
    if len < min_bytes
        || (file_attrs
            & (FILE_ATTRIBUTE_REPARSE_POINT
                | crate::constants::FILE_ATTR_COMPRESSED_U32
                | crate::constants::FILE_ATTR_SPARSE_U32
                | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK))
            != 0
    {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if LZX_SKIP_EXTENSIONS
            .iter()
            .any(|skip| ext.eq_ignore_ascii_case(skip))
        {
            return true;
        }
    }
    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
        if maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES
            .iter()
            .any(|sfx| fname.ends_with(sfx))
        {
            return true;
        }
    }
    false
}

fn window_shannon_entropy(slice: &[u8]) -> f64 {
    if slice.is_empty() {
        return 0.0;
    }
    let mut hist = [0u32; 256];
    for &b in slice {
        hist[usize::from(b)] += 1;
    }
    let inv = 1.0 / (slice.len() as f64);
    let mut entropy = 0.0f64;
    for &cnt in &hist {
        if cnt > 0 {
            let p = (cnt as f64) * inv;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Compute bounded zero-heap-allocation Shannon entropy (`0.0..=8.0` bits/byte) by sampling
/// up to 3 windows (`4 KiB` head + `4 KiB` mid + `4 KiB` tail) of `path`.
/// Returns `(combined_entropy, max_window_entropy)`.
#[must_use]
pub fn sample_shannon_entropy_windows(path: &Path, len: u64) -> Option<(f64, f64)> {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 {
        return Some((0.0, 0.0));
    }
    let mut f = crate::filesystem_ntfs::open_file_sequential_read(path).ok()?;
    let mut hist = [0u32; 256];
    let mut buf = [0u8; 4096];
    let mut total = 0usize;

    let n1 = f.read(&mut buf).ok()?;
    for &b in &buf[..n1] {
        hist[usize::from(b)] += 1;
    }
    total += n1;
    let mut max_win = window_shannon_entropy(&buf[..n1]);

    if len >= 16_384 {
        let mid = (len / 2).saturating_sub(2048);
        if f.seek(SeekFrom::Start(mid)).is_ok() {
            if let Ok(n2) = f.read(&mut buf) {
                for &b in &buf[..n2] {
                    hist[usize::from(b)] += 1;
                }
                total += n2;
                max_win = max_win.max(window_shannon_entropy(&buf[..n2]));
            }
        }
    }
    if len >= 32_768 {
        let tail = len.saturating_sub(4096);
        if f.seek(SeekFrom::Start(tail)).is_ok() {
            if let Ok(n3) = f.read(&mut buf) {
                for &b in &buf[..n3] {
                    hist[usize::from(b)] += 1;
                }
                total += n3;
                max_win = max_win.max(window_shannon_entropy(&buf[..n3]));
            }
        }
    }
    if total == 0 {
        return None;
    }
    let inv = 1.0 / (total as f64);
    let mut entropy = 0.0f64;
    for &cnt in &hist {
        if cnt > 0 {
            let p = (cnt as f64) * inv;
            entropy -= p * p.log2();
        }
    }
    Some((entropy, max_win))
}

/// Compute bounded zero-heap-allocation combined Shannon entropy (`0.0..=8.0` bits/byte).
#[must_use]
pub fn sample_shannon_entropy(path: &Path, len: u64) -> Option<f64> {
    sample_shannon_entropy_windows(path, len).map(|(c, _)| c)
}

/// CompactGUI-aligned prefilter augmented with bounded 3-window Shannon entropy + SQLite WAL/lock safety checks.
#[must_use]
pub fn should_skip_wof_file_with_entropy(
    path: &Path,
    len: u64,
    file_attrs: u32,
    min_bytes: u64,
    entropy_threshold: Option<f64>,
) -> bool {
    if should_skip_lzx_file(path, len, file_attrs, min_bytes) || sqlite_has_active_sidecar(path) {
        return true;
    }
    if len >= 65_536 {
        if let Some(th) = entropy_threshold {
            if let Some((combined, max_win)) = sample_shannon_entropy_windows(path, len) {
                let strict_tail = (th + 0.2).min(7.92);
                if combined >= th || (max_win >= strict_tail && combined >= th - 0.8) {
                    return true;
                }
            }
        }
    }
    false
}

/// Read-only probe checking whether Windows CompactOS (`HKLM\SYSTEM\Setup\Compact == 1` or `notepad.exe` WOF backing) is active.
#[must_use]
pub fn query_compact_os_status() -> Option<bool> {
    if let Ok(hklm) = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(crate::constants::REG_SETUP_COMPACT_SUBKEY)
    {
        if let Ok(v) = hklm.get_value::<u32, _>("Compact") {
            return Some(v != 0);
        }
    }
    let probe_bin = cached_system_root().join(r"System32\notepad.exe");
    probe_bin
        .exists()
        .then(|| crate::filesystem_ntfs::is_ntfs_or_wof_compressed(&probe_bin))
}

#[repr(C)]
struct WofFileProviderInput {
    wof: WOF_EXTERNAL_INFO,
    provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

/// Summary metrics for an in-process WOF LZX tree compression pass.
#[derive(Debug, Clone, Copy, Default)]
pub struct LzxCompressSummary {
    pub files_scanned: u64,
    pub files_compressed: u64,
    pub files_skipped: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

impl LzxCompressSummary {
    /// Bytes reclaimed on disk across compressed files.
    #[must_use]
    pub fn bytes_saved(self) -> u64 {
        self.bytes_before.saturating_sub(self.bytes_after)
    }
}

fn compressed_file_size(path: &Path) -> u64 {
    crate::filesystem_ntfs::get_physical_file_size(path)
        .unwrap_or_else(|| std::fs::metadata(path).map_or(0, |m| m.len()))
}

/// Query `FSCTL_QUERY_PERSISTENT_VOLUME_STATE` to detect Windows Dev Drive (`DEV_VOLUME = 0x2000`).
/// Returns `None` when volume device/IOCTL access is restricted or unsupported under current privileges.
#[must_use]
pub fn query_is_persistent_dev_volume(path: &Path) -> Option<bool> {
    const FSCTL_QUERY_PERSISTENT_VOLUME_STATE_IOCTL: u32 = 0x0009_023C;
    const PERSISTENT_VOLUME_STATE_DEV_VOLUME: u32 = 0x0000_2000;
    #[repr(C)]
    #[derive(Default)]
    struct FileFsPersistentVolumeInfo {
        volume_flags: u32,
        flag_mask: u32,
        version: u32,
        reserved: u32,
    }
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    let target: PathBuf = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        PathBuf::from(format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase()))
    } else {
        path.to_path_buf()
    };
    let wide = to_wide_nul(&target);
    // SAFETY: attribute-only volume open + fallback directory open avoids requesting raw data read privileges.
    let mut h = unsafe {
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
    if h == INVALID_HANDLE_VALUE {
        let wide_dir = to_extended_wide(path);
        // SAFETY: fallback read-attributes handle on mount directory if volume device path was refused.
        h = unsafe {
            CreateFileW(
                wide_dir.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
    }
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let mut in_buf = FileFsPersistentVolumeInfo {
        version: 1,
        ..Default::default()
    };
    let mut out_buf = FileFsPersistentVolumeInfo::default();
    let mut bytes_ret = 0u32;
    // SAFETY: initialized input/output structs passed by valid size to `DeviceIoControl`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_QUERY_PERSISTENT_VOLUME_STATE_IOCTL,
            (&mut in_buf as *mut FileFsPersistentVolumeInfo).cast(),
            std::mem::size_of::<FileFsPersistentVolumeInfo>() as u32,
            (&mut out_buf as *mut FileFsPersistentVolumeInfo).cast(),
            std::mem::size_of::<FileFsPersistentVolumeInfo>() as u32,
            &mut bytes_ret,
            std::ptr::null_mut(),
        ) != 0
    };
    ok.then_some((out_buf.volume_flags & PERSISTENT_VOLUME_STATE_DEV_VOLUME) != 0)
}

/// Query filesystem name and volume flags directly via an open handle (`GetVolumeInformationByHandleW`).
pub fn query_volume_fs_flags_by_handle(path: &Path) -> Option<(String, u32)> {
    let wide = to_extended_wide(path);
    // SAFETY: read-only handle open with `FILE_FLAG_BACKUP_SEMANTICS` for files or directories.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = OwnedWinHandle(h);
    let mut fs_buf = [0u16; 64];
    let mut flags = 0u32;
    // SAFETY: valid open handle and initialized output buffers.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            h,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        ) != 0
    };
    if !ok {
        return None;
    }
    let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
    Some((String::from_utf16_lossy(&fs_buf[..end]), flags))
}

/// Full 20-byte `FSCTL_{GET,SET}_EXTERNAL_BACKING` payload (`WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct WofBackingQueryOut {
    pub(crate) wof: WOF_EXTERNAL_INFO,
    pub(crate) provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

fn query_handle_wof_algo(h: windows_sys::Win32::Foundation::HANDLE) -> Option<WofAlgorithm> {
    let mut out = WofBackingQueryOut::default();
    let mut ret = 0u32;
    // SAFETY: valid handle & 20-byte `WOF_EXTERNAL_INFO + FILE_PROVIDER_EXTERNAL_INFO_V1` output buffer.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_GET_EXTERNAL_BACKING,
            std::ptr::null(),
            0,
            (&raw mut out).cast(),
            std::mem::size_of::<WofBackingQueryOut>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        ) != 0
    };
    if ok
        && ret >= std::mem::size_of::<WofBackingQueryOut>() as u32
        && out.wof.Provider == WOF_PROVIDER_FILE
    {
        WofAlgorithm::from_raw(out.provider.Algorithm)
    } else {
        None
    }
}

fn is_handle_wof_backed(h: windows_sys::Win32::Foundation::HANDLE) -> bool {
    query_handle_wof_algo(h).is_some()
}

/// Query exact WOF/NTFS backing state of `path` using `FSCTL_GET_EXTERNAL_BACKING`.
#[must_use]
pub fn query_wof_backing_state(path: &Path) -> WofBackingState {
    use std::os::windows::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return WofBackingState::Uncompressed;
    };
    let attrs = meta.file_attributes();
    if (attrs
        & (crate::constants::FILE_ATTR_COMPRESSED_U32 | crate::constants::FILE_ATTR_SPARSE_U32))
        != 0
    {
        return WofBackingState::OtherCompressedOrSparse;
    }
    let wide = to_extended_wide(path);
    // SAFETY: read-attributes handle query without modifying file contents or triggering decompression.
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
    if h == INVALID_HANDLE_VALUE {
        return WofBackingState::Uncompressed;
    }
    let _guard = OwnedWinHandle(h);
    query_handle_wof_algo(h).map_or(WofBackingState::Uncompressed, WofBackingState::WofBacked)
}

/// Measured result of WOF file compression with optional low-gain automatic reversion (`FSCTL_DELETE_EXTERNAL_BACKING`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WofCompressOutcome {
    pub compressed: bool,
    pub reverted_low_gain: bool,
    pub before_phys: u64,
    pub after_phys: u64,
    pub saved_bytes: u64,
    pub savings_pct: f64,
}

/// Apply native NTFS/WOF file backing compression via `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` using [`WofAlgorithm`].
///
/// Returns `Ok(true)` when newly compressed, `Ok(false)` when already compressed, locked, active WAL SQLite,
/// not beneficial, or unsupported on the underlying filesystem.
pub fn compress_file_wof(path: &Path, algo: WofAlgorithm) -> Result<bool> {
    Ok(compress_file_wof_measured(path, algo, None)?.compressed)
}

/// Apply WOF compression and measure physical savings; when `min_savings_pct` is set and achieved
/// percentage falls below it, revert external backing via `FSCTL_DELETE_EXTERNAL_BACKING`.
pub fn compress_file_wof_measured(
    path: &Path,
    algo: WofAlgorithm,
    min_savings_pct: Option<f64>,
) -> Result<WofCompressOutcome> {
    if sqlite_has_active_sidecar(path) || is_file_locked(path) {
        return Ok(WofCompressOutcome::default());
    }
    let before_phys = compressed_file_size(path);
    let wide = to_extended_wide(path);
    // SAFETY: `wide` is NUL-terminated extended path; read+write access required for `FSCTL_SET_EXTERNAL_BACKING`.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: captures Win32 open error for diagnostics.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "CreateFileW(WOF)",
            code,
            detail: path.display().to_string(),
        });
    }
    let _guard = OwnedWinHandle(h);
    if is_handle_wof_backed(h) {
        return Ok(WofCompressOutcome {
            before_phys,
            after_phys: before_phys,
            ..Default::default()
        });
    }

    let input = WofFileProviderInput {
        wof: WOF_EXTERNAL_INFO {
            Version: WOF_CURRENT_VERSION,
            Provider: WOF_PROVIDER_FILE,
        },
        provider: FILE_PROVIDER_EXTERNAL_INFO_V1 {
            Version: FILE_PROVIDER_CURRENT_VERSION,
            Algorithm: algo.as_raw(),
            Flags: 0,
        },
    };
    let mut bytes_returned = 0u32;
    // SAFETY: `input` is `#[repr(C)]` matching `WOF_EXTERNAL_INFO` + `FILE_PROVIDER_EXTERNAL_INFO_V1`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_EXTERNAL_BACKING,
            (&raw const input).cast(),
            std::mem::size_of::<WofFileProviderInput>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        let after_phys = compressed_file_size(path);
        let saved_bytes = before_phys.saturating_sub(after_phys);
        let savings_pct = if before_phys > 0 {
            (saved_bytes as f64 / before_phys as f64) * 100.0
        } else {
            0.0
        };
        if let Some(min_pct) = min_savings_pct {
            if before_phys > 0 && savings_pct < min_pct {
                let mut del_ret = 0u32;
                // SAFETY: `h` has RW access; removes newly attached low-gain external backing cleanly.
                let _ = unsafe {
                    DeviceIoControl(
                        h,
                        FSCTL_DELETE_EXTERNAL_BACKING,
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut del_ret,
                        std::ptr::null_mut(),
                    )
                };
                return Ok(WofCompressOutcome {
                    compressed: false,
                    reverted_low_gain: true,
                    before_phys,
                    after_phys,
                    saved_bytes: 0,
                    savings_pct,
                });
            }
        }
        return Ok(WofCompressOutcome {
            compressed: true,
            reverted_low_gain: false,
            before_phys,
            after_phys,
            saved_bytes,
            savings_pct,
        });
    }
    // SAFETY: immediately captures IOCTL failure status.
    let code = unsafe { GetLastError() };
    if matches!(
        code,
        ERROR_COMPRESSION_NOT_BENEFICIAL | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED
    ) {
        return Ok(WofCompressOutcome {
            before_phys,
            after_phys: before_phys,
            ..Default::default()
        });
    }
    Err(MaintError::Win32 {
        api: "DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)",
        code,
        detail: path.display().to_string(),
    })
}

/// Apply native NTFS/WOF LZX file backing compression via `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)`.
pub fn compress_file_lzx(path: &Path) -> Result<bool> {
    compress_file_wof(path, WofAlgorithm::Lzx)
}

/// Walk `root` iteratively (skipping reparse points/symlinks) and apply LZX compression using CompactGUI prefilters.
pub fn compress_path_tree_lzx(root: &Path, min_bytes: u64) -> LzxCompressSummary {
    compress_path_tree_lzx_filtered(root, min_bytes.max(DEFAULT_LZX_MIN_BYTES), true)
}

/// Walk `root` iteratively and apply LZX compression with configurable size floor and extension/attribute prefilter.
pub fn compress_path_tree_lzx_filtered(
    root: &Path,
    min_bytes: u64,
    prefilter_incompressible: bool,
) -> LzxCompressSummary {
    compress_path_tree_wof(
        root,
        min_bytes,
        WofAlgorithm::Lzx,
        prefilter_incompressible,
        prefilter_incompressible.then_some(DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD),
    )
}

/// Walk `root` iteratively and apply [`WofAlgorithm`] compression with extension/attribute + optional Shannon entropy prefilter.
pub fn compress_path_tree_wof(
    root: &Path,
    min_bytes: u64,
    algo: WofAlgorithm,
    prefilter_incompressible: bool,
    entropy_threshold: Option<f64>,
) -> LzxCompressSummary {
    let mut summary = LzxCompressSummary::default();
    if !root.exists() || is_refs_volume_path(root) {
        return summary;
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > 48 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            #[cfg(windows)]
            let meta_res = entry.metadata();
            #[cfg(not(windows))]
            let meta_res = std::fs::symlink_metadata(&p);
            let Ok(meta) = meta_res else {
                continue;
            };
            let attrs = {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_attributes()
                }
                #[cfg(not(windows))]
                {
                    0u32
                }
            };
            if (attrs
                & (FILE_ATTRIBUTE_REPARSE_POINT
                    | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK))
                != 0
            {
                continue;
            }
            if meta.is_dir() {
                stack.push((p, depth + 1));
                continue;
            }
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || !meta.is_file()
                || meta.permissions().readonly()
            {
                continue;
            }
            if meta.len() < min_bytes
                || (prefilter_incompressible
                    && should_skip_wof_file_with_entropy(
                        &p,
                        meta.len(),
                        attrs,
                        min_bytes,
                        entropy_threshold,
                    ))
                || is_ntfs_or_wof_compressed_with_attrs(&p, Some(attrs))
            {
                summary.files_skipped += 1;
                continue;
            }
            summary.files_scanned += 1;
            match compress_file_wof_measured(&p, algo, None) {
                Ok(out) if out.compressed => {
                    summary.files_compressed += 1;
                    summary.bytes_before = summary.bytes_before.saturating_add(out.before_phys);
                    summary.bytes_after = summary.bytes_after.saturating_add(out.after_phys);
                }
                Ok(out) => {
                    summary.files_skipped += 1;
                    summary.bytes_before = summary.bytes_before.saturating_add(out.before_phys);
                    summary.bytes_after = summary.bytes_after.saturating_add(out.before_phys);
                }
                _ => {
                    summary.files_skipped += 1;
                }
            }
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem_ntfs::is_ntfs_or_wof_compressed;

    #[test]
    fn compress_file_lzx_handles_compressible_file_and_missing_path() {
        let dir = std::env::temp_dir().join(format!("maint_wof_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let target = dir.join("compressible.txt");
        let payload = vec![b'A'; 64 * 1024];
        assert!(std::fs::write(&target, payload).is_ok());

        let res = compress_file_lzx(&target);
        assert!(res.is_ok(), "unexpected error: {res:?}");
        if let Some((fs, _flags)) = query_volume_fs_flags_by_handle(&target) {
            if fs.eq_ignore_ascii_case("NTFS") {
                assert_eq!(res.ok(), Some(true));
                assert!(compressed_file_size(&target) < 64 * 1024);
            }
        }

        let missing = dir.join("does_not_exist.bin");
        assert!(compress_file_lzx(&missing).is_err());
        assert!(should_skip_lzx_file(
            &dir.join("photo.png"),
            128 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));
        assert!(should_skip_lzx_file(
            &dir.join("tiny.txt"),
            16 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));
        assert!(!should_skip_lzx_file(
            &dir.join("transcript.jsonl"),
            64 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));

        let high_ent = dir.join("random_high_entropy.dat");
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut noise = vec![0u8; 70 * 1024];
        for b in &mut noise {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        assert!(std::fs::write(&high_ent, noise).is_ok());
        let ent_low = sample_shannon_entropy(&target, 64 * 1024);
        assert!(ent_low.is_some_and(|h| h < 0.1));
        assert!(should_skip_wof_file_with_entropy(
            &high_ent,
            70 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES,
            Some(DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD)
        ));
        let _ = query_compact_os_status();

        // Active WAL guard test
        let db_file = dir.join("active.db");
        let wal_file = dir.join("active.db-wal");
        let _ = std::fs::write(&db_file, vec![b'B'; 64 * 1024]);
        let _ = std::fs::write(&wal_file, vec![b'W'; 128]);
        assert!(sqlite_has_active_sidecar(&db_file));
        assert_eq!(
            compress_file_wof(&db_file, WofAlgorithm::Xpress4k).ok(),
            Some(false)
        );
        let _ = std::fs::remove_file(&wal_file);
        assert!(!sqlite_has_active_sidecar(&db_file));

        // Unachievable `99.9%` threshold triggers measured low-gain auto-reversion on NTFS.
        let revert_f = dir.join("low_gain_revert.txt");
        let _ = std::fs::write(&revert_f, vec![b'R'; 64 * 1024]);
        if let Ok(outcome) =
            compress_file_wof_measured(&revert_f, WofAlgorithm::Xpress4k, Some(99.9))
        {
            if let Some((fs, _)) = query_volume_fs_flags_by_handle(&revert_f) {
                if fs.eq_ignore_ascii_case("NTFS") {
                    assert!(!outcome.compressed);
                    assert!(outcome.reverted_low_gain);
                }
            }
        }

        // Verify 20-byte `FSCTL_GET_EXTERNAL_BACKING` query parity on an LZX-compressed NTFS file.
        if let Some((fs, _)) = query_volume_fs_flags_by_handle(&target) {
            if fs.eq_ignore_ascii_case("NTFS") {
                if let Ok(true) = compress_file_wof(&target, WofAlgorithm::Lzx) {
                    assert_eq!(
                        query_wof_backing_state(&target),
                        WofBackingState::WofBacked(WofAlgorithm::Lzx)
                    );
                    assert!(is_ntfs_or_wof_compressed(&target));
                }
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
