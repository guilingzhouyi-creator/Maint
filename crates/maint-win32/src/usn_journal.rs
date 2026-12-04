//! Lightweight NTFS USN Change Journal cursor query (`FSCTL_QUERY_USN_JOURNAL`, `<0.1 ms` metadata IOCTL).
//! Inspired by WizTree/Everything: detects volume churn without walking the filesystem or scanning MFT.

use crate::os_env::to_wide_nul;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, OpenFileById, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0,
    READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0, USN_RECORD_V2,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UsnJournalHead {
    pub journal_id: u64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
}

/// Query NTFS USN Journal header (`<0.1 ms`) via `\\.\X:` without scanning `$MFT`.
/// Returns `None` gracefully on ReFS, unprivileged Medium-IL handles, or disabled USN journals.
#[must_use]
pub fn query_ntfs_usn_head(drive: &str) -> Option<UsnJournalHead> {
    let bytes = drive.trim().as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let vol_path = format!(r"\\.\{}:", (bytes[0] as char).to_ascii_uppercase());
    let wide = to_wide_nul(std::path::Path::new(&vol_path));
    // SAFETY: NUL-terminated volume device path opened read-only for metadata IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | windows_sys::Win32::Foundation::GENERIC_READ,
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
    let mut data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: `h` is open volume handle and `data` matches `USN_JOURNAL_DATA_V0`.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_QUERY_USN_JOURNAL,
            std::ptr::null(),
            0,
            (&raw mut data).cast(),
            std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: closes valid handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok == 0 {
        return None;
    }
    Some(UsnJournalHead {
        journal_id: data.UsnJournalID,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
    })
}

/// Incremental dirty parent summary returned by [`read_usn_dirty_parents`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsnDirtySummary {
    pub journal_id: u64,
    pub next_usn: i64,
    #[serde(default)]
    pub lowest_valid_usn: i64,
    pub records_read: usize,
    #[serde(default)]
    pub incomplete: bool,
    #[serde(default)]
    pub wrapped: bool,
    pub unique_parent_frns: Vec<u64>,
    pub dirty_paths: Vec<String>,
}

fn open_volume_handle(drive: &str) -> Option<HANDLE> {
    let bytes = drive.trim().as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let vol_path = format!(r"\\.\{}:", (bytes[0] as char).to_ascii_uppercase());
    let wide = to_wide_nul(std::path::Path::new(&vol_path));
    // SAFETY: NUL-terminated volume device path opened read-only for metadata/USN IOCTL.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | windows_sys::Win32::Foundation::GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(h)
}

fn resolve_dir_frn_path(
    vol_handle: HANDLE,
    parent_frn: u64,
    wide_buf: &mut Vec<u16>,
) -> Option<String> {
    if wide_buf.len() < 512 {
        wide_buf.resize(512, 0);
    }
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: 0, // FileIdType (8-byte i64)
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: parent_frn as i64,
        },
    };
    // SAFETY: `vol_handle` is open volume handle, `desc` initialized to 8-byte FileId.
    let fh = unsafe {
        OpenFileById(
            vol_handle,
            &desc,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if fh == INVALID_HANDLE_VALUE || fh.is_null() {
        return None;
    }
    // SAFETY: `fh` is valid file handle; `wide_buf` writable buffer.
    let n =
        unsafe { GetFinalPathNameByHandleW(fh, wide_buf.as_mut_ptr(), wide_buf.len() as u32, 0) }
            as usize;
    // SAFETY: closes handle opened above.
    unsafe {
        let _ = CloseHandle(fh);
    }
    if n == 0 || n >= wide_buf.len() {
        return None;
    }
    let raw = String::from_utf16_lossy(&wide_buf[..n]);
    Some(raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned())
}

/// High-IL incremental USN journal consumer (`FSCTL_READ_USN_JOURNAL`).
/// Collects changed parent directory FRNs & resolved DOS paths since `since_usn`; gracefully returns
/// `None` on unprivileged Medium-IL handles, ReFS, or wrapped journals.
#[must_use]
pub fn read_usn_dirty_parents(
    drive: &str,
    since_usn: i64,
    journal_id: u64,
    max_records: usize,
) -> Option<UsnDirtySummary> {
    let head = query_ntfs_usn_head(drive)?;
    if head.journal_id != journal_id || since_usn < head.lowest_valid_usn {
        return Some(UsnDirtySummary {
            journal_id: head.journal_id,
            next_usn: head.next_usn,
            lowest_valid_usn: head.lowest_valid_usn,
            records_read: 0,
            incomplete: true,
            wrapped: true,
            unique_parent_frns: Vec::new(),
            dirty_paths: Vec::new(),
        });
    }
    let h = open_volume_handle(drive)?;
    let mut query = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: since_usn,
        ReasonMask: 0xFFFF_FFFF,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal_id,
    };
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    const SLAB_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64; // 64 KiB aligned buffer
    if raw_buf.len() < SLAB_U64S {
        raw_buf.resize(SLAB_U64S, 0);
    }
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    let mut cur_usn = since_usn;
    let mut records_read = 0usize;
    let mut frns: BTreeSet<u64> = BTreeSet::new();
    let rec_cap = max_records.clamp(16, 4096);

    loop {
        query.StartUsn = cur_usn;
        let mut ret = 0u32;
        // SAFETY: `h` open volume handle; `query` and `raw_buf` valid 8-byte aligned buffers.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_READ_USN_JOURNAL,
                (&raw const query).cast(),
                std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                raw_buf.as_mut_ptr().cast(),
                buf_bytes as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (ret as usize) <= 8 {
            if records_read == 0 && ok == 0 {
                // SAFETY: close volume handle on failure exit.
                unsafe {
                    let _ = CloseHandle(h);
                }
                return None;
            }
            break;
        }
        let valid_bytes = (ret as usize).min(buf_bytes);
        // SAFETY: `raw_buf` initialized for `valid_bytes`.
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let next_usn = i64::from_le_bytes([
            byte_view[0],
            byte_view[1],
            byte_view[2],
            byte_view[3],
            byte_view[4],
            byte_view[5],
            byte_view[6],
            byte_view[7],
        ]);
        if next_usn <= cur_usn {
            break;
        }
        cur_usn = next_usn;

        let mut off = 8usize;
        while off + std::mem::size_of::<USN_RECORD_V2>() <= valid_bytes {
            // SAFETY: bounds verified above; `read_unaligned` prevents unaligned ref UB on variable-stride records.
            let rec = unsafe {
                std::ptr::read_unaligned(byte_view.as_ptr().add(off).cast::<USN_RECORD_V2>())
            };
            let rlen = rec.RecordLength as usize;
            if rlen < 60 || off + rlen > valid_bytes {
                break;
            }
            if rec.MajorVersion == 2 {
                frns.insert(rec.ParentFileReferenceNumber);
            }
            records_read += 1;
            if records_read >= rec_cap || frns.len() >= 128 {
                break;
            }
            off += rlen;
        }
        if records_read >= rec_cap || frns.len() >= 128 || valid_bytes < buf_bytes / 2 {
            break;
        }
    }

    let mut wide_buf = maint_core::global_u16_scratch_pool().acquire();
    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    for &frn in frns.iter().take(48) {
        if let Some(p) = resolve_dir_frn_path(h, frn, &mut wide_buf) {
            dirty_set.insert(p);
            if dirty_set.len() >= 24 {
                break;
            }
        }
    }
    // SAFETY: closes valid volume handle.
    unsafe {
        let _ = CloseHandle(h);
    }

    let incomplete = records_read >= rec_cap || frns.len() >= 128;
    Some(UsnDirtySummary {
        journal_id,
        next_usn: cur_usn,
        lowest_valid_usn: head.lowest_valid_usn,
        records_read,
        incomplete,
        wrapped: false,
        unique_parent_frns: frns.into_iter().collect(),
        dirty_paths: dirty_set.into_iter().collect(),
    })
}

/// Traversal backend selector for volume/directory scanning (`Auto` uses MFT FRN on elevated NTFS volumes,
/// transparently falling back to `WorkstealDirWalk` on ReFS or unprivileged Medium-IL handles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeScanBackend {
    #[default]
    Auto,
    MftUsnEnum,
    WorkstealDirWalk,
}

/// File entry materialized from a single-pass `FSCTL_ENUM_USN_DATA` MFT FRN scan.
#[derive(Debug, Clone)]
pub struct MftFrnFileEntry {
    pub path: std::path::PathBuf,
    pub frn: u64,
    pub parent_frn: u64,
    pub attributes: u32,
}

#[derive(Default)]
struct FrnIdHasher(u64);

impl std::hash::Hasher for FrnIdHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3) ^ u64::from(b);
        }
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Reconstruct file paths on NTFS drive `drv_letter` via single-pass `FSCTL_ENUM_USN_DATA` (`MFT_ENUM_DATA_V0`).
fn enum_ntfs_mft_drive_raw(drv_letter: char, max_records: usize) -> Option<Vec<MftFrnFileEntry>> {
    use std::hash::BuildHasherDefault;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    let drv_upper = drv_letter.to_ascii_uppercase();
    let drv_colon = format!("{drv_upper}:");
    let drv_root = format!("{drv_upper}:\\");
    if crate::filesystem_ntfs::is_refs_volume_path(std::path::Path::new(&drv_root)) {
        return None;
    }

    let h = open_volume_handle(&drv_colon)?;
    let mut med = MFT_ENUM_DATA_V0 {
        StartFileReferenceNumber: 0,
        LowUsn: 0,
        HighUsn: i64::MAX,
    };
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    const SLAB_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64;
    if raw_buf.len() < SLAB_U64S {
        raw_buf.resize(SLAB_U64S, 0);
    }
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    type FrnMap = HashMap<u64, (u64, maint_core::CompactName), BuildHasherDefault<FrnIdHasher>>;
    let mut dir_nodes: FrnMap = HashMap::with_capacity_and_hasher(16_384, Default::default());
    let mut raw_files: Vec<(u64, maint_core::CompactName, u64, u32)> = Vec::with_capacity(32_768);
    let rec_cap = max_records.clamp(1024, 1_500_000);
    let mut seen_records = 0usize;
    let mut hit_rec_cap = false;

    loop {
        let mut ret = 0u32;
        // SAFETY: `h` open volume handle; `med` and 8-byte aligned `raw_buf` valid.
        let ok = unsafe {
            DeviceIoControl(
                h,
                FSCTL_ENUM_USN_DATA,
                (&raw const med).cast(),
                std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                raw_buf.as_mut_ptr().cast(),
                buf_bytes as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (ret as usize) <= 8 {
            if seen_records == 0 && ok == 0 {
                // SAFETY: closes volume handle when FSCTL fails on first read.
                unsafe {
                    let _ = CloseHandle(h);
                }
                return None;
            }
            break;
        }
        let valid_bytes = (ret as usize).min(buf_bytes);
        // SAFETY: `raw_buf` initialized for `valid_bytes`.
        let byte_view =
            unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), valid_bytes) };
        let next_start = u64::from_le_bytes([
            byte_view[0],
            byte_view[1],
            byte_view[2],
            byte_view[3],
            byte_view[4],
            byte_view[5],
            byte_view[6],
            byte_view[7],
        ]);

        let mut off = 8usize;
        while off + std::mem::size_of::<USN_RECORD_V2>() <= valid_bytes {
            // SAFETY: offset bounds checked above; `read_unaligned` handles arbitrary record offsets cleanly.
            let rec = unsafe {
                std::ptr::read_unaligned(byte_view.as_ptr().add(off).cast::<USN_RECORD_V2>())
            };
            let rlen = rec.RecordLength as usize;
            if rlen < 60 || off + rlen > valid_bytes {
                break;
            }
            if rec.MajorVersion == 2 && (rec.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
                let fn_off = rec.FileNameOffset as usize;
                let fn_bytes = rec.FileNameLength as usize;
                if fn_off >= 60 && off + fn_off + fn_bytes <= valid_bytes && fn_bytes >= 2 {
                    let wchar_cnt = fn_bytes / 2;
                    let name_ptr = byte_view.as_ptr().wrapping_add(off + fn_off);
                    let cname = if (name_ptr as usize).is_multiple_of(2) {
                        // SAFETY: even UTF-16 slice bounded inside `byte_view` and 2-byte aligned.
                        let wslice = unsafe {
                            std::slice::from_raw_parts(name_ptr.cast::<u16>(), wchar_cnt)
                        };
                        crate::simd_utf16::utf16_decode_compact(wslice)
                    } else {
                        let mut scratch = [0u16; 260];
                        let take = wchar_cnt.min(scratch.len());
                        for (i, slot) in scratch[..take].iter_mut().enumerate() {
                            // SAFETY: `off + fn_off + i*2 + 2 <= valid_bytes`.
                            *slot = u16::from_le_bytes(unsafe {
                                [*name_ptr.add(i * 2), *name_ptr.add(i * 2 + 1)]
                            });
                        }
                        crate::simd_utf16::utf16_decode_compact(&scratch[..take])
                    };
                    let frn = rec.FileReferenceNumber;
                    let pfrn = rec.ParentFileReferenceNumber;
                    if (rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        dir_nodes.insert(frn, (pfrn, cname));
                    } else {
                        raw_files.push((pfrn, cname, frn, rec.FileAttributes));
                    }
                }
            }
            seen_records += 1;
            if seen_records >= rec_cap {
                hit_rec_cap = true;
                break;
            }
            off += rlen;
        }
        if hit_rec_cap || next_start <= med.StartFileReferenceNumber {
            break;
        }
        med.StartFileReferenceNumber = next_start;
    }

    // SAFETY: closes valid volume handle.
    unsafe {
        let _ = CloseHandle(h);
    }

    if hit_rec_cap {
        return None;
    }

    let mut out = Vec::with_capacity(raw_files.len().min(16_384));
    let mut dir_path_memo: HashMap<u64, Option<String>, BuildHasherDefault<FrnIdHasher>> =
        HashMap::with_capacity_and_hasher(dir_nodes.len(), Default::default());
    let mut seg_stack: Vec<&str> = Vec::with_capacity(24);
    let mut path_str = String::with_capacity(192);

    for (pfrn, fname, frn, attrs) in raw_files {
        let dir_prefix: &str = if (pfrn & 0x0000_FFFF_FFFF_FFFF) == 5 {
            &drv_root
        } else if let Some(cached) = dir_path_memo.get(&pfrn) {
            let Some(ref pfx) = cached else { continue };
            pfx.as_str()
        } else {
            seg_stack.clear();
            let mut cur_frn = pfrn;
            let mut base_prefix: Option<String> = None;
            for _ in 0..64 {
                if (cur_frn & 0x0000_FFFF_FFFF_FFFF) == 5 {
                    base_prefix = Some(drv_root.clone());
                    break;
                }
                if let Some(hit) = dir_path_memo.get(&cur_frn) {
                    base_prefix = hit.clone();
                    break;
                }
                let Some((next_p, dir_nm)) = dir_nodes.get(&cur_frn) else {
                    break;
                };
                seg_stack.push(dir_nm.as_str());
                if *next_p == cur_frn {
                    break;
                }
                cur_frn = *next_p;
            }
            let computed = base_prefix.map(|mut s| {
                for seg in seg_stack.iter().rev() {
                    s.push_str(seg);
                    s.push('\\');
                }
                s
            });
            dir_path_memo.insert(pfrn, computed);
            let Some(Some(ref pfx)) = dir_path_memo.get(&pfrn) else {
                continue;
            };
            pfx.as_str()
        };
        path_str.clear();
        path_str.push_str(dir_prefix);
        path_str.push_str(fname.as_str());
        out.push(MftFrnFileEntry {
            path: std::path::PathBuf::from(&path_str),
            frn,
            parent_frn: pfrn,
            attributes: attrs,
        });
    }
    Some(out)
}

type MftSnapshotCache = RwLock<HashMap<char, (Instant, usize, Arc<Vec<MftFrnFileEntry>>)>>;
static MFT_SNAPSHOT_CACHE: OnceLock<MftSnapshotCache> = OnceLock::new();

fn path_prefix_eq_ignore_ascii_case(full: &std::path::Path, prefix_low: &str) -> bool {
    let fb = full.as_os_str().as_encoded_bytes();
    let pb = prefix_low.as_bytes();
    fb.len() > pb.len() && fb[pb.len()] == b'\\' && fb[..pb.len()].eq_ignore_ascii_case(pb)
}

fn filter_mft_entries_for_root(
    all: &[MftFrnFileEntry],
    root_norm_low: &str,
) -> Vec<MftFrnFileEntry> {
    if root_norm_low.len() == 2 {
        return all.to_vec();
    }
    all.iter()
        .filter(|e| path_prefix_eq_ignore_ascii_case(&e.path, root_norm_low))
        .cloned()
        .collect()
}

fn parse_drive_and_root_norm(root: &std::path::Path) -> Option<(char, String)> {
    let abs = std::path::absolute(root).ok()?;
    let abs_s = abs.to_string_lossy();
    let clean = abs_s.strip_prefix(r"\\?\").unwrap_or(&abs_s);
    let bytes = clean.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    let drv = (bytes[0] as char).to_ascii_uppercase();
    let norm_low = clean.trim_end_matches('\\').to_ascii_lowercase();
    Some((drv, norm_low))
}

/// Drop all cached drive-level NTFS `$MFT` snapshots.
pub fn invalidate_ntfs_mft_cache() {
    if let Some(lock) = MFT_SNAPSHOT_CACHE.get() {
        if let Ok(mut guard) = lock.write() {
            guard.clear();
        }
    }
}

/// Read an already-cached drive-level `$MFT` snapshot filtered to `root` without issuing new kernel IOCTLs.
#[must_use]
pub fn peek_cached_ntfs_mft_for_root(
    root: &std::path::Path,
    max_records: usize,
    ttl_sec: f64,
) -> Option<Vec<MftFrnFileEntry>> {
    let (drv, root_norm_low) = parse_drive_and_root_norm(root)?;
    let ttl = Duration::from_secs_f64(ttl_sec.clamp(0.0, 300.0));
    let arc_opt = {
        let cache = MFT_SNAPSHOT_CACHE.get()?;
        let guard = cache.read().ok()?;
        let (ts, cap, arc) = guard.get(&drv)?;
        (*cap >= max_records && ts.elapsed() <= ttl).then(|| Arc::clone(arc))
    };
    arc_opt.map(|arc| filter_mft_entries_for_root(&arc, &root_norm_low))
}

/// TTL-cached NTFS `$MFT` enumeration (`FSCTL_ENUM_USN_DATA`) sharing one drive snapshot across `audit` / `kondo` / `dedup`.
#[must_use]
pub fn enum_ntfs_mft_frn_index_cached(
    root: &std::path::Path,
    max_records: usize,
    ttl_sec: f64,
) -> Option<Vec<MftFrnFileEntry>> {
    static MFT_REFRESH_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    if ttl_sec > 0.0 {
        if let Some(hit) = peek_cached_ntfs_mft_for_root(root, max_records, ttl_sec) {
            return Some(hit);
        }
    }
    let refresh_mtx = MFT_REFRESH_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _refresh_guard = refresh_mtx.lock().ok();
    if ttl_sec > 0.0 {
        if let Some(hit) = peek_cached_ntfs_mft_for_root(root, max_records, ttl_sec) {
            return Some(hit);
        }
    }
    let (drv, root_norm_low) = parse_drive_and_root_norm(root)?;
    let entries = enum_ntfs_mft_drive_raw(drv, max_records)?;
    let arc = Arc::new(entries);
    if ttl_sec > 0.0 {
        let cache = MFT_SNAPSHOT_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
        if let Ok(mut guard) = cache.write() {
            if guard.len() >= 2 && !guard.contains_key(&drv) {
                guard.clear();
            }
            guard.insert(drv, (Instant::now(), max_records, Arc::clone(&arc)));
        }
    }
    Some(filter_mft_entries_for_root(&arc, &root_norm_low))
}

/// Reconstruct file paths under `root` via single-pass `FSCTL_ENUM_USN_DATA` (`MFT_ENUM_DATA_V0`)
/// without recursive directory `CreateFileW` opens. Gracefully returns `None` on ReFS, unprivileged
/// Medium-IL handles, or non-root / malformed paths so callers fall back to `walk_files_worksteal`.
#[must_use]
pub fn enum_ntfs_mft_frn_index(
    root: &std::path::Path,
    max_records: usize,
) -> Option<Vec<MftFrnFileEntry>> {
    enum_ntfs_mft_frn_index_cached(root, max_records, 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usn_head_rejects_invalid_drive_without_panic() {
        assert!(query_ntfs_usn_head("").is_none());
        assert!(query_ntfs_usn_head("invalid").is_none());
        // On host C:, either returns valid head (when elevated) or None (Medium IL).
        let _ = query_ntfs_usn_head("C:");
    }
}
