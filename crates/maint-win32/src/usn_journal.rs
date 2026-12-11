//! Lightweight NTFS USN Change Journal cursor query (`FSCTL_QUERY_USN_JOURNAL`, `<0.1 ms` metadata IOCTL).
//! Inspired by WizTree/Everything: detects volume churn without walking the filesystem or scanning MFT.

use crate::os_env::to_wide_nul;
use maint_core::{FastHashMap, FastHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
/// Query NTFS USN Journal header (`<0.1 ms`) using an already-open volume handle.
fn query_ntfs_usn_head_with_handle(h: HANDLE) -> Option<UsnJournalHead> {
    // SAFETY: `USN_JOURNAL_DATA_V0` POD struct zero-initialized before `DeviceIoControl`.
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
    if ok == 0 {
        return None;
    }
    Some(UsnJournalHead {
        journal_id: data.UsnJournalID,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
    })
}

/// Query NTFS USN Journal header (`<0.1 ms`) via `\\.\X:` without scanning `$MFT`.
/// Returns `None` gracefully on ReFS, unprivileged Medium-IL handles, or disabled USN journals.
#[must_use]
pub fn query_ntfs_usn_head(drive: &str) -> Option<UsnJournalHead> {
    let h = open_volume_handle(drive)?;
    let head = query_ntfs_usn_head_with_handle(h);
    // SAFETY: closes valid handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    head
}

/// Incremental dirty parent summary returned by `UsnDirtyTracker`.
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
    const EXT_PREFIX_U16: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    let slice = if wide_buf.get(..4) == Some(&EXT_PREFIX_U16) {
        &wide_buf[4..n]
    } else {
        &wide_buf[..n]
    };
    Some(crate::simd_utf16::utf16_decode_orig_lossy(slice))
}

/// High-IL incremental USN journal consumer (`FSCTL_READ_USN_JOURNAL`).
/// Collects changed parent directory FRNs & resolved DOS paths since `since_usn`; gracefully returns
/// `None` on unprivileged Medium-IL handles, ReFS, or wrapped journals.
#[must_use]
fn read_usn_dirty_parents_on_handle(
    h: HANDLE,
    drive_slot: u8,
    head: UsnJournalHead,
    since_usn: i64,
    journal_id: u64,
    max_records: usize,
    mut frn_cache: Option<&mut FastHashMap<(u8, u64), String>>,
) -> Option<UsnDirtySummary> {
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
    let mut query = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: since_usn,
        ReasonMask: crate::constants::USN_REASON_DISK_MUTATION_MASK,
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
    let mut frns: FastHashSet<u64> = FastHashSet::default();
    let rec_cap = max_records.clamp(16, 16_384);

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
            if records_read >= rec_cap || frns.len() >= 1024 {
                break;
            }
            off += rlen;
        }
        if records_read >= rec_cap || frns.len() >= 1024 || valid_bytes < buf_bytes / 2 {
            break;
        }
    }

    let mut wide_buf = maint_core::global_u16_scratch_pool().acquire();
    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    for &frn in frns.iter().take(256) {
        let cached = frn_cache
            .as_deref()
            .and_then(|c| c.get(&(drive_slot, frn)).cloned());
        let resolved = cached.or_else(|| {
            let p = resolve_dir_frn_path(h, frn, &mut wide_buf)?;
            if let Some(cache) = frn_cache.as_deref_mut() {
                if cache.len() >= 2048 {
                    cache.clear();
                }
                cache.insert((drive_slot, frn), p.clone());
            }
            Some(p)
        });
        if let Some(p) = resolved {
            dirty_set.insert(p);
            if dirty_set.len() >= 128 {
                break;
            }
        }
    }

    let incomplete = records_read >= rec_cap || frns.len() >= 1024;
    let mut unique_parent_frns: Vec<u64> = frns.into_iter().collect();
    unique_parent_frns.sort_unstable();
    Some(UsnDirtySummary {
        journal_id,
        next_usn: cur_usn,
        lowest_valid_usn: head.lowest_valid_usn,
        records_read,
        incomplete,
        wrapped: false,
        unique_parent_frns,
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

/// Compact file record stored inside [`MftArenaIndex`] without per-file `PathBuf` allocations.
#[derive(Debug, Clone)]
pub struct MftArenaEntry {
    pub parent_frn: u64,
    pub dir_node: maint_core::PathNodeId,
    pub name: maint_core::CompactName,
    pub frn: u64,
    pub attributes: u32,
}

/// Prefix-compressed drive-level NTFS `$MFT` index backed by [`maint_core::PathTrieArena`].
#[derive(Debug)]
pub struct MftArenaIndex {
    pub drive_root: String,
    pub arena: maint_core::PathTrieArena,
    pub entries: Vec<MftArenaEntry>,
}

impl MftArenaIndex {
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Reconstruct full Windows file path for `entry` into caller-owned `out` (`out` cleared first).
    pub fn materialize_entry_into(
        &self,
        entry: &MftArenaEntry,
        out: &mut String,
        scratch: &mut Vec<maint_core::SymId>,
    ) {
        self.arena.materialize_into(entry.dir_node, out, scratch);
        if !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(entry.name.as_str());
    }

    #[must_use]
    pub fn materialize_entry_path(&self, entry: &MftArenaEntry) -> std::path::PathBuf {
        let mut s = String::with_capacity(128);
        let mut scratch = Vec::with_capacity(16);
        self.materialize_entry_into(entry, &mut s, &mut scratch);
        std::path::PathBuf::from(s)
    }

    /// Zero-allocation check whether any directory segment along `dir_node`'s chain satisfies `pred`.
    #[must_use]
    pub fn dir_has_component(
        &self,
        dir_node: maint_core::PathNodeId,
        mut pred: impl FnMut(&str) -> bool,
    ) -> bool {
        let mut cur = Some(dir_node);
        let mut hops = 0usize;
        while let Some(id) = cur {
            if hops >= 512 {
                break;
            }
            let Some((parent, seg)) = self.arena.node_info(id) else {
                break;
            };
            if pred(seg) {
                return true;
            }
            cur = parent;
            hops += 1;
        }
        false
    }

    /// Return `None` when `root` is a drive root (all entries match), or `Some(allowed_dir_nodes)`
    /// containing every [`maint_core::PathNodeId`] at or below `root` (case-insensitive) via O(N) DP.
    #[must_use]
    pub fn matching_dir_nodes(
        &self,
        root: &std::path::Path,
    ) -> Option<FastHashSet<maint_core::PathNodeId>> {
        let (_, root_norm_low) = parse_drive_and_root_norm(root)?;
        if root_norm_low.len() == 2 {
            return None;
        }
        let segs: Vec<&str> = root_norm_low
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .collect();
        let target_len = u16::try_from(segs.len()).ok()?;
        let n = self.arena.node_count();
        const UNSET: u16 = u16::MAX - 1;
        const DIVERGED: u16 = u16::MAX;
        let mut states = vec![UNSET; n];
        let mut allowed = FastHashSet::default();
        let mut stack: Vec<usize> = Vec::with_capacity(24);
        for i in 0..n {
            if states[i] == UNSET {
                let mut cur = Some(maint_core::PathNodeId(i as u32));
                while let Some(nid) = cur {
                    let idx = nid.0 as usize;
                    if states.get(idx).copied() != Some(UNSET) {
                        break;
                    }
                    stack.push(idx);
                    cur = self.arena.node_info(nid).and_then(|(p, _)| p);
                }
                while let Some(idx) = stack.pop() {
                    let Some((parent, seg)) =
                        self.arena.node_info(maint_core::PathNodeId(idx as u32))
                    else {
                        states[idx] = DIVERGED;
                        continue;
                    };
                    let p_state = match parent {
                        None => 0u16,
                        Some(pid) => states.get(pid.0 as usize).copied().unwrap_or(DIVERGED),
                    };
                    let next_state = if p_state == target_len {
                        target_len
                    } else if p_state < target_len
                        && segs
                            .get(p_state as usize)
                            .is_some_and(|want| seg.eq_ignore_ascii_case(want))
                    {
                        p_state + 1
                    } else {
                        DIVERGED
                    };
                    states[idx] = next_state;
                }
            }
            if states[i] == target_len {
                allowed.insert(maint_core::PathNodeId(i as u32));
            }
        }
        Some(allowed)
    }

    /// Find full paths for files or directories under `root` whose leaf segment case-insensitively matches `leaf_names_ci`,
    /// directly from the prefix-compressed `$MFT` arena at arbitrary directory depth.
    #[must_use]
    pub fn find_paths_by_leaf_names(
        &self,
        root: &std::path::Path,
        leaf_names_ci: &[&str],
        only_dirs: bool,
    ) -> Vec<std::path::PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
        if leaf_names_ci.is_empty() {
            return Vec::new();
        }
        let allowed = self.matching_dir_nodes(root);
        let mut out = Vec::new();
        let mut seen = FastHashSet::default();
        let mut path_s = String::with_capacity(160);
        let mut sym_scratch = Vec::with_capacity(16);

        // Scan directory nodes themselves when caller searches for directory leaves (e.g. `.git`, `.venv`, `target`).
        let n = self.arena.node_count();
        for i in 0..n {
            let nid = maint_core::PathNodeId(i as u32);
            if let Some(ref allow) = allowed {
                if !allow.contains(&nid) {
                    continue;
                }
            }
            if let Some((_, seg)) = self.arena.node_info(nid) {
                if leaf_names_ci
                    .iter()
                    .any(|want| seg.eq_ignore_ascii_case(want))
                {
                    self.arena
                        .materialize_into(nid, &mut path_s, &mut sym_scratch);
                    let low = path_s.to_ascii_lowercase();
                    if seen.insert(low) {
                        out.push(std::path::PathBuf::from(&path_s));
                    }
                }
            }
        }

        if !only_dirs {
            for e in &self.entries {
                if (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    continue;
                }
                if let Some(ref allow) = allowed {
                    if !allow.contains(&e.dir_node) {
                        continue;
                    }
                }
                if leaf_names_ci
                    .iter()
                    .any(|want| e.name.as_str().eq_ignore_ascii_case(want))
                {
                    self.materialize_entry_into(e, &mut path_s, &mut sym_scratch);
                    let low = path_s.to_ascii_lowercase();
                    if seen.insert(low) {
                        out.push(std::path::PathBuf::from(&path_s));
                    }
                }
            }
        }
        out.sort();
        out
    }
}

/// Bulk child metadata returned from `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation` -> `Full` fallback).
#[derive(Debug, Clone, Copy, Default)]
pub struct DirChildMeta {
    pub logical_eof: u64,
    pub write_ft: u64,
    pub file_id_128: u128,
    pub attributes: u32,
    pub is_dir: bool,
}

/// Options for NTFS `$MFT` streaming enumeration (`FSCTL_ENUM_USN_DATA`).
#[derive(Debug, Clone, Copy)]
pub struct MftEnumOptions {
    pub max_records: usize,
    pub skip_system_noise: bool,
}

impl Default for MftEnumOptions {
    fn default() -> Self {
        Self {
            max_records: 5_000_000,
            skip_system_noise: true,
        }
    }
}

fn is_mft_noise_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("$Extend")
        || name.eq_ignore_ascii_case("$Recycle.Bin")
        || name.eq_ignore_ascii_case("System Volume Information")
}

/// Reconstruct prefix-compressed NTFS drive arena on `drv_letter` via single-pass `FSCTL_ENUM_USN_DATA` (`MFT_ENUM_DATA_V0`).
fn enum_ntfs_mft_drive_arena(drv_letter: char, opts: MftEnumOptions) -> Option<MftArenaIndex> {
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
    const MFT_SLAB_U64S: usize = 65_536; // 512 KiB batch buffer to minimize MFT IOCTL transitions
    thread_local! {
        // ALLOW_REASON: clippy false-positive on `thread_local!` `const { ... }` initializer.
        #[allow(clippy::missing_const_for_thread_local)]
        static MFT_ENUM_SLAB: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    let raw_buf = MFT_ENUM_SLAB.with(|cell| {
        let mut v = cell.borrow_mut().split_off(0);
        if v.len() < MFT_SLAB_U64S {
            v.resize(MFT_SLAB_U64S, 0);
        }
        v
    });
    struct SlabGuard(Vec<u64>);
    impl Drop for SlabGuard {
        fn drop(&mut self) {
            let mut v = std::mem::take(&mut self.0);
            MFT_ENUM_SLAB.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_empty() {
                    *slot = std::mem::take(&mut v);
                }
            });
        }
    }
    let mut slab_guard = SlabGuard(raw_buf);
    let raw_buf = &mut slab_guard.0;
    let buf_bytes = raw_buf.len() * std::mem::size_of::<u64>();

    let mut dir_nodes: FastHashMap<u64, (u64, maint_core::CompactName)> =
        FastHashMap::with_capacity_and_hasher(16_384, Default::default());
    let mut raw_files: Vec<(u64, maint_core::CompactName, u64, u32)> = Vec::with_capacity(32_768);
    let rec_cap = if opts.max_records == 0 {
        usize::MAX
    } else {
        opts.max_records.clamp(1024, 20_000_000)
    };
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
            if rec.MajorVersion == 2 {
                let is_dir = (rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let skip_cloud =
                    (rec.FileAttributes & crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0;
                let skip_reparse =
                    is_dir && (rec.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if skip_cloud || skip_reparse {
                    seen_records += 1;
                    if seen_records >= rec_cap {
                        hit_rec_cap = true;
                        break;
                    }
                    off += rlen;
                    continue;
                }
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
                    if is_dir {
                        if !opts.skip_system_noise || !is_mft_noise_dir_name(cname.as_str()) {
                            dir_nodes.insert(frn, (pfrn, cname));
                        }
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

    let mut arena = maint_core::PathTrieArena::with_capacity(dir_nodes.len().saturating_add(1));
    let root_node = arena.push_child(None, &drv_colon);
    let mut dir_node_memo: FastHashMap<u64, Option<maint_core::PathNodeId>> =
        FastHashMap::with_capacity_and_hasher(dir_nodes.len(), Default::default());
    let mut seg_stack: Vec<(u64, &str)> = Vec::with_capacity(24);
    let mut entries = Vec::with_capacity(raw_files.len());

    for (pfrn, fname, frn, attrs) in raw_files {
        let dir_node = if (pfrn & 0x0000_FFFF_FFFF_FFFF) == 5 {
            root_node
        } else if let Some(&cached) = dir_node_memo.get(&pfrn) {
            let Some(node) = cached else { continue };
            node
        } else {
            seg_stack.clear();
            let mut cur_frn = pfrn;
            let mut base_node: Option<maint_core::PathNodeId> = None;
            for _ in 0..64 {
                if (cur_frn & 0x0000_FFFF_FFFF_FFFF) == 5 {
                    base_node = Some(root_node);
                    break;
                }
                if let Some(&hit) = dir_node_memo.get(&cur_frn) {
                    base_node = hit;
                    break;
                }
                let Some((next_p, dir_nm)) = dir_nodes.get(&cur_frn) else {
                    break;
                };
                seg_stack.push((cur_frn, dir_nm.as_str()));
                if *next_p == cur_frn {
                    break;
                }
                cur_frn = *next_p;
            }
            let computed = base_node.map(|mut cur_node| {
                for &(d_frn, seg) in seg_stack.iter().rev() {
                    cur_node = arena.push_child(Some(cur_node), seg);
                    dir_node_memo.insert(d_frn, Some(cur_node));
                }
                cur_node
            });
            dir_node_memo.insert(pfrn, computed);
            let Some(node) = computed else {
                continue;
            };
            node
        };
        entries.push(MftArenaEntry {
            parent_frn: pfrn,
            dir_node,
            name: fname,
            frn,
            attributes: attrs,
        });
    }

    Some(MftArenaIndex {
        drive_root: drv_root,
        arena,
        entries,
    })
}

type MftSnapshotCache = RwLock<FastHashMap<char, (Instant, usize, Arc<MftArenaIndex>)>>;
static MFT_SNAPSHOT_CACHE: OnceLock<MftSnapshotCache> = OnceLock::new();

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

/// Read an already-cached drive-level [`MftArenaIndex`] snapshot for `root`'s volume without issuing new kernel IOCTLs.
#[must_use]
pub fn peek_cached_ntfs_mft_arena(
    root: &std::path::Path,
    max_records: usize,
    ttl_sec: f64,
) -> Option<Arc<MftArenaIndex>> {
    let (drv, _) = parse_drive_and_root_norm(root)?;
    let ttl = Duration::from_secs_f64(ttl_sec.clamp(0.0, 300.0));
    let cache = MFT_SNAPSHOT_CACHE.get()?;
    let guard = cache.read().ok()?;
    let (ts, cap, arc) = guard.get(&drv)?;
    (*cap >= max_records && ts.elapsed() <= ttl).then(|| Arc::clone(arc))
}

/// TTL-cached NTFS `$MFT` enumeration (`FSCTL_ENUM_USN_DATA`) returning a prefix-compressed [`MftArenaIndex`]
/// without million-`PathBuf` heap allocations. Gracefully returns `None` on ReFS or unprivileged Medium-IL handles.
#[must_use]
pub fn enum_ntfs_mft_arena_with_opts(
    root: &std::path::Path,
    opts: MftEnumOptions,
    ttl_sec: f64,
) -> Option<Arc<MftArenaIndex>> {
    static MFT_REFRESH_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    let req_cap = if opts.max_records == 0 {
        usize::MAX
    } else {
        opts.max_records
    };
    if ttl_sec > 0.0 {
        if let Some(hit) = peek_cached_ntfs_mft_arena(root, req_cap, ttl_sec) {
            return Some(hit);
        }
    }
    let refresh_mtx = MFT_REFRESH_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _refresh_guard = refresh_mtx.lock().ok();
    if ttl_sec > 0.0 {
        if let Some(hit) = peek_cached_ntfs_mft_arena(root, req_cap, ttl_sec) {
            return Some(hit);
        }
    }
    let (drv, _) = parse_drive_and_root_norm(root)?;
    let arena_idx = enum_ntfs_mft_drive_arena(drv, opts)?;
    let arc = Arc::new(arena_idx);
    if ttl_sec > 0.0 {
        let cache = MFT_SNAPSHOT_CACHE.get_or_init(|| RwLock::new(FastHashMap::default()));
        if let Ok(mut guard) = cache.write() {
            if guard.len() >= 2 && !guard.contains_key(&drv) {
                guard.clear();
            }
            guard.insert(drv, (Instant::now(), req_cap, Arc::clone(&arc)));
        }
    }
    Some(arc)
}

fn collect_dir_children_meta_into(
    dir_wide_nul: &[u16],
    raw_buf: &mut [u64],
) -> FastHashMap<maint_core::CompactName, DirChildMeta> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    let mut out = FastHashMap::default();
    crate::filesystem_ntfs::for_each_nt_dir_entry_with_scratch(dir_wide_nul, raw_buf, |entry| {
        let name = crate::simd_utf16::utf16_decode_compact(entry.name_u16);
        let is_dir = (entry.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        out.insert(
            name,
            DirChildMeta {
                logical_eof: entry.end_of_file,
                write_ft: entry.write_ft,
                file_id_128: entry.file_id_128,
                attributes: entry.attributes,
                is_dir,
            },
        );
    });
    out
}

/// Open `parent_dir` once and collect `(logical_eof, write_ft, file_id_128, attributes)` for all direct children
/// via `NtQueryDirectoryFileEx` (`FileIdExtdDirectoryInformation` -> `Full` fallback).
#[must_use]
pub fn query_dir_children_meta_batch(
    parent_dir: &std::path::Path,
) -> FastHashMap<maint_core::CompactName, DirChildMeta> {
    const SCAN_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64;
    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
    if raw_buf.len() < SCAN_U64S {
        raw_buf.resize(SCAN_U64S, 0);
    }
    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
    crate::filesystem_ntfs::to_extended_wide_into(parent_dir, &mut dir_wide);
    collect_dir_children_meta_into(&dir_wide, &mut raw_buf[..SCAN_U64S])
}

/// Bulk-stat unique `dir_nodes` from [`MftArenaIndex`], opening each parent directory handle ONCE
/// and querying `NtQueryDirectoryFileEx(FileIdExtdDirectoryInformation)` in parallel across worker threads.
#[must_use]
pub fn stat_mft_parent_dirs_batch(
    index: &MftArenaIndex,
    dir_nodes: &[maint_core::PathNodeId],
) -> FastHashMap<maint_core::PathNodeId, FastHashMap<maint_core::CompactName, DirChildMeta>> {
    let mut seen = FastHashSet::with_capacity_and_hasher(dir_nodes.len(), Default::default());
    let mut unique: Vec<maint_core::PathNodeId> = Vec::with_capacity(dir_nodes.len());
    for &id in dir_nodes {
        if seen.insert(id) {
            unique.push(id);
        }
    }
    if unique.is_empty() {
        return FastHashMap::default();
    }

    let worker_cnt = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(1, 8))
        .min(unique.len().div_ceil(16).max(1))
        .max(1);
    let chunk_sz = unique.len().div_ceil(worker_cnt).max(1);

    let shards: Vec<
        FastHashMap<maint_core::PathNodeId, FastHashMap<maint_core::CompactName, DirChildMeta>>,
    > = std::thread::scope(|scope| {
        let handles: Vec<_> = unique
            .chunks(chunk_sz)
            .map(|chunk| {
                scope.spawn(move || {
                    const SCAN_U64S: usize = crate::constants::KERNEL_DIR_INFO_SLAB_U64;
                    let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
                    if raw_buf.len() < SCAN_U64S {
                        raw_buf.resize(SCAN_U64S, 0);
                    }
                    let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
                    let mut path_str = String::with_capacity(160);
                    let mut sym_scratch = Vec::with_capacity(16);
                    let mut shard =
                        FastHashMap::with_capacity_and_hasher(chunk.len(), Default::default());
                    for &node_id in chunk {
                        index
                            .arena
                            .materialize_into(node_id, &mut path_str, &mut sym_scratch);
                        crate::filesystem_ntfs::to_extended_wide_into(
                            std::path::Path::new(&path_str),
                            &mut dir_wide,
                        );
                        let children =
                            collect_dir_children_meta_into(&dir_wide, &mut raw_buf[..SCAN_U64S]);
                        shard.insert(node_id, children);
                    }
                    shard
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut out = FastHashMap::with_capacity_and_hasher(unique.len(), Default::default());
    for shard in shards {
        out.extend(shard);
    }
    out
}

/// Asynchronous Win32 `ReadDirectoryChangesExW` (`ReadDirectoryNotifyExtendedInformation`, fallback `ReadDirectoryChangesW`)
/// watcher giving ReFS / Dev Drive volumes incremental dirty-prefix awareness with zero-syscall attribute/reparse filtering.
pub struct RefsDirWatcher {
    root: std::path::PathBuf,
    dir_handle: HANDLE,
    event_handle: HANDLE,
    overlapped: std::pin::Pin<Box<windows_sys::Win32::System::IO::OVERLAPPED>>,
    buffer: std::pin::Pin<Box<[u32; 8_192]>>,
    pending_read: bool,
    extended_mode: bool,
}

type ReadDirectoryChangesExFn = unsafe extern "system" fn(
    HANDLE,
    *mut core::ffi::c_void,
    u32,
    i32,
    u32,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
    windows_sys::Win32::System::IO::LPOVERLAPPED_COMPLETION_ROUTINE,
    windows_sys::Win32::Storage::FileSystem::READ_DIRECTORY_NOTIFY_INFORMATION_CLASS,
) -> i32;

fn resolve_read_dir_changes_ex() -> Option<ReadDirectoryChangesExFn> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    static FN: OnceLock<Option<ReadDirectoryChangesExFn>> = OnceLock::new();
    *FN.get_or_init(|| {
        let k32 = crate::os_env::to_wide_nul("kernel32.dll");
        // SAFETY: `kernel32.dll` stays resident for process lifetime.
        let hmod = unsafe { GetModuleHandleW(k32.as_ptr()) };
        if hmod.is_null() {
            return None;
        }
        // SAFETY: NUL-terminated ASCII proc name; signature matches `ReadDirectoryChangesExW`.
        let proc_ptr = unsafe { GetProcAddress(hmod, c"ReadDirectoryChangesExW".as_ptr().cast()) }?;
        // SAFETY: non-null proc pointer resolved from `kernel32!ReadDirectoryChangesExW`.
        Some(unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadDirectoryChangesExFn>(
                proc_ptr,
            )
        })
    })
}

// SAFETY: handles are kernel objects synchronized solely by single owner `&mut self` (never shared across threads).
unsafe impl Send for RefsDirWatcher {}

impl RefsDirWatcher {
    /// Open an asynchronous recursive directory watcher (`ReadDirectoryChangesExW` / `ReadDirectoryChangesW`) on `root`.
    #[must_use]
    pub fn start(root: &std::path::Path) -> Option<Self> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY};
        use windows_sys::Win32::System::Threading::CreateEventW;

        if !root.is_dir() {
            return None;
        }
        let wide = crate::filesystem_ntfs::to_extended_wide(root);
        // SAFETY: directory handle opened with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED` for async directory notifications.
        let dir_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
            return None;
        }
        // SAFETY: unnamed manual-reset event (`bManualReset = 1`) for `OVERLAPPED` completion polling.
        let event_handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event_handle.is_null() {
            // SAFETY: rollback `dir_handle` on event allocation failure.
            unsafe {
                let _ = CloseHandle(dir_handle);
            }
            return None;
        }
        let mut overlapped = Box::pin(windows_sys::Win32::System::IO::OVERLAPPED::default());
        overlapped.hEvent = event_handle;
        let mut watcher = Self {
            root: root.to_path_buf(),
            dir_handle,
            event_handle,
            overlapped,
            buffer: Box::pin([0u32; 8_192]),
            pending_read: false,
            extended_mode: resolve_read_dir_changes_ex().is_some(),
        };
        if !watcher.arm_read() {
            return None;
        }
        Some(watcher)
    }

    #[must_use]
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// Raw Win32 manual-reset `OVERLAPPED` event handle (`HANDLE as isize`) for zero-poll waiting.
    #[must_use]
    pub fn event_handle_raw(&self) -> isize {
        self.event_handle as isize
    }

    fn arm_read(&mut self) -> bool {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING};
        use windows_sys::Win32::Storage::FileSystem::{
            ReadDirectoryChangesW, ReadDirectoryNotifyExtendedInformation,
            FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        };
        use windows_sys::Win32::System::Threading::ResetEvent;

        if self.pending_read {
            return true;
        }
        // SAFETY: `self.event_handle` is a live manual-reset event owned by this watcher.
        unsafe {
            let _ = ResetEvent(self.event_handle);
        }
        *self.overlapped = windows_sys::Win32::System::IO::OVERLAPPED {
            hEvent: self.event_handle,
            ..Default::default()
        };
        let buf_bytes = (self.buffer.len() * std::mem::size_of::<u32>()) as u32;
        let mut bytes_ret = 0u32;
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE;
        let ok = if self.extended_mode {
            if let Some(ex_fn) = resolve_read_dir_changes_ex() {
                // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for IO lifetime.
                let rc = unsafe {
                    ex_fn(
                        self.dir_handle,
                        self.buffer.as_mut_ptr().cast(),
                        buf_bytes,
                        1,
                        filter,
                        &mut bytes_ret,
                        &raw mut *self.overlapped,
                        None,
                        ReadDirectoryNotifyExtendedInformation,
                    )
                };
                if rc == 0 {
                    // SAFETY: capture error immediately after `ReadDirectoryChangesExW` returns 0.
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING && matches!(err, 1 | 50 | 87) {
                        self.extended_mode = false;
                        // SAFETY: fallback to legacy `ReadDirectoryChangesW` on unsupported FS/OS.
                        unsafe {
                            ReadDirectoryChangesW(
                                self.dir_handle,
                                self.buffer.as_mut_ptr().cast(),
                                buf_bytes,
                                1,
                                filter,
                                &mut bytes_ret,
                                &raw mut *self.overlapped,
                                None,
                            )
                        }
                    } else {
                        rc
                    }
                } else {
                    rc
                }
            } else {
                self.extended_mode = false;
                0
            }
        } else {
            // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for IO lifetime.
            unsafe {
                ReadDirectoryChangesW(
                    self.dir_handle,
                    self.buffer.as_mut_ptr().cast(),
                    buf_bytes,
                    1,
                    filter,
                    &mut bytes_ret,
                    &raw mut *self.overlapped,
                    None,
                )
            }
        };
        if ok != 0 {
            self.pending_read = true;
            return true;
        }
        // SAFETY: capture error immediately after `ReadDirectoryChangesW` returns 0.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            self.pending_read = true;
            true
        } else {
            false
        }
    }

    fn decode_notify_rel_name(
        view: &[u8],
        fn_off: usize,
        fn_bytes: usize,
    ) -> maint_core::CompactName {
        let wchar_cnt = fn_bytes / 2;
        let name_ptr = view.as_ptr().wrapping_add(fn_off);
        if (name_ptr as usize).is_multiple_of(2) {
            // SAFETY: even UTF-16 slice bounded inside `view` and 2-byte aligned.
            let wslice = unsafe { std::slice::from_raw_parts(name_ptr.cast::<u16>(), wchar_cnt) };
            crate::simd_utf16::utf16_decode_compact(wslice)
        } else {
            let mut scratch = [0u16; 260];
            let take = wchar_cnt.min(scratch.len());
            for (i, slot) in scratch[..take].iter_mut().enumerate() {
                *slot = u16::from_le_bytes([view[fn_off + i * 2], view[fn_off + i * 2 + 1]]);
            }
            crate::simd_utf16::utf16_decode_compact(&scratch[..take])
        }
    }

    /// Non-blocking poll draining changed relative parent directory paths (`root\sub`), re-arming automatically.
    pub fn poll_dirty_prefixes(&mut self, max_items: usize) -> Vec<String> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ACTION_MODIFIED, FILE_ATTRIBUTE_DIRECTORY, FILE_NOTIFY_EXTENDED_INFORMATION,
            FILE_NOTIFY_INFORMATION,
        };
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        use windows_sys::Win32::System::IO::GetOverlappedResult;

        if !self.pending_read && !self.arm_read() {
            return Vec::new();
        }
        // SAFETY: zero-timeout poll on manual-reset OVERLAPPED event.
        let signalled = unsafe { WaitForSingleObject(self.event_handle, 0) } == WAIT_OBJECT_0;
        if !signalled {
            return Vec::new();
        }
        let mut transferred = 0u32;
        // SAFETY: `self.overlapped` completed (event signalled); wait=0 completes immediately.
        let ok = unsafe {
            GetOverlappedResult(
                self.dir_handle,
                &raw const *self.overlapped,
                &mut transferred,
                0,
            )
        };
        self.pending_read = false;

        let mut dirs = BTreeSet::new();
        if ok != 0 && transferred > 0 {
            let max_bytes =
                (transferred as usize).min(self.buffer.len() * std::mem::size_of::<u32>());
            // SAFETY: `self.buffer` filled up to `max_bytes` by kernel IO completion.
            let view =
                unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), max_bytes) };
            let mut off = 0usize;
            if self.extended_mode {
                while off + std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName)
                    <= max_bytes
                {
                    // SAFETY: header bounds verified above; `read_unaligned` prevents alignment UB.
                    let info = unsafe {
                        std::ptr::read_unaligned(
                            view.as_ptr()
                                .add(off)
                                .cast::<FILE_NOTIFY_EXTENDED_INFORMATION>(),
                        )
                    };
                    // SAFETY: `ReparsePointTag` is a plain `u32` union field populated when `FILE_ATTRIBUTE_REPARSE_POINT` is set.
                    let reparse_tag = unsafe { info.Anonymous.ReparsePointTag };
                    let skip_cloud_or_link = crate::constants::is_link_or_cloud_dehydrated(
                        info.FileAttributes,
                        reparse_tag,
                    );
                    let pure_dir_mtime_noise = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                        != 0
                        && info.Action == FILE_ACTION_MODIFIED;
                    let fn_off =
                        off + std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName);
                    let fn_bytes = info.FileNameLength as usize;
                    if !skip_cloud_or_link
                        && !pure_dir_mtime_noise
                        && fn_off + fn_bytes <= max_bytes
                        && fn_bytes >= 2
                    {
                        let rel_compact = Self::decode_notify_rel_name(view, fn_off, fn_bytes);
                        let full = self.root.join(rel_compact.as_str());
                        let dir_str = full
                            .parent()
                            .unwrap_or(&self.root)
                            .to_string_lossy()
                            .into_owned();
                        dirs.insert(dir_str);
                        if dirs.len() >= max_items.max(1) {
                            break;
                        }
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    off = off.saturating_add(info.NextEntryOffset as usize);
                }
            } else {
                while off + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName) <= max_bytes {
                    // SAFETY: header bounds verified above; `read_unaligned` prevents alignment UB.
                    let info = unsafe {
                        std::ptr::read_unaligned(
                            view.as_ptr().add(off).cast::<FILE_NOTIFY_INFORMATION>(),
                        )
                    };
                    let fn_off = off + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
                    let fn_bytes = info.FileNameLength as usize;
                    if fn_off + fn_bytes <= max_bytes && fn_bytes >= 2 {
                        let rel_compact = Self::decode_notify_rel_name(view, fn_off, fn_bytes);
                        let full = self.root.join(rel_compact.as_str());
                        let dir_str = full
                            .parent()
                            .unwrap_or(&self.root)
                            .to_string_lossy()
                            .into_owned();
                        dirs.insert(dir_str);
                        if dirs.len() >= max_items.max(1) {
                            break;
                        }
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    off = off.saturating_add(info.NextEntryOffset as usize);
                }
            }
        } else if ok == 0 {
            dirs.insert(self.root.to_string_lossy().into_owned());
        }
        let _ = self.arm_read();
        dirs.into_iter().collect()
    }
}

impl Drop for RefsDirWatcher {
    fn drop(&mut self) {
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
        if self.pending_read {
            // SAFETY: cancel pending overlapped ReadDirectoryChangesW before pinned buffers drop.
            unsafe {
                let _ = CancelIoEx(self.dir_handle, &raw const *self.overlapped);
                let mut ignored = 0u32;
                let _ = GetOverlappedResult(
                    self.dir_handle,
                    &raw const *self.overlapped,
                    &mut ignored,
                    1,
                );
            }
        }
        // SAFETY: close handles opened in `start`.
        unsafe {
            let _ = CloseHandle(self.event_handle);
            let _ = CloseHandle(self.dir_handle);
        }
    }
}

/// Snapshot of system USN head, sticky dirty directory prefixes, and drained lock-free kernel events.
#[derive(Debug, Clone, Default)]
pub struct UsnTelemetryBatch {
    pub usn_journal: Option<UsnJournalHead>,
    pub dirty_prefixes: Vec<String>,
    pub ring_drained: usize,
    pub last_event_kind: Option<&'static str>,
    pub last_event_qpc: u64,
}

struct OwnedVolHandle(HANDLE);

// SAFETY: Volume read-only handles in `UsnDirtyTracker` are owned exclusively (`&mut self`) and closed on drop.
unsafe impl Send for OwnedVolHandle {}

impl Drop for OwnedVolHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: closes valid volume handle owned by this wrapper.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Stateful NTFS USN + ReFS `ReadDirectoryChangesW` sticky dirty-prefix tracker for system daemons and scans.
pub struct UsnDirtyTracker {
    prev_heads: FastHashMap<String, UsnJournalHead>,
    vol_handles: FastHashMap<String, OwnedVolHandle>,
    frn_cache: FastHashMap<(u8, u64), String>,
    refs_watchers: Vec<(String, RefsDirWatcher)>,
    sticky_dirty_prefixes: std::collections::VecDeque<(String, u8)>,
    sticky_dirty_set: FastHashSet<String>,
    noise_substrings: Vec<String>,
    ring: crate::event_ring::LockFreeRing<crate::event_ring::KernelEventSample, 64>,
}

impl Default for UsnDirtyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl UsnDirtyTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_heads: FastHashMap::default(),
            vol_handles: FastHashMap::default(),
            frn_cache: FastHashMap::default(),
            refs_watchers: Vec::new(),
            sticky_dirty_prefixes: std::collections::VecDeque::with_capacity(128),
            sticky_dirty_set: Default::default(),
            noise_substrings: maint_core::config::DEFAULT_USN_NOISE_SUBSTRINGS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ring: crate::event_ring::LockFreeRing::new(),
        }
    }

    fn get_or_open_vol_handle(&mut self, drv: &str) -> Option<HANDLE> {
        if let Some(h) = self.vol_handles.get(drv) {
            return Some(h.0);
        }
        let h = open_volume_handle(drv)?;
        self.vol_handles.insert(drv.to_owned(), OwnedVolHandle(h));
        Some(h)
    }

    /// Snapshot first active `RefsDirWatcher` raw event handle (`isize`) for event-driven daemon sleep.
    #[must_use]
    pub fn refs_wait_handles(&self) -> Vec<isize> {
        self.refs_watchers
            .iter()
            .map(|(_, w)| w.event_handle_raw())
            .collect()
    }

    /// Replace transient USN dirty-prefix filter substrings (pre-lowercased tokens).
    pub fn set_noise_substrings(&mut self, patterns: Vec<String>) {
        self.noise_substrings = patterns
            .into_iter()
            .filter_map(|p| {
                let t = p.trim();
                (!t.is_empty()).then(|| t.to_ascii_lowercase())
            })
            .collect();
    }

    fn is_transient_noise_path(&self, lower_path: &str) -> bool {
        self.noise_substrings
            .iter()
            .any(|pat| !pat.is_empty() && lower_path.contains(pat.as_str()))
    }

    fn push_dirty_prefix(&mut self, prefix: String) -> bool {
        let p_low = prefix.to_ascii_lowercase();
        if self.is_transient_noise_path(&p_low) {
            return false;
        }
        if self.sticky_dirty_set.contains(&p_low) {
            if let Some((_, ttl)) = self
                .sticky_dirty_prefixes
                .iter_mut()
                .find(|(x, _)| x.eq_ignore_ascii_case(&prefix))
            {
                *ttl = 6;
            }
        } else {
            if self.sticky_dirty_prefixes.len() >= 128 {
                if let Some((old_p, _)) = self.sticky_dirty_prefixes.pop_front() {
                    self.sticky_dirty_set.remove(&old_p.to_ascii_lowercase());
                }
            }
            self.sticky_dirty_set.insert(p_low);
            self.sticky_dirty_prefixes.push_back((prefix, 6));
        }
        true
    }

    pub fn ensure_refs_watchers(&mut self, vols: &[crate::filesystem_ntfs::VolumeSpaceInfo]) {
        let desired: Vec<String> = vols
            .iter()
            .filter(|v| v.fs.eq_ignore_ascii_case("refs"))
            .map(|v| v.drive.clone())
            .collect();
        self.refs_watchers
            .retain(|(drv, _)| desired.iter().any(|d| d.eq_ignore_ascii_case(drv)));
        for drv in desired {
            if !self
                .refs_watchers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&drv))
            {
                let root = std::path::Path::new(&drv);
                if let Some(w) = RefsDirWatcher::start(root) {
                    self.refs_watchers.push((drv, w));
                }
            }
        }
    }

    pub fn record_event(&mut self, kind: crate::event_ring::KernelEventKind, count_or_pid: u32) {
        let _ = self
            .ring
            .try_push(crate::event_ring::KernelEventSample::now(
                kind,
                count_or_pid,
            ));
    }

    pub fn drain_telemetry(&mut self) -> (usize, Option<&'static str>, u64) {
        let (n, last) = self.ring.drain_count_and_last(64);
        let kind_str = last.map(|ev| match ev.kind {
            crate::event_ring::KernelEventKind::UsnDirtyTick => "UsnDirtyTick",
            crate::event_ring::KernelEventKind::ProcessSample => "ProcessSample",
            crate::event_ring::KernelEventKind::ConfigHotReload => "ConfigHotReload",
            crate::event_ring::KernelEventKind::BridgeRestart => "BridgeRestart",
        });
        (n, kind_str, last.map_or(0, |ev| ev.qpc_ticks))
    }

    pub fn collect(&mut self, sys_drive: &str) -> UsnTelemetryBatch {
        let (batch, _) = self.collect_with_delta(sys_drive);
        batch
    }

    pub fn collect_with_delta(&mut self, sys_drive: &str) -> (UsnTelemetryBatch, bool) {
        let all_vols = crate::filesystem_ntfs::query_fixed_volumes();
        self.ensure_refs_watchers(&all_vols);
        let fixed_ntfs: Vec<String> = {
            let mut list: Vec<String> = all_vols
                .iter()
                .filter(|v| v.fs.eq_ignore_ascii_case("ntfs"))
                .map(|v| v.drive.clone())
                .collect();
            if list.is_empty() {
                list.push(sys_drive.to_owned());
            }
            list
        };
        let mut newly_dirty: Vec<String> = Vec::new();
        let mut any_wrap_or_dirty = false;
        let mut sys_head = None;
        for drv in fixed_ntfs {
            let Some(vol_h) = self.get_or_open_vol_handle(&drv) else {
                continue;
            };
            let cur = match query_ntfs_usn_head_with_handle(vol_h) {
                Some(h) => Some(h),
                None => {
                    self.vol_handles.remove(&drv);
                    self.get_or_open_vol_handle(&drv)
                        .and_then(query_ntfs_usn_head_with_handle)
                }
            };
            let Some(mut now_h) = cur else {
                continue;
            };
            if drv.eq_ignore_ascii_case(sys_drive) {
                sys_head = Some(now_h);
            }
            if let Some(prev) = self.prev_heads.get(&drv).copied() {
                if prev.journal_id != now_h.journal_id || now_h.lowest_valid_usn > prev.next_usn {
                    any_wrap_or_dirty = true;
                    newly_dirty.push(format!("{drv}\\"));
                } else if now_h.next_usn > prev.next_usn {
                    let drv_slot = drv.as_bytes().first().map_or(0, |b| b.to_ascii_uppercase());
                    let summary_opt = if let Some(vh) = self.vol_handles.get(&drv).map(|v| v.0) {
                        read_usn_dirty_parents_on_handle(
                            vh,
                            drv_slot,
                            now_h,
                            prev.next_usn,
                            now_h.journal_id,
                            4096,
                            Some(&mut self.frn_cache),
                        )
                    } else {
                        None
                    };
                    if let Some(summary) = summary_opt {
                        now_h.next_usn = summary.next_usn.max(prev.next_usn);
                        if summary.wrapped || summary.incomplete {
                            any_wrap_or_dirty = true;
                            newly_dirty.push(format!("{drv}\\"));
                        }
                        if !summary.dirty_paths.is_empty() {
                            newly_dirty.extend(summary.dirty_paths);
                        }
                        self.record_event(
                            crate::event_ring::KernelEventKind::UsnDirtyTick,
                            summary.records_read.min(u32::MAX as usize) as u32,
                        );
                    }
                }
            }
            self.prev_heads.insert(drv, now_h);
        }
        let mut refs_dirty_total = 0usize;
        for (_drv, watcher) in &mut self.refs_watchers {
            let refs_dirty = watcher.poll_dirty_prefixes(32);
            if !refs_dirty.is_empty() {
                refs_dirty_total = refs_dirty_total.saturating_add(refs_dirty.len());
                newly_dirty.extend(refs_dirty);
            }
        }
        if refs_dirty_total > 0 {
            self.record_event(
                crate::event_ring::KernelEventKind::UsnDirtyTick,
                refs_dirty_total.min(u32::MAX as usize) as u32,
            );
        }
        self.sticky_dirty_prefixes.retain_mut(|(prefix, ttl)| {
            *ttl = ttl.saturating_sub(1);
            if *ttl == 0 {
                self.sticky_dirty_set.remove(&prefix.to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        for p in newly_dirty {
            if self.push_dirty_prefix(p) {
                any_wrap_or_dirty = true;
            }
        }
        let (ring_drained, last_event_kind, last_event_qpc) = self.drain_telemetry();
        let effective_head = self.prev_heads.get(sys_drive).copied().or(sys_head);
        let batch = UsnTelemetryBatch {
            usn_journal: effective_head,
            dirty_prefixes: self
                .sticky_dirty_prefixes
                .iter()
                .map(|(p, _)| p.clone())
                .collect(),
            ring_drained,
            last_event_kind,
            last_event_qpc,
        };
        (batch, any_wrap_or_dirty)
    }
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

    #[test]
    fn refs_dir_watcher_reports_file_writes_and_drops_cleanly() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("pkg");
        let _ = std::fs::create_dir_all(&sub);
        let Some(mut watcher) = RefsDirWatcher::start(td.path()) else {
            return;
        };
        let _ = std::fs::write(sub.join("hello.txt"), b"world");
        let mut saw_sub = false;
        for _ in 0..10 {
            let dirty = watcher.poll_dirty_prefixes(16);
            if dirty.iter().any(|p| p.to_ascii_lowercase().contains("pkg")) {
                saw_sub = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(saw_sub);
    }

    #[test]
    fn mft_arena_index_and_batch_dir_stat_work() {
        let mut arena = maint_core::PathTrieArena::with_capacity(8);
        let root_n = arena.push_child(None, "C:");
        let dir_a = arena.push_path_str(Some(root_n), r"Users\dev\cache");
        let dir_b = arena.push_path_str(Some(root_n), r"Windows\Temp");
        let idx = MftArenaIndex {
            drive_root: "C:\\".to_owned(),
            arena,
            entries: vec![
                MftArenaEntry {
                    parent_frn: 10,
                    dir_node: dir_a,
                    name: maint_core::CompactName::from_str_slice("blob.bin"),
                    frn: 101,
                    attributes: 0x20,
                },
                MftArenaEntry {
                    parent_frn: 20,
                    dir_node: dir_b,
                    name: maint_core::CompactName::from_str_slice("tmp.log"),
                    frn: 102,
                    attributes: 0x20,
                },
            ],
        };
        assert_eq!(idx.len(), 2);
        assert_eq!(
            idx.materialize_entry_path(&idx.entries[0]),
            std::path::PathBuf::from(r"C:\Users\dev\cache\blob.bin")
        );
        assert!(idx.dir_has_component(dir_a, |seg| seg.eq_ignore_ascii_case("cache")));
        assert!(!idx.dir_has_component(dir_b, |seg| seg.eq_ignore_ascii_case("cache")));

        assert!(idx
            .matching_dir_nodes(std::path::Path::new(r"C:\"))
            .is_none());
        let sub_match = idx.matching_dir_nodes(std::path::Path::new(r"C:\users\dev"));
        assert!(sub_match
            .as_ref()
            .is_some_and(|s| s.contains(&dir_a) && !s.contains(&dir_b)));
        let deep_cache_dirs =
            idx.find_paths_by_leaf_names(std::path::Path::new(r"C:\Users\dev"), &["cache"], true);
        assert_eq!(
            deep_cache_dirs,
            vec![std::path::PathBuf::from(r"C:\Users\dev\cache")]
        );
        let deep_files = idx.find_paths_by_leaf_names(
            std::path::Path::new(r"C:\Users\dev"),
            &["blob.bin"],
            false,
        );
        assert_eq!(
            deep_files,
            vec![std::path::PathBuf::from(r"C:\Users\dev\cache\blob.bin")]
        );

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("batch_sub");
        let _ = std::fs::create_dir_all(&sub);
        let _ = std::fs::write(sub.join("sample.dat"), vec![0x7Au8; 4096]);
        let children = query_dir_children_meta_batch(&sub);
        let meta = children.get("sample.dat");
        assert!(meta.is_some_and(|m| !m.is_dir && m.logical_eof == 4096));

        let mut fs_arena = maint_core::PathTrieArena::with_capacity(4);
        let fs_node = fs_arena.push_path(None, &sub);
        let fs_idx = MftArenaIndex {
            drive_root: "C:\\".to_owned(),
            arena: fs_arena,
            entries: vec![MftArenaEntry {
                parent_frn: 1,
                dir_node: fs_node,
                name: maint_core::CompactName::from_str_slice("sample.dat"),
                frn: 2,
                attributes: 0x20,
            }],
        };
        let batch = stat_mft_parent_dirs_batch(&fs_idx, &[fs_node, fs_node]);
        assert_eq!(batch.len(), 1);
        assert!(batch
            .get(&fs_node)
            .and_then(|m| m.get("sample.dat"))
            .is_some_and(|m| m.logical_eof == 4096));
    }

    #[test]
    fn usn_tracker_filters_transient_noise_prefixes() {
        let mut tracker = UsnDirtyTracker::new();
        assert!(!tracker.push_dirty_prefix(
            r"C:\Users\demo\AppData\Local\Microsoft\Edge\User Data\Default\GPUCache".to_owned(),
        ));
        assert!(
            !tracker.push_dirty_prefix(r"C:\Users\demo\AppData\Local\Temp\cargo-tmp".to_owned())
        );
        assert!(tracker.push_dirty_prefix(r"R:\CODE\pc-maintenance-rs\target".to_owned()));
        assert_eq!(tracker.sticky_dirty_prefixes.len(), 1);
        tracker.set_noise_substrings(vec![r"\custom_noise".to_owned()]);
        assert!(!tracker.push_dirty_prefix(r"D:\work\CUSTOM_NOISE\bin".to_owned()));
        assert!(tracker.push_dirty_prefix(r"C:\Users\demo\AppData\Local\Temp\ok".to_owned()));
    }

    #[test]
    fn refs_dir_watcher_extended_detects_new_file_dir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("watched_sub");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let Some(mut watcher) = RefsDirWatcher::start(td.path()) else {
            return;
        };
        let target = sub.join("hello.txt");
        assert!(std::fs::write(&target, b"ping").is_ok());
        let mut seen = Vec::new();
        for _ in 0..20 {
            let batch = watcher.poll_dirty_prefixes(16);
            if !batch.is_empty() {
                seen.extend(batch);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        assert!(
            seen.iter()
                .any(|p| p.eq_ignore_ascii_case(&sub.to_string_lossy())),
            "expected dirty prefix {}, got {:?}",
            sub.display(),
            seen
        );
    }
}
