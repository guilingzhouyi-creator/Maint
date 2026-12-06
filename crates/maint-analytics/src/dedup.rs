use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{
    group_sorted_collisions, partition_duplicates_by, sha256_bytes_raw, sha256_reader_raw,
    FastHashMap, FastHashSet, GuardedTarget, PathNodeId, PathTrieArena, SymId,
};
use maint_win32::filesystem_ntfs::{
    files_share_same_extents, is_file_locked, is_refs_volume_path, is_rotational_disk,
    open_file_sequential_read, query_file_allocated_ranges, query_file_first_lcn,
    query_volume_serial, walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use maint_win32::memory_pdh::round_n;
use maint_win32::ntfs_dedup::{
    link_immutable_duplicate_ntfs, link_immutable_duplicate_ntfs_preverified,
    NtfsImmutableLinkOutcome,
};
use maint_win32::refs_clone::{clone_file_extents_refs, RefsCloneOutcome};
use maint_win32::usn_journal::{enum_ntfs_mft_arena_with_opts, stat_mft_parent_dirs_batch};
use maint_win32::{is_current_process_admin, MftEnumOptions, VolumeScanBackend};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DedupAlgo {
    #[default]
    Blake3,
    Sha256,
}

impl DedupAlgo {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
        }
    }

    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw.unwrap_or("blake3").trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Self::Sha256,
            _ => Self::Blake3,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Blake3 => 1,
            Self::Sha256 => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DedupExecutionMode {
    #[default]
    DryRun,
    RefsClone,
    NtfsImmutableHardlink,
    AutoByVolume,
}

impl DedupExecutionMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::RefsClone => "refs_clone",
            Self::NtfsImmutableHardlink => "ntfs_immutable_hardlink",
            Self::AutoByVolume => "auto_by_volume",
        }
    }

    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("dry_run")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "refs_clone" | "refs" => Self::RefsClone,
            "ntfs_immutable_hardlink" | "ntfs_hardlink" | "hardlink" => Self::NtfsImmutableHardlink,
            "auto_by_volume" | "auto" => Self::AutoByVolume,
            _ => Self::DryRun,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DedupOpts {
    pub root: PathBuf,
    pub min_kb: u64,
    pub refs_clone: bool,
    pub execution_mode: DedupExecutionMode,
    pub dry_run: bool,
    pub ignore_hw_guard: bool,
    pub cache_dir: Option<PathBuf>,
    pub algo: DedupAlgo,
    pub scan_backend: VolumeScanBackend,
    pub max_groups_reported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupGroup {
    #[serde(rename = "digest", default)]
    pub digest: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "fileBytes")]
    pub file_bytes: u64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupReport {
    pub ok: bool,
    pub root: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "scanBackendUsed", default)]
    pub scan_backend_used: String,
    #[serde(rename = "lbaOrdered", default)]
    pub lba_ordered: bool,
    #[serde(rename = "isRefsVolume")]
    pub is_refs_volume: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "refsCloneRequested")]
    pub refs_clone_requested: bool,
    #[serde(rename = "minBytes")]
    pub min_bytes: u64,
    #[serde(rename = "scannedFiles")]
    pub scanned_files: usize,
    #[serde(rename = "hardlinksSkipped", default)]
    pub hardlinks_skipped: usize,
    #[serde(rename = "alreadySharedFiles", default)]
    pub already_shared_files: usize,
    #[serde(rename = "cloudPlaceholdersSkipped", default)]
    pub cloud_placeholders_skipped: usize,
    #[serde(rename = "sizeBuckets")]
    pub size_buckets: usize,
    #[serde(rename = "partialBuckets")]
    pub partial_buckets: usize,
    #[serde(rename = "duplicateGroups")]
    pub duplicate_groups: usize,
    #[serde(rename = "duplicateFiles")]
    pub duplicate_files: usize,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "clonedFiles")]
    pub cloned_files: usize,
    #[serde(rename = "clonedBytes")]
    pub cloned_bytes: u64,
    #[serde(rename = "clonedMb")]
    pub cloned_mb: f64,
    #[serde(rename = "linkedFiles", default)]
    pub linked_files: usize,
    #[serde(rename = "linkedBytes", default)]
    pub linked_bytes: u64,
    #[serde(rename = "linkedMb", default)]
    pub linked_mb: f64,
    #[serde(rename = "executionMode", default)]
    pub execution_mode: String,
    #[serde(rename = "skippedReasons")]
    pub skipped_reasons: BTreeMap<String, usize>,
    pub groups: Vec<DedupGroup>,
}

const EDGE_WINDOW: usize = 4096;
const TRIPLE_EDGE_LIMIT: u64 = (EDGE_WINDOW * 3) as u64;
const EDGE_CACHE_FILE_BLAKE3: &str = maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BLAKE3_BIN;
const EDGE_CACHE_FILE_SHA256: &str = maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_SHA256_BIN;
const LEGACY_EDGE_CACHE_BIN: &str = maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_BIN;
const LEGACY_EDGE_CACHE_JSON: &str = maint_core::config::catalog::FILE_DEDUP_EDGE_CACHE_JSON;
const EDGE_CACHE_MAGIC: &[u8; 6] = b"MDED04";
const EDGE_CACHE_MAX_ENTRIES: usize = 250_000;

fn edge_cache_file_name(algo: DedupAlgo) -> &'static str {
    match algo {
        DedupAlgo::Blake3 => EDGE_CACHE_FILE_BLAKE3,
        DedupAlgo::Sha256 => EDGE_CACHE_FILE_SHA256,
    }
}

#[derive(Debug, Clone, Copy)]
struct FileCandidate {
    len: u64,
    alloc_bytes: u64,
    write_ft: u64,
    attributes: u32,
    node: PathNodeId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EdgeCacheEntry {
    len: u64,
    mtime_ns: i64,
    hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct EdgeCacheStore {
    schema: u32,
    entries: FastHashMap<String, EdgeCacheEntry>,
}

fn hex_to_hash32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hash32_to_hex(h: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![0u8; 64];
    for (i, &b) in h.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xF) as usize];
    }
    String::from_utf8(out).unwrap_or_default()
}

type EdgeCacheMap = FastHashMap<String, (u64, i64, [u8; 32])>;

fn load_edge_cache(dir: Option<&Path>, algo: DedupAlgo) -> EdgeCacheMap {
    let Some(d) = dir else {
        return FastHashMap::default();
    };
    for fname in [edge_cache_file_name(algo), LEGACY_EDGE_CACHE_BIN] {
        let bin_p = d.join(fname);
        if let Ok(raw) = std::fs::read(&bin_p) {
            if raw.len() >= 11 && &raw[..6] == EDGE_CACHE_MAGIC && raw[6] == algo.tag() {
                let count = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]) as usize;
                let mut map = FastHashMap::with_capacity_and_hasher(
                    count.min(EDGE_CACHE_MAX_ENTRIES),
                    Default::default(),
                );
                let mut off = 11usize;
                while off + 52 <= raw.len() && map.len() < EDGE_CACHE_MAX_ENTRIES {
                    let len = u64::from_le_bytes([
                        raw[off],
                        raw[off + 1],
                        raw[off + 2],
                        raw[off + 3],
                        raw[off + 4],
                        raw[off + 5],
                        raw[off + 6],
                        raw[off + 7],
                    ]);
                    let mtime_ft = i64::from_le_bytes([
                        raw[off + 8],
                        raw[off + 9],
                        raw[off + 10],
                        raw[off + 11],
                        raw[off + 12],
                        raw[off + 13],
                        raw[off + 14],
                        raw[off + 15],
                    ]);
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(&raw[off + 16..off + 48]);
                    let plen = u32::from_le_bytes([
                        raw[off + 48],
                        raw[off + 49],
                        raw[off + 50],
                        raw[off + 51],
                    ]) as usize;
                    off += 52;
                    if off + plen > raw.len() {
                        break;
                    }
                    if let Ok(path_s) = std::str::from_utf8(&raw[off..off + plen]) {
                        map.insert(path_s.to_owned(), (len, mtime_ft, digest));
                    }
                    off += plen;
                }
                return map;
            }
        }
    }

    if algo == DedupAlgo::Sha256 {
        let json_p = d.join(LEGACY_EDGE_CACHE_JSON);
        if let Ok(raw) = std::fs::read_to_string(&json_p) {
            if let Ok(store) = serde_json::from_str::<EdgeCacheStore>(&raw) {
                let mut map =
                    FastHashMap::with_capacity_and_hasher(store.entries.len(), Default::default());
                for (k, v) in store.entries {
                    if let Some(digest) = hex_to_hash32(&v.hash_hex) {
                        map.insert(k, (v.len, v.mtime_ns, digest));
                    }
                }
                return map;
            }
        }
    }
    FastHashMap::default()
}

fn save_edge_cache(
    dir: Option<&Path>,
    algo: DedupAlgo,
    map: &FastHashMap<String, (u64, i64, [u8; 32])>,
    live_keys: &FastHashSet<String>,
) {
    let Some(d) = dir else {
        return;
    };
    let prioritize_live = map.len() > EDGE_CACHE_MAX_ENTRIES;
    let take_cnt = map.len().min(EDGE_CACHE_MAX_ENTRIES);
    let mut raw = Vec::with_capacity(11 + take_cnt * 120);
    raw.extend_from_slice(EDGE_CACHE_MAGIC);
    raw.push(algo.tag());
    let mut written = 0u32;
    let cnt_pos = raw.len();
    raw.extend_from_slice(&0u32.to_le_bytes());
    let push_entry = |raw: &mut Vec<u8>,
                      written: &mut u32,
                      k: &str,
                      len: u64,
                      mtime_ft: i64,
                      digest: &[u8; 32]| {
        let kb = k.as_bytes();
        let Ok(plen) = u32::try_from(kb.len()) else {
            return;
        };
        raw.extend_from_slice(&len.to_le_bytes());
        raw.extend_from_slice(&mtime_ft.to_le_bytes());
        raw.extend_from_slice(digest);
        raw.extend_from_slice(&plen.to_le_bytes());
        raw.extend_from_slice(kb);
        *written += 1;
    };
    for (k, &(len, mtime_ft, ref digest)) in map {
        if written as usize >= EDGE_CACHE_MAX_ENTRIES {
            break;
        }
        if !prioritize_live || live_keys.contains(k) {
            push_entry(&mut raw, &mut written, k, len, mtime_ft, digest);
        }
    }
    if prioritize_live && (written as usize) < EDGE_CACHE_MAX_ENTRIES {
        for (k, &(len, mtime_ft, ref digest)) in map {
            if written as usize >= EDGE_CACHE_MAX_ENTRIES {
                break;
            }
            if !live_keys.contains(k) {
                push_entry(&mut raw, &mut written, k, len, mtime_ft, digest);
            }
        }
    }
    raw[cnt_pos..cnt_pos + 4].copy_from_slice(&written.to_le_bytes());
    let target = d.join(edge_cache_file_name(algo));
    let _ = maint_core::sync::write_atomic_bytes(&target, &raw);
}

fn hash_slice_with(bytes: &[u8], algo: DedupAlgo) -> [u8; 32] {
    match algo {
        DedupAlgo::Blake3 => *blake3::hash(bytes).as_bytes(),
        DedupAlgo::Sha256 => sha256_bytes_raw(bytes),
    }
}

fn hash_file_stream_with(
    path: &Path,
    len: u64,
    attributes: u32,
    algo: DedupAlgo,
) -> std::io::Result<[u8; 32]> {
    let f = open_file_sequential_read(path)?;
    if (attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0 && len > 0 {
        if let Some(ranges) = query_file_allocated_ranges(path, len) {
            return hash_reader_with(SparseAllocatedReader::new(f, len, ranges), algo);
        }
    }
    hash_reader_with(f, algo)
}

fn hash_reader_with<R: Read>(mut reader: R, algo: DedupAlgo) -> std::io::Result<[u8; 32]> {
    match algo {
        DedupAlgo::Sha256 => sha256_reader_raw(reader).map(|(d, _)| d),
        DedupAlgo::Blake3 => {
            let mut hasher = blake3::Hasher::new();
            let mut buf = maint_core::global_io_buffer_pool().acquire();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(*hasher.finalize().as_bytes())
        }
    }
}

struct SparseAllocatedReader<R> {
    reader: R,
    total_len: u64,
    ranges: Vec<(u64, u64)>,
    range_idx: usize,
    cursor: u64,
    seeked_to: Option<u64>,
}

impl<R> SparseAllocatedReader<R> {
    fn new(reader: R, total_len: u64, ranges: Vec<(u64, u64)>) -> Self {
        Self {
            reader,
            total_len,
            ranges,
            range_idx: 0,
            cursor: 0,
            seeked_to: None,
        }
    }
}

impl<R: Read + Seek> Read for SparseAllocatedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if dst.is_empty() || self.cursor >= self.total_len {
            return Ok(0);
        }
        while self.range_idx < self.ranges.len() {
            let (off, rlen) = self.ranges[self.range_idx];
            let end = off.saturating_add(rlen).min(self.total_len);
            if end <= self.cursor {
                self.range_idx += 1;
                continue;
            }
            if self.cursor < off {
                let gap = (off - self.cursor).min(dst.len() as u64) as usize;
                dst[..gap].fill(0);
                self.cursor += gap as u64;
                return Ok(gap);
            }
            if self.seeked_to != Some(self.cursor) {
                self.reader.seek(SeekFrom::Start(self.cursor))?;
            }
            let want = (end - self.cursor).min(dst.len() as u64) as usize;
            let n = self.reader.read(&mut dst[..want])?;
            if n == 0 {
                // Short read at allocated range end -> advance cursor cleanly via zero pad if needed.
                let pad = want;
                dst[..pad].fill(0);
                self.cursor += pad as u64;
                self.seeked_to = None;
                return Ok(pad);
            }
            self.cursor += n as u64;
            self.seeked_to = Some(self.cursor);
            return Ok(n);
        }
        let rem = (self.total_len - self.cursor).min(dst.len() as u64) as usize;
        dst[..rem].fill(0);
        self.cursor += rem as u64;
        Ok(rem)
    }
}

fn read_chunk_full<R: Read>(reader: &mut R, dst: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = reader.read(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn partial_hash_file(path: &Path, len: u64, algo: DedupAlgo) -> std::io::Result<[u8; 32]> {
    let mut f = open_file_sequential_read(path)?;
    if len <= TRIPLE_EDGE_LIMIT {
        let mut buf = [0u8; EDGE_WINDOW * 3];
        let want = (len as usize).min(buf.len());
        let read = read_chunk_full(&mut f, &mut buf[..want])?;
        return Ok(hash_slice_with(&buf[..read], algo));
    }
    let mut buf = [0u8; 8 + EDGE_WINDOW * 3];
    buf[..8].copy_from_slice(&len.to_le_bytes());
    let n_head = read_chunk_full(&mut f, &mut buf[8..8 + EDGE_WINDOW])?;
    let mid_start = (len / 2).saturating_sub((EDGE_WINDOW / 2) as u64);
    f.seek(SeekFrom::Start(mid_start))?;
    let n_mid = read_chunk_full(&mut f, &mut buf[8 + n_head..8 + n_head + EDGE_WINDOW])?;
    let tail_start = len.saturating_sub(EDGE_WINDOW as u64);
    f.seek(SeekFrom::Start(tail_start))?;
    let n_tail = read_chunk_full(
        &mut f,
        &mut buf[8 + n_head + n_mid..8 + n_head + n_mid + EDGE_WINDOW],
    )?;
    Ok(hash_slice_with(&buf[..8 + n_head + n_mid + n_tail], algo))
}

fn is_excluded_dedup_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
}

/// 3-stage duplicate detection (`Size -> 4 KiB Head+Tail Partial Hash -> Full BLAKE3/SHA-256`)
/// backed by work-stealing `FileIdBothDirectoryInfo` traversal, `PathTrieArena` prefix compression,
/// flat collision partitioning, optional HDD LBA ordering, and typestate ReFS block cloning.
pub fn run_dedup(policy: &Policy, opts: &DedupOpts) -> Result<DedupReport> {
    let hw = crate::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        false,
    );
    let min_bytes = opts.min_kb.max(1).saturating_mul(1024);
    let is_refs = is_refs_volume_path(&opts.root);
    let is_hdd = is_rotational_disk(&opts.root).unwrap_or(false);

    // Stage 0: Elevated NTFS fast path via MFT FRN (`FSCTL_ENUM_USN_DATA`) for drive-root scans
    // (or explicit `VolumeScanBackend::MftUsnEnum`), else parallel work-stealing directory walk.
    let is_drive_root = {
        let raw = opts.root.to_string_lossy();
        let clean = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches(['\\', '/']);
        clean.len() == 2 && clean.as_bytes()[0].is_ascii_alphabetic() && clean.as_bytes()[1] == b':'
    };
    let try_mft = opts.root.is_dir()
        && !is_refs
        && match opts.scan_backend {
            VolumeScanBackend::MftUsnEnum => true,
            VolumeScanBackend::Auto => is_drive_root && is_current_process_admin(),
            VolumeScanBackend::WorkstealDirWalk => false,
        };
    let mut scan_backend_used = "worksteal_dir_walk";
    let mut arena = PathTrieArena::with_capacity(1024);
    let mut candidates: Vec<FileCandidate> = Vec::new();
    let mut seen_file_ids: FastHashSet<(u32, u128)> =
        FastHashSet::with_capacity_and_hasher(4096, Default::default());
    let mut scanned_files = 0usize;
    let mut hardlinks_skipped = 0usize;
    let mut cloud_placeholders_skipped = 0usize;

    let mut run_dir_walk = || {
        #[derive(Default)]
        struct WalkLocal {
            cloud_skipped: usize,
            files: Vec<(String, u64, u64, u32, u32, u128)>,
        }
        struct DedupWalkSink<'a> {
            policy: &'a Policy,
            min_bytes: u64,
            out: std::sync::Mutex<WalkLocal>,
        }
        impl DirVisitSink for DedupWalkSink<'_> {
            type Local = WalkLocal;

            fn should_enter_dir(
                &self,
                _local: &mut Self::Local,
                entry: &KernelEntryRef<'_>,
            ) -> bool {
                use std::os::windows::ffi::OsStringExt;
                let name = std::ffi::OsString::from_wide(entry.name_u16);
                let name_str = name.to_string_lossy();
                if is_excluded_dedup_dir(&name_str) {
                    return false;
                }
                let p = entry.parent_dir.join(&name);
                !self.policy.is_protected_path(&p)
            }

            fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                if (entry.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK)
                    != 0
                {
                    local.cloud_skipped += 1;
                    return;
                }
                if entry.logical_eof < self.min_bytes {
                    return;
                }
                use std::os::windows::ffi::OsStringExt;
                let p = entry
                    .parent_dir
                    .join(std::ffi::OsString::from_wide(entry.name_u16));
                if self.policy.is_protected_path(&p) {
                    return;
                }
                local.files.push((
                    p.to_string_lossy().into_owned(),
                    entry.logical_eof,
                    entry.last_write_ft,
                    entry.attributes,
                    entry.volume_serial,
                    entry.file_id_128,
                ));
            }

            fn merge(&self, locals: Vec<Self::Local>) {
                if let Ok(mut g) = self.out.lock() {
                    for l in locals {
                        g.cloud_skipped += l.cloud_skipped;
                        g.files.extend(l.files);
                    }
                }
            }
        }
        let sink = DedupWalkSink {
            policy,
            min_bytes,
            out: std::sync::Mutex::new(WalkLocal::default()),
        };
        walk_kernel_tree_with(
            &opts.root,
            KernelDirScanOpts {
                compute_physical: false,
                probe_wof_physical: false,
                dedup_hardlinks: false,
                max_tracked_file_ids: 0,
                max_depth: None,
            },
            hw.effective_threads,
            hw.background_io_priority,
            &sink,
        );
        let collected = sink.out.into_inner().unwrap_or_default();
        cloud_placeholders_skipped += collected.cloud_skipped;
        candidates.reserve(collected.files.len());
        seen_file_ids.reserve(collected.files.len());
        for (p_str, len, write_ft, attributes, vol_ser, fid_128) in collected.files {
            if fid_128 != 0 && !seen_file_ids.insert((vol_ser, fid_128)) {
                hardlinks_skipped += 1;
                continue;
            }
            scanned_files += 1;
            let node = arena.push_path_str(None, &p_str);
            candidates.push(FileCandidate {
                len,
                alloc_bytes: len,
                write_ft,
                attributes,
                node,
            });
        }
    };

    if try_mft {
        if let Some(arena_idx) = enum_ntfs_mft_arena_with_opts(
            &opts.root,
            MftEnumOptions {
                max_records: 5_000_000,
                skip_system_noise: true,
            },
            60.0,
        ) {
            scan_backend_used = "mft_usn_enum";
            let vol_ser = query_volume_serial(&opts.root);
            let allowed_dirs = arena_idx.matching_dir_nodes(&opts.root);
            let mut dir_cache: FastHashMap<PathNodeId, bool> = FastHashMap::default();
            let mut matching_indices: Vec<usize> =
                Vec::with_capacity(arena_idx.entries.len().min(65_536));
            let mut unique_dir_nodes: Vec<PathNodeId> = Vec::new();
            let mut seen_dir_nodes: FastHashSet<PathNodeId> = FastHashSet::default();
            let mut path_buf = String::with_capacity(160);
            let mut sym_scratch: Vec<SymId> = Vec::with_capacity(16);

            for (idx, e) in arena_idx.entries.iter().enumerate() {
                if (e.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
                    cloud_placeholders_skipped += 1;
                    continue;
                }
                if let Some(ref allowed) = allowed_dirs {
                    if !allowed.contains(&e.dir_node) {
                        continue;
                    }
                }
                let dir_ok = if let Some(&cached) = dir_cache.get(&e.dir_node) {
                    cached
                } else {
                    let excluded = arena_idx.dir_has_component(e.dir_node, is_excluded_dedup_dir);
                    let ok = if excluded {
                        false
                    } else {
                        arena_idx.arena.materialize_into(
                            e.dir_node,
                            &mut path_buf,
                            &mut sym_scratch,
                        );
                        !policy.is_protected_path(Path::new(&path_buf))
                    };
                    dir_cache.insert(e.dir_node, ok);
                    ok
                };
                if !dir_ok {
                    continue;
                }
                matching_indices.push(idx);
                if seen_dir_nodes.insert(e.dir_node) {
                    unique_dir_nodes.push(e.dir_node);
                }
            }

            let dir_meta_map = stat_mft_parent_dirs_batch(&arena_idx, &unique_dir_nodes);
            candidates.reserve(matching_indices.len());
            seen_file_ids.reserve(matching_indices.len());
            for idx in matching_indices {
                let e = &arena_idx.entries[idx];
                let Some(children) = dir_meta_map.get(&e.dir_node) else {
                    continue;
                };
                let Some(&meta) = children.get(&e.name) else {
                    continue;
                };
                if meta.is_dir {
                    continue;
                }
                if (meta.attributes & maint_win32::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0
                {
                    cloud_placeholders_skipped += 1;
                    continue;
                }
                if meta.logical_eof < min_bytes {
                    continue;
                }
                let fid_128 = if meta.file_id_128 != 0 {
                    meta.file_id_128
                } else {
                    u128::from(e.frn)
                };
                if fid_128 != 0 && !seen_file_ids.insert((vol_ser, fid_128)) {
                    hardlinks_skipped += 1;
                    continue;
                }
                arena_idx.materialize_entry_into(e, &mut path_buf, &mut sym_scratch);
                if policy.is_protected_path(Path::new(&path_buf)) {
                    continue;
                }
                scanned_files += 1;
                let node = arena.push_path_str(None, &path_buf);
                candidates.push(FileCandidate {
                    len: meta.logical_eof,
                    alloc_bytes: meta.logical_eof,
                    write_ft: meta.write_ft,
                    attributes: meta.attributes,
                    node,
                });
            }
        } else if opts.root.is_dir() {
            run_dir_walk();
        }
    } else if opts.root.is_dir() {
        run_dir_walk();
    }

    // Stage 1: Flat-sort duplicate size buckets (`partition_duplicates_by`).
    let size_groups = partition_duplicates_by(candidates, |c| Some(c.len));
    let size_buckets = size_groups.len();
    let mut size_candidates: Vec<(FileCandidate, PathBuf, String)> = Vec::new();
    let mut path_scratch = String::with_capacity(128);
    let mut sym_scratch: Vec<SymId> = Vec::with_capacity(16);
    for (_, grp) in size_groups {
        for mut cand in grp {
            arena.materialize_into(cand.node, &mut path_scratch, &mut sym_scratch);
            let pb = PathBuf::from(&path_scratch);
            if (cand.attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0 {
                if let Some(ranges) = query_file_allocated_ranges(&pb, cand.len) {
                    cand.alloc_bytes = ranges
                        .into_iter()
                        .map(|(_, l)| l)
                        .sum::<u64>()
                        .min(cand.len);
                }
            }
            let key_low = path_scratch.to_ascii_lowercase();
            size_candidates.push((cand, pb, key_low));
        }
    }

    const LCN_UNQUERIED: u64 = u64::MAX - 1;
    #[derive(Clone)]
    struct Stage2Entry {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        ph: [u8; 32],
        path: PathBuf,
        lcn: u64,
    }
    struct Stage2Job {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        path: PathBuf,
        mtime_ft: i64,
        key_low: String,
        lcn: u64,
    }
    struct Stage2Hashed {
        len: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        ph: [u8; 32],
        path: PathBuf,
        mtime_ft: i64,
        key_low: String,
        lcn: u64,
    }
    struct PartialCandidate {
        len: u64,
        path: PathBuf,
        lcn: u64,
        alloc_bytes: u64,
        write_ft: u64,
        attributes: u32,
        known_full: Option<[u8; 32]>,
    }
    // Stage 2: Parallel 4 KiB head+mid+tail partial hash + per-algo compact binary edge cache.
    let mut edge_cache = load_edge_cache(opts.cache_dir.as_deref(), opts.algo);
    let mut cached_hits: Vec<Stage2Entry> = Vec::with_capacity(size_candidates.len());
    let mut to_hash: Vec<Stage2Job> = Vec::new();
    let mut live_keys: FastHashSet<String> = FastHashSet::with_capacity_and_hasher(
        size_candidates.len().min(65_536),
        Default::default(),
    );
    for (cand, pb, key_low) in size_candidates {
        if opts.cache_dir.is_some() {
            live_keys.insert(key_low.clone());
        }
        let mtime_ft = cand.write_ft.min(i64::MAX as u64) as i64;
        if let Some(&(c_len, c_mt, c_hash)) = edge_cache.get(&key_low) {
            if c_len == cand.len && c_mt == mtime_ft {
                cached_hits.push(Stage2Entry {
                    len: cand.len,
                    alloc_bytes: cand.alloc_bytes,
                    write_ft: cand.write_ft,
                    attributes: cand.attributes,
                    ph: c_hash,
                    path: pb,
                    lcn: LCN_UNQUERIED,
                });
                continue;
            }
        }
        let lcn = if is_hdd {
            query_file_first_lcn(&pb).unwrap_or(u64::MAX)
        } else {
            0
        };
        to_hash.push(Stage2Job {
            len: cand.len,
            alloc_bytes: cand.alloc_bytes,
            write_ft: cand.write_ft,
            attributes: cand.attributes,
            path: pb,
            mtime_ft,
            key_low,
            lcn,
        });
    }
    if is_hdd && to_hash.len() > 1 {
        to_hash.sort_unstable_by(|a, b| a.lcn.cmp(&b.lcn).then_with(|| a.key_low.cmp(&b.key_low)));
    } else if to_hash.len() > 1 {
        // Group SSD I/O by physical volume/prefix order for page-cache locality.
        to_hash.sort_unstable_by(|a, b| a.key_low.cmp(&b.key_low));
    }

    let io_threads = if is_hdd {
        hw.effective_threads.min(2)
    } else {
        hw.effective_threads
    };
    let algo = opts.algo;
    let fresh_hits: Vec<Stage2Hashed> =
        crate::compute_guard::run_in_bounded_pool(io_threads, hw.background_io_priority, || {
            to_hash
                .into_par_iter()
                .filter_map(|job| {
                    let ph = partial_hash_file(&job.path, job.len, algo).ok()?;
                    Some(Stage2Hashed {
                        len: job.len,
                        alloc_bytes: job.alloc_bytes,
                        write_ft: job.write_ft,
                        attributes: job.attributes,
                        ph,
                        path: job.path,
                        mtime_ft: job.mtime_ft,
                        key_low: job.key_low,
                        lcn: job.lcn,
                    })
                })
                .collect()
        });
    let cache_dirty = !fresh_hits.is_empty() && opts.cache_dir.is_some();
    for h in fresh_hits {
        if opts.cache_dir.is_some() {
            edge_cache.insert(h.key_low, (h.len, h.mtime_ft, h.ph));
        }
        cached_hits.push(Stage2Entry {
            len: h.len,
            alloc_bytes: h.alloc_bytes,
            write_ft: h.write_ft,
            attributes: h.attributes,
            ph: h.ph,
            path: h.path,
            lcn: h.lcn,
        });
    }
    if cache_dirty {
        save_edge_cache(opts.cache_dir.as_deref(), algo, &edge_cache, &live_keys);
    }

    type PartialVal = (PathBuf, u64, u64, u64, u32);
    type PartialBucketEntry = ((u64, [u8; 32]), PartialVal);
    let partial_keyed: Vec<PartialBucketEntry> = cached_hits
        .into_iter()
        .map(|s| {
            (
                (s.len, s.ph),
                (s.path, s.lcn, s.alloc_bytes, s.write_ft, s.attributes),
            )
        })
        .collect();
    let partial_groups = group_sorted_collisions(partial_keyed);
    let partial_buckets = partial_groups.len();
    let mut partial_candidates: Vec<PartialCandidate> = Vec::new();
    for ((sz, ph), grp) in partial_groups {
        let known_full = (sz <= TRIPLE_EDGE_LIMIT).then_some(ph);
        for (p, known_lcn, alloc_b, wft, attrs) in grp {
            let lcn = if is_hdd && known_full.is_none() {
                if known_lcn == LCN_UNQUERIED {
                    query_file_first_lcn(&p).unwrap_or(u64::MAX)
                } else {
                    known_lcn
                }
            } else {
                0
            };
            partial_candidates.push(PartialCandidate {
                len: sz,
                path: p,
                lcn,
                alloc_bytes: alloc_b,
                write_ft: wft,
                attributes: attrs,
                known_full,
            });
        }
    }
    if is_hdd && partial_candidates.len() > 1 {
        partial_candidates.sort_unstable_by_key(|x| x.lcn);
    } else if partial_candidates.len() > 1 {
        partial_candidates.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    }

    // Stage 3: Parallel full-file verification (`BLAKE3` / `SHA-256`) + flat collision grouping.
    // Files `<= TRIPLE_EDGE_LIMIT` (`12 KiB`) were completely read and hashed in Stage 2, skipping redundant open/read.
    type FullGroupVal = (PathBuf, u64, u64);
    let full_keyed: Vec<((u64, [u8; 32]), FullGroupVal)> =
        crate::compute_guard::run_in_bounded_pool(io_threads, hw.background_io_priority, || {
            partial_candidates
                .into_par_iter()
                .filter_map(|c| {
                    let digest = match c.known_full {
                        Some(d) => d,
                        None => hash_file_stream_with(&c.path, c.len, c.attributes, algo).ok()?,
                    };
                    Some(((c.len, digest), (c.path, c.alloc_bytes, c.write_ft)))
                })
                .collect()
        });
    let full_groups = group_sorted_collisions(full_keyed);

    let mut groups: Vec<DedupGroup> = Vec::with_capacity(full_groups.len());
    let mut duplicate_files = 0usize;
    let mut already_shared_files = 0usize;
    let mut reclaimable_bytes = 0u64;
    let mut cloned_files = 0usize;
    let mut cloned_bytes = 0u64;
    let mut linked_files = 0usize;
    let mut linked_bytes = 0u64;
    let mut skipped_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let effective_mode = if opts.dry_run {
        DedupExecutionMode::DryRun
    } else if opts.execution_mode != DedupExecutionMode::DryRun {
        opts.execution_mode
    } else if opts.refs_clone {
        DedupExecutionMode::RefsClone
    } else {
        DedupExecutionMode::DryRun
    };
    let immutable_root_strs: Vec<String> = policy
        .autogc
        .immutable_dedup_roots
        .iter()
        .map(|raw| maint_core::config::expand_env_vars(raw.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    let immutable_trie = maint_core::PathPrefixTrie::compile(&immutable_root_strs);

    for ((file_bytes, digest_raw), mut entries) in full_groups {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let (canonical_p, _, canonical_wft) = entries[0].clone();
        let mut unshared_dups: Vec<(PathBuf, u64, u64)> = Vec::with_capacity(entries.len() - 1);
        for (dup_p, dup_alloc, dup_wft) in entries.into_iter().skip(1) {
            if is_refs && files_share_same_extents(&canonical_p, &dup_p) {
                already_shared_files += 1;
                *skipped_reasons
                    .entry("already_shared_extents".to_owned())
                    .or_insert(0) += 1;
                continue;
            }
            unshared_dups.push((dup_p, dup_alloc, dup_wft));
        }
        if unshared_dups.is_empty() {
            continue;
        }
        let dup_cnt = unshared_dups.len();
        duplicate_files += dup_cnt;
        let grp_recl: u64 = unshared_dups.iter().map(|(_, alloc_b, _)| *alloc_b).sum();
        reclaimable_bytes = reclaimable_bytes.saturating_add(grp_recl);

        if !opts.dry_run && effective_mode != DedupExecutionMode::DryRun {
            let use_refs_action = match effective_mode {
                DedupExecutionMode::RefsClone => is_refs,
                DedupExecutionMode::NtfsImmutableHardlink => false,
                DedupExecutionMode::AutoByVolume => is_refs,
                DedupExecutionMode::DryRun => false,
            };
            if effective_mode == DedupExecutionMode::RefsClone && !is_refs {
                *skipped_reasons
                    .entry("non_refs_volume".to_owned())
                    .or_insert(0) += dup_cnt;
            } else if effective_mode == DedupExecutionMode::NtfsImmutableHardlink && is_refs {
                *skipped_reasons
                    .entry("use_refs_clone_on_refs".to_owned())
                    .or_insert(0) += dup_cnt;
            } else {
                for (dup_p, _, dup_wft) in &unshared_dups {
                    let validated = GuardedTarget::new((canonical_p.as_path(), dup_p.as_path()))
                        .validate_with(|(s, d)| {
                            if policy.is_protected_path(s) || policy.is_protected_path(d) {
                                return Err("protected_path");
                            }
                            if is_file_locked(s) || is_file_locked(d) {
                                return Err("file_locked");
                            }
                            if !use_refs_action
                                && effective_mode == DedupExecutionMode::AutoByVolume
                                && (immutable_root_strs.is_empty()
                                    || !immutable_trie.contains_or_is_descendant(s)
                                    || !immutable_trie.contains_or_is_descendant(d))
                            {
                                return Err("outside_immutable_dedup_roots");
                            }
                            Ok(())
                        });
                    match validated {
                        Err(reason) => {
                            *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                        }
                        Ok(guarded) => {
                            let (s, d) = guarded.into_inner();
                            if use_refs_action {
                                match clone_file_extents_refs(s, d) {
                                    Ok(RefsCloneOutcome::Cloned { logical_bytes, .. }) => {
                                        cloned_files += 1;
                                        cloned_bytes = cloned_bytes.saturating_add(logical_bytes);
                                    }
                                    Ok(RefsCloneOutcome::SkippedUnsupported(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("clone_ioctl_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            } else {
                                let res = if canonical_wft > 0 && *dup_wft > 0 {
                                    link_immutable_duplicate_ntfs_preverified(
                                        s,
                                        d,
                                        file_bytes,
                                        canonical_wft,
                                        *dup_wft,
                                    )
                                } else {
                                    link_immutable_duplicate_ntfs(s, d)
                                };
                                match res {
                                    Ok(NtfsImmutableLinkOutcome::Linked { saved_bytes }) => {
                                        linked_files += 1;
                                        linked_bytes = linked_bytes.saturating_add(saved_bytes);
                                    }
                                    Ok(NtfsImmutableLinkOutcome::Skipped(reason)) => {
                                        *skipped_reasons.entry(reason.to_owned()).or_insert(0) += 1;
                                    }
                                    Err(_) => {
                                        *skipped_reasons
                                            .entry("ntfs_hardlink_failed".to_owned())
                                            .or_insert(0) += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut group_paths = Vec::with_capacity(1 + unshared_dups.len());
        group_paths.push(canonical_p.display().to_string());
        for (dp, _, _) in unshared_dups {
            group_paths.push(dp.display().to_string());
        }
        let hex_buf = hash32_to_hex(&digest_raw);
        groups.push(DedupGroup {
            digest: hex_buf,
            digest_algo: algo.as_str().to_owned(),
            file_bytes,
            reclaimable_bytes: grp_recl,
            paths: group_paths,
        });
    }

    let duplicate_groups = groups.len();
    let max_ret = if opts.max_groups_reported == 0 {
        50
    } else {
        opts.max_groups_reported.min(500)
    };
    let groups = maint_core::select_top_k_unstable_by(groups, max_ret, |a, b| {
        b.reclaimable_bytes.cmp(&a.reclaimable_bytes)
    });

    Ok(DedupReport {
        ok: true,
        root: opts.root.display().to_string(),
        digest_algo: algo.as_str().to_owned(),
        scan_backend_used: scan_backend_used.to_owned(),
        lba_ordered: is_hdd,
        is_refs_volume: is_refs,
        dry_run: opts.dry_run,
        refs_clone_requested: opts.refs_clone || effective_mode == DedupExecutionMode::RefsClone,
        min_bytes,
        scanned_files,
        hardlinks_skipped,
        already_shared_files,
        cloud_placeholders_skipped,
        size_buckets,
        partial_buckets,
        duplicate_groups,
        duplicate_files,
        reclaimable_bytes,
        reclaimable_mb: round_n(reclaimable_bytes as f64 / 1_048_576.0, 2),
        cloned_files,
        cloned_bytes,
        cloned_mb: round_n(cloned_bytes as f64 / 1_048_576.0, 2),
        linked_files,
        linked_bytes,
        linked_mb: round_n(linked_bytes as f64 / 1_048_576.0, 2),
        execution_mode: effective_mode.as_str().to_owned(),
        skipped_reasons,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn dedup_finds_exact_duplicates_ignores_unique_and_git_and_respects_dry_run() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let sub = root.join("sub");
        let git_dir = root.join(".git");
        assert!(fs::create_dir_all(&sub).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());

        let mut payload_a = vec![b'A'; 70 * 1024];
        payload_a[70 * 1024 - 7] = b'Z';
        let mut payload_b = payload_a.clone();
        payload_b[35_000] = b'X'; // Same size & same 4KB head+tail, differs only in middle!

        let f1 = root.join("a1.bin");
        let f2 = sub.join("a2.bin");
        let f_mid_diff = sub.join("mid_diff.bin");
        let f_small = root.join("small.bin");
        let f_git = git_dir.join("pack.bin");

        assert!(fs::write(&f1, &payload_a).is_ok());
        assert!(fs::write(&f2, &payload_a).is_ok());
        // Hardlink of f1 must NOT be double-counted as reclaimable duplicate bytes on NTFS/ReFS.
        let f_hl = sub.join("a1_hardlink.bin");
        let hl_created = fs::hard_link(&f1, &f_hl).is_ok();
        assert!(fs::write(&f_mid_diff, &payload_b).is_ok());
        assert!(fs::write(&f_small, b"tiny").is_ok());
        assert!(fs::write(&f_git, &payload_a).is_ok());

        let pol = Policy::default();
        let cache_dir = root.join("cache_state");
        let rep = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: true,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                ..Default::default()
            },
        );
        assert!(rep.is_ok(), "dedup failed: {rep:?}");
        if let Ok(r) = rep {
            assert_eq!(r.scanned_files, 3);
            if hl_created {
                assert_eq!(r.hardlinks_skipped, 1);
            }
            assert_eq!(r.duplicate_groups, 1);
            assert_eq!(r.duplicate_files, 1);
            assert_eq!(r.reclaimable_bytes, 70 * 1024);
            assert_eq!(r.cloned_files, 0);
            assert!(r.dry_run);
            assert_eq!(r.groups[0].digest_algo, "blake3");
            assert_eq!(r.groups[0].digest.len(), 64);
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());
        let rep2 = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: false,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                algo: DedupAlgo::Blake3,
                ..Default::default()
            },
        );
        assert!(rep2.is_ok());
        if let Ok(r2) = rep2 {
            assert_eq!(r2.duplicate_files, 1);
            assert_eq!(r2.digest_algo, "blake3");
        }

        let rep_sha = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: false,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                algo: DedupAlgo::Sha256,
                ..Default::default()
            },
        );
        assert!(rep_sha.is_ok());
        if let Ok(rs) = rep_sha {
            assert_eq!(rs.duplicate_files, 1);
            assert_eq!(rs.digest_algo, "sha256");
            assert_eq!(rs.groups[0].digest_algo, "sha256");
            assert_eq!(rs.groups[0].digest.len(), 64);
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());
        assert!(cache_dir.join(EDGE_CACHE_FILE_SHA256).is_file());

        if !maint_win32::is_refs_volume_path(root) {
            let link_rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: root.to_path_buf(),
                    min_kb: 64,
                    execution_mode: DedupExecutionMode::NtfsImmutableHardlink,
                    dry_run: false,
                    ..Default::default()
                },
            );
            assert!(link_rep.is_ok(), "ntfs hardlink dedup failed: {link_rep:?}");
            if let Ok(lr) = link_rep {
                assert_eq!(lr.linked_files, 1);
                assert_eq!(lr.linked_bytes, 70 * 1024);
                assert_eq!(lr.execution_mode, "ntfs_immutable_hardlink");
            }
        }
    }

    #[test]
    fn dedup_3point_partial_hash_catches_middle_diff_above_12kb() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p_a = td.path().join("a.bin");
        let p_b = td.path().join("b.bin");
        let p_small = td.path().join("small.bin");
        let len = 24 * 1024usize;
        let a = vec![0x55u8; len];
        let mut b = a.clone();
        b[len / 2] = 0xAA;
        assert!(fs::write(&p_a, &a).is_ok());
        assert!(fs::write(&p_b, &b).is_ok());
        assert!(fs::write(&p_small, vec![0x33u8; 10 * 1024]).is_ok());

        let h_a = partial_hash_file(&p_a, len as u64, DedupAlgo::Blake3);
        let h_b = partial_hash_file(&p_b, len as u64, DedupAlgo::Blake3);
        assert!(h_a.is_ok() && h_b.is_ok());
        assert_ne!(
            h_a.ok(),
            h_b.ok(),
            "3-point edge sample must differentiate mid block"
        );

        let ph_small = partial_hash_file(&p_small, 10 * 1024, DedupAlgo::Blake3);
        let full_small = hash_file_stream_with(&p_small, 10 * 1024, 0, DedupAlgo::Blake3);
        assert_eq!(
            ph_small.ok(),
            full_small.ok(),
            "<=12KiB must match full stream hash"
        );
    }
}
