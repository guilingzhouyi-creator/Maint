use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{sha256_bytes_raw, sha256_file_raw};
use maint_win32::filesystem_ntfs::{is_file_locked, is_refs_volume_path};
use maint_win32::memory_pdh::round_n;
use maint_win32::metadata_is_reparse_or_symlink;
use maint_win32::refs_clone::{clone_file_extents_refs, RefsCloneOutcome};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Default)]
pub struct DedupOpts {
    pub root: PathBuf,
    pub min_kb: u64,
    pub refs_clone: bool,
    pub dry_run: bool,
    pub ignore_hw_guard: bool,
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupGroup {
    #[serde(rename = "sha256")]
    pub sha256: String,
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
    #[serde(rename = "skippedReasons")]
    pub skipped_reasons: BTreeMap<String, usize>,
    pub groups: Vec<DedupGroup>,
}

const EDGE_WINDOW: usize = 4096;
const EDGE_CACHE_FILE: &str = "dedup-edge-cache.json";
const EDGE_CACHE_MAX_ENTRIES: usize = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EdgeCacheEntry {
    len: u64,
    mtime_ns: i64,
    hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct EdgeCacheStore {
    schema: u32,
    entries: HashMap<String, EdgeCacheEntry>,
}

fn meta_mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64)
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
    let mut s = String::with_capacity(64);
    for b in h {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn load_edge_cache(dir: Option<&Path>) -> HashMap<String, (u64, i64, [u8; 32])> {
    let Some(d) = dir else {
        return HashMap::new();
    };
    let p = d.join(EDGE_CACHE_FILE);
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return HashMap::new();
    };
    let Ok(store) = serde_json::from_str::<EdgeCacheStore>(&raw) else {
        return HashMap::new();
    };
    let mut map = HashMap::with_capacity(store.entries.len());
    for (k, v) in store.entries {
        if let Some(digest) = hex_to_hash32(&v.hash_hex) {
            map.insert(k, (v.len, v.mtime_ns, digest));
        }
    }
    map
}

fn save_edge_cache(dir: Option<&Path>, map: &HashMap<String, (u64, i64, [u8; 32])>) {
    let Some(d) = dir else {
        return;
    };
    let mut entries: HashMap<String, EdgeCacheEntry> =
        HashMap::with_capacity(map.len().min(EDGE_CACHE_MAX_ENTRIES));
    for (k, (len, mtime_ns, digest)) in map.iter().take(EDGE_CACHE_MAX_ENTRIES) {
        entries.insert(
            k.clone(),
            EdgeCacheEntry {
                len: *len,
                mtime_ns: *mtime_ns,
                hash_hex: hash32_to_hex(digest),
            },
        );
    }
    let store = EdgeCacheStore { schema: 1, entries };
    if let Ok(json) = serde_json::to_string(&store) {
        let _ = maint_core::write_atomic_utf8(&d.join(EDGE_CACHE_FILE), &json);
    }
}

fn partial_hash_file(path: &Path, len: u64) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 8 + EDGE_WINDOW * 2];
    buf[..8].copy_from_slice(&len.to_le_bytes());
    let mut pos = 8usize;
    let n_head = f.read(&mut buf[pos..pos + EDGE_WINDOW])?;
    pos += n_head;
    if len > EDGE_WINDOW as u64 {
        let tail_start = len.saturating_sub(EDGE_WINDOW as u64);
        f.seek(SeekFrom::Start(tail_start))?;
        let n_tail = f.read(&mut buf[pos..pos + EDGE_WINDOW])?;
        pos += n_tail;
    }
    Ok(sha256_bytes_raw(&buf[..pos]))
}

fn is_excluded_dedup_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
}

/// 3-stage duplicate detection (Size -> 4 KiB Head+Tail Partial Hash -> Full SHA-256) with optional ReFS block cloning.
pub fn run_dedup(policy: &Policy, opts: &DedupOpts) -> Result<DedupReport> {
    let hw = crate::compute_guard::evaluate_hardware_guard(
        &policy.hardware_guard,
        opts.ignore_hw_guard,
        false,
    );
    let min_bytes = opts.min_kb.max(1).saturating_mul(1024);
    let is_refs = is_refs_volume_path(&opts.root);
    let mut sized_files: Vec<(u64, i64, PathBuf)> = Vec::new();
    let mut scanned_files = 0usize;

    if opts.root.is_dir() {
        let it = WalkDir::new(&opts.root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let nm = e.file_name().to_string_lossy();
                    if is_excluded_dedup_dir(&nm) || policy.is_protected_path(e.path()) {
                        return false;
                    }
                }
                true
            });
        for ent in it.flatten() {
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            if policy.is_protected_path(p) {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            if metadata_is_reparse_or_symlink(&meta) {
                continue;
            }
            let len = meta.len();
            if len < min_bytes {
                continue;
            }
            let mtime_ns = meta_mtime_ns(&meta);
            scanned_files += 1;
            sized_files.push((len, mtime_ns, p.to_path_buf()));
        }
    }

    // Flat sort + contiguous grouping replaces HashMap<u64, Vec<(PathBuf, i64)>> (~203 KiB RawTable bloat).
    sized_files.sort_unstable_by_key(|item| item.0);
    let mut size_candidates: Vec<(u64, PathBuf, i64)> = Vec::new();
    let mut size_buckets = 0usize;
    for grp in sized_files.chunk_by(|a, b| a.0 == b.0) {
        if grp.len() >= 2 {
            size_buckets += 1;
            for (sz, mt, p) in grp {
                size_candidates.push((*sz, p.clone(), *mt));
            }
        }
    }

    // Stage 2: Parallel 4 KiB head + tail partial hash with optional persistent edge cache (Czkawka pattern)
    let mut edge_cache = load_edge_cache(opts.cache_dir.as_deref());
    let mut cached_hits: Vec<(u64, [u8; 32], PathBuf)> = Vec::new();
    let mut to_hash: Vec<(u64, PathBuf, i64)> = Vec::new();
    for (sz, p, mt) in size_candidates {
        let key = p.to_string_lossy().to_ascii_lowercase();
        if let Some(&(c_len, c_mt, c_hash)) = edge_cache.get(&key) {
            if c_len == sz && c_mt == mt {
                cached_hits.push((sz, c_hash, p));
                continue;
            }
        }
        to_hash.push((sz, p, mt));
    }
    let fresh_hits: Vec<(u64, [u8; 32], PathBuf, i64)> = crate::compute_guard::run_in_bounded_pool(
        hw.effective_threads,
        hw.background_io_priority,
        || {
            to_hash
                .into_par_iter()
                .filter_map(|(sz, p, mt)| {
                    let ph = partial_hash_file(&p, sz).ok()?;
                    Some((sz, ph, p, mt))
                })
                .collect()
        },
    );
    let cache_dirty = !fresh_hits.is_empty() && opts.cache_dir.is_some();
    for (sz, ph, p, mt) in fresh_hits {
        if opts.cache_dir.is_some() {
            edge_cache.insert(p.to_string_lossy().to_ascii_lowercase(), (sz, mt, ph));
        }
        cached_hits.push((sz, ph, p));
    }
    if cache_dirty {
        save_edge_cache(opts.cache_dir.as_deref(), &edge_cache);
    }

    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<PathBuf>> = HashMap::new();
    for (sz, ph, p) in cached_hits {
        by_partial.entry((sz, ph)).or_default().push(p);
    }
    let partial_candidates: Vec<(u64, PathBuf)> = by_partial
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .flat_map(|((sz, _), paths)| paths.into_iter().map(move |p| (sz, p)))
        .collect();
    let partial_buckets = {
        let mut s = std::collections::HashSet::new();
        for (sz, _) in &partial_candidates {
            s.insert(*sz);
        }
        s.len()
    };

    // Stage 3: Parallel full-file SHA-256 verification inside hardware-bounded pool
    let full_hits: Vec<(u64, [u8; 32], PathBuf)> = crate::compute_guard::run_in_bounded_pool(
        hw.effective_threads,
        hw.background_io_priority,
        || {
            partial_candidates
                .into_par_iter()
                .filter_map(|(sz, p)| {
                    let (digest, _) = sha256_file_raw(&p).ok()?;
                    Some((sz, digest, p))
                })
                .collect()
        },
    );

    let mut by_full: HashMap<(u64, [u8; 32]), Vec<PathBuf>> = HashMap::new();
    for (sz, digest, p) in full_hits {
        by_full.entry((sz, digest)).or_default().push(p);
    }

    let mut groups: Vec<DedupGroup> = Vec::new();
    let mut duplicate_files = 0usize;
    let mut reclaimable_bytes = 0u64;
    let mut cloned_files = 0usize;
    let mut cloned_bytes = 0u64;
    let mut skipped_reasons: BTreeMap<String, usize> = BTreeMap::new();

    for ((file_bytes, digest_raw), mut paths) in by_full {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let dup_cnt = paths.len() - 1;
        duplicate_files += dup_cnt;
        let grp_recl = file_bytes.saturating_mul(dup_cnt as u64);
        reclaimable_bytes = reclaimable_bytes.saturating_add(grp_recl);

        if opts.refs_clone && !opts.dry_run {
            if !is_refs {
                *skipped_reasons
                    .entry("non_refs_volume".to_owned())
                    .or_insert(0) += dup_cnt;
            } else {
                let src = &paths[0];
                for dup in paths.iter().skip(1) {
                    if is_file_locked(dup) || is_file_locked(src) {
                        *skipped_reasons.entry("file_locked".to_owned()).or_insert(0) += 1;
                        continue;
                    }
                    match clone_file_extents_refs(src, dup) {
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
                }
            }
        }

        let mut hex_buf = String::with_capacity(64);
        for b in digest_raw {
            use std::fmt::Write as _;
            let _ = write!(&mut hex_buf, "{b:02x}");
        }
        groups.push(DedupGroup {
            sha256: hex_buf,
            file_bytes,
            reclaimable_bytes: grp_recl,
            paths: paths.iter().map(|p| p.display().to_string()).collect(),
        });
    }

    groups.sort_by_key(|g| std::cmp::Reverse(g.reclaimable_bytes));
    let duplicate_groups = groups.len();
    groups.truncate(50);

    Ok(DedupReport {
        ok: true,
        root: opts.root.display().to_string(),
        is_refs_volume: is_refs,
        dry_run: opts.dry_run,
        refs_clone_requested: opts.refs_clone,
        min_bytes,
        scanned_files,
        size_buckets,
        partial_buckets,
        duplicate_groups,
        duplicate_files,
        reclaimable_bytes,
        reclaimable_mb: round_n(reclaimable_bytes as f64 / 1_048_576.0, 2),
        cloned_files,
        cloned_bytes,
        cloned_mb: round_n(cloned_bytes as f64 / 1_048_576.0, 2),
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
            assert_eq!(r.duplicate_groups, 1);
            assert_eq!(r.duplicate_files, 1);
            assert_eq!(r.reclaimable_bytes, 70 * 1024);
            assert_eq!(r.cloned_files, 0);
            assert!(r.dry_run);
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE).is_file());
        let rep2 = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: false,
                dry_run: true,
                cache_dir: Some(cache_dir),
                ..Default::default()
            },
        );
        assert_eq!(rep2.map(|r| r.duplicate_files).ok(), Some(1));
    }
}
