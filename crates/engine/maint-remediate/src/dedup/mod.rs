mod edge_cache;
mod hasher;
mod resolve;
mod scan;
mod types;

pub use edge_cache::{
    EDGE_CACHE_FILE_BLAKE3, EDGE_CACHE_HEADER_LEN, EDGE_CACHE_MAX_ENTRIES, EDGE_CACHE_RECORD_LEN,
    EdgeCacheIndex, EdgeCacheRecord, EdgeCacheVal, build_edge_bucket_bounds,
    for_each_merged_edge_record, hash_path_lower128, hash_path_lower128_str, load_edge_cache,
    parse_mded06_edge_cache, save_edge_cache,
};
pub use hasher::{hash_file_stream_blake3, partial_hash_blake3};
pub use scan::{FILE_CANDIDATE_ALIGN_BYTES, FILE_CANDIDATE_SIZE_BYTES};
pub use types::{DedupExecutionMode, DedupGroup, DedupOpts, DedupReport};

use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::math::round_n;
use maint_core::{
    FastHashSet, PathNodeId, StreamFrameKind, StreamSink, SymId, group_sorted_collisions,
    partition_duplicates_by,
};
#[cfg(windows)]
use maint_win32::filesystem_ntfs::{
    is_refs_volume_path, is_rotational_disk, query_file_allocated_ranges, query_file_first_lcn,
};
use rayon::prelude::*;
use resolve::{FullGroupBucket, ResolveStats, resolve_duplicate_groups};
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
#[inline]
fn query_file_first_lcn(_path: &Path) -> Option<u64> {
    None
}

/// 3-stage duplicate detection (`Size -> 4 KiB Head+Mid+Tail Partial Hash -> Full BLAKE3`)
/// backed by work-stealing `FileIdBothDirectoryInfo` traversal, `PathTrieArena` prefix compression,
/// sorted fixed-stride `MDED06` binary search index, optional HDD LBA ordering, and typestate ReFS/NTFS linking.
pub fn run_dedup(policy: &Policy, opts: &DedupOpts) -> Result<DedupReport> {
    run_dedup_with_sink(policy, opts, None)
}

/// Execute 3-stage deduplication while streaming live `DedupGroup` items and progress to `sink`.
pub fn run_dedup_with_sink(
    policy: &Policy,
    opts: &DedupOpts,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<DedupReport> {
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Meta,
            &serde_json::json!({
                "command": "dedup",
                "root": opts.root.display().to_string(),
                "minKb": opts.min_kb,
                "dryRun": opts.dry_run,
            }),
        );
        if s.should_cancel() {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: "dedup cancelled before scan".to_owned(),
            });
        }
    }
    if !opts.dry_run && (opts.refs_clone || opts.execution_mode != DedupExecutionMode::DryRun) {
        let op_id = maint_core::new_op_id("dedup");
        let target_paths = [opts.root.clone()];
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            policy,
            opts.out_dir.as_deref(),
            &maint_governance::GovernanceRequest {
                op_id: &op_id,
                action_name: "dedup.apply",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &target_paths,
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }
    #[cfg(windows)]
    let (hw_effective_threads, hw_bg_io) = {
        let hw = maint_observe::compute_guard::evaluate_hardware_guard(
            &policy.hardware_guard,
            opts.ignore_hw_guard,
            false,
        );
        (hw.effective_threads, hw.background_io_priority)
    };
    #[cfg(not(windows))]
    let (hw_effective_threads, hw_bg_io) = {
        let _ = (&policy.hardware_guard, opts.ignore_hw_guard);
        (
            std::thread::available_parallelism()
                .map_or(2, usize::from)
                .clamp(1, 8),
            false,
        )
    };
    let min_bytes = opts.min_kb.max(1).saturating_mul(1024);
    #[cfg(windows)]
    let is_refs = is_refs_volume_path(&opts.root);
    #[cfg(not(windows))]
    let is_refs = false;
    #[cfg(windows)]
    let is_hdd = is_rotational_disk(&opts.root).unwrap_or(false);
    #[cfg(not(windows))]
    let is_hdd = false;

    let protected_trie = policy.compiled_protected_trie();
    let scan::DedupScanState {
        arena,
        candidates,
        scanned_files,
        hardlinks_skipped,
        cloud_placeholders_skipped,
        scan_backend_used,
    } = scan::scan_dedup_candidates(
        opts,
        &protected_trie,
        min_bytes,
        is_refs,
        hw_effective_threads,
        hw_bg_io,
    );

    let size_groups = partition_duplicates_by(candidates, |c| Some(c.len));
    let size_buckets = size_groups.len();
    const LCN_UNQUERIED: u64 = u64::MAX - 1;
    struct DedupCandidateTable {
        nodes: Vec<PathNodeId>,
        lens: Vec<u64>,
        alloc_bytes: Vec<u64>,
        write_ft: Vec<u64>,
        attributes: Vec<u32>,
        lcn: Vec<u64>,
        key_hashes: Vec<[u8; 16]>,
    }
    let est_cands: usize = size_groups.iter().map(|(_, g)| g.len()).sum();
    let mut tbl = DedupCandidateTable {
        nodes: Vec::with_capacity(est_cands),
        lens: Vec::with_capacity(est_cands),
        alloc_bytes: Vec::with_capacity(est_cands),
        write_ft: Vec::with_capacity(est_cands),
        attributes: Vec::with_capacity(est_cands),
        lcn: Vec::with_capacity(est_cands),
        key_hashes: Vec::with_capacity(est_cands),
    };
    let mut path_scratch = String::with_capacity(192);
    let mut sym_scratch: Vec<SymId> = Vec::with_capacity(16);
    for (_, grp) in size_groups {
        for cand in grp {
            #[cfg(windows)]
            let mut cand = cand;
            arena.materialize_into(cand.node, &mut path_scratch, &mut sym_scratch);
            #[cfg(windows)]
            if (cand.attributes & maint_win32::constants::FILE_ATTR_SPARSE_U32) != 0
                && let Some(ranges) =
                    query_file_allocated_ranges(Path::new(&path_scratch), cand.len)
            {
                cand.alloc_bytes = ranges
                    .into_iter()
                    .map(|(_, l)| l)
                    .sum::<u64>()
                    .min(cand.len);
            }
            let key_hash = hash_path_lower128_str(&path_scratch);
            tbl.nodes.push(cand.node);
            tbl.lens.push(cand.len);
            tbl.alloc_bytes.push(cand.alloc_bytes);
            tbl.write_ft.push(cand.write_ft);
            tbl.attributes.push(cand.attributes);
            tbl.lcn.push(LCN_UNQUERIED);
            tbl.key_hashes.push(key_hash);
        }
    }

    let edge_cache = load_edge_cache(opts.cache_dir.as_deref());
    let mut stage2_hits: Vec<(u32, [u8; 32])> = Vec::with_capacity(tbl.nodes.len());
    let mut to_hash_ids: Vec<u32> = Vec::new();
    let mut live_keys: FastHashSet<[u8; 16]> =
        FastHashSet::with_capacity_and_hasher(tbl.nodes.len().min(65_536), Default::default());
    for idx in 0..tbl.nodes.len() {
        let key_hash = tbl.key_hashes[idx];
        if opts.cache_dir.is_some() {
            live_keys.insert(key_hash);
        }
        let len = tbl.lens[idx];
        let mtime_ft = tbl.write_ft[idx].min(i64::MAX as u64) as i64;
        if let Some((c_len, c_mt, c_hash)) = edge_cache.lookup(key_hash)
            && c_len == len
            && c_mt == mtime_ft
        {
            stage2_hits.push((idx as u32, c_hash));
            continue;
        }
        if is_hdd {
            arena.materialize_into(tbl.nodes[idx], &mut path_scratch, &mut sym_scratch);
            tbl.lcn[idx] = query_file_first_lcn(Path::new(&path_scratch)).unwrap_or(u64::MAX);
        } else {
            tbl.lcn[idx] = 0;
        }
        to_hash_ids.push(idx as u32);
    }
    if is_hdd && to_hash_ids.len() > 1 {
        to_hash_ids.sort_unstable_by(|&a, &b| {
            tbl.lcn[a as usize]
                .cmp(&tbl.lcn[b as usize])
                .then_with(|| tbl.nodes[a as usize].cmp(&tbl.nodes[b as usize]))
        });
    } else if to_hash_ids.len() > 1 {
        to_hash_ids.sort_unstable_by_key(|&id| tbl.nodes[id as usize]);
    }

    let io_threads = if is_hdd {
        hw_effective_threads.min(2)
    } else {
        hw_effective_threads
    };
    let arena_ref = &arena;
    let tbl_ref = &tbl;
    let fresh_hits: Vec<(u32, [u8; 32])> =
        maint_observe::pool::run_in_bounded_pool(io_threads, hw_bg_io, || {
            to_hash_ids
                .into_par_iter()
                .map_init(
                    || (String::with_capacity(192), Vec::<SymId>::with_capacity(16)),
                    |(p_buf, s_buf), idx| {
                        let i = idx as usize;
                        arena_ref.materialize_into(tbl_ref.nodes[i], p_buf, s_buf);
                        let ph =
                            partial_hash_blake3(Path::new(p_buf.as_str()), tbl_ref.lens[i]).ok()?;
                        Some((idx, ph))
                    },
                )
                .flatten()
                .collect()
        });
    let cache_dirty = !fresh_hits.is_empty() && opts.cache_dir.is_some();
    let mut cache_updates = Vec::with_capacity(fresh_hits.len());
    for (idx, ph) in fresh_hits {
        let i = idx as usize;
        if opts.cache_dir.is_some() {
            cache_updates.push(EdgeCacheRecord {
                path_hash128: tbl.key_hashes[i],
                len: tbl.lens[i],
                mtime_ft: tbl.write_ft[i].min(i64::MAX as u64) as i64,
                edge_blake3: ph,
            });
        }
        stage2_hits.push((idx, ph));
    }
    if cache_dirty {
        save_edge_cache(
            opts.cache_dir.as_deref(),
            edge_cache.into_records(),
            cache_updates,
            &live_keys,
        );
    }

    let partial_keyed: Vec<((u64, [u8; 32]), u32)> = stage2_hits
        .into_iter()
        .map(|(idx, ph)| ((tbl.lens[idx as usize], ph), idx))
        .collect();
    let partial_groups = group_sorted_collisions(partial_keyed);
    let partial_buckets = partial_groups.len();
    let mut stage3_jobs: Vec<(u32, Option<[u8; 32]>)> = Vec::new();
    for ((sz, ph), grp) in partial_groups {
        let known_full = (sz <= hasher::TRIPLE_EDGE_LIMIT).then_some(ph);
        for idx in grp {
            let i = idx as usize;
            if is_hdd && known_full.is_none() && tbl.lcn[i] == LCN_UNQUERIED {
                arena.materialize_into(tbl.nodes[i], &mut path_scratch, &mut sym_scratch);
                tbl.lcn[i] = query_file_first_lcn(Path::new(&path_scratch)).unwrap_or(u64::MAX);
            }
            stage3_jobs.push((idx, known_full));
        }
    }
    if is_hdd && stage3_jobs.len() > 1 {
        stage3_jobs.sort_unstable_by_key(|&(idx, _)| tbl.lcn[idx as usize]);
    } else if stage3_jobs.len() > 1 {
        stage3_jobs.sort_unstable_by_key(|&(idx, _)| tbl.nodes[idx as usize]);
    }

    let arena_ref = &arena;
    let tbl_ref = &tbl;
    let full_keyed: Vec<((u64, [u8; 32]), u32)> =
        maint_observe::pool::run_in_bounded_pool(io_threads, hw_bg_io, || {
            stage3_jobs
                .into_par_iter()
                .map_init(
                    || (String::with_capacity(192), Vec::<SymId>::with_capacity(16)),
                    |(p_buf, s_buf), (idx, known_full)| {
                        let i = idx as usize;
                        let digest = match known_full {
                            Some(d) => d,
                            None => {
                                arena_ref.materialize_into(tbl_ref.nodes[i], p_buf, s_buf);
                                hash_file_stream_blake3(
                                    Path::new(p_buf.as_str()),
                                    tbl_ref.lens[i],
                                    tbl_ref.attributes[i],
                                )
                                .ok()?
                            }
                        };
                        Some(((tbl_ref.lens[i], digest), idx))
                    },
                )
                .flatten()
                .collect()
        });
    let full_groups_idx = group_sorted_collisions(full_keyed);
    let full_groups: Vec<FullGroupBucket> = full_groups_idx
        .into_iter()
        .map(|(k, idxs)| {
            let mut entries = Vec::with_capacity(idxs.len());
            for idx in idxs {
                let i = idx as usize;
                arena.materialize_into(tbl.nodes[i], &mut path_scratch, &mut sym_scratch);
                entries.push((
                    PathBuf::from(&path_scratch),
                    tbl.alloc_bytes[i],
                    tbl.write_ft[i],
                ));
            }
            (k, entries)
        })
        .collect();

    let effective_mode = if opts.dry_run {
        DedupExecutionMode::DryRun
    } else if opts.execution_mode != DedupExecutionMode::DryRun {
        opts.execution_mode
    } else if opts.refs_clone {
        DedupExecutionMode::RefsClone
    } else {
        DedupExecutionMode::DryRun
    };

    let ResolveStats {
        groups,
        duplicate_files,
        already_shared_files,
        reclaimable_bytes,
        cloned_files,
        cloned_bytes,
        linked_files,
        linked_bytes,
        skipped_reasons,
    } = resolve_duplicate_groups(
        policy,
        &protected_trie,
        full_groups,
        opts.dry_run,
        effective_mode,
        is_refs,
        sink.as_deref_mut(),
    )?;

    let duplicate_groups = groups.len();
    let max_ret = if opts.max_groups_reported == 0 {
        50
    } else {
        opts.max_groups_reported.min(500)
    };
    let groups = maint_core::select_top_k_unstable_by(groups, max_ret, |a, b| {
        b.reclaimable_bytes.cmp(&a.reclaimable_bytes)
    });

    let rep = DedupReport {
        ok: true,
        root: opts.root.display().to_string(),
        digest_algo: "blake3".to_owned(),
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
    };
    if let Some(s) = sink {
        let _ = s.emit_frame_value(
            StreamFrameKind::Summary,
            &serde_json::json!({
                "ok": true,
                "scannedFiles": rep.scanned_files,
                "duplicateGroups": rep.duplicate_groups,
                "duplicateFiles": rep.duplicate_files,
                "reclaimableMb": rep.reclaimable_mb,
            }),
        );
    }
    Ok(rep)
}
