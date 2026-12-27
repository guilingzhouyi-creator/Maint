use super::super::*;
#[cfg(feature = "parallel-walk")]
use super::dir_engine::SharedDirHandle;
use super::dir_engine::{
    ArenaWalkFrame, DfsScratchGuard, WalkDirScratch, WalkDirShared, visit_dir_into_sink,
};
use super::query_batch::{
    KernelSizeQuery, for_each_nt_dir_entry_with_scratch, resolve_kernel_entry_sizes,
};

#[inline]
pub(super) fn root_has_extended_prefix(root: &Path) -> bool {
    root.to_string_lossy().starts_with(NT_EXTENDED_PREFIX)
}

#[cfg(feature = "parallel-walk")]
type WalkWorkItem = (
    Box<[u16]>,
    usize,
    Option<(std::sync::Arc<SharedDirHandle>, u16)>,
);

/// Non-generic dynamic dispatch wrapper around [`walk_kernel_tree_with`] for lightweight/cold walkers.
pub fn walk_kernel_tree_dyn(
    root: &Path,
    opts: KernelDirScanOpts,
    workers: usize,
    bg_priority: bool,
    should_enter_dir: &(dyn Fn(&KernelEntryRef<'_>) -> bool + Sync),
    on_file: &(dyn Fn(&KernelEntryRef<'_>) + Sync),
) {
    struct ClosureWalkSink<'a> {
        should_enter_dir: &'a (dyn Fn(&KernelEntryRef<'_>) -> bool + Sync),
        on_file: &'a (dyn Fn(&KernelEntryRef<'_>) + Sync),
    }
    impl DirVisitSink for ClosureWalkSink<'_> {
        type Local = ();
        fn should_enter_dir(&self, _local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
            (self.should_enter_dir)(entry)
        }
        fn on_file(&self, _local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            (self.on_file)(entry);
        }
        fn merge(&self, _locals: Vec<Self::Local>) {}
    }
    let sink = ClosureWalkSink {
        should_enter_dir,
        on_file,
    };
    walk_kernel_tree_with(root, opts, workers, bg_priority, &sink);
}

/// Parallel work-stealing kernel directory traversal backed by `NtQueryDirectoryFileEx`
/// (`FileIdExtdDirectoryInformation` 128-bit IDs -> `FileIdFullDirectoryInformation` -> `FindFirstFileExW`)
/// and monomorphized over a zero-allocation [`DirVisitSink`].
pub fn walk_kernel_tree_with<S: DirVisitSink>(
    root: &Path,
    opts: KernelDirScanOpts,
    workers: usize,
    bg_priority: bool,
    sink: &S,
) {
    let Ok(meta) = symlink_metadata_long_safe(root) else {
        return;
    };
    if is_root_reparse_blocked(root, &meta) {
        return;
    }
    let is_refs = (opts.compute_physical || opts.probe_wof_physical) && is_refs_volume_path(root);
    let vol_serial = query_volume_serial(root);
    if meta.is_file() {
        let mut local_state = S::Local::default();
        let (st, _) = stat_root_file(
            root,
            &meta,
            opts.compute_physical,
            opts.probe_wof_physical,
            is_refs,
        );
        let parent = root.parent().unwrap_or(root);
        let name_str = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let name_u16: Vec<u16> = name_str.encode_utf16().collect();
        let parent_wide = to_extended_wide(parent);
        use std::os::windows::fs::MetadataExt;
        let kentry = KernelEntryRef {
            parent_dir: parent,
            parent_wide: &parent_wide,
            name_u16: &name_u16,
            depth: 0,
            is_dir: false,
            attributes: meta.file_attributes(),
            reparse_tag: 0,
            logical_eof: st.logical_bytes,
            allocation_size: st.logical_bytes,
            physical_bytes: st.physical_bytes,
            last_write_ft: meta.last_write_time(),
            file_id_128: 0,
            volume_serial: vol_serial,
        };
        sink.on_file(&mut local_state, &kentry);
        sink.merge(vec![local_state]);
        return;
    }
    if !meta.is_dir() {
        return;
    }

    let keep_ext_prefix = root_has_extended_prefix(root);
    let active_parent_handles = std::sync::atomic::AtomicUsize::new(0);
    let shared_walk = WalkDirShared {
        keep_ext_prefix,
        opts,
        is_refs,
        vol_serial,
        bg_priority,
        active_parent_handles: &active_parent_handles,
        sink,
    };
    let worker_cnt = if workers == 0 {
        crate::hw_guard::win32_scan_hints().0.clamp(1, 8)
    } else {
        workers.clamp(1, 8)
    };
    if worker_cnt <= 1 || !cfg!(feature = "parallel-walk") {
        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
        let _bg = crate::hw_guard::BackgroundThreadPriorityGuard::enter(bg_priority);
        let mut local_state = S::Local::default();
        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
        if raw_buf.len() < SCAN_U64S {
            raw_buf.resize(SCAN_U64S, 0);
        }
        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
        let mut scratch = WalkDirScratch {
            local_state: &mut local_state,
            raw_buf: &mut raw_buf[..SCAN_U64S],
            child_wide: &mut child_wide,
        };
        let mut dfs_guard = DfsScratchGuard::acquire();
        if let Some(ref mut dfs) = dfs_guard.bufs {
            let arena_u16 = &mut dfs.arena_u16;
            let cur_dir_wide = &mut dfs.cur_dir_wide;
            let stack = &mut dfs.stack;
            to_extended_wide_into(root, arena_u16);
            stack.push(ArenaWalkFrame {
                off: 0,
                end: u32::try_from(arena_u16.len()).unwrap_or(u32::MAX),
                depth: 0,
                rel_len: 0,
                rel_handle: None,
            });
            while let Some(frame) = stack.pop() {
                cur_dir_wide.clear();
                cur_dir_wide.extend_from_slice(&arena_u16[frame.off as usize..frame.end as usize]);
                arena_u16.truncate(frame.off as usize);
                let rel_pair = frame.rel_handle.map(|h| (h, frame.rel_len));
                visit_dir_into_sink(
                    cur_dir_wide,
                    rel_pair.as_ref(),
                    frame.depth as usize,
                    &shared_walk,
                    &mut scratch,
                    &mut |child_slice, child_depth, rel| {
                        let c_off = arena_u16.len();
                        arena_u16.extend_from_slice(child_slice);
                        let (rel_handle, rel_len) = match rel {
                            Some((h, l)) => (Some(h), l),
                            None => (None, 0),
                        };
                        stack.push(ArenaWalkFrame {
                            off: u32::try_from(c_off).unwrap_or(u32::MAX),
                            end: u32::try_from(arena_u16.len()).unwrap_or(u32::MAX),
                            depth: u16::try_from(child_depth).unwrap_or(u16::MAX),
                            rel_len,
                            rel_handle,
                        });
                    },
                );
            }
        }
        drop(dfs_guard);
        sink.merge(vec![local_state]);
        #[cfg(feature = "parallel-walk")]
        return;
    }

    #[cfg(feature = "parallel-walk")]
    {
        use crossbeam_deque::{Injector, Steal, Worker};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let injector: Injector<WalkWorkItem> = Injector::new();
        let pending = AtomicUsize::new(1);
        injector.push((to_extended_wide(root).into_boxed_slice(), 0, None));

        let mut local_queues: Vec<Worker<WalkWorkItem>> =
            (0..worker_cnt).map(|_| Worker::new_lifo()).collect();
        let stealers: Vec<_> = local_queues.iter().map(Worker::stealer).collect();

        let worker_results: Vec<S::Local> = std::thread::scope(|scope| {
            let handles: Vec<_> = local_queues
                .drain(..)
                .enumerate()
                .map(|(wid, local_q)| {
                    let inj = &injector;
                    let all_stealers = &stealers;
                    let pend = &pending;
                    let shared_ref = &shared_walk;
                    scope.spawn(move || {
                        let _bg =
                            crate::hw_guard::BackgroundThreadPriorityGuard::enter(bg_priority);
                        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
                        let mut local_state = S::Local::default();
                        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
                        if raw_buf.len() < SCAN_U64S {
                            raw_buf.resize(SCAN_U64S, 0);
                        }
                        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
                        let mut scratch = WalkDirScratch {
                            local_state: &mut local_state,
                            raw_buf: &mut raw_buf[..SCAN_U64S],
                            child_wide: &mut child_wide,
                        };
                        let mut empty_spins = 0u32;

                        loop {
                            let task = local_q.pop().or_else(|| {
                                let peer_cnt = all_stealers.len();
                                std::iter::repeat_with(|| {
                                    inj.steal_batch_and_pop(&local_q).or_else(|| {
                                        (1..peer_cnt)
                                            .map(|off| all_stealers[(wid + off) % peer_cnt].steal())
                                            .collect()
                                    })
                                })
                                .find(|s| !matches!(s, Steal::Retry))
                                .and_then(Steal::success)
                            });

                            let Some((dir_wide, depth, rel_open)) = task else {
                                if pend.load(Ordering::Acquire) == 0 {
                                    break;
                                }
                                empty_spins = empty_spins.saturating_add(1);
                                if empty_spins <= 8 {
                                    std::hint::spin_loop();
                                } else if empty_spins <= 32 {
                                    std::thread::yield_now();
                                } else {
                                    std::thread::sleep(std::time::Duration::from_micros(50));
                                }
                                continue;
                            };
                            empty_spins = 0;

                            visit_dir_into_sink(
                                &dir_wide,
                                rel_open.as_ref(),
                                depth,
                                shared_ref,
                                &mut scratch,
                                &mut |child_slice, child_depth, rel| {
                                    pend.fetch_add(1, Ordering::AcqRel);
                                    local_q.push((child_slice.into(), child_depth, rel));
                                },
                            );
                            pend.fetch_sub(1, Ordering::Release);
                        }
                        local_state
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        sink.merge(worker_results);
    }
}

impl maint_core::pal::FileSystemPort for Win32KernelFsPort {
    fn exists(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some()
    }

    fn is_dir(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some_and(|a| (a & FILE_ATTRIBUTE_DIRECTORY) != 0)
    }

    fn is_file(&self, path: &Path) -> bool {
        query_win32_attrs(path).is_some_and(|a| (a & FILE_ATTRIBUTE_DIRECTORY) == 0)
    }

    fn read_to_string(&self, path: &Path) -> Result<String> {
        std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<maint_core::pal::DirEntryMeta>> {
        let mut dir_wide = maint_core::global_u16_scratch_pool().acquire();
        to_extended_wide_into(path, &mut dir_wide);
        let is_refs = is_refs_volume_path(path);
        const SCAN_U64S: usize = KERNEL_DIR_INFO_SLAB_U64;
        let mut raw_buf = maint_core::global_aligned_u64_pool().acquire();
        if raw_buf.len() < SCAN_U64S {
            raw_buf.resize(SCAN_U64S, 0);
        }
        let mut child_wide = maint_core::global_u16_scratch_pool().acquire();
        let mut out = Vec::new();
        let ok_nt =
            for_each_nt_dir_entry_with_scratch(&dir_wide, &mut raw_buf[..SCAN_U64S], |parsed| {
                let is_dir = (parsed.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let (eff_log, eff_phys) = if is_dir {
                    (0, 0)
                } else {
                    resolve_kernel_entry_sizes(
                        &KernelSizeQuery {
                            attrs: parsed.attributes,
                            reparse_tag: parsed.reparse_tag,
                            logical_eof: parsed.end_of_file,
                            alloc_size: parsed.allocation_size,
                            compute_physical: true,
                            probe_wof: true,
                            is_refs,
                            dir_wide: &dir_wide,
                            name_u16: parsed.name_u16,
                        },
                        &mut child_wide,
                    )
                };
                out.push(maint_core::pal::DirEntryMeta {
                    name: crate::simd_utf16::utf16_decode_orig_lossy(parsed.name_u16),
                    is_dir,
                    size_bytes: eff_log,
                    modified_utc: filetime_to_datetime_utc(parsed.write_ft),
                    physical_bytes: (!is_dir).then_some(eff_phys),
                    file_attributes: parsed.attributes,
                    file_id_128: parsed.file_id_128,
                });
            });
        if !ok_nt {
            return maint_core::pal::StdFileSystemPort.read_dir_entries(path);
        }
        Ok(out)
    }
}
