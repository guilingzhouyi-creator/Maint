//! Bounded no-follow metadata reads for long, uninterrupted runs of files.
//! Only the caller walks directories, interprets policy and publishes results.
use super::walk::Walker;
use rayon::prelude::*;
use std::{
    collections::VecDeque,
    fs::{self, DirEntry, ReadDir},
    io,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

const RUN: usize = 1024;
const WIDTH: usize = 128;
type Row = (io::Result<DirEntry>, Option<io::Result<fs::Metadata>>);

#[derive(Default)]
pub(super) struct Prefetch {
    pub max_threads: usize,
    pending: VecDeque<Row>,
    pool: Option<Arc<rayon::ThreadPool>>,
}

impl Walker<'_, '_> {
    pub(super) fn start_run(&mut self, guarded: bool) -> bool {
        self.batch.pending.clear();
        !guarded
            && self.watch.is_none()
            && !self.check_links
            && self.batch.max_threads > 1
            && maint_core::platform_ports()
                .fs_volume
                .prefetch_entry_metadata()
    }

    fn enable_batch(&mut self) -> bool {
        if self.batch.pool.is_some() {
            return true;
        }
        let bytes = WIDTH * std::mem::size_of::<Row>();
        if self.batch.max_threads <= 1 || self.remaining < bytes * 2 {
            return false;
        }
        let (hint, bg) = crate::pool::active_guard_pool_hints();
        let threads = hint
            .min(self.batch.max_threads)
            .min(std::thread::available_parallelism().map_or(1, usize::from));
        let Some(pool) = crate::pool::acquire_bounded_pool(threads, bg).1 else {
            // A single CPU or unavailable pool is a request-wide serial fallback.
            self.batch.max_threads = 1;
            return false;
        };
        if !self.charge(bytes) {
            return false;
        }
        self.batch.pending.reserve_exact(WIDTH);
        self.batch.pool = Some(pool);
        true
    }

    pub(super) fn next_batch(&mut self, stream: &mut ReadDir, run: &mut usize) -> Option<Row> {
        if let Some(entry) = self.batch.pending.pop_front() {
            return Some(entry);
        }
        let left = self.cap.saturating_sub(self.visited);
        if *run < RUN || left < WIDTH || !self.running() || !self.enable_batch() {
            return stream.next().map(|e| (e, None));
        }
        let batch = &mut self.batch;
        let pool = batch.pool.as_ref()?;
        for entry in stream.take(WIDTH) {
            // Never run ahead into a child directory. Recheck kind from the
            // no-follow sample during consumption even if d_type says file.
            let file = entry
                .as_ref()
                .is_ok_and(|e| e.file_type().is_ok_and(|t| t.is_file()));
            batch.pending.push_back((entry, None));
            if !file {
                *run = 0;
                break;
            }
        }
        let cancel = &self.ctx.cancel;
        let deadline = self.deadline;
        let rows = batch.pending.make_contiguous();
        if rows.len() > 1 {
            pool.install(|| {
                rows.par_chunks_mut(16).for_each(|chunk| {
                    for (entry, meta) in chunk {
                        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                            break;
                        }
                        if let Ok(e) = entry {
                            *meta = Some(e.metadata());
                        }
                    }
                })
            });
        }
        batch.pending.pop_front()
    }
}
