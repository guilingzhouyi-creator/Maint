//! Bounded no-follow metadata reads for long, uninterrupted runs of files.
//! Only the caller walks directories, interprets policy and publishes results.
use super::walk::{LeafSample, Walker};
use std::{
    collections::VecDeque,
    fs::{DirEntry, ReadDir},
    io,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

const RUN: usize = 1024;
const WIDTH: usize = 256;
type Row = (io::Result<DirEntry>, Option<io::Result<LeafSample>>);

#[derive(Default)]
pub(super) struct Prefetch {
    pub max_threads: usize,
    pub gc: Option<maint_core::config::policy::resource_gc::ResourceGc>,
    pub units: Vec<super::partitions::PartitionSample>,
    pending: VecDeque<Row>,
    pub pool: Option<Arc<rayon::ThreadPool>>,
}

impl Walker<'_, '_> {
    pub(super) fn start_run(&mut self, guarded: bool) -> bool {
        self.batch.pending.clear();
        !guarded
            && self.watch.is_none()
            && !self.refreshing
            && !self.check_links
            && self.batch.max_threads > 1
            && maint_core::platform_ports()
                .fs_volume
                .prefetch_entry_metadata()
    }

    pub(super) fn enable_pool(&mut self, bytes: usize) -> bool {
        if self.batch.max_threads <= 1 || self.remaining < bytes * 2 {
            return false;
        }
        if self.batch.pool.is_some() {
            return true;
        }
        if let Some(gc) = self.batch.gc
            && let maint_core::PortOutcome::Ok(sample) = maint_core::platform_ports()
                .host_telemetry
                .physical_memory()
            && gc.memory_low(&sample)
        {
            self.batch.max_threads = 1;
            return false;
        }
        let (hint, bg) = crate::pool::active_guard_pool_hints();
        // Leave CPU capacity for the request thread and other host work.
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        let threads = hint.min(self.batch.max_threads).min(cpus.div_ceil(2));
        let Some(pool) = crate::pool::acquire_bounded_pool(threads, bg).1 else {
            // A single CPU or unavailable pool is a request-wide serial fallback.
            self.batch.max_threads = 1;
            return false;
        };
        self.batch.pool = Some(pool);
        true
    }

    fn enable_batch(&mut self) -> bool {
        if self.batch.pending.capacity() >= WIDTH {
            return true;
        }
        let bytes = WIDTH * std::mem::size_of::<Row>();
        if !self.enable_pool(bytes) || !self.charge(bytes) {
            return false;
        }
        self.batch.pending.reserve_exact(WIDTH);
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
        let cancel = self.cancel.flag();
        let deadline = self.deadline;
        let rows = batch.pending.make_contiguous();
        if rows.len() > 1 {
            let fs = maint_core::platform_ports().fs_volume;
            sample_slices(pool, rows, |_, chunk| {
                for (entry, meta) in chunk {
                    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(e) = entry {
                        *meta = match e.metadata() {
                            Ok(m) if m.is_file() && !fs.entry_is_link(e, &m) => {
                                Some(m.modified().map(|modified| LeafSample {
                                    modified,
                                    bytes: m.len(),
                                }))
                            }
                            // The final directory or non-file stays on the
                            // caller's normal checked path.
                            Ok(_) => None,
                            Err(error) => Some(Err(error)),
                        };
                    }
                }
            });
        }
        batch.pending.pop_front()
    }
}

// Each lane owns a disjoint slice. Keep the first lane on the calling
// thread and join all borrowed work before publishing any results.
pub(super) fn sample_slices<T: Send>(
    pool: &rayon::ThreadPool,
    rows: &mut [T],
    sample: impl Fn(usize, &mut [T]) + Sync,
) {
    let width = rows.len().div_ceil(pool.current_num_threads()).max(1);
    let mut chunks = rows.chunks_mut(width);
    let Some(local) = chunks.next() else { return };
    let sample = &sample;
    pool.in_place_scope(|scope| {
        for (i, chunk) in chunks.enumerate() {
            scope.spawn(move |_| sample((i + 1) * width, chunk));
        }
        sample(0, local);
    });
}
