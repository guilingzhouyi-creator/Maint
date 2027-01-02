//! Bounded no-follow metadata reads for long, uninterrupted runs of files.
//! Only the caller walks directories, interprets policy and publishes results.
use super::walk::{LeafSample, Walker};
use std::{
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
    rows: Vec<Option<Row>>,
    ready: std::ops::Range<usize>,
    pub pool: Option<Arc<rayon::ThreadPool>>,
}

impl Prefetch {
    fn take_row(&mut self) -> Option<Row> {
        self.rows[self.ready.next()?].take()
    }
}

// Stop before looking past an unknown type, error or directory. Retain
// that final entry for normal traversal, but sample only the regular prefix.
fn fill_slice(stream: &mut ReadDir, rows: &mut [Option<Row>]) -> (usize, bool) {
    for (index, slot) in rows.iter_mut().enumerate() {
        let Some(entry) = stream.next() else {
            return (index, false);
        };
        let file = entry
            .as_ref()
            .is_ok_and(|e| e.file_type().is_ok_and(|t| t.is_file()));
        *slot = Some((entry, None));
        if !file {
            return (index, true);
        }
    }
    (rows.len(), false)
}

impl Walker<'_, '_> {
    pub(super) fn start_run(&mut self, guarded: bool) -> bool {
        // A rejected unit can leave prefetched siblings unconsumed.
        for index in self.batch.ready.by_ref() {
            self.batch.rows[index] = None;
        }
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
        if !self.batch.rows.is_empty() {
            return true;
        }
        let bytes = WIDTH * std::mem::size_of::<Option<Row>>();
        if !self.enable_pool(bytes) || !self.charge(bytes) {
            return false;
        }
        self.batch.rows.resize_with(WIDTH, || None);
        true
    }

    pub(super) fn next_batch(&mut self, stream: &mut ReadDir, run: &mut usize) -> Option<Row> {
        if !self.batch.ready.is_empty() {
            return self.batch.take_row();
        }
        let left = self.cap.saturating_sub(self.visited);
        if *run < RUN || left < WIDTH || !self.running() || !self.enable_batch() {
            return stream.next().map(|e| (e, None));
        }
        let batch = &mut self.batch;
        let pool = batch.pool.as_ref()?;
        let cancel = self.cancel.flag();
        let deadline = self.deadline;
        let fs = maint_core::platform_ports().fs_volume;
        let sample = |rows: &mut [Option<Row>]| {
            for (entry, meta) in rows.iter_mut().flatten() {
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
                        Ok(_) => None,
                        Err(error) => Some(Err(error)),
                    };
                }
            }
        };
        let width = WIDTH.div_ceil(pool.current_num_threads());
        let mut filled = 0;
        // Only the caller advances the iterator. Overlap enumeration of the
        // next slice with no-follow reads on the preceding disjoint slice.
        pool.in_place_scope(|scope| {
            let sample = &sample;
            for chunk in batch.rows.chunks_mut(width) {
                let (files, boundary) = fill_slice(stream, chunk);
                filled += files + usize::from(boundary);
                if boundary {
                    *run = 0;
                }
                if files < chunk.len() || filled == WIDTH {
                    sample(&mut chunk[..files]);
                    break;
                }
                scope.spawn(move |_| sample(chunk));
            }
        });
        batch.ready = 0..filled;
        batch.take_row()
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
