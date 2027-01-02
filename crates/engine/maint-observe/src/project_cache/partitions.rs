//! Independent partitions can share one pool submission. Workers only measure.
//! The caller owns traversal order, ordinal assignment, budgets and ranking.
use super::{
    CacheRule, MAX_RELATIVE_BYTES, Scan, Skipped,
    prefetch::sample_slices,
    rank::Evidence,
    walk::{Cancellation, ENTRY_LIMIT, Total, Walker},
};
use std::{path::PathBuf, sync::Arc};

const INITIAL_WIDTH: usize = 64;
const MAX_WIDTH: usize = 96;
const MIN_PARTITIONS: usize = 256;
const MIN_ENTRIES: usize = 8;
// Bound speculative reads across all lanes, including a batch of large units.
const BATCH_ENTRIES: usize = 4096;

#[derive(Default)]
pub(super) struct PartitionBatch {
    rows: Vec<PartitionSample>,
    relative: String,
}

// A successful measurement never skips a subtree. Store its totals or
// the rejection counters, keeping the working set bounded even at full width.
#[derive(Default)]
enum PartitionSample {
    #[default]
    Stopped,
    Retry,
    Measured(Counts, Total),
    Skipped(Counts, UnitSkips),
}

// Only these failures can occur inside a speculative partition. Discovery,
// evidence, dependency and link accounting stay on the request thread.
struct UnitSkips {
    guarded: usize,
    recent: usize,
    below_minimum: usize,
    oversized: usize,
    incomplete: usize,
    links: usize,
}

struct Counts {
    visited: u16,
    dirs: u16,
}

impl PartitionSample {
    fn collect(worker: &mut Walker<'_, '_>, total: Option<Total>) -> Self {
        // One walker per slice. Drain all unit-local counters, including a
        // local cap stop, before reusing it for the next independent unit.
        let visited = std::mem::take(&mut worker.visited);
        let dirs = std::mem::take(&mut worker.dirs);
        let skipped = std::mem::take(&mut worker.skipped);
        match worker.stop.take() {
            Some(ENTRY_LIMIT) => return Self::Retry,
            Some(_) => return Self::Stopped,
            None => {}
        }
        // A future budget expansion must not truncate a counter.
        let (Ok(visited), Ok(dirs)) = (u16::try_from(visited), u16::try_from(dirs)) else {
            return Self::Retry;
        };
        let counts = Counts { visited, dirs };
        match total {
            Some(value) => Self::Measured(counts, value),
            None => match skipped {
                // Destructure exhaustively so a new skip reason requires review.
                Skipped {
                    missing_evidence: 0,
                    excluded: 0,
                    active: 0,
                    shared: 0,
                    dependency: 0,
                    guarded,
                    recent,
                    below_minimum,
                    oversized,
                    incomplete,
                    links,
                } => Self::Skipped(
                    counts,
                    UnitSkips {
                        guarded,
                        recent,
                        below_minimum,
                        oversized,
                        incomplete,
                        links,
                    },
                ),
                _ => Self::Retry,
            },
        }
    }
}

impl Scan<'_, '_> {
    pub(super) fn prefetch_partitions<'a>(
        &mut self,
        dir: &mut PathBuf,
        rule: &CacheRule,
        evidence: Evidence,
        children: &'a [String],
    ) -> &'a [String] {
        if children.len() < MIN_PARTITIONS
            || self.walker.cap.saturating_sub(self.walker.visited) < INITIAL_WIDTH * MIN_ENTRIES
            || !self.walker.start_run(!rule.protect_if_present.is_empty())
        {
            return children;
        }
        // All children share the same relative directory. Only the report
        // path is assembled here. I/O and retries still use the original dir.
        let Some(prefix) = dir.strip_prefix(self.root).ok().and_then(|p| p.to_str()) else {
            return children;
        };
        if prefix.len() >= MAX_RELATIVE_BYTES {
            return children;
        }
        let bytes = MAX_WIDTH * size_of::<PartitionSample>() + MAX_RELATIVE_BYTES;
        if !self.walker.enable_pool(bytes) {
            return children;
        }
        let Some(pool) = self.walker.batch.pool.clone() else {
            return children;
        };
        let mut scratch = std::mem::take(&mut self.walker.batch.units);
        if scratch.rows.is_empty() {
            if !self.walker.charge(bytes) {
                return children;
            }
            scratch
                .rows
                .resize_with(MAX_WIDTH, PartitionSample::default);
            scratch.relative.reserve_exact(MAX_RELATIVE_BYTES);
        }
        let relative = &mut scratch.relative;
        relative.clear();
        relative.push_str(prefix);
        relative.push(std::path::MAIN_SEPARATOR);
        let prefix_len = relative.len();
        let mut used = 0;
        let now = self.now;
        let deadline = self.walker.deadline;
        let cancel = self.walker.cancel.flag();
        let protected = Arc::clone(&self.walker.protected);
        let mut width = INITIAL_WIDTH;
        'batches: while used < children.len() {
            width = width.min(children.len() - used);
            if width < pool.current_num_threads() {
                break;
            }
            let names = &children[used..used + width];
            let remaining = self.walker.cap.saturating_sub(self.walker.visited);
            let cap = remaining.min(BATCH_ENTRIES) / width;
            if cap < MIN_ENTRIES || !self.walker.running() {
                break;
            }
            let base = dir.as_path();
            let batch = &mut scratch.rows[..width];
            sample_slices(&pool, batch, |offset, samples| {
                let mut path = base.to_owned();
                let mut worker = Walker::new(
                    Cancellation::Worker(cancel),
                    Arc::clone(&protected),
                    cap,
                    deadline,
                );
                for (row, name) in samples.iter_mut().zip(&names[offset..]) {
                    path.push(name);
                    let total = worker.measure(&path, rule, now, false);
                    path.pop();
                    *row = PartitionSample::collect(&mut worker, total);
                    if matches!(row, PartitionSample::Stopped) {
                        break;
                    }
                }
            });
            let mut retries = 0;
            let mut largest = 0;
            for (row, name) in batch.iter_mut().zip(names) {
                if !self.walker.running() {
                    break 'batches;
                }
                let remaining = self.walker.cap.saturating_sub(self.walker.visited);
                let (counts, total) = match std::mem::take(row) {
                    PartitionSample::Stopped => break 'batches,
                    PartitionSample::Measured(counts, total)
                        if usize::from(counts.visited) <= remaining =>
                    {
                        (counts, Some(total))
                    }
                    PartitionSample::Skipped(counts, skipped)
                        if usize::from(counts.visited) <= remaining =>
                    {
                        self.walker.skipped.merge(&skipped);
                        (counts, None)
                    }
                    // An earlier retry can consume a later sibling's share.
                    // Only use a sample which fits the current global budget.
                    _ => {
                        used += 1;
                        retries += 1;
                        dir.push(name);
                        self.measure(dir, rule, evidence, false);
                        dir.pop();
                        continue;
                    }
                };
                used += 1;
                let visited = usize::from(counts.visited);
                largest = largest.max(visited);
                self.walker.visited += visited;
                self.walker.dirs += usize::from(counts.dirs);
                let unit = self.ordinal;
                self.ordinal += 1;
                if let Some(total) = total {
                    let path = if name.len() <= MAX_RELATIVE_BYTES - prefix_len {
                        relative.truncate(prefix_len);
                        relative.push_str(name);
                        Some(relative.as_str())
                    } else {
                        None
                    };
                    self.accept(path, evidence, total, unit);
                }
            }
            // Avoid reading the same prefix twice across long runs of large
            // partitions. Widen again only if every sample fits the smaller cap.
            if retries == width && width <= pool.current_num_threads() {
                // Even one unit per lane exceeded its share. Stop speculating.
                break;
            }
            if retries * 2 >= width {
                width = (width / 2).max(pool.current_num_threads());
            } else if retries == 0 && largest <= cap / 2 {
                width = (width * 2).min(MAX_WIDTH);
            }
        }
        self.walker.batch.units = scratch;
        &children[used..]
    }
}

impl Skipped {
    fn merge(&mut self, other: &UnitSkips) {
        self.guarded += other.guarded;
        self.recent += other.recent;
        self.below_minimum += other.below_minimum;
        self.oversized += other.oversized;
        self.incomplete += other.incomplete;
        self.links += other.links;
    }
}
