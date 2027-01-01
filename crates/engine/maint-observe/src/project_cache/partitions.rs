//! Independent partitions can share one pool submission. Workers only measure.
//! The caller owns traversal order, ordinal assignment, budgets and ranking.
use super::{
    CacheRule, Scan, Skipped,
    prefetch::sample_slices,
    rank::Evidence,
    walk::{Cancellation, ENTRY_LIMIT, Total, Walker},
};
use std::{path::PathBuf, sync::Arc};

const WIDTH: usize = 64;
const MIN_PARTITIONS: usize = 256;
const MIN_ENTRIES: usize = 8;
// Bound speculative reads across all lanes, including a batch of large units.
const BATCH_ENTRIES: usize = 4096;

#[derive(Default, PartialEq, Eq)]
enum State {
    #[default]
    Stopped,
    Retry,
    Measured,
}

#[derive(Default)]
pub(super) struct PartitionSample {
    total: Option<Total>,
    skipped: Skipped,
    visited: usize,
    dirs: usize,
    state: State,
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
            || self.walker.cap.saturating_sub(self.walker.visited) < WIDTH * MIN_ENTRIES
            || !self.walker.start_run(!rule.protect_if_present.is_empty())
        {
            return children;
        }
        let bytes = WIDTH * size_of::<PartitionSample>();
        if !self.walker.enable_pool(bytes) {
            return children;
        }
        let Some(pool) = self.walker.batch.pool.clone() else {
            return children;
        };
        let mut rows = std::mem::take(&mut self.walker.batch.units);
        if rows.is_empty() {
            if !self.walker.charge(bytes) {
                return children;
            }
            rows.resize_with(WIDTH, PartitionSample::default);
        }
        let mut used = 0;
        let now = self.now;
        let deadline = self.walker.deadline;
        let cancel = self.walker.cancel.flag();
        let protected = Arc::clone(&self.walker.protected);
        let mut width = WIDTH;
        'batches: while let Some(names) = children[used..].get(..width) {
            let remaining = self.walker.cap.saturating_sub(self.walker.visited);
            let cap = remaining.min(BATCH_ENTRIES) / width;
            if cap < MIN_ENTRIES || !self.walker.running() {
                break;
            }
            let base = dir.as_path();
            let batch = &mut rows[..width];
            sample_slices(&pool, batch, |offset, samples| {
                let mut path = base.to_owned();
                for (row, name) in samples.iter_mut().zip(&names[offset..]) {
                    let mut worker = Walker::new(
                        Cancellation::Worker(cancel),
                        Arc::clone(&protected),
                        cap,
                        deadline,
                    );
                    path.push(name);
                    let total = worker.measure(&path, rule, now, false);
                    path.pop();
                    let state = match worker.stop {
                        Some(ENTRY_LIMIT) => State::Retry,
                        Some(_) => State::Stopped,
                        None => State::Measured,
                    };
                    *row = PartitionSample {
                        total,
                        skipped: worker.skipped,
                        visited: worker.visited,
                        dirs: worker.dirs,
                        state,
                    };
                    if row.state == State::Stopped {
                        break;
                    }
                }
            });
            let mut retries = 0;
            let mut largest = 0;
            for (row, name) in batch.iter_mut().zip(names) {
                if row.state == State::Stopped || !self.walker.running() {
                    break 'batches;
                }
                used += 1;
                // An earlier retry may have consumed a later sibling's share.
                // Revisit only the affected unit with the exact global budget.
                let remaining = self.walker.cap.saturating_sub(self.walker.visited);
                if row.state == State::Retry || row.visited > remaining {
                    retries += 1;
                    dir.push(name);
                    self.measure(dir, rule, evidence, false);
                    dir.pop();
                    continue;
                }
                largest = largest.max(row.visited);
                self.walker.visited += row.visited;
                self.walker.dirs += row.dirs;
                self.walker.skipped.merge(&row.skipped);
                let unit = self.ordinal;
                self.ordinal += 1;
                if let Some(total) = row.total.take() {
                    dir.push(name);
                    self.accept(dir, evidence, total, unit);
                    dir.pop();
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
                width = (width * 2).min(WIDTH);
            }
        }
        self.walker.batch.units = rows;
        &children[used..]
    }
}

impl Skipped {
    fn merge(&mut self, other: &Self) {
        self.missing_evidence += other.missing_evidence;
        self.guarded += other.guarded;
        self.recent += other.recent;
        self.below_minimum += other.below_minimum;
        self.oversized += other.oversized;
        self.incomplete += other.incomplete;
        self.excluded += other.excluded;
        self.links += other.links;
        self.active += other.active;
        self.shared += other.shared;
        self.dependency += other.dependency;
    }
}
