//! Independent partitions can share one pool submission. Workers only measure.
//! The caller owns traversal order, ordinal assignment, budgets and ranking.
use super::{
    CacheRule, Scan, Skipped,
    rank::Evidence,
    walk::{Total, Walker},
};
use maint_core::ExecutionContext;
use rayon::prelude::*;
use std::{path::PathBuf, sync::Arc};

const WIDTH: usize = 64;
const MIN_PARTITIONS: usize = 256;
const MIN_ENTRIES: usize = 8;
const MAX_ENTRIES: usize = 64;

#[derive(Default)]
pub(super) struct PartitionSample {
    total: Option<Total>,
    skipped: Skipped,
    visited: usize,
    dirs: usize,
    stopped: bool,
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
        let cancel = Arc::clone(&self.walker.ctx.cancel);
        let protected = Arc::clone(&self.walker.protected);
        'batches: for names in children.as_chunks::<WIDTH>().0 {
            let cap =
                (self.walker.cap.saturating_sub(self.walker.visited) / WIDTH).min(MAX_ENTRIES);
            if cap < MIN_ENTRIES || !self.walker.running() {
                break;
            }
            let size = WIDTH.div_ceil(pool.current_num_threads());
            let base = dir.as_path();
            pool.install(|| {
                rows.par_chunks_mut(size)
                    .zip(names.par_chunks(size))
                    .for_each(|(samples, names)| {
                        let ctx = ExecutionContext::enter(
                            None,
                            None,
                            Some(Arc::clone(&cancel)),
                            Default::default(),
                            None,
                        );
                        let mut path = base.to_owned();
                        for (row, name) in samples.iter_mut().zip(names) {
                            let mut worker =
                                Walker::new(&ctx, Arc::clone(&protected), cap, deadline);
                            path.push(name);
                            let total = worker.measure(&path, rule, now, false);
                            path.pop();
                            *row = PartitionSample {
                                total,
                                skipped: worker.skipped,
                                visited: worker.visited,
                                dirs: worker.dirs,
                                stopped: worker.stop.is_some(),
                            };
                            if row.stopped {
                                break;
                            }
                        }
                    });
            });
            for (row, name) in rows.iter_mut().zip(names) {
                // Retry a locally capped unit and its suffix serially with the
                // exact remaining global budget. Never count partial results.
                if row.stopped || !self.walker.running() {
                    break 'batches;
                }
                self.walker.visited += row.visited;
                self.walker.dirs += row.dirs;
                self.walker.skipped.merge(&row.skipped);
                let unit = self.ordinal;
                self.ordinal += 1;
                used += 1;
                if let Some(total) = row.total.take() {
                    dir.push(name);
                    self.accept(dir, evidence, total, unit);
                    dir.pop();
                }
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
