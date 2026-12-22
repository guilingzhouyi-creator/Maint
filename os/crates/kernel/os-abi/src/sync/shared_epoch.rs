//! Zero-refcount Quiescent-State-Based Reclamation (`SharedEpochTracker`, QSBR/RCU style)
//! for massive read-mostly shared arenas (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Each reader worker writes strictly to its own 64 B cache-line-isolated `WorkerEpochSlot`,
//! eliminating cross-core `Arc` atomic reference-count cache-line bouncing while guaranteeing
//! safe reclamation of retired shared immutable buffers once all active readers advance.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use crate::error::KernelErrorCode;

const EPOCH_ACTIVE_BIT: u64 = 1u64 << 63;
const EPOCH_VALUE_MASK: u64 = !EPOCH_ACTIVE_BIT;

#[repr(C, align(64))]
#[derive(Debug)]
struct WorkerEpochSlot {
    pinned: AtomicU64,
    quiescent_epoch: AtomicU64,
}

const _: () = {
    assert!(core::mem::size_of::<WorkerEpochSlot>() == 64);
    assert!(core::mem::align_of::<WorkerEpochSlot>() == 64);
};

impl WorkerEpochSlot {
    const fn new() -> Self {
        Self {
            pinned: AtomicU64::new(0),
            quiescent_epoch: AtomicU64::new(0),
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug)]
struct EpochHeader {
    global_epoch: AtomicU64,
}

const _: () = {
    assert!(core::mem::align_of::<EpochHeader>() == 64);
};

/// Zero-heap, cache-line-isolated QSBR epoch tracker (`1 <= WORKERS <= 64`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SharedEpochTracker<const WORKERS: usize = 64> {
    header: EpochHeader,
    workers: [WorkerEpochSlot; WORKERS],
}

impl<const WORKERS: usize> Default for SharedEpochTracker<WORKERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORKERS: usize> SharedEpochTracker<WORKERS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(WORKERS > 0 && WORKERS <= 64);
        Self {
            header: EpochHeader {
                global_epoch: AtomicU64::new(1),
            },
            workers: [const { WorkerEpochSlot::new() }; WORKERS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK
    }

    /// Enter a read-side shared-arena critical section on `worker_id` (writes ONLY own 64 B line).
    #[inline(always)]
    pub fn pin(&self, worker_id: usize) -> Result<u64, KernelErrorCode> {
        if worker_id >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        let g = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        self.workers[worker_id]
            .pinned
            .store(EPOCH_ACTIVE_BIT | g, Ordering::Release);
        fence(Ordering::SeqCst);
        Ok(g)
    }

    /// Exit the read-side critical section on `worker_id` (single uncontended Release store).
    #[inline(always)]
    pub fn unpin(&self, worker_id: usize) -> Result<(), KernelErrorCode> {
        if worker_id >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        self.workers[worker_id].pinned.store(0, Ordering::Release);
        Ok(())
    }

    /// Writer-side epoch bump: returns the retirement epoch assigned to just-unlinked objects.
    /// Any object retired at `retire_epoch` may be reclaimed once `safe_reclaim_epoch() > retire_epoch`.
    #[inline]
    pub fn advance_epoch(&self) -> u64 {
        let prev = self.header.global_epoch.fetch_add(1, Ordering::AcqRel) & EPOCH_VALUE_MASK;
        fence(Ordering::SeqCst);
        prev
    }

    /// Compute the highest epoch strictly safe for reclamation: every object with
    /// `retire_epoch < safe_reclaim_epoch()` is guaranteed invisible to all active readers.
    #[inline]
    #[must_use]
    pub fn safe_reclaim_epoch(&self) -> u64 {
        fence(Ordering::SeqCst);
        let cur = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        let mut min_active = cur;
        let mut i = 0usize;
        while i < WORKERS {
            let v = self.workers[i].pinned.load(Ordering::Acquire);
            if (v & EPOCH_ACTIVE_BIT) != 0 {
                let e = v & EPOCH_VALUE_MASK;
                if e < min_active {
                    min_active = e;
                }
            }
            i += 1;
        }
        min_active
    }

    /// True iff an object retired at `retire_epoch` has passed all active reader grace periods.
    #[inline]
    #[must_use]
    pub fn can_reclaim(&self, retire_epoch: u64) -> bool {
        retire_epoch < self.safe_reclaim_epoch()
    }

    /// Advance global reclamation epoch and return the new epoch (used for deferred thread/object drains).
    #[inline(always)]
    pub fn advance_global_epoch(&self) -> u64 {
        (self.header.global_epoch.fetch_add(1, Ordering::AcqRel) & EPOCH_VALUE_MASK)
            .saturating_add(1)
    }

    /// Record that `cpu_id` passed through a quiescent state (writes strictly its own 64 B line).
    #[inline(always)]
    pub fn enter_quiescent(&self, cpu_id: u16) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= WORKERS {
            return Err(KernelErrorCode::InvalidField);
        }
        let g = self.header.global_epoch.load(Ordering::Acquire) & EPOCH_VALUE_MASK;
        self.workers[idx]
            .quiescent_epoch
            .store(g, Ordering::Release);
        Ok(g)
    }

    /// Minimum observed quiescent epoch across all CPUs set in `online_mask` (zero false sharing).
    #[inline]
    #[must_use]
    pub fn min_active_epoch(&self, mut online_mask: u64) -> u64 {
        if online_mask == 0 {
            return self.current_epoch();
        }
        let mut min_ep = u64::MAX;
        while online_mask != 0 {
            let idx = online_mask.trailing_zeros() as usize;
            online_mask &= online_mask - 1;
            if idx < WORKERS {
                let ep = self.workers[idx].quiescent_epoch.load(Ordering::Acquire);
                if ep < min_ep {
                    min_ep = ep;
                }
            }
        }
        if min_ep == u64::MAX {
            self.current_epoch()
        } else {
            min_ep
        }
    }
}
