//! Register-resident lock-free SPSC producer/consumer cursors over `ShmRingHeader`.
//!
//! Eliminates all per-slot reads of `ConfigLine` (3rd cache line), `ConsumerLine::state`,
//! and redundant memory-atomic round-trips by keeping `(local_head, cached_tail)` in CPU
//! registers and amortizing `Release` fences via explicit batched `commit()`.

use core::sync::atomic::Ordering;

use crate::constants::ABI_MAX_SHM_SLOTS;
use crate::error::KernelErrorCode;
use crate::shm_ring::{ABI_SHM_STATE_READY, ShmRingHeader};

/// Register-local SPSC producer cursor with compile-time power-of-two capacity `CAP`.
pub struct LocalSpscProducer<'a, const CAP: usize> {
    ring: &'a ShmRingHeader,
    local_head: u64,
    cached_tail: u64,
}

impl<'a, const CAP: usize> LocalSpscProducer<'a, CAP> {
    const MASK: usize = {
        assert!(CAP > 0 && CAP <= ABI_MAX_SHM_SLOTS && CAP.is_power_of_two());
        CAP - 1
    };

    /// Bind a register-local producer cursor to `ring` after validating capacity & READY state.
    pub fn new(ring: &'a ShmRingHeader) -> Result<Self, KernelErrorCode> {
        let _ = Self::MASK;
        if ring.config.max_frame_count as usize != CAP {
            return Err(KernelErrorCode::InvalidField);
        }
        if ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return Err(KernelErrorCode::Suspended);
        }
        let local_head = ring.producer.head_seq.load(Ordering::Relaxed);
        let cached_tail = ring.consumer.tail_seq.load(Ordering::Acquire);
        Ok(Self {
            ring,
            local_head,
            cached_tail,
        })
    }

    #[inline]
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.local_head
    }

    /// Reserve one writable `(seq, slot_idx)` using register-only arithmetic on the fast path.
    #[inline]
    #[must_use]
    pub fn try_reserve(&mut self) -> Option<(u64, usize)> {
        if self.local_head.wrapping_sub(self.cached_tail) >= CAP as u64 && !self.refresh_tail_slow()
        {
            return None;
        }
        let seq = self.local_head;
        self.local_head = seq.wrapping_add(1);
        Some((seq, (seq as usize) & Self::MASK))
    }

    /// Reserve up to `max_count` contiguous writable slots with at most one cross-core refresh.
    /// Returns `(start_seq, granted_count)` and advances the local cursor immediately.
    #[inline]
    #[must_use]
    pub fn try_reserve_batch(&mut self, max_count: usize) -> Option<(u64, usize)> {
        if max_count == 0 {
            return None;
        }
        let mut used = self.local_head.wrapping_sub(self.cached_tail);
        if used >= CAP as u64 {
            if !self.refresh_tail_slow() {
                return None;
            }
            used = self.local_head.wrapping_sub(self.cached_tail);
        }
        let free = (CAP as u64 - used) as usize;
        let granted = free.min(max_count);
        let start = self.local_head;
        self.local_head = start.wrapping_add(granted as u64);
        Some((start, granted))
    }

    /// Publish all locally reserved slots with a single `Release` fence.
    #[inline]
    pub fn commit(&mut self) {
        self.ring
            .producer
            .head_seq
            .store(self.local_head, Ordering::Release);
    }

    #[inline(never)]
    fn refresh_tail_slow(&mut self) -> bool {
        if self.ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return false;
        }
        let fresh = self.ring.consumer.tail_seq.load(Ordering::Acquire);
        self.cached_tail = fresh;
        self.local_head.wrapping_sub(fresh) < CAP as u64
    }
}

/// Register-local SPSC consumer cursor with compile-time power-of-two capacity `CAP`.
pub struct LocalSpscConsumer<'a, const CAP: usize> {
    ring: &'a ShmRingHeader,
    local_tail: u64,
    cached_head: u64,
}

impl<'a, const CAP: usize> LocalSpscConsumer<'a, CAP> {
    const MASK: usize = {
        assert!(CAP > 0 && CAP <= ABI_MAX_SHM_SLOTS && CAP.is_power_of_two());
        CAP - 1
    };

    /// Bind a register-local consumer cursor to `ring` after validating capacity & READY state.
    pub fn new(ring: &'a ShmRingHeader) -> Result<Self, KernelErrorCode> {
        let _ = Self::MASK;
        if ring.config.max_frame_count as usize != CAP {
            return Err(KernelErrorCode::InvalidField);
        }
        if ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return Err(KernelErrorCode::Suspended);
        }
        let local_tail = ring.consumer.tail_seq.load(Ordering::Relaxed);
        let cached_head = ring.producer.head_seq.load(Ordering::Acquire);
        Ok(Self {
            ring,
            local_tail,
            cached_head,
        })
    }

    #[inline]
    #[must_use]
    pub const fn tail_seq(&self) -> u64 {
        self.local_tail
    }

    /// Reserve one readable `(seq, slot_idx)` using register-only arithmetic on the fast path.
    #[inline]
    #[must_use]
    pub fn try_reserve(&mut self) -> Option<(u64, usize)> {
        let avail = self.cached_head.wrapping_sub(self.local_tail);
        if (avail == 0 || avail > CAP as u64) && !self.refresh_head_slow() {
            return None;
        }
        let seq = self.local_tail;
        self.local_tail = seq.wrapping_add(1);
        Some((seq, (seq as usize) & Self::MASK))
    }

    /// Reserve up to `max_count` contiguous readable slots with at most one cross-core refresh.
    #[inline]
    #[must_use]
    pub fn try_reserve_batch(&mut self, max_count: usize) -> Option<(u64, usize)> {
        if max_count == 0 {
            return None;
        }
        let mut avail = self.cached_head.wrapping_sub(self.local_tail);
        if avail == 0 || avail > CAP as u64 {
            if !self.refresh_head_slow() {
                return None;
            }
            avail = self.cached_head.wrapping_sub(self.local_tail);
        }
        let granted = (avail as usize).min(max_count);
        let start = self.local_tail;
        self.local_tail = start.wrapping_add(granted as u64);
        Some((start, granted))
    }

    /// Publish all locally consumed slots with a single `Release` fence.
    #[inline]
    pub fn commit(&mut self) {
        self.ring
            .consumer
            .tail_seq
            .store(self.local_tail, Ordering::Release);
    }

    #[inline(never)]
    fn refresh_head_slow(&mut self) -> bool {
        if self.ring.consumer.state.load(Ordering::Acquire) != ABI_SHM_STATE_READY {
            return false;
        }
        let fresh = self.ring.producer.head_seq.load(Ordering::Acquire);
        self.cached_head = fresh;
        let avail = fresh.wrapping_sub(self.local_tail);
        avail > 0 && avail <= CAP as u64
    }
}
