//! Lock-free & wait-free bare-metal primitives (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! - [`AtomicBitPool64`]: wait-free/lock-free 64-slot allocator using a single `AtomicU64` bitset.
//! - [`SeqLockWords`]: cache-line-aligned double-checked atomic-word SeqLock with zero reader RMWs,
//!   zero cache-line bouncing across SMP readers, and 100% UB-free safe atomics (Miri-clean).

use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering, fence};

use crate::bitset_pool::valid_mask_u64;

/// 64-byte cache-line-isolated wrapper preventing SMP false sharing (`#![forbid(unsafe_code)]`).
#[repr(C, align(64))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CachePadded<T>(pub T);

impl<T> CachePadded<T> {
    #[inline(always)]
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[inline(always)]
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Cache-line-isolated 64-slot lock-free bitmask pool (`O(1)` claim via `trailing_zeros`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct AtomicBitPool64 {
    free_mask: AtomicU64,
    capacity: u8,
}

impl AtomicBitPool64 {
    /// Construct a pool with `capacity` (`0..=64`) initially free slots `[0..capacity)`.
    #[must_use]
    pub const fn new_all_free(capacity: usize) -> Self {
        let cap = if capacity > 64 { 64 } else { capacity };
        let mask = valid_mask_u64(cap);
        Self {
            free_mask: AtomicU64::new(mask),
            capacity: cap as u8,
        }
    }

    /// Construct an empty pool (all slots marked claimed).
    #[must_use]
    pub const fn new_empty(capacity: usize) -> Self {
        let cap = if capacity > 64 { 64 } else { capacity };
        Self {
            free_mask: AtomicU64::new(0),
            capacity: cap as u8,
        }
    }

    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity as usize
    }

    #[inline]
    #[must_use]
    pub fn free_count(&self) -> u32 {
        self.free_mask.load(Ordering::Relaxed).count_ones()
    }

    /// Claim the lowest available slot index (`0..capacity`) via single-word CAS loop.
    #[inline]
    pub fn try_claim(&self) -> Option<usize> {
        let mut cur = self.free_mask.load(Ordering::Acquire);
        while cur != 0 {
            let idx = cur.trailing_zeros() as usize;
            let bit = 1u64 << idx;
            match self.free_mask.compare_exchange_weak(
                cur,
                cur & !bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(idx),
                Err(observed) => cur = observed,
            }
        }
        None
    }

    /// Attempt to claim a specific slot `idx`; returns `true` iff it transitioned free -> claimed.
    #[inline]
    pub fn try_claim_specific(&self, idx: usize) -> bool {
        if idx >= self.capacity as usize {
            return false;
        }
        let bit = 1u64 << idx;
        (self.free_mask.fetch_and(!bit, Ordering::AcqRel) & bit) != 0
    }

    /// Release slot `idx` back to the pool; returns `true` iff it was previously claimed
    /// (returns `false` on out-of-range or double-free).
    #[inline]
    pub fn release(&self, idx: usize) -> bool {
        if idx >= self.capacity as usize {
            return false;
        }
        let bit = 1u64 << idx;
        (self.free_mask.fetch_or(bit, Ordering::Release) & bit) == 0
    }
}

/// Cache-line-aligned atomic-word SeqLock (`W` 64-bit words).
///
/// Readers execute ZERO atomic RMWs (`mov` loads + sequence fence check), allowing arbitrary
/// concurrent SMP cores to read shared snapshots (monotonic clock calibration, policy epoch,
/// driver quarantine epoch) without invalidating the cache line.
///
/// Writer protocol requires external single-writer serialization (e.g., per-CPU timer tick or
/// governance writer lock); all payload words use `AtomicU64` so concurrent reads are 100%
/// data-race-free under Rust's memory model.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct SeqLockWords<const W: usize> {
    seq: AtomicU64,
    words: [AtomicU64; W],
}

impl<const W: usize> SeqLockWords<W> {
    /// Create a SeqLock initialized to `initial` at even sequence `0`.
    #[must_use]
    pub const fn new(initial: [u64; W]) -> Self {
        let mut words = [const { AtomicU64::new(0) }; W];
        let mut i = 0usize;
        while i < W {
            words[i] = AtomicU64::new(initial[i]);
            i += 1;
        }
        Self {
            seq: AtomicU64::new(0),
            words,
        }
    }

    /// Current even/odd sequence counter (odd means write in progress).
    #[inline]
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Publish a new snapshot (single-writer). Increments `seq` by 2 across the write window.
    #[inline]
    pub fn write(&self, data: &[u64; W]) {
        let s = self.seq.load(Ordering::Relaxed);
        let writing = s.wrapping_add(1) | 1;
        self.seq.store(writing, Ordering::Release);
        fence(Ordering::Release);
        let mut i = 0usize;
        while i < W {
            self.words[i].store(data[i], Ordering::Relaxed);
            i += 1;
        }
        self.seq.store(writing.wrapping_add(1), Ordering::Release);
    }

    /// Single-attempt consistent snapshot read (wait-free; returns `None` iff a writer overlapped).
    #[inline(always)]
    #[must_use]
    pub fn try_read_consistent(&self) -> Option<([u64; W], u64)> {
        let s1 = self.seq.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            return None;
        }
        let mut out = [0u64; W];
        let mut i = 0usize;
        while i < W {
            out[i] = self.words[i].load(Ordering::Relaxed);
            i += 1;
        }
        fence(Ordering::Acquire);
        let s2 = self.seq.load(Ordering::Relaxed);
        if s1 == s2 { Some((out, s1)) } else { None }
    }

    /// Bounded consistent read retrying up to `max_attempts` spins before failing closed (`None`).
    #[inline]
    #[must_use]
    pub fn read_bounded(&self, max_attempts: usize) -> Option<([u64; W], u64)> {
        let limit = if max_attempts == 0 { 1 } else { max_attempts };
        let mut attempt = 0usize;
        while attempt < limit {
            if let Some(snap) = self.try_read_consistent() {
                return Some(snap);
            }
            core::hint::spin_loop();
            attempt += 1;
        }
        None
    }
}

const _: () = {
    assert!(core::mem::align_of::<CachePadded<u8>>() == 64);
    assert!(core::mem::size_of::<CachePadded<u8>>() == 64);
    assert!(core::mem::align_of::<AtomicBitPool64>() == 64);
    assert!(core::mem::align_of::<SeqLockWords<4>>() == 64);
};
