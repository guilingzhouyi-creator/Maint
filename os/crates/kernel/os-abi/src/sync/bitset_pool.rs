//! Zero-ABA bitset slot pools (`GenSlotPool64`, `BitSet4096`), canonical bitmask helpers,
//! and generation-tagged handles (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::error::KernelErrorCode;
pub use crate::sync::slot_mask::{SlotMask128, SlotMask128Iter};

/// Compute the canonical valid bitmask for `0 <= n <= 64` slots (single source of truth).
#[inline(always)]
#[must_use]
pub const fn valid_mask_u64(n: usize) -> u64 {
    assert!(n <= 64);
    if n == 64 {
        u64::MAX
    } else if n == 0 {
        0
    } else {
        (1u64 << n) - 1
    }
}

/// 8-byte generation-checked zero-ABA handle referencing a pooled kernel object slot.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct GenHandle {
    pub slot: u16,
    pub flags: u16,
    pub generation: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GenHandle>() == 8);
    assert!(core::mem::align_of::<GenHandle>() == 4);
};

impl GenHandle {
    #[inline(always)]
    #[must_use]
    pub const fn new(slot: u16, generation: u32) -> Self {
        Self {
            slot,
            flags: 0,
            generation,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn with_flags(slot: u16, flags: u16, generation: u32) -> Self {
        Self {
            slot,
            flags,
            generation,
        }
    }
}

/// Zero-ABA fixed-capacity 64-slot bitset pool with permanent retirement on `u32::MAX` wrap.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct GenSlotPool64<const N: usize = 64> {
    free_mask: u64,
    live_mask: u64,
    retired_mask: u64,
    generations: [u32; N],
}

impl<const N: usize> Default for GenSlotPool64<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> GenSlotPool64<N> {
    const VALID_MASK: u64 = valid_mask_u64(N);

    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            free_mask: Self::VALID_MASK,
            live_mask: 0,
            retired_mask: 0,
            generations: [1u32; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_mask(&self) -> u64 {
        self.live_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn free_mask(&self) -> u64 {
        self.free_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn retired_mask(&self) -> u64 {
        self.retired_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn generation_of(&self, idx: usize) -> Option<u32> {
        if idx < N {
            Some(self.generations[idx])
        } else {
            None
        }
    }

    /// Allocate one free slot in `O(1)` (`trailing_zeros`).
    #[inline]
    pub fn alloc(&mut self) -> Result<GenHandle, KernelErrorCode> {
        let free = self.free_mask & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        let bit = 1u64 << idx;
        self.free_mask &= !bit;
        self.live_mask |= bit;
        Ok(GenHandle::new(idx as u16, self.generations[idx]))
    }

    /// Validate that `handle` refers to a currently live slot with matching generation (`O(1)`).
    #[inline(always)]
    pub const fn resolve(&self, handle: GenHandle) -> Result<usize, KernelErrorCode> {
        let idx = handle.slot as usize;
        if idx >= N {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let bit = 1u64 << idx;
        if (self.retired_mask & bit) != 0 {
            return Err(KernelErrorCode::CapRetired);
        }
        if (self.live_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    /// Release a live slot and advance its generation; retires permanently on `u32::MAX` (0 ABA).
    #[inline]
    pub fn free(&mut self, handle: GenHandle) -> Result<usize, KernelErrorCode> {
        let idx = self.resolve(handle)?;
        let bit = 1u64 << idx;
        self.live_mask &= !bit;
        match self.generations[idx].checked_add(1) {
            Some(next_gen) => {
                self.generations[idx] = next_gen;
                self.free_mask |= bit;
            }
            None => {
                self.retired_mask |= bit;
            }
        }
        Ok(idx)
    }

    /// Force a slot's generation to a test value (used by zero-ABA boundary contracts).
    #[inline]
    pub fn set_generation_for_audit(
        &mut self,
        idx: usize,
        generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if idx >= N || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.generations[idx] = generation;
        Ok(())
    }
}

/// Two-level 64x64 hierarchical bitset supporting up to 4,096 slots in `O(1)` (`2x trailing_zeros`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct BitSet4096 {
    summary: u64,
    leaves: [u64; 64],
}

const _: () = {
    assert!(core::mem::align_of::<BitSet4096>() == 64);
    assert!(core::mem::size_of::<BitSet4096>() == 576);
};

impl Default for BitSet4096 {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl BitSet4096 {
    #[must_use]
    pub const fn new_empty() -> Self {
        Self {
            summary: 0,
            leaves: [0u64; 64],
        }
    }

    /// Construct with bits `[0..count)` set (`count <= 4096`).
    #[must_use]
    pub const fn new_filled(count: usize) -> Self {
        let clamped = if count > 4096 { 4096 } else { count };
        let mut summary = 0u64;
        let mut leaves = [0u64; 64];
        let full_words = clamped >> 6;
        let rem_bits = clamped & 63;
        let mut w = 0usize;
        while w < full_words {
            leaves[w] = u64::MAX;
            summary |= 1u64 << w;
            w += 1;
        }
        if rem_bits > 0 && full_words < 64 {
            leaves[full_words] = (1u64 << rem_bits) - 1;
            summary |= 1u64 << full_words;
        }
        Self { summary, leaves }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.summary == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn contains(&self, idx: usize) -> bool {
        if idx >= 4096 {
            return false;
        }
        (self.leaves[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline(always)]
    pub fn set(&mut self, idx: usize) -> bool {
        if idx >= 4096 {
            return false;
        }
        let w = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let was_set = (self.leaves[w] & bit) != 0;
        self.leaves[w] |= bit;
        self.summary |= 1u64 << w;
        !was_set
    }

    #[inline(always)]
    pub fn clear(&mut self, idx: usize) -> bool {
        if idx >= 4096 {
            return false;
        }
        let w = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let was_set = (self.leaves[w] & bit) != 0;
        self.leaves[w] &= !bit;
        if self.leaves[w] == 0 {
            self.summary &= !(1u64 << w);
        }
        was_set
    }

    /// Return the lowest set bit index in `O(1)` (`2x trailing_zeros`).
    #[inline(always)]
    #[must_use]
    pub const fn first_set(&self) -> Option<usize> {
        if self.summary == 0 {
            return None;
        }
        let w = self.summary.trailing_zeros() as usize;
        let leaf = self.leaves[w];
        if leaf == 0 {
            return None;
        }
        Some((w << 6) | (leaf.trailing_zeros() as usize))
    }

    /// Atomically clear and return the lowest set bit index in `O(1)`.
    #[inline(always)]
    pub fn pop_first(&mut self) -> Option<usize> {
        let idx = self.first_set()?;
        let _ = self.clear(idx);
        Some(idx)
    }

    /// Find the lowest set bit at or above `start` (`O(1)` amortized bit-scan, 0 stack copy).
    #[inline]
    #[must_use]
    pub const fn next_set_from(&self, start: usize) -> Option<usize> {
        if start >= 4096 || self.summary == 0 {
            return None;
        }
        let w0 = start >> 6;
        let b0 = start & 63;
        let first_word = self.leaves[w0] & (!0u64 << b0);
        if first_word != 0 {
            return Some((w0 << 6) | (first_word.trailing_zeros() as usize));
        }
        if w0 + 1 >= 64 {
            return None;
        }
        let rem_summary = self.summary & (!0u64 << (w0 + 1));
        if rem_summary == 0 {
            return None;
        }
        let w = rem_summary.trailing_zeros() as usize;
        let leaf = self.leaves[w];
        if leaf == 0 {
            return None;
        }
        Some((w << 6) | (leaf.trailing_zeros() as usize))
    }

    #[must_use]
    pub const fn count_ones(&self) -> usize {
        let mut s = self.summary;
        let mut total = 0usize;
        while s != 0 {
            let w = s.trailing_zeros() as usize;
            s &= s - 1;
            total += self.leaves[w].count_ones() as usize;
        }
        total
    }
}

pub use crate::slot_mask::{SlotMask64, SlotMaskIter};
