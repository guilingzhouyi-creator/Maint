//! Zero-cost 64-slot occupancy bitmask (`SlotMask64<N>`) and `trailing_zeros` iterator
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::bitset_pool::valid_mask_u64;

/// Zero-cost 64-slot occupancy bitmask (`1 <= N <= 64`, O(1) alloc/release/iteration).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotMask64<const N: usize = 64>(u64);

impl<const N: usize> SlotMask64<N> {
    pub const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self(0)
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits & Self::VALID_MASK)
    }

    #[inline(always)]
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline(always)]
    #[must_use]
    pub const fn count(self) -> usize {
        self.0.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_full(self) -> bool {
        (self.0 & Self::VALID_MASK) == Self::VALID_MASK
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_occupied(self, idx: usize) -> bool {
        idx < N && (self.0 & (1u64 << idx)) != 0
    }

    #[inline(always)]
    pub fn alloc(&mut self) -> Option<usize> {
        let free = (!self.0) & Self::VALID_MASK;
        if free == 0 {
            return None;
        }
        let idx = free.trailing_zeros() as usize;
        self.0 |= 1u64 << idx;
        Some(idx)
    }

    #[inline(always)]
    pub fn set(&mut self, idx: usize) -> bool {
        if idx >= N {
            return false;
        }
        let bit = 1u64 << idx;
        let was = (self.0 & bit) != 0;
        self.0 |= bit;
        !was
    }

    #[inline(always)]
    pub fn clear(&mut self, idx: usize) -> bool {
        if idx >= N {
            return false;
        }
        let bit = 1u64 << idx;
        let was = (self.0 & bit) != 0;
        self.0 &= !bit;
        was
    }

    #[inline(always)]
    pub fn clear_all(&mut self) {
        self.0 = 0;
    }

    #[inline(always)]
    #[must_use]
    pub const fn iter(self) -> SlotMaskIter {
        SlotMaskIter(self.0 & Self::VALID_MASK)
    }
}

/// Zero-overhead `trailing_zeros` iterator over set bit positions in a `u64` mask.
#[derive(Debug, Clone, Copy)]
pub struct SlotMaskIter(u64);

impl Iterator for SlotMaskIter {
    type Item = usize;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.0 == 0 {
            return None;
        }
        let idx = self.0.trailing_zeros() as usize;
        self.0 &= self.0 - 1;
        Some(idx)
    }
}
