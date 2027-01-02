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

// ── Consolidated Submodule: `slot_mask` ─────────────────────────────────────
/// Zero-cost 64-slot occupancy bitmask (`SlotMask64<N>`) and `trailing_zeros` iterator
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod slot_mask {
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

    /// Zero-cost 128-slot occupancy bitmask (`1 <= N <= 128`, native `[u64; 2]` with zero `u128` intrinsics).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SlotMask128<const N: usize = 128>([u64; 2]);

    impl<const N: usize> SlotMask128<N> {
        pub const VALID_LO: u64 = {
            assert!(N > 0 && N <= 128);
            if N >= 64 { u64::MAX } else { (1u64 << N) - 1 }
        };
        pub const VALID_HI: u64 = {
            if N <= 64 {
                0
            } else if N == 128 {
                u64::MAX
            } else {
                (1u64 << (N - 64)) - 1
            }
        };

        #[inline(always)]
        #[must_use]
        pub const fn new() -> Self {
            let _ = (Self::VALID_LO, Self::VALID_HI);
            Self([0, 0])
        }

        #[inline(always)]
        #[must_use]
        pub const fn raw_words(self) -> [u64; 2] {
            self.0
        }

        #[inline(always)]
        #[must_use]
        pub const fn count(self) -> usize {
            (self.0[0].count_ones() + self.0[1].count_ones()) as usize
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_occupied(self, idx: usize) -> bool {
            if idx < 64 {
                idx < N && (self.0[0] & (1u64 << idx)) != 0
            } else if idx < N {
                (self.0[1] & (1u64 << (idx - 64))) != 0
            } else {
                false
            }
        }

        #[inline(always)]
        pub fn alloc(&mut self) -> Option<usize> {
            let free0 = (!self.0[0]) & Self::VALID_LO;
            if free0 != 0 {
                let idx = free0.trailing_zeros() as usize;
                self.0[0] |= 1u64 << idx;
                return Some(idx);
            }
            let free1 = (!self.0[1]) & Self::VALID_HI;
            if free1 != 0 {
                let idx = free1.trailing_zeros() as usize;
                self.0[1] |= 1u64 << idx;
                return Some(64 + idx);
            }
            None
        }

        #[inline(always)]
        pub fn set(&mut self, idx: usize) -> bool {
            if idx >= N {
                return false;
            }
            let (w, bit) = (idx >> 6, 1u64 << (idx & 63));
            let was = (self.0[w] & bit) != 0;
            self.0[w] |= bit;
            !was
        }

        #[inline(always)]
        pub fn clear(&mut self, idx: usize) -> bool {
            if idx >= N {
                return false;
            }
            let (w, bit) = (idx >> 6, 1u64 << (idx & 63));
            let was = (self.0[w] & bit) != 0;
            self.0[w] &= !bit;
            was
        }

        #[inline(always)]
        pub fn clear_all(&mut self) {
            self.0 = [0, 0];
        }

        #[inline(always)]
        #[must_use]
        pub const fn iter(self) -> SlotMask128Iter {
            SlotMask128Iter([self.0[0] & Self::VALID_LO, self.0[1] & Self::VALID_HI])
        }
    }

    /// Zero-overhead `trailing_zeros` iterator over set bit positions in a `[u64; 2]` mask.
    #[derive(Debug, Clone, Copy)]
    pub struct SlotMask128Iter([u64; 2]);

    impl Iterator for SlotMask128Iter {
        type Item = usize;

        #[inline(always)]
        fn next(&mut self) -> Option<Self::Item> {
            if self.0[0] != 0 {
                let idx = self.0[0].trailing_zeros() as usize;
                self.0[0] &= self.0[0] - 1;
                return Some(idx);
            }
            if self.0[1] != 0 {
                let idx = self.0[1].trailing_zeros() as usize;
                self.0[1] &= self.0[1] - 1;
                return Some(64 + idx);
            }
            None
        }
    }
}

// ── Consolidated Submodule: `shm_slot` ─────────────────────────────────────
/// 32 B SHM frame slot header codec and payload CRC32C helper (`#![no_std]`, zero alloc).
pub mod shm_slot {
    use crate::codec::{
        crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{ABI_FRAME_KIND_MAX, ABI_SHM_SLOT_FLAG_ALL, ABI_SHM_SLOT_HEADER_BYTES};
    use crate::error::KernelErrorCode;

    /// 32 B frame slot header (prefix of every slot).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ShmFrameSlotHeader {
        pub seq: u64,
        pub payload_len: u32,
        pub payload_crc32c: u32,
        pub flags: u16,
        pub frame_kind: u16,
        pub reserved0: u32,
        pub reserved1: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<ShmFrameSlotHeader>() == ABI_SHM_SLOT_HEADER_BYTES);
        assert!(core::mem::align_of::<ShmFrameSlotHeader>() == 8);
    };

    impl ShmFrameSlotHeader {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let _ = write_bytes(&mut out, 0, &self.seq.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.payload_len.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.payload_crc32c.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 18, &self.frame_kind.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.reserved1.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
            Self {
                seq: read_u64_le(buf, 0),
                payload_len: read_u32_le(buf, 8),
                payload_crc32c: read_u32_le(buf, 12),
                flags: read_u16_le(buf, 16),
                frame_kind: read_u16_le(buf, 18),
                reserved0: read_u32_le(buf, 20),
                reserved1: read_u64_le(buf, 24),
            }
        }

        pub fn validate(&self, max_payload: u32) -> Result<(), KernelErrorCode> {
            if (self.flags & !ABI_SHM_SLOT_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.frame_kind == 0 || self.frame_kind > ABI_FRAME_KIND_MAX {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.payload_len > max_payload {
                return Err(KernelErrorCode::InvalidLength);
            }
            if self.reserved0 != 0 || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            Ok(())
        }

        #[must_use]
        pub fn is_valid(&self, max_payload: u32) -> bool {
            self.validate(max_payload).is_ok()
        }
    }

    /// Compute CRC32C over a slot payload plus its header (excluding stored crc).
    #[must_use]
    pub fn shm_payload_crc32c(header_without_crc: &ShmFrameSlotHeader, payload: &[u8]) -> u32 {
        let mut hdr = *header_without_crc;
        hdr.payload_crc32c = 0;
        let bytes = hdr.to_le_bytes();
        crc32c_update(crc32c_abi(&bytes), payload)
    }
}
