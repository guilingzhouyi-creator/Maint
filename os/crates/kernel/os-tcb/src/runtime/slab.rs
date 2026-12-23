//! Zero-ABA bitset slab arenas: `FlatSlabArena<T, N>` (`N <= 64`, backed by `GenSlotPool64`)
//! and `TieredSlabPool<T, CAP>` (`CAP <= 4096`, backed by `BitSet4096`, `#![forbid(unsafe_code)]`).
//!
//! Permanently retires slots on `u32::MAX` generation exhaustion (zero ABA reuse, zero heap).

use os_abi::bitset_pool::{BitSet4096, GenHandle, GenSlotPool64};
use os_abi::error::KernelErrorCode;

/// Generation-tagged handle referencing a slot inside [`FlatSlabArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlabHandle {
    pub slot: u16,
    pub generation: u32,
}

impl SlabHandle {
    #[inline(always)]
    #[must_use]
    pub const fn to_gen_handle(self) -> GenHandle {
        GenHandle::new(self.slot, self.generation)
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_gen_handle(h: GenHandle) -> Self {
        Self {
            slot: h.slot,
            generation: h.generation,
        }
    }
}

/// Fixed-capacity flat slab arena (`1 <= N <= 64`, `GenSlotPool64`, zero-ABA retirement).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct FlatSlabArena<T: Copy, const N: usize> {
    pool: GenSlotPool64<N>,
    items: [T; N],
}

impl<T: Copy, const N: usize> FlatSlabArena<T, N> {
    #[must_use]
    pub const fn new(empty_val: T) -> Self {
        Self {
            pool: GenSlotPool64::new(),
            items: [empty_val; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.pool.capacity()
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.pool.live_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_mask(&self) -> u64 {
        self.pool.live_mask()
    }

    #[inline(always)]
    #[must_use]
    pub const fn retired_mask(&self) -> u64 {
        self.pool.retired_mask()
    }

    /// Allocate one slot in `O(1)` via `trailing_zeros`, storing `value`.
    #[inline]
    pub fn alloc(&mut self, value: T) -> Result<SlabHandle, KernelErrorCode> {
        let h = self.pool.alloc()?;
        self.items[usize::from(h.slot)] = value;
        Ok(SlabHandle::from_gen_handle(h))
    }

    /// Generation-checked immutable lookup (`O(1)`).
    #[inline(always)]
    #[must_use]
    pub fn get(&self, handle: SlabHandle) -> Option<&T> {
        let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
        Some(&self.items[idx])
    }

    /// Generation-checked mutable lookup (`O(1)`).
    #[inline(always)]
    #[must_use]
    pub fn get_mut(&mut self, handle: SlabHandle) -> Option<&mut T> {
        let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
        Some(&mut self.items[idx])
    }

    /// Free a live slot, incrementing its generation or permanently retiring at `u32::MAX` (0 ABA).
    #[inline]
    pub fn free(&mut self, handle: SlabHandle, empty_val: T) -> Result<T, KernelErrorCode> {
        let idx = self.pool.free(handle.to_gen_handle())?;
        let prev = self.items[idx];
        self.items[idx] = empty_val;
        Ok(prev)
    }

    /// Visit only live slots via bit-scan (`mask &= mask - 1`).
    #[inline]
    pub fn for_each_live(&self, mut f: impl FnMut(SlabHandle, &T)) {
        let mut mask = self.pool.live_mask();
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(generation) = self.pool.generation_of(idx) {
                f(
                    SlabHandle {
                        slot: idx as u16,
                        generation,
                    },
                    &self.items[idx],
                );
            }
        }
    }
}

/// Two-level hierarchical bitset slab pool (`1 <= CAP <= 4096`, `O(1)` 2-level alloc/free, 0 ABA).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct TieredSlabPool<T: Copy, const CAP: usize = 256> {
    free_bits: BitSet4096,
    live_bits: BitSet4096,
    retired_bits: BitSet4096,
    live_count: usize,
    retired_count: usize,
    generations: [u32; CAP],
    items: [T; CAP],
}

impl<T: Copy, const CAP: usize> TieredSlabPool<T, CAP> {
    #[must_use]
    pub const fn new(empty_val: T) -> Self {
        assert!(CAP > 0 && CAP <= 4096);
        Self {
            free_bits: BitSet4096::new_filled(CAP),
            live_bits: BitSet4096::new_empty(),
            retired_bits: BitSet4096::new_empty(),
            live_count: 0,
            retired_count: 0,
            generations: [1u32; CAP],
            items: [empty_val; CAP],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn retired_count(&self) -> usize {
        self.retired_count
    }

    #[inline(always)]
    fn resolve(&self, handle: GenHandle) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= CAP {
            return Err(KernelErrorCode::SlotNotFound);
        }
        if self.retired_bits.contains(idx) {
            return Err(KernelErrorCode::CapRetired);
        }
        if !self.live_bits.contains(idx) || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(idx)
    }

    #[inline]
    pub fn alloc(&mut self, value: T) -> Result<GenHandle, KernelErrorCode> {
        let idx = self
            .free_bits
            .pop_first()
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        if idx >= CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let _ = self.live_bits.set(idx);
        self.live_count += 1;
        self.items[idx] = value;
        Ok(GenHandle::new(idx as u16, self.generations[idx]))
    }

    #[inline(always)]
    #[must_use]
    pub fn get(&self, handle: GenHandle) -> Option<&T> {
        let idx = self.resolve(handle).ok()?;
        Some(&self.items[idx])
    }

    #[inline(always)]
    #[must_use]
    pub fn get_mut(&mut self, handle: GenHandle) -> Option<&mut T> {
        let idx = self.resolve(handle).ok()?;
        Some(&mut self.items[idx])
    }

    #[inline]
    pub fn free(&mut self, handle: GenHandle, empty_val: T) -> Result<T, KernelErrorCode> {
        let idx = self.resolve(handle)?;
        let prev = self.items[idx];
        self.items[idx] = empty_val;
        let _ = self.live_bits.clear(idx);
        self.live_count = self.live_count.saturating_sub(1);
        match self.generations[idx].checked_add(1) {
            Some(next_gen) => {
                self.generations[idx] = next_gen;
                let _ = self.free_bits.set(idx);
            }
            None => {
                if self.retired_bits.set(idx) {
                    self.retired_count += 1;
                }
            }
        }
        Ok(prev)
    }

    pub fn set_generation_for_audit(
        &mut self,
        idx: usize,
        generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if idx >= CAP || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.generations[idx] = generation;
        Ok(())
    }
}
