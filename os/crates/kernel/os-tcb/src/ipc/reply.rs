//! Kernel-authoritative `ReplyTable`: global one-shot consumption keyed by `(slot, generation)`
//! so copied handles can never double-reply.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

/// Copyable unprivileged reply handle referencing one kernel-owned slot in [`ReplyTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplyHandle {
    pub slot: u16,
    pub generation: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplySlot {
    badge: u64,
    expires_tick: u64,
    generation: u32,
    owner_domain_id: u32,
}

impl ReplySlot {
    const fn empty() -> Self {
        Self {
            generation: 0,
            owner_domain_id: 0,
            badge: 0,
            expires_tick: 0,
        }
    }
}

/// Kernel-authoritative bounded reply capability table (`1 <= N <= 64`, O(1) bitmask alloc).
/// Slot states (`Free` / `Live` / `Retired`) live in disjoint `live_mask`/`retired_mask` bitsets,
/// packing `ReplySlot` to 24 B (eliminating 8 B/slot enum padding).
#[derive(Debug, Clone)]
pub struct ReplyTable<const N: usize> {
    live_mask: u64,
    retired_mask: u64,
    slots: [ReplySlot; N],
}

impl<const N: usize> Default for ReplyTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReplyTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            live_mask: 0,
            retired_mask: 0,
            slots: [const { ReplySlot::empty() }; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Mint a fresh one-shot reply capability in the kernel table (`O(1)` `tzcnt` slot alloc).
    pub fn mint(
        &mut self,
        owner_domain_id: u32,
        badge: u64,
        expires_tick: u64,
    ) -> Result<ReplyHandle, KernelErrorCode> {
        if owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free = (!(self.live_mask | self.retired_mask)) & valid_mask_u64(N);
        while free != 0 {
            let idx = free.trailing_zeros() as usize;
            free &= free - 1;
            let slot = &mut self.slots[idx];
            let Some(next_gen) = slot.generation.checked_add(1) else {
                self.retired_mask |= 1u64 << idx;
                continue;
            };
            let Ok(slot_u16) = u16::try_from(idx + 1) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            slot.generation = next_gen;
            slot.owner_domain_id = owner_domain_id;
            slot.badge = badge;
            slot.expires_tick = expires_tick;
            self.live_mask |= 1u64 << idx;
            return Ok(ReplyHandle {
                slot: slot_u16,
                generation: next_gen,
            });
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Globally consume a reply handle once (copies of `handle` fail closed after first call).
    pub fn reply_once(
        &mut self,
        handle: ReplyHandle,
        caller_domain_id: u32,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if handle.slot == 0 || handle.generation == 0 || caller_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(handle.slot - 1);
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        let bit = 1u64 << idx;
        if (self.retired_mask & bit) != 0 {
            return Err(KernelErrorCode::CapRetired);
        }
        if (self.live_mask & bit) == 0 {
            return if slot.generation == handle.generation {
                Err(KernelErrorCode::ReplyConsumed)
            } else {
                Err(KernelErrorCode::InvalidGeneration)
            };
        }
        if slot.generation != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if slot.owner_domain_id != caller_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let expired = slot.expires_tick != 0 && now_tick > slot.expires_tick;
        let badge = slot.badge;
        self.live_mask &= !bit;
        if slot.generation == u32::MAX {
            self.retired_mask |= bit;
        }
        slot.owner_domain_id = 0;
        slot.badge = 0;
        slot.expires_tick = 0;
        if expired {
            return Err(KernelErrorCode::ApprovalExpired);
        }
        Ok(badge)
    }

    /// Reclaim all expired live reply slots (scans set bits in `live_mask` only).
    pub fn expire(&mut self, now_tick: u64) -> usize {
        let mut count = 0usize;
        let mut m = self.live_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let slot = &mut self.slots[idx];
            if slot.expires_tick != 0 && now_tick > slot.expires_tick {
                let bit = 1u64 << idx;
                self.live_mask &= !bit;
                if slot.generation == u32::MAX {
                    self.retired_mask |= bit;
                }
                slot.owner_domain_id = 0;
                slot.badge = 0;
                slot.expires_tick = 0;
                count += 1;
            }
        }
        count
    }
}
