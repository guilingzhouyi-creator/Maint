//! Capability-bound registered zero-copy buffer table (`FixedBufTable`, `io_uring` style).
//!
//! Binds pre-validated pinned memory windows strictly to `(owner_domain_id, cap_slot, cap_gen)`
//! so Ring 0/1 batch data planes resolve `(slot, offset, len)` in `O(1)` (~1.5 ns) without
//! per-request VSpace scans or page pinning.

use os_abi::batch_ipc::{FIXED_BUF_FLAG_READ, FIXED_BUF_FLAG_WRITE, FixedBufDesc};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use crate::cspace::CapSpace;

/// DOD SoA fixed-capacity registered zero-copy buffer table (`1 <= SLOTS <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct FixedBufTable<const SLOTS: usize = 64> {
    live_mask: u64,
    owner_domains: [u32; SLOTS],
    flags: [u16; SLOTS],
    vaddrs: [u64; SLOTS],
    lens: [u64; SLOTS],
    // Cold capability provenance for revocation linkage.
    cap_slots: [u32; SLOTS],
    cap_gens: [u32; SLOTS],
}

impl<const SLOTS: usize> Default for FixedBufTable<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> FixedBufTable<SLOTS> {
    const VALID_MASK: u64 = {
        assert!(SLOTS > 0);
        valid_mask_u64(SLOTS)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            owner_domains: [0u32; SLOTS],
            flags: [0u16; SLOTS],
            vaddrs: [0u64; SLOTS],
            lens: [0u64; SLOTS],
            cap_slots: [0u32; SLOTS],
            cap_gens: [0u32; SLOTS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Register a pre-validated capability-bound buffer into the first free slot (`O(1)`).
    /// Enforces `desc.flags` (read/write) against live CNode capability rights (no privilege escalation).
    pub fn register<const N: usize, const E: usize>(
        &mut self,
        desc: &FixedBufDesc,
        cspace: &CapSpace<N, E>,
    ) -> Result<u16, KernelErrorCode> {
        desc.validate()?;
        let Some(cap) = cspace.lookup_hot(desc.cap_slot, desc.cap_gen) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if cap.owner_domain_id != desc.owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let mut req_cap_rights = 0u32;
        if (desc.flags & FIXED_BUF_FLAG_READ) != 0 {
            req_cap_rights |= os_abi::constants::KERN_CAP_RIGHT_READ;
        }
        if (desc.flags & FIXED_BUF_FLAG_WRITE) != 0 {
            req_cap_rights |= os_abi::constants::KERN_CAP_RIGHT_WRITE;
        }
        if (cap.rights & req_cap_rights) != req_cap_rights {
            return Err(KernelErrorCode::InvalidRights);
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.live_mask |= 1u64 << slot;
        self.owner_domains[slot] = desc.owner_domain_id;
        self.flags[slot] = desc.flags;
        self.vaddrs[slot] = desc.base_vaddr;
        self.lens[slot] = desc.len_bytes;
        self.cap_slots[slot] = desc.cap_slot;
        self.cap_gens[slot] = desc.cap_gen;
        Ok(slot as u16)
    }

    /// Hot-path O(1) slice resolution: verifies live bit, owner match, read/write rights,
    /// and bounds without touching cold capability provenance or VSpace arrays.
    #[inline(always)]
    pub fn resolve_slice_fast(
        &self,
        slot: u16,
        owner_domain_id: u32,
        offset: u32,
        len: u32,
        write: bool,
    ) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(slot);
        if idx >= SLOTS || (self.live_mask & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::SlotNotFound);
        }
        if self.owner_domains[idx] != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        let req_flag = if write {
            FIXED_BUF_FLAG_WRITE
        } else {
            FIXED_BUF_FLAG_READ
        };
        if (self.flags[idx] & req_flag) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let off64 = u64::from(offset);
        let len64 = u64::from(len);
        let Some(end) = off64.checked_add(len64) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if end > self.lens[idx] {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.vaddrs[idx]
            .checked_add(off64)
            .ok_or(KernelErrorCode::InvalidLength)
    }

    /// Unregister a single slot cleanly (`O(1)`).
    pub fn unregister_slot(
        &mut self,
        slot: u16,
        owner_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(slot);
        if idx >= SLOTS || (self.live_mask & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::SlotNotFound);
        }
        if self.owner_domains[idx] != owner_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.clear_slot(idx);
        Ok(())
    }

    /// Revoke every registered buffer belonging to `owner_domain_id` (zero-leak teardown).
    pub fn revoke_domain(&mut self, owner_domain_id: u32) -> usize {
        let mut mask = self.live_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.owner_domains[idx] == owner_domain_id {
                self.clear_slot(idx);
                removed += 1;
            }
        }
        removed
    }

    /// Revoke every registered buffer backed by capability `(cap_slot, cap_gen)`.
    pub fn revoke_by_cap(&mut self, cap_slot: u32, cap_gen: u32) -> usize {
        let mut mask = self.live_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.cap_slots[idx] == cap_slot && self.cap_gens[idx] == cap_gen {
                self.clear_slot(idx);
                removed += 1;
            }
        }
        removed
    }

    #[inline(always)]
    fn clear_slot(&mut self, idx: usize) {
        self.live_mask &= !(1u64 << idx);
        self.owner_domains[idx] = 0;
        self.flags[idx] = 0;
        self.vaddrs[idx] = 0;
        self.lens[idx] = 0;
        self.cap_slots[idx] = 0;
        self.cap_gens[idx] = 0;
    }
}
