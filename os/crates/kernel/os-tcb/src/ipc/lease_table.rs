//! Hubris-inspired Ring 0 zero-copy call-scoped IPC lease table (`IpcLeaseTable<CAP>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Allows Ring 1 servers to access bounded Ring 2 buffers for the duration of a single IPC call
//! with strict read/write exclusivity (no writable overlap), caller generation binding, and
//! automatic bulk revocation upon call return or process teardown.

use os_abi::bitset_pool::SlotMask64;
use os_abi::codec::ranges_overlap_u64;
use os_abi::error::KernelErrorCode;
use os_abi::lease::CallScopedLeaseV2;

/// Typed access request against a live Ring 0 call-scoped lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseAccessReq {
    pub lease_id: u64,
    pub borrower_domain_id: u16,
    pub caller_gen: u32,
    pub revocation_epoch: u64,
    pub offset: u32,
    pub sub_len: u32,
    pub write: bool,
}

/// One active Ring 0 tracked call-scoped lease slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveIpcLease {
    pub active: bool,
    pub lease_id: u64,
    pub owner_pid: u16,
    pub borrower_domain_id: u16,
    pub desc: CallScopedLeaseV2,
}

impl ActiveIpcLease {
    const fn empty() -> Self {
        Self {
            active: false,
            lease_id: 0,
            owner_pid: 0,
            borrower_domain_id: 0,
            desc: CallScopedLeaseV2 {
                caller_domain_id: 0,
                caller_generation: 0,
                revocation_epoch: 0,
                base_vaddr: 0,
                len: 0,
                flags: 0,
                reserved: 0,
                cap_slot: 0,
                cap_generation: 0,
            },
        }
    }
}

/// Fixed-capacity (`CAP <= 64`) Ring 0 call-scoped IPC lease table (`O(1)` `(gen48, slot16)` index).
#[derive(Debug, Clone)]
pub struct IpcLeaseTable<const CAP: usize = 32> {
    active: SlotMask64<CAP>,
    next_gen: u64,
    slots: [ActiveIpcLease; CAP],
}

impl<const CAP: usize> Default for IpcLeaseTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IpcLeaseTable<CAP> {
    const MAX_GEN: u64 = 0x0000_FFFF_FFFF_FFFF;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: SlotMask64::new(),
            next_gen: 1,
            slots: [const { ActiveIpcLease::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active.count()
    }

    /// Grant a call-scoped lease after validating descriptor bounds and non-aliasing write exclusivity.
    pub fn grant_lease(
        &mut self,
        owner_pid: u16,
        borrower_domain_id: u16,
        desc: CallScopedLeaseV2,
    ) -> Result<u64, KernelErrorCode> {
        if owner_pid == 0 || borrower_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        desc.validate()?;

        // Enforce Rust aliasing discipline across active leases of the same caller:
        // a writable lease conflicts with ANY overlapping lease (read or write).
        for i in self.active.iter() {
            let ex = &self.slots[i];
            if ex.owner_pid == owner_pid
                && ex.desc.caller_generation == desc.caller_generation
                && ranges_overlap_u64(
                    desc.base_vaddr,
                    u64::from(desc.len),
                    ex.desc.base_vaddr,
                    u64::from(ex.desc.len),
                )
                && (desc.is_writable() || ex.desc.is_writable())
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }

        if self.next_gen > Self::MAX_GEN {
            return Err(KernelErrorCode::CapRetired);
        }
        let Some(slot) = self.active.alloc() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let gen_id = self.next_gen.max(1);
        self.next_gen = gen_id.saturating_add(1);
        let lid = (gen_id << 16) | ((slot as u64) + 1);
        self.slots[slot] = ActiveIpcLease {
            active: true,
            lease_id: lid,
            owner_pid,
            borrower_domain_id,
            desc,
        };
        Ok(lid)
    }

    /// Validate borrower identity, liveness, rights, and `[offset, offset + sub_len)` in `O(1)`.
    #[inline]
    pub fn access_window(&self, req: &LeaseAccessReq) -> Result<u64, KernelErrorCode> {
        let slot_1 = (req.lease_id & 0xFFFF) as usize;
        if slot_1 == 0 || slot_1 > CAP {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let i = slot_1 - 1;
        if !self.active.is_occupied(i) || self.slots[i].lease_id != req.lease_id {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let entry = &self.slots[i];
        if entry.borrower_domain_id != req.borrower_domain_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !entry.desc.is_live(req.caller_gen, req.revocation_epoch) {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        entry
            .desc
            .checked_window(req.offset, req.sub_len, req.write)
    }

    /// Explicitly revoke one lease upon synchronous call completion in `O(1)`.
    #[inline]
    pub fn revoke_lease(
        &mut self,
        lease_id: u64,
        owner_pid: u16,
        owner_proc_gen: u32,
    ) -> Result<(), KernelErrorCode> {
        let slot_1 = (lease_id & 0xFFFF) as usize;
        if slot_1 == 0 || slot_1 > CAP {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let i = slot_1 - 1;
        if !self.active.is_occupied(i) || self.slots[i].lease_id != lease_id {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let entry = &self.slots[i];
        if entry.owner_pid != owner_pid || entry.desc.caller_generation != owner_proc_gen {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.active.clear(i);
        self.slots[i] = ActiveIpcLease::empty();
        Ok(())
    }

    /// Bulk-revoke every active lease belonging to `(owner_pid, owner_proc_gen)` on process exit/fault.
    pub fn revoke_by_caller(&mut self, owner_pid: u16, owner_proc_gen: u32) -> usize {
        let mut revoked = 0usize;
        for i in self.active.iter() {
            if self.slots[i].owner_pid == owner_pid
                && self.slots[i].desc.caller_generation == owner_proc_gen
            {
                self.active.clear(i);
                self.slots[i] = ActiveIpcLease::empty();
                revoked += 1;
            }
        }
        revoked
    }
}
