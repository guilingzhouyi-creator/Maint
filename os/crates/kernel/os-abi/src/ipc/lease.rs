//! Call-scoped memory lease descriptor (`CallScopedLease`) inspired by Hubris IPC leases.
//!
//! Leases bind a caller's bounded virtual buffer strictly to `(caller_domain_id, caller_generation,
//! revocation_epoch)` so a server can borrow caller memory during a single synchronous IPC call
//! without holding persistent pointers or leaking memory across caller crashes/restarts.

use crate::error::KernelErrorCode;

pub const LEASE_FLAG_READ: u16 = 1 << 0;
pub const LEASE_FLAG_WRITE: u16 = 1 << 1;
pub const LEASE_FLAG_ALL: u16 = LEASE_FLAG_READ | LEASE_FLAG_WRITE;

/// Maximum single synchronous lease length (16 MiB) preventing overflow or unbounded mapping.
pub const LEASE_MAX_BYTES: u32 = 16 * 1024 * 1024;

/// Fixed 40-byte call-scoped memory lease descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallScopedLease {
    pub caller_domain_id: u32,
    pub caller_generation: u32,
    pub revocation_epoch: u64,
    pub base_vaddr: u64,
    pub len: u32,
    pub flags: u16,
    pub reserved: u16,
    pub cap_slot: u32,
    pub cap_generation: u32,
}

const _: () = {
    assert!(core::mem::size_of::<CallScopedLease>() == 40);
    assert!(core::mem::align_of::<CallScopedLease>() == 8);
};

impl CallScopedLease {
    #[inline]
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.caller_domain_id == 0
            || self.caller_generation == 0
            || self.base_vaddr == 0
            || self.len == 0
            || self.len > LEASE_MAX_BYTES
            || self.cap_slot == 0
            || self.cap_generation == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.flags == 0 || (self.flags & !LEASE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.base_vaddr.checked_add(self.len as u64).is_none() {
            return Err(KernelErrorCode::InvalidLength);
        }
        Ok(())
    }

    #[inline]
    #[must_use]
    pub const fn is_readable(&self) -> bool {
        (self.flags & LEASE_FLAG_READ) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        (self.flags & LEASE_FLAG_WRITE) != 0
    }

    /// True iff caller generation matches and revocation epoch has not advanced.
    #[inline]
    #[must_use]
    pub const fn is_live(&self, current_caller_gen: u32, current_revocation_epoch: u64) -> bool {
        self.caller_generation == current_caller_gen
            && self.revocation_epoch == current_revocation_epoch
    }

    /// Bounds-checked sub-window translation `(offset, sub_len) -> vaddr` inside the lease.
    #[inline]
    pub const fn checked_window(
        &self,
        offset: u32,
        sub_len: u32,
        write: bool,
    ) -> Result<u64, KernelErrorCode> {
        if write && !self.is_writable() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !write && !self.is_readable() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(end) = offset.checked_add(sub_len) else {
            return Err(KernelErrorCode::InvalidLength);
        };
        if end > self.len {
            return Err(KernelErrorCode::InvalidLength);
        }
        match self.base_vaddr.checked_add(offset as u64) {
            Some(addr) => Ok(addr),
            None => Err(KernelErrorCode::InvalidLength),
        }
    }
}
