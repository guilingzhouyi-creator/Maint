//! Typed untyped memory (retype source) with monotonic allocation and conservation checks.

use os_abi::error::KernelErrorCode;
use os_abi::page_grant::UntypedDesc;

/// One untyped memory region that can be retyped into kernel objects in fixed-size chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UntypedRegion {
    pub region_id: u64,
    pub owner_domain_id: u32,
    pub base_offset: u64,
    pub size_bytes: u64,
    pub free_offset: u64,
    pub revocation_epoch: u64,
    pub cap_id: u32,
    pub cap_generation: u32,
}

impl UntypedRegion {
    /// Build a region from a canonical ABI descriptor, validating all invariants.
    pub fn from_desc(desc: &UntypedDesc, cap_generation: u32) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        Ok(Self {
            region_id: desc.region_id,
            owner_domain_id: desc.owner_domain_id,
            base_offset: desc.free_offset,
            size_bytes: desc.size_bytes,
            free_offset: desc.free_offset,
            revocation_epoch: desc.revocation_epoch,
            cap_id: desc.cap_id,
            cap_generation,
        })
    }

    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.size_bytes.saturating_sub(self.free_offset)
    }

    /// Retype `bytes` (must be a non-zero power-of-two-aligned page size) from the region.
    /// Uses checked arithmetic and exhausts fail-closed (`QuotaExceeded`).
    pub fn retype(&mut self, bytes: u64, align: u64) -> Result<(u64, u64), KernelErrorCode> {
        if bytes == 0 || align == 0 || !align.is_power_of_two() || !bytes.is_multiple_of(align) {
            return Err(KernelErrorCode::InvalidField);
        }
        let aligned = self
            .free_offset
            .checked_add(align - 1)
            .ok_or(KernelErrorCode::QuotaExceeded)?
            & !(align - 1);
        let end = aligned
            .checked_add(bytes)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        let limit = self
            .base_offset
            .checked_add(self.size_bytes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        if end > limit {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.free_offset = end;
        Ok((aligned, bytes))
    }

    /// Conservation invariant: consumed bytes never exceed region size and offsets stay ordered.
    #[must_use]
    pub const fn is_conserved(&self) -> bool {
        self.free_offset >= self.base_offset
            && self.free_offset - self.base_offset <= self.size_bytes
    }
}
