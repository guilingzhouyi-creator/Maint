//! Intel VT-d 4.0 Scalable-Mode 20-bit PASID Table & PASID-Selective IOTLB Invalidation
//! (`iommu` bucket: **0** `unsafe` blocks, pure `#![no_std]`, zero heap).
//!
//! Binds each GPU/NPU hardware queue's 20-bit PASID (`1..=0xF_FFFF`) strictly to a dedicated
//! second-stage-only (`PGTT = 0b010`) IOMMU page table root with Supervisor Request Enable
//! (`SRE`) forced to `0` (default-deny DMA isolation per accelerator tenant).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::ABI_MAX_PASID;
use os_abi::error::KernelErrorCode;

use crate::paging::PAGE_BYTES;

/// VT-d Scalable-Mode PASID entry Present bit (QWORD0 bit 0).
pub const PASID_ENTRY_PRESENT: u64 = 1 << 0;
/// VT-d 48-bit 4-level second-stage address width (`AW = 0b010` at QWORD0 bits `4:2`).
pub const PASID_ENTRY_AW_48BIT: u64 = 0b010 << 2;
/// VT-d Scalable-Mode `PGTT = 0b010` (Second-Stage Translation Only, QWORD0 bits `8:6`).
pub const PASID_ENTRY_PGTT_SL_ONLY: u64 = 0b010 << 6;
/// VT-d Scalable-Mode second-stage execute disabled and `SRE = 0` (user DMA only).
const PASID_SLPTPTR_MASK: u64 = os_abi::constants::ABI_PAGE_FRAME_MASK_52;

/// 64-byte hardware-layout Intel VT-d Scalable-Mode PASID Table Entry.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScalablePasidEntry {
    pub qwords: [u64; 8],
}

const _: () = {
    assert!(core::mem::size_of::<ScalablePasidEntry>() == 64);
    assert!(core::mem::align_of::<ScalablePasidEntry>() == 64);
};

impl ScalablePasidEntry {
    /// Synthesize a present, 48-bit, Second-Stage-Only PASID entry (default-deny, `SRE = 0`).
    pub const fn new_second_stage(
        domain_id: u16,
        slptptr_phys: u64,
    ) -> Result<Self, KernelErrorCode> {
        if domain_id == 0
            || slptptr_phys == 0
            || (slptptr_phys & (PAGE_BYTES - 1)) != 0
            || (slptptr_phys & !PASID_SLPTPTR_MASK) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let qw0 = (slptptr_phys & PASID_SLPTPTR_MASK)
            | PASID_ENTRY_PGTT_SL_ONLY
            | PASID_ENTRY_AW_48BIT
            | PASID_ENTRY_PRESENT;
        let qw1 = domain_id as u64;
        Ok(Self {
            qwords: [qw0, qw1, 0, 0, 0, 0, 0, 0],
        })
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_present(&self) -> bool {
        (self.qwords[0] & PASID_ENTRY_PRESENT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn domain_id(&self) -> u16 {
        (self.qwords[1] & 0xFFFF) as u16
    }

    #[inline(always)]
    #[must_use]
    pub const fn slptptr_phys(&self) -> u64 {
        self.qwords[0] & PASID_SLPTPTR_MASK
    }
}

/// Encode a 128-bit Intel VT-d 4.0 PASID-based-IOTLB Invalidation Descriptor (`Type = 0x16`,
/// `G = 0b00` PASID-selective within `domain_id`).
pub const fn encode_pasid_iotlb_inv_desc(
    domain_id: u16,
    pasid: u32,
) -> Result<[u64; 2], KernelErrorCode> {
    if domain_id == 0 || pasid == 0 || pasid > ABI_MAX_PASID {
        return Err(KernelErrorCode::InvalidField);
    }
    // VT-d 4.0 Sec 6.5.2.4: Type[3:0]=0b0110, Type[11:9]=0b010 (0x16), G[5:4]=0b00 (PASID-selective),
    // DID[31:16]=domain_id, PASID[51:32]=20-bit pasid.
    let lo = 0b0110u64 | (0b010u64 << 9) | ((domain_id as u64) << 16) | ((pasid as u64) << 32);
    Ok([lo, 0])
}

/// Flat SoA VT-d Scalable-Mode PASID table (`1 <= MAX_PASIDS <= 64`, zero heap, 0 `unsafe`).
#[derive(Debug, Clone)]
pub struct PasidTable<const MAX_PASIDS: usize = 64> {
    live_mask: u64,
    pasids: [u32; MAX_PASIDS],
    entries: [ScalablePasidEntry; MAX_PASIDS],
    invalidation_epoch: u64,
}

impl<const MAX_PASIDS: usize> Default for PasidTable<MAX_PASIDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PASIDS: usize> PasidTable<MAX_PASIDS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(MAX_PASIDS > 0 && MAX_PASIDS <= 64);
        Self {
            live_mask: 0,
            pasids: [0u32; MAX_PASIDS],
            entries: [ScalablePasidEntry { qwords: [0; 8] }; MAX_PASIDS],
            invalidation_epoch: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn invalidation_epoch(&self) -> u64 {
        self.invalidation_epoch
    }

    fn find_slot(&self, pasid: u32) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.pasids[idx] == pasid {
                return Some(idx);
            }
        }
        None
    }

    /// Bind a unique 20-bit PASID to a validated second-stage page table root and IOMMU domain.
    pub fn bind_pasid(
        &mut self,
        pasid: u32,
        domain_id: u16,
        slptptr_phys: u64,
    ) -> Result<usize, KernelErrorCode> {
        if pasid == 0 || pasid > ABI_MAX_PASID {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_slot(pasid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let entry = ScalablePasidEntry::new_second_stage(domain_id, slptptr_phys)?;
        let full = valid_mask_u64(MAX_PASIDS);
        let free = (!self.live_mask) & full;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.live_mask |= 1u64 << slot;
        self.pasids[slot] = pasid;
        self.entries[slot] = entry;
        Ok(slot)
    }

    /// Unbind `pasid`, zero its hardware entry, advance `invalidation_epoch`, and synthesize
    /// the exact 128-bit VT-d PASID-based IOTLB invalidation descriptor to queue into QI.
    pub fn unbind_pasid(&mut self, pasid: u32) -> Result<[u64; 2], KernelErrorCode> {
        let Some(slot) = self.find_slot(pasid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let domain_id = self.entries[slot].domain_id();
        let desc = encode_pasid_iotlb_inv_desc(domain_id, pasid)?;
        self.live_mask &= !(1u64 << slot);
        self.pasids[slot] = 0;
        self.entries[slot] = ScalablePasidEntry::default();
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        Ok(desc)
    }

    #[must_use]
    pub fn lookup_pasid(&self, pasid: u32) -> Option<&ScalablePasidEntry> {
        let slot = self.find_slot(pasid)?;
        Some(&self.entries[slot])
    }
}
