//! Ring 0 <-> Ring 1 3-tier driver passthrough grant ABI (`DriverPassthroughGrant`, 64 B)
//! and zero-heap SoA `DmaWindowTable` (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::bitset_pool::valid_mask_u64;
use crate::codec::{crc32c_abi, ranges_overlap_u64, write_bytes};
use crate::constants::{
    ABI_BIND_PLAN_MAGIC, ABI_MAX_PASID, ABI_PASSTHROUGH_GRANT_MAGIC, ABI_VERSION,
    KERN_MAX_DMA_XFER_BYTES, SVC_PASSTHROUGH_FLAG_ALL, SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED,
    SVC_PASSTHROUGH_MODE_PREAUTH_BATCH, SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
};
use crate::device_abi::DriverClassId;
use crate::error::KernelErrorCode;
use crate::thread_abi::TaskPlacementClass;

const PAGE_BYTES: u64 = 4096;

/// 3-tier Ring 0 <-> Ring 1 driver data-plane passthrough modes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PassthroughMode {
    /// Mode P0: zero-syscall CPL3 single-page doorbell + pre-pinned IOMMU IOVA + TimelineFence.
    ZeroSyscallDoorbell = SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
    /// Mode P1: PreAuthLane + FixedBuf zero-copy 64-op batch channel across Ring 1 domains.
    PreAuthBatch = SVC_PASSTHROUGH_MODE_PREAUTH_BATCH,
    /// Mode P2: Ring 0 mediated `DriverDmaControl` + `IrqAckWait` fallback (legacy/sensitive HW).
    #[default]
    KernelMediated = SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED,
}

impl PassthroughMode {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL => Some(Self::ZeroSyscallDoorbell),
            SVC_PASSTHROUGH_MODE_PREAUTH_BATCH => Some(Self::PreAuthBatch),
            SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED => Some(Self::KernelMediated),
            _ => None,
        }
    }
}

/// 64-byte cache-line-aligned sealed passthrough grant minted by Ring 0 for an admitted driver.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverPassthroughGrant {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub device_uid: u32,
    pub domain_id: u32,
    pub class_id: u16,
    pub mode: u8,
    pub reserved0: u8,
    pub grant_gen: u32,
    pub revocation_epoch: u32,
    pub pasid: u32,
    pub doorbell_page_phys: u64,
    pub fence_page_phys: u64,
    pub dma_budget_bytes: u64,
    pub irq_notif_slot: u16,
    pub reserved1: u16,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DriverPassthroughGrant>() == 64);
    assert!(core::mem::align_of::<DriverPassthroughGrant>() == 64);
    assert!(core::mem::offset_of!(DriverPassthroughGrant, crc32c) == 60);
};

impl DriverPassthroughGrant {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            device_uid: 0,
            domain_id: 0,
            class_id: 0,
            mode: 0,
            reserved0: 0,
            grant_gen: 0,
            revocation_epoch: 0,
            pasid: 0,
            doorbell_page_phys: 0,
            fence_page_phys: 0,
            dma_budget_bytes: 0,
            irq_notif_slot: 0,
            reserved1: 0,
            crc32c: 0,
        }
    }

    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.class_id.to_le_bytes());
        let _ = write_bytes(&mut out, 18, &[self.mode, self.reserved0]);
        let _ = write_bytes(&mut out, 20, &self.grant_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.pasid.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.doorbell_page_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.fence_page_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.dma_budget_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.irq_notif_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 58, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_PASSTHROUGH_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_PASSTHROUGH_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !SVC_PASSTHROUGH_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let Some(mode) = PassthroughMode::from_u8(self.mode) else {
            return Err(KernelErrorCode::InvalidField);
        };
        if self.device_uid == 0
            || self.domain_id == 0
            || !DriverClassId(self.class_id).is_valid()
            || self.grant_gen == 0
            || self.revocation_epoch == 0
            || self.pasid > ABI_MAX_PASID
            || self.dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if mode == PassthroughMode::ZeroSyscallDoorbell {
            if self.doorbell_page_phys < PAGE_BYTES
                || !self.doorbell_page_phys.is_multiple_of(PAGE_BYTES)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.fence_page_phys != 0
                && (self.fence_page_phys < PAGE_BYTES
                    || !self.fence_page_phys.is_multiple_of(PAGE_BYTES)
                    || self.fence_page_phys == self.doorbell_page_phys)
            {
                return Err(KernelErrorCode::InvalidField);
            }
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Zero-heap SoA IOMMU DMA window authorization table (`1 <= N <= 32`, O(live) bitset scan).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct DmaWindowTable<const N: usize = 16> {
    live_mask: u32,
    writable_mask: u32,
    iovas: [u64; N],
    ends: [u64; N],
}

impl<const N: usize> Default for DmaWindowTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DmaWindowTable<N> {
    const VALID_MASK: u32 = {
        assert!(N > 0 && N <= 32);
        valid_mask_u64(N) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            writable_mask: 0,
            iovas: [0u64; N],
            ends: [0u64; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    pub fn grant(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<usize, KernelErrorCode> {
        if iova == 0
            || len_bytes == 0
            || !iova.is_multiple_of(PAGE_BYTES)
            || !len_bytes.is_multiple_of(PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = iova
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::InvalidField)?;
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let w_len = self.ends[idx].saturating_sub(self.iovas[idx]);
            if ranges_overlap_u64(iova, len_bytes, self.iovas[idx], w_len) {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let bit = 1u32 << slot;
        self.live_mask |= bit;
        if writable {
            self.writable_mask |= bit;
        } else {
            self.writable_mask &= !bit;
        }
        self.iovas[slot] = iova;
        self.ends[slot] = end;
        Ok(slot)
    }

    pub fn revoke(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.iovas[idx] == iova {
                let bit = 1u32 << idx;
                self.live_mask &= !bit;
                self.writable_mask &= !bit;
                self.iovas[idx] = 0;
                self.ends[idx] = 0;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    #[inline(always)]
    pub fn revoke_all(&mut self) {
        self.live_mask = 0;
        self.writable_mask = 0;
    }

    /// Hot-path zero-alloc DMA authorization check (`need_device_write`: device writes RAM on read).
    #[inline]
    #[must_use]
    pub fn is_authorized(&self, dma_iova: u64, len_bytes: u64, require_writable: bool) -> bool {
        if len_bytes == 0 {
            return false;
        }
        let Some(dma_end) = dma_iova.checked_add(len_bytes) else {
            return false;
        };
        let mut scan = self.live_mask & Self::VALID_MASK;
        if require_writable {
            scan &= self.writable_mask;
        }
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if dma_iova >= self.iovas[idx] && dma_end <= self.ends[idx] {
                return true;
            }
        }
        false
    }
}

/// 64-byte cache-line-aligned typed binding plan emitted by a `DriverClassManagerPort`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverBindPlan {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub device_uid: u32,
    pub rule_id: u32,
    pub class_id: u16,
    pub placement_class: u8,
    pub requested_pasid_flag: u8,
    pub domain_id: u32,
    pub service_id: u32,
    pub irq_line: u16,
    pub reserved0: u16,
    pub requested_dma_bytes: u64,
    pub bar0_phys: u64,
    pub bar0_len: u64,
    pub requested_pasid: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<DriverBindPlan>() == 64);
    assert!(core::mem::align_of::<DriverBindPlan>() == 64);
    assert!(core::mem::offset_of!(DriverBindPlan, crc32c) == 60);
};

impl DriverBindPlan {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            flags: 0,
            device_uid: 0,
            rule_id: 0,
            class_id: 0,
            placement_class: 0,
            requested_pasid_flag: 0,
            domain_id: 0,
            service_id: 0,
            irq_line: 0,
            reserved0: 0,
            requested_dma_bytes: 0,
            bar0_phys: 0,
            bar0_len: 0,
            requested_pasid: 0,
            crc32c: 0,
        }
    }

    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.rule_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.class_id.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            18,
            &[self.placement_class, self.requested_pasid_flag],
        );
        let _ = write_bytes(&mut out, 20, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.service_id.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.irq_line.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.requested_dma_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.bar0_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.bar0_len.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.requested_pasid.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_BIND_PLAN_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BIND_PLAN_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.device_uid == 0
            || self.rule_id == 0
            || !DriverClassId(self.class_id).is_valid()
            || self.domain_id == 0
            || self.service_id == 0
            || TaskPlacementClass::from_u8(self.placement_class).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.requested_pasid_flag != 0
            && (self.requested_pasid == 0 || self.requested_pasid > ABI_MAX_PASID)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
