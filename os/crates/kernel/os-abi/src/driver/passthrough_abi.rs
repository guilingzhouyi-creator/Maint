//! Ring 0 <-> Ring 1 3-tier driver passthrough grant ABI (`DriverPassthroughGrant`, 64 B)
//! and zero-heap SoA `DmaWindowTable` (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::codec::{Crc32cHasher, crc32c_words14_seeded};
use crate::constants::{
    ABI_BIND_PLAN_MAGIC, ABI_MAX_PASID, ABI_PASSTHROUGH_GRANT_MAGIC, ABI_VERSION,
    KERN_MAX_DMA_XFER_BYTES, SVC_PASSTHROUGH_FLAG_ALL, SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED,
    SVC_PASSTHROUGH_MODE_PREAUTH_BATCH, SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
};
use crate::device_abi::DriverClassId;
pub use crate::driver::dma_window::DmaWindowTable;
use crate::error::KernelErrorCode;
use crate::thread_abi::TaskPlacementClass;

const PAGE_BYTES: u64 = 4096;
const PASSTHROUGH_GRANT_MAGIC_SEED: u32 =
    Crc32cHasher::const_seed(&ABI_PASSTHROUGH_GRANT_MAGIC.to_le_bytes());
const BIND_PLAN_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_BIND_PLAN_MAGIC.to_le_bytes());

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

    #[inline(always)]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words14_seeded(
            PASSTHROUGH_GRANT_MAGIC_SEED,
            [
                u32::from(self.abi_version) | (u32::from(self.flags) << 16),
                self.device_uid,
                self.domain_id,
                u32::from(self.class_id)
                    | (u32::from(self.mode) << 16)
                    | (u32::from(self.reserved0) << 24),
                self.grant_gen,
                self.revocation_epoch,
                self.pasid,
                self.doorbell_page_phys as u32,
                (self.doorbell_page_phys >> 32) as u32,
                self.fence_page_phys as u32,
                (self.fence_page_phys >> 32) as u32,
                self.dma_budget_bytes as u32,
                (self.dma_budget_bytes >> 32) as u32,
                u32::from(self.irq_notif_slot) | (u32::from(self.reserved1) << 16),
            ],
        )
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_PASSTHROUGH_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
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
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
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

    #[inline(always)]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        crc32c_words14_seeded(
            BIND_PLAN_MAGIC_SEED,
            [
                u32::from(self.abi_version) | (u32::from(self.flags) << 16),
                self.device_uid,
                self.rule_id,
                u32::from(self.class_id)
                    | (u32::from(self.placement_class) << 16)
                    | (u32::from(self.requested_pasid_flag) << 24),
                self.domain_id,
                self.service_id,
                u32::from(self.irq_line) | (u32::from(self.reserved0) << 16),
                self.requested_dma_bytes as u32,
                (self.requested_dma_bytes >> 32) as u32,
                self.bar0_phys as u32,
                (self.bar0_phys >> 32) as u32,
                self.bar0_len as u32,
                (self.bar0_len >> 32) as u32,
                self.requested_pasid,
            ],
        )
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_BIND_PLAN_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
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
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
