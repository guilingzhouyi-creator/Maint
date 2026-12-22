//! 96-byte CRC32C-sealed GPU / NPU accelerator PASID queue grant (`AccelQueueGrant`) and
//! 64-byte cache-line-aligned zero-syscall `TimelineFence` (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Enforces single-page (4 KiB) doorbell BAR isolation, 20-bit PCIe PASID bounds (`1..=0xFFFFF`),
//! non-overlapping fence & doorbell pages, bounded command ring & VRAM DMA budget, and instant
//! atomic fence poisoning when Ring 0 quarantines a misbehaving accelerator domain.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::codec::{crc32c_abi, crc32c_const, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_ACCEL_GRANT_MAGIC, ABI_MAX_PASID, ABI_VERSION, KERN_MAX_DMA_XFER_BYTES,
};
use crate::error::KernelErrorCode;

const PAGE_BYTES: u64 = 4096;
const MAX_CMD_RING_BYTES: u64 = 64 * 1024 * 1024;

/// 96 B CRC32C-sealed hardware grant authorizing a userspace domain to submit directly to one
/// hardware-isolated GPU/NPU PASID queue via its dedicated single 4 KiB doorbell page.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelQueueGrant {
    pub magic: u32,
    pub abi_version: u16,
    pub pcie_bdf: u16,
    pub owner_domain_id: u32,
    pub queue_generation: u32,
    pub pasid: u32,
    pub accel_domain_id: u32,
    pub doorbell_bar_phys: u64,
    pub fence_page_phys: u64,
    pub cmd_ring_iova: u64,
    pub cmd_ring_len: u64,
    pub vram_dma_budget_bytes: u64,
    pub doorbell_cap_slot: u32,
    pub doorbell_cap_gen: u32,
    pub iommu_cap_slot: u32,
    pub iommu_cap_gen: u32,
    pub fence_cap_slot: u32,
    pub fence_cap_gen: u32,
    pub reserved0: u32,
    pub grant_crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AccelQueueGrant>() == 96);
    assert!(core::mem::align_of::<AccelQueueGrant>() == 8);
    assert!(core::mem::offset_of!(AccelQueueGrant, grant_crc32c) == 92);
};

impl AccelQueueGrant {
    #[must_use]
    pub const fn to_le_bytes_unsealed(&self) -> [u8; 92] {
        let mut out = [0u8; 92];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.pcie_bdf.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.queue_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.pasid.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.accel_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.doorbell_bar_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.fence_page_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.cmd_ring_iova.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.cmd_ring_len.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.vram_dma_budget_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.doorbell_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.doorbell_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.iommu_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 76, &self.iommu_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.fence_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 84, &self.fence_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.reserved0.to_le_bytes());
        out
    }

    /// Seal `grant_crc32c` at compile time for static `.rodata` accelerator grant tables.
    #[must_use]
    pub const fn new_sealed(mut self) -> Self {
        self.magic = ABI_ACCEL_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.reserved0 = 0;
        let body = self.to_le_bytes_unsealed();
        self.grant_crc32c = crc32c_const(&body);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 96] {
        let body = self.to_le_bytes_unsealed();
        let mut out = [0u8; 96];
        let _ = write_bytes(&mut out, 0, &body);
        let crc = crc32c_abi(&body);
        let _ = write_bytes(&mut out, 92, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 96]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            pcie_bdf: read_u16_le(buf, 6),
            owner_domain_id: read_u32_le(buf, 8),
            queue_generation: read_u32_le(buf, 12),
            pasid: read_u32_le(buf, 16),
            accel_domain_id: read_u32_le(buf, 20),
            doorbell_bar_phys: read_u64_le(buf, 24),
            fence_page_phys: read_u64_le(buf, 32),
            cmd_ring_iova: read_u64_le(buf, 40),
            cmd_ring_len: read_u64_le(buf, 48),
            vram_dma_budget_bytes: read_u64_le(buf, 56),
            doorbell_cap_slot: read_u32_le(buf, 64),
            doorbell_cap_gen: read_u32_le(buf, 68),
            iommu_cap_slot: read_u32_le(buf, 72),
            iommu_cap_gen: read_u32_le(buf, 76),
            fence_cap_slot: read_u32_le(buf, 80),
            fence_cap_gen: read_u32_le(buf, 84),
            reserved0: read_u32_le(buf, 88),
            grant_crc32c: read_u32_le(buf, 92),
        }
    }

    /// Strict fail-closed validation of PASID bounds, single-page doorbell/fence alignment,
    /// DMA budget, capability references, and CRC32C integrity.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_ACCEL_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.pcie_bdf == 0
            || self.pcie_bdf == u16::MAX
            || self.owner_domain_id == 0
            || self.queue_generation == 0
            || self.pasid == 0
            || self.pasid > ABI_MAX_PASID
            || self.accel_domain_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.doorbell_bar_phys < PAGE_BYTES
            || !self.doorbell_bar_phys.is_multiple_of(PAGE_BYTES)
            || self.doorbell_bar_phys.checked_add(PAGE_BYTES).is_none()
            || self.fence_page_phys < PAGE_BYTES
            || !self.fence_page_phys.is_multiple_of(PAGE_BYTES)
            || self.fence_page_phys.checked_add(PAGE_BYTES).is_none()
            || self.doorbell_bar_phys == self.fence_page_phys
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.cmd_ring_iova < PAGE_BYTES
            || !self.cmd_ring_iova.is_multiple_of(PAGE_BYTES)
            || self.cmd_ring_len == 0
            || !self.cmd_ring_len.is_multiple_of(PAGE_BYTES)
            || self.cmd_ring_len > MAX_CMD_RING_BYTES
            || self.cmd_ring_iova.checked_add(self.cmd_ring_len).is_none()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.vram_dma_budget_bytes == 0
            || !self.vram_dma_budget_bytes.is_multiple_of(PAGE_BYTES)
            || self.vram_dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.doorbell_cap_slot == 0
            || self.doorbell_cap_gen == 0
            || self.iommu_cap_slot == 0
            || self.iommu_cap_gen == 0
            || self.fence_cap_slot == 0
            || self.fence_cap_gen == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let body = self.to_le_bytes_unsealed();
        if crc32c_abi(&body) != self.grant_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 64-byte cache-line-aligned zero-syscall GPU/accelerator completion timeline fence.
///
/// Userspace submits command batches directly via its hardware doorbell and polls `completed_seq`
/// without trapping into Ring 0; Ring 0 can atomically `poison()` the fence on quarantine so all
/// subsequent submissions and completion polls fail closed immediately (`ShmPoisoned`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct TimelineFence {
    pub completed_seq: AtomicU64,
    pub submitted_seq: AtomicU64,
    pub poisoned: AtomicU32,
    pub pasid: u32,
    pub owner_domain_id: u32,
    pub queue_generation: u32,
    _pad: [u8; 32],
}

const _: () = {
    assert!(core::mem::size_of::<TimelineFence>() == 64);
    assert!(core::mem::align_of::<TimelineFence>() == 64);
};

impl TimelineFence {
    #[must_use]
    pub const fn new(pasid: u32, owner_domain_id: u32, queue_generation: u32) -> Self {
        Self {
            completed_seq: AtomicU64::new(0),
            submitted_seq: AtomicU64::new(0),
            poisoned: AtomicU32::new(0),
            pasid,
            owner_domain_id,
            queue_generation,
            _pad: [0u8; 32],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire) != 0
    }

    /// Atomically poison this timeline fence upon Ring 0 accelerator quarantine.
    #[inline(always)]
    pub fn poison(&self) {
        self.poisoned.store(1, Ordering::Release);
    }

    /// Zero-syscall command batch submission ticket allocation (fails closed if poisoned).
    #[inline]
    pub fn submit_next(&self) -> Result<u64, KernelErrorCode> {
        if self.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        let prev = self.submitted_seq.fetch_add(1, Ordering::AcqRel);
        prev.checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)
    }

    /// Accelerator/GPU DMA writeback signaling monotonic completion up to `seq`.
    #[inline(always)]
    pub fn signal_complete(&self, seq: u64) {
        let _ = self.completed_seq.fetch_max(seq, Ordering::Release);
    }

    /// Zero-syscall completion check for sequence ticket `seq` (fails closed if poisoned).
    #[inline(always)]
    pub fn is_complete(&self, seq: u64) -> Result<bool, KernelErrorCode> {
        if self.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        Ok(self.completed_seq.load(Ordering::Acquire) >= seq)
    }
}
