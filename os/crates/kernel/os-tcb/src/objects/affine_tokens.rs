//! Theseus-inspired affine/linear hardware tokens (`IrqToken`, `DmaGrantToken`, `ReplyToken`).
//!
//! Non-`Copy`, non-`Clone`, `#[must_use]` handles whose `Drop` implementation tracks leaks via
//! lock-free atomic counters (zero panic in `#![no_std]` Ring 0).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

static UNACKED_IRQ_DROPS: AtomicU64 = AtomicU64::new(0);
static UNRELEASED_DMA_DROPS: AtomicU64 = AtomicU64::new(0);
static UNCONSUMED_REPLY_DROPS: AtomicU64 = AtomicU64::new(0);
static UNRELEASED_DOORBELL_DROPS: AtomicU64 = AtomicU64::new(0);
static UNRELEASED_SURFACE_LEASE_DROPS: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub fn unacked_irq_drops() -> u64 {
    UNACKED_IRQ_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unreleased_dma_drops() -> u64 {
    UNRELEASED_DMA_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unconsumed_reply_drops() -> u64 {
    UNCONSUMED_REPLY_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unreleased_doorbell_drops() -> u64 {
    UNRELEASED_DOORBELL_DROPS.load(Ordering::Relaxed)
}

#[must_use]
pub fn unreleased_surface_lease_drops() -> u64 {
    UNRELEASED_SURFACE_LEASE_DROPS.load(Ordering::Relaxed)
}

/// Linear handle representing a delivered hardware IRQ that MUST be explicitly acknowledged.
#[derive(Debug)]
#[must_use = "IrqToken must be consumed via ack() so the IRQ line is not left masked/leaked"]
pub struct IrqToken {
    irq: u16,
    owner_domain_id: u32,
    consumed: bool,
}

impl IrqToken {
    pub fn issue(irq: u16, owner_domain_id: u32) -> Result<Self, KernelErrorCode> {
        if irq == 0 || owner_domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            irq,
            owner_domain_id,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn irq(&self) -> u16 {
        self.irq
    }

    #[must_use]
    pub const fn owner_domain_id(&self) -> u32 {
        self.owner_domain_id
    }

    /// Consume this token after acknowledging hardware EOI.
    pub fn ack(mut self) -> u16 {
        self.consumed = true;
        self.irq
    }
}

impl Drop for IrqToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNACKED_IRQ_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Linear handle representing an active IOMMU DMA mapping that MUST be unmapped and invalidated.
#[derive(Debug)]
#[must_use = "DmaGrantToken must be consumed via release_unmap() before dropping"]
pub struct DmaGrantToken {
    iommu_domain_id: u64,
    iova: u64,
    len_bytes: u64,
    consumed: bool,
}

impl DmaGrantToken {
    pub fn issue(iommu_domain_id: u64, iova: u64, len_bytes: u64) -> Result<Self, KernelErrorCode> {
        if iommu_domain_id == 0
            || iova == 0
            || len_bytes == 0
            || !os_abi::constants::is_page_aligned(len_bytes)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            iommu_domain_id,
            iova,
            len_bytes,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn iommu_domain_id(&self) -> u64 {
        self.iommu_domain_id
    }

    #[must_use]
    pub const fn iova(&self) -> u64 {
        self.iova
    }

    #[must_use]
    pub const fn len_bytes(&self) -> u64 {
        self.len_bytes
    }

    /// Consume this token after unmapping and invalidating the IOTLB.
    pub fn release_unmap(mut self) -> (u64, u64, u64) {
        self.consumed = true;
        (self.iommu_domain_id, self.iova, self.len_bytes)
    }
}

impl Drop for DmaGrantToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNRELEASED_DMA_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// One-shot linear reply handle bound to a blocked synchronous IPC caller.
#[derive(Debug)]
#[must_use = "ReplyToken must be consumed via send_reply()"]
pub struct ReplyToken {
    reply_slot: u32,
    generation: u32,
    consumed: bool,
}

impl ReplyToken {
    pub fn issue(reply_slot: u32, generation: u32) -> Result<Self, KernelErrorCode> {
        if reply_slot == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            reply_slot,
            generation,
            consumed: false,
        })
    }

    /// Consume this one-shot reply capability to unblock the waiting caller.
    pub fn send_reply(mut self) -> (u32, u32) {
        self.consumed = true;
        (self.reply_slot, self.generation)
    }
}

impl Drop for ReplyToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNCONSUMED_REPLY_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Linear handle representing a mapped passthrough MMIO doorbell / PASID submission aperture
/// that MUST be quiesced and revoked before dropping.
#[derive(Debug)]
#[must_use = "PassthroughDoorbellToken must be consumed via quiesce_and_release()"]
pub struct PassthroughDoorbellToken {
    device_bdf: u16,
    pasid: u32,
    doorbell_va: u64,
    consumed: bool,
}

impl PassthroughDoorbellToken {
    pub fn issue(device_bdf: u16, pasid: u32, doorbell_va: u64) -> Result<Self, KernelErrorCode> {
        if pasid == 0 || doorbell_va == 0 || !os_abi::constants::is_page_aligned(doorbell_va) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            device_bdf,
            pasid,
            doorbell_va,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn device_bdf(&self) -> u16 {
        self.device_bdf
    }

    #[must_use]
    pub const fn pasid(&self) -> u32 {
        self.pasid
    }

    #[must_use]
    pub const fn doorbell_va(&self) -> u64 {
        self.doorbell_va
    }

    /// Consume this token after quiescing hardware submissions and revoking the doorbell mapping.
    pub fn quiesce_and_release(mut self) -> (u16, u32, u64) {
        self.consumed = true;
        (self.device_bdf, self.pasid, self.doorbell_va)
    }
}

impl Drop for PassthroughDoorbellToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNRELEASED_DOORBELL_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Linear handle representing a compositor display surface grant lease that MUST be explicitly
/// revoked and reclaimed before the owning Ring 2 session exits.
#[derive(Debug)]
#[must_use = "SurfaceLeaseToken must be consumed via revoke_and_reclaim()"]
pub struct SurfaceLeaseToken {
    surface_id: u32,
    owner_domain_id: u32,
    generation: u32,
    consumed: bool,
}

impl SurfaceLeaseToken {
    pub fn issue(
        surface_id: u32,
        owner_domain_id: u32,
        generation: u32,
    ) -> Result<Self, KernelErrorCode> {
        if surface_id == 0 || owner_domain_id == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            surface_id,
            owner_domain_id,
            generation,
            consumed: false,
        })
    }

    #[must_use]
    pub const fn surface_id(&self) -> u32 {
        self.surface_id
    }

    #[must_use]
    pub const fn owner_domain_id(&self) -> u32 {
        self.owner_domain_id
    }

    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Consume this token after unmapping the surface and incrementing its generation epoch.
    pub fn revoke_and_reclaim(mut self) -> (u32, u32, u32) {
        self.consumed = true;
        (self.surface_id, self.owner_domain_id, self.generation)
    }
}

impl Drop for SurfaceLeaseToken {
    fn drop(&mut self) {
        if !self.consumed {
            UNRELEASED_SURFACE_LEASE_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}
