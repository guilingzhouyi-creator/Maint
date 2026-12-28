//! Zero-heap isolated CPL3 block driver domain enforcing IOMMU `DmaWindowTable<16>` bounds
//! and optional Ring 0 `DriverPassthroughGrant` epoch checks (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::IommuDomainId;
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::{DmaWindowTable, DriverPassthroughGrant};

/// Bounded block I/O submission request validated against IOMMU DMA grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverBlockIoReq {
    pub lba: u64,
    pub block_count: u32,
    pub dma_iova: u64,
    pub len_bytes: u64,
    pub is_write: bool,
    pub fua_flush: bool,
}

impl DriverBlockIoReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            lba: 0,
            block_count: 0,
            dma_iova: 0,
            len_bytes: 0,
            is_write: false,
            fua_flush: false,
        }
    }
}

/// Zero-heap isolated CPL3 block driver domain backed by SoA `DmaWindowTable<MAX_WINS>`.
#[derive(Debug, Clone)]
pub struct IsolatedBlockDomain<const MAX_WINS: usize = 16> {
    class_id: DriverClassId,
    device_uid: u32,
    iommu_domain: IommuDomainId,
    block_size: u32,
    total_blocks: u64,
    dma_windows: DmaWindowTable<MAX_WINS>,
    passthrough_grant: Option<DriverPassthroughGrant>,
    submitted_ops: u64,
    flushed_ops: u64,
}

impl<const MAX_WINS: usize> IsolatedBlockDomain<MAX_WINS> {
    pub fn new(
        class_id: DriverClassId,
        device_uid: u32,
        iommu_domain: IommuDomainId,
        block_size: u32,
        total_blocks: u64,
    ) -> Result<Self, KernelErrorCode> {
        if !class_id.is_valid()
            || device_uid == 0
            || block_size < 512
            || !block_size.is_power_of_two()
            || total_blocks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            class_id,
            device_uid,
            iommu_domain,
            block_size,
            total_blocks,
            dma_windows: DmaWindowTable::new(),
            passthrough_grant: None,
            submitted_ops: 0,
            flushed_ops: 0,
        })
    }

    #[inline(always)]
    #[must_use]
    pub const fn class_id(&self) -> DriverClassId {
        self.class_id
    }

    #[inline(always)]
    #[must_use]
    pub const fn device_uid(&self) -> u32 {
        self.device_uid
    }

    /// Update hardware block geometry once controller probe (e.g. NVMe Identify Namespace) completes.
    pub fn update_geometry(
        &mut self,
        block_size: u32,
        total_blocks: u64,
    ) -> Result<(), KernelErrorCode> {
        if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.block_size = block_size;
        self.total_blocks = total_blocks;
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn iommu_domain(&self) -> IommuDomainId {
        self.iommu_domain
    }

    #[inline(always)]
    #[must_use]
    pub const fn dma_window_count(&self) -> usize {
        self.dma_windows.live_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn stats(&self) -> (u64, u64) {
        (self.submitted_ops, self.flushed_ops)
    }

    #[inline(always)]
    #[must_use]
    pub const fn passthrough_grant(&self) -> Option<&DriverPassthroughGrant> {
        self.passthrough_grant.as_ref()
    }

    /// Attach a Ring 0 sealed `DriverPassthroughGrant` matching this block device & class.
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrant,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        if grant.device_uid != self.device_uid || grant.class_id != self.class_id.0 {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    /// Revoke any attached passthrough grant (fail-closed on fault/quarantine).
    pub fn revoke_passthrough(&mut self) {
        self.passthrough_grant = None;
    }

    pub fn grant_dma_window(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<(), KernelErrorCode> {
        let _ = self.dma_windows.grant(iova, len_bytes, writable)?;
        Ok(())
    }

    pub fn revoke_dma_window(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        self.dma_windows.revoke(iova)
    }

    pub fn revoke_all_dma_windows(&mut self) {
        self.dma_windows.revoke_all();
    }

    /// Submit one block I/O strictly inside an authorized IOMMU DMA window; unmapped targets fail closed.
    #[inline]
    pub fn submit_block_io(&mut self, req: &DriverBlockIoReq) -> Result<u64, KernelErrorCode> {
        if req.block_count == 0 || req.len_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let needed = u64::from(req.block_count)
            .checked_mul(u64::from(self.block_size))
            .ok_or(KernelErrorCode::InvalidField)?;
        if req.len_bytes < needed {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let end_lba = req
            .lba
            .checked_add(u64::from(req.block_count))
            .ok_or(KernelErrorCode::InvalidField)?;
        if end_lba > self.total_blocks {
            return Err(KernelErrorCode::InvalidField);
        }
        // Device writes into host RAM on a host READ (`!req.is_write`), requiring a writable DMA window.
        if !self
            .dma_windows
            .is_authorized(req.dma_iova, req.len_bytes, !req.is_write)
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.submitted_ops = self.submitted_ops.saturating_add(1);
        if req.fua_flush {
            self.flushed_ops = self.flushed_ops.saturating_add(1);
        }
        Ok(self.submitted_ops)
    }
}
