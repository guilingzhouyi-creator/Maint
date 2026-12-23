//! Bounded zero-heap IOMMU IOVA grant guard wrapping canonical `os_abi::DmaWindowTable`.

use os_abi::constants::KERN_MAX_DMA_XFER_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::DmaWindowTable;

use crate::traits::{DmaCoherencyPolicy, DmaTransferPort};

/// Zero-heap IOMMU DMA window guard enforcing non-overlap, budget ceiling, epoch revocation,
/// and coherency tracking over the single authoritative SoA [`DmaWindowTable`].
#[derive(Debug, Clone, Copy)]
pub struct DmaWindowGuard<const MAX_WINS: usize = 16> {
    coherency: DmaCoherencyPolicy,
    budget_bytes: u64,
    sync_device_ops: u64,
    sync_cpu_ops: u64,
    table: DmaWindowTable<MAX_WINS>,
}

impl<const MAX_WINS: usize> DmaWindowGuard<MAX_WINS> {
    /// Construct an empty DMA window guard with an explicit byte budget ceiling.
    #[must_use]
    pub const fn new(coherency: DmaCoherencyPolicy, budget_bytes: u64) -> Self {
        Self {
            coherency,
            budget_bytes,
            sync_device_ops: 0,
            sync_cpu_ops: 0,
            table: DmaWindowTable::new(),
        }
    }

    /// Update the total DMA byte budget ceiling (e.g. from `DriverGrantBundle::dma_budget_bytes`).
    #[inline]
    pub fn set_budget_bytes(&mut self, budget_bytes: u64) {
        self.budget_bytes = budget_bytes;
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> u16 {
        self.table.live_count() as u16
    }

    #[inline(always)]
    #[must_use]
    pub const fn granted_bytes(&self) -> u64 {
        self.table.granted_bytes()
    }

    #[inline(always)]
    #[must_use]
    pub const fn sync_device_ops(&self) -> u64 {
        self.sync_device_ops
    }

    #[inline(always)]
    #[must_use]
    pub const fn sync_cpu_ops(&self) -> u64 {
        self.sync_cpu_ops
    }

    /// Register a page-aligned IOVA window after rejecting overlap, invalid length, or budget overflow.
    pub fn register_window(
        &mut self,
        iova_base: u64,
        len_bytes: u32,
        writable: bool,
        revocation_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        let len_u64 = u64::from(len_bytes);
        if len_bytes == 0 || len_u64 > KERN_MAX_DMA_XFER_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        let next_total = self.table.granted_bytes().saturating_add(len_u64);
        if self.budget_bytes > 0 && next_total > self.budget_bytes {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.table
            .grant_with_epoch(iova_base, len_u64, writable, revocation_epoch)
    }

    /// Revoke all windows belonging to `revocation_epoch`; returns count revoked.
    pub fn revoke_epoch(&mut self, revocation_epoch: u32) -> usize {
        self.table.revoke_epoch(revocation_epoch)
    }

    /// Atomically revoke every active DMA window on fault quarantine or device hot-unplug.
    pub fn revoke_all(&mut self) -> usize {
        let count = self.table.live_count();
        self.table.revoke_all();
        count
    }
}

impl<const MAX_WINS: usize> DmaTransferPort for DmaWindowGuard<MAX_WINS> {
    #[inline(always)]
    fn coherency_policy(&self) -> DmaCoherencyPolicy {
        self.coherency
    }

    fn validate_iova_range(
        &self,
        iova: u64,
        len_bytes: u32,
        writable: bool,
    ) -> Result<(), KernelErrorCode> {
        if iova == 0 || len_bytes == 0 || u64::from(len_bytes) > KERN_MAX_DMA_XFER_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        if self
            .table
            .is_authorized(iova, u64::from(len_bytes), writable)
        {
            Ok(())
        } else {
            Err(KernelErrorCode::PermissionDenied)
        }
    }

    fn sync_for_device(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode> {
        self.validate_iova_range(iova, len_bytes, false)?;
        if self.coherency == DmaCoherencyPolicy::StreamingExplicitSync {
            self.sync_device_ops = self.sync_device_ops.saturating_add(1);
        }
        Ok(())
    }

    fn sync_for_cpu(&mut self, iova: u64, len_bytes: u32) -> Result<(), KernelErrorCode> {
        self.validate_iova_range(iova, len_bytes, true)?;
        if self.coherency == DmaCoherencyPolicy::StreamingExplicitSync {
            self.sync_cpu_ops = self.sync_cpu_ops.saturating_add(1);
        }
        Ok(())
    }
}
