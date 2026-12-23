//! Bounded zero-heap IOMMU IOVA grant table and DMA coherency guard (`DmaWindowTable`).

use os_abi::constants::{ABI_PAGE_BYTES_U64, KERN_MAX_DMA_XFER_BYTES};
use os_abi::error::KernelErrorCode;

use crate::traits::{DmaCoherencyPolicy, DmaTransferPort};

/// Single active IOMMU IOVA window granted to an isolated Tier 1 driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmaWindowGrant {
    pub iova_base: u64,
    pub len_bytes: u32,
    pub revocation_epoch: u32,
    pub writable: bool,
    pub active: bool,
}

impl DmaWindowGrant {
    pub const EMPTY: Self = Self {
        iova_base: 0,
        len_bytes: 0,
        revocation_epoch: 0,
        writable: false,
        active: false,
    };

    #[inline(always)]
    #[must_use]
    pub const fn end_excl(&self) -> u64 {
        self.iova_base.saturating_add(self.len_bytes as u64)
    }

    #[inline(always)]
    #[must_use]
    pub const fn contains(&self, iova: u64, len_bytes: u32) -> bool {
        if !self.active || len_bytes == 0 {
            return false;
        }
        let Some(req_end) = iova.checked_add(len_bytes as u64) else {
            return false;
        };
        iova >= self.iova_base && req_end <= self.end_excl()
    }
}

/// Zero-heap IOMMU DMA window guard enforcing non-overlap, budget ceiling, and epoch revocation.
#[derive(Debug, Clone, Copy)]
pub struct DmaWindowTable<const MAX_WINS: usize = 16> {
    coherency: DmaCoherencyPolicy,
    budget_bytes: u64,
    granted_bytes: u64,
    active_count: u16,
    sync_device_ops: u64,
    sync_cpu_ops: u64,
    windows: [DmaWindowGrant; MAX_WINS],
}

impl<const MAX_WINS: usize> DmaWindowTable<MAX_WINS> {
    /// Construct an empty DMA window table with an explicit byte budget ceiling.
    #[must_use]
    pub const fn new(coherency: DmaCoherencyPolicy, budget_bytes: u64) -> Self {
        Self {
            coherency,
            budget_bytes,
            granted_bytes: 0,
            active_count: 0,
            sync_device_ops: 0,
            sync_cpu_ops: 0,
            windows: [DmaWindowGrant::EMPTY; MAX_WINS],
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
        self.active_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn granted_bytes(&self) -> u64 {
        self.granted_bytes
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
        if iova_base == 0
            || !iova_base.is_multiple_of(ABI_PAGE_BYTES_U64)
            || len_bytes == 0
            || u64::from(len_bytes) > KERN_MAX_DMA_XFER_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(new_end) = iova_base.checked_add(u64::from(len_bytes)) else {
            return Err(KernelErrorCode::InvalidField);
        };
        let next_total = self.granted_bytes.saturating_add(u64::from(len_bytes));
        if self.budget_bytes > 0 && next_total > self.budget_bytes {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut free_slot = MAX_WINS;
        let mut idx = 0usize;
        while idx < MAX_WINS {
            let entry = self.windows[idx];
            if entry.active {
                if iova_base < entry.end_excl() && entry.iova_base < new_end {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            } else if free_slot == MAX_WINS {
                free_slot = idx;
            }
            idx += 1;
        }
        if free_slot >= MAX_WINS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.windows[free_slot] = DmaWindowGrant {
            iova_base,
            len_bytes,
            revocation_epoch,
            writable,
            active: true,
        };
        self.granted_bytes = next_total;
        self.active_count = self.active_count.saturating_add(1);
        Ok(free_slot)
    }

    /// Revoke all windows belonging to `revocation_epoch`; returns count revoked.
    pub fn revoke_epoch(&mut self, revocation_epoch: u32) -> usize {
        let mut revoked = 0usize;
        let mut idx = 0usize;
        while idx < MAX_WINS {
            let entry = self.windows[idx];
            if entry.active && entry.revocation_epoch == revocation_epoch {
                self.windows[idx] = DmaWindowGrant::EMPTY;
                self.granted_bytes = self
                    .granted_bytes
                    .saturating_sub(u64::from(entry.len_bytes));
                self.active_count = self.active_count.saturating_sub(1);
                revoked += 1;
            }
            idx += 1;
        }
        revoked
    }

    /// Atomically revoke every active DMA window on fault quarantine or device hot-unplug.
    pub fn revoke_all(&mut self) -> usize {
        let count = usize::from(self.active_count);
        let mut idx = 0usize;
        while idx < MAX_WINS {
            self.windows[idx] = DmaWindowGrant::EMPTY;
            idx += 1;
        }
        self.granted_bytes = 0;
        self.active_count = 0;
        count
    }
}

impl<const MAX_WINS: usize> DmaTransferPort for DmaWindowTable<MAX_WINS> {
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
        let mut idx = 0usize;
        while idx < MAX_WINS {
            let entry = self.windows[idx];
            if entry.contains(iova, len_bytes) {
                if writable && !entry.writable {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                return Ok(());
            }
            idx += 1;
        }
        Err(KernelErrorCode::PermissionDenied)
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
