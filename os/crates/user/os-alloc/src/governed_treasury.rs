//! System-governed zero-heap physical-page treasury (`GovernedZoneTreasury`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`) wiring `os-alloc::ShardedSlabCore` under Ring 0/Ring 1
//! watermark & memory-pressure governance (eliminating unmanaged mock treasuries in prod).

use os_abi::error::KernelErrorCode;
use os_abi::ports::MemoryPressureLevel;

use crate::page_meta::DomainTreasuryPort;

/// Quota-, watermark-, and pressure-governed page treasury for CPL3 slab domains (`0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernedZoneTreasury {
    base_va: u64,
    page_stride: u64,
    soft_quota_pages: usize,
    hard_quota_pages: usize,
    active_bitmap: u64,
    pressure: MemoryPressureLevel,
    commits_total: u64,
    decommits_total: u64,
    pressure_rejects: u64,
}

impl GovernedZoneTreasury {
    /// Construct a governed treasury over up to 64 slab pages (`hard_quota_pages <= 64`).
    #[must_use]
    pub const fn new(
        base_va: u64,
        page_stride: u64,
        soft_quota_pages: usize,
        hard_quota_pages: usize,
    ) -> Self {
        let hard = if hard_quota_pages > 64 {
            64
        } else {
            hard_quota_pages
        };
        let soft = if soft_quota_pages > hard {
            hard
        } else {
            soft_quota_pages
        };
        Self {
            base_va,
            page_stride,
            soft_quota_pages: soft,
            hard_quota_pages: hard,
            active_bitmap: 0,
            pressure: MemoryPressureLevel::Normal,
            commits_total: 0,
            decommits_total: 0,
            pressure_rejects: 0,
        }
    }

    #[inline]
    pub fn set_pressure(&mut self, level: MemoryPressureLevel) {
        self.pressure = level;
    }

    #[inline]
    #[must_use]
    pub const fn committed_pages(&self) -> usize {
        self.active_bitmap.count_ones() as usize
    }

    #[inline]
    #[must_use]
    pub const fn pressure_rejects(&self) -> u64 {
        self.pressure_rejects
    }

    #[inline]
    #[must_use]
    pub const fn total_decommits(&self) -> u64 {
        self.decommits_total
    }

    /// True iff active pages exceed `soft_quota_pages` or system pressure is Elevated/Critical.
    #[inline]
    #[must_use]
    pub const fn should_trim(&self) -> bool {
        self.committed_pages() > self.soft_quota_pages
            || !matches!(self.pressure, MemoryPressureLevel::Normal)
    }
}

impl DomainTreasuryPort for GovernedZoneTreasury {
    fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
        let used = self.committed_pages();
        // Fail closed at Critical pressure or when Elevated exceeds soft quota.
        if matches!(self.pressure, MemoryPressureLevel::Critical)
            || (matches!(self.pressure, MemoryPressureLevel::Elevated)
                && used >= self.soft_quota_pages)
        {
            self.pressure_rejects = self.pressure_rejects.saturating_add(1);
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if used >= self.hard_quota_pages || self.page_stride == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let valid_mask = if self.hard_quota_pages == 64 {
            u64::MAX
        } else {
            (1u64 << self.hard_quota_pages) - 1
        };
        let free = (!self.active_bitmap) & valid_mask;
        if free == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let slot = free.trailing_zeros() as usize;
        let va = self
            .base_va
            .checked_add((slot as u64).saturating_mul(self.page_stride))
            .ok_or(KernelErrorCode::Overrun)?;
        self.active_bitmap |= 1u64 << slot;
        self.commits_total = self.commits_total.saturating_add(1);
        Ok(va)
    }

    fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode> {
        if self.page_stride == 0 || page_va < self.base_va {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let delta = page_va - self.base_va;
        if !delta.is_multiple_of(self.page_stride) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let slot = (delta / self.page_stride) as usize;
        if slot >= self.hard_quota_pages || (self.active_bitmap & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.active_bitmap &= !(1u64 << slot);
        self.decommits_total = self.decommits_total.saturating_add(1);
        Ok(())
    }
}
