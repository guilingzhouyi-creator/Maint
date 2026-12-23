//! LLC/NUMA-cluster physical frame pool combining 4 KiB pre-zeroed pools, 2 MiB (`order 9`)
//! huge-page magazines, and bounded E-core background scrubbing (`mm` bucket: **0** `unsafe`).

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;
use os_abi::topology::{CpuCoreClass, MAX_LLC_CLUSTERS, MAX_NUMA_NODES};

use super::buddy_alloc::{BUDDY_MAX_ORDER, BuddyFrameAllocator};
use super::prezero_pool::PreZeroedFramePool;

/// 2 MiB huge-page alignment constant (`512 * 4096`).
pub const HUGE_PAGE_2M_BYTES: u64 = 2 * 1024 * 1024;

/// Cache-line-aligned lock-free 2 MiB (`order 9`) huge-page magazine (`0` unsafe, `0` heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct HugeFrameMagazine<const N: usize = 16> {
    frames: [FrameId; N],
    len: usize,
    hits: u64,
    refills: u64,
    drains: u64,
}

impl<const N: usize> Default for HugeFrameMagazine<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> HugeFrameMagazine<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N >= 2);
        Self {
            frames: [FrameId(0); N],
            len: 0,
            hits: 0,
            refills: 0,
            drains: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn stats(&self) -> (u64, u64, u64) {
        (self.hits, self.refills, self.drains)
    }

    /// Allocate one 2 MiB (`order 9`) huge frame from L1 magazine or refill from `buddy`.
    #[inline]
    pub fn alloc_2m(
        &mut self,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<FrameId, KernelErrorCode> {
        if self.len > 0 {
            self.len -= 1;
            self.hits = self.hits.saturating_add(1);
            return Ok(self.frames[self.len]);
        }
        let frame = buddy.alloc_order(BUDDY_MAX_ORDER)?;
        self.refills = self.refills.saturating_add(1);
        Ok(frame)
    }

    /// Return one 2 MiB (`order 9`) huge frame to the magazine, spilling to `buddy` if full.
    #[inline]
    pub fn free_2m(
        &mut self,
        frame: FrameId,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<(), KernelErrorCode> {
        if frame.0 < HUGE_PAGE_2M_BYTES || !frame.0.is_multiple_of(HUGE_PAGE_2M_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len < N {
            self.frames[self.len] = frame;
            self.len += 1;
            return Ok(());
        }
        self.drains = self.drains.saturating_add(1);
        buddy.free_order(frame, BUDDY_MAX_ORDER)
    }

    /// Return all cached 2 MiB frames back to `buddy`.
    pub fn drain_all(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<usize, KernelErrorCode> {
        let mut drained = 0usize;
        while self.len > 0 {
            self.len -= 1;
            buddy.free_order(self.frames[self.len], BUDDY_MAX_ORDER)?;
            self.frames[self.len] = FrameId(0);
            drained += 1;
        }
        Ok(drained)
    }
}

/// Bounded work descriptor handed to E-core / LP-E background page scrubbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubWorkItem {
    pub llc_cluster_id: u8,
    pub numa_node_id: u8,
    pub pages_requested: u16,
    pub pages_scrubbed: u16,
}

/// Per-LLC / NUMA cluster physical frame pool combining 4 KiB pre-zeroed stacks and 2 MiB
/// huge-page magazines with E-core background scrubbing (`0` unsafe, `0` heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerClusterFramePool<const SMALL_CAP: usize = 64, const HUGE_CAP: usize = 16> {
    llc_cluster_id: u8,
    numa_node_id: u8,
    small_pool: PreZeroedFramePool<SMALL_CAP>,
    huge_mag: HugeFrameMagazine<HUGE_CAP>,
    e_core_scrub_runs: u64,
}

/// Read-only physical zone utilization & scrubbing telemetry for memory pressure coordination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhysicalZoneStats {
    pub llc_cluster_id: u8,
    pub numa_node_id: u8,
    pub clean_4k_frames: usize,
    pub dirty_4k_frames: usize,
    pub cached_2m_frames: usize,
    pub e_core_scrub_runs: u64,
}

impl<const SMALL_CAP: usize, const HUGE_CAP: usize> PerClusterFramePool<SMALL_CAP, HUGE_CAP> {
    /// Snapshot physical cluster magazine utilization without mutating pool state.
    #[must_use]
    pub const fn zone_stats(&self) -> PhysicalZoneStats {
        PhysicalZoneStats {
            llc_cluster_id: self.llc_cluster_id,
            numa_node_id: self.numa_node_id,
            clean_4k_frames: self.small_pool.clean_count(),
            dirty_4k_frames: self.small_pool.dirty_count(),
            cached_2m_frames: self.huge_mag.len(),
            e_core_scrub_runs: self.e_core_scrub_runs,
        }
    }

    /// Trim excess clean frames back into `buddy` under elevated memory pressure.
    pub fn trim_clean_under_pressure(
        &mut self,
        buddy: &mut BuddyFrameAllocator,
        keep_clean: usize,
    ) -> Result<usize, KernelErrorCode> {
        self.small_pool.drain_clean_to_target(buddy, keep_clean)
    }

    pub const fn new(llc_cluster_id: u8, numa_node_id: u8) -> Result<Self, KernelErrorCode> {
        if (llc_cluster_id as usize) >= MAX_LLC_CLUSTERS
            || (numa_node_id as usize) >= MAX_NUMA_NODES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            llc_cluster_id,
            numa_node_id,
            small_pool: PreZeroedFramePool::new(),
            huge_mag: HugeFrameMagazine::new(),
            e_core_scrub_runs: 0,
        })
    }

    #[inline(always)]
    #[must_use]
    pub const fn llc_cluster_id(&self) -> u8 {
        self.llc_cluster_id
    }

    #[inline(always)]
    #[must_use]
    pub const fn numa_node_id(&self) -> u8 {
        self.numa_node_id
    }

    #[inline(always)]
    #[must_use]
    pub const fn clean_4k_count(&self) -> usize {
        self.small_pool.clean_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn dirty_4k_count(&self) -> usize {
        self.small_pool.dirty_count()
    }

    #[inline(always)]
    #[must_use]
    pub const fn huge_2m_count(&self) -> usize {
        self.huge_mag.len()
    }

    #[inline(always)]
    #[must_use]
    pub const fn e_core_scrub_runs(&self) -> u64 {
        self.e_core_scrub_runs
    }

    #[inline]
    pub fn alloc_4k_clean<F>(
        &mut self,
        buddy: &mut BuddyFrameAllocator,
        zero_frame: F,
    ) -> Result<(FrameId, bool), KernelErrorCode>
    where
        F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
    {
        self.small_pool.alloc_clean_4k(buddy, zero_frame)
    }

    #[inline]
    pub fn free_4k_dirty(
        &mut self,
        frame: FrameId,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<(), KernelErrorCode> {
        self.small_pool.free_dirty_4k(frame, buddy)
    }

    #[inline]
    pub fn alloc_2m(
        &mut self,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<FrameId, KernelErrorCode> {
        self.huge_mag.alloc_2m(buddy)
    }

    #[inline]
    pub fn free_2m(
        &mut self,
        frame: FrameId,
        buddy: &mut BuddyFrameAllocator,
    ) -> Result<(), KernelErrorCode> {
        self.huge_mag.free_2m(frame, buddy)
    }

    /// Execute one bounded page-scrubbing quantum gated to efficiency cores (or symmetric fallback).
    /// Rejects non-efficiency cores when `require_efficiency_core == true` to protect P-core L1/L2.
    pub fn scrub_on_efficiency_core<F>(
        &mut self,
        caller_class: CpuCoreClass,
        require_efficiency_core: bool,
        max_pages: usize,
        zero_frame: F,
    ) -> Result<ScrubWorkItem, KernelErrorCode>
    where
        F: FnMut(FrameId) -> Result<(), KernelErrorCode>,
    {
        let is_eff = matches!(
            caller_class,
            CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency
        );
        if require_efficiency_core && !is_eff {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let scrubbed = self.small_pool.scrub_bounded_step(max_pages, zero_frame)?;
        if scrubbed > 0 {
            self.e_core_scrub_runs = self.e_core_scrub_runs.saturating_add(1);
        }
        Ok(ScrubWorkItem {
            llc_cluster_id: self.llc_cluster_id,
            numa_node_id: self.numa_node_id,
            pages_requested: max_pages.min(u16::MAX as usize) as u16,
            pages_scrubbed: scrubbed.min(u16::MAX as usize) as u16,
        })
    }

    pub fn drain_all(&mut self, buddy: &mut BuddyFrameAllocator) -> Result<(), KernelErrorCode> {
        self.small_pool.drain_all(buddy)?;
        let _ = self.huge_mag.drain_all(buddy)?;
        Ok(())
    }
}
