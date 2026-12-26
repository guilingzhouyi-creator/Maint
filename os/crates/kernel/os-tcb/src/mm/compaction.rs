//! Hardware-grade memory compaction, pressure-edge detection, and zero-page folding coordinator
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero `.data`).

use os_abi::constants::ABI_PAGE_BYTES_U64;
use os_abi::ports::MemoryPressureLevel;

/// Maximum non-contiguous physical RAM zones managed simultaneously.
pub const MAX_PHYS_ZONES: usize = 8;
/// Rescue domain exempt from non-rescue reserve thresholds.
pub const ZONE_RESCUE_DOMAIN_ID: u16 = 0xFFFF;
/// Minimum rescue reserve pages even on tiny RAM footprints.
pub const ZONE_MIN_RESCUE_RESERVE_PAGES: u32 = 32;
/// Maximum rescue reserve pages on large RAM footprints.
pub const ZONE_MAX_RESCUE_RESERVE_PAGES: u32 = 512;

/// Derive proportional domain page quota from actual probed hardware RAM (`permille` in 1..=1000).
#[inline]
#[must_use]
pub const fn derive_domain_quota(total_pages: u32, permille: u16, min_pages: u32) -> u32 {
    if total_pages == 0 {
        return 0;
    }
    let scaled = ((total_pages as u64).saturating_mul(permille as u64) / 1000) as u32;
    let floor = if scaled < min_pages {
        min_pages
    } else {
        scaled
    };
    if floor > total_pages {
        total_pages
    } else {
        floor
    }
}

/// 64-bit bitmap words needed to track `page_count` physical 4 KiB frames.
#[inline]
#[must_use]
pub const fn required_bitmap_words(page_count: u32) -> u32 {
    page_count.div_ceil(64)
}

/// 4 KiB physical pages needed to self-host the bitmap for `page_count` frames.
#[inline]
#[must_use]
pub const fn required_bitmap_pages(page_count: u32) -> u32 {
    ((required_bitmap_words(page_count) as u64).saturating_mul(8)).div_ceil(ABI_PAGE_BYTES_U64)
        as u32
}

/// Zero-unsafe word-level accessor for externally hosted zone bitmaps (HHDM RAM or test slices).
pub trait ZoneBitmapAccess {
    fn word_load(&self, zone_idx: usize, word_idx: usize) -> u64;
    fn word_store(&mut self, zone_idx: usize, word_idx: usize, val: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysZoneMeta {
    pub base_phys: u64,
    pub total_pages: u32,
    pub used_pages: u32,
}

impl PhysZoneMeta {
    pub const ZERO: Self = Self {
        base_phys: 0,
        total_pages: 0,
        used_pages: 0,
    };

    #[inline]
    #[must_use]
    pub const fn end_phys(&self) -> u64 {
        self.base_phys
            .saturating_add((self.total_pages as u64).saturating_mul(ABI_PAGE_BYTES_U64))
    }

    #[inline]
    #[must_use]
    pub const fn free_pages(&self) -> u32 {
        self.total_pages.saturating_sub(self.used_pages)
    }

    #[inline]
    #[must_use]
    pub const fn bitmap_words(&self) -> u32 {
        required_bitmap_words(self.total_pages)
    }
}

/// Live accounting snapshot of [`super::zone_pool::DynamicZonePool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicPoolStats {
    pub total_pages: u32,
    pub used_pages: u32,
    pub free_pages: u32,
    pub quarantined_pages: u32,
    pub zone_count: u8,
    pub double_free_rejects: u32,
    pub quota_rejects: u32,
    pub rescue_reserve_pages: u32,
    pub pressure: MemoryPressureLevel,
}

/// Bounded per-tick zero-page folding / compaction work budget (preserves interactive latency).
pub const COMPACT_DEFAULT_TICK_BUDGET_PAGES: usize = 16;

/// Outcome of one real compaction / zero-page folding pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionReport {
    pub zero_pages_folded: u32,
    pub pressure_before: MemoryPressureLevel,
    pub pressure_after: MemoryPressureLevel,
    pub fragmentation_before_pm: u16,
    pub fragmentation_after_pm: u16,
}

impl CompactionReport {
    pub const EMPTY: Self = Self {
        zero_pages_folded: 0,
        pressure_before: MemoryPressureLevel::Normal,
        pressure_after: MemoryPressureLevel::Normal,
        fragmentation_before_pm: 0,
        fragmentation_after_pm: 0,
    };
}

/// Stateful compaction & pressure-upcall edge detector (all-zero `.bss` compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryCompactionEngine {
    last_pressure_raw: u8,
    pub total_compaction_passes: u32,
    pub total_zero_pages_folded: u32,
    pub pressure_upcalls_emitted: u32,
}

impl Default for MemoryCompactionEngine {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl MemoryCompactionEngine {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            last_pressure_raw: 0,
            total_compaction_passes: 0,
            total_zero_pages_folded: 0,
            pressure_upcalls_emitted: 0,
        }
    }

    /// Detect upward pressure edge (`Normal -> Elevated` or `* -> Critical`) for non-flooding
    /// Ring 0 -> Ring 1 `KernelUpcallKind::MemoryPressure` dispatch.
    #[inline]
    pub fn check_pressure_escalation(&mut self, current: MemoryPressureLevel) -> bool {
        let cur = current as u8;
        let prev = self.last_pressure_raw;
        self.last_pressure_raw = cur;
        if cur > prev && cur > (MemoryPressureLevel::Normal as u8) {
            self.pressure_upcalls_emitted = self.pressure_upcalls_emitted.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Record completion of a bounded compaction / zero-page folding pass.
    #[inline]
    pub fn record_pass(&mut self, folded: u32, after: MemoryPressureLevel) {
        self.total_compaction_passes = self.total_compaction_passes.saturating_add(1);
        self.total_zero_pages_folded = self.total_zero_pages_folded.saturating_add(folded);
        self.last_pressure_raw = after as u8;
    }
}
