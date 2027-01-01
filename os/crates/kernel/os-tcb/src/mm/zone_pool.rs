//! Hardware-probed multi-zone dynamic physical frame pool (`DynamicZonePool`).
//!
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero `.data`: hosts zone bitmaps in
//! caller-managed physical RAM via [`ZoneBitmapAccess`], removing the 1024-page `.bss` ceiling.

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;
use os_abi::ports::MemoryPressureLevel;

pub use super::compaction::{
    DynamicPoolStats, MAX_PHYS_ZONES, PhysZoneMeta, ZONE_MAX_RESCUE_RESERVE_PAGES,
    ZONE_MIN_RESCUE_RESERVE_PAGES, ZONE_RESCUE_DOMAIN_ID, ZoneBitmapAccess, derive_domain_quota,
    required_bitmap_pages, required_bitmap_words,
};

/// Dynamic multi-zone physical frame allocator with self-hosted external bitmaps.
#[repr(C)]
pub struct DynamicZonePool<const MAX_ZONES: usize = MAX_PHYS_ZONES, const MAX_DOMAINS: usize = 16> {
    total_pages: u32,
    used_pages: u32,
    quarantined_pages: u32,
    rescue_reserve_pages: u32,
    default_domain_quota: u32,
    double_free_rejects: u32,
    quota_rejects: u32,
    zone_count: u8,
    zones: [PhysZoneMeta; MAX_ZONES],
    dom_ids: [u16; MAX_DOMAINS],
    dom_used: [u32; MAX_DOMAINS],
    dom_quota: [u32; MAX_DOMAINS],
}

impl<const MAX_ZONES: usize, const MAX_DOMAINS: usize> Default
    for DynamicZonePool<MAX_ZONES, MAX_DOMAINS>
{
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const MAX_ZONES: usize, const MAX_DOMAINS: usize> DynamicZonePool<MAX_ZONES, MAX_DOMAINS> {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            zones: [PhysZoneMeta::ZERO; MAX_ZONES],
            zone_count: 0,
            total_pages: 0,
            used_pages: 0,
            quarantined_pages: 0,
            rescue_reserve_pages: 0,
            default_domain_quota: 0,
            double_free_rejects: 0,
            quota_rejects: 0,
            dom_ids: [0; MAX_DOMAINS],
            dom_used: [0; MAX_DOMAINS],
            dom_quota: [0; MAX_DOMAINS],
        }
    }

    #[inline]
    #[must_use]
    pub const fn total_pages(&self) -> u32 {
        self.total_pages
    }
    #[inline]
    #[must_use]
    pub const fn used_pages(&self) -> u32 {
        self.used_pages
    }
    #[inline]
    #[must_use]
    pub const fn free_pages(&self) -> u32 {
        self.total_pages
            .saturating_sub(self.used_pages)
            .saturating_sub(self.quarantined_pages)
    }
    #[inline]
    #[must_use]
    pub const fn quarantined_pages(&self) -> u32 {
        self.quarantined_pages
    }
    #[inline]
    #[must_use]
    pub const fn zone_count(&self) -> usize {
        self.zone_count as usize
    }
    #[inline]
    #[must_use]
    pub const fn rescue_reserve_pages(&self) -> u32 {
        self.rescue_reserve_pages
    }

    /// Register a page-aligned usable physical zone whose external bitmap is zeroed.
    #[cold]
    pub fn register_zone(
        &mut self,
        base_phys: u64,
        page_count: u32,
    ) -> Result<usize, KernelErrorCode> {
        let zidx = self.zone_count as usize;
        let end = base_phys
            .checked_add(u64::from(page_count) << 12)
            .ok_or(KernelErrorCode::Overrun)?;
        if zidx >= MAX_ZONES || base_phys == 0 || (base_phys & 0xFFF) != 0 || page_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut i = 0usize;
        while i < zidx {
            if base_phys < self.zones[i].end_phys() && self.zones[i].base_phys < end {
                return Err(KernelErrorCode::ProviderConflict);
            }
            i += 1;
        }
        self.zones[zidx] = PhysZoneMeta {
            base_phys,
            total_pages: page_count,
            used_pages: 0,
        };
        self.zone_count = (zidx + 1) as u8;
        let tot = self.total_pages.saturating_add(page_count);
        self.total_pages = tot;
        self.rescue_reserve_pages = (tot >> 5)
            .clamp(ZONE_MIN_RESCUE_RESERVE_PAGES, ZONE_MAX_RESCUE_RESERVE_PAGES)
            .min(tot >> 2);
        self.default_domain_quota = (tot >> 1).max(128).min(tot);
        Ok(zidx)
    }

    #[cold]
    pub fn set_domain_quota(
        &mut self,
        domain_id: u16,
        quota_pages: u32,
    ) -> Result<(), KernelErrorCode> {
        let slot = self.find_domain_slot(domain_id, true);
        if slot >= MAX_DOMAINS {
            return Err(KernelErrorCode::CapTableFull);
        }
        self.dom_quota[slot] = quota_pages.max(1);
        Ok(())
    }

    #[inline(never)]
    fn find_domain_slot(&mut self, domain_id: u16, create: bool) -> usize {
        let (mut i, mut free) = (0usize, MAX_DOMAINS);
        while i < MAX_DOMAINS {
            let q = self.dom_quota[i];
            if q > 0 && self.dom_ids[i] == domain_id {
                return i;
            }
            if q == 0 && free == MAX_DOMAINS {
                free = i;
            }
            i += 1;
        }
        if !create || free >= MAX_DOMAINS {
            return MAX_DOMAINS;
        }
        self.dom_ids[free] = domain_id;
        self.dom_used[free] = 0;
        self.dom_quota[free] = self.default_domain_quota.max(128);
        free
    }

    #[inline]
    #[must_use]
    pub const fn pressure_level(&self) -> MemoryPressureLevel {
        if self.total_pages == 0 {
            return MemoryPressureLevel::Critical;
        }
        let free = self.free_pages();
        if free <= self.rescue_reserve_pages || free <= (self.total_pages >> 3) {
            MemoryPressureLevel::Critical
        } else if free <= (self.total_pages >> 2) {
            MemoryPressureLevel::Elevated
        } else {
            MemoryPressureLevel::Normal
        }
    }

    #[must_use]
    pub const fn stats(&self) -> DynamicPoolStats {
        DynamicPoolStats {
            total_pages: self.total_pages,
            used_pages: self.used_pages,
            free_pages: self.free_pages(),
            quarantined_pages: self.quarantined_pages,
            zone_count: self.zone_count,
            double_free_rejects: self.double_free_rejects,
            quota_rejects: self.quota_rejects,
            rescue_reserve_pages: self.rescue_reserve_pages,
            pressure: self.pressure_level(),
        }
    }

    #[inline]
    pub fn record_quarantine(&mut self) {
        self.quarantined_pages = self.quarantined_pages.wrapping_add(1);
    }

    /// Allocate `count` physically contiguous 4 KiB frames charged against `domain_id`.
    pub fn alloc_contiguous_for<B: ZoneBitmapAccess>(
        &mut self,
        bm: &mut B,
        domain_id: u16,
        count: usize,
    ) -> Result<FrameId, KernelErrorCode> {
        let need = count as u32;
        if count == 0 || count > (u32::MAX as usize) || self.zone_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let is_rescue = domain_id == ZONE_RESCUE_DOMAIN_ID;
        let free = self.free_pages();
        if free < need || (!is_rescue && (free - need) < self.rescue_reserve_pages) {
            self.quota_rejects = self.quota_rejects.wrapping_add(1);
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let dom_slot = if is_rescue {
            MAX_DOMAINS
        } else {
            let idx = self.find_domain_slot(domain_id, true);
            if idx >= MAX_DOMAINS {
                return Err(KernelErrorCode::CapTableFull);
            }
            if self.dom_used[idx].saturating_add(need) > self.dom_quota[idx] {
                self.quota_rejects = self.quota_rejects.wrapping_add(1);
                return Err(KernelErrorCode::QuotaExceeded);
            }
            idx
        };
        let zcount = (self.zone_count as usize).min(MAX_ZONES);
        let mut zidx = 0usize;
        while zidx < zcount {
            if self.zones[zidx].free_pages() >= need {
                let total = self.zones[zidx].total_pages;
                let (mut p, mut run_start, mut run_len) = (0u32, 0u32, 0u32);
                while p < total {
                    let bits = bm.word_load(zidx, (p >> 6) as usize);
                    if bits == u64::MAX {
                        p = (p & !63).wrapping_add(64);
                        run_len = 0;
                        continue;
                    }
                    if ((bits >> (p & 63)) & 1) == 0 {
                        if run_len == 0 {
                            run_start = p;
                        }
                        run_len += 1;
                        if run_len >= need {
                            let mut q = run_start;
                            while q < run_start + need {
                                let wi = (q >> 6) as usize;
                                bm.word_store(
                                    zidx,
                                    wi,
                                    bm.word_load(zidx, wi) | (1u64 << (q & 63)),
                                );
                                q += 1;
                            }
                            self.zones[zidx].used_pages += need;
                            self.used_pages += need;
                            if dom_slot < MAX_DOMAINS {
                                self.dom_used[dom_slot] += need;
                            }
                            return Ok(FrameId(
                                self.zones[zidx].base_phys + (u64::from(run_start) << 12),
                            ));
                        }
                    } else {
                        run_len = 0;
                    }
                    p += 1;
                }
            }
            zidx += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Free one verified frame back to its owning zone (rejects double-free or foreign phys).
    #[cold]
    pub fn free_frame_for<B: ZoneBitmapAccess>(
        &mut self,
        bm: &mut B,
        domain_id: u16,
        frame: FrameId,
        scrubbed: bool,
    ) -> bool {
        if !scrubbed || frame.0 == 0 || (frame.0 & 0xFFF) != 0 {
            return false;
        }
        let zcount = (self.zone_count as usize).min(MAX_ZONES);
        let mut zidx = 0usize;
        while zidx < zcount {
            let base = self.zones[zidx].base_phys;
            if frame.0 >= base {
                let p64 = (frame.0 - base) >> 12;
                if p64 < u64::from(self.zones[zidx].total_pages) {
                    let p = p64 as u32;
                    let (w, b) = ((p >> 6) as usize, p & 63);
                    let bits = bm.word_load(zidx, w);
                    if ((bits >> b) & 1) == 0 {
                        self.double_free_rejects = self.double_free_rejects.wrapping_add(1);
                        return false;
                    }
                    bm.word_store(zidx, w, bits & !(1u64 << b));
                    self.zones[zidx].used_pages = self.zones[zidx].used_pages.saturating_sub(1);
                    self.used_pages = self.used_pages.saturating_sub(1);
                    if domain_id != ZONE_RESCUE_DOMAIN_ID {
                        let idx = self.find_domain_slot(domain_id, false);
                        if idx < MAX_DOMAINS {
                            self.dom_used[idx] = self.dom_used[idx].saturating_sub(1);
                        }
                    }
                    return true;
                }
            }
            zidx += 1;
        }
        false
    }

    /// External fragmentation (`0..=1000` permille) from largest contiguous free run vs total free.
    #[must_use]
    pub fn fragmentation_permille<B: ZoneBitmapAccess>(&self, bm: &B) -> u16 {
        let free = self.free_pages();
        if free <= 1 {
            return 0;
        }
        let mut best_run = 0u32;
        for (zidx, zone) in self.zones.iter().enumerate().take(self.zone_count as usize) {
            let (total, words, mut cur) = (zone.total_pages, zone.bitmap_words(), 0u32);
            for w in 0..words {
                let (bits, base_p) = (bm.word_load(zidx, w as usize), w.saturating_mul(64));
                if bits == 0 && base_p.saturating_add(64) <= total {
                    cur = cur.saturating_add(64);
                    best_run = best_run.max(cur);
                } else if bits == u64::MAX {
                    cur = 0;
                } else {
                    for b in 0..total.saturating_sub(base_p).min(64) {
                        cur = if ((bits >> b) & 1) == 0 {
                            cur.saturating_add(1)
                        } else {
                            0
                        };
                        best_run = best_run.max(cur);
                    }
                }
            }
        }
        (((free.saturating_sub(best_run) as u64).saturating_mul(1000)) / (free as u64)).min(1000)
            as u16
    }
}

// ── Consolidated Submodule: `vma_index` ─────────────────────────────────────
/// Cacheline-compact O(log N) VMA interval index (`VmaRangeIndex<CAP>`, `#![no_std]`, 0 heap).
///
/// Maintains active non-overlapping virtual address intervals sorted by `(domain_id, base_vaddr)`
/// so both page-fault containment lookups and VMA overlap checks execute in `O(log N)` binary
/// search touching at most `1.5 KiB` (`64 * 24 B`), replacing `O(N)` full-table scans.
pub mod vma_index {
    use os_abi::error::KernelErrorCode;

    /// Compact 24-byte sorted VMA interval entry (`[base_vaddr, end_vaddr)` half-open).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct VmaRangeEntry {
        pub domain_id: u32,
        pub slot: u16,
        pub reserved: u16,
        pub base_vaddr: u64,
        pub end_vaddr: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<VmaRangeEntry>() == 24);
    };

    /// Sorted contiguous O(log N) VMA interval index (`CAP <= 64`, 0 heap).
    #[derive(Debug, Clone)]
    pub struct VmaRangeIndex<const CAP: usize = 64> {
        len: usize,
        entries: [VmaRangeEntry; CAP],
    }

    impl<const CAP: usize> Default for VmaRangeIndex<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> VmaRangeIndex<CAP> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(CAP > 0 && CAP <= 64);
            Self {
                len: 0,
                entries: [const {
                    VmaRangeEntry {
                        domain_id: 0,
                        slot: 0,
                        reserved: 0,
                        base_vaddr: 0,
                        end_vaddr: 0,
                    }
                }; CAP],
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

        #[inline]
        fn lower_bound(&self, domain_id: u32, vaddr: u64) -> usize {
            let mut lo = 0usize;
            let mut hi = self.len;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                let e = self.entries[mid];
                if e.domain_id < domain_id || (e.domain_id == domain_id && e.base_vaddr < vaddr) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            lo
        }

        #[inline]
        fn upper_bound(&self, domain_id: u32, vaddr: u64) -> usize {
            let mut lo = 0usize;
            let mut hi = self.len;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                let e = self.entries[mid];
                if e.domain_id < domain_id || (e.domain_id == domain_id && e.base_vaddr <= vaddr) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            lo
        }

        /// O(log N) check whether `[base_vaddr, end_vaddr)` overlaps any active VMA in `domain_id`.
        #[inline]
        #[must_use]
        pub fn has_overlap(&self, domain_id: u32, base_vaddr: u64, end_vaddr: u64) -> bool {
            if base_vaddr >= end_vaddr {
                return true;
            }
            let idx = self.lower_bound(domain_id, base_vaddr);
            if idx > 0 {
                let prev = self.entries[idx - 1];
                if prev.domain_id == domain_id && prev.end_vaddr > base_vaddr {
                    return true;
                }
            }
            if idx < self.len {
                let next = self.entries[idx];
                if next.domain_id == domain_id && next.base_vaddr < end_vaddr {
                    return true;
                }
            }
            false
        }

        /// O(log N) lookup of the VMA slot containing `vaddr` within `domain_id`.
        #[inline]
        #[must_use]
        pub fn find_containing(&self, domain_id: u32, vaddr: u64) -> Option<u16> {
            let idx = self.upper_bound(domain_id, vaddr);
            if idx == 0 {
                return None;
            }
            let cand = self.entries[idx - 1];
            if cand.domain_id == domain_id && vaddr >= cand.base_vaddr && vaddr < cand.end_vaddr {
                Some(cand.slot)
            } else {
                None
            }
        }

        /// Insert a disjoint `[base_vaddr, end_vaddr)` interval while preserving sorted order.
        pub fn insert(
            &mut self,
            domain_id: u32,
            base_vaddr: u64,
            end_vaddr: u64,
            slot: u16,
        ) -> Result<(), KernelErrorCode> {
            if base_vaddr >= end_vaddr {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.len >= CAP {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = self.lower_bound(domain_id, base_vaddr);
            if idx > 0 {
                let prev = self.entries[idx - 1];
                if prev.domain_id == domain_id && prev.end_vaddr > base_vaddr {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
            if idx < self.len {
                let next = self.entries[idx];
                if next.domain_id == domain_id && next.base_vaddr < end_vaddr {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
            let mut k = self.len;
            while k > idx {
                self.entries[k] = self.entries[k - 1];
                k -= 1;
            }
            self.entries[idx] = VmaRangeEntry {
                domain_id,
                slot,
                reserved: 0,
                base_vaddr,
                end_vaddr,
            };
            self.len += 1;
            Ok(())
        }

        /// Remove an interval by `(domain_id, base_vaddr, slot)` in O(log N) search + compact shift.
        pub fn remove(&mut self, domain_id: u32, base_vaddr: u64, slot: u16) -> bool {
            let idx = self.lower_bound(domain_id, base_vaddr);
            if idx >= self.len {
                return false;
            }
            let e = self.entries[idx];
            if e.domain_id != domain_id || e.base_vaddr != base_vaddr || e.slot != slot {
                return false;
            }
            let mut k = idx;
            while k + 1 < self.len {
                self.entries[k] = self.entries[k + 1];
                k += 1;
            }
            self.len -= 1;
            true
        }

        /// Remove all intervals belonging to `domain_id` in one sequential pass.
        pub fn remove_domain(&mut self, domain_id: u32) -> usize {
            let mut write = 0usize;
            let mut removed = 0usize;
            for read in 0..self.len {
                if self.entries[read].domain_id == domain_id {
                    removed += 1;
                } else {
                    if write != read {
                        self.entries[write] = self.entries[read];
                    }
                    write += 1;
                }
            }
            self.len = write;
            removed
        }
    }
}

// ── Consolidated Submodule: `compaction` ─────────────────────────────────────
/// Hardware-grade memory compaction, pressure-edge detection, and zero-page folding coordinator
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero `.data`).
pub mod compaction {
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
}
