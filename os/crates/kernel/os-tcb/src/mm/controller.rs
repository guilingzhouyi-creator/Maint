//! Hierarchical zero-heap, zero-unsafe Memory Controller (`KernelMemoryController`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).
//!
//! Inspired by Linux `cgroups v2 memcg` (`min/low/high/max` watermarks + PSI pressure tiers) and
//! Zircon `PmmArena`/`Evictor`:
//! - Unifies physical multi-zone frame accounting (`DynamicZonePool`), hierarchical job quotas
//!   (`KernelJobQuotaTree`), zero-page compaction budgets, and per-slot leak detection
//!   (`SlotLeakDetector`) behind a single auditable conservation invariant:
//!   `free + allocated + quarantined == total_managed`.

use os_abi::constants::{MEM_COMPACT_CRITICAL_BUDGET_PAGES, MEM_COMPACT_ELEVATED_BUDGET_PAGES};
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::{MemoryGovernancePort, MemoryGovernanceSnapshot, MemoryPressureLevel};

use super::leak_detector::{LeakVerdict, LeakVictimChoice, SlotLeakDetector};
use super::zone_pool::{DynamicPoolStats, DynamicZonePool, MAX_PHYS_ZONES};

/// Linux `memcg v2`-inspired 4-watermark threshold policy in 4 KiB pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemCgWatermarks {
    /// Protected minimum reserve pages kept exclusively for Ring 0/Ring 1 rescue & teardown.
    pub min_reserve_pages: u64,
    /// Soft compaction trigger (`used >= low_compact_pages` -> Elevated zero-page folding).
    pub low_compact_pages: u64,
    /// Active reclamation trigger (`used >= high_reclaim_pages` -> High cache/buffer GC).
    pub high_reclaim_pages: u64,
    /// Hard OOM / leak quarantine trigger (`used >= max_hard_pages` -> Critical Ring 2 victim reap).
    pub max_hard_pages: u64,
}

impl MemCgWatermarks {
    /// Derive proportional 4-watermark policy strictly from hardware-probed `total_pages`.
    #[must_use]
    pub const fn derive_for_total_pages(total_pages: u64, reserve_pages: u64) -> Self {
        Self::derive_with_policy(total_pages, reserve_pages, 65, 80, 90)
    }

    /// Derive proportional 4-watermark policy using `OSCFG1` percentages `(low, high, crit)`.
    #[must_use]
    pub const fn derive_with_policy(
        total_pages: u64,
        reserve_pages: u64,
        low_pct: u8,
        high_pct: u8,
        crit_pct: u8,
    ) -> Self {
        let min_reserve_pages = if reserve_pages < total_pages {
            reserve_pages
        } else {
            0
        };
        let (lp, hp, cp) =
            if low_pct >= 30 && high_pct > low_pct && crit_pct > high_pct && crit_pct <= 98 {
                (low_pct as u64, high_pct as u64, crit_pct as u64)
            } else {
                (65, 80, 90)
            };
        let cap = if total_pages > u64::MAX / 100 {
            u64::MAX / 100
        } else {
            total_pages
        };
        Self {
            min_reserve_pages,
            low_compact_pages: (cap * lp) / 100,
            high_reclaim_pages: (cap * hp) / 100,
            max_hard_pages: (cap * cp) / 100,
        }
    }

    /// Evaluate current memory pressure tier from `used + quarantined` pages.
    #[inline]
    #[must_use]
    pub const fn classify_pressure(&self, used_and_quarantined: u64) -> MemoryPressureLevel {
        if self.max_hard_pages > 0 && used_and_quarantined >= self.max_hard_pages {
            MemoryPressureLevel::Critical
        } else if self.low_compact_pages > 0 && used_and_quarantined >= self.low_compact_pages {
            MemoryPressureLevel::Elevated
        } else {
            MemoryPressureLevel::Normal
        }
    }

    /// True iff `used_and_quarantined` reached the High render-buffer/idle-instance GC watermark.
    #[inline]
    #[must_use]
    pub const fn exceeds_high_watermark(&self, used_and_quarantined: u64) -> bool {
        self.high_reclaim_pages > 0 && used_and_quarantined >= self.high_reclaim_pages
    }
}

/// Deterministic 3-tier reclamation plan emitted by [`KernelMemoryController::evaluate_pressure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPressurePlan {
    pub level: MemoryPressureLevel,
    pub compact_budget_pages: u32,
    pub evict_clean_cache: bool,
    pub shrink_render_buffers: bool,
    pub leak_victim: Option<LeakVictimChoice>,
}

impl MemoryPressurePlan {
    pub const NORMAL: Self = Self {
        level: MemoryPressureLevel::Normal,
        compact_budget_pages: 0,
        evict_clean_cache: false,
        shrink_render_buffers: false,
        leak_victim: None,
    };
}

/// Unified zero-heap Memory Controller tying together multi-zone physical pool, watermarks,
/// conservation auditing, and Ring 2 leak victim arbitration.
pub struct KernelMemoryController<const ZONES: usize = MAX_PHYS_ZONES, const SLOTS: usize = 16> {
    pool: DynamicZonePool<ZONES>,
    watermarks: MemCgWatermarks,
    leak_detector: SlotLeakDetector<SLOTS>,
    pressure_transitions: u64,
    last_pressure: MemoryPressureLevel,
}

impl<const ZONES: usize, const SLOTS: usize> Default for KernelMemoryController<ZONES, SLOTS> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const ZONES: usize, const SLOTS: usize> KernelMemoryController<ZONES, SLOTS> {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            pool: DynamicZonePool::new_zero(),
            watermarks: MemCgWatermarks {
                min_reserve_pages: 0,
                low_compact_pages: 0,
                high_reclaim_pages: 0,
                max_hard_pages: 0,
            },
            leak_detector: SlotLeakDetector::new_zero(),
            pressure_transitions: 0,
            last_pressure: MemoryPressureLevel::Normal,
        }
    }

    #[must_use]
    pub const fn pool(&self) -> &DynamicZonePool<ZONES> {
        &self.pool
    }

    pub fn pool_mut(&mut self) -> &mut DynamicZonePool<ZONES> {
        &mut self.pool
    }

    #[must_use]
    pub const fn watermarks(&self) -> MemCgWatermarks {
        self.watermarks
    }

    #[must_use]
    pub const fn leak_detector(&self) -> &SlotLeakDetector<SLOTS> {
        &self.leak_detector
    }

    pub fn leak_detector_mut(&mut self) -> &mut SlotLeakDetector<SLOTS> {
        &mut self.leak_detector
    }

    #[must_use]
    pub const fn pressure_transitions(&self) -> u64 {
        self.pressure_transitions
    }

    #[inline]
    pub fn set_watermarks_for_total(&mut self, total_pages: u32, reserve_pages: u32) {
        self.watermarks = MemCgWatermarks::derive_for_total_pages(
            u64::from(total_pages),
            u64::from(reserve_pages),
        );
    }

    /// Recalculate `MemCgWatermarks` dynamically after probing or hot-adding physical zones.
    pub fn refresh_watermarks_from_pool(&mut self) {
        let s = self.pool.stats();
        self.set_watermarks_for_total(s.total_pages, s.rescue_reserve_pages);
    }

    /// Apply `OSCFG1` dynamic watermark percentages and leak quarantine streak.
    pub fn apply_oscfg_policy(&mut self, low_pct: u8, high_pct: u8, crit_pct: u8, leak_streak: u8) {
        let s = self.pool.stats();
        self.watermarks = MemCgWatermarks::derive_with_policy(
            u64::from(s.total_pages),
            u64::from(s.rescue_reserve_pages),
            low_pct,
            high_pct,
            crit_pct,
        );
        self.leak_detector.set_quarantine_streak_min(leak_streak);
    }

    /// Strict physical page conservation audit (`free + used + quarantined == total`).
    #[inline]
    #[must_use]
    pub const fn verify_conservation(&self) -> bool {
        let s: DynamicPoolStats = self.pool.stats();
        let sum = s
            .free_pages
            .saturating_add(s.used_pages)
            .saturating_add(s.quarantined_pages);
        sum == s.total_pages && s.free_pages <= s.total_pages && s.used_pages <= s.total_pages
    }

    /// Track a newly spawned slot in the Ring 2 leak detector.
    pub fn on_slot_spawned(
        &mut self,
        slot_idx: usize,
        pid: u16,
        generation: u32,
        realm: ProcessRealm,
        baseline_pages: u32,
        quota_pages: u32,
    ) {
        self.leak_detector.track_spawn(
            slot_idx,
            pid,
            generation,
            realm,
            baseline_pages,
            quota_pages,
        );
    }

    /// Clear a slot from the leak detector after reclamation completes.
    pub fn on_slot_reaped(&mut self, slot_idx: usize) {
        self.leak_detector.clear_slot(slot_idx);
    }

    /// Record a periodic per-slot page usage sample and return its leak verdict.
    pub fn observe_slot_pages(
        &mut self,
        slot_idx: usize,
        current_pages: u32,
        reclaimed_pages: u32,
    ) -> LeakVerdict {
        self.leak_detector
            .observe_sample(slot_idx, current_pages, reclaimed_pages)
    }

    /// Evaluate global 4-watermark pressure and produce a bounded 3-tier reclamation plan.
    pub fn evaluate_pressure(&mut self) -> MemoryPressurePlan {
        let s = self.pool.stats();
        let used_total = u64::from(s.used_pages).saturating_add(u64::from(s.quarantined_pages));
        let level = self.watermarks.classify_pressure(used_total);
        let high_hit = self.watermarks.exceeds_high_watermark(used_total);
        if level != self.last_pressure {
            self.last_pressure = level;
            self.pressure_transitions = self.pressure_transitions.saturating_add(1);
        }
        let quarantine_victim = self
            .leak_detector
            .select_victim(level == MemoryPressureLevel::Critical);
        let forced_victim = quarantine_victim.filter(|v| {
            v.verdict == LeakVerdict::QuarantineRequired || level == MemoryPressureLevel::Critical
        });
        match level {
            MemoryPressureLevel::Normal => MemoryPressurePlan {
                level,
                compact_budget_pages: 0,
                evict_clean_cache: false,
                shrink_render_buffers: false,
                leak_victim: forced_victim,
            },
            MemoryPressureLevel::Elevated => MemoryPressurePlan {
                level,
                compact_budget_pages: MEM_COMPACT_ELEVATED_BUDGET_PAGES,
                evict_clean_cache: true,
                shrink_render_buffers: high_hit,
                leak_victim: forced_victim,
            },
            MemoryPressureLevel::Critical => MemoryPressurePlan {
                level,
                compact_budget_pages: MEM_COMPACT_CRITICAL_BUDGET_PAGES,
                evict_clean_cache: true,
                shrink_render_buffers: true,
                leak_victim: forced_victim,
            },
        }
    }
}

impl<const ZONES: usize, const SLOTS: usize> MemoryGovernancePort
    for KernelMemoryController<ZONES, SLOTS>
{
    fn governance_snapshot(&self) -> MemoryGovernanceSnapshot {
        let s = self.pool.stats();
        let used_total = u64::from(s.used_pages).saturating_add(u64::from(s.quarantined_pages));
        let level = self.watermarks.classify_pressure(used_total);
        let victim = self
            .leak_detector
            .select_victim(level == MemoryPressureLevel::Critical);
        MemoryGovernanceSnapshot {
            total_pages: s.total_pages,
            used_pages: s.used_pages,
            free_pages: s.free_pages,
            quarantined_pages: s.quarantined_pages,
            pressure_level: level as u8,
            conservation_ok: u8::from(self.verify_conservation()),
            victim_slot: victim.map_or(u16::MAX, |v| v.slot_idx),
        }
    }

    fn current_pressure(&self) -> MemoryPressureLevel {
        let s = self.pool.stats();
        let used_total = u64::from(s.used_pages).saturating_add(u64::from(s.quarantined_pages));
        self.watermarks.classify_pressure(used_total)
    }

    fn verify_page_conservation(&self) -> bool {
        self.verify_conservation()
    }

    fn request_compaction_budget(&mut self, max_pages: u32) -> u32 {
        self.evaluate_pressure().compact_budget_pages.min(max_pages)
    }
}
