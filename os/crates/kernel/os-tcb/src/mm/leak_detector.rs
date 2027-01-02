//! Per-slot zero-heap memory leak & runaway-growth detector (`SlotLeakDetector<SLOTS>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).
//!
//! Strictly shields Ring 0 (`KernelCore`), Ring 1 (`GovernanceControl`/`SystemDaemon`), and
//! `DriverHost` slots from leak-victim selection: ONLY Ring 2 user workload slots
//! (`UserApplication`, and `UserSession` only at Critical quarantine) are eligible victims.

use os_abi::operation_abi::ProcessRealm;

/// Threshold of consecutive monotonic-growth windows before suspecting a Ring 2 leak.
pub const LEAK_SUSPECT_STREAK_MIN: u8 = 4;
/// Threshold of consecutive zero-reclaim growth windows at >= 85% quota before quarantine.
pub const LEAK_QUARANTINE_STREAK_MIN: u8 = 6;

/// Classification emitted for a single slot during periodic memory-controller sampling.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LeakVerdict {
    #[default]
    Healthy = 0,
    ElevatedGrowth = 1,
    LeakSuspected = 2,
    QuarantineRequired = 3,
}

/// Per-slot leak telemetry state (`32 B`, all-zero `.bss` compatible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlotLeakRecord {
    pub active: bool,
    pub realm: u8,
    pub growth_streak: u8,
    pub zero_reclaim_streak: u8,
    pub pid: u16,
    pub generation: u32,
    pub baseline_pages: u32,
    pub last_pages: u32,
    pub peak_pages: u32,
    pub quota_pages: u32,
}

impl SlotLeakRecord {
    pub const EMPTY: Self = Self {
        active: false,
        realm: 0,
        growth_streak: 0,
        zero_reclaim_streak: 0,
        pid: 0,
        generation: 0,
        baseline_pages: 0,
        last_pages: 0,
        peak_pages: 0,
        quota_pages: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_reclaimable_ring2(&self) -> bool {
        self.active
            && (self.realm == ProcessRealm::UserApplication as u8
                || self.realm == ProcessRealm::UserSession as u8)
    }
}

/// Deterministic victim recommendation produced by [`SlotLeakDetector::select_victim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeakVictimChoice {
    pub slot_idx: u16,
    pub pid: u16,
    pub generation: u32,
    pub current_pages: u32,
    pub quota_pages: u32,
    pub verdict: LeakVerdict,
}

/// Fixed-capacity zero-heap per-slot leak detector (`SLOTS <= 64`, `.bss`-safe, O(active) scan).
#[derive(Debug, Clone)]
pub struct SlotLeakDetector<const SLOTS: usize = 16> {
    slots: [SlotLeakRecord; SLOTS],
    active_mask: u64,
    quarantine_streak_min: u8,
    suspected_total: u64,
    quarantined_total: u64,
}

impl<const SLOTS: usize> Default for SlotLeakDetector<SLOTS> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const SLOTS: usize> SlotLeakDetector<SLOTS> {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            slots: [SlotLeakRecord::EMPTY; SLOTS],
            active_mask: 0,
            quarantine_streak_min: 0,
            suspected_total: 0,
            quarantined_total: 0,
        }
    }

    #[inline]
    pub fn set_quarantine_streak_min(&mut self, streak: u8) {
        self.quarantine_streak_min = streak.clamp(2, 32);
    }

    #[inline]
    #[must_use]
    const fn effective_quarantine_streak(&self) -> u8 {
        if self.quarantine_streak_min == 0 {
            LEAK_QUARANTINE_STREAK_MIN
        } else {
            self.quarantine_streak_min
        }
    }

    #[must_use]
    pub const fn active_mask(&self) -> u64 {
        self.active_mask
    }

    #[must_use]
    pub const fn suspected_total(&self) -> u64 {
        self.suspected_total
    }

    #[must_use]
    pub const fn quarantined_total(&self) -> u64 {
        self.quarantined_total
    }

    #[must_use]
    pub fn record(&self, slot_idx: usize) -> Option<&SlotLeakRecord> {
        self.slots.get(slot_idx).filter(|r| r.active)
    }

    /// Compact raw slot lifecycle update (`packed_meta == 0` clears slot; otherwise
    /// `pid | (realm << 16) | (generation << 32)` arms tracking).
    #[cfg_attr(target_os = "none", cold)]
    pub fn track_slot_raw(
        &mut self,
        slot_idx: usize,
        packed_meta: u64,
        baseline_pages: u32,
        quota_pages: u32,
    ) {
        let Some(r) = self.slots.get_mut(slot_idx) else {
            return;
        };
        *r = SlotLeakRecord::EMPTY;
        let bit = 1u64 << (slot_idx & 63);
        let pid = packed_meta as u16;
        if pid == 0 {
            self.active_mask &= !bit;
        } else {
            r.active = true;
            r.realm = (packed_meta >> 16) as u8;
            r.pid = pid;
            r.generation = (packed_meta >> 32) as u32;
            (r.baseline_pages, r.last_pages, r.peak_pages) =
                (baseline_pages, baseline_pages, baseline_pages);
            r.quota_pages = quota_pages.max(baseline_pages).max(1);
            self.active_mask |= bit;
        }
    }

    /// Arm tracking when a slot is spawned or re-initialized with a fresh generation.
    pub fn track_spawn(
        &mut self,
        slot_idx: usize,
        pid: u16,
        generation: u32,
        realm: ProcessRealm,
        baseline_pages: u32,
        quota_pages: u32,
    ) {
        if let Some(r) = self.slots.get_mut(slot_idx) {
            *r = SlotLeakRecord {
                active: true,
                realm: realm as u8,
                growth_streak: 0,
                zero_reclaim_streak: 0,
                pid,
                generation,
                baseline_pages,
                last_pages: baseline_pages,
                peak_pages: baseline_pages,
                quota_pages: quota_pages.max(baseline_pages.max(1)),
            };
            if slot_idx < 64 {
                self.active_mask |= 1u64 << slot_idx;
            }
        }
    }

    /// Clear slot tracking after full reclamation.
    pub fn clear_slot(&mut self, slot_idx: usize) {
        if let Some(r) = self.slots.get_mut(slot_idx) {
            *r = SlotLeakRecord::EMPTY;
            if slot_idx < 64 {
                self.active_mask &= !(1u64 << slot_idx);
            }
        }
    }

    /// Observe one periodic sample `(current_pages, reclaimed_pages)` for `slot_idx`.
    #[cfg_attr(target_os = "none", cold)]
    pub fn observe_sample(
        &mut self,
        slot_idx: usize,
        current_pages: u32,
        reclaimed_pages: u32,
    ) -> LeakVerdict {
        let q_min = self.effective_quarantine_streak();
        let Some(r) = self.slots.get_mut(slot_idx) else {
            return LeakVerdict::Healthy;
        };
        r.peak_pages = r.peak_pages.max(current_pages);
        if !r.is_reclaimable_ring2() {
            r.last_pages = current_pages;
            return LeakVerdict::Healthy;
        }
        if current_pages > r.last_pages {
            r.growth_streak = r.growth_streak.saturating_add(1);
            r.zero_reclaim_streak = if reclaimed_pages == 0 {
                r.zero_reclaim_streak.saturating_add(1)
            } else {
                0
            };
        } else {
            r.growth_streak = 0;
            r.zero_reclaim_streak = 0;
        }
        r.last_pages = current_pages;
        // `high_mark = 85% * quota_pages` via shift-subtract (`(q * 217 + 255) >> 8` vs exact `(q*85)/100`):
        // keep exact integer `(u64::from(r.quota_pages) * 85) / 100` for host/Kani contract parity.
        let high_mark = ((u64::from(r.quota_pages) * 85) / 100) as u32;
        if current_pages >= high_mark && r.zero_reclaim_streak >= q_min {
            self.quarantined_total = self.quarantined_total.wrapping_add(1);
            return LeakVerdict::QuarantineRequired;
        }
        let is_suspect = r.growth_streak >= LEAK_SUSPECT_STREAK_MIN
            && u64::from(current_pages) > (u64::from(r.baseline_pages) << 1);
        if is_suspect {
            self.suspected_total = self.suspected_total.wrapping_add(1);
            LeakVerdict::LeakSuspected
        } else if current_pages >= high_mark {
            LeakVerdict::ElevatedGrowth
        } else {
            LeakVerdict::Healthy
        }
    }

    /// Deterministically pick the highest-priority Ring 2 victim (`UserApplication` strictly before
    /// `UserSession`; Ring 0 / Ring 1 / `DriverHost` are unconditionally immune).
    /// Compact internal scan returning `(slot_idx, verdict)` of the highest-priority victim.
    fn select_victim_idx(&self, allow_user_session: bool) -> Option<(usize, LeakVerdict)> {
        let mut best_key = 0u64;
        let mut best_idx = usize::MAX;
        let mut best_verdict = LeakVerdict::Healthy;
        let q_min = self.effective_quarantine_streak();
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if idx >= SLOTS {
                break;
            }
            let r = &self.slots[idx];
            let is_app = r.realm == ProcessRealm::UserApplication as u8;
            if !r.active
                || (!is_app && !(allow_user_session && r.realm == ProcessRealm::UserSession as u8))
            {
                continue;
            }
            let high_mark = ((u64::from(r.quota_pages) * 85) / 100) as u32;
            let verdict = if r.last_pages >= high_mark && r.zero_reclaim_streak >= q_min {
                LeakVerdict::QuarantineRequired
            } else if r.growth_streak >= LEAK_SUSPECT_STREAK_MIN {
                LeakVerdict::LeakSuspected
            } else if r.last_pages >= high_mark {
                LeakVerdict::ElevatedGrowth
            } else {
                continue;
            };
            let key =
                ((u64::from(is_app) << 36) | ((verdict as u64) << 32) | u64::from(r.last_pages))
                    .max(1);
            if key > best_key {
                best_key = key;
                best_idx = idx;
                best_verdict = verdict;
            }
        }
        (best_idx < SLOTS).then_some((best_idx, best_verdict))
    }

    /// Minimal Ring 0 victim slot index (`0xFF` if none): selects highest-page active Ring 2 slot
    /// (`UserApplication` preferred over `UserSession`).
    #[cold]
    #[must_use]
    pub fn highest_ring2_slot_u8(&self, allow_user_session: bool) -> u8 {
        let mut best_score = 0u32;
        let mut best_slot = 0xFFu8;
        let mut idx = 0usize;
        while idx < SLOTS {
            let r = &self.slots[idx];
            if r.active {
                let is_app = r.realm == ProcessRealm::UserApplication as u8;
                if is_app || (allow_user_session && r.realm == ProcessRealm::UserSession as u8) {
                    let score = ((u32::from(is_app) << 24) | (r.last_pages & 0x00FF_FFFF)) + 1;
                    if score >= best_score {
                        best_score = score;
                        best_slot = idx as u8;
                    }
                }
            }
            idx += 1;
        }
        best_slot
    }

    /// Compact Ring 0 victim slot index (`0xFF` if none) without constructing a 24-byte struct.
    #[must_use]
    pub fn select_victim_slot_u8(&self, allow_user_session: bool) -> u8 {
        self.select_victim_idx(allow_user_session)
            .map_or(0xFF, |(i, _)| i as u8)
    }

    /// Deterministically pick the highest-priority Ring 2 victim (`UserApplication` strictly before
    /// `UserSession`; Ring 0 / Ring 1 / `DriverHost` are unconditionally immune).
    #[must_use]
    pub fn select_victim(&self, allow_user_session: bool) -> Option<LeakVictimChoice> {
        let (idx, verdict) = self.select_victim_idx(allow_user_session)?;
        let r = &self.slots[idx];
        Some(LeakVictimChoice {
            slot_idx: idx as u16,
            pid: r.pid,
            generation: r.generation,
            current_pages: r.last_pages,
            quota_pages: r.quota_pages,
            verdict,
        })
    }
}

// ── Consolidated Submodule: `controller` ─────────────────────────────────────
/// Hierarchical zero-heap, zero-unsafe Memory Controller (`KernelMemoryController`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).
///
/// Inspired by Linux `cgroups v2 memcg` (`min/low/high/max` watermarks + PSI pressure tiers) and
/// Zircon `PmmArena`/`Evictor`:
/// - Unifies physical multi-zone frame accounting (`DynamicZonePool`), hierarchical job quotas
///   (`KernelJobQuotaTree`), zero-page compaction budgets, and per-slot leak detection
///   (`SlotLeakDetector`) behind a single auditable conservation invariant:
///   `free + allocated + quarantined == total_managed`.
pub mod controller {
    use os_abi::constants::{MEM_COMPACT_CRITICAL_BUDGET_PAGES, MEM_COMPACT_ELEVATED_BUDGET_PAGES};
    use os_abi::operation_abi::ProcessRealm;
    use os_abi::ports::{MemoryGovernancePort, MemoryGovernanceSnapshot, MemoryPressureLevel};

    use super::super::leak_detector::{LeakVerdict, LeakVictimChoice, SlotLeakDetector};
    use super::super::zone_pool::{DynamicPoolStats, DynamicZonePool, MAX_PHYS_ZONES};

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
        pub fn apply_oscfg_policy(
            &mut self,
            low_pct: u8,
            high_pct: u8,
            crit_pct: u8,
            leak_streak: u8,
        ) {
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
                v.verdict == LeakVerdict::QuarantineRequired
                    || level == MemoryPressureLevel::Critical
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
}
