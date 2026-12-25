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

/// Fixed-capacity zero-heap per-slot leak detector (`SLOTS <= 64`, `.bss`-safe).
#[derive(Debug, Clone)]
pub struct SlotLeakDetector<const SLOTS: usize = 16> {
    slots: [SlotLeakRecord; SLOTS],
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
            suspected_total: 0,
            quarantined_total: 0,
        }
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
        }
    }

    /// Clear slot tracking after full reclamation.
    pub fn clear_slot(&mut self, slot_idx: usize) {
        if let Some(r) = self.slots.get_mut(slot_idx) {
            *r = SlotLeakRecord::EMPTY;
        }
    }

    /// Observe one periodic sample `(current_pages, reclaimed_pages)` for `slot_idx`.
    pub fn observe_sample(
        &mut self,
        slot_idx: usize,
        current_pages: u32,
        reclaimed_pages: u32,
    ) -> LeakVerdict {
        let Some(r) = self.slots.get_mut(slot_idx) else {
            return LeakVerdict::Healthy;
        };
        if !r.is_reclaimable_ring2() {
            r.last_pages = current_pages;
            r.peak_pages = r.peak_pages.max(current_pages);
            return LeakVerdict::Healthy;
        }
        if current_pages > r.last_pages {
            r.growth_streak = r.growth_streak.saturating_add(1);
            if reclaimed_pages == 0 {
                r.zero_reclaim_streak = r.zero_reclaim_streak.saturating_add(1);
            } else {
                r.zero_reclaim_streak = 0;
            }
        } else {
            r.growth_streak = 0;
            r.zero_reclaim_streak = 0;
        }
        r.last_pages = current_pages;
        r.peak_pages = r.peak_pages.max(current_pages);

        let high_mark = r.quota_pages.saturating_mul(85) / 100;
        if current_pages >= high_mark && r.zero_reclaim_streak >= LEAK_QUARANTINE_STREAK_MIN {
            self.quarantined_total = self.quarantined_total.saturating_add(1);
            LeakVerdict::QuarantineRequired
        } else if r.growth_streak >= LEAK_SUSPECT_STREAK_MIN
            && current_pages > r.baseline_pages.saturating_mul(2)
        {
            self.suspected_total = self.suspected_total.saturating_add(1);
            LeakVerdict::LeakSuspected
        } else if current_pages >= high_mark {
            LeakVerdict::ElevatedGrowth
        } else {
            LeakVerdict::Healthy
        }
    }

    /// Deterministically pick the highest-priority Ring 2 victim (`UserApplication` strictly before
    /// `UserSession`; Ring 0 / Ring 1 / `DriverHost` are unconditionally immune).
    #[must_use]
    pub fn select_victim(&self, allow_user_session: bool) -> Option<LeakVictimChoice> {
        let mut best: Option<(u8, u32, LeakVictimChoice)> = None;
        for (idx, r) in self.slots.iter().enumerate() {
            if !r.is_reclaimable_ring2() {
                continue;
            }
            let is_app = r.realm == ProcessRealm::UserApplication as u8;
            if !is_app && !allow_user_session {
                continue;
            }
            let high_mark = r.quota_pages.saturating_mul(85) / 100;
            let verdict = if r.last_pages >= high_mark
                && r.zero_reclaim_streak >= LEAK_QUARANTINE_STREAK_MIN
            {
                LeakVerdict::QuarantineRequired
            } else if r.growth_streak >= LEAK_SUSPECT_STREAK_MIN {
                LeakVerdict::LeakSuspected
            } else if r.last_pages >= high_mark {
                LeakVerdict::ElevatedGrowth
            } else {
                continue;
            };
            // Priority key: (is_app << 4) | verdict, tie-broken by largest current_pages.
            let prio = (u8::from(is_app) << 4) | (verdict as u8);
            let cand = LeakVictimChoice {
                slot_idx: idx as u16,
                pid: r.pid,
                generation: r.generation,
                current_pages: r.last_pages,
                quota_pages: r.quota_pages,
                verdict,
            };
            let better = match best {
                None => true,
                Some((bp, bpg, _)) => prio > bp || (prio == bp && r.last_pages > bpg),
            };
            if better {
                best = Some((prio, r.last_pages, cand));
            }
        }
        best.map(|(_, _, c)| c)
    }
}
