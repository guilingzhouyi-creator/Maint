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
    #[cfg_attr(target_os = "none", inline(never))]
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
    #[cfg_attr(target_os = "none", inline(never))]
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
