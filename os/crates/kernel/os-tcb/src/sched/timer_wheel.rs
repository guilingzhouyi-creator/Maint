//! O(1) 4-level bitmap hierarchical timer wheel (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, zero ABA cancellation, monotonic tick advancement, bounded worst-case work).

use os_abi::async_abi::{
    KERN_TIMER_WHEEL_LEVELS, KERN_TIMER_WHEEL_MAX_SPAN_TICKS, KERN_TIMER_WHEEL_SLOTS_PER_LEVEL,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

const SLOT_NONE: u16 = u16::MAX;
const L0_SPAN: u64 = 64;
const L1_SPAN: u64 = 64 * 64;
const L2_SPAN: u64 = 64 * 64 * 64;

/// Generational zero-ABA timer handle returned by [`HierarchicalTimerWheel::arm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimerHandle {
    pub slot: u16,
    pub generation: u32,
}

impl TimerHandle {
    pub const INVALID: Self = Self {
        slot: SLOT_NONE,
        generation: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.slot != SLOT_NONE && self.generation != 0
    }
}

/// Expired timer record emitted by [`HierarchicalTimerWheel::advance_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpiredTimer {
    pub handle: TimerHandle,
    pub owner_domain_id: u32,
    pub deadline_tick: u64,
    pub notif_token: u64,
}

/// 4-level × 64-slot bitmap DOD SoA hierarchical timer wheel (`1 <= MAX_TIMERS <= 64`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct HierarchicalTimerWheel<const MAX_TIMERS: usize = 64> {
    now_tick: u64,
    active_mask: u64,
    level_bitmaps: [u64; KERN_TIMER_WHEEL_LEVELS],
    bucket_masks: [[u64; KERN_TIMER_WHEEL_SLOTS_PER_LEVEL]; KERN_TIMER_WHEEL_LEVELS],
    deadlines: [u64; MAX_TIMERS],
    notif_tokens: [u64; MAX_TIMERS],
    owner_domains: [u32; MAX_TIMERS],
    generations: [u32; MAX_TIMERS],
    // Packs `(level << 8) | slot` for O(1) cancel removal.
    bucket_loc: [u16; MAX_TIMERS],
}

impl<const MAX_TIMERS: usize> Default for HierarchicalTimerWheel<MAX_TIMERS> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const MAX_TIMERS: usize> HierarchicalTimerWheel<MAX_TIMERS> {
    #[must_use]
    pub const fn new(initial_tick: u64) -> Self {
        assert!(MAX_TIMERS > 0 && MAX_TIMERS <= 64);
        Self {
            now_tick: initial_tick,
            active_mask: 0,
            level_bitmaps: [0u64; KERN_TIMER_WHEEL_LEVELS],
            bucket_masks: [[0u64; KERN_TIMER_WHEEL_SLOTS_PER_LEVEL]; KERN_TIMER_WHEEL_LEVELS],
            deadlines: [0u64; MAX_TIMERS],
            notif_tokens: [0u64; MAX_TIMERS],
            owner_domains: [0u32; MAX_TIMERS],
            generations: [0u32; MAX_TIMERS],
            bucket_loc: [SLOT_NONE; MAX_TIMERS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn now_tick(&self) -> u64 {
        self.now_tick
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// O(1) bitmap query returning the exact earliest armed deadline tick across all 4 wheel levels
    /// (scans at most 4 `u64` level bitmaps, enabling exact Ring 0 Tickless / TSC-Deadline sleeps).
    #[must_use]
    pub fn next_expiry_tick(&self) -> Option<u64> {
        if self.active_mask == 0 {
            return None;
        }
        let mut best: Option<u64> = None;
        for level in 0..KERN_TIMER_WHEEL_LEVELS {
            let lmap = self.level_bitmaps[level];
            if lmap == 0 {
                continue;
            }
            let cur_slot = ((self.now_tick >> (level * 6)) & 63) as u32;
            let dist = lmap.rotate_right(cur_slot).trailing_zeros();
            let slot = ((cur_slot + dist) & 63) as usize;
            let mut bmask = self.bucket_masks[level][slot];
            while bmask != 0 {
                let idx = bmask.trailing_zeros() as usize;
                bmask &= bmask - 1;
                let dl = self.deadlines[idx];
                best = Some(match best {
                    Some(cur) if cur <= dl => cur,
                    _ => dl,
                });
            }
        }
        best
    }

    #[inline]
    const fn compute_bucket(now: u64, deadline: u64) -> Result<(usize, usize), KernelErrorCode> {
        if deadline <= now {
            return Ok((0, (now & 63) as usize));
        }
        let delta = deadline - now;
        if delta < L0_SPAN {
            Ok((0, (deadline & 63) as usize))
        } else if delta < L1_SPAN {
            Ok((1, ((deadline >> 6) & 63) as usize))
        } else if delta < L2_SPAN {
            Ok((2, ((deadline >> 12) & 63) as usize))
        } else if delta < KERN_TIMER_WHEEL_MAX_SPAN_TICKS {
            Ok((3, ((deadline >> 18) & 63) as usize))
        } else {
            Err(KernelErrorCode::InvalidField)
        }
    }

    #[inline]
    fn insert_into_bucket(&mut self, idx: usize, level: usize, slot: usize) {
        let bit = 1u64 << idx;
        self.bucket_masks[level][slot] |= bit;
        self.level_bitmaps[level] |= 1u64 << slot;
        self.bucket_loc[idx] = ((level as u16) << 8) | (slot as u16);
    }

    #[inline]
    fn unlink_from_bucket(&mut self, idx: usize) {
        let loc = self.bucket_loc[idx];
        if loc == SLOT_NONE {
            return;
        }
        let level = (loc >> 8) as usize;
        let slot = (loc & 0xFF) as usize;
        let bit = 1u64 << idx;
        self.bucket_masks[level][slot] &= !bit;
        if self.bucket_masks[level][slot] == 0 {
            self.level_bitmaps[level] &= !(1u64 << slot);
        }
        self.bucket_loc[idx] = SLOT_NONE;
    }

    /// Arm a new timer in O(1) time. Rejects zero domain/token, capacity exhaustion, or span overflow.
    pub fn arm(
        &mut self,
        owner_domain_id: u32,
        deadline_tick: u64,
        notif_token: u64,
    ) -> Result<TimerHandle, KernelErrorCode> {
        if owner_domain_id == 0 || notif_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let (level, slot) = Self::compute_bucket(self.now_tick, deadline_tick)?;
        let free = (!self.active_mask) & valid_mask_u64(MAX_TIMERS);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = free.trailing_zeros() as usize;
        let next_gen = self.generations[idx].wrapping_add(1);
        let gen_val = if next_gen == 0 { 1 } else { next_gen };
        self.generations[idx] = gen_val;
        self.deadlines[idx] = deadline_tick;
        self.notif_tokens[idx] = notif_token;
        self.owner_domains[idx] = owner_domain_id;
        self.active_mask |= 1u64 << idx;
        self.insert_into_bucket(idx, level, slot);
        Ok(TimerHandle {
            slot: idx as u16,
            generation: gen_val,
        })
    }

    /// Cancel an armed timer in O(1) time with strict generation & owner-domain verification.
    pub fn cancel(
        &mut self,
        handle: TimerHandle,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= MAX_TIMERS || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.active_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if self.owner_domains[idx] != caller_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.unlink_from_bucket(idx);
        self.active_mask &= !bit;
        self.owner_domains[idx] = 0;
        self.notif_tokens[idx] = 0;
        Ok(())
    }

    /// Cascade-cancel every armed timer owned by `domain_id` during domain teardown.
    pub fn cancel_by_domain(&mut self, domain_id: u32) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut mask = self.active_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.owner_domains[idx] == domain_id {
                self.unlink_from_bucket(idx);
                self.active_mask &= !(1u64 << idx);
                self.owner_domains[idx] = 0;
                self.notif_tokens[idx] = 0;
                removed += 1;
            }
        }
        removed
    }

    fn cascade_level(&mut self, level: usize, slot: usize, cur_tick: u64) {
        let mut mask = self.bucket_masks[level][slot];
        if mask == 0 {
            return;
        }
        self.bucket_masks[level][slot] = 0;
        self.level_bitmaps[level] &= !(1u64 << slot);
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            self.bucket_loc[idx] = SLOT_NONE;
            let dl = self.deadlines[idx];
            if let Ok((new_lvl, new_slot)) = Self::compute_bucket(cur_tick, dl) {
                self.insert_into_bucket(idx, new_lvl, new_slot);
            }
        }
    }

    fn fire_index(&mut self, idx: usize) -> ExpiredTimer {
        self.unlink_from_bucket(idx);
        self.active_mask &= !(1u64 << idx);
        let expired = ExpiredTimer {
            handle: TimerHandle {
                slot: idx as u16,
                generation: self.generations[idx],
            },
            owner_domain_id: self.owner_domains[idx],
            deadline_tick: self.deadlines[idx],
            notif_token: self.notif_tokens[idx],
        };
        self.owner_domains[idx] = 0;
        self.notif_tokens[idx] = 0;
        expired
    }

    /// Advance the wheel monotonically to `target_tick`, emitting due timers (up to `out.len()`).
    /// When `out` reaches capacity before all due timers are drained, remaining due timers stay
    /// armed and reachable on the next call (never dropped or stranded behind `now_tick`).
    pub fn advance_to(&mut self, target_tick: u64, out: &mut [ExpiredTimer]) -> usize {
        if target_tick < self.now_tick {
            return 0;
        }
        if self.active_mask == 0 {
            self.now_tick = target_tick;
            return 0;
        }
        if out.is_empty() {
            return 0;
        }
        let delta = target_tick - self.now_tick;
        let mut emitted = 0usize;

        if delta <= L0_SPAN {
            let mut t = self.now_tick;
            loop {
                let s0 = (t & 63) as usize;
                if s0 == 0 {
                    let s1 = ((t >> 6) & 63) as usize;
                    self.cascade_level(1, s1, t);
                    if s1 == 0 {
                        let s2 = ((t >> 12) & 63) as usize;
                        self.cascade_level(2, s2, t);
                        if s2 == 0 {
                            let s3 = ((t >> 18) & 63) as usize;
                            self.cascade_level(3, s3, t);
                        }
                    }
                }
                if (self.level_bitmaps[0] & (1u64 << s0)) != 0 {
                    let mut mask = self.bucket_masks[0][s0];
                    while mask != 0 {
                        let idx = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        if self.deadlines[idx] <= target_tick {
                            if emitted >= out.len() {
                                self.now_tick = t;
                                return emitted;
                            }
                            out[emitted] = self.fire_index(idx);
                            emitted += 1;
                        }
                    }
                }
                if t == target_tick {
                    break;
                }
                t += 1;
            }
            self.now_tick = target_tick;
            return emitted;
        }

        // Large jump (> 64 ticks): bounded O(active_timers <= 64) fire + exact re-bucket.
        // Any due timer exceeding `out.len()` is re-bucketed into current L0 slot `target_tick & 63`
        // so the subsequent `advance_to(target_tick, ...)` drains it immediately with zero loss.
        self.now_tick = target_tick;
        let due_slot = (target_tick & 63) as usize;
        let mut mask = self.active_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let dl = self.deadlines[idx];
            if dl <= target_tick {
                if emitted < out.len() {
                    out[emitted] = self.fire_index(idx);
                    emitted += 1;
                } else {
                    self.unlink_from_bucket(idx);
                    self.insert_into_bucket(idx, 0, due_slot);
                }
            } else {
                self.unlink_from_bucket(idx);
                if let Ok((lvl, slot)) = Self::compute_bucket(target_tick, dl) {
                    self.insert_into_bucket(idx, lvl, slot);
                }
            }
        }
        emitted
    }
}

// ── Consolidated Submodule: `eevdf_types` ─────────────────────────────────────
/// EEVDF-Lite weight tables, reciprocal virtual-time scaling, and explicit task profile/state
/// types (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod eevdf_types {
    pub const NICE_LEVELS: usize = 40;
    pub const NICE_ZERO_IDX: u8 = 20;
    pub const MIN_SLICE_TICKS: u32 = 1;

    pub const NICE_WEIGHT_LUT: [u32; NICE_LEVELS] = [
        88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100,
        4904, 3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172,
        137, 110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
    ];

    const VTIME_SHIFT: u32 = 22;

    const fn build_inv_weight_lut() -> [u32; NICE_LEVELS] {
        let mut lut = [0u32; NICE_LEVELS];
        let mut i = 0usize;
        while i < NICE_LEVELS {
            let v = (1024u64 << VTIME_SHIFT) / (NICE_WEIGHT_LUT[i] as u64);
            assert!(v <= u32::MAX as u64);
            lut[i] = v as u32;
            i += 1;
        }
        lut
    }

    /// Compact 160 B (2.5 cache lines) reciprocal LUT; max entry `286_331_153 < 2^29 < u32::MAX`.
    static INV_WEIGHT_MUL_LUT: [u32; NICE_LEVELS] = build_inv_weight_lut();

    #[inline(always)]
    pub(in super::super) const fn vtime_diff(a: u64, b: u64) -> i64 {
        (a as i64).wrapping_sub(b as i64)
    }

    /// Bit-exact cached fixed-point reciprocal (`floor(2^(64+s) / d)`) eliminating 64-bit `idiv`
    /// on steady-state EEVDF `pick_next()` / `avg_vruntime()` hot paths (`0` float, `0` ULP error).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super) struct CachedWeightRecip {
        pub(in super::super) weight: u64,
        pub(in super::super) recip: u64,
        pub(in super::super) shift: u8,
    }

    impl CachedWeightRecip {
        pub(in super::super) const EMPTY: Self = Self {
            weight: 0,
            recip: 0,
            shift: 0,
        };

        /// Refresh reciprocal only on `weight` miss (cold path; steady-state ticks hit in 0 div).
        #[cold]
        #[inline(never)]
        pub(in super::super) fn refresh(&mut self, weight: u64) {
            self.weight = weight;
            if weight <= 1 || weight.is_power_of_two() {
                self.recip = 0;
                self.shift = weight.trailing_zeros() as u8;
                return;
            }
            let s = (63 - weight.leading_zeros()) as u8;
            self.recip = ((1u128 << (64 + u32::from(s))) / u128::from(weight)) as u64;
            self.shift = s;
        }

        /// Exact truncation-toward-zero division `num / self.weight` using 1 widening multiply
        /// (zero hardware `idiv` on cache hit or power-of-two `weight`).
        #[inline(always)]
        pub(in super::super) const fn div_i64_exact(self, num: i64) -> i64 {
            if num == 0 || self.weight <= 1 {
                return num;
            }
            let abs_n = num.unsigned_abs();
            let q = if self.recip == 0 {
                abs_n >> self.shift
            } else {
                let mut est =
                    (((abs_n as u128) * (self.recip as u128)) >> (64 + (self.shift as u32))) as u64;
                if abs_n - est * self.weight >= self.weight {
                    est += 1;
                }
                est
            };
            if num < 0 {
                (q as i64).wrapping_neg()
            } else {
                q as i64
            }
        }
    }

    /// Scale real execution ticks into virtual time using compile-time reciprocal multiply (0 div).
    #[inline(always)]
    #[must_use]
    pub fn scale_vruntime_delta(real_ticks: u64, nice_idx: u8) -> u64 {
        let idx = (nice_idx as usize).min(NICE_LEVELS - 1);
        let scaled = (u128::from(real_ticks) * u128::from(INV_WEIGHT_MUL_LUT[idx])) >> VTIME_SHIFT;
        (scaled.min(u128::from(u64::MAX)) as u64).max(1)
    }

    /// Capacity-invariant virtual-time scaling for heterogeneous P/E/LP-E cores (`0` division).
    ///
    /// Normalizes execution ticks by `core_cap_1024 / 1024` (`1024` = full P-core, e.g. `576` = E-core,
    /// `384` = LP-E core) so a task running on a slower efficiency core accumulates proportionally less
    /// virtual time and is never penalized for E-core placement.
    #[inline(always)]
    #[must_use]
    pub fn scale_vruntime_delta_cap(real_ticks: u64, nice_idx: u8, core_cap_1024: u16) -> u64 {
        let idx = (nice_idx as usize).min(NICE_LEVELS - 1);
        let cap = u64::from(core_cap_1024.clamp(1, 1024));
        // `cap <= 1024` (11b) * `INV_WEIGHT_MUL_LUT[idx] <= 286_331_153` (29b) <= 2^40 < u64::MAX:
        // single 64-bit mul + single 64x64->128 widening mul (0 overflow, 0 division).
        let weight_cap = cap * u64::from(INV_WEIGHT_MUL_LUT[idx]);
        let scaled = (u128::from(real_ticks) * u128::from(weight_cap)) >> (VTIME_SHIFT + 10);
        (scaled.min(u128::from(u64::MAX)) as u64).max(1)
    }

    /// Explicit per-task Band-1 scheduling profile.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EevdfTaskSpec {
        pub tcb_idx: u16,
        pub nice_idx: u8,
        pub slice_ticks: u32,
    }

    /// Explicit three-state task lifecycle inside [`super::eevdf::EevdfRunQueue`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EevdfTaskState {
        Dormant,
        Queued,
        Running,
    }

    /// Snapshot of a task's virtual timing for telemetry, debugging, and verification.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EevdfTaskSnapshot {
        pub state: EevdfTaskState,
        pub vruntime: u64,
        pub vdeadline: u64,
        pub slice_ticks: u32,
        pub nice_idx: u8,
        pub eligible_now: bool,
    }

    /// Dispatch result emitted by [`super::eevdf::DualBandScheduler::pick_next`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DualBandPick {
        RtMcs { tcb_idx: u16, prio: u8 },
        FairEevdf { tcb_idx: u16, vdeadline: u64 },
    }

    impl<const MAX_TCBS: usize> super::super::eevdf::EevdfRunQueue<MAX_TCBS> {
        #[cold]
        pub(in super::super) fn recompute_min_vruntime_full(&mut self) {
            let mut has_any = false;
            let mut new_min = 0u64;
            if self.current_tcb != super::super::runqueue::NO_TCB {
                let cur = usize::from(self.current_tcb);
                if cur < MAX_TCBS {
                    new_min = self.vruntimes[cur];
                    has_any = true;
                }
            }
            let mut scan = self.queued_mask;
            while scan != 0 {
                let i = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let vr = self.vruntimes[i];
                if !has_any || vtime_diff(vr, new_min) < 0 {
                    new_min = vr;
                    has_any = true;
                }
            }
            if has_any {
                self.shift_min_vruntime(new_min);
            }
        }

        #[must_use]
        pub const fn inspect_task(&self, tcb_idx: u16) -> Option<EevdfTaskSnapshot> {
            let idx = tcb_idx as usize;
            if idx >= MAX_TCBS {
                return None;
            }
            let vr = self.vruntimes[idx];
            Some(EevdfTaskSnapshot {
                state: self.task_state(tcb_idx),
                vruntime: vr,
                vdeadline: self.vdeadlines[idx],
                slice_ticks: self.slice_ticks[idx],
                nice_idx: self.nice_indices[idx],
                eligible_now: self.is_vruntime_eligible(vr),
            })
        }

        #[cold]
        pub(in super::super) fn fallback_earliest_vdl(
            &self,
            mut scan: u64,
            min_vr: u64,
        ) -> (u16, u64) {
            let mut best_idx = scan.trailing_zeros() as u16;
            let mut best_rel = i64::MAX;
            while scan != 0 {
                let i = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let vd = vtime_diff(self.vdeadlines[i], min_vr);
                if vd <= best_rel {
                    best_rel = vd;
                    best_idx = i as u16;
                }
            }
            (best_idx, min_vr.wrapping_add(best_rel as u64))
        }

        /// Block the currently running task while preserving its bounded virtual lag
        /// `vlag = clamp(avg_vruntime - vruntime, -vslice, +vslice)` (Linux 6.6+ EEVDF semantics)
        /// so interactive tasks yielding early keep low-latency wake priority without starving peers.
        pub fn block_current_preserve_lag(&mut self) -> Option<(u16, i64)> {
            let prev = self.current_tcb;
            if prev == super::super::runqueue::NO_TCB {
                return None;
            }
            let idx = usize::from(prev);
            let clamped_lag = if idx < MAX_TCBS {
                let avg = self.avg_vruntime();
                let raw_lag = vtime_diff(avg, self.vruntimes[idx]);
                let limit = self.vslices[idx].min(i64::MAX as u64) as i64;
                let lag = raw_lag.clamp(-limit, limit);
                self.saved_vlag[idx] = lag;
                lag
            } else {
                0
            };
            self.current_tcb = super::super::runqueue::NO_TCB;
            self.recompute_min_vruntime_full();
            Some((prev, clamped_lag))
        }

        /// Wake and enqueue a previously blocked task applying its bounded saved `vlag`
        /// (`vr = avg_vruntime - clamped_lag`), preserving positive lag even when `vr < min_vruntime`
        /// so interactive wakers preempt CPU-bound peers while keeping `min_vruntime` monotonic.
        pub fn wake_enqueue_with_lag(
            &mut self,
            tcb_idx: u16,
            nice_idx: u8,
            slice_ticks: u32,
        ) -> Result<u64, os_abi::error::KernelErrorCode> {
            let idx = usize::from(tcb_idx);
            if idx >= MAX_TCBS
                || usize::from(nice_idx) >= NICE_LEVELS
                || slice_ticks < MIN_SLICE_TICKS
            {
                return Err(os_abi::error::KernelErrorCode::InvalidField);
            }
            let bit = 1u64 << idx;
            if (self.queued_mask & bit) != 0 {
                return Err(os_abi::error::KernelErrorCode::InvalidRequest);
            }
            if self.current_tcb == tcb_idx {
                self.current_tcb = super::super::runqueue::NO_TCB;
            }
            let avg = self
                .min_vruntime
                .wrapping_add(self.avg_vruntime_fast_rel() as u64);
            let vslice = scale_vruntime_delta(u64::from(slice_ticks), nice_idx);
            let limit = vslice.min(i64::MAX as u64) as i64;
            let lag = self.saved_vlag[idx].clamp(-limit, limit);
            self.saved_vlag[idx] = 0;
            let vr = avg.wrapping_sub(lag as u64);
            let w = u64::from(NICE_WEIGHT_LUT[usize::from(nice_idx)]);
            let vdiff = vtime_diff(vr, self.min_vruntime);
            self.queued_mask |= bit;
            self.vruntimes[idx] = vr;
            self.vdeadlines[idx] = vr.wrapping_add(vslice);
            self.vslices[idx] = vslice;
            self.slice_ticks[idx] = slice_ticks;
            self.nice_indices[idx] = nice_idx;
            self.total_weight = self.total_weight.saturating_add(w);
            self.weighted_vdiff_sum = self
                .weighted_vdiff_sum
                .saturating_add(vdiff.saturating_mul(w as i64));
            Ok(self.vdeadlines[idx])
        }

        /// Steal one affinity-compatible eligible task from `self` into `dst` (donor keeps >= 1 task),
        /// conserving `vlag = avg_vruntime - vruntime` across independent per-CPU virtual clocks.
        pub fn try_steal_eligible_to<F>(
            &mut self,
            dst: &mut Self,
            thief_cpu: u16,
            affinity_masks: &[u64],
            allow: F,
        ) -> Option<u16>
        where
            F: Fn(usize) -> bool,
        {
            if self.queued_mask.count_ones() < 2 || thief_cpu >= 64 {
                return None;
            }
            let cpu_bit = 1u64 << thief_cpu;
            let avg_rel = self.avg_vruntime_fast_rel();
            let min_vr = self.min_vruntime;
            let mut scan = self.queued_mask;
            let mut chosen: Option<usize> = None;
            let mut best_vdl = i64::MAX;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if idx == usize::from(self.current_tcb) {
                    continue;
                }
                if (dst.queued_mask & (1u64 << idx)) != 0 || usize::from(dst.current_tcb) == idx {
                    continue;
                }
                let aff = affinity_masks.get(idx).copied().unwrap_or(u64::MAX);
                if (aff & cpu_bit) == 0 || !allow(idx) {
                    continue;
                }
                let vr_rel = vtime_diff(self.vruntimes[idx], min_vr);
                if vr_rel <= avg_rel {
                    let vd_rel = vtime_diff(self.vdeadlines[idx], min_vr);
                    if vd_rel < best_vdl {
                        best_vdl = vd_rel;
                        chosen = Some(idx);
                    }
                }
            }
            let idx = chosen?;
            let donor_avg = self.min_vruntime.wrapping_add(avg_rel as u64);
            let vlag = vtime_diff(donor_avg, self.vruntimes[idx]);
            let nice = self.nice_indices[idx];
            let slice = self.slice_ticks[idx].max(MIN_SLICE_TICKS);
            self.unlink_queued_slot(idx);
            let dst_avg = dst
                .min_vruntime
                .wrapping_add(dst.avg_vruntime_fast_rel() as u64);
            let rebased_vr = dst_avg.wrapping_sub(vlag as u64);
            if dst
                .enqueue(idx as u16, nice, slice, Some(rebased_vr))
                .is_ok()
            {
                Some(idx as u16)
            } else {
                None
            }
        }
    }
}
