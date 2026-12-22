//! EEVDF-Lite weight tables, reciprocal virtual-time scaling, and explicit task profile/state
//! types (`#![no_std]`, `#![forbid(unsafe_code)]`).

pub const NICE_LEVELS: usize = 40;
pub const NICE_ZERO_IDX: u8 = 20;
pub const MIN_SLICE_TICKS: u32 = 1;

pub const NICE_WEIGHT_LUT: [u32; NICE_LEVELS] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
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
pub(super) const fn vtime_diff(a: u64, b: u64) -> i64 {
    (a as i64).wrapping_sub(b as i64)
}

/// Bit-exact cached fixed-point reciprocal (`floor(2^(64+s) / d)`) eliminating 64-bit `idiv`
/// on steady-state EEVDF `pick_next()` / `avg_vruntime()` hot paths (`0` float, `0` ULP error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CachedWeightRecip {
    pub(super) weight: u64,
    pub(super) recip: u64,
    pub(super) shift: u8,
}

impl CachedWeightRecip {
    pub(super) const EMPTY: Self = Self {
        weight: 0,
        recip: 0,
        shift: 0,
    };

    /// Refresh reciprocal only on `weight` miss (cold path; steady-state ticks hit in 0 div).
    #[cold]
    #[inline(never)]
    pub(super) fn refresh(&mut self, weight: u64) {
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
    pub(super) const fn div_i64_exact(self, num: i64) -> i64 {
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

impl<const MAX_TCBS: usize> super::eevdf::EevdfRunQueue<MAX_TCBS> {
    #[cold]
    pub(super) fn recompute_min_vruntime_full(&mut self) {
        let mut has_any = false;
        let mut new_min = 0u64;
        if self.current_tcb != super::runqueue::NO_TCB {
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
    pub(super) fn fallback_earliest_vdl(&self, mut scan: u64, min_vr: u64) -> (u16, u64) {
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
        if prev == super::runqueue::NO_TCB {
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
        self.current_tcb = super::runqueue::NO_TCB;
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
        if idx >= MAX_TCBS || usize::from(nice_idx) >= NICE_LEVELS || slice_ticks < MIN_SLICE_TICKS
        {
            return Err(os_abi::error::KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.queued_mask & bit) != 0 {
            return Err(os_abi::error::KernelErrorCode::InvalidRequest);
        }
        if self.current_tcb == tcb_idx {
            self.current_tcb = super::runqueue::NO_TCB;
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
