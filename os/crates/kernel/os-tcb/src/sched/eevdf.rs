//! Zero-float DOD SoA EEVDF-Lite virtual-deadline scheduler (`EevdfRunQueue`).
//! Three-state lifecycle (`Dormant` / `Queued` / `Running`) with cached reciprocal
//! `avg_vruntime` (0 steady-state `idiv`) and single-pass branchless SoA scan.

use os_abi::error::KernelErrorCode;

pub use super::dual_band::DualBandScheduler;
use super::eevdf_types::{CachedWeightRecip, vtime_diff};
pub use super::eevdf_types::{
    DualBandPick, EevdfTaskSnapshot, EevdfTaskSpec, EevdfTaskState, MIN_SLICE_TICKS, NICE_LEVELS,
    NICE_WEIGHT_LUT, NICE_ZERO_IDX, scale_vruntime_delta, scale_vruntime_delta_cap,
};
use super::runqueue::NO_TCB;

/// Flat DOD SoA zero-division EEVDF-Lite runqueue (`1 <= MAX_TCBS <= 64`, 64 B aligned, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct EevdfRunQueue<const MAX_TCBS: usize = 64> {
    pub(super) queued_mask: u64,
    pub(super) min_vruntime: u64,
    pub(super) total_weight: u64,
    pub(super) weighted_vdiff_sum: i64,
    pub(super) weight_recip: CachedWeightRecip,
    pub(super) current_tcb: u16,
    _pad: [u16; 3],
    pub(super) vruntimes: [u64; MAX_TCBS],
    pub(super) vdeadlines: [u64; MAX_TCBS],
    pub(super) vslices: [u64; MAX_TCBS],
    pub(super) slice_ticks: [u32; MAX_TCBS],
    pub(super) nice_indices: [u8; MAX_TCBS],
}

const _: () = {
    assert!(core::mem::align_of::<EevdfRunQueue<64>>() == 64);
};

impl<const MAX_TCBS: usize> Default for EevdfRunQueue<MAX_TCBS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TCBS: usize> EevdfRunQueue<MAX_TCBS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(MAX_TCBS > 0 && MAX_TCBS <= 64);
        Self {
            queued_mask: 0,
            min_vruntime: 0,
            total_weight: 0,
            weighted_vdiff_sum: 0,
            weight_recip: CachedWeightRecip::EMPTY,
            current_tcb: NO_TCB,
            _pad: [0; 3],
            vruntimes: [0u64; MAX_TCBS],
            vdeadlines: [0u64; MAX_TCBS],
            vslices: [0u64; MAX_TCBS],
            slice_ticks: [0u32; MAX_TCBS],
            nice_indices: [NICE_ZERO_IDX; MAX_TCBS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn runnable_count(&self) -> usize {
        self.queued_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn min_vruntime(&self) -> u64 {
        self.min_vruntime
    }

    #[inline(always)]
    #[must_use]
    pub const fn current_tcb(&self) -> Option<u16> {
        if self.current_tcb == NO_TCB {
            None
        } else {
            Some(self.current_tcb)
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn avg_vruntime(&self) -> u64 {
        if self.total_weight == 0 || self.weighted_vdiff_sum == 0 {
            return self.min_vruntime;
        }
        let delta = if self.weight_recip.weight == self.total_weight {
            self.weight_recip.div_i64_exact(self.weighted_vdiff_sum)
        } else if self.total_weight.is_power_of_two() {
            let q = (self.weighted_vdiff_sum.unsigned_abs() >> self.total_weight.trailing_zeros())
                as i64;
            if self.weighted_vdiff_sum < 0 {
                q.wrapping_neg()
            } else {
                q
            }
        } else {
            self.weighted_vdiff_sum / (self.total_weight as i64)
        };
        self.min_vruntime.wrapping_add(delta as u64)
    }

    #[inline(always)]
    pub(super) fn avg_vruntime_fast_rel(&mut self) -> i64 {
        if self.total_weight == 0 || self.weighted_vdiff_sum == 0 {
            return 0;
        }
        if self.weight_recip.weight != self.total_weight {
            self.weight_recip.refresh(self.total_weight);
        }
        self.weight_recip.div_i64_exact(self.weighted_vdiff_sum)
    }

    #[inline(always)]
    #[must_use]
    pub const fn task_state(&self, tcb_idx: u16) -> EevdfTaskState {
        let idx = tcb_idx as usize;
        if idx >= MAX_TCBS {
            return EevdfTaskState::Dormant;
        }
        if self.current_tcb == tcb_idx {
            EevdfTaskState::Running
        } else if (self.queued_mask & (1u64 << idx)) != 0 {
            EevdfTaskState::Queued
        } else {
            EevdfTaskState::Dormant
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn vruntime_of(&self, tcb_idx: u16) -> Option<u64> {
        let idx = tcb_idx as usize;
        if idx >= MAX_TCBS {
            return None;
        }
        Some(self.vruntimes[idx])
    }

    /// Zero-division eligibility test: `(vr - min_vr) * total_weight <= weighted_vdiff_sum`.
    #[inline(always)]
    #[must_use]
    pub const fn is_vruntime_eligible(&self, vr: u64) -> bool {
        if self.total_weight == 0 {
            return true;
        }
        let lhs = (vtime_diff(vr, self.min_vruntime) as i128) * (self.total_weight as i128);
        lhs <= (self.weighted_vdiff_sum as i128)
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

    #[inline(always)]
    pub(super) fn shift_min_vruntime(&mut self, candidate_min: u64) {
        let shift = vtime_diff(candidate_min, self.min_vruntime);
        if shift > 0 {
            self.weighted_vdiff_sum = self
                .weighted_vdiff_sum
                .saturating_sub(shift.saturating_mul(self.total_weight as i64));
            self.min_vruntime = candidate_min;
        }
    }

    #[inline]
    pub fn enqueue_task(&mut self, spec: EevdfTaskSpec) -> Result<(), KernelErrorCode> {
        self.enqueue(spec.tcb_idx, spec.nice_idx, spec.slice_ticks, None)
    }

    #[inline]
    pub fn enqueue(
        &mut self,
        tcb_idx: u16,
        nice_idx: u8,
        slice_ticks: u32,
        initial_vruntime: Option<u64>,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || usize::from(nice_idx) >= NICE_LEVELS || slice_ticks < MIN_SLICE_TICKS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.queued_mask & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let was_current = self.current_tcb == tcb_idx;
        if was_current {
            self.current_tcb = NO_TCB;
        }
        let base_v = match initial_vruntime {
            Some(v) => v,
            None => self
                .min_vruntime
                .wrapping_add(self.avg_vruntime_fast_rel() as u64),
        };
        let vr = if vtime_diff(base_v, self.min_vruntime) < 0 {
            self.min_vruntime
        } else {
            base_v
        };
        let vslice = scale_vruntime_delta(u64::from(slice_ticks), nice_idx);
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
        if was_current && vtime_diff(vr, self.min_vruntime) > 0 {
            self.recompute_min_vruntime_full();
        }
        Ok(())
    }

    #[inline]
    pub fn charge_execution(
        &mut self,
        tcb_idx: u16,
        exec_ticks: u64,
    ) -> Result<u64, KernelErrorCode> {
        self.charge_execution_on_core(tcb_idx, exec_ticks, 1024)
    }

    /// Capacity-invariant execution charging for heterogeneous P/E/LP-E cores (`0` div).
    #[inline]
    pub fn charge_execution_on_core(
        &mut self,
        tcb_idx: u16,
        exec_ticks: u64,
        core_cap_1024: u16,
    ) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS || exec_ticks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let nice = self.nice_indices[idx];
        let dv = scale_vruntime_delta_cap(exec_ticks, nice, core_cap_1024);
        let new_vr = self.vruntimes[idx].wrapping_add(dv);
        let vslice = self.vslices[idx].max(1);
        self.vruntimes[idx] = new_vr;
        self.vdeadlines[idx] = new_vr.wrapping_add(vslice);
        if (self.queued_mask & (1u64 << idx)) != 0 {
            let w = u64::from(NICE_WEIGHT_LUT[usize::from(nice)]) as i64;
            self.weighted_vdiff_sum = self
                .weighted_vdiff_sum
                .saturating_add((dv as i64).saturating_mul(w));
        }
        Ok(new_vr)
    }

    /// One-step hot path: charge `exec_ticks` to the running task and re-enqueue it (0 div, O(1)).
    #[inline]
    pub fn finish_quantum_and_requeue(&mut self, exec_ticks: u64) -> Result<u64, KernelErrorCode> {
        self.finish_quantum_on_core(exec_ticks, 1024)
    }

    /// Capacity-invariant quantum completion and requeue for heterogeneous cores (`0` div, `O(1)`).
    #[inline]
    pub fn finish_quantum_on_core(
        &mut self,
        exec_ticks: u64,
        core_cap_1024: u16,
    ) -> Result<u64, KernelErrorCode> {
        if exec_ticks == 0 || self.current_tcb == NO_TCB {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(self.current_tcb);
        let bit = 1u64 << idx;
        if idx >= MAX_TCBS || (self.queued_mask & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let nice = self.nice_indices[idx];
        let dv = scale_vruntime_delta_cap(exec_ticks, nice, core_cap_1024);
        let new_vr = self.vruntimes[idx].wrapping_add(dv);
        let vslice = self.vslices[idx].max(1);
        let w = u64::from(NICE_WEIGHT_LUT[usize::from(nice)]);
        let vdiff = vtime_diff(new_vr, self.min_vruntime);

        self.current_tcb = NO_TCB;
        self.queued_mask |= bit;
        self.vruntimes[idx] = new_vr;
        self.vdeadlines[idx] = new_vr.wrapping_add(vslice);
        self.total_weight = self.total_weight.saturating_add(w);
        self.weighted_vdiff_sum = self
            .weighted_vdiff_sum
            .saturating_add(vdiff.saturating_mul(w as i64));
        Ok(new_vr)
    }

    pub fn block_current(&mut self) -> Option<u16> {
        let prev = self.current_tcb;
        if prev == NO_TCB {
            return None;
        }
        self.current_tcb = NO_TCB;
        self.recompute_min_vruntime_full();
        Some(prev)
    }

    #[inline]
    #[must_use]
    pub fn peek_earliest_eligible(&self) -> Option<(u16, u64)> {
        let avg_rel = vtime_diff(self.avg_vruntime(), self.min_vruntime);
        self.scan_earliest_and_min_with_avg(avg_rel)
            .map(|(tcb, vdl, _)| (tcb, vdl))
    }

    /// Single-pass branchless scan over queued tasks with zero-division cached `avg_rel`:
    /// dense contiguous queues take a zero-bitmask flat slice scan; sparse queues walk set bits.
    #[inline(always)]
    fn scan_earliest_and_min_with_avg(&self, avg_rel: i64) -> Option<(u16, u64, u64)> {
        let mask = self.queued_mask;
        if mask == 0 {
            return None;
        }
        let min_vr = self.min_vruntime;
        let first = mask.trailing_zeros() as usize;
        let hi = (64 - mask.leading_zeros() as usize).min(MAX_TCBS);

        let (mut obs_min_rel, mut best_rel_vdl, mut best_idx) = (i64::MAX, i64::MAX, NO_TCB);

        if (mask.count_ones() as usize) == hi - first {
            for (idx, (&vr_abs, &vdl_abs)) in (first as u16..).zip(
                self.vruntimes[first..hi]
                    .iter()
                    .zip(self.vdeadlines[first..hi].iter()),
            ) {
                let vr = vtime_diff(vr_abs, min_vr);
                let vd = vtime_diff(vdl_abs, min_vr);
                if vr < obs_min_rel {
                    obs_min_rel = vr;
                }
                let cand = if vr <= avg_rel { vd } else { i64::MAX };
                if cand < best_rel_vdl {
                    best_rel_vdl = cand;
                    best_idx = idx;
                }
            }
        } else {
            let mut scan = mask;
            while scan != 0 {
                let i = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let vr = vtime_diff(self.vruntimes[i], min_vr);
                let vd = vtime_diff(self.vdeadlines[i], min_vr);
                if vr < obs_min_rel {
                    obs_min_rel = vr;
                }
                let cand = if vr <= avg_rel { vd } else { i64::MAX };
                if cand < best_rel_vdl {
                    best_rel_vdl = cand;
                    best_idx = i as u16;
                }
            }
        }
        let observed_min = min_vr.wrapping_add(obs_min_rel as u64);
        let (picked_idx, picked_vdl) = if best_idx != NO_TCB {
            (best_idx, min_vr.wrapping_add(best_rel_vdl as u64))
        } else {
            self.fallback_earliest_vdl(mask, min_vr)
        };
        Some((picked_idx, picked_vdl, observed_min))
    }

    #[inline(always)]
    pub(super) fn unlink_queued_slot(&mut self, idx: usize) {
        let w = u64::from(NICE_WEIGHT_LUT[usize::from(self.nice_indices[idx])]);
        let vdiff = vtime_diff(self.vruntimes[idx], self.min_vruntime);
        self.queued_mask &= !(1u64 << idx);
        self.total_weight = self.total_weight.saturating_sub(w);
        self.weighted_vdiff_sum = self
            .weighted_vdiff_sum
            .saturating_sub(vdiff.saturating_mul(w as i64));
    }

    /// Pick and dequeue the earliest eligible task (`Queued -> Running`) in one zero-div pass.
    #[inline]
    pub fn pick_next(&mut self) -> Option<(u16, u64)> {
        let avg_rel = self.avg_vruntime_fast_rel();
        let (tcb, vdl, obs_min) = self.scan_earliest_and_min_with_avg(avg_rel)?;
        let cur = usize::from(self.current_tcb);
        let floor = if self.current_tcb != NO_TCB
            && cur < MAX_TCBS
            && vtime_diff(self.vruntimes[cur], obs_min) < 0
        {
            self.vruntimes[cur]
        } else {
            obs_min
        };
        self.shift_min_vruntime(floor);
        self.unlink_queued_slot(usize::from(tcb));
        self.current_tcb = tcb;
        Some((tcb, vdl))
    }

    pub fn remove(&mut self, tcb_idx: u16) -> Result<(), KernelErrorCode> {
        let idx = usize::from(tcb_idx);
        if idx >= MAX_TCBS {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let was_current = self.current_tcb == tcb_idx;
        if was_current {
            self.current_tcb = NO_TCB;
        }
        if (self.queued_mask & (1u64 << idx)) == 0 {
            if was_current {
                self.recompute_min_vruntime_full();
                return Ok(());
            }
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.unlink_queued_slot(idx);
        self.recompute_min_vruntime_full();
        Ok(())
    }
}
