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
    pub(super) saved_vlag: [i64; MAX_TCBS],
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
            saved_vlag: [0i64; MAX_TCBS],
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

    /// Pick and dequeue the earliest eligible task (`Queued -> Running`) in one zero-div pass,
    /// taking a 3-instruction O(1) fastpath when exactly one task is runnable.
    #[inline]
    pub fn pick_next(&mut self) -> Option<(u16, u64)> {
        let mask = self.queued_mask;
        if mask == 0 {
            return None;
        }
        let (tcb, vdl, obs_min) = if mask.is_power_of_two() {
            let idx = mask.trailing_zeros() as usize;
            (idx as u16, self.vdeadlines[idx], self.vruntimes[idx])
        } else {
            let avg_rel = self.avg_vruntime_fast_rel();
            self.scan_earliest_and_min_with_avg(avg_rel)?
        };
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

// ── Consolidated Submodule: `controller` ─────────────────────────────────────
/// Normalized Ring 0 per-CPU Scheduler Controller (`CpuCoreScheduler`) and pure-mechanism
/// `KernelThreadEngine` boundary (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
///
/// Unifies Ring 0 hardware-mechanism scheduling (Band 0 MCS + Band 1 EEVDF-Lite + Direct IPC
/// handoff + O(1) 4-level hierarchical timer wheel) strictly separate from Ring 1 `SystemProcManager`
/// and Ring 2 `UserProcessManager`.
pub mod controller {
    use os_abi::error::KernelErrorCode;
    use os_abi::shared_epoch::SharedEpochTracker;

    use crate::objects::SchedulingContext;

    use super::super::direct_ipc::{DirectIpcScheduler, IpcTcbMeta, SwitchDecision};
    use super::super::dual_band::DualBandScheduler;
    use super::super::eevdf_types::{DualBandPick, EevdfTaskSpec};
    use super::super::process::ProcessArena;
    use super::super::thread_arena::ThreadArena;
    use super::super::timer_wheel::{ExpiredTimer, HierarchicalTimerWheel, TimerHandle};

    /// Live Ring 0 scheduler telemetry exported to `sched.stats` (zero hardcoded values).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SchedTelemetrySnapshot {
        pub cpu_id: u16,
        pub runnable_rt: u16,
        pub runnable_fair: u16,
        pub active_timers: u16,
        pub now_tick: u64,
        pub rt_picks: u64,
        pub fair_picks: u64,
        pub direct_ipc_switches: u64,
        pub timers_armed: u64,
        pub timers_fired: u64,
        pub timers_cancelled: u64,
    }

    /// Top-level Ring 0 per-CPU Scheduler Controller (mechanism only; zero policy, zero alloc, zero unsafe).
    #[derive(Debug, Clone)]
    pub struct CpuCoreScheduler<const MAX_TCBS: usize = 64> {
        cpu_id: u16,
        dual_band: DualBandScheduler<MAX_TCBS>,
        timer_wheel: HierarchicalTimerWheel<MAX_TCBS>,
        rt_picks: u64,
        fair_picks: u64,
        direct_ipc_switches: u64,
        timers_armed: u64,
        timers_fired: u64,
        timers_cancelled: u64,
    }

    impl<const MAX_TCBS: usize> CpuCoreScheduler<MAX_TCBS> {
        #[must_use]
        pub const fn new(cpu_id: u16, initial_tick: u64) -> Self {
            Self {
                cpu_id,
                dual_band: DualBandScheduler::new(cpu_id),
                timer_wheel: HierarchicalTimerWheel::new(initial_tick),
                rt_picks: 0,
                fair_picks: 0,
                direct_ipc_switches: 0,
                timers_armed: 0,
                timers_fired: 0,
                timers_cancelled: 0,
            }
        }

        #[inline]
        #[must_use]
        pub const fn dual_band(&self) -> &DualBandScheduler<MAX_TCBS> {
            &self.dual_band
        }

        #[inline]
        pub fn dual_band_mut(&mut self) -> &mut DualBandScheduler<MAX_TCBS> {
            &mut self.dual_band
        }

        #[inline]
        #[must_use]
        pub const fn timer_wheel(&self) -> &HierarchicalTimerWheel<MAX_TCBS> {
            &self.timer_wheel
        }

        #[inline]
        pub fn timer_wheel_mut(&mut self) -> &mut HierarchicalTimerWheel<MAX_TCBS> {
            &mut self.timer_wheel
        }

        /// Enqueue a Band 0 deterministic MCS real-time thread on this CPU.
        pub fn enqueue_rt(
            &mut self,
            tcb_idx: u16,
            prio: u8,
            affinity_mask: u64,
            sc_idx: u16,
        ) -> Result<(), KernelErrorCode> {
            self.dual_band
                .rt_band
                .enqueue(tcb_idx, prio, affinity_mask, sc_idx)
        }

        /// Enqueue a Band 1 EEVDF-Lite fair thread on this CPU.
        pub fn enqueue_fair(&mut self, spec: EevdfTaskSpec) -> Result<(), KernelErrorCode> {
            self.dual_band.fair_band.enqueue_task(spec)
        }

        /// True iff a Band 0 RT task is ready and must immediately preempt a running Band 1 fair task.
        #[inline(always)]
        #[must_use]
        pub const fn should_preempt_fair(&self) -> bool {
            self.dual_band.should_preempt_fair()
        }

        /// Select the next runnable thread (Band 0 MCS strictly preempts Band 1 EEVDF-Lite).
        #[inline]
        pub fn pick_next_on_cpu(&mut self) -> Option<DualBandPick> {
            let pick = self.dual_band.pick_next()?;
            match pick {
                DualBandPick::RtMcs { .. } => self.rt_picks = self.rt_picks.saturating_add(1),
                DualBandPick::FairEevdf { .. } => {
                    self.fair_picks = self.fair_picks.saturating_add(1)
                }
            }
            Some(pick)
        }

        /// Perform zero-runqueue seL4-style Direct IPC call & scheduling-context donation.
        #[inline]
        pub fn direct_ipc_call_switch(
            &mut self,
            caller: &mut IpcTcbMeta,
            server: &mut IpcTcbMeta,
            sc_table: &mut [SchedulingContext],
        ) -> Result<SwitchDecision, KernelErrorCode> {
            let dec = DirectIpcScheduler::call_and_donate(caller, server, sc_table)?;
            if matches!(dec, SwitchDecision::DirectSwitch { .. }) {
                self.direct_ipc_switches = self.direct_ipc_switches.saturating_add(1);
            }
            Ok(dec)
        }

        /// Perform zero-runqueue Direct IPC reply & scheduling-context return.
        #[inline]
        pub fn direct_ipc_reply_switch(
            &mut self,
            server: &mut IpcTcbMeta,
            caller: &mut IpcTcbMeta,
            sc_table: &mut [SchedulingContext],
        ) -> Result<SwitchDecision, KernelErrorCode> {
            let dec = DirectIpcScheduler::reply_and_return(server, caller, sc_table)?;
            if matches!(dec, SwitchDecision::DirectSwitch { .. }) {
                self.direct_ipc_switches = self.direct_ipc_switches.saturating_add(1);
            }
            Ok(dec)
        }

        /// Arm a bounded Ring 0 timer on the 4-level bitmap wheel.
        pub fn arm_timer(
            &mut self,
            owner_domain_id: u32,
            deadline_tick: u64,
            notif_token: u64,
        ) -> Result<TimerHandle, KernelErrorCode> {
            let handle = self
                .timer_wheel
                .arm(owner_domain_id, deadline_tick, notif_token)?;
            self.timers_armed = self.timers_armed.saturating_add(1);
            Ok(handle)
        }

        /// Cancel an armed timer owned by `caller_domain_id`.
        pub fn cancel_timer(
            &mut self,
            handle: TimerHandle,
            caller_domain_id: u32,
        ) -> Result<(), KernelErrorCode> {
            self.timer_wheel.cancel(handle, caller_domain_id)?;
            self.timers_cancelled = self.timers_cancelled.saturating_add(1);
            Ok(())
        }

        /// Advance the timer wheel monotonically and collect expired timers.
        pub fn advance_timers(&mut self, target_tick: u64, out: &mut [ExpiredTimer]) -> usize {
            let fired = self.timer_wheel.advance_to(target_tick, out);
            self.timers_fired = self.timers_fired.saturating_add(fired as u64);
            fired
        }

        /// Release all timers owned by `domain_id` during cascade teardown.
        pub fn teardown_domain_timers(&mut self, domain_id: u32) -> usize {
            let removed = self.timer_wheel.cancel_by_domain(domain_id);
            self.timers_cancelled = self.timers_cancelled.saturating_add(removed as u64);
            removed
        }

        /// Export live non-hardcoded scheduler counters for `sched.stats` / telemetry.
        #[must_use]
        pub const fn snapshot_sched_telemetry(&self) -> SchedTelemetrySnapshot {
            SchedTelemetrySnapshot {
                cpu_id: self.cpu_id,
                runnable_rt: self.dual_band.rt_band.runnable_count() as u16,
                runnable_fair: self.dual_band.fair_band.runnable_count() as u16,
                active_timers: self.timer_wheel.active_count() as u16,
                now_tick: self.timer_wheel.now_tick(),
                rt_picks: self.rt_picks,
                fair_picks: self.fair_picks,
                direct_ipc_switches: self.direct_ipc_switches,
                timers_armed: self.timers_armed,
                timers_fired: self.timers_fired,
                timers_cancelled: self.timers_cancelled,
            }
        }
    }

    /// Pure-mechanism Ring 0 process/thread execution engine (zero service DAG, zero restart policy,
    /// zero Ring 2 session semantics). Owns `ProcessArena`, `ThreadArena`, and cache-line-isolated QSBR.
    #[derive(Debug)]
    pub struct KernelThreadEngine<
        const MAX_PROCS: usize = 16,
        const MAX_THREADS: usize = 32,
        const CPUS: usize = 64,
    > {
        pub procs: ProcessArena<MAX_PROCS>,
        pub threads: ThreadArena<MAX_THREADS>,
        pub qsbr: SharedEpochTracker<CPUS>,
    }

    impl<const MAX_PROCS: usize, const MAX_THREADS: usize, const CPUS: usize> Default
        for KernelThreadEngine<MAX_PROCS, MAX_THREADS, CPUS>
    {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_PROCS: usize, const MAX_THREADS: usize, const CPUS: usize>
        KernelThreadEngine<MAX_PROCS, MAX_THREADS, CPUS>
    {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                procs: ProcessArena::new(),
                threads: ThreadArena::new(),
                qsbr: SharedEpochTracker::new(),
            }
        }

        /// Reap retired threads safely past the minimum observed quiescent epoch across `online_cpu_mask`.
        #[inline]
        pub fn reap_quiescent_threads(&mut self, online_cpu_mask: u64) -> usize {
            let safe_epoch = self.qsbr.min_active_epoch(online_cpu_mask);
            self.threads.reap_ready(safe_epoch)
        }
    }
}

// ── Consolidated Submodule: `dual_band` ─────────────────────────────────────
/// Differentiated Dual-Band Hybrid Scheduler: Band 0 (seL4 MCS real-time) +
/// Band 1 (EEVDF-Lite virtual-deadline fair scheduler).
pub mod dual_band {
    use super::super::eevdf::EevdfRunQueue;
    use super::super::eevdf_types::DualBandPick;
    use super::super::runqueue::PerCpuRunQueue;

    /// Two-band hybrid scheduler: Band 0 (strict-priority MCS) always preempts Band 1 (EEVDF-Lite).
    #[derive(Debug, Clone)]
    pub struct DualBandScheduler<const MAX_TCBS: usize = 64> {
        pub rt_band: PerCpuRunQueue<MAX_TCBS>,
        pub fair_band: EevdfRunQueue<MAX_TCBS>,
    }

    impl<const MAX_TCBS: usize> DualBandScheduler<MAX_TCBS> {
        #[must_use]
        pub const fn new(cpu_id: u16) -> Self {
            Self {
                rt_band: PerCpuRunQueue::new(cpu_id),
                fair_band: EevdfRunQueue::new(),
            }
        }

        /// Returns `true` when at least one Band-0 RT task is runnable and should preempt Band 1.
        #[inline(always)]
        #[must_use]
        pub const fn should_preempt_fair(&self) -> bool {
            self.rt_band.ready_mask() != 0
        }

        #[inline]
        pub fn pick_next(&mut self) -> Option<DualBandPick> {
            if let Some((tcb_idx, prio)) = self.rt_band.pick_next() {
                return Some(DualBandPick::RtMcs { tcb_idx, prio });
            }
            self.fair_band
                .pick_next()
                .map(|(tcb_idx, vdeadline)| DualBandPick::FairEevdf { tcb_idx, vdeadline })
        }

        /// Steal work from `donor` into `self`: prefers Band-0 RT first, then Band-1 EEVDF with
        /// `vlag`-conserving cross-CPU `vruntime` rebase.
        pub fn try_steal_from<F>(
            &mut self,
            donor: &mut Self,
            thief_cpu: u16,
            affinity_masks: &[u64],
            allow: F,
        ) -> Option<DualBandPick>
        where
            F: Fn(usize) -> bool,
        {
            if let Some((tcb_idx, prio, aff, sc_idx)) =
                donor
                    .rt_band
                    .steal_tail_filtered(thief_cpu, affinity_masks, &allow)
                && self.rt_band.enqueue(tcb_idx, prio, aff, sc_idx).is_ok()
            {
                return Some(DualBandPick::RtMcs { tcb_idx, prio });
            }
            let stolen = donor.fair_band.try_steal_eligible_to(
                &mut self.fair_band,
                thief_cpu,
                affinity_masks,
                allow,
            )?;
            let vdeadline = self
                .fair_band
                .inspect_task(stolen)
                .map_or(0, |s| s.vdeadline);
            Some(DualBandPick::FairEevdf {
                tcb_idx: stolen,
                vdeadline,
            })
        }
    }
}
