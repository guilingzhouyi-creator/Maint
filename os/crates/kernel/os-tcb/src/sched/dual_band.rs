//! Differentiated Dual-Band Hybrid Scheduler: Band 0 (seL4 MCS real-time) +
//! Band 1 (EEVDF-Lite virtual-deadline fair scheduler).

use super::eevdf::EevdfRunQueue;
use super::eevdf_types::DualBandPick;
use super::runqueue::PerCpuRunQueue;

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
