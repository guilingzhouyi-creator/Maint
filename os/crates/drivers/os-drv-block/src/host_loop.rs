//! Adaptive Hybrid Poll->IRQ CPL3 Block Driver Loop Host (`BlockDriverHost`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).

use os_abi::constants::{DRV_BLOCK_POLL_SPINS, DRV_MAX_BATCH_SQE};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::procmgr_abi::HeartbeatFrame;
use os_drv_core::InterruptModerationController;

use crate::block_domain::{DriverBlockIoReq, IsolatedBlockDomain};

/// Hybrid Poll/IRQ CPL3 block driver loop host implementing `os_abi::DriverHostPort`.
///
/// Cold start and idle cooldown (`idle_spins >= poll_spins_budget`) park in IRQ-armed mode;
/// sustained bursts stay in zero-IRQ poll mode (`poll_completions`) to avoid trap overhead.
#[derive(Debug)]
pub struct BlockDriverHost<const Q: usize = 32, const MAX_WINS: usize = 16> {
    domain: IsolatedBlockDomain<MAX_WINS>,
    ctrl: DriverHostControlState,
    queue: FixedRing<(u32, DriverBlockIoReq), Q>,
    in_flight: u16,
    moderation: InterruptModerationController,
}

impl<const Q: usize, const MAX_WINS: usize> BlockDriverHost<Q, MAX_WINS> {
    #[must_use]
    pub const fn new(domain: IsolatedBlockDomain<MAX_WINS>) -> Self {
        Self {
            domain,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled((0, DriverBlockIoReq::empty())),
            in_flight: 0,
            moderation: InterruptModerationController::new(DRV_BLOCK_POLL_SPINS),
        }
    }

    pub fn domain_mut(&mut self) -> &mut IsolatedBlockDomain<MAX_WINS> {
        &mut self.domain
    }

    pub fn set_poll_spins_budget(&mut self, spins: u32) {
        self.moderation.set_poll_spins_budget(spins);
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    #[inline]
    pub fn enqueue_io(
        &mut self,
        revocation_epoch: u32,
        req: DriverBlockIoReq,
    ) -> Result<(), KernelErrorCode> {
        self.queue.push((revocation_epoch, req))
    }

    #[inline(always)]
    #[must_use]
    pub const fn irq_acks_issued(&self) -> u64 {
        self.moderation.irq_acks_issued()
    }

    #[inline(always)]
    #[must_use]
    pub const fn poll_completions(&self) -> u64 {
        self.moderation.poll_completions()
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_irq_armed(&self) -> bool {
        self.moderation.is_irq_armed()
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.ctrl.last_heartbeat()
    }
}

impl<const Q: usize, const MAX_WINS: usize> DriverHostPort for BlockDriverHost<Q, MAX_WINS> {
    fn driver_class_id(&self) -> DriverClassId {
        self.domain.class_id()
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(grant) = self.domain.passthrough_grant()
            && grant.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut submitted = 0usize;
        while submitted < max_sqes {
            let Some((req_epoch, req)) = self.queue.pop() else {
                break;
            };
            if req_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            let _ = self.domain.submit_block_io(&req)?;
            self.in_flight = self.in_flight.saturating_add(1);
            submitted += 1;
        }
        Ok(submitted)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.in_flight == 0 {
            let _ = self.moderation.on_idle_spin();
            return Ok(0);
        }
        let done = usize::from(self.in_flight);
        self.in_flight = 0;
        self.moderation.on_completion_wake(done);
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.domain.revoke_all_dma_windows();
        self.domain.revoke_passthrough();
        self.queue.clear();
        self.in_flight = 0;
        self.moderation.reset_on_quarantine();
        self.ctrl.mark_quarantined();
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: Q.min(DRV_MAX_BATCH_SQE) as u16,
            irq_rearm_watermark: 1,
        }
    }

    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        let should_arm = self
            .poll_budget()
            .should_rearm_irq(serviced_items, self.in_flight);
        self.moderation.set_irq_armed(should_arm);
        should_arm
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: self.domain.class_id(),
            in_flight: self.in_flight,
            irq_armed: self.moderation.is_irq_armed(),
            quarantined: self.ctrl.is_quarantined(),
            completed_total: self
                .moderation
                .poll_completions()
                .saturating_add(self.moderation.irq_acks_issued()),
        }
    }
}
