//! Zero-Syscall Doorbell + `TimelineFence` CPL3 Accelerator Driver Loop Host (`AccelDriverHost`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero runtime `%` division).

use core::sync::atomic::Ordering;

use os_abi::accel_grant::TimelineFence;
use os_abi::constants::{DRV_ACCEL_TDR_TIMEOUT_TICKS, DRV_MAX_BATCH_SQE};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::passthrough_abi::{DriverPassthroughGrant, PassthroughMode};
use os_abi::procmgr_abi::HeartbeatFrame;

/// Zero-syscall GPU/NPU compute batch request queued to an isolated `AccelDriverHost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccelJobReq {
    pub revocation_epoch: u32,
    pub vram_bytes: u64,
    pub submit_tick: u64,
}

impl AccelJobReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            revocation_epoch: 0,
            vram_bytes: 0,
            submit_tick: 0,
        }
    }
}

/// Specialized CPL3 Accelerator/GPU PASID driver loop host (`CLASS_ACCEL`, P0 0-syscall doorbell,
/// monotonic `TimelineFence`, and `ActiveOnly` TDR hang timeout -> atomic fence poison).
pub struct AccelDriverHost<'a, const Q: usize = 32> {
    fence: &'a TimelineFence,
    vram_budget_bytes: u64,
    tdr_timeout_ticks: u64,
    passthrough_grant: Option<DriverPassthroughGrant>,
    ctrl: DriverHostControlState,
    queue: FixedRing<AccelJobReq, Q>,
    submitted_seq: u64,
    oldest_inflight_tick: u64,
    doorbell_kicks: u64,
}

impl<'a, const Q: usize> AccelDriverHost<'a, Q> {
    #[must_use]
    pub const fn new(fence: &'a TimelineFence, vram_budget_bytes: u64) -> Self {
        Self {
            fence,
            vram_budget_bytes,
            tdr_timeout_ticks: DRV_ACCEL_TDR_TIMEOUT_TICKS,
            passthrough_grant: None,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled(AccelJobReq::empty()),
            submitted_seq: 0,
            oldest_inflight_tick: 0,
            doorbell_kicks: 0,
        }
    }

    /// Attach a sealed Ring 0 P0 `DriverPassthroughGrant` (`ZeroSyscallDoorbell` + PASID).
    pub fn attach_passthrough_grant(
        &mut self,
        grant: DriverPassthroughGrant,
    ) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        if grant.class_id != DriverClassId::ACCEL.0
            || PassthroughMode::from_u8(grant.mode) != Some(PassthroughMode::ZeroSyscallDoorbell)
            || grant.pasid == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.vram_budget_bytes = self.vram_budget_bytes.min(
            grant
                .dma_budget_bytes
                .max(os_abi::constants::ABI_PAGE_BYTES_U64),
        );
        self.passthrough_grant = Some(grant);
        Ok(())
    }

    pub fn set_tdr_timeout_ticks(&mut self, ticks: u64) {
        self.tdr_timeout_ticks = ticks.max(1);
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    #[inline]
    pub fn enqueue_job(&mut self, req: AccelJobReq) -> Result<(), KernelErrorCode> {
        self.queue.push(req)
    }

    #[inline(always)]
    #[must_use]
    pub const fn doorbell_kicks(&self) -> u64 {
        self.doorbell_kicks
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.ctrl.last_heartbeat()
    }
}

impl<const Q: usize> DriverHostPort for AccelDriverHost<'_, Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::ACCEL
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        if let Some(grant) = self.passthrough_grant
            && grant.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut submitted = 0usize;
        while submitted < max_sqes {
            let Some(req) = self.queue.pop() else {
                break;
            };
            if req.revocation_epoch != expected_epoch {
                return Err(KernelErrorCode::StalePolicyEpoch);
            }
            if req.vram_bytes == 0 || req.vram_bytes > self.vram_budget_bytes {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            self.submitted_seq = self.fence.submit_next()?;
            if self.oldest_inflight_tick == 0 {
                self.oldest_inflight_tick = req.submit_tick;
            }
            submitted += 1;
        }
        if submitted > 0 {
            // Zero-syscall CPL3 4 KiB doorbell kick!
            self.doorbell_kicks = self.doorbell_kicks.saturating_add(1);
        }
        Ok(submitted)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        if self.fence.is_poisoned() {
            return Err(KernelErrorCode::ShmPoisoned);
        }
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        let in_flight = self.submitted_seq.saturating_sub(completed);
        if in_flight == 0 {
            self.oldest_inflight_tick = 0;
            return Ok(0);
        }
        if self.oldest_inflight_tick > 0
            && now_tick.saturating_sub(self.oldest_inflight_tick) >= self.tdr_timeout_ticks
        {
            // GPU hang / TDR timeout detected -> atomically poison TimelineFence!
            self.fence.poison();
            return Err(KernelErrorCode::Overrun);
        }
        Ok(0)
    }

    fn in_flight_count(&self) -> u16 {
        let completed = self.fence.completed_seq.load(Ordering::Acquire);
        self.submitted_seq
            .saturating_sub(completed)
            .min(u64::from(u16::MAX)) as u16
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.fence.poison();
        self.passthrough_grant = None;
        self.queue.clear();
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

    fn service_rx_batch(
        &mut self,
        budget: PollBudget,
        expected_epoch: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        let sub = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(sub.max(done).min(usize::from(u16::MAX)) as u16)
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::ACCEL,
            in_flight: self.in_flight_count(),
            irq_armed: self.in_flight_count() == 0,
            quarantined: self.fence.is_poisoned(),
            completed_total: self.fence.completed_seq.load(Ordering::Acquire),
        }
    }
}
