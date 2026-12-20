//! Standardized zero-alloc CPL3 Driver Domain Execution Loop (`DriverDomainLoop<H>`)
//! aligned 1:1 with `state_machine::DRIVER_LOOP_FSM` (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Every driver class (Block, Accel/GPU PASID, and future Net/Display/Input classes) runs
//! inside this bounded 6-stage loop skeleton so control quiescing, epoch revocation,
//! DMA pre-checks, hardware submission, completion harvesting, and heartbeats behave uniformly.

use crate::constants::{
    DRV_DRAIN_DEADLINE_TICKS, DRV_LOOP_ARMED, DRV_LOOP_FAULTED, DRV_LOOP_INIT, DRV_LOOP_QUIESCING,
    DRV_LOOP_RUNNING, DRV_LOOP_STOPPED, DRV_MAX_BATCH_SQE,
};
use crate::device_abi::DriverClassId;
use crate::error::KernelErrorCode;
use crate::procmgr_abi::HeartbeatFrameV2;
use crate::state_machine::DRIVER_LOOP_FSM;

/// Canonical 6-state CPL3 driver domain loop state aligned 1:1 with `DRIVER_LOOP_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverLoopState {
    #[default]
    Init = DRV_LOOP_INIT,
    Armed = DRV_LOOP_ARMED,
    Running = DRV_LOOP_RUNNING,
    Quiescing = DRV_LOOP_QUIESCING,
    Faulted = DRV_LOOP_FAULTED,
    Stopped = DRV_LOOP_STOPPED,
}

/// Asynchronous control directive delivered to a CPL3 driver domain loop at Stage D0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverControlCmd {
    None,
    Quiesce,
    EpochRevoke { new_epoch: u32 },
    HotUnplug,
    ForceFault { fault_code: u16 },
}

/// Bounded per-tick execution quanta for a single `DriverDomainLoop::step_tick` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverTickBudget {
    pub max_sqe_batch: usize,
    pub drain_deadline_ticks: u64,
    pub heartbeat_interval_ticks: u64,
}

impl Default for DriverTickBudget {
    fn default() -> Self {
        Self {
            max_sqe_batch: DRV_MAX_BATCH_SQE,
            drain_deadline_ticks: DRV_DRAIN_DEADLINE_TICKS,
            heartbeat_interval_ticks: 8,
        }
    }
}

/// Structured result of one bounded CPL3 driver domain loop tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverTickReport {
    pub state: DriverLoopState,
    pub sqes_accepted: usize,
    pub completions_harvested: usize,
    pub in_flight_remaining: u16,
    pub heartbeat_emitted: bool,
    pub should_park: bool,
}

/// NAPI-style bounded poll vs. IRQ re-arm budget for isolated CPL3 driver hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollBudget {
    pub max_items: u16,
    pub irq_rearm_watermark: u16,
}

impl Default for PollBudget {
    fn default() -> Self {
        Self::DEFAULT_NAPI
    }
}

impl PollBudget {
    pub const DEFAULT_NAPI: Self = Self {
        max_items: DRV_MAX_BATCH_SQE as u16,
        irq_rearm_watermark: 1,
    };

    #[inline(always)]
    #[must_use]
    pub const fn should_rearm_irq(self, serviced_items: u16, in_flight: u16) -> bool {
        serviced_items < self.irq_rearm_watermark && in_flight == 0
    }
}

/// Compact runtime health snapshot emitted by any isolated CPL3 driver host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverHostHealth {
    pub class_id: DriverClassId,
    pub in_flight: u16,
    pub irq_armed: bool,
    pub quarantined: bool,
    pub completed_total: u64,
}

/// Unified CPL3 driver host port combining loop lifecycle control (`D0..=D5`) and NAPI-budgeted
/// poll/IRQ data-plane servicing (`os-drv-*` and future external `EXT_BASE` driver classes).
pub trait DriverHostPort {
    fn driver_class_id(&self) -> DriverClassId;
    fn poll_control(&mut self) -> DriverControlCmd;
    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode>;
    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode>;
    fn in_flight_count(&self) -> u16;
    fn abort_and_quarantine(&mut self, fault_code: u16);
    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2);
    fn poll_budget(&self) -> PollBudget {
        PollBudget::DEFAULT_NAPI
    }
    fn service_rx_batch(
        &mut self,
        budget: PollBudget,
        expected_epoch: u32,
        now_tick: u64,
    ) -> Result<u16, KernelErrorCode> {
        let _ = self.intake_and_submit(usize::from(budget.max_items), expected_epoch)?;
        let done = self.harvest_completions(now_tick)?;
        Ok(done.min(usize::from(u16::MAX)) as u16)
    }
    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        self.poll_budget()
            .should_rearm_irq(serviced_items, self.in_flight_count())
    }
    fn health_snapshot(&self) -> DriverHostHealth;
}

/// Shared control/heartbeat/quarantine state embedded by all CPL3 `DriverHostPort` drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverHostControlState {
    pending_cmd: DriverControlCmd,
    last_heartbeat: Option<HeartbeatFrameV2>,
    quarantined: bool,
}

impl Default for DriverHostControlState {
    fn default() -> Self {
        Self::new()
    }
}

impl DriverHostControlState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_cmd: DriverControlCmd::None,
            last_heartbeat: None,
            quarantined: false,
        }
    }

    #[inline(always)]
    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.pending_cmd = cmd;
    }

    #[inline(always)]
    pub fn poll_control(&mut self) -> DriverControlCmd {
        let cmd = self.pending_cmd;
        self.pending_cmd = DriverControlCmd::None;
        cmd
    }

    #[inline(always)]
    pub fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.last_heartbeat = Some(frame);
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.last_heartbeat
    }

    #[inline(always)]
    pub fn mark_quarantined(&mut self) {
        self.quarantined = true;
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }
}

/// Generic, zero-alloc 6-stage CPL3 driver domain loop engine (`D0..=D5`).
#[derive(Debug, Clone, Copy)]
pub struct DriverDomainLoop {
    domain_id: u32,
    revocation_epoch: u32,
    state: DriverLoopState,
    budget: DriverTickBudget,
    quiesce_started_tick: u64,
    last_heartbeat_tick: u64,
    total_processed_ops: u32,
    error_streak: u16,
}

impl DriverDomainLoop {
    #[must_use]
    pub const fn new(domain_id: u32, revocation_epoch: u32, budget: DriverTickBudget) -> Self {
        Self {
            domain_id,
            revocation_epoch,
            state: DriverLoopState::Init,
            budget,
            quiesce_started_tick: 0,
            last_heartbeat_tick: 0,
            total_processed_ops: 0,
            error_streak: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn state(&self) -> DriverLoopState {
        self.state
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u32 {
        self.revocation_epoch
    }

    fn transition(&mut self, next: DriverLoopState) -> Result<(), KernelErrorCode> {
        let _ = DRIVER_LOOP_FSM.transition(self.state as u8, next as u8)?;
        self.state = next;
        Ok(())
    }

    /// Arm the driver domain after Ring 0 BAR/IOMMU/IRQ/PASID grants succeed (`Init -> Armed -> Running`).
    pub fn arm_and_start(&mut self) -> Result<(), KernelErrorCode> {
        self.transition(DriverLoopState::Armed)?;
        self.transition(DriverLoopState::Running)
    }

    /// Execute one deterministic, bounded 6-stage tick (`D0 -> D1..D3 -> D4 -> D5`).
    pub fn step_tick<H: DriverHostPort>(
        &mut self,
        host: &mut H,
        now_tick: u64,
    ) -> Result<DriverTickReport, KernelErrorCode> {
        if matches!(
            self.state,
            DriverLoopState::Stopped | DriverLoopState::Faulted
        ) {
            return Ok(DriverTickReport {
                state: self.state,
                should_park: true,
                ..DriverTickReport::default()
            });
        }

        // D0: Control & lifecycle drain (highest priority; fail closed on epoch revoke / unplug).
        match host.poll_control() {
            DriverControlCmd::None => {}
            DriverControlCmd::Quiesce => {
                if self.state == DriverLoopState::Running {
                    self.transition(DriverLoopState::Quiescing)?;
                    self.quiesce_started_tick = now_tick;
                }
            }
            DriverControlCmd::EpochRevoke { new_epoch } => {
                if new_epoch > self.revocation_epoch {
                    self.revocation_epoch = new_epoch;
                }
                if self.state == DriverLoopState::Running {
                    self.transition(DriverLoopState::Quiescing)?;
                    self.quiesce_started_tick = now_tick;
                }
            }
            DriverControlCmd::HotUnplug => {
                host.abort_and_quarantine(KernelErrorCode::ResourceNotFound.as_u16());
                let _ = self.transition(DriverLoopState::Faulted);
                let _ = self.transition(DriverLoopState::Stopped);
                return Ok(DriverTickReport {
                    state: self.state,
                    should_park: true,
                    ..DriverTickReport::default()
                });
            }
            DriverControlCmd::ForceFault { fault_code } => {
                host.abort_and_quarantine(fault_code);
                let _ = self.transition(DriverLoopState::Faulted);
                return Ok(DriverTickReport {
                    state: self.state,
                    should_park: true,
                    ..DriverTickReport::default()
                });
            }
        }

        // D1..D3: Accept & submit new SQEs ONLY in `Running` (strictly forbidden once `Quiescing`).
        let mut sqes_accepted = 0usize;
        if self.state == DriverLoopState::Running {
            let limit = self.budget.max_sqe_batch.min(DRV_MAX_BATCH_SQE);
            match host.intake_and_submit(limit, self.revocation_epoch) {
                Ok(n) => {
                    sqes_accepted = n;
                }
                Err(err) => {
                    self.error_streak = self.error_streak.saturating_add(1);
                    host.abort_and_quarantine(err.as_u16());
                    let _ = self.transition(DriverLoopState::Faulted);
                    return Err(err);
                }
            }
        }

        // D4: Harvest completions / check hardware fences or TDR timeouts.
        let completions = match host.harvest_completions(now_tick) {
            Ok(n) => {
                if n > 0 {
                    self.error_streak = 0;
                    self.total_processed_ops = self.total_processed_ops.saturating_add(n as u32);
                }
                n
            }
            Err(err) => {
                self.error_streak = self.error_streak.saturating_add(1);
                host.abort_and_quarantine(err.as_u16());
                let _ = self.transition(DriverLoopState::Faulted);
                return Err(err);
            }
        };

        let in_flight = host.in_flight_count();
        if self.state == DriverLoopState::Quiescing {
            let elapsed = now_tick.saturating_sub(self.quiesce_started_tick);
            if in_flight == 0 {
                self.transition(DriverLoopState::Stopped)?;
            } else if elapsed >= self.budget.drain_deadline_ticks {
                host.abort_and_quarantine(KernelErrorCode::Overrun.as_u16());
                self.transition(DriverLoopState::Faulted)?;
            }
        }

        // D5: Periodic liveness heartbeat & idle park advisory.
        let interval = self.budget.heartbeat_interval_ticks.max(1);
        let heartbeat_emitted = now_tick.saturating_sub(self.last_heartbeat_tick) >= interval
            || self.last_heartbeat_tick == 0;
        if heartbeat_emitted {
            self.last_heartbeat_tick = now_tick;
            host.emit_heartbeat(HeartbeatFrameV2::new(
                self.domain_id,
                self.revocation_epoch,
                self.state as u8,
                self.total_processed_ops,
                in_flight,
                self.error_streak,
                now_tick,
            ));
        }

        Ok(DriverTickReport {
            state: self.state,
            sqes_accepted,
            completions_harvested: completions,
            in_flight_remaining: in_flight,
            heartbeat_emitted,
            should_park: sqes_accepted == 0 && completions == 0 && in_flight == 0,
        })
    }
}
