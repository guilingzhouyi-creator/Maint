//! Generic zero-heap [`DriverAdapterHost`] implementing `os_abi::DriverHostPort`
//! with unified circuit-breaker fault isolation, NAPI moderation, and 64 B telemetry snapshots.

use os_abi::circuit_breaker::{
    CircuitBreakerCell, CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState,
};
use os_abi::constants::DRV_MAX_BATCH_SQE;
use os_abi::device_abi::DriverClassId;
use os_abi::driver_grant::DriverGrantBundle;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::procmgr_abi::HeartbeatFrame;

use crate::moderation::InterruptModerationController;
use crate::traits::HardwareDriverAdapter;

/// Cache-line-aligned 64-byte runtime telemetry snapshot exported by [`DriverAdapterHost`].
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverTelemetrySnapshot {
    pub class_id: u16,
    pub circuit_state: u8,
    pub irq_armed: u8,
    pub in_flight: u16,
    pub queue_depth: u16,
    pub revocation_epoch: u32,
    pub fault_trips: u32,
    pub submitted_total: u64,
    pub completed_total: u64,
    pub poll_completions: u64,
    pub irq_acks_issued: u64,
    pub dropped_or_rejected: u64,
    pub last_tick: u64,
}

const _: () = {
    assert!(core::mem::size_of::<DriverTelemetrySnapshot>() == 64);
    assert!(core::mem::align_of::<DriverTelemetrySnapshot>() == 64);
};

/// Generic zero-heap host engine turning any [`HardwareDriverAdapter`] into a full
/// `os_abi::DriverHostPort` participant with circuit-breaker isolation and NAPI moderation.
#[derive(Debug)]
pub struct DriverAdapterHost<A: HardwareDriverAdapter, const Q: usize = 32> {
    adapter: A,
    ctrl: DriverHostControlState,
    queue: FixedRing<(u32, A::Request), Q>,
    moderation: InterruptModerationController,
    breaker: CircuitBreakerCell,
    breaker_policy: CircuitBreakerPolicy,
    in_flight: u16,
    active_epoch: u32,
    submitted_total: u64,
    completed_total: u64,
    dropped_or_rejected: u64,
    last_tick: u64,
    bound: bool,
}

impl<A: HardwareDriverAdapter, const Q: usize> DriverAdapterHost<A, Q> {
    /// Create a new host around `adapter` using `CircuitBreakerPolicy::STRICT_DRIVER`.
    #[must_use]
    pub fn new(adapter: A) -> Self {
        let spins = adapter.manifest().poll_spins_budget;
        Self {
            adapter,
            ctrl: DriverHostControlState::new(),
            queue: FixedRing::new_filled((0, A::empty_request())),
            moderation: InterruptModerationController::new(spins),
            breaker: CircuitBreakerCell::new(),
            breaker_policy: CircuitBreakerPolicy::STRICT_DRIVER,
            in_flight: 0,
            active_epoch: 1,
            submitted_total: 0,
            completed_total: 0,
            dropped_or_rejected: 0,
            last_tick: 0,
            bound: false,
        }
    }

    /// Override the circuit-breaker policy after validating all threshold/backoff invariants.
    pub fn set_circuit_policy(
        &mut self,
        policy: CircuitBreakerPolicy,
    ) -> Result<(), KernelErrorCode> {
        policy.validate()?;
        self.breaker_policy = policy;
        Ok(())
    }

    /// Validate adapter manifest + grant CRC32C/flags and bind the underlying hardware adapter.
    pub fn probe_and_bind(&mut self, grant: &DriverGrantBundle) -> Result<(), KernelErrorCode> {
        let manifest = self.adapter.manifest();
        manifest.validate()?;
        grant.validate()?;
        if (grant.grant_flags & manifest.required_grant_flags) != manifest.required_grant_flags {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.adapter.probe_and_bind(grant)?;
        self.bound = true;
        self.active_epoch = grant.driver_generation.max(1);
        Ok(())
    }

    #[inline(always)]
    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    #[inline(always)]
    pub fn adapter_mut(&mut self) -> &mut A {
        &mut self.adapter
    }

    #[inline(always)]
    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    /// Enqueue a request tagged with `revocation_epoch` (rejected when quarantined or unbound).
    pub fn enqueue_request(
        &mut self,
        revocation_epoch: u32,
        req: A::Request,
    ) -> Result<(), KernelErrorCode> {
        if !self.bound
            || self.ctrl.is_quarantined()
            || self.breaker.state() == CircuitState::Quarantined
        {
            self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Err(err) = self.queue.push((revocation_epoch, req)) {
            self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
            return Err(err);
        }
        Ok(())
    }

    /// Record a hardware/driver fault against the unified circuit breaker, quiescing on trip.
    pub fn report_fault(
        &mut self,
        now_tick: u64,
        fault_code: u16,
        entropy_seed: u64,
    ) -> CircuitFaultOutcome {
        self.last_tick = now_tick;
        let outcome =
            self.breaker
                .record_fault(now_tick, fault_code, entropy_seed, &self.breaker_policy);
        match outcome {
            CircuitFaultOutcome::TrippedOpen { .. } => {
                self.adapter.quiesce_and_reset(fault_code);
                self.in_flight = 0;
                self.moderation.reset_on_quarantine();
            }
            CircuitFaultOutcome::EnteredQuarantine { .. } => {
                self.abort_and_quarantine(fault_code);
            }
            CircuitFaultOutcome::RemainedClosed { .. } => {}
        }
        outcome
    }

    /// Explicit operator recovery resetting quarantine back to `Closed` and clearing control lock.
    pub fn operator_recover(&mut self, now_tick: u64) -> Result<(), KernelErrorCode> {
        self.breaker.operator_reset(now_tick)?;
        self.ctrl = DriverHostControlState::new();
        self.last_tick = now_tick;
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn circuit_state(&self) -> CircuitState {
        self.breaker.state()
    }

    #[inline(always)]
    #[must_use]
    pub const fn circuit_open_until_tick(&self) -> u64 {
        self.breaker.open_until_tick()
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrame> {
        self.ctrl.last_heartbeat()
    }

    #[inline(always)]
    #[must_use]
    pub const fn moderation(&self) -> &InterruptModerationController {
        &self.moderation
    }

    /// Capture a 64-byte cache-line-aligned telemetry snapshot for Ring 1/Ring 0 diagnostics.
    #[must_use]
    pub fn telemetry_snapshot(&self) -> DriverTelemetrySnapshot {
        DriverTelemetrySnapshot {
            class_id: self.adapter.manifest().class_id.0,
            circuit_state: self.breaker.state() as u8,
            irq_armed: u8::from(self.moderation.is_irq_armed()),
            in_flight: self.in_flight,
            queue_depth: self.queue.len().min(usize::from(u16::MAX)) as u16,
            revocation_epoch: self.active_epoch,
            fault_trips: u32::from(self.breaker.trip_count()),
            submitted_total: self.submitted_total,
            completed_total: self.completed_total,
            poll_completions: self.moderation.poll_completions(),
            irq_acks_issued: self.moderation.irq_acks_issued(),
            dropped_or_rejected: self.dropped_or_rejected,
            last_tick: self.last_tick,
        }
    }
}

impl<A: HardwareDriverAdapter, const Q: usize> DriverHostPort for DriverAdapterHost<A, Q> {
    fn driver_class_id(&self) -> DriverClassId {
        self.adapter.manifest().class_id
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if !self.bound || self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !self
            .breaker
            .allow_dispatch(self.last_tick, &self.breaker_policy)
        {
            return Err(KernelErrorCode::BackpressureFull);
        }
        self.active_epoch = expected_epoch;
        let limit = max_sqes.min(DRV_MAX_BATCH_SQE);
        let mut accepted = 0usize;
        while accepted < limit {
            let Some((req_epoch, req)) = self.queue.pop() else {
                break;
            };
            if req_epoch != expected_epoch {
                self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
                continue;
            }
            match self.adapter.submit_request(req, self.last_tick) {
                Ok(()) => {
                    accepted += 1;
                    self.in_flight = self.in_flight.saturating_add(1);
                    self.submitted_total = self.submitted_total.saturating_add(1);
                }
                Err(err) => {
                    self.dropped_or_rejected = self.dropped_or_rejected.saturating_add(1);
                    let _ = self.report_fault(self.last_tick, err.as_u16(), self.submitted_total);
                    return Err(err);
                }
            }
        }
        if accepted > 0 {
            self.moderation.on_submit();
            let _ = self.adapter.on_irq_rearm(false);
        }
        Ok(accepted)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        self.last_tick = now_tick;
        let _ = self.breaker.poll_tick(now_tick, &self.breaker_policy);
        let mut done = 0usize;
        while done < DRV_MAX_BATCH_SQE {
            match self.adapter.poll_completion(now_tick) {
                Ok(Some(_completion)) => {
                    done += 1;
                    self.in_flight = self.in_flight.saturating_sub(1);
                    self.completed_total = self.completed_total.saturating_add(1);
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = self.report_fault(now_tick, err.as_u16(), self.completed_total);
                    return Err(err);
                }
            }
        }
        if done > 0 {
            let _ = self.breaker.record_success(now_tick, &self.breaker_policy);
        }
        if self.moderation.on_harvest(done, self.in_flight) {
            let _ = self.adapter.on_irq_rearm(true);
        }
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, fault_code: u16) {
        self.queue.clear();
        self.in_flight = 0;
        self.ctrl.mark_quarantined();
        self.moderation.reset_on_quarantine();
        self.adapter.quiesce_and_reset(fault_code);
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrame) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: self
                .adapter
                .manifest()
                .max_queue_depth
                .min(DRV_MAX_BATCH_SQE as u16),
            irq_rearm_watermark: 1,
        }
    }

    fn handle_irq_or_rearm(&mut self, serviced_items: u16) -> bool {
        let armed =
            self.moderation
                .handle_irq_or_rearm(serviced_items, self.in_flight, self.poll_budget());
        if armed {
            let _ = self.adapter.on_irq_rearm(true);
        }
        armed
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: self.adapter.manifest().class_id,
            in_flight: self.in_flight,
            irq_armed: self.moderation.is_irq_armed(),
            quarantined: self.ctrl.is_quarantined()
                || self.breaker.state() == CircuitState::Quarantined,
            completed_total: self.completed_total,
        }
    }
}
