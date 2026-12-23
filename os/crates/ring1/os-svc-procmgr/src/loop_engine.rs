//! Standardized 6-stage Ring 1 Process Manager Execution Loop (`ProcMgrLoop`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, bounded per-tick work quanta).

use os_abi::async_abi::{AsyncCqe, AsyncSqe};
use os_abi::codec::read_u32_le;
use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION, SVC_MAX_PROCMGR_ACTIONS};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrame;
use os_abi::procmgr_abi::{DomainTeardownHookPort, HeartbeatFrame, ProcControlPort};
use os_abi::upcall_abi::UpcallRing;

use crate::async_sched::AsyncTaskScheduler;
use crate::manager::{ReconcileDirective, SystemProcManager};
use os_abi::circuit_breaker::CircuitState;

/// Non-blocking inputs drained at the start of one `ProcMgrLoop::step_tick` pass.
#[derive(Debug, Clone, Copy)]
pub struct ProcMgrTickInput<'a> {
    pub now_tick: u64,
    pub heartbeats: &'a [HeartbeatFrame],
    pub faults: &'a [(u32, FaultFrame)],
    pub async_cqes: &'a [AsyncCqe],
}

/// Telemetry summary produced by one bounded `ProcMgrLoop` reconciliation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcMgrLoopStats {
    pub ticks_executed: u64,
    pub upcalls_ingested: usize,
    pub heartbeats_ingested: usize,
    pub faults_processed: usize,
    pub dependents_cascaded: usize,
    pub liveness_timeouts_faulted: usize,
    pub spawns_dispatched: usize,
    pub teardowns_dispatched: usize,
    pub async_cqes_processed: usize,
    pub async_sqes_staged: usize,
    pub circuits_tripped_open: usize,
    pub ready_units: usize,
    pub should_park: bool,
}

/// Ring 1 Process Manager level-triggered reconciliation loop (`P0..=P5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcMgrLoop {
    ticks_executed: u64,
}

impl ProcMgrLoop {
    #[must_use]
    pub const fn new() -> Self {
        Self { ticks_executed: 0 }
    }

    #[must_use]
    pub const fn ticks_executed(&self) -> u64 {
        self.ticks_executed
    }

    /// Record one live Ring 1 watchdog supervisor heartbeat tick.
    pub fn record_watchdog_tick(&mut self) {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
    }

    /// Execute bounded Stages `P0..=P5` connecting upcall draining, heartbeats, cascading faults,
    /// teardown directives, channel-bound spawning, and Ring 1 cooperative async SQE/CQE pumping.
    // ALLOW_REASON: Explicit zero-alloc borrowed subsystems avoid wrapper boilerplate on the Ring 1 loop.
    #[allow(clippy::too_many_arguments)]
    pub fn step_tick<
        const N: usize,
        const UPCALL_CAP: usize,
        const ASYNC_TASKS: usize,
        C: ProcControlPort,
        H: DomainTeardownHookPort,
    >(
        &mut self,
        mgr: &mut SystemProcManager<N>,
        ctrl: &mut C,
        hook: &mut H,
        upcalls: Option<&mut UpcallRing<UPCALL_CAP>>,
        mut async_pump: Option<(&mut AsyncTaskScheduler<ASYNC_TASKS>, &mut [AsyncSqe])>,
        input: &ProcMgrTickInput<'_>,
    ) -> Result<ProcMgrLoopStats, KernelErrorCode> {
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        let mut stats = ProcMgrLoopStats {
            ticks_executed: self.ticks_executed,
            ..ProcMgrLoopStats::default()
        };

        // P0: Drain Ring 0 upcalls, HeartbeatFrame, FaultFrame, and Ring 0 AsyncCqe completions.
        if let Some(ring) = upcalls {
            stats.upcalls_ingested = mgr.ingest_upcalls(ring, ctrl, hook, input.now_tick);
        }
        for hb in input.heartbeats.iter().take(SVC_MAX_PROCMGR_ACTIONS) {
            if mgr.ingest_heartbeat(hb).is_ok() {
                stats.heartbeats_ingested += 1;
            }
        }
        for &(domain_id, ref fault) in input.faults.iter().take(SVC_MAX_PROCMGR_ACTIONS) {
            if let Ok(out) = mgr.handle_fault(domain_id, fault, ctrl, hook, input.now_tick) {
                stats.faults_processed += 1;
                stats.dependents_cascaded += out.cascaded_dependents;
                if out.circuit_state == CircuitState::Open {
                    stats.circuits_tripped_open += 1;
                }
                if let Some((sched, _)) = async_pump.as_mut() {
                    let _ = sched.cancel_domain(domain_id);
                }
            }
        }
        if let Some((sched, _)) = async_pump.as_mut()
            && !input.async_cqes.is_empty()
        {
            stats.async_cqes_processed = sched.on_cqe_batch(input.async_cqes);
        }

        // P1: Convert heartbeat liveness timeouts (Running + Starting) into synthetic faults.
        let mut timed_out = mgr.scan_liveness_timeouts(input.now_tick);
        let mut budget = SVC_MAX_PROCMGR_ACTIONS;
        while timed_out != 0 && budget > 0 {
            let slot = timed_out.trailing_zeros() as usize;
            timed_out &= timed_out - 1;
            budget -= 1;
            if let Some(u) = mgr.unit(slot) {
                let dom_id = u.domain_id;
                let mut timeout_fault = FaultFrame {
                    magic: ABI_FAULT_MAGIC,
                    abi_version: ABI_VERSION,
                    fault_code: KernelErrorCode::Overrun.as_u16(),
                    faulting_tcb_id: u.unit_id,
                    reserved0: 0,
                    flags: 0,
                    faulting_badge: u64::from(dom_id),
                    addr_or_detail_hash: input.now_tick,
                    policy_epoch: u64::from(u.spawn_req.policy_epoch),
                    reserved1: [0; 20],
                    crc32c: 0,
                };
                let wire = timeout_fault.to_le_bytes();
                timeout_fault.crc32c = read_u32_le(&wire, 60);
                if let Ok(out) =
                    mgr.handle_fault(dom_id, &timeout_fault, ctrl, hook, input.now_tick)
                {
                    stats.liveness_timeouts_faulted += 1;
                    stats.dependents_cascaded += out.cascaded_dependents;
                    if out.circuit_state == CircuitState::Open {
                        stats.circuits_tripped_open += 1;
                    }
                    if let Some((sched, _)) = async_pump.as_mut() {
                        let _ = sched.cancel_domain(dom_id);
                    }
                }
            }
        }

        // P2..P4: Evaluate O(1) BitDependencyDag readiness, teardowns & circuit breaker.
        let mut scan = mgr.occupied_mask();
        let mut action_budget = SVC_MAX_PROCMGR_ACTIONS;
        while scan != 0 && action_budget > 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            match mgr.evaluate_slot(slot, input.now_tick) {
                ReconcileDirective::Teardown => {
                    let dom_id = mgr.unit(slot).map_or(0, |u| u.domain_id);
                    if mgr.reconcile_teardown(slot, ctrl, hook).is_ok() {
                        stats.teardowns_dispatched += 1;
                        action_budget -= 1;
                        if dom_id != 0
                            && let Some((sched, _)) = async_pump.as_mut()
                        {
                            let _ = sched.cancel_domain(dom_id);
                        }
                    }
                }
                ReconcileDirective::Spawn | ReconcileDirective::Restart
                    if mgr
                        .reconcile_spawn(slot, ctrl, None, input.now_tick)
                        .is_ok() =>
                {
                    stats.spawns_dispatched += 1;
                    action_budget -= 1;
                }
                _ => {}
            }
        }

        // P5: Stage batched Ring 1 async SQEs (incl. Ring 0 epoch cancels) and publish park advisory.
        if let Some((sched, sqe_out)) = async_pump {
            stats.async_sqes_staged = sched.stage_sqe_batch(sqe_out);
        }
        stats.ready_units = mgr.ready_mask().count_ones() as usize;
        stats.should_park = stats.upcalls_ingested == 0
            && stats.faults_processed == 0
            && stats.liveness_timeouts_faulted == 0
            && stats.spawns_dispatched == 0
            && stats.teardowns_dispatched == 0
            && stats.async_cqes_processed == 0
            && stats.async_sqes_staged == 0;
        Ok(stats)
    }
}
