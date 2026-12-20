//! Lifecycle reconciliation, heartbeat promotion, cascading DAG fault teardown, and Ring 0
//! upcall ingestion for [`SystemProcManager`].

use os_abi::bitset_pool::GenHandle;
use os_abi::codec::read_u32_le;
use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION, DOMAIN_PROCMGR};
use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;
use os_abi::procmgr_abi::{
    DomainTeardownHookPort, HeartbeatFrameV2, ProcControlPort, ProcExitNotifyV2,
};
use os_abi::service_channel::{ServiceChannelDescV2, ServiceStateV2};
use os_abi::upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};

use crate::circuit::CircuitState;
use crate::manager::SystemProcManager;
use crate::unit_types::ManagedUnitState;

/// Fault handling outcome including cascaded transitive dependent domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultHandleOutcome {
    pub slot: usize,
    pub exit_notify: Option<ProcExitNotifyV2>,
    pub circuit_state: CircuitState,
    pub cascaded_dependents: usize,
    pub cascaded_domain_mask: u64,
}

impl<const N: usize> SystemProcManager<N> {
    /// Spawn or restart `slot` via Ring 0 `ProcControlPort`.
    /// Transitions strictly to `ServiceStateV2::Starting` and leaves `ready_mask` cleared until
    /// the spawned domain publishes its first validated [`HeartbeatFrameV2`].
    pub fn reconcile_spawn<C: ProcControlPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        channel: Option<ServiceChannelDescV2>,
        now_tick: u64,
    ) -> Result<GenHandle, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if !self.dag.is_ready(slot, self.ready_mask) || !self.units[slot].circuit.allows_execution()
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(old) = self.units[slot].proc_handle.take() {
            let _ = ctrl.teardown_cascade(old, 0);
            self.ready_mask &= !(1u64 << slot);
        }
        let req = self.units[slot].spawn_req;
        let handle = ctrl.spawn_process(&req)?;
        let effective_chan = channel.or(self.units[slot].bound_channel);
        if let Some(desc) = effective_chan {
            ctrl.bind_channel(handle, &desc)?;
            self.units[slot].bound_channel = Some(desc);
        }
        self.step_to_starting(slot)?;
        let u = &mut self.units[slot];
        u.proc_handle = Some(handle);
        u.observed_generation = u.spec_generation;
        u.last_heartbeat_tick = now_tick;
        self.hot_last_hb[slot] = now_tick;
        self.ready_mask &= !(1u64 << slot);
        Ok(handle)
    }

    /// Orderly teardown for a slot marked via [`SystemProcManager::request_teardown`]:
    /// tears down the unit + its live dependents, removes it from the DAG, and notifies `hook`.
    pub fn reconcile_teardown<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        slot: usize,
        ctrl: &mut C,
        hook: &mut H,
    ) -> Result<Option<ProcExitNotifyV2>, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let domain_id = self.hot_domain_ids[slot];
        let _ = self.cascade_dependents(slot, ctrl, hook, 0);
        let notify = if let Some(ph) = self.units[slot].proc_handle.take() {
            Some(ctrl.teardown_cascade(ph, 0)?)
        } else {
            None
        };
        match self.hot_states[slot] {
            ServiceStateV2::Running | ServiceStateV2::Degraded => {
                self.set_slot_state(slot, ServiceStateV2::Draining)?;
                self.set_slot_state(slot, ServiceStateV2::Stopped)?;
            }
            ServiceStateV2::Starting | ServiceStateV2::Draining => {
                self.set_slot_state(slot, ServiceStateV2::Stopped)?;
            }
            ServiceStateV2::Unregistered
            | ServiceStateV2::Stopped
            | ServiceStateV2::Quarantined => {}
        }
        let bit = 1u64 << slot;
        self.ready_mask &= !bit;
        self.teardown_mask &= !bit;
        self.occupied_mask &= !bit;
        self.hot_unit_ids[slot] = 0;
        self.hot_domain_ids[slot] = 0;
        self.hot_states[slot] = ServiceStateV2::Unregistered;
        self.hot_last_hb[slot] = 0;
        self.units[slot] = ManagedUnitState::empty();
        let _ = self.dag.remove_node(slot);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        hook.on_domain_faulted(domain_id);
        Ok(notify)
    }

    /// Record a validated `HeartbeatFrameV2`: advances healthy circuit breaker state and promotes
    /// `Starting` (or recovered `Degraded`) units to `ServiceStateV2::Running` + `ready_mask`.
    pub fn ingest_heartbeat(&mut self, hb: &HeartbeatFrameV2) -> Result<usize, KernelErrorCode> {
        hb.validate()?;
        let slot = self
            .find_slot_by_domain(hb.domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.units[slot].proc_handle.is_none() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let pol = self.units[slot].circuit_policy;
        self.units[slot].last_heartbeat_tick = hb.tick;
        self.hot_last_hb[slot] = hb.tick;
        if hb.error_streak == 0 {
            let _ = self.units[slot].circuit.record_success(hb.tick, &pol);
            if matches!(
                self.hot_states[slot],
                ServiceStateV2::Starting | ServiceStateV2::Degraded
            ) {
                self.set_slot_state(slot, ServiceStateV2::Running)?;
                self.ready_mask |= 1u64 << slot;
            }
        }
        Ok(slot)
    }

    fn cascade_dependents<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        root_slot: usize,
        ctrl: &mut C,
        hook: &mut H,
        fault_code: i32,
    ) -> (usize, u64) {
        let mut visited = 1u64 << root_slot;
        let mut frontier = self.dag.direct_dependents(root_slot) & self.occupied_mask & !visited;
        let mut cascaded_mask = 0u64;
        let mut cascaded = 0usize;
        while frontier != 0 {
            let mut next_frontier = 0u64;
            let mut scan = frontier;
            while scan != 0 {
                let dep = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let bit = 1u64 << dep;
                visited |= bit;
                cascaded_mask |= bit;
                self.ready_mask &= !bit;
                if let Some(ph) = self.units[dep].proc_handle.take() {
                    let _ = ctrl.teardown_cascade(ph, fault_code);
                }
                let next_st = match self.hot_states[dep] {
                    ServiceStateV2::Running | ServiceStateV2::Degraded => ServiceStateV2::Degraded,
                    ServiceStateV2::Starting | ServiceStateV2::Draining => ServiceStateV2::Stopped,
                    other => other,
                };
                let _ = self.set_slot_state(dep, next_st);
                hook.on_domain_faulted(self.hot_domain_ids[dep]);
                cascaded += 1;
                next_frontier |= self.dag.direct_dependents(dep) & self.occupied_mask & !visited;
            }
            frontier = next_frontier;
        }
        (cascaded, cascaded_mask)
    }

    /// Handle a verified Ring 0 `FaultFrameV2`: trigger Ring 0 cascade teardown (incl. DMA/PASID),
    /// cascade-degrade/stop transitive DAG dependents, invoke `hook` for bus/plumber revocation,
    /// bump monotonic `revocation_epoch`, advance circuit breaker, and clear `ready_mask`.
    pub fn handle_fault<C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        domain_id: u32,
        fault: &FaultFrameV2,
        ctrl: &mut C,
        hook: &mut H,
        now_tick: u64,
    ) -> Result<FaultHandleOutcome, KernelErrorCode> {
        fault.validate()?;
        let slot = self
            .find_slot_by_domain(domain_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        self.ready_mask &= !(1u64 << slot);
        let exit_code = -i32::from(fault.fault_code);
        let exit_notify = if let Some(ph) = self.units[slot].proc_handle.take() {
            Some(ctrl.teardown_cascade(ph, exit_code)?)
        } else {
            None
        };
        let (cascaded_dependents, cascaded_domain_mask) =
            self.cascade_dependents(slot, ctrl, hook, exit_code);
        hook.on_domain_faulted(domain_id);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        let pol = self.units[slot].circuit_policy;
        let seed = now_tick ^ (u64::from(domain_id) << 16) ^ u64::from(fault.fault_code);
        let cstate = self.units[slot]
            .circuit
            .record_failure(now_tick, seed, &pol);
        let next_state = if cstate == CircuitState::Open {
            ServiceStateV2::Quarantined
        } else {
            match self.hot_states[slot] {
                ServiceStateV2::Running | ServiceStateV2::Degraded => ServiceStateV2::Degraded,
                ServiceStateV2::Starting | ServiceStateV2::Draining => ServiceStateV2::Stopped,
                ServiceStateV2::Quarantined => ServiceStateV2::Quarantined,
                ServiceStateV2::Unregistered | ServiceStateV2::Stopped => self.hot_states[slot],
            }
        };
        self.set_slot_state(slot, next_state)?;
        let u = &mut self.units[slot];
        u.last_fault_code = fault.fault_code;
        u.restart_count = u.restart_count.saturating_add(1);
        Ok(FaultHandleOutcome {
            slot,
            exit_notify,
            circuit_state: cstate,
            cascaded_dependents,
            cascaded_domain_mask,
        })
    }

    /// Consume Ring 0 -> Ring 1 `ProcExited` / `DomainFault` upcall events directly from `UpcallRingV2`.
    pub fn ingest_upcalls<const CAP: usize, C: ProcControlPort, H: DomainTeardownHookPort>(
        &mut self,
        upcalls: &mut UpcallRingV2<CAP>,
        ctrl: &mut C,
        hook: &mut H,
        now_tick: u64,
    ) -> usize {
        let mut buf = [KernelUpcallEventV2::empty(); 8];
        let kind_mask = KernelUpcallKind::ProcExited.bit() | KernelUpcallKind::DomainFault.bit();
        let n = upcalls.drain_for_domain(u32::from(DOMAIN_PROCMGR), kind_mask, &mut buf);
        let mut handled = 0usize;
        for ev in buf.iter().take(n) {
            if ev.validate().is_err() {
                continue;
            }
            let dom_id = ev.source_domain_id;
            let mut f = FaultFrameV2 {
                magic: ABI_FAULT_MAGIC,
                abi_version: ABI_VERSION,
                fault_code: (ev.detail_code & 0xFFFF) as u16,
                faulting_tcb_id: ev.subject_id,
                reserved0: 0,
                flags: 0,
                faulting_badge: u64::from(dom_id),
                addr_or_detail_hash: ev.payload_word0,
                policy_epoch: u64::from(ev.epoch.max(1)),
                reserved1: [0; 20],
                crc32c: 0,
            };
            let wire = f.to_le_bytes();
            f.crc32c = read_u32_le(&wire, 60);
            if self.handle_fault(dom_id, &f, ctrl, hook, now_tick).is_ok() {
                handled += 1;
            }
        }
        handled
    }

    /// Explicitly transition a managed unit's lifecycle state validated by `SERVICE_FSM`.
    #[inline]
    pub fn transition_state(
        &mut self,
        slot: usize,
        to: ServiceStateV2,
    ) -> Result<ServiceStateV2, KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.set_slot_state(slot, to)?;
        if to == ServiceStateV2::Running {
            self.ready_mask |= 1u64 << slot;
        } else {
            self.ready_mask &= !(1u64 << slot);
        }
        Ok(to)
    }

    /// O(live) hot-SoA heartbeat timeout scanner covering both `Running` and `Starting` units.
    #[inline]
    #[must_use]
    pub fn scan_liveness_timeouts(&self, now_tick: u64) -> u64 {
        let mut timed_out = 0u64;
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if matches!(
                self.hot_states[slot],
                ServiceStateV2::Running | ServiceStateV2::Starting
            ) && now_tick.saturating_sub(self.hot_last_hb[slot]) > self.hot_hb_timeout[slot]
            {
                timed_out |= 1u64 << slot;
            }
        }
        timed_out
    }
}
