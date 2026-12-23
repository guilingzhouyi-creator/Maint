//! Zero-allocation Ring 1 System Process & Service Manager (`SystemProcManager<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, hot/cold SoA split, zero duplicate supervisor state).
//!
//! Strictly governs Ring 1 system services and isolated CPL3 driver domains via `BitDependencyDag`,
//! `CircuitBreakerCell`, `SERVICE_FSM`, Ring 0 `ProcControlPort`, and `UpcallRing`.
//! Ring 2 user sessions and interactive jobs live strictly in `os-user-procmgr`.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::circuit_breaker::{CircuitBreakerCell, CircuitState};
use os_abi::constants::SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::service_channel::ServiceState;
use os_abi::state_machine::SERVICE_FSM;

use crate::dag::BitDependencyDag;
pub use crate::unit_types::{ManagedUnitSpec, ManagedUnitState, ReconcileDirective};

/// Fixed-capacity hot/cold SoA Ring 1 System Process & Service Manager (`1 <= N <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct SystemProcManager<const N: usize = 64> {
    pub(crate) occupied_mask: u64,
    pub(crate) ready_mask: u64,
    pub(crate) teardown_mask: u64,
    pub(crate) revocation_epoch: u64,
    // Hot SoA scan arrays (minimizes cache-line touches during lookup & heartbeat watchdogs).
    pub(crate) hot_unit_ids: [u32; N],
    pub(crate) hot_domain_ids: [u32; N],
    pub(crate) hot_states: [ServiceState; N],
    pub(crate) hot_last_hb: [u64; N],
    pub(crate) hot_hb_timeout: [u64; N],
    pub(crate) dag: BitDependencyDag<N>,
    pub(crate) units: [ManagedUnitState; N],
}

impl<const N: usize> Default for SystemProcManager<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SystemProcManager<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            occupied_mask: 0,
            ready_mask: 0,
            teardown_mask: 0,
            revocation_epoch: 1,
            hot_unit_ids: [0u32; N],
            hot_domain_ids: [0u32; N],
            hot_states: [ServiceState::Unregistered; N],
            hot_last_hb: [0u64; N],
            hot_hb_timeout: [SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS; N],
            dag: BitDependencyDag::new(),
            units: [const { ManagedUnitState::empty() }; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn occupied_mask(&self) -> u64 {
        self.occupied_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn ready_mask(&self) -> u64 {
        self.ready_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn teardown_mask(&self) -> u64 {
        self.teardown_mask
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_unit_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn dag(&self) -> &BitDependencyDag<N> {
        &self.dag
    }

    #[inline]
    #[must_use]
    pub fn find_slot_by_domain(&self, domain_id: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_domain_ids[idx] == domain_id {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    #[must_use]
    pub fn find_slot_by_unit_id(&self, unit_id: u32) -> Option<usize> {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_unit_ids[idx] == unit_id {
                return Some(idx);
            }
        }
        None
    }

    #[must_use]
    pub fn unit(&self, slot: usize) -> Option<&ManagedUnitState> {
        if slot < N && (self.occupied_mask & (1u64 << slot)) != 0 {
            Some(&self.units[slot])
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn set_slot_state(
        &mut self,
        slot: usize,
        next: ServiceState,
    ) -> Result<(), KernelErrorCode> {
        let cur = self.hot_states[slot];
        if cur != next {
            let _ = SERVICE_FSM.transition(cur as u8, next as u8)?;
            self.hot_states[slot] = next;
            self.units[slot].service_state = next;
        }
        Ok(())
    }

    pub(crate) fn step_to_starting(&mut self, slot: usize) -> Result<(), KernelErrorCode> {
        match self.hot_states[slot] {
            ServiceState::Starting => Ok(()),
            ServiceState::Unregistered | ServiceState::Quarantined | ServiceState::Stopped => {
                self.set_slot_state(slot, ServiceState::Starting)
            }
            ServiceState::Running | ServiceState::Degraded => {
                self.set_slot_state(slot, ServiceState::Draining)?;
                self.set_slot_state(slot, ServiceState::Stopped)?;
                self.set_slot_state(slot, ServiceState::Starting)
            }
            ServiceState::Draining => {
                self.set_slot_state(slot, ServiceState::Stopped)?;
                self.set_slot_state(slot, ServiceState::Starting)
            }
        }
    }

    /// Register a Ring 1 managed unit with explicit [`ProcessRealm`] enforcement:
    /// strictly accepts Ring 1 realms (`GovernanceControl`, `SystemDaemon`, `DriverHost`) and
    /// rejects Ring 0 (`KernelCore`) or Ring 2 (`UserSession`, `UserApplication`) with `PermissionDenied`.
    pub fn register_unit_in_realm(
        &mut self,
        realm: ProcessRealm,
        spec: &ManagedUnitSpec,
    ) -> Result<usize, KernelErrorCode> {
        if !realm.is_ring1_managed() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.register_unit(spec)
    }

    /// Register or update a managed system unit specification (rejects DAG cycles & invalid specs).
    pub fn register_unit(&mut self, spec: &ManagedUnitSpec) -> Result<usize, KernelErrorCode> {
        spec.spawn_req.validate()?;
        spec.circuit_policy.validate()?;
        if let Some(ch) = spec.default_channel {
            ch.validate()?;
        }
        if !spec.unit_kind.is_valid()
            || spec.unit_id == 0
            || spec.domain_id == 0
            || spec.service_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let hb_timeout = spec.heartbeat_timeout_ticks.max(1);
        if let Some(existing) = self.find_slot_by_unit_id(spec.unit_id) {
            if self.hot_domain_ids[existing] != spec.domain_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            self.dag.set_node(existing, spec.dep_mask)?;
            let u = &mut self.units[existing];
            if u.last_spec_fingerprint != spec.spec_fingerprint {
                u.last_spec_fingerprint = spec.spec_fingerprint;
                u.spec_generation = u.spec_generation.saturating_add(1);
                u.spawn_req = spec.spawn_req;
                u.circuit_policy = spec.circuit_policy;
                u.heartbeat_timeout_ticks = hb_timeout;
                u.bound_channel = spec.default_channel;
                self.hot_hb_timeout[existing] = hb_timeout;
            }
            return Ok(existing);
        }
        if self.find_slot_by_domain(spec.domain_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.dag.set_node(slot, spec.dep_mask)?;
        self.occupied_mask |= 1u64 << slot;
        self.teardown_mask &= !(1u64 << slot);
        self.hot_unit_ids[slot] = spec.unit_id;
        self.hot_domain_ids[slot] = spec.domain_id;
        self.hot_states[slot] = ServiceState::Unregistered;
        self.hot_last_hb[slot] = 0;
        self.hot_hb_timeout[slot] = hb_timeout;
        self.units[slot] = ManagedUnitState {
            occupied: true,
            unit_id: spec.unit_id,
            unit_kind: spec.unit_kind,
            domain_id: spec.domain_id,
            service_id: spec.service_id,
            spec_generation: 1,
            observed_generation: 0,
            spawned_epoch: 0,
            spawned_tick: 0,
            last_spec_fingerprint: spec.spec_fingerprint,
            proc_handle: None,
            bound_channel: spec.default_channel,
            service_state: ServiceState::Unregistered,
            circuit: CircuitBreakerCell::new(),
            circuit_policy: spec.circuit_policy,
            heartbeat_timeout_ticks: hb_timeout,
            last_heartbeat_tick: 0,
            spawn_req: spec.spawn_req,
            restart_count: 0,
            last_fault_code: 0,
        };
        Ok(slot)
    }

    /// Mark `slot` for orderly teardown on the next reconciliation tick.
    pub fn request_teardown(&mut self, slot: usize) -> Result<(), KernelErrorCode> {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        self.teardown_mask |= 1u64 << slot;
        Ok(())
    }

    /// Evaluate level-triggered reconciliation directive for `slot` at `now_tick`.
    pub fn evaluate_slot(&mut self, slot: usize, now_tick: u64) -> ReconcileDirective {
        if slot >= N || (self.occupied_mask & (1u64 << slot)) == 0 {
            return ReconcileDirective::None;
        }
        if (self.teardown_mask & (1u64 << slot)) != 0 {
            return ReconcileDirective::Teardown;
        }
        let pol = self.units[slot].circuit_policy;
        let cstate = self.units[slot].circuit.poll_tick(now_tick, &pol);
        if cstate == CircuitState::Open {
            return ReconcileDirective::CircuitOpen;
        }
        if self.hot_states[slot] == ServiceState::Quarantined && cstate != CircuitState::HalfOpen {
            return ReconcileDirective::Quarantined;
        }
        if !self.dag.is_ready(slot, self.ready_mask) {
            return ReconcileDirective::WaitingDeps;
        }
        let u = &self.units[slot];
        if u.proc_handle.is_none() {
            if u.restart_count == 0 {
                ReconcileDirective::Spawn
            } else {
                ReconcileDirective::Restart
            }
        } else if u.observed_generation != u.spec_generation {
            ReconcileDirective::Restart
        } else {
            ReconcileDirective::None
        }
    }
}
