//! Ring 1 SystemProcManager unit specification and cold runtime state types (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::bitset_pool::GenHandle;
use os_abi::circuit_breaker::{CircuitBreakerCell, CircuitBreakerPolicy};
use os_abi::constants::SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS;
use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequest};
use os_abi::service_channel::{ServiceChannelDesc, ServiceState};

/// Declarative registration specification for one managed Ring 1 service or isolated driver unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedUnitSpec {
    pub unit_id: u32,
    pub unit_kind: ManagedUnitKind,
    pub domain_id: u32,
    pub service_id: u32,
    pub dep_mask: u64,
    pub heartbeat_timeout_ticks: u64,
    pub spec_fingerprint: u64,
    pub spawn_req: ProcSpawnRequest,
    pub circuit_policy: CircuitBreakerPolicy,
    pub default_channel: Option<ServiceChannelDesc>,
}

/// Level-triggered reconciliation directive emitted for a managed slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileDirective {
    None,
    WaitingDeps,
    CircuitOpen,
    Spawn,
    Restart,
    Teardown,
    Quarantined,
}

/// Cold metadata for one managed Ring 1 unit slot (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedUnitState {
    pub occupied: bool,
    pub unit_id: u32,
    pub unit_kind: ManagedUnitKind,
    pub domain_id: u32,
    pub service_id: u32,
    pub spec_generation: u32,
    pub observed_generation: u32,
    pub spawned_epoch: u32,
    pub spawned_tick: u64,
    pub last_spec_fingerprint: u64,
    pub proc_handle: Option<GenHandle>,
    pub bound_channel: Option<ServiceChannelDesc>,
    pub service_state: ServiceState,
    pub circuit: CircuitBreakerCell,
    pub circuit_policy: CircuitBreakerPolicy,
    pub heartbeat_timeout_ticks: u64,
    pub last_heartbeat_tick: u64,
    pub spawn_req: ProcSpawnRequest,
    pub restart_count: u32,
    pub last_fault_code: u16,
}

impl ManagedUnitState {
    pub(crate) const fn empty() -> Self {
        Self {
            occupied: false,
            unit_id: 0,
            unit_kind: ManagedUnitKind(0),
            domain_id: 0,
            service_id: 0,
            spec_generation: 0,
            observed_generation: 0,
            spawned_epoch: 0,
            spawned_tick: 0,
            last_spec_fingerprint: 0,
            proc_handle: None,
            bound_channel: None,
            service_state: ServiceState::Unregistered,
            circuit: CircuitBreakerCell::new(),
            circuit_policy: CircuitBreakerPolicy::STANDARD,
            heartbeat_timeout_ticks: SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS,
            last_heartbeat_tick: 0,
            spawn_req: ProcSpawnRequest::empty(),
            restart_count: 0,
            last_fault_code: 0,
        }
    }
}
