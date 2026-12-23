//! Declarative compile-time finite state machine transition tables (`ConstFsm`).
//!
//! Replaces ad-hoc scattered `if`/`match` state checks with branch-free 16-bit adjacency
//! masks (`(allowed_next[from] >> to) & 1 != 0`) verified by Kani for terminal absorption.

use crate::constants::{
    DRV_LOOP_ARMED, DRV_LOOP_FAULTED, DRV_LOOP_QUIESCING, DRV_LOOP_RUNNING, DRV_LOOP_STOPPED,
    SVC_APPROVAL_APPROVED, SVC_APPROVAL_CANCELLED, SVC_APPROVAL_CONSUMED, SVC_APPROVAL_DENIED,
    SVC_APPROVAL_EXPIRED, SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN,
    SVC_CIRCUIT_QUARANTINED, SVC_DEV_STATE_ADMITTED, SVC_DEV_STATE_BINDING, SVC_DEV_STATE_DEGRADED,
    SVC_DEV_STATE_DETACHED, SVC_DEV_STATE_MATCHED, SVC_DEV_STATE_ONLINE, SVC_DEV_STATE_QUARANTINED,
};
use crate::error::KernelErrorCode;

/// Compile-time state transition matrix supporting up to 32 states (`O(1)`, 0 heap, 0 branches).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstFsm<const STATES: usize> {
    allowed_next: [u32; STATES],
    terminal_mask: u32,
}

impl<const STATES: usize> ConstFsm<STATES> {
    #[must_use]
    pub const fn new(allowed_next: [u32; STATES], terminal_mask: u32) -> Self {
        assert!(STATES > 0 && STATES <= 32);
        let mut s = 0usize;
        while s < STATES {
            if ((terminal_mask >> s) & 1) != 0 {
                // Terminal/absorbing states MUST have zero outgoing transitions.
                assert!(allowed_next[s] == 0);
            }
            s += 1;
        }
        Self {
            allowed_next,
            terminal_mask,
        }
    }

    /// True iff transitioning directly from `from` to `to` is permitted by the FSM table.
    #[inline(always)]
    #[must_use]
    pub const fn can_transition(&self, from: u8, to: u8) -> bool {
        let f = from as usize;
        let t = to as usize;
        f < STATES && t < STATES && ((self.allowed_next[f] >> t) & 1) != 0
    }

    /// Validate a transition `from -> to`, returning `Ok(to)` or `Err(KernelErrorCode::InvalidRequest)`.
    #[inline(always)]
    pub const fn transition(&self, from: u8, to: u8) -> Result<u8, KernelErrorCode> {
        if self.can_transition(from, to) {
            Ok(to)
        } else {
            Err(KernelErrorCode::InvalidRequest)
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_terminal(&self, state: u8) -> bool {
        let s = state as usize;
        s < STATES && ((self.terminal_mask >> s) & 1) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn allowed_mask(&self, from: u8) -> u32 {
        let f = from as usize;
        if f < STATES { self.allowed_next[f] } else { 0 }
    }
}

const fn bit(s: u8) -> u32 {
    1u32 << s
}

/// Canonical 9-state Thread/TCB lifecycle FSM (`ThreadState`):
/// `0=Free, 1=Ready, 2=Running, 3=BlockedIpc, 4=BlockedSleep, 5=Depleted, 6=Draining, 7=Zombie, 8=Retired`.
pub const THREAD_FSM: ConstFsm<9> = ConstFsm::new(
    [
        bit(1),                                     // 0: Free -> Ready
        bit(2) | bit(6),                            // 1: Ready -> Running | Draining
        bit(1) | bit(3) | bit(4) | bit(5) | bit(6), // 2: Running -> Ready | Blocked* | Depleted | Draining
        bit(1) | bit(2) | bit(6), // 3: BlockedIpc -> Ready | Running (DirectIPC) | Draining
        bit(1) | bit(6),          // 4: BlockedSleep -> Ready | Draining
        bit(1) | bit(6),          // 5: Depleted -> Ready | Draining
        bit(7),                   // 6: Draining -> Zombie (after QSBR epoch)
        bit(0) | bit(8),          // 7: Zombie -> Free | Retired (u32::MAX)
        0,                        // 8: Retired (absorbing)
    ],
    bit(8),
);

/// Canonical 6-state Process lifecycle FSM:
/// `0=Free, 1=Active, 2=Draining, 3=Zombie, 4=Reaped, 5=Retired`.
pub const PROCESS_FSM: ConstFsm<6> = ConstFsm::new(
    [
        bit(1),          // 0: Free -> Active
        bit(2),          // 1: Active -> Draining
        bit(3),          // 2: Draining -> Zombie
        bit(4),          // 3: Zombie -> Reaped
        bit(0) | bit(5), // 4: Reaped -> Free | Retired
        0,               // 5: Retired (absorbing)
    ],
    bit(5),
);

/// Canonical 7-state Ring 1 Service Supervisor FSM (`ServiceState`):
/// `0=Unregistered, 1=Starting, 2=Running, 3=Degraded, 4=Draining, 5=Quarantined, 6=Stopped`.
pub const SERVICE_FSM: ConstFsm<7> = ConstFsm::new(
    [
        bit(1),                            // 0: Unregistered -> Starting
        bit(2) | bit(5) | bit(6),          // 1: Starting -> Running | Quarantined | Stopped
        bit(3) | bit(4) | bit(5) | bit(6), // 2: Running -> Degraded | Draining | Quarantined | Stopped
        bit(2) | bit(4) | bit(5) | bit(6), // 3: Degraded -> Running | Draining | Quarantined | Stopped
        bit(6) | bit(5),                   // 4: Draining -> Stopped | Quarantined
        bit(1) | bit(6),                   // 5: Quarantined -> Starting (manual rescue) | Stopped
        bit(1) | bit(0),                   // 6: Stopped -> Starting | Unregistered
    ],
    0,
);

/// Canonical 6-state Governance Approval FSM (`RING0_APPROVAL_*`):
/// `Pending -> Approved|Denied|Expired|Cancelled`; `Approved -> Consumed|Expired|Cancelled`;
/// `Denied`, `Expired`, `Cancelled`, `Consumed` are strictly absorbing terminal states.
pub const APPROVAL_FSM: ConstFsm<6> = ConstFsm::new(
    [
        bit(SVC_APPROVAL_APPROVED)
            | bit(SVC_APPROVAL_DENIED)
            | bit(SVC_APPROVAL_EXPIRED)
            | bit(SVC_APPROVAL_CANCELLED),
        bit(SVC_APPROVAL_CONSUMED) | bit(SVC_APPROVAL_EXPIRED) | bit(SVC_APPROVAL_CANCELLED),
        0,
        0,
        0,
        0,
    ],
    bit(SVC_APPROVAL_DENIED)
        | bit(SVC_APPROVAL_EXPIRED)
        | bit(SVC_APPROVAL_CANCELLED)
        | bit(SVC_APPROVAL_CONSUMED),
);

/// Canonical 8-state Device Lifecycle FSM (`DeviceLifecycleState`):
/// `Discovered -> Matched|Detached`, `Matched -> Admitted|Quarantined`, `Admitted -> Binding|Quarantined`,
/// `Binding -> Online|Quarantined`, `Online -> Degraded|Quarantined|Detached`,
/// `Degraded -> Online|Quarantined|Detached`, `Quarantined -> Matched|Detached`, `Detached` absorbing.
pub const DEVICE_FSM: ConstFsm<8> = ConstFsm::new(
    [
        bit(SVC_DEV_STATE_MATCHED) | bit(SVC_DEV_STATE_DETACHED),
        bit(SVC_DEV_STATE_ADMITTED) | bit(SVC_DEV_STATE_QUARANTINED),
        bit(SVC_DEV_STATE_BINDING) | bit(SVC_DEV_STATE_QUARANTINED),
        bit(SVC_DEV_STATE_ONLINE) | bit(SVC_DEV_STATE_QUARANTINED),
        bit(SVC_DEV_STATE_DEGRADED) | bit(SVC_DEV_STATE_QUARANTINED) | bit(SVC_DEV_STATE_DETACHED),
        bit(SVC_DEV_STATE_ONLINE) | bit(SVC_DEV_STATE_QUARANTINED) | bit(SVC_DEV_STATE_DETACHED),
        bit(SVC_DEV_STATE_MATCHED) | bit(SVC_DEV_STATE_DETACHED),
        0,
    ],
    bit(SVC_DEV_STATE_DETACHED),
);

/// Canonical 4-state Circuit Breaker FSM (`Closed <-> Open <-> HalfOpen -> Quarantined`).
pub const CIRCUIT_FSM: ConstFsm<4> = ConstFsm::new(
    [
        bit(SVC_CIRCUIT_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
        bit(SVC_CIRCUIT_HALF_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
        bit(SVC_CIRCUIT_CLOSED) | bit(SVC_CIRCUIT_OPEN) | bit(SVC_CIRCUIT_QUARANTINED),
        bit(SVC_CIRCUIT_CLOSED),
    ],
    0,
);

/// Canonical 6-state CPL3 Driver Domain Loop FSM (`Init -> Armed -> Running -> Quiescing|Faulted -> Stopped`).
pub const DRIVER_LOOP_FSM: ConstFsm<6> = ConstFsm::new(
    [
        bit(DRV_LOOP_ARMED) | bit(DRV_LOOP_FAULTED),
        bit(DRV_LOOP_RUNNING) | bit(DRV_LOOP_FAULTED),
        bit(DRV_LOOP_QUIESCING) | bit(DRV_LOOP_FAULTED),
        bit(DRV_LOOP_STOPPED) | bit(DRV_LOOP_FAULTED),
        bit(DRV_LOOP_STOPPED),
        0,
    ],
    bit(DRV_LOOP_STOPPED),
);
