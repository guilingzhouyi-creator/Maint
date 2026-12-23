//! Ring 0 brokered channel pinning, syscall realm gating, and terminal lifecycle anchors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Enforces strict privilege boundaries between Ring 1 (`SYSD.ELF`) and Ring 2 (`CONSOLE.ELF`):
//! - Ring 2 processes NEVER create channels directly; only Ring 1 governance/daemons pin channels.
//! - Every channel call stamps a kernel-verified [`AuthenticatedPeer`] bound to `(pid, proc_gen)`.
//! - [`SyscallRealmPolicy`] blocks Ring 2 privilege escalation (`SwitchFocus`, `DriverGrantBind`,
//!   `SystemPowerHalt`, Ring 1 `ProcLifecycleOp`) and emits `KernelUpcallKind::SecurityViolation`.
//! - [`TerminalLifecycleAnchorTable`] binds session surfaces/channels/leases to a Ring 2 terminal's
//!   `(pid, proc_gen)` so terminal exit/crash atomically tears down all handles with zero ABA.

use os_abi::bitset_pool::SlotMask64;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm, TerminalLifecycleAnchor};
use os_abi::syscall_abi::ClosedSyscallOp;
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};

use super::lease_table::IpcLeaseTable;

/// Stateless Ring 0 hardware-caller syscall realm enforcement policy.
pub struct SyscallRealmPolicy;

impl SyscallRealmPolicy {
    /// Authorize a syscall strictly from kernel-tracked `caller_realm` (never payload fields).
    pub const fn authorize_syscall(
        caller_realm: ProcessRealm,
        op: ClosedSyscallOp,
        target_realm: Option<ProcessRealm>,
        is_focus_switch: bool,
    ) -> Result<(), KernelErrorCode> {
        if matches!(caller_realm, ProcessRealm::DriverHost) {
            return match op {
                ClosedSyscallOp::ClockRead
                | ClosedSyscallOp::UserWaitNotify
                | ClosedSyscallOp::IrqAckWait => Ok(()),
                _ => Err(KernelErrorCode::PermissionDenied),
            };
        }
        if !caller_realm.is_ring2_user() {
            return Ok(());
        }
        match op {
            ClosedSyscallOp::DriverGrantBind
            | ClosedSyscallOp::DriverDmaControl
            | ClosedSyscallOp::DeviceInventoryQuery
            | ClosedSyscallOp::FirmwareQuery
            | ClosedSyscallOp::ServiceBindChannel
            | ClosedSyscallOp::IrqAckWait
            | ClosedSyscallOp::RescueProbe
            | ClosedSyscallOp::AuditDrain
            | ClosedSyscallOp::AuditAck => Err(KernelErrorCode::PermissionDenied),
            ClosedSyscallOp::InputQueueOp if is_focus_switch => {
                Err(KernelErrorCode::PermissionDenied)
            }
            ClosedSyscallOp::ProcLifecycleOp => match target_realm {
                Some(r) if r.is_ring2_user() => Ok(()),
                _ => Err(KernelErrorCode::PermissionDenied),
            },
            _ => Ok(()),
        }
    }

    /// Hardware power-halt is strictly restricted to Ring 0 and Ring 1 governance/system daemons.
    pub const fn authorize_power_halt(caller_realm: ProcessRealm) -> Result<(), KernelErrorCode> {
        match caller_realm {
            ProcessRealm::KernelCore
            | ProcessRealm::GovernanceControl
            | ProcessRealm::SystemDaemon => Ok(()),
            ProcessRealm::DriverHost
            | ProcessRealm::UserSession
            | ProcessRealm::UserApplication => Err(KernelErrorCode::PermissionDenied),
        }
    }

    /// Emit a Ring 0 -> Ring 1 `SecurityViolation` upcall whenever an escalation attempt is blocked.
    pub fn emit_violation_upcall<const CAP: usize>(
        upcalls: &mut UpcallRing<CAP>,
        gov_domain_id: u32,
        caller_domain_id: u32,
        caller_pid: u16,
        op_code: u32,
        tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        upcalls.push(KernelUpcallEvent {
            kind: KernelUpcallKind::SecurityViolation as u16,
            severity: 3,
            target_domain_id: gov_domain_id,
            source_domain_id: caller_domain_id,
            subject_id: u32::from(caller_pid),
            detail_code: op_code,
            tick,
            ..KernelUpcallEvent::empty()
        })
    }
}

/// Specification passed by Ring 1 when requesting Ring 0 to pin an attenuated client channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelPinSpec {
    pub client_pid: u16,
    pub client_proc_gen: u32,
    pub client_domain_id: u16,
    pub client_realm: ProcessRealm,
    pub service_domain_id: u16,
    pub session_id: u32,
    pub session_rights_mask: u32,
    pub session_max_tier: u8,
    pub principal_kind: u8,
    pub focus_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedChannelEntry {
    active: bool,
    channel_id: u32,
    client_pid: u16,
    client_proc_gen: u32,
    client_domain_id: u16,
    client_realm: ProcessRealm,
    service_domain_id: u16,
    session_id: u32,
    session_rights_mask: u32,
    session_max_tier: u8,
    principal_kind: u8,
    focus_generation: u64,
}

impl PinnedChannelEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            channel_id: 0,
            client_pid: 0,
            client_proc_gen: 0,
            client_domain_id: 0,
            client_realm: ProcessRealm::UserApplication,
            service_domain_id: 0,
            session_id: 0,
            session_rights_mask: 0,
            session_max_tier: 0,
            principal_kind: 0,
            focus_generation: 0,
        }
    }
}

/// Fixed-capacity Ring 0 pinned channel table (`CAP <= 64`, O(1) `(gen24, slot8)` indexing).
#[derive(Debug, Clone)]
pub struct PinnedChannelTable<const CAP: usize = 64> {
    active: SlotMask64<CAP>,
    next_gen: u32,
    slots: [PinnedChannelEntry; CAP],
}

impl<const CAP: usize> Default for PinnedChannelTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> PinnedChannelTable<CAP> {
    const MAX_GEN: u32 = 0x00FF_FFFF;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: SlotMask64::new(),
            next_gen: 1,
            slots: [const { PinnedChannelEntry::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active.count()
    }

    /// Pin an attenuated channel on behalf of a Ring 1 broker (rejects Ring 2 direct creation).
    #[cold]
    pub fn pin_channel(
        &mut self,
        broker_realm: ProcessRealm,
        spec: ChannelPinSpec,
    ) -> Result<u32, KernelErrorCode> {
        if !matches!(
            broker_realm,
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if spec.client_pid == 0
            || spec.client_proc_gen == 0
            || spec.service_domain_id == 0
            || spec.session_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.next_gen > Self::MAX_GEN {
            return Err(KernelErrorCode::CapRetired);
        }
        let Some(slot) = self.active.alloc() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let gen_id = self.next_gen.max(1);
        self.next_gen = gen_id.saturating_add(1);
        let cid = (gen_id << 8) | ((slot as u32) + 1);
        self.slots[slot] = PinnedChannelEntry {
            active: true,
            channel_id: cid,
            client_pid: spec.client_pid,
            client_proc_gen: spec.client_proc_gen,
            client_domain_id: spec.client_domain_id,
            client_realm: spec.client_realm,
            service_domain_id: spec.service_domain_id,
            session_id: spec.session_id,
            session_rights_mask: spec.session_rights_mask,
            session_max_tier: spec.session_max_tier,
            principal_kind: spec.principal_kind,
            focus_generation: spec.focus_generation,
        };
        Ok(cid)
    }

    /// Stamp a kernel-authenticated [`AuthenticatedPeer`] in `O(1)` via direct `(gen, slot)` index.
    #[inline]
    pub fn authenticate_call(
        &self,
        channel_id: u32,
        caller_pid: u16,
        caller_proc_gen: u32,
        caller_realm: ProcessRealm,
    ) -> Result<(u16, AuthenticatedPeer), KernelErrorCode> {
        let slot_1 = (channel_id & 0xFF) as usize;
        if slot_1 == 0 || slot_1 > CAP {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let i = slot_1 - 1;
        if !self.active.is_occupied(i) || self.slots[i].channel_id != channel_id {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let e = &self.slots[i];
        if e.client_pid != caller_pid
            || e.client_proc_gen != caller_proc_gen
            || e.client_realm != caller_realm
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        Ok((
            e.service_domain_id,
            AuthenticatedPeer {
                caller_pid: e.client_pid,
                caller_domain_id: e.client_domain_id,
                caller_realm: e.client_realm as u8,
                principal_kind: e.principal_kind,
                session_max_tier: e.session_max_tier,
                reserved0: 0,
                caller_proc_gen: e.client_proc_gen,
                session_id: e.session_id,
                session_rights_mask: e.session_rights_mask,
                channel_id: e.channel_id,
                focus_generation: e.focus_generation,
            },
        ))
    }

    /// Revoke all pinned channels owned by `(pid, proc_gen)`.
    #[cold]
    pub fn revoke_by_process(&mut self, pid: u16, proc_gen: u32) -> usize {
        let mut revoked = 0usize;
        for i in self.active.iter() {
            if self.slots[i].client_pid == pid && self.slots[i].client_proc_gen == proc_gen {
                self.active.clear(i);
                self.slots[i].active = false;
                self.slots[i].channel_id = 0;
                revoked += 1;
            }
        }
        revoked
    }
}

/// Deterministic teardown summary emitted when a Ring 2 terminal anchor exits or faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TerminalTeardownReport {
    pub pid: u16,
    pub proc_gen: u32,
    pub session_id: u32,
    pub surface_cap_slot: u32,
    pub input_cap_slot: u32,
    pub bus_channel_id: u32,
    pub stream_id: u32,
    pub channels_revoked: usize,
    pub leases_revoked: usize,
}

/// Ring 0 zero-ABA registry binding Ring 2 interactive terminals to their anchored resources.
#[derive(Debug, Clone)]
pub struct TerminalLifecycleAnchorTable<const CAP: usize = 16> {
    active_mask: u32,
    anchors: [TerminalLifecycleAnchor; CAP],
}

impl<const CAP: usize> Default for TerminalLifecycleAnchorTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> TerminalLifecycleAnchorTable<CAP> {
    const VALID_MASK: u32 = {
        assert!(CAP > 0 && CAP <= 32);
        if CAP == 32 {
            u32::MAX
        } else {
            (1u32 << CAP) - 1
        }
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            active_mask: 0,
            anchors: [const {
                TerminalLifecycleAnchor {
                    pid: 0,
                    domain_id: 0,
                    job_slot: 0,
                    active: 0,
                    realm: 0,
                    proc_gen: 0,
                    session_id: 0,
                    surface_cap_slot: 0,
                    input_cap_slot: 0,
                    bus_channel_id: 0,
                    stream_id: 0,
                }
            }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// Register a terminal anchor strictly on behalf of Ring 1 for a `UserSession` Ring 2 process.
    #[cold]
    pub fn register_anchor(
        &mut self,
        broker_realm: ProcessRealm,
        mut anchor: TerminalLifecycleAnchor,
    ) -> Result<usize, KernelErrorCode> {
        if !matches!(
            broker_realm,
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if anchor.pid == 0
            || anchor.proc_gen == 0
            || anchor.session_id == 0
            || anchor.realm != ProcessRealm::UserSession as u8
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let free = (!self.active_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        anchor.active = 1;
        self.active_mask |= 1u32 << slot;
        self.anchors[slot] = anchor;
        Ok(slot)
    }

    /// Compact teardown predicate for Ring 0 callers with pinned channels (zero 40 B report copy).
    #[cold]
    pub fn teardown_terminal_channels<const CH: usize>(
        &mut self,
        pid: u16,
        proc_gen: u32,
        channels: &mut PinnedChannelTable<CH>,
    ) -> bool {
        let mut scan = self.active_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let a = &self.anchors[i];
            if a.pid == pid && a.proc_gen == proc_gen {
                self.active_mask &= !(1u32 << i);
                self.anchors[i].active = 0;
                let _ = channels.revoke_by_process(pid, proc_gen);
                return true;
            }
        }
        false
    }

    /// Atomically tear down a Ring 2 terminal anchor, revoking all its pinned channels & IPC leases.
    #[cold]
    pub fn teardown_terminal_anchor<const CH: usize, const LS: usize>(
        &mut self,
        pid: u16,
        proc_gen: u32,
        channels: &mut PinnedChannelTable<CH>,
        leases: &mut IpcLeaseTable<LS>,
    ) -> Result<TerminalTeardownReport, KernelErrorCode> {
        let mut scan = self.active_mask;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let a = self.anchors[i];
            if a.pid == pid && a.proc_gen == proc_gen {
                self.active_mask &= !(1u32 << i);
                self.anchors[i].active = 0;
                let channels_revoked = channels.revoke_by_process(pid, proc_gen);
                let leases_revoked = leases.revoke_by_caller(pid, proc_gen);
                return Ok(TerminalTeardownReport {
                    pid,
                    proc_gen,
                    session_id: a.session_id,
                    surface_cap_slot: a.surface_cap_slot,
                    input_cap_slot: a.input_cap_slot,
                    bus_channel_id: a.bus_channel_id,
                    stream_id: a.stream_id,
                    channels_revoked,
                    leases_revoked,
                });
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }
}
