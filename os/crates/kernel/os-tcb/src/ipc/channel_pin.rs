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
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::syscall_abi::ClosedSyscallOp;
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};

pub use super::terminal_anchor::{TerminalLifecycleAnchorTable, TerminalTeardownReport};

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
        const DRV_ALLOW: u32 = (1 << (ClosedSyscallOp::ClockRead as u32))
            | (1 << (ClosedSyscallOp::UserWaitNotify as u32))
            | (1 << (ClosedSyscallOp::IrqAckWait as u32));
        const DAEMON_ALLOW: u32 = (1 << (ClosedSyscallOp::ClockRead as u32))
            | (1 << (ClosedSyscallOp::UserWaitNotify as u32))
            | (1 << (ClosedSyscallOp::DriverGrantBind as u32))
            | (1 << (ClosedSyscallOp::SurfaceCommitOp as u32));
        const R2_DENY: u32 = (1 << (ClosedSyscallOp::DriverGrantBind as u32))
            | (1 << (ClosedSyscallOp::DriverDmaControl as u32))
            | (1 << (ClosedSyscallOp::DeviceInventoryQuery as u32))
            | (1 << (ClosedSyscallOp::FirmwareQuery as u32))
            | (1 << (ClosedSyscallOp::ServiceBindChannel as u32))
            | (1 << (ClosedSyscallOp::IrqAckWait as u32))
            | (1 << (ClosedSyscallOp::RescueProbe as u32))
            | (1 << (ClosedSyscallOp::AuditDrain as u32))
            | (1 << (ClosedSyscallOp::AuditAck as u32));
        const ALLOW_TABLE: [u32; 6] = [
            u32::MAX,     // KernelCore
            u32::MAX,     // GovernanceControl
            DAEMON_ALLOW, // SystemDaemon
            DRV_ALLOW,    // DriverHost
            !R2_DENY,     // UserSession
            !R2_DENY,     // UserApplication
        ];
        let bit = 1u32 << (op as u32);
        if (ALLOW_TABLE[caller_realm as usize] & bit) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if caller_realm.is_ring2_user()
            && ((matches!(op, ClosedSyscallOp::InputQueueOp) && is_focus_switch)
                || (matches!(op, ClosedSyscallOp::ProcLifecycleOp)
                    && !matches!(target_realm, Some(r) if r.is_ring2_user())))
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(())
    }

    /// Enforce domain-scoped least privilege for isolated Ring 1 `SystemDaemon` syscalls:
    /// - `DriverGrantBind` is strictly limited to `DOMAIN_STORAGE`.
    /// - `SurfaceCommitOp` is strictly limited to `DOMAIN_COMPOSITOR`.
    pub const fn authorize_daemon_domain_op(
        caller_realm: ProcessRealm,
        caller_domain_id: u32,
        op: ClosedSyscallOp,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(caller_realm, ProcessRealm::SystemDaemon) {
            return Ok(());
        }
        match op {
            ClosedSyscallOp::DriverGrantBind
                if caller_domain_id == os_abi::constants::DOMAIN_STORAGE as u32 =>
            {
                Ok(())
            }
            ClosedSyscallOp::SurfaceCommitOp
                if caller_domain_id == os_abi::constants::DOMAIN_COMPOSITOR as u32 =>
            {
                Ok(())
            }
            ClosedSyscallOp::DriverGrantBind | ClosedSyscallOp::SurfaceCommitOp => {
                Err(KernelErrorCode::PermissionDenied)
            }
            _ => Ok(()),
        }
    }

    /// Hardware power-halt is strictly restricted to Ring 0 and Ring 1 `GovernanceControl` (`sysd`).
    pub const fn authorize_power_halt(caller_realm: ProcessRealm) -> Result<(), KernelErrorCode> {
        match caller_realm {
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl => Ok(()),
            ProcessRealm::SystemDaemon
            | ProcessRealm::DriverHost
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

    #[inline]
    const fn to_peer(self) -> (u16, AuthenticatedPeer) {
        (
            self.service_domain_id,
            AuthenticatedPeer {
                caller_pid: self.client_pid,
                caller_domain_id: self.client_domain_id,
                caller_realm: self.client_realm as u8,
                principal_kind: self.principal_kind,
                session_max_tier: self.session_max_tier,
                reserved0: 0,
                caller_proc_gen: self.client_proc_gen,
                session_id: self.session_id,
                session_rights_mask: self.session_rights_mask,
                channel_id: self.channel_id,
                focus_generation: self.focus_generation,
            },
        )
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
        self.next_gen = gen_id + 1;
        let cid = (gen_id << 8) | ((slot as u32) + 1);
        self.slots[slot] = PinnedChannelEntry {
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
        Ok(e.to_peer())
    }

    /// Authenticate a Ring 2 client call by `(caller_pid, caller_realm)` across multiple concurrent
    /// pinned clients without relying on a single global `active_channel_id`.
    #[inline]
    pub fn authenticate_client_call(
        &self,
        caller_pid: u16,
        caller_realm: ProcessRealm,
    ) -> Result<(u16, AuthenticatedPeer), KernelErrorCode> {
        for i in self.active.iter() {
            let e = &self.slots[i];
            if e.client_pid == caller_pid && e.client_realm == caller_realm {
                return Ok(e.to_peer());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Revoke all pinned channels owned by `(pid, proc_gen)`.
    #[cold]
    pub fn revoke_by_process(&mut self, pid: u16, proc_gen: u32) -> usize {
        let mut revoked = 0usize;
        for i in self.active.iter() {
            if self.slots[i].client_pid == pid && self.slots[i].client_proc_gen == proc_gen {
                self.active.clear(i);
                self.slots[i].channel_id = 0;
                revoked += 1;
            }
        }
        revoked
    }
}
