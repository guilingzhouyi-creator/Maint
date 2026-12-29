//! Ring 0 zero-ABA terminal lifecycle anchor registry (`TerminalLifecycleAnchorTable<CAP>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};

use super::channel_pin::PinnedChannelTable;
use super::lease_table::IpcLeaseTable;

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

    /// Register a terminal anchor strictly on behalf of Ring 1 for a `UserSession` or
    /// `UserApplication` Ring 2 process (e.g. resident Desktop, standalone Console, or windowed Terminal).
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
            || (anchor.realm != ProcessRealm::UserSession as u8
                && anchor.realm != ProcessRealm::UserApplication as u8)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let free = (!self.active_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = (free.trailing_zeros() as usize).min(CAP - 1);
        anchor.active = 1;
        self.active_mask |= 1u32 << slot;
        self.anchors[slot] = anchor;
        Ok(slot)
    }

    /// Compact per-PID teardown for multi-client Ring 0 bridges (revokes ONLY `pid`'s anchor and
    /// pinned channels without touching sibling Ring 2 clients).
    #[cold]
    pub fn teardown_by_pid<const CH: usize>(
        &mut self,
        pid: u16,
        channels: &mut PinnedChannelTable<CH>,
    ) -> bool {
        let mut scan = self.active_mask;
        let mut found = false;
        while scan != 0 {
            let i = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if let Some(a) = self.anchors.get_mut(i)
                && a.pid == pid
            {
                let proc_gen = a.proc_gen;
                self.active_mask &= !(1u32 << i);
                a.active = 0;
                let _ = channels.revoke_by_process(pid, proc_gen);
                found = true;
            }
        }
        found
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
