//! Wave A2 / L0 strict CPL3 realm validation, per-slot `ProcExitNotify` latching, and
//! unacknowledged-slot reuse fence (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::operation_abi::ProcessRealm;
use os_abi::procmgr_abi::ProcExitNotify;

use super::process_controller::{
    MAX_PROCESS_SLOTS, SLOT_BLKDRV, SLOT_CONSOLE, SLOT_EXPLORER, SLOT_INPUTDRV, SLOT_SYSD,
};

/// Cold boot/reset metadata read only on `install_slot`, fault reset, and process snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSlotCold {
    pub entry_vaddr: u64,
    pub stack_top_vaddr: u64,
    pub shm_portal_vaddr: u64,
    pub committed_pages: u32,
    pub quota_pages: u32,
    pub fault_count: u16,
    pub name_len: u8,
    pub name: [u8; 24],
}

impl ProcessSlotCold {
    pub const EMPTY: Self = Self {
        entry_vaddr: 0,
        stack_top_vaddr: 0,
        shm_portal_vaddr: 0,
        committed_pages: 0,
        quota_pages: 0,
        fault_count: 0,
        name_len: 0,
        name: [0; 24],
    };
}

#[inline]
#[must_use]
pub const fn realm_to_ring(realm: u8) -> u8 {
    match ProcessRealm::from_u8(realm) {
        Some(ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon) => 1,
        Some(ProcessRealm::DriverHost) => 3,
        _ => 2,
    }
}

#[must_use]
pub const fn default_slot_label(slot_idx: usize, ring: u8) -> &'static [u8] {
    match slot_idx {
        SLOT_SYSD => b"SYSD.ELF",
        SLOT_CONSOLE => b"CONSOLE.ELF",
        SLOT_BLKDRV => b"BLKDRV.ELF",
        SLOT_EXPLORER => b"EXPLORER.ELF",
        SLOT_INPUTDRV => b"INPUTDRV.ELF",
        _ if ring == 3 => b"DRV.ELF",
        _ => b"USERAPP.ELF",
    }
}

/// Const zeroed `ProcExitNotify` sentinel for `.bss` (`SHT_NOBITS`) static tables.
pub const EMPTY_PROC_EXIT_NOTIFY: ProcExitNotify = ProcExitNotify {
    pid: 0,
    reason_code: 0,
    generation: 0,
    domain_id: 0,
    exit_code: 0,
    drivers_quarantined: 0,
    accel_quarantined: 0,
    threads_drained: 0,
    tick: 0,
};

/// Strictly validate a CPL3 caller's realm byte (fail-closed on unknown values or `KernelCore`).
#[inline]
#[must_use]
pub const fn validate_cpl3_caller_realm(raw_realm: u8) -> Option<ProcessRealm> {
    match ProcessRealm::from_u8(raw_realm) {
        Some(ProcessRealm::KernelCore) | None => None,
        Some(valid) => Some(valid),
    }
}

/// True iff `realm` represents a non-kernel, non-driver user/service workload slot
/// (`UserSession`, `UserApplication`, or `SystemDaemon`).
#[inline]
#[must_use]
pub const fn is_user_workload_realm(raw_realm: u8) -> bool {
    const USER_WORKLOAD_REALM_MASK: u8 = (1u8 << (ProcessRealm::SystemDaemon as u8))
        | (1u8 << (ProcessRealm::UserSession as u8))
        | (1u8 << (ProcessRealm::UserApplication as u8));
    raw_realm < 8 && (USER_WORKLOAD_REALM_MASK & (1u8 << raw_realm)) != 0
}

/// Per-slot authoritative `ProcExitNotify` latch preventing slot reuse before supervisor ack
/// and preventing `u32::MAX` generation wraparound.
#[derive(Debug, Clone)]
pub struct SlotExitLatch<const SLOTS: usize = MAX_PROCESS_SLOTS> {
    pub records: [ProcExitNotify; SLOTS],
    pub generations: [u32; SLOTS],
    pub pending_mask: u8,
}

impl<const SLOTS: usize> Default for SlotExitLatch<SLOTS> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const SLOTS: usize> SlotExitLatch<SLOTS> {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            records: [EMPTY_PROC_EXIT_NOTIFY; SLOTS],
            generations: [0; SLOTS],
            pending_mask: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn has_pending_exit(&self, slot_idx: usize) -> bool {
        slot_idx < 8 && (self.pending_mask & (1u8 << (slot_idx as u8))) != 0
    }

    #[inline]
    #[must_use]
    pub fn slot_generation(&self, slot_idx: usize) -> u32 {
        self.generations.get(slot_idx).copied().unwrap_or(0)
    }

    /// Allocate the next monotonic non-zero generation for `slot_idx`.
    /// Fails closed if the slot still holds an unacknowledged exit record or generation exhausted.
    pub fn arm_slot_generation(&mut self, slot_idx: usize) -> Option<u32> {
        if slot_idx >= SLOTS || self.has_pending_exit(slot_idx) {
            return None;
        }
        let next = self.generations[slot_idx].checked_add(1)?;
        self.generations[slot_idx] = next;
        Some(next)
    }

    /// Atomically latch an authoritative exit record for `slot_idx` in place (zero struct copy out).
    pub fn latch_exit_flag(
        &mut self,
        slot_idx: usize,
        pid: u16,
        domain_id: u32,
        reason_code: u16,
        exit_code: i32,
        tick: u64,
    ) -> bool {
        if slot_idx >= SLOTS || slot_idx >= 8 {
            return false;
        }
        let generation = self.generations[slot_idx].max(1);
        self.records[slot_idx] = ProcExitNotify {
            pid,
            reason_code,
            generation,
            domain_id,
            exit_code,
            drivers_quarantined: 0,
            accel_quarantined: 0,
            threads_drained: 1,
            tick,
        };
        self.pending_mask |= 1u8 << (slot_idx as u8);
        true
    }

    /// Atomically latch an authoritative exit record for `slot_idx` and return a copy.
    pub fn latch_exit(
        &mut self,
        slot_idx: usize,
        pid: u16,
        domain_id: u32,
        reason_code: u16,
        exit_code: i32,
        tick: u64,
    ) -> Option<ProcExitNotify> {
        self.latch_exit_flag(slot_idx, pid, domain_id, reason_code, exit_code, tick)
            .then(|| self.records[slot_idx])
    }

    /// Acknowledge and release a pending exit record iff `expected_gen` matches the latched record.
    pub fn ack_exit(&mut self, slot_idx: usize, expected_gen: u32) -> Option<ProcExitNotify> {
        if slot_idx >= SLOTS || !self.has_pending_exit(slot_idx) {
            return None;
        }
        let rec = self.records[slot_idx];
        if rec.generation != expected_gen {
            return None;
        }
        self.pending_mask &= !(1u8 << (slot_idx as u8));
        Some(rec)
    }
}
