//! Wave A2 / L0 strict CPL3 realm validation, per-slot `ProcExitNotify` latching, and
//! unacknowledged-slot reuse fence (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::operation_abi::ProcessRealm;
use os_abi::procmgr_abi::ProcExitNotify;
use os_abi::service_identity::CanonicalUnitId;

use super::process_controller::ProcessSlotController;

/// Canonical CPL3 process slot capacity (expanded to 32 in M21; scalable up to 64 via 64-bit masks).
pub const MAX_PROCESS_SLOTS: usize = 32;
pub const SLOT_SYSD: usize = 0;
pub const SLOT_CONSOLE: usize = 1;
pub const SLOT_BLKDRV: usize = 2;
pub const SLOT_EXPLORER: usize = 3;
pub const SLOT_INPUTDRV: usize = 4;
pub const SLOT_DESKTOP: usize = 5;
pub const SLOT_GPUDRV: usize = 8;
pub const SLOT_NETDRV: usize = 10;
pub const SLOT_NETD: usize = 11;
pub const SLOT_USBDRV: usize = 12;

/// Lifecycle state of an installed Ring 1 / Ring 2 / Tier 1 process slot.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSlotState {
    #[default]
    Empty = 0,
    Runnable = 1,
    Crashed = 2,
    Quarantined = 3,
}

/// Hot 32-byte CPL3 scheduling/switching slot (`8 slots = 256 B = 4 cache lines`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSlotHot {
    pub root_table_phys: u64,
    pub vtime_ticks: u64,
    pub slice_ticks: u32,
    pub domain_id: u32,
    pub asid: u16,
    pub pid: u16,
    pub state: ProcessSlotState,
    pub sched_class: u8,
    pub quantum_ticks: u8,
    pub realm: u8,
}

const _: () = assert!(core::mem::size_of::<ProcessSlotHot>() == 32);

impl ProcessSlotHot {
    pub const EMPTY: Self = Self {
        root_table_phys: 0,
        vtime_ticks: 0,
        slice_ticks: 0,
        domain_id: 0,
        asid: 0,
        pid: 0,
        state: ProcessSlotState::Empty,
        sched_class: 0,
        quantum_ticks: 0,
        realm: 0,
    };
}

/// Cold boot/reset metadata read only on `install_slot`, fault reset, and process snapshots.
/// Strictly packed to ONE 64-byte cache line (`size_of == 64`, `align_of == 64`) for zero cross-line fetches.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSlotCold {
    pub entry_vaddr: u64,
    pub stack_top_vaddr: u64,
    pub shm_portal_vaddr: u64,
    pub committed_pages: u32,
    pub quota_pages: u32,
    pub parent_gen: u32,
    pub fault_count: u16,
    pub parent_slot: u8,
    pub name_len: u8,
    pub unit_id: u8,
    pub health_flags: u8,
    pub name: [u8; 22],
}

const _: () = {
    assert!(core::mem::size_of::<ProcessSlotCold>() == 64);
    assert!(core::mem::align_of::<ProcessSlotCold>() == 64);
};

impl ProcessSlotCold {
    pub const EMPTY: Self = Self {
        entry_vaddr: 0,
        stack_top_vaddr: 0,
        shm_portal_vaddr: 0,
        committed_pages: 0,
        quota_pages: 0,
        parent_gen: 0,
        fault_count: 0,
        parent_slot: 0,
        name_len: 0,
        unit_id: 0,
        health_flags: 0,
        name: [0; 22],
    };
}

#[inline]
#[must_use]
pub const fn realm_to_ring(realm: u8) -> u8 {
    const LUT: [u8; 6] = [2, 1, 1, 3, 2, 2];
    if (realm as usize) < 6 {
        LUT[realm as usize]
    } else {
        2
    }
}

#[must_use]
pub const fn default_slot_unit(slot_idx: usize, ring: u8) -> CanonicalUnitId {
    match slot_idx {
        SLOT_SYSD => CanonicalUnitId::SysGovernance,
        SLOT_CONSOLE => CanonicalUnitId::UiConsoleSys,
        SLOT_BLKDRV => CanonicalUnitId::DrvBlock,
        SLOT_EXPLORER => CanonicalUnitId::AppExplorer,
        SLOT_INPUTDRV => CanonicalUnitId::DrvInput,
        SLOT_DESKTOP => CanonicalUnitId::UiDesktop,
        SLOT_GPUDRV => CanonicalUnitId::DrvGpu,
        _ if ring == 3 => CanonicalUnitId::DrvGpu,
        _ => CanonicalUnitId::AppTerminal,
    }
}

#[must_use]
pub const fn default_slot_label(slot_idx: usize, ring: u8) -> &'static [u8] {
    default_slot_unit(slot_idx, ring).canonical_bytes()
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

/// True iff `realm` represents a Ring 2 interactive user workload slot (`UserSession` or `UserApplication`).
#[inline]
#[must_use]
pub const fn is_user_workload_realm(raw_realm: u8) -> bool {
    const USER_WORKLOAD_REALM_MASK: u8 =
        (1u8 << (ProcessRealm::UserSession as u8)) | (1u8 << (ProcessRealm::UserApplication as u8));
    raw_realm < 8 && (USER_WORKLOAD_REALM_MASK & (1u8 << raw_realm)) != 0
}

/// True iff `realm` represents an isolated headless Ring 1 `SystemDaemon` (`LOGD`/`STORAGED`/`COMPD`).
#[inline]
#[must_use]
pub const fn is_system_daemon_realm(raw_realm: u8) -> bool {
    raw_realm == ProcessRealm::SystemDaemon as u8
}

/// Per-slot authoritative `ProcExitNotify` latch preventing slot reuse before supervisor ack
/// and preventing `u32::MAX` generation wraparound.
#[repr(C)]
#[derive(Debug, Clone)]
pub struct SlotExitLatch<const SLOTS: usize = MAX_PROCESS_SLOTS> {
    pub pending_mask: u64,
    pub generations: [u32; SLOTS],
    pub records: [ProcExitNotify; SLOTS],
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
        slot_idx < 64 && slot_idx < SLOTS && (self.pending_mask & (1u64 << (slot_idx as u32))) != 0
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
        if slot_idx >= SLOTS || slot_idx >= 64 {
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
        self.pending_mask |= 1u64 << (slot_idx as u32);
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
        self.pending_mask &= !(1u64 << (slot_idx as u32));
        Some(rec)
    }
}

impl<const SLOTS: usize> ProcessSlotController<SLOTS> {
    /// Explicitly grant interactive window focus to a runnable Ring 2 slot (`UserSession` or
    /// Ring 1-authorized windowed `UserApplication` such as on-demand `CONSOLE.ELF`).
    #[inline(never)]
    pub fn set_window_focus_slot(&mut self, slot_idx: usize) -> bool {
        if slot_idx > SLOT_SYSD && self.is_workload_runnable(slot_idx) {
            self.focused_user_slot = slot_idx;
            true
        } else {
            false
        }
    }

    /// Cycle interactive window focus across all runnable Ring 2 windows (`Desktop` <-> `Console`).
    pub fn cycle_window_focus_slot(&mut self) -> Option<usize> {
        let start = self.focused_user_slot;
        for step in 1..SLOTS {
            let candidate = (start + step) % SLOTS;
            if self.set_window_focus_slot(candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Locate the active runnable `UserSession` (Desktop Shell) slot, if present.
    #[must_use]
    pub fn find_user_session_slot(&self) -> Option<usize> {
        (1..SLOTS).find(|&slot_idx| {
            self.is_user_session_slot(slot_idx)
                && self.hot[slot_idx].state == ProcessSlotState::Runnable
                && !self.exit_latch.has_pending_exit(slot_idx)
        })
    }

    /// Find a free non-SYSD, non-driver CPL3 slot for dynamic process instantiation
    /// (honoring `hint` only when it refers to an eligible empty user slot).
    #[must_use]
    pub fn find_free_user_slot(&self, hint: usize) -> Option<usize> {
        let mut try_idx = 0usize;
        while try_idx <= SLOTS {
            let slot_idx = if try_idx == 0 { hint } else { try_idx };
            try_idx += 1;
            if slot_idx == SLOT_SYSD
                || slot_idx == SLOT_BLKDRV
                || slot_idx == SLOT_INPUTDRV
                || slot_idx == SLOT_GPUDRV
                || slot_idx >= SLOTS
            {
                continue;
            }
            if self.hot[slot_idx].state == ProcessSlotState::Empty
                && self.hot[slot_idx].root_table_phys == 0
                && !self.exit_latch.has_pending_exit(slot_idx)
            {
                return Some(slot_idx);
            }
        }
        None
    }

    /// Stamp canonical unit identity and its human/AI-Agent dot-separated name into cold metadata.
    #[cold]
    #[inline(never)]
    pub fn set_slot_identity(&mut self, slot_idx: usize, unit: CanonicalUnitId, parent_slot: u8) {
        if let Some(cold) = self.cold.get_mut(slot_idx) {
            cold.unit_id = unit as u8;
            cold.parent_slot = parent_slot;
            cold.health_flags = (cold.health_flags & 0xF0) | (unit.cluster() as u8);
            let label = unit.canonical_bytes();
            cold.name = [0; 22];
            let n = label.len().min(22);
            let mut i = 0usize;
            while i < n {
                cold.name[i] = label[i];
                i += 1;
            }
            cold.name_len = n as u8;
        }
    }

    /// Stamp a human/diagnostic process label (`"ui.desktop"`, `"app.terminal"`) into cold metadata.
    #[cold]
    pub fn set_slot_label(&mut self, slot_idx: usize, label: &[u8]) {
        if let Some(cold) = self.cold.get_mut(slot_idx) {
            cold.name = [0; 22];
            let n = label.len().min(22);
            let mut i = 0usize;
            while i < n {
                cold.name[i] = label[i];
                i += 1;
            }
            cold.name_len = n as u8;
        }
    }

    /// Atomically reap and scrub `slot_idx` after acknowledging `expected_gen` (if latched).
    /// Returns the reaped `(pid, root_table_phys)` on success.
    pub fn teardown_slot(&mut self, slot_idx: usize, expected_gen: u32) -> Option<(u16, u64)> {
        if slot_idx == SLOT_SYSD || slot_idx >= SLOTS {
            return None;
        }
        if self.exit_latch.has_pending_exit(slot_idx) {
            let want_gen = if expected_gen != 0 {
                expected_gen
            } else {
                self.exit_latch.slot_generation(slot_idx)
            };
            self.exit_latch.ack_exit(slot_idx, want_gen)?;
        }
        let old = self.hot[slot_idx];
        if old.root_table_phys == 0 && old.pid == 0 {
            return None;
        }
        self.hot[slot_idx] = ProcessSlotHot::EMPTY;
        self.cold[slot_idx] = ProcessSlotCold::EMPTY;
        self.flush_slot_mask |= 1u64 << (slot_idx as u32);
        if self.focused_user_slot == slot_idx {
            self.focused_user_slot = self.find_user_session_slot().unwrap_or(0);
        }
        if self.last_user_slot == slot_idx {
            self.last_user_slot = self.focused_user_slot;
        }
        Some((old.pid, old.root_table_phys))
    }
}
