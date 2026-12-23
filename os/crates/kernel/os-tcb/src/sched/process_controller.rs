//! Arch-neutral, zero-heap, zero-unsafe Ring 0 CPL3 process-slot controller (`ProcessSlotController`).
//!
//! Houses the pure scheduling, focus arbitration, slot lifecycle, and `KernelProcessTableSnapshot`
//! projection state previously mixed into bare-metal `os-kernel/src/proc/cpl3_table.rs`.
//! All-zero `.bss`-compatible (`new_zero()`), hot 32 B / cold 56 B DOD split.

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
    ProcessSnapshotState,
};
use os_abi::procmgr_abi::ProcExitNotify;

pub use super::process_lifecycle::{ProcessSlotCold, default_slot_label, realm_to_ring};
use super::process_lifecycle::{SlotExitLatch, is_user_workload_realm};

/// Canonical fixed CPL3 boot slot indices shared across Ring 0 and Ring 1.
pub const MAX_PROCESS_SLOTS: usize = 8;
pub const SLOT_SYSD: usize = 0;
pub const SLOT_CONSOLE: usize = 1;
pub const SLOT_BLKDRV: usize = 2;
pub const SLOT_EXPLORER: usize = 3;
pub const SLOT_INPUTDRV: usize = 4;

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

/// Arch-neutral zero-heap CPL3 process-slot controller (`new_zero()` safe for `.bss`).
#[derive(Debug, Clone)]
pub struct ProcessSlotController<const SLOTS: usize = MAX_PROCESS_SLOTS> {
    pub active_slot: usize,
    pub focused_user_slot: usize,
    pub last_user_slot: usize,
    pub flush_slot_mask: u8,
    pub timer_irq_count: u64,
    pub preempt_switches: u64,
    pub voluntary_yields: u64,
    pub hot: [ProcessSlotHot; SLOTS],
    pub cold: [ProcessSlotCold; SLOTS],
    pub exit_latch: SlotExitLatch<SLOTS>,
}

impl<const SLOTS: usize> Default for ProcessSlotController<SLOTS> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const SLOTS: usize> ProcessSlotController<SLOTS> {
    /// All-zero `.bss`-compatible constructor.
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            active_slot: SLOT_SYSD,
            focused_user_slot: 0,
            last_user_slot: 0,
            flush_slot_mask: 0,
            timer_irq_count: 0,
            preempt_switches: 0,
            voluntary_yields: 0,
            hot: [ProcessSlotHot::EMPTY; SLOTS],
            cold: [ProcessSlotCold::EMPTY; SLOTS],
            exit_latch: SlotExitLatch::new_zero(),
        }
    }

    #[inline]
    #[must_use]
    pub fn is_user_session_slot(&self, slot_idx: usize) -> bool {
        self.hot.get(slot_idx).is_some_and(|slot| {
            slot.root_table_phys != 0 && slot.realm == ProcessRealm::UserSession as u8
        })
    }

    #[inline]
    #[must_use]
    pub fn is_user_workload_slot(&self, slot_idx: usize) -> bool {
        self.hot
            .get(slot_idx)
            .is_some_and(|slot| slot.root_table_phys != 0 && is_user_workload_realm(slot.realm))
    }

    pub fn latch_slot_exit_flag(
        &mut self,
        slot_idx: usize,
        pid: u16,
        domain_id: u32,
        reason_code: u16,
        exit_code: i32,
        tick: u64,
    ) -> bool {
        self.exit_latch
            .latch_exit_flag(slot_idx, pid, domain_id, reason_code, exit_code, tick)
    }

    pub fn latch_slot_exit(
        &mut self,
        slot_idx: usize,
        pid: u16,
        domain_id: u32,
        reason_code: u16,
        exit_code: i32,
        tick: u64,
    ) -> Option<ProcExitNotify> {
        self.exit_latch
            .latch_exit(slot_idx, pid, domain_id, reason_code, exit_code, tick)
    }

    #[inline]
    #[must_use]
    fn is_workload_runnable(&self, slot_idx: usize) -> bool {
        self.hot.get(slot_idx).is_some_and(|slot| {
            slot.root_table_phys != 0
                && is_user_workload_realm(slot.realm)
                && slot.state == ProcessSlotState::Runnable
                && !self.exit_latch.has_pending_exit(slot_idx)
        })
    }

    #[inline]
    #[must_use]
    pub fn is_driver_slot(&self, slot_idx: usize) -> bool {
        self.hot
            .get(slot_idx)
            .is_some_and(|slot| slot.realm == ProcessRealm::DriverHost as u8)
    }

    /// Install a validated `InitUserProcessDesc` into `slot_idx`.
    pub fn install_slot(
        &mut self,
        slot_idx: usize,
        desc: &InitUserProcessDesc,
        default_id: u8,
        default_realm: ProcessRealm,
        initial_state: ProcessSlotState,
    ) -> bool {
        if slot_idx >= SLOTS || self.exit_latch.arm_slot_generation(slot_idx).is_none() {
            return false;
        }
        let realm = ProcessRealm::from_u8(desc.realm).unwrap_or(default_realm);
        let (sched_class, quantum_ticks) = match realm {
            ProcessRealm::GovernanceControl => (0u8, 2u8),
            ProcessRealm::DriverHost => (2u8, 1u8),
            _ => (1u8, 2u8),
        };
        let pid = u16::from(if desc.pid != 0 { desc.pid } else { default_id });
        let asid = if desc.asid != 0 {
            desc.asid
        } else {
            u16::from(default_id)
        };
        let committed_pages = match realm {
            ProcessRealm::GovernanceControl => {
                (KERN_RING1_SYSD_STACK_PAGES + KERN_RING1_PRIVATE_PAGES) as u32
            }
            ProcessRealm::DriverHost => KERN_DRV_BLK_STACK_PAGES as u32,
            _ => KERN_USER_CONSOLE_STACK_PAGES as u32,
        };
        let quota_pages = committed_pages.saturating_mul(4);
        let label = default_slot_label(slot_idx, realm_to_ring(realm as u8));
        let mut name = [0u8; 24];
        let mut idx = 0usize;
        while idx < label.len() && idx < name.len() {
            name[idx] = label[idx];
            idx += 1;
        }

        self.hot[slot_idx] = ProcessSlotHot {
            root_table_phys: desc.page_table_root_phys,
            vtime_ticks: 0,
            slice_ticks: 0,
            domain_id: desc.domain_id,
            asid,
            pid,
            state: initial_state,
            sched_class,
            quantum_ticks,
            realm: realm as u8,
        };
        self.cold[slot_idx] = ProcessSlotCold {
            entry_vaddr: desc.entry_vaddr,
            stack_top_vaddr: desc.stack_top_vaddr,
            shm_portal_vaddr: desc.shm_portal_vaddr,
            committed_pages,
            quota_pages,
            fault_count: 0,
            name_len: idx as u8,
            name,
        };
        true
    }

    /// Update focused Ring 2 user slot (strictly validates slot is a runnable `UserSession`).
    pub fn set_focused_user_slot(&mut self, slot_idx: usize) -> bool {
        if self.is_user_session_slot(slot_idx)
            && self.hot[slot_idx].state == ProcessSlotState::Runnable
        {
            self.focused_user_slot = slot_idx;
            true
        } else {
            false
        }
    }

    /// Cycle focus to the next runnable Ring 2 `UserSession` slot (`Alt+Tab` / `focus.switch`).
    pub fn cycle_focused_user_slot(&mut self) -> Option<usize> {
        let start = self.focused_user_slot;
        for step in 1..SLOTS {
            let candidate = (start + step) % SLOTS;
            if self.is_user_session_slot(candidate)
                && self.hot[candidate].state == ProcessSlotState::Runnable
            {
                self.focused_user_slot = candidate;
                return Some(candidate);
            }
        }
        None
    }

    /// Pick next runnable Ring 2 user slot via EEVDF minimum `vtime_ticks` (tie-breaking on focus).
    #[must_use]
    pub fn pick_next_eevdf_user_slot(&self, exclude_slot: usize) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for slot_idx in 1..SLOTS {
            if slot_idx == exclude_slot || !self.is_workload_runnable(slot_idx) {
                continue;
            }
            let candidate_vtime = self.hot[slot_idx].vtime_ticks;
            let is_better = match best {
                None => true,
                Some((best_idx, best_vtime)) => {
                    candidate_vtime < best_vtime
                        || (candidate_vtime == best_vtime
                            && slot_idx == self.focused_user_slot
                            && best_idx != slot_idx)
                }
            };
            if is_better {
                best = Some((slot_idx, candidate_vtime));
            }
        }
        best.map(|(slot_idx, _)| slot_idx)
    }

    /// Resolve which runnable user/service workload slot `UserWaitNotify(hint_slot)` resumes.
    /// Returns `None` when zero eligible slots exist (never silently falls back to dead `SLOT_CONSOLE`).
    #[must_use]
    pub fn resolve_resume_user_slot(&self, hint_slot: usize) -> Option<usize> {
        if hint_slot > 0 && self.is_workload_runnable(hint_slot) {
            return Some(hint_slot);
        }
        let focused = self.focused_user_slot;
        if self.is_workload_runnable(focused)
            && self.hot[focused].realm == ProcessRealm::UserSession as u8
        {
            return Some(focused);
        }
        self.pick_next_eevdf_user_slot(SLOT_SYSD)
    }

    /// Advance active slot virtual runtime and record target slot activation.
    /// Returns `true` iff target slot requires a TLB/ASID flush before execution.
    pub fn record_switch_to(&mut self, next_slot: usize) -> bool {
        if self.active_slot < SLOTS {
            self.hot[self.active_slot].vtime_ticks =
                self.hot[self.active_slot].vtime_ticks.saturating_add(1);
        }
        self.active_slot = next_slot;
        if next_slot < SLOTS {
            self.hot[next_slot].slice_ticks = 0;
        }
        let slot_bit = 1u8 << (next_slot as u8);
        let needs_flush = (self.flush_slot_mask & slot_bit) != 0;
        self.flush_slot_mask &= !slot_bit;
        needs_flush
    }

    /// Mark a slot faulted/quarantined, increment `fault_count`, and arm TLB flush on next run.
    pub fn record_slot_fault(&mut self, slot_idx: usize, quarantine: bool) {
        if slot_idx >= SLOTS || self.hot[slot_idx].root_table_phys == 0 {
            return;
        }
        self.cold[slot_idx].fault_count = self.cold[slot_idx].fault_count.saturating_add(1);
        self.hot[slot_idx].state = if quarantine {
            ProcessSlotState::Quarantined
        } else {
            ProcessSlotState::Crashed
        };
        self.flush_slot_mask |= 1u8 << (slot_idx as u8);
    }

    /// Count currently installed non-empty CPL3 slots (plus Ring 0 kernel).
    #[must_use]
    pub fn live_process_count(&self) -> u32 {
        let mut count = 1u32;
        for slot in &self.hot {
            if slot.root_table_phys != 0 && slot.state != ProcessSlotState::Empty {
                count += 1;
            }
        }
        count
    }

    /// Publish live Domain A process table directly into `dst` (zero 512 B stack staging).
    pub fn publish_process_snapshot(&self, kernel_ticks: u64, dst: &KernelProcessTableSnapshot) {
        let _ = self.publish_process_snapshot_with_waitset(kernel_ticks, 0, dst);
    }

    /// Publish live Domain A process table with real waitset `Blocked` state and `(slice, quantum)`,
    /// returning packed `(counts_u64, slot_meta_u32)`:
    /// - `counts_u64` bytes `[0..6]` = `[count, rt, fair, blocked, quarantined, 0]`
    /// - `slot_meta_u32` = `active_slot | (focused_user_slot << 8) | (running << 16) | (runnable << 24)`.
    pub fn publish_process_snapshot_with_waitset(
        &self,
        kernel_ticks: u64,
        waitset_blocked_mask: u64,
        dst: &KernelProcessTableSnapshot,
    ) -> (u64, u32) {
        let odd_seq = dst.begin_publish();
        let mut row = ProcessSnapshotEntry {
            state: ProcessSnapshotState::Running as u8,
            slot_idx: 0xFF,
            name_len: 6,
            committed_pages: KERN_KERNEL_STACK_PAGES as u32,
            vtime_ticks: kernel_ticks,
            name: *b"kernel\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            ..ProcessSnapshotEntry::EMPTY
        };
        dst.write_slot_entry(0, &row);
        let (mut count, mut rt, mut fair) = (1usize, 0u8, 0u8);
        // Branchless packed per-state counters: byte k = count of slots with ProcessSnapshotState == k.
        let mut st_packed = 1u64 << ((ProcessSnapshotState::Running as u32) * 8);
        let mut slot_idx = 0usize;
        while slot_idx < SLOTS && count < PROC_SNAPSHOT_MAX_ENTRIES {
            let hot = &self.hot[slot_idx];
            if hot.root_table_phys != 0 && hot.state != ProcessSlotState::Empty {
                let is_blk = slot_idx != self.active_slot
                    && ((waitset_blocked_mask >> (slot_idx & 63)) & 1) != 0;
                let st_u8 = match hot.state {
                    ProcessSlotState::Runnable if is_blk => ProcessSnapshotState::Blocked as u8,
                    ProcessSlotState::Runnable => {
                        if hot.sched_class == 0 {
                            rt += 1;
                        } else {
                            fair += 1;
                        }
                        if slot_idx == self.active_slot {
                            ProcessSnapshotState::Running as u8
                        } else {
                            ProcessSnapshotState::Runnable as u8
                        }
                    }
                    ProcessSlotState::Crashed => ProcessSnapshotState::Crashed as u8,
                    ProcessSlotState::Quarantined => ProcessSnapshotState::Quarantined as u8,
                    ProcessSlotState::Empty => ProcessSnapshotState::Empty as u8,
                };
                st_packed += 1u64 << (u32::from(st_u8) * 8);
                let cold = &self.cold[slot_idx];
                row.pid = hot.pid;
                row.asid = hot.asid;
                row.domain_id = hot.domain_id as u16;
                row.ring = realm_to_ring(hot.realm);
                row.realm = hot.realm;
                row.state = st_u8;
                row.sched_class = hot.sched_class;
                row.slot_idx = slot_idx as u8;
                row.name_len = cold.name_len;
                row.fault_count = cold.fault_count;
                row.reserved0 =
                    (hot.slice_ticks.min(255) as u16) | (u16::from(hot.quantum_ticks) << 8);
                row.committed_pages = cold.committed_pages;
                row.quota_pages = cold.quota_pages;
                row.vtime_ticks = hot.vtime_ticks;
                row.name = cold.name;
                dst.write_slot_entry(count, &row);
                count += 1;
            }
            slot_idx += 1;
        }
        dst.finish_publish(
            odd_seq,
            count as u8,
            self.active_slot as u8,
            self.focused_user_slot as u8,
            kernel_ticks,
        );
        let running = ((st_packed >> 8) & 0xFF) as u8;
        let runnable = ((st_packed >> 16) & 0xFF) as u8;
        let blocked = ((st_packed >> 24) & 0xFF) as u8;
        let quarantined = ((st_packed >> 40) & 0xFF) as u8;
        let counts = u64::from(count as u8)
            | (u64::from(rt) << 8)
            | (u64::from(fair) << 16)
            | (u64::from(blocked) << 24)
            | (u64::from(quarantined) << 32);
        let slot_meta = u32::from(self.active_slot as u8)
            | (u32::from(self.focused_user_slot as u8) << 8)
            | (u32::from(running) << 16)
            | (u32::from(runnable) << 24);
        (counts, slot_meta)
    }
}
