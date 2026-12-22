//! Generalized N-slot Ring 0 CPL3 process table (`Cpl3ProcessTable<8>`, `#![cfg(target_os = "none")]`).
//!
//! Slots:
//! - Slot 0: Ring 1 `\EFI\OS\SYSD.ELF` (`CR3 #1 / ASID=1`, `ProcessRealm::GovernanceControl`, PID=1)
//! - Slot 1: Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`, `ProcessRealm::UserSession`, PID=2)
//! - Slot 2: Isolated `\EFI\OS\BLKDRV.ELF` (`CR3 #3 / ASID=3`, `ProcessRealm::DriverHost`, PID=3)
//! - Slots 3..7: Dynamic Ring 2 user sessions (`UserSession`) or isolated driver domains (`DriverHost`).

#![cfg(target_os = "none")]

use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{
    KERN_DRV_BLK_STACK_PAGES, KERN_KERNEL_STACK_PAGES, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_STACK_PAGES, KERN_USER_RFLAGS_IRQ_ENABLED,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
    ProcessSnapshotState,
};
use os_arch_x86_64::cpu::{PerCpuArea, USER_CS_SEL, USER_DS_SEL, write_cr3_with_pcid};
use os_arch_x86_64::mm::pcid::{INVPCID_TYPE_SINGLE_CTX, invpcid_hw};
use os_arch_x86_64::trap::{TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame};

pub const MAX_CPL3_SLOTS: usize = 8;
pub const SLOT_SYSD: usize = 0;
pub const SLOT_CONSOLE: usize = 1;
pub const SLOT_BLKDRV: usize = 2;
pub const SLOT_EXPLORER: usize = 3;
pub const SLOT_INPUTDRV: usize = 4;
pub const WAKE_KEEP_RAX: u64 = u64::MAX;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cpl3SlotState {
    Empty = 0,
    Runnable = 1,
    Crashed = 2,
    Quarantined = 3,
}

/// Hot 32-byte CPL3 scheduling/switching slot (`8 slots = 256 B = 4 cache lines`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Cpl3ProcessSlot {
    pub pml4_phys: u64,
    pub vtime_ticks: u64,
    pub slice_ticks: u32,
    pub domain_id: u32,
    pub asid: u16,
    pub pid: u16,
    pub state: Cpl3SlotState,
    pub sched_class: u8,
    pub quantum_ticks: u8,
    pub realm: u8,
}

const _: () = assert!(core::mem::size_of::<Cpl3ProcessSlot>() == 32);

/// Cold boot/reset metadata read only on `install_slot`, fault reset, and process snapshots.
#[derive(Clone, Copy)]
pub struct Cpl3BootMeta {
    pub entry_vaddr: u64,
    pub stack_top_vaddr: u64,
    pub shm_portal_vaddr: u64,
    pub committed_pages: u32,
    pub quota_pages: u32,
    pub fault_count: u16,
    pub name_len: u8,
    pub name: [u8; 24],
}

pub const EMPTY_SLOT: Cpl3ProcessSlot = Cpl3ProcessSlot {
    pml4_phys: 0,
    vtime_ticks: 0,
    slice_ticks: 0,
    domain_id: 0,
    asid: 0,
    pid: 0,
    state: Cpl3SlotState::Empty,
    sched_class: 0,
    quantum_ticks: 0,
    realm: 0,
};

pub const EMPTY_BOOT_META: Cpl3BootMeta = Cpl3BootMeta {
    entry_vaddr: 0,
    stack_top_vaddr: 0,
    shm_portal_vaddr: 0,
    committed_pages: 0,
    quota_pages: 0,
    fault_count: 0,
    name_len: 0,
    name: [0; 24],
};

pub struct Cpl3ProcessTable<const N: usize = MAX_CPL3_SLOTS> {
    pub active: bool,
    pub pcid_enabled: bool,
    pub invpcid_enabled: bool,
    pub flush_slot_mask: u8,
    pub active_slot: usize,
    pub focused_user_slot: usize,
    pub last_user_slot: usize,
    pub kernel_pml4_phys: u64,
    pub slots: [Cpl3ProcessSlot; N],
    pub saved_frames: [TrapFrame; N],
    pub boot_meta: [Cpl3BootMeta; N],
    pub logged_escalation_blocked: bool,
    pub logged_watchdog_ok: bool,
    pub logged_timer_preempt_ok: bool,
}

impl<const N: usize> Cpl3ProcessTable<N> {
    pub const fn new_empty() -> Self {
        Self {
            active: false,
            pcid_enabled: false,
            invpcid_enabled: false,
            flush_slot_mask: 0,
            active_slot: SLOT_SYSD,
            focused_user_slot: 0,
            last_user_slot: 0,
            kernel_pml4_phys: 0,
            slots: [EMPTY_SLOT; N],
            saved_frames: [TrapFrame::ZERO; N],
            boot_meta: [EMPTY_BOOT_META; N],
            logged_escalation_blocked: false,
            logged_watchdog_ok: false,
            logged_timer_preempt_ok: false,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn is_user_session_slot(&self, idx: usize) -> bool {
        self.slots
            .get(idx)
            .is_some_and(|s| s.pml4_phys != 0 && s.realm == ProcessRealm::UserSession as u8)
    }

    #[inline(always)]
    #[must_use]
    pub fn is_driver_slot(&self, idx: usize) -> bool {
        self.slots
            .get(idx)
            .is_some_and(|s| s.realm == ProcessRealm::DriverHost as u8)
    }

    /// Update focused Ring 2 user slot (strictly validates slot is an installed `UserSession`).
    pub fn set_focused_user_slot(&mut self, idx: usize) -> bool {
        if self.is_user_session_slot(idx) && self.slots[idx].state == Cpl3SlotState::Runnable {
            self.focused_user_slot = idx;
            true
        } else {
            false
        }
    }

    /// Cycle focus to the next runnable Ring 2 `UserSession` slot (`Alt+Tab` / `focus.switch`).
    pub fn cycle_focused_user_slot(&mut self) -> Option<usize> {
        let start = self.focused_user_slot;
        for step in 1..N {
            let cand = (start + step) % N;
            if self.is_user_session_slot(cand) && self.slots[cand].state == Cpl3SlotState::Runnable
            {
                self.focused_user_slot = cand;
                return Some(cand);
            }
        }
        None
    }

    /// Pick next runnable Ring 2 user slot using EEVDF minimum `vtime_ticks` (tie-breaking on focus).
    #[must_use]
    pub fn pick_next_eevdf_user_slot(&self, exclude_slot: usize) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for idx in 1..N {
            if idx == exclude_slot
                || !self.is_user_session_slot(idx)
                || self.slots[idx].state != Cpl3SlotState::Runnable
            {
                continue;
            }
            let vt = self.slots[idx].vtime_ticks;
            let better = match best {
                None => true,
                Some((bi, bvt)) => {
                    vt < bvt || (vt == bvt && idx == self.focused_user_slot && bi != idx)
                }
            };
            if better {
                best = Some((idx, vt));
            }
        }
        best.map(|(i, _)| i)
    }

    /// Resolve which runnable Ring 2 user slot Ring 1's `UserWaitNotify(hint_slot)` resumes.
    #[must_use]
    pub fn resolve_resume_user_slot(&self, hint_slot: usize) -> usize {
        if hint_slot > 0
            && self.is_user_session_slot(hint_slot)
            && self.slots[hint_slot].state == Cpl3SlotState::Runnable
        {
            return hint_slot;
        }
        if self.is_user_session_slot(self.focused_user_slot)
            && self.slots[self.focused_user_slot].state == Cpl3SlotState::Runnable
        {
            return self.focused_user_slot;
        }
        SLOT_CONSOLE
    }

    #[cold]
    #[inline(never)]
    pub fn install_slot(
        &mut self,
        idx: usize,
        d: &InitUserProcessDesc,
        default_id: u8,
        default_realm: ProcessRealm,
        initial_state: Cpl3SlotState,
    ) {
        if idx < N {
            let (slot, mut meta) = slot_from_desc(d, default_id, default_realm, initial_state);
            let ring = realm_ring(slot.realm);
            let s = default_slot_name(idx, ring);
            let mut k = 0usize;
            while k < s.len() && k < 24 {
                meta.name[k] = s[k];
                k += 1;
            }
            meta.name_len = k as u8;
            self.slots[idx] = slot;
            self.boot_meta[idx] = meta;
            write_initial_user_frame(&mut self.saved_frames[idx], &self.boot_meta[idx]);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn reset_slot_frame(&mut self, idx: usize, new_state: Cpl3SlotState) {
        if idx < N && self.slots[idx].pml4_phys != 0 {
            self.slots[idx].state = new_state;
            write_initial_user_frame(&mut self.saved_frames[idx], &self.boot_meta[idx]);
            self.flush_slot_mask |= 1u8 << (idx as u8);
        }
    }

    #[inline(never)]
    pub fn activate_slot(
        &mut self,
        frame: &mut TrapFrame,
        next_slot: usize,
        wake_rax: u64,
        percpu: &mut PerCpuArea,
    ) {
        self.active_slot = next_slot;
        self.slots[next_slot].slice_ticks = 0;
        let target = self.slots[next_slot];
        stamp_percpu_slot(percpu, &target);
        let slot_bit = 1u8 << (next_slot as u8);
        let no_flush = (self.flush_slot_mask & slot_bit) == 0;
        self.flush_slot_mask &= !slot_bit;
        // SAFETY: `target.pml4_phys` was W^X audited by `os-boot-uefi` with shared higher-half kernel;
        // `CR4.PCIDE` was activated by `enable_cpu_security_and_pat` whenever `self.pcid_enabled` is true.
        unsafe {
            let pcid = if self.pcid_enabled { target.asid } else { 0 };
            let preserve_tlb = if self.pcid_enabled && !no_flush && self.invpcid_enabled {
                let _ = invpcid_hw(INVPCID_TYPE_SINGLE_CTX, pcid, 0);
                true
            } else {
                self.pcid_enabled && no_flush
            };
            write_cr3_with_pcid(target.pml4_phys, pcid, preserve_tlb);
        }
        *frame = self.saved_frames[next_slot];
        if wake_rax != WAKE_KEEP_RAX {
            frame.rax = wake_rax;
        }
        frame.vector = TRAP_VECTOR_SYSCALL_SWITCH;
    }

    #[inline(never)]
    pub fn switch_to_slot(
        &mut self,
        frame: &mut TrapFrame,
        next_slot: usize,
        wake_rax: u64,
        percpu: &mut PerCpuArea,
    ) {
        let cur = self.active_slot;
        self.slots[cur].vtime_ticks = self.slots[cur].vtime_ticks.saturating_add(1);
        self.saved_frames[cur] = *frame;
        self.activate_slot(frame, next_slot, wake_rax, percpu);
    }

    /// Publish live Domain A process table directly into `dst` (zero 512 B stack staging).
    #[inline(never)]
    pub fn publish_process_snapshot(&self, kernel_ticks: u64, dst: &KernelProcessTableSnapshot) {
        let odd = dst.begin_publish();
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
        let mut count = 1usize;
        for idx in 0..N {
            if count >= PROC_SNAPSHOT_MAX_ENTRIES {
                break;
            }
            let s = self.slots[idx];
            if s.pml4_phys == 0 || s.state == Cpl3SlotState::Empty {
                continue;
            }
            let m = self.boot_meta[idx];
            row.pid = s.pid;
            row.asid = s.asid;
            row.domain_id = s.domain_id as u16;
            row.ring = realm_ring(s.realm);
            row.realm = s.realm;
            row.state = match s.state {
                Cpl3SlotState::Runnable if idx == self.active_slot => ProcessSnapshotState::Running,
                Cpl3SlotState::Runnable => ProcessSnapshotState::Runnable,
                Cpl3SlotState::Crashed => ProcessSnapshotState::Crashed,
                Cpl3SlotState::Quarantined => ProcessSnapshotState::Quarantined,
                Cpl3SlotState::Empty => ProcessSnapshotState::Empty,
            } as u8;
            row.sched_class = s.sched_class;
            row.slot_idx = idx as u8;
            row.name_len = m.name_len;
            row.fault_count = m.fault_count;
            row.committed_pages = m.committed_pages;
            row.quota_pages = m.quota_pages;
            row.vtime_ticks = s.vtime_ticks;
            row.name = m.name;
            dst.write_slot_entry(count, &row);
            count += 1;
        }
        dst.finish_publish(
            odd,
            count as u8,
            self.active_slot as u8,
            self.focused_user_slot as u8,
            kernel_ticks,
        );
    }
}

fn realm_ring(realm: u8) -> u8 {
    match ProcessRealm::from_u8(realm) {
        Some(ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon) => 1,
        Some(ProcessRealm::DriverHost) => 3,
        _ => 2,
    }
}

fn default_slot_name(idx: usize, ring: u8) -> &'static [u8] {
    match idx {
        SLOT_SYSD => b"SYSD.ELF",
        SLOT_CONSOLE => b"CONSOLE.ELF",
        SLOT_BLKDRV => b"BLKDRV.ELF",
        SLOT_EXPLORER => b"EXPLORER.ELF",
        SLOT_INPUTDRV => b"INPUTDRV.ELF",
        _ if ring == 3 => b"DRV.ELF",
        _ => b"USERAPP.ELF",
    }
}

#[cold]
#[inline(never)]
pub fn write_initial_user_frame(dst: &mut TrapFrame, meta: &Cpl3BootMeta) {
    *dst = TrapFrame::ZERO;
    dst.rdi = meta.shm_portal_vaddr;
    dst.vector = TRAP_VECTOR_SYSCALL_SWITCH;
    dst.rip = meta.entry_vaddr;
    dst.cs = USER_CS_SEL as u64;
    dst.rflags = KERN_USER_RFLAGS_IRQ_ENABLED;
    dst.rsp = meta.stack_top_vaddr;
    dst.ss = USER_DS_SEL as u64;
}

pub fn stamp_percpu_slot(percpu: &mut PerCpuArea, slot: &Cpl3ProcessSlot) {
    percpu.active_pml4_phys = slot.pml4_phys;
    percpu.active_asid = slot.asid;
    percpu.active_pid = slot.pid;
    percpu.active_realm = slot.realm;
    percpu.active_domain_id = slot.domain_id;
}

pub fn slot_from_desc(
    d: &InitUserProcessDesc,
    default_id: u8,
    default_realm: ProcessRealm,
    initial_state: Cpl3SlotState,
) -> (Cpl3ProcessSlot, Cpl3BootMeta) {
    let realm = ProcessRealm::from_u8(d.realm).unwrap_or(default_realm);
    let (sched_class, quantum_ticks) = match realm {
        ProcessRealm::GovernanceControl => (0u8, 2u8),
        ProcessRealm::DriverHost => (2u8, 1u8),
        _ => (1u8, 2u8),
    };
    (
        Cpl3ProcessSlot {
            pml4_phys: d.page_table_root_phys,
            vtime_ticks: 0,
            slice_ticks: 0,
            domain_id: d.domain_id,
            asid: if d.asid != 0 {
                d.asid
            } else {
                u16::from(default_id)
            },
            pid: u16::from(if d.pid != 0 { d.pid } else { default_id }),
            state: initial_state,
            sched_class,
            quantum_ticks,
            realm: realm as u8,
        },
        Cpl3BootMeta {
            entry_vaddr: d.entry_vaddr,
            stack_top_vaddr: d.stack_top_vaddr,
            shm_portal_vaddr: d.shm_portal_vaddr,
            committed_pages: match realm {
                ProcessRealm::GovernanceControl => {
                    (KERN_RING1_SYSD_STACK_PAGES + KERN_RING1_PRIVATE_PAGES) as u32
                }
                ProcessRealm::DriverHost => KERN_DRV_BLK_STACK_PAGES as u32,
                _ => KERN_USER_CONSOLE_STACK_PAGES as u32,
            },
            quota_pages: match realm {
                ProcessRealm::GovernanceControl => 512,
                ProcessRealm::DriverHost => 128,
                _ => 256,
            },
            fault_count: 0,
            name_len: 0,
            name: [0; 24],
        },
    )
}
