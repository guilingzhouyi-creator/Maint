//! Zero-syscall lock-free Ring 0 -> Ring 1/2 read-only fast status page (`KernelFastStatus`)
//! and asymmetric 4 KiB SHM memory-domain permission descriptors (`#![no_std]`, `#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};

/// Immutable snapshot returned by [`KernelFastStatus::read_consistent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelFastStatusSnapshot {
    pub policy_epoch: u64,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub mem_free_pages: u64,
    pub ipc_switches: u64,
    pub ticks_executed: u64,
    pub active_procs: u16,
    pub active_timers: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub online_cpus: u8,
    pub disks_online: u8,
    pub storage_epoch: u8,
    pub locale_ready: bool,
}

impl KernelFastStatusSnapshot {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; runtime uses `EMPTY` / `read_consistent`.
    pub const ZERO: Self = Self {
        policy_epoch: 0,
        mem_committed_pages: 0,
        mem_total_pages: 0,
        mem_free_pages: 0,
        ipc_switches: 0,
        ticks_executed: 0,
        active_procs: 0,
        active_timers: 0,
        devices_discovered: 0,
        devices_online: 0,
        online_cpus: 0,
        disks_online: 0,
        storage_epoch: 0,
        locale_ready: false,
    };

    pub const EMPTY: Self = Self {
        policy_epoch: 1,
        mem_committed_pages: 0,
        mem_total_pages: 0,
        mem_free_pages: 0,
        ipc_switches: 0,
        ticks_executed: 0,
        active_procs: 0,
        active_timers: 0,
        devices_discovered: 0,
        devices_online: 0,
        online_cpus: 1,
        disks_online: 0,
        storage_epoch: 0,
        locale_ready: false,
    };
}

/// 64-byte cache-line-aligned atomic seqlock status block published by Ring 0 on SHM Page 0
/// (`Domain A`: Ring 0 RW via HHDM, Ring 1 RO, Ring 2 RO) for zero-syscall status bar reads.
#[repr(C, align(64))]
pub struct KernelFastStatus {
    seq: AtomicU32,
    flags_and_counts: AtomicU32,
    procs_and_timers: AtomicU32,
    devices_packed: AtomicU32,
    policy_epoch: AtomicU64,
    mem_committed_pages: AtomicU64,
    mem_total_pages: AtomicU64,
    mem_free_pages: AtomicU64,
    ipc_switches: AtomicU64,
    ticks_executed: AtomicU64,
}

const _: () = {
    assert!(core::mem::size_of::<KernelFastStatus>() == 64);
    assert!(core::mem::align_of::<KernelFastStatus>() == 64);
};

impl Default for KernelFastStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelFastStatus {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            flags_and_counts: AtomicU32::new(0),
            procs_and_timers: AtomicU32::new(0),
            devices_packed: AtomicU32::new(0),
            policy_epoch: AtomicU64::new(1),
            mem_committed_pages: AtomicU64::new(0),
            mem_total_pages: AtomicU64::new(0),
            mem_free_pages: AtomicU64::new(0),
            ipc_switches: AtomicU64::new(0),
            ticks_executed: AtomicU64::new(0),
        }
    }

    /// Ring 0 single-writer seqlock publication (odd while writing, even when consistent).
    pub fn publish(&self, s: &KernelFastStatusSnapshot) {
        let cur = self.seq.load(Ordering::Relaxed);
        let odd = (cur & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        let flags = u32::from(s.locale_ready)
            | (u32::from(s.online_cpus) << 8)
            | (u32::from(s.disks_online) << 16)
            | (u32::from(s.storage_epoch) << 24);
        let pt = u32::from(s.active_procs) | (u32::from(s.active_timers) << 16);
        let dv = u32::from(s.devices_discovered) | (u32::from(s.devices_online) << 16);
        self.flags_and_counts.store(flags, Ordering::Relaxed);
        self.procs_and_timers.store(pt, Ordering::Relaxed);
        self.devices_packed.store(dv, Ordering::Relaxed);
        self.policy_epoch.store(s.policy_epoch, Ordering::Relaxed);
        self.mem_committed_pages
            .store(s.mem_committed_pages, Ordering::Relaxed);
        self.mem_total_pages
            .store(s.mem_total_pages, Ordering::Relaxed);
        self.mem_free_pages
            .store(s.mem_free_pages, Ordering::Relaxed);
        self.ipc_switches.store(s.ipc_switches, Ordering::Relaxed);
        self.ticks_executed
            .store(s.ticks_executed, Ordering::Relaxed);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Current monotonic seqlock sequence (even when quiescent, odd during Ring 0 write).
    #[inline]
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    /// Zero-syscall bounded seqlock reader usable from hardware-RO Ring 1/Ring 2 pages.
    #[must_use]
    pub fn read_consistent(&self) -> Option<KernelFastStatusSnapshot> {
        for _ in 0..4 {
            let s0 = self.seq.load(Ordering::Acquire);
            if (s0 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let flags = self.flags_and_counts.load(Ordering::Relaxed);
            let pt = self.procs_and_timers.load(Ordering::Relaxed);
            let dv = self.devices_packed.load(Ordering::Relaxed);
            let snap = KernelFastStatusSnapshot {
                policy_epoch: self.policy_epoch.load(Ordering::Relaxed),
                mem_committed_pages: self.mem_committed_pages.load(Ordering::Relaxed),
                mem_total_pages: self.mem_total_pages.load(Ordering::Relaxed),
                mem_free_pages: self.mem_free_pages.load(Ordering::Relaxed),
                ipc_switches: self.ipc_switches.load(Ordering::Relaxed),
                ticks_executed: self.ticks_executed.load(Ordering::Relaxed),
                active_procs: (pt & 0xFFFF) as u16,
                active_timers: (pt >> 16) as u16,
                devices_discovered: (dv & 0xFFFF) as u16,
                devices_online: (dv >> 16) as u16,
                online_cpus: ((flags >> 8) & 0xFF) as u8,
                disks_online: ((flags >> 16) & 0xFF) as u8,
                storage_epoch: ((flags >> 24) & 0xFF) as u8,
                locale_ready: (flags & 1) != 0,
            };
            let s1 = self.seq.load(Ordering::Acquire);
            if s0 == s1 {
                return Some(snap);
            }
        }
        None
    }
}

/// Hardware 4 KiB page-domain descriptor for asymmetric Ring 1 / Ring 2 PTE mapping of the
/// 64 KiB `ConsoleShmPortal` control window (`0 = UNMAPPED`, `READ = RO+NX`, `READ|WRITE = RW+NX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmDomainPageSlice {
    pub page_offset: u8,
    pub page_count: u8,
    pub ring1_perms: u8,
    pub ring2_perms: u8,
}

const RO: u8 = KERN_PAGE_PERM_READ;
const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

/// SSOT asymmetric 4 KiB PTE layout covering all 16 control pages (`0..65536`) of `ConsoleShmPortal`:
/// - Page 0 (Domain A): Header + FastStatus + LiveTelemetry -> R1:RO, R2:RO
/// - Page 1 (Domain B): AuthenticatedPeer + UpcallRing -> R1:RW, R2:UNMAPPED (`#PF`)
/// - Page 2 (Domain C1): InputRing prod_head + KeyEvent slots -> R1:RO, R2:RO
/// - Page 3 (Domain C2): InputRing cons_tail + Heartbeat + DirtyBatch -> R1:RW, R2:RW
/// - Page 4 (Domain C3): ConsoleIpcRequest (Ring 2 -> Ring 1 TX) -> R1:RO, R2:RW
/// - Pages 5..15 (Domain D): ConsoleIpcReply + Catalog<32> + LocalePack -> R1:RW, R2:RO
pub const CONSOLE_SHM_CONTROL_DOMAINS: [ShmDomainPageSlice; 6] = [
    ShmDomainPageSlice {
        page_offset: 0,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RO,
    },
    ShmDomainPageSlice {
        page_offset: 1,
        page_count: 1,
        ring1_perms: RW,
        ring2_perms: 0,
    },
    ShmDomainPageSlice {
        page_offset: 2,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RO,
    },
    ShmDomainPageSlice {
        page_offset: 3,
        page_count: 1,
        ring1_perms: RW,
        ring2_perms: RW,
    },
    ShmDomainPageSlice {
        page_offset: 4,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RW,
    },
    ShmDomainPageSlice {
        page_offset: 5,
        page_count: 11,
        ring1_perms: RW,
        ring2_perms: RO,
    },
];

const _: () = {
    let mut covered = 0usize;
    let mut i = 0usize;
    while i < CONSOLE_SHM_CONTROL_DOMAINS.len() {
        let d = CONSOLE_SHM_CONTROL_DOMAINS[i];
        assert!(d.page_offset as usize == covered);
        assert!(d.page_count > 0);
        covered += d.page_count as usize;
        i += 1;
    }
    assert!(covered == 16);
};
