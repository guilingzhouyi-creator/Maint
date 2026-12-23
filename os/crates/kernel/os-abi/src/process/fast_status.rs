//! Zero-syscall lock-free Ring 0 -> Ring 1/2 read-only fast status page (`KernelFastStatus`)
//! and asymmetric 4 KiB SHM memory-domain permission descriptors (`#![no_std]`, `#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};

/// Immutable snapshot returned by [`KernelFastStatus::read_consistent`].
///
/// Single authoritative Domain A Ring 0 -> Ring 1/2 status & telemetry snapshot (zero CRC32C,
/// zero syscall, lock-free 128 B Seqlock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelFastStatusSnapshot {
    pub policy_epoch: u64,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub mem_free_pages: u64,
    pub ipc_switches: u64,
    pub ticks_executed: u64,
    pub async_completed: u64,
    pub attached_domains_mask: u32,
    pub snapshot_seq: u32,
    pub req_seq: u32,
    pub last_op_id: u32,
    pub active_procs: u16,
    pub active_timers: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub async_pending: u16,
    pub fb_width: u16,
    pub fb_height: u16,
    pub theme_preset_id: u16,
    pub online_cpus: u8,
    pub disks_online: u8,
    pub storage_epoch: u8,
    pub freshness: u8,
    pub provider_ready_flags: u8,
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
        async_completed: 0,
        attached_domains_mask: 0,
        snapshot_seq: 0,
        req_seq: 0,
        last_op_id: 0,
        active_procs: 0,
        active_timers: 0,
        devices_discovered: 0,
        devices_online: 0,
        fw_nodes_verified: 0,
        runnable_rt: 0,
        runnable_fair: 0,
        async_pending: 0,
        fb_width: 0,
        fb_height: 0,
        theme_preset_id: 0,
        online_cpus: 0,
        disks_online: 0,
        storage_epoch: 0,
        freshness: 0,
        provider_ready_flags: 0,
        locale_ready: false,
    };

    pub const EMPTY: Self = Self {
        policy_epoch: 1,
        online_cpus: 1,
        ..Self::ZERO
    };
}

/// 128-byte (2-cache-line) atomic seqlock status & telemetry block published by Ring 0 on SHM
/// Page 0 (`Domain A`: Ring 0 RW via HHDM, Ring 1 RO, Ring 2 RO) for zero-syscall reads.
#[repr(C, align(64))]
pub struct KernelFastStatus {
    // Cache line 0 (64 B): hot status-bar counters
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
    // Cache line 1 (64 B): extended live telemetry (single authoritative Domain A source)
    sched_and_fw: AtomicU64,
    display_and_theme: AtomicU64,
    domains_and_seq: AtomicU64,
    last_req_and_op: AtomicU64,
    async_completed: AtomicU64,
    reserved_tail: [AtomicU64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<KernelFastStatus>() == 128);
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
            sched_and_fw: AtomicU64::new(0),
            display_and_theme: AtomicU64::new(0),
            domains_and_seq: AtomicU64::new(0),
            last_req_and_op: AtomicU64::new(0),
            async_completed: AtomicU64::new(0),
            reserved_tail: [const { AtomicU64::new(0) }; 3],
        }
    }

    /// Ring 0 single-writer seqlock publication (odd while writing, even when consistent).
    pub fn publish(&self, s: &KernelFastStatusSnapshot) {
        let cur = self.seq.load(Ordering::Relaxed);
        let odd = (cur & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        let flags = u32::from(s.locale_ready)
            | ((u32::from(s.freshness) & 0x07) << 1)
            | ((u32::from(s.provider_ready_flags) & 0x0F) << 4)
            | (u32::from(s.online_cpus) << 8)
            | (u32::from(s.disks_online) << 16)
            | (u32::from(s.storage_epoch) << 24);
        let pt = u32::from(s.active_procs) | (u32::from(s.active_timers) << 16);
        let dv = u32::from(s.devices_discovered) | (u32::from(s.devices_online) << 16);
        let sf = u64::from(s.fw_nodes_verified)
            | (u64::from(s.runnable_rt) << 16)
            | (u64::from(s.runnable_fair) << 32)
            | (u64::from(s.async_pending) << 48);
        let dt = u64::from(s.fb_width)
            | (u64::from(s.fb_height) << 16)
            | (u64::from(s.theme_preset_id) << 32);
        let ds = u64::from(s.attached_domains_mask) | (u64::from(s.snapshot_seq) << 32);
        let ro = u64::from(s.req_seq) | (u64::from(s.last_op_id) << 32);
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
        self.sched_and_fw.store(sf, Ordering::Relaxed);
        self.display_and_theme.store(dt, Ordering::Relaxed);
        self.domains_and_seq.store(ds, Ordering::Relaxed);
        self.last_req_and_op.store(ro, Ordering::Relaxed);
        self.async_completed
            .store(s.async_completed, Ordering::Relaxed);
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
            let sf = self.sched_and_fw.load(Ordering::Relaxed);
            let dt = self.display_and_theme.load(Ordering::Relaxed);
            let ds = self.domains_and_seq.load(Ordering::Relaxed);
            let ro = self.last_req_and_op.load(Ordering::Relaxed);
            let snap = KernelFastStatusSnapshot {
                policy_epoch: self.policy_epoch.load(Ordering::Relaxed),
                mem_committed_pages: self.mem_committed_pages.load(Ordering::Relaxed),
                mem_total_pages: self.mem_total_pages.load(Ordering::Relaxed),
                mem_free_pages: self.mem_free_pages.load(Ordering::Relaxed),
                ipc_switches: self.ipc_switches.load(Ordering::Relaxed),
                ticks_executed: self.ticks_executed.load(Ordering::Relaxed),
                async_completed: self.async_completed.load(Ordering::Relaxed),
                attached_domains_mask: (ds & 0xFFFF_FFFF) as u32,
                snapshot_seq: (ds >> 32) as u32,
                req_seq: (ro & 0xFFFF_FFFF) as u32,
                last_op_id: (ro >> 32) as u32,
                active_procs: (pt & 0xFFFF) as u16,
                active_timers: (pt >> 16) as u16,
                devices_discovered: (dv & 0xFFFF) as u16,
                devices_online: (dv >> 16) as u16,
                fw_nodes_verified: (sf & 0xFFFF) as u16,
                runnable_rt: ((sf >> 16) & 0xFFFF) as u16,
                runnable_fair: ((sf >> 32) & 0xFFFF) as u16,
                async_pending: ((sf >> 48) & 0xFFFF) as u16,
                fb_width: (dt & 0xFFFF) as u16,
                fb_height: ((dt >> 16) & 0xFFFF) as u16,
                theme_preset_id: ((dt >> 32) & 0xFFFF) as u16,
                online_cpus: ((flags >> 8) & 0xFF) as u8,
                disks_online: ((flags >> 16) & 0xFF) as u8,
                storage_epoch: ((flags >> 24) & 0xFF) as u8,
                freshness: ((flags >> 1) & 0x07) as u8,
                provider_ready_flags: ((flags >> 4) & 0x0F) as u8,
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
/// - Page 0 (Domain A): Header + 128 B KernelFastStatus Seqlock + ProcessTable + RescueDiag -> R1:RO, R2:RO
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
