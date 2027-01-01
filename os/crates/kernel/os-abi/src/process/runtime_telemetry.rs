//! Zero-syscall lock-free Domain A Page 0 extended Ring 0 runtime telemetry
//! (`KernelRuntimeTelemetry`, 256 B) and validated firmware node snapshot
//! (`KernelFirmwareSnapshot<8>`, 576 B) (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Placed directly into existing Page 0 free space (`256..512` and `3264..3840`, `+0 B` RAM)
//! alongside `HardwareInventorySnapshot<24>` (`1664..3264`) so Ring 1 `SYSD.ELF` renders
//! 100% real production tables for `dev.list`, `dev.tree`, `sched.stats`, `mem.stats`,
//! `fw.list`, `gov.policy.inspect`, and `sys.status`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Bitflags for `KernelRuntimeTelemetrySnapshot::acpi_flags`.
pub const RT_ACPI_FLAG_RSDP: u8 = 1 << 0;
pub const RT_ACPI_FLAG_XSDT: u8 = 1 << 1;
pub const RT_ACPI_FLAG_MADT: u8 = 1 << 2;
pub const RT_ACPI_FLAG_MCFG: u8 = 1 << 3;
pub const RT_ACPI_FLAG_DMAR: u8 = 1 << 4;
pub const RT_ACPI_FLAG_SRAT: u8 = 1 << 5;
pub const RT_ACPI_FLAG_FADT: u8 = 1 << 6;
pub const RT_ACPI_FLAG_HPET: u8 = 1 << 7;

/// Bitflags for `KernelRuntimeTelemetrySnapshot::cpu_sec_flags`.
pub const RT_CPU_FLAG_PCID: u8 = 1 << 0;
pub const RT_CPU_FLAG_INVPCID: u8 = 1 << 1;
pub const RT_CPU_FLAG_SMEP: u8 = 1 << 2;
pub const RT_CPU_FLAG_SMAP: u8 = 1 << 3;
pub const RT_CPU_FLAG_WAITPKG: u8 = 1 << 4;
pub const RT_CPU_FLAG_HYBRID: u8 = 1 << 5;

/// Immutable live snapshot returned by [`KernelRuntimeTelemetry::read_consistent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelRuntimeTelemetrySnapshot {
    pub timer_irq_count: u64,
    pub preempt_switches: u64,
    pub voluntary_yields: u64,
    pub tlb_shootdowns: u64,
    pub ap_sched_ticks: u64,
    pub online_cpu_mask: u64,
    pub waitset_blocked_mask: u64,
    pub p_core_mask: u64,
    pub e_core_mask: u64,
    pub apic_ids_packed: u64,
    pub core_types_packed: u64,
    pub pool_total_pages: u32,
    pub pool_used_pages: u32,
    pub pool_free_pages: u32,
    pub pool_peak_pages: u32,
    pub pool_double_frees: u32,
    pub pool_quota_rejects: u32,
    pub pool_scrubbed_pages: u32,
    pub demand_mapped_pages: u32,
    pub demand_faults_resolved: u32,
    pub demand_faults_rejected: u32,
    pub security_violations: u32,
    pub upcalls_published: u32,
    pub upcalls_dropped: u32,
    pub hw_topology_epoch: u32,
    pub driver_restarts: u32,
    pub blk_grant_epoch: u32,
    pub pool_rescue_floor_pages: u16,
    pub fw_table_count: u16,
    pub pcie_devices_found: u16,
    pub pressure_level: u8,
    pub iommu_unit_count: u8,
    pub active_slot: u8,
    pub focused_user_slot: u8,
    pub slots_running: u8,
    pub slots_runnable: u8,
    pub slots_blocked: u8,
    pub slots_quarantined: u8,
    pub drivers_registered: u8,
    pub drivers_bound: u8,
    pub drivers_quarantined: u8,
    pub acpi_flags: u8,
    pub vtd_enforced: u8,
    pub cpu_sec_flags: u8,
    pub input_events_total: u32,
    pub hotkey_hits: u16,
    pub input_transport_flags: u16,
    pub sched_wakeup_boosts: u32,
    pub sched_quantum_ticks: u8,
    pub sched_profile: u8,
    pub idle_hlt_cycles: u16,
    pub gpu_ring_drops: u32,
    pub input_ring_drops: u32,
    pub shadow_presents: u32,
    pub dirty_area_kpx: u32,
    pub com2_tx_drops: u32,
    pub diag_ring_overwrites: u32,
    pub frame_seq_committed: u32,
    pub boot_gen_full: u32,
    pub pool_quarantined_pages: u32,
}

impl KernelRuntimeTelemetrySnapshot {
    pub const ZERO: Self = Self {
        timer_irq_count: 0,
        preempt_switches: 0,
        voluntary_yields: 0,
        tlb_shootdowns: 0,
        ap_sched_ticks: 0,
        online_cpu_mask: 0,
        waitset_blocked_mask: 0,
        p_core_mask: 0,
        e_core_mask: 0,
        apic_ids_packed: 0,
        core_types_packed: 0,
        pool_total_pages: 0,
        pool_used_pages: 0,
        pool_free_pages: 0,
        pool_peak_pages: 0,
        pool_double_frees: 0,
        pool_quota_rejects: 0,
        pool_scrubbed_pages: 0,
        demand_mapped_pages: 0,
        demand_faults_resolved: 0,
        demand_faults_rejected: 0,
        security_violations: 0,
        upcalls_published: 0,
        upcalls_dropped: 0,
        hw_topology_epoch: 0,
        driver_restarts: 0,
        blk_grant_epoch: 0,
        pool_rescue_floor_pages: 0,
        fw_table_count: 0,
        pcie_devices_found: 0,
        pressure_level: 0,
        iommu_unit_count: 0,
        active_slot: 0,
        focused_user_slot: 0,
        slots_running: 0,
        slots_runnable: 0,
        slots_blocked: 0,
        slots_quarantined: 0,
        drivers_registered: 0,
        drivers_bound: 0,
        drivers_quarantined: 0,
        acpi_flags: 0,
        vtd_enforced: 0,
        cpu_sec_flags: 0,
        input_events_total: 0,
        hotkey_hits: 0,
        input_transport_flags: 0,
        sched_wakeup_boosts: 0,
        sched_quantum_ticks: 0,
        sched_profile: 0,
        idle_hlt_cycles: 0,
        gpu_ring_drops: 0,
        input_ring_drops: 0,
        shadow_presents: 0,
        dirty_area_kpx: 0,
        com2_tx_drops: 0,
        diag_ring_overwrites: 0,
        frame_seq_committed: 0,
        boot_gen_full: 0,
        pool_quarantined_pages: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn apic_id_for_cpu(&self, cpu_idx: usize) -> u8 {
        if cpu_idx < 8 {
            ((self.apic_ids_packed >> (cpu_idx * 8)) & 0xFF) as u8
        } else {
            0
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn core_type_for_cpu(&self, cpu_idx: usize) -> u8 {
        if cpu_idx < 8 {
            ((self.core_types_packed >> (cpu_idx * 8)) & 0xFF) as u8
        } else {
            0
        }
    }
}

/// 256-byte (4-cache-line) lock-free Seqlock runtime telemetry block published by Ring 0
/// at Domain A Page 0 (`offset 256..512`, R0 RW | R1 RO | R2 RO).
#[repr(C, align(64))]
pub struct KernelRuntimeTelemetry {
    seq: AtomicU32,
    slot_meta: AtomicU32,
    words: [AtomicU64; 31],
}

const _: () = {
    assert!(core::mem::size_of::<KernelRuntimeTelemetry>() == 256);
    assert!(core::mem::align_of::<KernelRuntimeTelemetry>() == 64);
};

impl Default for KernelRuntimeTelemetry {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl KernelRuntimeTelemetry {
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            seq: AtomicU32::new(0),
            slot_meta: AtomicU32::new(0),
            words: [const { AtomicU64::new(0) }; 31],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    /// Begin a single-writer Seqlock update (returns the odd sequence written).
    #[inline]
    pub fn begin_publish(&self) -> u32 {
        let cur = self.seq.load(Ordering::Relaxed);
        let odd = (cur & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        odd
    }

    #[cold]
    #[inline(never)]
    pub fn store_words(&self, start: usize, vals: &[u64]) {
        let mut i = 0usize;
        while i < vals.len() && start + i < 31 {
            self.words[start + i].store(vals[i], Ordering::Relaxed);
            i += 1;
        }
    }

    /// Store one packed `u64` telemetry word directly into `words[idx]` (zero stack buffer).
    #[inline(always)]
    pub fn store_word(&self, idx: usize, val: u64) {
        if idx < 31 {
            self.words[idx].store(val, Ordering::Relaxed);
        }
    }

    /// Finish a single-writer Seqlock update, committing `slot_meta` and advancing to even seq.
    #[inline]
    pub fn finish_publish(&self, odd: u32, slot_meta: u32) {
        self.slot_meta.store(slot_meta, Ordering::Relaxed);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Compact single-writer Seqlock publication from pre-packed `(slot_meta, words[..28])`.
    pub fn publish_words(&self, slot_meta: u32, w: &[u64]) {
        let odd = self.begin_publish();
        for (dst, &val) in self.words.iter().zip(w.iter()) {
            dst.store(val, Ordering::Relaxed);
        }
        self.finish_publish(odd, slot_meta);
    }

    /// Ring 0 single-writer seqlock publication (odd while writing, even when consistent).
    pub fn publish(&self, s: &KernelRuntimeTelemetrySnapshot) {
        let slot_meta = u32::from(s.active_slot)
            | (u32::from(s.focused_user_slot) << 8)
            | (u32::from(s.slots_running) << 16)
            | (u32::from(s.slots_runnable) << 24);
        let w = [
            s.timer_irq_count,
            s.preempt_switches,
            s.voluntary_yields,
            s.tlb_shootdowns,
            s.ap_sched_ticks,
            s.online_cpu_mask,
            s.waitset_blocked_mask,
            s.p_core_mask,
            s.e_core_mask,
            s.apic_ids_packed,
            s.core_types_packed,
            u64::from(s.pool_total_pages) | (u64::from(s.pool_used_pages) << 32),
            u64::from(s.pool_free_pages) | (u64::from(s.pool_peak_pages) << 32),
            u64::from(s.pool_double_frees) | (u64::from(s.pool_quota_rejects) << 32),
            u64::from(s.pool_scrubbed_pages)
                | (u64::from(s.pool_rescue_floor_pages) << 32)
                | (u64::from(s.pressure_level) << 48)
                | (u64::from(s.iommu_unit_count) << 56),
            u64::from(s.demand_mapped_pages) | (u64::from(s.demand_faults_resolved) << 32),
            u64::from(s.demand_faults_rejected) | (u64::from(s.security_violations) << 32),
            u64::from(s.slots_blocked)
                | (u64::from(s.slots_quarantined) << 8)
                | (u64::from(s.drivers_registered) << 16)
                | (u64::from(s.drivers_bound) << 24)
                | (u64::from(s.drivers_quarantined) << 32)
                | (u64::from(s.acpi_flags) << 40)
                | (u64::from(s.vtd_enforced) << 48)
                | (u64::from(s.cpu_sec_flags) << 56),
            u64::from(s.upcalls_published) | (u64::from(s.upcalls_dropped) << 32),
            u64::from(s.hw_topology_epoch)
                | (u64::from(s.fw_table_count) << 32)
                | (u64::from(s.pcie_devices_found) << 48),
            u64::from(s.driver_restarts) | (u64::from(s.blk_grant_epoch) << 32),
            u64::from(s.input_events_total)
                | (u64::from(s.hotkey_hits) << 32)
                | (u64::from(s.input_transport_flags) << 48),
            u64::from(s.sched_wakeup_boosts)
                | (u64::from(s.sched_quantum_ticks) << 32)
                | (u64::from(s.sched_profile) << 40)
                | (u64::from(s.idle_hlt_cycles) << 48),
            u64::from(s.gpu_ring_drops) | (u64::from(s.input_ring_drops) << 32),
            u64::from(s.shadow_presents) | (u64::from(s.dirty_area_kpx) << 32),
            u64::from(s.com2_tx_drops) | (u64::from(s.diag_ring_overwrites) << 32),
            u64::from(s.frame_seq_committed) | (u64::from(s.boot_gen_full) << 32),
            u64::from(s.pool_quarantined_pages),
        ];
        self.publish_words(slot_meta, &w);
    }

    /// Lock-free bounded consistent read (zero syscalls, returns `None` if writer held odd seq).
    #[must_use]
    pub fn read_consistent(&self) -> Option<KernelRuntimeTelemetrySnapshot> {
        let mut snap = KernelRuntimeTelemetrySnapshot::ZERO;
        self.read_consistent_into(&mut snap).then_some(snap)
    }

    /// Lock-free bounded consistent read into `dst` (zero 224 B copy on bare-metal).
    #[cfg_attr(target_os = "none", inline(never))]
    #[cfg_attr(not(target_os = "none"), inline(always))]
    #[must_use]
    pub fn read_consistent_into(&self, dst: &mut KernelRuntimeTelemetrySnapshot) -> bool {
        for _ in 0..8 {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let sm = self.slot_meta.load(Ordering::Relaxed);
            let mut w = [0u64; 28];
            let mut i = 0usize;
            while i < 28 {
                w[i] = self.words[i].load(Ordering::Relaxed);
                i += 1;
            }
            core::sync::atomic::fence(Ordering::Acquire);
            if self.seq.load(Ordering::Acquire) == s1 {
                dst.timer_irq_count = w[0];
                dst.preempt_switches = w[1];
                dst.voluntary_yields = w[2];
                dst.tlb_shootdowns = w[3];
                dst.ap_sched_ticks = w[4];
                dst.online_cpu_mask = w[5];
                dst.waitset_blocked_mask = w[6];
                dst.p_core_mask = w[7];
                dst.e_core_mask = w[8];
                dst.apic_ids_packed = w[9];
                dst.core_types_packed = w[10];
                dst.pool_total_pages = w[11] as u32;
                dst.pool_used_pages = (w[11] >> 32) as u32;
                dst.pool_free_pages = w[12] as u32;
                dst.pool_peak_pages = (w[12] >> 32) as u32;
                dst.pool_double_frees = w[13] as u32;
                dst.pool_quota_rejects = (w[13] >> 32) as u32;
                dst.pool_scrubbed_pages = w[14] as u32;
                dst.pool_rescue_floor_pages = ((w[14] >> 32) & 0xFFFF) as u16;
                dst.pressure_level = ((w[14] >> 48) & 0xFF) as u8;
                dst.iommu_unit_count = ((w[14] >> 56) & 0xFF) as u8;
                dst.demand_mapped_pages = w[15] as u32;
                dst.demand_faults_resolved = (w[15] >> 32) as u32;
                dst.demand_faults_rejected = w[16] as u32;
                dst.security_violations = (w[16] >> 32) as u32;
                dst.active_slot = (sm & 0xFF) as u8;
                dst.focused_user_slot = ((sm >> 8) & 0xFF) as u8;
                dst.slots_running = ((sm >> 16) & 0xFF) as u8;
                dst.slots_runnable = ((sm >> 24) & 0xFF) as u8;
                dst.slots_blocked = (w[17] & 0xFF) as u8;
                dst.slots_quarantined = ((w[17] >> 8) & 0xFF) as u8;
                dst.drivers_registered = ((w[17] >> 16) & 0xFF) as u8;
                dst.drivers_bound = ((w[17] >> 24) & 0xFF) as u8;
                dst.drivers_quarantined = ((w[17] >> 32) & 0xFF) as u8;
                dst.acpi_flags = ((w[17] >> 40) & 0xFF) as u8;
                dst.vtd_enforced = ((w[17] >> 48) & 0xFF) as u8;
                dst.cpu_sec_flags = ((w[17] >> 56) & 0xFF) as u8;
                dst.upcalls_published = w[18] as u32;
                dst.upcalls_dropped = (w[18] >> 32) as u32;
                dst.hw_topology_epoch = w[19] as u32;
                dst.fw_table_count = ((w[19] >> 32) & 0xFFFF) as u16;
                dst.pcie_devices_found = ((w[19] >> 48) & 0xFFFF) as u16;
                dst.driver_restarts = w[20] as u32;
                dst.blk_grant_epoch = (w[20] >> 32) as u32;
                dst.input_events_total = w[21] as u32;
                dst.hotkey_hits = ((w[21] >> 32) & 0xFFFF) as u16;
                dst.input_transport_flags = ((w[21] >> 48) & 0xFFFF) as u16;
                dst.sched_wakeup_boosts = w[22] as u32;
                dst.sched_quantum_ticks = ((w[22] >> 32) & 0xFF) as u8;
                dst.sched_profile = ((w[22] >> 40) & 0xFF) as u8;
                dst.idle_hlt_cycles = ((w[22] >> 48) & 0xFFFF) as u16;
                dst.gpu_ring_drops = w[23] as u32;
                dst.input_ring_drops = (w[23] >> 32) as u32;
                dst.shadow_presents = w[24] as u32;
                dst.dirty_area_kpx = (w[24] >> 32) as u32;
                dst.com2_tx_drops = w[25] as u32;
                dst.diag_ring_overwrites = (w[25] >> 32) as u32;
                dst.frame_seq_committed = w[26] as u32;
                dst.boot_gen_full = (w[26] >> 32) as u32;
                dst.pool_quarantined_pages = w[27] as u32;
                return true;
            }
        }
        false
    }
}
