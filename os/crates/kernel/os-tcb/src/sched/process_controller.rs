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
use os_abi::proc_snapshot_ext::{
    KernelProcessTableExtSlots, PROC_SNAPSHOT_EXT_ENTRIES, write_slot_words_16,
};
use os_abi::procmgr_abi::ProcExitNotify;
use os_abi::service_identity::CanonicalUnitId;

pub use super::process_lifecycle::{
    MAX_PROCESS_SLOTS, ProcessSlotCold, ProcessSlotHot, ProcessSlotState, SLOT_BLKDRV,
    SLOT_CONSOLE, SLOT_DESKTOP, SLOT_EXPLORER, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
    default_slot_label, default_slot_unit, realm_to_ring,
};
use super::process_lifecycle::{SlotExitLatch, is_system_daemon_realm, is_user_workload_realm};

/// Arch-neutral zero-heap CPL3 process-slot controller (`new_zero()` safe for `.bss`).
#[derive(Debug, Clone)]
pub struct ProcessSlotController<const SLOTS: usize = MAX_PROCESS_SLOTS> {
    pub active_slot: usize,
    pub focused_user_slot: usize,
    pub last_user_slot: usize,
    pub flush_slot_mask: u64,
    pub timer_irq_count: u64,
    pub preempt_switches: u64,
    pub voluntary_yields: u64,
    pub sched_wakeup_boosts: u32,
    pub idle_hlt_cycles: u16,
    pub sched_profile: u8,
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
            sched_wakeup_boosts: 0,
            idle_hlt_cycles: 0,
            sched_profile: 0,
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

    #[inline(never)]
    #[must_use]
    pub fn is_workload_runnable(&self, slot_idx: usize) -> bool {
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

    #[inline]
    #[must_use]
    pub fn is_system_daemon_slot(&self, slot_idx: usize) -> bool {
        self.hot
            .get(slot_idx)
            .is_some_and(|slot| slot.root_table_phys != 0 && is_system_daemon_realm(slot.realm))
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
        let (sched_class, quantum_ticks, committed_pages) = match realm {
            ProcessRealm::GovernanceControl => (
                0u8,
                2u8,
                (KERN_RING1_SYSD_STACK_PAGES + KERN_RING1_PRIVATE_PAGES) as u32,
            ),
            ProcessRealm::DriverHost => (2u8, 1u8, KERN_DRV_BLK_STACK_PAGES as u32),
            _ => (1u8, 2u8, KERN_USER_CONSOLE_STACK_PAGES as u32),
        };
        let pid = u16::from(if desc.pid != 0 { desc.pid } else { default_id });
        let asid = if desc.asid != 0 {
            desc.asid
        } else {
            u16::from(default_id)
        };
        let quota_pages = committed_pages.saturating_mul(4);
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
        let c = &mut self.cold[slot_idx];
        *c = ProcessSlotCold::EMPTY;
        (c.entry_vaddr, c.stack_top_vaddr, c.shm_portal_vaddr) = (
            desc.entry_vaddr,
            desc.stack_top_vaddr,
            desc.shm_portal_vaddr,
        );
        (c.committed_pages, c.quota_pages) = (committed_pages, quota_pages);
        let unit = default_slot_unit(slot_idx, realm_to_ring(realm as u8));
        self.set_slot_identity(slot_idx, unit, 0);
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

    /// Credit EEVDF interactive wakeup lag when live input arrives for a runnable user slot.
    #[inline]
    pub fn boost_interactive_slot(&mut self, slot_idx: usize) {
        if self.is_workload_runnable(slot_idx)
            && let Some(h) = self.hot.get_mut(slot_idx)
        {
            h.vtime_ticks = h.vtime_ticks.saturating_sub(2);
            self.sched_wakeup_boosts = self.sched_wakeup_boosts.wrapping_add(1);
        }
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

    /// Resolve the active runnable `UiDesktop` slot dynamically (never hardcoded to `SLOT_CONSOLE`).
    #[must_use]
    #[inline(never)]
    pub fn resolve_desktop_slot(&self) -> Option<usize> {
        let mut slot_idx = 1usize;
        while slot_idx < SLOTS {
            if self.cold[slot_idx].unit_id == CanonicalUnitId::UiDesktop as u8
                && self.is_workload_runnable(slot_idx)
            {
                return Some(slot_idx);
            }
            slot_idx += 1;
        }
        None
    }

    /// Resolve which runnable user/service workload slot `UserWaitNotify(hint_slot)` resumes.
    /// Returns `None` when zero eligible slots exist (never silently falls back to dead `SLOT_CONSOLE`).
    #[must_use]
    pub fn resolve_resume_user_slot(&self, hint_slot: usize) -> Option<usize> {
        if hint_slot > 0 && self.is_workload_runnable(hint_slot) {
            return Some(hint_slot);
        }
        let focused = self.focused_user_slot;
        if self.is_workload_runnable(focused) {
            return Some(focused);
        }
        self.pick_next_eevdf_user_slot(SLOT_SYSD)
    }

    /// Advance active slot virtual runtime and record target slot activation.
    /// Returns `true` iff target slot requires a TLB/ASID flush before execution.
    pub fn record_switch_to(&mut self, next_slot: usize) -> bool {
        if self.active_slot < SLOTS {
            self.hot[self.active_slot].vtime_ticks =
                self.hot[self.active_slot].vtime_ticks.wrapping_add(1);
        }
        self.active_slot = next_slot;
        if next_slot < SLOTS {
            self.hot[next_slot].slice_ticks = 0;
        }
        let slot_bit = 1u64 << ((next_slot & 63) as u32);
        let needs_flush = (self.flush_slot_mask & slot_bit) != 0;
        self.flush_slot_mask &= !slot_bit;
        needs_flush
    }

    /// Mark a slot faulted/quarantined, increment `fault_count`, and arm TLB flush on next run.
    pub fn record_slot_fault(&mut self, slot_idx: usize, quarantine: bool) {
        if slot_idx >= SLOTS || self.hot[slot_idx].root_table_phys == 0 {
            return;
        }
        self.cold[slot_idx].fault_count = self.cold[slot_idx].fault_count.wrapping_add(1);
        self.hot[slot_idx].state = if quarantine {
            ProcessSlotState::Quarantined
        } else {
            ProcessSlotState::Crashed
        };
        self.flush_slot_mask |= 1u64 << ((slot_idx & 63) as u32);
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

    /// Publish live Domain A process table (up to 8 entries) with real waitset `Blocked` state.
    pub fn publish_process_snapshot_with_waitset(
        &self,
        kernel_ticks: u64,
        waitset_blocked_mask: u64,
        dst: &KernelProcessTableSnapshot,
    ) -> (u64, u32) {
        self.publish_process_snapshot_with_waitset_ext(
            kernel_ticks,
            waitset_blocked_mask,
            dst,
            None,
        )
    }

    /// Publish live Domain A (`0..8`) + optional Domain B extension (`8..16`) process table
    /// atomically under one seqlock, returning packed `(counts_u64, slot_meta_u32)`.
    pub fn publish_process_snapshot_with_waitset_ext(
        &self,
        kernel_ticks: u64,
        waitset_blocked_mask: u64,
        dst: &KernelProcessTableSnapshot,
        ext: Option<&KernelProcessTableExtSlots>,
    ) -> (u64, u32) {
        static KERNEL_SLOT0: [u64; 8] = [
            0u64,
            (ProcessSnapshotState::Running as u64) | (0xFFu64 << 16) | (11u64 << 24),
            KERN_KERNEL_STACK_PAGES as u64,
            0,
            u64::from_le_bytes(*b"core.ker"),
            u64::from_le_bytes(*b"nel\0\0\0\0\0"),
            0,
            ProcessSnapshotEntry::pack_identity_word(1, 0, CanonicalUnitId::CoreKernel, 0),
        ];
        let cap = if ext.is_some() {
            PROC_SNAPSHOT_EXT_ENTRIES
        } else {
            PROC_SNAPSHOT_MAX_ENTRIES
        };
        let odd_seq = dst.begin_publish();
        let mut w = KERNEL_SLOT0;
        w[3] = kernel_ticks;
        dst.write_slot_words(0, &w);
        let (mut count, mut rt, mut fair) = (1usize, 0u8, 0u8);
        // Branchless packed per-state counters: byte k = count of slots with ProcessSnapshotState == k.
        let mut st_packed = 1u64 << ((ProcessSnapshotState::Running as u32) * 8);
        let mut slot_idx = 0usize;
        while slot_idx < SLOTS && count < cap {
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
                let res0 = (hot.slice_ticks.min(255) as u16) | (u16::from(hot.quantum_ticks) << 8);
                let parent_pid = if slot_idx == SLOT_SYSD {
                    0
                } else {
                    self.hot[usize::from(cold.parent_slot) & (SLOTS - 1)].pid
                };
                let inst_gen = self.exit_latch.generations[slot_idx];
                let id_w7 = u64::from(inst_gen)
                    | (u64::from(parent_pid) << 32)
                    | (u64::from(cold.unit_id) << 48)
                    | (u64::from(cold.health_flags) << 56);
                let mut name24 = [0u8; 24];
                name24[..22].copy_from_slice(&cold.name);
                let (chunks, _) = name24.as_chunks::<8>();
                w = [
                    u64::from(hot.pid)
                        | (u64::from(hot.asid) << 16)
                        | (u64::from(hot.domain_id as u16) << 32)
                        | (u64::from(realm_to_ring(hot.realm)) << 48)
                        | (u64::from(hot.realm) << 56),
                    u64::from(st_u8)
                        | (u64::from(hot.sched_class) << 8)
                        | ((slot_idx as u64) << 16)
                        | (u64::from(cold.name_len) << 24)
                        | (u64::from(cold.fault_count) << 32)
                        | (u64::from(res0) << 48),
                    u64::from(cold.committed_pages) | (u64::from(cold.quota_pages) << 32),
                    hot.vtime_ticks,
                    u64::from_le_bytes(chunks[0]),
                    u64::from_le_bytes(chunks[1]),
                    u64::from_le_bytes(chunks[2]),
                    id_w7,
                ];
                write_slot_words_16(dst, ext, count, &w);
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
        let counts = u64::from(count as u8)
            | (u64::from(rt) << 8)
            | (u64::from(fair) << 16)
            | u64::from((st_packed as u32) & 0xFF00_0000)
            | (u64::from((st_packed >> 40) as u8) << 32);
        let slot_meta = u32::from(self.active_slot as u8)
            | (u32::from(self.focused_user_slot as u8) << 8)
            | (((st_packed as u32) << 8) & 0xFFFF_0000);
        (counts, slot_meta)
    }
}

// ── Consolidated Submodule: `smp_steal` ─────────────────────────────────────
/// 3-tier topology-aware multi-donor work-stealing (same-LLC -> same-NUMA -> cross-NUMA /
/// Big-Core Rescue) for both Band-0 RT (`PerCpuRunQueue`) and Band-1 EEVDF (`EevdfRunQueue`)
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod smp_steal {
    use core::sync::atomic::Ordering;

    use os_abi::thread_abi::TaskPlacementClass;
    use os_abi::topology::{CpuCoreClass, FULL_CORE_CAPACITY_1024};

    use super::super::eevdf::EevdfRunQueue;
    use super::super::hybrid_smp::TopologySmpScheduler;
    use super::super::runqueue::PerCpuRunQueue;

    impl<const CPUS: usize> TopologySmpScheduler<CPUS> {
        #[inline]
        fn cpu_numa_node(&self, cpu_id: u16) -> u8 {
            self.topology.core(cpu_id).map_or(0, |c| c.numa_node_id)
        }

        #[inline]
        fn donor_in_tier(&self, donor_cpu: u16, thief_llc: u8, thief_numa: u8, tier: u8) -> bool {
            let d_llc = self.topology.llc_cluster_of(donor_cpu);
            let d_numa = self.cpu_numa_node(donor_cpu);
            match tier {
                0 => d_llc == thief_llc,
                1 => d_llc != thief_llc && d_numa == thief_numa,
                _ => d_numa != thief_numa,
            }
        }

        #[inline]
        fn donor_score(&self, donor_cpu: u16, load: usize, thief_is_eff: bool) -> u32 {
            let donor_cap = u32::from(self.topology.core_capacity_1024(donor_cpu)).max(1);
            let bonus = if !thief_is_eff && donor_cap < u32::from(FULL_CORE_CAPACITY_1024) {
                2
            } else {
                1
            };
            (load as u32).saturating_mul(bonus)
        }

        /// 3-tier multi-donor Band-0 RT heterogeneous work-stealing:
        /// 1. Same LLC -> Same NUMA -> Cross-NUMA / Big-Core Rescue.
        /// 2. Falls back to next-busiest donor in each tier if the top donor's tail fails affinity/class.
        /// 3. Forbids E/LP-E cores from stealing `TaskPlacementClass::RtLatencyPinned` work.
        #[cold]
        pub fn try_steal_work_hybrid<const MAX_TCBS: usize>(
            &self,
            thief_cpu: u16,
            queues: &mut [PerCpuRunQueue<MAX_TCBS>],
            affinity_masks: &[u64],
            placement_classes: &[TaskPlacementClass],
        ) -> Option<(u16, u8, u64, u16)> {
            let thief_idx = usize::from(thief_cpu);
            if thief_idx >= queues.len() || thief_cpu >= 64 {
                return None;
            }
            let thief_class = self
                .topology
                .core(thief_cpu)
                .map_or(CpuCoreClass::Performance, |c| c.class());
            let thief_is_eff = matches!(
                thief_class,
                CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency
            );
            let thief_llc = self.topology.llc_cluster_of(thief_cpu);
            let thief_numa = self.cpu_numa_node(thief_cpu);
            let allow = |tcb_idx: usize| -> bool {
                let cls = placement_classes
                    .get(tcb_idx)
                    .copied()
                    .unwrap_or(TaskPlacementClass::ThroughputCompute);
                !(thief_is_eff && cls == TaskPlacementClass::RtLatencyPinned)
            };

            let max_q = queues.len().min(64);
            for tier in 0..3u8 {
                let mut tried_mask = 0u64;
                loop {
                    let mut best_donor: Option<usize> = None;
                    let mut best_score = 0u32;
                    let mut i = 0usize;
                    while i < max_q {
                        if i != thief_idx
                            && (tried_mask & (1u64 << i)) == 0
                            && self.donor_in_tier(i as u16, thief_llc, thief_numa, tier)
                        {
                            let load = queues[i].runnable_count();
                            if load >= 2 {
                                let score = self.donor_score(i as u16, load, thief_is_eff);
                                if score > best_score {
                                    best_score = score;
                                    best_donor = Some(i);
                                }
                            }
                        }
                        i += 1;
                    }
                    let Some(donor) = best_donor else {
                        break;
                    };
                    tried_mask |= 1u64 << donor;
                    if let Some(stolen) =
                        queues[donor].steal_tail_filtered(thief_cpu, affinity_masks, allow)
                    {
                        if thief_idx < CPUS {
                            self.per_cpu[thief_idx]
                                .steal_epoch
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Some(stolen);
                    }
                }
            }
            None
        }

        /// 3-tier multi-donor Band-1 EEVDF work-stealing with `vlag`-conserving cross-CPU rebase.
        ///
        /// Returns `(donor_cpu, stolen_tcb_idx)` on success; donor must have `runnable_count() >= 2`.
        pub fn try_steal_fair_hybrid<const MAX_TCBS: usize>(
            &self,
            thief_cpu: u16,
            fair_queues: &mut [EevdfRunQueue<MAX_TCBS>],
            affinity_masks: &[u64],
            placement_classes: &[TaskPlacementClass],
        ) -> Option<(u16, u16)> {
            let thief_idx = usize::from(thief_cpu);
            if thief_idx >= fair_queues.len() || thief_cpu >= 64 {
                return None;
            }
            let thief_class = self
                .topology
                .core(thief_cpu)
                .map_or(CpuCoreClass::Performance, |c| c.class());
            let thief_is_eff = matches!(
                thief_class,
                CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency
            );
            let thief_llc = self.topology.llc_cluster_of(thief_cpu);
            let thief_numa = self.cpu_numa_node(thief_cpu);
            let allow = |tcb_idx: usize| -> bool {
                let cls = placement_classes
                    .get(tcb_idx)
                    .copied()
                    .unwrap_or(TaskPlacementClass::ThroughputCompute);
                !(thief_is_eff && cls == TaskPlacementClass::RtLatencyPinned)
            };

            let max_q = fair_queues.len().min(64);
            for tier in 0..3u8 {
                let mut tried_mask = 0u64;
                loop {
                    let mut best_donor: Option<usize> = None;
                    let mut best_score = 0u32;
                    let mut i = 0usize;
                    while i < max_q {
                        if i != thief_idx
                            && (tried_mask & (1u64 << i)) == 0
                            && self.donor_in_tier(i as u16, thief_llc, thief_numa, tier)
                        {
                            let load = fair_queues[i].runnable_count();
                            if load >= 2 {
                                let score = self.donor_score(i as u16, load, thief_is_eff);
                                if score > best_score {
                                    best_score = score;
                                    best_donor = Some(i);
                                }
                            }
                        }
                        i += 1;
                    }
                    let Some(donor) = best_donor else {
                        break;
                    };
                    tried_mask |= 1u64 << donor;
                    let stolen = if donor < thief_idx {
                        let (left, right) = fair_queues.split_at_mut(thief_idx);
                        left[donor].try_steal_eligible_to(
                            &mut right[0],
                            thief_cpu,
                            affinity_masks,
                            allow,
                        )
                    } else {
                        let (left, right) = fair_queues.split_at_mut(donor);
                        right[0].try_steal_eligible_to(
                            &mut left[thief_idx],
                            thief_cpu,
                            affinity_masks,
                            allow,
                        )
                    };
                    if let Some(tcb_idx) = stolen {
                        if thief_idx < CPUS {
                            self.per_cpu[thief_idx]
                                .steal_epoch
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Some((donor as u16, tcb_idx));
                    }
                }
            }
            None
        }
    }
}
