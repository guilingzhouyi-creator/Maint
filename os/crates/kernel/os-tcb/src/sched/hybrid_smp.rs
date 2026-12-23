//! Heterogeneous P-core / E-core / LP-E / SMT / LLC SMP scheduler coordinator
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, strictly arch-neutral).
//!
//! Uses precomputed `CoreTopologyTable` bitmasks and atomic `idle_cpu_mask` / `run_loads`
//! to place tasks in `O(1)` without locking remote runqueues, avoiding SMT sibling contention,
//! isolating `BackgroundMaintenance` onto LP-E / E-cores, and supporting Big-Core Rescue stealing.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;
use os_abi::lockfree::CachePadded;
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::CoreTopologyTable;

use super::runqueue::PerCpuRunQueue;
use super::wakeup_inbox::PerCpuWakeupInbox;

/// Cache-line-isolated per-CPU scheduler telemetry slot (eliminates 64-core false sharing).
#[derive(Debug)]
pub(super) struct PerCpuSchedSlot {
    pub(super) run_load: AtomicU8,
    pub(super) steal_epoch: AtomicU32,
}

impl PerCpuSchedSlot {
    const fn new() -> Self {
        Self {
            run_load: AtomicU8::new(0),
            steal_epoch: AtomicU32::new(0),
        }
    }
}

/// Unified cache-line-aligned symmetric & heterogeneous multi-core placement and work-stealing
/// scheduler coordinator (`CPUS <= 64`, `0` unsafe, `0` heap).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct TopologySmpScheduler<const CPUS: usize = 64> {
    pub(super) topology: CoreTopologyTable<CPUS>,
    idle_cpu_mask: CachePadded<AtomicU64>,
    pub(super) per_cpu: [CachePadded<PerCpuSchedSlot>; CPUS],
    inboxes: [PerCpuWakeupInbox; CPUS],
}

impl<const CPUS: usize> TopologySmpScheduler<CPUS> {
    /// Construct a topology-aware SMP scheduler from a validated `CoreTopologyTable<CPUS>`.
    #[must_use]
    pub const fn new(topology: CoreTopologyTable<CPUS>) -> Self {
        let online = topology.online_mask();
        Self {
            topology,
            idle_cpu_mask: CachePadded::new(AtomicU64::new(online)),
            per_cpu: [const { CachePadded::new(PerCpuSchedSlot::new()) }; CPUS],
            inboxes: [const { PerCpuWakeupInbox::new() }; CPUS],
        }
    }

    /// All-zero `.bss` constructor (`0 B` `.data`); call [`Self::init_symmetric_in_place`] before use.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            topology: CoreTopologyTable::new_zeroed(),
            idle_cpu_mask: CachePadded::new(AtomicU64::new(0)),
            per_cpu: [const { CachePadded::new(PerCpuSchedSlot::new()) }; CPUS],
            inboxes: [const { PerCpuWakeupInbox::new() }; CPUS],
        }
    }

    /// Initialize an existing zeroed scheduler in place for `online_cpus` symmetric P-cores.
    #[cold]
    pub fn init_symmetric_in_place(&mut self, online_cpus: usize) {
        self.topology.init_symmetric(online_cpus);
        self.idle_cpu_mask
            .store(self.topology.online_mask(), Ordering::Relaxed);
    }

    /// Construct a symmetric SMP scheduler with `online_cpus` homogeneous performance cores.
    #[must_use]
    pub fn new_symmetric(online_cpus: usize) -> Self {
        Self::new(CoreTopologyTable::new_symmetric(online_cpus))
    }

    #[inline(always)]
    #[must_use]
    pub const fn online_cpu_mask(&self) -> u64 {
        self.topology.online_mask()
    }

    #[inline(always)]
    #[must_use]
    pub const fn topology(&self) -> &CoreTopologyTable<CPUS> {
        &self.topology
    }

    #[inline(always)]
    #[must_use]
    pub fn idle_cpu_mask(&self) -> u64 {
        self.idle_cpu_mask.load(Ordering::Acquire)
    }

    #[inline(always)]
    #[must_use]
    pub const fn core_capacity_1024(&self, cpu_id: u16) -> u16 {
        self.topology.core_capacity_1024(cpu_id)
    }

    /// Atomically mark `cpu_id` idle (`true`) or busy (`false`) with read-before-RMW guard
    /// to avoid redundant SMP cache-line invalidation on unchanged states.
    #[inline(always)]
    pub fn set_cpu_idle(&self, cpu_id: u16, idle: bool) -> Result<(), KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 || (self.topology.online_mask() & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        let cur = self.idle_cpu_mask.load(Ordering::Relaxed);
        if idle {
            if (cur & bit) == 0 {
                self.idle_cpu_mask.fetch_or(bit, Ordering::Release);
            }
        } else if (cur & bit) != 0 {
            self.idle_cpu_mask.fetch_and(!bit, Ordering::Release);
        }
        Ok(())
    }

    /// Update observed runnable load (`0..=255`) for `cpu_id` on its isolated cache line.
    #[inline(always)]
    pub fn update_run_load(&self, cpu_id: u16, load: u8) -> Result<(), KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 || (self.topology.online_mask() & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.per_cpu[idx].run_load.store(load, Ordering::Relaxed);
        Ok(())
    }

    /// Monotonic work-stealing counter observed for `cpu_id`.
    #[inline(always)]
    #[must_use]
    pub fn steal_epoch(&self, cpu_id: u16) -> u32 {
        let idx = usize::from(cpu_id);
        if idx < CPUS {
            self.per_cpu[idx].steal_epoch.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    #[inline]
    pub fn wake_remote(&self, target_cpu: u16, tcb_idx: u16) -> Result<bool, KernelErrorCode> {
        let idx = usize::from(target_cpu);
        if idx >= CPUS || idx >= 64 || (self.topology.online_mask() & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.inboxes[idx].send_wakeup(tcb_idx)
    }

    #[inline]
    pub fn drain_inbox(&self, cpu_id: u16) -> Result<u64, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(self.inboxes[idx].drain_mask())
    }

    /// Pick the candidate CPU inside `mask` with minimum capacity-normalized load (`load / cap`),
    /// computed via exact zero-division cross-multiplication (`load_a * cap_b < load_b * cap_a`).
    #[inline]
    fn pick_least_loaded(&self, mut mask: u64, pref_bit: u64) -> Option<u16> {
        if mask == 0 {
            return None;
        }
        let mut best_cpu = mask.trailing_zeros() as usize;
        let mut best_load = u32::from(self.per_cpu[best_cpu].run_load.load(Ordering::Relaxed));
        let mut best_cap = u32::from(self.topology.core_capacity_1024(best_cpu as u16)).max(1);
        mask &= mask - 1;
        while mask != 0 {
            let c = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let load = u32::from(self.per_cpu[c].run_load.load(Ordering::Relaxed));
            let cap = u32::from(self.topology.core_capacity_1024(c as u16)).max(1);
            let lhs = load * best_cap;
            let rhs = best_load * cap;
            if lhs < rhs || (lhs == rhs && ((1u64 << c) & pref_bit) != 0) {
                best_cpu = c;
                best_load = load;
                best_cap = cap;
            }
        }
        Some(best_cpu as u16)
    }

    /// O(1) symmetric cache-affinity target CPU selection (preferred idle -> any idle -> preferred -> any).
    #[inline]
    #[must_use]
    pub fn select_target_cpu(&self, preferred_cpu: u16, affinity_mask: u64) -> Option<u16> {
        let allowed = affinity_mask & self.topology.online_mask();
        if allowed == 0 {
            return None;
        }
        let idle = self.idle_cpu_mask.load(Ordering::Acquire);
        let pref_bit = if preferred_cpu < 64 {
            1u64 << preferred_cpu
        } else {
            0
        };
        if (allowed & idle & pref_bit) != 0 {
            return Some(preferred_cpu);
        }
        let idle_allowed = allowed & idle;
        if idle_allowed != 0 {
            return Some(idle_allowed.trailing_zeros() as u16);
        }
        if (allowed & pref_bit) != 0 {
            return Some(preferred_cpu);
        }
        Some(allowed.trailing_zeros() as u16)
    }

    /// Symmetric affinity-checked work-stealing from the busiest donor with `runnable_count >= 2`.
    pub fn try_steal_work<const MAX_TCBS: usize>(
        thief_cpu: u16,
        queues: &mut [PerCpuRunQueue<MAX_TCBS>],
        affinity_masks: &[u64],
    ) -> Option<(u16, u8, u64, u16)> {
        let thief_idx = usize::from(thief_cpu);
        if thief_idx >= queues.len() || thief_cpu >= 64 {
            return None;
        }
        let mut best_donor: Option<usize> = None;
        let mut best_load = 1usize;
        let mut i = 0usize;
        while i < queues.len() {
            if i != thief_idx {
                let load = queues[i].runnable_count();
                if load > best_load {
                    best_load = load;
                    best_donor = Some(i);
                }
            }
            i += 1;
        }
        let donor = best_donor?;
        queues[donor].steal_tail(thief_cpu, affinity_masks)
    }

    /// O(1) heterogeneous topology-aware target CPU placement:
    /// - `RtLatencyPinned`: idle primary P-core (same LLC -> any) -> idle P-core -> least-loaded P-core.
    /// - `InteractiveForeground`: idle P-core (preferred -> same-LLC primary -> any primary -> SMT) -> E-core.
    /// - `ThroughputCompute`: idle preferred -> same-LLC primary -> idle P -> idle E -> idle LP-E -> least capacity-normalized load.
    /// - `BackgroundMaintenance`: idle LP-E -> idle E-core -> least-loaded E/LP-E (NEVER disturbs P-cores while E/LP-E are permitted).
    #[inline]
    #[must_use]
    pub fn select_target_cpu_hybrid(
        &self,
        preferred_cpu: u16,
        affinity_mask: u64,
        class: TaskPlacementClass,
    ) -> Option<u16> {
        let allowed = affinity_mask & self.topology.online_mask();
        if allowed == 0 {
            return None;
        }
        let idle = self.idle_cpu_mask.load(Ordering::Acquire);
        let p_mask = self.topology.p_core_mask();
        let e_mask = self.topology.e_core_mask();
        let lpe_mask = self.topology.lpe_core_mask();
        let eff_mask = e_mask | lpe_mask;
        let prim_mask = self.topology.primary_smt_mask();
        let pref_bit = if preferred_cpu < 64 {
            1u64 << preferred_cpu
        } else {
            0
        };
        // Hot-wakeup O(1) short-circuit: when preferred CPU is already idle and matches class,
        // skip LLC/NUMA table lookups and eager 8-way candidate mask construction.
        let pref_idle = (allowed & idle & pref_bit) != 0;
        if pref_idle {
            let fast_hit = match class {
                TaskPlacementClass::RtLatencyPinned => (p_mask & prim_mask & pref_bit) != 0,
                TaskPlacementClass::InteractiveForeground => (p_mask & pref_bit) != 0,
                TaskPlacementClass::ThroughputCompute => true,
                TaskPlacementClass::BackgroundMaintenance => (eff_mask & pref_bit) != 0,
            };
            if fast_hit {
                return Some(preferred_cpu);
            }
        }
        let pref_llc = self
            .topology
            .llc_cluster_mask(self.topology.llc_cluster_of(preferred_cpu));
        let pref_numa = self.topology.numa_node_mask(
            self.topology
                .core(preferred_cpu)
                .map_or(0, |c| c.numa_node_id),
        );

        match class {
            TaskPlacementClass::RtLatencyPinned => {
                let p_allowed = allowed & p_mask;
                for cand in [
                    p_allowed & idle & prim_mask & pref_bit,
                    p_allowed & idle & prim_mask & pref_llc,
                    p_allowed & idle & prim_mask & pref_numa,
                    p_allowed & idle & prim_mask,
                    p_allowed & idle & pref_numa,
                    p_allowed & idle,
                ] {
                    if cand != 0 {
                        return Some(cand.trailing_zeros() as u16);
                    }
                }
                if p_allowed != 0 {
                    return self.pick_least_loaded(p_allowed, pref_bit);
                }
                let idle_any = allowed & idle;
                if idle_any != 0 {
                    return Some(idle_any.trailing_zeros() as u16);
                }
                self.pick_least_loaded(allowed, pref_bit)
            }
            TaskPlacementClass::InteractiveForeground => {
                let p_allowed = allowed & p_mask;
                for cand in [
                    p_allowed & idle & pref_bit,
                    p_allowed & idle & prim_mask & pref_llc,
                    p_allowed & idle & prim_mask & pref_numa,
                    p_allowed & idle & prim_mask,
                    p_allowed & idle,
                    allowed & idle & e_mask & pref_numa,
                    allowed & idle & e_mask,
                    allowed & idle & lpe_mask,
                ] {
                    if cand != 0 {
                        return Some(cand.trailing_zeros() as u16);
                    }
                }
                if p_allowed != 0 {
                    return self.pick_least_loaded(p_allowed, pref_bit);
                }
                self.pick_least_loaded(allowed, pref_bit)
            }
            TaskPlacementClass::ThroughputCompute => {
                for cand in [
                    allowed & idle & pref_bit,
                    allowed & idle & pref_llc & prim_mask,
                    allowed & idle & pref_numa & p_mask & prim_mask,
                    allowed & idle & p_mask & prim_mask,
                    allowed & idle & pref_numa & p_mask,
                    allowed & idle & p_mask,
                    allowed & idle & pref_numa & e_mask,
                    allowed & idle & e_mask,
                    allowed & idle & lpe_mask,
                ] {
                    if cand != 0 {
                        return Some(cand.trailing_zeros() as u16);
                    }
                }
                self.pick_least_loaded(allowed, pref_bit)
            }
            TaskPlacementClass::BackgroundMaintenance => {
                let eff_allowed = allowed & eff_mask;
                for cand in [
                    eff_allowed & idle & pref_bit,
                    allowed & idle & lpe_mask & pref_numa,
                    allowed & idle & lpe_mask,
                    allowed & idle & e_mask & pref_numa,
                    allowed & idle & e_mask,
                ] {
                    if cand != 0 {
                        return Some(cand.trailing_zeros() as u16);
                    }
                }
                if eff_allowed != 0 {
                    return self.pick_least_loaded(eff_allowed, pref_bit);
                }
                // Homogeneous CPU fallback (no E/LP-E cores allowed).
                let idle_any = allowed & idle;
                if idle_any != 0 {
                    return Some(idle_any.trailing_zeros() as u16);
                }
                self.pick_least_loaded(allowed, pref_bit)
            }
        }
    }
}
