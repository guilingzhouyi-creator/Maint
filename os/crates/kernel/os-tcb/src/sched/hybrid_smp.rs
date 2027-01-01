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

// ── Consolidated Submodule: `job_tree` ─────────────────────────────────────
/// Zircon-inspired hierarchical Ring 0 Job quota & atomic subtree-kill tree
/// (`KernelJobQuotaTree<CAP>`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Guarantees:
/// - Bounded tree depth (`<= KERN_JOB_MAX_DEPTH = 4`).
/// - Child quotas can NEVER exceed parent quotas (anti-escalation) and Ring 2 cannot spawn Ring 1 jobs.
/// - Charging processes/pages validates EVERY ancestor before committing (atomic all-or-nothing).
/// - `kill_job_subtree` marks the entire job subtree dead via iterative bitmap BFS in O(K).
pub mod job_tree {
    use os_abi::error::KernelErrorCode;
    use os_abi::operation_abi::ProcessRealm;

    /// Maximum hierarchical job nesting depth (`0..=4`).
    pub const KERN_JOB_MAX_DEPTH: u8 = 4;

    /// Generation-checked Ring 0 job handle (zero-ABA).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct JobHandle {
        pub slot: u16,
        pub generation: u32,
    }

    /// One node in the fixed-capacity Ring 0 job hierarchy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct JobNode {
        pub active: bool,
        pub killed: bool,
        pub depth: u8,
        pub realm: ProcessRealm,
        pub generation: u32,
        pub parent_slot: u16,
        pub max_procs: u16,
        pub active_procs: u16,
        pub max_pages: u64,
        pub committed_pages: u64,
        pub child_mask: u32,
    }

    impl JobNode {
        const fn empty() -> Self {
            Self {
                active: false,
                killed: false,
                depth: 0,
                realm: ProcessRealm::UserApplication,
                generation: 0,
                parent_slot: u16::MAX,
                max_procs: 0,
                active_procs: 0,
                max_pages: 0,
                committed_pages: 0,
                child_mask: 0,
            }
        }
    }

    /// Deterministic summary emitted when an entire job subtree is terminated.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct JobKillReport {
        pub killed_jobs: u16,
        pub killed_slot_mask: u32,
        pub affected_procs: u16,
        pub affected_pages: u64,
    }

    /// Fixed-capacity (`CAP <= 32`) zero-heap Ring 0 hierarchical Job quota tree.
    #[derive(Debug, Clone)]
    pub struct KernelJobQuotaTree<const CAP: usize = 32> {
        active_mask: u32,
        retired_mask: u32,
        nodes: [JobNode; CAP],
    }

    impl<const CAP: usize> Default for KernelJobQuotaTree<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> KernelJobQuotaTree<CAP> {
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
                retired_mask: 0,
                nodes: [const { JobNode::empty() }; CAP],
            }
        }

        #[must_use]
        pub const fn active_count(&self) -> usize {
            self.active_mask.count_ones() as usize
        }

        fn validate_handle(&self, handle: JobHandle) -> Result<usize, KernelErrorCode> {
            let idx = usize::from(handle.slot);
            if idx >= CAP {
                return Err(KernelErrorCode::SlotNotFound);
            }
            let n = &self.nodes[idx];
            if !n.active || n.generation != handle.generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            Ok(idx)
        }

        #[must_use]
        pub fn inspect(&self, handle: JobHandle) -> Option<JobNode> {
            let idx = self.validate_handle(handle).ok()?;
            Some(self.nodes[idx])
        }

        /// Create a root job (`depth = 0`) with explicit process and physical-page ceilings.
        pub fn create_root_job(
            &mut self,
            realm: ProcessRealm,
            max_procs: u16,
            max_pages: u64,
        ) -> Result<JobHandle, KernelErrorCode> {
            if max_procs == 0 || max_pages == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.alloc_node(u16::MAX, 0, realm, max_procs, max_pages)
        }

        /// Create an attenuated child job under `parent` (`depth <= 4`, child ceilings <= parent).
        pub fn create_child_job(
            &mut self,
            parent: JobHandle,
            realm: ProcessRealm,
            max_procs: u16,
            max_pages: u64,
        ) -> Result<JobHandle, KernelErrorCode> {
            if max_procs == 0 || max_pages == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let p_idx = self.validate_handle(parent)?;
            let p = self.nodes[p_idx];
            if p.killed {
                return Err(KernelErrorCode::CapRetired);
            }
            if p.depth >= KERN_JOB_MAX_DEPTH {
                return Err(KernelErrorCode::Overrun);
            }
            if max_procs > p.max_procs || max_pages > p.max_pages {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            // Anti-escalation: a Ring 2 parent job can NEVER spawn a Ring 0 or Ring 1 child job.
            if p.realm.is_ring2_user() && !realm.is_ring2_user() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let child = self.alloc_node(parent.slot, p.depth + 1, realm, max_procs, max_pages)?;
            self.nodes[p_idx].child_mask |= 1u32 << child.slot;
            Ok(child)
        }

        fn alloc_node(
            &mut self,
            parent_slot: u16,
            depth: u8,
            realm: ProcessRealm,
            max_procs: u16,
            max_pages: u64,
        ) -> Result<JobHandle, KernelErrorCode> {
            let free = (!self.active_mask) & (!self.retired_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = free.trailing_zeros() as usize;
            let next_gen = self.nodes[slot]
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::CapRetired)?;
            self.active_mask |= 1u32 << slot;
            self.nodes[slot] = JobNode {
                active: true,
                killed: false,
                depth,
                realm,
                generation: next_gen,
                parent_slot,
                max_procs,
                active_procs: 0,
                max_pages,
                committed_pages: 0,
                child_mask: 0,
            };
            Ok(JobHandle {
                slot: slot as u16,
                generation: next_gen,
            })
        }

        /// Charge `delta_procs` and `delta_pages` atomically along the entire ancestor chain (`<= 5` hops).
        pub fn charge_resources(
            &mut self,
            handle: JobHandle,
            delta_procs: u16,
            delta_pages: u64,
        ) -> Result<(), KernelErrorCode> {
            let start = self.validate_handle(handle)?;
            // Pass 1: verify every ancestor without mutating.
            let mut cur = start;
            let mut hops = 0u8;
            loop {
                let n = &self.nodes[cur];
                if !n.active || n.killed {
                    return Err(KernelErrorCode::CapRetired);
                }
                let next_p = n
                    .active_procs
                    .checked_add(delta_procs)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                let next_m = n
                    .committed_pages
                    .checked_add(delta_pages)
                    .ok_or(KernelErrorCode::BudgetExhausted)?;
                if next_p > n.max_procs || next_m > n.max_pages {
                    return Err(KernelErrorCode::BudgetExhausted);
                }
                if n.parent_slot == u16::MAX {
                    break;
                }
                cur = usize::from(n.parent_slot);
                hops += 1;
                if cur >= CAP || hops > KERN_JOB_MAX_DEPTH {
                    return Err(KernelErrorCode::InternalCorruption);
                }
            }
            // Pass 2: commit atomically.
            let mut cur = start;
            loop {
                let n = &mut self.nodes[cur];
                n.active_procs += delta_procs;
                n.committed_pages += delta_pages;
                if n.parent_slot == u16::MAX {
                    break;
                }
                cur = usize::from(n.parent_slot);
            }
            Ok(())
        }

        /// Release `delta_procs` and `delta_pages` along the ancestor chain.
        pub fn release_resources(
            &mut self,
            handle: JobHandle,
            delta_procs: u16,
            delta_pages: u64,
        ) -> Result<(), KernelErrorCode> {
            let mut cur = self.validate_handle(handle)?;
            let mut hops = 0u8;
            loop {
                let n = &mut self.nodes[cur];
                n.active_procs = n.active_procs.saturating_sub(delta_procs);
                n.committed_pages = n.committed_pages.saturating_sub(delta_pages);
                if n.parent_slot == u16::MAX {
                    break;
                }
                cur = usize::from(n.parent_slot);
                hops += 1;
                if cur >= CAP || hops > KERN_JOB_MAX_DEPTH {
                    break;
                }
            }
            Ok(())
        }

        /// Atomically mark `handle` and every descendant job killed via iterative bitmap BFS (`0` recursion).
        pub fn kill_job_subtree(
            &mut self,
            handle: JobHandle,
        ) -> Result<JobKillReport, KernelErrorCode> {
            let root = self.validate_handle(handle)?;
            let mut frontier: u32 = 1u32 << root;
            let mut visited: u32 = 0;
            let mut report = JobKillReport::default();

            while frontier != 0 {
                let idx = frontier.trailing_zeros() as usize;
                let bit = 1u32 << idx;
                frontier &= !bit;
                if (visited & bit) != 0 || idx >= CAP {
                    continue;
                }
                visited |= bit;
                let n = &mut self.nodes[idx];
                if !n.active {
                    continue;
                }
                n.killed = true;
                report.killed_jobs = report.killed_jobs.saturating_add(1);
                report.killed_slot_mask |= bit;
                report.affected_procs = report.affected_procs.saturating_add(n.active_procs);
                report.affected_pages = report.affected_pages.saturating_add(n.committed_pages);
                frontier |= n.child_mask & !visited & Self::VALID_MASK;
            }
            Ok(report)
        }

        /// Reclaim a killed, empty job node once all its processes have exited.
        pub fn reap_killed_job(&mut self, handle: JobHandle) -> Result<(), KernelErrorCode> {
            let idx = self.validate_handle(handle)?;
            let n = self.nodes[idx];
            if !n.killed || n.active_procs != 0 || n.child_mask != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if n.parent_slot != u16::MAX && usize::from(n.parent_slot) < CAP {
                self.nodes[usize::from(n.parent_slot)].child_mask &= !(1u32 << idx);
            }
            self.active_mask &= !(1u32 << idx);
            if n.generation == u32::MAX {
                self.retired_mask |= 1u32 << idx;
            }
            self.nodes[idx].active = false;
            self.nodes[idx].killed = false;
            self.nodes[idx].committed_pages = 0;
            Ok(())
        }
    }
}
