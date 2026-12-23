//! Dynamic HFI (Hardware Feedback Interface) & SMT-sibling-aware heterogeneous thread placement
//! optimizer (`ThreadPlacementOptimizer`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Extends `TopologySmpScheduler` with:
//! 1. Lock-free runtime HFI `(perf_cap_1024, eff_cap_1024)` scaling + monotonic `topo_epoch`;
//! 2. True physical-core SMT sibling-idle preference (`both SMT siblings idle`);
//! 3. Cache-warmth migration hysteresis preventing cross-LLC/NUMA ping-pong on marginal load deltas.

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use os_abi::error::KernelErrorCode;
use os_abi::lockfree::CachePadded;
use os_abi::ports::SchedulerPolicyPort;
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::{CoreTopologyTable, FULL_CORE_CAPACITY_1024};

use super::hybrid_smp::TopologySmpScheduler;

/// Minimum residency ticks on `last_cpu` before allowing cross-LLC migration on marginal imbalance.
pub const MIN_CACHE_HOT_TICKS: u64 = 4;
/// Minimum load-margin advantage (scaled by capacity) required to override warm-LLC placement.
pub const MIGRATION_HYSTERESIS_LOAD: u32 = 2;

/// Per-CPU dynamic HFI capacity slot (isolated on its own 64 B cache line).
#[derive(Debug)]
struct PerCpuHfiSlot {
    perf_cap_1024: AtomicU16,
    eff_cap_1024: AtomicU16,
}

impl PerCpuHfiSlot {
    const fn new(perf: u16, eff: u16) -> Self {
        Self {
            perf_cap_1024: AtomicU16::new(perf),
            eff_cap_1024: AtomicU16::new(eff),
        }
    }
}

/// Heterogeneous thread optimizer combining `TopologySmpScheduler`, live HFI capacity feedback,
/// physical-core SMT sibling avoidance, and warm-cache migration hysteresis (`0` unsafe, `0` heap).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct ThreadPlacementOptimizer<const CPUS: usize = 64> {
    smp: TopologySmpScheduler<CPUS>,
    topo_epoch: AtomicU32,
    smt_partner_mask: [u64; CPUS],
    hfi_caps: [CachePadded<PerCpuHfiSlot>; CPUS],
}

impl<const CPUS: usize> ThreadPlacementOptimizer<CPUS> {
    /// Build an optimizer from a validated `CoreTopologyTable<CPUS>` and precompute SMT partner masks.
    #[must_use]
    pub const fn new(topology: CoreTopologyTable<CPUS>) -> Self {
        let mut partners = [0u64; CPUS];
        let online = topology.online_mask();
        let mut i = 0usize;
        while i < CPUS && i < 64 {
            if ((online >> i) & 1) != 0 {
                let mut mask = 1u64 << i;
                if let Some(ci) = topology.core(i as u16) {
                    let mut j = 0usize;
                    while j < CPUS && j < 64 {
                        if j != i
                            && ((online >> j) & 1) != 0
                            && let Some(cj) = topology.core(j as u16)
                            && cj.llc_cluster_id == ci.llc_cluster_id
                            && cj.numa_node_id == ci.numa_node_id
                            && cj.core_class == ci.core_class
                            && (cj.hw_cpu_id >> 1) == (ci.hw_cpu_id >> 1)
                            && cj.smt_rank != ci.smt_rank
                        {
                            mask |= 1u64 << j;
                        }
                        j += 1;
                    }
                }
                partners[i] = mask;
            }
            i += 1;
        }
        let mut hfi = [const {
            CachePadded::new(PerCpuHfiSlot::new(
                FULL_CORE_CAPACITY_1024,
                FULL_CORE_CAPACITY_1024,
            ))
        }; CPUS];
        let mut k = 0usize;
        while k < CPUS && k < 64 {
            if let Some(c) = topology.core(k as u16) {
                hfi[k] = CachePadded::new(PerCpuHfiSlot::new(c.capacity_1024, c.efficiency_1024));
            }
            k += 1;
        }
        Self {
            smp: TopologySmpScheduler::new(topology),
            topo_epoch: AtomicU32::new(1),
            smt_partner_mask: partners,
            hfi_caps: hfi,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn smp(&self) -> &TopologySmpScheduler<CPUS> {
        &self.smp
    }

    #[inline(always)]
    #[must_use]
    pub fn topo_epoch(&self) -> u32 {
        self.topo_epoch.load(Ordering::Acquire)
    }

    /// Return the bitmask of logical CPUs whose ENTIRE physical core (self + all SMT siblings) is idle.
    #[inline]
    #[must_use]
    pub fn fully_idle_physical_core_mask(&self) -> u64 {
        let idle = self.smp.idle_cpu_mask();
        let mut m = idle;
        let mut out = 0u64;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let pair = self.smt_partner_mask[idx];
            if pair != 0 && (idle & pair) == pair {
                out |= 1u64 << idx;
            }
        }
        out
    }

    /// Read live HFI-adjusted performance capacity (`1..=1024`) for `cpu_id`.
    #[inline(always)]
    #[must_use]
    pub fn effective_perf_cap(&self, cpu_id: u16) -> u16 {
        let idx = usize::from(cpu_id);
        if idx < CPUS {
            self.hfi_caps[idx]
                .perf_cap_1024
                .load(Ordering::Relaxed)
                .max(1)
        } else {
            FULL_CORE_CAPACITY_1024
        }
    }

    /// Read live HFI-adjusted efficiency score (`1..=1024`) for `cpu_id`.
    #[inline(always)]
    #[must_use]
    pub fn effective_eff_cap(&self, cpu_id: u16) -> u16 {
        let idx = usize::from(cpu_id);
        if idx < CPUS {
            self.hfi_caps[idx]
                .eff_cap_1024
                .load(Ordering::Relaxed)
                .max(1)
        } else {
            FULL_CORE_CAPACITY_1024
        }
    }

    /// Apply a live HFI thermal/power feedback update for `cpu_id` and bump `topo_epoch`.
    pub fn apply_hfi_update(
        &self,
        cpu_id: u16,
        perf_cap_1024: u16,
        eff_cap_1024: u16,
    ) -> Result<u32, KernelErrorCode> {
        let idx = usize::from(cpu_id);
        if idx >= CPUS || idx >= 64 || ((self.smp.online_cpu_mask() >> idx) & 1) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let clamped_perf = perf_cap_1024.clamp(64, FULL_CORE_CAPACITY_1024);
        let clamped_eff = eff_cap_1024.clamp(64, FULL_CORE_CAPACITY_1024);
        self.hfi_caps[idx]
            .perf_cap_1024
            .store(clamped_perf, Ordering::Relaxed);
        self.hfi_caps[idx]
            .eff_cap_1024
            .store(clamped_eff, Ordering::Relaxed);
        Ok(self
            .topo_epoch
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1))
    }

    /// Select candidate in `mask` maximizing HFI-adjusted score `(perf_cap / (load + 1))`
    /// via zero-division cross-multiplication (`cap_a * (load_b + 1) > cap_b * (load_a + 1)`).
    #[inline]
    fn pick_best_hfi(&self, mut mask: u64, prefer_efficiency: bool, pref_bit: u64) -> Option<u16> {
        if mask == 0 {
            return None;
        }
        let mut best_cpu = mask.trailing_zeros() as usize;
        let mut best_load =
            u32::from(self.smp.per_cpu[best_cpu].run_load.load(Ordering::Relaxed)) + 1;
        let mut best_cap = u32::from(if prefer_efficiency {
            self.effective_eff_cap(best_cpu as u16)
        } else {
            self.effective_perf_cap(best_cpu as u16)
        });
        mask &= mask - 1;
        while mask != 0 {
            let c = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let load = u32::from(self.smp.per_cpu[c].run_load.load(Ordering::Relaxed)) + 1;
            let cap = u32::from(if prefer_efficiency {
                self.effective_eff_cap(c as u16)
            } else {
                self.effective_perf_cap(c as u16)
            });
            let lhs = cap * best_load;
            let rhs = best_cap * load;
            if lhs > rhs || (lhs == rhs && ((1u64 << c) & pref_bit) != 0) {
                best_cpu = c;
                best_load = load;
                best_cap = cap;
            }
        }
        Some(best_cpu as u16)
    }

    /// HFI + SMT-pair-idle + cache-warmth hysteresis thread placement.
    #[inline]
    #[must_use]
    pub fn select_cpu_optimized(
        &self,
        class: TaskPlacementClass,
        affinity_mask: u64,
        last_cpu: u16,
        residency_ticks: u64,
    ) -> Option<u16> {
        let allowed = affinity_mask & self.smp.online_cpu_mask();
        if allowed == 0 {
            return None;
        }
        let topo = self.smp.topology();
        let pref_bit = if last_cpu < 64 { 1u64 << last_cpu } else { 0 };
        let phys_idle = self.fully_idle_physical_core_mask() & allowed;
        let p_mask = topo.p_core_mask() & allowed;
        let eff_mask = (topo.e_core_mask() | topo.lpe_core_mask()) & allowed;

        match class {
            TaskPlacementClass::RtLatencyPinned | TaskPlacementClass::InteractiveForeground => {
                // Step 1: Prefer fully-idle physical P-core (both SMT siblings idle) with highest HFI perf.
                let p_phys_idle = phys_idle & p_mask;
                if p_phys_idle != 0 {
                    let llc = topo.llc_cluster_mask(topo.llc_cluster_of(last_cpu));
                    if (p_phys_idle & llc) != 0 {
                        return self.pick_best_hfi(p_phys_idle & llc, false, pref_bit);
                    }
                    return self.pick_best_hfi(p_phys_idle, false, pref_bit);
                }
                // Step 2: Cache-warmth hysteresis when `last_cpu` is an allowed P-core and lightly loaded.
                if residency_ticks >= MIN_CACHE_HOT_TICKS && (p_mask & pref_bit) != 0 {
                    let cur_load = u32::from(
                        self.smp.per_cpu[usize::from(last_cpu)]
                            .run_load
                            .load(Ordering::Relaxed),
                    );
                    if cur_load <= MIGRATION_HYSTERESIS_LOAD {
                        return Some(last_cpu);
                    }
                }
                // Step 3: HFI-weighted best P-core (or any allowed core on homogeneous/restricted masks).
                if p_mask != 0 {
                    return self.pick_best_hfi(p_mask, false, pref_bit);
                }
                self.pick_best_hfi(allowed, false, pref_bit)
            }
            TaskPlacementClass::BackgroundMaintenance => {
                // Isolate background work to LP-E / E cores scored by live HFI efficiency.
                let eff_phys_idle = phys_idle & eff_mask;
                if eff_phys_idle != 0 {
                    return self.pick_best_hfi(eff_phys_idle, true, pref_bit);
                }
                if eff_mask != 0 {
                    return self.pick_best_hfi(eff_mask, true, pref_bit);
                }
                self.pick_best_hfi(allowed, true, pref_bit)
            }
            TaskPlacementClass::ThroughputCompute => {
                if phys_idle != 0 {
                    return self.pick_best_hfi(phys_idle, false, pref_bit);
                }
                self.pick_best_hfi(allowed, false, pref_bit)
            }
        }
    }
}

impl<const CPUS: usize> SchedulerPolicyPort for ThreadPlacementOptimizer<CPUS> {
    fn select_target_cpu(
        &self,
        class: TaskPlacementClass,
        affinity_mask: u64,
        last_cpu: u16,
    ) -> Result<u16, KernelErrorCode> {
        self.select_cpu_optimized(class, affinity_mask, last_cpu, MIN_CACHE_HOT_TICKS)
            .ok_or(KernelErrorCode::InvalidField)
    }

    fn on_capacity_shift(&mut self, cpu_id: u16, perf_cap_1024: u16, eff_cap_1024: u16) -> u32 {
        self.apply_hfi_update(cpu_id, perf_cap_1024, eff_cap_1024)
            .unwrap_or_else(|_| self.topo_epoch())
    }
}
