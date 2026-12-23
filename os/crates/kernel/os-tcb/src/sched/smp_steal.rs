//! 3-tier topology-aware multi-donor work-stealing (same-LLC -> same-NUMA -> cross-NUMA /
//! Big-Core Rescue) for both Band-0 RT (`PerCpuRunQueue`) and Band-1 EEVDF (`EevdfRunQueue`)
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use core::sync::atomic::Ordering;

use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::{CpuCoreClass, FULL_CORE_CAPACITY_1024};

use super::eevdf::EevdfRunQueue;
use super::hybrid_smp::TopologySmpScheduler;
use super::runqueue::PerCpuRunQueue;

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
                    if i != thief_idx && (tried_mask & (1u64 << i)) == 0 {
                        let load = queues[i].runnable_count();
                        if load >= 2 {
                            let (d_llc, d_numa, d_cap) = self
                                .topology
                                .core(i as u16)
                                .map_or((0, 0, FULL_CORE_CAPACITY_1024), |c| {
                                    (c.llc_cluster_id, c.numa_node_id, c.capacity_1024)
                                });
                            let in_tier = match tier {
                                0 => d_llc == thief_llc,
                                1 => d_llc != thief_llc && d_numa == thief_numa,
                                _ => d_numa != thief_numa,
                            };
                            if in_tier {
                                let bonus = if !thief_is_eff && d_cap < FULL_CORE_CAPACITY_1024 {
                                    2u32
                                } else {
                                    1u32
                                };
                                let score = (load as u32).saturating_mul(bonus);
                                if score > best_score {
                                    best_score = score;
                                    best_donor = Some(i);
                                }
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
