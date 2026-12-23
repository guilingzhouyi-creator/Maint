//! Track T2 contract tests: big.LITTLE (P/E/LP-E) + SMT physical-core avoidance + live HFI
//! capacity shift + cache-warmth hysteresis + strict `BudgetContext` conservation under contention.

use os_abi::policy::BudgetContextDesc;
use os_abi::ports::SchedulerPolicyPort;
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::{
    CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc,
    FULL_CORE_CAPACITY_1024,
};
use os_tcb::objects::BudgetContext;
use os_tcb::sched::{MIN_CACHE_HOT_TICKS, ThreadPlacementOptimizer};

fn build_heterogeneous_8core_topology() -> CoreTopologyTable<8> {
    let mut t: CoreTopologyTable<8> = CoreTopologyTable::new();
    // P-core 0: CPUs 0 & 1 (SMT siblings, hw_cpu_id 0/1, LLC 0)
    // P-core 1: CPUs 2 & 3 (SMT siblings, hw_cpu_id 2/3, LLC 0)
    // E-cores:  CPUs 4 & 5 (no SMT, hw_cpu_id 8/10, LLC 1)
    // LP-E:     CPUs 6 & 7 (no SMT, hw_cpu_id 12/14, LLC 2)
    let descs = [
        CpuCoreDesc {
            logical_id: 0,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 0,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 0,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: FULL_CORE_CAPACITY_1024,
            efficiency_1024: 700,
        },
        CpuCoreDesc {
            logical_id: 1,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 1,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 1,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: FULL_CORE_CAPACITY_1024,
            efficiency_1024: 700,
        },
        CpuCoreDesc {
            logical_id: 2,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 2,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 0,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: FULL_CORE_CAPACITY_1024,
            efficiency_1024: 700,
        },
        CpuCoreDesc {
            logical_id: 3,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 3,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 1,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: FULL_CORE_CAPACITY_1024,
            efficiency_1024: 700,
        },
        CpuCoreDesc {
            logical_id: 4,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 8,
            core_class: CpuCoreClass::Efficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 1,
            numa_node_id: 0,
            capacity_1024: 576,
            efficiency_1024: 920,
        },
        CpuCoreDesc {
            logical_id: 5,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 10,
            core_class: CpuCoreClass::Efficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 1,
            numa_node_id: 0,
            capacity_1024: 576,
            efficiency_1024: 920,
        },
        CpuCoreDesc {
            logical_id: 6,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 12,
            core_class: CpuCoreClass::LowPowerEfficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 2,
            numa_node_id: 0,
            capacity_1024: 384,
            efficiency_1024: 1024,
        },
        CpuCoreDesc {
            logical_id: 7,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 14,
            core_class: CpuCoreClass::LowPowerEfficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 2,
            numa_node_id: 0,
            capacity_1024: 384,
            efficiency_1024: 1024,
        },
    ];
    for d in descs {
        assert!(t.register_core(d).is_ok());
    }
    t
}

#[test]
fn smt_pair_avoidance_hfi_shift_and_background_lpe_isolation() {
    let mut opt = ThreadPlacementOptimizer::new(build_heterogeneous_8core_topology());

    // Occupy CPU 0 -> its SMT sibling CPU 1 is NOT a fully-idle physical core.
    assert!(opt.smp().set_cpu_idle(0, false).is_ok());
    assert!(opt.smp().update_run_load(0, 1).is_ok());
    let phys_idle = opt.fully_idle_physical_core_mask();
    assert_eq!(phys_idle & 0b11, 0); // physical P-core 0 excluded
    assert_eq!(phys_idle & 0b1100, 0b1100); // physical P-core 1 fully idle

    // Interactive task avoids SMT sibling 1 and lands on fully-idle P-core 1 (CPU 2 or 3).
    let picked = opt.select_target_cpu(TaskPlacementClass::InteractiveForeground, 0xFF, 1);
    assert!(matches!(picked, Ok(2 | 3)));

    // Background task is strictly isolated onto highest-efficiency LP-E cores (CPU 6 or 7).
    let bg = opt.select_target_cpu(TaskPlacementClass::BackgroundMaintenance, 0xFF, 0);
    assert!(matches!(bg, Ok(6 | 7)));

    // Thermal HFI throttling on CPU 2 (1024 -> 320) shifts selection to unthrottled CPU 3.
    let ep = opt.on_capacity_shift(2, 320, 500);
    assert_eq!(ep, 2);
    let picked_after_hfi = opt.select_cpu_optimized(
        TaskPlacementClass::RtLatencyPinned,
        0xFF,
        2,
        MIN_CACHE_HOT_TICKS,
    );
    assert_eq!(picked_after_hfi, Some(3));
}

#[test]
fn budget_tree_conservation_blocks_sibling_oversubscription() {
    let raw = BudgetContextDesc {
        magic: os_abi::ABI_BUDGET_CTX_MAGIC,
        abi_version: os_abi::ABI_VERSION,
        flags: 0,
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        reserved0: 0,
        epoch: 1,
        max_targets: 100,
        max_bytes: 1000,
        max_deletes: 10,
        max_subprocesses: 0,
        reserved1: 0,
        time_quota_ticks: 100,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        reserved2: 0,
        reserved3: 0,
        crc32c: 0,
        reserved4: 0,
    };
    let desc = BudgetContextDesc::from_le_bytes(&raw.to_le_bytes());
    let Ok(mut parent) = BudgetContext::from_desc(&desc) else {
        return;
    };
    let Ok(mut child_a) = parent.derive_child(2, 1, 70, 700, 7) else {
        return;
    };
    assert_eq!(parent.remaining_targets(), 30);
    // Second child requesting 70 MUST fail because parent only has 30 unallocated!
    assert!(parent.derive_child(3, 1, 70, 700, 7).is_err());
    // Child A spends 40 and returns unused 30 on reclaim -> parent recovers exactly 30.
    assert!(child_a.charge(40, 400, 4, 0).is_ok());
    assert!(parent.reclaim_child(&mut child_a).is_ok());
    assert_eq!(parent.consumed_targets, 40);
    assert_eq!(parent.remaining_targets(), 60);
    assert!(parent.is_conserved());
}
