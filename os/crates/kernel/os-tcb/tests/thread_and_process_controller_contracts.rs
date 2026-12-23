//! Wave P2 contract tests: unified `ThreadController` (big.LITTLE/HFI/waitset) and
//! `ProcessSlotController` (EEVDF multi-Ring-2 slot picking, focus cycling, snapshot projection).

use os_abi::async_abi::WaitInterestMask;
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::thread_abi::{SchedBand, TaskPlacementClass, ThreadSpawnDesc};
use os_abi::topology::{
    CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc,
    FULL_CORE_CAPACITY_1024,
};
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_CONSOLE, SLOT_EXPLORER, SLOT_SYSD,
    ThreadController,
};

fn build_4core_hybrid_topology() -> CoreTopologyTable<4> {
    let mut topo: CoreTopologyTable<4> = CoreTopologyTable::new();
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
            hw_cpu_id: 2,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 0,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: FULL_CORE_CAPACITY_1024,
            efficiency_1024: 700,
        },
        CpuCoreDesc {
            logical_id: 2,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 4,
            core_class: CpuCoreClass::Efficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 1,
            numa_node_id: 0,
            capacity_1024: 576,
            efficiency_1024: 920,
        },
        CpuCoreDesc {
            logical_id: 3,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 6,
            core_class: CpuCoreClass::LowPowerEfficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 2,
            numa_node_id: 0,
            capacity_1024: 384,
            efficiency_1024: 1024,
        },
    ];
    for desc in descs {
        assert!(topo.register_core(desc).is_ok());
    }
    topo
}

#[test]
fn thread_controller_places_blocks_wakes_and_handles_hfi_shift() {
    let mut ctrl: ThreadController<4, 16, 16> =
        ThreadController::new(build_4core_hybrid_topology());

    let fg_desc = ThreadSpawnDesc {
        owner_pid: 2,
        owner_gen: 1,
        entry_rip: 0x0000_0080_0040_0000,
        stack_top: 0x0000_0080_0060_0000,
        tls_fs_base: 0,
        ipc_buffer_vaddr: 0,
        affinity_mask: 0xF,
        home_sc_idx: 0,
        home_cpu: 0,
        prio: 24,
        nice_idx: 20,
        placement_class: TaskPlacementClass::InteractiveForeground as u8,
        sched_band: SchedBand::FairEevdf as u8,
        flags: 0,
        slice_ticks: 4,
        ..ThreadSpawnDesc::default()
    };
    let fg_res = ctrl.spawn_and_enqueue(&fg_desc);
    assert!(fg_res.is_ok());
    if let Ok(fg) = fg_res {
        assert!(fg.target_cpu <= 1); // lands on P-core
        let pick = ctrl.schedule_next_on_cpu(fg.target_cpu);
        assert!(pick.is_some());

        // Block on INPUT waitset and wake via broadcast
        let blk = ctrl.block_on_waitset(fg.handle, WaitInterestMask::INPUT, 0);
        assert_eq!(blk, Ok(None));
        let woken = ctrl.wake_by_event(WaitInterestMask::INPUT, 10);
        assert_eq!(woken, 1);
        assert_eq!(ctrl.wakeups_total(), 1);

        // HFI thermal shift updates epoch cleanly
        assert_eq!(ctrl.on_hfi_capacity_shift(0, 350, 500), 2);
        assert!(ctrl.cancel_and_drain(fg.handle, 5, 0).is_ok());
    }
}

#[test]
fn process_slot_controller_schedules_eevdf_cycles_focus_and_publishes_snapshot() {
    let mut procs: ProcessSlotController<8> = ProcessSlotController::new_zero();
    let mk_desc = |pid: u8, root: u64, realm: ProcessRealm| InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0000_0080_0040_0000,
        stack_top_vaddr: 0x0000_0080_0060_0000,
        stack_guard_vaddr: 0x0000_0080_005E_0000,
        shm_portal_vaddr: 0x0000_0080_0020_0000,
        shm_portal_phys: 0x0020_0000,
        shm_total_bytes: 0x1_0000,
        image_bytes: 4096,
        domain_id: u32::from(pid),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: root,
        asid: u16::from(pid),
        realm: realm as u8,
        pid,
        reserved1: [0; 4],
        crc32c: 0,
    };
    assert!(procs.install_slot(
        SLOT_SYSD,
        &mk_desc(1, 0x10_0000, ProcessRealm::GovernanceControl),
        1,
        ProcessRealm::GovernanceControl,
        ProcessSlotState::Runnable,
    ));
    assert!(procs.install_slot(
        SLOT_CONSOLE,
        &mk_desc(2, 0x20_0000, ProcessRealm::UserSession),
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    ));
    assert!(procs.install_slot(
        SLOT_EXPLORER,
        &mk_desc(4, 0x40_0000, ProcessRealm::UserSession),
        4,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    ));

    assert!(procs.set_focused_user_slot(SLOT_CONSOLE));
    assert_eq!(procs.cycle_focused_user_slot(), Some(SLOT_EXPLORER));
    assert_eq!(procs.resolve_resume_user_slot(0), Some(SLOT_EXPLORER));

    // Advance CONSOLE vtime so EEVDF strictly prefers lower-vtime EXPLORER
    procs.hot[SLOT_CONSOLE].vtime_ticks = 10;
    procs.hot[SLOT_EXPLORER].vtime_ticks = 2;
    assert_eq!(
        procs.pick_next_eevdf_user_slot(SLOT_SYSD),
        Some(SLOT_EXPLORER)
    );

    // Snapshot publishes kernel + 3 CPL3 slots (total 4)
    let snap = KernelProcessTableSnapshot::new();
    procs.publish_process_snapshot(99, &snap);
    assert_eq!(procs.live_process_count(), 4);
    let view = snap.read_consistent();
    assert!(view.is_some());
    if let Some(v) = view {
        assert_eq!(v.entry_count, 4);
    }
}
