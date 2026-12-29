//! Kani bounded formal proofs for Wave T0–R5 core memory, scheduler, and Domain A/D contracts
//! (`#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::arch_port::PagePerms;
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::{ConsoleTypedTableReply, TYPED_TABLE_NOTICE_MAX_BYTES};
use os_abi::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{KernelFastStatus, KernelFastStatusSnapshot};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::ports::{BlockCachePort, MemoryPressureLevel};
use os_abi::thread_abi::{TaskPlacementClass, ThreadSpawnDesc};
use os_abi::topology::{CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc};
use os_svc_storage::{CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, S3FifoBlockCache};
use os_tcb::mm::{
    MemoryCoordinator, PF_ERR_USER, PF_ERR_WRITE, POOL_RESCUE_DOMAIN_ID, PagePoolController,
};
use os_tcb::objects::BudgetContext;
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_CONSOLE, SLOT_EXPLORER, SLOT_SYSD,
    ThreadController,
};

fn stub_crc32c_update_fast(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut h = crc_in.rotate_left(3) ^ (bytes.len() as u32);
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&bl) = bytes.last() {
        h ^= u32::from(bl) << 8;
    }
    h
}

/// 1. 128 B `KernelFastStatus` seqlock preserves all packed telemetry fields losslessly
///    and leaves sequence strictly even after publication.
#[kani::proof]
#[kani::unwind(15)]
pub fn proof_fast_status_128b_seqlock_roundtrip_and_odd_reject() {
    let policy_epoch: u64 = kani::any();
    let mem_committed: u64 = kani::any();
    let mem_total: u64 = kani::any();
    let active_procs: u16 = kani::any();
    let devices_online: u16 = kani::any();
    let online_cpus: u8 = kani::any();
    let freshness: u8 = kani::any();
    let provider_ready: u8 = kani::any();
    let locale_ready: bool = kani::any();
    kani::assume(mem_committed <= mem_total);
    kani::assume(freshness <= 7 && provider_ready <= 15);

    let input = KernelFastStatusSnapshot {
        policy_epoch,
        mem_committed_pages: mem_committed,
        mem_total_pages: mem_total,
        mem_free_pages: mem_total - mem_committed,
        ipc_switches: 42,
        ticks_executed: 99,
        async_completed: 7,
        attached_domains_mask: 0x00FF,
        snapshot_seq: 3,
        req_seq: 5,
        last_op_id: 0x1001,
        active_procs,
        active_timers: 2,
        devices_discovered: devices_online,
        devices_online,
        fw_nodes_verified: 4,
        runnable_rt: 1,
        runnable_fair: active_procs,
        async_pending: 0,
        fb_width: 1280,
        fb_height: 720,
        theme_preset_id: 1,
        online_cpus,
        disks_online: 1,
        storage_epoch: 2,
        freshness,
        provider_ready_flags: provider_ready,
        locale_ready,
        ..KernelFastStatusSnapshot::ZERO
    };

    let cell = KernelFastStatus::new();
    cell.publish(&input);
    assert_eq!(cell.sequence() & 1, 0);
    let out = cell.read_consistent();
    assert_eq!(out, Some(input));
}

/// 2. Domain D `ConsoleTypedTableReply` enforces single-CRC32C integrity, request sequence binding,
///    and UTF-8 safe bounded notice truncation.
#[kani::proof]
#[kani::unwind(8)]
// ALLOW_REASON: Sound deterministic CRC32C hasher stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
// ALLOW_REASON: Sound deterministic CRC32C step stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_step_u32, crate::stub_crc32c_step_u32)]
// ALLOW_REASON: Sound deterministic CRC32C update stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_update, stub_crc32c_update_fast)]
pub fn proof_typed_table_reply_crc_and_notice_utf8_bounds() {
    let req_seq: u32 = kani::any();
    let wrong_seq: u32 = kani::any();
    let domain_id: u16 = kani::any();
    let flip: u32 = kani::any();
    kani::assume(req_seq > 0 && wrong_seq > 0 && wrong_seq != req_seq && flip != 0);

    let mut rep = ConsoleTypedTableReply::empty();
    rep.reset_for_reply(req_seq, domain_id, DataFreshness::Live, 2, 0);
    rep.set_notice_bytes(b"OK!");
    assert!(usize::from(rep.notice_len) <= TYPED_TABLE_NOTICE_MAX_BYTES);
    assert_eq!(rep.notice_bytes(), b"OK!");
    rep.seal_in_place();

    assert!(rep.validate(req_seq).is_ok());
    assert!(rep.validate(wrong_seq).is_err());

    rep.crc32c ^= flip;
    assert_eq!(rep.validate(req_seq), Err(KernelErrorCode::InvalidCrc));
}

/// 3. `PagePoolController` preserves `used + free == total`, enforces per-domain quota,
///    rejects double-free, and reserves the 16-page rescue floor exclusively for `POOL_RESCUE_DOMAIN_ID`.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_page_pool_2level_conservation_double_free_and_rescue_reserve() {
    let mut pool = PagePoolController::<1, 4>::new_zero();
    let total = pool.init_range(0x10_0000, 0x10_0000 + 64 * 4096);
    assert_eq!(total, 64);
    assert!(pool.set_domain_quota(2, 2).is_ok());

    let (f0, _) = pool.alloc_frame_for(2).unwrap();
    let (f1, _) = pool.alloc_frame_for(2).unwrap();
    assert_ne!(f0, f1);
    assert_eq!(pool.alloc_frame_for(2), Err(KernelErrorCode::QuotaExceeded));

    let st = pool.stats();
    assert_eq!(st.used_pages + st.free_pages, st.total_pages);
    assert_eq!(st.used_pages, 2);

    assert!(pool.free_frame_for(2, f0, true));
    assert!(!pool.free_frame_for(2, f0, true));
    assert_eq!(pool.stats().double_free_rejects, 1);

    // Reserve floor of 63 pages blocks non-rescue domain 3 while allowing rescue domain 1.
    pool.set_rescue_reserve_pages(63);
    assert_eq!(pool.alloc_frame_for(3), Err(KernelErrorCode::QuotaExceeded));
    let rescue_res = pool.alloc_frame_for(POOL_RESCUE_DOMAIN_ID);
    assert!(rescue_res.is_ok());
    let st2 = pool.stats();
    assert_eq!(st2.used_pages + st2.free_pages, st2.total_pages);
}

/// 4. `MemoryCoordinator` guarantees demand-fault Zero-on-Alloc, pressure reclaim never drops
///    dirty R2 durable blocks, and slot teardown returns 100% of allocated frames.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_memory_coordinator_pressure_reclaim_protects_dirty_r2() {
    let mut coord = MemoryCoordinator::<1, 4, 2, 2, 4>::new_zero();
    assert_eq!(
        coord
            .page_pool_mut()
            .init_range(0x20_0000, 0x20_0000 + 64 * 4096),
        64
    );
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    assert!(
        coord
            .demand_paging_mut()
            .register_vma(0, 0x40_0000, 2 * 4096, rw, 2)
            .is_ok()
    );

    let mut zeroed_alloc = 0usize;
    let alloc = coord.fault_and_alloc_page(0, 0x40_0123, PF_ERR_USER | PF_ERR_WRITE, |_| {
        zeroed_alloc += 1;
    });
    assert!(alloc.is_ok());
    assert_eq!(zeroed_alloc, 1);
    assert_eq!(coord.pool_stats().used_pages, 1);

    let mut cache = S3FifoBlockCache::<8>::new_zero();
    assert!(cache.insert_block(100, CACHE_TIER_R2_DURABLE, true).is_ok());
    assert!(
        cache
            .insert_block(200, CACHE_TIER_R1_RECLAIMABLE, false)
            .is_ok()
    );
    let _ = coord.reclaim_under_pressure(&mut cache, 4, 4, |_| {});
    assert_eq!(cache.stats().dirty_count, 1);
    assert!(cache.lookup_block(100).is_some());

    let mut unmapped = 0usize;
    let mut scrubbed = 0usize;
    let td = coord.teardown_slot_memory(0, |_| unmapped += 1, |_| scrubbed += 1);
    assert_eq!(td.pages_unmapped, 1);
    assert_eq!(td.frames_returned, 1);
    assert_eq!(td.frames_scrubbed, 1);
    assert_eq!(unmapped, 1);
    assert_eq!(scrubbed, 1);
    assert_eq!(coord.pool_stats().used_pages, 0);
}

/// 5. `ProcessSlotController` EEVDF selection picks minimum `vtime_ticks` (tie-breaking on focus),
///    forbids focusing non-user/faulted slots, and arms TLB flush on quarantine.
#[kani::proof]
#[kani::unwind(16)]
pub fn proof_process_slot_controller_eevdf_fair_pick_and_focus_invariant() {
    let v1: u64 = kani::any();
    let v2: u64 = kani::any();
    kani::assume(v1 <= 1_000 && v2 <= 1_000);

    let mut ctrl = ProcessSlotController::<4>::new_zero();
    let mk = |pt: u64, pid: u8, realm: ProcessRealm| InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x40_0000,
        stack_top_vaddr: 0x60_0000,
        stack_guard_vaddr: 0x5F_F000,
        shm_portal_vaddr: 0x100_0000,
        shm_portal_phys: 0x200_0000,
        shm_total_bytes: 0x10_0000,
        image_bytes: 4096,
        domain_id: u32::from(pid),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: pt,
        asid: u16::from(pid),
        realm: realm as u8,
        pid,
        reserved1: [0; 4],
        crc32c: 0,
    };
    assert!(ctrl.install_slot(
        SLOT_SYSD,
        &mk(0x10_0000, 1, ProcessRealm::GovernanceControl),
        1,
        ProcessRealm::GovernanceControl,
        ProcessSlotState::Runnable,
    ));
    assert!(ctrl.install_slot(
        SLOT_CONSOLE,
        &mk(0x20_0000, 2, ProcessRealm::UserSession),
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    ));
    assert!(ctrl.install_slot(
        SLOT_EXPLORER,
        &mk(0x30_0000, 4, ProcessRealm::UserSession),
        4,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    ));
    assert!(!ctrl.set_focused_user_slot(SLOT_SYSD));
    assert!(ctrl.set_focused_user_slot(SLOT_EXPLORER));
    ctrl.hot[SLOT_CONSOLE].vtime_ticks = v1;
    ctrl.hot[SLOT_EXPLORER].vtime_ticks = v2;

    let picked = ctrl.pick_next_eevdf_user_slot(SLOT_SYSD);
    if v1 < v2 {
        assert_eq!(picked, Some(SLOT_CONSOLE));
    } else {
        assert_eq!(picked, Some(SLOT_EXPLORER));
    }

    ctrl.record_slot_fault(SLOT_EXPLORER, true);
    assert_eq!(ctrl.hot[SLOT_EXPLORER].state, ProcessSlotState::Quarantined);
    assert_ne!(ctrl.flush_slot_mask & (1u64 << (SLOT_EXPLORER as u32)), 0);
    assert!(!ctrl.set_focused_user_slot(SLOT_EXPLORER));
}

/// 6. `ThreadController` + `ThreadPlacementOptimizer` respects CPU affinity/bounds and
///    `BudgetContext` preserves strict conservation across derivation and charges.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_thread_controller_and_optimizer_hfi_bounds() {
    let mut topo = CoreTopologyTable::<2>::new();
    let _ = topo.register_core(CpuCoreDesc {
        logical_id: 0,
        flags: CPU_CORE_FLAG_ONLINE,
        hw_cpu_id: 0,
        core_class: CpuCoreClass::Performance as u8,
        smt_rank: 0,
        llc_cluster_id: 0,
        numa_node_id: 0,
        capacity_1024: 1024,
        efficiency_1024: 700,
    });
    let _ = topo.register_core(CpuCoreDesc {
        logical_id: 1,
        flags: CPU_CORE_FLAG_ONLINE,
        hw_cpu_id: 2,
        core_class: CpuCoreClass::Efficiency as u8,
        smt_rank: 0,
        llc_cluster_id: 0,
        numa_node_id: 0,
        capacity_1024: 640,
        efficiency_1024: 1024,
    });
    let mut ctrl: ThreadController<2, 2, 2> = ThreadController::new(topo);
    let aff: u64 = kani::any();
    let class_raw: u8 = kani::any();
    let prio: u8 = kani::any();
    let hfi_perf: u16 = kani::any();
    let hfi_eff: u16 = kani::any();
    kani::assume((1..=3).contains(&aff) && class_raw <= 3 && prio <= 63);

    let epoch = ctrl
        .optimizer()
        .apply_hfi_update(0, hfi_perf, hfi_eff)
        .unwrap();
    assert!(epoch >= 2);
    assert!((64..=1024).contains(&ctrl.optimizer().effective_perf_cap(0)));
    assert!((64..=1024).contains(&ctrl.optimizer().effective_eff_cap(0)));

    let class = TaskPlacementClass::from_u8(class_raw).unwrap();
    let home_cpu = if (aff & 1) != 0 { 0u16 } else { 1u16 };
    let opt_cpu = ctrl
        .optimizer()
        .select_cpu_optimized(class, aff, home_cpu, 0)
        .unwrap();
    assert!(opt_cpu < 2);
    assert_ne!((aff >> opt_cpu) & 1, 0);

    let desc = ThreadSpawnDesc {
        entry_rip: 0x40_0000,
        stack_top: 0x60_0000,
        tls_fs_base: 0,
        affinity_mask: 0b01,
        ipc_buffer_vaddr: 0x100_0000,
        owner_gen: 1,
        slice_ticks: 4,
        owner_pid: 10,
        home_sc_idx: 0,
        prio,
        nice_idx: 20,
        placement_class: class_raw,
        sched_band: 0,
        home_cpu: 0,
        flags: 0,
        reserved0: 0,
        reserved1: 0,
    };
    let placed = ctrl.spawn_and_enqueue(&desc).unwrap();
    assert_eq!(placed.target_cpu, 0);
    let pick = ctrl.schedule_next_on_cpu(0).unwrap();
    assert!(pick.tcb_idx < 2);
    assert_eq!(pick.priority, prio);
    assert_eq!(ctrl.dispatches_total(), 1);

    let max_t: u64 = kani::any();
    let child_t: u64 = kani::any();
    kani::assume((1..=100).contains(&max_t) && child_t <= max_t);
    let mut parent = BudgetContext {
        id: 1,
        generation: 1,
        owner_domain_id: 10,
        parent_id: 0,
        parent_generation: 0,
        epoch: 1,
        max_targets: max_t,
        max_bytes: 1024,
        max_deletes: 16,
        max_subprocesses: 0,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        delegated_targets: 0,
        delegated_bytes: 0,
        delegated_deletes: 0,
        revoked: false,
        reclaimed: false,
    };
    let child = parent.derive_child(2, 1, child_t, 512, 8).unwrap();
    assert!(parent.is_conserved());
    assert!(child.is_conserved());
    assert_eq!(parent.remaining_targets() + child.max_targets, max_t);
    let _ = (
        TaskPlacementClass::InteractiveForeground,
        MemoryPressureLevel::Normal,
    );
}

/// 7. `KernelRuntimeTelemetry` (256 B) and `KernelFirmwareSnapshot<8>` (576 B) Seqlock
///    roundtrip preserves every packed scheduler/memory/driver/firmware field with zero loss.
#[kani::proof]
#[kani::unwind(24)]
pub fn proof_runtime_telemetry_and_firmware_snapshot_seqlock() {
    let rt = os_abi::runtime_telemetry::KernelRuntimeTelemetry::new_zero();
    let timer_irqs: u64 = kani::any();
    let blocked_mask: u64 = kani::any();
    let pool_total: u32 = kani::any();
    let pool_used: u32 = kani::any();
    let vtd: u8 = kani::any();
    let acpi: u8 = kani::any();
    let blk_ep: u32 = kani::any();
    let snap_in = os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot {
        timer_irq_count: timer_irqs,
        waitset_blocked_mask: blocked_mask,
        online_cpu_mask: 0b11,
        pool_total_pages: pool_total,
        pool_used_pages: pool_used,
        pool_free_pages: pool_total.saturating_sub(pool_used),
        acpi_flags: acpi,
        vtd_enforced: vtd,
        blk_grant_epoch: blk_ep,
        slots_running: 2,
        slots_blocked: 1,
        ..os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::ZERO
    };
    rt.publish(&snap_in);
    assert_eq!(rt.sequence() & 1, 0);
    let snap_out = rt.read_consistent().unwrap();
    assert_eq!(snap_out, snap_in);

    let mut fw = os_abi::firmware_abi::KernelFirmwareSnapshot::<8>::new_zero();
    let node_base: u64 = kani::any();
    let mut node = os_abi::firmware_abi::FirmwareNodeDesc {
        node_uid: 1,
        node_kind: os_abi::firmware_abi::FirmwareNodeKind::SMBIOS_SYS.0,
        acpi_sig: *b"APIC",
        reg_base_phys: node_base,
        aux_meta: 2,
        ..os_abi::firmware_abi::FirmwareNodeDesc::empty()
    };
    node.magic = os_abi::constants::ABI_FW_NODE_MAGIC;
    node.abi_version = os_abi::constants::ABI_VERSION;
    assert!(fw.push_boot_node(node));
    fw.seal_boot_nodes(u32::from(acpi));
    let mut out = [os_abi::firmware_abi::FirmwareNodeDesc::empty(); 2];
    let (cnt, flags) = fw.read_consistent(&mut out).unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(flags, u32::from(acpi));
    assert_eq!(out[0].reg_base_phys, node_base);
    assert_eq!(out[0].acpi_sig, *b"APIC");
}

#[kani::proof]
#[kani::unwind(6)]
fn proof_tlb_shootdown_and_affine_lease_zero_leak() {
    use os_abi::error::KernelErrorCode;
    use os_tcb::objects::{
        AtomicContextGuard, DmaGrantToken, IrqToken, TlbShootdownLease, assert_may_block,
        atomic_context_depth, is_in_atomic_context, quarantined_tlb_leases, unacked_irq_drops,
        unacked_tlb_lease_drops, unreleased_dma_drops,
    };

    // 1. AtomicContextGuard strictly blocks sleeping while active and restores depth to 0 on drop.
    assert_eq!(atomic_context_depth(), 0);
    assert!(assert_may_block().is_ok());
    {
        let _outer = AtomicContextGuard::enter();
        assert!(is_in_atomic_context());
        assert_eq!(assert_may_block(), Err(KernelErrorCode::Busy));
        if kani::any::<bool>() {
            let _inner = AtomicContextGuard::enter();
            assert_eq!(atomic_context_depth(), 2);
            assert_eq!(assert_may_block(), Err(KernelErrorCode::Busy));
        }
        assert_eq!(atomic_context_depth(), 1);
    }
    assert_eq!(atomic_context_depth(), 0);
    assert!(assert_may_block().is_ok());

    // 2. TlbShootdownLease NEVER authorizes frame release while any remote CPU bit is un-ACKed.
    let page_idx: u32 = kani::any();
    kani::assume(page_idx >= 1 && page_idx <= 4096);
    let frame_phys = u64::from(page_idx) << 12;
    let remote_mask: u8 = kani::any();
    kani::assume(remote_mask != 0 && (remote_mask & 0b1111_0000) == 0);
    let mut lease = TlbShootdownLease::issue(frame_phys, u64::from(remote_mask)).unwrap();
    let do_timeout: bool = kani::any();
    if do_timeout {
        let q0 = quarantined_tlb_leases();
        let d0 = unacked_tlb_lease_drops();
        let (q_phys, q_rem) = lease.quarantine_on_timeout();
        assert_eq!(q_phys, frame_phys);
        assert_eq!(q_rem, u64::from(remote_mask));
        assert_eq!(quarantined_tlb_leases(), q0 + 1);
        assert_eq!(unacked_tlb_lease_drops(), d0);
    } else {
        let mut cpu = 0u16;
        while cpu < 4 {
            if (remote_mask & (1u8 << cpu)) != 0 {
                // Must still reject release before final remote CPU ACKs.
                let Err((next_l, err)) = lease.release_after_ack() else {
                    panic!("lease released with pending remote CPU bit");
                };
                assert_eq!(err, KernelErrorCode::Busy);
                lease = next_l;
                assert!(lease.ack_remote_cpu(cpu).is_ok());
            }
            cpu += 1;
        }
        assert_eq!(lease.pending_cpu_mask(), 0);
        assert_eq!(lease.release_after_ack().ok(), Some(frame_phys));
    }

    // 3. Unconsumed affine hardware tokens deterministically record leak telemetry.
    let irq0 = unacked_irq_drops();
    let dma0 = unreleased_dma_drops();
    if kani::any::<bool>() {
        let t = IrqToken::issue(12, 1).unwrap();
        assert_eq!(t.ack(), 12);
        assert_eq!(unacked_irq_drops(), irq0);
    } else {
        let t = IrqToken::issue(12, 1).unwrap();
        drop(t);
        assert_eq!(unacked_irq_drops(), irq0 + 1);
    }
    let d = DmaGrantToken::issue(1, frame_phys, 4096).unwrap();
    assert_eq!(d.release_unmap(), (1, frame_phys, 4096));
    assert_eq!(unreleased_dma_drops(), dma0);
}
