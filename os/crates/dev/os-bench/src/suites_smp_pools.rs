//! Hybrid P/E-core topology, QSBR ThreadArena, TieredSlabPool, ConstFsm, active-poll MPSC,
//! ServiceSupervisor, and zero-clone SHA-NI AuditBatchSealer zero-alloc benchmarks (metrics 33..=40).

use core::hint::black_box;

use os_abi::arch_port::ArchStub;
use os_abi::audit::MacAuditEntry;
use os_abi::batch_ipc::BatchSqeV2;
use os_abi::constants::SVC_UNIT_KIND_SERVICE;
use os_abi::mpsc_ring::MpscBatchRingV2;
use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequestV2};
use os_abi::service_channel::ServiceStateV2;
use os_abi::state_machine::THREAD_FSM;
use os_abi::thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2, ThreadStateV2};
use os_abi::topology::{
    CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDescV2, FULL_CORE_CAPACITY_1024,
};
use os_arch_x86_64::HwSha256Accel;
use os_svc_governance::audit_seal::AuditBatchSealer;
use os_svc_procmgr::{CircuitBreakerPolicy, ManagedUnitSpec, SystemProcManager};
use os_tcb::governance::SeqMacAuditRing;
use os_tcb::sched::{
    NICE_ZERO_IDX, SharedEpochTracker, ThreadArena, TopologySmpScheduler, scale_vruntime_delta_cap,
};
use os_tcb::slab::TieredSlabPool;

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

pub fn append_hybrid_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 33. TopologySmpScheduler<8>::select_target_cpu_hybrid across P/E/LP-E classes
    let mut topo: CoreTopologyTable<8> = CoreTopologyTable::new();
    let specs = [
        (0u16, CpuCoreClass::Performance, 0u8, 0u8, 1024u16),
        (1, CpuCoreClass::Performance, 1, 0, 1024),
        (2, CpuCoreClass::Performance, 0, 0, 1024),
        (3, CpuCoreClass::Performance, 0, 1, 1024),
        (4, CpuCoreClass::Efficiency, 0, 0, 576),
        (5, CpuCoreClass::Efficiency, 0, 1, 576),
        (6, CpuCoreClass::LowPowerEfficiency, 0, 1, 384),
        (7, CpuCoreClass::LowPowerEfficiency, 0, 1, 384),
    ];
    for (id, cls, smt, llc, cap) in specs {
        topo.register_core(CpuCoreDescV2 {
            logical_id: id,
            flags: CPU_CORE_FLAG_ONLINE,
            hw_cpu_id: u32::from(id),
            core_class: cls as u8,
            smt_rank: smt,
            llc_cluster_id: llc,
            numa_node_id: 0,
            capacity_1024: cap,
            efficiency_1024: FULL_CORE_CAPACITY_1024,
        })
        .map_err(|e| format!("topo reg: {e:?}"))?;
    }
    let coord = TopologySmpScheduler::new(topo);
    let _ = coord.set_cpu_idle(0, false);
    let classes = [
        TaskPlacementClass::RtLatencyPinned,
        TaskPlacementClass::InteractiveForeground,
        TaskPlacementClass::ThroughputCompute,
        TaskPlacementClass::BackgroundMaintenance,
    ];
    out.push(measure_7_rounds(
        "ring0_hybrid_smp_select_target_cpu",
        500_000,
        20.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let cls = classes[(i & 3) as usize];
                if let Some(cpu) = coord.select_target_cpu_hybrid(0, black_box(0xFF), cls) {
                    black_box(cpu);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 34. Capacity-invariant EEVDF virtual-time scaling (0 division)
    let caps = [1024u16, 768, 576, 384];
    out.push(measure_7_rounds(
        "ring0_sched_eevdf_capacity_scale",
        1_000_000,
        12.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let dv = scale_vruntime_delta_cap(
                    black_box(100 + (i & 31)),
                    NICE_ZERO_IDX,
                    caps[(i & 3) as usize],
                );
                if dv > 0 {
                    black_box(dv);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 35. ThreadArena<64> + SharedEpochTracker QSBR spawn -> transition -> drain -> reap
    let mut threads: ThreadArena<64> = ThreadArena::new();
    let qsbr = SharedEpochTracker::<64>::new();
    let tdesc = ThreadSpawnDescV2 {
        entry_rip: 0x40_1000,
        stack_top: 0x7FFF_0000,
        tls_fs_base: 0,
        affinity_mask: 0xFF,
        ipc_buffer_vaddr: 0x1000_0000,
        owner_gen: 1,
        slice_ticks: 4,
        owner_pid: 1,
        home_sc_idx: 0,
        prio: 20,
        nice_idx: NICE_ZERO_IDX,
        placement_class: TaskPlacementClass::InteractiveForeground as u8,
        sched_band: SchedBandV2::FairEevdf as u8,
        home_cpu: 0,
        flags: 0,
        reserved0: 0,
        reserved1: 0,
    };
    out.push(measure_7_rounds(
        "ring0_thread_arena_spawn_drain_reap",
        100_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let ep = qsbr.current_epoch();
                if let Ok(h) = threads.spawn(&tdesc)
                    && threads.transition(h, ThreadStateV2::Running).is_ok()
                    && threads.begin_drain(h, ep, 0).is_ok()
                    && threads.reap_ready(ep) == 1
                {
                    black_box(h.generation);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 36. TieredSlabPool<u64, 256> 2-level BitSet4096 O(1) alloc -> get -> free
    let mut tslab: TieredSlabPool<u64, 256> = TieredSlabPool::new(0);
    out.push(measure_7_rounds(
        "ring0_tiered_slab_pool_256_alloc_free",
        300_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if let Ok(h) = tslab.alloc(i)
                    && let Some(&v) = tslab.get(h)
                    && tslab.free(h, 0).is_ok()
                {
                    black_box(v);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 37. ConstFsm O(1) branch-free transition check (THREAD_FSM)
    out.push(measure_7_rounds(
        "ring0_const_fsm_thread_transition",
        1_000_000,
        10.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let (f, t) = if (i & 1) == 0 { (1u8, 2u8) } else { (2u8, 1u8) };
                if let Ok(ns) = THREAD_FSM.transition(black_box(f), black_box(t)) {
                    black_box(ns);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 38. MpscBatchRingV2<64> active-poll enqueue + drain (0 SeqCst fence fastpath)
    let mpsc: MpscBatchRingV2<64> = MpscBatchRingV2::new();
    mpsc.enter_active_poll();
    let sqe = BatchSqeV2 {
        lane_handle: 1,
        lane_gen: 1,
        buf_slot: 0,
        op_flags: 0,
        operation_id: 1,
        buf_offset: 0,
        buf_len: 0,
        request_id: 7,
        words: [1, 2, 3],
        reserved: 0,
    };
    let mut drain_one = [BatchSqeV2::default(); 1];
    out.push(measure_7_rounds(
        "ring0_mpsc_active_poll_enqueue_drain",
        300_000,
        45.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if mpsc.try_enqueue(black_box(&sqe)) == Ok(false)
                    && mpsc.drain_batch(&mut drain_one) == 1
                {
                    black_box(drain_one[0].request_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 39. Ring 1 SystemProcManager<16> SERVICE_FSM transition round-trip
    let mut pm: SystemProcManager<16> = SystemProcManager::new();
    let spawn_req = ProcSpawnRequestV2 {
        unit_kind: SVC_UNIT_KIND_SERVICE,
        unit_id: 10,
        domain_id: 100,
        service_id: 10,
        cspace_root_cap: 1,
        vspace_id: 1,
        page_table_root_phys: 0x2000_0000,
        affinity_mask: 1,
        asid: 1,
        home_cpu: 0,
        prio: 4,
        placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
        policy_epoch: 1,
        ..ProcSpawnRequestV2::empty()
    }
    .seal();
    let slot = pm
        .register_unit(&ManagedUnitSpec {
            unit_id: 10,
            unit_kind: ManagedUnitKind::SERVICE,
            domain_id: 100,
            service_id: 10,
            dep_mask: 0,
            heartbeat_timeout_ticks: 64,
            spec_fingerprint: 1,
            spawn_req,
            circuit_policy: CircuitBreakerPolicy::default(),
            default_channel: None,
        })
        .map_err(|e| format!("pm reg: {e:?}"))?;
    let _ = pm.transition_state(slot, ServiceStateV2::Starting);
    let _ = pm.transition_state(slot, ServiceStateV2::Running);
    out.push(measure_7_rounds(
        "ring1_service_supervisor_fsm_transition",
        300_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let s = black_box(slot);
                if let Ok(r1) = pm.transition_state(s, black_box(ServiceStateV2::Degraded))
                    && let Ok(r2) = pm.transition_state(s, black_box(ServiceStateV2::Running))
                {
                    black_box((r1 as u8) ^ (r2 as u8));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 40. Ring 1 Zero-Clone AuditBatchSealer::seal_batch_with_accel (8 entries, SHA-NI accel)
    let mut ring: SeqMacAuditRing<16> = SeqMacAuditRing::new([0x5A; 32]);
    let mut batch8 = [MacAuditEntry::default(); 8];
    for i in 0..8u32 {
        let _ = ring.append(1, i + 1, 1, 0, 1, [i as u8; 16], [0xAA; 16]);
    }
    let _ = ring.borrow_batch(&mut batch8);
    let accel = HwSha256Accel;
    out.push(measure_7_rounds(
        "ring1_audit_sealer_shani_batch8",
        20_000,
        4_500.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let mut sealer = AuditBatchSealer::new();
                if let Ok(sum) =
                    sealer.seal_batch_with_accel::<ArchStub, _>(black_box(&batch8), None, &accel)
                {
                    black_box(sum.merkle_root[0]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
