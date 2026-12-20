//! Contract tests for Stage W2 (const lifting + Eytzinger), Stage W3 (DOD SoA + LocalSpsc),
//! and Stage W4 (O(1) PerCpuRunQueue, MCS RefillQueue, Direct IPC, Coalesced TLB Shootdown).

use os_abi::arch_port::{
    ArchPort, AsidPoolId, FrameId, IommuDomainId, MonotonicClockKind, PagePerms, VSpaceId,
};
use os_abi::bus_frame::{OperationManifestV2, valid_bus_opcode};
use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::codec::{crc32c_abi, crc32c_const};
use os_abi::constants::{
    BUS_OP_PING, BUS_OP_TOOLS_CALL, DOMAIN_GOV, DOMAIN_NS, DOMAIN_STORAGE, KERN_CAP_FLAG_LIVE,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_ENDPOINT, KERN_OBJ_KIND_MAX,
    SVC_MANIFEST_READ_ONLY, SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::shm_ring::{LocalSpscConsumer, LocalSpscProducer, ShmRingHeaderV2};
use os_tcb::cspace::{CapEntry, CapSpace, HotCapSlot, NO_CAP};
use os_tcb::manifest::ConstManifestIndex;
use os_tcb::objects::SchedulingContext;
use os_tcb::sched::{
    DirectIpcScheduler, DualBandPick, DualBandScheduler, EevdfRunQueue, EevdfTaskSpec,
    EevdfTaskState, IpcTcbMeta, NICE_ZERO_IDX, PerCpuRunQueue, RefillEntry, RefillQueue,
    SwitchDecision, TcbSchedState, TlbShootdownAck, TlbShootdownBatcher, VSpaceActiveMask,
};

const fn build_static_manifest_index() -> Result<ConstManifestIndex<4>, KernelErrorCode> {
    let entries = [
        OperationManifestV2::new_sealed(
            DOMAIN_STORAGE,
            0x0502,
            SVC_TIER_T0_READ_ONLY,
            SVC_MANIFEST_READ_ONLY,
            256,
            2,
            [0x22; 32],
        ),
        OperationManifestV2::new_sealed(
            DOMAIN_GOV,
            0x0301,
            SVC_TIER_T0_READ_ONLY,
            SVC_MANIFEST_READ_ONLY,
            256,
            2,
            [0x11; 32],
        ),
        OperationManifestV2::new_sealed(
            DOMAIN_STORAGE,
            0x0501,
            SVC_TIER_T0_READ_ONLY,
            SVC_MANIFEST_READ_ONLY,
            256,
            2,
            [0x33; 32],
        ),
        OperationManifestV2::new_sealed(
            DOMAIN_NS,
            0x0201,
            SVC_TIER_T0_READ_ONLY,
            SVC_MANIFEST_READ_ONLY,
            256,
            2,
            [0x44; 32],
        ),
    ];
    ConstManifestIndex::from_entries(entries)
}

static STATIC_MANIFESTS: Result<ConstManifestIndex<4>, KernelErrorCode> =
    build_static_manifest_index();

#[test]
fn stage_w2_const_crc_lut_bitmap_and_eytzinger_manifest_index() {
    let sample = b"dual-subject-native-os-const-crc32c-verification-vector-0123456789";
    assert_eq!(crc32c_const(sample), crc32c_abi(sample));
    assert_eq!(crc32c_const(b""), crc32c_abi(b""));
    assert!(valid_bus_opcode(BUS_OP_PING));
    assert!(valid_bus_opcode(BUS_OP_TOOLS_CALL));
    assert!(!valid_bus_opcode(0));
    assert!(!valid_bus_opcode(0x000F));
    assert!(!valid_bus_opcode(0x00FF));

    for kind in 1..=KERN_OBJ_KIND_MAX {
        assert!(rights_mask_allowed_for_kind(kind).is_some());
    }
    assert!(rights_mask_allowed_for_kind(0).is_none());
    assert!(rights_mask_allowed_for_kind(KERN_OBJ_KIND_MAX + 1).is_none());

    // Static .rodata Eytzinger manifest index resolves all entries and rejects missing keys.
    let Ok(idx) = &STATIC_MANIFESTS else {
        std::process::exit(101);
    };
    assert_eq!(idx.len(), 4);
    assert_eq!(
        idx.lookup(DOMAIN_GOV, 0x0301).map(|m| m.schema_sha256[0]),
        Ok(0x11)
    );
    assert_eq!(
        idx.lookup(DOMAIN_STORAGE, 0x0502)
            .map(|m| m.schema_sha256[0]),
        Ok(0x22)
    );
    assert_eq!(
        idx.lookup(DOMAIN_STORAGE, 0x0501)
            .map(|m| m.schema_sha256[0]),
        Ok(0x33)
    );
    assert_eq!(
        idx.lookup(DOMAIN_NS, 0x0201).map(|m| m.schema_sha256[0]),
        Ok(0x44)
    );
    assert_eq!(
        idx.lookup(DOMAIN_NS, 0x9999),
        Err(KernelErrorCode::UnknownOpcode)
    );
}

#[test]
fn stage_w3_local_spsc_and_soa_cnode_bulk_subtree_revoke() {
    assert_eq!(core::mem::size_of::<HotCapSlot>(), 32);
    assert_eq!(core::mem::align_of::<HotCapSlot>(), 32);

    // LocalSpsc batch reserve + commit + wraparound + quarantine fail-closed.
    let ring = ShmRingHeaderV2::new(64, 256, 16384);
    assert!(ring.validate().is_ok());
    let Ok(mut prod) = LocalSpscProducer::<64>::new(&ring) else {
        std::process::exit(101);
    };
    let Ok(mut cons) = LocalSpscConsumer::<64>::new(&ring) else {
        std::process::exit(101);
    };
    for round in 0..4u64 {
        let Some((s0, n)) = prod.try_reserve_batch(64) else {
            std::process::exit(101);
        };
        assert_eq!(s0, round * 64);
        assert_eq!(n, 64);
        assert_eq!(prod.try_reserve(), None);
        prod.commit();
        let Some((c0, cn)) = cons.try_reserve_batch(64) else {
            std::process::exit(101);
        };
        assert_eq!(c0, round * 64);
        assert_eq!(cn, 64);
        assert_eq!(cons.try_reserve(), None);
        cons.commit();
    }
    ring.mark_poisoned(256, 257);
    assert_eq!(cons.try_reserve(), None);

    // 32-descendant subtree bulk revoke via Cdt::detach_collected_subtree & O(1) free_mask reuse.
    let mut cs: CapSpace<64, 64> = CapSpace::new();
    let Ok(root) = cs.install_root(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind: KERN_OBJ_ENDPOINT,
        owner_domain_id: 1,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        flags: KERN_CAP_FLAG_LIVE,
        badge: 100,
        object_ref: 0xDEAD_BEEF,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    let mut children = [CapEntry::zeroed(); 32];
    for i in 0..children.len() {
        let parent = if i == 0 { root } else { children[i / 2] };
        let Ok(c) = cs.mint(
            parent.cap_id,
            parent.generation,
            KERN_CAP_RIGHT_READ,
            i as u64,
        ) else {
            std::process::exit(101);
        };
        children[i] = c;
    }
    assert_eq!(cs.live_count(), 33);
    assert!(cs.lookup_hot(root.cap_id, root.generation).is_some());
    assert_eq!(cs.revoke(root.cap_id, root.generation, 2), Ok(33));
    assert_eq!(cs.live_count(), 0);
    for c in children {
        assert!(cs.lookup_hot(c.cap_id, c.generation).is_none());
    }
}

struct MockSchedArch<'a> {
    active_ticks: u64,
    sleep_ticks: u64,
    tlb_calls: u32,
    ipis: [u16; 16],
    ipi_count: usize,
    ack: Option<&'a TlbShootdownAck>,
    drop_ack_cpu: Option<u16>,
}

impl<'a> MockSchedArch<'a> {
    fn new(active_ticks: u64, sleep_ticks: u64) -> Self {
        Self {
            active_ticks,
            sleep_ticks,
            tlb_calls: 0,
            ipis: [0; 16],
            ipi_count: 0,
            ack: None,
            drop_ack_cpu: None,
        }
    }
}

impl ArchPort for MockSchedArch<'_> {
    type Error = KernelErrorCode;
    fn zero_frame(&mut self, _: FrameId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn map_frame(
        &mut self,
        _: VSpaceId,
        _: u64,
        _: FrameId,
        _: u8,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn unmap_range(&mut self, _: VSpaceId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn tlb_invalidate_range(
        &mut self,
        _: VSpaceId,
        _: u16,
        _: u64,
        _: u64,
    ) -> Result<(), Self::Error> {
        self.tlb_calls += 1;
        Ok(())
    }
    fn asid_assign(&mut self, _: VSpaceId, _: AsidPoolId) -> Result<u16, Self::Error> {
        Ok(1)
    }
    fn iommu_map(
        &mut self,
        _: IommuDomainId,
        _: u64,
        _: FrameId,
        _: u64,
        _: PagePerms,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_unmap(&mut self, _: IommuDomainId, _: u64, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn iommu_invalidate(&mut self, _: IommuDomainId) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_mask(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn irq_ack(&mut self, _: u16) -> Result<(), Self::Error> {
        Ok(())
    }
    fn smp_fence_acquire(&mut self) {}
    fn smp_fence_release(&mut self) {}
    fn ipi_send(&mut self, target_cpu: u16) {
        if self.ipi_count < self.ipis.len() {
            self.ipis[self.ipi_count] = target_cpu;
            self.ipi_count += 1;
        }
        if let Some(ack) = self.ack
            && self.drop_ack_cpu != Some(target_cpu)
        {
            ack.ack_cpu(target_cpu);
        }
    }
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        Ok(())
    }
    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn monotonic_ticks(&mut self) -> u64 {
        self.sleep_ticks
    }
    fn monotonic_ticks_kind(&mut self, kind: MonotonicClockKind) -> u64 {
        match kind {
            MonotonicClockKind::ActiveOnly => self.active_ticks,
            MonotonicClockKind::IncludeSleep => self.sleep_ticks,
        }
    }
    fn audit_root_extend(&mut self, _: &[u8; 32]) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn stage_w4_o1_mcs_runqueue_direct_ipc_and_coalesced_tlb_shootdown() {
    // 1. PerCpuRunQueue O(1) priority order & affinity check.
    assert_eq!(core::mem::align_of::<PerCpuRunQueue<64>>(), 64);
    let mut rq: PerCpuRunQueue<64> = PerCpuRunQueue::new(2);
    assert_eq!(
        rq.enqueue(1, 10, 0b0001, 0),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(rq.enqueue(1, 10, 1 << 2, 0).is_ok());
    assert!(rq.enqueue(2, 60, 1 << 2, 1).is_ok());
    assert!(rq.enqueue(3, 60, 1 << 2, 2).is_ok());
    assert_eq!(rq.highest_ready_priority(), Some(60));
    assert_eq!(rq.pick_next(), Some((2, 60)));
    assert_eq!(rq.pick_next(), Some((3, 60)));
    assert_eq!(rq.pick_next(), Some((1, 10)));
    assert_eq!(rq.pick_next(), None);

    // 2. MCS RefillQueue driven strictly by ActiveOnly clock (sleep time does NOT trigger refill).
    let Ok(mut sc0) = SchedulingContext::new(1, 1, 10, 100, 0, 50) else {
        std::process::exit(101);
    };
    assert_eq!(sc0.charge_ticks(5, 10), Ok(0));
    let mut scs = [sc0];
    let mut refills: RefillQueue<8> = RefillQueue::new();
    assert!(
        refills
            .schedule_refill(RefillEntry {
                tcb_idx: 7,
                prio: 40,
                sc_idx: 0,
                affinity_mask: 1 << 2,
                next_refill_tick: 100,
            })
            .is_ok()
    );
    let mut arch = MockSchedArch::new(50, 5000);
    assert_eq!(refills.tick_active_only(&mut arch, &mut rq, &mut scs), 0);
    assert_eq!(rq.runnable_count(), 0);
    arch.active_ticks = 100;
    assert_eq!(refills.tick_active_only(&mut arch, &mut rq, &mut scs), 1);
    assert_eq!(rq.pick_next(), Some((7, 40)));

    // 3. DirectIpcScheduler donation, priority ceiling inheritance, reply, and server-fault unwind.
    let Ok(sc_caller) = SchedulingContext::new(2, 1, 20, 100, 0, 48) else {
        std::process::exit(101);
    };
    let Ok(sc_srv) = SchedulingContext::new(3, 1, 5, 100, 0, 20) else {
        std::process::exit(101);
    };
    let mut sc_tbl = [sc_caller, sc_srv];
    let Ok(mut caller) = IpcTcbMeta::new(10, 55, 0, TcbSchedState::Running) else {
        std::process::exit(101);
    };
    let Ok(mut server) = IpcTcbMeta::new(20, 15, 1, TcbSchedState::BlockedOnRecv) else {
        std::process::exit(101);
    };
    assert_eq!(
        DirectIpcScheduler::call_and_donate(&mut caller, &mut server, &mut sc_tbl),
        Ok(SwitchDecision::DirectSwitch {
            from_tcb: 10,
            to_tcb: 20,
            donated_sc_idx: 0,
            effective_prio: 48, // clamped to caller SC ceiling 48!
        })
    );
    assert_eq!(sc_tbl[0].donation_depth, 1);
    assert_eq!(
        DirectIpcScheduler::reply_and_return(&mut server, &mut caller, &mut sc_tbl),
        Ok(SwitchDecision::DirectSwitch {
            from_tcb: 20,
            to_tcb: 10,
            donated_sc_idx: 0,
            effective_prio: 55,
        })
    );
    assert_eq!(sc_tbl[0].donation_depth, 0);
    // Fault unwind restores donation_depth == 0 and wakes caller.
    assert!(DirectIpcScheduler::call_and_donate(&mut caller, &mut server, &mut sc_tbl).is_ok());
    assert_eq!(
        DirectIpcScheduler::on_server_fault(&mut server, Some(&mut caller), &mut sc_tbl),
        Ok(1)
    );
    assert_eq!(sc_tbl[0].donation_depth, 0);
    assert_eq!(caller.state, TcbSchedState::Ready);
    assert_eq!(server.state, TcbSchedState::Faulted);

    // 4. Coalesced TLB shootdown: 0 IPIs for local-only, 1 coalesced range, targeted remote IPIs + ACK barrier.
    let ack = TlbShootdownAck::new();
    arch.ack = Some(&ack);
    let mut batcher: TlbShootdownBatcher<8> = TlbShootdownBatcher::new();
    assert!(batcher.queue_range(0x1000, 0x1000).is_ok());
    assert!(batcher.queue_range(0x2000, 0x1000).is_ok());
    assert_eq!(batcher.queued_ranges(), 1); // coalesced into [0x1000..0x3000)!
    let mut vmask = VSpaceActiveMask::new(VSpaceId(1), 7);
    assert!(vmask.mark_cpu_active(0).is_ok());
    let Ok(r_local) = batcher.flush_batch(0, vmask, &mut arch, &ack, 16) else {
        std::process::exit(101);
    };
    assert_eq!(r_local.ranges_flushed, 1);
    assert_eq!(r_local.remote_ipis_sent, 0);
    assert_eq!(ack.epoch(), 0);

    assert!(vmask.mark_cpu_active(3).is_ok());
    assert!(vmask.mark_cpu_active(5).is_ok());
    assert!(batcher.queue_range(0x10_0000, 600 * 4096).is_ok()); // > 512 pages -> full ASID flush
    let Ok(r_remote) = batcher.flush_batch(0, vmask, &mut arch, &ack, 16) else {
        std::process::exit(101);
    };
    assert!(r_remote.full_asid_flush);
    assert_eq!(r_remote.remote_ipis_sent, 2);
    assert_eq!(ack.pending_mask(), 0);
    assert_eq!(ack.epoch(), 1);
    assert_eq!(&arch.ipis[..2], &[3, 5]);

    // Missing remote ACK MUST fail closed with Overrun (never claim safe frame reuse).
    arch.drop_ack_cpu = Some(5);
    assert!(batcher.queue_range(0x4000, 0x1000).is_ok());
    assert_eq!(
        batcher.flush_batch(0, vmask, &mut arch, &ack, 8),
        Err(KernelErrorCode::Overrun)
    );
    assert_eq!(ack.pending_mask(), 1u64 << 5);
    ack.ack_cpu(5);
    assert_eq!(ack.pending_mask(), 0);
    batcher.reset();

    // 5. FlatSlabArena O(1) alloc/free and generation ABA poisoning.
    let mut slab: os_tcb::slab::FlatSlabArena<u64, 8> = os_tcb::slab::FlatSlabArena::new(0);
    let Ok(h1) = slab.alloc(0xAA) else {
        std::process::exit(101);
    };
    let Ok(h2) = slab.alloc(0xBB) else {
        std::process::exit(101);
    };
    assert_eq!(slab.live_count(), 2);
    assert_eq!(slab.get(h1), Some(&0xAA));
    assert_eq!(slab.free(h1, 0), Ok(0xAA));
    assert_eq!(slab.get(h1), None);
    let Ok(h1_reused) = slab.alloc(0xCC) else {
        std::process::exit(101);
    };
    assert_eq!(h1_reused.slot, h1.slot);
    assert_ne!(h1_reused.generation, h1.generation);
    assert_eq!(slab.get(h1), None);
    assert_eq!(slab.get(h1_reused), Some(&0xCC));
    let mut sum = 0u64;
    slab.for_each_live(|_, &v| sum += v);
    assert_eq!(sum, 0xBB + 0xCC);
    assert!(slab.free(h2, 0).is_ok());

    // 6. Lock-free TopologySmpScheduler wakeup coalescing, idle CPU placement, and affinity work-stealing.
    let smp: os_tcb::sched::TopologySmpScheduler<4> =
        os_tcb::sched::TopologySmpScheduler::new_symmetric(4);
    assert_eq!(smp.select_target_cpu(2, 0b1111), Some(2));
    assert!(smp.set_cpu_idle(2, false).is_ok());
    assert_eq!(smp.select_target_cpu(2, 0b1111), Some(0)); // lowest idle allowed
    assert_eq!(smp.wake_remote(1, 5), Ok(true)); // empty -> need IPI
    assert_eq!(smp.wake_remote(1, 9), Ok(false)); // coalesced -> no extra IPI
    assert_eq!(smp.drain_inbox(1), Ok((1u64 << 5) | (1u64 << 9)));
    assert_eq!(smp.drain_inbox(1), Ok(0));

    let mut rqs = [PerCpuRunQueue::<32>::new(0), PerCpuRunQueue::<32>::new(1)];
    let mut affinities = [0u64; 32];
    affinities[1] = 0b0001;
    affinities[2] = 0b0011;
    affinities[3] = 0b0001;
    assert!(rqs[0].enqueue(1, 10, affinities[1], 0).is_ok()); // pinned to CPU 0
    assert!(rqs[0].enqueue(2, 10, affinities[2], 1).is_ok()); // stealable by CPU 1
    assert!(rqs[0].enqueue(3, 10, affinities[3], 2).is_ok()); // pinned to CPU 0
    let stolen = os_tcb::sched::TopologySmpScheduler::<2>::try_steal_work(1, &mut rqs, &affinities);
    assert_eq!(stolen, Some((2, 10, 0b0011, 1)));
    assert_eq!(rqs[0].runnable_count(), 2);

    // 7. DOD SoA ProcessArena O(1) spawn, same-VSpace switch detection, and ABA termination.
    let mut procs: os_tcb::sched::ProcessArena<16> = os_tcb::sched::ProcessArena::new();
    let spec_a = os_tcb::sched::ProcSpawnSpec {
        vspace_id: 1,
        page_table_root_phys: 0x20_0000,
        domain_id: 10,
        asid: 1,
        active_sc_idx: 0,
        home_cpu: 0,
        prio: 20,
        parent: None,
        cspace_root_cap: 1,
        ipc_buffer_vaddr: 0x1000_0000,
        affinity_mask: 0b1111,
    };
    let mut spec_b = spec_a;
    spec_b.vspace_id = 2;
    spec_b.page_table_root_phys = 0x30_0000;
    spec_b.asid = 2;
    let Ok(pa) = procs.spawn(&spec_a) else {
        std::process::exit(101);
    };
    let Ok(pa_sibling) = procs.spawn(&spec_a) else {
        std::process::exit(101);
    };
    let Ok(pb) = procs.spawn(&spec_b) else {
        std::process::exit(101);
    };
    let Ok(sw_same) = procs.prepare_switch(Some(pa), pa_sibling) else {
        std::process::exit(101);
    };
    assert!(sw_same.same_address_space);
    let Ok(sw_cross) = procs.prepare_switch(Some(pa_sibling), pb) else {
        std::process::exit(101);
    };
    assert!(!sw_cross.same_address_space && sw_cross.to_asid == 2);
    assert!(procs.terminate(pa, 0).is_ok());
    assert!(procs.hot(pa).is_none());
    let Ok(pa2) = procs.spawn(&spec_a) else {
        std::process::exit(101);
    };
    assert_eq!(pa2.pid, pa.pid);
    assert_ne!(pa2.generation, pa.generation);
    assert!(procs.hot(pa).is_none());
}

#[test]
fn dual_band_mcs_and_eevdf_lite_scheduler_contracts() {
    assert_eq!(core::mem::align_of::<EevdfRunQueue<64>>(), 64);

    // 1. EEVDF latency preference: shorter slice gets earlier virtual deadline at equal vruntime.
    let mut eevdf: EevdfRunQueue<64> = EevdfRunQueue::new();
    assert!(eevdf.enqueue(10, NICE_ZERO_IDX, 400, Some(0)).is_ok()); // batch task (400-tick slice)
    assert!(eevdf.enqueue(11, NICE_ZERO_IDX, 20, Some(0)).is_ok()); // interactive task (20-tick slice)
    assert!(eevdf.enqueue(12, NICE_ZERO_IDX, 100, Some(0)).is_ok()); // medium task
    assert_eq!(eevdf.runnable_count(), 3);

    let Some((first, _)) = eevdf.pick_next() else {
        std::process::exit(101);
    };
    assert_eq!(first, 11);
    let Some((second, _)) = eevdf.pick_next() else {
        std::process::exit(101);
    };
    assert_eq!(second, 12);
    let Some((third, _)) = eevdf.pick_next() else {
        std::process::exit(101);
    };
    assert_eq!(third, 10);
    assert_eq!(eevdf.pick_next(), None);

    // 2. Proportional weight fairness + monotonic min_vruntime across 30 scheduling rounds.
    let mut fair: EevdfRunQueue<64> = EevdfRunQueue::new();
    // High-priority nice -5 (idx 15, weight 3121) vs low-priority nice +5 (idx 25, weight 335).
    assert!(fair.enqueue(1, 15, 10, Some(0)).is_ok());
    assert!(fair.enqueue(2, 25, 10, Some(0)).is_ok());
    let mut picks_high = 0u32;
    let mut picks_low = 0u32;
    let mut last_min_vr = fair.min_vruntime();
    for _ in 0..30 {
        let Some((tcb, _)) = fair.pick_next() else {
            std::process::exit(101);
        };
        assert!(fair.min_vruntime() >= last_min_vr);
        last_min_vr = fair.min_vruntime();
        let Ok(next_vr) = fair.charge_execution(tcb, 10) else {
            std::process::exit(101);
        };
        let nice = if tcb == 1 {
            picks_high += 1;
            15
        } else {
            picks_low += 1;
            25
        };
        assert!(fair.enqueue(tcb, nice, 10, Some(next_vr)).is_ok());
    }
    // ~9:1 weight ratio guarantees high-weight task gets strongly more picks while low is not starved.
    assert!(picks_high > picks_low * 3);
    assert!(picks_low >= 2);
    assert!(fair.vruntime_of(1).is_some());

    // 3. DualBandScheduler: Band 0 MCS unconditionally preempts Band 1 EEVDF, plus explicit
    //    3-state EEVDF lifecycle (`Dormant -> Queued -> Running -> Queued -> Dormant`).
    let mut dual: DualBandScheduler<64> = DualBandScheduler::new(0);
    assert_eq!(dual.fair_band.task_state(20), EevdfTaskState::Dormant);
    assert!(
        dual.fair_band
            .enqueue_task(EevdfTaskSpec {
                tcb_idx: 20,
                nice_idx: NICE_ZERO_IDX,
                slice_ticks: 4,
            })
            .is_ok()
    );
    assert_eq!(dual.fair_band.task_state(20), EevdfTaskState::Queued);
    assert!(!dual.should_preempt_fair());
    assert!(dual.rt_band.enqueue(5, 32, 0b0001, 0).is_ok());
    assert!(dual.should_preempt_fair());
    assert_eq!(
        dual.pick_next(),
        Some(DualBandPick::RtMcs {
            tcb_idx: 5,
            prio: 32,
        })
    );
    assert!(matches!(
        dual.pick_next(),
        Some(DualBandPick::FairEevdf { tcb_idx: 20, .. })
    ));
    assert_eq!(dual.fair_band.task_state(20), EevdfTaskState::Running);
    assert!(dual.fair_band.inspect_task(20).is_some());
    assert!(dual.fair_band.finish_quantum_and_requeue(4).is_ok());
    assert_eq!(dual.fair_band.task_state(20), EevdfTaskState::Queued);
    assert!(matches!(
        dual.pick_next(),
        Some(DualBandPick::FairEevdf { tcb_idx: 20, .. })
    ));
    assert_eq!(dual.fair_band.block_current(), Some(20));
    assert_eq!(dual.fair_band.task_state(20), EevdfTaskState::Dormant);
    assert_eq!(dual.pick_next(), None);
}

#[test]
fn hybrid_topology_capacity_eevdf_thread_arena_qsbr_and_domain_teardown_contracts() {
    use os_abi::arch_port::PagePerms;
    use os_abi::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
    use os_abi::thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2, ThreadStateV2};
    use os_abi::topology::{
        CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDescV2,
        FULL_CORE_CAPACITY_1024,
    };
    use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};
    use os_tcb::objects::FixedBufTable;
    use os_tcb::preauth::PreAuthLaneTable;
    use os_tcb::sched::{
        HotTcbState, ProcLifecycleState, ProcSpawnSpec, ProcessArena, SharedEpochTracker,
        ThreadArena, TopologySmpScheduler, scale_vruntime_delta_cap, teardown_domain_cascade,
    };

    // 1. Shrunk PerCpuRunQueue <= 768 B (-40% vs 1,280 B) and HotTcbState == 32 B.
    assert!(core::mem::size_of::<PerCpuRunQueue<64>>() <= 768);
    assert_eq!(core::mem::size_of::<HotTcbState>(), 32);

    // 2. Capacity-invariant EEVDF: E-core (cap=512) charges half vruntime of P-core (cap=1024).
    let dv_p = scale_vruntime_delta_cap(100, NICE_ZERO_IDX, 1024);
    let dv_e = scale_vruntime_delta_cap(100, NICE_ZERO_IDX, 512);
    let dv_lpe = scale_vruntime_delta_cap(100, NICE_ZERO_IDX, 256);
    assert_eq!(dv_p, 100);
    assert_eq!(dv_e, 50);
    assert_eq!(dv_lpe, 25);

    // 3. Build heterogeneous 8-CPU topology:
    //    CPU 0,1 = P-core SMT siblings (LLC 0), CPU 2 = P-core primary (LLC 0),
    //    CPU 3 = P-core primary (LLC 1), CPU 4,5 = E-cores (LLC 0/1), CPU 6,7 = LP-E (LLC 1).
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
        assert!(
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
            .is_ok()
        );
    }
    let coord = TopologySmpScheduler::new(topo);
    // Mark CPU 0 busy -> RT pinned preferring CPU 0 picks primary P-core CPU 2 (same LLC, avoids SMT CPU 1!).
    assert!(coord.set_cpu_idle(0, false).is_ok());
    assert_eq!(
        coord.select_target_cpu_hybrid(0, 0xFF, TaskPlacementClass::RtLatencyPinned),
        Some(2)
    );
    // BackgroundMaintenance prefers LP-E (6), then E-core (4), NEVER P-core while E/LP-E allowed!
    assert_eq!(
        coord.select_target_cpu_hybrid(0, 0xFF, TaskPlacementClass::BackgroundMaintenance),
        Some(6)
    );
    assert!(coord.set_cpu_idle(6, false).is_ok());
    assert!(coord.set_cpu_idle(7, false).is_ok());
    assert_eq!(
        coord.select_target_cpu_hybrid(0, 0xFF, TaskPlacementClass::BackgroundMaintenance),
        Some(4)
    );
    // Even if all E/LP-E are busy, BackgroundMaintenance stays on least-loaded E/LP-E (never disturbs P-cores!).
    assert!(coord.set_cpu_idle(4, false).is_ok());
    assert!(coord.set_cpu_idle(5, false).is_ok());
    assert!(coord.update_run_load(4, 3).is_ok());
    assert!(coord.update_run_load(5, 1).is_ok());
    assert!(coord.update_run_load(6, 5).is_ok());
    assert!(coord.update_run_load(7, 5).is_ok());
    assert_eq!(
        coord.select_target_cpu_hybrid(0, 0xFF, TaskPlacementClass::BackgroundMaintenance),
        Some(5)
    );

    // Work-stealing rules: E-core (CPU 4) MUST NOT steal RtLatencyPinned; P-core (CPU 2) rescues E-core (CPU 4)!
    let mut rqs: [PerCpuRunQueue<16>; 8] = core::array::from_fn(|i| PerCpuRunQueue::new(i as u16));
    let mut aff = [0xFFu64; 16];
    let mut classes = [TaskPlacementClass::ThroughputCompute; 16];
    classes[1] = TaskPlacementClass::RtLatencyPinned;
    classes[2] = TaskPlacementClass::RtLatencyPinned;
    assert!(rqs[0].enqueue(1, 20, aff[1], 0).is_ok());
    assert!(rqs[0].enqueue(2, 20, aff[2], 1).is_ok());
    assert_eq!(
        coord.try_steal_work_hybrid(4, &mut rqs, &aff, &classes),
        None
    );
    // Overloaded E-core CPU 4 has 2 throughput tasks -> idle P-core CPU 2 performs Big-Core Rescue!
    aff[5] = 0xFF;
    aff[6] = 0xFF;
    assert!(rqs[4].enqueue(5, 10, aff[5], 2).is_ok());
    assert!(rqs[4].enqueue(6, 10, aff[6], 3).is_ok());
    let rescued = coord.try_steal_work_hybrid(2, &mut rqs, &aff, &classes);
    assert_eq!(rescued.map(|(t, _, _, _)| t), Some(6));

    // 4. ThreadArena + SharedEpochTracker QSBR + zero-ABA retirement.
    let mut threads: ThreadArena<16> = ThreadArena::new();
    let qsbr = SharedEpochTracker::<64>::new();
    let desc = ThreadSpawnDescV2 {
        entry_rip: 0x40_1000,
        stack_top: 0x7FFF_0000,
        tls_fs_base: 0x8000_0000,
        affinity_mask: 0xFF,
        ipc_buffer_vaddr: 0x1000_0000,
        owner_gen: 1,
        slice_ticks: 4,
        owner_pid: 0,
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
    let Ok(th) = threads.spawn(&desc) else {
        std::process::exit(101);
    };
    // Ready -> Running -> BlockedIpc allowed; Ready -> Zombie forbidden directly!
    assert_eq!(
        threads.transition(th, ThreadStateV2::Zombie),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(threads.transition(th, ThreadStateV2::Running).is_ok());
    assert!(threads.transition(th, ThreadStateV2::BlockedIpc).is_ok());

    let retire_ep = qsbr.advance_global_epoch(); // epoch 2
    assert!(threads.begin_drain(th, retire_ep, 0).is_ok());
    assert!(qsbr.enter_quiescent(0).is_ok());
    // CPU 1 still at epoch 0 -> min_active_epoch == 0 < 2 -> MUST NOT reap yet!
    assert_eq!(threads.reap_ready(qsbr.min_active_epoch(0b11)), 0);
    assert_eq!(threads.live_count(), 1);
    assert!(qsbr.enter_quiescent(1).is_ok());
    // Now both online CPUs passed quiescent state >= 2 -> safe to reap!
    assert_eq!(threads.reap_ready(qsbr.min_active_epoch(0b11)), 1);
    assert_eq!(threads.live_count(), 0);
    assert!(threads.hot(th).is_none());

    // Zero-ABA permanent retirement when generation == u32::MAX.
    assert!(threads.set_generation_for_audit(0, u32::MAX).is_ok());
    let Ok(th_max) = threads.spawn(&desc) else {
        std::process::exit(101);
    };
    assert_eq!(th_max.slot, 0);
    assert_eq!(th_max.generation, u32::MAX);
    assert!(threads.begin_drain(th_max, retire_ep, 0).is_ok());
    assert_eq!(threads.reap_ready(retire_ep), 1);
    assert_eq!(threads.retired_count(), 1);
    let mut other_desc = desc;
    other_desc.owner_pid = 99;
    let Ok(th_next) = threads.spawn(&other_desc) else {
        std::process::exit(101);
    };
    assert_ne!(th_next.slot, 0); // retired slot 0 can NEVER be reused!

    // 5. ProcessArena PROCESS_FSM + deterministic teardown_domain_cascade (0 leaks).
    let mut procs: ProcessArena<8> = ProcessArena::new();
    let mut preauth: PreAuthLaneTable<8> = PreAuthLaneTable::new();
    let mut fbufs: FixedBufTable<8> = FixedBufTable::new();
    let Ok(mut mem) = MemoryCommitController::<8, 16, 8>::new(64, CommitPolicy::StrictNoOvercommit)
    else {
        std::process::exit(101);
    };
    assert!(mem.register_domain(77, 16, 4, 4).is_ok());
    let Ok(vma) = mem.reserve_vma(
        77,
        0x10_0000,
        4,
        MemoryClass::Private,
        PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE),
    ) else {
        std::process::exit(101);
    };
    assert!(mem.commit_pages(vma, 4).is_ok());

    let pspec = ProcSpawnSpec {
        vspace_id: 77,
        page_table_root_phys: 0x40_0000,
        domain_id: 77,
        asid: 7,
        active_sc_idx: 0,
        home_cpu: 0,
        prio: 10,
        parent: None,
        cspace_root_cap: 1,
        ipc_buffer_vaddr: 0x2000_0000,
        affinity_mask: 0xFF,
    };
    let Ok(ph) = procs.spawn(&pspec) else {
        std::process::exit(101);
    };
    let mut tdesc = desc;
    tdesc.owner_pid = ph.pid;
    tdesc.owner_gen = ph.generation;
    assert!(threads.spawn(&tdesc).is_ok());
    let Ok(report) = teardown_domain_cascade::<
        os_abi::arch_port::ArchStub,
        8,
        16,
        8,
        8,
        8,
        16,
        8,
        1,
        1,
        1,
        1,
        1,
    >(
        &mut procs,
        &mut threads,
        &mut preauth,
        &mut fbufs,
        &mut mem,
        None,
        ph,
        retire_ep,
        -9,
    ) else {
        std::process::exit(101);
    };
    assert_eq!(report.domain_id, 77);
    assert_eq!(report.threads_draining, 1);
    assert_eq!(
        threads.hot(th_next).map(|h| h.state),
        Some(ThreadStateV2::Ready as u8)
    );
    assert_eq!(report.memory_pages_freed, 4);
    assert_eq!(
        procs.hot(ph).map(|h| h.state),
        Some(ProcLifecycleState::Zombie as u8)
    );
    assert!(procs.reap(ph).is_ok());
    assert_eq!(procs.live_count(), 0);

    // 6. TieredSlabPool<u64, 128> zero-ABA retirement + MpscBatchRingV2 active-poll fastpath.
    use os_abi::batch_ipc::BatchSqeV2;
    use os_abi::mpsc_ring::MpscBatchRingV2;
    use os_tcb::slab::TieredSlabPool;
    let mut tiered: TieredSlabPool<u64, 128> = TieredSlabPool::new(0);
    let Ok(sh) = tiered.alloc(0xDEAD_BEEF) else {
        std::process::exit(101);
    };
    assert_eq!(tiered.get(sh), Some(&0xDEAD_BEEF));
    assert!(
        tiered
            .set_generation_for_audit(usize::from(sh.slot), u32::MAX)
            .is_ok()
    );
    let mut h_max = sh;
    h_max.generation = u32::MAX;
    assert_eq!(tiered.free(h_max, 0), Ok(0xDEAD_BEEF));
    assert_eq!(tiered.retired_count(), 1);
    assert_eq!(tiered.get(h_max), None);

    let ring: MpscBatchRingV2<16> = MpscBatchRingV2::new();
    ring.enter_active_poll();
    assert!(ring.is_active_poll());
    let sqe = BatchSqeV2::default();
    assert_eq!(ring.try_enqueue(&sqe), Ok(false));
    assert_eq!(ring.wakeups_suppressed(), 1);
    let mut out_sqes = [BatchSqeV2::default(); 4];
    assert_eq!(ring.drain_batch(&mut out_sqes), 1);
    ring.leave_active_poll();
    assert!(!ring.is_active_poll());
    assert!(ring.arm_sleep_if_empty());
}

#[test]
fn w2_numa_multi_donor_steal_eevdf_vlag_rebase_and_4ary_refill_heap() {
    use os_abi::thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2};
    use os_abi::topology::{
        CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDescV2,
        FULL_CORE_CAPACITY_1024,
    };
    use os_tcb::objects::SchedulingContext;
    use os_tcb::sched::{
        EevdfRunQueue, PerCpuRunQueue, RefillEntry, RefillQueue, ThreadArena, TopologySmpScheduler,
    };

    // 1. 3-tier NUMA topology: CPUs 0,1 (LLC 0, NUMA 0), CPU 2 (LLC 1, NUMA 0), CPU 3 (LLC 2, NUMA 1).
    let mut topo = CoreTopologyTable::<8>::new();
    for (cpu, llc, numa) in [(0u16, 0u8, 0u8), (1, 0, 0), (2, 1, 0), (3, 2, 1)] {
        assert!(
            topo.register_core(CpuCoreDescV2 {
                logical_id: cpu,
                flags: CPU_CORE_FLAG_ONLINE,
                hw_cpu_id: u32::from(cpu),
                core_class: CpuCoreClass::Performance as u8,
                smt_rank: 0,
                llc_cluster_id: llc,
                numa_node_id: numa,
                capacity_1024: FULL_CORE_CAPACITY_1024,
                efficiency_1024: FULL_CORE_CAPACITY_1024,
            })
            .is_ok()
        );
    }
    let smp = TopologySmpScheduler::new(topo);
    // Mark CPU 0 & 1 busy -> preferred CPU 0 MUST pick CPU 2 (same NUMA 0) over CPU 3 (NUMA 1).
    assert!(smp.set_cpu_idle(0, false).is_ok());
    assert!(smp.set_cpu_idle(1, false).is_ok());
    assert_eq!(
        smp.select_target_cpu_hybrid(0, 0b1111, TaskPlacementClass::RtLatencyPinned),
        Some(2)
    );

    // 2. Band-1 EEVDF cross-CPU stealing with vlag-conserving rebase across disparate clocks.
    let mut fair_qs = [
        EevdfRunQueue::<16>::new(),
        EevdfRunQueue::<16>::new(),
        EevdfRunQueue::<16>::new(),
        EevdfRunQueue::<16>::new(),
    ];
    // Donor CPU 2 has min_vruntime around 100_000; Thief CPU 0 starts at 500.
    assert!(fair_qs[2].enqueue(1, 20, 10, Some(100_000)).is_ok());
    assert!(fair_qs[2].enqueue(2, 17, 10, Some(100_020)).is_ok());
    assert!(fair_qs[2].enqueue(3, 23, 10, Some(100_060)).is_ok());
    assert!(fair_qs[0].enqueue(4, 20, 10, Some(500)).is_ok());
    let aff = [0b1111u64; 16];
    let classes = [TaskPlacementClass::ThroughputCompute; 16];
    let stolen = smp.try_steal_fair_hybrid(0, &mut fair_qs, &aff, &classes);
    assert_eq!(stolen.map(|(d, _)| d), Some(2));
    assert!(smp.steal_epoch(0) >= 1);
    if let Some((_, tcb)) = stolen {
        let vr_rebased = fair_qs[0].vruntime_of(tcb).unwrap_or(0);
        // Rebased vruntime MUST be anchored near thief's clock (~500), never donor's 100_000!
        assert!(vr_rebased < 2_000, "rebased vruntime was {vr_rebased}");
    }

    // 3. Multi-donor fallback: CPU 1 has 3 tasks pinned to CPU 1 only; CPU 2 has 2 movable tasks.
    let mut rt_qs = [
        PerCpuRunQueue::<16>::new(0),
        PerCpuRunQueue::<16>::new(1),
        PerCpuRunQueue::<16>::new(2),
        PerCpuRunQueue::<16>::new(3),
    ];
    let mut rt_aff = [0b1111u64; 16];
    rt_aff[1] = 1 << 1;
    rt_aff[2] = 1 << 1;
    rt_aff[3] = 1 << 1;
    assert!(rt_qs[1].enqueue(1, 3, rt_aff[1], 0).is_ok());
    assert!(rt_qs[1].enqueue(2, 3, rt_aff[2], 0).is_ok());
    assert!(rt_qs[1].enqueue(3, 3, rt_aff[3], 0).is_ok());
    assert!(rt_qs[2].enqueue(4, 3, rt_aff[4], 0).is_ok());
    assert!(rt_qs[2].enqueue(5, 3, rt_aff[5], 0).is_ok());
    // CPU 1 (same LLC) fails affinity filter -> thief CPU 0 MUST fall back to CPU 2 (same NUMA).
    let stolen_rt = smp.try_steal_work_hybrid(0, &mut rt_qs, &rt_aff, &classes);
    assert!(matches!(stolen_rt, Some((4 | 5, _, _, _))));

    // 4. 4-ary min-heap RefillQueue maintains exact ascending deadline order on random inserts.
    let mut rq = PerCpuRunQueue::<16>::new(0);
    let mut scs = [SchedulingContext::new(1, 1, 10, 10, 0, 4)
        .unwrap_or_else(|_| std::process::exit(101)); 16];
    let mut heap: RefillQueue<16> = RefillQueue::new();
    for (idx, tick) in [(1u16, 50u64), (2, 10), (3, 40), (4, 20), (5, 5), (6, 30)] {
        assert!(
            heap.schedule_refill(RefillEntry {
                tcb_idx: idx,
                prio: 4,
                sc_idx: idx,
                affinity_mask: 1,
                next_refill_tick: tick,
            })
            .is_ok()
        );
    }
    assert_eq!(heap.peek_earliest_tick(), Some(5));
    assert_eq!(heap.drain_due_refills(15, &mut rq, &mut scs), 2); // ticks 5 and 10
    assert_eq!(heap.peek_earliest_tick(), Some(20));
    assert_eq!(heap.drain_due_refills(50, &mut rq, &mut scs), 4);
    assert!(heap.is_empty());

    // 5. Intrusive O(k) ThreadArena::drain_by_owner isolates owners across reaps & slot reuse.
    let mut arena: ThreadArena<16> = ThreadArena::new();
    let mut desc = ThreadSpawnDescV2 {
        entry_rip: 0x0040_1000,
        stack_top: 0x0050_0000,
        tls_fs_base: 0x0060_0000,
        affinity_mask: 0xF,
        ipc_buffer_vaddr: 0x0070_0000,
        owner_gen: 1,
        slice_ticks: 10,
        owner_pid: 7,
        home_sc_idx: 0,
        prio: 20,
        nice_idx: 20,
        placement_class: TaskPlacementClass::ThroughputCompute as u8,
        sched_band: SchedBandV2::FairEevdf as u8,
        home_cpu: 0,
        flags: 0,
        reserved0: 0,
        reserved1: 0,
    };
    let h_a1 = arena.spawn(&desc).ok();
    let h_a2 = arena.spawn(&desc).ok();
    desc.owner_pid = 8;
    let h_b1 = arena.spawn(&desc).ok();
    assert!(h_a1.is_some() && h_a2.is_some() && h_b1.is_some());
    assert_eq!(arena.drain_by_owner(7, 1, 5, 0), 2);
    assert_eq!(arena.reap_ready(5), 2);
    assert_eq!(arena.live_count(), 1);
    assert_eq!(arena.drain_by_owner(8, 1, 6, 0), 1);
    assert_eq!(arena.reap_ready(6), 1);
    assert_eq!(arena.live_count(), 0);
}
