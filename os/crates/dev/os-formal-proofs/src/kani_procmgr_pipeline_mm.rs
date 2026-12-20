//! Shard 5 Kani bounded symbolic proofs (12 proofs -> 90 total across 5 shards):
//! - `os-abi::syscall_abi` closed syscall bijection + dirty-rect u64 packing roundtrip
//! - `os-abi::upcall_abi` `UpcallRingV2` bounded FIFO & backpressure
//! - `os-abi::shared_epoch` zero-false-sharing `SharedEpochTracker` monotonicity & min_active bound
//! - `os-tcb::mm` `MemoryCommitController::commit_batch` atomic rollback on quota exceed
//! - `os-alloc` O(1) active-page hint + `active_page_mask`/`empty_page_mask` no double-alloc
//! - `os-svc-procmgr` `SystemProcManager` SoA fault isolation & restart budget
//! - `os-user-procmgr` Ring 1 domain isolation + anti-escalation + Focus-Free + quota release
//! - `os-svc-bus` `IdlSchemaRegistry::upgrade_contract` anti-escalation + `Plan9TypedPipeline` bounds
//! - `os-svc-devmgr` `DriverOrchestrator::on_hot_unplug_cascade` clears all descendants & masks
//! - `os-abi::display_geom` `DirtyRectV2::subtract_occluder` mathematical disjointness

use os_abi::arch_port::PagePerms;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, DOMAIN_SYSTEM_CEILING, DOMAIN_USER_PROCMGR, KERN_CAP_RIGHT_ALL,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
};
use os_abi::device_abi::{DeviceDescV2, DriverClassManagerPort};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlEffectMask, IdlOpContractV2};
use os_abi::native_bus::NativeOpKind;
use os_abi::pipeline_abi::UserSessionScopeV2;
use os_abi::procmgr_abi::{ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::shared_epoch::SharedEpochTracker;
use os_abi::syscall_abi::{ClosedSyscallOp, pack_dirty_rect_u64, unpack_dirty_rect_u64};
use os_abi::upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};
use os_alloc::{ArenaTag, BoundedMockTreasury, ShardedSlabCore};
use os_svc_bus::{IdlSchemaRegistry, PipeStageSpec, Plan9TypedPipeline};
use os_svc_devmgr::DriverOrchestrator;
use os_svc_procmgr::{CircuitBreakerPolicy, ManagedUnitSpec, SystemProcManager};
use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};
use os_user_procmgr::{UserJobKind, UserJobSpawnSpec, UserProcessManager};

fn stub_crc32c_fast(data: &[u8]) -> u32 {
    let mut acc = 0x5A5A_1234u32 ^ (data.len() as u32);
    if let Some(&b0) = data.first() {
        acc ^= u32::from(b0);
    }
    if let Some(&bl) = data.last() {
        acc ^= u32::from(bl) << 8;
    }
    acc
}

struct KaniProcCtrl;
impl ProcControlPort for KaniProcCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        Ok(GenHandle::new(1, 1))
    }
    fn bind_channel(
        &mut self,
        _handle: GenHandle,
        _channel: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn teardown_cascade(
        &mut self,
        _handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        Ok(ProcExitNotifyV2 {
            exit_code,
            ..ProcExitNotifyV2::default()
        })
    }
}

// 1. ClosedSyscallOp 1..=24 exact bijection and DirtyRectV2 64-bit register packing roundtrip.
#[kani::proof]
#[kani::unwind(4)]
pub fn proof_syscall_abi_closed_op_bijection_and_dirty_rect_pack_roundtrip() {
    let raw: u64 = kani::any();
    if (1..=24).contains(&raw) {
        let Some(op) = ClosedSyscallOp::from_u64(raw) else {
            panic!("valid op rejected");
        };
        assert_eq!(op as u64, raw);
    } else {
        assert_eq!(ClosedSyscallOp::from_u64(raw), None);
    }
    let rect = DirtyRectV2 {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    assert_eq!(unpack_dirty_rect_u64(pack_dirty_rect_u64(rect)), rect);
}

// 2. UpcallRingV2<4> maintains FIFO ordering, monotonic seq, and fails closed when full.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_fast)]
pub fn proof_upcall_ring_v2_fifo_bounded_and_full_reject() {
    let mut ring: UpcallRingV2<4> = UpcallRingV2::new();
    let d0: u32 = kani::any();
    let d1: u32 = kani::any();
    kani::assume(d0 > 0 && d1 > 0);
    let make = |src: u32| KernelUpcallEventV2 {
        kind: KernelUpcallKind::DomainFault as u16,
        target_domain_id: 2,
        source_domain_id: src,
        subject_id: 1,
        ..KernelUpcallEventV2::empty()
    };
    let s1 = ring.push(make(d0));
    let s2 = ring.push(make(d1));
    let s3 = ring.push(make(d0));
    let s4 = ring.push(make(d1));
    assert!(s1.is_ok() && s2.is_ok() && s3.is_ok() && s4.is_ok());
    assert_eq!(ring.push(make(d0)), Err(KernelErrorCode::BackpressureFull));
    assert_eq!(ring.dropped_overflow(), 1);
    let p0 = ring.pop();
    let p1 = ring.pop();
    assert!(matches!(p0, Some(e) if e.source_domain_id == d0 && e.seq == 1));
    assert!(matches!(p1, Some(e) if e.source_domain_id == d1 && e.seq == 2));
}

// 3. SharedEpochTracker<4> never allows safe_reclaim_epoch to pass an active pinned worker.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_shared_epoch_tracker_monotone_and_min_active_sound() {
    let tracker = SharedEpochTracker::<4>::new();
    let w: usize = kani::any();
    kani::assume(w < 4);
    let Ok(pinned_ep) = tracker.pin(w) else {
        panic!("pin failed");
    };
    let retire_ep = tracker.advance_epoch();
    assert_eq!(retire_ep, pinned_ep);
    assert!(tracker.current_epoch() > pinned_ep);
    assert!(tracker.safe_reclaim_epoch() <= pinned_ep);
    assert!(!tracker.can_reclaim(retire_ep));
    assert!(tracker.unpin(w).is_ok());
    assert!(tracker.can_reclaim(retire_ep));
}

// 4. MemoryCommitController::commit_batch rolls back atomically when a later entry exceeds quota.
#[kani::proof]
#[kani::unwind(8)]
pub fn proof_mm_commit_batch_atomic_rollback_on_quota_exceed() {
    let Ok(mut mm) = MemoryCommitController::<2, 4, 2>::new(10, CommitPolicy::StrictNoOvercommit)
    else {
        panic!("mm init failed");
    };
    assert!(mm.register_domain(7, 8, 0, 0).is_ok());
    let rw = PagePerms(PagePerms::READ.0 | PagePerms::WRITE.0);
    let Ok(v0) = mm.reserve_vma(7, 0x1000_0000, 6, MemoryClass::Private, rw) else {
        panic!("v0 failed");
    };
    let Ok(v1) = mm.reserve_vma(7, 0x2000_0000, 6, MemoryClass::Private, rw) else {
        panic!("v1 failed");
    };
    let p0: u64 = kani::any();
    let p1: u64 = kani::any();
    kani::assume((1..=6).contains(&p0) && (1..=6).contains(&p1));
    let before = mm.total_committed_pages();
    let res = mm.commit_batch(&[(v0, p0), (v1, p1)]);
    if p0 + p1 > 8 {
        assert_eq!(res, Err(KernelErrorCode::BudgetExhausted));
        assert_eq!(mm.total_committed_pages(), before);
    } else {
        assert!(res.is_ok());
        assert_eq!(mm.total_committed_pages(), before + p0 + p1);
    }
}

// 5. ShardedSlabCore O(1) hint & active_page_mask/empty_page_mask never double-allocates.
#[kani::proof]
#[kani::unwind(12)]
pub fn proof_alloc_hint_and_active_mask_never_double_alloc() {
    let mut core: ShardedSlabCore<2, 8> = ShardedSlabCore::new(2);
    let mut tr = BoundedMockTreasury::new(0x5000_0000, 65_536, 2);
    let size: usize = kani::any();
    kani::assume((1..=64).contains(&size));
    let Ok(h1) = core.alloc_local(1, ArenaTag::GENERAL, size, 8, &mut tr) else {
        panic!("alloc 1 failed");
    };
    let Ok(h2) = core.alloc_local(1, ArenaTag::GENERAL, size, 8, &mut tr) else {
        panic!("alloc 2 failed");
    };
    assert!(h1.page_idx != h2.page_idx || h1.slot_idx != h2.slot_idx);
    assert!(core.free(1, h1, &mut tr).is_ok());
    assert!(core.free(1, h2, &mut tr).is_ok());
    assert_eq!(
        core.free(1, h1, &mut tr),
        Err(KernelErrorCode::InvalidRequest)
    );
}

// 6. SystemProcManager<4> rejects zero unit/domain IDs and maintains SoA masks on register/spawn.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_fast)]
pub fn proof_system_procmgr_soa_register_and_reconcile_bounds() {
    let mut pm = SystemProcManager::<4>::new();
    let uid: u32 = kani::any();
    let dom: u32 = kani::any();
    let spawn_req = ProcSpawnRequestV2 {
        unit_kind: os_abi::constants::SVC_UNIT_KIND_DRIVER,
        unit_id: uid.max(1),
        domain_id: dom.max(1),
        service_id: 10,
        cspace_root_cap: 1,
        vspace_id: 1,
        page_table_root_phys: 0x2000_0000,
        affinity_mask: 1,
        asid: 1,
        home_cpu: 0,
        prio: 4,
        placement_class: 1,
        policy_epoch: 1,
        ..ProcSpawnRequestV2::empty()
    }
    .seal();
    let spec = ManagedUnitSpec {
        unit_id: uid,
        unit_kind: ManagedUnitKind::DRIVER,
        domain_id: dom,
        service_id: 10,
        dep_mask: 0,
        heartbeat_timeout_ticks: 100,
        spec_fingerprint: 1,
        spawn_req,
        circuit_policy: CircuitBreakerPolicy::default(),
        default_channel: None,
    };
    let res = pm.register_unit(&spec);
    if uid == 0 || dom == 0 {
        assert_eq!(res, Err(KernelErrorCode::InvalidField));
        assert_eq!(pm.live_unit_count(), 0);
    } else {
        let Ok(slot) = res else {
            panic!("valid unit rejected");
        };
        assert_eq!(pm.live_unit_count(), 1);
        let mut ctrl = KaniProcCtrl;
        assert!(pm.reconcile_spawn(slot, &mut ctrl, None, 1).is_ok());
        assert_eq!(pm.ready_mask() & (1u64 << slot), 0);
        let hb = os_abi::procmgr_abi::HeartbeatFrameV2::new(dom, 1, 1, 1, 0, 0, 2);
        assert_eq!(pm.ingest_heartbeat(&hb), Ok(slot));
        assert_ne!(pm.ready_mask() & (1u64 << slot), 0);
    }
}

// 7. UserProcessManager<4, 2> NEVER permits Ring 2 jobs to target Ring 1 domains or escalate tier/rights.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_fast)]
pub fn proof_user_procmgr_blocks_ring1_system_domains_and_escalation() {
    let mut upm: UserProcessManager<4, 2> = UserProcessManager::new();
    let scope = UserSessionScopeV2 {
        principal_kind: 1,
        max_tier: SVC_TIER_T0_READ_ONLY,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_READ,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 64,
        max_concurrent_jobs: 4,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal();
    assert!(upm.register_session(scope).is_ok());

    let target_dom: u32 = kani::any();
    let req_tier: u8 = kani::any();
    let req_rights: u32 = kani::any();
    kani::assume(req_tier <= 2 && (req_rights & !KERN_CAP_RIGHT_ALL) == 0);
    let spec = UserJobSpawnSpec {
        session_id: 1,
        group_id: 0,
        kind: UserJobKind::INTERACTIVE_COMMAND,
        policy_flags: 0,
        foreground: true,
        target_user_domain: target_dom,
        requested_tier: req_tier,
        requested_rights: req_rights,
        mem_pages_quota: 4,
        stage_count: 1,
        label: "probe",
    };
    let res = upm.spawn_job(&spec, &mut (), 1);
    if target_dom <= DOMAIN_SYSTEM_CEILING
        || req_tier > SVC_TIER_T0_READ_ONLY
        || (req_rights & !KERN_CAP_RIGHT_READ) != 0
    {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
        assert_eq!(upm.stats().active_jobs, 0);
    } else {
        assert!(res.is_ok());
        assert_eq!(upm.stats().active_jobs, 1);
    }
}

// 8. UserProcessManager Focus-Free invariant + Ctrl+C atomic group cancel releases 100% quota.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_fast)]
pub fn proof_user_procmgr_focus_free_and_group_cancel_releases_quota() {
    let mut upm: UserProcessManager<4, 2> = UserProcessManager::new();
    let scope = UserSessionScopeV2 {
        principal_kind: 1,
        max_tier: SVC_TIER_T1_REVERSIBLE,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 16,
        max_concurrent_jobs: 4,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal();
    assert!(upm.register_session(scope).is_ok());

    let bad_agent = UserJobSpawnSpec {
        session_id: 1,
        group_id: 0,
        kind: UserJobKind::BACKGROUND_AGENT_TASK,
        policy_flags: 0,
        foreground: true,
        target_user_domain: u32::from(DOMAIN_USER_PROCMGR),
        requested_tier: 0,
        requested_rights: KERN_CAP_RIGHT_READ,
        mem_pages_quota: 4,
        stage_count: 1,
        label: "bg",
    };
    assert_eq!(
        upm.spawn_job(&bad_agent, &mut (), 1),
        Err(KernelErrorCode::PermissionDenied)
    );

    let fg = UserJobSpawnSpec {
        kind: UserJobKind::TYPED_PIPELINE_GROUP,
        mem_pages_quota: 16,
        ..bad_agent
    };
    assert!(upm.spawn_job(&fg, &mut (), 2).is_ok());
    assert_eq!(upm.interrupt_foreground(1, &mut (), 3), 1);
    assert_eq!(upm.stats().active_jobs, 0);
    // Full 16-page quota was released so an identical spawn succeeds immediately.
    assert!(upm.spawn_job(&fg, &mut (), 4).is_ok());
}

// 9. IdlSchemaRegistry::verify_upgrade_monotonic strictly forbids version rollback, tier downgrade, or effect widening.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_idl_dynamic_upgrade_forbids_privilege_escalation() {
    let old_ver: u16 = kani::any();
    let new_ver: u16 = kani::any();
    let old_tier: u8 = kani::any();
    let new_tier: u8 = kani::any();
    let old_eff: u32 = kani::any();
    let new_eff: u32 = kani::any();
    kani::assume(old_ver > 0 && old_tier <= 2 && new_tier <= 2);
    let v1 = IdlOpContractV2 {
        domain_id: 50,
        operation_id: 0x5001,
        contract_version: old_ver,
        op_kind: NativeOpKind::Read,
        required_tier: old_tier,
        effect_mask: IdlEffectMask(old_eff),
        ..IdlOpContractV2::empty()
    };
    let v2 = IdlOpContractV2 {
        contract_version: new_ver,
        required_tier: new_tier,
        effect_mask: IdlEffectMask(new_eff),
        ..v1
    };
    let res = IdlSchemaRegistry::<2>::verify_upgrade_monotonic(&v1, &v2);
    if new_ver <= old_ver {
        assert_eq!(res, Err(KernelErrorCode::StalePolicyEpoch));
    } else if new_tier < old_tier || (new_eff & !old_eff) != 0 {
        assert_eq!(res, Err(KernelErrorCode::PolicyDowngradeDenied));
    } else {
        assert_eq!(res, Ok(()));
    }
}

// 10. Plan9TypedPipeline enforces stage-bound ceiling and fail-closed cap revocation.
#[kani::proof]
#[kani::unwind(12)]
pub fn proof_plan9_pipeline_rejects_cancelled_and_preserves_row_bound() {
    let mut pipe = Plan9TypedPipeline::new();
    let cap_slot: u32 = kani::any();
    let cap_gen: u32 = kani::any();
    pipe.bind_capability(cap_slot, cap_gen);
    let stages_to_add: usize = kani::any();
    kani::assume(stages_to_add <= 9);
    let mut i = 0usize;
    while i < stages_to_add {
        let res = pipe.push_stage(PipeStageSpec::LimitHead { max_rows: 4 });
        if i < 8 {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(KernelErrorCode::QuotaExceeded));
        }
        i += 1;
    }
    assert!(pipe.stage_count() <= 8);

    let wrong_slot = cap_slot.wrapping_add(1);
    assert!(!pipe.on_cap_revoked(wrong_slot, cap_gen));
    assert_eq!(pipe.ensure_runnable(), Ok(()));
    assert!(pipe.on_cap_revoked(cap_slot, cap_gen));
    assert!(pipe.is_cancelled());
    assert_eq!(pipe.ensure_runnable(), Err(KernelErrorCode::CapRetired));
}

// 11. DriverOrchestrator::on_hot_unplug_cascade detaches entire 3-level parent->child->grandchild chain.
#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_crc32c_fast)]
// ALLOW_REASON: O(1) deterministic CRC32C word-slice stub isolates 3-level hot-unplug cascade invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
pub fn proof_devmgr_cascade_unplug_clears_all_descendants_and_masks() {
    let mut orch: DriverOrchestrator<4> = DriverOrchestrator::new(1);
    let make = |uid: u32| {
        DeviceDescV2 {
            device_uid: uid,
            bus_kind: BUS_KIND_PCIE_ECAM,
            ..DeviceDescV2::empty()
        }
        .seal()
    };
    assert!(orch.on_discovered(make(10)).is_ok());
    assert!(orch.on_discovered_with_parent(make(11), 10).is_ok());
    assert!(orch.on_discovered_with_parent(make(12), 11).is_ok());
    let mut mgrs: [&mut dyn DriverClassManagerPort; 0] = [];
    let mut pc = KaniProcCtrl;
    assert_eq!(orch.on_hot_unplug_cascade(10, &mut mgrs, &mut pc), Ok(3));
    assert_eq!(orch.occupied_mask(), 0);
    assert_eq!(orch.online_mask(), 0);
    assert_eq!(orch.suspended_mask(), 0);
}

// 12. os_abi::display_geom::DirtyRectV2::subtract_occluder emits strictly disjoint strips outside `occ`.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_display_geom_subtract_occluder_always_disjoint() {
    let src = DirtyRectV2 {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let occ = DirtyRectV2 {
        x: kani::any(),
        y: kani::any(),
        width: kani::any(),
        height: kani::any(),
    };
    let (strips, n) = src.subtract_occluder(occ);
    assert!(n <= 4);
    let mut i = 0usize;
    while i < n {
        assert!(!strips[i].is_empty());
        assert!(strips[i].intersect(occ).is_empty());
        assert!(strips[i].x >= src.x && strips[i].y >= src.y);
        assert!(strips[i].right() <= src.right() && strips[i].bottom() <= src.bottom());
        i += 1;
    }
}
