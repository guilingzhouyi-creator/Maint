//! Phase N SSOT contract tests: `syscall_abi`, `upcall_abi`, `pipeline_abi`,
//! unified zero-false-sharing `SharedEpochTracker`, `DirtyRect` geometry, and PS/2 LUT.

use os_abi::codec::wrap_ring_index;
use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_PROCMGR, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ,
    KERN_CAP_RIGHT_WRITE, SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE,
    SVC_TIER_T2_ELEVATED, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use os_abi::display_abi::{DirtyRect, encode_pixel};
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::ps2_set1_to_ascii;
use os_abi::pipeline_abi::{PipeCmpOp, PipeStageOpKind, UserSessionScope};
use os_abi::shared_epoch::SharedEpochTracker;
use os_abi::syscall_abi::{
    ClosedSyscallOp, KERN_SYS_MAX_OP, RingInteractionClass, pack_dirty_rect_u64,
    unpack_dirty_rect_u64,
};
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};

#[test]
fn closed_syscall_ssot_roundtrips_and_packs_dirty_rects() {
    for raw in 1u64..=KERN_SYS_MAX_OP {
        let op = ClosedSyscallOp::from_u64(raw);
        assert!(op.is_some());
    }
    assert_eq!(ClosedSyscallOp::from_u64(0), None);
    assert_eq!(ClosedSyscallOp::from_u64(KERN_SYS_MAX_OP + 1), None);
    assert_eq!(
        ClosedSyscallOp::ClockRead.interaction_class(),
        RingInteractionClass::FastRegister
    );
    assert_eq!(
        ClosedSyscallOp::PreAuthBatchSubmit.interaction_class(),
        RingInteractionClass::BatchedShmRing
    );
    assert_eq!(
        ClosedSyscallOp::ProcLifecycleOp.interaction_class(),
        RingInteractionClass::ControlPlaneGrant
    );

    let r = DirtyRect {
        x: 16,
        y: 32,
        width: 640,
        height: 480,
    };
    assert_eq!(unpack_dirty_rect_u64(pack_dirty_rect_u64(r)), r);
}

#[test]
fn upcall_ring_seals_filters_by_domain_and_tracks_overflow() {
    let mut ring: UpcallRing<4> = UpcallRing::new();
    let mk = |target: u16, kind: KernelUpcallKind, subject: u32| KernelUpcallEvent {
        kind: kind as u16,
        target_domain_id: u32::from(target),
        source_domain_id: 1,
        subject_id: subject,
        ..KernelUpcallEvent::empty()
    };
    assert_eq!(
        ring.push(mk(DOMAIN_PROCMGR, KernelUpcallKind::ProcExited, 10)),
        Ok(1)
    );
    assert_eq!(
        ring.push(mk(DOMAIN_DEVMGR, KernelUpcallKind::DeviceHotplug, 20)),
        Ok(2)
    );
    assert_eq!(
        ring.push(mk(DOMAIN_PROCMGR, KernelUpcallKind::DomainFault, 30)),
        Ok(3)
    );
    assert_eq!(
        ring.push(mk(DOMAIN_DEVMGR, KernelUpcallKind::DeviceUnplug, 40)),
        Ok(4)
    );
    assert_eq!(
        ring.push(mk(DOMAIN_PROCMGR, KernelUpcallKind::WatchdogAlert, 50)),
        Err(KernelErrorCode::BackpressureFull)
    );
    assert_eq!(ring.dropped_overflow(), 1);

    let mut out = [KernelUpcallEvent::empty(); 4];
    let n = ring.drain_for_domain(
        u32::from(DOMAIN_PROCMGR),
        KernelUpcallKind::ProcExited.bit() | KernelUpcallKind::DomainFault.bit(),
        &mut out,
    );
    assert_eq!(n, 2);
    assert_eq!(out[0].subject_id, 10);
    assert_eq!(out[1].subject_id, 30);
    assert!(out[0].validate().is_ok());
    assert_eq!(ring.len(), 2);

    // Tampered CRC fails closed.
    let mut bad = out[0];
    bad.crc32c ^= 1;
    assert_eq!(bad.validate(), Err(KernelErrorCode::InvalidCrc));
}

#[test]
fn unified_qsbr_supports_both_rcu_pin_and_cpu_quiescent_epochs() {
    let qsbr: SharedEpochTracker<8> = SharedEpochTracker::new();
    let e0 = qsbr.current_epoch();
    assert_eq!(qsbr.enter_quiescent(0), Ok(e0));
    assert_eq!(qsbr.enter_quiescent(1), Ok(e0));
    assert_eq!(qsbr.min_active_epoch(0b11), e0);

    let e1 = qsbr.advance_global_epoch();
    assert!(e1 > e0);
    assert_eq!(qsbr.enter_quiescent(0), Ok(e1));
    assert_eq!(qsbr.min_active_epoch(0b11), e0);
    assert_eq!(qsbr.enter_quiescent(1), Ok(e1));
    assert_eq!(qsbr.min_active_epoch(0b11), e1);
    assert_eq!(qsbr.enter_quiescent(99), Err(KernelErrorCode::InvalidField));
}

#[test]
fn display_geometry_pixel_ps2_and_user_session_scope_enforce_contracts() {
    let a = DirtyRect {
        x: 0,
        y: 0,
        width: 100,
        height: 100,
    };
    let occ = DirtyRect {
        x: 20,
        y: 20,
        width: 40,
        height: 40,
    };
    let (strips, cnt) = a.subtract_occluder(occ);
    assert_eq!(cnt, 4);
    for s in strips.iter().take(cnt) {
        assert!(s.intersect(occ).is_empty());
    }
    assert!(a.touches_or_overlaps(occ));
    assert_eq!(a.union(occ), a);
    assert_eq!(
        encode_pixel(0x001E_1E2E, UI_PIXEL_FMT_BGRX8888),
        0x001E_1E2E
    );
    assert_eq!(
        encode_pixel(0x0011_2233, UI_PIXEL_FMT_RGBX8888),
        0x0033_2211
    );
    assert_eq!(ps2_set1_to_ascii(0x1E, false), Some(b'a'));
    assert_eq!(ps2_set1_to_ascii(0x1E, true), Some(b'A'));
    assert_eq!(wrap_ring_index::<16>(19), 3);
    assert_eq!(
        PipeStageOpKind::from_u8(2),
        Some(PipeStageOpKind::FilterWhere)
    );
    assert_eq!(PipeCmpOp::from_u8(7), Some(PipeCmpOp::Prefix));

    let scope = UserSessionScope {
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
        max_tier: SVC_TIER_T1_REVERSIBLE,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_INVOKE,
        session_badge: 0xAA01,
        ns_epoch: 1,
        max_mem_pages: 512,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        created_tick: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    assert_eq!(scope.validate(), Ok(()));
    assert!(scope.allows_job_scope(SVC_TIER_T0_READ_ONLY, KERN_CAP_RIGHT_READ));
    assert!(!scope.allows_job_scope(SVC_TIER_T2_ELEVATED, KERN_CAP_RIGHT_READ));
    assert!(!scope.allows_job_scope(SVC_TIER_T1_REVERSIBLE, KERN_CAP_RIGHT_WRITE));
}
