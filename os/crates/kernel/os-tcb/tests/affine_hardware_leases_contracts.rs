//! Contract tests verifying affine hardware leases (`PassthroughDoorbellToken`,
//! `SurfaceLeaseToken`) enforce explicit consumption and zero-panic leak accounting.

use os_abi::error::KernelErrorCode;
use os_tcb::objects::{
    PassthroughDoorbellToken, SurfaceLeaseToken, unreleased_doorbell_drops,
    unreleased_surface_lease_drops,
};

#[test]
fn passthrough_doorbell_and_surface_leases_enforce_validation_and_leak_accounting() {
    assert_eq!(
        PassthroughDoorbellToken::issue(0x0100, 0, 0x4000).err(),
        Some(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        PassthroughDoorbellToken::issue(0x0100, 7, 0x4001).err(),
        Some(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        SurfaceLeaseToken::issue(0, 1, 1).err(),
        Some(KernelErrorCode::InvalidField)
    );

    let db_before = unreleased_doorbell_drops();
    let sf_before = unreleased_surface_lease_drops();

    let db_res = PassthroughDoorbellToken::issue(0x0208, 42, 0x80_0000);
    assert!(db_res.is_ok());
    if let Ok(db) = db_res {
        assert_eq!(db.device_bdf(), 0x0208);
        assert_eq!(db.pasid(), 42);
        assert_eq!(db.doorbell_va(), 0x80_0000);
        assert_eq!(db.quiesce_and_release(), (0x0208, 42, 0x80_0000));
    }
    assert_eq!(unreleased_doorbell_drops(), db_before);

    let sf_res = SurfaceLeaseToken::issue(9, 100, 3);
    assert!(sf_res.is_ok());
    if let Ok(sf) = sf_res {
        assert_eq!(sf.surface_id(), 9);
        assert_eq!(sf.owner_domain_id(), 100);
        assert_eq!(sf.generation(), 3);
        assert_eq!(sf.revoke_and_reclaim(), (9, 100, 3));
    }
    assert_eq!(unreleased_surface_lease_drops(), sf_before);

    // Dropping without consuming records deterministic leak telemetry without panicking.
    let leaked_db = PassthroughDoorbellToken::issue(0x0300, 99, 0x90_0000).ok();
    drop(leaked_db);
    assert_eq!(unreleased_doorbell_drops(), db_before + 1);

    let leaked_sf = SurfaceLeaseToken::issue(10, 101, 4).ok();
    drop(leaked_sf);
    assert_eq!(unreleased_surface_lease_drops(), sf_before + 1);
}

#[test]
fn atomic_context_guard_blocks_sleep_and_tlb_shootdown_lease_enforces_ack() {
    use os_tcb::objects::{
        AtomicContextGuard, TlbShootdownLease, assert_may_block, atomic_block_violations,
        atomic_context_depth, is_in_atomic_context, quarantined_tlb_leases,
        unacked_tlb_lease_drops,
    };

    assert!(!is_in_atomic_context());
    assert_eq!(atomic_context_depth(), 0);
    assert!(assert_may_block().is_ok());

    let v_before = atomic_block_violations();
    {
        let _g1 = AtomicContextGuard::enter();
        assert!(is_in_atomic_context());
        assert_eq!(atomic_context_depth(), 1);
        assert_eq!(assert_may_block(), Err(KernelErrorCode::Busy));
        {
            let _g2 = AtomicContextGuard::enter();
            assert_eq!(atomic_context_depth(), 2);
            assert_eq!(assert_may_block(), Err(KernelErrorCode::Busy));
        }
        assert_eq!(atomic_context_depth(), 1);
        assert!(is_in_atomic_context());
    }
    assert_eq!(atomic_context_depth(), 0);
    assert!(!is_in_atomic_context());
    assert!(assert_may_block().is_ok());
    assert_eq!(atomic_block_violations(), v_before + 2);

    // Reject unaligned or zero frame address.
    assert_eq!(
        TlbShootdownLease::issue(0, 0b10).err(),
        Some(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        TlbShootdownLease::issue(0x4001, 0b10).err(),
        Some(KernelErrorCode::InvalidField)
    );

    // Must not release while remote CPU bits remain pending.
    let lease = TlbShootdownLease::issue(0x20_0000, 0b110).ok();
    assert!(lease.is_some());
    if let Some(mut l) = lease {
        assert_eq!(l.frame_phys(), 0x20_0000);
        assert_eq!(l.pending_cpu_mask(), 0b110);
        assert!(l.ack_remote_cpu(1).is_ok());
        assert_eq!(l.pending_cpu_mask(), 0b100);
        let Err((mut l, err)) = l.release_after_ack() else {
            return;
        };
        assert_eq!(err, KernelErrorCode::Busy);
        assert!(l.ack_remote_cpu(2).is_ok());
        assert_eq!(l.release_after_ack().ok(), Some(0x20_0000));
    }

    // Timeout path quarantines cleanly without incrementing drop-leak counter.
    let q_before = quarantined_tlb_leases();
    let d_before = unacked_tlb_lease_drops();
    if let Ok(timeout_lease) = TlbShootdownLease::issue(0x30_0000, 0b1000) {
        assert_eq!(timeout_lease.quarantine_on_timeout(), (0x30_0000, 0b1000));
    }
    assert_eq!(quarantined_tlb_leases(), q_before + 1);
    assert_eq!(unacked_tlb_lease_drops(), d_before);

    // Dropping without ack/quarantine increments leak counter deterministically.
    let leaked = TlbShootdownLease::issue(0x40_0000, 0b10).ok();
    drop(leaked);
    assert_eq!(unacked_tlb_lease_drops(), d_before + 1);
}
