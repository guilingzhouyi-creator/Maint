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
