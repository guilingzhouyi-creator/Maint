//! System-governed `GovernedZoneTreasury` & `ShardedSlabCore` pressure/quota contracts.

use os_abi::error::KernelErrorCode;
use os_abi::ports::MemoryPressureLevel;
use os_alloc::{
    ArenaTag, DomainTreasuryPort, GovernedZoneTreasury, SLAB_PAGE_BYTES, ShardedSlabCore,
};

#[test]
fn governed_zone_treasury_enforces_soft_hard_quotas_and_pressure_backpressure() {
    let mut t = GovernedZoneTreasury::new(0x0040_0000, SLAB_PAGE_BYTES as u64, 2, 4);
    let r0 = t.commit_slab_page();
    let r1 = t.commit_slab_page();
    assert!(r0.is_ok() && r1.is_ok());
    let (Ok(p0), Ok(p1)) = (r0, r1) else {
        return;
    };
    assert_eq!(t.committed_pages(), 2);
    assert!(!t.should_trim());

    // Elevated pressure blocks growth beyond soft quota (2).
    t.set_pressure(MemoryPressureLevel::Elevated);
    assert!(t.should_trim());
    assert_eq!(t.commit_slab_page(), Err(KernelErrorCode::BudgetExhausted));
    assert_eq!(t.pressure_rejects(), 1);

    // Normal pressure permits up to hard quota (4).
    t.set_pressure(MemoryPressureLevel::Normal);
    let r2 = t.commit_slab_page();
    assert!(r2.is_ok());
    let Ok(p2) = r2 else {
        return;
    };
    assert!(t.should_trim());

    // Critical pressure blocks all new commits immediately.
    t.set_pressure(MemoryPressureLevel::Critical);
    assert_eq!(t.commit_slab_page(), Err(KernelErrorCode::BudgetExhausted));

    // Decommit returns slots cleanly and rejects double-free.
    assert!(t.decommit_slab_page(p1).is_ok());
    assert_eq!(
        t.decommit_slab_page(p1),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(t.decommit_slab_page(p0).is_ok());
    assert!(t.decommit_slab_page(p2).is_ok());
    assert_eq!(t.committed_pages(), 0);
    assert_eq!(t.total_decommits(), 3);
}

#[test]
fn sharded_slab_core_operates_under_governed_zone_treasury() {
    let mut t = GovernedZoneTreasury::new(0x0080_0000, SLAB_PAGE_BYTES as u64, 4, 8);
    let mut core = ShardedSlabCore::<8, 64>::new(1);
    let r1 = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut t);
    let r2 = core.alloc_local(1, ArenaTag::WIRE_PROTO, 64, 8, &mut t);
    assert!(r1.is_ok() && r2.is_ok());
    if let (Ok(h1), Ok(h2)) = (r1, r2) {
        assert_ne!(h1.page_idx, h2.page_idx); // SLAB_NO_MERGE preserved
        assert!(core.verify_no_merge_invariant());
        assert!(core.free(1, h1, &mut t).is_ok());
        assert!(core.free(1, h2, &mut t).is_ok());
    }
}
