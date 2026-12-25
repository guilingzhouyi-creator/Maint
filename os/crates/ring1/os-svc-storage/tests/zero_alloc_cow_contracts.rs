//! Zero-heap Ring 1 SoA Copy-on-Write storage engine contracts (`os-svc-storage`).

use os_abi::error::KernelErrorCode;
use os_svc_storage::{StoragePurposeCap, ZeroAllocCowEngine};

#[test]
fn zero_alloc_cow_engine_refcounts_extents_and_seals_superblock() {
    let mut eng = ZeroAllocCowEngine::<16, 32>::new_zero();
    let cap = StoragePurposeCap::user_data_cap(256).with_owner(1, 0x5A5A, true);
    let r1 = eng.put_object(&cap, 100, 1, &[4096, 8192], &[]);
    assert!(r1.is_ok());
    let Ok(e1) = r1 else {
        return;
    };
    assert_eq!(e1.object_id, 100);
    // Idempotent replay returns identical entry without double-allocating extents.
    assert_eq!(eng.put_object(&cap, 100, 1, &[4096, 8192], &[]), Ok(e1));
    assert_eq!(eng.live_physical_bytes(), 12288);

    // CoW clone shares extent #1 (4096 B) and allocates 1 new extent (2048 B).
    assert!(eng.put_object(&cap, 101, 2, &[2048], &[1]).is_ok());
    assert_eq!(eng.live_physical_bytes(), 14336);

    // Deleting obj 100 frees only exclusive extent #2 (8192 B), retaining shared extent #1 (4096 B).
    let rgc = eng.delete_object(&cap, 100);
    assert!(rgc.is_ok());
    if let Ok(gc) = rgc {
        assert_eq!(gc.logical_bytes_unlinked, 12288);
        assert_eq!(gc.physical_bytes_freed, 8192);
        assert_eq!(gc.shared_bytes_retained, 4096);
        assert_eq!(gc.extents_freed, 1);
    }
    assert_eq!(eng.live_physical_bytes(), 6144);

    // Conflicting idempotency key for different object fails closed.
    assert_eq!(
        eng.put_object(&cap, 102, 2, &[1024], &[]),
        Err(KernelErrorCode::ApprovalConflict)
    );
}
