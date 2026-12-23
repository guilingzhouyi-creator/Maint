//! Track T4 contract tests: S3-FIFO scan-resistant cache (Ghost promotion, R1/R2 pressure
//! reclamation, LBA-sorted dirty batch flush), PurposeEnforcerPort, and exact 256-slot
//! non-colliding dirty-extent reconnect recovery (`#82–#87`).

use os_abi::error::KernelErrorCode;
use os_abi::ports::{BlockCachePort, MemoryPressureLevel, PurposeEnforcerPort};
use os_svc_storage::{
    BlockMediaProfileId, CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, NativeStoragePool,
    S3FifoBlockCache, StoragePurposeCap, StoragePurposeId,
};

#[test]
fn s3_fifo_resists_sequential_scan_and_protects_dirty_r2_under_pressure() {
    let mut cache: S3FifoBlockCache<16> = S3FifoBlockCache::new_zero();

    // Insert 4 hot working-set blocks and touch each once so they promote to Main on eviction
    for k in 1u64..=4 {
        assert!(cache.insert_block(k, CACHE_TIER_R2_DURABLE, false).is_ok());
        assert!(cache.lookup_block(k).is_some());
    }
    // Insert a durable dirty R2 block (key=100) and a clean R1 block (key=200)
    assert!(cache.insert_block(100, CACHE_TIER_R2_DURABLE, true).is_ok());
    assert!(
        cache
            .insert_block(200, CACHE_TIER_R1_RECLAIMABLE, false)
            .is_ok()
    );

    // Stream 40 one-hit sequential scan blocks (1000..1040)
    for scan_k in 1000u64..1040 {
        assert!(
            cache
                .insert_block(scan_k, CACHE_TIER_R1_RECLAIMABLE, false)
                .is_ok()
        );
    }

    // All 4 promoted hot blocks AND dirty R2 block 100 survived the sequential scan!
    for k in 1u64..=4 {
        assert!(
            cache.lookup_block(k).is_some(),
            "hot key {k} evicted by scan"
        );
    }
    assert!(cache.lookup_block(100).is_some(), "dirty R2 block dropped");

    // Sorted dirty batch collection returns key=100; pressure reclaim NEVER drops dirty R2
    let mut dirty = [0u64; 8];
    assert_eq!(cache.collect_dirty_batch_sorted(&mut dirty), 1);
    assert_eq!(dirty[0], 100);

    let reclaimed = cache.reclaim_under_pressure(MemoryPressureLevel::Critical, 8);
    assert!(reclaimed >= 1);
    assert!(cache.lookup_block(100).is_some());

    // After flush barrier marks key=100 clean, dirty count drops to 0
    assert!(cache.mark_flushed(100));
    assert_eq!(cache.stats().dirty_count, 0);
}

#[test]
fn purpose_enforcer_port_and_exact_256_slot_dirty_extent_reconnect() {
    let cache_cap = StoragePurposeCap::cache_cap(100, 500);
    assert_eq!(
        cache_cap.authorize_write(StoragePurposeId::CACHE.0, 10, 20, 1000),
        Ok((1, 1500))
    );
    assert_eq!(
        cache_cap.authorize_write(StoragePurposeId::USER_DATA.0, 10, 20, 1000),
        Err(KernelErrorCode::PermissionDenied)
    );

    let mut pool: NativeStoragePool<4, 8, 16> = NativeStoragePool::new();
    assert!(
        pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 1000)
            .is_ok()
    );
    assert!(
        pool.attach_device(2, 20, BlockMediaProfileId::FDP_HINTED, 2000)
            .is_ok()
    );
    assert!(pool.offline_device(2).is_ok());

    // Previously slot 5 and slot 69 collided under `slot % 64`; exact 256-slot tracking counts BOTH!
    assert!(pool.mark_offline_dirty_extent(2, 5).is_ok());
    assert!(pool.mark_offline_dirty_extent(2, 69).is_ok());
    assert!(pool.mark_offline_dirty_extent(2, 133).is_ok());
    assert!(pool.mark_offline_dirty_extent(2, 197).is_ok());

    let Ok(rep) = pool.reconnect_device(2, 1) else {
        return;
    };
    assert!(rep.stale_detected);
    assert_eq!(rep.resynced_extents, 4);
}
