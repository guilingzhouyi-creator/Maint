//! Contracts for Native Asymmetric Storage Pool (power loss + disk reconnect + ZNS/FDP),
//! File/Disk Manager capability separation, and read-only Legacy FAT projection.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_storage::storage_pool::{
    BlockMediaProfileId, NativeStoragePool, PowerCutPoint, StorageClass, StorageCommitSpec,
};
use os_svc_storage::storage_views::{
    LegacyFatVolume, STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE,
    STORAGE_CAP_DESTRUCTIVE_FORMAT, STORAGE_CAP_POOL_ADMIN, STORAGE_CAP_POOL_INSPECT,
    STORAGE_CAP_SNAPSHOT, StorageControlBus,
};

#[test]
fn asymmetric_pool_power_loss_reconnect_zns_fdp_views_and_fat() {
    let mut pool: NativeStoragePool<4, 8, 16> = NativeStoragePool::new();
    assert!(
        pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 1000)
            .is_ok()
    );
    let cap1 = pool.capacity_summary();
    assert_eq!(cap1.r2_dual_capacity_blocks, 0);
    assert_eq!(cap1.r1_single_capacity_blocks, 1000);
    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(1),
            ObjectVersion(0),
            StorageClass::R2Dual,
            [1; 32],
            10,
        ),
        Err(KernelErrorCode::Unsupported)
    );

    assert!(
        pool.attach_device(2, 20, BlockMediaProfileId::ZNS_ZONE, 512)
            .is_ok()
    );
    let cap2 = pool.capacity_summary();
    assert_eq!(cap2.online_fault_domains, 2);
    assert_eq!(cap2.r2_dual_capacity_blocks, 512);
    assert_eq!(cap2.r1_single_capacity_blocks, 488);

    assert!(pool.write_device_extent(2, 0, 8, None).is_ok());
    assert_eq!(
        pool.write_device_extent(2, 0, 4, None),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(
        pool.attach_device(3, 30, BlockMediaProfileId::FDP_HINTED, 256)
            .is_ok()
    );
    assert!(pool.write_device_extent(3, 16, 4, Some(7)).is_ok());

    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(7),
            ObjectVersion(0),
            StorageClass::R2Dual,
            [0xAA; 32],
            8,
        ),
        Ok((ObjectVersion(0), ObjectVersion(1)))
    );
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xBB; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::AfterDataBeforeCommitLog)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(1))
    );
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xCC; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::TornCommitLogTail)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(1));
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(1))
    );
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(7),
                expected_version: ObjectVersion(1),
                storage_class: StorageClass::R2Dual,
                content_hash: [0xDD; 32],
                size_blocks: 8,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(PowerCutPoint::AfterCommitLogBeforeMetadata)
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(2));
    assert_eq!(
        pool.get_object(ObjectId(7)).map(|o| o.version),
        Some(ObjectVersion(2))
    );
    assert_eq!(pool.fence_writer_epoch(), Ok(2));
    assert_eq!(
        pool.commit_object_version(
            1,
            ObjectId(7),
            ObjectVersion(2),
            StorageClass::R2Dual,
            [0xEE; 32],
            8,
        ),
        Err(KernelErrorCode::StalePolicyEpoch)
    );

    assert!(pool.offline_device(2).is_ok());
    assert!(pool.capacity_summary().degraded);
    assert!(pool.mark_offline_dirty_extent(2, 9).is_ok());
    let Ok(report) = pool.reconnect_device(2, 1) else {
        std::process::exit(101);
    };
    assert!(report.stale_detected);
    assert_eq!(report.new_gen_epoch, 2);
    assert!(report.resynced_extents >= 2);
    assert!(!pool.capacity_summary().degraded);

    let file_caps = STORAGE_CAP_CONTENT_READ | STORAGE_CAP_CONTENT_WRITE | STORAGE_CAP_SNAPSHOT;
    assert!(StorageControlBus::file_read_meta(&pool, file_caps, ObjectId(7)).is_ok());
    assert_eq!(
        StorageControlBus::file_snapshot(&mut pool, file_caps, ObjectId(7)),
        Ok(1)
    );
    assert_eq!(
        StorageControlBus::disk_pool_inspect(&pool, file_caps),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        StorageControlBus::disk_format(&mut pool, file_caps, Some(1), 2),
        Err(KernelErrorCode::PermissionDenied)
    );
    let admin_caps =
        STORAGE_CAP_POOL_INSPECT | STORAGE_CAP_POOL_ADMIN | STORAGE_CAP_DESTRUCTIVE_FORMAT;
    assert!(StorageControlBus::disk_pool_inspect(&pool, admin_caps).is_ok());
    assert_eq!(
        StorageControlBus::disk_format(&mut pool, admin_caps, None, 2),
        Err(KernelErrorCode::ApprovalRequired)
    );
    assert!(StorageControlBus::disk_format(&mut pool, admin_caps, Some(55), 2).is_ok());

    let bad_bpb = [0u8; 512];
    assert_eq!(
        LegacyFatVolume::mount_readonly(&bad_bpb),
        Err(KernelErrorCode::InvalidMagic)
    );
    let mut bpb = [0u8; 512];
    bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
    bpb[13] = 8;
    bpb[16] = 2;
    bpb[19..21].copy_from_slice(&2048u16.to_le_bytes());
    bpb[43..54].copy_from_slice(b"BACKUP_FAT ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;
    let Ok(fat) = LegacyFatVolume::mount_readonly(&bpb) else {
        std::process::exit(101);
    };
    let caps = fat.capabilities();
    assert!(caps.read_only && !caps.supports_cas_versions && !caps.supports_snapshots);
    assert!(fat.validate_projected_path("docs/readme.txt").is_ok());
    assert_eq!(
        fat.validate_projected_path("../secret.txt"),
        Err(KernelErrorCode::InvalidUri)
    );
    assert_eq!(
        fat.write_denied("docs/readme.txt"),
        Err(KernelErrorCode::PermissionDenied)
    );
}
