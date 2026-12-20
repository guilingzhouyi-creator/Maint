//! Contract tests for `DiskStorageQueryService` (`disk.list`, `storage.pool.inspect`, `storage.growth`).

use os_svc_storage::storage_pool::{BlockMediaProfileId, NativeStoragePool};
use os_svc_storage::{DiskStorageQueryService, StorageGrowthAttributionEntry};

#[test]
fn disk_list_pool_inspect_and_growth_attribution_export_live_tables() {
    let mut pool: NativeStoragePool<4, 8, 8> = NativeStoragePool::new();
    assert!(
        pool.attach_device(1, 1, BlockMediaProfileId::ZNS_ZONE, 1024)
            .is_ok()
    );
    assert!(
        pool.attach_device(2, 2, BlockMediaProfileId::FDP_HINTED, 2048)
            .is_ok()
    );

    let disks = DiskStorageQueryService::query_disk_list(&pool);
    assert_eq!(disks.row_count, 2);
    let inspect = DiskStorageQueryService::query_pool_inspect(&pool);
    assert_eq!(inspect.row_count, 6);

    let growth = DiskStorageQueryService::query_storage_growth(
        &[
            StorageGrowthAttributionEntry {
                owner_domain_id: 5,
                purpose_label: "cache.build",
                added_bytes: 8 * 1024 * 1024,
                freed_bytes: 2 * 1024 * 1024,
                retained_ref_bytes: 6 * 1024 * 1024,
                attributed: true,
            },
            StorageGrowthAttributionEntry {
                owner_domain_id: 0,
                purpose_label: "residual",
                added_bytes: 4096,
                freed_bytes: 0,
                retained_ref_bytes: 4096,
                attributed: false,
            },
        ],
        72,
    );
    assert_eq!(growth.row_count, 3);
}
