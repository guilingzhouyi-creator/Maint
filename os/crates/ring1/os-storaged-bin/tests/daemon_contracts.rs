//! Contract tests for isolated Ring 1 Storage Daemon (`os-storaged-bin`).

use os_abi::storage_fs_abi::StorageEntryKind;
use os_storaged_bin::{STORAGED_DEFAULT_POOL_UUID, StorageDaemonService};
use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

#[test]
fn storaged_service_tracks_entries_growth_and_serializes_journal() {
    let mut svc = Box::new(StorageDaemonService::ZERO);
    assert!(!svc.initialized);
    svc.init_zeroed(STORAGED_DEFAULT_POOL_UUID);
    assert!(svc.initialized);

    let before = svc.health_digest();
    assert!(before.catalog_live_entries >= 1);

    let eid = svc.create_entry_tracked(
        CATALOG_ROOT_ENTRY_ID,
        "telemetry.bin",
        StorageEntryKind::Object,
        4096,
        10,
    );
    assert!(eid.is_ok());
    svc.step_tick(11);

    let after = svc.health_digest();
    assert_eq!(after.catalog_live_entries, before.catalog_live_entries + 1);
    assert_eq!(after.service_ticks, 1);

    // Invalid empty name MUST fail-closed.
    assert!(
        svc.create_entry_tracked(CATALOG_ROOT_ENTRY_ID, "", StorageEntryKind::Object, 1, 12)
            .is_err()
    );

    let mut journal = [0u8; 4096];
    let written = svc.serialize_journal(&mut journal);
    assert!(matches!(written, Ok(n) if n > 0));
}
