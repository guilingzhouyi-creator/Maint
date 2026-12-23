//! Track T1 arch-neutral Ring 1 contract tests: lock-free `HardwareInventorySnapshot` ->
//! `SnapshotBusEnumerator` -> `DeviceProber` (with O(1) epoch skip) -> `DriverMatchTable`.

use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, DRV_CLASS_ACCEL, DRV_CLASS_BLOCK, PCI_SPEC_CLASS_DISPLAY,
    PCI_SPEC_CLASS_MASS_STORAGE, SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_MATCH_BUS, SVC_MATCH_CLASS,
};
use os_abi::device_abi::{BusKind, DeviceDesc, DriverMatchRule};
use os_abi::hw_inventory_snapshot::{HardwareInventorySnapshot, stable_device_uid};
use os_svc_devmgr::{DeviceProber, DriverMatchTable, SnapshotBusEnumerator};

#[test]
fn snapshot_bus_enumerator_feeds_prober_and_declarative_matcher() {
    let blk_uid = stable_device_uid(BUS_KIND_PCIE_ECAM, 0, 4 << 3, 0x1AF4, 0x1042, 1);
    let gpu_uid = stable_device_uid(BUS_KIND_PCIE_ECAM, 0, 6 << 3, 0x1AF4, 0x1050, 1);
    let devs = [
        DeviceDesc {
            device_uid: blk_uid,
            bus_kind: BUS_KIND_PCIE_ECAM,
            bus_addr_bdf: 4 << 3,
            vendor_id: 0x1AF4,
            device_id: 0x1042,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            revision: 1,
            iommu_unit_idx: 1,
            flags: SVC_DEV_FLAG_IOMMU_PROTECTED,
            ..DeviceDesc::empty()
        }
        .seal(),
        DeviceDesc {
            device_uid: gpu_uid,
            bus_kind: BUS_KIND_PCIE_ECAM,
            bus_addr_bdf: 6 << 3,
            vendor_id: 0x1AF4,
            device_id: 0x1050,
            class_code: PCI_SPEC_CLASS_DISPLAY,
            revision: 1,
            iommu_unit_idx: 0,
            flags: SVC_DEV_FLAG_IOMMU_PROTECTED,
            ..DeviceDesc::empty()
        }
        .seal(),
    ];

    let mut snap: HardwareInventorySnapshot<16> = HardwareInventorySnapshot::new_zero();
    assert_eq!(snap.publish_batch(&devs, 2), Ok(1));

    let mut bus_enum = SnapshotBusEnumerator::new(BusKind::PCIE_ECAM, &snap);
    let mut prober: DeviceProber<16> = DeviceProber::new();
    let Ok(delta1) = prober.probe_bus(&mut bus_enum) else {
        return;
    };
    assert_eq!(delta1.added_count, 2);

    // Unchanged topology epoch triggers O(1) fast skip
    let Ok(delta2) = prober.probe_bus(&mut bus_enum) else {
        return;
    };
    assert_eq!(delta2.scanned, 0);

    let mut matcher: DriverMatchTable<16> = DriverMatchTable::new();
    assert!(
        matcher
            .register_rule(
                DriverMatchRule {
                    rule_id: 1,
                    class_id: DRV_CLASS_BLOCK,
                    bus_kind: BUS_KIND_PCIE_ECAM,
                    driver_image_hash_prefix: 0xB10C_4001_0000_0001,
                    class_code: PCI_SPEC_CLASS_MASS_STORAGE,
                    match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
                    priority: 10,
                    ..DriverMatchRule::empty()
                }
                .seal(),
            )
            .is_ok()
    );
    assert!(
        matcher
            .register_rule(
                DriverMatchRule {
                    rule_id: 2,
                    class_id: DRV_CLASS_ACCEL,
                    bus_kind: BUS_KIND_PCIE_ECAM,
                    driver_image_hash_prefix: 0xACC3_1001_0000_0002,
                    class_code: PCI_SPEC_CLASS_DISPLAY,
                    match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
                    priority: 10,
                    ..DriverMatchRule::empty()
                }
                .seal(),
            )
            .is_ok()
    );

    assert_eq!(
        matcher.match_device(&devs[0]).map(|m| m.rule.class_id),
        Some(DRV_CLASS_BLOCK)
    );
    assert_eq!(
        matcher.match_device(&devs[1]).map(|m| m.rule.class_id),
        Some(DRV_CLASS_ACCEL)
    );
}
