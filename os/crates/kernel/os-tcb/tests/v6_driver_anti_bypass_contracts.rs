//! Stage V4 Ring 0 anti-bypass hardware registration contracts:
//! verifies `DriverAuthorityTable::register_driver_admitted` rejects non-broker realms,
//! stale policy epochs, unmeasured images, and duplicate non-PCIe `device_uid` claims (`pcie_bdf == 0`).

use os_abi::arch_port::{ArchStub, IommuDomainId};
use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::{
    BUS_KIND_USB_XHCI_HID, KERN_CAP_FLAG_LIVE, KERN_OBJ_NOTIFICATION, KERN_OBJ_SHM_RING,
};
use os_abi::driver_grant::DriverGrantBundleV2;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_tcb::cspace::{CapEntry, CapSpace};
use os_tcb::objects::{DriverAuthorityTable, IommuDomain};

fn make_cap(cap_id: u32, kind: u16, owner_domain_id: u32) -> CapEntry {
    CapEntry {
        cap_id,
        generation: 1,
        kind,
        owner_domain_id,
        rights: rights_mask_allowed_for_kind(kind).unwrap_or(0),
        object_ref: u64::from(cap_id),
        badge: u64::from(cap_id),
        flags: KERN_CAP_FLAG_LIVE,
        parent_cap_id: 0,
        parent_generation: 0,
        revocation_epoch: 0,
        uri_sha256_prefix: 0,
    }
}

fn make_non_pcie_bundle(
    dom: u32,
    gen_num: u32,
    shm_slot: u32,
    notif_slot: u32,
) -> DriverGrantBundleV2 {
    DriverGrantBundleV2 {
        magic: 0,
        abi_version: 0,
        pcie_bdf: 0,
        driver_domain_id: dom,
        driver_generation: gen_num,
        acs_group_id: 0,
        irq_line: 0,
        bus_kind: BUS_KIND_USB_XHCI_HID,
        irq_signal_bit: 0,
        grant_flags: 0,
        mmio_bar_phys: 0,
        mmio_bar_len: 0,
        iommu_domain_id: 0,
        dma_budget_bytes: 0,
        bar_cap_slot: 0,
        bar_cap_gen: 0,
        irq_cap_slot: 0,
        irq_cap_gen: 0,
        iommu_cap_slot: 0,
        iommu_cap_gen: 0,
        shm_cap_slot: shm_slot,
        notif_cap_slot: notif_slot,
        reserved1: 0,
        bundle_crc32c: 0,
    }
    .new_sealed()
}

#[test]
fn register_driver_admitted_blocks_bypass_and_enforces_all_bus_uid_exclusivity() {
    let mut cs: CapSpace<16, 4> = CapSpace::new();
    let shm1 = cs
        .install_root(make_cap(1, KERN_OBJ_SHM_RING, 100))
        .map_or(0, |c| c.cap_id);
    let ntf1 = cs
        .install_root(make_cap(2, KERN_OBJ_NOTIFICATION, 100))
        .map_or(0, |c| c.cap_id);
    let shm2 = cs
        .install_root(make_cap(3, KERN_OBJ_SHM_RING, 200))
        .map_or(0, |c| c.cap_id);
    let ntf2 = cs
        .install_root(make_cap(4, KERN_OBJ_NOTIFICATION, 200))
        .map_or(0, |c| c.cap_id);

    let b1 = make_non_pcie_bundle(100, 1, shm1, ntf1);
    let b2 = make_non_pcie_bundle(200, 1, shm2, ntf2);
    let mut tbl: DriverAuthorityTable<8> = DriverAuthorityTable::new();
    assert!(tbl.set_min_policy_epoch(5).is_ok());
    assert_eq!(
        tbl.set_min_policy_epoch(4),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // 1. Non-broker realms (Ring 2 UserSession / DriverHost) cannot self-register hardware!
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::UserSession,
            0x301,
            0xDEAD,
            5,
            &b1,
            0,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        tbl.register_driver_admitted(ProcessRealm::DriverHost, 0x301, 0xDEAD, 5, &b1, 0, &cs, &[]),
        Err(KernelErrorCode::PermissionDenied)
    );
    // 2. Zero uid / zero hash / stale policy epoch all fail closed.
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0,
            0xDEAD,
            5,
            &b1,
            0,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0,
            5,
            &b1,
            0,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0xDEAD,
            4,
            &b1,
            0,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // 3. Valid GovernanceControl admission binds non-PCIe Mouse #1 (`device_uid = 0x301`, `pcie_bdf = 0`).
    assert!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0xBEEF,
            5,
            &b1,
            0,
            &cs,
            &[]
        )
        .is_ok()
    );
    assert_eq!(tbl.owner_for_device(0x301), Some(100));

    // 4. Duplicate claim on same non-PCIe `device_uid = 0x301` by another driver MUST fail closed!
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0xCAFE,
            5,
            &b2,
            1,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::ProviderConflict)
    );

    // 5. Distinct `device_uid = 0x302` (Mouse #2) binds cleanly alongside Mouse #1!
    assert!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x302,
            0xCAFE,
            5,
            &b2,
            1,
            &cs,
            &[]
        )
        .is_ok()
    );
    assert_eq!(tbl.owner_for_device(0x302), Some(200));

    // 6. Quarantine Mouse #1 releases `device_uid = 0x301` for clean re-admission on higher generation.
    let mut arch = ArchStub;
    let mut iommu: IommuDomain<ArchStub, 4> = IommuDomain::new(IommuDomainId(1), 100, ArchStub);
    assert!(
        tbl.quarantine_driver(100, &mut cs, &mut iommu, &mut arch)
            .is_ok()
    );
    assert_eq!(tbl.owner_for_device(0x301), None);
    // Re-admission with stale generation (<= bumped quarantine generation 2) fails closed; gen 3 succeeds!
    let b1_stale = make_non_pcie_bundle(100, 2, shm1, ntf1);
    assert_eq!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0xBEEF,
            5,
            &b1_stale,
            0,
            &cs,
            &[]
        ),
        Err(KernelErrorCode::InvalidGeneration)
    );
    let b1_gen3 = make_non_pcie_bundle(100, 3, shm1, ntf1);
    assert!(
        tbl.register_driver_admitted(
            ProcessRealm::GovernanceControl,
            0x301,
            0xBEEF,
            5,
            &b1_gen3,
            0,
            &cs,
            &[]
        )
        .is_ok()
    );
}
