//! GPU/Accelerator PASID queue grant, single-page doorbell BAR isolation, zero-syscall
//! TimelineFence, VRAM DMA budget, and atomic quarantine contracts.

use os_abi::accel_grant::{AccelQueueGrant, TimelineFence};
use os_abi::constants::{
    ABI_ACCEL_GRANT_MAGIC, ABI_MAX_PASID, ABI_VERSION, KERN_CAP_FLAG_LIVE, KERN_CAP_RIGHT_MAP,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_OBJ_DEVICE, KERN_OBJ_FRAME,
    KERN_OBJ_IOMMU_DOMAIN,
};
use os_abi::error::KernelErrorCode;
use os_tcb::cspace::{CapEntry, CapSpace, NO_CAP};
use os_tcb::objects::AccelAuthorityTable;

fn install_cap(
    cs: &mut CapSpace<64, 64>,
    owner_domain_id: u32,
    kind: u16,
    obj_ref: u64,
) -> (u32, u32) {
    let Ok(c) = cs.install_root(CapEntry {
        cap_id: NO_CAP,
        generation: 0,
        kind,
        owner_domain_id,
        rights: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE | KERN_CAP_RIGHT_MAP,
        flags: KERN_CAP_FLAG_LIVE,
        badge: u64::from(owner_domain_id),
        object_ref: obj_ref,
        parent_cap_id: NO_CAP,
        parent_generation: 0,
        revocation_epoch: 1,
        uri_sha256_prefix: 0,
    }) else {
        std::process::exit(101);
    };
    (c.cap_id, c.generation)
}

#[test]
fn accel_pasid_single_page_doorbell_and_atomic_quarantine_contracts() {
    assert_eq!(core::mem::size_of::<AccelQueueGrant>(), 96);
    assert_eq!(core::mem::size_of::<TimelineFence>(), 64);

    let mut cs: CapSpace<64, 64> = CapSpace::new();
    let (db1_s, db1_g) = install_cap(&mut cs, 10, KERN_OBJ_DEVICE, 0xFE00_1000);
    let (io1_s, io1_g) = install_cap(&mut cs, 10, KERN_OBJ_IOMMU_DOMAIN, 1);
    let (fn1_s, fn1_g) = install_cap(&mut cs, 10, KERN_OBJ_FRAME, 0x8000_1000);

    let grant1 = AccelQueueGrant {
        magic: ABI_ACCEL_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0300,
        owner_domain_id: 10,
        queue_generation: 1,
        pasid: 0x0001_0001,
        accel_domain_id: 1,
        doorbell_bar_phys: 0xFE00_1000,
        fence_page_phys: 0x8000_1000,
        cmd_ring_iova: 0x4000_0000,
        cmd_ring_len: 64 * 4096,
        vram_dma_budget_bytes: 16 * 1024 * 1024,
        doorbell_cap_slot: db1_s,
        doorbell_cap_gen: db1_g,
        iommu_cap_slot: io1_s,
        iommu_cap_gen: io1_g,
        fence_cap_slot: fn1_s,
        fence_cap_gen: fn1_g,
        reserved0: 0,
        grant_crc32c: 0,
    }
    .new_sealed();
    assert_eq!(grant1.validate(), Ok(()));
    let wire = grant1.to_le_bytes();
    assert_eq!(AccelQueueGrant::from_le_bytes(&wire), grant1);

    // Out-of-range 21-bit PASID fails closed.
    let bad_pasid = AccelQueueGrant {
        pasid: ABI_MAX_PASID + 1,
        ..grant1
    }
    .new_sealed();
    assert_eq!(bad_pasid.validate(), Err(KernelErrorCode::InvalidField));

    let mut tbl: AccelAuthorityTable<16> = AccelAuthorityTable::new();
    // Kernel reserved range overlap fails closed.
    assert_eq!(
        tbl.register_accel_queue(&grant1, &cs, &[(0xFE00_0000, 0x2000)]),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        tbl.register_accel_queue(&grant1, &cs, &[(0x1000, 0x1000)]),
        Ok(0)
    );
    assert_eq!(tbl.live_count(), 1);

    // Second tenant: duplicate PASID or overlapping doorbell BAR MUST fail closed.
    let (db2_s, db2_g) = install_cap(&mut cs, 20, KERN_OBJ_DEVICE, 0xFE00_2000);
    let (io2_s, io2_g) = install_cap(&mut cs, 20, KERN_OBJ_IOMMU_DOMAIN, 2);
    let (fn2_s, fn2_g) = install_cap(&mut cs, 20, KERN_OBJ_FRAME, 0x8000_2000);
    let dup_pasid = AccelQueueGrant {
        owner_domain_id: 20,
        doorbell_bar_phys: 0xFE00_2000,
        fence_page_phys: 0x8000_2000,
        doorbell_cap_slot: db2_s,
        doorbell_cap_gen: db2_g,
        iommu_cap_slot: io2_s,
        iommu_cap_gen: io2_g,
        fence_cap_slot: fn2_s,
        fence_cap_gen: fn2_g,
        ..grant1
    }
    .new_sealed();
    assert_eq!(
        tbl.register_accel_queue(&dup_pasid, &cs, &[]),
        Err(KernelErrorCode::ProviderConflict)
    );
    let overlap_db = AccelQueueGrant {
        pasid: 0x0001_0002,
        doorbell_bar_phys: 0xFE00_1000,
        ..dup_pasid
    }
    .new_sealed();
    assert_eq!(
        tbl.register_accel_queue(&overlap_db, &cs, &[]),
        Err(KernelErrorCode::PermissionDenied)
    );

    // VRAM DMA budget enforcement.
    assert_eq!(
        tbl.authorize_vram_dma(grant1.pasid, 10, 8 * 1024 * 1024),
        Ok(8 * 1024 * 1024)
    );
    assert_eq!(
        tbl.authorize_vram_dma(grant1.pasid, 10, 12 * 1024 * 1024),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(
        tbl.authorize_vram_dma(grant1.pasid, 20, 4096),
        Err(KernelErrorCode::OwnerMismatch)
    );

    // Zero-syscall TimelineFence submit/complete + atomic quarantine poison.
    let fence = TimelineFence::new(grant1.pasid, 10, 1);
    assert_eq!(fence.submit_next(), Ok(1));
    assert_eq!(fence.is_complete(1), Ok(false));
    fence.signal_complete(1);
    assert_eq!(fence.is_complete(1), Ok(true));

    let Ok(rep) = tbl.quarantine_accel_queue(grant1.pasid, &fence, &mut cs) else {
        std::process::exit(101);
    };
    assert!(rep.fence_poisoned);
    assert_eq!(rep.caps_revoked, 3);
    assert_eq!(rep.new_generation, 2);
    assert_eq!(tbl.live_count(), 0);
    assert_eq!(fence.submit_next(), Err(KernelErrorCode::ShmPoisoned));
    assert_eq!(fence.is_complete(1), Err(KernelErrorCode::ShmPoisoned));
    assert!(cs.lookup_hot(db1_s, db1_g).is_none());
}
