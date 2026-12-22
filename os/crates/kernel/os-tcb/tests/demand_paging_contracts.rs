//! M5 contracts: Controlled per-process VMA & `#PF` demand paging (`os_tcb::mm::DemandPagingController`).
//! Verifies strict W^X, non-overlap, permission enforcement, quota ceilings, and Zero-on-Free teardown.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::constants::{KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;
use os_tcb::mm::{
    DemandPagingController, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE,
};

const RW_NX_USER: PagePerms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
const RO_NX_USER: PagePerms = PagePerms(KERN_PAGE_PERM_READ);

#[test]
fn demand_paging_enforces_wx_quota_fault_classification_and_zero_on_free_teardown() {
    let mut ctrl = DemandPagingController::<8, 8, 16>::new();
    assert!(ctrl.set_slot_quota(1, 2).is_ok());

    // 1. W+X VMA is unconditionally rejected fail-closed.
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);
    assert_eq!(
        ctrl.register_vma(1, 0x80_0064_0000, 4096 * 4, wx, 13),
        Err(KernelErrorCode::InvalidPolicy)
    );

    // 2. Register valid RW+NX heap VMA and RO+NX data VMA; overlapping VMA rejected.
    assert!(
        ctrl.register_vma(1, 0x80_0064_0000, 4096 * 4, RW_NX_USER, 13)
            .is_ok()
    );
    assert!(
        ctrl.register_vma(1, 0x80_0065_0000, 4096 * 2, RO_NX_USER, 13)
            .is_ok()
    );
    assert_eq!(
        ctrl.register_vma(1, 0x80_0064_2000, 4096, RW_NX_USER, 13),
        Err(KernelErrorCode::ProviderConflict)
    );

    // 3. Valid non-present user write fault inside RW+NX VMA succeeds and maps 2 pages up to quota.
    let act0 = ctrl.classify_page_fault(1, 0x80_0064_0123, PF_ERR_USER | PF_ERR_WRITE);
    assert!(act0.is_ok());
    assert_eq!(act0.map(|a| a.page_va), Ok(0x80_0064_0000));
    assert_eq!(
        ctrl.record_mapped_page(1, 0x80_0064_0000, FrameId(0x20_0000), 13),
        Ok(1)
    );

    let act1 = ctrl.classify_page_fault(1, 0x80_0064_1FFF, PF_ERR_USER);
    assert_eq!(act1.map(|a| a.page_va), Ok(0x80_0064_1000));
    assert_eq!(
        ctrl.record_mapped_page(1, 0x80_0064_1000, FrameId(0x20_1000), 13),
        Ok(2)
    );

    // 4. Quota ceiling blocks 3rd demand page with QuotaExceeded.
    assert_eq!(
        ctrl.classify_page_fault(1, 0x80_0064_2000, PF_ERR_USER | PF_ERR_WRITE),
        Err(KernelErrorCode::QuotaExceeded)
    );

    // 5. Protection violations (present bit, write on RO VMA, exec on NX VMA, unmapped VA) fail closed.
    assert_eq!(
        ctrl.classify_page_fault(1, 0x80_0064_0000, PF_ERR_USER | PF_ERR_PRESENT),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(1, 0x80_0065_0000, PF_ERR_USER | PF_ERR_WRITE),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(1, 0x80_0064_3000, PF_ERR_USER | PF_ERR_INSTR_FETCH),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(1, 0x80_0099_0000, PF_ERR_USER),
        Err(KernelErrorCode::ResourceNotFound)
    );

    // 6. Teardown returns EVERY mapped frame for Zero-on-Free scrubbing and resets committed_pages.
    let mut freed_frames = [FrameId(0); 4];
    let mut n_freed = 0usize;
    let count = ctrl.teardown_slot(1, |_va, dom, frame| {
        assert_eq!(dom, 13);
        freed_frames[n_freed] = frame;
        n_freed += 1;
    });
    assert_eq!(count, 2);
    assert_eq!(n_freed, 2);
    assert_eq!(freed_frames[0], FrameId(0x20_0000));
    assert_eq!(freed_frames[1], FrameId(0x20_1000));
    assert_eq!(ctrl.committed_pages(1), 0);
}
