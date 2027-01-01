//! Shared Ring 0 VT-d SLPT range mapping, PCIe BAR/Command control, and Zero-on-Free frame
//! helpers reused across `vtd_blk` (`BLKDRV`/`INPUTDRV`) and `vtd_gpu` (`GPUDRV`).

#![cfg(target_os = "none")]

use os_abi::arch_port::FrameId;
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE, PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::unmap_page_4k;

use crate::mm::mem_domain::{alloc_zeroed_frame_for, free_and_scrub_frame_for};

#[inline(never)]
pub fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
    alloc_zeroed_frame_for(DOMAIN_STORAGE)
}

#[cold]
pub(crate) fn vtd_attach(vtd: &mut VtdHwController, bdf: u16, dom: u16) -> bool {
    vtd.attach_bdf_domain_fn(bdf, dom, alloc_kernel_frame)
        .is_ok()
}

#[cold]
#[inline(never)]
pub(crate) fn vtd_map_range(
    vtd: &mut VtdHwController,
    dom: u16,
    iova: u64,
    pa: u64,
    pages: usize,
    rw: bool,
) -> bool {
    vtd.map_domain_range_4k_fn(dom, iova, pa, pages, rw, alloc_kernel_frame)
        .is_ok()
}

#[cold]
pub(crate) fn vtd_unmap_range(
    vtd: &mut VtdHwController,
    dom: u16,
    iova: u64,
    pages: usize,
) -> bool {
    vtd.unmap_domain_range_4k(dom, iova, pages).is_ok()
}

#[cold]
#[inline(never)]
pub(crate) fn free_scrub_frames(mem_dom: u16, base_phys: u64, pages: usize) {
    if base_phys == 0 {
        return;
    }
    let mut i = 0usize;
    while i < pages {
        let _ = free_and_scrub_frame_for(mem_dom, FrameId(base_phys + ((i as u64) << 12)));
        i += 1;
    }
}

/// Map a contiguous physical page run into `pml4` using `alloc_kernel_frame`.
#[cold]
#[inline(never)]
pub fn map_run_kernel(pml4: u64, va: u64, phys: u64, pages_and_perms: u32) -> bool {
    os_arch_x86_64::user_vspace::map_run_fn(
        &[crate::mm::mem_domain::hhdm_offset(), pml4],
        va,
        phys,
        pages_and_perms,
        alloc_kernel_frame,
    )
}

#[cold]
#[inline(never)]
pub fn unmap_pages_kernel(pml4: u64, va: u64, pages: usize) {
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    if hhdm == 0 || pml4 == 0 || va == 0 {
        return;
    }
    let mut pg = 0usize;
    while pg < pages {
        let _ = unmap_page_4k(hhdm, pml4, va + ((pg as u64) << 12));
        pg += 1;
    }
}

#[cold]
pub fn unmap_4k_page(hhdm: u64, pml4: u64, va: u64) -> bool {
    unmap_page_4k(hhdm, pml4, va).is_ok()
}

#[cold]
pub(crate) fn set_pci_cmd_va(pci_cmd_va: u64, set: u16, clear: u16) -> bool {
    if pci_cmd_va == 0 {
        return false;
    }
    let ptr = pci_cmd_va as *mut u16;
    // SAFETY: `pci_cmd_va` points to the validated PCI Command register (offset +4) in HHDM ECAM.
    let next = unsafe { (core::ptr::read_volatile(ptr) & !clear) | set };
    // SAFETY: Writing validated PCI Command register (`MEM_SPACE`/`BUS_MASTER`/`INTX_DISABLE`).
    unsafe { core::ptr::write_volatile(ptr, next) };
    true
}

#[cold]
#[inline(never)]
pub(crate) fn map_bar_and_enable_pci(
    pml4: u64,
    bar_va: u64,
    bar_phys: u64,
    bar_pgs: u32,
    cfg_va: u64,
) -> bool {
    let perm = u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE) << 16;
    let cmd = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    if !map_run_kernel(pml4, bar_va, bar_phys, bar_pgs | perm) {
        return false;
    }
    if !set_pci_cmd_va(cfg_va | 4, cmd, 0) {
        unmap_pages_kernel(pml4, bar_va, bar_pgs as usize);
        return false;
    }
    true
}
