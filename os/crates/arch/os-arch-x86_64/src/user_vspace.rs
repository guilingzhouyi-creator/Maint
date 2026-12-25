//! Ultra-compact zero-copy dynamic CPL3 user VSpace builder & Ring 1 window unmapper.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::boot_image_catalog::BootImageEntry;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::error::KernelErrorCode;

use crate::paging::{copy_kernel_upper_half_pml4, map_page_4k_dyn, unmap_page_4k};

const RO: u8 = KERN_PAGE_PERM_READ;
const RX: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC;
const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

/// Compact `(start_pg, count_or_0_for_surf, r2_perms_or_0, r1_perms)` portal layout table.
const PORTAL_MAP: [(u8, u8, u8, u8); 7] = [
    (0, 1, RO, RO),
    (1, 1, 0, RW),
    (2, 1, RO, RO),
    (3, 1, RW, RW),
    (4, 1, RW, RO),
    (5, 11, RO, RW),
    (16, 0, RW, 0),
];

#[cold]
#[inline(never)]
pub fn map_run(
    hhdm: u64,
    pml4: u64,
    va: u64,
    phys: u64,
    pages_and_perms: u32,
    alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(), KernelErrorCode> {
    let pages = (pages_and_perms & 0xFFFF) as usize;
    let perms = PagePerms(((pages_and_perms >> 16) & 0xFF) as u8);
    let allow_mmio = (perms.bits() & KERN_PAGE_PERM_DEVICE) != 0;
    for pg in 0..pages {
        let off = (pg as u64) * ABI_PAGE_BYTES_U64;
        let f = if phys != 0 {
            FrameId(phys + off)
        } else {
            alloc()?
        };
        map_page_4k_dyn(hhdm, pml4, va + off, f, perms, allow_mmio, alloc)?;
    }
    Ok(())
}

/// Build an isolated lower-half CPL3 PML4 from a pre-verified [`BootImageEntry`].
// ALLOW_REASON: bare-metal zero-heap VSpace builder takes explicit HHDM/template/allocator params.
#[cold]
#[allow(clippy::too_many_arguments)]
pub fn spawn_user_image_vspace(
    hhdm: u64,
    kernel_pml4: u64,
    sysd_pml4: u64,
    domain_a_phys: u64,
    priv_phys: u64,
    priv_pages: usize,
    r1_va: u64,
    e: &BootImageEntry,
    alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(u64, u64), KernelErrorCode> {
    if e.ro_pages == 0 || e.rx_pages == 0 || e.stack_pages == 0 || priv_pages < 14 {
        return Err(KernelErrorCode::InvalidField);
    }
    let pml4 = alloc()?.0;
    copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4)?;

    let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
    let segs = [
        (
            e.ro_vaddr,
            e.ro_phys,
            u32::from(e.ro_pages) | (u32::from(RO) << 16),
        ),
        (
            e.rx_vaddr,
            e.rx_phys,
            u32::from(e.rx_pages) | (u32::from(RX) << 16),
        ),
        (
            e.rw_vaddr,
            0u64,
            u32::from(e.rw_pages) | (u32::from(RW) << 16),
        ),
        (
            stack_base,
            0u64,
            u32::from(e.stack_pages) | (u32::from(RW) << 16),
        ),
    ];
    for (va, phys, pp) in segs {
        map_run(hhdm, pml4, va, phys, pp, alloc)?;
    }
    let surf_pages = (priv_pages - 14) as u32;
    for (pg0, raw_cnt, r2_p, r1_p) in PORTAL_MAP {
        let cnt = if raw_cnt == 0 {
            surf_pages
        } else {
            u32::from(raw_cnt)
        };
        let off = u64::from(pg0) * ABI_PAGE_BYTES_U64;
        let phys = if pg0 < 2 {
            domain_a_phys + off
        } else {
            priv_phys + off - 2 * ABI_PAGE_BYTES_U64
        };
        for &(root, base, p) in &[
            (pml4, KERN_USER_CONSOLE_SHM_VA, r2_p),
            (sysd_pml4, r1_va, r1_p),
        ] {
            if root != 0 && base != 0 && p != 0 {
                map_run(
                    hhdm,
                    root,
                    base + off,
                    phys,
                    cnt | (u32::from(p) << 16),
                    alloc,
                )?;
            }
        }
    }
    Ok((
        pml4,
        stack_base + u64::from(e.stack_pages) * ABI_PAGE_BYTES_U64 - 16,
    ))
}

/// Unmap a dynamic Ring 2 client's portal window from `sysd_pml4_phys` prior to Zero-on-Free reclamation.
#[cold]
pub fn unmap_ring1_client_portal(hhdm: u64, sysd_pml4: u64, r1_va: u64, total_pages: usize) {
    if hhdm == 0 || sysd_pml4 == 0 || r1_va == 0 {
        return;
    }
    for pg in 0..total_pages {
        let _ = unmap_page_4k(hhdm, sysd_pml4, r1_va + (pg as u64) * ABI_PAGE_BYTES_U64);
    }
}
