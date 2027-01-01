//! x86_64 4-level paging walk (HHDM-addressed page tables) with explicit W^X checks.

use os_abi::arch_port::{FrameId, PagePerms, VSpaceId};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, ABI_PAGE_FRAME_MASK_52, ABI_PAGE_SHIFT_4K, KERN_PAGE_PERM_DEVICE,
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_UNCACHED, KERN_PAGE_PERM_WRITE,
    KERN_PAGE_PERM_WRITE_COMBINE,
};
use os_abi::error::KernelErrorCode;

pub const PAGE_SHIFT: u8 = ABI_PAGE_SHIFT_4K;
pub const PAGE_BYTES: u64 = ABI_PAGE_BYTES_U64;
/// 2 MiB x86_64 huge-page shift (`2^21 = 2,097,152` bytes).
pub const PAGE_SHIFT_2M: u8 = 21;
/// 2 MiB x86_64 huge-page size in bytes (mapped directly at PDE level with `PTE_HUGE`).
pub const PAGE_BYTES_2M: u64 = 1u64 << PAGE_SHIFT_2M;
/// Physical frame mask for 2 MiB-aligned PDE huge-page base addresses (bits 21..51).
pub const PTE_ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_ADDR_MASK: u64 = ABI_PAGE_FRAME_MASK_52;
pub const PTE_NX: u64 = 1 << 63;

/// Validate that `hhdm_offset`/`pml4_phys` form a usable 4-level paging configuration.
pub const fn validate_paging_config(hhdm: u64, pml4: u64) -> Result<(), KernelErrorCode> {
    if hhdm == 0 || (hhdm & (PAGE_BYTES - 1)) != 0 || pml4 == 0 || (pml4 & (PAGE_BYTES - 1)) != 0 {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    Ok(())
}
/// Reject non-canonical x86_64 4-level virtual addresses (bits 47..63 must all be 0 or all 1).
#[must_use]
pub const fn is_canonical_vaddr(vaddr: u64) -> bool {
    let sign_ext = vaddr >> 47;
    sign_ext == 0 || sign_ext == 0x1_FFFF
}
/// True iff `vaddr` lies in the lower-half user canonical region (`0x0000_0000_0000_0000..=0x0000_7FFF_FFFF_FFFF`).
#[must_use]
pub const fn is_user_canonical_vaddr(vaddr: u64) -> bool {
    (vaddr >> 47) == 0
}
/// Reject any virtual range that wraps, is empty, contains a non-canonical address, or straddles the hole.
#[must_use]
pub const fn is_canonical_range(vaddr: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let Some(last) = vaddr.checked_add(len - 1) else {
        return false;
    };
    is_canonical_vaddr(vaddr) && is_canonical_vaddr(last) && (vaddr >> 47) == (last >> 47)
}
/// Translate a physical address to its HHDM virtual address without wrapping.
pub const fn phys_to_hhdm(hhdm_offset: u64, phys: u64) -> Result<u64, KernelErrorCode> {
    if phys & !PTE_ADDR_MASK != 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    match hhdm_offset.checked_add(phys) {
        Some(v) => Ok(v),
        None => Err(KernelErrorCode::InternalCorruption),
    }
}

/// Validate map input common to map/unmap operations.
pub fn validate_page_args(
    vspace: VSpaceId,
    vaddr: u64,
    frame: FrameId,
    page_shift: u8,
) -> Result<(), KernelErrorCode> {
    if page_shift != PAGE_SHIFT {
        return Err(KernelErrorCode::Unsupported);
    }
    if vspace.0 == 0
        || frame.0 == 0
        || !frame.0.is_multiple_of(PAGE_BYTES)
        || !vaddr.is_multiple_of(PAGE_BYTES)
        || !is_canonical_range(vaddr, PAGE_BYTES)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

/// Compute leaf PTE bits from validated page permissions (W^X, non-exec device MMIO, and
/// strong uncached `PTE_PCD | PTE_PWT` attributes for `DEVICE`/`UNCACHED` fail closed).
pub const fn leaf_pte(perms: PagePerms, frame: FrameId) -> Result<u64, KernelErrorCode> {
    if !perms.is_valid() || perms.has_write_exec() {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let bits = perms.bits();
    let is_device = (bits & KERN_PAGE_PERM_DEVICE) != 0;
    let is_wc = (bits & KERN_PAGE_PERM_WRITE_COMBINE) != 0;
    let is_uc = (bits & KERN_PAGE_PERM_UNCACHED) != 0;
    if (is_device || is_wc) && (bits & KERN_PAGE_PERM_EXEC) != 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if is_wc && (is_device || is_uc) {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut pte = PTE_PRESENT | (frame.0 & PTE_ADDR_MASK);
    if bits & KERN_PAGE_PERM_WRITE != 0 {
        pte |= PTE_WRITE;
    }
    if bits & KERN_PAGE_PERM_EXEC == 0 {
        pte |= PTE_NX;
    }
    if is_device || is_uc {
        pte |= PTE_PCD | PTE_PWT;
    } else if is_wc {
        // Selects IA32_PAT Entry 1 (`PA1 = WC`, PWT=1, PCD=0, PAT=0) identically on 4K & 2M pages.
        pte |= PTE_PWT;
    }
    Ok(pte)
}

/// Compute leaf PTE bits enforcing CPL3 vs CPL0 `PTE_USER` separation: lower-half non-device
/// mappings receive `PTE_USER`, while upper-half kernel and device MMIO mappings NEVER do.
pub const fn leaf_pte_for_vaddr(
    vaddr: u64,
    perms: PagePerms,
    frame: FrameId,
) -> Result<u64, KernelErrorCode> {
    if !is_canonical_vaddr(vaddr) {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut pte = match leaf_pte(perms, frame) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if is_user_canonical_vaddr(vaddr) && (perms.bits() & KERN_PAGE_PERM_DEVICE) == 0 {
        pte |= PTE_USER;
    }
    Ok(pte)
}

fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & 0x1FF) as usize
}

#[inline(always)]
fn pte_ptr_checked(hhdm_offset: u64, table_phys: u64, index: usize) -> *mut u64 {
    hhdm_offset
        .wrapping_add(table_phys)
        .wrapping_add(((index & 0x1FF) as u64) * 8) as *mut u64
}

#[inline(always)]
pub(crate) fn read_pte(hhdm: u64, table_phys: u64, index: usize) -> u64 {
    let ptr = pte_ptr_checked(hhdm, table_phys, index);
    // SAFETY: Caller validated `hhdm` and `table_phys` page-table frame; `index & 0x1FF < 512` is 8-byte aligned.
    unsafe { core::ptr::read_volatile(ptr) }
}

#[inline(always)]
pub(crate) fn write_pte(hhdm: u64, table_phys: u64, index: usize, value: u64) {
    let ptr = pte_ptr_checked(hhdm, table_phys, index);
    // SAFETY: Caller validated `hhdm` and `table_phys` page-table frame; `index & 0x1FF < 512` is 8-byte aligned.
    unsafe { core::ptr::write_volatile(ptr, value) };
}

/// Walk PML4 -> PDPT -> PD -> PT and return the physical address of the leaf PTE page.
#[cold]
fn walk_pt_phys(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> Result<u64, KernelErrorCode> {
    let mut table = pml4_phys & PTE_ADDR_MASK;
    let mut sh = 39u8;
    while sh >= 21 {
        let e = read_pte(hhdm_offset, table, ((vaddr >> sh) & 0x1FF) as usize);
        if (e & PTE_PRESENT) == 0 {
            return Err(if sh == 39 {
                KernelErrorCode::InvalidRequest
            } else {
                KernelErrorCode::Unsupported
            });
        }
        if sh < 39 && (e & PTE_HUGE) != 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        table = e & PTE_ADDR_MASK;
        sh -= 9;
    }
    Ok(table)
}

/// Map one 4 KiB frame in the configured PML4 with W^X enforcement (fail-closed on double map).
pub fn map_page(
    hhdm_offset: u64,
    pml4_phys: u64,
    vspace: VSpaceId,
    vaddr: u64,
    frame: FrameId,
    page_shift: u8,
    perms: PagePerms,
) -> Result<(), KernelErrorCode> {
    validate_paging_config(hhdm_offset, pml4_phys)?;
    let _ = phys_to_hhdm(hhdm_offset, pml4_phys)?;
    validate_page_args(vspace, vaddr, frame, page_shift)?;
    let pte_value = leaf_pte_for_vaddr(vaddr, perms, frame)?;
    let pt_phys = walk_pt_phys(hhdm_offset, pml4_phys, vaddr)?;
    let idx = pt_index(vaddr);
    let existing = read_pte(hhdm_offset, pt_phys, idx);
    if existing & PTE_PRESENT != 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, pt_phys, idx, pte_value);
    invalidate_page(vaddr);
    Ok(())
}

#[cold]
fn ensure_table_alloc_dyn(
    hhdm_offset: u64,
    table_phys: u64,
    index: usize,
    user_accessible: bool,
    alloc_frame: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<u64, KernelErrorCode> {
    let existing = read_pte(hhdm_offset, table_phys, index);
    let next = if (existing & PTE_PRESENT) != 0 {
        if (existing & PTE_HUGE) != 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        if !user_accessible || (existing & PTE_USER) != 0 {
            return Ok(existing & PTE_ADDR_MASK);
        }
        existing | PTE_USER
    } else {
        let child = alloc_frame()?;
        if !zero_frame_ok(hhdm_offset, child) {
            return Err(KernelErrorCode::InvalidField);
        }
        let flags = PTE_PRESENT | PTE_WRITE | if user_accessible { PTE_USER } else { 0 };
        (child.0 & PTE_ADDR_MASK) | flags
    };
    write_pte(hhdm_offset, table_phys, index, next);
    Ok(next & PTE_ADDR_MASK)
}

/// Non-generic core of [`map_page_4k_alloc`] so all Ring 0 callers share ONE machine-code body.
#[cold]
#[inline(never)]
pub fn map_page_4k_dyn(
    hhdm_offset: u64,
    pml4_phys: u64,
    vaddr: u64,
    frame: FrameId,
    perms: PagePerms,
    allow_user_mmio: bool,
    alloc_frame: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(), KernelErrorCode> {
    validate_paging_config(hhdm_offset, pml4_phys)?;
    let _ = phys_to_hhdm(hhdm_offset, pml4_phys)?;
    if frame.0 == 0
        || vaddr == 0
        || ((frame.0 | vaddr) & (PAGE_BYTES - 1)) != 0
        || !is_canonical_vaddr(vaddr)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut leaf = leaf_pte(perms, frame)?;
    if is_user_canonical_vaddr(vaddr)
        && ((perms.bits() & KERN_PAGE_PERM_DEVICE) == 0 || allow_user_mmio)
    {
        leaf |= PTE_USER;
    }
    let user_mid = (leaf & PTE_USER) != 0;
    let mut table = pml4_phys & PTE_ADDR_MASK;
    let mut sh = 39u8;
    while sh >= 21 {
        let i = ((vaddr >> sh) & 0x1FF) as usize;
        table = ensure_table_alloc_dyn(hhdm_offset, table, i, user_mid, alloc_frame)?;
        sh -= 9;
    }
    let idx = pt_index(vaddr);
    if (read_pte(hhdm_offset, table, idx) & PTE_PRESENT) != 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, table, idx, leaf);
    invalidate_page(vaddr);
    Ok(())
}

/// Compute a 2 MiB PDE huge-page leaf entry enforcing 2 MiB physical alignment, W^X,
/// non-exec device/WC policy, and explicit `PTE_HUGE` (bit 7).
pub const fn leaf_pde_2m(perms: PagePerms, frame: FrameId) -> Result<u64, KernelErrorCode> {
    if frame.0 == 0 || (frame.0 & (PAGE_BYTES_2M - 1)) != 0 || (frame.0 & !PTE_ADDR_MASK_2M) != 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let pte = match leaf_pte(perms, frame) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok((pte & !PTE_ADDR_MASK) | (frame.0 & PTE_ADDR_MASK_2M) | PTE_HUGE)
}

/// Map a 2 MiB huge page at PDE level (`PML4 -> PDPT -> PD`, skipping leaf PT allocation)
/// for aligned HHDM, scanout, or read-only shared asset regions.
///
/// Enforces 2 MiB VA/PA alignment, W^X, CPL3 vs CPL0 `PTE_USER` isolation, and rejects
/// overwriting any already-present PDE (whether 4 KiB PT pointer or existing 2 MiB leaf).
#[cold]
pub fn map_page_2m_dyn(
    hhdm_offset: u64,
    pml4_phys: u64,
    vaddr: u64,
    frame: FrameId,
    perms: PagePerms,
    allow_user_mmio: bool,
    alloc_frame: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(), KernelErrorCode> {
    validate_paging_config(hhdm_offset, pml4_phys)?;
    let _ = phys_to_hhdm(hhdm_offset, pml4_phys)?;
    if vaddr == 0 || (vaddr & (PAGE_BYTES_2M - 1)) != 0 || !is_canonical_range(vaddr, PAGE_BYTES_2M)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut leaf = leaf_pde_2m(perms, frame)?;
    if is_user_canonical_vaddr(vaddr)
        && ((perms.bits() & KERN_PAGE_PERM_DEVICE) == 0 || allow_user_mmio)
    {
        leaf |= PTE_USER;
    }
    let user_mid = (leaf & PTE_USER) != 0;
    let pml4_i = ((vaddr >> 39) & 0x1FF) as usize;
    let pdpt_phys = ensure_table_alloc_dyn(
        hhdm_offset,
        pml4_phys & PTE_ADDR_MASK,
        pml4_i,
        user_mid,
        alloc_frame,
    )?;
    let pdpt_i = ((vaddr >> 30) & 0x1FF) as usize;
    let pd_phys = ensure_table_alloc_dyn(hhdm_offset, pdpt_phys, pdpt_i, user_mid, alloc_frame)?;
    let pd_i = ((vaddr >> 21) & 0x1FF) as usize;
    if (read_pte(hhdm_offset, pd_phys, pd_i) & PTE_PRESENT) != 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, pd_phys, pd_i, leaf);
    invalidate_page(vaddr);
    Ok(())
}

/// Unmap a single present 2 MiB PDE huge page and invalidate its TLB entry (`invlpg`).
/// Fails closed with `InvalidRequest` if the PDE points to a 4 KiB page table instead of a huge page.
#[cold]
pub fn unmap_page_2m(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> Result<(), KernelErrorCode> {
    validate_paging_config(hhdm_offset, pml4_phys)?;
    let _ = phys_to_hhdm(hhdm_offset, pml4_phys)?;
    if vaddr == 0 || (vaddr & (PAGE_BYTES_2M - 1)) != 0 || !is_canonical_range(vaddr, PAGE_BYTES_2M)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let pml4_e = read_pte(
        hhdm_offset,
        pml4_phys & PTE_ADDR_MASK,
        ((vaddr >> 39) & 0x1FF) as usize,
    );
    if (pml4_e & PTE_PRESENT) == 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    let pdpt_e = read_pte(
        hhdm_offset,
        pml4_e & PTE_ADDR_MASK,
        ((vaddr >> 30) & 0x1FF) as usize,
    );
    if (pdpt_e & PTE_PRESENT) == 0 || (pdpt_e & PTE_HUGE) != 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    let pd_phys = pdpt_e & PTE_ADDR_MASK;
    let pd_i = ((vaddr >> 21) & 0x1FF) as usize;
    let pd_e = read_pte(hhdm_offset, pd_phys, pd_i);
    if (pd_e & PTE_PRESENT) == 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    if (pd_e & PTE_HUGE) == 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, pd_phys, pd_i, 0);
    invalidate_page(vaddr);
    Ok(())
}

/// Read the leaf PDE entry for a 2 MiB-aligned virtual address (`0` if unmapped or 4 KiB PT).
#[cold]
pub fn lookup_huge_pde_2m_hhdm(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> u64 {
    if validate_paging_config(hhdm_offset, pml4_phys).is_err()
        || (vaddr & (PAGE_BYTES_2M - 1)) != 0
        || !is_canonical_vaddr(vaddr)
    {
        return 0;
    }
    let pml4_e = read_pte(
        hhdm_offset,
        pml4_phys & PTE_ADDR_MASK,
        ((vaddr >> 39) & 0x1FF) as usize,
    );
    if (pml4_e & PTE_PRESENT) == 0 {
        return 0;
    }
    let pdpt_e = read_pte(
        hhdm_offset,
        pml4_e & PTE_ADDR_MASK,
        ((vaddr >> 30) & 0x1FF) as usize,
    );
    if (pdpt_e & PTE_PRESENT) == 0 || (pdpt_e & PTE_HUGE) != 0 {
        return 0;
    }
    let pd_e = read_pte(
        hhdm_offset,
        pdpt_e & PTE_ADDR_MASK,
        ((vaddr >> 21) & 0x1FF) as usize,
    );
    if (pd_e & (PTE_PRESENT | PTE_HUGE)) == (PTE_PRESENT | PTE_HUGE) {
        pd_e
    } else {
        0
    }
}

/// Map one 4 KiB page allocating missing intermediate tables via `alloc_frame` (W^X + UC MMIO).
#[inline]
pub fn map_page_4k_alloc<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
    hhdm: u64,
    pml4: u64,
    vaddr: u64,
    frame: FrameId,
    perms: PagePerms,
    allow_mmio: bool,
    alloc: &mut F,
) -> Result<(), KernelErrorCode> {
    map_page_4k_dyn(hhdm, pml4, vaddr, frame, perms, allow_mmio, alloc)
}

pub fn copy_kernel_upper_half_pml4(
    hhdm: u64,
    kernel_pml4: u64,
    dst_pml4: u64,
) -> Result<(), KernelErrorCode> {
    if hhdm == 0
        || kernel_pml4 == 0
        || dst_pml4 == 0
        || ((hhdm | kernel_pml4 | dst_pml4) & (PAGE_BYTES - 1)) != 0
    {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let src = phys_to_hhdm(hhdm, kernel_pml4)? as *const u64;
    let dst = phys_to_hhdm(hhdm, dst_pml4)? as *mut u64;
    let mut i = 0usize;
    while i < 256 {
        // SAFETY: Both `src` and `dst` are validated 4 KiB-aligned HHDM PML4 pages (`256 + i < 512`).
        unsafe {
            let e = core::ptr::read_volatile(src.add(256 + i));
            if (e & PTE_PRESENT) != 0 {
                core::ptr::write_volatile(dst.add(256 + i), e);
            }
        }
        i += 1;
    }
    Ok(())
}

/// Read the leaf PTE value for `vaddr` under `pml4_phys` via HHDM (`0` if unmapped).
#[cold]
pub fn lookup_leaf_pte_hhdm(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> u64 {
    let Ok(pt_phys) = walk_pt_phys(hhdm_offset, pml4_phys, vaddr) else {
        return 0;
    };
    read_pte(hhdm_offset, pt_phys, pt_index(vaddr))
}

/// Unmap a single present 4 KiB page without touching unrelated tables.
#[cold]
#[inline(never)]
pub fn unmap_page_4k(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> Result<(), KernelErrorCode> {
    let pt_phys = walk_pt_phys(hhdm_offset, pml4_phys, vaddr)?;
    let idx = pt_index(vaddr);
    if (read_pte(hhdm_offset, pt_phys, idx) & PTE_PRESENT) == 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    write_pte(hhdm_offset, pt_phys, idx, 0);
    invalidate_page(vaddr);
    Ok(())
}

/// Unmap a contiguous page range, clearing PTE present bits and shooting down TLB entries.
#[cold]
#[inline(never)]
pub fn unmap_range(
    hhdm_offset: u64,
    pml4_phys: u64,
    vspace: VSpaceId,
    vaddr: u64,
    len: u64,
) -> Result<(), KernelErrorCode> {
    validate_paging_config(hhdm_offset, pml4_phys)?;
    if vspace.0 == 0
        || len == 0
        || !len.is_multiple_of(PAGE_BYTES)
        || !vaddr.is_multiple_of(PAGE_BYTES)
        || !is_canonical_range(vaddr, len)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    for i in 0..(len / PAGE_BYTES) {
        let va = vaddr
            .checked_add(i * PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidField)?;
        unmap_page_4k(hhdm_offset, pml4_phys, va)?;
    }
    Ok(())
}

/// Invalidate one TLB line using `invlpg`.
pub fn invalidate_page(vaddr: u64) {
    #[cfg(target_os = "none")]
    // SAFETY: `invlpg` invalidates one canonical `vaddr` TLB entry; CPL0 only.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags))
    };
    #[cfg(not(target_os = "none"))]
    let _ = vaddr;
}

/// Invalidate a TLB range with active-PML4 protection (`> 2 MiB` reloads active CR3 only).
#[cold]
pub fn invalidate_range_for_active(
    active_pml4_phys: u64,
    target_pml4_phys: u64,
    vaddr: u64,
    len: u64,
) -> Result<(), KernelErrorCode> {
    if len == 0 || ((len | vaddr) & (PAGE_BYTES - 1)) != 0 || !is_canonical_range(vaddr, len) {
        return Err(KernelErrorCode::InvalidField);
    }
    if len <= 2 * 1024 * 1024 {
        for i in 0..(len / PAGE_BYTES) {
            invalidate_page(
                vaddr
                    .checked_add(i * PAGE_BYTES)
                    .ok_or(KernelErrorCode::InvalidField)?,
            );
        }
        Ok(())
    } else if target_pml4_phys != active_pml4_phys {
        Err(KernelErrorCode::Unsupported)
    } else {
        // SAFETY: `target_pml4_phys == active_pml4_phys` reloads active 4 KiB-aligned CR3.
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) active_pml4_phys, options(nostack, preserves_flags, readonly))
        };
        Ok(())
    }
}

/// Invalidate a TLB range on the active PML4.
pub fn invalidate_range(pml4_phys: u64, vaddr: u64, len: u64) -> Result<(), KernelErrorCode> {
    invalidate_range_for_active(pml4_phys, pml4_phys, vaddr, len)
}
/// Zero one 4 KiB physical frame through the HHDM (volatile stores).
#[cold]
#[inline(never)]
pub fn zero_frame(hhdm_offset: u64, frame: FrameId) -> Result<(), KernelErrorCode> {
    if zero_frame_ok(hhdm_offset, frame) {
        Ok(())
    } else {
        Err(KernelErrorCode::InvalidField)
    }
}

/// Compact `bool`-returning core of [`zero_frame`] eliminating 16-byte `Result` ABI overhead.
#[cold]
#[inline(never)]
pub fn zero_frame_ok(hhdm_offset: u64, frame: FrameId) -> bool {
    if hhdm_offset == 0 || frame.0 == 0 || (frame.0 & !PTE_ADDR_MASK) != 0 {
        return false;
    }
    let Some(base) = hhdm_offset.checked_add(frame.0) else {
        return false;
    };
    if base.checked_add(PAGE_BYTES).is_none() {
        return false;
    }
    // SAFETY: `[base, base + 4096)` is a non-wrapping HHDM alias of one 4 KiB frame (`DF=0` SysV ABI).
    unsafe {
        #[cfg(target_os = "none")]
        core::arch::asm!("rep stosq", inout("rdi") base => _, inout("rcx") (PAGE_BYTES / 8) => _, in("rax") 0u64, options(nostack, preserves_flags));
        #[cfg(not(target_os = "none"))]
        for i in 0..(PAGE_BYTES as usize / 8) {
            core::ptr::write_volatile((base as *mut u64).add(i), 0);
        }
    }
    true
}

const _: () = assert!(
    PAGE_SHIFT == 12
        && PAGE_BYTES == 4096
        && PAGE_SHIFT_2M == 21
        && PAGE_BYTES_2M == 2 * 1024 * 1024
        && PTE_ADDR_MASK == 0x000F_FFFF_FFFF_F000
);
