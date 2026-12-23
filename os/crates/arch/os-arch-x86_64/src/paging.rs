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

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_ADDR_MASK: u64 = ABI_PAGE_FRAME_MASK_52;
pub const PTE_NX: u64 = 1 << 63;

/// Validate that `hhdm_offset`/`pml4_phys` form a usable 4-level paging configuration.
pub const fn validate_paging_config(
    hhdm_offset: u64,
    pml4_phys: u64,
) -> Result<(), KernelErrorCode> {
    if hhdm_offset == 0
        || (hhdm_offset & (PAGE_BYTES - 1)) != 0
        || pml4_phys == 0
        || (pml4_phys & (PAGE_BYTES - 1)) != 0
    {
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

/// Reject any virtual range that wraps, is empty, contains a non-canonical address, or
/// straddles the non-canonical hole between lower half (`bit47=0`) and upper half (`bit47=1`).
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
    if vspace.0 == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    if page_shift != PAGE_SHIFT {
        return Err(KernelErrorCode::Unsupported);
    }
    if frame.0 == 0 || !frame.0.is_multiple_of(PAGE_BYTES) {
        return Err(KernelErrorCode::InvalidField);
    }
    if !vaddr.is_multiple_of(PAGE_BYTES) || !is_canonical_range(vaddr, PAGE_BYTES) {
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

fn pte_ptr(hhdm_offset: u64, table_phys: u64, index: usize) -> Result<*mut u64, KernelErrorCode> {
    let addr = phys_to_hhdm(hhdm_offset, table_phys)?
        .checked_add((index as u64) * 8)
        .ok_or(KernelErrorCode::InternalCorruption)?;
    Ok(addr as *mut u64)
}

fn read_pte(hhdm_offset: u64, table_phys: u64, index: usize) -> Result<u64, KernelErrorCode> {
    let ptr = pte_ptr(hhdm_offset, table_phys, index)?;
    // SAFETY: `ptr` lies in the HHDM-mapped page-table memory and is 8-byte aligned; the
    // boot contract requires the page tables to remain mapped for the kernel lifetime.
    Ok(unsafe { core::ptr::read_volatile(ptr) })
}

fn write_pte(
    hhdm_offset: u64,
    table_phys: u64,
    index: usize,
    value: u64,
) -> Result<(), KernelErrorCode> {
    let ptr = pte_ptr(hhdm_offset, table_phys, index)?;
    // SAFETY: `ptr` targets the HHDM-mapped page-table slot for a valid index < 512;
    // volatile write preserves the hardware walker's view of the entry.
    unsafe { core::ptr::write_volatile(ptr, value) };
    Ok(())
}

/// Walk PML4 -> PDPT -> PD -> PT and return the physical address of the leaf PTE page.
#[cold]
fn walk_pt_phys(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> Result<u64, KernelErrorCode> {
    let mut table = pml4_phys;
    let mut sh = 39u8;
    while sh >= 21 {
        let e = read_pte(hhdm_offset, table, ((vaddr >> sh) & 0x1FF) as usize)?;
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
    validate_page_args(vspace, vaddr, frame, page_shift)?;
    let pte_value = leaf_pte_for_vaddr(vaddr, perms, frame)?;
    let pt_phys = walk_pt_phys(hhdm_offset, pml4_phys, vaddr)?;
    let idx = pt_index(vaddr);
    let existing = read_pte(hhdm_offset, pt_phys, idx)?;
    if existing & PTE_PRESENT != 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, pt_phys, idx, pte_value)?;
    invalidate_page(vaddr);
    Ok(())
}

#[cold]
fn ensure_table_alloc<F>(
    hhdm_offset: u64,
    table_phys: u64,
    index: usize,
    user_accessible: bool,
    alloc_frame: &mut F,
) -> Result<u64, KernelErrorCode>
where
    F: FnMut() -> Result<FrameId, KernelErrorCode>,
{
    let existing = read_pte(hhdm_offset, table_phys, index)?;
    if (existing & PTE_PRESENT) != 0 {
        if (existing & PTE_HUGE) != 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        if user_accessible && (existing & PTE_USER) == 0 {
            write_pte(hhdm_offset, table_phys, index, existing | PTE_USER)?;
        }
        return Ok(existing & PTE_ADDR_MASK);
    }
    let child = alloc_frame()?;
    if child.0 == 0 || !child.0.is_multiple_of(PAGE_BYTES) {
        return Err(KernelErrorCode::InvalidField);
    }
    zero_frame(hhdm_offset, child)?;
    let mut flags = PTE_PRESENT | PTE_WRITE;
    if user_accessible {
        flags |= PTE_USER;
    }
    write_pte(
        hhdm_offset,
        table_phys,
        index,
        (child.0 & PTE_ADDR_MASK) | flags,
    )?;
    Ok(child.0 & PTE_ADDR_MASK)
}

/// Map one 4 KiB page (device MMIO or normal frame) allocating any missing intermediate
/// PML4/PDPT/PD/PT tables via `alloc_frame` (`0` new `unsafe` blocks; enforces W^X and UC on MMIO).
#[cold]
pub fn map_page_4k_alloc<F>(
    hhdm_offset: u64,
    pml4_phys: u64,
    vaddr: u64,
    frame: FrameId,
    perms: PagePerms,
    allow_user_mmio: bool,
    alloc_frame: &mut F,
) -> Result<(), KernelErrorCode>
where
    F: FnMut() -> Result<FrameId, KernelErrorCode>,
{
    validate_paging_config(hhdm_offset, pml4_phys)?;
    if frame.0 == 0
        || !frame.0.is_multiple_of(PAGE_BYTES)
        || vaddr == 0
        || !vaddr.is_multiple_of(PAGE_BYTES)
        || !is_canonical_range(vaddr, PAGE_BYTES)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut leaf = leaf_pte_for_vaddr(vaddr, perms, frame)?;
    if allow_user_mmio && is_user_canonical_vaddr(vaddr) {
        // Explicit Ring 0 grant of uncached non-exec BAR MMIO into an isolated CPL3 driver space.
        leaf |= PTE_USER | PTE_NX;
    }
    let user_mid = (leaf & PTE_USER) != 0;
    let mut table = pml4_phys;
    let mut sh = 39u8;
    while sh >= 21 {
        table = ensure_table_alloc(
            hhdm_offset,
            table,
            ((vaddr >> sh) & 0x1FF) as usize,
            user_mid,
            alloc_frame,
        )?;
        sh -= 9;
    }
    let idx = pt_index(vaddr);
    if (read_pte(hhdm_offset, table, idx)? & PTE_PRESENT) != 0 {
        return Err(KernelErrorCode::InvalidRequest);
    }
    write_pte(hhdm_offset, table, idx, leaf)?;
    invalidate_page(vaddr);
    Ok(())
}

/// Unmap a single present 4 KiB page without touching unrelated tables (`0` new `unsafe`).
#[cold]
pub fn unmap_page_4k(hhdm_offset: u64, pml4_phys: u64, vaddr: u64) -> Result<(), KernelErrorCode> {
    let pt_phys = walk_pt_phys(hhdm_offset, pml4_phys, vaddr)?;
    let idx = pt_index(vaddr);
    if (read_pte(hhdm_offset, pt_phys, idx)? & PTE_PRESENT) == 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    write_pte(hhdm_offset, pt_phys, idx, 0)?;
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
    let pages = len / PAGE_BYTES;
    for i in 0..pages {
        let va = vaddr
            .checked_add(i * PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidField)?;
        let pt_phys = walk_pt_phys(hhdm_offset, pml4_phys, va)?;
        let idx = pt_index(va);
        let existing = read_pte(hhdm_offset, pt_phys, idx)?;
        if existing & PTE_PRESENT == 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        write_pte(hhdm_offset, pt_phys, idx, 0)?;
        invalidate_page(va);
    }
    Ok(())
}

/// Invalidate one TLB line using the architectural `invlpg` instruction.
pub fn invalidate_page(vaddr: u64) {
    // SAFETY: `invlpg` only invalidates the TLB entry for the canonical virtual address in
    // `reg`; it touches no memory and is permitted at CPL0/Ring0.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
}

/// Invalidate a TLB range with active-PML4 protection so a foreign inactive VSpace can NEVER
/// hijack the local CPU's CR3 on `> 2 MiB` shootdowns.
#[cold]
pub fn invalidate_range_for_active(
    active_pml4_phys: u64,
    target_pml4_phys: u64,
    vaddr: u64,
    len: u64,
) -> Result<(), KernelErrorCode> {
    if len == 0
        || !len.is_multiple_of(PAGE_BYTES)
        || !vaddr.is_multiple_of(PAGE_BYTES)
        || !is_canonical_range(vaddr, len)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    if len <= 2 * 1024 * 1024 {
        let pages = len / PAGE_BYTES;
        for i in 0..pages {
            let va = vaddr
                .checked_add(i * PAGE_BYTES)
                .ok_or(KernelErrorCode::InvalidField)?;
            invalidate_page(va);
        }
        Ok(())
    } else if target_pml4_phys != active_pml4_phys {
        Err(KernelErrorCode::Unsupported)
    } else {
        // SAFETY: `target_pml4_phys == active_pml4_phys` guarantees we only reload the
        // currently active 4 KiB-aligned CR3 root page table to flush non-global TLB entries.
        unsafe {
            core::arch::asm!(
                "mov cr3, {}",
                in(reg) active_pml4_phys,
                options(nostack, preserves_flags, readonly)
            );
        }
        Ok(())
    }
}

/// Invalidate a TLB range on the currently active PML4 (`invlpg` per page or CR3 reload).
pub fn invalidate_range(pml4_phys: u64, vaddr: u64, len: u64) -> Result<(), KernelErrorCode> {
    invalidate_range_for_active(pml4_phys, pml4_phys, vaddr, len)
}

/// Zero one 4 KiB physical frame through the HHDM (volatile stores, no accidental elision).
#[cold]
pub fn zero_frame(hhdm_offset: u64, frame: FrameId) -> Result<(), KernelErrorCode> {
    if frame.0 == 0
        || !frame.0.is_multiple_of(PAGE_BYTES)
        || hhdm_offset == 0
        || !hhdm_offset.is_multiple_of(PAGE_BYTES)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let base = phys_to_hhdm(hhdm_offset, frame.0)?;
    if base.checked_add(PAGE_BYTES).is_none() {
        return Err(KernelErrorCode::InternalCorruption);
    }
    let ptr = base as *mut u64;
    for i in 0..(PAGE_BYTES as usize / 8) {
        // SAFETY: `[base, base + 4096)` is a non-wrapping HHDM alias of one 4 KiB physical frame
        // and `ptr.add(i)` is 8-byte aligned; volatile zeroing cannot be optimized away.
        unsafe { core::ptr::write_volatile(ptr.add(i), 0) };
    }
    Ok(())
}

const _: () = {
    // Layout sanity for the paging walker indices.
    assert!(PAGE_SHIFT == 12);
    assert!(PAGE_BYTES == 4096);
    assert!(PTE_ADDR_MASK == 0x000F_FFFF_FFFF_F000);
};
