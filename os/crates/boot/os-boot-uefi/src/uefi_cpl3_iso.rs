//! Isolated CPL3 PML4 builder & boot-time cross-domain unmapped proofs for `os-boot-uefi`.

use os_abi::arch_port::PagePerms;
use os_abi::blkdrv_shm::BLKDRV_SHM_BYTES;
use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
use os_abi::compositor_abi::{
    INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK, InitUserProcessDescV2,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_PAGE_BYTES_U64, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_DRV_BLK_BASE_VA,
    KERN_DRV_BLK_SHM_VA, KERN_KERNEL_STACK_GUARD_VA, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE, KERN_RING1_PRIVATE_PAGES, KERN_RING1_PRIVATE_VA, KERN_RING1_SYSD_BASE_VA,
    KERN_USER_CONSOLE_BASE_VA, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::crypto::sha256;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::CONSOLE_SHM_CONTROL_DOMAINS;
use os_abi::operation_abi::ProcessRealm;
use os_arch_x86_64::paging::{PTE_NX, PTE_WRITE};
use os_boot_uefi::{
    Elf64ParsedImage, PageFrameSink, PageTableBuilder, audit_page_tables_strict, lookup_leaf_pte,
};

use super::uefi_fs::{EfiBootServices, alloc_zeroed_pages};

pub(crate) struct Cpl3ImageLayout {
    pub stack_guard_va: u64,
    pub stack_pages: u16,
    pub domain_id: u16,
    pub asid: u8,
    pub realm: ProcessRealm,
    pub pid: u8,
    pub map_ring1_private: bool,
    pub map_console_shm: bool,
    pub map_blkdrv_shm: bool,
}

pub(crate) struct Cpl3BuildCtx {
    pub kernel_pml4_phys: u64,
    pub kernel_entry_vaddr: u64,
    pub shm_phys: u64,
    pub total_shm_bytes: u32,
    pub blkdrv_shm_phys: u64,
    pub interactive_mode: bool,
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `bs` is valid before `ExitBootServices` and `parsed` validated `elf_bytes`.
#[inline(never)]
pub(crate) unsafe fn map_parsed_elf_segments<S: PageFrameSink>(
    bs: *mut EfiBootServices,
    ptb: &mut PageTableBuilder<'_, S>,
    elf_bytes: &[u8],
    parsed: &Elf64ParsedImage,
) -> Result<(), KernelErrorCode> {
    for idx in 0..parsed.load_count {
        let seg = parsed.load_segments[idx];
        let file_off = parsed.file_offsets[idx] as usize;
        let seg_va_base = seg.vaddr & !(ABI_PAGE_BYTES_U64 - 1);
        let page_off = (seg.vaddr & (ABI_PAGE_BYTES_U64 - 1)) as usize;
        let pages = page_off
            .saturating_add(seg.mem_len as usize)
            .div_ceil(ABI_PAGE_BYTES);
        // SAFETY: Allocates dedicated zeroed 4 KiB pages for this W^X CPL3 ELF segment.
        let seg_phys = unsafe { alloc_zeroed_pages(bs, pages, false)? };
        let flen = seg.file_len as usize;
        if flen > 0 {
            // SAFETY: Bounds validated by ELF64 parser.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    elf_bytes.as_ptr().add(file_off),
                    (seg_phys as *mut u8).add(page_off),
                    flen,
                );
            }
        }
        let perms = if (seg.flags & ELF_PF_X) != 0 {
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC)
        } else if (seg.flags & ELF_PF_W) != 0 {
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE)
        } else {
            PagePerms(KERN_PAGE_PERM_READ)
        };
        let _ = ptb.map_range_4k(
            seg_va_base,
            seg_phys,
            (pages * ABI_PAGE_BYTES) as u64,
            perms,
        )?;
    }
    Ok(())
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `bs` is valid before `ExitBootServices` and `ctx` holds live boot mappings.
#[inline(never)]
pub(crate) unsafe fn build_isolated_cpl3_desc<S: PageFrameSink>(
    bs: *mut EfiBootServices,
    sink: &mut S,
    ctx: &Cpl3BuildCtx,
    elf_bytes: &[u8],
    parsed: &Elf64ParsedImage,
    layout: &Cpl3ImageLayout,
) -> Result<InitUserProcessDescV2, KernelErrorCode> {
    let image_sha256 = sha256(elf_bytes);
    let rw_nx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);

    let pml4_phys = {
        let mut ptb = PageTableBuilder::clone_higher_half(sink, ctx.kernel_pml4_phys)?;
        // SAFETY: `bs` is valid before `ExitBootServices`.
        unsafe { map_parsed_elf_segments(bs, &mut ptb, elf_bytes, parsed)? };
        let stack_pages = usize::from(layout.stack_pages);
        let stack_base_va = layout.stack_guard_va + ABI_PAGE_BYTES_U64;
        let stack_bytes = (stack_pages * ABI_PAGE_BYTES) as u64;
        // SAFETY: Allocate CPL3 stack leaving `stack_guard_va` unmapped.
        let stack_phys = unsafe { alloc_zeroed_pages(bs, stack_pages, false)? };
        let _ = ptb.map_range_4k(stack_base_va, stack_phys, stack_bytes, rw_nx)?;
        if layout.map_ring1_private {
            // SAFETY: Allocate Ring 1 exclusive private governance/Layer-2 backing pages.
            let priv_phys = unsafe { alloc_zeroed_pages(bs, KERN_RING1_PRIVATE_PAGES, false)? };
            let _ = ptb.map_range_4k(
                KERN_RING1_PRIVATE_VA,
                priv_phys,
                (KERN_RING1_PRIVATE_PAGES * ABI_PAGE_BYTES) as u64,
                rw_nx,
            )?;
        }
        if layout.map_console_shm {
            let is_ring1 = layout.realm == ProcessRealm::GovernanceControl;
            for slice in CONSOLE_SHM_CONTROL_DOMAINS {
                let perms_bits = if is_ring1 {
                    slice.ring1_perms
                } else {
                    slice.ring2_perms
                };
                if perms_bits == 0 {
                    continue;
                }
                let off = u64::from(slice.page_offset) * ABI_PAGE_BYTES_U64;
                let len = u64::from(slice.page_count) * ABI_PAGE_BYTES_U64;
                let _ = ptb.map_range_4k(
                    KERN_USER_CONSOLE_SHM_VA + off,
                    ctx.shm_phys + off,
                    len,
                    PagePerms(perms_bits),
                )?;
            }
            let surf_off = u64::from(KERN_CONSOLE_SHM_SURFACE_OFF);
            let surf_len = u64::from(ctx.total_shm_bytes).saturating_sub(surf_off);
            if surf_len > 0 {
                let _ = ptb.map_range_4k(
                    KERN_USER_CONSOLE_SHM_VA + surf_off,
                    ctx.shm_phys + surf_off,
                    surf_len,
                    rw_nx,
                )?;
            }
        }
        if layout.map_blkdrv_shm && ctx.blkdrv_shm_phys != 0 {
            let _ = ptb.map_range_4k(
                KERN_DRV_BLK_SHM_VA,
                ctx.blkdrv_shm_phys,
                BLKDRV_SHM_BYTES as u64,
                rw_nx,
            )?;
        }
        ptb.pml4_phys()
    };

    let _ = audit_page_tables_strict(
        sink,
        pml4_phys,
        ctx.kernel_entry_vaddr,
        KERN_KERNEL_STACK_GUARD_VA,
    )?;
    if lookup_leaf_pte(sink, pml4_phys, layout.stack_guard_va)?.is_some() {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if !layout.map_ring1_private
        && (lookup_leaf_pte(sink, pml4_phys, KERN_RING1_PRIVATE_VA)?.is_some()
            || lookup_leaf_pte(sink, pml4_phys, KERN_RING1_SYSD_BASE_VA)?.is_some())
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if !layout.map_blkdrv_shm
        && (lookup_leaf_pte(sink, pml4_phys, KERN_DRV_BLK_SHM_VA)?.is_some()
            || lookup_leaf_pte(sink, pml4_phys, KERN_DRV_BLK_BASE_VA)?.is_some())
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if !layout.map_console_shm
        && (lookup_leaf_pte(sink, pml4_phys, KERN_USER_CONSOLE_SHM_VA)?.is_some()
            || lookup_leaf_pte(sink, pml4_phys, KERN_USER_CONSOLE_BASE_VA)?.is_some())
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if layout.map_console_shm {
        let is_ring1 = layout.realm == ProcessRealm::GovernanceControl;
        for slice in CONSOLE_SHM_CONTROL_DOMAINS {
            let want = if is_ring1 {
                slice.ring1_perms
            } else {
                slice.ring2_perms
            };
            let va = KERN_USER_CONSOLE_SHM_VA + u64::from(slice.page_offset) * ABI_PAGE_BYTES_U64;
            let got = lookup_leaf_pte(sink, pml4_phys, va)?;
            let ok = if want == 0 {
                got.is_none()
            } else {
                let want_w = (want & KERN_PAGE_PERM_WRITE) != 0;
                got.is_some_and(|p| ((p & PTE_WRITE) != 0) == want_w && (p & PTE_NX) != 0)
            };
            if !ok {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
    }

    let (portal_va, portal_phys, portal_bytes) = if layout.map_console_shm {
        (KERN_USER_CONSOLE_SHM_VA, ctx.shm_phys, ctx.total_shm_bytes)
    } else {
        (
            KERN_DRV_BLK_SHM_VA,
            ctx.blkdrv_shm_phys,
            BLKDRV_SHM_BYTES as u32,
        )
    };
    let desc = InitUserProcessDescV2 {
        magic: 0,
        abi_version: 0,
        flags: if ctx.interactive_mode {
            INIT_USER_FLAG_INTERACTIVE
        } else {
            INIT_USER_FLAG_SELFCHECK
        },
        entry_vaddr: parsed.entry_vaddr,
        stack_top_vaddr: layout.stack_guard_va
            + (u64::from(layout.stack_pages) + 1) * ABI_PAGE_BYTES_U64
            - 16,
        stack_guard_vaddr: layout.stack_guard_va,
        shm_portal_vaddr: portal_va,
        shm_portal_phys: portal_phys,
        shm_total_bytes: portal_bytes,
        image_bytes: elf_bytes.len() as u32,
        domain_id: u32::from(layout.domain_id),
        reserved0: 0,
        image_sha256,
        page_table_root_phys: pml4_phys,
        asid: u16::from(layout.asid),
        realm: layout.realm as u8,
        pid: layout.pid,
        reserved1: [0; 4],
        crc32c: 0,
    }
    .seal();
    desc.validate()?;
    Ok(desc)
}
