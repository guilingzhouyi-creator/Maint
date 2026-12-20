//! Dual-CPL3 measured ELF64 loader & isolated PML4 staging for Ring 1 `\EFI\OS\SYSD.ELF`
//! (`CR3 #1 / ASID=1`) and Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`).
//!
//! Hardware isolation invariants verified before `ExitBootServices`:
//! - `SYSD.ELF` (`PML4 #1`) and `CONSOLE.ELF` (`PML4 #2`) share ONLY higher-half kernel `[256..512]`
//!   (`PTE_USER=0`) and the validated `ConsoleShmPortalV2` window.
//! - `SYSD.ELF` code/stack and `KERN_RING1_PRIVATE_VA` are strictly UNMAPPED in `CONSOLE.ELF` `PML4 #2`.

use core::ffi::c_void;

use os_abi::arch_port::PagePerms;
use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE, CONSOLE_PORTAL_FLAG_SELFCHECK,
    ConsoleShmPortalHeaderV2, INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK,
    InitUserProcessDescV2,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_PAGE_BYTES_U64, DOMAIN_CONSOLE, DOMAIN_GOV, KERN_CAP_RIGHT_ALL,
    KERN_CONSOLE_SHM_HEARTBEAT_OFF, KERN_CONSOLE_SHM_IDL_BUF_BYTES, KERN_CONSOLE_SHM_IDL_REP_OFF,
    KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS,
    KERN_CONSOLE_SHM_SURFACE_OFF, KERN_HHDM_OFFSET, KERN_KERNEL_STACK_GUARD_VA,
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, KERN_RING1_PRIVATE_PAGES,
    KERN_RING1_PRIVATE_VA, KERN_RING1_SYSD_BASE_VA, KERN_RING1_SYSD_MAX_IMAGE_BYTES,
    KERN_RING1_SYSD_STACK_BASE_VA, KERN_RING1_SYSD_STACK_GUARD_VA, KERN_RING1_SYSD_STACK_PAGES,
    KERN_RING1_SYSD_STACK_TOP_VA, KERN_USER_CONSOLE_MAX_IMAGE_BYTES, KERN_USER_CONSOLE_SHM_VA,
    KERN_USER_CONSOLE_STACK_BASE_VA, KERN_USER_CONSOLE_STACK_GUARD_VA,
    KERN_USER_CONSOLE_STACK_PAGES, KERN_USER_CONSOLE_STACK_TOP_VA, SVC_TIER_MAX,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::crypto::sha256;
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::stream_abi::StreamRenderHeartbeatV2;
use os_boot_uefi::{
    Elf64ParsedImage, PageFrameSink, PageTableBuilder, audit_page_tables_strict, lookup_leaf_pte,
    parse_and_validate_sysd_elf64, parse_and_validate_user_elf64,
};

use super::uefi_fs::{
    EfiBootServices, alloc_zeroed_pages, ascii_to_utf16z, free_pages, read_esp_file,
};

/// Result of staging optional Ring 1 `SYSD.ELF` and Ring 2 `CONSOLE.ELF` in isolated PML4s.
pub struct DualCpl3Staged {
    pub sysd: Option<InitUserProcessDescV2>,
    pub console: Option<InitUserProcessDescV2>,
}

struct EspPagesGuard {
    bs: *mut EfiBootServices,
    phys: u64,
    pages: usize,
}

impl Drop for EspPagesGuard {
    fn drop(&mut self) {
        // SAFETY: `bs` is valid before `ExitBootServices` and `(phys, pages)` is our temporary ESP read buffer.
        unsafe { free_pages(self.bs, self.phys, self.pages) };
    }
}

struct Cpl3ImageLayout {
    stack_base_va: u64,
    stack_top_va: u64,
    stack_guard_va: u64,
    stack_pages: usize,
    domain_id: u32,
    asid: u16,
    realm: ProcessRealm,
    pid: u8,
    map_ring1_private: bool,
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

struct Cpl3BuildCtx {
    kernel_pml4_phys: u64,
    kernel_entry_vaddr: u64,
    shm_phys: u64,
    total_shm_bytes: u32,
    interactive_mode: bool,
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `bs` is valid before `ExitBootServices` and `ctx` holds live boot mappings.
#[inline(never)]
unsafe fn build_isolated_cpl3_desc<S: PageFrameSink>(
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
        // SAFETY: Allocate CPL3 stack leaving `stack_guard_va` unmapped.
        let stack_phys = unsafe { alloc_zeroed_pages(bs, layout.stack_pages, false)? };
        let _ = ptb.map_range_4k(
            layout.stack_base_va,
            stack_phys,
            (layout.stack_pages * ABI_PAGE_BYTES) as u64,
            rw_nx,
        )?;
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
        let _ = ptb.map_range_4k(
            KERN_USER_CONSOLE_SHM_VA,
            ctx.shm_phys,
            u64::from(ctx.total_shm_bytes),
            rw_nx,
        )?;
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
    if !layout.map_ring1_private {
        // Hard boot-time proof: Ring 2 PML4 #2 NEVER maps SYSD.ELF or Ring 1 private pages!
        if lookup_leaf_pte(sink, pml4_phys, KERN_RING1_PRIVATE_VA)?.is_some()
            || lookup_leaf_pte(sink, pml4_phys, KERN_RING1_SYSD_BASE_VA)?.is_some()
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
    }

    let desc = InitUserProcessDescV2 {
        magic: 0,
        abi_version: 0,
        flags: if ctx.interactive_mode {
            INIT_USER_FLAG_INTERACTIVE
        } else {
            INIT_USER_FLAG_SELFCHECK
        },
        entry_vaddr: parsed.entry_vaddr,
        stack_top_vaddr: layout.stack_top_va,
        stack_guard_vaddr: layout.stack_guard_va,
        shm_portal_vaddr: KERN_USER_CONSOLE_SHM_VA,
        shm_portal_phys: ctx.shm_phys,
        shm_total_bytes: ctx.total_shm_bytes,
        image_bytes: elf_bytes.len() as u32,
        domain_id: layout.domain_id,
        reserved0: 0,
        image_sha256,
        page_table_root_phys: pml4_phys,
        asid: layout.asid,
        realm: layout.realm as u8,
        pid: layout.pid,
        reserved1: [0; 4],
        crc32c: 0,
    }
    .seal();
    desc.validate()?;
    Ok(desc)
}

/// Stage shared `ConsoleShmPortalV2` into kernel HHDM, then load & isolate both Ring 1
/// `\EFI\OS\SYSD.ELF` (`PML4 #1 / ASID=1`) and Ring 2 `\EFI\OS\CONSOLE.ELF` (`PML4 #2 / ASID=2`).
///
/// # Safety
/// Must be called before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist in `kernel_ptb`.
// ALLOW_REASON: bare-metal UEFI staging helper passes explicit physical/UEFI descriptors without heap and satisfies `REV001_UNSAFE_SAFETY`.
#[allow(clippy::too_many_arguments, clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist.
pub unsafe fn stage_dual_cpl3_bundle<S: PageFrameSink>(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    sink: &mut S,
    kernel_pml4_phys: u64,
    kernel_entry_vaddr: u64,
    kernel_sha256: &[u8; 32],
    gop_fb: Option<&BootFramebufferDescV2>,
    interactive_mode: bool,
) -> Result<DualCpl3Staged, KernelErrorCode> {
    const CONSOLE_PATH: [u16; 20] = ascii_to_utf16z(b"\\EFI\\OS\\CONSOLE.ELF");
    const SYSD_PATH: [u16; 17] = ascii_to_utf16z(b"\\EFI\\OS\\SYSD.ELF");

    let console_max_pages = KERN_USER_CONSOLE_MAX_IMAGE_BYTES / ABI_PAGE_BYTES;
    // SAFETY: Optional measured Ring 2 console binary read from ESP before ExitBootServices.
    let Ok((con_phys, con_len)) =
        (unsafe { read_esp_file(image_handle, bs, &CONSOLE_PATH, console_max_pages) })
    else {
        return Ok(DualCpl3Staged {
            sysd: None,
            console: None,
        });
    };
    let _con_guard = EspPagesGuard {
        bs,
        phys: con_phys,
        pages: console_max_pages,
    };
    // SAFETY: `read_esp_file` populated `con_len` bytes at `con_phys`.
    let con_bytes = unsafe { core::slice::from_raw_parts(con_phys as *const u8, con_len) };
    let con_parsed = parse_and_validate_user_elf64(con_bytes)?;

    let sysd_max_pages = KERN_RING1_SYSD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES;
    // SAFETY: Optional measured Ring 1 system daemon binary read from ESP before ExitBootServices.
    let sysd_page_info = unsafe { read_esp_file(image_handle, bs, &SYSD_PATH, sysd_max_pages) };
    let _sysd_guard = sysd_page_info.ok().map(|(s_phys, _)| EspPagesGuard {
        bs,
        phys: s_phys,
        pages: sysd_max_pages,
    });
    let sysd_loaded = match sysd_page_info {
        Ok((s_phys, s_len)) => {
            // SAFETY: `read_esp_file` populated `s_len` bytes at `s_phys`.
            let s_bytes = unsafe { core::slice::from_raw_parts(s_phys as *const u8, s_len) };
            let s_parsed = parse_and_validate_sysd_elf64(s_bytes)?;
            Some((s_bytes, s_parsed))
        }
        Err(_) => None,
    };

    // Allocate shared WB-RAM `ConsoleShmPortalV2` & map into kernel HHDM BEFORE cloning higher-half.
    let (fb_w, fb_h, fb_stride, px_fmt, surf_bytes, has_gop) = match gop_fb {
        Some(fb) => (
            fb.width,
            fb.height,
            fb.stride_pixels,
            fb.pixel_format,
            fb.stride_pixels
                .checked_mul(fb.height)
                .and_then(|px| px.checked_mul(4))
                .ok_or(KernelErrorCode::InvalidLength)?,
            true,
        ),
        None => (0, 0, 0, UI_PIXEL_FMT_BGRX8888, 65_536, false),
    };
    let raw_total = KERN_CONSOLE_SHM_SURFACE_OFF
        .checked_add(surf_bytes)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let shm_pages = (raw_total as usize).div_ceil(ABI_PAGE_BYTES);
    let total_shm_bytes = u32::try_from(
        shm_pages
            .checked_mul(ABI_PAGE_BYTES)
            .ok_or(KernelErrorCode::InvalidLength)?,
    )
    .map_err(|_| KernelErrorCode::InvalidLength)?;
    // SAFETY: Allocate contiguous zeroed WB-RAM pages for `ConsoleShmPortalV2`.
    let shm_phys = unsafe { alloc_zeroed_pages(bs, shm_pages, false)? };
    {
        let mut kpt = PageTableBuilder::from_existing(sink, kernel_pml4_phys);
        kpt.ensure_hhdm_2m_range(KERN_HHDM_OFFSET, shm_phys, u64::from(total_shm_bytes))?;
    }

    // Derive session entropy from hardware RDTSC + measured kernel SHA-256 (zero hardcoded seeds).
    // SAFETY: `RDTSC` is architecturally available on x86_64 and has no memory side effects.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut ent_in = [0u8; 40];
    ent_in[..32].copy_from_slice(kernel_sha256);
    ent_in[32..40].copy_from_slice(&tsc.to_le_bytes());
    let ent_hash = sha256(&ent_in);
    let ent_lo = u32::from_le_bytes([ent_hash[0], ent_hash[1], ent_hash[2], ent_hash[3]]);
    let ent_hi = u32::from_le_bytes([ent_hash[4], ent_hash[5], ent_hash[6], ent_hash[7]]);

    let mut portal_flags = if interactive_mode {
        CONSOLE_PORTAL_FLAG_INTERACTIVE
    } else {
        CONSOLE_PORTAL_FLAG_SELFCHECK
    };
    if has_gop {
        portal_flags |= CONSOLE_PORTAL_FLAG_HAS_GOP;
    }
    let portal_hdr = ConsoleShmPortalHeaderV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: px_fmt,
        fb_width: fb_w,
        fb_height: fb_h,
        fb_stride_pixels: fb_stride,
        boot_mode_flags: portal_flags,
        input_ring_offset: KERN_CONSOLE_SHM_INPUT_RING_OFF,
        input_ring_slots: KERN_CONSOLE_SHM_INPUT_SLOTS,
        theme_preset_id: ConsoleThemePreset::SlateDark as u16,
        idl_req_offset: KERN_CONSOLE_SHM_IDL_REQ_OFF,
        idl_rep_offset: KERN_CONSOLE_SHM_IDL_REP_OFF,
        idl_buf_bytes: KERN_CONSOLE_SHM_IDL_BUF_BYTES,
        surface_offset: KERN_CONSOLE_SHM_SURFACE_OFF,
        surface_bytes: surf_bytes,
        total_shm_bytes,
        surface_cap_slot: 1,
        surface_cap_gen: 1,
        input_cap_slot: 2,
        input_cap_gen: 1,
        idl_cap_slot: 3,
        idl_cap_gen: 1,
        portal_user_va: KERN_USER_CONSOLE_SHM_VA,
        portal_phys_base: shm_phys,
        boot_tick: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        session_entropy_lo: ent_lo,
        session_entropy_hi: ent_hi,
        principal_kind: 1,
        session_max_tier: SVC_TIER_MAX,
        session_realm: ProcessRealm::UserSession as u8,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    // SAFETY: `shm_phys` is our exclusive zeroed page-aligned WB-RAM portal before ExitBootServices.
    unsafe {
        core::ptr::write(shm_phys as *mut ConsoleShmPortalHeaderV2, portal_hdr);
        core::ptr::write(
            (shm_phys as usize + KERN_CONSOLE_SHM_HEARTBEAT_OFF) as *mut StreamRenderHeartbeatV2,
            StreamRenderHeartbeatV2::new(),
        );
    }

    let build_ctx = Cpl3BuildCtx {
        kernel_pml4_phys,
        kernel_entry_vaddr,
        shm_phys,
        total_shm_bytes,
        interactive_mode,
    };

    let sysd_desc = if let Some((s_bytes, s_parsed)) = sysd_loaded {
        let s_layout = Cpl3ImageLayout {
            stack_base_va: KERN_RING1_SYSD_STACK_BASE_VA,
            stack_top_va: KERN_RING1_SYSD_STACK_TOP_VA,
            stack_guard_va: KERN_RING1_SYSD_STACK_GUARD_VA,
            stack_pages: KERN_RING1_SYSD_STACK_PAGES,
            domain_id: u32::from(DOMAIN_GOV),
            asid: 1,
            realm: ProcessRealm::GovernanceControl,
            pid: 1,
            map_ring1_private: true,
        };
        // SAFETY: `bs` valid; builds isolated Ring 1 PML4 #1.
        Some(unsafe {
            build_isolated_cpl3_desc(bs, sink, &build_ctx, s_bytes, &s_parsed, &s_layout)?
        })
    } else {
        None
    };

    let con_layout = Cpl3ImageLayout {
        stack_base_va: KERN_USER_CONSOLE_STACK_BASE_VA,
        stack_top_va: KERN_USER_CONSOLE_STACK_TOP_VA,
        stack_guard_va: KERN_USER_CONSOLE_STACK_GUARD_VA,
        stack_pages: KERN_USER_CONSOLE_STACK_PAGES,
        domain_id: u32::from(DOMAIN_CONSOLE),
        asid: 2,
        realm: ProcessRealm::UserSession,
        pid: 2,
        map_ring1_private: false,
    };
    // SAFETY: `bs` valid; builds isolated Ring 2 PML4 #2 (zero SYSD / Ring 1 private mappings!).
    let console_desc = unsafe {
        build_isolated_cpl3_desc(bs, sink, &build_ctx, con_bytes, &con_parsed, &con_layout)?
    };

    Ok(DualCpl3Staged {
        sysd: sysd_desc,
        console: Some(console_desc),
    })
}
