//! Multi-CPL3 measured ELF64 loader & isolated PML4 staging for Ring 1 `\EFI\OS\SYSD.ELF`
//! (`CR3 #1 / ASID=1`), Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`), and optional isolated
//! `\EFI\OS\BLKDRV.ELF` (`CR3 #3 / ASID=3`).

use core::ffi::c_void;

use os_abi::blkdrv_shm::{BLKDRV_SHM_BYTES, BlkDrvPortal};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_DESKTOP_SHELL,
    CONSOLE_PORTAL_FLAG_DEV_MODE, CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE,
    CONSOLE_PORTAL_FLAG_SELFCHECK, ConsoleShmPortalHeader, InitUserProcessDesc,
};
use os_abi::constants::*;
use os_abi::crypto::sha256;
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_boot_uefi::{
    PageFrameSink, PageTableBuilder, parse_and_validate_blkdrv_elf64,
    parse_and_validate_sysd_elf64, parse_and_validate_user_elf64,
};

pub(crate) use super::uefi_cpl3_iso::map_parsed_elf_segments;
use super::uefi_cpl3_iso::{Cpl3BuildCtx, Cpl3ImageLayout, build_isolated_cpl3_desc};
use super::uefi_ext_catalog::stage_external_boot_catalog;
use super::uefi_fs::{EfiBootServices, alloc_zeroed_pages, free_pages, read_esp_file};

/// Result of staging optional Ring 1 `SYSD.ELF`, initial Ring 2 (`CONSOLE.ELF` or `DESKTOP.ELF`),
/// isolated `BLKDRV.ELF`, and measured read-only `BootImageCatalog`.
pub struct MultiCpl3Staged {
    pub sysd: Option<InitUserProcessDesc>,
    pub console: Option<InitUserProcessDesc>,
    pub blkdrv: Option<InitUserProcessDesc>,
    pub ext_catalog_phys: u64,
    pub desktop_active: bool,
}

struct EspPagesGuard {
    bs: *mut EfiBootServices,
    phys: u64,
    pages: usize,
}

impl Drop for EspPagesGuard {
    fn drop(&mut self) {
        // SAFETY: `bs` is valid before `ExitBootServices` and `(phys, pages)` is our temporary ESP buffer.
        unsafe { free_pages(self.bs, self.phys, self.pages) };
    }
}

/// Stage shared `ConsoleShmPortal` & optional `BlkDrvShm` into kernel HHDM, then load & isolate
/// `SYSD.ELF` (`PML4 #1`), `CONSOLE.ELF` (`PML4 #2`), and optional `BLKDRV.ELF` (`PML4 #3`).
///
/// # Safety
/// Must be called before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist.
pub(crate) struct LoadedEspElf {
    phys: u64,
    len: usize,
    pub(crate) parsed: os_boot_uefi::Elf64ParsedImage,
    _guard: EspPagesGuard,
}

impl LoadedEspElf {
    #[inline]
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: `read_esp_file` populated `self.len` readable bytes at `self.phys` guarded by `_guard`.
        unsafe { core::slice::from_raw_parts(self.phys as *const u8, self.len) }
    }
}

#[inline(never)]
// ALLOW_REASON: bare-metal UEFI ESP loader passes explicit firmware handles and satisfies `REV001_UNSAFE_SAFETY`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes before `ExitBootServices` to load & validate an optional ESP ELF under `\EFI\OS\`.
pub(crate) unsafe fn load_and_parse_esp_elf(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    filename_ascii: &[u8],
    max_pages: usize,
    parse_fn: fn(&[u8]) -> Result<os_boot_uefi::Elf64ParsedImage, KernelErrorCode>,
) -> Result<Option<LoadedEspElf>, KernelErrorCode> {
    let mut path_u16 = [0u16; 24];
    const PREFIX: &[u8] = b"\\EFI\\OS\\";
    for (i, &b) in PREFIX.iter().chain(filename_ascii.iter()).enumerate() {
        if i + 1 < path_u16.len() {
            path_u16[i] = u16::from(b);
        }
    }
    let plen = (PREFIX.len() + filename_ascii.len() + 1).min(path_u16.len());
    let (phys, len) = match {
        // SAFETY: Optional measured CPL3 ELF read from ESP before ExitBootServices.
        unsafe { read_esp_file(image_handle, bs, &path_u16[..plen], max_pages) }
    } {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let guard = EspPagesGuard {
        bs,
        phys,
        pages: max_pages,
    };
    // SAFETY: `read_esp_file` populated `len` readable bytes at `phys`.
    let bytes = unsafe { core::slice::from_raw_parts(phys as *const u8, len) };
    let parsed = parse_fn(bytes)?;
    Ok(Some(LoadedEspElf {
        phys,
        len,
        parsed,
        _guard: guard,
    }))
}

// ALLOW_REASON: bare-metal UEFI staging helper passes explicit physical/UEFI descriptors without heap and satisfies `REV001_UNSAFE_SAFETY`.
#[allow(clippy::too_many_arguments, clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist.
pub unsafe fn stage_multi_cpl3_bundle<S: PageFrameSink>(
    image_handle: *mut c_void,
    bs: *mut EfiBootServices,
    sink: &mut S,
    kernel_pml4_phys: u64,
    kernel_entry_vaddr: u64,
    kernel_sha256: &[u8; 32],
    gop_fb: Option<&BootFramebufferDesc>,
    boot_mode: u8,
) -> Result<MultiCpl3Staged, KernelErrorCode> {
    let (dev_mode, mode_kind) = ((boot_mode & 0x80) != 0, boot_mode & 0x7F);
    let (interactive_mode, desktop_requested) = (mode_kind != 0, mode_kind == 2);

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let Some(con_elf) = (unsafe {
        load_and_parse_esp_elf(
            image_handle,
            bs,
            b"CONSOLE.ELF",
            KERN_USER_CONSOLE_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_user_elf64,
        )?
    }) else {
        return Ok(MultiCpl3Staged {
            sysd: None,
            console: None,
            blkdrv: None,
            ext_catalog_phys: 0,
            desktop_active: false,
        });
    };

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let desk_elf = unsafe {
        load_and_parse_esp_elf(
            image_handle,
            bs,
            b"DESKTOP.ELF",
            KERN_USER_DESKTOP_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_user_elf64,
        )?
    };
    let desktop_active = desktop_requested && desk_elf.is_some();

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let sysd_elf = unsafe {
        load_and_parse_esp_elf(
            image_handle,
            bs,
            b"SYSD.ELF",
            KERN_RING1_SYSD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_sysd_elf64,
        )?
    };

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let blk_elf = unsafe {
        load_and_parse_esp_elf(
            image_handle,
            bs,
            b"BLKDRV.ELF",
            KERN_DRV_BLK_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_blkdrv_elf64,
        )?
    };

    let (fb_w, fb_h, fb_stride, px_fmt, surf_bytes, has_gop) = match gop_fb {
        Some(fb) => {
            // Allocate L2-cache-hot band staging buffer (64px @ <=2K, 32px @ 4K -> <= 480 KiB).
            let max_band = if fb.stride_pixels >= 3200 {
                32
            } else {
                KERN_CONSOLE_SHM_BAND_MAX_HEIGHT_PX
            };
            let band_h = fb.height.min(max_band);
            (
                fb.width,
                fb.height,
                fb.stride_pixels,
                fb.pixel_format,
                fb.stride_pixels
                    .checked_mul(band_h)
                    .and_then(|px| px.checked_mul(4))
                    .ok_or(KernelErrorCode::InvalidLength)?,
                true,
            )
        }
        None => (
            0,
            0,
            0,
            UI_PIXEL_FMT_BGRX8888,
            KERN_CONSOLE_SHM_SURFACE_OFF,
            false,
        ),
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
    // SAFETY: Allocate contiguous zeroed WB-RAM pages for `ConsoleShmPortal` & optional `BlkDrvShm`.
    let shm_phys = unsafe { alloc_zeroed_pages(bs, shm_pages, false)? };
    let blkdrv_shm_phys = if blk_elf.is_some() {
        // SAFETY: Dedicated 2-page SHM mapped ONLY into `SYSD.ELF` & `BLKDRV.ELF` (never Ring 2).
        let p = unsafe { alloc_zeroed_pages(bs, BLKDRV_SHM_BYTES / ABI_PAGE_BYTES, false)? };
        // SAFETY: `p` is an exclusive zeroed 8 KiB physical region before ExitBootServices.
        unsafe { core::ptr::write(p as *mut BlkDrvPortal, BlkDrvPortal::empty()) };
        p
    } else {
        0
    };
    {
        let mut kpt = PageTableBuilder::from_existing(sink, kernel_pml4_phys);
        kpt.ensure_hhdm_2m_range(KERN_HHDM_OFFSET, shm_phys, u64::from(total_shm_bytes))?;
        if blkdrv_shm_phys != 0 {
            kpt.ensure_hhdm_2m_range(KERN_HHDM_OFFSET, blkdrv_shm_phys, BLKDRV_SHM_BYTES as u64)?;
        }
    }

    // SAFETY: `RDTSC` is architecturally available on x86_64 and has no memory side effects.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut ent_in = [0u8; 40];
    ent_in[..32].copy_from_slice(kernel_sha256);
    ent_in[32..40].copy_from_slice(&tsc.to_le_bytes());
    let ent_hash = sha256(&ent_in);
    let ent_lo = u32::from_le_bytes([ent_hash[0], ent_hash[1], ent_hash[2], ent_hash[3]]);
    let ent_hi = u32::from_le_bytes([ent_hash[4], ent_hash[5], ent_hash[6], ent_hash[7]]);

    let portal_flags = if interactive_mode {
        CONSOLE_PORTAL_FLAG_INTERACTIVE
    } else {
        CONSOLE_PORTAL_FLAG_SELFCHECK
    } | if has_gop {
        CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING
    } else {
        0
    } | if desktop_active {
        CONSOLE_PORTAL_FLAG_DESKTOP_SHELL
    } else {
        0
    } | if dev_mode {
        CONSOLE_PORTAL_FLAG_DEV_MODE
    } else {
        0
    };
    let portal_hdr = ConsoleShmPortalHeader {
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
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
        session_max_tier: SVC_TIER_MAX,
        session_realm: ProcessRealm::UserSession as u8,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    // SAFETY: `shm_phys` is our exclusive zeroed page-aligned WB-RAM portal before ExitBootServices.
    unsafe {
        core::ptr::write(shm_phys as *mut ConsoleShmPortalHeader, portal_hdr);
        core::ptr::write(
            (shm_phys as usize + KERN_CONSOLE_SHM_HEARTBEAT_OFF) as *mut StreamRenderHeartbeat,
            StreamRenderHeartbeat::new(),
        );
    }

    let build_ctx = Cpl3BuildCtx {
        kernel_pml4_phys,
        kernel_entry_vaddr,
        shm_phys,
        total_shm_bytes,
        blkdrv_shm_phys,
        interactive_mode,
    };

    const CON_LAYOUT: Cpl3ImageLayout = Cpl3ImageLayout {
        stack_guard_va: KERN_USER_CONSOLE_STACK_GUARD_VA,
        stack_pages: KERN_USER_CONSOLE_STACK_PAGES as u16,
        domain_id: DOMAIN_CONSOLE,
        asid: 2,
        realm: ProcessRealm::UserSession,
        pid: 2,
        map_ring1_private: false,
        map_console_shm: true,
        map_blkdrv_shm: false,
    };
    const BLK_LAYOUT: Cpl3ImageLayout = Cpl3ImageLayout {
        stack_guard_va: KERN_DRV_BLK_STACK_GUARD_VA,
        stack_pages: KERN_DRV_BLK_STACK_PAGES as u16,
        domain_id: DOMAIN_STORAGE,
        asid: 3,
        realm: ProcessRealm::DriverHost,
        pid: 3,
        map_ring1_private: false,
        map_console_shm: false,
        map_blkdrv_shm: true,
    };

    let sysd_desc = if let Some(ref s_elf) = sysd_elf {
        let s_layout = Cpl3ImageLayout {
            stack_guard_va: KERN_RING1_SYSD_STACK_GUARD_VA,
            stack_pages: KERN_RING1_SYSD_STACK_PAGES as u16,
            domain_id: DOMAIN_GOV,
            asid: 1,
            realm: ProcessRealm::GovernanceControl,
            pid: 1,
            map_ring1_private: true,
            map_console_shm: true,
            map_blkdrv_shm: blkdrv_shm_phys != 0,
        };
        // SAFETY: `bs` valid; builds isolated Ring 1 PML4 #1.
        Some(unsafe {
            build_isolated_cpl3_desc(
                bs,
                sink,
                &build_ctx,
                s_elf.bytes(),
                &s_elf.parsed,
                &s_layout,
            )?
        })
    } else {
        None
    };

    let (init_elf, init_guard_va, init_stack_pages) =
        if let (true, Some(d_elf)) = (desktop_active, &desk_elf) {
            (
                d_elf,
                KERN_USER_DESKTOP_STACK_GUARD_VA,
                KERN_USER_DESKTOP_STACK_PAGES as u16,
            )
        } else {
            (
                &con_elf,
                KERN_USER_CONSOLE_STACK_GUARD_VA,
                KERN_USER_CONSOLE_STACK_PAGES as u16,
            )
        };
    let init_layout = Cpl3ImageLayout {
        stack_guard_va: init_guard_va,
        stack_pages: init_stack_pages,
        ..CON_LAYOUT
    };
    // SAFETY: `bs` valid; builds isolated Ring 2 initial session PML4 #2 (zero SYSD/BLKDRV mappings!).
    let console_desc = unsafe {
        build_isolated_cpl3_desc(
            bs,
            sink,
            &build_ctx,
            init_elf.bytes(),
            &init_elf.parsed,
            &init_layout,
        )?
    };

    let blkdrv_desc = if let Some(ref b_elf) = blk_elf {
        // SAFETY: `bs` valid; builds isolated CPL3 driver PML4 #3 (zero SYSD/CONSOLE mappings!).
        Some(unsafe {
            build_isolated_cpl3_desc(
                bs,
                sink,
                &build_ctx,
                b_elf.bytes(),
                &b_elf.parsed,
                &BLK_LAYOUT,
            )?
        })
    } else {
        None
    };

    // SAFETY: `image_handle` and `bs` are valid before `ExitBootServices`.
    let ext_catalog_phys = unsafe {
        stage_external_boot_catalog(
            image_handle,
            bs,
            sink,
            kernel_pml4_phys,
            &con_elf,
            desk_elf.as_ref(),
        )?
    };

    Ok(MultiCpl3Staged {
        sysd: sysd_desc,
        console: Some(console_desc),
        blkdrv: blkdrv_desc,
        ext_catalog_phys,
        desktop_active,
    })
}

// ── Consolidated Submodule: `uefi_cpl3_iso` ─────────────────────────────────────
/// Isolated CPL3 PML4 builder & boot-time cross-domain unmapped proofs for `os-boot-uefi`.
#[cfg(target_os = "uefi")]
pub(super) mod uefi_cpl3_iso {
    use os_abi::arch_port::PagePerms;
    use os_abi::blkdrv_shm::BLKDRV_SHM_BYTES;
    use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
    use os_abi::compositor_abi::{
        INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK, InitUserProcessDesc,
    };
    use os_abi::constants::{
        ABI_PAGE_BYTES, ABI_PAGE_BYTES_U64, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_DRV_BLK_BASE_VA,
        KERN_DRV_BLK_SHM_VA, KERN_KERNEL_STACK_GUARD_VA, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
        KERN_PAGE_PERM_WRITE, KERN_RING1_PRIVATE_PAGES, KERN_RING1_PRIVATE_VA,
        KERN_RING1_SYSD_BASE_VA, KERN_USER_CONSOLE_BASE_VA, KERN_USER_CONSOLE_SHM_VA,
    };
    use os_abi::crypto::sha256;
    use os_abi::error::KernelErrorCode;
    use os_abi::fast_status::CONSOLE_SHM_CONTROL_DOMAINS;
    use os_abi::operation_abi::ProcessRealm;
    use os_arch_x86_64::paging::{PTE_NX, PTE_WRITE};
    use os_boot_uefi::{
        Elf64ParsedImage, PageFrameSink, PageTableBuilder, audit_page_tables_strict,
        lookup_leaf_pte,
    };

    use super::super::uefi_fs::{EfiBootServices, alloc_zeroed_pages};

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
    ) -> Result<InitUserProcessDesc, KernelErrorCode> {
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
        let forbidden = [
            (true, layout.stack_guard_va),
            (!layout.map_ring1_private, KERN_RING1_PRIVATE_VA),
            (!layout.map_ring1_private, KERN_RING1_SYSD_BASE_VA),
            (!layout.map_blkdrv_shm, KERN_DRV_BLK_SHM_VA),
            (!layout.map_blkdrv_shm, KERN_DRV_BLK_BASE_VA),
            (!layout.map_console_shm, KERN_USER_CONSOLE_SHM_VA),
            (!layout.map_console_shm, KERN_USER_CONSOLE_BASE_VA),
        ];
        for &(must_unmap, va) in &forbidden {
            if must_unmap && lookup_leaf_pte(sink, pml4_phys, va)?.is_some() {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        if layout.map_console_shm {
            let is_ring1 = layout.realm == ProcessRealm::GovernanceControl;
            for slice in CONSOLE_SHM_CONTROL_DOMAINS {
                let want = if is_ring1 {
                    slice.ring1_perms
                } else {
                    slice.ring2_perms
                };
                let va =
                    KERN_USER_CONSOLE_SHM_VA + u64::from(slice.page_offset) * ABI_PAGE_BYTES_U64;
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
        let desc = InitUserProcessDesc {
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
}

// ── Consolidated Submodule: `uefi_trampoline` ─────────────────────────────────────
/// Physical UEFI 4 KiB frame pool (`PageFrameSink`) and SMEP-safe higher-half CR3 jump trampoline.
#[cfg(target_os = "uefi")]
pub(super) mod uefi_trampoline {
    use core::arch::asm;

    use os_abi::error::KernelErrorCode;
    use os_boot_uefi::PageFrameSink;

    const PAGE_BYTES: usize = 4096;

    /// Physical 4 KiB frame pool implementing [`PageFrameSink`] directly over identity-mapped UEFI RAM.
    pub struct PhysPoolFrameSink {
        base_phys: u64,
        total_pages: usize,
        used_pages: usize,
    }

    impl PhysPoolFrameSink {
        pub const fn new(base_phys: u64, total_pages: usize) -> Self {
            Self {
                base_phys,
                total_pages,
                used_pages: 0,
            }
        }

        fn is_in_pool(&self, table_phys: u64) -> bool {
            let end = self
                .base_phys
                .saturating_add((self.used_pages * PAGE_BYTES) as u64);
            table_phys >= self.base_phys
                && table_phys < end
                && table_phys.is_multiple_of(PAGE_BYTES as u64)
        }
    }

    impl PageFrameSink for PhysPoolFrameSink {
        fn alloc_zeroed_table(&mut self) -> Result<u64, KernelErrorCode> {
            if self.used_pages >= self.total_pages {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let phys = self
                .base_phys
                .saturating_add((self.used_pages * PAGE_BYTES) as u64);
            self.used_pages += 1;
            // SAFETY: `phys` lies inside our exclusive UEFI `AllocatePages` pool, 4 KiB aligned.
            unsafe {
                core::ptr::write_bytes(phys as *mut u8, 0, PAGE_BYTES);
            }
            Ok(phys)
        }

        fn read_entry(&self, table_phys: u64, index: usize) -> Result<u64, KernelErrorCode> {
            if index >= 512 || !self.is_in_pool(table_phys) {
                return Err(KernelErrorCode::InvalidField);
            }
            // SAFETY: `table_phys` is a valid allocated pool page and `index < 512`.
            Ok(unsafe { core::ptr::read_volatile((table_phys as *const u64).add(index)) })
        }

        fn write_entry(
            &mut self,
            table_phys: u64,
            index: usize,
            value: u64,
        ) -> Result<(), KernelErrorCode> {
            if index >= 512 || !self.is_in_pool(table_phys) {
                return Err(KernelErrorCode::InvalidField);
            }
            // SAFETY: `table_phys` is a valid allocated pool page and `index < 512`.
            unsafe {
                core::ptr::write_volatile((table_phys as *mut u64).add(index), value);
            }
            Ok(())
        }
    }

    /// 15-byte x86_64 machine-code trampoline: `cli; mov cr3, rdi; mov rsp, rsi; mov rdi, rdx; call rcx; hlt; jmp -3`.
    const CR3_JUMP_TRAMPOLINE: [u8; 15] = [
        0xFA, // cli
        0x0F, 0x22, 0xDF, // mov cr3, rdi
        0x48, 0x89, 0xF4, // mov rsp, rsi
        0x48, 0x89, 0xD7, // mov rdi, rdx
        0xFF, 0xD1, // call rcx
        0xF4, // hlt
        0xEB, 0xFD, // jmp short -3
    ];

    /// Enable `CR0.WP` + `IA32_EFER.NXE`, install the 15-byte identity-mapped trampoline, and
    /// jump cleanly into higher-half `os-kernel::_start(boot_info_hhdm_va)`.
    ///
    /// # Safety
    /// Must be called ONLY after `ExitBootServices` and `audit_page_tables_strict` pass; `tramp_phys`
    /// must be identity-mapped `R|X` (supervisor, `PTE_USER == 0`) in `pml4_phys`.
    pub unsafe fn switch_cr3_and_jump_higher_half(
        tramp_phys: u64,
        pml4_phys: u64,
        kernel_stack_top: u64,
        boot_info_hhdm_va: u64,
        kernel_entry_va: u64,
    ) -> ! {
        // SAFETY: `tramp_phys` is our exclusive `EFI_LOADER_CODE` 4 KiB page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                CR3_JUMP_TRAMPOLINE.as_ptr(),
                tramp_phys as *mut u8,
                CR3_JUMP_TRAMPOLINE.len(),
            );
        }
        // SAFETY: Ensure `CR0.WP` (bit 16) and `IA32_EFER.NXE` (bit 11) are enabled at CPL0 before
        // activating W^X page tables carrying `PTE_NX`.
        unsafe {
            asm!(
                "mov rax, cr0",
                "or rax, 0x10000",
                "mov cr0, rax",
                "mov ecx, 0xC0000080",
                "rdmsr",
                "or eax, 0x800",
                "wrmsr",
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                options(nostack)
            );
        }
        // SAFETY: `tramp_phys` contains valid 64-bit `sysv64` trampoline code mapped `R|X` in both
        // current OVMF page tables and `pml4_phys`.
        let tramp: extern "sysv64" fn(u64, u64, u64, u64) -> ! =
            unsafe { core::mem::transmute(tramp_phys as usize) };
        tramp(
            pml4_phys,
            kernel_stack_top,
            boot_info_hhdm_va,
            kernel_entry_va,
        )
    }
}
