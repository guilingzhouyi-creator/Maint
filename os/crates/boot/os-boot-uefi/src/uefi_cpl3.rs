//! Multi-CPL3 measured ELF64 loader & isolated PML4 staging for Ring 1 `\EFI\OS\SYSD.ELF`
//! (`CR3 #1 / ASID=1`), Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`), and optional isolated
//! `\EFI\OS\BLKDRV.ELF` (`CR3 #3 / ASID=3`).

use core::ffi::c_void;

use os_abi::blkdrv_shm::{BLKDRV_SHM_BYTES, BlkDrvPortal};
use os_abi::boot_image_catalog::{
    BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BootImageCatalog, BootImageEntry,
};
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
use super::uefi_fs::{
    EfiBootServices, alloc_zeroed_pages, ascii_to_utf16z, free_pages, read_esp_file,
};

/// Result of staging optional Ring 1 `SYSD.ELF`, initial Ring 2 (`CONSOLE.ELF` or `DESKTOP.ELF`),
/// isolated `BLKDRV.ELF`, and measured read-only `BootImageCatalog`.
pub struct MultiCpl3Staged {
    pub sysd: Option<InitUserProcessDesc>,
    pub console: Option<InitUserProcessDesc>,
    pub blkdrv: Option<InitUserProcessDesc>,
    pub image_catalog: Option<BootImageCatalog>,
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
    const CONSOLE_PATH: [u16; 20] = ascii_to_utf16z(b"\\EFI\\OS\\CONSOLE.ELF");
    const DESKTOP_PATH: [u16; 20] = ascii_to_utf16z(b"\\EFI\\OS\\DESKTOP.ELF");
    const SYSD_PATH: [u16; 17] = ascii_to_utf16z(b"\\EFI\\OS\\SYSD.ELF");
    const BLKDRV_PATH: [u16; 19] = ascii_to_utf16z(b"\\EFI\\OS\\BLKDRV.ELF");
    let (dev_mode, mode_kind) = ((boot_mode & 0x80) != 0, boot_mode & 0x7F);
    let (interactive_mode, desktop_requested) = (mode_kind != 0, mode_kind == 2);

    // SAFETY: Caller invokes before `ExitBootServices` to load & validate an optional ESP ELF.
    #[inline(never)]
    unsafe fn load_and_parse(
        image_handle: *mut c_void,
        bs: *mut EfiBootServices,
        path: &[u16],
        max_pages: usize,
        parse_fn: fn(&[u8]) -> Result<os_boot_uefi::Elf64ParsedImage, KernelErrorCode>,
    ) -> Result<Option<(u64, usize, os_boot_uefi::Elf64ParsedImage, EspPagesGuard)>, KernelErrorCode>
    {
        // SAFETY: Optional measured CPL3 ELF read from ESP before ExitBootServices.
        let Ok((phys, len)) = (unsafe { read_esp_file(image_handle, bs, path, max_pages) }) else {
            return Ok(None);
        };
        let guard = EspPagesGuard {
            bs,
            phys,
            pages: max_pages,
        };
        // SAFETY: `read_esp_file` populated `len` readable bytes at `phys`.
        let bytes = unsafe { core::slice::from_raw_parts(phys as *const u8, len) };
        let parsed = parse_fn(bytes)?;
        Ok(Some((phys, len, parsed, guard)))
    }

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let Some((con_phys, con_len, con_parsed, _con_guard)) = (unsafe {
        load_and_parse(
            image_handle,
            bs,
            &CONSOLE_PATH,
            KERN_USER_CONSOLE_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_user_elf64,
        )?
    }) else {
        return Ok(MultiCpl3Staged {
            sysd: None,
            console: None,
            blkdrv: None,
            image_catalog: None,
            desktop_active: false,
        });
    };
    // SAFETY: `read_esp_file` populated `con_len` bytes at `con_phys` guarded by `_con_guard`.
    let con_bytes = unsafe { core::slice::from_raw_parts(con_phys as *const u8, con_len) };

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let desk_opt = unsafe {
        load_and_parse(
            image_handle,
            bs,
            &DESKTOP_PATH,
            KERN_USER_DESKTOP_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_user_elf64,
        )?
    };
    let desk_loaded = desk_opt.as_ref().map(|(p, l, parsed, _)| {
        // SAFETY: `read_esp_file` populated `l` bytes at `p` guarded by `desk_opt`.
        (
            unsafe { core::slice::from_raw_parts(*p as *const u8, *l) },
            *parsed,
        )
    });
    let desktop_active = desktop_requested && desk_loaded.is_some();

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let sysd_opt = unsafe {
        load_and_parse(
            image_handle,
            bs,
            &SYSD_PATH,
            KERN_RING1_SYSD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_sysd_elf64,
        )?
    };
    let sysd_loaded = sysd_opt.as_ref().map(|(p, l, parsed, _)| {
        // SAFETY: `read_esp_file` populated `l` bytes at `p` guarded by `sysd_opt`.
        (
            unsafe { core::slice::from_raw_parts(*p as *const u8, *l) },
            *parsed,
        )
    });

    // SAFETY: `image_handle` and `bs` are valid before ExitBootServices.
    let blk_opt = unsafe {
        load_and_parse(
            image_handle,
            bs,
            &BLKDRV_PATH,
            KERN_DRV_BLK_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
            parse_and_validate_blkdrv_elf64,
        )?
    };
    let blk_loaded = blk_opt.as_ref().map(|(p, l, parsed, _)| {
        // SAFETY: `read_esp_file` populated `l` bytes at `p` guarded by `blk_opt`.
        (
            unsafe { core::slice::from_raw_parts(*p as *const u8, *l) },
            *parsed,
        )
    });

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
    let blkdrv_shm_phys = if blk_loaded.is_some() {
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

    let mut portal_flags = if interactive_mode {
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
    let _ = &mut portal_flags;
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

    let sysd_desc = if let Some((s_bytes, s_parsed)) = sysd_loaded {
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
            build_isolated_cpl3_desc(bs, sink, &build_ctx, s_bytes, &s_parsed, &s_layout)?
        })
    } else {
        None
    };

    let console_desc = if let (true, Some((d_bytes, d_parsed))) = (desktop_active, &desk_loaded) {
        const DESK_LAYOUT: Cpl3ImageLayout = Cpl3ImageLayout {
            stack_guard_va: KERN_USER_DESKTOP_STACK_GUARD_VA,
            stack_pages: KERN_USER_DESKTOP_STACK_PAGES as u16,
            domain_id: DOMAIN_CONSOLE,
            asid: 2,
            realm: ProcessRealm::UserSession,
            pid: 2,
            map_ring1_private: false,
            map_console_shm: true,
            map_blkdrv_shm: false,
        };
        // SAFETY: `bs` valid; builds isolated Ring 2 Desktop Shell PML4 #2.
        unsafe { build_isolated_cpl3_desc(bs, sink, &build_ctx, d_bytes, d_parsed, &DESK_LAYOUT)? }
    } else {
        // SAFETY: `bs` valid; builds isolated Ring 2 Console PML4 #2 (zero SYSD/BLKDRV mappings!).
        unsafe {
            build_isolated_cpl3_desc(bs, sink, &build_ctx, con_bytes, &con_parsed, &CON_LAYOUT)?
        }
    };

    let blkdrv_desc = if let Some((b_bytes, b_parsed)) = blk_loaded {
        // SAFETY: `bs` valid; builds isolated CPL3 driver PML4 #3 (zero SYSD/CONSOLE mappings!).
        Some(unsafe {
            build_isolated_cpl3_desc(bs, sink, &build_ctx, b_bytes, &b_parsed, &BLK_LAYOUT)?
        })
    } else {
        None
    };

    // Stage pre-verified zero-copy RO/RX segment templates into HHDM for dynamic `SpawnFromImage`.
    let mut catalog = BootImageCatalog::empty();
    // SAFETY: `bs` is valid before `ExitBootServices`.
    let con_ent = unsafe {
        stage_template_image(
            bs,
            BOOT_IMAGE_ID_CONSOLE,
            ProcessRealm::UserApplication,
            KERN_USER_CONSOLE_STACK_GUARD_VA,
            KERN_USER_CONSOLE_STACK_PAGES as u16,
            con_bytes,
            &con_parsed,
        )?
    };
    catalog.push(con_ent)?;
    if let Some((b, ref p)) = desk_loaded {
        // SAFETY: `bs` is valid before `ExitBootServices`.
        let desk_ent = unsafe {
            stage_template_image(
                bs,
                BOOT_IMAGE_ID_DESKTOP,
                ProcessRealm::UserSession,
                KERN_USER_DESKTOP_STACK_GUARD_VA,
                KERN_USER_DESKTOP_STACK_PAGES as u16,
                b,
                p,
            )?
        };
        catalog.push(desk_ent)?;
    }
    Ok(MultiCpl3Staged {
        sysd: sysd_desc,
        console: Some(console_desc),
        blkdrv: blkdrv_desc,
        image_catalog: Some(catalog.seal()),
        desktop_active,
    })
}

// ALLOW_REASON: zero-heap UEFI boot staging passes scalar descriptors directly to avoid code duplication.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
// SAFETY: Caller passes valid pre-ExitBootServices `bs` pointer and verified `Elf64ParsedImage`.
unsafe fn stage_template_image(
    bs: *mut EfiBootServices,
    image_id: u16,
    realm: ProcessRealm,
    stack_guard_va: u64,
    stack_pages: u16,
    bytes: &[u8],
    parsed: &os_boot_uefi::Elf64ParsedImage,
) -> Result<BootImageEntry, KernelErrorCode> {
    os_boot_uefi::validate_template_segments(parsed)?;
    let mut ent = BootImageEntry {
        image_id,
        default_realm: realm as u8,
        flags: 0,
        domain_id: DOMAIN_CONSOLE,
        stack_pages,
        entry_vaddr: parsed.entry_vaddr,
        stack_guard_va,
        ..BootImageEntry::EMPTY
    };
    let hash = sha256(bytes);
    ent.image_hash_lo = u64::from_le_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    for idx in 0..parsed.load_count {
        let seg = parsed.load_segments[idx];
        let seg_va = seg.vaddr & !(ABI_PAGE_BYTES as u64 - 1);
        let page_off = (seg.vaddr & (ABI_PAGE_BYTES as u64 - 1)) as usize;
        let pages = page_off
            .saturating_add(seg.mem_len as usize)
            .div_ceil(ABI_PAGE_BYTES);
        if (seg.flags & os_abi::boot_handoff::ELF_PF_W) != 0 {
            (ent.rw_vaddr, ent.rw_pages) = (seg_va, pages as u16);
            continue;
        }
        // SAFETY: Allocates immutable 4 KiB-aligned RO/RX template pages before ExitBootServices.
        let phys = unsafe { alloc_zeroed_pages(bs, pages, false)? };
        let flen = seg.file_len as usize;
        if flen > 0 {
            let foff = parsed.file_offsets[idx] as usize;
            // SAFETY: Bounds validated by ELF64 parser.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(foff),
                    (phys as *mut u8).add(page_off),
                    flen,
                )
            };
        }
        if (seg.flags & os_abi::boot_handoff::ELF_PF_X) != 0 {
            (ent.rx_vaddr, ent.rx_phys, ent.rx_pages) = (seg_va, phys, pages as u16);
        } else {
            (ent.ro_vaddr, ent.ro_phys, ent.ro_pages) = (seg_va, phys, pages as u16);
        }
    }
    Ok(ent)
}
