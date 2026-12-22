//! Multi-CPL3 measured ELF64 loader & isolated PML4 staging for Ring 1 `\EFI\OS\SYSD.ELF`
//! (`CR3 #1 / ASID=1`), Ring 2 `\EFI\OS\CONSOLE.ELF` (`CR3 #2 / ASID=2`), and optional isolated
//! `\EFI\OS\BLKDRV.ELF` (`CR3 #3 / ASID=3`).

use core::ffi::c_void;

use os_abi::blkdrv_shm::{BLKDRV_SHM_BYTES, BlkDrvPortalV2};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::compositor_abi::{
    CONSOLE_PORTAL_FLAG_BAND_STAGING, CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE,
    CONSOLE_PORTAL_FLAG_SELFCHECK, ConsoleShmPortalHeaderV2, InitUserProcessDescV2,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL,
    KERN_CONSOLE_SHM_BAND_MAX_HEIGHT_PX, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
    KERN_CONSOLE_SHM_IDL_BUF_BYTES, KERN_CONSOLE_SHM_IDL_REP_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
    KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_SURFACE_OFF,
    KERN_DRV_BLK_MAX_IMAGE_BYTES, KERN_DRV_BLK_STACK_GUARD_VA, KERN_DRV_BLK_STACK_PAGES,
    KERN_HHDM_OFFSET, KERN_RING1_SYSD_MAX_IMAGE_BYTES, KERN_RING1_SYSD_STACK_GUARD_VA,
    KERN_RING1_SYSD_STACK_PAGES, KERN_USER_CONSOLE_MAX_IMAGE_BYTES, KERN_USER_CONSOLE_SHM_VA,
    KERN_USER_CONSOLE_STACK_GUARD_VA, KERN_USER_CONSOLE_STACK_PAGES, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_TIER_MAX, UI_PIXEL_FMT_BGRX8888,
};
use os_abi::crypto::sha256;
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::stream_abi::StreamRenderHeartbeatV2;
use os_boot_uefi::{
    PageFrameSink, PageTableBuilder, parse_and_validate_blkdrv_elf64,
    parse_and_validate_sysd_elf64, parse_and_validate_user_elf64,
};

pub(crate) use super::uefi_cpl3_iso::map_parsed_elf_segments;
use super::uefi_cpl3_iso::{Cpl3BuildCtx, Cpl3ImageLayout, build_isolated_cpl3_desc};
use super::uefi_fs::{
    EfiBootServices, alloc_zeroed_pages, ascii_to_utf16z, free_pages, read_esp_file,
};

/// Result of staging optional Ring 1 `SYSD.ELF`, Ring 2 `CONSOLE.ELF`, and isolated `BLKDRV.ELF`.
pub struct DualCpl3Staged {
    pub sysd: Option<InitUserProcessDescV2>,
    pub console: Option<InitUserProcessDescV2>,
    pub blkdrv: Option<InitUserProcessDescV2>,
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

/// Stage shared `ConsoleShmPortalV2` & optional `BlkDrvShm` into kernel HHDM, then load & isolate
/// `SYSD.ELF` (`PML4 #1`), `CONSOLE.ELF` (`PML4 #2`), and optional `BLKDRV.ELF` (`PML4 #3`).
///
/// # Safety
/// Must be called before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist.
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
    const BLKDRV_PATH: [u16; 19] = ascii_to_utf16z(b"\\EFI\\OS\\BLKDRV.ELF");

    let load_opt = |path: &[u16], max_pages: usize| -> Option<(u64, usize, EspPagesGuard)> {
        // SAFETY: Optional measured CPL3 ELF read from ESP before ExitBootServices.
        let (phys, len) = unsafe { read_esp_file(image_handle, bs, path, max_pages) }.ok()?;
        Some((
            phys,
            len,
            EspPagesGuard {
                bs,
                phys,
                pages: max_pages,
            },
        ))
    };

    let Some((con_phys, con_len, _con_guard)) = load_opt(
        &CONSOLE_PATH,
        KERN_USER_CONSOLE_MAX_IMAGE_BYTES / ABI_PAGE_BYTES,
    ) else {
        return Ok(DualCpl3Staged {
            sysd: None,
            console: None,
            blkdrv: None,
        });
    };
    // SAFETY: `read_esp_file` populated `con_len` bytes at `con_phys`.
    let con_bytes = unsafe { core::slice::from_raw_parts(con_phys as *const u8, con_len) };
    let con_parsed = parse_and_validate_user_elf64(con_bytes)?;

    let sysd_opt = load_opt(&SYSD_PATH, KERN_RING1_SYSD_MAX_IMAGE_BYTES / ABI_PAGE_BYTES);
    let sysd_loaded = match &sysd_opt {
        Some((s_phys, s_len, _)) => {
            // SAFETY: `read_esp_file` populated `s_len` bytes at `s_phys`.
            let s_bytes = unsafe { core::slice::from_raw_parts(*s_phys as *const u8, *s_len) };
            Some((s_bytes, parse_and_validate_sysd_elf64(s_bytes)?))
        }
        None => None,
    };

    let blk_opt = load_opt(&BLKDRV_PATH, KERN_DRV_BLK_MAX_IMAGE_BYTES / ABI_PAGE_BYTES);
    let blk_loaded = match &blk_opt {
        Some((b_phys, b_len, _)) => {
            // SAFETY: `read_esp_file` populated `b_len` bytes at `b_phys`.
            let b_bytes = unsafe { core::slice::from_raw_parts(*b_phys as *const u8, *b_len) };
            Some((b_bytes, parse_and_validate_blkdrv_elf64(b_bytes)?))
        }
        None => None,
    };

    let (fb_w, fb_h, fb_stride, px_fmt, surf_bytes, has_gop) = match gop_fb {
        Some(fb) => {
            // Allocate L2-cache-hot 64px (4 text rows) band staging buffer (`256 KiB` @ 1024px /
            // `320 KiB` @ 1280px) instead of a 3.00 MiB full-screen shadow framebuffer.
            let band_h = fb.height.min(KERN_CONSOLE_SHM_BAND_MAX_HEIGHT_PX);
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
    // SAFETY: Allocate contiguous zeroed WB-RAM pages for `ConsoleShmPortalV2` & optional `BlkDrvShm`.
    let shm_phys = unsafe { alloc_zeroed_pages(bs, shm_pages, false)? };
    let blkdrv_shm_phys = if blk_loaded.is_some() {
        // SAFETY: Dedicated 2-page SHM mapped ONLY into `SYSD.ELF` & `BLKDRV.ELF` (never Ring 2).
        let p = unsafe { alloc_zeroed_pages(bs, BLKDRV_SHM_BYTES / ABI_PAGE_BYTES, false)? };
        // SAFETY: `p` is an exclusive zeroed 8 KiB physical region before ExitBootServices.
        unsafe { core::ptr::write(p as *mut BlkDrvPortalV2, BlkDrvPortalV2::empty()) };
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
    };
    if has_gop {
        portal_flags |= CONSOLE_PORTAL_FLAG_HAS_GOP | CONSOLE_PORTAL_FLAG_BAND_STAGING;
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
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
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

    // SAFETY: `bs` valid; builds isolated Ring 2 PML4 #2 (zero SYSD/BLKDRV mappings!).
    let console_desc = unsafe {
        build_isolated_cpl3_desc(bs, sink, &build_ctx, con_bytes, &con_parsed, &CON_LAYOUT)?
    };

    let blkdrv_desc = if let Some((b_bytes, b_parsed)) = blk_loaded {
        // SAFETY: `bs` valid; builds isolated CPL3 driver PML4 #3 (zero SYSD/CONSOLE mappings!).
        Some(unsafe {
            build_isolated_cpl3_desc(bs, sink, &build_ctx, b_bytes, &b_parsed, &BLK_LAYOUT)?
        })
    } else {
        None
    };

    Ok(DualCpl3Staged {
        sysd: sysd_desc,
        console: Some(console_desc),
        blkdrv: blkdrv_desc,
    })
}
