//! Minimal pure-Rust UEFI Graphics Output Protocol (`EFI_GRAPHICS_OUTPUT_PROTOCOL`) discovery,
//! PAT Write-Combining framebuffer mapping, and immutable CPL3 self-test probe staging.

use core::ffi::c_void;
use core::mem::MaybeUninit;

use os_abi::arch_port::PagePerms;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_CPL3_SELFTEST_CODE_VA, KERN_CPL3_SELFTEST_STACK_VA, KERN_FB_BASE_VA,
    KERN_FB_FLAG_PAT_WC_MAPPED, KERN_FB_MAX_BYTES, KERN_FB_PREF_HEIGHT, KERN_FB_PREF_WIDTH,
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, KERN_PAGE_PERM_WRITE_COMBINE,
    UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{HUGE_PAGE_2M_BYTES, PageFrameSink, PageTableBuilder};

use super::uefi_fs::{EfiBootServices, alloc_zeroed_pages};
use super::uefi_proto::{
    EFI_GOP_GUID, EFI_SUCCESS, EfiGopMode, EfiGopModeInfo, EfiGraphicsOutputProtocol,
    validate_uefi_ptr,
};

/// 19-byte immutable CPL3 x86_64 user probe:
/// `mov eax, 7 (ClockRead); syscall; mov rdi, rax; mov eax, 0x7FFF0001 (Done); syscall; ud2`.
const CPL3_SELFTEST_PROBE_CODE: [u8; 19] = [
    0xB8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
    0x0F, 0x05, // syscall
    0x48, 0x89, 0xC7, // mov rdi, rax
    0xB8, 0x01, 0x00, 0xFF, 0x7F, // mov eax, 0x7FFF_0001
    0x0F, 0x05, // syscall
    0x0F, 0x0B, // ud2
];

const GOP_SCORES: [(u16, u16, u8); 5] = [
    (KERN_FB_PREF_WIDTH as u16, KERN_FB_PREF_HEIGHT as u16, 100), // 1280x720 (16:9 exact 156x43 + 22px dock)
    (1280, 800, 90),                                              // 16:10 exact 156x48 + 22px dock
    (1366, 768, 80),                                              // 16:9 laptop native
    (1600, 900, 70),                                              // 16:9 HD+
    (1024, 768, 60),                                              // 4:3 legacy fallback
];

fn gop_mode_score(w: u32, h: u32) -> u8 {
    for (gw, gh, score) in GOP_SCORES {
        if w == u32::from(gw) && h == u32::from(gh) {
            return score;
        }
    }
    if (1024..=1920).contains(&w) && (600..=1080).contains(&h) && w * 9 >= h * 14 {
        50
    } else {
        0
    }
}

/// Acquire the active UEFI GOP 32bpp linear framebuffer (preferring 16:9 1280x720) and seal a 64 B
/// [`BootFramebufferDesc`]. Returns `None` gracefully on pure-headless firmware without GOP.
///
/// # Safety
/// `bs` must be valid before `ExitBootServices`.
// SAFETY: UEFI Boot Services pointer validity is enforced by the caller before ExitBootServices and checked via validate_uefi_ptr.
pub unsafe fn acquire_uefi_gop(bs: *mut EfiBootServices) -> Option<BootFramebufferDesc> {
    let bs_nn = validate_uefi_ptr::<EfiBootServices>(bs.cast())?;
    let mut gop_out = MaybeUninit::<*mut c_void>::uninit();
    // SAFETY: Standard UEFI `LocateProtocol` query for `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
    let st = unsafe {
        (bs_nn.as_ref().locate_protocol)(&EFI_GOP_GUID, core::ptr::null_mut(), gop_out.as_mut_ptr())
    };
    if st != EFI_SUCCESS {
        return None;
    }
    // SAFETY: Firmware populated `gop_out` on `EFI_SUCCESS`.
    let gop = validate_uefi_ptr::<EfiGraphicsOutputProtocol>(unsafe { gop_out.assume_init() })?;
    // SAFETY: `gop` is a non-null aligned UEFI GOP protocol interface.
    let gop_ref = unsafe { gop.as_ref() };
    let mode_ptr = validate_uefi_ptr::<EfiGopMode>(gop_ref.mode.cast_mut().cast())?;
    // SAFETY: Inspect available 32bpp modes and choose the highest-scored widescreen geometry.
    let max_mode = unsafe { mode_ptr.as_ref().max_mode }.min(64);
    let mut best_mode: Option<(u32, u8)> = None;
    for m in 0..max_mode {
        let mut info_sz = 0usize;
        let mut info_out = MaybeUninit::<*const EfiGopModeInfo>::uninit();
        let qst = (gop_ref.query_mode)(gop.as_ptr().cast(), m, &mut info_sz, info_out.as_mut_ptr());
        if qst == EFI_SUCCESS
            && let Some(info_nn) = validate_uefi_ptr::<EfiGopModeInfo>(
                // SAFETY: Firmware populated `info_out` on `EFI_SUCCESS`.
                unsafe { info_out.assume_init() }.cast_mut().cast(),
            )
        {
            // SAFETY: Firmware populated valid aligned `EfiGopModeInfo`.
            let info = unsafe { info_nn.as_ref() };
            let is_32bpp = info.pixel_format == 0 || info.pixel_format == 1;
            if is_32bpp {
                let score = gop_mode_score(info.horizontal_resolution, info.vertical_resolution);
                if score > best_mode.map_or(0, |(_, s)| s) {
                    best_mode = Some((m, score));
                    if score == 100 {
                        break;
                    }
                }
            }
        }
    }
    if let Some((m, _)) = best_mode {
        let _ = (gop_ref.set_mode)(gop.as_ptr().cast(), m);
    }
    // SAFETY: Re-read and validate active GOP mode descriptor after optional mode switch.
    let active_mode_nn =
        validate_uefi_ptr::<EfiGopMode>(unsafe { gop.as_ref().mode }.cast_mut().cast())?;
    // SAFETY: `active_mode_nn` is non-null aligned `EfiGopMode`.
    let mode = unsafe { active_mode_nn.as_ref() };
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        return None;
    }
    let active_info_nn = validate_uefi_ptr::<EfiGopModeInfo>(mode.info.cast_mut().cast())?;
    // SAFETY: `active_info_nn` is non-null aligned and owned by firmware until `ExitBootServices`.
    let info = unsafe { active_info_nn.as_ref() };
    if info.horizontal_resolution == 0
        || info.vertical_resolution == 0
        || info.pixels_per_scan_line < info.horizontal_resolution
    {
        return None;
    }
    let pixel_format = match info.pixel_format {
        0 => UI_PIXEL_FMT_RGBX8888,
        1 => UI_PIXEL_FMT_BGRX8888,
        _ => return None,
    };
    let size_bytes = (mode.frame_buffer_size as u64).min(KERN_FB_MAX_BYTES);
    let min_bytes = u64::from(info.pixels_per_scan_line)
        .checked_mul(u64::from(info.vertical_resolution))
        .and_then(|px| px.checked_mul(4))?;
    if min_bytes == 0 || size_bytes < min_bytes {
        return None;
    }
    Some(
        BootFramebufferDesc {
            magic: 0,
            abi_version: 0,
            pixel_format,
            flags: KERN_FB_FLAG_PAT_WC_MAPPED,
            reserved0: 0,
            width: info.horizontal_resolution,
            height: info.vertical_resolution,
            stride_pixels: info.pixels_per_scan_line,
            phys_base: mode.frame_buffer_base,
            virt_base: KERN_FB_BASE_VA,
            size_bytes,
            reserved1: 0,
            reserved2: 0,
            crc32c: 0,
        }
        .seal(),
    )
}

/// Map a validated linear framebuffer at `KERN_FB_BASE_VA` with PAT Write-Combining (`WC + NX`).
pub fn map_framebuffer_wc<S: PageFrameSink>(
    ptb: &mut PageTableBuilder<'_, S>,
    fb: &BootFramebufferDesc,
) -> Result<(), KernelErrorCode> {
    let aligned_bytes =
        (fb.size_bytes.saturating_add(ABI_PAGE_BYTES_U64 - 1)) & !(ABI_PAGE_BYTES_U64 - 1);
    if fb.phys_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
        && fb.virt_base.is_multiple_of(HUGE_PAGE_2M_BYTES)
    {
        let huge_count = aligned_bytes.div_ceil(HUGE_PAGE_2M_BYTES);
        for i in 0..huge_count {
            let off = i
                .checked_mul(HUGE_PAGE_2M_BYTES)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let va = fb
                .virt_base
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let pa = fb
                .phys_base
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidLength)?;
            ptb.map_huge_2m_wc(va, pa)?;
        }
        return Ok(());
    }
    let wc_perms =
        PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_WRITE_COMBINE);
    let _ = ptb.map_range_4k(fb.virt_base, fb.phys_base, aligned_bytes, wc_perms)?;
    Ok(())
}

/// Allocate & map immutable W^X CPL3 self-test code (`0x40_0000`, R|X, USER) and stack (`0x40_2000`,
/// R|W, USER) with unmapped guard page at `0x40_1000`.
///
/// # Safety
/// `bs` must be valid before `ExitBootServices`.
pub unsafe fn stage_and_map_cpl3_selftest<S: PageFrameSink>(
    bs: *mut EfiBootServices,
    ptb: &mut PageTableBuilder<'_, S>,
) -> Result<(), KernelErrorCode> {
    // SAFETY: Allocates two exclusive 4 KiB physical pages before `ExitBootServices`.
    let code_phys = unsafe { alloc_zeroed_pages(bs, 1, false)? };
    // SAFETY: Allocates CPL3 stack page before `ExitBootServices`.
    let stack_phys = unsafe { alloc_zeroed_pages(bs, 1, false)? };
    // SAFETY: Copy 19-byte immutable CPL3 probe into zeroed physical code page before CR3 switch.
    unsafe {
        core::ptr::copy_nonoverlapping(
            CPL3_SELFTEST_PROBE_CODE.as_ptr(),
            code_phys as *mut u8,
            CPL3_SELFTEST_PROBE_CODE.len(),
        );
    }
    ptb.map_page_4k(
        KERN_CPL3_SELFTEST_CODE_VA,
        code_phys,
        PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC),
    )?;
    ptb.map_page_4k(
        KERN_CPL3_SELFTEST_STACK_VA,
        stack_phys,
        PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE),
    )?;
    Ok(())
}
