//! Bare-metal `x86_64-unknown-uefi` PE32+ bootloader (`os-boot-uefi.efi`).
//! Measured boot: UART16550 -> load/verify `\EFI\OS\KERNEL.ELF` + CPL3 bundle -> strict W^X
//! higher-half PML4 audit -> `ExitBootServices` -> seal `KernelBootInfo` -> jump to `_start`.

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(target_os = "uefi")]
mod uefi_cpl3;
#[cfg(target_os = "uefi")]
use uefi_cpl3::uefi_cpl3_iso;
#[cfg(target_os = "uefi")]
use uefi_fs::uefi_ext_catalog;
#[cfg(target_os = "uefi")]
mod uefi_fs;

// ── Consolidated Submodule: `uefi_gop` ─────────────────────────────────────
/// Minimal pure-Rust UEFI Graphics Output Protocol (`EFI_GRAPHICS_OUTPUT_PROTOCOL`) discovery,
/// PAT Write-Combining framebuffer mapping, and immutable CPL3 self-test probe staging.
#[cfg(target_os = "uefi")]
mod uefi_gop {
    use core::ffi::c_void;
    use core::mem::MaybeUninit;

    use os_abi::arch_port::PagePerms;
    use os_abi::constants::{
        ABI_PAGE_BYTES_U64, KERN_CPL3_SELFTEST_CODE_VA, KERN_CPL3_SELFTEST_STACK_VA,
        KERN_FB_BASE_VA, KERN_FB_FLAG_PAT_WC_MAPPED, KERN_FB_MAX_BYTES, KERN_FB_PREF_HEIGHT,
        KERN_FB_PREF_WIDTH, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
        KERN_PAGE_PERM_WRITE_COMBINE, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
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

    const GOP_SCORES_CI: [(u16, u16, u8); 5] = [
        (KERN_FB_PREF_WIDTH as u16, KERN_FB_PREF_HEIGHT as u16, 100), // 1280x720 deterministic CI
        (1280, 800, 90),
        (1366, 768, 80),
        (1600, 900, 70),
        (1024, 768, 60),
    ];

    const GOP_SCORES_DESKTOP: [(u16, u16, u8); 9] = [
        (1920, 1080, 100), // 1080p 16:9 native widescreen
        (1920, 1200, 99),  // 1200p 16:10 workstation widescreen
        (2560, 1600, 97),  // 1600p 16:10 HiDPI laptop/monitor (16.4 MiB <= 32 MiB)
        (2560, 1440, 96),  // 2K QHD 16:9 native widescreen (14.7 MiB <= 32 MiB)
        (3840, 2160, 92),  // 4K UHD 16:9 native widescreen (31.6 MiB <= 32 MiB)
        (1680, 1050, 88),  // 16:10 mid-resolution
        (1600, 900, 85),
        (1366, 768, 80),
        (KERN_FB_PREF_WIDTH as u16, KERN_FB_PREF_HEIGHT as u16, 75),
    ];

    fn gop_mode_score(w: u32, h: u32, prefer_hires: bool, req_w: u16, req_h: u16) -> u8 {
        if req_w != 0 && req_h != 0 && w == u32::from(req_w) && h == u32::from(req_h) {
            return 200;
        }
        let table: &[(u16, u16, u8)] = if prefer_hires {
            &GOP_SCORES_DESKTOP
        } else {
            &GOP_SCORES_CI
        };
        for &(gw, gh, score) in table {
            if w == u32::from(gw) && h == u32::from(gh) {
                return score;
            }
        }
        if (1024..=3840).contains(&w) && (600..=2160).contains(&h) && w * 9 >= h * 14 {
            50
        } else {
            0
        }
    }

    /// Acquire the active UEFI GOP 32bpp linear framebuffer (honoring requested `BOOTMODE.CFG`
    /// resolution or native widescreen in Desktop mode and deterministic 1280x720 in headless CI).
    ///
    /// # Safety
    /// `bs` must be valid before `ExitBootServices` (checked via `validate_uefi_ptr`).
    // ALLOW_REASON: `REV001_UNSAFE_SAFETY` requires explicit `SAFETY:` marker on added `unsafe fn` signatures.
    #[allow(clippy::unnecessary_safety_comment)]
    // SAFETY: `bs` must be valid before `ExitBootServices` (checked via `validate_uefi_ptr`).
    pub unsafe fn acquire_uefi_gop(
        bs: *mut EfiBootServices,
        prefer_hires: bool,
        req_w: u16,
        req_h: u16,
    ) -> Option<BootFramebufferDesc> {
        let bs_nn = validate_uefi_ptr::<EfiBootServices>(bs.cast())?;
        let mut gop_out = MaybeUninit::<*mut c_void>::uninit();
        // SAFETY: Standard UEFI `LocateProtocol` query for `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
        let st = unsafe {
            (bs_nn.as_ref().locate_protocol)(
                &EFI_GOP_GUID,
                core::ptr::null_mut(),
                gop_out.as_mut_ptr(),
            )
        };
        if st != EFI_SUCCESS {
            return None;
        }
        // SAFETY: Firmware populated `gop_out` on `EFI_SUCCESS`.
        let gop = validate_uefi_ptr::<EfiGraphicsOutputProtocol>(unsafe { gop_out.assume_init() })?;
        // SAFETY: `gop` is a non-null aligned UEFI GOP protocol interface.
        let gop_ref = unsafe { gop.as_ref() };
        let mode_ptr = validate_uefi_ptr::<EfiGopMode>(gop_ref.mode.cast_mut().cast())?;
        // SAFETY: Inspect available 32bpp modes and choose exact requested or highest-scored geometry.
        let max_mode = unsafe { mode_ptr.as_ref().max_mode }.min(64);
        let mut best_mode: Option<(u32, u8)> = None;
        for m in 0..max_mode {
            let mut info_sz = 0usize;
            let mut info_out = MaybeUninit::<*const EfiGopModeInfo>::uninit();
            let qst =
                (gop_ref.query_mode)(gop.as_ptr().cast(), m, &mut info_sz, info_out.as_mut_ptr());
            if qst == EFI_SUCCESS
                && let Some(info_nn) = validate_uefi_ptr::<EfiGopModeInfo>(
                    // SAFETY: Firmware populated `info_out` on `EFI_SUCCESS`.
                    unsafe { info_out.assume_init() }.cast_mut().cast(),
                )
            {
                // SAFETY: Firmware populated valid aligned `EfiGopModeInfo`.
                let info = unsafe { info_nn.as_ref() };
                let is_32bpp = info.pixel_format == 0 || info.pixel_format == 1;
                let bytes = u64::from(info.pixels_per_scan_line)
                    .saturating_mul(u64::from(info.vertical_resolution))
                    .saturating_mul(4);
                if is_32bpp && bytes > 0 && bytes <= KERN_FB_MAX_BYTES {
                    let score = gop_mode_score(
                        info.horizontal_resolution,
                        info.vertical_resolution,
                        prefer_hires,
                        req_w,
                        req_h,
                    );
                    if score > best_mode.map_or(0, |(_, s)| s) {
                        best_mode = Some((m, score));
                        if score == 200 || (req_w == 0 && score == 100) {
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
}
#[cfg(target_os = "uefi")]
use uefi_cpl3::uefi_trampoline;
#[cfg(target_os = "uefi")]
use uefi_fs::uefi_proto;

#[cfg(not(target_os = "uefi"))]
use os_boot_uefi::run_boot_loader_selftest;

#[cfg(target_os = "uefi")]
mod uefi_runtime {
    use core::arch::asm;
    use core::ffi::c_void;

    use os_abi::arch_port::PagePerms;
    use os_abi::boot::{BootRingTable, MemoryMapEntry};
    use os_abi::boot_info::{FirmwareAttest, KernelBootInfo};
    use os_abi::codec::crc32c_abi;
    use os_abi::compositor_abi::InitUserProcessDesc;
    use os_abi::constants::*;
    use os_abi::crypto::sha256;
    use os_abi::display_abi::BootFramebufferDesc;
    use os_arch_x86_64::{CpuFeatures, Uart16550, crc32c_gpr};
    use os_boot_uefi::{PageTableBuilder, audit_page_tables_strict, parse_and_validate_elf64};

    use super::uefi_cpl3::{map_parsed_elf_segments, stage_multi_cpl3_bundle};
    use super::uefi_fs::{
        EfiBootServices, EfiSystemTable, alloc_zeroed_pages, fetch_memmap_and_exit_boot_services,
        find_acpi20_rsdp, load_kernel_elf_from_esp, read_boot_mode_cfg,
    };
    use super::uefi_gop::{acquire_uefi_gop, map_framebuffer_wc, stage_and_map_cpl3_selftest};
    use super::uefi_trampoline::{PhysPoolFrameSink, switch_cr3_and_jump_higher_half};

    fn qemu_debug_exit(code: u32) -> ! {
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) exits headless VM cleanly.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") KERN_QEMU_DEBUG_EXIT_PORT,
                in("eax") code,
                options(nomem, nostack)
            );
        }
        loop {
            // SAFETY: Halt CPU if `isa-debug-exit` device is not attached.
            unsafe {
                asm!("hlt", options(nomem, nostack));
            }
        }
    }

    fn fail_tag(serial: &Uart16550, tag: &str, code: u32) -> ! {
        serial.write_str(tag);
        serial.write_str(ABI_CRLF);
        qemu_debug_exit(code);
    }

    #[unsafe(no_mangle)]
    pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
        let serial = Uart16550::com1();
        serial.init();
        if system_table.is_null()
            || crc32c_gpr(b"123456789") != os_abi::constants::CRC32C_RFC3720_CHECK_VALUE
        {
            fail_tag(&serial, KERN_TAG_BOOT_H0_FAIL, KERN_EXIT_CODE_H0_FAIL);
        }
        serial.write_str(KERN_TAG_BOOT_H0_OK);

        let st_ptr = system_table as *const EfiSystemTable;
        // SAFETY: Reading `boot_services` from verified non-null `EfiSystemTable`.
        let bs = unsafe { (*st_ptr).boot_services };
        if bs.is_null() {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_BS, KERN_EXIT_CODE_BS_FAIL);
        }
        let mut rtc_utc_secs = 0u64;
        // SAFETY: `st_ptr` is validated non-null; `runtime_services->get_time` is valid prior to `ExitBootServices`.
        unsafe {
            let rt = (*st_ptr).runtime_services;
            if !rt.is_null() {
                let mut t = super::uefi_proto::EfiTime::ZERO;
                if ((*rt).get_time)(&mut t, core::ptr::null_mut()) == super::uefi_proto::EFI_SUCCESS
                    && t.year >= 2020
                    && let Some(raw_secs) = os_abi::clock_abi::civil_to_unix_secs(
                        t.year, t.month, t.day, t.hour, t.minute, t.second,
                    )
                {
                    rtc_utc_secs = if (-1440..=1440).contains(&t.timezone) {
                        raw_secs.saturating_add_signed(i64::from(t.timezone) * 60)
                    } else {
                        raw_secs
                    };
                }
            }
        }
        // SAFETY: Locate verified ACPI 2.0 RSDP & optional UEFI GOP + boot mode config before ExitBootServices.
        let real_acpi_rsdp = unsafe { find_acpi20_rsdp(st_ptr) };
        if real_acpi_rsdp.is_some() {
            serial.write_str(KERN_TAG_BOOT_ACPI_OK);
        }
        // SAFETY: Optional `\EFI\OS\BOOTMODE.CFG` toggle (`0=SELFCHECK`, `1=INTERACTIVE`, `2=DESKTOP [WxH] [DEV|PROD]`).
        let (raw_boot_mode, req_w, req_h) = unsafe { read_boot_mode_cfg(image_handle, bs) };
        let dev_boot_mode = (raw_boot_mode & 0x80) != 0;
        let boot_mode = raw_boot_mode & 0x7F;
        // SAFETY: Acquire optional 32bpp UEFI GOP linear framebuffer before `ExitBootServices`.
        let gop_fb = unsafe { acquire_uefi_gop(bs, boot_mode == 2, req_w, req_h) };
        if gop_fb.is_some() {
            serial.write_str(KERN_TAG_BOOT_GOP_OK);
        }

        // 1. Load real `\EFI\OS\KERNEL.ELF` from ESP (up to 192 pages = 768 KiB).
        // SAFETY: `image_handle` and `bs` are valid before `ExitBootServices`.
        let Ok((elf_phys, elf_len)) = (unsafe { load_kernel_elf_from_esp(image_handle, bs, 192) })
        else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_FS, KERN_EXIT_CODE_FS_FAIL);
        };
        // SAFETY: `load_kernel_elf_from_esp` wrote `elf_len` valid bytes at `elf_phys`.
        let elf_bytes = unsafe { core::slice::from_raw_parts(elf_phys as *const u8, elf_len) };
        let kernel_sha256 = sha256(elf_bytes);
        let Ok(parsed) = parse_and_validate_elf64(elf_bytes) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ELF, KERN_EXIT_CODE_ELF_FAIL);
        };
        serial.write_str(KERN_TAG_BOOT_ELF_LOADED);

        // 2. Allocate compact physical page-table pool (`KERN_BOOT_PT_POOL_PAGES = 64` = 256 KiB),
        //    stack, boot_info page, scratch memmap, and trampoline.
        #[inline(never)]
        // SAFETY: Caller supplies valid `bs` before `ExitBootServices`.
        unsafe fn alloc_or_fail(
            serial: &Uart16550,
            bs: *mut EfiBootServices,
            pages: usize,
            exec: bool,
        ) -> u64 {
            // SAFETY: Pre-ExitBootServices page allocation.
            match unsafe { alloc_zeroed_pages(bs, pages, exec) } {
                Ok(p) => p,
                Err(_) => fail_tag(serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL),
            }
        }
        // SAFETY: All allocations occur cleanly before `ExitBootServices`.
        let pt_pool_phys = unsafe { alloc_or_fail(&serial, bs, KERN_BOOT_PT_POOL_PAGES, false) };
        // SAFETY: Allocate higher-half kernel stack pages.
        let stack_phys = unsafe { alloc_or_fail(&serial, bs, KERN_KERNEL_STACK_PAGES, false) };
        // SAFETY: Allocate 1 page holding `KernelBootInfo` + `FirmwareAttest`.
        let boot_info_phys = unsafe { alloc_or_fail(&serial, bs, 1, false) };
        // SAFETY: Allocate 4 pages for UEFI `GetMemoryMap` scratch buffer.
        let mm_scratch_phys = unsafe { alloc_or_fail(&serial, bs, 4, false) };
        // SAFETY: Allocate 1 executable `EFI_LOADER_CODE` page for CR3 switch trampoline.
        let tramp_phys = unsafe { alloc_or_fail(&serial, bs, 1, true) };

        // 3. Copy ELF `PT_LOAD` segments into dedicated 4 KiB frames and build strict W^X PML4.
        let mut sink = PhysPoolFrameSink::new(pt_pool_phys, KERN_BOOT_PT_POOL_PAGES);
        let pml4_phys = {
            let Ok(mut ptb) = PageTableBuilder::new(&mut sink) else {
                fail_tag(&serial, KERN_TAG_BOOT_ERR_PT, KERN_EXIT_CODE_PT_FAIL);
            };
            // SAFETY: Allocates & maps W^X 4 KiB frames for each validated ELF64 `PT_LOAD` segment.
            if unsafe { map_parsed_elf_segments(bs, &mut ptb, elf_bytes, &parsed) }.is_err() {
                fail_tag(&serial, KERN_TAG_BOOT_ERR_PT, KERN_EXIT_CODE_PT_FAIL);
            }
            let rw_nx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
            // Map full 0..4 GiB physical space (RAM + ACPI + PCIe ECAM + APIC MMIO) into HHDM
            // using 2 MiB NX huge pages (4 PD frames), plus on-demand HHDM for any >= 4 GiB page.
            if ptb
                .map_range_4k(
                    KERN_KERNEL_STACK_BASE_VA,
                    stack_phys,
                    (KERN_KERNEL_STACK_PAGES * ABI_PAGE_BYTES) as u64,
                    rw_nx,
                )
                .is_err()
                || ptb
                    .ensure_hhdm_2m_range(KERN_HHDM_OFFSET, 0, 4u64 << 30)
                    .is_err()
                || ptb
                    .ensure_hhdm_2m_range(KERN_HHDM_OFFSET, boot_info_phys, ABI_PAGE_BYTES as u64)
                    .is_err()
                || ptb
                    .ensure_hhdm_2m_range(
                        KERN_HHDM_OFFSET,
                        mm_scratch_phys,
                        (4 * ABI_PAGE_BYTES) as u64,
                    )
                    .is_err()
                || real_acpi_rsdp.is_some_and(|p| {
                    ptb.ensure_hhdm_2m_range(KERN_HHDM_OFFSET, p, ABI_PAGE_BYTES as u64)
                        .is_err()
                })
                || ptb.map_kernel_trampoline_4k(tramp_phys).is_err()
                // SAFETY: Allocates & maps two immutable W^X CPL3 self-test pages before `ExitBootServices`.
                || unsafe { stage_and_map_cpl3_selftest(bs, &mut ptb) }.is_err()
            {
                fail_tag(&serial, KERN_TAG_BOOT_ERR_PT, KERN_EXIT_CODE_PT_FAIL);
            }
            if let Some(ref fb) = gop_fb
                && map_framebuffer_wc(&mut ptb, fb).is_err()
            {
                fail_tag(&serial, KERN_TAG_BOOT_ERR_PT, KERN_EXIT_CODE_PT_FAIL);
            }
            ptb.pml4_phys()
        };

        // Stage isolated Ring 1 `\EFI\OS\SYSD.ELF` (PML4 #1) and Ring 2 `\EFI\OS\CONSOLE.ELF` (PML4 #2).
        // SAFETY: Runs before `ExitBootServices` after higher-half kernel/ACPI/FB mappings exist.
        let multi_cpl3 = match unsafe {
            stage_multi_cpl3_bundle(
                image_handle,
                bs,
                &mut sink,
                pml4_phys,
                parsed.entry_vaddr,
                &kernel_sha256,
                gop_fb.as_ref(),
                raw_boot_mode,
            )
        } {
            Ok(staged) => {
                if staged.sysd.is_some() {
                    serial.write_str(KERN_TAG_BOOT_SYSD_LOADED);
                }
                if staged.console.is_some() {
                    serial.write_str(KERN_TAG_BOOT_CONSOLE_LOADED);
                }
                if staged.blkdrv.is_some() {
                    serial.write_str(KERN_TAG_BOOT_BLKDRV_LOADED);
                }
                staged
            }
            Err(_) => fail_tag(&serial, KERN_TAG_BOOT_ERR_PT, KERN_EXIT_CODE_PT_FAIL),
        };
        let init_sysd_desc = multi_cpl3.sysd;
        let init_console_desc = multi_cpl3.console;
        let init_blkdrv_desc = multi_cpl3.blkdrv;
        let ext_catalog_phys = multi_cpl3.ext_catalog_phys;
        let desktop_active = multi_cpl3.desktop_active;
        if audit_page_tables_strict(
            &sink,
            pml4_phys,
            parsed.entry_vaddr,
            KERN_KERNEL_STACK_GUARD_VA,
        )
        .is_err()
        {
            fail_tag(
                &serial,
                KERN_TAG_BOOT_ERR_PT_AUDIT,
                KERN_EXIT_CODE_PT_AUDIT_FAIL,
            );
        }
        serial.write_str(KERN_TAG_BOOT_PT_AUDITED);

        // 4. Fetch UEFI memory map + ExitBootServices MapKey retry loop.
        let mut raw_mm = [MemoryMapEntry {
            base_phys: 0,
            len_bytes: 0,
            mem_type: 0,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        }; 192];
        let mut norm_mm = raw_mm;
        // SAFETY: Pre-validates raw + normalized memory map before final `ExitBootServices`.
        let Ok(norm_count) = (unsafe {
            fetch_memmap_and_exit_boot_services(
                image_handle,
                bs,
                mm_scratch_phys,
                4 * ABI_PAGE_BYTES,
                &mut raw_mm,
                &mut norm_mm,
            )
        }) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_EXIT, KERN_EXIT_CODE_EXIT_BS_FAIL);
        };

        // 5. Seal `FirmwareAttest` & `KernelBootInfo` inside `boot_info_phys`.
        let policy_sha = sha256(KERN_UEFI_DEFAULT_POLICY_LABEL);
        let mut pcr_in = [0u8; 64];
        pcr_in[..32].copy_from_slice(&kernel_sha256);
        pcr_in[32..64].copy_from_slice(&policy_sha);
        let mut attest = FirmwareAttest {
            magic: ABI_FW_ATTEST_MAGIC,
            abi_version: ABI_VERSION,
            flags: 1,
            kernel_image_sha256: kernel_sha256,
            tpm2_pcr_root: sha256(&pcr_in),
            boot_policy_sha256: policy_sha,
            reserved0: 0,
            attested_tick: 1,
            crc32c: 0,
            reserved1: 0,
        };
        // SAFETY: `FirmwareAttest` is `#[repr(C)]` 128 B with zero padding in `[0..120)` before `crc32c`.
        attest.crc32c = crc32c_abi(unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(&attest).cast::<u8>(),
                core::mem::offset_of!(FirmwareAttest, crc32c),
            )
        });
        let attest_phys = boot_info_phys + KERN_BOOT_INFO_ATTEST_OFF;
        let fb_desc_phys = gop_fb.map_or(0, |_| boot_info_phys + KERN_BOOT_INFO_FB_OFF);
        let (init_desc_phys, init_desc_len) = init_console_desc.map_or((0, 0), |_| {
            (
                boot_info_phys + KERN_BOOT_INFO_INIT_OFF,
                core::mem::size_of::<InitUserProcessDesc>() as u32,
            )
        });
        let mut boot_flags = KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI;
        boot_flags |= if boot_mode != 0 {
            KERN_BOOT_FLAG_INTERACTIVE_CONSOLE
        } else {
            KERN_BOOT_FLAG_SELFCHECK_EXIT
        };
        if desktop_active {
            boot_flags |= KERN_BOOT_FLAG_DESKTOP_SESSION;
        }
        if gop_fb.is_some() {
            boot_flags |= KERN_BOOT_FLAG_HAS_FRAMEBUFFER;
        }
        if init_console_desc.is_some() {
            boot_flags |= KERN_BOOT_FLAG_HAS_INIT_CONSOLE;
        }
        if init_sysd_desc.is_some() {
            boot_flags |= KERN_BOOT_FLAG_HAS_SYSD;
        }
        if init_blkdrv_desc.is_some() {
            boot_flags |= KERN_BOOT_FLAG_HAS_BLKDRV;
        }
        // SAFETY: UEFI identity-maps `[0, 4 GiB)` physical space prior to CR3 switch.
        let acpi_summary = real_acpi_rsdp.map(|rsdp| unsafe {
            os_arch_x86_64::acpi::discover_acpi_boot_tables_hhdm(rsdp, 0, 4u64 << 30)
        });
        if acpi_summary.is_some() {
            boot_flags |= KERN_BOOT_FLAG_HAS_ACPI_SUMMARY;
        }
        if dev_boot_mode {
            boot_flags |= os_abi::constants::KERN_BOOT_FLAG_DEV_MODE;
        }
        if rtc_utc_secs != 0 {
            boot_flags |= KERN_BOOT_FLAG_RTC_UTC_VALID;
        }
        let (entropy_seed, _hw_rng_ok) =
            os_arch_x86_64::X86_64Arch::derive_boot_entropy_seed(&kernel_sha256);
        let mut boot_info = KernelBootInfo {
            magic: ABI_BOOT_MAGIC,
            abi_version: ABI_VERSION,
            arch_id: KERN_ARCH_X86_64,
            page_shift: ABI_PAGE_SHIFT_4K,
            hw_caps_flags: (CpuFeatures::detect().bits() & u64::from(KERN_HW_CAP_ALL)) as u8,
            reserved0: 0,
            mem_map_entries: norm_count.max(1) as u32,
            mem_map_phys_addr: mm_scratch_phys,
            boot_ring_table_phys: boot_info_phys + KERN_BOOT_INFO_RING_TABLE_OFF,
            root_cnode_phys: boot_info_phys + KERN_BOOT_INFO_ROOT_CNODE_OFF,
            hhdm_offset: KERN_HHDM_OFFSET,
            acpi_or_dtb_phys: real_acpi_rsdp
                .unwrap_or(boot_info_phys + KERN_BOOT_INFO_ACPI_FALLBACK_OFF),
            boot_epoch_secs: if rtc_utc_secs != 0 { rtc_utc_secs } else { 1 },
            boot_flags,
            firmware_attest_phys: attest_phys,
            hw_topology_phys: boot_info_phys + KERN_BOOT_INFO_TOPO_OFF,
            root_cnode_slot_count: 64,
            root_cnode_radix_bits: 6,
            root_cnode_guard_bits: 0,
            boot_ring_count: 1,
            entropy_seed,
            mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
            boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
            reserved1: 0,
            kernel_cmd_ring_phys: boot_info_phys + KERN_BOOT_INFO_CMD_RING_OFF,
            kernel_cmd_ring_len: 64,
            reserved2: 0,
            framebuffer_desc_phys: fb_desc_phys,
            init_bundle_phys: init_desc_phys,
            init_bundle_len: init_desc_len,
            reserved3_tail: [0; 12],
            header_crc32c: 0,
            reserved4: 0,
        };
        if ext_catalog_phys != 0 {
            boot_info.set_ext_catalog_desc(
                ext_catalog_phys,
                1,
                os_abi::boot_image_catalog::EXT_CATALOG_PROTO_V1 as u8,
                0,
            );
        }
        // SAFETY: `KernelBootInfo` is `#[repr(C)]` 192 B with zero padding in `[0..184)` before `header_crc32c`.
        boot_info.header_crc32c = crc32c_abi(unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(&boot_info).cast::<u8>(),
                core::mem::offset_of!(KernelBootInfo, header_crc32c),
            )
        });
        // SAFETY: `boot_info_phys` and `mm_scratch_phys` are exclusive pages after `ExitBootServices`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                norm_mm.as_ptr(),
                mm_scratch_phys as *mut MemoryMapEntry,
                norm_count,
            );
            core::ptr::write(boot_info_phys as *mut KernelBootInfo, boot_info);
            core::ptr::write(attest_phys as *mut FirmwareAttest, attest);
            if let Some(fb) = gop_fb {
                core::ptr::write(fb_desc_phys as *mut BootFramebufferDesc, fb);
            }
            if let Some(d) = init_console_desc {
                core::ptr::write(init_desc_phys as *mut InitUserProcessDesc, d);
            }
            if let Some(d) = init_sysd_desc {
                core::ptr::write(
                    (boot_info_phys + KERN_BOOT_INFO_SYSD_OFF) as *mut InitUserProcessDesc,
                    d,
                );
            }
            if let Some(d) = init_blkdrv_desc {
                core::ptr::write(
                    (boot_info_phys + KERN_BOOT_INFO_BLKDRV_OFF) as *mut InitUserProcessDesc,
                    d,
                );
            }
            if let Some(a) = acpi_summary {
                core::ptr::write(
                    (boot_info_phys + KERN_BOOT_INFO_ACPI_SUMMARY_OFF)
                        as *mut os_arch_x86_64::acpi::BootAcpiSummary,
                    a,
                );
            }
        }
        // 6. Switch CR3 to audited W^X higher-half page tables and jump to `os-kernel::_start`.
        let stack_top =
            KERN_KERNEL_STACK_BASE_VA + (KERN_KERNEL_STACK_PAGES * ABI_PAGE_BYTES) as u64 - 16;
        // SAFETY: `ExitBootServices` completed and `audit_page_tables_strict` succeeded.
        unsafe {
            switch_cr3_and_jump_higher_half(
                tramp_phys,
                pml4_phys,
                stack_top,
                KERN_HHDM_OFFSET + boot_info_phys,
                parsed.entry_vaddr,
            )
        }
    }

    #[panic_handler]
    fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str(KERN_TAG_BOOT_PANIC);
        qemu_debug_exit(KERN_EXIT_CODE_BOOT_PANIC);
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    let _ = os_arch_x86_64::Uart16550::com1();
    assert!(run_boot_loader_selftest(), "os-boot-uefi selftest failed");
}
