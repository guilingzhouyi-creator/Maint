//! Bare-metal `x86_64-unknown-uefi` PE32+ bootloader (`os-boot-uefi.efi`).
//!
//! Live QEMU+OVMF measured boot flow:
//! 1. Initialize COM1 UART16550 & run A/B anti-rollback + CRC32C/Rescue self-test
//! 2. Load real `\EFI\OS\KERNEL.ELF` via UEFI `LoadedImage` -> `SimpleFileSystem` -> `File`
//! 3. Verify SHA-256 + ELF64 W^X PHDRs + entry-in-`.text` -> emit `OS_BOOT_UEFI_ELF_LOADED`
//! 4. Build 4-level higher-half PML4 (unmapped null `0x0`, unmapped stack guard, strict W^X)
//!    and verify via independent `audit_page_tables_strict` -> emit `OS_BOOT_UEFI_PT_AUDITED`
//! 5. Run `GetMemoryMap` -> `ExitBootServices` MapKey retry -> seal `KernelBootInfoV2`
//! 6. Enable `CR0.WP`/`EFER.NXE`, switch `CR3`, and jump to `os-kernel::_start`!

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(target_os = "uefi")]
mod uefi_cpl3;
#[cfg(target_os = "uefi")]
mod uefi_cpl3_iso;
#[cfg(target_os = "uefi")]
mod uefi_fs;
#[cfg(target_os = "uefi")]
mod uefi_gop;
#[cfg(target_os = "uefi")]
mod uefi_proto;
#[cfg(target_os = "uefi")]
mod uefi_trampoline;

use os_boot_uefi::run_boot_loader_selftest;

#[cfg(target_os = "uefi")]
mod uefi_runtime {
    use core::arch::asm;
    use core::ffi::c_void;

    use os_abi::arch_port::PagePerms;
    use os_abi::boot::{BootRingTableV2, MemoryMapEntryV2};
    use os_abi::boot_handoff::normalize_memory_map;
    use os_abi::boot_info::{FirmwareAttestV2, KernelBootInfoV2};
    use os_abi::compositor_abi::InitUserProcessDescV2;
    use os_abi::constants::{
        ABI_BOOT_MAGIC, ABI_CRLF, ABI_FW_ATTEST_MAGIC, ABI_PAGE_BYTES, ABI_PAGE_SHIFT_4K,
        ABI_VERSION, KERN_ARCH_X86_64, KERN_BOOT_FLAG_HAS_BLKDRV, KERN_BOOT_FLAG_HAS_FRAMEBUFFER,
        KERN_BOOT_FLAG_HAS_INIT_CONSOLE, KERN_BOOT_FLAG_HAS_SYSD,
        KERN_BOOT_FLAG_INTERACTIVE_CONSOLE, KERN_BOOT_FLAG_SELFCHECK_EXIT,
        KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_BOOT_INFO_ACPI_FALLBACK_OFF,
        KERN_BOOT_INFO_ATTEST_OFF, KERN_BOOT_INFO_BLKDRV_OFF, KERN_BOOT_INFO_CMD_RING_OFF,
        KERN_BOOT_INFO_FB_OFF, KERN_BOOT_INFO_INIT_OFF, KERN_BOOT_INFO_RING_TABLE_OFF,
        KERN_BOOT_INFO_ROOT_CNODE_OFF, KERN_BOOT_INFO_SYSD_OFF, KERN_BOOT_INFO_TOPO_OFF,
        KERN_BOOT_PT_POOL_PAGES, KERN_EXIT_CODE_ALLOC_FAIL, KERN_EXIT_CODE_BOOT_PANIC,
        KERN_EXIT_CODE_BS_FAIL, KERN_EXIT_CODE_ELF_FAIL, KERN_EXIT_CODE_EXIT_BS_FAIL,
        KERN_EXIT_CODE_FS_FAIL, KERN_EXIT_CODE_H0_FAIL, KERN_EXIT_CODE_PT_AUDIT_FAIL,
        KERN_EXIT_CODE_PT_FAIL, KERN_HHDM_OFFSET, KERN_HW_CAP_ALL, KERN_KERNEL_STACK_BASE_VA,
        KERN_KERNEL_STACK_GUARD_VA, KERN_KERNEL_STACK_PAGES, KERN_PAGE_PERM_READ,
        KERN_PAGE_PERM_WRITE, KERN_QEMU_DEBUG_EXIT_PORT, KERN_TAG_BOOT_ACPI_OK,
        KERN_TAG_BOOT_BLKDRV_LOADED, KERN_TAG_BOOT_CONSOLE_LOADED, KERN_TAG_BOOT_ELF_LOADED,
        KERN_TAG_BOOT_ERR_ALLOC, KERN_TAG_BOOT_ERR_BS, KERN_TAG_BOOT_ERR_ELF,
        KERN_TAG_BOOT_ERR_EXIT, KERN_TAG_BOOT_ERR_FS, KERN_TAG_BOOT_ERR_PT,
        KERN_TAG_BOOT_ERR_PT_AUDIT, KERN_TAG_BOOT_GOP_OK, KERN_TAG_BOOT_H0_FAIL,
        KERN_TAG_BOOT_H0_OK, KERN_TAG_BOOT_PANIC, KERN_TAG_BOOT_PT_AUDITED,
        KERN_TAG_BOOT_SYSD_LOADED, KERN_UEFI_DEFAULT_POLICY_LABEL,
    };
    use os_abi::crypto::sha256;
    use os_abi::display_abi::BootFramebufferDescV2;
    use os_arch_x86_64::{CpuFeatures, Uart16550};
    use os_boot_uefi::{PageTableBuilder, audit_page_tables_strict, parse_and_validate_elf64};

    use super::run_boot_loader_selftest;
    use super::uefi_cpl3::{map_parsed_elf_segments, stage_dual_cpl3_bundle};
    use super::uefi_fs::{
        EfiSystemTable, alloc_zeroed_pages, check_interactive_boot_cfg,
        fetch_memmap_and_exit_boot_services, find_acpi20_rsdp, load_kernel_elf_from_esp,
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
        if !run_boot_loader_selftest() || system_table.is_null() {
            fail_tag(&serial, KERN_TAG_BOOT_H0_FAIL, KERN_EXIT_CODE_H0_FAIL);
        }
        serial.write_str(KERN_TAG_BOOT_H0_OK);

        let st_ptr = system_table as *const EfiSystemTable;
        // SAFETY: Reading `boot_services` from verified non-null `EfiSystemTable`.
        let bs = unsafe { (*st_ptr).boot_services };
        if bs.is_null() {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_BS, KERN_EXIT_CODE_BS_FAIL);
        }
        // SAFETY: Locate verified ACPI 2.0 RSDP & optional UEFI GOP + boot mode config before ExitBootServices.
        let real_acpi_rsdp = unsafe { find_acpi20_rsdp(st_ptr) };
        if real_acpi_rsdp.is_some() {
            serial.write_str(KERN_TAG_BOOT_ACPI_OK);
        }
        // SAFETY: Acquire optional 32bpp UEFI GOP linear framebuffer before `ExitBootServices`.
        let gop_fb = unsafe { acquire_uefi_gop(bs) };
        if gop_fb.is_some() {
            serial.write_str(KERN_TAG_BOOT_GOP_OK);
        }
        // SAFETY: Optional `\EFI\OS\BOOTMODE.CFG` toggle for live interactive console vs CI self-check.
        let interactive_mode = unsafe { check_interactive_boot_cfg(image_handle, bs) };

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
        // SAFETY: All allocations occur cleanly before `ExitBootServices`.
        let Ok(pt_pool_phys) = (unsafe { alloc_zeroed_pages(bs, KERN_BOOT_PT_POOL_PAGES, false) })
        else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL);
        };
        // SAFETY: Allocate higher-half kernel stack pages.
        let Ok(stack_phys) = (unsafe { alloc_zeroed_pages(bs, KERN_KERNEL_STACK_PAGES, false) })
        else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL);
        };
        // SAFETY: Allocate 1 page holding `KernelBootInfoV2` + `FirmwareAttestV2`.
        let Ok(boot_info_phys) = (unsafe { alloc_zeroed_pages(bs, 1, false) }) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL);
        };
        // SAFETY: Allocate 4 pages for UEFI `GetMemoryMap` scratch buffer.
        let Ok(mm_scratch_phys) = (unsafe { alloc_zeroed_pages(bs, 4, false) }) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL);
        };
        // SAFETY: Allocate 1 executable `EFI_LOADER_CODE` page for CR3 switch trampoline.
        let Ok(tramp_phys) = (unsafe { alloc_zeroed_pages(bs, 1, true) }) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_ALLOC, KERN_EXIT_CODE_ALLOC_FAIL);
        };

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
        let dual_cpl3 = match unsafe {
            stage_dual_cpl3_bundle(
                image_handle,
                bs,
                &mut sink,
                pml4_phys,
                parsed.entry_vaddr,
                &kernel_sha256,
                gop_fb.as_ref(),
                interactive_mode,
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
        let init_sysd_desc = dual_cpl3.sysd;
        let init_console_desc = dual_cpl3.console;
        let init_blkdrv_desc = dual_cpl3.blkdrv;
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
        let mut raw_mm = [MemoryMapEntryV2 {
            base_phys: 0,
            len_bytes: 0,
            mem_type: 0,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        }; 64];
        // SAFETY: Final BootServices call using pre-allocated 16 KiB `mm_scratch_phys`.
        let Ok(raw_count) = (unsafe {
            fetch_memmap_and_exit_boot_services(
                image_handle,
                bs,
                mm_scratch_phys,
                4 * ABI_PAGE_BYTES,
                &mut raw_mm,
            )
        }) else {
            fail_tag(&serial, KERN_TAG_BOOT_ERR_EXIT, KERN_EXIT_CODE_EXIT_BS_FAIL);
        };
        let mut norm_mm = raw_mm;
        let norm_count = normalize_memory_map(&raw_mm[..raw_count], &mut norm_mm).unwrap_or(1);

        // 5. Seal `FirmwareAttestV2` & `KernelBootInfoV2` inside `boot_info_phys`.
        let policy_sha = sha256(KERN_UEFI_DEFAULT_POLICY_LABEL);
        let mut pcr_in = [0u8; 64];
        pcr_in[..32].copy_from_slice(&kernel_sha256);
        pcr_in[32..64].copy_from_slice(&policy_sha);
        let attest = FirmwareAttestV2 {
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
        }
        .seal_const();
        let attest_phys = boot_info_phys + KERN_BOOT_INFO_ATTEST_OFF;
        let fb_desc_phys = gop_fb.map_or(0, |_| boot_info_phys + KERN_BOOT_INFO_FB_OFF);
        let (init_desc_phys, init_desc_len) = init_console_desc.map_or((0, 0), |_| {
            (
                boot_info_phys + KERN_BOOT_INFO_INIT_OFF,
                core::mem::size_of::<InitUserProcessDescV2>() as u32,
            )
        });
        let mut boot_flags = KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI;
        boot_flags |= if interactive_mode {
            KERN_BOOT_FLAG_INTERACTIVE_CONSOLE
        } else {
            KERN_BOOT_FLAG_SELFCHECK_EXIT
        };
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
        let boot_info = KernelBootInfoV2 {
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
            boot_epoch_secs: 1,
            boot_flags,
            firmware_attest_phys: attest_phys,
            hw_topology_phys: boot_info_phys + KERN_BOOT_INFO_TOPO_OFF,
            root_cnode_slot_count: 64,
            root_cnode_radix_bits: 6,
            root_cnode_guard_bits: 0,
            boot_ring_count: 1,
            entropy_seed: kernel_sha256,
            mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
            boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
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
        }
        .seal_const();
        // SAFETY: `boot_info_phys` and `mm_scratch_phys` are exclusive pages after `ExitBootServices`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                norm_mm.as_ptr(),
                mm_scratch_phys as *mut MemoryMapEntryV2,
                norm_count,
            );
            core::ptr::write(boot_info_phys as *mut KernelBootInfoV2, boot_info);
            core::ptr::write(attest_phys as *mut FirmwareAttestV2, attest);
            if let Some(fb) = gop_fb {
                core::ptr::write(fb_desc_phys as *mut BootFramebufferDescV2, fb);
            }
            if let Some(init_desc) = init_console_desc {
                core::ptr::write(init_desc_phys as *mut InitUserProcessDescV2, init_desc);
            }
            if let Some(sysd_desc) = init_sysd_desc {
                core::ptr::write(
                    (boot_info_phys + KERN_BOOT_INFO_SYSD_OFF) as *mut InitUserProcessDescV2,
                    sysd_desc,
                );
            }
            if let Some(blkdrv_desc) = init_blkdrv_desc {
                core::ptr::write(
                    (boot_info_phys + KERN_BOOT_INFO_BLKDRV_OFF) as *mut InitUserProcessDescV2,
                    blkdrv_desc,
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
