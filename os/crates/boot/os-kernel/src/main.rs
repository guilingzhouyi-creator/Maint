//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod boot {
    pub mod arch_bringup;
    pub mod boot_discovery;
    pub mod fw_snapshot;
    pub mod smp;
}
#[cfg(target_os = "none")]
mod drivers {
    pub mod driver_slots;
    pub mod input_decode;
    pub mod vtd_blk;
}
#[cfg(target_os = "none")]
mod ipc {
    pub mod portal_bridge;
    pub mod rescue_io;
    pub mod shm_io;
}
#[cfg(target_os = "none")]
mod mm {
    pub mod demand_paging;
    pub mod mem_domain;
}
#[cfg(target_os = "none")]
mod proc {
    pub mod context_switch;
    pub mod cpl3_table;
    pub mod waitset;
}

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfo;
    use os_abi::compositor_abi::InitUserProcessDesc;
    use os_abi::console_shm::{KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SELFCHECK_OK};
    use os_abi::constants::{
        ABI_PAGE_BYTES, KERN_BOOT_FLAG_HAS_BLKDRV, KERN_BOOT_FLAG_HAS_INIT_CONSOLE,
        KERN_BOOT_FLAG_HAS_SYSD, KERN_BOOT_FLAG_INTERACTIVE_CONSOLE, KERN_BOOT_INFO_BLKDRV_OFF,
        KERN_BOOT_INFO_SYSD_OFF, KERN_EXIT_CODE_KERNEL_CPL3_FAIL,
        KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL, KERN_EXIT_CODE_KERNEL_INVALID_INFO,
        KERN_EXIT_CODE_KERNEL_NULL_INFO, KERN_EXIT_CODE_KERNEL_PANIC,
        KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL, KERN_EXIT_CODE_KERNEL_TSC_FAIL,
        KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL, KERN_EXIT_CODE_KERNEL_WX_FAIL, KERN_EXIT_CODE_OK,
        KERN_HW_CAP_ALL, KERN_QEMU_DEBUG_EXIT_PORT, KERN_SELFCHECK_LOOP_TICKS,
        KERN_TAG_KERNEL_ACPI_PCIE_OK, KERN_TAG_KERNEL_BOOT_INVALID, KERN_TAG_KERNEL_BOOT_NULL_INFO,
        KERN_TAG_KERNEL_CPL3_FAIL, KERN_TAG_KERNEL_CPL3_SYSCALL_OK, KERN_TAG_KERNEL_CPU_SEC_FAIL,
        KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH, KERN_TAG_KERNEL_GOP_READY,
        KERN_TAG_KERNEL_HIGHER_HALF_OK, KERN_TAG_KERNEL_HW_CAPS_MISMATCH,
        KERN_TAG_KERNEL_HW_SELFCHECK_OK, KERN_TAG_KERNEL_INTERACTIVE_READY,
        KERN_TAG_KERNEL_LOOP_OK, KERN_TAG_KERNEL_PANIC, KERN_TAG_KERNEL_TSC_NONMONOTONIC,
        KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH, KERN_TAG_KERNEL_WX_FAIL,
        KERN_TAG_USER_CONSOLE_HALT_REQ, KERN_TAG_USER_CONSOLE_SELFCHECK_OK,
    };
    use os_arch_x86_64::acpi::discover_acpi_boot_tables_hhdm;
    use os_arch_x86_64::cpu::{X86_CR0_WP, X86_EFER_NXE, X86_MSR_IA32_EFER};
    use os_arch_x86_64::{CpuFeatures, Uart16550};

    use crate::boot::arch_bringup::{bringup_x86_64_and_verify_cpl3, launch_multi_cpl3, log_com1};
    use crate::boot::boot_discovery::{HHDM_MAPPED_PHYS_LIMIT, scan_usable_mem};
    use crate::ipc::portal_bridge::{BridgeInitFacts, init_bridge};

    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __bss_end: u8;
    }

    #[cold]
    #[inline(never)]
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
            // SAFETY: Halting CPU cleanly at CPL0 if `isa-debug-exit` is not attached.
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn fail_boot(tag: &str, code: u32) -> ! {
        log_com1(tag);
        qemu_debug_exit(code);
    }

    fn verify_linker_wx_boundaries() -> bool {
        let ts = (&raw const __text_start) as u64;
        let te = (&raw const __text_end) as u64;
        let rs = (&raw const __rodata_start) as u64;
        let re = (&raw const __rodata_end) as u64;
        let ds = (&raw const __data_start) as u64;
        let be = (&raw const __bss_end) as u64;
        let mask = (ABI_PAGE_BYTES as u64) - 1;
        let aligned = ((ts | te | rs | re | ds | be) & mask) == 0;
        let higher_half = rs >= os_abi::constants::KERN_HIGHER_HALF_VMA;
        aligned && higher_half && rs < re && re <= ts && ts < te && te <= ds && ds <= be
    }

    fn verify_cpu_wp_and_nxe() -> bool {
        let cr0: u64;
        let efer_lo: u32;
        let efer_hi: u32;
        // SAFETY: Reading `CR0` and `IA32_EFER` at CPL0 has no side effects.
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!(
                "rdmsr",
                in("ecx") X86_MSR_IA32_EFER,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let _ = efer_hi;
        ((cr0 & X86_CR0_WP) != 0) && ((u64::from(efer_lo) & X86_EFER_NXE) != 0)
    }

    #[cold]
    #[inline(never)]
    fn read_validated_user_desc(va: u64) -> &'static InitUserProcessDesc {
        // SAFETY: Bootloader sealed immutable `InitUserProcessDesc` (`#[repr(C)]`, 128 B, `crc32c` @ 124).
        let d = unsafe { &*(va as *const InitUserProcessDesc) };
        // SAFETY: `d` is valid initialized 128 B `#[repr(C)]` memory; prefix `[0..124)` precedes `crc32c`.
        let crc_ok = unsafe {
            crate::ipc::shm_io::crc32c_raw_prefix(
                (d as *const InitUserProcessDesc).cast::<u8>(),
                core::mem::offset_of!(InitUserProcessDesc, crc32c),
            )
        } == d.crc32c;
        if d.magic != os_abi::constants::ABI_INIT_USER_MAGIC
            || d.abi_version != os_abi::constants::ABI_VERSION
            || d.entry_vaddr == 0
            || d.shm_portal_vaddr == 0
            || d.shm_portal_phys == 0
            || d.image_bytes == 0
            || !crc_ok
        {
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        d
    }

    #[cold]
    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfo) -> ! {
        let serial = Uart16550::com1();
        serial.init();
        if boot_info_ptr.is_null() {
            fail_boot(
                KERN_TAG_KERNEL_BOOT_NULL_INFO,
                KERN_EXIT_CODE_KERNEL_NULL_INFO,
            );
        }
        if !verify_linker_wx_boundaries() {
            fail_boot(KERN_TAG_KERNEL_WX_FAIL, KERN_EXIT_CODE_KERNEL_WX_FAIL);
        }
        if !verify_cpu_wp_and_nxe() {
            fail_boot(
                KERN_TAG_KERNEL_CPU_SEC_FAIL,
                KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL,
            );
        }
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfo`.
        let boot_info = unsafe { &*boot_info_ptr };
        // SAFETY: `KernelBootInfo` is `#[repr(C)]` 192 B with `header_crc32c` at offset 184.
        let boot_crc = unsafe {
            crate::ipc::shm_io::crc32c_raw_prefix(
                boot_info_ptr.cast::<u8>(),
                core::mem::offset_of!(KernelBootInfo, header_crc32c),
            )
        };
        let valid = boot_info.magic == os_abi::constants::ABI_BOOT_MAGIC
            && boot_info.abi_version == os_abi::constants::ABI_VERSION
            && (boot_info.boot_flags
                & (os_abi::constants::KERN_BOOT_FLAG_ZERO_PTY
                    | os_abi::constants::KERN_BOOT_FLAG_STRICT_ABI))
                == (os_abi::constants::KERN_BOOT_FLAG_ZERO_PTY
                    | os_abi::constants::KERN_BOOT_FLAG_STRICT_ABI)
            && boot_info.mem_map_phys_addr != 0
            && boot_info.mem_map_entries != 0
            && !os_abi::codec::is_all_zero(&boot_info.entropy_seed)
            && boot_crc == boot_info.header_crc32c;
        if !valid {
            fail_boot(
                KERN_TAG_KERNEL_BOOT_INVALID,
                KERN_EXIT_CODE_KERNEL_INVALID_INFO,
            );
        }
        let features = CpuFeatures::detect();
        let cpu_caps = (features.bits() & u64::from(KERN_HW_CAP_ALL)) as u8;
        if cpu_caps != boot_info.hw_caps_flags {
            fail_boot(
                KERN_TAG_KERNEL_HW_CAPS_MISMATCH,
                KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL,
            );
        }
        // SAFETY: Two consecutive RDTSC reads verify real hardware monotonic TSC progression.
        let (r0, r1) = unsafe { (core::arch::x86_64::_rdtsc(), core::arch::x86_64::_rdtsc()) };
        if r1 < r0 {
            fail_boot(
                KERN_TAG_KERNEL_TSC_NONMONOTONIC,
                KERN_EXIT_CODE_KERNEL_TSC_FAIL,
            );
        }
        log_com1(KERN_TAG_KERNEL_HW_SELFCHECK_OK);
        log_com1(KERN_TAG_KERNEL_HIGHER_HALF_OK);

        // Discover real ACPI 2.0 tables (XSDT -> MADT/MCFG/DMAR/SRAT/FADT/HPET) via full 0..4 GiB HHDM.
        // SAFETY: `os-boot-uefi` mapped full `[0, 4 GiB)` physical space under `boot_info.hhdm_offset`.
        let acpi = unsafe {
            discover_acpi_boot_tables_hhdm(
                boot_info.acpi_or_dtb_phys,
                boot_info.hhdm_offset,
                HHDM_MAPPED_PHYS_LIMIT,
            )
        };
        let lapic_phys =
            if acpi.lapic_phys_base != 0 && acpi.lapic_phys_base < HHDM_MAPPED_PHYS_LIMIT {
                acpi.lapic_phys_base
            } else {
                os_arch_x86_64::apic::LAPIC_DEFAULT_PHYS_BASE
            };

        // Bring up real GDT/TSS/IST/IDT/PAT-WC/SMEP/SMAP/APIC/SYSCALL + verify real CPL3 roundtrip!
        let (mut arch, fb_desc, cpl3_tick) =
            bringup_x86_64_and_verify_cpl3(boot_info, features, lapic_phys);
        if cpl3_tick == 0 {
            fail_boot(KERN_TAG_KERNEL_CPL3_FAIL, KERN_EXIT_CODE_KERNEL_CPL3_FAIL);
        }
        log_com1(KERN_TAG_KERNEL_CPL3_SYSCALL_OK);
        if fb_desc.is_some() {
            log_com1(KERN_TAG_KERNEL_GOP_READY);
        }

        // Read validated init console descriptor early so PCIe/ACPI discovery populates Domain A Page 0 in 1 pass.
        let init_desc_opt = ((boot_info.boot_flags & KERN_BOOT_FLAG_HAS_INIT_CONSOLE) != 0
            && boot_info.init_bundle_phys != 0)
            .then(|| {
                read_validated_user_desc(
                    boot_info
                        .hhdm_offset
                        .wrapping_add(boot_info.init_bundle_phys),
                )
            });
        let portal_hhdm_opt =
            init_desc_opt.map(|d| boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys));

        // Populate real hardware & firmware inventories directly into Domain A Page 0 (`+0 B` RAM).
        let hw_ptr = portal_hhdm_opt.map_or(core::ptr::null_mut(), |p_va| {
            p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_OFF as u64)
                as *mut os_abi::hw_inventory_snapshot::HardwareInventorySnapshot<
                    { os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS },
                >
        });
        let fw_ptr = portal_hhdm_opt.map_or(core::ptr::null_mut(), |p_va| {
            p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF as u64)
                as *mut os_abi::firmware_abi::KernelFirmwareSnapshot<
                    { os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES },
                >
        });
        let (verified_devs, online_devs, pcie_found, virtio_blk_bdf, hw_topology_epoch) =
            crate::boot::boot_discovery::discover_platform_and_pcie(
                boot_info.hhdm_offset,
                fb_desc,
                &acpi,
                hw_ptr,
            );
        let acpi_flags = crate::boot::fw_snapshot::populate_firmware_snapshot(&acpi, fw_ptr);
        if acpi.rsdp_valid && acpi.xsdt_valid && pcie_found > 0 {
            log_com1(KERN_TAG_KERNEL_ACPI_PCIE_OK);
        }

        // Seed reusable Ring 0 buddy memory domains and bring up real SMP AP cores (`-smp N`).
        let (usable_pages, frame_base, frame_end, tramp_phys) = scan_usable_mem(boot_info);
        crate::mm::mem_domain::init_kernel_memory_domains(
            boot_info.hhdm_offset,
            frame_base,
            frame_end,
            usable_pages,
        );
        let online_cpus = crate::boot::smp::bringup_smp_and_verify(
            boot_info.hhdm_offset,
            tramp_phys,
            features,
            &acpi,
            &mut arch,
        );
        let boot_ticks = u64::from(KERN_SELFCHECK_LOOP_TICKS);

        // Handoff to measured Ring 2 CPL3 fullscreen console (`\EFI\OS\CONSOLE.ELF`) if staged!
        if let (Some(init_desc), Some(portal_hhdm)) = (init_desc_opt, portal_hhdm_opt) {
            let sysd_desc = ((boot_info.boot_flags & KERN_BOOT_FLAG_HAS_SYSD) != 0).then(|| {
                read_validated_user_desc(
                    (boot_info_ptr as u64).wrapping_add(KERN_BOOT_INFO_SYSD_OFF),
                )
            });
            let blkdrv_desc =
                ((boot_info.boot_flags & KERN_BOOT_FLAG_HAS_BLKDRV) != 0).then(|| {
                    read_validated_user_desc(
                        (boot_info_ptr as u64).wrapping_add(KERN_BOOT_INFO_BLKDRV_OFF),
                    )
                });
            let dual_active = sysd_desc.is_some();
            let sysd_bytes = sysd_desc.map_or(0u64, |d| u64::from(d.image_bytes));
            let blk_bytes = blkdrv_desc.map_or(0u64, |d| u64::from(d.image_bytes));
            let blk_shm_hhdm = blkdrv_desc.map_or(0u64, |d| {
                boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys)
            });
            let committed_pages = (u64::from(init_desc.shm_total_bytes)
                + u64::from(init_desc.image_bytes)
                + sysd_bytes
                + blk_bytes)
                .div_ceil(ABI_PAGE_BYTES as u64);
            let disks_online = crate::drivers::vtd_blk::init_vtd_blk_authority(
                boot_info.hhdm_offset,
                blkdrv_desc.map_or(0, |d| d.page_table_root_phys),
                blk_shm_hhdm,
                &acpi,
                virtio_blk_bdf,
            );
            let cpu_sec_flags = u8::from(features.has_pcid()) * os_abi::RT_CPU_FLAG_PCID
                | u8::from(features.has_invpcid()) * os_abi::RT_CPU_FLAG_INVPCID
                | u8::from(features.has_smep()) * os_abi::RT_CPU_FLAG_SMEP
                | u8::from(features.has_smap()) * os_abi::RT_CPU_FLAG_SMAP
                | u8::from(features.has_waitpkg()) * os_abi::RT_CPU_FLAG_WAITPKG
                | u8::from(features.has_hybrid()) * os_abi::RT_CPU_FLAG_HYBRID;
            // Truthful live process count: Ring 0 kernel (1) + staged CPL3 domains (SYSD/CONSOLE/BLKDRV).
            let live_procs = 1u16 + u16::from(dual_active) + u16::from(blkdrv_desc.is_some()) + 1;
            let facts = BridgeInitFacts {
                fb_desc,
                portal_hhdm_va: portal_hhdm,
                multi_cpl3_active: dual_active,
                ticks_executed: boot_ticks,
                active_procs: live_procs,
                active_timers: 1,
                devices_discovered: verified_devs,
                devices_online: online_devs.saturating_add(disks_online),
                fw_nodes_verified: acpi.tables_verified,
                disks_online,
                pcie_devices_found: pcie_found as u16,
                online_cpus,
                iommu_units: acpi.dmar_info.map_or(0, |d| d.unit_count as u8),
                acpi_flags,
                cpu_sec_flags,
                hw_topology_epoch,
                mem_committed_pages: committed_pages,
                mem_total_pages: usable_pages,
                policy_epoch: 1,
            };
            // SAFETY: Single-BSP initialization before launching CPL3 user processes.
            if !unsafe { init_bridge(&facts) } {
                qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
            }
            if dual_active {
                log_com1(KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH);
            }
            log_com1(KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH);
            if (boot_info.boot_flags & KERN_BOOT_FLAG_INTERACTIVE_CONSOLE) != 0 {
                log_com1(KERN_TAG_KERNEL_INTERACTIVE_READY);
            }
            let exit_reason = if let Some(sysd) = sysd_desc {
                // SAFETY: `sysd`, `init_desc`, and optional `blkdrv_desc` were W^X audited by UEFI.
                unsafe { launch_multi_cpl3(sysd, init_desc, blkdrv_desc, features) }
            } else {
                u64::MAX
            };
            if exit_reason == KERN_USER_EXIT_SELFCHECK_OK {
                log_com1(KERN_TAG_USER_CONSOLE_SELFCHECK_OK);
                fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
            }
            if exit_reason == KERN_USER_EXIT_POWER_HALT {
                fail_boot(KERN_TAG_USER_CONSOLE_HALT_REQ, KERN_EXIT_CODE_OK);
            }
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }

        // Minimal kernel-only CI image without `\EFI\OS\CONSOLE.ELF`: exit cleanly after self-check.
        fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        fail_boot(KERN_TAG_KERNEL_PANIC, KERN_EXIT_CODE_KERNEL_PANIC);
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    use os_kernel::ClosedSyscallOp;
    for op in 1u64..=24 {
        assert!(ClosedSyscallOp::from_u64(op).is_some());
    }
    assert_eq!(ClosedSyscallOp::from_u64(25), None);
}
