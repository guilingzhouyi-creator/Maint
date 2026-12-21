//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod arch_bringup;
#[cfg(target_os = "none")]
mod boot_discovery;
#[cfg(target_os = "none")]
mod console_bridge;
#[cfg(target_os = "none")]
mod console_shm_io;
#[cfg(target_os = "none")]
mod cpl3_table;
#[cfg(target_os = "none")]
mod dual_cpl3;
#[cfg(target_os = "none")]
mod input_decode;
#[cfg(target_os = "none")]
mod smp;
#[cfg(target_os = "none")]
mod vtd_blk;

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfoV2;
    use os_abi::compositor_abi::InitUserProcessDescV2;
    use os_abi::console_shm::{KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SELFCHECK_OK};
    use os_abi::constants::{
        ABI_PAGE_BYTES, KERN_BOOT_FLAG_HAS_BLKDRV, KERN_BOOT_FLAG_HAS_INIT_CONSOLE,
        KERN_BOOT_FLAG_HAS_SYSD, KERN_BOOT_FLAG_INTERACTIVE_CONSOLE, KERN_BOOT_INFO_BLKDRV_OFF,
        KERN_BOOT_INFO_SYSD_OFF, KERN_EXIT_CODE_KERNEL_CPL3_FAIL,
        KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL, KERN_EXIT_CODE_KERNEL_INVALID_INFO,
        KERN_EXIT_CODE_KERNEL_LOOP_FAIL, KERN_EXIT_CODE_KERNEL_NULL_INFO,
        KERN_EXIT_CODE_KERNEL_PANIC, KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL,
        KERN_EXIT_CODE_KERNEL_TSC_FAIL, KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL,
        KERN_EXIT_CODE_KERNEL_WX_FAIL, KERN_EXIT_CODE_OK, KERN_HW_CAP_ALL,
        KERN_QEMU_DEBUG_EXIT_PORT, KERN_SELFCHECK_LOOP_TICKS, KERN_TAG_KERNEL_ACPI_PCIE_OK,
        KERN_TAG_KERNEL_BOOT_INVALID, KERN_TAG_KERNEL_BOOT_NULL_INFO, KERN_TAG_KERNEL_CPL3_FAIL,
        KERN_TAG_KERNEL_CPL3_SYSCALL_OK, KERN_TAG_KERNEL_CPU_SEC_FAIL,
        KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH, KERN_TAG_KERNEL_GOP_READY,
        KERN_TAG_KERNEL_HIGHER_HALF_OK, KERN_TAG_KERNEL_HW_CAPS_MISMATCH,
        KERN_TAG_KERNEL_HW_SELFCHECK_OK, KERN_TAG_KERNEL_INTERACTIVE_READY,
        KERN_TAG_KERNEL_LOOP_FAIL, KERN_TAG_KERNEL_LOOP_OK, KERN_TAG_KERNEL_PANIC,
        KERN_TAG_KERNEL_TSC_NONMONOTONIC, KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH,
        KERN_TAG_KERNEL_WX_FAIL, KERN_TAG_USER_CONSOLE_HALT_REQ,
        KERN_TAG_USER_CONSOLE_SELFCHECK_OK, KERN_USER_RFLAGS_DEFAULT,
    };
    use os_abi::device_abi::DeviceDescV2;
    use os_arch_x86_64::acpi::discover_acpi_boot_tables_hhdm;
    use os_arch_x86_64::cpu::{X86_CR0_WP, X86_EFER_NXE, X86_MSR_IA32_EFER, adaptive_spin_wait};
    use os_arch_x86_64::time::DualMonotonicClock;
    use os_arch_x86_64::trap::enter_cpl3_user_process;
    use os_arch_x86_64::{CpuFeatures, Uart16550};
    use os_kernel::KernelMainLoop;
    use os_tcb::ipc::Notification;
    use os_tcb::sched::IdleAction;

    use crate::arch_bringup::{bringup_x86_64_and_verify_cpl3, launch_dual_cpl3};
    use crate::boot_discovery::{
        HHDM_MAPPED_PHYS_LIMIT, discover_platform_and_pcie, scan_usable_mem,
    };
    use crate::console_bridge::{BridgeInitFacts, init_bridge};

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
        Uart16550::com1().write_str(tag);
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
        let higher_half = rs >= 0xFFFF_FFFF_8000_0000;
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
    fn read_validated_user_desc(va: u64) -> InitUserProcessDescV2 {
        // SAFETY: Bootloader sealed `InitUserProcessDescV2` inside HHDM-mapped `boot_info` page.
        let d = unsafe { core::ptr::read(va as *const InitUserProcessDescV2) };
        if d.validate().is_err() {
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        d
    }

    #[cold]
    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfoV2) -> ! {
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
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfoV2`.
        let boot_info = unsafe { &*boot_info_ptr };
        if boot_info.validate().is_err() {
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
        let mut clock = DualMonotonicClock::new();
        // SAFETY: RDTSC is architecturally available on x86_64 and has no memory side effects.
        let r0 = unsafe { core::arch::x86_64::_rdtsc() };
        let t0 = clock.sample_active(r0);
        // SAFETY: Second RDTSC sample verifies monotonic hardware clock progression.
        let r1 = unsafe { core::arch::x86_64::_rdtsc() };
        let t1 = clock.sample_active(r1);
        if t1 < t0 {
            fail_boot(
                KERN_TAG_KERNEL_TSC_NONMONOTONIC,
                KERN_EXIT_CODE_KERNEL_TSC_FAIL,
            );
        }
        serial.write_str(KERN_TAG_KERNEL_HW_SELFCHECK_OK);
        serial.write_str(KERN_TAG_KERNEL_HIGHER_HALF_OK);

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
                0xFEE0_0000
            };

        // Bring up real GDT/TSS/IST/IDT/PAT-WC/SMEP/SMAP/APIC/SYSCALL + verify real CPL3 roundtrip!
        let (mut arch, fb_desc, cpl3_tick) =
            bringup_x86_64_and_verify_cpl3(boot_info, features, lapic_phys);
        if cpl3_tick == 0 {
            fail_boot(KERN_TAG_KERNEL_CPL3_FAIL, KERN_EXIT_CODE_KERNEL_CPL3_FAIL);
        }
        serial.write_str(KERN_TAG_KERNEL_CPL3_SYSCALL_OK);
        if fb_desc.is_some() {
            serial.write_str(KERN_TAG_KERNEL_GOP_READY);
        }

        // Populate real hardware inventory from live ACPI MCFG PCIe ECAM scan + active platform drivers.
        let mut boot_devs = [DeviceDescV2::empty(); 16];
        let (dev_count, online_devs, pcie_found) =
            discover_platform_and_pcie(boot_info, fb_desc, &acpi, &mut boot_devs);
        if acpi.rsdp_valid && acpi.xsdt_valid && pcie_found > 0 {
            serial.write_str(KERN_TAG_KERNEL_ACPI_PCIE_OK);
        }

        // Seed shared Ring 0 physical frame bump allocator and bring up real SMP AP cores (`-smp N`).
        let (usable_pages, frame_base, frame_end, tramp_phys) = scan_usable_mem(boot_info);
        crate::vtd_blk::seed_frame_allocator(frame_base, frame_end);
        let live_topo = crate::smp::bringup_smp_and_verify(
            boot_info.hhdm_offset,
            tramp_phys,
            features,
            &acpi,
            &mut arch,
        );

        // Run deterministic Ring 0 control-plane bootstrap and self-check ticks.
        let mut kloop: KernelMainLoop<4, 4, 2, 16, 4, 4> =
            KernelMainLoop::from_boot_info_with_topology(boot_info, live_topo);
        if kloop
            .bootstrap_control_plane(&boot_devs[..dev_count])
            .is_err()
        {
            fail_boot(KERN_TAG_KERNEL_LOOP_FAIL, KERN_EXIT_CODE_KERNEL_LOOP_FAIL);
        }
        let mut notifs: [Notification; 0] = [];
        let Ok(tel) = kloop.run_selfcheck_ticks(
            false,
            KERN_SELFCHECK_LOOP_TICKS,
            &mut notifs,
            &mut arch,
            |action| {
                if action == IdleAction::SpinWait {
                    adaptive_spin_wait(4, 0);
                }
            },
        ) else {
            fail_boot(KERN_TAG_KERNEL_LOOP_FAIL, KERN_EXIT_CODE_KERNEL_LOOP_FAIL);
        };
        if tel.ticks_executed < u64::from(KERN_SELFCHECK_LOOP_TICKS) {
            fail_boot(KERN_TAG_KERNEL_LOOP_FAIL, KERN_EXIT_CODE_KERNEL_LOOP_FAIL);
        }

        // Handoff to measured Ring 2 CPL3 fullscreen console (`\EFI\OS\CONSOLE.ELF`) if staged!
        if (boot_info.boot_flags & KERN_BOOT_FLAG_HAS_INIT_CONSOLE) != 0
            && boot_info.init_bundle_phys != 0
        {
            let init_desc = read_validated_user_desc(
                boot_info
                    .hhdm_offset
                    .wrapping_add(boot_info.init_bundle_phys),
            );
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
            let portal_hhdm = boot_info
                .hhdm_offset
                .wrapping_add(init_desc.shm_portal_phys);
            let blk_shm_hhdm = blkdrv_desc.map_or(0u64, |d| {
                boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys)
            });
            let committed_pages = (u64::from(init_desc.shm_total_bytes)
                + u64::from(init_desc.image_bytes)
                + sysd_bytes
                + blk_bytes)
                .div_ceil(ABI_PAGE_BYTES as u64);
            let disks_online = crate::vtd_blk::init_vtd_blk_authority(
                boot_info.hhdm_offset,
                blkdrv_desc.map_or(0, |d| d.page_table_root_phys),
                blk_shm_hhdm,
                &acpi,
                &boot_devs[..dev_count],
            );
            let extra_procs = u16::from(dual_active) + u16::from(blkdrv_desc.is_some()) + 1;
            let facts = BridgeInitFacts {
                fb_desc,
                portal_hhdm_va: portal_hhdm,
                dual_cpl3_active: dual_active,
                ticks_executed: tel.ticks_executed,
                active_procs: tel.active_procs.saturating_add(extra_procs),
                runnable_rt: 0,
                active_timers: u16::from(tel.ticks_executed > 0),
                devices_discovered: tel.inventory_devs,
                devices_online: online_devs.saturating_add(disks_online),
                fw_nodes_verified: acpi.tables_verified,
                disks_online,
                mem_committed_pages: committed_pages,
                mem_total_pages: usable_pages,
                pool_used_blocks: committed_pages,
                pool_total_blocks: usable_pages,
                policy_epoch: 1,
            };
            // SAFETY: Single-BSP initialization before launching CPL3 user processes.
            if !unsafe { init_bridge(&facts) } {
                qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
            }
            if dual_active {
                serial.write_str(KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH);
            }
            serial.write_str(KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH);
            if (boot_info.boot_flags & KERN_BOOT_FLAG_INTERACTIVE_CONSOLE) != 0 {
                serial.write_str(KERN_TAG_KERNEL_INTERACTIVE_READY);
            }
            let exit_reason = if let Some(ref sysd) = sysd_desc {
                // SAFETY: `sysd`, `init_desc`, and optional `blkdrv_desc` were W^X audited by UEFI.
                unsafe { launch_dual_cpl3(sysd, &init_desc, blkdrv_desc.as_ref()) }
            } else {
                // SAFETY: `init_desc` was SHA-256 measured, W^X audited, and mapped `PTE_USER=1`.
                unsafe {
                    enter_cpl3_user_process(
                        init_desc.entry_vaddr,
                        init_desc.stack_top_vaddr,
                        KERN_USER_RFLAGS_DEFAULT,
                        init_desc.shm_portal_vaddr,
                    )
                }
            };
            if exit_reason == KERN_USER_EXIT_SELFCHECK_OK {
                serial.write_str(KERN_TAG_USER_CONSOLE_SELFCHECK_OK);
                serial.write_str(KERN_TAG_KERNEL_LOOP_OK);
                qemu_debug_exit(KERN_EXIT_CODE_OK);
            }
            if exit_reason == KERN_USER_EXIT_POWER_HALT {
                serial.write_str(KERN_TAG_USER_CONSOLE_HALT_REQ);
                qemu_debug_exit(KERN_EXIT_CODE_OK);
            }
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }

        // Minimal kernel-only CI image without `\EFI\OS\CONSOLE.ELF`: exit cleanly after self-check.
        serial.write_str(KERN_TAG_KERNEL_LOOP_OK);
        qemu_debug_exit(KERN_EXIT_CODE_OK);
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        let serial = Uart16550::com1();
        serial.write_str(KERN_TAG_KERNEL_PANIC);
        qemu_debug_exit(KERN_EXIT_CODE_KERNEL_PANIC);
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
