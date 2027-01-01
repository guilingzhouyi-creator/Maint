//! Higher-half ELF64 bare-metal kernel entry point (`_start`) for `x86_64-unknown-none`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod boot {
    pub mod arch_bringup;
    pub mod boot_discovery;
    pub mod fw_snapshot;
    pub mod smp;
    pub mod trap_entry;
}
#[cfg(target_os = "none")]
mod drivers {
    pub mod driver_slots;
    pub mod input_decode;
    pub mod vtd_blk;
    pub mod vtd_common;
    pub mod vtd_gpu;
}
#[cfg(target_os = "none")]
mod ipc {
    pub mod crash_xray;
    pub mod input_pump;
    pub mod portal_bridge;
    pub mod rescue_io;
    pub mod shadow_scanout;
    pub mod shm_io;
    pub mod status_pub;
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
    pub mod proc_lifecycle;
    pub mod syscall_entry;
    pub mod waitset;
}

#[cfg(target_os = "none")]
mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfo;
    use os_abi::compositor_abi::InitUserProcessDesc;
    use os_abi::console_shm::{KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SELFCHECK_OK};
    use os_abi::constants::*;
    use os_arch_x86_64::acpi::BootAcpiSummary;
    use os_arch_x86_64::cpu::{X86_CR0_WP, X86_EFER_NXE, X86_MSR_IA32_EFER};
    use os_arch_x86_64::{CpuFeatures, Uart16550};

    use crate::boot::arch_bringup::{bringup_x86_64_and_verify_cpl3, launch_multi_cpl3, log_com1};
    use crate::boot::boot_discovery::{HHDM_MAPPED_PHYS_LIMIT, scan_usable_mem};
    use crate::ipc::portal_bridge::{init_bridge, init_facts_ptr};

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
    pub(crate) fn halt_forever() -> ! {
        loop {
            // SAFETY: Halting CPU cleanly at CPL0.
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn qemu_debug_exit(code: u32) -> ! {
        os_arch_x86_64::Uart16550::com1().flush_tx();
        if crate::boot::arch_bringup::is_com2_ready() {
            os_arch_x86_64::Uart16550::com2().flush_tx();
        }
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) exits headless VM cleanly.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") KERN_QEMU_DEBUG_EXIT_PORT,
                in("eax") code,
                options(nomem, nostack)
            );
        }
        halt_forever()
    }

    #[cold]
    #[inline(never)]
    fn fail_boot(tag: &str, code: u32) -> ! {
        log_com1(tag);
        qemu_debug_exit(code);
    }

    const BOOT_FAILS: [(&str, u32); 7] = [
        (
            KERN_TAG_KERNEL_BOOT_NULL_INFO,
            KERN_EXIT_CODE_KERNEL_NULL_INFO,
        ),
        (KERN_TAG_KERNEL_WX_FAIL, KERN_EXIT_CODE_KERNEL_WX_FAIL),
        (
            KERN_TAG_KERNEL_CPU_SEC_FAIL,
            KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL,
        ),
        (
            KERN_TAG_KERNEL_BOOT_INVALID,
            KERN_EXIT_CODE_KERNEL_INVALID_INFO,
        ),
        (
            KERN_TAG_KERNEL_HW_CAPS_MISMATCH,
            KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL,
        ),
        (
            KERN_TAG_KERNEL_TSC_NONMONOTONIC,
            KERN_EXIT_CODE_KERNEL_TSC_FAIL,
        ),
        (KERN_TAG_KERNEL_CPL3_FAIL, KERN_EXIT_CODE_KERNEL_CPL3_FAIL),
    ];

    #[cold]
    #[inline(never)]
    fn fail_if(cond: bool, idx: usize) {
        if cond && let Some(&(tag, code)) = BOOT_FAILS.get(idx) {
            fail_boot(tag, code);
        }
    }

    const BOOT_LOGS: [&str; 7] = [
        KERN_TAG_KERNEL_CPL3_SYSCALL_OK,
        KERN_TAG_KERNEL_GOP_READY,
        KERN_TAG_KERNEL_ACPI_PCIE_OK,
        KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH,
        KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH,
        KERN_TAG_KERNEL_INTERACTIVE_READY,
        KERN_TAG_USER_CONSOLE_SELFCHECK_OK,
    ];

    #[cold]
    #[inline(never)]
    fn log_if(cond: bool, idx: usize) {
        if cond && let Some(&tag) = BOOT_LOGS.get(idx) {
            log_com1(tag);
        }
    }

    fn verify_linker_wx_boundaries() -> bool {
        let (ts, te, rs, re, ds, be) = (
            (&raw const __text_start) as u64,
            (&raw const __text_end) as u64,
            (&raw const __rodata_start) as u64,
            (&raw const __rodata_end) as u64,
            (&raw const __data_start) as u64,
            (&raw const __bss_end) as u64,
        );
        let mask = (ABI_PAGE_BYTES as u64) - 1;
        ((ts | te | rs | re | ds | be) & mask) == 0
            && rs >= os_abi::constants::KERN_HIGHER_HALF_VMA
            && rs < re
            && re <= ts
            && ts < te
            && te <= ds
            && ds <= be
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
        ((cr0 as u32 & X86_CR0_WP as u32) != 0) && ((efer_lo & X86_EFER_NXE as u32) != 0)
    }

    /// Compact bare-metal 16-bit `boot_flags` & descriptor helper (`-40 B` in `_start`).
    #[cold]
    #[inline(never)]
    fn read_opt_user_desc(flags: u64, bit: u64, va: u64) -> Option<&'static InitUserProcessDesc> {
        if (flags & bit) == 0 || va == 0 {
            return None;
        }
        // SAFETY: Bootloader sealed immutable `InitUserProcessDesc` (`#[repr(C)]`, 128 B, `crc32c` @ 124).
        let d = unsafe { &*(va as *const InitUserProcessDesc) };
        // SAFETY: `d` is valid initialized 128 B `#[repr(C)]` memory; prefix `[0..124)` precedes `crc32c`.
        let hdr_ok = unsafe {
            crate::ipc::shm_io::verify_magic_ver_crc(
                (d as *const InitUserProcessDesc).cast::<u8>(),
                os_abi::constants::ABI_INIT_USER_MAGIC,
                core::mem::offset_of!(InitUserProcessDesc, crc32c),
            )
        };
        if !hdr_ok
            || d.entry_vaddr == 0
            || d.shm_portal_vaddr == 0
            || d.shm_portal_phys == 0
            || d.image_bytes == 0
        {
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        Some(d)
    }

    #[cold]
    #[inline(never)]
    fn verify_boot_and_cpu(
        boot_info_ptr: *const KernelBootInfo,
    ) -> (&'static KernelBootInfo, CpuFeatures) {
        Uart16550::com1().init();
        crate::boot::arch_bringup::init_com2_telemetry();
        fail_if(boot_info_ptr.is_null(), 0);
        fail_if(!verify_linker_wx_boundaries(), 1);
        fail_if(!verify_cpu_wp_and_nxe(), 2);
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfo`.
        let boot_info = unsafe { &*boot_info_ptr };
        // SAFETY: `KernelBootInfo` is `#[repr(C)]` 192 B with `header_crc32c` at offset 184.
        let hdr_ok = unsafe {
            crate::ipc::shm_io::verify_magic_ver_crc(
                boot_info_ptr.cast::<u8>(),
                os_abi::constants::ABI_BOOT_MAGIC,
                core::mem::offset_of!(KernelBootInfo, header_crc32c),
            )
        };
        let req = os_abi::constants::KERN_BOOT_FLAG_ZERO_PTY
            | os_abi::constants::KERN_BOOT_FLAG_STRICT_ABI;
        let valid = hdr_ok
            && (boot_info.boot_flags & req) == req
            && boot_info.mem_map_phys_addr != 0
            && boot_info.mem_map_entries != 0
            && !os_abi::codec::is_all_zero(&boot_info.entropy_seed);
        fail_if(!valid, 3);
        let features = CpuFeatures::detect();
        let cpu_caps = (features.bits() & u64::from(KERN_HW_CAP_ALL)) as u8;
        fail_if(cpu_caps != boot_info.hw_caps_flags, 4);
        // SAFETY: Two consecutive RDTSC reads verify real hardware monotonic TSC progression.
        let (r0, r1) = unsafe { (core::arch::x86_64::_rdtsc(), core::arch::x86_64::_rdtsc()) };
        fail_if(r1 < r0, 5);
        crate::boot::arch_bringup::store_boot_gen(
            u32::from_le_bytes([
                boot_info.entropy_seed[0],
                boot_info.entropy_seed[1],
                boot_info.entropy_seed[2],
                boot_info.entropy_seed[3],
            ]) ^ (r1 as u32),
        );
        log_com1(KERN_TAG_KERNEL_HW_SELFCHECK_OK);
        log_com1(KERN_TAG_KERNEL_HIGHER_HALF_OK);
        (boot_info, features)
    }

    #[cold]
    // SAFETY: Unique bare-metal ELF64 kernel `_start` symbol placed in `.text._start` by linker script.
    #[unsafe(no_mangle)]
    // SAFETY: Linker script `x86_64-kernel.ld` requires `_start` in `.text._start` at kernel entry VA.
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfo) -> ! {
        let (boot_info, features) = verify_boot_and_cpu(boot_info_ptr);

        let boot_va = boot_info_ptr as u64;
        let mut empty_acpi = core::mem::MaybeUninit::<BootAcpiSummary>::uninit();
        let acpi: &BootAcpiSummary = if (boot_info.boot_flags & KERN_BOOT_FLAG_HAS_ACPI_SUMMARY)
            != 0
        {
            // SAFETY: Bootloader wrote validated `BootAcpiSummary` (`<= 256 B`) at `boot_info + 1536`.
            unsafe {
                &*(boot_va.wrapping_add(KERN_BOOT_INFO_ACPI_SUMMARY_OFF) as *const BootAcpiSummary)
            }
        } else {
            // SAFETY: Zero-initializing `MaybeUninit<BootAcpiSummary>` yields exact `BootAcpiSummary::empty()`.
            unsafe {
                core::ptr::write_bytes(empty_acpi.as_mut_ptr(), 0, 1);
                empty_acpi.assume_init_ref()
            }
        };
        let lapic_phys =
            if acpi.lapic_phys_base != 0 && acpi.lapic_phys_base < HHDM_MAPPED_PHYS_LIMIT {
                acpi.lapic_phys_base
            } else {
                os_arch_x86_64::apic::LAPIC_DEFAULT_PHYS_BASE
            };

        // Bring up real GDT/TSS/IST/IDT/PAT-WC/SMEP/SMAP/APIC/SYSCALL + verify real CPL3 roundtrip!
        let (fb_desc, cpl3_tick) =
            bringup_x86_64_and_verify_cpl3(boot_info, features, lapic_phys, acpi.ioapic_phys_base);
        fail_if(cpl3_tick == 0, 6);
        log_if(true, 0);
        log_if(fb_desc.is_some(), 1);

        // Read validated init console descriptor early so PCIe/ACPI discovery populates Domain A Page 0 in 1 pass.
        let init_desc_opt = read_opt_user_desc(
            boot_info.boot_flags,
            KERN_BOOT_FLAG_HAS_INIT_CONSOLE,
            if boot_info.init_bundle_phys != 0 {
                boot_info
                    .hhdm_offset
                    .wrapping_add(boot_info.init_bundle_phys)
            } else {
                0
            },
        );
        let portal_hhdm_opt =
            init_desc_opt.map(|d| boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys));

        // Populate real hardware & firmware inventories directly into Domain A Page 0 (`+0 B` RAM).
        let (hw_ptr, fw_ptr) = match portal_hhdm_opt {
            Some(p_va) => (
                p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_OFF as u64)
                    as *mut os_abi::hw_inventory_snapshot::HardwareInventorySnapshot<
                        { os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS },
                    >,
                p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF as u64)
                    as *mut os_abi::firmware_abi::KernelFirmwareSnapshot<
                        { os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES },
                    >,
            ),
            None => (core::ptr::null_mut(), core::ptr::null_mut()),
        };
        let (verified_devs, online_devs, pcie_found, hw_topology_epoch) =
            crate::boot::boot_discovery::discover_platform_and_pcie(
                boot_info.hhdm_offset,
                fb_desc,
                acpi,
                hw_ptr,
            );
        let acpi_flags = crate::boot::fw_snapshot::populate_firmware_snapshot(acpi, fw_ptr);
        log_if(acpi.rsdp_valid && acpi.xsdt_valid && pcie_found > 0, 2);

        // Seed reusable Ring 0 buddy memory domains and bring up real SMP AP cores (`-smp N`).
        let mut usable_zones = crate::boot::boot_discovery::UsableZoneTable::EMPTY;
        let (usable_pages, tramp_phys) = scan_usable_mem(boot_info, &mut usable_zones);
        crate::mm::mem_domain::init_kernel_memory_domains(
            boot_info.hhdm_offset,
            &usable_zones,
            usable_pages,
        );
        let online_cpus = crate::boot::smp::bringup_smp_and_verify(
            boot_info.hhdm_offset,
            tramp_phys,
            features,
            acpi,
        );

        // Handoff to measured Ring 2 CPL3 fullscreen console (`\EFI\OS\CONSOLE.ELF`) if staged!
        if let (Some(init_desc), Some(portal_hhdm)) = (init_desc_opt, portal_hhdm_opt) {
            let sysd_desc = read_opt_user_desc(
                boot_info.boot_flags,
                KERN_BOOT_FLAG_HAS_SYSD,
                boot_va.wrapping_add(KERN_BOOT_INFO_SYSD_OFF),
            );
            let blkdrv_desc = read_opt_user_desc(
                boot_info.boot_flags,
                KERN_BOOT_FLAG_HAS_BLKDRV,
                boot_va.wrapping_add(KERN_BOOT_INFO_BLKDRV_OFF),
            );
            let dual_active = sysd_desc.is_some();
            let mut b = init_desc.image_bytes;
            if let Some(d) = sysd_desc {
                b += d.image_bytes;
            }
            if let Some(d) = blkdrv_desc {
                b += d.image_bytes;
            }
            let blk_shm_hhdm = blkdrv_desc.map_or(0u64, |d| {
                boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys)
            });
            let committed_pages =
                (u64::from(init_desc.shm_total_bytes) + u64::from(b) + 4095) >> 12;
            let disks_online = crate::drivers::vtd_blk::init_vtd_blk_authority(
                boot_info.hhdm_offset,
                blkdrv_desc.map_or(0, |d| d.page_table_root_phys),
                blk_shm_hhdm,
                acpi,
            );
            let fb = features.bits() as u32;
            let cpu_sec_flags =
                (((fb >> 1) & 0x3) | ((fb >> 7) & 0xC) | ((fb >> 10) & 0x10) | ((fb >> 18) & 0x20))
                    as u8;
            // Truthful live process count: Ring 0 kernel (1) + staged CPL3 domains (SYSD/CONSOLE/BLKDRV).
            let live_procs = 1u16 + u16::from(dual_active) + u16::from(blkdrv_desc.is_some()) + 1;
            // SAFETY: Single-BSP initialization prior to `init_bridge` and CPL3 launch.
            let bridge_ok = unsafe {
                let f = &mut *init_facts_ptr();
                (
                    f.fb_desc,
                    f.portal_hhdm_va,
                    f.multi_cpl3_active,
                    f.active_procs,
                ) = (fb_desc, portal_hhdm, dual_active, live_procs);
                (f.devices_discovered, f.devices_online, f.fw_nodes_verified) = (
                    verified_devs,
                    online_devs.wrapping_add(disks_online),
                    acpi.tables_verified,
                );
                (f.disks_online, f.pcie_devices_found, f.online_cpus) =
                    (disks_online, pcie_found as u16, online_cpus);
                (f.iommu_units, f.acpi_flags, f.cpu_sec_flags) =
                    (acpi.dmar_unit_count, acpi_flags, cpu_sec_flags);
                (
                    f.hw_topology_epoch,
                    f.mem_committed_pages,
                    f.mem_total_pages,
                ) = (hw_topology_epoch, committed_pages, usable_pages);
                let ok = init_bridge();
                if ok {
                    let clk_va = portal_hhdm
                        .wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_CLOCK_STATE_OFF as u64);
                    // SAFETY: `portal_hhdm` is 4 KiB-aligned (`+ 3840` is 64 B-aligned), mapped
                    // RW inside Domain A Page 0 `[3840..3904)`, and initialized once on BSP boot.
                    (&*(clk_va as *const os_abi::clock_abi::AuthoritativeClockState))
                        .init_from_boot(
                            core::arch::x86_64::_rdtsc(),
                            crate::boot::arch_bringup::boot_tsc_khz_raw(),
                            boot_info.boot_epoch_secs,
                            (boot_info.boot_flags
                                & os_abi::constants::KERN_BOOT_FLAG_RTC_UTC_VALID)
                                != 0,
                        );
                }
                ok
            };
            if !bridge_ok {
                qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
            }
            log_if(dual_active, 3);
            log_if(true, 4);
            log_if(
                (boot_info.boot_flags & KERN_BOOT_FLAG_INTERACTIVE_CONSOLE) != 0,
                5,
            );
            let exit_reason = match sysd_desc {
                // SAFETY: `sysd`, `init_desc`, and optional `blkdrv_desc` were W^X audited by UEFI.
                Some(sysd) => unsafe { launch_multi_cpl3(sysd, init_desc, blkdrv_desc, features) },
                None => u64::MAX,
            };
            if exit_reason == KERN_USER_EXIT_SELFCHECK_OK {
                log_if(true, 6);
                fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
            }
            if exit_reason == KERN_USER_EXIT_POWER_HALT {
                fail_boot(KERN_TAG_USER_CONSOLE_HALT_REQ, KERN_EXIT_CODE_OK);
            }
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        fail_boot(KERN_TAG_KERNEL_PANIC, KERN_EXIT_CODE_KERNEL_PANIC);
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    for op in 1u64..=24 {
        assert!(os_kernel::ClosedSyscallOp::from_u64(op).is_some());
    }
    assert_eq!(os_kernel::ClosedSyscallOp::from_u64(25), None);
}
