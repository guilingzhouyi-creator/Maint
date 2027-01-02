//! Host-side fail-closed contract tests for the x86_64 `ArchPort` skeleton.

use os_abi::arch_port::{ArchPort, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
use os_abi::constants::{
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_UNCACHED,
    KERN_PAGE_PERM_WRITE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::apic::LocalApicMode;
use os_arch_x86_64::arch::{TLB_SHOOTDOWN_IPI_VECTOR, encode_fixed_ipi_icr};
use os_arch_x86_64::cpu::CpuFeatures;
use os_arch_x86_64::{X86_64Arch, paging};

const HHDM: u64 = 0xFFFF_8000_0000_0000;

fn configured() -> X86_64Arch {
    X86_64Arch::new(HHDM, 0x1000, None, None, CpuFeatures::from_bits(0))
}

#[test]
fn paging_config_and_wx_fail_before_hardware_access() {
    let mut arch = configured();
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);
    // W^X rejected before walking page tables (fake PML4 must never be dereferenced).
    assert_eq!(
        arch.map_frame(VSpaceId(1), 0x2000, FrameId(0x2000_0000), 12, wx),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Non-root vspace and huge page shift fail closed as Unsupported.
    assert_eq!(
        arch.map_frame(
            VSpaceId(2),
            0x2000,
            FrameId(0x2000_0000),
            12,
            PagePerms(KERN_PAGE_PERM_READ)
        ),
        Err(KernelErrorCode::Unsupported)
    );
    assert_eq!(
        arch.map_frame(
            VSpaceId(1),
            0x2000,
            FrameId(0x2000_0000),
            21,
            PagePerms(KERN_PAGE_PERM_READ)
        ),
        Err(KernelErrorCode::Unsupported)
    );
    // Unaligned / zero addresses fail field validation.
    assert_eq!(
        arch.map_frame(
            VSpaceId(1),
            0x2001,
            FrameId(0x2000_0000),
            12,
            PagePerms(KERN_PAGE_PERM_READ)
        ),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        arch.map_frame(
            VSpaceId(1),
            0x2000,
            FrameId(0),
            12,
            PagePerms(KERN_PAGE_PERM_READ)
        ),
        Err(KernelErrorCode::InvalidField)
    );
    // Missing boot config returns UnsupportedArch without touching memory.
    let mut unbooted = X86_64Arch::new(0, 0, None, None, CpuFeatures::from_bits(0));
    assert_eq!(
        unbooted.map_frame(
            VSpaceId(1),
            0x2000,
            FrameId(0x2000_0000),
            12,
            PagePerms(KERN_PAGE_PERM_READ)
        ),
        Err(KernelErrorCode::UnsupportedArch)
    );
    assert_eq!(
        unbooted.zero_frame(FrameId(0x2000_0000)),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        unbooted.tlb_invalidate_range(VSpaceId(1), 1, 0x2000, 4096),
        Err(KernelErrorCode::UnsupportedArch)
    );
    // Leaf PTE bit synthesis: NX unless EXEC, RW only when requested.
    assert_eq!(
        paging::leaf_pte(
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE),
            FrameId(0x2000)
        ),
        Ok(0x2000 | 1 | 2 | (1u64 << 63))
    );
    assert_eq!(
        paging::leaf_pte(
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC),
            FrameId(0x2000)
        ),
        Ok(0x2000 | 1)
    );
}

#[test]
fn iommu_irq_ipi_fail_closed_without_hardware() {
    let mut arch = configured();
    let ro = PagePerms(KERN_PAGE_PERM_READ);
    // IOMMU is never reported as mapped/successful in the minimal skeleton.
    assert_eq!(
        arch.iommu_map(IommuDomainId(1), 0x1000, FrameId(0x2000), 4096, ro),
        Err(KernelErrorCode::Unsupported)
    );
    assert_eq!(
        arch.iommu_unmap(IommuDomainId(1), 0x1000, 4096),
        Err(KernelErrorCode::Unsupported)
    );
    assert_eq!(
        arch.iommu_invalidate(IommuDomainId(1)),
        Err(KernelErrorCode::Unsupported)
    );
    // Invalid IRQ inputs fail field validation; valid ones fail closed without MMIO bases.
    assert_eq!(arch.irq_mask(0), Err(KernelErrorCode::InvalidField));
    assert_eq!(arch.irq_mask(24), Err(KernelErrorCode::InvalidField));
    assert_eq!(arch.irq_mask(5), Err(KernelErrorCode::UnsupportedArch));
    assert_eq!(arch.irq_ack(0), Err(KernelErrorCode::InvalidField));
    assert_eq!(arch.irq_ack(5), Err(KernelErrorCode::UnsupportedArch));
    arch.ipi_send(0);
    arch.ipi_send(300);
}

#[test]
fn asid_allocation_is_monotonic_and_validated() {
    let mut arch = configured();
    assert_eq!(
        arch.asid_assign(VSpaceId(0), AsidPoolId(1)),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        arch.asid_assign(VSpaceId(1), AsidPoolId(0)),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(arch.asid_assign(VSpaceId(1), AsidPoolId(1)), Ok(1));
    assert_eq!(arch.asid_assign(VSpaceId(1), AsidPoolId(1)), Ok(2));
}

#[test]
fn random_health_zeroize_and_monotonic_ticks() {
    let mut arch = configured();
    assert_eq!(
        arch.fill_random(&mut []),
        Err(KernelErrorCode::InvalidLength)
    );
    // Miri cannot execute x86_64 CPUID/RDRAND/RDTSC inline-assembly intrinsics;
    // keep hardware probes enabled on native test runs while verifying volatile zeroize
    // and acquire/release fences under Miri.
    #[cfg(not(miri))]
    {
        let mut buf = [0xAAu8; 32];
        match arch.fill_random(&mut buf) {
            Ok(()) => {
                assert!(buf.iter().any(|b| *b != 0));
                assert!(buf.iter().any(|b| *b != buf[0]));
            }
            Err(err) => {
                assert_eq!(err, KernelErrorCode::EntropyUnavailable);
                assert!(
                    buf.iter().all(|b| *b == 0),
                    "failed entropy must scrub buffer"
                );
            }
        }
    }
    let mut secret = [0xFFu8; 32];
    arch.zeroize_secret(&mut secret);
    assert!(secret.iter().all(|b| *b == 0));
    #[cfg(not(miri))]
    {
        let t1 = arch.monotonic_ticks();
        let t2 = arch.monotonic_ticks();
        assert!(t2 >= t1);
    }
    arch.smp_fence_acquire();
    arch.smp_fence_release();
}

#[test]
fn canonical_47bit_sign_extension_range_and_multi_vspace_boundaries() {
    // Exact bit-47 canonical boundaries on 4-level x86_64 paging.
    assert!(paging::is_canonical_vaddr(0x0000_7FFF_FFFF_F000));
    assert!(!paging::is_canonical_vaddr(0x0000_8000_0000_0000));
    assert!(!paging::is_canonical_vaddr(0xFFFF_7FFF_FFFF_F000));
    assert!(paging::is_canonical_vaddr(0xFFFF_8000_0000_0000));

    // Range straddling the non-canonical hole is rejected across map, unmap, and invalidate.
    assert!(paging::is_canonical_range(0x0000_7FFF_FFFF_F000, 0x1000));
    assert!(!paging::is_canonical_range(0x0000_7FFF_FFFF_F000, 0x2000));
    assert!(!paging::is_canonical_range(0x0000_8000_0000_0000, 0x1000));
    assert!(!paging::is_canonical_range(0xFFFF_7FFF_FFFF_F000, 0x2000));
    assert!(paging::is_canonical_range(0xFFFF_8000_0000_0000, 0x2000));

    let mut arch = configured();
    let ro = PagePerms(KERN_PAGE_PERM_READ);
    assert_eq!(
        arch.map_frame(VSpaceId(1), 0x0000_8000_0000_0000, FrameId(0x2000), 12, ro),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        arch.unmap_range(VSpaceId(1), 0x0000_7FFF_FFFF_F000, 0x2000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        arch.tlb_invalidate_range(VSpaceId(1), 1, 0x0000_8000_0000_0000, 0x1000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        arch.tlb_invalidate_range(VSpaceId(1), 1, 0x0000_7FFF_FFFF_F000, 0x2000),
        Err(KernelErrorCode::InvalidField)
    );

    // Explicit multi-VSpace registration: unregistered VSpaceId(3) stays Unsupported.
    assert_eq!(arch.register_vspace(VSpaceId(2), 0x4000), Ok(()));
    assert_eq!(
        arch.register_vspace(VSpaceId(2), 0x5000),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(
        arch.map_frame(VSpaceId(3), 0x2000, FrameId(0x2000), 12, ro),
        Err(KernelErrorCode::Unsupported)
    );
}

#[test]
fn w3_mmio_cache_bits_user_kernel_pte_separation_foreign_cr3_and_fixed_ipi() {
    // 1. DEVICE / UNCACHED pages set PTE_PCD | PTE_PWT and reject DEVICE + EXEC.
    let dev_rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE);
    let dev_pte = paging::leaf_pte(dev_rw, FrameId(0x4000));
    assert_eq!(
        dev_pte,
        Ok(0x4000
            | paging::PTE_PRESENT
            | paging::PTE_WRITE
            | paging::PTE_PCD
            | paging::PTE_PWT
            | paging::PTE_NX)
    );
    let unc_ro = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_UNCACHED);
    assert_eq!(
        paging::leaf_pte(unc_ro, FrameId(0x5000)),
        Ok(0x5000 | paging::PTE_PRESENT | paging::PTE_PCD | paging::PTE_PWT | paging::PTE_NX)
    );
    let dev_exec = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC | KERN_PAGE_PERM_DEVICE);
    assert_eq!(
        paging::leaf_pte(dev_exec, FrameId(0x4000)),
        Err(KernelErrorCode::PermissionDenied)
    );

    // 2. CPL3 user vs CPL0 kernel PTE_USER separation: upper-half and DEVICE never get PTE_USER.
    let ro = PagePerms(KERN_PAGE_PERM_READ);
    let user_pte = paging::leaf_pte_for_vaddr(0x0000_0000_0040_0000, ro, FrameId(0x6000));
    assert_eq!(user_pte.map(|p| p & paging::PTE_USER != 0), Ok(true));
    let kern_pte = paging::leaf_pte_for_vaddr(0xFFFF_8000_0040_0000, ro, FrameId(0x6000));
    assert_eq!(kern_pte.map(|p| p & paging::PTE_USER != 0), Ok(false));
    let user_dev_pte = paging::leaf_pte_for_vaddr(0x0000_0000_0040_0000, dev_rw, FrameId(0x6000));
    assert_eq!(user_dev_pte.map(|p| p & paging::PTE_USER != 0), Ok(false));
    assert_eq!(
        paging::leaf_pte_for_vaddr(0x0000_8000_0000_0000, ro, FrameId(0x6000)),
        Err(KernelErrorCode::InvalidField)
    );

    // 3. Foreign VSpace > 2 MiB shootdown MUST NOT hijack active CPU CR3.
    let mut arch = configured();
    assert_eq!(arch.register_vspace(VSpaceId(2), 0x8000), Ok(()));
    assert_eq!(
        arch.tlb_invalidate_range(VSpaceId(2), 2, 0x0020_0000, 4 * 1024 * 1024),
        Err(KernelErrorCode::Unsupported)
    );
    assert_eq!(
        paging::invalidate_range_for_active(0x1000, 0x8000, 0x0020_0000, 4 * 1024 * 1024),
        Err(KernelErrorCode::Unsupported)
    );

    // 4. Fixed IPI encoding uses delivery mode 0b000 (NEVER INIT 0b101 / 0x4500!).
    let encoded = encode_fixed_ipi_icr(3, TLB_SHOOTDOWN_IPI_VECTOR);
    assert_eq!(encoded, Ok((3u32 << 24, 0x0000_40FE)));
    if let Ok((_, low)) = encoded {
        let delivery_mode = (low >> 8) & 0x7;
        assert_eq!(
            delivery_mode, 0b000,
            "IPI must use Fixed delivery mode, never INIT"
        );
        assert_ne!(low, 0x0000_4500);
    }
    assert_eq!(
        encode_fixed_ipi_icr(256, TLB_SHOOTDOWN_IPI_VECTOR),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        encode_fixed_ipi_icr(1, 0x1F),
        Err(KernelErrorCode::InvalidField)
    );

    // 5. Thunderclap sub-page IOMMU alignment rejected before Unsupported.
    assert_eq!(
        arch.iommu_map(IommuDomainId(1), 0x1004, FrameId(0x2000), 4096, ro),
        Err(KernelErrorCode::InvalidField)
    );
}

#[test]
fn x2apic_mode_persists_without_mmio_base() {
    let feats = CpuFeatures::from_bits(CpuFeatures::X2APIC | CpuFeatures::TSC_DEADLINE);
    let arch = X86_64Arch::new(HHDM, 0x1000, None, None, feats);
    assert_eq!(arch.cpu_features(), feats);
    assert_eq!(arch.lapic_mode(), Ok(LocalApicMode::X2ApicMsr));

    let mmio_arch = X86_64Arch::new(
        HHDM,
        0x1000,
        Some(HHDM + 0xFEE0_0000),
        None,
        CpuFeatures::from_bits(0),
    );
    assert_eq!(
        mmio_arch.lapic_mode(),
        Ok(LocalApicMode::XApicMmio {
            virt_base: HHDM + 0xFEE0_0000
        })
    );
}

#[test]
fn cr4_security_bits_enable_pcide_and_cpl3_simd_xsave_when_supported() {
    use os_arch_x86_64::context::XSaveArea832;
    use os_arch_x86_64::cpu::{
        X86_CR4_OSFXSR, X86_CR4_OSXMMEXCPT, X86_CR4_OSXSAVE, X86_CR4_PCIDE, X86_CR4_SMEP,
        X86_XCR0_AVX, X86_XCR0_X87_SSE, compute_cr4_security_bits, compute_xcr0_user_mask,
    };

    let without_pcid = compute_cr4_security_bits(CpuFeatures::from_bits(CpuFeatures::SMEP));
    assert_eq!(without_pcid & X86_CR4_SMEP, X86_CR4_SMEP);
    assert_eq!(without_pcid & X86_CR4_PCIDE, 0);
    assert_eq!(
        without_pcid & (X86_CR4_OSFXSR | X86_CR4_OSXMMEXCPT),
        X86_CR4_OSFXSR | X86_CR4_OSXMMEXCPT
    );
    assert_eq!(without_pcid & X86_CR4_OSXSAVE, 0);
    assert_eq!(
        compute_xcr0_user_mask(CpuFeatures::from_bits(CpuFeatures::SMEP)),
        0
    );

    let with_xsave =
        CpuFeatures::from_bits(CpuFeatures::SMEP | CpuFeatures::PCID | CpuFeatures::XSAVE);
    let cr4_xsave = compute_cr4_security_bits(with_xsave);
    assert_eq!(cr4_xsave & X86_CR4_PCIDE, X86_CR4_PCIDE);
    assert_eq!(cr4_xsave & X86_CR4_OSXSAVE, X86_CR4_OSXSAVE);
    assert_eq!(compute_xcr0_user_mask(with_xsave), X86_XCR0_X87_SSE);

    let with_avx = CpuFeatures::from_bits(CpuFeatures::XSAVE | CpuFeatures::AVX);
    assert_eq!(
        compute_xcr0_user_mask(with_avx),
        X86_XCR0_X87_SSE | X86_XCR0_AVX
    );
    let with_avx2 = CpuFeatures::from_bits(CpuFeatures::XSAVE | CpuFeatures::AVX2);
    assert_eq!(
        compute_xcr0_user_mask(with_avx2),
        X86_XCR0_X87_SSE | X86_XCR0_AVX
    );

    assert_eq!(core::mem::size_of::<XSaveArea832>(), 832);
    assert_eq!(core::mem::align_of::<XSaveArea832>(), 64);

    // Pure-GPR hardware CRC32C (both 3-way and compact 0-.rodata variants) match Layer 0 scalar Castagnoli.
    for len in [0usize, 1, 7, 8, 63, 64, 128, 192, 768, 3072, 4096] {
        let buf: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) & 0xFF) as u8).collect();
        let expected = os_abi::codec::crc32c_abi(&buf);
        assert_eq!(
            os_arch_x86_64::crc32c_gpr(&buf),
            expected,
            "crc32c_gpr mismatch at len={len}"
        );
        assert_eq!(
            os_arch_x86_64::crc32c_gpr_compact(&buf),
            expected,
            "crc32c_gpr_compact mismatch at len={len}"
        );
    }

    // M12 PCIe MSI-X / IOAPIC encoders reject reserved vectors (< 0x20 or >= 0xF0) and pack LAPIC target cleanly.
    assert_eq!(
        os_arch_x86_64::apic::encode_x86_msi_msg(0, 0x30),
        Ok((0xFEE0_0000, 0x30))
    );
    assert_eq!(
        os_arch_x86_64::apic::encode_x86_msi_msg(3, 0x31),
        Ok((0xFEE0_3000, 0x31))
    );
    assert_eq!(
        os_arch_x86_64::apic::encode_x86_msi_msg(0, 0x1F),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        os_arch_x86_64::apic::encode_ioapic_redir(0x21, 0, false),
        Ok(0x21)
    );
    assert_eq!(
        os_arch_x86_64::apic::encode_ioapic_redir(0x21, 2, true),
        Ok(0x21 | (2u64 << 56) | os_arch_x86_64::apic::IOAPIC_REDIR_MASKED)
    );
}

#[test]
fn m23_hugepage_2m_pde_and_slit_hybrid_topology_contracts() {
    use os_arch_x86_64::acpi::{
        ACPI_SIG_SLIT, CoreTopologyTable, HybridCoreClass, SLIT_SELF_DISTANCE, SratCpuAffinity,
        SratInfo, SratMemAffinity, parse_slit,
    };
    use os_arch_x86_64::paging::{
        PAGE_BYTES_2M, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, leaf_pde_2m,
        lookup_huge_pde_2m_hhdm, map_page_2m_dyn, unmap_page_2m,
    };

    // 1. 2 MiB PDE hugepage enforces strict 2 MiB alignment and W^X, skips leaf PT allocation.
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);
    assert_eq!(
        leaf_pde_2m(rw, FrameId(0x1000)),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        leaf_pde_2m(wx, FrameId(PAGE_BYTES_2M)),
        Err(KernelErrorCode::PermissionDenied)
    );
    let pde = leaf_pde_2m(rw, FrameId(PAGE_BYTES_2M * 4)).unwrap_or(0);
    assert_ne!(pde & (PTE_PRESENT | PTE_HUGE | PTE_NX), 0);

    // Real in-memory page table walk verifying map_page_2m_dyn allocates only 2 tables (PDPT+PD).
    #[repr(C, align(4096))]
    #[derive(Clone, Copy)]
    struct AlignedPage([u8; 4096]);
    let mut mem = vec![AlignedPage([0u8; 4096]); 6].into_boxed_slice();
    let base_va = mem.as_mut_ptr().expose_provenance() as u64;
    let fake_hhdm = base_va - 0x1000;
    let pml4_phys = 0x1000u64;
    let next_frame = core::cell::Cell::new(0x2000u64);
    let alloc_calls = core::cell::Cell::new(0usize);
    let mut alloc = || -> Result<FrameId, KernelErrorCode> {
        alloc_calls.set(alloc_calls.get() + 1);
        let f = next_frame.get();
        next_frame.set(f + 0x1000);
        Ok(FrameId(f))
    };
    let va_2m = 0x0000_0040_0020_0000u64;
    let pa_2m = PAGE_BYTES_2M * 8;
    assert_eq!(
        map_page_2m_dyn(
            fake_hhdm,
            pml4_phys,
            va_2m + 0x1000,
            FrameId(pa_2m),
            rw,
            false,
            &mut alloc
        ),
        Err(KernelErrorCode::InvalidField)
    );
    assert!(
        map_page_2m_dyn(
            fake_hhdm,
            pml4_phys,
            va_2m,
            FrameId(pa_2m),
            rw,
            false,
            &mut alloc
        )
        .is_ok()
    );
    assert_eq!(
        alloc_calls.get(),
        2,
        "2 MiB PDE mapping must skip leaf PT allocation"
    );
    let got = lookup_huge_pde_2m_hhdm(fake_hhdm, pml4_phys, va_2m);
    assert_eq!(
        got & (PTE_PRESENT | PTE_HUGE | PTE_USER),
        PTE_PRESENT | PTE_HUGE | PTE_USER
    );
    // Double-mapping fails closed.
    assert_eq!(
        map_page_2m_dyn(
            fake_hhdm,
            pml4_phys,
            va_2m,
            FrameId(pa_2m),
            rw,
            false,
            &mut alloc
        ),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert!(unmap_page_2m(fake_hhdm, pml4_phys, va_2m).is_ok());
    assert_eq!(lookup_huge_pde_2m_hhdm(fake_hhdm, pml4_phys, va_2m), 0);
    drop(mem);

    // 2. ACPI SLIT parser + CoreTopologyTable NUMA proximity & Hybrid P/E core weighting.
    let mut raw_slit = vec![0u8; 36 + 8 + 4];
    raw_slit[0..4].copy_from_slice(ACPI_SIG_SLIT);
    let len = raw_slit.len() as u32;
    raw_slit[4..8].copy_from_slice(&len.to_le_bytes());
    raw_slit[36..44].copy_from_slice(&2u64.to_le_bytes());
    raw_slit[44..48].copy_from_slice(&[10, 22, 22, 10]);
    let sum: u8 = raw_slit.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    raw_slit[9] = 0u8.wrapping_sub(sum);
    let slit_res = parse_slit(&raw_slit);
    assert!(slit_res.is_ok(), "valid 2-node SLIT must parse");
    let Ok(slit) = slit_res else {
        return;
    };
    assert_eq!(slit.distance(0, 0), SLIT_SELF_DISTANCE);
    assert_eq!(slit.distance(0, 1), 22);

    let mut srat = SratInfo {
        cpus: [SratCpuAffinity::default(); 64],
        cpu_count: 2,
        mem_ranges: [SratMemAffinity::default(); 16],
        mem_count: 2,
    };
    srat.cpus[0] = SratCpuAffinity {
        hw_apic_id: 0,
        proximity_domain: 1,
    };
    srat.cpus[1] = SratCpuAffinity {
        hw_apic_id: 4,
        proximity_domain: 0,
    };
    srat.mem_ranges[0] = SratMemAffinity {
        base_phys: 0x1000_0000,
        len_bytes: 0x4000_0000,
        proximity_domain: 0,
    };
    srat.mem_ranges[1] = SratMemAffinity {
        base_phys: 0x1_0000_0000,
        len_bytes: 0x4000_0000,
        proximity_domain: 1,
    };
    let mut topo = CoreTopologyTable::<8>::from_srat_slit(&srat, Some(slit));
    assert!(topo.set_core_class(4, HybridCoreClass::ECore));
    assert_eq!(topo.cpus[1].core_class.eevdf_capacity_1024(), 640);
    // APIC 0 belongs to proximity domain 1 -> nearest memory range is index 1 (never conflated with CPU 0!).
    assert_eq!(topo.nearest_mem_range_for_apic(0), Some(1));
    assert_eq!(topo.nearest_mem_range_for_apic(4), Some(0));
}
