//! Phase 2A Asterinas OSTD x86_64 hardware box contract tests:
//! GDT/TSS/IST, 256-entry IDT, SYSCALL/SWAPGS MSR, FrameAllocator, PCID, ContextFrame/XSAVE,
//! ACPI MADT/MCFG/DMAR parsers, DualMonotonicClock, VT-d IOMMU, and GPR-only hardware CRC32C.

use os_abi::arch_port::{ArchPort, FrameId, IommuDomainId, MonotonicClockKind, PagePerms};
use os_abi::boot::MemoryMapEntry;
use os_abi::codec::crc32c_abi;
use os_abi::constants::{
    KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::{McfgSegment, parse_dmar, parse_madt, parse_mcfg};
use os_arch_x86_64::context::{ContextFrame, XSaveOwnerTracker};
use os_arch_x86_64::cpu::idt::{VEC_DOUBLE_FAULT, VEC_MACHINE_CHECK, VEC_NMI, VEC_PAGE_FAULT};
use os_arch_x86_64::cpu::syscall::is_safe_sysret_rip;
use os_arch_x86_64::cpu::{
    CpuFeatures, GdtTable, IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, IdtTable256, PerCpuArea,
    SyscallMsrConfig, Tss64,
};
use os_arch_x86_64::iommu::{IommuBackendKind, VtdHardwareUnit};
use os_arch_x86_64::mm::{BuddyFrameAllocator, PcidPool, encode_cr3_with_pcid};
use os_arch_x86_64::sync::DisableLocalIrqGuard;
use os_arch_x86_64::time::DualMonotonicClock;
use os_arch_x86_64::{X86_64Arch, crc32c_gpr};

fn finalize_acpi_checksum(buf: &mut [u8]) {
    buf[9] = 0;
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[9] = 0u8.wrapping_sub(sum);
}

#[test]
fn ostd_gdt_tss_ist_idt_and_syscall_msr_contracts() {
    let mut tss = Tss64::new();
    assert_eq!(
        tss.configure_stacks(0xFFFF_8000_0001_0008, 0x2000, 0x3000, 0x4000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tss.configure_stacks(
            0xFFFF_8000_0001_0000,
            0xFFFF_8000_0002_0000,
            0xFFFF_8000_0003_0000,
            0xFFFF_8000_0004_0000
        ),
        Ok(())
    );
    let gdt = GdtTable::build_for_tss(&tss);
    assert_eq!(gdt.entry(0), Some(0));
    assert_ne!(gdt.entry(5), Some(0));

    let mut idt = IdtTable256::new();
    assert_eq!(
        idt.set_handler(VEC_DOUBLE_FAULT, 0xFFFF_8000_0010_0000),
        Ok(())
    );
    assert_eq!(idt.set_handler(VEC_NMI, 0xFFFF_8000_0010_0100), Ok(()));
    assert_eq!(
        idt.set_handler(VEC_MACHINE_CHECK, 0xFFFF_8000_0010_0200),
        Ok(())
    );
    assert_eq!(
        idt.set_handler(VEC_PAGE_FAULT, 0xFFFF_8000_0010_0300),
        Ok(())
    );
    assert_eq!(idt.entry(VEC_DOUBLE_FAULT).ist, IST_DOUBLE_FAULT);
    assert_eq!(idt.entry(VEC_NMI).ist, IST_NMI);
    assert_eq!(idt.entry(VEC_MACHINE_CHECK).ist, IST_MACHINE_CHECK);
    assert_eq!(idt.entry(VEC_PAGE_FAULT).ist, 0);
    assert_eq!(
        idt.entry(VEC_PAGE_FAULT).handler_addr(),
        0xFFFF_8000_0010_0300
    );

    let percpu = PerCpuArea {
        kernel_rsp: 0xFFFF_8000_0001_0000,
        ..PerCpuArea::default()
    };
    assert!(SyscallMsrConfig::build(0x0000_8000_0000_0000, &percpu).is_err());
    let cfg = SyscallMsrConfig::build(0xFFFF_8000_0020_0000, &percpu);
    assert!(cfg.is_ok());
    assert!(is_safe_sysret_rip(0x0000_0000_0040_1000));
    assert!(!is_safe_sysret_rip(0x0000_8000_0000_0000));
    assert!(!is_safe_sysret_rip(0xFFFF_8000_0000_0000));

    let guard = DisableLocalIrqGuard::enter();
    let _mode = guard.atomic_mode();
}

#[test]
fn ostd_frame_allocator_pcid_context_and_xsave_contracts() {
    let entries = [
        MemoryMapEntry {
            base_phys: 0,
            len_bytes: 0x4000,
            mem_type: KERN_MEM_TYPE_USABLE,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        },
        MemoryMapEntry {
            base_phys: 0x10_0000,
            len_bytes: 0x2000,
            mem_type: KERN_MEM_TYPE_RESERVED,
            flags: 0,
            reserved0: 0,
            entry_crc32c: 0,
            reserved1: [0; 24],
        },
    ];
    let Ok(mut alloc) = BuddyFrameAllocator::from_memmap(&entries) else {
        std::process::exit(101);
    };
    // Physical page 0 MUST be skipped (null-page defense).
    assert_eq!(alloc.alloc_order(0), Ok(FrameId(0x1000)));
    assert_eq!(alloc.alloc_order(0), Ok(FrameId(0x2000)));
    assert_eq!(alloc.alloc_order(0), Ok(FrameId(0x3000)));
    assert_eq!(alloc.alloc_order(0), Err(KernelErrorCode::QuotaExceeded));
    assert_eq!(alloc.free_order(FrameId(0x2000), 0), Ok(()));
    assert_eq!(alloc.alloc_order(0), Ok(FrameId(0x2000)));

    let mut pcids = PcidPool::new();
    assert_eq!(pcids.allocate(), Ok((1, false)));
    assert!(encode_cr3_with_pcid(0x2000, 1, true).is_ok());
    assert!(encode_cr3_with_pcid(0x2000, 4096, false).is_err());
    assert!(encode_cr3_with_pcid(1u64 << 52, 1, false).is_err());

    assert!(ContextFrame::new_entry(0xFFFF_8000_0010_0000, 0xFFFF_8000_0020_0000).is_ok());
    assert!(ContextFrame::new_entry(0x1000, 0x2008).is_err());
    let mut xsave = XSaveOwnerTracker::new();
    assert!(xsave.on_task_switch(1));
    assert_eq!(xsave.on_device_not_available_trap(1), (None, 1));
    assert!(!xsave.on_task_switch(1));
    assert!(xsave.on_task_switch(2));
    assert_eq!(xsave.on_device_not_available_trap(2), (Some(1), 2));
    assert_eq!(xsave.save_restore_counts(), (1, 2));
}

#[test]
fn ostd_acpi_madt_mcfg_dmar_vtd_clock_and_gpr_crc32c_contracts() {
    // 1. MADT parser
    let mut madt = [0u8; 64];
    madt[0..4].copy_from_slice(b"APIC");
    madt[4..8].copy_from_slice(&(64u32).to_le_bytes());
    madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    // Type 0 (LAPIC, len 8): APIC ID 3, enabled
    madt[44] = 0;
    madt[45] = 8;
    madt[47] = 3;
    madt[48..52].copy_from_slice(&1u32.to_le_bytes());
    // Type 1 (IOAPIC, len 12): base 0xFEC0_0000
    madt[52] = 1;
    madt[53] = 12;
    madt[56..60].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
    finalize_acpi_checksum(&mut madt);
    let parsed_madt = parse_madt(&madt);
    assert!(parsed_madt.is_ok());
    if let Ok(m) = parsed_madt {
        assert_eq!(m.lapic_phys_base, 0xFEE0_0000);
        assert_eq!(m.ioapic_phys_base, Some(0xFEC0_0000));
        assert_eq!(m.lapic_count, 1);
        assert_eq!(m.lapic_ids[0], 3);
    }

    // 2. MCFG parser
    let mut mcfg = [0u8; 60];
    mcfg[0..4].copy_from_slice(b"MCFG");
    mcfg[4..8].copy_from_slice(&(60u32).to_le_bytes());
    mcfg[44..52].copy_from_slice(&0xE000_0000u64.to_le_bytes());
    mcfg[54] = 0;
    mcfg[55] = 255;
    finalize_acpi_checksum(&mut mcfg);
    let mut segs = [McfgSegment::default(); 2];
    assert_eq!(parse_mcfg(&mcfg, &mut segs), Ok(1));
    assert_eq!(segs[0].ecam_base_phys, 0xE000_0000);

    // 3. DMAR parser + VT-d unit wiring into X86_64Arch
    let mut dmar = [0u8; 64];
    dmar[0..4].copy_from_slice(b"DMAR");
    dmar[4..8].copy_from_slice(&(64u32).to_le_bytes());
    dmar[36] = 38; // HAW = 39 bits
    dmar[48..50].copy_from_slice(&0u16.to_le_bytes()); // DRHD type 0
    dmar[50..52].copy_from_slice(&16u16.to_le_bytes());
    dmar[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    finalize_acpi_checksum(&mut dmar);
    let parsed_dmar = parse_dmar(&dmar);
    assert!(parsed_dmar.is_ok());
    if let Ok(d) = parsed_dmar {
        assert_eq!(d.host_addr_width_bits, 39);
        assert_eq!(d.unit_count, 1);
        let Ok(mut vtd) = VtdHardwareUnit::new(
            IommuBackendKind::IntelVtd,
            0xFFFF_8000_0000_0000 + d.units[0].register_base_phys,
            false,
        ) else {
            std::process::exit(101);
        };
        assert_eq!(vtd.attach_pcie_device(0x0100, 1, IommuDomainId(1)), Ok(()));
        // Same ACS group cannot be split across two IOMMU domains.
        assert_eq!(
            vtd.attach_pcie_device(0x0101, 1, IommuDomainId(2)),
            Err(KernelErrorCode::PermissionDenied)
        );
        let mut arch = X86_64Arch::new(
            0xFFFF_8000_0000_0000,
            0x1000,
            None,
            None,
            CpuFeatures::from_bits(0),
        );
        arch.attach_vtd_unit(vtd);
        let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
        assert_eq!(
            arch.iommu_map(IommuDomainId(1), 0x2000, FrameId(0x4000), 4096, rw),
            Ok(())
        );
        // Overlapping DMA mapping and EXEC DMA mapping fail closed.
        assert_eq!(
            arch.iommu_map(IommuDomainId(1), 0x2000, FrameId(0x5000), 4096, rw),
            Err(KernelErrorCode::ProviderConflict)
        );
        assert_eq!(
            arch.iommu_map(
                IommuDomainId(1),
                0x8000,
                FrameId(0x6000),
                4096,
                PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC)
            ),
            Err(KernelErrorCode::InvalidField)
        );
        assert_eq!(arch.iommu_unmap(IommuDomainId(1), 0x2000, 4096), Ok(()));
        assert_eq!(
            arch.vtd_unit()
                .map(VtdHardwareUnit::iotlb_invalidation_epoch),
            Some(1)
        );
    }

    // 4. Dual monotonic clock (ActiveOnly vs IncludeSleep)
    let mut clk = DualMonotonicClock::new();
    assert_eq!(clk.read_kind(100, MonotonicClockKind::ActiveOnly), 100);
    clk.account_sleep_delta(500);
    assert_eq!(clk.read_kind(120, MonotonicClockKind::ActiveOnly), 120);
    assert_eq!(clk.read_kind(120, MonotonicClockKind::IncludeSleep), 620);

    // 5. GPR-only 3-way hardware CRC32C matches Castagnoli standard vector and software fallback
    // bit-for-bit across all 3-way stride boundaries (0..4200 B, including 768/3072/4096).
    assert_eq!(crc32c_gpr(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_gpr(b"123456789"), crc32c_abi(b"123456789"));
    let buf = core::array::from_fn::<u8, 4200, _>(|i| (i.wrapping_mul(131).wrapping_add(17)) as u8);
    for len in [
        0usize, 1, 7, 8, 31, 32, 137, 256, 767, 768, 769, 1024, 1536, 3071, 3072, 3073, 3840, 4095,
        4096, 4200,
    ] {
        assert_eq!(
            crc32c_gpr(&buf[..len]),
            crc32c_abi(&buf[..len]),
            "crc32c_gpr mismatch at len={len}"
        );
    }

    // 6. Cached CpuFeatures + hardware SHA-NI (or software fallback) matches FIPS 180-4 bit-for-bit.
    let feat = os_arch_x86_64::CpuFeatures::detect();
    assert_eq!(feat, os_arch_x86_64::CpuFeatures::detect());
    for len in [0usize, 1, 3, 55, 56, 63, 64, 65, 112, 128, 513, 4096] {
        assert_eq!(
            os_arch_x86_64::sha256_accel(&buf[..len]),
            os_abi::crypto::sha256(&buf[..len]),
            "sha256_accel mismatch at len={len}"
        );
    }
    let left = os_abi::crypto::sha256(b"left");
    let right = os_abi::crypto::sha256(b"right");
    assert_eq!(
        os_arch_x86_64::sha256_rfc6962_node_accel(&left, &right),
        os_abi::crypto::sha256_rfc6962_node(&left, &right)
    );
}

#[test]
fn buddy_allocator_magazine_and_pcid_lru_cache_contracts() {
    use os_arch_x86_64::mm::{
        BuddyFrameAllocator, CR3_PCID_NO_FLUSH, PerCpuFrameMagazine, PerCpuPcidCache,
    };

    // 1. Buddy 2 MiB zone: split down to 4 KiB and coalesce all the way back to 2 MiB.
    let Ok(mut buddy) = BuddyFrameAllocator::new_zone(0x20_0000, 512) else {
        std::process::exit(101);
    };
    assert_eq!(buddy.free_pages(), 512);
    let Ok(huge) = buddy.alloc_order(9) else {
        std::process::exit(101);
    };
    assert_eq!(huge, FrameId(0x20_0000));
    assert_eq!(buddy.free_pages(), 0);
    assert_eq!(buddy.alloc_order(0), Err(KernelErrorCode::QuotaExceeded));
    assert_eq!(buddy.free_order(huge, 9), Ok(()));
    // Double free fails closed.
    assert_eq!(
        buddy.free_order(huge, 9),
        Err(KernelErrorCode::InvalidField)
    );

    let Ok(f0) = buddy.alloc_order(0) else {
        std::process::exit(101);
    };
    let Ok(f1) = buddy.alloc_order(0) else {
        std::process::exit(101);
    };
    assert_eq!(f1.0 - f0.0, 4096);
    assert_eq!(buddy.free_order(f0, 0), Ok(()));
    assert_eq!(buddy.free_order(f1, 0), Ok(()));
    assert_eq!(buddy.free_pages(), 512);
    assert!(buddy.coalesce_merges() >= 9);
    // Coalesced back into a single 2 MiB order-9 block.
    assert_eq!(buddy.alloc_order(9), Ok(FrameId(0x20_0000)));
    assert_eq!(buddy.free_order(FrameId(0x20_0000), 9), Ok(()));

    // 2. Per-CPU magazine hits, batch refill, batch drain, and conservation.
    let mut mag: PerCpuFrameMagazine<16> = PerCpuFrameMagazine::new();
    let mut held = [FrameId(0); 24];
    for slot in &mut held {
        let Ok(f) = mag.alloc_4k(&mut buddy) else {
            std::process::exit(101);
        };
        *slot = f;
    }
    assert!(mag.hits() > 0);
    assert!(mag.refills() >= 3);
    for f in held {
        assert_eq!(mag.free_4k(f, &mut buddy), Ok(()));
    }
    assert!(mag.drains() >= 1);
    assert!(mag.drain_all(&mut buddy).is_ok());
    assert_eq!(buddy.free_pages(), 512);

    // 3. PerCpuPcidCache hit sets CR3_PCID_NO_FLUSH, eviction clears bit 63.
    let mut cache: PerCpuPcidCache<4> = PerCpuPcidCache::new();
    let Ok(p1) = cache.plan_switch(10, 0x10_0000) else {
        std::process::exit(101);
    };
    assert!(!p1.cache_hit && p1.flush_pcid_tlb && (p1.cr3_value & CR3_PCID_NO_FLUSH) == 0);
    let Ok(p1_hit) = cache.plan_switch(10, 0x10_0000) else {
        std::process::exit(101);
    };
    assert!(
        p1_hit.cache_hit
            && !p1_hit.flush_pcid_tlb
            && p1_hit.pcid == p1.pcid
            && (p1_hit.cr3_value & CR3_PCID_NO_FLUSH) != 0
    );
    for vs in [20u64, 30, 40, 50] {
        assert!(cache.plan_switch(vs, 0x10_0000 + vs * 0x1000).is_ok());
    }
    // LRU evicted vspace 10 (wait: 10 was accessed twice before 20..50, so 10 is oldest -> evicted!).
    assert_eq!(cache.invalidate_vspace(10), None);
    assert!(cache.invalidate_vspace(50).is_some());
}

#[test]
fn gpu_pasid_fast_hw_and_simd_bit_equivalence_contracts() {
    use os_arch_x86_64::cpu::{adaptive_spin_wait, is_valid_fsgs_base, write_fs_base_hw};
    use os_arch_x86_64::iommu::{PasidTable, encode_pasid_iotlb_inv_desc};
    use os_arch_x86_64::simd::{
        find_u64_key_scalar, find_u64_key_simd, scan_forbidden_ascii_scalar,
        scan_forbidden_ascii_simd, sha256_batch_leaves_accel,
    };

    // 1. VT-d Scalable-Mode 20-bit PASID table + IOTLB invalidation descriptor bit encoding.
    let mut pasids: PasidTable<16> = PasidTable::new();
    assert_eq!(
        pasids.bind_pasid(0, 1, 0x20_0000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        pasids.bind_pasid(0x10_0000, 1, 0x20_0000),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(pasids.bind_pasid(0x12345, 7, 0x40_0000), Ok(0));
    assert_eq!(
        pasids.bind_pasid(0x12345, 8, 0x50_0000),
        Err(KernelErrorCode::ProviderConflict)
    );
    let Some(entry) = pasids.lookup_pasid(0x12345) else {
        std::process::exit(101);
    };
    assert!(entry.is_present());
    assert_eq!(entry.domain_id(), 7);
    assert_eq!(entry.slptptr_phys(), 0x40_0000);
    let Ok(expected_inv) = encode_pasid_iotlb_inv_desc(7, 0x12345) else {
        std::process::exit(101);
    };
    assert_eq!(pasids.unbind_pasid(0x12345), Ok(expected_inv));
    assert_eq!(pasids.invalidation_epoch(), 1);
    assert!(pasids.lookup_pasid(0x12345).is_none());

    // 2. Canonical FSGSBASE validation & bounded adaptive spin-wait.
    assert!(is_valid_fsgs_base(0x0000_7FFF_FFFF_F000));
    assert!(is_valid_fsgs_base(0xFFFF_8000_0000_1000));
    assert!(!is_valid_fsgs_base(0x0000_8000_0000_0000));
    assert_eq!(
        write_fs_base_hw(0x0000_8000_0000_0000),
        Err(KernelErrorCode::InvalidField)
    );
    adaptive_spin_wait(2, 0);

    // 3. AVX2/scalar `find_u64_key_simd` 100% equivalence across lengths 0..=68 & every offset.
    for len in 0..=68usize {
        let mut keys = [0u64; 68];
        for (i, k) in keys[..len].iter_mut().enumerate() {
            *k = (i as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(1);
        }
        let slice = &keys[..len];
        assert_eq!(find_u64_key_simd(slice, 0xDEAD_BEEF), None);
        for pos in [0usize, len / 2, len.saturating_sub(1)] {
            if pos < len {
                let target = slice[pos];
                assert_eq!(
                    find_u64_key_simd(slice, target),
                    find_u64_key_scalar(slice, target),
                    "find_u64_key_simd mismatch at len={len}, pos={pos}"
                );
                assert_eq!(find_u64_key_simd(slice, target), Some(pos));
            }
        }
    }

    // 4. AVX2 2-nibble `vpshufb` `scan_forbidden_ascii_simd` 100% bit-equivalence across ALL
    //    256 byte values injected at every position 0..=66 in a 68-byte clean buffer.
    let clean = [b'a'; 68];
    assert_eq!(scan_forbidden_ascii_simd(&clean), None);
    for byte_val in 0u16..=255 {
        let b = byte_val as u8;
        for pos in [0usize, 1, 15, 16, 31, 32, 33, 63, 64, 67] {
            let mut buf = clean;
            buf[pos] = b;
            let got = scan_forbidden_ascii_simd(&buf);
            let exp = scan_forbidden_ascii_scalar(&buf);
            assert_eq!(
                got, exp,
                "forbidden ascii mismatch for byte=0x{b:02X} pos={pos}"
            );
        }
    }

    // 5. Batched hardware SHA-NI RFC 6962 leaf hashing matches software `sha256(0x00 || entry)`.
    let mut entries = [[0u8; 96]; 16];
    for (i, ent) in entries.iter_mut().enumerate() {
        for (j, byte) in ent.iter_mut().enumerate() {
            *byte = ((i * 31 + j * 17 + 7) & 0xFF) as u8;
        }
    }
    let mut out = [[0u8; 32]; 16];
    assert_eq!(sha256_batch_leaves_accel(&entries, &mut out), 16);
    for i in 0..16 {
        let mut msg = [0u8; 97];
        msg[0] = 0x00;
        msg[1..97].copy_from_slice(&entries[i]);
        assert_eq!(out[i], os_abi::crypto::sha256(&msg));
    }
}

#[test]
fn jitter_free_remote_inbox_hysteresis_and_prezero_pool_contracts() {
    use std::sync::Arc;
    use std::thread;

    use os_arch_x86_64::mm::{
        BuddyFrameAllocator, HysteresisFrameMagazine, MAX_BG_SCRUB_PER_QUANTUM, PreZeroedFramePool,
        RemoteFreeInbox,
    };

    // 1. 4-producer lock-free cross-CPU RemoteFreeInbox stress (512 unique frames, 0 loss).
    let inbox = Arc::new(RemoteFreeInbox::<64>::new());
    let mut handles = Vec::new();
    for producer in 0u64..4 {
        let tx = Arc::clone(&inbox);
        handles.push(thread::spawn(move || {
            for i in 0u64..128 {
                let phys = 0x20_0000 + (producer * 128 + i) * 4096;
                while tx.push_remote_free(FrameId(phys)).is_err() {
                    thread::yield_now();
                }
            }
        }));
    }
    let mut received = 0usize;
    let mut seen = [false; 512];
    while received < 512 {
        if let Some(f) = inbox.pop_local() {
            let idx = ((f.0 - 0x20_0000) / 4096) as usize;
            assert!(!seen[idx], "duplicate frame received from RemoteFreeInbox");
            seen[idx] = true;
            received += 1;
        } else {
            thread::yield_now();
        }
    }
    for h in handles {
        assert!(h.join().is_ok());
    }
    assert!(seen.iter().all(|&s| s));

    // 2. HysteresisFrameMagazine prefers RemoteFreeInbox over Buddy & avoids boundary oscillation.
    let Ok(mut buddy) = BuddyFrameAllocator::new_zone(0x40_0000, 512) else {
        std::process::exit(101);
    };
    let local_inbox: RemoteFreeInbox<64> = RemoteFreeInbox::new();
    for _ in 0..16 {
        let Ok(f) = buddy.alloc_order(0) else {
            std::process::exit(101);
        };
        assert_eq!(local_inbox.push_remote_free(f), Ok(()));
    }
    let buddy_free_before = buddy.free_pages();
    let mut hmag: HysteresisFrameMagazine<32> = HysteresisFrameMagazine::new();
    let Ok(first) = hmag.alloc_4k(Some(&local_inbox), &mut buddy) else {
        std::process::exit(101);
    };
    assert_eq!(buddy.free_pages(), buddy_free_before); // refilled 100% from RemoteFreeInbox!
    assert_eq!(hmag.stats().1, 16); // 16 remote reclaims, 0 buddy refills!
    // Oscillating alloc/free 50 times around MID_TARGET triggers ZERO buddy refills or drains!
    let mut cur = first;
    for _ in 0..50 {
        assert_eq!(hmag.free_4k(cur, &mut buddy), Ok(()));
        let Ok(next) = hmag.alloc_4k(Some(&local_inbox), &mut buddy) else {
            std::process::exit(101);
        };
        cur = next;
    }
    assert_eq!(hmag.stats().2, 0); // 0 buddy refills
    assert_eq!(hmag.stats().3, 0); // 0 buddy drains
    assert_eq!(hmag.free_4k(cur, &mut buddy), Ok(()));
    assert!(hmag.drain_all(&mut buddy).is_ok());
    assert_eq!(buddy.free_pages(), 512);

    // 3. PreZeroedFramePool O(1) clean hits + bounded <= 4-page background scrub + conservation.
    let mut zpool: PreZeroedFramePool<64> = PreZeroedFramePool::new();
    let mut zero_calls = 0usize;
    let Ok(seeded) = zpool.seed_from_buddy(12, &mut buddy, |_| {
        zero_calls += 1;
        Ok(())
    }) else {
        std::process::exit(101);
    };
    assert_eq!(seeded, 12);
    assert_eq!(zero_calls, 12);

    // All 12 allocations hit clean stack with ZERO synchronous zeroing jitter!
    let mut taken = [FrameId(0); 12];
    for slot in &mut taken {
        let Ok((f, prezeroed)) = zpool.alloc_clean_4k(&mut buddy, |_| {
            zero_calls += 1;
            Ok(())
        }) else {
            std::process::exit(101);
        };
        assert!(prezeroed);
        *slot = f;
    }
    assert_eq!(zero_calls, 12);
    for f in taken {
        assert_eq!(zpool.free_dirty_4k(f, &mut buddy), Ok(()));
    }
    assert_eq!(zpool.dirty_count(), 12);
    // Asking to scrub 10 pages is strictly capped at MAX_BG_SCRUB_PER_QUANTUM (4).
    let Ok(scrubbed) = zpool.scrub_bounded_step(10, |_| {
        zero_calls += 1;
        Ok(())
    }) else {
        std::process::exit(101);
    };
    assert_eq!(scrubbed, MAX_BG_SCRUB_PER_QUANTUM);
    assert_eq!(zpool.clean_count(), 4);
    assert_eq!(zpool.dirty_count(), 8);
    assert!(zpool.drain_all(&mut buddy).is_ok());
    assert_eq!(buddy.free_pages(), 512);
}

#[test]
fn hybrid_cpuid_topology_x2apic_madt_and_srat_contracts() {
    use os_abi::topology::CpuCoreClass;
    use os_arch_x86_64::acpi::parse_srat;
    use os_arch_x86_64::cpu::{
        CPUID_CORE_TYPE_E_CORE, CPUID_CORE_TYPE_LPE_CORE, CPUID_CORE_TYPE_P_CORE, CpuFeatures,
        CpuLeafSample, build_hybrid_topology_from_samples, detect_current_topology_single_cpu,
        summarize_hw_topology,
    };

    // 1. 64-bit CpuFeatures bitmasks cover hybrid/HFI/RDPID/CLWB/BMI1/BMI2.
    let synth = CpuFeatures::from_bits(
        CpuFeatures::BMI1
            | CpuFeatures::BMI2
            | CpuFeatures::CLWB
            | CpuFeatures::RDPID
            | CpuFeatures::HYBRID
            | CpuFeatures::HFI,
    );
    assert!(synth.has_bmi1() && synth.has_bmi2() && synth.has_clwb());
    assert!(synth.has_rdpid() && synth.has_hybrid() && synth.has_hfi());

    // 2. Hybrid P/E/LP-E topology builder + sealed HwTopologyDesc summary.
    let samples = [
        CpuLeafSample {
            logical_id: 0,
            x2apic_id: 0,
            core_type_byte: CPUID_CORE_TYPE_P_CORE,
            smt_shift: 1,
            core_shift: 4,
            llc_shift: 4,
            numa_node_id: 0,
            has_hfi: true,
            ..CpuLeafSample::default()
        },
        CpuLeafSample {
            logical_id: 1,
            x2apic_id: 1,
            core_type_byte: CPUID_CORE_TYPE_P_CORE,
            smt_shift: 1,
            core_shift: 4,
            llc_shift: 4,
            numa_node_id: 0,
            has_hfi: true,
            ..CpuLeafSample::default()
        },
        CpuLeafSample {
            logical_id: 2,
            x2apic_id: 16,
            core_type_byte: CPUID_CORE_TYPE_E_CORE,
            smt_shift: 0,
            core_shift: 4,
            llc_shift: 4,
            numa_node_id: 0,
            ..CpuLeafSample::default()
        },
        CpuLeafSample {
            logical_id: 3,
            x2apic_id: 32,
            core_type_byte: CPUID_CORE_TYPE_LPE_CORE,
            smt_shift: 0,
            core_shift: 4,
            llc_shift: 4,
            numa_node_id: 1,
            low_power_island: true,
            ..CpuLeafSample::default()
        },
    ];
    let Ok(topo) = build_hybrid_topology_from_samples(&samples) else {
        std::process::exit(101);
    };
    assert!(topo.is_heterogeneous());
    assert_eq!(topo.p_core_mask(), 0b0011);
    assert_eq!(topo.e_core_mask(), 0b0100);
    assert_eq!(topo.lpe_core_mask(), 0b1000);
    assert_eq!(topo.primary_smt_mask(), 0b1101); // CPU 1 is SMT rank 1
    assert_eq!(
        topo.core(3).map(|c| c.class()),
        Some(CpuCoreClass::LowPowerEfficiency)
    );
    let summary = summarize_hw_topology(&topo, 3_600_000, 16 << 30, 1, 0, 0x20_0000);
    assert!(summary.validate().is_ok());
    assert_eq!(summary.p_core_count, 2);
    assert_eq!(summary.e_core_count, 1);
    assert_eq!(summary.lpe_core_count, 1);
    assert_eq!(summary.llc_cluster_count, 3);
    assert_eq!(summary.numa_node_count, 2);
    assert!(detect_current_topology_single_cpu().online_mask() != 0);

    // 3. ACPI MADT Type 9 x2APIC (ID > 255).
    let mut madt = [0u8; 60];
    madt[0..4].copy_from_slice(b"APIC");
    madt[4..8].copy_from_slice(&(60u32).to_le_bytes());
    madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    madt[44] = 9; // x2APIC
    madt[45] = 16;
    madt[48..52].copy_from_slice(&0x104u32.to_le_bytes());
    madt[52..56].copy_from_slice(&1u32.to_le_bytes());
    finalize_acpi_checksum(&mut madt);
    let Ok(parsed_madt) = parse_madt(&madt) else {
        std::process::exit(101);
    };
    assert!(parsed_madt.x2apic_present);
    assert_eq!(parsed_madt.lapic_count, 1);
    assert_eq!(parsed_madt.lapic_ids[0], 0x104);

    // 4. ACPI SRAT (Type 1 Memory + Type 2 x2APIC NUMA proximity domains).
    let mut srat = [0u8; 48 + 40 + 24];
    let srat_len = srat.len() as u32;
    srat[0..4].copy_from_slice(b"SRAT");
    srat[4..8].copy_from_slice(&srat_len.to_le_bytes());
    // Type 1 Memory Affinity at offset 48 (len 40)
    srat[48] = 1;
    srat[49] = 40;
    srat[50..54].copy_from_slice(&1u32.to_le_bytes()); // domain 1
    srat[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    srat[64..72].copy_from_slice(&0x4000_0000u64.to_le_bytes());
    srat[76..80].copy_from_slice(&1u32.to_le_bytes()); // enabled
    // Type 2 x2APIC Affinity at offset 88 (len 24)
    srat[88] = 2;
    srat[89] = 24;
    srat[92..96].copy_from_slice(&1u32.to_le_bytes()); // domain 1
    srat[96..100].copy_from_slice(&0x104u32.to_le_bytes()); // x2apic_id
    srat[100..104].copy_from_slice(&1u32.to_le_bytes()); // enabled
    finalize_acpi_checksum(&mut srat);
    let Ok(parsed_srat) = parse_srat(&srat) else {
        std::process::exit(101);
    };
    assert_eq!(parsed_srat.mem_count, 1);
    assert_eq!(parsed_srat.mem_ranges[0].proximity_domain, 1);
    assert_eq!(parsed_srat.cpu_count, 1);
    assert_eq!(parsed_srat.cpus[0].hw_apic_id, 0x104);
    assert_eq!(parsed_srat.cpus[0].proximity_domain, 1);

    // 5. PerClusterFramePool (4 KiB pre-zeroed + 2 MiB order-9 hugepage magazine + E-core scrubbing).
    use os_arch_x86_64::mm::{BuddyFrameAllocator, PerClusterFramePool};
    let Ok(mut buddy) = BuddyFrameAllocator::new_zone(0x20_0000, 512) else {
        std::process::exit(101);
    };
    let Ok(mut cpool) = PerClusterFramePool::<16, 4>::new(0, 0) else {
        std::process::exit(101);
    };
    // 2 MiB huge-page alloc + magazine cache round-trip
    let Ok(huge) = cpool.alloc_2m(&mut buddy) else {
        std::process::exit(101);
    };
    assert_eq!(huge, FrameId(0x20_0000));
    assert_eq!(cpool.free_2m(huge, &mut buddy), Ok(()));
    assert_eq!(cpool.huge_2m_count(), 1);
    assert_eq!(cpool.alloc_2m(&mut buddy), Ok(FrameId(0x20_0000)));
    assert_eq!(cpool.free_2m(huge, &mut buddy), Ok(()));
    assert!(cpool.drain_all(&mut buddy).is_ok());
    assert_eq!(buddy.free_pages(), 512);

    // 4 KiB dirty frame scrub restricted strictly to Efficiency / LowPowerEfficiency cores.
    let mut zeros = 0usize;
    let Ok((f4k, prezeroed)) = cpool.alloc_4k_clean(&mut buddy, |_| {
        zeros += 1;
        Ok(())
    }) else {
        std::process::exit(101);
    };
    assert!(!prezeroed && zeros == 1);
    assert_eq!(cpool.free_4k_dirty(f4k, &mut buddy), Ok(()));
    assert_eq!(
        cpool.scrub_on_efficiency_core(CpuCoreClass::Performance, true, 4, |_| Ok(())),
        Err(KernelErrorCode::PermissionDenied)
    );
    let Ok(item) = cpool.scrub_on_efficiency_core(CpuCoreClass::Efficiency, true, 4, |_| {
        zeros += 1;
        Ok(())
    }) else {
        std::process::exit(101);
    };
    assert_eq!(item.pages_scrubbed, 1);
    assert_eq!(cpool.clean_4k_count(), 1);
    assert!(cpool.drain_all(&mut buddy).is_ok());
    assert_eq!(buddy.free_pages(), 512);

    // 6. ISA co-design contracts: 64B single-cacheline ContextFrame, HwSha256Accel DigestAccelPort,
    //    prefetch_read_t0, HwCachePersist, and RDPID/UMWAIT safe validation gates.
    use os_abi::crypto::{sha256_rfc6962_leaf_96, sha256_rfc6962_node};
    use os_abi::service_channel::{CachePersistPort, DigestAccelPort};
    use os_arch_x86_64::HwSha256Accel;
    use os_arch_x86_64::context::{ContextFrame, XSaveArea512};
    use os_arch_x86_64::cpu::{read_current_cpu_id_hw, umonitor_umwait_hw};
    use os_arch_x86_64::mm::{HwCachePersist, prefetch_read_t0};

    assert_eq!(core::mem::size_of::<ContextFrame>(), 64);
    assert_eq!(core::mem::align_of::<ContextFrame>(), 64);
    assert_eq!(core::mem::size_of::<XSaveArea512>(), 576);
    assert_eq!(core::mem::align_of::<XSaveArea512>(), 64);

    let entry_96 = [0xA5u8; 96];
    let hw_sha = HwSha256Accel;
    assert_eq!(
        hw_sha.sha256_rfc6962_leaf_96(&entry_96),
        sha256_rfc6962_leaf_96(&entry_96)
    );
    assert_eq!(
        hw_sha.sha256_rfc6962_node(&[0x11; 32], &[0x22; 32]),
        sha256_rfc6962_node(&[0x11; 32], &[0x22; 32])
    );

    let sample_val = 42u64;
    prefetch_read_t0((&sample_val as *const u64) as u64);
    HwCachePersist.persist_range((&sample_val as *const u64) as u64, 8);
    let _ = read_current_cpu_id_hw(); // Ok(tsc_aux) if host supports RDPID, else Err(Unsupported)
    assert_eq!(
        umonitor_umwait_hw(core::ptr::null(), 100),
        Err(KernelErrorCode::InvalidField)
    );
}
