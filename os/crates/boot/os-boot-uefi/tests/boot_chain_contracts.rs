//! Host unit tests for Stage W6: zero-unsafe 4-level `PageTableBuilder`, independent
//! `audit_page_tables_strict` security verifier, and `BootChainVerifier`.

use os_abi::arch_port::PagePerms;
use os_abi::boot::MemoryMapEntry;
use os_abi::boot_handoff::{ELF_PF_R, ELF_PF_W, ELF_PF_X};
use os_abi::constants::{
    KERN_MEM_TYPE_USABLE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
};
use os_abi::crypto::sha256;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::{PTE_NX, PTE_PCD, PTE_PRESENT, PTE_PWT, PTE_USER, PTE_WRITE};
use os_boot_uefi::{
    BootChainInput, BootChainVerifier, BootSlotId, BootSlotMeta, PageFrameSink, PageTableBuilder,
    audit_page_tables_strict, lookup_leaf_pte,
};

struct MockPageSink {
    frames: Vec<[u64; 512]>,
    used: usize,
}

impl MockPageSink {
    fn new() -> Self {
        Self {
            frames: vec![[0u64; 512]; 32],
            used: 0,
        }
    }

    fn frame_index(&self, table_phys: u64) -> Result<usize, KernelErrorCode> {
        if table_phys < 0x10000 || !table_phys.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = ((table_phys - 0x10000) / 4096) as usize;
        if idx >= self.used {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(idx)
    }
}

impl PageFrameSink for MockPageSink {
    fn alloc_zeroed_table(&mut self) -> Result<u64, KernelErrorCode> {
        if self.used >= self.frames.len() {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.used;
        self.used += 1;
        self.frames[idx].fill(0);
        Ok(0x10000 + (idx as u64) * 4096)
    }

    fn read_entry(&self, table_phys: u64, index: usize) -> Result<u64, KernelErrorCode> {
        let f = self.frame_index(table_phys)?;
        Ok(self.frames[f][index])
    }

    fn write_entry(
        &mut self,
        table_phys: u64,
        index: usize,
        value: u64,
    ) -> Result<(), KernelErrorCode> {
        let f = self.frame_index(table_phys)?;
        self.frames[f][index] = value;
        Ok(())
    }
}

fn synthetic_wx_elf64() -> [u8; 512] {
    let mut raw = [0u8; 512];
    raw[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    raw[4] = 2; // ELF64
    raw[5] = 1; // LE
    raw[6] = 1; // EV_CURRENT
    raw[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    raw[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    raw[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    raw[24..32].copy_from_slice(&0xFFFF_FFFF_8000_0000u64.to_le_bytes()); // entry
    raw[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    raw[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    raw[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    raw[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum = 2 (.text + .rodata)

    // PHDR 0: .text R|X at 0xFFFFFFFF80000000
    let p0 = 64;
    raw[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    raw[p0 + 4..p0 + 8].copy_from_slice(&(ELF_PF_R | ELF_PF_X).to_le_bytes());
    raw[p0 + 8..p0 + 16].copy_from_slice(&256u64.to_le_bytes()); // p_offset
    raw[p0 + 16..p0 + 24].copy_from_slice(&0xFFFF_FFFF_8000_0000u64.to_le_bytes());
    raw[p0 + 32..p0 + 40].copy_from_slice(&64u64.to_le_bytes()); // file_len
    raw[p0 + 40..p0 + 48].copy_from_slice(&4096u64.to_le_bytes()); // mem_len

    // PHDR 1: .data R|W at 0xFFFFFFFF80001000
    let p1 = 120;
    raw[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
    raw[p1 + 4..p1 + 8].copy_from_slice(&(ELF_PF_R | ELF_PF_W).to_le_bytes());
    raw[p1 + 8..p1 + 16].copy_from_slice(&320u64.to_le_bytes());
    raw[p1 + 16..p1 + 24].copy_from_slice(&0xFFFF_FFFF_8000_1000u64.to_le_bytes());
    raw[p1 + 32..p1 + 40].copy_from_slice(&64u64.to_le_bytes());
    raw[p1 + 40..p1 + 48].copy_from_slice(&4096u64.to_le_bytes());
    raw
}

#[test]
fn page_table_builder_and_strict_auditor_enforce_wx_guard_null_and_smep() {
    let mut sink = MockPageSink::new();
    let Ok(mut ptb) = PageTableBuilder::new(&mut sink) else {
        std::process::exit(101);
    };
    let rx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC);
    let ro = PagePerms(KERN_PAGE_PERM_READ);
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);

    // Null page & W+X mappings fail closed immediately.
    assert_eq!(
        ptb.map_page_4k(0, 0x2000, rw),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        ptb.map_page_4k(0xFFFF_FFFF_8000_0000, 0x200000, wx),
        Err(KernelErrorCode::PermissionDenied)
    );

    assert!(ptb.map_page_4k(0xFFFF_FFFF_8000_0000, 0x200000, rx).is_ok());
    assert!(ptb.map_page_4k(0xFFFF_FFFF_8000_1000, 0x201000, ro).is_ok());
    assert!(ptb.map_page_4k(0xFFFF_FFFF_8000_2000, 0x202000, rw).is_ok());
    // Stack mapped above guard page 0xFFFF_FFFF_8020_0000.
    assert!(
        ptb.map_range_4k(0xFFFF_FFFF_8020_1000, 0x300000, 4 * 4096, rw)
            .is_ok()
    );
    // SMEP-safe CPL0 identity trampoline (`PTE_USER == 0`).
    assert!(ptb.map_kernel_trampoline_4k(0x40_0000).is_ok());

    let pml4 = ptb.pml4_phys();
    let Ok(Some(tramp_pte)) = lookup_leaf_pte(&sink, pml4, 0x40_0000) else {
        std::process::exit(101);
    };
    assert_eq!(tramp_pte & PTE_USER, 0);
    assert_eq!(tramp_pte & PTE_NX, 0);
    assert_eq!(tramp_pte & PTE_WRITE, 0);

    let Ok(summary) =
        audit_page_tables_strict(&sink, pml4, 0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_8020_0000)
    else {
        std::process::exit(101);
    };
    assert_eq!(summary.leaf_pages, 8);
    assert_eq!(summary.exec_pages, 2); // .text + trampoline
    assert_eq!(summary.readonly_nx_pages, 1); // .rodata
    assert_eq!(summary.writable_pages, 5); // .data + 4 stack pages

    // Tampering a higher-half leaf with PTE_USER or W+X is caught by `audit_page_tables_strict`.
    let mut pt_phys_of_text = 0u64;
    for f in 1..sink.used {
        if (sink.frames[f][0] & PTE_PRESENT) != 0 && (sink.frames[f][0] & !0xFFF) == 0x200000 {
            pt_phys_of_text = 0x10000 + (f as u64) * 4096;
            sink.frames[f][0] |= PTE_WRITE;
            break;
        }
    }
    assert_ne!(pt_phys_of_text, 0);
    assert_eq!(
        audit_page_tables_strict(&sink, pml4, 0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_8020_0000),
        Err(KernelErrorCode::PermissionDenied)
    );

    // 2 MiB higher-half NX huge page passes strict audit and rejects lower-half / executable tamper.
    let mut sink2 = MockPageSink::new();
    let Ok(mut ptb2) = PageTableBuilder::new(&mut sink2) else {
        std::process::exit(101);
    };
    assert_eq!(
        ptb2.map_huge_2m_nx(0x0020_0000, 0x0020_0000, true),
        Err(KernelErrorCode::InvalidField)
    );
    assert!(
        ptb2.map_page_4k(0xFFFF_FFFF_8000_0000, 0x200000, rx)
            .is_ok()
    );
    assert!(
        ptb2.map_huge_2m_nx(0xFFFF_8000_0000_0000, 0x0000_0000, true)
            .is_ok()
    );
    let pml4_2 = ptb2.pml4_phys();
    let Ok(sum2) =
        audit_page_tables_strict(&sink2, pml4_2, 0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_8020_0000)
    else {
        std::process::exit(101);
    };
    assert_eq!(sum2.huge_2m_pages, 1);
    assert_eq!(sum2.leaf_pages, 1);
    // Clearing PTE_NX on the 2 MiB huge PDE must fail closed immediately.
    let mut cleared = false;
    for f in 1..sink2.used {
        if (sink2.frames[f][0] & (PTE_PRESENT | (1 << 7))) == (PTE_PRESENT | (1 << 7)) {
            sink2.frames[f][0] &= !PTE_NX;
            cleared = true;
            break;
        }
    }
    assert!(cleared);
    assert_eq!(
        audit_page_tables_strict(&sink2, pml4_2, 0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_8020_0000),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn ensure_hhdm_2m_range_is_idempotent_and_marks_apic_mmio_uc() {
    let mut sink = MockPageSink::new();
    let Ok(mut ptb) = PageTableBuilder::new(&mut sink) else {
        std::process::exit(101);
    };
    let rx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC);
    let hhdm = 0xFFFF_8000_0000_0000u64;
    assert!(ptb.map_page_4k(0xFFFF_FFFF_8000_0000, 0x200000, rx).is_ok());
    // Map RAM slice + APIC MMIO slice [0xFEC0_0000..0xFF00_0000) and re-map idempotently.
    assert!(ptb.ensure_hhdm_2m_range(hhdm, 0, 4 * 1024 * 1024).is_ok());
    assert!(ptb.ensure_hhdm_2m_range(hhdm, 0, 4 * 1024 * 1024).is_ok());
    assert!(ptb.ensure_hhdm_2m_range(hhdm, 0xFEE0_0000, 4096).is_ok());
    let pml4 = ptb.pml4_phys();
    let ram_pte = lookup_leaf_pte(&sink, pml4, hhdm)
        .ok()
        .flatten()
        .unwrap_or(0);
    assert_eq!(ram_pte & (PTE_PCD | PTE_PWT), 0);
    assert_ne!(ram_pte & (PTE_PRESENT | PTE_WRITE | PTE_NX), 0);
    let apic_pte = lookup_leaf_pte(&sink, pml4, hhdm + 0xFEE0_0000)
        .ok()
        .flatten()
        .unwrap_or(0);
    assert_eq!(apic_pte & (PTE_PCD | PTE_PWT), PTE_PCD | PTE_PWT);
    assert_eq!(apic_pte & PTE_USER, 0);
    assert!(
        audit_page_tables_strict(&sink, pml4, 0xFFFF_FFFF_8000_0000, 0xFFFF_FFFF_8020_0000).is_ok()
    );
}

#[test]
fn boot_chain_verifier_validates_sha256_anti_rollback_and_seals_descriptors() {
    let elf = synthetic_wx_elf64();
    let digest = sha256(&elf);
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 3,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 2,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let mut e0 = MemoryMapEntry {
        base_phys: 0x0010_0000,
        len_bytes: 0x0400_0000,
        mem_type: KERN_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    let e0_raw = e0.to_le_bytes();
    e0.entry_crc32c = os_abi::codec::read_u32_le(&e0_raw, 20);
    let raw_mm = [e0];
    let mut norm = raw_mm;
    let input = BootChainInput {
        preferred_slot: BootSlotId::SlotB,
        slot_a,
        slot_b,
        rescue: slot_a,
        min_security_version: 3,
        kernel_elf_bytes: &elf,
        expected_kernel_sha256: Some(digest),
        raw_memmap: &raw_mm,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        boot_epoch_secs: 42,
        entropy_seed: core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11)),
        boot_policy_sha256: [0x73; 32],
        mem_map_phys_addr: 0x10000,
        boot_ring_table_phys: 0x20000,
        root_cnode_phys: 0x30000,
        acpi_or_dtb_phys: 0x40000,
        firmware_attest_phys: 0x50000,
        hw_topology_phys: 0x60000,
        kernel_cmd_ring_phys: 0x70000,
    };
    let Ok(arts) = BootChainVerifier::verify_and_seal(&input, &mut norm) else {
        std::process::exit(101);
    };
    assert_eq!(arts.slot_selection.chosen, BootSlotId::SlotA);
    assert!(arts.slot_selection.fell_back);
    assert_eq!(arts.kernel_sha256, digest);
    assert!(arts.attest.validate().is_ok());
    assert!(arts.boot_info.validate().is_ok());

    // Tampered expected SHA-256 fails closed.
    let mut bad = input;
    bad.expected_kernel_sha256 = Some([0xFF; 32]);
    assert_eq!(
        BootChainVerifier::verify_and_seal(&bad, &mut norm),
        Err(KernelErrorCode::InvalidCrc)
    );
}

#[test]
fn asymmetric_shm_domains_enforce_ring1_ring2_pte_isolation() {
    use os_abi::constants::{
        ABI_PAGE_BYTES_U64, KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
        KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
        KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_LOCALE_OFF, KERN_CONSOLE_SHM_PEER_OFF,
        KERN_USER_CONSOLE_SHM_VA,
    };
    use os_abi::fast_status::CONSOLE_SHM_CONTROL_DOMAINS;

    let mut sink1 = MockPageSink::new();
    let mut sink2 = MockPageSink::new();
    let Ok(mut ptb1) = PageTableBuilder::new(&mut sink1) else {
        std::process::exit(101);
    };
    let Ok(mut ptb2) = PageTableBuilder::new(&mut sink2) else {
        std::process::exit(101);
    };
    let shm_phys = 0x0040_0000u64;
    for slice in CONSOLE_SHM_CONTROL_DOMAINS {
        let off = u64::from(slice.page_offset) * ABI_PAGE_BYTES_U64;
        let bytes = u64::from(slice.page_count) * ABI_PAGE_BYTES_U64;
        if slice.ring1_perms != 0 {
            assert!(
                ptb1.map_range_4k(
                    KERN_USER_CONSOLE_SHM_VA + off,
                    shm_phys + off,
                    bytes,
                    PagePerms(slice.ring1_perms),
                )
                .is_ok()
            );
        }
        if slice.ring2_perms != 0 {
            assert!(
                ptb2.map_range_4k(
                    KERN_USER_CONSOLE_SHM_VA + off,
                    shm_phys + off,
                    bytes,
                    PagePerms(slice.ring2_perms),
                )
                .is_ok()
            );
        }
    }
    let pml4_1 = ptb1.pml4_phys();
    let pml4_2 = ptb2.pml4_phys();

    let assert_ro = |sink: &MockPageSink, pml4: u64, off: u64| {
        let pte = lookup_leaf_pte(sink, pml4, KERN_USER_CONSOLE_SHM_VA + off)
            .ok()
            .flatten()
            .unwrap_or(0);
        assert_ne!(pte & PTE_PRESENT, 0);
        assert_ne!(pte & PTE_USER, 0);
        assert_ne!(pte & PTE_NX, 0);
        assert_eq!(pte & PTE_WRITE, 0);
    };
    let assert_rw = |sink: &MockPageSink, pml4: u64, off: u64| {
        let pte = lookup_leaf_pte(sink, pml4, KERN_USER_CONSOLE_SHM_VA + off)
            .ok()
            .flatten()
            .unwrap_or(0);
        assert_ne!(pte & PTE_PRESENT, 0);
        assert_ne!(pte & PTE_USER, 0);
        assert_ne!(pte & PTE_NX, 0);
        assert_ne!(pte & PTE_WRITE, 0);
    };

    // Ring 1 (`CR3 #1`): Domain A/C1/C3 RO+NX; Domain B/C2/D RW+NX.
    assert_ro(&sink1, pml4_1, 0);
    assert_rw(&sink1, pml4_1, KERN_CONSOLE_SHM_PEER_OFF as u64);
    assert_ro(&sink1, pml4_1, u64::from(KERN_CONSOLE_SHM_INPUT_RING_OFF));
    assert_rw(&sink1, pml4_1, KERN_CONSOLE_SHM_INPUT_CONS_OFF as u64);
    assert_ro(&sink1, pml4_1, u64::from(KERN_CONSOLE_SHM_IDL_REQ_OFF));
    assert_rw(&sink1, pml4_1, KERN_CONSOLE_SHM_IPC_REPLY_OFF as u64);
    assert_rw(&sink1, pml4_1, KERN_CONSOLE_SHM_CATALOG_OFF as u64);
    assert_rw(&sink1, pml4_1, KERN_CONSOLE_SHM_LOCALE_OFF as u64);

    // Ring 2 (`CR3 #2`): Domain B UNMAPPED; Domain A/C1/D RO+NX; Domain C2/C3 RW+NX.
    assert_ro(&sink2, pml4_2, 0);
    assert_eq!(
        lookup_leaf_pte(
            &sink2,
            pml4_2,
            KERN_USER_CONSOLE_SHM_VA + KERN_CONSOLE_SHM_PEER_OFF as u64
        ),
        Ok(None)
    );
    assert_ro(&sink2, pml4_2, u64::from(KERN_CONSOLE_SHM_INPUT_RING_OFF));
    assert_rw(&sink2, pml4_2, KERN_CONSOLE_SHM_INPUT_CONS_OFF as u64);
    assert_rw(&sink2, pml4_2, u64::from(KERN_CONSOLE_SHM_IDL_REQ_OFF));
    assert_ro(&sink2, pml4_2, KERN_CONSOLE_SHM_IPC_REPLY_OFF as u64);
    assert_ro(&sink2, pml4_2, KERN_CONSOLE_SHM_CATALOG_OFF as u64);
    assert_ro(&sink2, pml4_2, KERN_CONSOLE_SHM_LOCALE_OFF as u64);
}

#[test]
fn two_phdr_static_blkdrv_elf64_without_writable_data_passes_strict_wx_parse() {
    use os_abi::boot_handoff::{ELF_PF_R, ELF_PF_X};
    use os_abi::constants::KERN_DRV_BLK_BASE_VA;
    use os_boot_uefi::parse_and_validate_blkdrv_elf64;

    // Minimal valid 2-PHDR ELF64 image (PF_R|PF_X `.text` + PF_R `.rodata`, zero `.data`/`.bss`).
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&KERN_DRV_BLK_BASE_VA.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2

    let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, len: u64| {
        let b = 64 + idx * 56;
        buf[b..b + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&va.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&len.to_le_bytes());
        buf[b + 40..b + 48].copy_from_slice(&len.to_le_bytes());
    };
    write_phdr(
        &mut elf,
        0,
        ELF_PF_R | ELF_PF_X,
        0x1000,
        KERN_DRV_BLK_BASE_VA,
        0x1000,
    );
    write_phdr(
        &mut elf,
        1,
        ELF_PF_R,
        0x2000,
        KERN_DRV_BLK_BASE_VA + 0x1000,
        0x1000,
    );

    let parsed = parse_and_validate_blkdrv_elf64(&elf);
    assert!(
        parsed.is_ok(),
        "2-PHDR static BLKDRV ELF must parse cleanly"
    );
    if let Ok(img) = parsed {
        assert_eq!(img.load_count, 2);
        assert_eq!(img.entry_vaddr, KERN_DRV_BLK_BASE_VA);
        assert_eq!(img.load_segments[0].flags, ELF_PF_R | ELF_PF_X);
        assert_eq!(img.load_segments[1].flags, ELF_PF_R);
    }
}
