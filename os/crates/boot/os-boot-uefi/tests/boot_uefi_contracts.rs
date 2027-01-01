//! Host contracts for `os-boot-uefi`: A/B anti-rollback slot selection & ELF64 W^X validator.

use os_abi::boot_handoff::{ELF_PF_R, ELF_PF_W, ELF_PF_X};
use os_abi::error::KernelErrorCode;
use os_boot_uefi::{BootSlotId, BootSlotMeta, parse_and_validate_elf64, select_boot_slot};

fn build_synthetic_elf64(entry: u64, seg_vaddr: u64, seg_flags: u32) -> [u8; 256] {
    let mut buf = [0u8; 256];
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // Little-endian
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize = 64
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    // Program header at offset 64: PT_LOAD
    buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[68..72].copy_from_slice(&seg_flags.to_le_bytes());
    buf[72..80].copy_from_slice(&128u64.to_le_bytes()); // p_offset
    buf[80..88].copy_from_slice(&seg_vaddr.to_le_bytes());
    buf[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
    buf[104..112].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    buf[112..120].copy_from_slice(&1u64.to_le_bytes()); // p_align = 1
    buf
}

#[test]
fn ab_slot_selection_enforces_anti_rollback_and_rescue_fallback() {
    let good_hash = [0xAA; 32];
    let bad_hash = [0xBB; 32];
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 3,
        kernel_sha256: good_hash,
        expected_sha256: bad_hash, // tampered hash
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 2, // rollback below min=3
        kernel_sha256: good_hash,
        expected_sha256: good_hash,
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: true,
    };
    let rescue = BootSlotMeta {
        slot: BootSlotId::Rescue,
        security_version: 3,
        kernel_sha256: good_hash,
        expected_sha256: good_hash,
        verified_signature: true,
        boot_attempts_left: 1,
        marked_good: true,
    };
    let sel = select_boot_slot(BootSlotId::SlotA, &slot_a, &slot_b, &rescue, 3);
    assert!(sel.is_ok());
    if let Ok(s) = sel {
        assert_eq!(s.chosen, BootSlotId::Rescue);
        assert!(s.fell_back);
    }
    // If rescue is also below min_security_version, loader fails closed.
    assert_eq!(
        select_boot_slot(BootSlotId::SlotA, &slot_a, &slot_b, &rescue, 4),
        Err(KernelErrorCode::InvalidPolicy)
    );
}

#[test]
fn elf64_loader_enforces_higher_half_and_strict_wx() {
    let ok_elf = build_synthetic_elf64(
        0xFFFF_FFFF_8000_0000,
        0xFFFF_FFFF_8000_0000,
        ELF_PF_R | ELF_PF_X,
    );
    let parsed = parse_and_validate_elf64(&ok_elf);
    assert!(parsed.is_ok());
    if let Ok(img) = parsed {
        assert_eq!(img.load_count, 1);
        assert_eq!(img.entry_vaddr, 0xFFFF_FFFF_8000_0000);
    }

    // W+X segment MUST be rejected fail-closed.
    let wx_elf = build_synthetic_elf64(
        0xFFFF_FFFF_8000_0000,
        0xFFFF_FFFF_8000_0000,
        ELF_PF_R | ELF_PF_W | ELF_PF_X,
    );
    assert_eq!(
        parse_and_validate_elf64(&wx_elf),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Lower-half segment MUST be rejected fail-closed.
    let low_elf = build_synthetic_elf64(0xFFFF_FFFF_8000_0000, 0x0010_0000, ELF_PF_R | ELF_PF_X);
    assert_eq!(
        parse_and_validate_elf64(&low_elf),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn elf64_strict_header_alignment_and_bss_entry_negative_vectors() {
    let base = 0xFFFF_FFFF_8000_0000u64;
    let valid = build_synthetic_elf64(base, base, ELF_PF_R | ELF_PF_X);
    assert!(parse_and_validate_elf64(&valid).is_ok());

    // 1. ET_DYN (3) rejected on fixed-address loader path.
    let mut et_dyn = valid;
    et_dyn[16..18].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(
        parse_and_validate_elf64(&et_dyn),
        Err(KernelErrorCode::InvalidField)
    );

    // 2. Invalid e_version (0) and e_ehsize (< 64) rejected.
    let mut bad_ver = valid;
    bad_ver[20..24].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        parse_and_validate_elf64(&bad_ver),
        Err(KernelErrorCode::InvalidField)
    );
    let mut bad_ehsize = valid;
    bad_ehsize[52..54].copy_from_slice(&60u16.to_le_bytes());
    assert_eq!(
        parse_and_validate_elf64(&bad_ehsize),
        Err(KernelErrorCode::InvalidField)
    );

    // 3. Full phentsize tail overrun rejected even when 56-byte prefix fits.
    let mut bad_phent = valid;
    bad_phent[54..56].copy_from_slice(&200u16.to_le_bytes()); // 64 + 200 = 264 > 256
    assert_eq!(
        parse_and_validate_elf64(&bad_phent),
        Err(KernelErrorCode::InvalidLength)
    );

    // 4. Non-power-of-two p_align rejected; incongruent vaddr/p_offset mod p_align rejected.
    let mut bad_align_np2 = valid;
    bad_align_np2[112..120].copy_from_slice(&3000u64.to_le_bytes());
    assert_eq!(
        parse_and_validate_elf64(&bad_align_np2),
        Err(KernelErrorCode::InvalidField)
    );
    let mut bad_align_mod = valid;
    bad_align_mod[112..120].copy_from_slice(&4096u64.to_le_bytes()); // vaddr%4096=0 != p_offset%4096=128
    assert_eq!(
        parse_and_validate_elf64(&bad_align_mod),
        Err(KernelErrorCode::InvalidField)
    );

    // 5. Entry point inside BSS zero-tail (`vaddr + filesz <= entry < vaddr + memsz`) rejected!
    let bss_entry = build_synthetic_elf64(base + 64, base, ELF_PF_R | ELF_PF_X);
    assert_eq!(
        parse_and_validate_elf64(&bss_entry),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn uefi_memmap_template_and_bootmode_cfg_fail_closed() {
    use os_abi::boot::MemoryMapEntry;
    use os_abi::boot_handoff::ElfSegmentDesc;
    use os_boot_uefi::{
        Elf64ParsedImage, parse_bootmode_cfg_strict, parse_efi_memmap_raw,
        validate_template_segments,
    };

    // 1. Memory map: 64 entries OK, 65th fails closed (QuotaExceeded), tail residue fails closed.
    let mut raw64 = vec![0u8; 64 * 48];
    for i in 0..64usize {
        let off = i * 48;
        raw64[off..off + 4].copy_from_slice(&7u32.to_le_bytes()); // USABLE
        raw64[off + 8..off + 16].copy_from_slice(&(((i as u64) + 1) * 0x10_0000).to_le_bytes());
        raw64[off + 24..off + 32].copy_from_slice(&4u64.to_le_bytes());
    }
    let mut out = [MemoryMapEntry {
        base_phys: 0,
        len_bytes: 0,
        mem_type: 0,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    }; 64];
    assert_eq!(parse_efi_memmap_raw(&raw64, 48, &mut out), Ok(64));

    let mut raw65 = raw64.clone();
    raw65.extend_from_slice(&[0u8; 48]);
    let off64 = 64 * 48;
    raw65[off64..off64 + 4].copy_from_slice(&7u32.to_le_bytes());
    raw65[off64 + 8..off64 + 16].copy_from_slice(&(65u64 * 0x10_0000).to_le_bytes());
    raw65[off64 + 24..off64 + 32].copy_from_slice(&4u64.to_le_bytes());
    assert_eq!(
        parse_efi_memmap_raw(&raw65, 48, &mut out),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert_eq!(
        parse_efi_memmap_raw(&raw64[..raw64.len() - 4], 48, &mut out),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        parse_efi_memmap_raw(&raw64[..40], 32, &mut out),
        Err(KernelErrorCode::InvalidLength)
    );

    // 2. Template segment validation: reject duplicate RX and non-zero RW file_len.
    let seg_rx = ElfSegmentDesc {
        vaddr: 0x0040_0000,
        mem_len: 4096,
        file_len: 2048,
        flags: ELF_PF_R | ELF_PF_X,
    };
    let seg_rw_bss = ElfSegmentDesc {
        vaddr: 0x0041_0000,
        mem_len: 4096,
        file_len: 0,
        flags: ELF_PF_R | ELF_PF_W,
    };
    let mut img = Elf64ParsedImage {
        entry_vaddr: 0x0040_0000,
        load_segments: [seg_rx; 8],
        file_offsets: [0; 8],
        load_count: 2,
    };
    img.load_segments[1] = seg_rw_bss;
    assert_eq!(validate_template_segments(&img), Ok(()));
    img.load_segments[1].file_len = 16; // non-zero .data forbidden
    assert_eq!(
        validate_template_segments(&img),
        Err(KernelErrorCode::InvalidField)
    );
    img.load_segments[1] = seg_rx; // duplicate RX forbidden
    assert_eq!(
        validate_template_segments(&img),
        Err(KernelErrorCode::InvalidField)
    );

    // 3. BOOTMODE.CFG strict token parsing (zero substring authorization).
    assert_eq!(
        parse_bootmode_cfg_strict(b"DESKTOP 1920x1080 DEV\n"),
        (2 | 0x80, 1920, 1080)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"DESKTOP 1920x1080 PROD\n"),
        (2, 1920, 1080)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"INTERACTIVE DEV"),
        (1 | 0x80, 0, 0)
    );
    // Substring / unknown / conflicting tokens MUST converge to dev_mode = false.
    assert_eq!(parse_bootmode_cfg_strict(b"DESKTOP DEV PROD"), (2, 0, 0));

    // 4. M14 strict KV BOOTMODE.CFG syntax + fail-closed rejection on invalid/duplicate keys.
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP res=1920x1080 profile=DEV\n"),
        (2 | 0x80, 1920, 1080)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=INTERACTIVE profile=PROD\n"),
        (1, 0, 0)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP profile=DEV unknown=1"),
        (2, 0, 0)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP res=bad"),
        (0, 0, 0)
    );
    // Reject duplicate keys, invalid profile values, and mixed KV+positional syntax fail-closed.
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP mode=SELFCHECK"),
        (0, 0, 0)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP profile=DEV profile=DEV"),
        (0, 0, 0)
    );
    assert_eq!(
        parse_bootmode_cfg_strict(b"mode=DESKTOP profile=BAD"),
        (0, 0, 0)
    );
    assert_eq!(parse_bootmode_cfg_strict(b"mode=DESKTOP DEV"), (0, 0, 0));
    assert_eq!(parse_bootmode_cfg_strict(b"DESKTOP profile=DEV"), (0, 0, 0));
    assert_eq!(parse_bootmode_cfg_strict(b"DESKTOP NOTPROD"), (2, 0, 0));
    assert_eq!(parse_bootmode_cfg_strict(b"DESKTOP DEVISH"), (2, 0, 0));
    assert_eq!(parse_bootmode_cfg_strict(b"UNKNOWN DEV"), (0, 0, 0));
}

#[test]
fn m14_ab_boot_health_commit_rollback_anti_downgrade_and_entropy_seed() {
    use os_boot_uefi::{BootSlotId, BootSlotMeta, BootSlotTable};

    let d = [0xA5u8; 32];
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 3,
        kernel_sha256: d,
        expected_sha256: d,
        verified_signature: true,
        boot_attempts_left: 2,
        marked_good: false,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 3,
        kernel_sha256: d,
        expected_sha256: d,
        verified_signature: true,
        boot_attempts_left: 3,
        marked_good: true,
    };
    let rescue = BootSlotMeta {
        slot: BootSlotId::Rescue,
        security_version: 3,
        kernel_sha256: d,
        expected_sha256: d,
        verified_signature: true,
        boot_attempts_left: 1,
        marked_good: true,
    };
    let mut table = BootSlotTable::new(BootSlotId::SlotA, slot_a, slot_b, rescue, 2);

    // Unconfirmed SlotA consumes trial attempts on boot; after 2 failures falls back to SlotB.
    assert_eq!(
        table.begin_boot_attempt().map(|s| s.chosen),
        Ok(BootSlotId::SlotA)
    );
    assert_eq!(table.slot(BootSlotId::SlotA).boot_attempts_left, 1);
    assert_eq!(
        table.begin_boot_attempt().map(|s| s.chosen),
        Ok(BootSlotId::SlotA)
    );
    assert_eq!(table.slot(BootSlotId::SlotA).boot_attempts_left, 0);
    let fb = table.begin_boot_attempt();
    assert!(fb.is_ok_and(|s| s.chosen == BootSlotId::SlotB && s.fell_back));

    // Commit SlotB healthy & ratchet min_security_version 2 -> 3; reject downgrade to 2.
    assert!(table.commit_boot_healthy(BootSlotId::SlotB, 3).is_ok());
    assert_eq!(table.preferred, BootSlotId::SlotB);
    assert_eq!(table.min_security_version, 3);
    assert_eq!(
        table.commit_boot_healthy(BootSlotId::SlotB, 2),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // CRC32C-sealed health record roundtrip & tamper/downgrade rejection.
    let sealed = table.encode_health_record();
    let mut bad = sealed;
    bad[10] ^= 0xFF;
    assert_eq!(
        table.apply_sealed_health_record(&bad),
        Err(KernelErrorCode::InvalidCrc)
    );
    let mut restored = BootSlotTable::new(BootSlotId::SlotA, slot_a, slot_b, rescue, 2);
    assert_eq!(restored.apply_sealed_health_record(&sealed), Ok(()));
    assert_eq!(restored.preferred, BootSlotId::SlotB);
    assert_eq!(restored.min_security_version, 3);
    // Replaying an older commit_epoch health record after mark_slot_failed MUST fail closed.
    assert!(restored.mark_slot_failed(BootSlotId::SlotB).is_ok());
    assert_eq!(
        restored.apply_sealed_health_record(&sealed),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    // Mismatched per-slot security_version in sealed record MUST be rejected.
    let mut sv_mismatch_b = slot_b;
    sv_mismatch_b.security_version = 4;
    let mut mismatch_tbl = BootSlotTable::new(BootSlotId::SlotA, slot_a, sv_mismatch_b, rescue, 2);
    assert_eq!(
        mismatch_tbl.apply_sealed_health_record(&sealed),
        Err(KernelErrorCode::IdentityMismatch)
    );

    // Hardware entropy derivation must mix beyond raw base_digest and remain non-zero.
    let (seed, _hw_ok) = os_arch_x86_64::X86_64Arch::derive_boot_entropy_seed(&d);
    assert_ne!(seed, d);
    assert_ne!(seed, [0u8; 32]);
}
