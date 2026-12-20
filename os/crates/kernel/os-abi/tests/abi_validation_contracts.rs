//! Strict ABI v2 validation, crypto, URI, policy, and negative security tests.

use os_abi::*;

fn uri(s: &str) -> Option<CanonicalUriV2> {
    CanonicalUriV2::from_raw(s).ok()
}

#[test]
fn sha256_nist_vectors_and_incremental_match() {
    let empty_expected: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    assert_eq!(sha256(b""), empty_expected);
    let abc = sha256(b"abc");
    let mut inc = Sha256::new();
    inc.update(b"a");
    inc.update(b"bc");
    assert_eq!(inc.finalize(), abc);
    let mut long = Sha256::new();
    for _ in 0..100 {
        long.update(&[0xABu8; 7]);
    }
    assert_eq!(long.finalize(), sha256(&[0xABu8; 700]));
    assert!(ct_eq(&abc, &abc));
    assert!(!ct_eq(&abc, &empty_expected));
}

#[test]
fn ascii_fmt_and_idl_cell_hex32_render_canonical_hex() {
    let mut buf = [0u8; 32];
    let n = IdlCellV2::Hex32(0xDEAD_BEEF).format_plain_into(&mut buf, 0);
    assert_eq!(&buf[..n], b"0xDEADBEEF");
    let n2 = IdlCellV2::Bytes(4096).format_plain_into(&mut buf, 0);
    assert_eq!(&buf[..n2], b"4096B");
    let n3 = ascii_fmt::write_hex64_upper(&mut buf, 0, 0x0123_4567_89AB_CDEF);
    assert_eq!(&buf[..n3], b"0123456789ABCDEF");
}

#[test]
fn canonical_uri_rules_and_prefix_boundaries() {
    let u_opt = uri("KERN.GOV://policy/ctl/");
    assert!(u_opt.is_some());
    let Some(u) = u_opt else {
        return;
    };
    assert_eq!(u.as_str(), "kern.gov://policy/ctl");
    let Some(root) = uri("kern.gov://") else {
        return;
    };
    let Some(policy) = uri("kern.gov://policy") else {
        return;
    };
    let Some(sibling) = uri("kern.gov://policyx") else {
        return;
    };
    assert!(uri_matches_prefix(&u, &root));
    assert!(uri_matches_prefix(&u, &policy));
    assert!(!uri_matches_prefix(&sibling, &policy));
    for bad in [
        "kern.gov://policy/../secret",
        "kern.gov://policy/./ctl",
        "kern.gov://policy/%2e%2e",
        "kern.gov://policy/ctl?x=1",
        "kern.gov://policy\\ctl",
        "not-a-uri",
        "kern.gov://policy/ctl\u{0001}",
    ] {
        assert!(
            CanonicalUriV2::from_raw(bad).is_err(),
            "must reject {bad:?}"
        );
    }
    assert_eq!(
        CanonicalUriV2::from_raw("kern.gov://policy//ctl").map(|u| u.as_str().to_owned()),
        Ok("kern.gov://policy/ctl".to_owned())
    );
    let rewritten = rewrite_uri_for_binding(&u, &policy, &root, &root);
    assert_eq!(
        rewritten.map(|r| r.as_str().to_owned()),
        Ok("kern.gov://ctl".to_owned())
    );
}

#[test]
fn cap_rights_kind_whitelist_enforced() {
    assert!(rights_mask_allowed_for_kind(KERN_OBJ_FRAME).is_some());
    assert!(rights_mask_allowed_for_kind(0).is_none());
    assert!(rights_mask_allowed_for_kind(99).is_none());
    let cap0 = CapSlotDescV2 {
        magic: ABI_CAP_SLOT_MAGIC,
        abi_version: ABI_VERSION,
        cap_kind: KERN_OBJ_REPLY,
        cap_id: 1,
        generation: 1,
        owner_domain_id: 1,
        rights_mask: KERN_CAP_RIGHT_READ,
        flags: KERN_CAP_FLAG_LIVE,
        reserved0: 0,
        parent_cap_id: 0,
        parent_generation: 0,
        reserved1: 0,
        revocation_epoch: 0,
        object_ref: 0,
        len_bytes: 0,
        badge: 0,
        uri_sha256_prefix: 0,
        reserved2: [0; 44],
        slot_crc32c: 0,
    };
    assert_eq!(cap0.validate(), Err(KernelErrorCode::InvalidRights));
    let mut cap = cap0;
    cap.rights_mask = KERN_CAP_RIGHT_WRITE;
    let cap = CapSlotDescV2::from_le_bytes(&cap.to_le_bytes());
    assert_eq!(cap.validate(), Ok(()));
    let mut cap_bad = cap;
    cap_bad.reserved0 = 1;
    assert_eq!(cap_bad.validate(), Err(KernelErrorCode::ReservedNonZero));
}

#[test]
fn entropy_health_prefix_match_and_budget_ctx_validation() {
    assert!(!is_entropy_healthy(&[]));
    assert!(!is_entropy_healthy(&[0u8; 16]));
    assert!(!is_entropy_healthy(&[0xAAu8; 16]));
    let mut good = [0u8; 16];
    good[0] = 1;
    assert!(is_entropy_healthy(&good));

    assert!(prefix_bytes_match(b"kern.vfs://", b"kern.vfs://pool/a"));
    assert!(prefix_bytes_match(b"kern.vfs://pool", b"kern.vfs://pool/a"));
    assert!(!prefix_bytes_match(
        b"kern.vfs://pool",
        b"kern.vfs://pool2/a"
    ));

    let bad = BudgetContextDescV2 {
        magic: ABI_BUDGET_CTX_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        id: 1,
        generation: 1,
        owner_domain_id: u32::from(DOMAIN_STORAGE),
        parent_id: 0,
        parent_generation: 0,
        reserved0: 0,
        epoch: 1,
        max_targets: 1,
        max_bytes: 1024,
        max_deletes: 1,
        max_subprocesses: 0,
        reserved1: 0,
        time_quota_ticks: 60,
        consumed_targets: 2,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        reserved2: 0,
        reserved3: 0,
        crc32c: 0,
        reserved4: 0,
    };
    let decoded = BudgetContextDescV2::from_le_bytes(&bad.to_le_bytes());
    assert_eq!(decoded.validate(), Err(KernelErrorCode::BudgetExhausted));
}

#[test]
fn boot_and_dma_reject_weak_entropy_and_bad_bdf() {
    let attest0 = FirmwareAttestV2 {
        magic: ABI_FW_ATTEST_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        kernel_image_sha256: [1u8; 32],
        tpm2_pcr_root: [0u8; 32],
        boot_policy_sha256: [2u8; 32],
        reserved0: 0,
        attested_tick: 1,
        crc32c: 0,
        reserved1: 0,
    };
    assert_eq!(attest0.validate(), Err(KernelErrorCode::InvalidField));
    let mut ok_attest = attest0;
    ok_attest.tpm2_pcr_root = [3u8; 32];
    let ok_attest = FirmwareAttestV2::from_le_bytes(&ok_attest.to_le_bytes());
    assert_eq!(ok_attest.validate(), Ok(()));

    let dma0 = DmaSgEntryV2 {
        magic: ABI_DMA_SG_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        iommu_domain_cap_id: 1,
        iommu_domain_cap_generation: 1,
        frame_cap_id: 2,
        frame_cap_generation: 1,
        iova: 0x1000,
        byte_len: 4096,
        pcie_bdf: 0xFFFF,
        reserved0: 0,
        perms: KERN_PAGE_PERM_READ,
        direction: 0,
        reserved1: [0; 2],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    assert_eq!(dma0.validate(), Err(KernelErrorCode::InvalidField));
    let mut dma = dma0;
    dma.pcie_bdf = 0x0001;
    let dma = DmaSgEntryV2::from_le_bytes(&dma.to_le_bytes());
    assert_eq!(dma.validate(), Ok(()));
}

#[test]
fn static_policy_rejects_zero_pty_off_and_tampering() {
    let mut p = StaticPolicyDescV2::zeroed();
    assert_eq!(p.validate(), Err(KernelErrorCode::InvalidPolicy));
    p.profile_id_len = 4;
    p.profile_id[..4].copy_from_slice(b"test");
    p.protected_count = 1;
    let Some(prot) = uri("kern.gov://policy") else {
        return;
    };
    let Some(prot_prefix) = StaticUriPrefixV2::from_canonical(&prot).ok() else {
        return;
    };
    p.protected_uri_prefixes[0] = prot_prefix;
    p.ceiling_count = 1;
    p.ceilings[0] = PrincipalCeilingV2 {
        kind: SVC_PRINCIPAL_AI_AGENT,
        max_tier: SVC_TIER_T1_REVERSIBLE,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 1,
        max_bytes: 1,
        max_deletes: 1,
        max_subprocesses: 0,
        reserved: 0,
    };
    p.deny_agent_subprocesses = 0;
    p.seal();
    assert_eq!(p.validate(), Err(KernelErrorCode::InvalidPolicy));
    p.deny_agent_subprocesses = 1;
    p.seal();
    assert_eq!(p.validate(), Ok(()));
    let mut raw = p.to_le_bytes();
    raw[0] ^= 1;
    assert_eq!(
        StaticPolicyDescV2::from_le_bytes(&raw).validate(),
        Err(KernelErrorCode::InvalidMagic)
    );
    assert_eq!(validate_args_tlv_v2(&[]), Ok(0));
    assert!(validate_args_tlv_v2(&[0, 0, 0, 0]).is_err());
}

#[test]
fn golden_little_endian_manifest_elicitation_and_native_bus_vectors() {
    // Independent golden verification of all 7 manifest flag bit positions on wire offset 8..10.
    let expected_bits: [(u16, u16); 7] = [
        (SVC_MANIFEST_READ_ONLY, 0x0001),
        (SVC_MANIFEST_DESTRUCTIVE, 0x0002),
        (SVC_MANIFEST_REQUIRES_ELICITATION, 0x0004),
        (SVC_MANIFEST_REQUIRES_GOV_ADMIN, 0x0008),
        (SVC_MANIFEST_ALLOWS_EMPTY_TARGETS, 0x0010),
        (SVC_MANIFEST_ALLOW_SUBPROCESSES, 0x0020),
        (SVC_MANIFEST_PUBLIC_DISCOVERY, 0x0040),
    ];
    for (flag, wire_u16) in expected_bits {
        let mut raw = [0u8; 64];
        raw[0..4].copy_from_slice(&OP_VFS_READ.to_le_bytes());
        raw[4..6].copy_from_slice(&DOMAIN_VFS.to_le_bytes());
        raw[6] = SVC_TIER_T1_REVERSIBLE;
        raw[8..10].copy_from_slice(&wire_u16.to_le_bytes());
        raw[10..12].copy_from_slice(&256u16.to_le_bytes());
        raw[12] = 1;
        let crc = crc32c_abi(&raw[..60]);
        raw[60..64].copy_from_slice(&crc.to_le_bytes());
        let decoded = OperationManifestV2::from_le_bytes(&raw);
        assert_eq!(decoded.validate(), Ok(()));
        assert_eq!(decoded.manifest_flags, flag);
    }

    // Independent 184-byte little-endian golden vector for ElicitationRespondPayloadV2.
    let mut raw_elicit = [0u8; 184];
    raw_elicit[0..8].copy_from_slice(&42u64.to_le_bytes());
    raw_elicit[8..16].copy_from_slice(&3u64.to_le_bytes());
    raw_elicit[16..24].copy_from_slice(&9001u64.to_le_bytes());
    raw_elicit[24] = SVC_APPROVAL_DECISION_APPROVE;
    raw_elicit[32..64].fill(0xA1);
    raw_elicit[64..96].fill(0xB2);
    raw_elicit[96..128].fill(0xC3);
    raw_elicit[128..160].fill(0xD4);
    raw_elicit[160..176].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    let crc = crc32c_abi(&raw_elicit[..176]);
    raw_elicit[176..180].copy_from_slice(&crc.to_le_bytes());
    let parsed = ElicitationRespondPayloadV2::parse(&raw_elicit);
    assert!(parsed.is_ok());
    if let Ok(p) = parsed {
        assert_eq!(p.approval_id, 42);
        assert_eq!(p.policy_epoch, 3);
        assert_eq!(p.session_badge, 9001);
        assert_eq!(p.decision, SVC_APPROVAL_DECISION_APPROVE);
        assert_eq!(p.to_le_bytes(), raw_elicit);
    }
    // Decision 2 must fail closed (only 0=Deny, 1=Approve accepted).
    raw_elicit[24] = 2;
    let bad_crc = crc32c_abi(&raw_elicit[..176]);
    raw_elicit[176..180].copy_from_slice(&bad_crc.to_le_bytes());
    assert_eq!(
        ElicitationRespondPayloadV2::parse(&raw_elicit),
        Err(KernelErrorCode::InvalidField)
    );

    // TLV reserved metadata lookup + ascending order validation.
    let mut tlv = [0u8; 64];
    let tool_bytes = OP_STORAGE_WRITE_NEW_VERSION.to_le_bytes();
    let mode_bytes = [SVC_OP_MODE_PREVIEW];
    let approval_bytes = 99u64.to_le_bytes();
    let encoded_len = encode_args_tlv_v2(
        &[
            (1, b"arg"),
            (ABI_TLV_TAG_TOOL_ID, &tool_bytes),
            (ABI_TLV_TAG_OP_MODE, &mode_bytes),
            (ABI_TLV_TAG_APPROVAL_ID, &approval_bytes),
        ],
        &mut tlv,
    );
    assert!(encoded_len.is_ok());
    if let Ok(len) = encoded_len {
        let slice = &tlv[..len];
        assert_eq!(
            read_tlv_u32(slice, ABI_TLV_TAG_TOOL_ID),
            Ok(Some(OP_STORAGE_WRITE_NEW_VERSION))
        );
        assert_eq!(
            read_tlv_u8(slice, ABI_TLV_TAG_OP_MODE),
            Ok(Some(SVC_OP_MODE_PREVIEW))
        );
        assert_eq!(read_tlv_u64(slice, ABI_TLV_TAG_APPROVAL_ID), Ok(Some(99)));
    }

    // Native OperationPhase honest mutation indicator & strict unambiguous principal mapping.
    assert_eq!(OperationPhase::Applied.mutated_state(), Some(true));
    assert_eq!(OperationPhase::Previewed.mutated_state(), Some(false));
    assert_eq!(OperationPhase::Unknown.mutated_state(), None);
    assert_eq!(OperationPhase::Reserved.mutated_state(), None);
    assert_eq!(
        NativePrincipalRole::Human.policy_principal_kind(),
        Some(SVC_PRINCIPAL_HUMAN_CLI)
    );
    assert_eq!(
        NativePrincipalRole::AiAgent.policy_principal_kind(),
        Some(SVC_PRINCIPAL_AI_AGENT)
    );
    // UserApp & Automation carry dedicated distinct principal kinds (5, 6), NEVER silently
    // aliasing DAEMON_USER (2) or KERNEL_SERVICE (4), and still fail closed unless configured.
    assert_eq!(
        NativePrincipalRole::UserApp.policy_principal_kind(),
        Some(SVC_PRINCIPAL_USER_APP)
    );
    assert_eq!(
        NativePrincipalRole::Automation.policy_principal_kind(),
        Some(SVC_PRINCIPAL_AUTOMATION)
    );
    assert_ne!(SVC_PRINCIPAL_USER_APP, SVC_PRINCIPAL_DAEMON_USER);
    assert_ne!(SVC_PRINCIPAL_AUTOMATION, SVC_PRINCIPAL_KERNEL_SERVICE);

    // Phase 1 ABI primitives: FastIpcCapCallV2, CallScopedLeaseV2, RescueFrameV2, single-pass SipHash-128.
    let fast = os_abi::FastIpcCapCallV2 {
        magic: ABI_FAST_IPC_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        cap_slot: 1,
        cap_generation: 1,
        required_rights: KERN_CAP_RIGHT_READ,
        domain_id: DOMAIN_STORAGE,
        object_kind: KERN_OBJ_DEVICE,
        operation_id: OP_STORAGE_LIST,
        budget_charge_bytes: 0,
        request_id: 7,
        words: [1, 2, 3],
    };
    assert_eq!(fast.validate(), Ok(()));
    let lease = os_abi::CallScopedLeaseV2 {
        caller_domain_id: 2,
        caller_generation: 1,
        revocation_epoch: 5,
        base_vaddr: 0x10_0000,
        len: 4096,
        flags: os_abi::LEASE_FLAG_READ | os_abi::LEASE_FLAG_WRITE,
        reserved: 0,
        cap_slot: 3,
        cap_generation: 1,
    };
    assert_eq!(lease.validate(), Ok(()));
    assert_eq!(lease.checked_window(128, 64, true), Ok(0x10_0080));
    assert_eq!(
        lease.checked_window(4096, 1, false),
        Err(KernelErrorCode::InvalidLength)
    );
    assert!(!lease.is_live(2, 5));
    assert!(!lease.is_live(1, 6));
    let rframe = os_abi::RescueFrameV2::from_payload(1, os_abi::RescueOpcode::InspectHealth, b"ok");
    assert!(rframe.is_ok());
    if let Ok(frame) = rframe {
        let mut wire = [0u8; 64];
        let enc = frame.encode_into(&mut wire);
        assert_eq!(enc, Ok(18));
        assert_eq!(os_abi::RescueFrameV2::decode_from(&wire[..18]), Ok(frame));
        wire[13] ^= 0xFF;
        assert_eq!(
            os_abi::RescueFrameV2::decode_from(&wire[..18]),
            Err(KernelErrorCode::InvalidCrc)
        );
    }
    let key_a = [0x11u8; 32];
    let key_b = [0x12u8; 32];
    assert_ne!(
        os_abi::siphash24_128(&key_a, b"audit-record"),
        os_abi::siphash24_128(&key_b, b"audit-record")
    );

    // Slice-by-4 Castagnoli CRC32C standard check vector ("123456789" -> 0xE3069283).
    assert_eq!(os_abi::codec::crc32c_abi(b"123456789"), 0xE306_9283);
    // Single-pass dispatch TLV metadata parser matches individual readers.
    if let Ok(n) = encoded_len {
        let meta = os_abi::bus_payload::parse_dispatch_tlv_meta(&tlv[..n]);
        assert_eq!(
            meta,
            Ok(os_abi::bus_payload::DispatchTlvMeta {
                tool_id: Some(OP_STORAGE_WRITE_NEW_VERSION),
                op_mode: Some(SVC_OP_MODE_PREVIEW),
                approval_id: Some(99),
            })
        );
    }
    // Single-block fast-path domain_hash matches incremental Sha256 bit-for-bit.
    let mut manual = os_abi::crypto::Sha256::new();
    manual.update(b"RING0_URI_V2");
    manual.update(&[0u8]);
    manual.update(b"kern.storage://pool/doc42");
    assert_eq!(
        os_abi::crypto::domain_hash(b"RING0_URI_V2", b"kern.storage://pool/doc42"),
        manual.finalize()
    );
}

#[test]
fn trace6_and_7_boot_handoff_memmap_acpi_uefi_and_elf_wx_contracts() {
    // 1. Memory map normalizer clips physical page 0 instead of exposing null-page RAM.
    let mut raw0 = MemoryMapEntryV2 {
        base_phys: 0,
        len_bytes: 0x10_0000,
        mem_type: KERN_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    raw0 = MemoryMapEntryV2::from_le_bytes(&raw0.to_le_bytes());
    let mut raw1 = MemoryMapEntryV2 {
        base_phys: 0x20_0000,
        len_bytes: 0x10_0000,
        mem_type: KERN_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    raw1 = MemoryMapEntryV2::from_le_bytes(&raw1.to_le_bytes());
    let mut normalized = [raw1; 4];
    let n = normalize_memory_map(&[raw1, raw0], &mut normalized);
    assert_eq!(n, Ok(2));
    assert_eq!(normalized[0].base_phys, BOOT_NULL_PAGE_BYTES);
    assert_eq!(normalized[0].len_bytes, 0x10_0000 - BOOT_NULL_PAGE_BYTES);
    assert_eq!(normalized[1].base_phys, 0x20_0000);

    // Overlapping memory map entries fail closed.
    let mut overlap = MemoryMapEntryV2 {
        base_phys: 0x08_0000,
        len_bytes: 0x10_0000,
        mem_type: KERN_MEM_TYPE_RESERVED,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    overlap = MemoryMapEntryV2::from_le_bytes(&overlap.to_le_bytes());
    assert_eq!(
        normalize_memory_map(&[raw0, overlap], &mut normalized),
        Err(KernelErrorCode::InvalidField)
    );

    // Boot info pointer coverage against normalized memory map.
    let mut boot = KernelBootInfoV2 {
        magic: ABI_BOOT_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        page_shift: ABI_PAGE_SHIFT_4K,
        hw_caps_flags: 0,
        reserved0: 0,
        mem_map_entries: 2,
        mem_map_phys_addr: 0x1000,
        boot_ring_table_phys: 0x2000,
        root_cnode_phys: 0x3000,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_or_dtb_phys: 0x8000,
        boot_epoch_secs: 1_000,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x9000,
        hw_topology_phys: 0xA000,
        root_cnode_slot_count: 16,
        root_cnode_radix_bits: 4,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0x22; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntryV2>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTableV2>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0xB000,
        kernel_cmd_ring_len: 64,
        reserved2: 0,
        framebuffer_desc_phys: 0,
        init_bundle_phys: 0,
        init_bundle_len: 0,
        reserved3_tail: [0; 12],
        header_crc32c: 0,
        reserved4: 0,
    };
    let braw = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&braw[..184]);
    assert_eq!(
        validate_boot_info_with_memmap(&boot, &normalized[..2]),
        Ok(())
    );
    // Uncovered physical pointer fails closed.
    boot.firmware_attest_phys = 0x50_0000;
    let braw2 = boot.to_le_bytes();
    boot.header_crc32c = crc32c_abi(&braw2[..184]);
    assert_eq!(
        validate_boot_info_with_memmap(&boot, &normalized[..2]),
        Err(KernelErrorCode::InvalidField)
    );

    // 2. ACPI RSDP v2 and SDT table (XSDT/MADT/MCFG/DMAR) checksum & bounds validation.
    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&0x20_0000u64.to_le_bytes());
    let v1_sum = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[8] = 0u8.wrapping_sub(v1_sum);
    let v2_sum = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[32] = 0u8.wrapping_sub(v2_sum);
    assert_eq!(validate_acpi_rsdp_v2(&rsdp), Ok(0x20_0000));
    rsdp[25] ^= 1;
    assert_eq!(
        validate_acpi_rsdp_v2(&rsdp),
        Err(KernelErrorCode::InvalidCrc)
    );

    let mut dmar = [0u8; 48];
    dmar[0..4].copy_from_slice(b"DMAR");
    dmar[4..8].copy_from_slice(&48u32.to_le_bytes());
    let dsum = dmar.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    dmar[9] = 0u8.wrapping_sub(dsum);
    assert_eq!(validate_acpi_sdt_table(&dmar, b"DMAR"), Ok(48));
    dmar[10] ^= 0xFF;
    assert_eq!(
        validate_acpi_sdt_table(&dmar, b"DMAR"),
        Err(KernelErrorCode::InvalidCrc)
    );

    // 3. UEFI ExitBootServices MapKey retry state machine.
    let mut uefi = UefiExitBootServicesMachine::new(2);
    assert_eq!(
        uefi.try_exit_boot_services(1, 1),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(uefi.record_memory_map(10), Ok(()));
    assert_eq!(
        uefi.try_exit_boot_services(10, 11),
        Err(KernelErrorCode::StalePolicyEpoch)
    );
    assert_eq!(uefi.state(), UefiExitState::BootServicesActive);
    assert_eq!(uefi.record_memory_map(11), Ok(()));
    assert_eq!(uefi.try_exit_boot_services(11, 11), Ok(()));
    assert_eq!(uefi.state(), UefiExitState::ExitedToKernel);
    assert_eq!(
        uefi.record_memory_map(12),
        Err(KernelErrorCode::InvalidRequest)
    );

    // 4. ELF PT_LOAD W^X and stack guard validation.
    let good_segs = [
        ElfSegmentDesc {
            vaddr: 0xFFFF_8000_0010_0000,
            mem_len: 0x2000,
            file_len: 0x2000,
            flags: ELF_PF_R | ELF_PF_X,
        },
        ElfSegmentDesc {
            vaddr: 0xFFFF_8000_0010_4000,
            mem_len: 0x2000,
            file_len: 0x1000,
            flags: ELF_PF_R | ELF_PF_W,
        },
    ];
    assert_eq!(validate_elf_wx_segments(&good_segs, 4096), Ok(()));
    assert_eq!(
        validate_elf_wx_segments(&good_segs, 0),
        Err(KernelErrorCode::InvalidField)
    );
    let wx_seg = [ElfSegmentDesc {
        vaddr: 0xFFFF_8000_0010_0000,
        mem_len: 0x1000,
        file_len: 0x1000,
        flags: ELF_PF_R | ELF_PF_W | ELF_PF_X,
    }];
    assert_eq!(
        validate_elf_wx_segments(&wx_seg, 4096),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn shm_ring_shadow_head_tail_fast_path_and_quarantine_fail_closed() {
    use core::sync::atomic::Ordering;
    let ring = ShmRingHeaderV2::new(4, 256, 1024);
    assert_eq!(ring.validate(), Ok(()));
    assert_eq!(ring.try_acquire_consume_slot(), None);
    // Produce 4 slots without touching consumer line until full.
    for i in 0..4u64 {
        assert_eq!(ring.try_acquire_produce_slot(), Some((i, (i as usize) & 3)));
        ring.publish_head(i + 1);
    }
    // 5th produce fails closed (full).
    assert_eq!(ring.try_acquire_produce_slot(), None);
    // Consumer refreshes shadow head once and consumes all 4 slots.
    for i in 0..4u64 {
        assert_eq!(ring.try_acquire_consume_slot(), Some((i, (i as usize) & 3)));
        ring.publish_tail(i + 1);
    }
    assert_eq!(ring.try_acquire_consume_slot(), None);
    // Producer refreshes cached_consumer_seq from consumer tail and resumes.
    assert_eq!(ring.try_acquire_produce_slot(), Some((4, 0)));
    assert_eq!(ring.producer.cached_consumer_seq.load(Ordering::Relaxed), 4);
    ring.publish_head(5);
    // Poisoning quarantines consumer immediately and blocks consumption until recovered.
    ring.mark_poisoned(4, 5);
    assert_eq!(ring.try_acquire_consume_slot(), None);
    assert_eq!(ring.recover_consumer(), Ok(()));
    assert_eq!(ring.try_acquire_consume_slot(), None);
    // Fill again and quarantine -> producer sees quarantined state on refresh and fails closed.
    for i in 5..9u64 {
        assert_eq!(ring.try_acquire_produce_slot(), Some((i, (i as usize) & 3)));
        ring.publish_head(i + 1);
    }
    ring.mark_poisoned(5, 6);
    assert_eq!(ring.try_acquire_produce_slot(), None);
}

#[test]
fn siphash_words10_and_rfc6962_direct_sha256_match_reference() {
    use os_abi::audit::{MacAuditEntry, siphash_derive_keys, siphash24_128, siphash24_128_words10};
    use os_abi::crypto::{SHA256_EMPTY, sha256, sha256_rfc6962_leaf_96, sha256_rfc6962_node};

    assert_eq!(SHA256_EMPTY, sha256(b""));
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(9));
    let (k0, k1) = siphash_derive_keys(&key);
    for round in 0..8u64 {
        let entry = MacAuditEntry {
            seq: 1 + round * 17,
            policy_epoch: 0x100 + round,
            tool_id: 0xDEAD_0000 + round as u32,
            domain_id: (round as u16) + 3,
            error_code: (round as u16) * 5,
            decision: (round & 1) as u8,
            reserved: [0, 1, 2, 3, 4, 5, 6],
            args_sha256_prefix: core::array::from_fn(|j| (j as u8).wrapping_add(round as u8)),
            uri_sha256_prefix: core::array::from_fn(|j| (j as u8).wrapping_mul(3) ^ (round as u8)),
            prev_mac: core::array::from_fn(|j| {
                0xA0u8.wrapping_add(j as u8).wrapping_add(round as u8)
            }),
            mac: [0x55; 16],
        };
        let raw80 = entry.serialize_mac_input();
        assert_eq!(
            siphash24_128_words10(k0, k1, entry.to_mac_words10()),
            siphash24_128(&key, &raw80)
        );
        let mut raw96 = [0u8; 96];
        raw96[..80].copy_from_slice(&raw80);
        raw96[80..96].copy_from_slice(&entry.mac);
        let mut leaf_buf = [0u8; 97];
        leaf_buf[0] = 0x00;
        leaf_buf[1..].copy_from_slice(&raw96);
        assert_eq!(sha256_rfc6962_leaf_96(&raw96), sha256(&leaf_buf));
    }
    let left = sha256(b"node-left");
    let right = sha256(b"node-right");
    let mut node_buf = [0u8; 65];
    node_buf[0] = 0x01;
    node_buf[1..33].copy_from_slice(&left);
    node_buf[33..65].copy_from_slice(&right);
    assert_eq!(sha256_rfc6962_node(&left, &right), sha256(&node_buf));
}

#[test]
fn lockfree_seqlock_and_atomic_bit_pool_contracts() {
    use os_abi::lockfree::{AtomicBitPool64, SeqLockWords};

    let pool = AtomicBitPool64::new_all_free(8);
    assert_eq!(pool.capacity(), 8);
    assert_eq!(pool.free_count(), 8);
    let mut claimed = [0usize; 8];
    for slot in &mut claimed {
        let Some(idx) = pool.try_claim() else {
            std::process::exit(101);
        };
        *slot = idx;
    }
    assert_eq!(claimed, [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(pool.try_claim(), None);
    assert!(!pool.try_claim_specific(3));
    assert!(pool.release(3));
    assert!(!pool.release(3)); // double-free fails closed
    assert!(pool.try_claim_specific(3));
    assert!(!pool.release(9));

    let sl = SeqLockWords::new([10, 20, 30, 40]);
    assert_eq!(sl.try_read_consistent(), Some(([10, 20, 30, 40], 0)));
    sl.write(&[100, 200, 300, 400]);
    assert_eq!(sl.read_bounded(4), Some(([100, 200, 300, 400], 2)));
}

#[test]
fn bitset_pool_const_fsm_topology_thread_and_service_channel_contracts() {
    // 1. GenSlotPool64 zero-ABA permanent retirement + BitSet4096 O(1) allocation.
    assert_eq!(valid_mask_u64(0), 0);
    assert_eq!(valid_mask_u64(8), 0xFF);
    assert_eq!(valid_mask_u64(64), u64::MAX);
    let mut pool: GenSlotPool64<4> = GenSlotPool64::new();
    let Ok(h0) = pool.alloc() else {
        std::process::exit(101);
    };
    assert_eq!(pool.resolve(h0), Ok(0));
    assert_eq!(pool.set_generation_for_audit(0, u32::MAX), Ok(()));
    let max_h = GenHandle::new(0, u32::MAX);
    assert_eq!(pool.free(max_h), Ok(0));
    assert_eq!(pool.retired_mask(), 1);
    assert_eq!(pool.resolve(max_h), Err(KernelErrorCode::CapRetired));

    let mut bs = BitSet4096::new_filled(130);
    assert_eq!(bs.count_ones(), 130);
    assert_eq!(bs.pop_first(), Some(0));
    assert!(!bs.contains(0));
    assert!(bs.contains(129));
    assert!(!bs.contains(130));
    assert!(bs.set(4095));
    assert_eq!(bs.count_ones(), 130);

    // 2. ConstFsm transition & terminal absorption checks.
    assert!(THREAD_FSM.can_transition(ThreadStateV2::Free as u8, ThreadStateV2::Ready as u8));
    assert!(!THREAD_FSM.can_transition(ThreadStateV2::Free as u8, ThreadStateV2::Running as u8));
    assert!(THREAD_FSM.is_terminal(ThreadStateV2::Retired as u8));
    assert!(APPROVAL_FSM.is_terminal(SVC_APPROVAL_CONSUMED));
    assert!(!APPROVAL_FSM.can_transition(SVC_APPROVAL_CONSUMED, SVC_APPROVAL_APPROVED));
    assert!(SERVICE_FSM.can_transition(
        ServiceStateV2::Starting as u8,
        ServiceStateV2::Running as u8
    ));

    // 3. Hybrid CoreTopologyTable + HwTopologyDescV2 single-pass CRC.
    let mut topo: CoreTopologyTable<16> = CoreTopologyTable::new();
    assert_eq!(
        topo.register_core(CpuCoreDescV2 {
            logical_id: 0,
            flags: CPU_CORE_FLAG_ONLINE,
            hw_cpu_id: 0,
            core_class: CpuCoreClass::Performance as u8,
            smt_rank: 0,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: 1024,
            efficiency_1024: 800,
        }),
        Ok(())
    );
    assert_eq!(
        topo.register_core(CpuCoreDescV2 {
            logical_id: 4,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: 8,
            core_class: CpuCoreClass::Efficiency as u8,
            smt_rank: 0,
            llc_cluster_id: 1,
            numa_node_id: 0,
            capacity_1024: 640,
            efficiency_1024: 1024,
        }),
        Ok(())
    );
    assert!(topo.is_heterogeneous());
    assert_eq!(topo.p_core_mask(), 1);
    assert_eq!(topo.e_core_mask(), 1 << 4);
    assert_eq!(topo.core_capacity_1024(4), 640);

    let hw = HwTopologyDescV2 {
        magic: ABI_HW_TOPO_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        cpu_count: 16,
        p_core_count: 8,
        hw_caps_flags: KERN_HW_CAP_IOMMU | KERN_HW_CAP_HYBRID,
        base_freq_khz: 3_200_000,
        total_ram_bytes: 16 << 30,
        iommu_count: 1,
        e_core_count: 8,
        lpe_core_count: 0,
        llc_cluster_count: 2,
        numa_node_count: 1,
        crc32c: 0,
        reserved0: 0,
        cpu_table_phys: 0x20_0000,
        reserved1: 0,
    }
    .seal();
    assert_eq!(hw.validate(), Ok(()));
    let mut bad_hw = hw;
    bad_hw.cpu_table_phys ^= 0x1000;
    assert_eq!(bad_hw.validate(), Err(KernelErrorCode::InvalidCrc));

    // 4. ThreadSpawnDescV2 & ServiceChannelDescV2 validation.
    let ts = ThreadSpawnDescV2 {
        entry_rip: 0x40_1000,
        stack_top: 0x80_0000,
        tls_fs_base: 0x90_0000,
        affinity_mask: 0xF,
        owner_gen: 1,
        slice_ticks: 10,
        owner_pid: 0,
        home_sc_idx: 0,
        prio: 10,
        nice_idx: 20,
        placement_class: TaskPlacementClass::InteractiveForeground as u8,
        sched_band: SchedBandV2::FairEevdf as u8,
        home_cpu: 0,
        flags: 0,
        reserved0: 0,
        ipc_buffer_vaddr: 0xA0_0000,
        reserved1: 0,
    };
    assert_eq!(ts.validate(), Ok(()));

    let sc = ServiceChannelDescV2 {
        magic: ABI_SERVICE_CHANNEL_MAGIC,
        abi_version: ABI_VERSION,
        flags: SERVICE_CHAN_FLAG_MUTATING | SERVICE_CHAN_FLAG_FIXED_BUF,
        service_id: 1,
        domain_id: u32::from(DOMAIN_STORAGE),
        generation: 1,
        endpoint_gen: 1,
        preauth_lane_gen: 1,
        sq_shm_region_id: 10,
        cq_shm_region_id: 11,
        endpoint_slot: 1,
        preauth_lane_id: 0,
        fixed_buf_base_slot: 0,
        fixed_buf_count: 4,
        placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
        state: ServiceStateV2::Running as u8,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
    }
    .seal();
    assert_eq!(sc.validate(), Ok(()));
    assert_eq!(ServiceChannelDescV2::from_le_bytes(&sc.to_le_bytes()), sc);
    assert_eq!(
        pack_u64_pair(0x0102_0304_0506_0708, 0x1112_1314_1516_1718)[0],
        0x08
    );
}
