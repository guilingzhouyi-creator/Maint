//! Strict ABI v2 layout, round-trip, and CRC/tamper contract tests.

use os_abi::*;

fn sample_policy() -> Option<StaticPolicyDesc> {
    let mut p = StaticPolicyDesc::zeroed();
    p.profile_id_len = 12;
    p.profile_id[..12].copy_from_slice(b"strict-ring0");
    p.protected_count = 1;
    let uri = CanonicalUri::from_raw("kern.gov://policy").ok()?;
    p.protected_uri_prefixes[0] = StaticUriPrefix::from_canonical(&uri).ok()?;
    p.allowed_count = 1;
    let ctl = CanonicalUri::from_raw("kern.gov://policy/ctl").ok()?;
    p.allowed_mutation_prefixes[0] = StaticUriPrefix::from_canonical(&ctl).ok()?;
    p.ceiling_count = 1;
    p.ceilings[0] = PrincipalCeiling {
        kind: SVC_PRINCIPAL_AI_AGENT,
        max_tier: SVC_TIER_T2_ELEVATED,
        require_elicitation_for_t2: 1,
        allow_subprocesses: 0,
        max_targets: 4,
        max_bytes: 4096,
        max_deletes: 1,
        max_subprocesses: 0,
        reserved: 0,
    };
    p.binding_count = 1;
    let prov = CanonicalUri::from_raw("kern.gov://").ok()?;
    p.bindings[0] = StaticNamespaceBinding {
        mount_prefix: StaticUriPrefix::from_canonical(&uri).ok()?,
        provider_scheme: StaticUriPrefix::from_canonical(&prov).ok()?,
        target_root: StaticUriPrefix::empty(),
        read_only: 0,
        flags: 0,
        reserved: 0,
    };
    p.seal();
    Some(p)
}

#[test]
fn v2_descriptor_sizes_and_alignments_are_locked() {
    assert_eq!(core::mem::size_of::<MemoryMapEntry>(), 48);
    assert_eq!(core::mem::size_of::<BootRingTable>(), 32);
    assert_eq!(core::mem::size_of::<BootCNodeDesc>(), 32);
    assert_eq!(core::mem::size_of::<FirmwareAttest>(), 128);
    assert_eq!(core::mem::size_of::<HwTopologyDesc>(), 64);
    assert_eq!(core::mem::size_of::<KernelBootInfo>(), 192);
    assert_eq!(core::mem::align_of::<KernelBootInfo>(), 8);

    assert_eq!(core::mem::size_of::<CapSlotDesc>(), 128);
    assert_eq!(core::mem::size_of::<UntypedDesc>(), 64);
    assert_eq!(core::mem::size_of::<PageGrantDesc>(), 128);
    assert_eq!(core::mem::size_of::<DmaSgEntry>(), 64);
    assert_eq!(core::mem::size_of::<IommuMapDesc>(), 64);
    assert_eq!(core::mem::size_of::<NvmeFdpZoneDesc>(), 64);
    assert_eq!(core::mem::size_of::<NvmeQueueCapDesc>(), 64);
    assert_eq!(core::mem::size_of::<ZnsObjectZoneHint>(), 32);

    assert_eq!(core::mem::size_of::<BudgetContextDesc>(), 128);
    assert_eq!(core::mem::size_of::<NativeRequest>(), 896);
    assert_eq!(core::mem::size_of::<NativeReply>(), 576);

    assert_eq!(core::mem::size_of::<BusFrameHeader>(), 64);
    assert_eq!(core::mem::size_of::<OperationManifest>(), 64);
    assert_eq!(core::mem::align_of::<OperationManifest>(), 8);
    assert_eq!(core::mem::size_of::<CapTransferDesc>(), 32);
    assert_eq!(core::mem::size_of::<BusReplyHeader>(), 64);
    assert_eq!(core::mem::size_of::<ElicitationRespondPayload>(), 184);

    assert_eq!(core::mem::size_of::<ShmRingHeader>(), 192);
    assert_eq!(core::mem::align_of::<ShmRingHeader>(), 64);
    assert_eq!(core::mem::size_of::<ShmFrameSlotHeader>(), 32);

    assert_eq!(core::mem::size_of::<GlobalObjectRef>(), 64);
    assert_eq!(core::mem::size_of::<DiagFrame>(), 64);
    assert_eq!(core::mem::size_of::<EndpointDesc>(), 64);
    assert_eq!(core::mem::size_of::<NotificationDesc>(), 64);
    assert_eq!(core::mem::size_of::<ReplyDesc>(), 64);
    assert_eq!(core::mem::size_of::<IpcBufferDesc>(), 64);
    assert_eq!(core::mem::size_of::<FaultFrame>(), 64);

    assert_eq!(core::mem::size_of::<StaticUriPrefix>(), 66);
    assert_eq!(core::mem::size_of::<PrincipalCeiling>(), 40);
    assert_eq!(core::mem::size_of::<StaticNamespaceBinding>(), 202);
    assert_eq!(
        core::mem::size_of::<StaticPolicyDesc>(),
        SVC_POLICY_DESC_BYTES
    );
}

#[test]
fn static_policy_roundtrip_and_validation() {
    let p_opt = sample_policy();
    assert!(p_opt.is_some());
    let Some(policy) = p_opt else {
        return;
    };
    assert_eq!(policy.validate(), Ok(()));
    let bytes = policy.to_le_bytes();
    let decoded = StaticPolicyDesc::from_le_bytes(&bytes);
    assert_eq!(decoded, policy);
    assert_eq!(decoded.validate(), Ok(()));
    assert_eq!(policy.compute_policy_sha256(), policy.policy_sha256);
}

#[test]
fn mcp_bus_header_crc_tamper_is_rejected() {
    let hdr = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: BUS_OP_PING,
        flags: 0,
        schema_id: ABI_SCHEMA_ID_NONE,
        domain_id: 1,
        reserved0: 0,
        session_badge: 7,
        request_id: 9,
        policy_epoch: 1,
        budget_epoch: 1,
        payload_len: 4,
        cap_slots_count: 0,
        reserved1: 0,
        payload_crc32c: crc32c_abi(b"ping"),
        header_crc32c: 0,
    };
    assert_eq!(hdr.validate_header(), Err(KernelErrorCode::InvalidCrc));
    let mut bytes = hdr.to_le_bytes();
    let parsed = BusFrameHeader::from_le_bytes(&bytes);
    assert_eq!(parsed.validate_header(), Ok(()));
    bytes[16] ^= 0x01;
    let tampered = BusFrameHeader::from_le_bytes(&bytes);
    assert_eq!(tampered.validate_header(), Err(KernelErrorCode::InvalidCrc));
}

#[test]
fn capability_and_dma_roundtrip() {
    let cap = CapSlotDesc {
        magic: ABI_CAP_SLOT_MAGIC,
        abi_version: ABI_VERSION,
        cap_kind: KERN_OBJ_FRAME,
        cap_id: 1,
        generation: 1,
        owner_domain_id: 1,
        rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_MAP,
        flags: KERN_CAP_FLAG_LIVE,
        reserved0: 0,
        parent_cap_id: 0,
        parent_generation: 0,
        reserved1: 0,
        revocation_epoch: 1,
        object_ref: 42,
        len_bytes: 4096,
        badge: 5,
        uri_sha256_prefix: 0,
        reserved2: [0u8; 44],
        slot_crc32c: 0,
    };
    let bytes = cap.to_le_bytes();
    let decoded = CapSlotDesc::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));
    assert!(decoded.is_live());

    let dma = DmaSgEntry {
        magic: ABI_DMA_SG_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        iommu_domain_cap_id: 1,
        iommu_domain_cap_generation: 1,
        frame_cap_id: 2,
        frame_cap_generation: 1,
        iova: 0x1000,
        byte_len: 4096,
        pcie_bdf: 0x0100,
        reserved0: 0,
        perms: KERN_PAGE_PERM_READ,
        direction: 0,
        reserved1: [0; 2],
        reserved2: 0,
        crc32c: 0,
        reserved3: 0,
    };
    let bytes = dma.to_le_bytes();
    let decoded = DmaSgEntry::from_le_bytes(&bytes);
    assert_eq!(decoded.validate(), Ok(()));
}

#[test]
fn budget_context_and_native_request_roundtrip() {
    let mut b = BudgetContextDesc {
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
        max_targets: 16,
        max_bytes: 8192,
        max_deletes: 2,
        max_subprocesses: 0,
        reserved1: 0,
        time_quota_ticks: 600,
        consumed_targets: 1,
        consumed_bytes: 64,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        reserved2: 0,
        reserved3: 0,
        crc32c: 0,
        reserved4: 0,
    };
    let bytes = b.to_le_bytes();
    b = BudgetContextDesc::from_le_bytes(&bytes);
    assert_eq!(b.validate(), Ok(()));

    let mut nvme_bad = NvmeFdpZoneDesc {
        magic: ABI_NVME_FDP_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        nsid: 1,
        zone_id: 1,
        zone_size_bytes: 4096,
        block_size_bytes: 4096,
        placement_handle: 1,
        reclaim_group_id: 1,
        capacity_blocks: u64::MAX,
        reserved0: 0,
        reserved1: 0,
        crc32c: 0,
        reserved2: 0,
    };
    let nvme_bytes = nvme_bad.to_le_bytes();
    nvme_bad = NvmeFdpZoneDesc::from_le_bytes(&nvme_bytes);
    assert_eq!(nvme_bad.validate(), Err(KernelErrorCode::InvalidLength));
}

#[test]
fn boot_and_shm_header_validate() {
    let mmap0 = MemoryMapEntry {
        base_phys: 0x1000,
        len_bytes: 0x10000,
        mem_type: KERN_MEM_TYPE_USABLE,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0; 24],
    };
    let mmap = MemoryMapEntry::from_le_bytes(&mmap0.to_le_bytes());
    assert_eq!(mmap.validate(), Ok(()));

    let ring0 = BootRingTable {
        ring_table_phys: 0x2000,
        ring_count: 2,
        slot_bytes: 64,
        flags: 0,
        reserved0: 0,
        crc32c: 0,
        reserved_pad0: 0,
        reserved1: 0,
    };
    let ring = BootRingTable::from_le_bytes(&ring0.to_le_bytes());
    assert_eq!(ring.validate(), Ok(()));

    let cnode0 = BootCNodeDesc {
        root_cnode_phys: 0x3000,
        radix_bits: 5,
        guard_bits: 0,
        reserved0: 0,
        slot_count: 32,
        flags: 0,
        reserved1: 0,
        crc32c: 0,
        reserved2: 0,
    };
    let cnode = BootCNodeDesc::from_le_bytes(&cnode0.to_le_bytes());
    assert_eq!(cnode.validate(), Ok(()));

    let shm = ShmRingHeader::new(4, 256, 1024);
    assert_eq!(shm.validate(), Ok(()));
    let slot = ShmFrameSlotHeader {
        seq: 1,
        payload_len: 64,
        payload_crc32c: crc32c_abi(b"payload"),
        flags: ABI_SHM_SLOT_FLAG_BUS,
        frame_kind: ABI_FRAME_KIND_BUS,
        reserved0: 0,
        reserved1: 0,
    };
    assert_eq!(slot.validate(256), Ok(()));
}
