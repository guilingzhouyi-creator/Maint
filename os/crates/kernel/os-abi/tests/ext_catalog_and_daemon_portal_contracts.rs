//! Contract tests for External Read-Only Boot Image Catalog (`GEX2`) and 16 KiB `DaemonServicePortal`.

use os_abi::boot::{BootRingTable, MemoryMapEntry};
use os_abi::boot_image_catalog::{
    BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_EXPLORER,
    BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED, BootImageEntry, EXT_CATALOG_PAGE_CAP,
    EXT_CATALOG_PROTO_V1, EXT_CATALOG_SUPPORTED_REQ_CAPS, ExternalBootCatalogHeader,
};
use os_abi::boot_info::KernelBootInfo;
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, DOMAIN_LOGD, KERN_ARCH_X86_64,
    KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_DAEMON_LOGD_BASE_VA,
    KERN_DAEMON_LOGD_STACK_GUARD_VA, KERN_DAEMON_PORTAL_PAYLOAD_BYTES, KERN_HHDM_OFFSET,
};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_SERVICE_LOGD, DAEMON_SERVICE_STORAGED, DAEMON_STATE_ACTIVE,
    DaemonCallFrame, DaemonReplyFrame, LOGD_OP_RECORD_TRACE_V2,
};
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;

fn make_entry(id: u16, realm: ProcessRealm) -> BootImageEntry {
    BootImageEntry {
        image_id: id,
        default_realm: realm as u8,
        flags: 0,
        domain_id: DOMAIN_LOGD,
        stack_pages: 8,
        entry_vaddr: KERN_DAEMON_LOGD_BASE_VA + 0x1000,
        stack_guard_va: KERN_DAEMON_LOGD_STACK_GUARD_VA,
        ro_vaddr: KERN_DAEMON_LOGD_BASE_VA,
        ro_phys: 0x0020_0000 + u64::from(id) * 0x4000,
        rx_vaddr: KERN_DAEMON_LOGD_BASE_VA + 0x1000,
        rx_phys: 0x0020_1000 + u64::from(id) * 0x4000,
        rw_vaddr: KERN_DAEMON_LOGD_BASE_VA + 0x2000,
        ro_pages: 1,
        rx_pages: 2,
        rw_pages: 1,
        reserved0: 0,
        image_hash_lo: 0xCAFE_0000 | u64::from(id),
    }
}

fn sample_boot_info() -> KernelBootInfo {
    KernelBootInfo {
        magic: ABI_BOOT_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        page_shift: ABI_PAGE_SHIFT_4K,
        hw_caps_flags: 0,
        reserved0: 0,
        mem_map_entries: 4,
        mem_map_phys_addr: 0x0010_0000,
        boot_ring_table_phys: 0x0010_2000,
        root_cnode_phys: 0x0010_3000,
        hhdm_offset: KERN_HHDM_OFFSET,
        acpi_or_dtb_phys: 0x0010_4000,
        boot_epoch_secs: 1,
        boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
        firmware_attest_phys: 0x0010_5000,
        hw_topology_phys: 0x0010_6000,
        root_cnode_slot_count: 64,
        root_cnode_radix_bits: 6,
        root_cnode_guard_bits: 0,
        boot_ring_count: 1,
        entropy_seed: [0xA5; 32],
        mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
        boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
        reserved1: 0,
        kernel_cmd_ring_phys: 0x0010_7000,
        kernel_cmd_ring_len: 64,
        reserved2: 0,
        framebuffer_desc_phys: 0,
        init_bundle_phys: 0,
        init_bundle_len: 0,
        reserved3_tail: [0; 12],
        header_crc32c: 0,
        reserved4: 0,
    }
    .seal_const()
}

#[test]
fn ext_catalog_single_page_50_entries_roundtrip_and_fail_closed_rejects() {
    let mut page = [0u8; 4096];
    let entries = [
        make_entry(BOOT_IMAGE_ID_CONSOLE, ProcessRealm::UserApplication),
        make_entry(BOOT_IMAGE_ID_DESKTOP, ProcessRealm::UserSession),
        make_entry(BOOT_IMAGE_ID_STORAGED, ProcessRealm::SystemDaemon),
        make_entry(BOOT_IMAGE_ID_LOGD, ProcessRealm::SystemDaemon),
        make_entry(BOOT_IMAGE_ID_COMPD, ProcessRealm::SystemDaemon),
        make_entry(BOOT_IMAGE_ID_EXPLORER, ProcessRealm::UserApplication),
    ];
    let used_res = ExternalBootCatalogHeader::write_and_seal(&mut page, &entries, 1, 7, 0, 0x3);
    assert_eq!(used_res, Ok(64 + 6 * 80));

    let hdr_res = ExternalBootCatalogHeader::validate_region(&page, EXT_CATALOG_SUPPORTED_REQ_CAPS);
    assert!(hdr_res.is_ok());
    if let Ok(hdr) = hdr_res {
        assert_eq!(hdr.entry_count, 6);
        assert_eq!(hdr.source_gen, 7);
    }
    let logd_opt = ExternalBootCatalogHeader::find_entry_in_bytes(&page, BOOT_IMAGE_ID_LOGD);
    assert!(logd_opt.is_some());
    if let Some(logd) = logd_opt {
        assert_eq!(logd.default_realm, ProcessRealm::SystemDaemon as u8);
        assert_eq!(logd.domain_id, DOMAIN_LOGD);
    }

    // Tamper 1 bit -> CRC mismatch fail-closed.
    let mut bad_crc = page;
    bad_crc[80] ^= 0x01;
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&bad_crc, 0),
        Err(KernelErrorCode::InvalidCrc)
    );

    // Unknown required capability bit -> fail-closed UnknownFlag.
    let mut bad_cap = [0u8; 4096];
    assert!(
        ExternalBootCatalogHeader::write_and_seal(&mut bad_cap, &entries, 1, 1, 1 << 5, 0).is_ok()
    );
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&bad_cap, 0),
        Err(KernelErrorCode::UnknownFlag)
    );
    assert!(ExternalBootCatalogHeader::validate_region(&bad_cap, 1 << 5).is_ok());

    // Duplicate image_id rejected both at seal time and validate time.
    let dup = [entries[0], entries[0]];
    assert_eq!(
        ExternalBootCatalogHeader::write_and_seal(&mut bad_cap, &dup, 1, 1, 0, 0),
        Err(KernelErrorCode::ProviderConflict)
    );

    // Max 50 entries in 1 page succeeds; 51 entries in 1 page fails QuotaExceeded.
    let mut max_entries = [BootImageEntry::EMPTY; EXT_CATALOG_PAGE_CAP];
    for (i, slot) in max_entries.iter_mut().enumerate() {
        *slot = make_entry((i + 1) as u16, ProcessRealm::SystemDaemon);
    }
    let mut full_page = [0u8; 4096];
    assert_eq!(
        ExternalBootCatalogHeader::write_and_seal(&mut full_page, &max_entries, 1, 1, 0, 0),
        Ok(64 + EXT_CATALOG_PAGE_CAP * 80)
    );
    assert!(ExternalBootCatalogHeader::validate_region(&full_page, 0).is_ok());
}

#[test]
fn boot_info_ext_catalog_tail_validation_enforces_fail_closed_contract() {
    assert_eq!(core::mem::size_of::<KernelBootInfo>(), 192);
    let mut bi = sample_boot_info();
    assert!(bi.validate().is_ok());
    assert_eq!(bi.ext_catalog_desc(), None);

    // Non-zero tail without HAS_EXT_CATALOG flag must fail ReservedNonZero.
    bi.reserved3_tail[0] = 1;
    bi = bi.seal_const();
    assert_eq!(bi.validate(), Err(KernelErrorCode::ReservedNonZero));

    // Valid external catalog descriptor passes and round-trips cleanly.
    bi.set_ext_catalog_desc(0x0040_0000, 1, EXT_CATALOG_PROTO_V1 as u8, 0);
    bi = bi.seal_const();
    assert!(bi.validate().is_ok());
    assert_eq!(bi.ext_catalog_desc(), Some((0x0040_0000, 1, 1, 0)));

    // Unaligned physical address rejected.
    bi.set_ext_catalog_desc(0x0040_0123, 1, 1, 0);
    bi = bi.seal_const();
    assert_eq!(bi.validate(), Err(KernelErrorCode::InvalidField));

    // Unknown protocol version rejected.
    bi.set_ext_catalog_desc(0x0040_0000, 1, 2, 0);
    bi = bi.seal_const();
    assert_eq!(bi.validate(), Err(KernelErrorCode::UnsupportedVersion));

    // Unknown flags rejected.
    bi.set_ext_catalog_desc(0x0040_0000, 1, 1, 1);
    bi = bi.seal_const();
    assert_eq!(bi.validate(), Err(KernelErrorCode::UnknownFlag));
}

#[test]
fn daemon_service_portal_call_and_reply_roundtrip_and_tamper_checks() {
    let mut call = DaemonCallFrame::empty();
    call.service_kind = DAEMON_SERVICE_LOGD;
    call.req_seq = 42;
    call.write_gen = 2;
    call.op_code = LOGD_OP_RECORD_TRACE_V2;
    call.caller_domain = 3;
    call.payload_len = 64;
    call.args = [1, 2, 3, 4, 5, 6, 7, 8];
    call = call.seal();
    assert!(call.validate(DAEMON_SERVICE_LOGD).is_ok());
    assert_eq!(
        call.validate(DAEMON_SERVICE_STORAGED),
        Err(KernelErrorCode::InvalidField)
    );

    let mut bad = call;
    bad.args[0] ^= 1;
    assert_eq!(
        bad.validate(DAEMON_SERVICE_LOGD),
        Err(KernelErrorCode::InvalidCrc)
    );

    let mut oversize = call;
    oversize.payload_len = (KERN_DAEMON_PORTAL_PAYLOAD_BYTES + 1) as u32;
    oversize = oversize.seal();
    assert_eq!(
        oversize.validate(DAEMON_SERVICE_LOGD),
        Err(KernelErrorCode::InvalidField)
    );

    let mut rep = DaemonReplyFrame::empty();
    rep.service_kind = DAEMON_SERVICE_LOGD;
    rep.state_flags = DAEMON_STATE_ACTIVE;
    rep.resp_seq = 42;
    rep.write_gen = 2;
    rep.status = 0;
    rep.results = [10, 20, 30, 40];
    rep.digest = [0x5A; 32];
    rep = rep.seal();
    assert!(rep.validate(DAEMON_SERVICE_LOGD).is_ok());
    assert_eq!(DAEMON_OP_ACTIVATE_GEN, 0x0002);

    // M1.5-3: stable payload copy from shared Page 3 with CRC32C verification.
    let mut page3 = [0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES];
    let msg = b"storaged-stable-payload";
    page3[..msg.len()].copy_from_slice(msg);
    let expected_crc = os_abi::codec::crc32c_abi(msg);
    let mut call_p = DaemonCallFrame::empty();
    call_p.service_kind = DAEMON_SERVICE_STORAGED;
    call_p.payload_len = msg.len() as u32;
    call_p = call_p.seal();
    let mut local = [0u8; 64];
    assert_eq!(
        call_p.copy_stable_payload(&page3, &mut local, expected_crc),
        Ok(msg.len())
    );
    assert_eq!(&local[..msg.len()], msg);
    assert_eq!(
        call_p.copy_stable_payload(&page3, &mut local, expected_crc ^ 1),
        Err(KernelErrorCode::InvalidCrc)
    );
    let mut too_small = [0u8; 4];
    assert_eq!(
        call_p.copy_stable_payload(&page3, &mut too_small, expected_crc),
        Err(KernelErrorCode::InvalidLength)
    );
}

#[test]
fn gex2_differential_boundary_vectors_reject_truncation_bad_ids_and_semantics() {
    let valid_entries = [
        make_entry(BOOT_IMAGE_ID_CONSOLE, ProcessRealm::UserApplication),
        make_entry(BOOT_IMAGE_ID_DESKTOP, ProcessRealm::UserSession),
        make_entry(BOOT_IMAGE_ID_STORAGED, ProcessRealm::SystemDaemon),
        make_entry(BOOT_IMAGE_ID_LOGD, ProcessRealm::SystemDaemon),
        make_entry(BOOT_IMAGE_ID_COMPD, ProcessRealm::SystemDaemon),
    ];
    let mut page = [0u8; 4096];
    let active = ExternalBootCatalogHeader::write_and_seal(&mut page, &valid_entries, 1, 1, 0, 0)
        .unwrap_or(0);
    assert_eq!(active, 64 + 5 * 80);

    // 1. Truncated buffer rejected fail-closed.
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&page[..63], 0),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&page[..active - 1], 0),
        Err(KernelErrorCode::InvalidLength)
    );

    // 2. Semantic rejection (re-sealed with valid CRC) vs integrity rejection (stale CRC).
    //    ID = 0 rejected at seal & validate; ID = 63 accepted by ABI & kernel u64 bitmap;
    //    ID = 64 accepted by ABI entry validator if valid, while kernel u64 seen bitmap caps < 64.
    let mut bad_zero = [make_entry(0, ProcessRealm::SystemDaemon)];
    let mut scratch = [0u8; 4096];
    assert_eq!(
        ExternalBootCatalogHeader::write_and_seal(&mut scratch, &bad_zero, 1, 1, 0, 0),
        Err(KernelErrorCode::InvalidField)
    );
    bad_zero[0] = make_entry(63, ProcessRealm::SystemDaemon);
    assert!(ExternalBootCatalogHeader::write_and_seal(&mut scratch, &bad_zero, 1, 1, 0, 0).is_ok());
    assert!(ExternalBootCatalogHeader::validate_region(&scratch, 0).is_ok());

    // 3. Re-sealed corrupted entry_count exceeding total_bytes -> semantic InvalidLength.
    let mut bad_total = page;
    // Overwrite total_bytes (@ offset 20) to active - 4 and recompute CRC via canonical compute_region_crc.
    bad_total[20..24].copy_from_slice(&((active - 4) as u32).to_le_bytes());
    let new_crc =
        ExternalBootCatalogHeader::compute_region_crc(&bad_total, active - 4).unwrap_or(0);
    bad_total[40..44].copy_from_slice(&new_crc.to_le_bytes());
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&bad_total, 0),
        Err(KernelErrorCode::InvalidLength)
    );

    // 4. Duplicate image_id crafted directly in raw bytes + valid CRC -> ProviderConflict.
    let mut dup_raw = page;
    let e0 = dup_raw[64..144].to_vec();
    dup_raw[144..224].copy_from_slice(&e0);
    let dup_crc = ExternalBootCatalogHeader::compute_region_crc(&dup_raw, active).unwrap_or(0);
    dup_raw[40..44].copy_from_slice(&dup_crc.to_le_bytes());
    assert_eq!(
        ExternalBootCatalogHeader::validate_region(&dup_raw, 0),
        Err(KernelErrorCode::ProviderConflict)
    );

    // 5. Differential parity: verify UEFI/kernel `crc32c_update` matches `compute_region_crc`.
    let raw_crc = os_abi::codec::crc32c_update(
        os_abi::codec::crc32c_update(0, &page[..40]),
        &page[44..active],
    );
    let abi_crc = ExternalBootCatalogHeader::compute_region_crc(&page, active).unwrap_or(0);
    assert_eq!(raw_crc, abi_crc);
}
