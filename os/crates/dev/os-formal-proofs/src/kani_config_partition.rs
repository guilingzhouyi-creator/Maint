//! Kani formal verification harnesses for Wave H0–H5:
//! 1. `OSCFG1` binary platform configuration CRC32C tamper detection & normalization bounds
//! 2. Partitioned compositor L2 modal dismissal exposing ALL lower layers + Render Buffer GC conservation

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::path_name::{ENTRY_NAME_MAX_BYTES, validate_entry_name_bytes};
use os_abi::ports::{CompositorPartitionPort, ExposedPartitionDamage, RenderBufferGcPort};
use os_abi::storage_fs_abi::StorageEntryKind;
use os_abi::sys_config::{
    OSCFG_DEFAULT_MAX_WINDOWS, OSCFG_MAX_MEM_SAMPLE_TICKS, OSCFG_MAX_T2_TTL_SECS,
    OsSystemConfigBlob, PLATFORM_FLAG_DEFAULT,
};
use os_abi::utf8::{contains_forbidden_control_or_bidi, is_valid_utf8_bytes};
use os_svc_compositor::{CompositorPartitionTable, DynamicCompositorAssembler, PartitionKind};
use os_svc_storage::catalog_journal::{
    CATALOG_JOURNAL_HDR_BYTES, CATALOG_JOURNAL_MAX_BYTES, CATALOG_JOURNAL_RETIRED_MAGIC,
};
use os_svc_storage::{CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex};

fn stub_catalog_crc32c(bytes: &[u8]) -> u32 {
    let mut h = bytes.len() as u32;
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(5) ^ u32::from(last);
    }
    h
}

fn stub_validate_entry_name_bytes(bytes: &[u8]) -> Result<(), KernelErrorCode> {
    if bytes.is_empty() {
        return Err(KernelErrorCode::InvalidField);
    }
    if bytes.len() > ENTRY_NAME_MAX_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    if bytes[0] == b'/' {
        return Err(KernelErrorCode::InvalidUri);
    }
    Ok(())
}

#[kani::proof]
#[kani::unwind(130)]
fn proof_oscfg1_binary_config_crc_and_bounds() {
    let raw_cfg = OsSystemConfigBlob {
        magic: kani::any(),
        abi_version: kani::any(),
        config_epoch: kani::any(),
        platform_flags: kani::any(),
        t2_modal_ttl_secs: kani::any(),
        mem_sample_interval_ticks: kani::any(),
        compositor_band_height_px: kani::any(),
        max_render_buffer_pages: kani::any(),
        auto_fold_threshold_lines: kani::any(),
        default_res_w: kani::any(),
        default_res_h: kani::any(),
        partition_max_windows: kani::any(),
        t2_veil_dim_shift: kani::any(),
        cold_archive_blocks: kani::any(),
        reserved0: kani::any(),
        reserved_body: [0; 90],
        crc32c: 0,
    };
    let norm = raw_cfg.normalized();
    assert!(norm.config_epoch >= 1);
    assert!((norm.platform_flags & !PLATFORM_FLAG_DEFAULT) == 0);
    assert!(norm.t2_modal_ttl_secs <= OSCFG_MAX_T2_TTL_SECS);
    assert!((1..=OSCFG_MAX_MEM_SAMPLE_TICKS).contains(&norm.mem_sample_interval_ticks));
    assert!((16..=256).contains(&norm.compositor_band_height_px));
    assert!((64..=4_096).contains(&norm.max_render_buffer_pages));
    assert!((8..=256).contains(&norm.auto_fold_threshold_lines));
    assert!((640..=3_840).contains(&norm.default_res_w));
    assert!((480..=2_160).contains(&norm.default_res_h));
    assert!((1..=OSCFG_DEFAULT_MAX_WINDOWS).contains(&norm.partition_max_windows));
    assert!((1..=3).contains(&norm.t2_veil_dim_shift));
    assert!((4..=16).contains(&norm.cold_archive_blocks));
    assert_eq!(norm.reserved0, 0);

    let sealed = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    assert_eq!(sealed.t2_modal_ttl_secs, 0);
    let wire = sealed.encode_bytes();
    assert!(OsSystemConfigBlob::decode_bytes(&wire) == Ok(sealed));

    let mut bad_magic = wire;
    bad_magic[0] ^= 0x01;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_magic).is_err());

    let mut bad_res = wire;
    bad_res[33] = 1;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_res).is_err());

    let mut bad_crc = wire;
    bad_crc[124] ^= 0x01;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_crc).is_err());
    assert!(OsSystemConfigBlob::decode_bytes(&wire[..127]).is_err());
}

#[kani::proof]
#[kani::unwind(12)]
fn proof_partitioned_compositor_l2_dismiss_exposes_all_lower_layers() {
    let mut table: CompositorPartitionTable<4> =
        DynamicCompositorAssembler::from_config(&OsSystemConfigBlob::BUILTIN_PROD_SEALED);
    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    kani::assume((1024..=3840).contains(&fb_w));
    kani::assume((720..=2160).contains(&fb_h));

    let full = DirtyRect {
        x: 0,
        y: 0,
        width: fb_w,
        height: fb_h,
    };
    let win = DirtyRect {
        x: 80,
        y: 60,
        width: fb_w - 160,
        height: fb_h - 140,
    };
    let surf_pg: u16 = kani::any();
    kani::assume((1..=256).contains(&surf_pg));

    assert!(
        table
            .upsert_partition(PartitionKind::DesktopBackdrop, 2, 1, full, surf_pg)
            .is_ok()
    );
    table.record_surface_alloc(1, surf_pg);
    assert!(
        table
            .upsert_partition(PartitionKind::AppWindow, 16, 3, win, surf_pg)
            .is_ok()
    );
    table.record_surface_alloc(3, surf_pg);

    let ep1 = table.set_trusted_modal_exclusive(true, full);
    assert!(table.is_trusted_modal_exclusive());
    let ep2 = table.set_trusted_modal_exclusive(false, DirtyRect::ZERO);
    assert!(!table.is_trusted_modal_exclusive());
    assert!(ep2 > ep1);

    // Dismissing L2 (z=2) MUST expose BOTH Desktop (z=0, slot=1) and Windowed Console (z=1, slot=3).
    let mut exposed = [ExposedPartitionDamage::ZERO; 4];
    let n = table.compute_expose_damage_on_removal(full, 2, &mut exposed);
    assert_eq!(n, 2);
    let mut saw_desktop = false;
    let mut saw_window = false;
    for item in exposed.iter().take(n) {
        assert!(!item.exposed_rect.is_empty());
        if item.owner_pid == 2 && item.slot_idx == 1 && item.partition_z == 0 {
            saw_desktop = true;
        }
        if item.owner_pid == 16 && item.slot_idx == 3 && item.partition_z == 1 {
            saw_window = true;
        }
    }
    assert!(saw_desktop && saw_window);

    // Reaping both surfaces conserves exact active/reclaimed page counts with zero leak.
    let (exp_win, rec_win) = table.remove_partitions_by_pid(16);
    assert!(exp_win.is_some());
    assert_eq!(rec_win, surf_pg);
    table.record_surface_reclaim(3, rec_win, 16, 4);

    let (exp_desk, rec_desk) = table.remove_partitions_by_pid(2);
    assert!(exp_desk.is_some());
    assert_eq!(rec_desk, surf_pg);
    table.record_surface_reclaim(1, rec_desk, 16, 4);

    let st = table.gc_stats();
    assert_eq!(st.active_surface_pages, 0);
    assert_eq!(st.surface_pages_reclaimed, u32::from(surf_pg) * 2);
    assert_eq!(st.gc_cycles, 2);
}

#[kani::proof]
#[kani::unwind(48)]
// ALLOW_REASON: structural catalog journal roundtrip and failure-atomicity proof stubs CRC32C table loop with stub_catalog_crc32c; exact Castagnoli CRC32C parity is verified by unit golden vectors.
#[kani::stub(os_abi::codec::crc32c_abi, stub_catalog_crc32c)]
// ALLOW_REASON: full symbolic UTF-8/Bidi/separator validation is proved separately in proof_entry_name_bytes_utf8_and_bidi_bounds so 43-byte journal framing stays linear in CBMC.
#[kani::stub(
    os_abi::path_name::validate_entry_name_bytes,
    stub_validate_entry_name_bytes
)]
fn proof_catalog_journal_lossless_and_failure_atomic() {
    let mut src = CatalogTreeIndex::<4>::ZERO;
    src.init_zeroed();
    let long43 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let eid = match src.create_entry(
        CATALOG_ROOT_ENTRY_ID,
        long43,
        StorageEntryKind::Object,
        1,
        42,
        4096,
        1,
    ) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };
    let mut buf = [0u8; 256];
    let n = match src.serialize_journal(&mut buf) {
        Ok(n) => n,
        Err(_) => unreachable!(),
    };
    assert!(n > CATALOG_JOURNAL_HDR_BYTES && n <= CATALOG_JOURNAL_MAX_BYTES);

    // 1. Valid lossless roundtrip preserves the exact 43-byte name without truncation.
    let mut dst_ok = CatalogTreeIndex::<4>::ZERO;
    dst_ok.init_zeroed();
    assert_eq!(dst_ok.deserialize_journal(&buf[..n]), Ok(2));
    assert_eq!(dst_ok.catalog_epoch(), src.catalog_epoch());
    let recovered = match dst_ok.stat_entry(eid) {
        Some(e) => e,
        None => unreachable!(),
    };
    assert_eq!(recovered.name_len, 43);
    let expected_bytes = long43.as_bytes();
    for i in 0..43 {
        assert_eq!(recovered.name[i], expected_bytes[i]);
    }

    // 2. Symbolic header tamper (retired GCJ1, unknown flags, bad version, bad CRC) ALWAYS
    //    fails closed and leaves destination tree completely untouched.
    let mut dst = CatalogTreeIndex::<4>::ZERO;
    dst.init_zeroed();
    let keep_id = match dst.create_entry(
        CATALOG_ROOT_ENTRY_ID,
        "keep",
        StorageEntryKind::Object,
        1,
        1,
        4096,
        1,
    ) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };
    let keep_epoch = dst.catalog_epoch();
    let mut tampered = buf;
    let mode: u8 = kani::any();
    kani::assume(mode < 4);
    match mode {
        0 => tampered[0..4].copy_from_slice(&CATALOG_JOURNAL_RETIRED_MAGIC.to_le_bytes()),
        1 => tampered[6] = 1,
        2 => tampered[4] = 9,
        _ => tampered[28] ^= 0xFF,
    }
    let err = dst.deserialize_journal(&tampered[..n]);
    assert!(err.is_err());
    if mode == 0 {
        assert_eq!(err, Err(KernelErrorCode::UnsupportedVersion));
    }
    assert_eq!(dst.catalog_epoch(), keep_epoch);
    assert_eq!(dst.live_count(), 2);
    assert!(dst.stat_entry(keep_id).is_some());
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_entry_name_bytes_utf8_and_bidi_bounds() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let slice = &raw[..len];
    let res = validate_entry_name_bytes(slice);
    if len == 0 {
        assert_eq!(res, Err(KernelErrorCode::InvalidField));
    } else if !is_valid_utf8_bytes(slice) {
        assert_eq!(res, Err(KernelErrorCode::InvalidField));
    } else if slice == b"." || slice == b".." || contains_forbidden_control_or_bidi(slice) {
        assert_eq!(res, Err(KernelErrorCode::InvalidUri));
    }
    if res.is_ok() {
        assert!(is_valid_utf8_bytes(slice));
        assert!(!contains_forbidden_control_or_bidi(slice));
        for &b in slice {
            assert!(b != b'/' && b != b'\\' && b != b':');
        }
    }
    // Over-limit (> 43 B), invalid UTF-8 surrogate, and Bidi override MUST fail closed.
    let over44 = [b'x'; ENTRY_NAME_MAX_BYTES + 1];
    assert_eq!(
        validate_entry_name_bytes(&over44),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        validate_entry_name_bytes(&[0xED, 0xA0, 0x80]),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        validate_entry_name_bytes(&[b'a', 0xE2, 0x80, 0xAE, b'b']),
        Err(KernelErrorCode::InvalidUri)
    );
    assert!(validate_entry_name_bytes("文档".as_bytes()).is_ok());
}
