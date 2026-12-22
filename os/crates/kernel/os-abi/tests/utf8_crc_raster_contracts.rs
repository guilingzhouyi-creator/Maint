//! Wave W6 regression contracts: UTF-8 SWAR/truncation safety, `Crc32cHasher` exact wire
//! parity, `serial_byte_to_key_event` SSOT, and 2-pixel LUT `write_glyph_row_8px` parity.

use os_abi::async_abi::{AsyncCqeV2, AsyncEventKind, AsyncSqeV2};
use os_abi::bus_payload::ElicitationRespondPayloadV2;
use os_abi::codec::{Crc32cHasher, crc32c_abi, is_all_zero_fast};
use os_abi::console_shm::ConsoleLiveTelemetryV2;
use os_abi::constants::{
    ABI_DEVICE_DESC_MAGIC, ABI_INPUT_GRANT_MAGIC, ABI_MATCH_RULE_MAGIC, ABI_VERSION, KEY_BACKSPACE,
    KEY_C, KEY_ENTER, KEY_ESC, KEY_L, KEY_MOD_CTRL, KEY_TAB, SVC_APPROVAL_DECISION_APPROVE,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::device_abi::{BusKind, DeviceDescV2, DriverMatchRuleV2};
use os_abi::display_geom::{encode_pixel_v2, write_glyph_row_8px};
use os_abi::idl::{IdlMessageHeaderV2, copy_fixed_ascii};
use os_abi::input_abi::{InputQueueGrantV2, KeyActionV2, serial_byte_to_key_event};
use os_abi::stream_abi::StreamChunkHeaderV2;
use os_abi::upcall_abi::{KernelUpcallEventV2, KernelUpcallKind};
use os_abi::utf8::{
    contains_ascii_ci, copy_bytes_at, copy_fixed_utf8, copy_utf8_at, floor_char_boundary,
    is_ascii_swar, str_from_fixed, trim_nul_swar,
};

#[test]
fn w6_utf8_swar_and_multibyte_truncation_safety() {
    let sample = "GateOS中文🚀边界A";
    let raw = sample.as_bytes();
    for limit in 0..=raw.len() + 4 {
        let cut = floor_char_boundary(raw, limit);
        assert!(cut <= limit && cut <= raw.len());
        assert!(
            core::str::from_utf8(&raw[..cut]).is_ok(),
            "cut={cut} at limit={limit} must stay valid UTF-8"
        );
        if limit < raw.len() {
            assert!(
                !sample.is_char_boundary(cut + 1) || cut == limit,
                "cut={cut} must be maximal valid boundary <= {limit}"
            );
        }
    }

    let (fixed, flen) = copy_fixed_utf8::<10>(sample);
    assert_eq!(str_from_fixed(&fixed, usize::from(flen)), "GateOS中");
    let (fixed_ascii, alen) = copy_fixed_ascii::<10>(sample);
    assert_eq!(str_from_fixed(&fixed_ascii, usize::from(alen)), "GateOS中");

    let mut dst = [0u8; 10];
    let pos = copy_utf8_at(&mut dst, 0, "ab中文");
    assert_eq!(str_from_fixed(&dst, pos), "ab中文");
    let pos2 = copy_utf8_at(&mut dst, pos, "🚀");
    assert_eq!(
        pos2, pos,
        "4-byte emoji must not split across remaining 2 bytes"
    );
    let mut bdst = [0u8; 4];
    assert_eq!(copy_bytes_at(&mut bdst, 1, b"abcde"), 4);
    assert_eq!(&bdst[1..4], b"abc");

    // SWAR ASCII and NUL scanning across every length & planted offset.
    for len in 0..=40 {
        let ascii = vec![b'x'; len];
        assert!(is_ascii_swar(&ascii));
        assert_eq!(trim_nul_swar(&ascii).len(), len);
        for pos in 0..len {
            let mut non_ascii = ascii.clone();
            non_ascii[pos] = 0x80;
            assert!(
                !is_ascii_swar(&non_ascii),
                "missed non-ASCII at len={len} pos={pos}"
            );
            let mut with_nul = ascii.clone();
            with_nul[pos] = 0;
            assert_eq!(
                trim_nul_swar(&with_nul).len(),
                pos,
                "wrong NUL offset at len={len} pos={pos}"
            );
        }
    }

    assert!(contains_ascii_ci(b"Authorization: Bearer tok", b"bearer"));
    assert!(contains_ascii_ci(b"PASSword=1", b"password"));
    assert!(!contains_ascii_ci(b"clean-input", b"secret"));
    assert!(is_all_zero_fast(&[0u8; 31]));
    assert!(!is_all_zero_fast(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
}

#[test]
fn w6_crc32c_hasher_matches_flat_abi_crc_and_seal_roundtrips() {
    let mut h = Crc32cHasher::new();
    h.write_u32(0x1122_3344);
    h.write_u64(0x5566_7788_99AA_BBCC);
    h.write_u16_pair(0xDEAD, 0xBEEF);
    h.write_bytes(&[1, 2, 3, 4, 5]);
    let mut flat = Vec::new();
    flat.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    flat.extend_from_slice(&0x5566_7788_99AA_BBCCu64.to_le_bytes());
    flat.extend_from_slice(&0xDEADu16.to_le_bytes());
    flat.extend_from_slice(&0xBEEFu16.to_le_bytes());
    flat.extend_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(h.finish(), crc32c_abi(&flat));

    let sqe = AsyncSqeV2 {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        flags: 0,
        domain_id: 4,
        cancel_epoch: 11,
        deadline_or_arg0: 500,
        task_token: 99,
        ..AsyncSqeV2::EMPTY
    }
    .seal();
    assert!(sqe.validate().is_ok());

    let cqe = AsyncCqeV2 {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        status_code: 0,
        flags: 0,
        domain_id: 4,
        cancel_epoch: 11,
        completed_tick_low: 501,
        task_token: 99,
        result_value: 7,
        user_slot_hint: 2,
        ..AsyncCqeV2::EMPTY
    }
    .seal();
    assert!(cqe.validate().is_ok());

    let hdr = IdlMessageHeaderV2 {
        magic: 0,
        abi_version: ABI_VERSION,
        flags: 0,
        domain_id: 1,
        payload_len: 16,
        operation_id: 2,
        schema_fingerprint: 0x1234_5678_9ABC_DEF0,
        handle_count: 0,
        depth: 0,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(hdr.validate().is_ok());

    let upcall = KernelUpcallEventV2 {
        kind: KernelUpcallKind::ProcExited as u16,
        target_domain_id: 3,
        source_domain_id: 1,
        subject_id: 7,
        seq: 19,
        tick: 500,
        ..KernelUpcallEventV2::default()
    }
    .seal();
    assert!(upcall.validate().is_ok());

    let chunk = StreamChunkHeaderV2 {
        stream_id: 1,
        req_seq: 2,
        chunk_seq: 3,
        ..StreamChunkHeaderV2::default()
    }
    .seal();
    assert!(chunk.validate().is_ok());

    let raw_resp = ElicitationRespondPayloadV2 {
        approval_id: 17,
        policy_epoch: 4,
        session_badge: 0xCAFE,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: [0x11; 32],
        bound_uri_sha256: [0x22; 32],
        bound_args_sha256: [0x33; 32],
        bound_profile_sha256: [0x44; 32],
        nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        crc32c: 0,
        reserved1: 0,
    };
    let sealed = raw_resp.seal();
    let parsed = ElicitationRespondPayloadV2::parse(&raw_resp.to_le_bytes());
    assert_eq!(sealed, parsed);

    let tele = ConsoleLiveTelemetryV2 {
        active_procs: 3,
        ticks_executed: 99,
        ..ConsoleLiveTelemetryV2::default()
    }
    .seal();
    assert!(tele.validate().is_ok());

    let grant = InputQueueGrantV2 {
        magic: ABI_INPUT_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        owner_domain_id: 2,
        queue_cap_slot: 1,
        queue_cap_gen: 1,
        revocation_epoch: 1,
        device_uid: 7,
        irq_line: 1,
        ring_capacity: 32,
        focus_generation: 1,
        reserved0: [0; 2],
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    assert!(grant.validate().is_ok());

    let mut dev = DeviceDescV2::empty();
    dev.magic = ABI_DEVICE_DESC_MAGIC;
    dev.abi_version = ABI_VERSION;
    dev.device_uid = 1;
    dev.bus_kind = BusKind::PCIE_ECAM.0;
    dev.class_code = 1;
    dev.subclass = 8;
    dev.vendor_id = 0x8086;
    dev.device_id = 0x1234;
    let dev = dev.seal();
    assert!(dev.validate().is_ok());

    let mut rule = DriverMatchRuleV2::empty();
    rule.magic = ABI_MATCH_RULE_MAGIC;
    rule.abi_version = ABI_VERSION;
    rule.match_mask = 1;
    rule.rule_id = 1;
    rule.class_id = 1;
    rule.bus_kind = BusKind::PCIE_ECAM.0;
    rule.driver_image_hash_prefix = 0x1234_5678;
    rule.service_id_hint = 10;
    let rule = rule.seal();
    assert!(rule.validate().is_ok());
    assert_eq!(BusKind::PCIE_ECAM.default_label(), "PCIe");
}

#[test]
fn w6_serial_key_decoder_and_glyph_row_lut_exhaustive_parity() {
    let ctrl_c = serial_byte_to_key_event(0x03, 5, 100);
    assert!(ctrl_c.is_some_and(|e| {
        e.keycode == KEY_C
            && (e.modifiers & KEY_MOD_CTRL) != 0
            && e.action == KeyActionV2::Press as u8
            && e.focus_generation == 5
    }));
    let ctrl_l = serial_byte_to_key_event(0x0C, 5, 101);
    assert!(ctrl_l.is_some_and(|e| e.keycode == KEY_L && (e.modifiers & KEY_MOD_CTRL) != 0));
    assert!(serial_byte_to_key_event(b'\r', 1, 1).is_some_and(|e| e.keycode == KEY_ENTER));
    assert!(serial_byte_to_key_event(b'\n', 1, 1).is_some_and(|e| e.keycode == KEY_ENTER));
    assert!(serial_byte_to_key_event(0x08, 1, 1).is_some_and(|e| e.keycode == KEY_BACKSPACE));
    assert!(serial_byte_to_key_event(0x7F, 1, 1).is_some_and(|e| e.keycode == KEY_BACKSPACE));
    assert!(serial_byte_to_key_event(b'\t', 1, 1).is_some_and(|e| e.keycode == KEY_TAB));
    assert!(serial_byte_to_key_event(0x1B, 1, 1).is_some_and(|e| e.keycode == KEY_ESC));
    assert!(serial_byte_to_key_event(b'Z', 1, 1).is_some_and(|e| e.utf8_scalar == u32::from(b'Z')));
    assert!(serial_byte_to_key_event(0x00, 1, 1).is_none());
    assert!(serial_byte_to_key_event(0x80, 1, 1).is_none());

    let fg = encode_pixel_v2(0x00AA_BBCC, UI_PIXEL_FMT_BGRX8888);
    let bg = encode_pixel_v2(0x0011_2233, UI_PIXEL_FMT_BGRX8888);
    for mask in 0u8..=u8::MAX {
        let mut actual = [0u32; 8];
        write_glyph_row_8px(&mut actual, mask, bg, fg);
        let mut expected = [0u32; 8];
        for (bit_i, slot) in expected.iter_mut().enumerate() {
            *slot = if (mask & (0x80 >> bit_i)) != 0 {
                fg
            } else {
                bg
            };
        }
        assert_eq!(
            actual, expected,
            "glyph row LUT mismatch on mask={mask:#04x}"
        );
    }
}

#[test]
fn d4_idl_cell_display_width_surface_lease_mask_and_catalog_lcp() {
    use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
    use os_abi::compositor_abi::{SurfaceLeaseTable, SurfaceLeaseV2};
    use os_abi::display_abi::DirtyRectV2;
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlCellV2;
    use os_abi::operation_abi::CatalogEntryState;
    use os_abi::utf8::str_from_fixed;

    let samples = [
        IdlCellV2::Empty,
        IdlCellV2::Bool(true),
        IdlCellV2::Bool(false),
        IdlCellV2::U64(0),
        IdlCellV2::U64(9),
        IdlCellV2::U64(10),
        IdlCellV2::U64(999_999),
        IdlCellV2::U64(u64::MAX),
        IdlCellV2::Hex32(0),
        IdlCellV2::Hex32(0xDEAD_BEEF),
        IdlCellV2::Bytes(0),
        IdlCellV2::Bytes(4096),
        IdlCellV2::Bytes(u64::MAX),
        IdlCellV2::DurationSecs(0),
        IdlCellV2::DurationSecs(86_400),
        IdlCellV2::Status(KernelErrorCode::Ok),
        IdlCellV2::Status(KernelErrorCode::ResourceNotFound),
        IdlCellV2::text(""),
        IdlCellV2::text("ring1.devmgr"),
        IdlCellV2::text("ok✓"),
    ];
    for cell in samples {
        let mut buf = [0u8; 40];
        let n = cell.format_plain_into(&mut buf, 0);
        let expected = str_from_fixed(&buf, n).chars().count();
        assert_eq!(cell.display_width(), expected, "mismatch for {cell:?}");
    }

    let mut leases = SurfaceLeaseTable::<4>::new();
    assert!(leases.find_active_for_owner(2).is_none());
    let mk_lease = |sid: u32, pid: u16| SurfaceLeaseV2 {
        surface_id: sid,
        owner_pid: pid,
        occluder_count: 0,
        active: 1,
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: 640,
            height: 480,
        },
        occluders: [DirtyRectV2::default(); 4],
    };
    assert_eq!(leases.install_lease(mk_lease(1, 2)), Ok(0));
    assert_eq!(leases.install_lease(mk_lease(2, 3)), Ok(1));
    assert_eq!(
        leases.install_lease(mk_lease(1, 9)),
        Err(KernelErrorCode::OwnerMismatch)
    );
    assert_eq!(leases.install_lease(mk_lease(1, 2)), Ok(0));
    assert_eq!(leases.install_lease(mk_lease(3, 4)), Ok(2));
    assert_eq!(leases.install_lease(mk_lease(4, 5)), Ok(3));
    assert_eq!(
        leases.install_lease(mk_lease(5, 6)),
        Err(KernelErrorCode::BackpressureFull)
    );
    assert_eq!(
        leases.find_active_for_owner(3).map(|l| l.surface_id),
        Some(2)
    );
    assert_eq!(leases.revoke_owner(3), 1);
    assert!(leases.find_active_for_owner(3).is_none());
    assert_eq!(leases.install_lease(mk_lease(5, 6)), Ok(1));

    let mut cat = CatalogProjectionView::<8>::new();
    for (op_id, name, tier) in [
        (1u32, "storage.mount", 1u8),
        (2, "storage.unmount", 1),
        (3, "storage.disk.format", 2),
        (4, "sys.status", 0),
    ] {
        let mut e = CatalogProjectionEntry::empty();
        e.domain_id = 1;
        e.operation_id = op_id;
        e.required_tier = tier;
        e.entry_state = CatalogEntryState::ExecutableNow;
        let nb = name.as_bytes();
        e.name[..nb.len()].copy_from_slice(nb);
        e.name_len = nb.len() as u8;
        assert!(cat.push(e).is_ok());
    }
    let mut idxs = [0u8; 8];
    let mut lcp = [0u8; 32];
    let (m, l) = cat.complete_with_lcp("storage.", 1, 0, &mut idxs, &mut lcp);
    assert_eq!(m, 2);
    assert_eq!(&idxs[..2], &[0, 1]);
    assert_eq!(&lcp[..l], b"storage.");
}
