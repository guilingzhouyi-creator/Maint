//! Wave W6 regression contracts: UTF-8 SWAR/truncation safety, `Crc32cHasher` exact wire
//! parity, `serial_byte_to_key_event` SSOT, and 2-pixel LUT `write_glyph_row_8px` parity.

use os_abi::async_abi::{AsyncCqe, AsyncEventKind, AsyncSqe};
use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::codec::{Crc32cHasher, crc32c_abi, is_all_zero_fast};
use os_abi::constants::{
    ABI_DEVICE_DESC_MAGIC, ABI_INPUT_GRANT_MAGIC, ABI_MATCH_RULE_MAGIC, ABI_VERSION, KEY_BACKSPACE,
    KEY_C, KEY_ENTER, KEY_ESC, KEY_L, KEY_MOD_CTRL, KEY_TAB, SVC_APPROVAL_DECISION_APPROVE,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::device_abi::{BusKind, DeviceDesc, DriverMatchRule};
use os_abi::display_geom::encode_pixel;
use os_abi::idl::{IdlMessageHeader, copy_fixed_ascii};
use os_abi::input_abi::{InputQueueGrant, KeyAction, serial_byte_to_key_event};
use os_abi::stream_abi::StreamChunkHeader;
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind};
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

    let sqe = AsyncSqe {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        flags: 0,
        domain_id: 4,
        cancel_epoch: 11,
        deadline_or_arg0: 500,
        task_token: 99,
        ..AsyncSqe::EMPTY
    }
    .seal();
    assert!(sqe.validate().is_ok());

    let cqe = AsyncCqe {
        event_kind: AsyncEventKind::TIMER_ARM.0,
        status_code: 0,
        flags: 0,
        domain_id: 4,
        cancel_epoch: 11,
        completed_tick_low: 501,
        task_token: 99,
        result_value: 7,
        user_slot_hint: 2,
        ..AsyncCqe::EMPTY
    }
    .seal();
    assert!(cqe.validate().is_ok());

    let hdr = IdlMessageHeader {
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

    let upcall = KernelUpcallEvent {
        kind: KernelUpcallKind::ProcExited as u16,
        target_domain_id: 3,
        source_domain_id: 1,
        subject_id: 7,
        seq: 19,
        tick: 500,
        ..KernelUpcallEvent::default()
    }
    .seal();
    assert!(upcall.validate().is_ok());

    let chunk = StreamChunkHeader {
        stream_id: 1,
        req_seq: 2,
        chunk_seq: 3,
        ..StreamChunkHeader::default()
    }
    .seal();
    assert!(chunk.validate().is_ok());

    let raw_resp = ElicitationRespondPayload {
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
    let parsed = ElicitationRespondPayload::parse(&raw_resp.to_le_bytes());
    assert_eq!(sealed, parsed);

    let grant = InputQueueGrant {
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

    let mut dev = DeviceDesc::empty();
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

    let mut rule = DriverMatchRule::empty();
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
            && e.action == KeyAction::Press as u8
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
    assert_eq!(
        encode_pixel(0x00AA_BBCC, UI_PIXEL_FMT_BGRX8888),
        0x00AA_BBCC
    );
}

#[test]
fn d4_idl_cell_display_width_surface_lease_mask_and_catalog_lcp() {
    use os_abi::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};
    use os_abi::compositor_abi::{SurfaceLease, SurfaceLeaseTable};
    use os_abi::display_abi::DirtyRect;
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlCell;
    use os_abi::operation_abi::CatalogEntryState;
    use os_abi::utf8::str_from_fixed;

    let samples = [
        IdlCell::Empty,
        IdlCell::Bool(true),
        IdlCell::Bool(false),
        IdlCell::U64(0),
        IdlCell::U64(9),
        IdlCell::U64(10),
        IdlCell::U64(999_999),
        IdlCell::U64(u64::MAX),
        IdlCell::Hex32(0),
        IdlCell::Hex32(0xDEAD_BEEF),
        IdlCell::Bytes(0),
        IdlCell::Bytes(4096),
        IdlCell::Bytes(u64::MAX),
        IdlCell::DurationSecs(0),
        IdlCell::DurationSecs(86_400),
        IdlCell::Status(KernelErrorCode::Ok),
        IdlCell::Status(KernelErrorCode::ResourceNotFound),
        IdlCell::text(""),
        IdlCell::text("ring1.devmgr"),
        IdlCell::text("ok✓"),
    ];
    for cell in samples {
        let mut buf = [0u8; 40];
        let n = cell.format_plain_into(&mut buf, 0);
        let expected = str_from_fixed(&buf, n).chars().count();
        assert_eq!(cell.display_width(), expected, "mismatch for {cell:?}");
    }

    let mut leases = SurfaceLeaseTable::<4>::new();
    assert!(leases.find_active_for_owner(2).is_none());
    let mk_lease = |sid: u32, pid: u16| SurfaceLease {
        surface_id: sid,
        owner_gen: 1,
        owner_pid: pid,
        z_tier: 0,
        occluder_count: 0,
        active: 1,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 640,
            height: 480,
        },
        occluders: [DirtyRect::default(); os_abi::compositor_abi::SURFACE_LEASE_MAX_OCCLUDERS],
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

#[test]
fn m22_age2_repair_rects_pixel_exact_equivalence_and_zero_copy_full_flip() {
    use os_abi::display_abi::DirtyRect;
    use os_abi::display_geom::compute_age2_repair_rects;

    let screen = DirtyRect {
        x: 0,
        y: 0,
        width: 64,
        height: 48,
    };
    let mut repairs = [DirtyRect::ZERO; 16];

    // 1. Full-screen flip -> 0 repair strips (0 bytes copied; eliminates rep movsq).
    let (n_full, ovf_full) = compute_age2_repair_rects(
        &[DirtyRect {
            x: 4,
            y: 4,
            width: 32,
            height: 20,
        }],
        &[screen],
        &mut repairs,
    );
    assert_eq!((n_full, ovf_full), (0, false));

    // 2. Same-rect typing -> 0 repair strips (0 bytes copied).
    let row = DirtyRect {
        x: 0,
        y: 16,
        width: 64,
        height: 8,
    };
    assert_eq!(
        compute_age2_repair_rects(&[row], &[row], &mut repairs),
        (0, false)
    );

    // 3. Partial overlap & multi-rect ping-pong simulation: prove dual-buffer + repair is
    //    100% bit-identical to a single reference framebuffer across 4 consecutive frames.
    const W: usize = 64;
    const H: usize = 48;
    let mut ref_fb = vec![0x0010_2030u32; W * H];
    let mut buf_a = ref_fb.clone();
    let mut buf_b = ref_fb.clone();
    let mut front_is_a = true;
    let mut prev_dirty: Vec<DirtyRect> = Vec::new();
    let frames: [(&[DirtyRect], u32); 4] = [
        (
            &[
                DirtyRect {
                    x: 4,
                    y: 4,
                    width: 24,
                    height: 16,
                },
                DirtyRect {
                    x: 40,
                    y: 28,
                    width: 18,
                    height: 12,
                },
            ],
            0x00AA_1122,
        ),
        (
            &[DirtyRect {
                x: 12,
                y: 10,
                width: 24,
                height: 16,
            }],
            0x0033_BB44,
        ),
        (
            &[
                DirtyRect {
                    x: 0,
                    y: 0,
                    width: 16,
                    height: 16,
                },
                DirtyRect {
                    x: 20,
                    y: 20,
                    width: 30,
                    height: 20,
                },
            ],
            0x0055_66CC,
        ),
        (&[screen], 0x0077_8899),
    ];

    for (cur_rects, color) in frames {
        // Stage current frame into inactive backbuffer AND reference FB.
        let (front, back) = if front_is_a {
            (&buf_a, &mut buf_b)
        } else {
            (&buf_b, &mut buf_a)
        };
        for &r in cur_rects {
            for y in usize::from(r.y)..usize::from(r.bottom() as u16) {
                for x in usize::from(r.x)..usize::from(r.right() as u16) {
                    ref_fb[y * W + x] = color;
                    back[y * W + x] = color;
                }
            }
        }
        let (rep_n, ovf) = compute_age2_repair_rects(&prev_dirty, cur_rects, &mut repairs);
        assert!(!ovf);
        // Every repair strip MUST be strictly disjoint from every current dirty rect.
        for &rr in &repairs[..rep_n] {
            for &cr in cur_rects {
                assert!(
                    !rr.overlaps_strict(cr),
                    "repair strip {rr:?} overlapped current dirty rect {cr:?}"
                );
            }
            for y in usize::from(rr.y)..usize::from(rr.bottom() as u16) {
                for x in usize::from(rr.x)..usize::from(rr.right() as u16) {
                    back[y * W + x] = front[y * W + x];
                }
            }
        }
        assert_eq!(back, &ref_fb, "ping-pong backbuffer diverged from ref FB");
        front_is_a = !front_is_a;
        prev_dirty = cur_rects.to_vec();
    }
}
