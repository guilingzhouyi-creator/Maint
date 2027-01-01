//! Schema v2 benchmarks 57..=66 covering Native OS IDL wire & registry discovery,
//! CPL3 sharded slab allocator (`os-alloc` local fastpath, cadence remote harvest, `SLAB_NO_MERGE`),
//! isolated display/input drivers (`DirtyRectCoalescer`, 8x16 glyph rasterizer, PS/2 Set 1 FSM),
//! and Ring 2 interactive console IDL parsing, table rendering, and anti-stale-Enter approval guard.

use core::hint::black_box;

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::constants::{
    IDL_MSG_FLAG_REQUEST, KERN_CAP_RIGHT_ALL, KEY_ENTER, SVC_TIER_MAX, UI_COLOR_BG, UI_COLOR_FG,
    UI_PIXEL_FMT_BGRX8888,
};
use os_abi::display_abi::DirtyRect;
use os_abi::idl::{
    IdlCell, IdlColumnDesc, IdlMessageHeader, IdlOpContract, IdlPrimitiveType, IdlResultTable,
    IdlWireReader, IdlWireWriter,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::native_bus::ApprovalAuthority;
use os_alloc::{ArenaTag, BoundedMockTreasury, ShardedSlabCore};
use os_console::ConsoleScreenModel;
use os_console::parse::command::parse_idl_command;
use os_drv_display::{DamageCoalescer, ScanoutBlitPort, ShadowFramebuffer};
use os_drv_input::ScancodeSet1Fsm;
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view};
use os_svc_compositor::{
    ApprovalCardOverlay, ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView, GlyphAtlas8x16,
};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

pub fn append_cpl3_idl_alloc_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 57. Native OS IDL binary wire v2 encode + CRC32C seal + decode roundtrip
    let mut wire_buf = [0u8; 128];
    out.push(measure_7_rounds(
        "idl_wire_encode_decode",
        200_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let mut w = IdlWireWriter::new(&mut wire_buf);
                if w.write_scalar(1, IdlPrimitiveType::DurationSecs, 3600 + (i & 63))
                    .is_ok()
                    && w.write_scalar(2, IdlPrimitiveType::ByteSize, 65_536)
                        .is_ok()
                {
                    let len = w.bytes_written();
                    let hdr = IdlMessageHeader {
                        magic: 0,
                        abi_version: 0,
                        flags: IDL_MSG_FLAG_REQUEST,
                        domain_id: 3,
                        payload_len: len as u16,
                        operation_id: 0x0301,
                        schema_fingerprint: 0x1234_5678_9ABC_DEF0,
                        handle_count: 0,
                        depth: 1,
                        reserved0: 0,
                        crc32c: 0,
                    }
                    .seal();
                    if let Ok(mut r) = IdlWireReader::new(black_box(&hdr), &wire_buf[..len], &[])
                        && r.next_field().ok().flatten().is_some()
                        && r.next_field().ok().flatten().is_some()
                    {
                        ok += 1;
                        continue;
                    }
                }
                err += 1;
            }
            (ok, err)
        },
    ));

    // 58. Ring 1 IdlSchemaRegistry capability-scoped prefix discovery
    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
        .map_err(|e| format!("idl reg: {e:?}"))?;
    let mut disc_out = [IdlOpContract::empty(); 16];
    out.push(measure_7_rounds(
        "idl_registry_discover_scoped",
        200_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let n = reg.discover_scoped(
                    SVC_TIER_MAX,
                    KERN_CAP_RIGHT_ALL,
                    black_box("storage."),
                    &mut disc_out,
                );
                if n >= 2 {
                    black_box(disc_out[0].operation_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 59. CPL3 os-alloc local fastpath alloc + free (zero lock, zero heap syscall)
    let mut slab_local: ShardedSlabCore<8, 64> = ShardedSlabCore::new(2);
    let mut tr_local = BoundedMockTreasury::new(0x1000_0000, 65_536, 8);
    // Warm up one page so local fastpath hits L1 free-list directly.
    let warm = slab_local
        .alloc_local(1, ArenaTag::GENERAL, 64, 8, &mut tr_local)
        .map_err(|e| format!("warm alloc: {e:?}"))?;
    slab_local
        .free(1, warm, &mut tr_local)
        .map_err(|e| format!("warm free: {e:?}"))?;
    out.push(measure_7_rounds(
        "os_alloc_local_fastpath_alloc_free",
        300_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(h) =
                    slab_local.alloc_local(1, ArenaTag::GENERAL, black_box(64), 8, &mut tr_local)
                    && slab_local.free(1, h, &mut tr_local).is_ok()
                {
                    black_box(h.slot_va);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 60. CPL3 os-alloc remote cross-thread free + temporal cadence batch harvest (16 objects/batch)
    let mut slab_rem: ShardedSlabCore<8, 64> = ShardedSlabCore::new(2);
    let mut tr_rem = BoundedMockTreasury::new(0x2000_0000, 65_536, 8);
    let mut batch_h = Vec::with_capacity(16);
    for _ in 0..16 {
        let h = slab_rem
            .alloc_local(1, ArenaTag::GENERAL, 128, 8, &mut tr_rem)
            .map_err(|e| format!("rem seed: {e:?}"))?;
        batch_h.push(h);
    }
    for h in batch_h.drain(..) {
        slab_rem
            .free(1, h, &mut tr_rem)
            .map_err(|e| format!("rem seed free: {e:?}"))?;
    }
    let mut handles_arr = [os_alloc::SlabAllocHandle {
        page_idx: 0,
        slot_idx: 0,
        size_class: 0,
        arena_tag: ArenaTag::GENERAL,
        byte_offset: 0,
        slot_va: 0,
    }; 16];
    out.push(measure_7_rounds(
        "os_alloc_remote_free_cadence_harvest",
        30_000,
        550.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let mut all_ok = true;
                for slot in &mut handles_arr {
                    match slab_rem.alloc_local(1, ArenaTag::GENERAL, 128, 8, &mut tr_rem) {
                        Ok(h) => *slot = h,
                        Err(_) => {
                            all_ok = false;
                            break;
                        }
                    }
                }
                if all_ok {
                    // Thread 2 remotely frees all 16 slots -> lock-free Treiber stack push.
                    for &h in &handles_arr {
                        if slab_rem.free(2, h, &mut tr_rem).is_err() {
                            all_ok = false;
                        }
                    }
                    // Thread 1 harvests entire remote batch in a single atomic swap.
                    slab_rem.harvest_page_cadence(usize::from(handles_arr[0].page_idx));
                }
                if all_ok {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 61. CPL3 os-alloc SLAB_NO_MERGE dual-tag (GENERAL vs SECRET) domain isolation cycle
    let mut slab_iso: ShardedSlabCore<8, 64> = ShardedSlabCore::new(2);
    let mut tr_iso = BoundedMockTreasury::new(0x3000_0000, 65_536, 8);
    let w_gen = slab_iso
        .alloc_local(1, ArenaTag::GENERAL, 64, 8, &mut tr_iso)
        .map_err(|e| format!("iso gen: {e:?}"))?;
    let w_sec = slab_iso
        .alloc_local(1, ArenaTag::SECRET_ZEROIZE, 64, 8, &mut tr_iso)
        .map_err(|e| format!("iso sec: {e:?}"))?;
    let _ = slab_iso.free(1, w_gen, &mut tr_iso);
    let _ = slab_iso.free(1, w_sec, &mut tr_iso);
    out.push(measure_7_rounds(
        "os_alloc_slub_nomerge_domain_isolation",
        200_000,
        75.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(a) = slab_iso.alloc_local(1, ArenaTag::GENERAL, 64, 8, &mut tr_iso)
                    && let Ok(b) =
                        slab_iso.alloc_local(1, ArenaTag::SECRET_ZEROIZE, 64, 8, &mut tr_iso)
                    && a.page_idx != b.page_idx
                    && slab_iso.free(1, a, &mut tr_iso).is_ok()
                    && slab_iso.free(1, b, &mut tr_iso).is_ok()
                {
                    black_box((a.page_idx, b.page_idx));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 62. Isolated display driver DamageCoalescer<16> coalescing 16 adjacent glyph rects
    let mut coalescer = DamageCoalescer::<16>::new(1024, 768);
    let mut drained = [DirtyRect::default(); 16];
    out.push(measure_7_rounds(
        "drv_display_dirty_rect_coalesce_16",
        100_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                for g in 0..16u16 {
                    coalescer.push(black_box(DirtyRect {
                        x: g * 8,
                        y: 32,
                        width: 8,
                        height: 16,
                    }));
                }
                let n = coalescer.drain_into(&mut drained);
                if n == 1 && drained[0].width == 128 {
                    black_box(drained[0]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 63. Isolated display scanout driver + Ring 1 GlyphAtlas8x16 (32-char status line into WB RAM shadow)
    struct NoopBlitSink;
    impl ScanoutBlitPort for NoopBlitSink {
        fn commit_dirty_rects(
            &mut self,
            _shadow_pixels: &[u32],
            _stride_px: usize,
            _width_px: usize,
            _height_px: usize,
            rects: &[DirtyRect],
        ) -> Result<usize, os_abi::error::KernelErrorCode> {
            Ok(rects.len())
        }
    }
    let mut fb_ram = vec![0u32; 256 * 32];
    let mut line_pixels = vec![0u32; 256 * 16];
    let mut surf = ShadowFramebuffer::new(&mut fb_ram, 256, 32, 256, UI_PIXEL_FMT_BGRX8888)
        .map_err(|e| format!("shadow surf: {e:?}"))?;
    let mut sink = NoopBlitSink;
    let fg_px = os_abi::display_geom::encode_pixel(UI_COLOR_FG, UI_PIXEL_FMT_BGRX8888);
    let bg_px = os_abi::display_geom::encode_pixel(UI_COLOR_BG, UI_PIXEL_FMT_BGRX8888);
    out.push(measure_7_rounds(
        "drv_display_glyph_8x16_raster_line",
        20_000,
        15_000.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let mut cur_x = 0usize;
                let mut drawn = 0usize;
                for &b in black_box(b"GATEOS RING2 CONSOLE READY 0x01!") {
                    let bits = GlyphAtlas8x16::lookup(u16::from(b));
                    for (r, &mask) in bits.iter().enumerate() {
                        let off = r * 256 + cur_x;
                        os_gfx_raster::write_glyph_row_8px(
                            &mut line_pixels[off..off + 8],
                            mask,
                            bg_px,
                            fg_px,
                        );
                    }
                    cur_x += 8;
                    drawn += 1;
                }
                surf.blit_pixel_rect(
                    DirtyRect {
                        x: 0,
                        y: 0,
                        width: 256,
                        height: 16,
                    },
                    &line_pixels,
                    256,
                );
                let _ = surf.flush_dirty(&mut sink);
                if drawn == 32 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 64. Isolated input driver PS/2 Set 1 + 0xE0 scancode FSM decoding 64 bytes
    let scancodes: [u8; 64] = [
        0x1E, 0x9E, 0x30, 0xB0, 0x2E, 0xAE, 0x20, 0xA0, 0xE0, 0x48, 0xE0, 0xC8, 0x1C, 0x9C, 0x2A,
        0x1E, 0x9E, 0xAA, 0x1E, 0x9E, 0x30, 0xB0, 0x2E, 0xAE, 0x20, 0xA0, 0xE0, 0x50, 0xE0, 0xD0,
        0x1C, 0x9C, 0x1E, 0x9E, 0x30, 0xB0, 0x2E, 0xAE, 0x20, 0xA0, 0xE0, 0x4B, 0xE0, 0xCB, 0x1C,
        0x9C, 0x2A, 0x1E, 0x9E, 0xAA, 0x1E, 0x9E, 0x30, 0xB0, 0x2E, 0xAE, 0x20, 0xA0, 0xE0, 0x4D,
        0xE0, 0xCD, 0x1C, 0x9C,
    ];
    let mut fsm = ScancodeSet1Fsm::new();
    out.push(measure_7_rounds(
        "drv_input_ps2_scancode_decode_64",
        100_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for t in 0..iters {
                let mut emitted = 0u32;
                for &b in black_box(&scancodes) {
                    if let Some(ev) = fsm.feed_byte(b, 1, t) {
                        black_box(ev.keycode);
                        emitted += 1;
                    }
                }
                if emitted == 56 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 65. Ring 2 console dynamic IDL parse + structured IdlResultTable render
    let mut cat65 = CatalogProjectionView::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut cat65);
    let mut screen = ConsoleScreenModel::<80, 24>::new();
    let mut tbl = IdlResultTable::new("BENCH");
    let _ = tbl.add_column(IdlColumnDesc::new("OP", 20));
    let _ = tbl.add_column(IdlColumnDesc::new("TIER", 6));
    let _ = tbl.push_row(&[IdlCell::text("storage.cache.plan"), IdlCell::U64(1)]);
    let mut cmd_wire = [0u8; 128];
    out.push(measure_7_rounds(
        "console_idl_parse_and_render_table",
        20_000,
        2_500.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(inv) = parse_idl_command(
                    black_box("storage.cache.plan --older-than 30d --limit 10GiB"),
                    &cat65,
                    &mut cmd_wire,
                ) {
                    screen.render_table(&tbl);
                    black_box(inv.header.crc32c);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 66. Ring 1 ApprovalCardOverlay anti-stale-Enter & focus_generation guard
    let prompt = ApprovalPromptView::from_spec(ApprovalPromptSpec {
        approval_id: 77,
        policy_epoch: 1,
        session_badge: 1,
        domain_id: 3,
        operation_id: 0x0302,
        bound_uri_sha256: [0xA1; 32],
        bound_args_sha256: [0xB2; 32],
        bound_profile_sha256: [0xC3; 32],
        nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    });
    let mut overlay = ApprovalCardOverlay::new();
    let mut fgen = 1u64;
    out.push(measure_7_rounds(
        "console_approval_focus_gen_guard",
        100_000,
        800.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                fgen += 1;
                if overlay.open(prompt, fgen, 100).is_ok() {
                    let stale = KeyEvent::new(
                        KeyCode(KEY_ENTER),
                        KeyAction::Press,
                        KeyModifiers(0),
                        u32::from(b'\n'),
                        fgen - 1,
                        500,
                    );
                    let enter_same = KeyEvent::new(
                        KeyCode(KEY_ENTER),
                        KeyAction::Press,
                        KeyModifiers(0),
                        u32::from(b'\n'),
                        fgen,
                        500,
                    );
                    let approve_a = KeyEvent::new(
                        KeyCode(30),
                        KeyAction::Press,
                        KeyModifiers(0),
                        u32::from(b'a'),
                        fgen,
                        500,
                    );
                    if overlay.handle_key_event(stale, 500, ApprovalAuthority::HumanSupervisor)
                        == ApprovalKeyOutcome::RejectedStaleFocus
                        && overlay.handle_key_event(
                            enter_same,
                            500,
                            ApprovalAuthority::HumanSupervisor,
                        ) == ApprovalKeyOutcome::IgnoredEnterForbidden
                        && matches!(
                            overlay.handle_key_event(
                                approve_a,
                                500,
                                ApprovalAuthority::HumanSupervisor,
                            ),
                            ApprovalKeyOutcome::Decided(_)
                        )
                    {
                        ok += 1;
                        continue;
                    }
                }
                err += 1;
            }
            (ok, err)
        },
    ));

    Ok(())
}
