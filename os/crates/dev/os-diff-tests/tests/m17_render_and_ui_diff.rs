//! GateOS M17 offline differential & negative-vector verification for rendering,
//! damage/fence tracking, dynamic swapchain budgets, 96 KiB shared glyph atlases,
//! visual asset invalidation, integer flex layout, ASCII run metrics, and A11y trees.

mod m17_render_support;

use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN as OP_ACT, FONTD_OP_EXPORT_SHARED_ATLAS as OP_EXP,
};
use os_abi::display::swapchain_abi::{
    FONT_SHARED_ATLAS_BYTES as ATLAS_BYTES, FONT_SHARED_ATLAS_MAGIC as ATLAS_MAGIC,
    FONT_SHARED_GLYPH_COUNT as GLYPH_CNT, FONT_SHARED_HEADER_BYTES as HDR_BYTES,
    FONT_SHARED_MASKS_OFF as MASKS_OFF, FONT_SHARED_MAX_MASK_BYTES as MAX_MASKS,
    SWAPCHAIN_MIN_RESERVE_PAGES as MIN_RES, ShadowAllocDecision as Dec,
    ShadowRebalanceAction as Reb, ShadowSwapchainPolicy, SharedGlyphAtlasHeader as AtlasHdr,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode as E;
use os_fontd_bin::FontDaemonService;
use os_gfx_raster::{
    AssetOutputKey as OutKey, LocalVisualAssetPool, PrebakedAsciiA8Atlas, WallpaperVariant as WV,
};
use os_svc_compositor::{
    A11Y_STATE_FOCUSED as FOC, A11Y_STATE_MODAL as MOD, A11Y_STATE_VISIBLE as VIS,
    A11yRole as Role, A11yTree, COMPD_WHOLE_FLIPS, FRAME_STAGE_FLUSH_ACKED as ST_FLUSH,
    FRAME_STAGE_PRESENTED as ST_PRES, FRAME_STAGE_RELEASED as ST_REL,
    FRAME_STAGE_SUBMITTED as ST_SUB, FenceStageTracker, FlexAlign as Align, FlexAxis as Axis,
    SlotDamagePlanner, measure_ascii_run, solve_flex_layout,
};

use m17_render_support::{fontd_call, oracle_atlas_crc, oracle_flex, rect, reseal_hdr, spec};

// 1. SlotDamagePlanner: 2-slot (h, n] buffer-age merge & COMPD_WHOLE_FLIPS = 4 warmup
#[test]
fn t01_slot_damage_planner_two_slot_buffer_age_parity_and_warmup() {
    assert_eq!(COMPD_WHOLE_FLIPS, 4);
    let full = rect(0, 0, 1280, 720);
    let mut p = SlotDamagePlanner::<2, 4, 8>::ZERO;
    p.set_output_geometry(1280, 720);
    assert_eq!(p.whole_flips_remaining(), 4);

    // Warmup frames 1..=4 across slots 0, 1, 0, 1 emit full-output repaints.
    let warm = [
        rect(10, 10, 40, 40),
        rect(100, 10, 40, 40),
        rect(200, 10, 40, 40),
        rect(300, 10, 40, 40),
    ];
    for (i, &r) in warm.iter().enumerate() {
        let (d, zw) = p.plan_for_slot(i & 1, &[r], &[]);
        assert!(!zw && d.as_slice() == [full]);
        assert_eq!(p.whole_flips_remaining(), 3 - i as u8);
    }

    // Frame 5 on slot 0: (3, 5] = warm[3] + r5; Frame 6 on slot 1: (4, 6] = r5 + r6.
    let (r5, r6) = (rect(400, 50, 60, 30), rect(520, 80, 50, 50));
    let (d5, zw5) = p.plan_for_slot(0, &[r5], &[]);
    assert!(!zw5 && d5.len() == 2 && p.full_resets() == 4);
    assert!(d5.as_slice().contains(&warm[3]) && d5.as_slice().contains(&r5));
    assert!(!d5.as_slice().contains(&warm[2]));

    let (d6, zw6) = p.plan_for_slot(1, &[r6], &[]);
    assert!(!zw6 && d6.len() == 2 && d6.as_slice().contains(&r5) && d6.as_slice().contains(&r6));

    // Back-to-back slot 1 (age 1 -> r7), then slot 0 (h=5, n=8 -> age 3 = r6 + r7 + r8).
    let (r7, r8) = (rect(640, 120, 30, 30), rect(760, 160, 40, 20));
    let (d7, zw7) = p.plan_for_slot(1, &[r7], &[]);
    assert!(!zw7 && d7.as_slice() == [r7]);
    let (d8, zw8) = p.plan_for_slot(0, &[r8], &[]);
    assert!(!zw8 && d8.len() == 3);
    assert!(
        d8.as_slice().contains(&r6) && d8.as_slice().contains(&r7) && d8.as_slice().contains(&r8)
    );

    // Reset re-arms COMPD_WHOLE_FLIPS = 4 full repaints even with empty damage.
    p.reset_swapchain();
    for s in 0..COMPD_WHOLE_FLIPS {
        let (d, zw) = p.plan_for_slot(usize::from(s) & 1, &[], &[]);
        assert!(!zw && d.as_slice() == [full]);
    }
    assert_eq!((p.whole_flips_remaining(), p.full_resets()), (0, 8));
}

// 2. SlotDamagePlanner: empty_damage => zero-write skip & omit_repair subtraction
#[test]
fn t02_slot_damage_planner_zero_write_skip_and_omit_repair() {
    let mut p = SlotDamagePlanner::<2, 4, 8>::ZERO;
    p.set_output_geometry(800, 600);
    for i in 0..COMPD_WHOLE_FLIPS {
        assert!(!p.plan_for_slot(usize::from(i) & 1, &[], &[]).1);
    }
    let frames = p.total_frames();

    // Empty and zero-area damage skip writes without advancing frame counter.
    let (l0, zw0) = p.plan_for_slot(0, &[], &[]);
    let (l1, zw1) = p.plan_for_slot(1, &[DirtyRect::ZERO], &[]);
    assert!(zw0 && l0.is_empty() && zw1 && l1.is_empty());
    assert_eq!((p.zero_write_skips(), p.total_frames()), (2, frames));

    // Fully occluded age-1 frame skips writes and increments rects_culled.
    let _ = p.plan_for_slot(0, &[rect(20, 20, 50, 50)], &[]);
    let occ = rect(100, 100, 60, 60);
    let (occl, zw_o) = p.plan_for_slot(0, &[occ], &[occ]);
    assert!(zw_o && occl.is_empty() && p.zero_write_skips() == 3 && p.rects_culled() >= 1);

    // Full omit_repair strips rect_a from retained history before slot 1 merges.
    let (ra, rb, rc) = (
        rect(10, 10, 100, 80),
        rect(300, 300, 80, 60),
        rect(550, 120, 40, 40),
    );
    let _ = p.plan_for_slot(0, &[ra, rb], &[]);
    assert!(p.omit_repair(ra) >= 1);
    let (m, zw_m) = p.plan_for_slot(1, &[rc], &[]);
    assert!(!zw_m && m.as_slice().contains(&rb) && m.as_slice().contains(&rc));
    assert!(m.as_slice().iter().all(|r| r.intersect(ra).is_empty()));

    // Partial omit_repair removes only the covered left half, preserving the right strip.
    let (left, right) = (rect(100, 200, 100, 40), rect(200, 200, 100, 40));
    let _ = p.plan_for_slot(0, &[rect(100, 200, 200, 40)], &[]);
    let _ = p.omit_repair(left);
    let (part, _) = p.plan_for_slot(1, &[rect(0, 0, 10, 10)], &[]);
    assert!(part.as_slice().contains(&right));
    assert!(part.as_slice().iter().all(|r| r.intersect(left).is_empty()));
}

// 3. FenceStageTracker: 4-stage monotonic progression & Argus stale-gen rejection
#[test]
fn t03_fence_stage_tracker_monotonic_stages_and_stale_gen_rejection() {
    let mut t = FenceStageTracker::ZERO;
    assert!(!t.ack_stage(0, ST_FLUSH, ST_REL) && !t.ack_stage(1, ST_PRES, ST_REL));
    assert!(!t.begin_submit(0, ST_SUB) && t.late_completions_rejected() == 2);

    // Gen 1 walks all 4 stages; duplicate RELEASED is idempotent.
    assert!(t.begin_submit(1, ST_SUB) && !t.begin_submit(1, ST_SUB));
    assert_eq!((t.in_flight_gen(), t.stage_mask()), (1, ST_SUB));
    assert!(t.ack_stage(1, ST_FLUSH, ST_REL) && t.ack_stage(1, ST_PRES, ST_REL));
    assert_eq!(t.completed_frames(), 0);
    assert!(t.ack_stage(1, ST_REL, ST_REL) && t.ack_stage(1, ST_REL, ST_REL));
    let all = ST_SUB | ST_FLUSH | ST_PRES | ST_REL;
    assert_eq!((t.stage_mask(), t.completed_frames()), (all, 1));

    // Gen 2 rejects regressing submit, late gen 1 completion, and future gen 3 spoof.
    assert!(t.begin_submit(2, ST_SUB) && !t.begin_submit(1, ST_SUB));
    assert!(!t.ack_stage(1, ST_REL, ST_REL) && !t.ack_stage(3, ST_REL, ST_REL));
    assert_eq!((t.late_completions_rejected(), t.stage_mask()), (4, ST_SUB));
    assert!(t.ack_stage(2, all, ST_REL) && t.completed_frames() == 2);
}

// 4. ShadowSwapchainPolicy::decide_allocation across 720p/1080p/1600p/4K (no cliff)
#[test]
fn t04_shadow_swapchain_policy_adaptive_allocation_no_resolution_cliff() {
    let pol = ShadowSwapchainPolicy::DEFAULT;
    let res = pol.reserve_pages;
    assert_eq!(res, MIN_RES);

    let modes = [
        (1280u32, 720u32, 900u32),
        (1920, 1080, 2025),
        (2560, 1600, 4000),
        (3840, 2160, 8100),
    ];
    for (w, h, bp) in modes {
        assert_eq!(ShadowSwapchainPolicy::single_buffer_pages(w, h), Some(bp));
        let (two, nd, ns) = (bp * 2, bp * 2 + res, bp + res / 2);

        // No >1080p auto-downgrade cliff: every mode selects DoubleBufferDirect when RAM fits.
        let exp_dir = Dec::DoubleBufferDirect {
            buf_pages: bp,
            total_pages: two,
        };
        let exp_cmp = Dec::DoubleBufferAfterCompact {
            buf_pages: bp,
            total_pages: two,
            compact_target_pages: 512,
        };
        let exp_sng = Dec::SingleBufferMemoryBound { buf_pages: bp };
        assert_eq!(pol.decide_allocation(w, h, nd, 0), exp_dir);
        assert_eq!(pol.decide_allocation(w, h, nd - 512, 512), exp_cmp);
        assert_eq!(pol.decide_allocation(w, h, ns, 64), exp_sng);
        assert_eq!(
            pol.decide_allocation(w, h, ns - 1, 0),
            Dec::DirectGopFallback
        );
    }

    // Invalid or >32 MiB geometries fail closed to DirectGopFallback.
    for (w, h) in [
        (0, 720),
        (1280, 0),
        (8193, 1080),
        (1920, 4321),
        (4096, 2160),
    ] {
        assert_eq!(ShadowSwapchainPolicy::single_buffer_pages(w, h), None);
        assert_eq!(
            pol.decide_allocation(w, h, u32::MAX / 2, 0),
            Dec::DirectGopFallback
        );
    }
}

// 5. ShadowSwapchainPolicy::evaluate_rebalance dynamic runtime transitions
#[test]
fn t05_shadow_swapchain_policy_dynamic_rebalance_transitions() {
    let pol = ShadowSwapchainPolicy::DEFAULT;
    let (res, b4k) = (pol.reserve_pages, 8100u32);
    let prom = b4k + res + res / 2;

    assert_eq!(pol.evaluate_rebalance(1, 0, 100_000, 0, 0), Reb::Hold);
    assert_eq!(pol.evaluate_rebalance(1, 0, prom - 1, 0, b4k), Reb::Hold);
    assert_eq!(pol.evaluate_rebalance(1, 1, prom + 4096, 0, b4k), Reb::Hold);
    assert_eq!(
        pol.evaluate_rebalance(1, 0, prom, 0, b4k),
        Reb::ExpandToDouble { extra_pages: b4k }
    );

    // Elevated pressure compacts min(deficit, reclaimable) to preserve double buffering.
    let cmp1000 = Reb::CompactToPreserveDouble { target_pages: 1000 };
    let cmp350 = Reb::CompactToPreserveDouble { target_pages: 350 };
    assert_eq!(
        pol.evaluate_rebalance(2, 1, res - 1000, 2000, b4k),
        Reb::Hold
    );
    assert_eq!(pol.evaluate_rebalance(2, 2, res - 1000, 2000, b4k), cmp1000);
    assert_eq!(pol.evaluate_rebalance(2, 2, res - 1000, 350, b4k), cmp350);
    assert_eq!(pol.evaluate_rebalance(2, 2, res - 1000, 0, b4k), Reb::Hold);

    // Critical pressure (>=3) below half-reserve releases secondary; at half-reserve compacts first.
    let cmp500 = Reb::CompactToPreserveDouble { target_pages: 500 };
    let rel = Reb::ReleaseSecondaryUnderCritical { freed_pages: b4k };
    assert_eq!(pol.evaluate_rebalance(2, 2, res / 2 - 1, 0, b4k), Reb::Hold);
    assert_eq!(pol.evaluate_rebalance(2, 3, res / 2, 500, b4k), cmp500);
    assert_eq!(pol.evaluate_rebalance(2, 3, res / 2 - 1, 500, b4k), rel);
}

// 6. SharedGlyphAtlasHeader 96 KiB RO seal/decode & tamper fail-closed rejection
#[test]
fn t06_shared_glyph_atlas_header_seal_decode_and_tamper_rejection() {
    assert_eq!(ATLAS_BYTES, 96 * 1024);
    let mbytes = (GLYPH_CNT * 12 * 24) as u32;
    let hdr = AtlasHdr::seal_for(12, 24, 9, mbytes, 0xCAFE_BABE);
    let raw = hdr.to_le_bytes();

    assert_eq!(AtlasHdr::decode_and_verify(&raw), Some(hdr));
    assert_eq!(
        (hdr.magic, hdr.masks_offset as usize),
        (ATLAS_MAGIC, MASKS_OFF)
    );
    assert!(AtlasHdr::decode_and_verify(&[]).is_none());
    assert!(AtlasHdr::decode_and_verify(&raw[..HDR_BYTES - 1]).is_none());

    // Any 1-bit flip across [0..32) MUST fail CRC verification.
    for i in 0..32usize {
        let mut f = raw;
        f[i] ^= 0x01;
        assert!(AtlasHdr::decode_and_verify(&f).is_none());
    }

    // Re-CRC'd semantic tamper vectors (bad magic/version/dims/count/offset/bounds) MUST fail.
    let patches: &[(usize, &[u8])] = &[
        (0, b"GFA2"),
        (4, &2u16.to_le_bytes()),
        (6, &[0]),
        (7, &[0]),
        (8, &((GLYPH_CNT + 1) as u16).to_le_bytes()),
        (16, &64u32.to_le_bytes()),
        (20, &((MAX_MASKS + 1) as u32).to_le_bytes()),
        (20, &(mbytes - 1).to_le_bytes()),
    ];
    for &(off, bytes) in patches {
        let mut t = raw;
        t[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(AtlasHdr::decode_and_verify(&reseal_hdr(t)).is_none());
    }
}

// 7. FONTD_OP_EXPORT_SHARED_ATLAS CRC32C parity vs PrebakedAsciiA8Atlas + epoch stability
#[test]
fn t07_fontd_export_shared_atlas_crc32c_parity_and_epoch_stability() {
    let mut ref_atlas = Box::new(PrebakedAsciiA8Atlas::ZERO);
    let mut svc = Box::new(FontDaemonService::ZERO);
    let mut buf = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

    let inv_gen = E::InvalidGeneration.as_u16();
    let inv_fld = E::InvalidField.as_u16();
    assert_eq!(
        fontd_call(&mut svc, &mut buf, OP_EXP, 1, 1, (12, 24)).status,
        inv_gen
    );
    assert_eq!(
        fontd_call(&mut svc, &mut buf, OP_ACT, 3, 2, (0, 0)).status,
        0
    );
    for dims in [(0u64, 24u64), (17, 24), (12, 33)] {
        assert_eq!(
            fontd_call(&mut svc, &mut buf, OP_EXP, 3, 3, dims).status,
            inv_fld
        );
    }

    let Some(crc12) = oracle_atlas_crc(&mut ref_atlas, 12, 24) else {
        assert_ne!(0, 0);
        return;
    };
    let e1 = fontd_call(&mut svc, &mut buf, OP_EXP, 3, 4, (12, 24));
    let ep1 = e1.results[3] as u32;
    assert_eq!((e1.status, e1.payload_len as usize), (0, HDR_BYTES));
    assert_eq!(
        (e1.results[0] as usize, e1.results[1]),
        (ATLAS_BYTES, (GLYPH_CNT * 12 * 24) as u64)
    );
    assert_eq!(e1.results[2], u64::from(crc12));
    assert!(ep1 >= 1);
    let h1 = AtlasHdr::decode_and_verify(&buf[..HDR_BYTES]);
    assert!(
        matches!(h1, Some(h) if h.cell_w == 12 && h.cell_h == 24 && h.epoch == ep1 && h.masks_crc32c == crc12)
    );

    // Cache hit preserves exact CRC32C and keeps epoch strictly stable.
    let e2 = fontd_call(&mut svc, &mut buf, OP_EXP, 3, 5, (12, 24));
    assert_eq!((e2.status, e2.results[2]), (0, u64::from(crc12)));
    assert_eq!((e2.results[3] >> 32, e2.results[3] as u32), (1, ep1));

    // Re-bake at 10x20 misses cache, advances epoch, and matches 10x20 oracle CRC32C.
    let Some(crc10) = oracle_atlas_crc(&mut ref_atlas, 10, 20) else {
        assert_ne!(0, 0);
        return;
    };
    let e3 = fontd_call(&mut svc, &mut buf, OP_EXP, 3, 6, (10, 20));
    assert_eq!(
        (e3.status, e3.results[1], e3.results[2]),
        (0, (GLYPH_CNT * 10 * 20) as u64, u64::from(crc10))
    );
    assert_eq!((e3.results[3] >> 32, e3.results[3] as u32), (0, ep1 + 1));
}

// 8. AssetOutputKey::wallpaper_geom_matches invalidation across all key fields
#[test]
fn t08_asset_output_key_invalidation_across_all_fields() {
    let base = OutKey {
        output_gen: 1,
        width_px: 1280,
        height_px: 720,
        scale_px: 100,
        theme_preset_id: 0,
        variant: WV::Wide,
        pixel_format: 0,
        policy_locked: false,
    };
    let diff_scale = OutKey {
        scale_px: 150,
        ..base
    };
    assert!(base.wallpaper_geom_matches(&base) && !base.wallpaper_geom_matches(&diff_scale));

    let mut mutated = [base; 9];
    mutated[0].theme_preset_id = 2;
    mutated[1].pixel_format = 1;
    mutated[2].output_gen = 2;
    mutated[3].policy_locked = true;
    mutated[4].variant = WV::Narrow;
    mutated[5].variant = WV::LowColor;
    mutated[6].variant = WV::SolidOnly;
    mutated[7].width_px = 1920;
    mutated[8].height_px = 1080;

    let mut pool = Box::new(LocalVisualAssetPool::ZERO);
    pool.sync_output_key(base);
    pool.sync_output_key(diff_scale);
    assert_eq!(pool.telemetry().invalidations, 1);
    pool.sync_output_key(diff_scale);
    assert_eq!(pool.telemetry().invalidations, 1);

    for (idx, &key) in mutated.iter().enumerate() {
        assert!(
            !base.wallpaper_geom_matches(&key),
            "mutation #{idx} must mismatch"
        );
        pool.sync_output_key(base);
        let before = pool.telemetry().invalidations;
        pool.sync_output_key(key);
        assert_eq!(pool.telemetry().invalidations, before + 1);
    }
}

// 9. solve_flex_layout differential oracle (row/col, gap, grow/clamp, alignment)
#[test]
fn t09_solve_flex_layout_differential_oracle() {
    let grow = [
        spec(50, 40, 30, 64),
        spec(40, 80, 140, 128),
        spec(30, 70, 60, 64),
    ];
    let tight = [
        spec(70, 70, 20, 0),
        spec(90, 90, 40, 256),
        spec(50, 50, 20, 0),
    ];
    let cases = [
        (rect(20, 40, 420, 100), 10u16, &grow[..]),
        (rect(10, 15, 120, 80), 12, &tight[..]),
    ];

    for &(box_r, gap, items) in &cases {
        for axis in [Axis::Row, Axis::Column] {
            for align in [Align::Start, Align::Center, Align::End, Align::Stretch] {
                let mut act = [DirtyRect::ZERO; 4];
                let n = solve_flex_layout(box_r, axis, align, gap, items, &mut act);
                let exp = oracle_flex(box_r, axis, align, gap, items, act.len());
                assert_eq!((n, &act[..n]), (exp.len(), exp.as_slice()));
                for r in &act[..n] {
                    if !r.is_empty() {
                        assert!(r.x >= box_r.x && r.y >= box_r.y);
                        assert!(r.right() <= box_r.right() && r.bottom() <= box_r.bottom());
                    }
                }
            }
        }
    }

    // Overflow items clamp strictly to zero main-axis extent; degenerate inputs never panic.
    let mut ov = [DirtyRect::ZERO; 3];
    let n_ov = solve_flex_layout(
        rect(10, 15, 120, 80),
        Axis::Column,
        Align::Start,
        12,
        &tight,
        &mut ov,
    );
    assert_eq!(
        (n_ov, ov[0].height, ov[1].height, ov[2].height),
        (3, 70, 0, 0)
    );

    let mut one = [DirtyRect::ZERO; 1];
    let b = rect(0, 0, 200, 50);
    assert_eq!(
        solve_flex_layout(DirtyRect::ZERO, Axis::Row, Align::Start, 4, &grow, &mut one),
        0
    );
    assert_eq!(
        solve_flex_layout(b, Axis::Row, Align::Start, 4, &[], &mut one),
        0
    );
    assert_eq!(
        solve_flex_layout(b, Axis::Row, Align::Stretch, u16::MAX, &grow, &mut one),
        1
    );
    assert_eq!(one[0].height, 50);
}

// 10. measure_ascii_run multiline/control/width metrics & zero-overflow bounds
#[test]
fn t10_measure_ascii_run_metrics_control_bytes_and_overflow_bounds() {
    let atlas = AtlasHdr::seal_for(12, 24, 1, 95 * 12 * 24, 0);
    let m1 = measure_ascii_run(&atlas, b"hello", 60);
    let m2 = measure_ascii_run(&atlas, b"hello world", 65);
    assert_eq!(
        (m1.glyphs_visible, m1.width_px, m1.height_px, m1.truncated),
        (5, 60, 24, false)
    );
    assert_eq!(
        (m2.glyphs_visible, m2.width_px, m2.height_px, m2.truncated),
        (5, 60, 24, true)
    );

    // Multiline/control/ANSI bytes keep single-row cell_h with exact byte-cell width.
    let ctrl = b"line1\nline2\t\x1b[31m\0";
    let mc = measure_ascii_run(&atlas, ctrl, 120);
    let mf = measure_ascii_run(&atlas, ctrl, 300);
    assert_eq!(
        (mc.glyphs_visible, mc.width_px, mc.height_px, mc.truncated),
        (10, 120, 24, true)
    );
    assert_eq!(
        (mf.glyphs_visible as usize, mf.width_px as usize),
        (ctrl.len(), ctrl.len() * 12)
    );
    assert!(!mf.truncated);

    // Zero cell dims, empty text, and max_width < cell_w never divide by zero.
    let z0 = measure_ascii_run(&AtlasHdr::ZERO, b"", 0);
    let z1 = measure_ascii_run(&AtlasHdr::ZERO, b"abc", 100);
    let nw = measure_ascii_run(&atlas, b"a", 11);
    assert_eq!(
        (z0.glyphs_visible, z0.truncated, z1.truncated, nw.truncated),
        (0, false, true, true)
    );

    // Extreme u16::MAX bounds with large slice compute exact non-overflowing metrics.
    let max_a = AtlasHdr {
        cell_w: u8::MAX,
        cell_h: u8::MAX,
        ..AtlasHdr::ZERO
    };
    let big = vec![b'X'; 4096];
    let mm = measure_ascii_run(&max_a, &big, u16::MAX);
    let exp_vis = u16::MAX / u16::from(u8::MAX);
    assert_eq!(
        (mm.glyphs_visible, mm.height_px, mm.truncated),
        (exp_vis, u16::from(u8::MAX), true)
    );
    assert_eq!(
        u32::from(mm.width_px),
        u32::from(exp_vis) * u32::from(u8::MAX)
    );
}

// 11. A11yTree duplicate-ID/self-cycle rejection, topmost hit-test & focus
#[test]
fn t11_a11y_tree_cycle_duplicate_rejection_hit_test_and_focus() {
    let mut t = A11yTree::<4>::ZERO;
    assert!(!t.push_node(0, 0, Role::DesktopRoot, VIS, rect(0, 0, 100, 100), 0, "bad"));
    assert!(!t.push_node(
        1,
        1,
        Role::DesktopRoot,
        VIS,
        rect(0, 0, 100, 100),
        0,
        "cycle"
    ));
    assert_eq!((t.len(), t.epoch()), (0, 0));

    let long_lbl = "terminal-window-with-very-long-label-truncated-at-30";
    assert!(t.push_node(
        1,
        0,
        Role::DesktopRoot,
        VIS,
        rect(0, 0, 1280, 720),
        0,
        "desktop"
    ));
    assert!(t.push_node(
        2,
        1,
        Role::Window,
        VIS | FOC,
        rect(100, 100, 400, 300),
        10,
        long_lbl
    ));
    assert!(!t.push_node(2, 1, Role::Button, VIS, rect(0, 0, 10, 10), 11, "dup"));
    assert!(t.push_node(3, 2, Role::Button, VIS, rect(150, 150, 120, 40), 20, "run"));
    assert!(t.push_node(
        4,
        2,
        Role::ModalDialog,
        MOD,
        rect(150, 150, 120, 40),
        30,
        "hidden"
    ));
    assert!(!t.push_node(5, 1, Role::Taskbar, VIS, rect(0, 680, 1280, 40), 40, "bar"));
    assert_eq!((t.len(), t.focused_id()), (4, 2));

    // Topmost hit-test skips hidden modal (id=4), returns button (3), window (2), desktop (1).
    assert!(matches!(t.hit_test(160, 160), Some(n) if n.node_id == 3 && n.role == Role::Button));
    assert!(matches!(t.hit_test(110, 110), Some(n) if n.node_id == 2 && n.label_str().len() == 30));
    assert!(matches!(t.hit_test(10, 10), Some(n) if n.node_id == 1));
    assert!(t.hit_test(1280, 720).is_none());

    let ep = t.epoch();
    t.clear();
    assert!(t.is_empty() && t.focused_id() == 0 && t.epoch() == ep.wrapping_add(1));
    assert!(t.push_node(
        9,
        0,
        Role::Terminal,
        VIS | FOC,
        rect(0, 0, 50, 50),
        1,
        "tty"
    ));
    assert_eq!(t.focused_id(), 9);
    // Multi-byte UTF-8 truncation at 30 B boundary must preserve valid UTF-8 prefix.
    assert!(t.push_node(
        10,
        9,
        Role::Button,
        VIS,
        rect(1, 1, 10, 10),
        2,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa中"
    ));
    assert!(
        matches!(t.hit_test(2, 2), Some(n) if n.label_str() == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    // Overflow flex cursor stays clamped to container bounds and never wraps u16.
    let items = [spec(100, 100, 20, 0); 3];
    let mut out = [rect(0, 0, 0, 0); 3];
    let n = solve_flex_layout(
        rect(10, 10, 100, 40),
        Axis::Row,
        Align::Start,
        60_000,
        &items,
        &mut out,
    );
    assert_eq!(n, 3);
    assert_eq!(out[1].x, 110);
    assert_eq!(out[2].x, 110);
    assert_eq!(out[1].width, 0);
    assert_eq!(out[2].width, 0);
    // Extreme reserve_pages saturates cleanly without debug-overflow panic.
    let extreme = ShadowSwapchainPolicy {
        reserve_pages: u32::MAX,
    };
    assert_eq!(extreme.evaluate_rebalance(1, 0, 10_000, 0, 1024), Reb::Hold);
}
