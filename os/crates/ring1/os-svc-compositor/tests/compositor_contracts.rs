//! Contract tests for Ring 1 DOD `os-svc-compositor`.

use os_abi::color_abi::{ClientPaletteV2, PAL_BG, PAL_FG, PAL_PATH_FG};
use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2,
};
use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV, UI_PIXEL_FMT_BGRX8888};
use os_abi::display_abi::DirtyRectV2;
use os_abi::error::KernelErrorCode;
use os_svc_compositor::{
    CompositorEngine, GLYPH_CHEVRON, GlyphAtlas8x16, OcclusionClipper, RasterGridParams,
    TextSurfaceRasterizer, encode_pixel_v2, glyph_8x16,
};

#[test]
fn layer2_approval_mathematically_occludes_client_damage() {
    let mut pipe: CompositorEngine<8> = CompositorEngine::new();
    let l0 = SurfaceLayerDescV2 {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 1,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: DirtyRectV2 {
            x: 0,
            y: 0,
            width: 1024,
            height: 768,
        },
        shm_va_or_phys: 0x80_0100_0000,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(pipe.scene_mut().upsert_layer(l0).is_ok());
    assert!(pipe.scene().is_direct_blit_eligible());

    // Untrusted console domain without SURFACE_CAP_TRUSTED_OVERLAY CANNOT register Layer 2.
    let forged_l2 = SurfaceLayerDescV2 {
        z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
        surface_id: 99,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
        ..l0
    }
    .seal();
    assert_eq!(
        pipe.scene_mut().upsert_layer(forged_l2),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Capability-authorized domain registers trusted Layer 2 approval card at center.
    let occ = DirtyRectV2 {
        x: 200,
        y: 200,
        width: 400,
        height: 160,
    };
    let trusted_l2 = SurfaceLayerDescV2 {
        z_layer: CompositorLayerKind::Layer2TrustedApproval as u8,
        surface_id: 2,
        owner_domain_id: u32::from(DOMAIN_GOV),
        clip_rect: occ,
        flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        ..l0
    }
    .seal();
    assert!(pipe.scene_mut().upsert_layer(trusted_l2).is_ok());
    // Any delegated external domain carrying SURFACE_CAP_TRUSTED_OVERLAY is also accepted!
    let ext_trusted_l2 = SurfaceLayerDescV2 {
        surface_id: 3,
        owner_domain_id: 999,
        ..trusted_l2
    }
    .seal();
    assert!(pipe.scene_mut().upsert_layer(ext_trusted_l2).is_ok());
    assert!(pipe.scene_mut().remove_layer(3, 999).is_ok());
    assert!(!pipe.scene().is_direct_blit_eligible());

    let mut out = [DirtyRectV2::default(); 8];
    let n = pipe.plan_frame_blits(
        1024,
        768,
        &[DirtyRectV2 {
            x: 0,
            y: 0,
            width: 1024,
            height: 768,
        }],
        1024 * 768,
        &mut out,
    );
    assert_eq!(n, 4);
    for r in out.iter().take(n) {
        assert!(OcclusionClipper::intersect(*r, occ).is_empty());
    }
    let stats = pipe.snapshot_stats();
    assert_eq!(stats.approval_occlusions, 1);

    let (strips, cnt) = OcclusionClipper::subtract_occluder(occ, occ);
    assert_eq!(cnt, 0);
    let _ = strips;
}

#[test]
fn glyph_8x16_distinguishes_case_and_rasterizes_dirty_span_only() {
    assert_ne!(
        GlyphAtlas8x16::lookup(u16::from(b'A')),
        glyph_8x16(u16::from(b'a'))
    );
    assert_ne!(glyph_8x16(GLYPH_CHEVRON), [0u8; 16]);

    let w = 160usize;
    let h = 64usize;
    let mut fb = vec![0u32; w * h];
    let mut glyphs = [0x20u16; 16 * 3];
    let mut fgs = [PAL_FG; 16 * 3];
    let bgs = [PAL_BG; 16 * 3];
    glyphs[0] = GLYPH_CHEVRON;
    glyphs[1] = u16::from(b'a');
    fgs[0] = PAL_PATH_FG;
    let spans = [(0u8, 1u8), (0, 0), (0, 0)];
    let theme = ClientPaletteV2::slate_dark();
    let params = RasterGridParams {
        cols: 16,
        rows: 3,
        ring_top: 0,
        dirty_rows: 1,
        dirty_spans: &spans,
        cells_glyph: &glyphs,
        cells_fg: &fgs,
        cells_bg: &bgs,
        cursor_col: 2,
        cursor_row: 0,
        cursor_visible: false,
        fb_width: w as u16,
        fb_height: h as u16,
        fb_stride: w,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        theme,
    };
    let mut rects = [DirtyRectV2::default(); 4];
    let (n, px) = TextSurfaceRasterizer::rasterize_grid_diff(&params, &mut fb, &mut rects);
    assert_eq!(n, 1);
    assert_eq!(rects[0].width, 16);
    assert_eq!(rects[0].height, 16);
    assert_eq!(px, 256);
    let expected_path_px = encode_pixel_v2(theme.color(PAL_PATH_FG), UI_PIXEL_FMT_BGRX8888);
    assert!(fb.contains(&expected_path_px));
}
