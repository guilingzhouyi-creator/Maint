//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap visual rasterization & font atlas
//! library for GateOS Ring 1 compositor and Ring 2 GUI/console applications (`os-gfx-raster`).
//!
//! Strictly decoupled from Layer 0 `os-abi`, Ring 0 (`os-tcb`/`os-arch-x86_64`/`os-kernel`),
//! UEFI boot, and `os-drv-*` scanout drivers (mechanically enforced by `os-gates::OS_LAYER_DAG_STRICT`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod aa_font;
pub mod asset_pool;
pub use display_raster::chrome;
pub use swar_pixel::cursor_art;
pub mod display_packed_raster;
pub mod display_raster;
pub mod glyph_font;
pub use aa_font::input_ux;
pub use widgets::icons;
pub mod layout_geom;
pub use palettes::linear_color;
pub mod palettes;
pub use display_packed_raster::scaled_raster;
pub use glyph_font::rounded;
pub mod swar_pixel;
pub use palettes::tokens;
pub use swar_pixel::viewport;
pub mod wallpaper;
pub mod widgets;

pub use asset_pool::{
    AssetLifecycleState, AssetOutputKey, AssetPageSlot, AssetPoolLifecycleFsm, AssetSizeBucket,
    LocalVisualAssetPool, OPTICAL_A8_CACHE_SLOTS, OPTICAL_A8_MAX_DIM, OpticalA8MaskCache,
    PoolReuseTelemetry, StagingUploadLease, blit_a8_mask_tinted_band,
    fill_linear_gradient_row_bayer, rasterize_optical_icon_a8,
};

pub use aa_font::{
    ASCII_ATLAS_COUNT, ASCII_ATLAS_FIRST, ASCII_ATLAS_GLYPH_STRIDE_MAX, ASCII_ATLAS_MAX_CELL_H,
    ASCII_ATLAS_MAX_CELL_W, ASCII_ATLAS_POOL_BYTES, GlyphAtlasRef, LinearAaRamp17,
    PrebakedAsciiA8Atlas, raster_glyph_a8_slice_band, raster_glyph_a8_slice_band_ops,
    rasterize_glyph_a8_mask, sample_glyph_a8,
};
pub use chrome::{
    blend_or_fill_rect_band, draw_ascii_bytes_scaled_band, draw_ascii_scaled_band,
    draw_desktop_gradient_band, draw_window_chrome_band, fill_rect_band, stroke_rect_band,
};
pub use cursor_art::{
    CursorShape, PointerBallisticsProfile, PointerBallisticsQ16, draw_cursor_aa_band,
    rasterize_hw_cursor_rgba64,
};
pub use display_packed_raster::{
    BandPaletteCache, CONTRAST_OK_MASK, ENCODED_CLIENT_PALETTES, encode_palette_lut,
    rasterize_packed_grid_band, rasterize_packed_grid_band_with_atlas,
    rasterize_packed_grid_band_with_atlas_ref_ops, rasterize_packed_grid_band_with_cache,
};
pub use display_raster::{
    coalesce_dirty_rects, coalesce_dirty_rects_exact, draw_ascii_clipped, draw_ascii_clipped_band,
    erase_rect_band, rasterize_scrollbar_band, rasterize_soa_grid_diff_raw, write_glyph_row_8px,
};
pub use glyph_font::{
    Ascii8x16FontAtlas, GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS,
    GLYPH_OS_BADGE, GlyphAtlas8x16, ascii_glyph_8x16_ref, glyph_8x16, glyph_8x16_ref,
};
pub use icons::{
    OPTICAL_ICON_SIZES, OpticalIconKind, T2_MODAL_DARK_SPEC, T2_MODAL_HIGH_CONTRAST_SPEC,
    T2ModalPaletteSpec, draw_optical_icon_band, optical_icon_safe_margin, snap_optical_icon_size,
};
pub use input_ux::{
    ImeCompositionGuard, POINTER_DRAG_DEADZONE_PX, PointerDeadzoneFilter, SCROLL_LOCK_COOLDOWN_MS,
    ScrollLockGuard, strip_nested_border_rect,
};
pub use layout_geom::{
    A11ySemanticNode, BreakpointClass, COMMAND_TABLE_MAX_COLS, CaptureCancelReason,
    ChromeSizeMetrics, FinalLayoutEntry, FocusIdentity, LAYOUT_SCALE_DEADZONE_Q6,
    MeasureCacheEntry, PointerCaptureFsm, RectI32, SCENE_NODE_DISABLED, SCENE_NODE_FOCUSED,
    SCENE_NODE_HIT_ENABLED, SCENE_NODE_VISIBLE, SceneDrawCmd, SceneNodeHot, SceneSemanticRole,
    SeparatedLayoutCache, SingleSourceScene, WheelGlideQ16, WindowEdgeMode, anchor_popover_rect,
    compute_shared_edges,
};
pub use linear_color::{
    SWAR_LIN12_MASK, avg16_swar_lin12, bayer4x4_threshold_q4, blend_linear_rgb_q8,
    blend_swar_lin12_q8, dither_1d_row_q4, lin12_to_rgb, lin12_to_rgb_dithered, lin12_to_srgb8,
    rgb_to_lin12, rgb_to_swar_lin12, srgb8_to_lin12, swar_lin12_to_rgb_biased,
};
pub use palettes::{
    claude_dark_palette, client_palette_by_preset, high_contrast_palette, midnight_blue_palette,
    obsidian_glass_palette, slate_dark_palette, trusted_palette_by_preset, verify_preset_isolation,
};
pub use rounded::{
    CORNER_SDF_R4, CORNER_SDF_R8, CORNER_SDF_R12, apply_rounded_corners_band, corner_alpha_q8,
    draw_specular_rim_band, normalize_corner_radius,
};
pub use scaled_raster::write_glyph_row_scaled;
pub use swar_pixel::{
    RowSimdOps, SCROLL_FADE_7STOP_Q8, blend_argb32_pair_swar, blend_argb32_row_solid_swar,
    blend_argb32_row_swar, blend_argb32_scalar, box_blur_horizontal_u32, diff_u32_span_swar,
    dim_scanline_50pct_swar, fade_scanline_7stop_swar,
};
pub use tokens::{
    DESKTOP_COOL_CHROME_RGB, THEME_TOKENS, ThemeTokenRecord, resolve_accessible_fg,
    resolve_accessible_fg_rgb, theme_tokens_by_id, theme_tokens_by_preset, verify_token_isolation,
    wcag_contrast_ratio_x10, wcag_relative_luminance_q12,
};
pub use viewport::{viewport_pad_x, viewport_row_y_bounds};
pub use wallpaper::{
    WALLPAPER_CACHE_MAX_COLS, WALLPAPER_CURVE_COUNT, WALLPAPER_RIDGE_STOPS, WALLPAPER_SILK_STOPS,
    WALLPAPER_SKY_STOPS, WALLPAPER_WAVE_STOPS, WallpaperColumnCache, WallpaperColumnEdges,
    WallpaperVariant, draw_silk_wallpaper_band, draw_silk_wallpaper_band_cached,
    draw_silk_wallpaper_band_clipped, eval_column_edges, inv_hypot_from_slope_q5,
};
pub use widgets::{
    BadgeKind, BadgeSpec, ButtonSpec, FocusRingSpec, ProgressBarSpec, StatusBannerSpec,
    WidgetBandTarget, compute_progress_fill_px, draw_badge_band, draw_button_band,
    draw_focus_ring_band, draw_progress_bar_band, draw_status_banner_band,
};
