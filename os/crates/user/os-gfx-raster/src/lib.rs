//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap visual rasterization & font atlas
//! library for GateOS Ring 1 compositor and Ring 2 GUI/console applications (`os-gfx-raster`).
//!
//! Strictly decoupled from Layer 0 `os-abi`, Ring 0 (`os-tcb`/`os-arch-x86_64`/`os-kernel`),
//! UEFI boot, and `os-drv-*` scanout drivers (mechanically enforced by `os-gates::OS_LAYER_DAG_STRICT`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod chrome;
pub mod cursor_art;
pub mod display_packed_raster;
pub mod display_raster;
pub mod glyph_font;
pub mod icons;
pub mod input_ux;
pub mod layout_geom;
pub mod palettes;
pub mod rounded;
pub mod scaled_raster;
pub mod swar_pixel;
pub mod tokens;
pub mod viewport;
pub mod wallpaper;
pub mod widgets;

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
    rasterize_packed_grid_band, rasterize_packed_grid_band_with_cache,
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
    BreakpointClass, COMMAND_TABLE_MAX_COLS, CaptureCancelReason, ChromeSizeMetrics, FocusIdentity,
    PointerCaptureFsm, RectI32, WindowEdgeMode, anchor_popover_rect, compute_shared_edges,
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
    SCROLL_FADE_7STOP_Q8, blend_argb32_pair_swar, blend_argb32_row_solid_swar,
    blend_argb32_row_swar, blend_argb32_scalar, box_blur_horizontal_u32, diff_u32_span_swar,
    dim_scanline_50pct_swar, fade_scanline_7stop_swar,
};
pub use tokens::{
    THEME_TOKENS, ThemeTokenRecord, resolve_accessible_fg, theme_tokens_by_id,
    theme_tokens_by_preset, verify_token_isolation,
};
pub use viewport::{viewport_pad_x, viewport_row_y_bounds};
pub use wallpaper::{
    WALLPAPER_RIDGE_STOPS, WALLPAPER_SILK_STOPS, WALLPAPER_SKY_STOPS, WALLPAPER_WAVE_STOPS,
    WallpaperVariant, draw_silk_wallpaper_band, draw_silk_wallpaper_band_clipped,
};
pub use widgets::{
    BadgeKind, BadgeSpec, ButtonSpec, FocusRingSpec, ProgressBarSpec, StatusBannerSpec,
    WidgetBandTarget, compute_progress_fill_px, draw_badge_band, draw_button_band,
    draw_focus_ring_band, draw_progress_bar_band, draw_status_banner_band,
};
