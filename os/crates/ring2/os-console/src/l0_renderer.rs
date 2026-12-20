//! Pure Ring 2 Layer 0 client cell-grid rasterizer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly restricted to [`ClientPaletteV2`] (`0..=20`) resolved through
//! [`ClientColorResolver::resolve_pair`] — NEVER references [`os_abi::TrustedPaletteV2`],
//! Layer 2 approval overlays, or Ring 1 `os-svc-compositor`.

use os_abi::display_abi::{DirtyRectV2, RasterGridParams};
use os_abi::display_geom::{
    coalesce_dirty_rects as abi_coalesce_dirty_rects, rasterize_soa_grid_diff_raw,
};

/// Coalesce dirty row rectangles into a bounded set of frame blits (merges adjacent full-width rows).
pub fn coalesce_dirty_rects(src: &[DirtyRectV2], out: &mut [DirtyRectV2]) -> usize {
    abi_coalesce_dirty_rects(src, out)
}

/// Incremental Layer 0 SoA terminal grid rasterizer writing strictly to Ring 2's WB-RAM surface.
///
/// Every cell color pair passes through [`os_abi::color_abi::ClientColorResolver::resolve_pair`], guaranteeing:
/// - Trusted color indices (`240..=246`) and out-of-range indices clamp to client `Fg`/`Bg`.
/// - Zero-contrast invisible text (`fg == bg`) is remapped to canonical `(Fg, Bg)`.
pub fn rasterize_l0_grid_diff(
    params: &RasterGridParams<'_>,
    pixels: &mut [u32],
    out_rects: &mut [DirtyRectV2],
) -> (usize, u64) {
    if params.cols == 0 || params.rows == 0 || params.dirty_rows == 0 {
        return (0, 0);
    }
    let mut raw_rects = [DirtyRectV2::default(); 64];
    let (raw_count, px_count) = rasterize_soa_grid_diff_raw(params, pixels, &mut raw_rects);
    let merged = abi_coalesce_dirty_rects(&raw_rects[..raw_count], out_rects);
    (merged, px_count)
}
