//! Re-exports the single-source-of-truth 8x16 bitmap glyph atlas from `os-gfx-raster`.

pub use os_abi::display_geom::encode_pixel;
pub use os_gfx_raster::glyph_font::{
    GLYPH_CHECK, GLYPH_CHEVRON, GLYPH_CROSS, GLYPH_DOT, GLYPH_ELLIPSIS, GLYPH_OS_BADGE,
    GlyphAtlas8x16, glyph_8x16,
};
