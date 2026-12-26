//! Reusable zero-heap dual-track byte unit formatter bridging `SurfaceAppearanceSpec::UnitFormatMode`
//! (`Dual` / `Compact` / `Raw`) cleanly to `os_abi::units` without expanding `os-abi/src/codec/units.rs`.

use os_abi::appearance_abi::UnitFormatMode;
use os_abi::units::{
    ByteFormatStyle, bytes_styled_width, format_bytes_dual_parts, format_bytes_styled,
};

/// Map [`UnitFormatMode`] to canonical [`ByteFormatStyle`].
#[inline]
#[must_use]
pub const fn style_for_unit_mode(mode: UnitFormatMode) -> ByteFormatStyle {
    match mode {
        UnitFormatMode::Dual => ByteFormatStyle::DualIec,
        UnitFormatMode::Compact => ByteFormatStyle::Compact,
        UnitFormatMode::Raw => ByteFormatStyle::Raw,
    }
}

/// Format `bytes` into `dst[pos..]` according to `mode`, returning new end offset.
#[inline]
#[must_use]
pub fn format_bytes_for_mode(
    bytes: u64,
    mode: UnitFormatMode,
    dst: &mut [u8],
    pos: usize,
) -> usize {
    format_bytes_styled(bytes, style_for_unit_mode(mode), dst, pos)
}

/// Format `bytes` returning `(primary_end, total_end)` so callers can render the primary metric
/// brightly (`PAL_TOK_NUMBER`) and the secondary parenthetical dimmed (`PAL_TOK_MUTED`).
#[inline]
#[must_use]
pub fn format_dual_parts_for_mode(
    bytes: u64,
    mode: UnitFormatMode,
    dst: &mut [u8],
    pos: usize,
) -> (usize, usize) {
    format_bytes_dual_parts(bytes, style_for_unit_mode(mode), dst, pos)
}

/// Width-aware formatter: uses `mode` when it fits `max_cols`, automatically degrading `Dual`
/// to `Compact` before clipping so numeric precision is never lost mid-unit.
#[must_use]
pub fn format_bytes_fit_for_mode(
    bytes: u64,
    mode: UnitFormatMode,
    max_cols: usize,
    dst: &mut [u8],
    pos: usize,
) -> (usize, usize) {
    let style = style_for_unit_mode(mode);
    let eff = if style.is_dual() && bytes_styled_width(bytes, style) > max_cols {
        style.compact_fallback()
    } else {
        style
    };
    format_bytes_dual_parts(bytes, eff, dst, pos)
}
