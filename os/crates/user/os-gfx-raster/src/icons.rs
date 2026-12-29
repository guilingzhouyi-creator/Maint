//! Optical-grid monochrome icons (`16 / 20 / 24 / 32`) for the active Ring 2 scope ONLY
//! (`DesktopBadge` + `Terminal`) and Layer 2 T2 trusted modal exact color spec constants
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
//!
//! Strictly excludes deferred Filesystem (`os-explorer-bin`) and Settings GUI icons.

use os_abi::display_abi::DirtyRect;

use crate::chrome::{fill_rect_band, stroke_rect_band};

/// Active optical icons (strictly scoped to Desktop & Terminal — no Files or Settings entries).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpticalIconKind {
    /// GateOS architectural arch-gate emblem (`gateos-desktop.svg` `#emblem`).
    DesktopBadge = 0,
    /// Framed prompt chevron (`>_`) terminal mark (`gateos-menu.svg` `#consoleIcon`).
    Terminal = 1,
    /// Doorframe + exit arrow (`Exit Desktop [E]`, `gateos-menu.svg`).
    ExitDesktop = 2,
    /// Open ring + top stem power glyph (`Shut Down [U]`, `gateos-menu.svg`).
    PowerOff = 3,
}

/// Canonical optical icon sizes (`20x20` leaves 2-unit safe margin on all sides).
pub const OPTICAL_ICON_SIZES: [u16; 4] = [16, 20, 24, 32];

/// Exact Layer 2 T2 trusted modal visual specification (`gateos-visual-spec.html`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct T2ModalPaletteSpec {
    pub scrim_argb: u32,
    pub bg_rgb: u32,
    pub border_rgb: u32,
    pub stamp_rgb: u32,
    pub title_rgb: u32,
    pub rule_rgb: u32,
    pub body_rgb: u32,
    pub border_px: u8,
    pub enter_confirm_allowed: bool,
}

pub const T2_MODAL_DARK_SPEC: T2ModalPaletteSpec = T2ModalPaletteSpec {
    scrim_argb: 0xD908_0B1B,
    bg_rgb: 0x005A_0416,
    border_rgb: 0x00FF_1E42,
    stamp_rgb: 0x0000_E5FF,
    title_rgb: 0x00FF_CC00,
    rule_rgb: 0x00FF_8C9E,
    body_rgb: 0x00FF_F1E8,
    border_px: 2,
    enter_confirm_allowed: false,
};

pub const T2_MODAL_HIGH_CONTRAST_SPEC: T2ModalPaletteSpec = T2ModalPaletteSpec {
    scrim_argb: 0xE600_0000,
    bg_rgb: 0x0058_0018,
    border_rgb: 0x00FF_0028,
    stamp_rgb: 0x0000_BBFF,
    title_rgb: 0x00FF_CC00,
    rule_rgb: 0x00FF_8C9E,
    body_rgb: 0x00FF_FFFF,
    border_px: 2,
    enter_confirm_allowed: false,
};

/// Snap an arbitrary requested pixel size to the nearest calibrated optical icon grid.
#[inline]
#[must_use]
pub const fn snap_optical_icon_size(px: u16) -> u16 {
    if px <= 18 {
        16
    } else if px <= 22 {
        20
    } else if px <= 28 {
        24
    } else {
        32
    }
}

/// Safe inner inset per optical icon size (`20` keeps explicit `2` unit safe border).
#[inline]
#[must_use]
pub const fn optical_icon_safe_margin(size_px: u16) -> u16 {
    match snap_optical_icon_size(size_px) {
        16 => 1,
        20 | 24 => 2,
        _ => 3,
    }
}

// ALLOW_REASON: zero-heap bare-metal icon helper shares fill/stroke call setup across shapes.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
fn icon_rect(
    surf: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    px: u32,
    st: u16,
) {
    let r = DirtyRect {
        x,
        y,
        width: w,
        height: h,
    };
    if st == 0 {
        fill_rect_band(surf, stride, band_y, band_h, r, px);
    } else {
        stroke_rect_band(surf, stride, band_y, band_h, r, st, px);
    }
}

/// Draw an optical monochrome icon inside `[x, x + size) × [y, y + size)` clipped to active band.
/// Active state fills accent emphasis + draws a bottom short bar indicator (non-color cue).
// ALLOW_REASON: zero-alloc bare-metal icon rasterizer accepts scalar bounds and encoded pixels.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_os = "none", inline(never))]
pub fn draw_optical_icon_band(
    surface: &mut [u32],
    stride: usize,
    band_y: u16,
    band_h: u16,
    x: u16,
    y: u16,
    size_px: u16,
    kind: OpticalIconKind,
    active: bool,
    fg_px: u32,
    accent_px: u32,
) {
    let sz = snap_optical_icon_size(size_px);
    let m = optical_icon_safe_margin(sz);
    let inner = sz.saturating_sub(m.saturating_mul(2));
    let stroke = if sz >= 24 { 2u16 } else { 1u16 };
    let icon_x = x.saturating_add(m);
    let icon_y = y.saturating_add(m);
    let main_px = if active { accent_px } else { fg_px };

    match kind {
        OpticalIconKind::DesktopBadge => {
            let q = inner.saturating_sub(stroke) / 2;
            let st = if active { 0 } else { stroke };
            for idx in 0..4u16 {
                icon_rect(
                    surface,
                    stride,
                    band_y,
                    band_h,
                    icon_x.saturating_add((idx & 1).saturating_mul(q + stroke)),
                    icon_y.saturating_add((idx >> 1).saturating_mul(q + stroke)),
                    q,
                    q,
                    main_px,
                    st,
                );
            }
        }
        OpticalIconKind::Terminal => {
            icon_rect(
                surface, stride, band_y, band_h, icon_x, icon_y, inner, inner, main_px, stroke,
            );
            let px0 = icon_x.saturating_add(stroke + 2);
            let py_mid = icon_y.saturating_add(inner / 2);
            let arm = (inner / 4).max(2);
            for step in 0..arm {
                let cx = px0.saturating_add(step);
                for ry in [
                    py_mid.saturating_sub(arm).saturating_add(step),
                    py_mid.saturating_add(arm.saturating_sub(step)),
                ] {
                    icon_rect(
                        surface, stride, band_y, band_h, cx, ry, stroke, stroke, main_px, 0,
                    );
                }
            }
            let bar_w = (inner / 3).max(3);
            let ux = px0.saturating_add(arm + 2);
            if ux.saturating_add(bar_w) <= icon_x.saturating_add(inner.saturating_sub(stroke)) {
                icon_rect(
                    surface,
                    stride,
                    band_y,
                    band_h,
                    ux,
                    py_mid.saturating_add(arm),
                    bar_w,
                    stroke,
                    main_px,
                    0,
                );
            }
        }
        OpticalIconKind::ExitDesktop => {
            icon_rect(
                surface,
                stride,
                band_y,
                band_h,
                icon_x,
                icon_y,
                inner / 2,
                inner,
                main_px,
                stroke,
            );
            icon_rect(
                surface,
                stride,
                band_y,
                band_h,
                icon_x + inner / 3,
                icon_y + inner / 2,
                inner.saturating_sub(inner / 3),
                stroke,
                main_px,
                0,
            );
        }
        OpticalIconKind::PowerOff => {
            icon_rect(
                surface,
                stride,
                band_y,
                band_h,
                icon_x + stroke,
                icon_y + stroke * 2,
                inner.saturating_sub(stroke * 2),
                inner.saturating_sub(stroke * 2),
                main_px,
                stroke,
            );
            icon_rect(
                surface,
                stride,
                band_y,
                band_h,
                icon_x + inner / 2,
                icon_y,
                stroke,
                inner / 2,
                main_px,
                0,
            );
        }
    }

    if active {
        let ind_w = (sz / 2).max(4);
        icon_rect(
            surface,
            stride,
            band_y,
            band_h,
            x.saturating_add((sz.saturating_sub(ind_w)) / 2),
            y.saturating_add(sz.saturating_sub(stroke)),
            ind_w,
            stroke,
            accent_px,
            0,
        );
    }
}
