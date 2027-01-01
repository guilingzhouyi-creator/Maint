//! Stateless, zero-heap, zero-syscall reusable Ring 2 UI widgets (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Aligns with `RING2_UI_CONTRACTS.md §1`, `RING2_VISUAL_COMPONENTS.md §2/§3`, and `GUI_DESIGN_SYSTEM.md §5`:
//! - Widgets hold ZERO portal/IPC/mutable domain ownership and emit ZERO side effects.
//! - Every component is cleanly dead-stripped by LLD when unused by a lean bare-metal binary.
//! - Band-staged rendering guarantees pixel-exact parity between full-frame and 64px band slices.
//!
//! Boundary status: `lib-only` (zero production binary callers at present; dead-stripped by LLD).

use os_abi::color_abi::{ConsoleThemePreset, PAL_TOK_ERROR};
use os_abi::display::ui_contract::UiComponentState;
use os_abi::display_abi::{DirtyRect, encode_pixel};

use crate::chrome::{draw_ascii_scaled_band, fill_rect_band, stroke_rect_band};
use crate::palettes::client_palette_by_preset;
use crate::tokens::ThemeTokenRecord;

/// Band rasterization target passed to stateless widgets (borrows caller's verified band surface).
pub struct WidgetBandTarget<'a> {
    pub surface: &'a mut [u32],
    pub stride: usize,
    pub band_y: u16,
    pub band_h: u16,
    pub pixel_format: u16,
    pub scale: u16,
}

impl WidgetBandTarget<'_> {
    #[inline]
    fn enc(&self, rgb: u32) -> u32 {
        encode_pixel(rgb, self.pixel_format)
    }

    #[inline]
    fn scale_clamped(&self) -> u16 {
        self.scale.clamp(1, 2)
    }

    #[inline]
    fn fill(&mut self, rect: DirtyRect, px: u32) {
        fill_rect_band(
            self.surface,
            self.stride,
            self.band_y,
            self.band_h,
            rect,
            px,
        );
    }

    #[inline]
    fn stroke(&mut self, rect: DirtyRect, w: u16, px: u32) {
        stroke_rect_band(
            self.surface,
            self.stride,
            self.band_y,
            self.band_h,
            rect,
            w,
            px,
        );
    }

    #[inline]
    fn text(&mut self, x: u16, y: u16, max_x: u16, s: &str, fg_px: u32, bg_px: u32) {
        let sc = self.scale_clamped();
        draw_ascii_scaled_band(
            self.surface,
            self.stride,
            self.band_y,
            self.band_h,
            x,
            y,
            max_x,
            s,
            fg_px,
            bg_px,
            sc,
        );
    }
}

#[inline]
const fn theme_error_rgb(tok: &ThemeTokenRecord) -> u32 {
    let preset = match ConsoleThemePreset::from_u16(tok.preset_id) {
        Some(p) => p,
        None => ConsoleThemePreset::SlateDark,
    };
    client_palette_by_preset(preset).colors[PAL_TOK_ERROR as usize]
}

/// Semantic visual badge category with non-color shape encoding (`RING2_VISUAL_COMPONENTS.md §1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeKind {
    /// Active: solid dot + label.
    Active = 0,
    /// Waiting / pending: hollow ring dot + label.
    Waiting = 1,
    /// Warning: accent outline + label.
    Warning = 2,
    /// Error / fault: error marker + label.
    Error = 3,
    /// Neutral muted metadata tag.
    Muted = 4,
}

/// Focus ring specification drawn LAST over component bounds (`GUI_DESIGN_SYSTEM.md §5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusRingSpec {
    pub rect: DirtyRect,
    pub state: UiComponentState,
}

/// Draw a continuous 2-unit focus ring with contrast isolation outline when `FOCUSED`.
pub fn draw_focus_ring_band(
    dst: &mut WidgetBandTarget<'_>,
    tok: &ThemeTokenRecord,
    spec: FocusRingSpec,
) {
    if spec.rect.is_empty() || !spec.state.contains(UiComponentState::FOCUSED) {
        return;
    }
    let ring_w = 2u16.saturating_mul(dst.scale_clamped());
    let (iso_px, focus_px) = (dst.enc(tok.bg_bot), dst.enc(tok.accent));
    dst.stroke(spec.rect, ring_w, focus_px);
    if spec.rect.width > ring_w.saturating_mul(2) && spec.rect.height > ring_w.saturating_mul(2) {
        dst.stroke(
            DirtyRect {
                x: spec.rect.x.saturating_add(ring_w),
                y: spec.rect.y.saturating_add(ring_w),
                width: spec.rect.width.saturating_sub(ring_w.saturating_mul(2)),
                height: spec.rect.height.saturating_sub(ring_w.saturating_mul(2)),
            },
            1,
            iso_px,
        );
    }
}

/// Stateless button specification (`GUI_DESIGN_SYSTEM.md §5`: primary accent or secondary surface).
#[derive(Debug, Clone, Copy)]
pub struct ButtonSpec<'a> {
    pub rect: DirtyRect,
    pub label: &'a str,
    pub state: UiComponentState,
    pub primary: bool,
}

/// Draw a stateless button and return its effective hit rectangle (empty when disabled/hidden).
pub fn draw_button_band(
    dst: &mut WidgetBandTarget<'_>,
    tok: &ThemeTokenRecord,
    spec: ButtonSpec<'_>,
) -> DirtyRect {
    if spec.rect.is_empty() {
        return DirtyRect::ZERO;
    }
    let s = dst.scale_clamped();
    let disabled = spec.state.contains(UiComponentState::DISABLED);
    let pressed = spec.state.contains(UiComponentState::PRESSED);
    let hovered = spec.state.contains(UiComponentState::HOVERED);
    let (bg_rgb, fg_rgb, border_rgb) = if disabled {
        (tok.surface0, tok.fg_muted, tok.border_blur)
    } else if spec.primary {
        let bg = if pressed {
            tok.border_focus
        } else {
            tok.accent
        };
        (bg, tok.bg_top, tok.accent)
    } else if pressed {
        (tok.surface3, tok.fg_primary, tok.border_focus)
    } else if hovered {
        (tok.surface2, tok.fg_primary, tok.border_focus)
    } else {
        (tok.surface1, tok.fg_primary, tok.border_blur)
    };
    let (bg_px, fg_px, brd_px) = (dst.enc(bg_rgb), dst.enc(fg_rgb), dst.enc(border_rgb));
    dst.fill(spec.rect, bg_px);
    dst.stroke(spec.rect, s, brd_px);
    let ty = spec
        .rect
        .y
        .saturating_add(spec.rect.height.saturating_sub(16u16.saturating_mul(s)) / 2);
    dst.text(
        spec.rect.x.saturating_add(8u16.saturating_mul(s)),
        ty,
        spec.rect.x.saturating_add(spec.rect.width),
        spec.label,
        fg_px,
        bg_px,
    );
    draw_focus_ring_band(
        dst,
        tok,
        FocusRingSpec {
            rect: spec.rect,
            state: spec.state,
        },
    );
    if disabled { DirtyRect::ZERO } else { spec.rect }
}

/// Stateless semantic status badge with grayscale-distinct glyph/shape marker.
#[derive(Debug, Clone, Copy)]
pub struct BadgeSpec<'a> {
    pub rect: DirtyRect,
    pub label: &'a str,
    pub kind: BadgeKind,
}

/// Draw a semantic badge with shape cue (solid dot, hollow ring, outline, error mark) + text.
pub fn draw_badge_band(
    dst: &mut WidgetBandTarget<'_>,
    tok: &ThemeTokenRecord,
    spec: BadgeSpec<'_>,
) {
    if spec.rect.is_empty() {
        return;
    }
    let s = dst.scale_clamped();
    let (bg_rgb, mark_rgb, fg_rgb) = match spec.kind {
        BadgeKind::Active => (tok.surface1, tok.accent, tok.fg_primary),
        BadgeKind::Waiting => (tok.surface1, tok.fg_muted, tok.fg_primary),
        BadgeKind::Warning => (tok.surface2, tok.accent, tok.fg_primary),
        BadgeKind::Error => (tok.surface2, theme_error_rgb(tok), tok.fg_primary),
        BadgeKind::Muted => (tok.surface0, tok.border_blur, tok.fg_muted),
    };
    let (bg_px, mark_px, fg_px) = (dst.enc(bg_rgb), dst.enc(mark_rgb), dst.enc(fg_rgb));
    dst.fill(spec.rect, bg_px);
    dst.stroke(spec.rect, 1, mark_px);
    let dot_sz = 6u16.saturating_mul(s);
    let dot_r = DirtyRect {
        x: spec.rect.x.saturating_add(6u16.saturating_mul(s)),
        y: spec
            .rect
            .y
            .saturating_add(spec.rect.height.saturating_sub(dot_sz) / 2),
        width: dot_sz,
        height: dot_sz,
    };
    if matches!(spec.kind, BadgeKind::Waiting | BadgeKind::Muted) {
        dst.stroke(dot_r, s, mark_px);
    } else {
        dst.fill(dot_r, mark_px);
    }
    let tx = dot_r
        .x
        .saturating_add(dot_sz)
        .saturating_add(6u16.saturating_mul(s));
    let ty = spec
        .rect
        .y
        .saturating_add(spec.rect.height.saturating_sub(16u16.saturating_mul(s)) / 2);
    dst.text(
        tx,
        ty,
        spec.rect.x.saturating_add(spec.rect.width),
        spec.label,
        fg_px,
        bg_px,
    );
}

/// Honest proportional progress bar specification (`RING2_VISUAL_COMPONENTS.md §3/§4.1`).
/// Only draws a filled bar when `total > 0 && done <= total`; otherwise renders stage text only.
#[derive(Debug, Clone, Copy)]
pub struct ProgressBarSpec<'a> {
    pub rect: DirtyRect,
    pub done: u64,
    pub total: u64,
    pub stage_label: &'a str,
}

/// Exact integer bar width computation: `(filled_px, sub_pixel_text_only, indeterminate)`.
#[must_use]
pub const fn compute_progress_fill_px(done: u64, total: u64, inner_w: u16) -> (u16, bool, bool) {
    if total == 0 || done > total || inner_w == 0 {
        return (0, false, true);
    }
    let px = ((done as u128).saturating_mul(inner_w as u128) / (total as u128)) as u16;
    let clamped = if px > inner_w { inner_w } else { px };
    (clamped, done > 0 && clamped == 0, false)
}

/// Draw an honest progress bar (zero fake percentages when total is unknown or inconsistent).
pub fn draw_progress_bar_band(
    dst: &mut WidgetBandTarget<'_>,
    tok: &ThemeTokenRecord,
    spec: ProgressBarSpec<'_>,
) -> (u16, bool, bool) {
    if spec.rect.is_empty() {
        return (0, false, true);
    }
    let s = dst.scale_clamped();
    let (track_px, border_px, fill_px, fg_px) = (
        dst.enc(tok.surface0),
        dst.enc(tok.border_blur),
        dst.enc(tok.accent),
        dst.enc(tok.fg_primary),
    );
    dst.fill(spec.rect, track_px);
    dst.stroke(spec.rect, 1, border_px);
    let inner_w = spec.rect.width.saturating_sub(2);
    let inner_h = spec.rect.height.saturating_sub(2);
    let (w_px, sub_px, indet) = compute_progress_fill_px(spec.done, spec.total, inner_w);
    if !indet && w_px > 0 && inner_h > 0 {
        dst.fill(
            DirtyRect {
                x: spec.rect.x.saturating_add(1),
                y: spec.rect.y.saturating_add(1),
                width: w_px,
                height: inner_h,
            },
            fill_px,
        );
    }
    if !spec.stage_label.is_empty() && spec.rect.height >= 16u16.saturating_mul(s) {
        let ty = spec
            .rect
            .y
            .saturating_add(spec.rect.height.saturating_sub(16u16.saturating_mul(s)) / 2);
        dst.text(
            spec.rect.x.saturating_add(6u16.saturating_mul(s)),
            ty,
            spec.rect.x.saturating_add(spec.rect.width),
            spec.stage_label,
            fg_px,
            track_px,
        );
    }
    (w_px, sub_px, indet)
}

/// Inline status/error banner bound to a view (never masquerades as Ring 1 trusted approval).
#[derive(Debug, Clone, Copy)]
pub struct StatusBannerSpec<'a> {
    pub rect: DirtyRect,
    pub message: &'a str,
    pub is_error: bool,
}

/// Draw a non-modal inline status or error banner with a left accent stripe.
pub fn draw_status_banner_band(
    dst: &mut WidgetBandTarget<'_>,
    tok: &ThemeTokenRecord,
    spec: StatusBannerSpec<'_>,
) {
    if spec.rect.is_empty() {
        return;
    }
    let s = dst.scale_clamped();
    let stripe_rgb = if spec.is_error {
        theme_error_rgb(tok)
    } else {
        tok.accent
    };
    let (bg_px, brd_px, stripe_px, fg_px) = (
        dst.enc(tok.surface2),
        dst.enc(tok.border_blur),
        dst.enc(stripe_rgb),
        dst.enc(tok.fg_primary),
    );
    dst.fill(spec.rect, bg_px);
    dst.stroke(spec.rect, 1, brd_px);
    dst.fill(
        DirtyRect {
            x: spec.rect.x,
            y: spec.rect.y,
            width: 3u16.saturating_mul(s).min(spec.rect.width),
            height: spec.rect.height,
        },
        stripe_px,
    );
    let ty = spec
        .rect
        .y
        .saturating_add(spec.rect.height.saturating_sub(16u16.saturating_mul(s)) / 2);
    dst.text(
        spec.rect.x.saturating_add(10u16.saturating_mul(s)),
        ty,
        spec.rect.x.saturating_add(spec.rect.width),
        spec.message,
        fg_px,
        bg_px,
    );
}

// ── Consolidated Submodule: `icons` ─────────────────────────────────────
/// Optical-grid monochrome icons (`16 / 20 / 24 / 32`) for the active Ring 2 scope ONLY
/// (`DesktopBadge` + `Terminal`) and Layer 2 T2 trusted modal exact color spec constants
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU).
///
/// Strictly excludes deferred Filesystem (`os-explorer-bin`) and Settings GUI icons.
pub mod icons {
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
        scrim_argb: crate::palettes::T2_MODAL_DARK_COLORS[0],
        bg_rgb: crate::palettes::T2_MODAL_DARK_COLORS[1],
        border_rgb: crate::palettes::T2_MODAL_DARK_COLORS[2],
        stamp_rgb: crate::palettes::T2_MODAL_DARK_COLORS[3],
        title_rgb: crate::palettes::T2_MODAL_DARK_COLORS[4],
        rule_rgb: crate::palettes::T2_MODAL_DARK_COLORS[5],
        body_rgb: crate::palettes::T2_MODAL_DARK_COLORS[6],
        border_px: 2,
        enter_confirm_allowed: false,
    };

    pub const T2_MODAL_HIGH_CONTRAST_SPEC: T2ModalPaletteSpec = T2ModalPaletteSpec {
        scrim_argb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[0],
        bg_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[1],
        border_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[2],
        stamp_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[3],
        title_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[4],
        rule_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[5],
        body_rgb: crate::palettes::T2_MODAL_HIGH_CONTRAST_COLORS[6],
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
}
