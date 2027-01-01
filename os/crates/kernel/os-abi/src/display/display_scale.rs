//! Resolution-independent proportional viewport & HiDPI scaling ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Shared across Ring 1 `CompositorEngine`, `os-desktop-bin`, `os-console-bin`, and future Ring 2
//! GUIs so NO layer ever hardcodes `1280x720` or `1920x1080` pixel geometry.

use crate::display_geom::DirtyRect;
pub use crate::display_scale_spec::{
    AspectClass, DPR_X120_100, DPR_X120_125, DPR_X120_150, DPR_X120_200, DPR_X120_300,
    DisplayScaleSpec, scale_px_120,
};

/// Default full-screen canvas occupancy (`1000‰ = 100.0%`).
pub const CANVAS_RATIO_DEFAULT_PERMILLE: u16 = 1000;
/// Minimum configurable canvas occupancy (`500‰ = 50.0%`).
pub const CANVAS_RATIO_MIN_PERMILLE: u16 = 500;
/// Default windowed console width occupancy (`800‰ = 80.0%` of work area).
pub const WINDOW_WIDTH_DEFAULT_PERMILLE: u16 = 800;
/// Default windowed console height occupancy (`780‰ = 78.0%` of work area).
pub const WINDOW_HEIGHT_DEFAULT_PERMILLE: u16 = 780;
/// Minimum proportional window occupancy (`350‰ = 35.0%`).
pub const WINDOW_RATIO_MIN_PERMILLE: u16 = 350;

/// Resolution-independent scaling policy shared via Domain A `KernelFastStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayScaleMetrics {
    pub fb_width: u16,
    pub fb_height: u16,
    /// Canvas occupancy of physical screen in permille (`500..=1000`, `0` => `1000`).
    pub canvas_ratio_permille: u16,
    /// Windowed client width occupancy of work area in permille (`350..=1000`, `0` => `800`).
    pub window_w_permille: u16,
    /// Windowed client height occupancy of work area in permille (`350..=1000`, `0` => `780`).
    pub window_h_permille: u16,
    /// Explicit UI integer scale in percent (`0` = auto from resolution; `100` = 1x; `200` = 2x).
    pub ui_scale_x100: u16,
}

impl Default for DisplayScaleMetrics {
    fn default() -> Self {
        Self::new(1280, 720)
    }
}

impl DisplayScaleMetrics {
    /// Zero-initialized `.bss` sentinel.
    pub const ZERO: Self = Self {
        fb_width: 0,
        fb_height: 0,
        canvas_ratio_permille: 0,
        window_w_permille: 0,
        window_h_permille: 0,
        ui_scale_x100: 0,
    };

    #[must_use]
    pub const fn new(fb_width: u16, fb_height: u16) -> Self {
        Self {
            fb_width,
            fb_height,
            canvas_ratio_permille: CANVAS_RATIO_DEFAULT_PERMILLE,
            window_w_permille: WINDOW_WIDTH_DEFAULT_PERMILLE,
            window_h_permille: WINDOW_HEIGHT_DEFAULT_PERMILLE,
            ui_scale_x100: 0,
        }
    }

    /// Normalize permille & scale fields cleanly into valid bounds.
    #[must_use]
    pub const fn normalized(self) -> Self {
        let fb_w = if self.fb_width < 320 {
            320
        } else {
            self.fb_width
        };
        let fb_h = if self.fb_height < 240 {
            240
        } else {
            self.fb_height
        };
        let cr = clamp_permille(
            self.canvas_ratio_permille,
            CANVAS_RATIO_MIN_PERMILLE,
            CANVAS_RATIO_DEFAULT_PERMILLE,
        );
        let ww = clamp_permille(
            self.window_w_permille,
            WINDOW_RATIO_MIN_PERMILLE,
            WINDOW_WIDTH_DEFAULT_PERMILLE,
        );
        let wh = clamp_permille(
            self.window_h_permille,
            WINDOW_RATIO_MIN_PERMILLE,
            WINDOW_HEIGHT_DEFAULT_PERMILLE,
        );
        Self {
            fb_width: fb_w,
            fb_height: fb_h,
            canvas_ratio_permille: cr,
            window_w_permille: ww,
            window_h_permille: wh,
            ui_scale_x100: self.ui_scale_x100,
        }
    }

    /// Resolve unified fractional DPR & aspect specification (`DisplayScaleSpec`).
    #[inline]
    #[must_use]
    pub const fn scale_spec(self) -> DisplayScaleSpec {
        let n = self.normalized();
        DisplayScaleSpec::from_resolution(n.fb_width, n.fb_height, n.ui_scale_x100)
    }

    /// Resolve effective integer UI scale factor (`1` for <= 2K, `2` for >= 3200w / 1800h 4K).
    #[inline]
    #[must_use]
    pub const fn effective_scale_factor(self) -> u16 {
        if self.ui_scale_x100 >= 175 {
            2
        } else if self.ui_scale_x100 >= 75 {
            1
        } else if self.fb_width >= 3200 || self.fb_height >= 1800 {
            2
        } else {
            1
        }
    }

    /// Resolve crisp integer software-pointer scale strictly from framebuffer dimensions
    /// (`1` at 720p, `2` at 1080p/2K, `3` at 4K).
    #[inline]
    #[must_use]
    pub const fn pointer_scale_for_dims(fb_width: u16, fb_height: u16) -> u16 {
        if fb_width >= 3200 || fb_height >= 1800 {
            3
        } else if fb_width >= 1600 || fb_height >= 960 {
            2
        } else {
            1
        }
    }

    /// Resolve crisp integer software-pointer scale (`1` at 720p, `2` at 1080p/2K, `3` at 4K).
    #[inline]
    #[must_use]
    pub const fn pointer_scale_px(self) -> u16 {
        if self.ui_scale_x100 >= 250 {
            3
        } else if self.ui_scale_x100 >= 125 {
            let d = Self::pointer_scale_for_dims(self.fb_width, self.fb_height);
            if d > 2 { d } else { 2 }
        } else {
            Self::pointer_scale_for_dims(self.fb_width, self.fb_height)
        }
    }

    #[inline]
    const fn bottom_bar_h_norm(n: Self, scale: u16) -> u16 {
        let prop = (((n.fb_height as u32) * 44) / 1080) as u16;
        let clamped = min_u16(max_u16(prop, 36 * scale), 52 * scale);
        min_u16(clamped, n.fb_height / 6)
    }

    /// Resolve proportional bottom bar height (`0` when hidden; ~40-48 px at 1x, ~80-96 px at 2x).
    #[inline]
    #[must_use]
    pub const fn bottom_bar_height_px(self, bar_visible: bool) -> u16 {
        if !bar_visible {
            return 0;
        }
        let n = self.normalized();
        Self::bottom_bar_h_norm(n, n.effective_scale_factor())
    }

    /// Compute complete resolution-independent desktop, bottom bar, work area, console window,
    /// and `Win+X` quick-menu rectangles.
    #[must_use]
    pub const fn compute_layout(self, bar_visible: bool) -> DesktopViewportLayout {
        let n = self.normalized();
        let scale = n.effective_scale_factor();
        let cw = scale_permille(n.fb_width, n.canvas_ratio_permille);
        let ch = scale_permille(n.fb_height, n.canvas_ratio_permille);
        let cx = (n.fb_width - cw) / 2;
        let cy = (n.fb_height - ch) / 2;
        let canvas_rect = DirtyRect {
            x: cx,
            y: cy,
            width: cw,
            height: ch,
        };

        let bar_h = if bar_visible {
            min_u16(Self::bottom_bar_h_norm(n, scale), ch / 4)
        } else {
            0
        };
        let work_h = ch - bar_h;
        let bottom_bar_rect = if bar_h > 0 {
            DirtyRect {
                x: cx,
                y: cy + work_h,
                width: cw,
                height: bar_h,
            }
        } else {
            DirtyRect::ZERO
        };

        let work_area_rect = DirtyRect {
            x: cx,
            y: cy,
            width: cw,
            height: work_h,
        };

        let spec = n.scale_spec();
        let raw_win_w = max_u16(
            scale_permille(cw, n.window_w_permille),
            min_u16(320 * scale, cw),
        );
        let win_w = spec.clamp_window_width(raw_win_w, work_h);
        let win_h = max_u16(
            scale_permille(work_h, n.window_h_permille),
            min_u16(200 * scale, work_h),
        );
        let console_window_rect = DirtyRect {
            x: cx + (cw - win_w) / 2,
            y: cy + (work_h - win_h) / 2,
            width: win_w,
            height: win_h,
        };

        let menu_w = min_u16(240 * scale, cw - 16);
        let menu_h = min_u16(128 * scale, work_h - 16);
        let pad = 10 * scale;
        let quick_menu_rect = DirtyRect {
            x: cx + min_u16(pad, cw - menu_w),
            y: cy + (work_h - menu_h).saturating_sub(pad),
            width: menu_w,
            height: menu_h,
        };

        DesktopViewportLayout {
            scale_factor: scale,
            canvas_rect,
            bottom_bar_rect,
            work_area_rect,
            console_window_rect,
            quick_menu_rect,
        }
    }
}

/// Complete scaled desktop & Ring 2 window geometry derived from [`DisplayScaleMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DesktopViewportLayout {
    pub scale_factor: u16,
    pub canvas_rect: DirtyRect,
    pub bottom_bar_rect: DirtyRect,
    pub work_area_rect: DirtyRect,
    pub console_window_rect: DirtyRect,
    pub quick_menu_rect: DirtyRect,
}

/// Shared bottom-bar button geometry (`[GateOS]` badge + optional `[Terminal]` pill)
/// derived strictly from [`DesktopViewportLayout`] (single SSOT for Ring 1 `SYSD` hit-testing
/// and Ring 2 `os-desktop-bin` layout & rendering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DesktopBottomBarZones {
    pub badge_rect: DirtyRect,
    pub pill_rect: DirtyRect,
    pub text_y: u16,
}

/// Canonical count of bottom-left `Win+X` quick-menu actions (`Terminal`, `Exit Desktop`, `Shut Down`).
pub const QUICK_MENU_ITEM_COUNT_SSOT: usize = 3;

impl DesktopViewportLayout {
    /// Zero-initialized `.bss` sentinel.
    pub const ZERO: Self = Self {
        scale_factor: 0,
        canvas_rect: DirtyRect::ZERO,
        bottom_bar_rect: DirtyRect::ZERO,
        work_area_rect: DirtyRect::ZERO,
        console_window_rect: DirtyRect::ZERO,
        quick_menu_rect: DirtyRect::ZERO,
    };

    /// Compute canonical bottom-bar `[GateOS]` badge and optional `[Terminal]` pill rects.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn bottom_bar_zones(&self, active_console_count: u8) -> DesktopBottomBarZones {
        let s = if self.scale_factor < 1 {
            1
        } else if self.scale_factor > 2 {
            2
        } else {
            self.scale_factor
        };
        let br = self.bottom_bar_rect;
        let badge_w = 108u16.saturating_mul(s);
        let (pill_w, gap) = if active_console_count > 0 {
            (140u16.saturating_mul(s), 10u16.saturating_mul(s))
        } else {
            (0, 0)
        };
        let total_w = badge_w.saturating_add(gap).saturating_add(pill_w);
        let start_x = if br.width <= 640 {
            br.x.saturating_add(8u16.saturating_mul(s))
        } else {
            br.x.saturating_add(br.width.saturating_sub(total_w) / 2)
        };
        let pad_v = 5u16.saturating_mul(s);
        let btn_h = max_u16(br.height.saturating_sub(pad_v.saturating_mul(2)), 16);
        let btn_y = br.y.saturating_add(pad_v);
        let text_y = btn_y.saturating_add(btn_h.saturating_sub(16u16.saturating_mul(s)) / 2);
        let badge_rect = DirtyRect {
            x: start_x,
            y: btn_y,
            width: badge_w,
            height: btn_h,
        };
        let pill_rect = if pill_w > 0 {
            DirtyRect {
                x: start_x.saturating_add(badge_w).saturating_add(gap),
                y: btn_y,
                width: pill_w,
                height: btn_h,
            }
        } else {
            DirtyRect::ZERO
        };
        DesktopBottomBarZones {
            badge_rect,
            pill_rect,
            text_y,
        }
    }

    /// Hit-test `(px, py)` against the 3-item `Win+X` quick menu; returns `Some(0 | 1 | 2)`.
    #[inline]
    #[must_use]
    pub const fn hit_test_quick_menu_item(&self, px: u16, py: u16) -> Option<u8> {
        let mr = self.quick_menu_rect;
        if px < mr.x || py < mr.y || (px as u32) >= mr.right() || (py as u32) >= mr.bottom() {
            return None;
        }
        let s = if self.scale_factor < 1 {
            1
        } else if self.scale_factor > 2 {
            2
        } else {
            self.scale_factor
        };
        let pad = 8u16.saturating_mul(s);
        let row_h =
            mr.height.saturating_sub(pad.saturating_mul(2)) / (QUICK_MENU_ITEM_COUNT_SSOT as u16);
        if row_h == 0 {
            return None;
        }
        let idx = py.saturating_sub(mr.y.saturating_add(pad)) / row_h;
        if (idx as usize) < QUICK_MENU_ITEM_COUNT_SSOT {
            Some(idx as u8)
        } else {
            None
        }
    }

    /// Exact half-open containment test `r.x <= px < r.right() && r.y <= py < r.bottom()`.
    #[inline]
    #[must_use]
    pub const fn rect_contains(r: DirtyRect, px: u16, py: u16) -> bool {
        px >= r.x && py >= r.y && (px as u32) < r.right() && (py as u32) < r.bottom()
    }
}

/// Resolution-adaptive terminal cell & status-bar pixel geometry (`0` heap, `0` extra `.rodata`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleCellMetrics {
    /// Glyph scale factor multiplied by 2 (`2`=1.0x `8x16`, `3`=1.5x `12x24`, `4`=2.0x `16x32`, `6`=3.0x `24x48`).
    pub scale_x2: u8,
    pub cell_w: u16,
    pub cell_h: u16,
    pub status_bar_h: u16,
    pub status_text_off_y: u16,
    pub min_pad_x: u16,
    pub scrollbar_w: u16,
    pub scrollbar_inset_x: u16,
}

impl Default for ConsoleCellMetrics {
    fn default() -> Self {
        Self::SCALE_1X
    }
}

impl ConsoleCellMetrics {
    /// Native 1.0x `8x16` metrics (bit-identical to `1280x720` CI Mode 2 baseline).
    pub const SCALE_1X: Self = Self {
        scale_x2: 2,
        cell_w: crate::constants::UI_GLYPH_WIDTH_PX,
        cell_h: crate::constants::UI_GLYPH_HEIGHT_PX,
        status_bar_h: crate::constants::UI_STATUS_BAR_HEIGHT_PX,
        status_text_off_y: crate::constants::UI_STATUS_BAR_TEXT_OFF_Y,
        min_pad_x: 12,
        scrollbar_w: 4,
        scrollbar_inset_x: 8,
    };

    /// Construct exact cell metrics from `scale_x2` (`0` or `2` => 1x, `3` => 1.5x, `4` => 2x, `6` => 3x).
    #[inline]
    #[must_use]
    pub const fn from_scale_x2(scale_x2: u8) -> Self {
        match scale_x2 {
            3 => Self {
                scale_x2: 3,
                cell_w: 12,
                cell_h: 24,
                status_bar_h: 32,
                status_text_off_y: 4,
                min_pad_x: 12,
                scrollbar_w: 4,
                scrollbar_inset_x: 8,
            },
            4 => Self {
                scale_x2: 4,
                cell_w: 16,
                cell_h: 32,
                status_bar_h: 42,
                status_text_off_y: 5,
                min_pad_x: 16,
                scrollbar_w: 6,
                scrollbar_inset_x: 10,
            },
            6 => Self {
                scale_x2: 6,
                cell_w: 24,
                cell_h: 48,
                status_bar_h: 60,
                status_text_off_y: 6,
                min_pad_x: 24,
                scrollbar_w: 6,
                scrollbar_inset_x: 12,
            },
            _ => Self::SCALE_1X,
        }
    }

    /// Resolve edge-to-edge terminal cell metrics for `(fb_width, fb_height)` and optional `ui_scale_x100`.
    ///
    /// Guarantees `<= 160` cols and `<= 50` rows with `>= 97%` horizontal fill across
    /// `1280x720`, `1920x1080`, `2560x1440`, and `3840x2160` with zero `.bss`/`.rodata` growth.
    #[inline]
    #[must_use]
    pub const fn for_viewport(fb_width: u16, fb_height: u16, ui_scale_x100: u16) -> Self {
        let mut s = if ui_scale_x100 == 0 {
            if fb_width >= 3400 || fb_height >= 1900 {
                6
            } else if fb_width >= 2400 || fb_height >= 1350 {
                4
            } else if fb_width >= 1441 || fb_height >= 960 {
                3
            } else {
                2
            }
        } else if ui_scale_x100 >= 250 {
            6
        } else if ui_scale_x100 >= 175 {
            4
        } else if ui_scale_x100 >= 120 {
            3
        } else {
            2
        };
        if s == 6 && (fb_width < 1200 || fb_height < 720) {
            s = 4;
        }
        if s == 4 && (fb_width < 800 || fb_height < 480) {
            s = 3;
        }
        if s == 3 && (fb_width < 560 || fb_height < 360) {
            s = 2;
        }
        Self::from_scale_x2(s)
    }

    /// Compute `(cols, rows)` fitting `(fb_w, fb_h)` with padding `(pad_x, pad_y)` and docked status bar.
    #[inline(always)]
    #[must_use]
    pub const fn grid_dims(self, fb_w: u16, fb_h: u16, pad_x: u16, pad_y: u16) -> (u16, u16) {
        let cw = if self.cell_w == 0 { 8 } else { self.cell_w };
        let ch = if self.cell_h == 0 { 16 } else { self.cell_h };
        let cols = fb_w.saturating_sub(pad_x.saturating_mul(2)) / cw;
        let dock_overhead = pad_y.saturating_add(self.status_bar_h);
        let rows = if fb_h >= dock_overhead.saturating_add(ch) {
            ((fb_h - dock_overhead) / ch).saturating_add(1)
        } else {
            fb_h.saturating_sub(pad_y.saturating_mul(2)) / ch
        };
        (cols, rows)
    }
}

/// Compute a 4K-safe scanline band height for a WB-RAM staging buffer (`surface_bytes`).
#[inline]
#[must_use]
pub const fn safe_band_height_px(
    stride_pixels: u32,
    surface_bytes: u32,
    target_height: u16,
) -> u16 {
    if stride_pixels == 0 || target_height == 0 {
        return 0;
    }
    let row_bytes = (stride_pixels as u64) * 4;
    let rows = (surface_bytes as u64) / row_bytes;
    let capped = if rows > target_height as u64 {
        target_height as u64
    } else {
        rows
    };
    if capped > u16::MAX as u64 {
        u16::MAX
    } else {
        capped as u16
    }
}

#[inline(always)]
const fn min_u16(a: u16, b: u16) -> u16 {
    if a < b { a } else { b }
}

#[inline(always)]
const fn max_u16(a: u16, b: u16) -> u16 {
    if a > b { a } else { b }
}

#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
const fn scale_permille(v: u16, r: u16) -> u16 {
    (((v as u32) * (r as u32)) / 1000) as u16
}

#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
const fn clamp_permille(raw: u16, min: u16, default_val: u16) -> u16 {
    if raw == 0 {
        default_val
    } else if raw < min {
        min
    } else if raw > 1000 {
        1000
    } else {
        raw
    }
}
