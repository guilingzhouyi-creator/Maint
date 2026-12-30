//! Unified Wayland-style fractional DPR (`dpr_x120`) and aspect-ratio geometry specification
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero FPU).
//!
//! Coordinates desktop chrome, taskbar, quick menu, window borders, pointer sprites, and
//! terminal glyph cells under ONE consistent scale across 720p, 1080p, 1200p, 1440p, 1600p,
//! 21:9 ultrawide, and 4K displays.

/// Standard display aspect-ratio bucket derived strictly from physical `(width, height)`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AspectClass {
    Standard4x3 = 0,
    TallWide16x10 = 1,
    #[default]
    Widescreen16x9 = 2,
    UltraWide21x9 = 3,
}

impl AspectClass {
    /// Classify physical `(width, height)` with pure integer cross-multiplication (0 FPU).
    #[inline]
    #[must_use]
    pub const fn from_dims(width: u16, height: u16) -> Self {
        let w = (width as u32) * 10;
        let h = if height == 0 { 1 } else { height as u32 };
        if w >= h * 20 {
            Self::UltraWide21x9
        } else if w >= h * 17 {
            Self::Widescreen16x9
        } else if w >= h * 15 {
            Self::TallWide16x10
        } else {
            Self::Standard4x3
        }
    }
}

/// Canonical fractional scale factors in 1/120 units (Wayland `wp_fractional_scale_v1` units).
pub const DPR_X120_100: u16 = 120;
pub const DPR_X120_125: u16 = 150;
pub const DPR_X120_150: u16 = 180;
pub const DPR_X120_200: u16 = 240;
pub const DPR_X120_300: u16 = 360;

/// Unified display scaling specification shared by Ring 1 compositor and Ring 2 clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayScaleSpec {
    pub phys_w: u16,
    pub phys_h: u16,
    /// Fractional scale factor in 1/120 units (`120` = 1.0x, `150` = 1.25x, `180` = 1.5x, `240` = 2.0x).
    pub dpr_x120: u16,
    pub aspect_class: AspectClass,
}

impl Default for DisplayScaleSpec {
    fn default() -> Self {
        Self::from_resolution(1280, 720, 0)
    }
}

impl DisplayScaleSpec {
    pub const ZERO: Self = Self {
        phys_w: 0,
        phys_h: 0,
        dpr_x120: DPR_X120_100,
        aspect_class: AspectClass::Widescreen16x9,
    };

    /// Derive unified `DisplayScaleSpec` from physical resolution and optional explicit percent (`ui_scale_x100`).
    #[inline]
    #[must_use]
    pub const fn from_resolution(phys_w: u16, phys_h: u16, ui_scale_x100: u16) -> Self {
        let w = if phys_w < 320 { 320 } else { phys_w };
        let h = if phys_h < 240 { 240 } else { phys_h };
        let dpr_x120 = if ui_scale_x100 != 0 {
            let clamped = if ui_scale_x100 < 75 {
                75
            } else if ui_scale_x100 > 300 {
                300
            } else {
                ui_scale_x100
            };
            (((clamped as u32) * 120 + 50) / 100) as u16
        } else if w >= 3400 || h >= 1900 {
            DPR_X120_200
        } else if w >= 2400 || h >= 1350 {
            DPR_X120_150
        } else if w >= 1600 || h >= 960 {
            DPR_X120_125
        } else {
            DPR_X120_100
        };
        Self {
            phys_w: w,
            phys_h: h,
            dpr_x120,
            aspect_class: AspectClass::from_dims(w, h),
        }
    }

    /// Scale a logical pixel metric by `dpr_x120` with nearest-pixel rounding (`0` FPU).
    #[inline]
    #[must_use]
    pub const fn scale_px(self, logical_px: u16) -> u16 {
        scale_px_120(logical_px, self.dpr_x120)
    }

    /// Effective discrete glyph scale (`2`=1.0x `8x16`, `3`=1.5x `12x24`, `4`=2.0x `16x32`, `6`=3.0x `24x48`).
    #[inline]
    #[must_use]
    pub const fn console_scale_x2(self) -> u8 {
        if self.dpr_x120 >= 300 {
            6
        } else if self.dpr_x120 >= 210 {
            4
        } else if self.dpr_x120 >= 145 {
            3
        } else {
            2
        }
    }

    /// Aspect-aware upper bound on default windowed app width so 21:9 ultrawides keep readable column proportions.
    #[inline]
    #[must_use]
    pub const fn clamp_window_width(self, proposed_w: u16, work_h: u16) -> u16 {
        if matches!(self.aspect_class, AspectClass::UltraWide21x9) {
            let max_w = (((work_h as u32) * 18) / 10) as u16;
            if proposed_w > max_w && max_w >= 640 {
                return max_w;
            }
        }
        proposed_w
    }
}

/// Convert a logical pixel dimension to physical pixels using `dpr_x120` (`120` = 1.0x).
#[inline]
#[must_use]
pub const fn scale_px_120(logical_px: u16, dpr_x120: u16) -> u16 {
    let dpr = if dpr_x120 < 60 { 120 } else { dpr_x120 };
    let v = ((logical_px as u32) * (dpr as u32) + 60) / 120;
    if v > u16::MAX as u32 {
        u16::MAX
    } else {
        v as u16
    }
}
