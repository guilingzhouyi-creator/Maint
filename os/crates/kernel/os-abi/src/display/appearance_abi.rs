//! Zero-heap, zero-padding data-driven Surface Appearance, Compositor Capability &
//! Provenance ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).

use crate::error::KernelErrorCode;

/// Compositor capability bits advertised by Ring 1 (`OSCFG1` & Domain C2 `ClientControlMailbox`).
pub const COMP_CAP_BAND_STAGING: u32 = 1 << 0;
pub const COMP_CAP_INTRA_WINDOW_ALPHA: u32 = 1 << 1;
pub const COMP_CAP_CROSS_WINDOW_BACKDROP: u32 = 1 << 2;
pub const COMP_CAP_ROUNDED_CORNERS: u32 = 1 << 3;
pub const COMP_CAP_SMOOTH_CURSOR: u32 = 1 << 4;
pub const COMP_CAP_SPECULAR_RIM: u32 = 1 << 5;
pub const COMP_CAP_ALL: u32 = 0x003F;
pub const COMP_CAP_DEFAULT_BAND: u32 = COMP_CAP_BAND_STAGING
    | COMP_CAP_INTRA_WINDOW_ALPHA
    | COMP_CAP_ROUNDED_CORNERS
    | COMP_CAP_SMOOTH_CURSOR
    | COMP_CAP_SPECULAR_RIM;

pub const APPEARANCE_OPACITY_MIN_PERMILLE: u16 = 500;
pub const APPEARANCE_OPACITY_OPAQUE_PERMILLE: u16 = 1000;
pub const APPEARANCE_DEFAULT_PAD_TB_PX: u8 = 10;
pub const APPEARANCE_DEFAULT_PAD_LR_PX: u8 = 12;
pub const APPEARANCE_MAX_PAD_PX: u8 = 32;
pub const APPEARANCE_DEFAULT_LINE_HEIGHT_PERMILLE: u16 = 1000;
pub const APPEARANCE_MAX_LINE_HEIGHT_PERMILLE: u16 = 1500;
pub const APPEARANCE_DEFAULT_ELAPSED_MS: u16 = 1500;
pub const APPEARANCE_MAX_ELAPSED_MS: u16 = 60_000;

macro_rules! u8_enum_codec {
    ($ty:ident, $n:expr, [$($var:ident),+], [$($lbl:literal),+]) => {
        impl $ty {
            pub const fn from_u8(r: u8) -> Option<Self> {
                const A: [$ty; $n] = [$($ty::$var),+];
                if (r as usize) < $n { Some(A[r as usize]) } else { None }
            }
            pub const fn label(self) -> &'static str {
                [$($lbl),+][self as usize]
            }
        }
    };
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackdropMaterial {
    #[default]
    Solid = 0,
    Tinted = 1,
    Acrylic = 2,
    LiquidGlass = 3,
}
u8_enum_codec!(
    BackdropMaterial,
    4,
    [Solid, Tinted, Acrylic, LiquidGlass],
    ["solid", "tinted", "acrylic", "liquid-glass"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorShapeKind {
    #[default]
    Bar = 0,
    Block = 1,
    Underline = 2,
}
u8_enum_codec!(
    CursorShapeKind,
    3,
    [Bar, Block, Underline],
    ["bar", "block", "underline"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollbarMode {
    #[default]
    Auto = 0,
    Visible = 1,
    Hidden = 2,
}
u8_enum_codec!(
    ScrollbarMode,
    3,
    [Auto, Visible, Hidden],
    ["auto", "visible", "hidden"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnitFormatMode {
    #[default]
    Dual = 0,
    Compact = 1,
    Raw = 2,
}
u8_enum_codec!(
    UnitFormatMode,
    3,
    [Dual, Compact, Raw],
    ["dual", "compact", "raw"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MotionProfile {
    #[default]
    Reduced = 0,
    Snappy = 1,
    Gentle = 2,
    Bouncy = 3,
}
u8_enum_codec!(
    MotionProfile,
    4,
    [Reduced, Snappy, Gentle, Bouncy],
    ["reduced", "snappy", "gentle", "bouncy"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigProvenance {
    #[default]
    CompiledDefault = 0,
    Persisted = 1,
    EphemeralPreview = 2,
    PolicyLocked = 3,
}
impl ConfigProvenance {
    pub const fn from_u8(r: u8) -> Self {
        match r {
            1 => Self::Persisted,
            2 => Self::EphemeralPreview,
            3 => Self::PolicyLocked,
            _ => Self::CompiledDefault,
        }
    }
    pub const fn label(self) -> &'static str {
        ["default", "persisted", "ephemeral", "policy-locked"][self as usize]
    }
}

/// Complete data-driven Ring 2 surface appearance specification (`0` hardcoded opacity/glass).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceAppearanceSpec {
    pub opacity_permille: u16,
    pub line_height_permille: u16,
    pub elapsed_threshold_ms: u16,
    pub padding_tb_px: u8,
    pub padding_lr_px: u8,
    pub backdrop_material: u8,
    pub blur_radius_step: u8,
    pub corner_radius_px: u8,
    pub cursor_shape: u8,
    pub cursor_smooth: u8,
    pub scrollbar_mode: u8,
    pub unit_format_mode: u8,
    pub motion_profile: u8,
    pub font_scale_step: u8,
    pub reserved0: [u8; 3],
}
const _: () = assert!(core::mem::size_of::<SurfaceAppearanceSpec>() == 20);
impl Default for SurfaceAppearanceSpec {
    fn default() -> Self {
        Self::DEFAULT_NEUTRAL
    }
}

impl SurfaceAppearanceSpec {
    pub const DEFAULT_NEUTRAL: Self = Self {
        opacity_permille: APPEARANCE_OPACITY_OPAQUE_PERMILLE,
        line_height_permille: APPEARANCE_DEFAULT_LINE_HEIGHT_PERMILLE,
        elapsed_threshold_ms: APPEARANCE_DEFAULT_ELAPSED_MS,
        padding_tb_px: APPEARANCE_DEFAULT_PAD_TB_PX,
        padding_lr_px: APPEARANCE_DEFAULT_PAD_LR_PX,
        backdrop_material: 0,
        blur_radius_step: 0,
        corner_radius_px: 0,
        cursor_shape: 0,
        cursor_smooth: 0,
        scrollbar_mode: 0,
        unit_format_mode: 0,
        motion_profile: 0,
        font_scale_step: 0,
        reserved0: [0; 3],
    };

    #[inline]
    pub const fn material(self) -> BackdropMaterial {
        if let Some(m) = BackdropMaterial::from_u8(self.backdrop_material) {
            m
        } else {
            BackdropMaterial::Solid
        }
    }
    #[inline]
    pub const fn cursor_shape_kind(self) -> CursorShapeKind {
        if let Some(c) = CursorShapeKind::from_u8(self.cursor_shape) {
            c
        } else {
            CursorShapeKind::Bar
        }
    }
    #[inline]
    pub const fn scrollbar_mode_kind(self) -> ScrollbarMode {
        if let Some(s) = ScrollbarMode::from_u8(self.scrollbar_mode) {
            s
        } else {
            ScrollbarMode::Auto
        }
    }
    #[inline]
    pub const fn unit_format_kind(self) -> UnitFormatMode {
        if let Some(u) = UnitFormatMode::from_u8(self.unit_format_mode) {
            u
        } else {
            UnitFormatMode::Dual
        }
    }
    #[inline]
    pub const fn motion_profile_kind(self) -> MotionProfile {
        if let Some(m) = MotionProfile::from_u8(self.motion_profile) {
            m
        } else {
            MotionProfile::Reduced
        }
    }

    /// Normalize every field into its valid operational envelope.
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        self.opacity_permille = clamp_nz_u16(self.opacity_permille, 500, 1000, 1000);
        self.line_height_permille = clamp_nz_u16(self.line_height_permille, 1000, 1500, 1000);
        self.elapsed_threshold_ms = clamp_nz_u16(self.elapsed_threshold_ms, 1, 60_000, 1500);
        self.padding_tb_px = clamp_nz_u16(self.padding_tb_px as u16, 1, 32, 10) as u8;
        self.padding_lr_px = clamp_nz_u16(self.padding_lr_px as u16, 1, 32, 12) as u8;
        if self.backdrop_material > 3 {
            self.backdrop_material = 0;
        }
        if self.blur_radius_step > 4 {
            self.blur_radius_step = 4;
        }
        let rad = self.corner_radius_px >> 2;
        self.corner_radius_px = (if rad > 3 { 3 } else { rad }) << 2;
        if self.cursor_shape > 2 {
            self.cursor_shape = 0;
        }
        self.cursor_smooth &= 1;
        if self.scrollbar_mode > 2 {
            self.scrollbar_mode = 0;
        }
        if self.unit_format_mode > 2 {
            self.unit_format_mode = 0;
        }
        if self.motion_profile > 3 {
            self.motion_profile = 0;
        }
        if self.font_scale_step > 6 || (((1u8 << self.font_scale_step) & 0x5D) == 0) {
            self.font_scale_step = 0;
        }
        self.reserved0 = [0; 3];
        self
    }

    /// Pre-packed neutral 64-bit mailbox word (compile-time constant, zero runtime pack cost).
    pub const DEFAULT_MAILBOX_WORD: u64 = Self::DEFAULT_NEUTRAL.pack_mailbox_word();

    #[must_use]
    pub const fn is_default_neutral(self) -> bool {
        self.pack_mailbox_word() == Self::DEFAULT_MAILBOX_WORD
    }

    /// Unified single 64-bit wire word used by BOTH `SET1.reserved1[0]` (`0` = default neutral)
    /// and Domain C2 `ClientControlMailbox` (zero duplicate codec across Ring 1 / Ring 2).
    #[must_use]
    pub const fn pack_set1_words(self) -> [u64; 2] {
        let w = self.pack_mailbox_word();
        if w == Self::DEFAULT_MAILBOX_WORD {
            [0, 0]
        } else {
            [w, 0]
        }
    }

    /// Unpack `SET1` words; fails closed if `words[1] != 0` or unknown bits `54..63` in `words[0]` are set.
    pub const fn unpack_set1_words(words: [u64; 2]) -> Result<Self, KernelErrorCode> {
        if words[1] != 0 || ((words[0] >> 54) & 0x1FF) != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if words[0] == 0 {
            return Ok(Self::DEFAULT_NEUTRAL);
        }
        if (words[0] & (1u64 << 63)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self::unpack_mailbox_word(words[0]))
    }

    /// Compact 64-bit wire packing shared by `SET1` and Domain C2 `ClientControlMailbox`.
    #[must_use]
    pub const fn pack_mailbox_word(self) -> u64 {
        let s = self.normalized();
        let op = s.opacity_permille.saturating_sub(500);
        let lh_raw = s.line_height_permille.saturating_sub(1000) / 25;
        let lh = if lh_raw > 31 { 31 } else { lh_raw };
        let el_raw = s.elapsed_threshold_ms.saturating_add(99) / 100;
        let el = if el_raw == 0 {
            1
        } else if el_raw > 255 {
            255
        } else {
            el_raw
        };
        (op as u64 & 0x3FF)
            | ((s.backdrop_material as u64 & 0x03) << 10)
            | ((s.blur_radius_step as u64 & 0x07) << 12)
            | (((s.corner_radius_px / 4) as u64 & 0x03) << 15)
            | ((s.padding_tb_px as u64 & 0x3F) << 17)
            | ((s.padding_lr_px as u64 & 0x3F) << 23)
            | ((lh as u64 & 0x1F) << 29)
            | ((s.cursor_shape as u64 & 0x03) << 34)
            | ((s.cursor_smooth as u64 & 0x01) << 36)
            | ((s.scrollbar_mode as u64 & 0x03) << 37)
            | ((s.unit_format_mode as u64 & 0x03) << 39)
            | ((s.motion_profile as u64 & 0x03) << 41)
            | ((el as u64 & 0xFF) << 43)
            | ((s.font_scale_step as u64 & 0x07) << 51)
            | (1u64 << 63)
    }

    /// Decode compact 64-bit Domain C2 `ClientControlMailbox` word.
    #[must_use]
    pub const fn unpack_mailbox_word(raw: u64) -> Self {
        if (raw & (1u64 << 63)) == 0 {
            return Self::DEFAULT_NEUTRAL;
        }
        Self {
            opacity_permille: 500u16.saturating_add((raw & 0x3FF) as u16),
            line_height_permille: 1000u16.saturating_add((((raw >> 29) & 0x1F) as u16) * 25),
            elapsed_threshold_ms: (((raw >> 43) & 0xFF) as u16) * 100,
            padding_tb_px: ((raw >> 17) & 0x3F) as u8,
            padding_lr_px: ((raw >> 23) & 0x3F) as u8,
            backdrop_material: ((raw >> 10) & 0x03) as u8,
            blur_radius_step: ((raw >> 12) & 0x07) as u8,
            corner_radius_px: (((raw >> 15) & 0x03) as u8) * 4,
            cursor_shape: ((raw >> 34) & 0x03) as u8,
            cursor_smooth: ((raw >> 36) & 0x01) as u8,
            scrollbar_mode: ((raw >> 37) & 0x03) as u8,
            unit_format_mode: ((raw >> 39) & 0x03) as u8,
            motion_profile: ((raw >> 41) & 0x03) as u8,
            font_scale_step: ((raw >> 51) & 0x07) as u8,
            reserved0: [0; 3],
        }
    }
}

/// Live effective appearance snapshot read lock-free by Ring 2 clients from Domain C2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAppearanceSnapshot {
    pub spec: SurfaceAppearanceSpec,
    pub compositor_caps: u32,
    pub settings_epoch: u16,
    pub theme_preset_id: u8,
    pub provenance: ConfigProvenance,
}
impl Default for EffectiveAppearanceSnapshot {
    fn default() -> Self {
        Self::DEFAULT_NEUTRAL
    }
}
impl EffectiveAppearanceSnapshot {
    pub const DEFAULT_NEUTRAL: Self = Self {
        spec: SurfaceAppearanceSpec::DEFAULT_NEUTRAL,
        compositor_caps: COMP_CAP_BAND_STAGING,
        settings_epoch: 0,
        theme_preset_id: 0,
        provenance: ConfigProvenance::CompiledDefault,
    };

    /// Resolve effective backdrop material with anti-fake-transparency & T2 PolicyLocked guard.
    #[inline]
    #[must_use]
    pub const fn effective_material(
        &self,
        has_real_backdrop: bool,
        cross_window: bool,
    ) -> BackdropMaterial {
        if matches!(self.provenance, ConfigProvenance::PolicyLocked)
            || !has_real_backdrop
            || self.spec.opacity_permille >= APPEARANCE_OPACITY_OPAQUE_PERMILLE
        {
            return BackdropMaterial::Solid;
        }
        let req = if cross_window {
            COMP_CAP_CROSS_WINDOW_BACKDROP
        } else {
            COMP_CAP_INTRA_WINDOW_ALPHA
        };
        if (self.compositor_caps & req) == 0 {
            return BackdropMaterial::Solid;
        }
        self.spec.material()
    }

    /// Reconciled bottom-bar policy: windowed Desktop child terminals ALWAYS omit the bottom bar.
    #[inline]
    #[must_use]
    pub const fn show_console_bottom_bar(
        is_windowed: bool,
        settings_bottom_bar_visible: bool,
    ) -> bool {
        !is_windowed && settings_bottom_bar_visible
    }
}

const fn clamp_nz_u16(v: u16, lo: u16, hi: u16, def: u16) -> u16 {
    if v == 0 {
        def
    } else if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}
