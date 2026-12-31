//! Lock-free Ring 1 -> Ring 2 [`EffectiveAppearanceSnapshot`] binding for [`InteractiveConsole`]
//! (`os-console`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Maps live `SurfaceAppearanceSpec` fields (`theme_preset_id`, `padding`, `cursor_shape`,
//! `cursor_smooth`, `scrollbar_mode`, `unit_format_mode`, `motion_profile`, `corner_radius_px`)
//! onto console geometry, palette, scrollbar policy, byte formatter, and animation profile.

use os_abi::appearance_abi::{
    BackdropMaterial, ConfigProvenance, CursorShapeKind, EffectiveAppearanceSnapshot,
    MotionProfile, ScrollbarMode, SurfaceAppearanceSpec, UnitFormatMode,
};
use os_abi::color_abi::ConsoleThemePreset;
use os_abi::units::ByteFormatStyle;
use os_gfx_raster::client_palette_by_preset;

use crate::render::viewport_scroll::ScrollbarVisibility;
use crate::session::interactive_console::InteractiveConsole;
use crate::session::status_bar_anim::DEFAULT_STATUSBAR_ANIM_TICKS;

/// Compact applied appearance cache owned by [`InteractiveConsole`] (`.bss` all-zero safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleAppearanceState {
    pub last_word: u64,
    pub last_meta: u64,
    pub cursor_shape: CursorShapeKind,
    pub cursor_smooth: bool,
    pub scrollbar_mode: ScrollbarMode,
    pub motion_profile: MotionProfile,
    pub provenance: ConfigProvenance,
    pub corner_radius_px: u8,
    pub effective_material: BackdropMaterial,
    pub opacity_permille: u16,
    pub blur_radius_step: u8,
    pub elapsed_threshold_ms: u16,
}

impl ConsoleAppearanceState {
    pub const ZERO: Self = Self {
        last_word: 0,
        last_meta: 0,
        cursor_shape: CursorShapeKind::Bar,
        cursor_smooth: false,
        scrollbar_mode: ScrollbarMode::Auto,
        motion_profile: MotionProfile::Reduced,
        provenance: ConfigProvenance::CompiledDefault,
        corner_radius_px: 0,
        effective_material: BackdropMaterial::Solid,
        opacity_permille: 0,
        blur_radius_step: 0,
        elapsed_threshold_ms: 0,
    };

    /// Effective command elapsed display threshold (`0` in `.bss` resolves to `1500ms` default).
    #[inline]
    #[must_use]
    pub const fn effective_elapsed_threshold_ms(&self) -> u16 {
        if self.elapsed_threshold_ms == 0 {
            os_abi::appearance_abi::APPEARANCE_DEFAULT_ELAPSED_MS
        } else {
            self.elapsed_threshold_ms
        }
    }

    /// Effective opacity permille (`0` in uninitialized `.bss` resolves to `1000` opaque).
    #[inline]
    #[must_use]
    pub const fn effective_opacity_permille(&self) -> u16 {
        if self.opacity_permille == 0 {
            1000
        } else {
            self.opacity_permille
        }
    }

    /// Derive cursor bar width in pixels (`Bar = 2px`, `Block = 8px`, `Underline = 1px` sentinel).
    #[inline]
    #[must_use]
    pub const fn cursor_bar_width_px(&self) -> u8 {
        match self.cursor_shape {
            CursorShapeKind::Bar => 2,
            CursorShapeKind::Block => 8,
            CursorShapeKind::Underline => 1,
        }
    }

    /// Derive status bar assembly animation duration in milliseconds from `MotionProfile` + provenance.
    #[inline]
    #[must_use]
    pub const fn status_bar_anim_ms(&self) -> u64 {
        let base = os_abi::constants::CONSOLE_STATUSBAR_ANIM_MS;
        match self.motion_profile {
            MotionProfile::Reduced => {
                if matches!(self.provenance, ConfigProvenance::CompiledDefault) {
                    base
                } else {
                    0
                }
            }
            MotionProfile::Snappy => base,
            MotionProfile::Gentle => (base * 3) / 2,
            MotionProfile::Bouncy => (base * 5) / 4,
        }
    }

    /// Derive status bar assembly animation duration in ticks from `MotionProfile` + provenance.
    #[inline]
    #[must_use]
    pub const fn status_bar_anim_ticks(&self) -> u64 {
        match self.motion_profile {
            MotionProfile::Reduced => {
                if matches!(self.provenance, ConfigProvenance::CompiledDefault) {
                    DEFAULT_STATUSBAR_ANIM_TICKS
                } else {
                    0
                }
            }
            MotionProfile::Snappy => DEFAULT_STATUSBAR_ANIM_TICKS,
            MotionProfile::Gentle => (DEFAULT_STATUSBAR_ANIM_TICKS * 3) / 2,
            MotionProfile::Bouncy => (DEFAULT_STATUSBAR_ANIM_TICKS * 5) / 4,
        }
    }

    /// Convert [`UnitFormatMode`] to canonical [`ByteFormatStyle`].
    #[inline]
    #[must_use]
    pub const fn byte_format_style(mode: UnitFormatMode) -> ByteFormatStyle {
        match mode {
            UnitFormatMode::Dual => ByteFormatStyle::DualIec,
            UnitFormatMode::Compact => ByteFormatStyle::Compact,
            UnitFormatMode::Raw => ByteFormatStyle::Raw,
        }
    }

    /// Update cached fields from a decoded [`EffectiveAppearanceSnapshot`]; returns `true` if changed.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn apply_snapshot(
        &mut self,
        raw_word: u64,
        raw_meta: u64,
        snap: EffectiveAppearanceSnapshot,
        has_real_backdrop: bool,
    ) -> bool {
        let next_mat = snap.effective_material(has_real_backdrop, false);
        if raw_word == self.last_word
            && raw_meta == self.last_meta
            && self.opacity_permille != 0
            && self.effective_material == next_mat
        {
            return false;
        }
        self.last_word = raw_word;
        self.last_meta = raw_meta;
        self.cursor_shape = snap.spec.cursor_shape_kind();
        self.cursor_smooth = snap.spec.cursor_smooth != 0;
        self.scrollbar_mode = snap.spec.scrollbar_mode_kind();
        self.motion_profile = snap.spec.motion_profile_kind();
        self.provenance = snap.provenance;
        self.corner_radius_px = snap.spec.corner_radius_px;
        self.effective_material = next_mat;
        self.opacity_permille = snap.spec.opacity_permille;
        self.blur_radius_step = snap.spec.blur_radius_step;
        self.elapsed_threshold_ms = snap.spec.elapsed_threshold_ms;
        true
    }
}

impl<const COLS: usize, const ROWS: usize, const CELLS: usize>
    InteractiveConsole<COLS, ROWS, CELLS>
{
    /// Apply a lock-free Ring 1 Domain C2 [`EffectiveAppearanceSnapshot`] without a live backdrop
    /// sample (anti-fake-transparency: always resolves backdrop material to `Solid`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn apply_appearance_snapshot(
        &mut self,
        raw_word: u64,
        raw_meta: u64,
        snap: EffectiveAppearanceSnapshot,
    ) -> bool {
        self.apply_appearance_snapshot_with_backdrop(raw_word, raw_meta, snap, false)
    }

    /// Apply a lock-free Ring 1 Domain C2 [`EffectiveAppearanceSnapshot`] with explicit live
    /// intra-window backdrop availability (`has_real_backdrop`).
    ///
    /// Returns `true` iff any visual property changed (caller should trigger backdrop/dirty flush).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn apply_appearance_snapshot_with_backdrop(
        &mut self,
        raw_word: u64,
        raw_meta: u64,
        snap: EffectiveAppearanceSnapshot,
        has_real_backdrop: bool,
    ) -> bool {
        if !self
            .appearance
            .apply_snapshot(raw_word, raw_meta, snap, has_real_backdrop)
        {
            return false;
        }
        let preset = ConsoleThemePreset::from_u16(u16::from(snap.theme_preset_id))
            .unwrap_or(ConsoleThemePreset::SlateDark);
        let mut next_pal = client_palette_by_preset(preset);
        let spec: SurfaceAppearanceSpec = snap.spec;
        if spec.padding_lr_px >= 6 {
            next_pal.pad_x_px = u16::from(spec.padding_lr_px);
        }
        if spec.padding_tb_px >= 4 {
            next_pal.pad_y_px = u16::from(spec.padding_tb_px);
        }
        next_pal.cursor_bar_width_px = self.appearance.cursor_bar_width_px();
        self.theme = next_pal;
        self.active_byte_format =
            ConsoleAppearanceState::byte_format_style(spec.unit_format_kind());
        match self.appearance.scrollbar_mode {
            ScrollbarMode::Hidden => self.scrollbar_vis = ScrollbarVisibility::Hidden,
            ScrollbarMode::Visible if self.scrollback_len() > 0 => {
                self.scrollbar_vis = ScrollbarVisibility::PinnedHistory;
            }
            _ => {}
        }
        self.needs_backdrop_flush = true;
        self.grid.mark_all_dirty();
        true
    }
}
