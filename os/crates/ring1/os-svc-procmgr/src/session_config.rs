//! Authoritative Ring 1 desktop shell presentation, hotkey, and persistent settings config
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).

use os_abi::constants::{
    GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
};
use os_abi::display_scale::{
    CANVAS_RATIO_DEFAULT_PERMILLE, DisplayScaleMetrics, WINDOW_HEIGHT_DEFAULT_PERMILLE,
    WINDOW_WIDTH_DEFAULT_PERMILLE,
};
use os_abi::system_settings::{
    SETTINGS_FLAG_BOTTOM_BAR_VISIBLE, SETTINGS_FLAG_COMPACT_AGENT_OUTPUT,
    SETTINGS_FLAG_DEV_PROFILE_ACTIVE, SystemSettingsBlob,
};

/// Authoritative Ring 1 desktop shell presentation, profile & hotkey configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopShellConfig {
    pub bottom_bar_visible: bool,
    pub dev_profile_active: bool,
    pub compact_agent_output: bool,
    /// `0 = Both Win+X & Alt+X (default)`, `1 = Alt+X only`, `2 = Super+X only`.
    pub menu_hotkey_mode: u8,
    pub canvas_ratio_permille: u16,
    pub window_w_permille: u16,
    pub window_h_permille: u16,
    pub ui_scale_x100: u16,
}

impl DesktopShellConfig {
    pub const ZERO: Self = Self {
        bottom_bar_visible: false,
        dev_profile_active: false,
        compact_agent_output: false,
        menu_hotkey_mode: 0,
        canvas_ratio_permille: 0,
        window_w_permille: 0,
        window_h_permille: 0,
        ui_scale_x100: 0,
    };

    pub const DEFAULT: Self = Self {
        bottom_bar_visible: true,
        dev_profile_active: false,
        compact_agent_output: false,
        menu_hotkey_mode: 0,
        canvas_ratio_permille: CANVAS_RATIO_DEFAULT_PERMILLE,
        window_w_permille: WINDOW_WIDTH_DEFAULT_PERMILLE,
        window_h_permille: WINDOW_HEIGHT_DEFAULT_PERMILLE,
        ui_scale_x100: 0,
    };

    #[inline]
    #[must_use]
    pub const fn hotkey_enable_mask(self) -> u32 {
        let menu_bits = match self.menu_hotkey_mode {
            1 => GLOBAL_HOTKEY_BIT_ALT_X,
            2 => GLOBAL_HOTKEY_BIT_SUPER_X,
            _ => GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X,
        };
        menu_bits | GLOBAL_HOTKEY_BIT_ALT_TAB
    }

    /// Synchronize runtime desktop shell config from a validated persisted [`SystemSettingsBlob`].
    pub fn apply_settings_blob(&mut self, blob: &SystemSettingsBlob) {
        self.bottom_bar_visible = blob.bottom_bar_visible();
        self.dev_profile_active = blob.dev_profile_active();
        self.compact_agent_output = blob.compact_agent_output();
        let has_super = (blob.hotkey_enable_mask & GLOBAL_HOTKEY_BIT_SUPER_X) != 0;
        let has_alt = (blob.hotkey_enable_mask & GLOBAL_HOTKEY_BIT_ALT_X) != 0;
        self.menu_hotkey_mode = match (has_super, has_alt) {
            (false, true) => 1,
            (true, false) => 2,
            _ => 0,
        };
        self.canvas_ratio_permille = blob.canvas_ratio_permille;
        self.window_w_permille = blob.window_w_permille;
        self.window_h_permille = blob.window_h_permille;
        self.ui_scale_x100 = blob.ui_scale_x100;
    }

    /// Project current runtime desktop config back into a [`SystemSettingsBlob`] before sealing.
    pub fn write_into_settings_blob(&self, blob: &mut SystemSettingsBlob) {
        if self.bottom_bar_visible {
            blob.flags |= SETTINGS_FLAG_BOTTOM_BAR_VISIBLE;
        } else {
            blob.flags &= !SETTINGS_FLAG_BOTTOM_BAR_VISIBLE;
        }
        if self.dev_profile_active {
            blob.flags |= SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
        } else {
            blob.flags &= !SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
        }
        if self.compact_agent_output {
            blob.flags |= SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
        } else {
            blob.flags &= !SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
        }
        blob.hotkey_enable_mask = self.hotkey_enable_mask();
        blob.canvas_ratio_permille = self.canvas_ratio_permille;
        blob.window_w_permille = self.window_w_permille;
        blob.window_h_permille = self.window_h_permille;
        blob.ui_scale_x100 = self.ui_scale_x100;
    }

    #[inline]
    #[must_use]
    pub const fn scale_metrics(self, fb_w: u16, fb_h: u16) -> DisplayScaleMetrics {
        DisplayScaleMetrics {
            fb_width: fb_w,
            fb_height: fb_h,
            canvas_ratio_permille: self.canvas_ratio_permille,
            window_w_permille: self.window_w_permille,
            window_h_permille: self.window_h_permille,
            ui_scale_x100: self.ui_scale_x100,
        }
        .normalized()
    }
}
