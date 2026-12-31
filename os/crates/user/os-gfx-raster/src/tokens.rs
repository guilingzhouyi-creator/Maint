//! Single Source of Truth (SSOT) visual surface & semantic tokens across all 5 GateOS theme
//! presets (`os-gfx-raster`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Shared across `os-desktop-bin`, `os-console-bin`, and `os-explorer-bin`, eliminating duplicated
//! hardcoded per-app color tables. Every surface token is compile-time verified against Layer 2
//! `TrustedPalette` L1 color isolation (`TRUSTED_COLOR_MIN_DELTA = 48`).

use os_abi::color_abi::{
    ConsoleThemePreset, PAL_CURSOR, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG,
    PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED,
    PAL_TOK_NUMBER, TRUSTED_COLOR_MIN_DELTA, rgb_manhattan_distance,
};

pub use crate::linear_color::{
    resolve_accessible_fg_rgb, wcag_contrast_ratio_x10, wcag_relative_luminance_q12,
};
use crate::palettes::{DARK_TRUSTED_COLORS, HIGH_CONTRAST_TRUSTED_COLORS};

/// Authoritative per-preset surface, chrome, desktop gradient, and accent tokens (`52 B`, `Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeTokenRecord {
    pub preset_id: u16,
    pub pad_x_px: u16,
    pub bg_top: u32,
    pub bg_bot: u32,
    pub surface0: u32,
    pub surface1: u32,
    pub surface2: u32,
    pub surface3: u32,
    pub surface4: u32,
    pub border_focus: u32,
    pub border_blur: u32,
    pub specular_rim: u32,
    pub accent: u32,
    pub fg_primary: u32,
    pub fg_muted: u32,
}

/// Authoritative cool-slate desktop chrome RGB table (SSOT shared across `os-desktop-bin`
/// and WCAG 2.2 AA verification; zero per-app hardcoded chrome tables).
pub const DESKTOP_COOL_CHROME_RGB: [u32; 8] = [
    0x18_1825, 0x30_334B, 0x22_2238, 0x45_475A, 0x60_6581, 0x89_B4FA, 0x33_364B, 0x62_6681,
];

/// Canonical 5-preset visual token table (`0` hardcoded RGB duplication across Ring 2 apps).
pub const THEME_TOKENS: [ThemeTokenRecord; 5] = [
    // 0: SlateDark
    ThemeTokenRecord {
        preset_id: ConsoleThemePreset::SlateDark as u16,
        pad_x_px: 16,
        bg_top: 0x000E_1F3D,
        bg_bot: 0x0007_1022,
        surface0: 0x0016_1B26,
        surface1: 0x001E_1E2E,
        surface2: 0x001E_222D,
        surface3: 0x002D_3852,
        surface4: 0x0045_475A,
        border_focus: 0x0089_B4FA,
        border_blur: 0x003E_4659,
        specular_rim: 0x0058_6380,
        accent: 0x004C_C2FF,
        fg_primary: 0x00EC_EFF4,
        fg_muted: 0x00A6_ADC8,
    },
    // 1: MidnightBlue
    ThemeTokenRecord {
        preset_id: ConsoleThemePreset::MidnightBlue as u16,
        pad_x_px: 16,
        bg_top: 0x000B_1528,
        bg_bot: 0x0005_0914,
        surface0: 0x0010_141F,
        surface1: 0x001A_1B26,
        surface2: 0x0016_1A26,
        surface3: 0x0026_324B,
        surface4: 0x0029_2E42,
        border_focus: 0x007A_A2F7,
        border_blur: 0x003A_445C,
        specular_rim: 0x004E_5D82,
        accent: 0x0056_B6F7,
        fg_primary: 0x00E6_EDF3,
        fg_muted: 0x009A_A5CE,
    },
    // 2: HighContrast
    ThemeTokenRecord {
        preset_id: ConsoleThemePreset::HighContrast as u16,
        pad_x_px: 16,
        bg_top: 0x000A_1020,
        bg_bot: 0x0004_0710,
        surface0: 0x0010_1420,
        surface1: 0x0000_0000,
        surface2: 0x0012_1622,
        surface3: 0x0024_3456,
        surface4: 0x0033_3333,
        border_focus: 0x00FF_FFFF,
        border_blur: 0x0070_90C8,
        specular_rim: 0x00AA_CCFF,
        accent: 0x004C_C2FF,
        fg_primary: 0x00FF_FFFF,
        fg_muted: 0x0088_8888,
    },
    // 3: ObsidianGlass
    ThemeTokenRecord {
        preset_id: ConsoleThemePreset::ObsidianGlass as u16,
        pad_x_px: 12,
        bg_top: 0x000D_1322,
        bg_bot: 0x0006_0912,
        surface0: 0x000B_0F19,
        surface1: 0x0011_1622,
        surface2: 0x0015_1B29,
        surface3: 0x0023_304A,
        surface4: 0x0017_1E2E,
        border_focus: 0x006F_B1FC,
        border_blur: 0x0036_4460,
        specular_rim: 0x004F_6388,
        accent: 0x007D_CFFF,
        fg_primary: 0x00E6_ECF5,
        fg_muted: 0x0076_849C,
    },
    // 4: ClaudeDark (editorial warm slate + clay accent)
    ThemeTokenRecord {
        preset_id: ConsoleThemePreset::ClaudeDark as u16,
        pad_x_px: 12,
        bg_top: 0x0026_1E19,
        bg_bot: 0x0014_100D,
        surface0: 0x001E_1916,
        surface1: 0x001A_1A18,
        surface2: 0x0025_1F1B,
        surface3: 0x003B_2E26,
        surface4: 0x0021_211F,
        border_focus: 0x00D9_7757,
        border_blur: 0x0052_4237,
        specular_rim: 0x0070_5D50,
        accent: 0x00DA_7756,
        fg_primary: 0x00F0_EFEC,
        fg_muted: 0x0089_8781,
    },
];

/// O(1) lookup of the canonical [`ThemeTokenRecord`] by preset enum.
#[inline(always)]
#[must_use]
pub const fn theme_tokens_by_preset(preset: ConsoleThemePreset) -> &'static ThemeTokenRecord {
    &THEME_TOKENS[preset as usize]
}

/// O(1) lookup of the canonical [`ThemeTokenRecord`] by raw preset ID (clamps safely to `SlateDark`).
#[cfg_attr(not(target_os = "none"), inline)]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn theme_tokens_by_id(preset_id: u16) -> &'static ThemeTokenRecord {
    match ConsoleThemePreset::from_u16(preset_id) {
        Some(p) => theme_tokens_by_preset(p),
        None => &THEME_TOKENS[0],
    }
}

/// Background-paired WCAG 2.2 AA foreground promotion guard across all 5 built-in presets.
///
/// Guarantees `>= 4.5:1` relative-luminance contrast on `PAL_LIST_SEL_BG` and `PAL_SELECTION_BG`
/// without altering unhighlighted `PAL_BG` syntax coloring or introducing FPU math in `#![no_std]`.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn resolve_accessible_fg(fg_slot: u8, bg_slot: u8) -> u8 {
    if bg_slot == PAL_LIST_SEL_BG {
        match fg_slot {
            PAL_TOK_MUTED | PAL_LIST_FG | PAL_TOK_COMMAND | PAL_PROMPT_OK | PAL_TOK_NUMBER
            | PAL_TOK_ERROR | PAL_PROMPT_ERR | PAL_GHOST_PREDICT => PAL_FG,
            _ => fg_slot,
        }
    } else if bg_slot == PAL_SELECTION_BG {
        match fg_slot {
            PAL_FG | PAL_CURSOR => fg_slot,
            _ => PAL_FG,
        }
    } else {
        fg_slot
    }
}

/// Compile-time L1 safety verification ensuring no Ring 2 token color collides with Layer 2 Trusted colors.
#[must_use]
pub const fn verify_token_isolation(tok: &ThemeTokenRecord, trusted: &[u32; 7]) -> bool {
    let cols = [
        tok.bg_top,
        tok.bg_bot,
        tok.surface0,
        tok.surface1,
        tok.surface2,
        tok.surface3,
        tok.surface4,
        tok.border_focus,
        tok.border_blur,
        tok.specular_rim,
        tok.accent,
        tok.fg_primary,
        tok.fg_muted,
    ];
    let mut i = 0usize;
    while i < cols.len() {
        let mut j = 0usize;
        while j < trusted.len() {
            if rgb_manhattan_distance(cols[i], trusted[j]) < TRUSTED_COLOR_MIN_DELTA {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const _: () = {
    assert!(verify_token_isolation(
        &THEME_TOKENS[0],
        &DARK_TRUSTED_COLORS
    ));
    assert!(verify_token_isolation(
        &THEME_TOKENS[1],
        &DARK_TRUSTED_COLORS
    ));
    assert!(verify_token_isolation(
        &THEME_TOKENS[2],
        &HIGH_CONTRAST_TRUSTED_COLORS
    ));
    assert!(verify_token_isolation(
        &THEME_TOKENS[3],
        &DARK_TRUSTED_COLORS
    ));
    assert!(verify_token_isolation(
        &THEME_TOKENS[4],
        &DARK_TRUSTED_COLORS
    ));
};
