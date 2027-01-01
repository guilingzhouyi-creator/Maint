//! Preset palette data tables for [`ClientPalette`] and [`TrustedPalette`] (`#![no_std]`).

use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientPalette, ColorIsolationContract, ConsoleThemePreset,
    TRUSTED_COLOR_COUNT, TrustedPalette,
};

/// Layer 2 T2 modal palette SSOT (`[scrim_argb, bg, border, stamp, title, rule, body]`).
pub const T2_MODAL_DARK_COLORS: [u32; 7] = [
    0xD908_0B1B,
    0x005A_0416,
    0x00FF_1E42,
    0x0000_E5FF,
    0x00FF_CC00,
    0x00FF_8C9E,
    0x00FF_F1E8,
];

/// Layer 2 T2 high-contrast modal palette SSOT (`[scrim_argb, bg, border, stamp, title, rule, body]`).
pub const T2_MODAL_HIGH_CONTRAST_COLORS: [u32; 7] = [
    0xE600_0000,
    0x0058_0018,
    0x00FF_0028,
    0x0000_BBFF,
    0x00FF_CC00,
    0x00FF_8C9E,
    0x00FF_FFFF,
];

pub(crate) const SLATE_DARK_CLIENT_COLORS: [u32; CLIENT_COLOR_COUNT] = [
    0x001E_1E2E, // 0: Bg
    0x00CD_D6F4, // 1: Fg
    0x00F5_E0DC, // 2: Cursor
    0x0058_5B70, // 3: SelectionBg
    0x00AC_B0BE, // 4: OsBadge
    0x00F5_C2E7, // 5: PathFg
    0x00B4_BEFE, // 6: ContextFg
    0x00F9_E2AF, // 7: ElapsedFg
    0x0089_B4FA, // 8: PromptOk
    0x00F3_8BA8, // 9: PromptErr
    0x0089_B4FA, // 10: TokCommand
    0x00A6_E3A1, // 11: TokParam
    0x00FA_B387, // 12: TokString
    0x00CB_A6F7, // 13: TokNumber
    0x00F9_E2AF, // 14: TokDuration
    0x0094_E2D5, // 15: TokType
    0x00F3_8BA8, // 16: TokError
    0x00A6_ADC8, // 17: TokMuted (Slate Subtext0, WCAG AA >= 4.5:1 across surface0..surface3)
    0x0082_879F, // 18: GhostPredict (WCAG AA >= 4.64:1 on PAL_BG)
    0x00A6_ADC8, // 19: ListFg
    0x0045_475A, // 20: ListSelBg
];

pub(crate) const MIDNIGHT_BLUE_CLIENT_COLORS: [u32; CLIENT_COLOR_COUNT] = [
    0x001A_1B26, // 0: Bg
    0x00C0_CAF5, // 1: Fg
    0x00C0_CAF5, // 2: Cursor
    0x0033_467C, // 3: SelectionBg
    0x00A9_B1D6, // 4: OsBadge
    0x00BB_9AF7, // 5: PathFg
    0x007A_A2F7, // 6: ContextFg
    0x00E0_AF68, // 7: ElapsedFg
    0x007A_A2F7, // 8: PromptOk
    0x00F7_768E, // 9: PromptErr
    0x007A_A2F7, // 10: TokCommand
    0x009E_CE6A, // 11: TokParam
    0x00FF_9E64, // 12: TokString
    0x00BB_9AF7, // 13: TokNumber
    0x00E0_AF68, // 14: TokDuration
    0x0073_DACA, // 15: TokType
    0x00F7_768E, // 16: TokError
    0x009A_A5CE, // 17: TokMuted (Midnight Subtext, WCAG AA >= 4.5:1 across surface0..surface3)
    0x0079_82AC, // 18: GhostPredict (WCAG AA >= 4.61:1 on PAL_BG)
    0x00A9_B1D6, // 19: ListFg
    0x0029_2E42, // 20: ListSelBg
];

pub(crate) const HIGH_CONTRAST_CLIENT_COLORS: [u32; CLIENT_COLOR_COUNT] = [
    0x0000_0000, // 0: Bg
    0x00FF_FFFF, // 1: Fg
    0x00FF_FF00, // 2: Cursor
    0x0026_4F78, // 3: SelectionBg
    0x00D4_D4D4, // 4: OsBadge
    0x00FF_79C6, // 5: PathFg
    0x008B_E9FD, // 6: ContextFg
    0x00FF_FF00, // 7: ElapsedFg
    0x0000_FF88, // 8: PromptOk
    0x00FF_4466, // 9: PromptErr
    0x0055_CCFF, // 10: TokCommand
    0x0055_FF55, // 11: TokParam
    0x00FF_9944, // 12: TokString
    0x00DD_88FF, // 13: TokNumber
    0x00FF_FF55, // 14: TokDuration
    0x0033_FFFF, // 15: TokType
    0x00FF_4466, // 16: TokError
    0x0088_8888, // 17: TokMuted
    0x0077_7777, // 18: GhostPredict
    0x00EE_EEEE, // 19: ListFg
    0x0033_3333, // 20: ListSelBg
];

pub(crate) const OBSIDIAN_GLASS_CLIENT_COLORS: [u32; CLIENT_COLOR_COUNT] = [
    0x0011_1622, // 0: Bg (Surface1)
    0x00E6_ECF5, // 1: Fg (15.22:1)
    0x00F5_E0DC, // 2: Cursor
    0x001E_273A, // 3: SelectionBg
    0x00B0_BDD1, // 4: OsBadge
    0x00D9_8B68, // 5: PathFg
    0x006F_B1FC, // 6: ContextFg
    0x00EB_C986, // 7: ElapsedFg
    0x006F_B1FC, // 8: PromptOk
    0x00EE_7F97, // 9: PromptErr
    0x006F_B1FC, // 10: TokCommand
    0x008C_E0A6, // 11: TokParam
    0x00F0_AC84, // 12: TokString
    0x00C1_A8F5, // 13: TokNumber
    0x00EB_C986, // 14: TokDuration
    0x007C_DAD1, // 15: TokType
    0x00EE_7F97, // 16: TokError
    0x0076_849C, // 17: TokMuted (4.78:1)
    0x0056_6278, // 18: GhostPredict
    0x00B0_BDD1, // 19: ListFg
    0x0017_1E2E, // 20: ListSelBg
];

pub(crate) const CLAUDE_DARK_CLIENT_COLORS: [u32; CLIENT_COLOR_COUNT] = [
    0x001A_1A18, // 0: Bg (Surface1)
    0x00F0_EFEC, // 1: Fg (15.16:1)
    0x00E8_9578, // 2: Cursor
    0x002A_2926, // 3: SelectionBg
    0x00C3_C2B7, // 4: OsBadge
    0x006D_A7EC, // 5: PathFg
    0x00D9_7757, // 6: ContextFg
    0x00DF_B872, // 7: ElapsedFg
    0x00D9_7757, // 8: PromptOk
    0x00E5_7D78, // 9: PromptErr
    0x00D9_7757, // 10: TokCommand
    0x0092_C58F, // 11: TokParam
    0x00E6_A57E, // 12: TokString
    0x00B9_A6E8, // 13: TokNumber
    0x00DF_B872, // 14: TokDuration
    0x0084_C7C3, // 15: TokType
    0x00E5_7D78, // 16: TokError
    0x0089_8781, // 17: TokMuted (4.85:1)
    0x0062_605B, // 18: GhostPredict
    0x00C3_C2B7, // 19: ListFg
    0x0021_211F, // 20: ListSelBg
];

pub(crate) const DARK_TRUSTED_COLORS: [u32; TRUSTED_COLOR_COUNT] = [
    0x005A_0416, // 240: ApprovalBg (distinct deep crimson)
    0x00FF_1E42, // 241: ApprovalBorder (vivid alert crimson)
    0x00FF_CC00, // 242: ApprovalTitle (vivid gold)
    0x0000_E5FF, // 243: AttentionBadge (electric cyan)
    0x0052_2A00, // 244: WatchdogBannerBg (deep amber)
    0x00FF_E866, // 245: WatchdogBannerFg (bright amber text)
    0x0000_2864, // 246: RecoveryBackdropBg (deep recovery cobalt)
];

pub(crate) const HIGH_CONTRAST_TRUSTED_COLORS: [u32; TRUSTED_COLOR_COUNT] = [
    0x0058_0018, // 240: ApprovalBg
    0x00FF_0028, // 241: ApprovalBorder
    0x00FF_CC00, // 242: ApprovalTitle
    0x0000_BBFF, // 243: AttentionBadge
    0x0052_2800, // 244: WatchdogBannerBg
    0x00FF_E044, // 245: WatchdogBannerFg
    0x0000_2864, // 246: RecoveryBackdropBg
];

#[must_use]
pub const fn slate_dark_palette() -> ClientPalette {
    ClientPalette {
        preset_id: ConsoleThemePreset::SlateDark as u16,
        pad_x_px: 16,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: SLATE_DARK_CLIENT_COLORS,
    }
}

#[must_use]
pub const fn midnight_blue_palette() -> ClientPalette {
    ClientPalette {
        preset_id: ConsoleThemePreset::MidnightBlue as u16,
        pad_x_px: 16,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: MIDNIGHT_BLUE_CLIENT_COLORS,
    }
}

#[must_use]
pub const fn high_contrast_palette() -> ClientPalette {
    ClientPalette {
        preset_id: ConsoleThemePreset::HighContrast as u16,
        pad_x_px: 16,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: HIGH_CONTRAST_CLIENT_COLORS,
    }
}

#[must_use]
pub const fn obsidian_glass_palette() -> ClientPalette {
    ClientPalette {
        preset_id: ConsoleThemePreset::ObsidianGlass as u16,
        pad_x_px: 12,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: OBSIDIAN_GLASS_CLIENT_COLORS,
    }
}

#[must_use]
pub const fn claude_dark_palette() -> ClientPalette {
    ClientPalette {
        preset_id: ConsoleThemePreset::ClaudeDark as u16,
        pad_x_px: 12,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: CLAUDE_DARK_CLIENT_COLORS,
    }
}

const ALL_CLIENT_COLORS: [[u32; CLIENT_COLOR_COUNT]; 5] = [
    SLATE_DARK_CLIENT_COLORS,
    MIDNIGHT_BLUE_CLIENT_COLORS,
    HIGH_CONTRAST_CLIENT_COLORS,
    OBSIDIAN_GLASS_CLIENT_COLORS,
    CLAUDE_DARK_CLIENT_COLORS,
];

#[must_use]
pub const fn client_palette_by_preset(preset: ConsoleThemePreset) -> ClientPalette {
    let id = preset as usize;
    let pad_x_px = if id >= 3 { 12 } else { 16 };
    ClientPalette {
        preset_id: preset as u16,
        pad_x_px,
        pad_y_px: 10,
        cursor_bar_width_px: 2,
        transient_prompt_enabled: 1,
        colors: ALL_CLIENT_COLORS[id],
    }
}

#[must_use]
pub const fn trusted_palette_by_preset(preset: ConsoleThemePreset) -> TrustedPalette {
    match preset {
        ConsoleThemePreset::SlateDark
        | ConsoleThemePreset::MidnightBlue
        | ConsoleThemePreset::ObsidianGlass
        | ConsoleThemePreset::ClaudeDark => TrustedPalette {
            preset_id: preset as u16,
            reserved0: 0,
            colors: DARK_TRUSTED_COLORS,
        },
        ConsoleThemePreset::HighContrast => TrustedPalette {
            preset_id: preset as u16,
            reserved0: 0,
            colors: HIGH_CONTRAST_TRUSTED_COLORS,
        },
    }
}

/// Compile-time and Kani-checked preset color isolation verification.
#[must_use]
pub const fn verify_preset_isolation(preset: ConsoleThemePreset) -> bool {
    ColorIsolationContract::verify_palettes(
        client_palette_by_preset(preset),
        trusted_palette_by_preset(preset),
    )
}

const _: () = {
    assert!(verify_preset_isolation(ConsoleThemePreset::SlateDark));
    assert!(verify_preset_isolation(ConsoleThemePreset::MidnightBlue));
    assert!(verify_preset_isolation(ConsoleThemePreset::HighContrast));
    assert!(verify_preset_isolation(ConsoleThemePreset::ObsidianGlass));
    assert!(verify_preset_isolation(ConsoleThemePreset::ClaudeDark));
};

// ── Consolidated Submodule: `tokens` ─────────────────────────────────────
/// Single Source of Truth (SSOT) visual surface & semantic tokens across all 5 GateOS theme
/// presets (`os-gfx-raster`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Shared across `os-desktop-bin`, `os-console-bin`, and `os-explorer-bin`, eliminating duplicated
/// hardcoded per-app color tables. Every surface token is compile-time verified against Layer 2
/// `TrustedPalette` L1 color isolation (`TRUSTED_COLOR_MIN_DELTA = 48`).
pub mod tokens {
    use os_abi::color_abi::{
        ConsoleThemePreset, PAL_CURSOR, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG,
        PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG, PAL_TOK_COMMAND, PAL_TOK_ERROR,
        PAL_TOK_MUTED, PAL_TOK_NUMBER, TRUSTED_COLOR_MIN_DELTA, rgb_manhattan_distance,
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
}

// ── Consolidated Submodule: `linear_color` ─────────────────────────────────────
/// Pure-integer linear-light sRGB color transfer, 64-bit SWAR premultiplied linear blending,
/// global-coordinate 4x4 Bayer micro-dithering, and zero-FPU WCAG 2.2 contrast resolution
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 FPU, `116 B` `.rodata`).
pub mod linear_color {
    /// 17-entry sRGB 8-bit (`0..=256` step 16) -> 12-bit linear (`0..=4095`) lookup table (`34 B`).
    const SRGB_TO_LIN12: [u16; 17] = [
        0, 21, 59, 121, 210, 329, 479, 664, 884, 1142, 1440, 1778, 2159, 2583, 3052, 3568, 4132,
    ];

    /// 33-entry low-range linear (`0..=256` step 8) -> sRGB 8-bit lookup table (`33 B`).
    const LIN12_TO_SRGB_LO: [u8; 33] = [
        0, 6, 13, 18, 22, 25, 28, 31, 34, 36, 38, 40, 42, 44, 46, 48, 49, 51, 53, 54, 56, 57, 58,
        60, 61, 62, 64, 65, 66, 67, 68, 70, 71,
    ];

    /// 33-entry full-range linear (`0..=4096` step 128) -> sRGB 8-bit lookup table (`33 B`).
    const LIN12_TO_SRGB_HI: [u8; 33] = [
        0, 49, 71, 86, 99, 110, 120, 129, 137, 145, 152, 158, 165, 171, 177, 182, 188, 193, 198,
        202, 207, 212, 216, 220, 225, 229, 233, 237, 240, 244, 248, 251, 255,
    ];

    /// 4x4 ordered Bayer threshold matrix (`0..=15`) for deterministic global-coordinate micro-dither.
    const BAYER_4X4: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

    /// Bitmask for 3×12-bit linear channels packed at 20-bit lanes (`0..12`, `20..32`, `40..52`).
    /// Leaving 8 guard bits per lane allows exact 0..=256 SWAR multiply-add with zero cross-lane carry.
    pub const SWAR_LIN12_MASK: u64 = 0x000F_FF00_FFF0_0FFF;
    const SWAR_ROUND_256: u64 = 0x0000_8000_0800_0080;
    const SWAR_ROUND_16: u64 = 0x0000_0800_0080_0008;

    /// Convert one 8-bit sRGB channel (`0..=255`) into 12-bit linear light (`0..=4095`, zero division).
    #[inline]
    #[must_use]
    pub const fn srgb8_to_lin12(c: u8) -> u16 {
        let idx = (c >> 4) as usize;
        let rem = (c & 15) as u32;
        let a = SRGB_TO_LIN12[idx] as u32;
        let b = SRGB_TO_LIN12[idx + 1] as u32;
        let v = a + (((b - a) * rem + 8) >> 4);
        if v > 4095 { 4095 } else { v as u16 }
    }

    /// Convert one 12-bit linear channel to 8-bit sRGB with ordered threshold `thresh_q4` (`0..=15`).
    #[inline]
    const fn lin12_to_srgb8_biased(lin: u16, thresh_q4: u32) -> u8 {
        if lin >= 4095 {
            return 255;
        }
        let v = lin as u32;
        let raw = if v < 256 {
            let idx = (v >> 3) as usize;
            let a = LIN12_TO_SRGB_LO[idx] as u32;
            let b = LIN12_TO_SRGB_LO[idx + 1] as u32;
            a + ((((b - a) * (v & 7)) * 2 + thresh_q4) >> 4)
        } else {
            let idx = (v >> 7) as usize;
            let a = LIN12_TO_SRGB_HI[idx] as u32;
            let b = LIN12_TO_SRGB_HI[idx + 1] as u32;
            a + (((b - a) * (v & 127) + (thresh_q4 << 3)) >> 7)
        };
        if raw > 255 { 255 } else { raw as u8 }
    }

    /// Convert one 12-bit linear-light channel (`0..=4095`) back to 8-bit sRGB (`0..=255`, zero div).
    /// Pure 50/50 linear average of black (`0`) and white (`4095`) encodes to exact sRGB `188`.
    #[inline]
    #[must_use]
    pub const fn lin12_to_srgb8(lin: u16) -> u8 {
        lin12_to_srgb8_biased(lin, 8)
    }

    /// Pack `0x00RRGGBB` sRGB into 64-bit SWAR 20-bit-lane linear light (`r | g<<20 | b<<40`).
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn rgb_to_swar_lin12(rgb: u32) -> u64 {
        let mut out = 0u64;
        let mut i = 0u32;
        while i < 3 {
            let c = ((rgb >> (16 - i * 8)) & 0xFF) as u8;
            out |= (srgb8_to_lin12(c) as u64) << (i * 20);
            i += 1;
        }
        out
    }

    /// Encode 64-bit SWAR linear light into `0x00RRGGBB` sRGB using ordered threshold `thresh_q4`.
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn swar_lin12_to_rgb_biased(lin: u64, thresh_q4: u32) -> u32 {
        let mut out = 0u32;
        let mut i = 0u32;
        while i < 3 {
            let ch = ((lin >> (i * 20)) & 0xFFF) as u16;
            out |= (lin12_to_srgb8_biased(ch, thresh_q4) as u32) << (16 - i * 8);
            i += 1;
        }
        out
    }

    /// Branchless 64-bit SWAR linear-light blend across all 3 RGB lanes in parallel (`alpha_q8` 0..=255).
    /// Zero loops, zero divisions, zero cross-channel carry (`4095 * 256 < 2^20`).
    #[inline]
    #[must_use]
    pub const fn blend_swar_lin12_q8(dst: u64, src: u64, alpha_q8: u8) -> u64 {
        let a = if alpha_q8 == 255 {
            256u64
        } else {
            alpha_q8 as u64
        };
        let inv = 256u64 - a;
        ((dst
            .wrapping_mul(inv)
            .wrapping_add(src.wrapping_mul(a))
            .wrapping_add(SWAR_ROUND_256))
            >> 8)
            & SWAR_LIN12_MASK
    }

    /// Divide a 16-sample 64-bit SWAR linear accumulator by 16 with symmetric rounding (zero loops).
    #[inline]
    #[must_use]
    pub const fn avg16_swar_lin12(acc: u64) -> u64 {
        ((acc.wrapping_add(SWAR_ROUND_16)) >> 4) & SWAR_LIN12_MASK
    }

    /// Decode `0x00RRGGBB` sRGB into 12-bit linear `[r, g, b]`.
    #[inline]
    #[must_use]
    pub const fn rgb_to_lin12(rgb: u32) -> [u16; 3] {
        let p = rgb_to_swar_lin12(rgb);
        [
            (p & 0xFFF) as u16,
            ((p >> 20) & 0xFFF) as u16,
            ((p >> 40) & 0xFFF) as u16,
        ]
    }

    /// Encode 12-bit linear `[r, g, b]` into `0x00RRGGBB` sRGB.
    #[inline]
    #[must_use]
    pub const fn lin12_to_rgb(lin: [u16; 3]) -> u32 {
        let p = (lin[0] as u64) | ((lin[1] as u64) << 20) | ((lin[2] as u64) << 40);
        swar_lin12_to_rgb_biased(p, 8)
    }

    /// Global-coordinate 4x4 Bayer threshold (`0..=15`) for deterministic micro-dithering.
    #[inline]
    #[must_use]
    pub const fn bayer4x4_threshold_q4(x_global: usize, y_global: usize) -> u8 {
        BAYER_4X4[((y_global & 3) << 2) | (x_global & 3)]
    }

    /// Column-independent 1D vertical bit-reversed ordered dither (`0..=15`, Argus `argus_sprites.hlsl`
    /// pattern): eliminates horizontal grain and keeps rows uniform for SIMD/run-fill vectorization.
    #[inline]
    #[must_use]
    pub const fn dither_1d_row_q4(y_global: usize) -> u8 {
        ((y_global as u8).reverse_bits() >> 4) & 0xF
    }

    /// Apply bounded `±0.5 LSB` ordered Bayer dithering during 12-bit linear -> 8-bit sRGB encoding.
    #[inline]
    #[must_use]
    pub const fn lin12_to_rgb_dithered(lin: [u16; 3], x_global: usize, y_global: usize) -> u32 {
        let p = (lin[0] as u64) | ((lin[1] as u64) << 20) | ((lin[2] as u64) << 40);
        swar_lin12_to_rgb_biased(p, bayer4x4_threshold_q4(x_global, y_global) as u32)
    }

    /// Source-over linear-light premultiplied blend (`dst` and `src` in `0x00RRGGBB`, `alpha_q8` in `0..=255`).
    #[inline]
    #[must_use]
    pub const fn blend_linear_rgb_q8(dst_rgb: u32, src_rgb: u32, alpha_q8: u8) -> u32 {
        if alpha_q8 == 0 {
            return dst_rgb & 0x00FF_FFFF;
        }
        if alpha_q8 == 255 {
            return src_rgb & 0x00FF_FFFF;
        }
        let dl = rgb_to_swar_lin12(dst_rgb);
        let sl = rgb_to_swar_lin12(src_rgb);
        swar_lin12_to_rgb_biased(blend_swar_lin12_q8(dl, sl, alpha_q8), 8)
    }

    /// Zero-FPU WCAG 2.2 relative luminance (`0..=4095`, matching `0.2126 R + 0.7152 G + 0.0722 B`).
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn wcag_relative_luminance_q12(rgb: u32) -> u16 {
        let p = rgb_to_swar_lin12(rgb);
        let r = (p & 0xFFF) as u32;
        let g = ((p >> 20) & 0xFFF) as u32;
        let b = ((p >> 40) & 0xFFF) as u32;
        ((218u32 * r + 732u32 * g + 74u32 * b + 512) >> 10) as u16
    }

    /// Zero-FPU WCAG 2.2 contrast ratio scaled by 10 (e.g., `45` = `4.5:1`, `70` = `7.0:1`).
    #[inline]
    #[must_use]
    pub const fn wcag_contrast_ratio_x10(fg_rgb: u32, bg_rgb: u32) -> u16 {
        let l1 = wcag_relative_luminance_q12(fg_rgb) as u32;
        let l2 = wcag_relative_luminance_q12(bg_rgb) as u32;
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (((hi + 205) * 10) / (lo + 205)) as u16
    }

    /// Resolve an accessible `0x00RRGGBB` foreground color against `bg_rgb` satisfying `min_ratio_x10`
    /// (e.g. `45` for WCAG 2.2 AA `4.5:1`).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn resolve_accessible_fg_rgb(fg_rgb: u32, bg_rgb: u32, min_ratio_x10: u16) -> u32 {
        let fg = fg_rgb & os_abi::color_abi::RGB24_MASK;
        if wcag_contrast_ratio_x10(fg, bg_rgb) >= min_ratio_x10 {
            return fg;
        }
        let dark = wcag_relative_luminance_q12(bg_rgb) < 1400;
        let target = if dark {
            os_abi::color_abi::WCAG_LIGHT_TARGET_RGB
        } else {
            os_abi::color_abi::WCAG_DARK_TARGET_RGB
        };
        if wcag_contrast_ratio_x10(target, bg_rgb) >= min_ratio_x10 {
            target
        } else if dark {
            os_abi::color_abi::RGB24_WHITE
        } else {
            os_abi::color_abi::RGB24_BLACK
        }
    }
}
