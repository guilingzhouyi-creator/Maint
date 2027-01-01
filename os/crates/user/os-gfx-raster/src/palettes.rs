//! Preset palette data tables for [`ClientPalette`] and [`TrustedPalette`] (`#![no_std]`).

use os_abi::color_abi::{
    CLIENT_COLOR_COUNT, ClientPalette, ColorIsolationContract, ConsoleThemePreset,
    TRUSTED_COLOR_COUNT, TrustedPalette,
};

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
