//! Partitioned zero-alloc color rendering & anti-color-confusion ABI (`#![no_std]`,
//! `#![forbid(unsafe_code)]`).
//!
//! Enforces strict domain separation between:
//! - [`ClientColorSlot`] (`0..=20`): semantic palette indices exposed to Ring 2 user consoles.
//!   Ring 2 cells store ONLY 1-byte semantic indices — never raw `0x00RRGGBB` or ANSI sequences.
//! - [`TrustedColorSlot`] (`240..=246`): physically disjoint system/governance color range
//!   resolved exclusively inside Ring 1 [`TrustedPaletteV2`] (`os-svc-compositor`).
//! - Compile-time & Kani-verified [`ColorIsolationContract`]: minimum RGB Manhattan separation
//!   between client and trusted palettes plus minimum foreground-vs-background contrast to block
//!   UI spoofing and invisible-text parameter camouflage.

/// Total number of semantic color slots exposed to Ring 2 client consoles (`0..=20`).
pub const CLIENT_COLOR_COUNT: usize = 21;
/// Base index of physically disjoint Ring 1 trusted system color slots (`240..=255`).
pub const TRUSTED_COLOR_BASE: u8 = 240;
/// Total number of Ring 1 reserved trusted color slots (`240..=246`).
pub const TRUSTED_COLOR_COUNT: usize = 7;
/// Minimum RGB Manhattan distance separating every client color from trusted system surfaces.
pub const TRUSTED_COLOR_MIN_DELTA: u32 = 48;
/// Minimum RGB Manhattan contrast between interactive foreground text and background.
pub const MIN_FG_BG_CONTRAST: u32 = 96;

/// Named built-in runtime-switchable native OS console theme presets.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConsoleThemePreset {
    #[default]
    SlateDark = 0,
    MidnightBlue = 1,
    HighContrast = 2,
}

impl ConsoleThemePreset {
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::SlateDark),
            1 => Some(Self::MidnightBlue),
            2 => Some(Self::HighContrast),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SlateDark => "slate-dark",
            Self::MidnightBlue => "midnight",
            Self::HighContrast => "high-contrast",
        }
    }

    #[must_use]
    pub fn from_name_bytes(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"slate-dark") || name.eq_ignore_ascii_case(b"slate") {
            Some(Self::SlateDark)
        } else if name.eq_ignore_ascii_case(b"midnight")
            || name.eq_ignore_ascii_case(b"midnight-blue")
        {
            Some(Self::MidnightBlue)
        } else if name.eq_ignore_ascii_case(b"high-contrast") || name.eq_ignore_ascii_case(b"hc") {
            Some(Self::HighContrast)
        } else {
            None
        }
    }
}

/// Strictly Ring 2 semantic palette indices (`0..=20`); never includes trusted system colors.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientColorSlot {
    Bg = 0,
    #[default]
    Fg = 1,
    Cursor = 2,
    SelectionBg = 3,
    OsBadge = 4,
    PathFg = 5,
    ContextFg = 6,
    ElapsedFg = 7,
    PromptOk = 8,
    PromptErr = 9,
    TokCommand = 10,
    TokParam = 11,
    TokString = 12,
    TokNumber = 13,
    TokDuration = 14,
    TokType = 15,
    TokError = 16,
    TokMuted = 17,
    GhostPredict = 18,
    ListFg = 19,
    ListSelBg = 20,
}

impl ClientColorSlot {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Bg),
            1 => Some(Self::Fg),
            2 => Some(Self::Cursor),
            3 => Some(Self::SelectionBg),
            4 => Some(Self::OsBadge),
            5 => Some(Self::PathFg),
            6 => Some(Self::ContextFg),
            7 => Some(Self::ElapsedFg),
            8 => Some(Self::PromptOk),
            9 => Some(Self::PromptErr),
            10 => Some(Self::TokCommand),
            11 => Some(Self::TokParam),
            12 => Some(Self::TokString),
            13 => Some(Self::TokNumber),
            14 => Some(Self::TokDuration),
            15 => Some(Self::TokType),
            16 => Some(Self::TokError),
            17 => Some(Self::TokMuted),
            18 => Some(Self::GhostPredict),
            19 => Some(Self::ListFg),
            20 => Some(Self::ListSelBg),
            _ => None,
        }
    }
}

/// Compact `u8` constants matching [`ClientColorSlot`] for cell-grid storage (`0..=20`).
pub const PAL_BG: u8 = ClientColorSlot::Bg as u8;
pub const PAL_FG: u8 = ClientColorSlot::Fg as u8;
pub const PAL_CURSOR: u8 = ClientColorSlot::Cursor as u8;
pub const PAL_SELECTION_BG: u8 = ClientColorSlot::SelectionBg as u8;
pub const PAL_OS_BADGE: u8 = ClientColorSlot::OsBadge as u8;
pub const PAL_PATH_FG: u8 = ClientColorSlot::PathFg as u8;
pub const PAL_CONTEXT_FG: u8 = ClientColorSlot::ContextFg as u8;
pub const PAL_ELAPSED_FG: u8 = ClientColorSlot::ElapsedFg as u8;
pub const PAL_PROMPT_OK: u8 = ClientColorSlot::PromptOk as u8;
pub const PAL_PROMPT_ERR: u8 = ClientColorSlot::PromptErr as u8;
pub const PAL_TOK_COMMAND: u8 = ClientColorSlot::TokCommand as u8;
pub const PAL_TOK_PARAM: u8 = ClientColorSlot::TokParam as u8;
pub const PAL_TOK_STRING: u8 = ClientColorSlot::TokString as u8;
pub const PAL_TOK_NUMBER: u8 = ClientColorSlot::TokNumber as u8;
pub const PAL_TOK_DURATION: u8 = ClientColorSlot::TokDuration as u8;
pub const PAL_TOK_TYPE: u8 = ClientColorSlot::TokType as u8;
pub const PAL_TOK_ERROR: u8 = ClientColorSlot::TokError as u8;
pub const PAL_TOK_MUTED: u8 = ClientColorSlot::TokMuted as u8;
pub const PAL_GHOST_PREDICT: u8 = ClientColorSlot::GhostPredict as u8;
pub const PAL_LIST_FG: u8 = ClientColorSlot::ListFg as u8;
pub const PAL_LIST_SEL_BG: u8 = ClientColorSlot::ListSelBg as u8;

/// Physically disjoint Ring 1 trusted system color slots (`240..=246`); forbidden in Ring 2.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedColorSlot {
    ApprovalBg = 240,
    ApprovalBorder = 241,
    ApprovalTitle = 242,
    AttentionBadge = 243,
    WatchdogBannerBg = 244,
    WatchdogBannerFg = 245,
    RecoveryBackdropBg = 246,
}

impl TrustedColorSlot {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            240 => Some(Self::ApprovalBg),
            241 => Some(Self::ApprovalBorder),
            242 => Some(Self::ApprovalTitle),
            243 => Some(Self::AttentionBadge),
            244 => Some(Self::WatchdogBannerBg),
            245 => Some(Self::WatchdogBannerFg),
            246 => Some(Self::RecoveryBackdropBg),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn offset(self) -> usize {
        (self as u8 - TRUSTED_COLOR_BASE) as usize
    }
}

/// Ring 2 client-only palette (`0x00RRGGBB` semantic colors + layout padding; 0 trusted entries).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPaletteV2 {
    pub preset_id: u16,
    pub pad_x_px: u16,
    pub pad_y_px: u16,
    pub cursor_bar_width_px: u8,
    pub transient_prompt_enabled: u8,
    pub colors: [u32; CLIENT_COLOR_COUNT],
}

impl ClientPaletteV2 {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement; populate via `by_preset`.
    pub const ZERO: Self = Self {
        preset_id: 0,
        pad_x_px: 0,
        pad_y_px: 0,
        cursor_bar_width_px: 0,
        transient_prompt_enabled: 0,
        colors: [0u32; CLIENT_COLOR_COUNT],
    };

    #[must_use]
    pub const fn by_preset(preset: ConsoleThemePreset) -> Self {
        match preset {
            ConsoleThemePreset::SlateDark => Self::slate_dark(),
            ConsoleThemePreset::MidnightBlue => Self::midnight_blue(),
            ConsoleThemePreset::HighContrast => Self::high_contrast(),
        }
    }

    /// Resolve a client slot safely: any out-of-range or trusted-range index (`>= 21`) is clamped to `Fg`.
    #[inline(always)]
    #[must_use]
    pub const fn color(self, slot_idx: u8) -> u32 {
        let idx = slot_idx as usize;
        if idx < CLIENT_COLOR_COUNT {
            self.colors[idx]
        } else {
            self.colors[PAL_FG as usize]
        }
    }
}

/// Ring 1 exclusive trusted attention & watchdog palette (never exposed to Ring 2).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedPaletteV2 {
    pub preset_id: u16,
    pub reserved0: u16,
    pub colors: [u32; TRUSTED_COLOR_COUNT],
}

impl TrustedPaletteV2 {
    /// All-zero sentinel allowing `.bss` (`SHT_NOBITS`) placement before runtime preset init.
    pub const ZERO: Self = Self {
        preset_id: 0,
        reserved0: 0,
        colors: [0u32; TRUSTED_COLOR_COUNT],
    };

    #[inline(always)]
    #[must_use]
    pub const fn color(self, slot: TrustedColorSlot) -> u32 {
        self.colors[slot.offset()]
    }
}

/// Branchless L1 Manhattan RGB distance (`0..=765`, integer-only, zero float).
#[inline(always)]
#[must_use]
pub const fn rgb_manhattan_distance(a: u32, b: u32) -> u32 {
    let dr = ((a >> 16) & 0xFF).abs_diff((b >> 16) & 0xFF);
    let dg = ((a >> 8) & 0xFF).abs_diff((b >> 8) & 0xFF);
    let db = (a & 0xFF).abs_diff(b & 0xFF);
    dr + dg + db
}

/// Single-instruction integer 50% backdrop dim veil for Ring 1 Layer 2 occlusion isolation.
#[inline(always)]
#[must_use]
pub const fn dim_pixel_half(px: u32) -> u32 {
    (px >> 1) & 0x007F_7F7F
}

/// Sanitize a display byte: strips raw ANSI ESC (`0x1B`) and C0/DEL control bytes before grid write.
#[inline(always)]
#[must_use]
pub const fn sanitize_display_byte(b: u8) -> u8 {
    if b >= 0x20 && b < 0x7F { b } else { b'?' }
}

/// Ring 2 safe semantic pair resolver: clamps invalid/trusted slots and blocks invisible `fg == bg`.
pub struct ClientColorResolver;

impl ClientColorResolver {
    #[inline(always)]
    #[must_use]
    pub const fn resolve_pair(palette: ClientPaletteV2, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
        let safe_fg = if (fg_slot as usize) < CLIENT_COLOR_COUNT {
            palette.colors[fg_slot as usize]
        } else {
            palette.colors[PAL_FG as usize]
        };
        let safe_bg = if (bg_slot as usize) < CLIENT_COLOR_COUNT {
            palette.colors[bg_slot as usize]
        } else {
            palette.colors[PAL_BG as usize]
        };
        if rgb_manhattan_distance(safe_fg, safe_bg) < MIN_FG_BG_CONTRAST {
            (
                palette.colors[PAL_FG as usize],
                palette.colors[PAL_BG as usize],
            )
        } else {
            (safe_fg, safe_bg)
        }
    }
}

/// Mathematical color-isolation contract enforced at compile time and under Kani.
pub struct ColorIsolationContract;

impl ColorIsolationContract {
    /// Verify that `client` and `trusted` palettes have zero overlapping/confusable RGB colors
    /// and every readable interactive client token exceeds `MIN_FG_BG_CONTRAST` against `Bg`.
    #[must_use]
    pub const fn verify_palettes(client: ClientPaletteV2, trusted: TrustedPaletteV2) -> bool {
        // 1. Disjointness: every client color stays >= TRUSTED_COLOR_MIN_DELTA away from trusted surfaces.
        let mut ci = 0usize;
        while ci < CLIENT_COLOR_COUNT {
            let mut ti = 0usize;
            while ti < TRUSTED_COLOR_COUNT {
                if rgb_manhattan_distance(client.colors[ci], trusted.colors[ti])
                    < TRUSTED_COLOR_MIN_DELTA
                {
                    return false;
                }
                ti += 1;
            }
            ci += 1;
        }
        // 2. Contrast: every interactive foreground token contrasts strongly against Bg.
        let bg = client.colors[PAL_BG as usize];
        let fg_slots: [usize; 12] = [
            PAL_FG as usize,
            PAL_OS_BADGE as usize,
            PAL_PATH_FG as usize,
            PAL_CONTEXT_FG as usize,
            PAL_ELAPSED_FG as usize,
            PAL_PROMPT_OK as usize,
            PAL_PROMPT_ERR as usize,
            PAL_TOK_COMMAND as usize,
            PAL_TOK_PARAM as usize,
            PAL_TOK_STRING as usize,
            PAL_TOK_NUMBER as usize,
            PAL_TOK_ERROR as usize,
        ];
        let mut k = 0usize;
        while k < fg_slots.len() {
            if rgb_manhattan_distance(client.colors[fg_slots[k]], bg) < MIN_FG_BG_CONTRAST {
                return false;
            }
            k += 1;
        }
        // 3. Trusted title/banner text contrasts strongly against its trusted background.
        if rgb_manhattan_distance(
            trusted.color(TrustedColorSlot::ApprovalTitle),
            trusted.color(TrustedColorSlot::ApprovalBg),
        ) < MIN_FG_BG_CONTRAST
        {
            return false;
        }
        if rgb_manhattan_distance(
            trusted.color(TrustedColorSlot::WatchdogBannerFg),
            trusted.color(TrustedColorSlot::WatchdogBannerBg),
        ) < MIN_FG_BG_CONTRAST
        {
            return false;
        }
        true
    }

    #[must_use]
    pub const fn verify_preset(preset: ConsoleThemePreset) -> bool {
        Self::verify_palettes(
            ClientPaletteV2::by_preset(preset),
            TrustedPaletteV2::by_preset(preset),
        )
    }
}

const _: () = {
    assert!(ColorIsolationContract::verify_preset(
        ConsoleThemePreset::SlateDark
    ));
    assert!(ColorIsolationContract::verify_preset(
        ConsoleThemePreset::MidnightBlue
    ));
    assert!(ColorIsolationContract::verify_preset(
        ConsoleThemePreset::HighContrast
    ));
};
