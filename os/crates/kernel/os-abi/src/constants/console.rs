//! Centralized Ring 2 interactive console layout, color palette, and trusted UI labels.

/// Default console character grid dimensions for 1024x768 @ 8x16 font.
pub const UI_CONSOLE_DEFAULT_COLS: usize = 128;
pub const UI_CONSOLE_DEFAULT_ROWS: usize = 48;
/// Default full-viewport terminal grid geometry (`160x50 = 8,000` cells covering 1280x720 & 1280x800).
pub const UI_GRID_DEFAULT_COLS: usize = 160;
pub const UI_GRID_DEFAULT_ROWS: usize = 50;
pub const UI_GRID_DEFAULT_CELLS: usize = UI_GRID_DEFAULT_COLS * UI_GRID_DEFAULT_ROWS;
/// Canonical Layer 2 Trusted Human Approval Card dimensions (pixels).
pub const UI_APPROVAL_CARD_WIDTH_PX: u16 = 520;
pub const UI_APPROVAL_CARD_HEIGHT_PX: u16 = 112;
/// Reserved rows for trusted top status bar (never writable by untrusted apps).
pub const UI_CONSOLE_STATUS_ROWS: usize = 2;
/// Reserved rows for bottom typed command input and capability completion drawer.
pub const UI_CONSOLE_INPUT_ROWS: usize = 5;
/// Minimum arming delay ticks before a newly opened Approval Overlay accepts decision keys.
pub const SVC_APPROVAL_ARM_DELAY_TICKS: u64 = 2;

/// Canonical 0x00RRGGBB UI theme palette (high-contrast dark engineering console).
pub const UI_COLOR_BG: u32 = 0x000F_141C;
pub const UI_COLOR_FG: u32 = 0x00E6_EDF3;
pub const UI_COLOR_MUTED: u32 = 0x008B_949E;
pub const UI_COLOR_STATUS_BG: u32 = 0x0016_2436;
pub const UI_COLOR_STATUS_FG: u32 = 0x0079_C0FF;
pub const UI_COLOR_ACCENT: u32 = 0x003F_B950;
pub const UI_COLOR_WARN: u32 = 0x00D2_9922;
pub const UI_COLOR_DANGER_BG: u32 = 0x003D_1218;
pub const UI_COLOR_DANGER_FG: u32 = 0x00FF_7B72;
pub const UI_COLOR_BORDER: u32 = 0x0030_363D;

/// Centralized static UI chrome strings (zero scattered literals in console code).
pub const UI_CONSOLE_BANNER: &str = "NATIVE-OS ZERO-PTY TYPED CONSOLE v2";
pub const UI_CONSOLE_HEADER_LINE: &str = "GateOS Native Console 0.1.0";
pub const UI_CONSOLE_PROMPT: &str = "os> ";
pub const UI_CONSOLE_GLYPH_CHEVRON: u16 = 0x276F; // '❯'
pub const UI_CONSOLE_GLYPH_OS_BADGE: u16 = 0x25A3; // '▣'
pub const UI_CONSOLE_DEFAULT_NS_PATH: &str = "kern.ns://session/workspace";
pub const UI_CONSOLE_APPROVAL_TITLE: &str = "TRUSTED HUMAN APPROVAL REQUIRED (T2)";
pub const UI_CONSOLE_APPROVAL_HINT: &str =
    "[A] APPROVE   [D] DENY   (Enter disabled; focus-locked)";
pub const UI_CONSOLE_CANCEL_MSG: &str = "[CANCEL] operation cancellation requested";
