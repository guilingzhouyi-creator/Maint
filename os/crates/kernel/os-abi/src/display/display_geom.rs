//! Canonical 2D dirty-rectangle geometry & 24-bit RGB pixel encoding SSOT (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, shared by `os-drv-display`, `os-svc-compositor`,
//! `os-console`, and `os-kernel`).

use crate::constants::UI_PIXEL_FMT_RGBX8888;

/// Zero-alloc 128-row dirty bitset supporting high-resolution viewports up to `1920x1080`+ (`<= 128` rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRowMask128(pub [u64; 2]);

impl DirtyRowMask128 {
    pub const EMPTY: Self = Self([0, 0]);

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1]) == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn count_ones(self) -> u32 {
        self.0[0].count_ones() + self.0[1].count_ones()
    }

    #[inline(always)]
    #[must_use]
    pub const fn single(row: usize) -> Self {
        let mut m = Self::EMPTY;
        if row < 64 {
            m.0[0] = 1u64 << row;
        } else if row < 128 {
            m.0[1] = 1u64 << (row - 64);
        }
        m
    }

    #[inline(always)]
    pub const fn set(&mut self, row: usize) {
        if row < 64 {
            self.0[0] |= 1u64 << row;
        } else if row < 128 {
            self.0[1] |= 1u64 << (row - 64);
        }
    }

    #[inline(always)]
    pub const fn clear(&mut self, row: usize) {
        if row < 64 {
            self.0[0] &= !(1u64 << row);
        } else if row < 128 {
            self.0[1] &= !(1u64 << (row - 64));
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn contains(self, row: usize) -> bool {
        if row < 64 {
            (self.0[0] & (1u64 << row)) != 0
        } else if row < 128 {
            (self.0[1] & (1u64 << (row - 64))) != 0
        } else {
            false
        }
    }

    #[inline(always)]
    pub fn pop_next(&mut self) -> Option<usize> {
        if self.0[0] != 0 {
            let r = self.0[0].trailing_zeros() as usize;
            self.0[0] &= self.0[0] - 1;
            return Some(r);
        }
        if self.0[1] != 0 {
            let r = self.0[1].trailing_zeros() as usize;
            self.0[1] &= self.0[1] - 1;
            return Some(64 + r);
        }
        None
    }
}

/// Pixel-coordinate dirty rectangle for zero-VRAM-readback incremental blits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl DirtyRect {
    /// Zero-initialized `.bss` sentinel.
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    #[inline]
    #[must_use]
    pub const fn right(self) -> u32 {
        self.x as u32 + self.width as u32
    }

    #[inline]
    #[must_use]
    pub const fn bottom(self) -> u32 {
        self.y as u32 + self.height as u32
    }

    /// Clip this rectangle cleanly against `(max_w, max_h)` without overflow.
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn clip(self, max_w: u16, max_h: u16) -> Self {
        if self.x >= max_w || self.y >= max_h || self.width == 0 || self.height == 0 {
            return Self::ZERO;
        }
        let rw = max_w - self.x;
        let rh = max_h - self.y;
        Self {
            x: self.x,
            y: self.y,
            width: if self.width < rw { self.width } else { rw },
            height: if self.height < rh { self.height } else { rh },
        }
    }

    /// Exact intersection of two rectangles (empty if disjoint).
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        let ax0 = self.x as u32;
        let ay0 = self.y as u32;
        let bx0 = other.x as u32;
        let by0 = other.y as u32;
        let ar = ax0 + self.width as u32;
        let ab = ay0 + self.height as u32;
        let br = bx0 + other.width as u32;
        let bb = by0 + other.height as u32;
        let x0 = if ax0 > bx0 { ax0 } else { bx0 };
        let y0 = if ay0 > by0 { ay0 } else { by0 };
        let x1 = if ar < br { ar } else { br };
        let y1 = if ab < bb { ab } else { bb };
        if x1 <= x0 || y1 <= y0 {
            return Self::ZERO;
        }
        Self {
            x: x0 as u16,
            y: y0 as u16,
            width: (x1 - x0) as u16,
            height: (y1 - y0) as u16,
        }
    }

    /// True iff `self` and `other` touch along an edge or overlap in area.
    #[inline]
    #[must_use]
    pub const fn touches_or_overlaps(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        (self.x as u32) <= other.right()
            && (other.x as u32) <= self.right()
            && (self.y as u32) <= other.bottom()
            && (other.y as u32) <= self.bottom()
    }

    #[inline(always)]
    #[must_use]
    pub const fn area_u32(self) -> u32 {
        (self.width as u32) * (self.height as u32)
    }

    /// True iff `self` and `other` have non-empty interior overlap.
    #[inline(always)]
    #[must_use]
    pub const fn overlaps_strict(self, other: Self) -> bool {
        (self.x as u32) < other.right()
            && (other.x as u32) < self.right()
            && (self.y as u32) < other.bottom()
            && (other.y as u32) < self.bottom()
    }

    /// Minimum bounding rectangle covering both `self` and `other`.
    #[cfg_attr(not(target_os = "none"), inline)]
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = if self.x < other.x { self.x } else { other.x };
        let y0 = if self.y < other.y { self.y } else { other.y };
        let ar = self.right();
        let br = other.right();
        let ab = self.bottom();
        let bb = other.bottom();
        let w = (if ar > br { ar } else { br }) - (x0 as u32);
        let h = (if ab > bb { ab } else { bb }) - (y0 as u32);
        Self {
            x: x0,
            y: y0,
            width: if w > u16::MAX as u32 {
                u16::MAX
            } else {
                w as u16
            },
            height: if h > u16::MAX as u32 {
                u16::MAX
            } else {
                h as u16
            },
        }
    }

    /// Subtract `occluder` from `self`, yielding up to 4 non-overlapping visible strips (`0..=4`).
    /// Clips `self` to `[0..=u16::MAX]` first so `u32 -> u16` coordinates never wrap on raw inputs.
    #[inline]
    #[must_use]
    pub const fn subtract_occluder(self, occluder: Self) -> ([Self; 4], usize) {
        let empty = Self {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        let mut out = [empty; 4];
        let src = self.clip(u16::MAX, u16::MAX);
        if src.is_empty() {
            return (out, 0);
        }
        let inter = src.intersect(occluder);
        if inter.is_empty() {
            out[0] = src;
            return (out, 1);
        }
        let mut count = 0usize;
        let sx0 = src.x as u32;
        let sy0 = src.y as u32;
        let sx1 = src.right();
        let sy1 = src.bottom();
        let ix0 = inter.x as u32;
        let inter_y0 = inter.y as u32;
        let ix1 = inter.right();
        let inter_y1 = inter.bottom();
        if inter_y0 > sy0 {
            out[count] = Self {
                x: sx0 as u16,
                y: sy0 as u16,
                width: (sx1 - sx0) as u16,
                height: (inter_y0 - sy0) as u16,
            };
            count += 1;
        }
        if sy1 > inter_y1 {
            out[count] = Self {
                x: sx0 as u16,
                y: inter_y1 as u16,
                width: (sx1 - sx0) as u16,
                height: (sy1 - inter_y1) as u16,
            };
            count += 1;
        }
        if ix0 > sx0 {
            out[count] = Self {
                x: sx0 as u16,
                y: inter_y0 as u16,
                width: (ix0 - sx0) as u16,
                height: (inter_y1 - inter_y0) as u16,
            };
            count += 1;
        }
        if sx1 > ix1 {
            out[count] = Self {
                x: ix1 as u16,
                y: inter_y0 as u16,
                width: (sx1 - ix1) as u16,
                height: (inter_y1 - inter_y0) as u16,
            };
            count += 1;
        }
        (out, count)
    }
}

/// Canonical 4-slot capped dirty-rectangle coalescer (zero-bounds-panic SSOT for Ring 0
/// `ShadowScanout`, `os-drv-display`, and `os-svc-compositor`).
#[cfg_attr(target_os = "none", inline(never))]
pub fn push_capped_dirty_rect_4(rects: &mut [DirtyRect; 4], count: &mut u8, mut rect: DirtyRect) {
    if rect.is_empty() {
        return;
    }
    let mut n = usize::from(*count).min(4);
    let mut i = 0usize;
    while i < n {
        let cur = rects[i & 3];
        let merged = cur.union(rect);
        if merged == cur {
            return;
        }
        if cur.overlaps_strict(rect) {
            rect = merged;
            n -= 1;
            rects[i & 3] = rects[n & 3];
            i = 0;
            continue;
        }
        i += 1;
    }
    if n < 4 {
        rects[n & 3] = rect;
        *count = (n + 1) as u8;
        return;
    }
    *count = 4;
    let mut best = 0usize;
    let mut best_u = rect;
    let mut best_waste = u32::MAX;
    let mut a = 0usize;
    while a < 4 {
        let ra = rects[a & 3];
        let u = ra.union(rect);
        let waste = u.area_u32().wrapping_sub(ra.area_u32());
        if waste < best_waste {
            best_waste = waste;
            best = a;
            best_u = u;
        }
        a += 1;
    }
    rects[best & 3] = best_u;
}

/// General capped dirty-rectangle coalescer for variable-capacity Ring 1/2 damage lists.
pub fn push_capped_dirty_rect(rects: &mut [DirtyRect], count: &mut u8, mut rect: DirtyRect) {
    let cap = rects.len().min(usize::from(u8::MAX));
    if rect.is_empty() || cap == 0 {
        return;
    }
    let mut n = usize::from(*count).min(cap);
    let mut i = 0usize;
    while i < n {
        let cur = rects[i];
        let merged = cur.union(rect);
        if merged == cur {
            return;
        }
        if cur.overlaps_strict(rect) {
            rect = merged;
            n -= 1;
            rects[i] = rects[n];
            i = 0;
            continue;
        }
        i += 1;
    }
    if n < cap {
        rects[n] = rect;
        *count = (n + 1) as u8;
        return;
    }
    *count = n as u8;
    let mut best = 0usize;
    let mut best_u = rect;
    let mut best_waste = u32::MAX;
    let mut a = 0usize;
    while a < cap {
        let ra = rects[a];
        let u = ra.union(rect);
        let waste = u.area_u32().wrapping_sub(ra.area_u32());
        if waste < best_waste {
            best_waste = waste;
            best = a;
            best_u = u;
        }
        a += 1;
    }
    rects[best] = best_u;
}

/// Canonical 24-bit `0x00RRGGBB` -> framebuffer `u32` pixel encoder (SSOT for display & compositor).
#[cfg_attr(not(target_os = "none"), inline(always))]
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn encode_pixel(rgb: u32, pixel_format: u16) -> u32 {
    if pixel_format == UI_PIXEL_FMT_RGBX8888 {
        rgb.swap_bytes() >> 8
    } else {
        rgb & 0x00FF_FFFF
    }
}

/// Compute exact non-overlapping buffer-age=2 repair strips (`prev \ cur`) for zero-copy
/// dual-IOVA ping-pong scanout (`omit_repair` + exact `subtract_occluder`).
///
/// Every returned strip in `out[..count]` is guaranteed 100% disjoint from every rectangle in
/// `cur`, so copying `front -> back` over `out[..count]` NEVER overwrites newly staged pixels.
/// Returns `(count, overflowed)` where `overflowed == true` only if `> 16` residual fragments
/// were produced (caller falls back safely to non-overlapping row/pixel filtering).
/// When `cur` completely covers `prev` (e.g. full-screen flip or same-row typing), returns
/// `(0, false)` (zero bytes copied, completely eliminating whole-screen `rep movsq`).
#[cfg_attr(target_os = "none", inline(never))]
pub fn compute_age2_repair_rects(
    prev: &[DirtyRect],
    cur: &[DirtyRect],
    out: &mut [DirtyRect; 16],
) -> (usize, bool) {
    let mut work = [DirtyRect::ZERO; 16];
    let mut n = 0usize;
    let mut pi = 0usize;
    while pi < prev.len() && n < 16 {
        if !prev[pi].is_empty() {
            work[n] = prev[pi];
            n += 1;
        }
        pi += 1;
    }
    if n == 0 {
        return (0, false);
    }
    let mut overflowed = false;
    let mut ci = 0usize;
    while ci < cur.len() && n > 0 {
        let occ = cur[ci];
        ci += 1;
        if occ.is_empty() {
            continue;
        }
        let mut next = [DirtyRect::ZERO; 16];
        let mut next_n = 0usize;
        let mut wi = 0usize;
        while wi < n {
            let r = work[wi];
            wi += 1;
            let (strips, sc) = r.subtract_occluder(occ);
            let mut si = 0usize;
            while si < sc {
                if !strips[si].is_empty() {
                    if next_n < 16 {
                        next[next_n] = strips[si];
                        next_n += 1;
                    } else {
                        overflowed = true;
                    }
                }
                si += 1;
            }
        }
        work = next;
        n = next_n;
    }
    let mut k = 0usize;
    while k < n {
        out[k] = work[k];
        k += 1;
    }
    (n, overflowed)
}

// ── Consolidated Submodule: `color_abi` ─────────────────────────────────────
/// Partitioned zero-alloc color rendering & anti-color-confusion ABI (`#![no_std]`,
/// `#![forbid(unsafe_code)]`).
///
/// Enforces strict domain separation between:
/// - [`ClientColorSlot`] (`0..=20`): semantic palette indices exposed to Ring 2 user consoles.
///   Ring 2 cells store ONLY 1-byte semantic indices — never raw `0x00RRGGBB` or ANSI sequences.
/// - [`TrustedColorSlot`] (`240..=246`): physically disjoint system/governance color range
///   resolved exclusively inside Ring 1 [`TrustedPalette`] (`os-svc-compositor`).
/// - Compile-time & Kani-verified [`ColorIsolationContract`]: minimum RGB Manhattan separation
///   between client and trusted palettes plus minimum foreground-vs-background contrast to block
///   UI spoofing and invisible-text parameter camouflage.
pub mod color_abi {
    /// Total number of semantic color slots exposed to Ring 2 client consoles (`0..=20`).
    pub const CLIENT_COLOR_COUNT: usize = 21;
    /// Base index of physically disjoint Ring 1 trusted system color slots (`240..=255`).
    pub const TRUSTED_COLOR_BASE: u8 = 240;
    /// Total number of Ring 1 reserved trusted color slots (`240..=246`).
    pub const TRUSTED_COLOR_COUNT: usize = 7;
    /// Minimum RGB Manhattan distance separating every client color from trusted system surfaces.
    pub const TRUSTED_COLOR_MIN_DELTA: u32 = 48;
    /// 24-bit RGB channel mask (`0x00FF_FFFF`, strips upper padding/alpha byte).
    pub const RGB24_MASK: u32 = 0x00FF_FFFF;
    /// Half-luminance channel mask (`0x007F_7F7F`) for branch-free 50% dim veil.
    pub const RGB24_HALF_DIM_MASK: u32 = 0x007F_7F7F;
    /// Pure 24-bit white and black contrast endpoints.
    pub const RGB24_WHITE: u32 = 0x00FF_FFFF;
    pub const RGB24_BLACK: u32 = 0x0000_0000;
    /// WCAG 2.2 AA accessible fallback text endpoints (dark-bg light ink / light-bg dark ink).
    pub const WCAG_LIGHT_TARGET_RGB: u32 = 0x00F2_F4FF;
    pub const WCAG_DARK_TARGET_RGB: u32 = 0x000B_0F19;
    /// System-native cursor palette SSOT (`fill`, `outline`, `accent`, `shadow`).
    pub const CURSOR_DEFAULT_FILL_RGB: u32 = 0x00F4_F6FA;
    pub const CURSOR_DEFAULT_OUTLINE_RGB: u32 = 0x0005_0810;
    pub const CURSOR_DEFAULT_ACCENT_RGB: u32 = 0x00E8_9A3C;
    pub const CURSOR_DEFAULT_SHADOW_RGB: u32 = 0x0000_0000;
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
        ObsidianGlass = 3,
        ClaudeDark = 4,
    }

    /// Highest valid built-in [`ConsoleThemePreset`] ID (`0..=4`).
    pub const CONSOLE_THEME_PRESET_MAX_ID: u8 = 4;

    impl ConsoleThemePreset {
        #[must_use]
        pub const fn from_u16(raw: u16) -> Option<Self> {
            match raw {
                0 => Some(Self::SlateDark),
                1 => Some(Self::MidnightBlue),
                2 => Some(Self::HighContrast),
                3 => Some(Self::ObsidianGlass),
                4 => Some(Self::ClaudeDark),
                _ => None,
            }
        }

        #[must_use]
        pub const fn name(self) -> &'static str {
            match self {
                Self::SlateDark => "slate-dark",
                Self::MidnightBlue => "midnight",
                Self::HighContrast => "high-contrast",
                Self::ObsidianGlass => "obsidian-glass",
                Self::ClaudeDark => "claude-dark",
            }
        }

        #[must_use]
        pub fn from_name_bytes(name: &[u8]) -> Option<Self> {
            const TABLE: &[(&[u8], ConsoleThemePreset)] = &[
                (b"slate-dark", ConsoleThemePreset::SlateDark),
                (b"slate", ConsoleThemePreset::SlateDark),
                (b"midnight", ConsoleThemePreset::MidnightBlue),
                (b"midnight-blue", ConsoleThemePreset::MidnightBlue),
                (b"high-contrast", ConsoleThemePreset::HighContrast),
                (b"hc", ConsoleThemePreset::HighContrast),
                (b"obsidian-glass", ConsoleThemePreset::ObsidianGlass),
                (b"obsidian", ConsoleThemePreset::ObsidianGlass),
                (b"claude-dark", ConsoleThemePreset::ClaudeDark),
                (b"claude", ConsoleThemePreset::ClaudeDark),
            ];
            let mut i = 0;
            while i < TABLE.len() {
                if name.eq_ignore_ascii_case(TABLE[i].0) {
                    return Some(TABLE[i].1);
                }
                i += 1;
            }
            None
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
        const ALL: [Self; CLIENT_COLOR_COUNT] = [
            Self::Bg,
            Self::Fg,
            Self::Cursor,
            Self::SelectionBg,
            Self::OsBadge,
            Self::PathFg,
            Self::ContextFg,
            Self::ElapsedFg,
            Self::PromptOk,
            Self::PromptErr,
            Self::TokCommand,
            Self::TokParam,
            Self::TokString,
            Self::TokNumber,
            Self::TokDuration,
            Self::TokType,
            Self::TokError,
            Self::TokMuted,
            Self::GhostPredict,
            Self::ListFg,
            Self::ListSelBg,
        ];

        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            let idx = raw as usize;
            if idx < Self::ALL.len() {
                Some(Self::ALL[idx])
            } else {
                None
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
        const ALL: [Self; TRUSTED_COLOR_COUNT] = [
            Self::ApprovalBg,
            Self::ApprovalBorder,
            Self::ApprovalTitle,
            Self::AttentionBadge,
            Self::WatchdogBannerBg,
            Self::WatchdogBannerFg,
            Self::RecoveryBackdropBg,
        ];

        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            if raw >= TRUSTED_COLOR_BASE {
                let idx = (raw - TRUSTED_COLOR_BASE) as usize;
                if idx < Self::ALL.len() {
                    return Some(Self::ALL[idx]);
                }
            }
            None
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
    pub struct ClientPalette {
        pub preset_id: u16,
        pub pad_x_px: u16,
        pub pad_y_px: u16,
        pub cursor_bar_width_px: u8,
        pub transient_prompt_enabled: u8,
        pub colors: [u32; CLIENT_COLOR_COUNT],
    }

    impl ClientPalette {
        /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement; populate via `by_preset`.
        pub const ZERO: Self = Self {
            preset_id: 0,
            pad_x_px: 0,
            pad_y_px: 0,
            cursor_bar_width_px: 0,
            transient_prompt_enabled: 0,
            colors: [0u32; CLIENT_COLOR_COUNT],
        };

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
    pub struct TrustedPalette {
        pub preset_id: u16,
        pub reserved0: u16,
        pub colors: [u32; TRUSTED_COLOR_COUNT],
    }

    impl TrustedPalette {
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
        (px >> 1) & RGB24_HALF_DIM_MASK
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
        pub const fn resolve_pair(palette: ClientPalette, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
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
        pub const fn verify_palettes(client: ClientPalette, trusted: TrustedPalette) -> bool {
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
    }
}
