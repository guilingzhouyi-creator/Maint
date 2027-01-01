//! Authoritative customizable & crash-durable System Settings contract (`SystemSettingsBlob`,
//! exact 64 B `#[repr(C, align(8))]`, CRC32C-sealed, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Shared across Ring 1 `SYSD.ELF` (`settings.*` / `desktop.*` / `sched.policy` IDL), `BLKDRV.ELF`
//! persistent object storage (`SYSTEM_SETTINGS_OBJ_ID`), Ring 2 Console/Desktop, and future
//! Ring 2 System Settings GUI so every configuration mutation is live-applied and cold-boot durable.

use crate::appearance_abi::SurfaceAppearanceSpec;
use crate::clock_abi::TimezoneConfig;
use crate::codec::crc32c_abi;
use crate::color_abi::CONSOLE_THEME_PRESET_MAX_ID;
use crate::constants::{
    ABI_VERSION, GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_CUSTOM,
    GLOBAL_HOTKEY_BIT_SUPER_X, GLOBAL_HOTKEY_MASK_DEFAULT,
};
use crate::display_scale::{
    CANVAS_RATIO_DEFAULT_PERMILLE, CANVAS_RATIO_MIN_PERMILLE, WINDOW_HEIGHT_DEFAULT_PERMILLE,
    WINDOW_RATIO_MIN_PERMILLE, WINDOW_WIDTH_DEFAULT_PERMILLE,
};
use crate::error::KernelErrorCode;

/// Magic identifying a verified `SystemSettingsBlob` (`"SET1"`).
pub const ABI_SYS_SETTINGS_MAGIC: u32 = u32::from_le_bytes(*b"SET1");
/// Reserved persistent storage object ID (`kern.ns://system/settings`) inside `BlockPoolStore`.
pub const SYSTEM_SETTINGS_OBJ_ID: u64 = 0x0001_0001;

/// Feature flags inside `SystemSettingsBlob::flags`.
pub const SETTINGS_FLAG_BOTTOM_BAR_VISIBLE: u32 = 1 << 0;
pub const SETTINGS_FLAG_POINTER_CURSOR: u32 = 1 << 1;
pub const SETTINGS_FLAG_INPUT_SCHED_BOOST: u32 = 1 << 2;
/// Profile gate (`0` = production `prod` default hiding dev/diag commands; `1` = `dev` profile).
pub const SETTINGS_FLAG_DEV_PROFILE_ACTIVE: u32 = 1 << 3;
/// Enable auto-fold hint on long command outputs (`default = 1`).
pub const SETTINGS_FLAG_AUTO_FOLD_LONG_OUTPUT: u32 = 1 << 4;
/// Enable Token-compact AI-Agent output rendering by default (`default = 0`).
pub const SETTINGS_FLAG_COMPACT_AGENT_OUTPUT: u32 = 1 << 5;
pub const SETTINGS_FLAG_DEFAULT: u32 = SETTINGS_FLAG_BOTTOM_BAR_VISIBLE
    | SETTINGS_FLAG_POINTER_CURSOR
    | SETTINGS_FLAG_INPUT_SCHED_BOOST
    | SETTINGS_FLAG_AUTO_FOLD_LONG_OUTPUT;

/// Scheduler tuning profile (`SystemSettingsBlob::sched_profile`).
pub const SCHED_PROFILE_BALANCED: u8 = 0;
pub const SCHED_PROFILE_LOW_LATENCY_INPUT: u8 = 1;
pub const SCHED_PROFILE_THROUGHPUT: u8 = 2;

/// Input transport arbitration policy (`SystemSettingsBlob::input_policy`).
pub const INPUT_POLICY_AUTO_TIER1_WITH_FALLBACK: u8 = 0;
pub const INPUT_POLICY_FORCE_TIER0_PS2: u8 = 1;

/// Exact 64-byte CRC32C-sealed System Settings record (`0` implicit padding, `.bss`-safe).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemSettingsBlob {
    pub magic: u32,
    pub abi_version: u16,
    pub settings_epoch: u16,
    pub flags: u32,
    pub hotkey_enable_mask: u32,
    pub menu_custom_keycode: u16,
    pub menu_custom_mods: u8,
    pub theme_preset_id: u8,
    pub canvas_ratio_permille: u16,
    pub window_w_permille: u16,
    pub window_h_permille: u16,
    pub ui_scale_x100: u16,
    pub sched_quantum_ticks: u8,
    pub sched_profile: u8,
    pub input_policy: u8,
    pub reserved0: u8,
    pub reserved1: [u64; 3],
    pub crc32c: u32,
    pub reserved_tail: u32,
}

const _: () = assert!(core::mem::size_of::<SystemSettingsBlob>() == 64);
const _: () = assert!(core::mem::align_of::<SystemSettingsBlob>() == 8);
const _: () = assert!(core::mem::offset_of!(SystemSettingsBlob, crc32c) == 56);

impl Default for SystemSettingsBlob {
    fn default() -> Self {
        Self::DEFAULT_SEALED
    }
}

impl SystemSettingsBlob {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        magic: 0,
        abi_version: 0,
        settings_epoch: 0,
        flags: 0,
        hotkey_enable_mask: 0,
        menu_custom_keycode: 0,
        menu_custom_mods: 0,
        theme_preset_id: 0,
        canvas_ratio_permille: 0,
        window_w_permille: 0,
        window_h_permille: 0,
        ui_scale_x100: 0,
        sched_quantum_ticks: 0,
        sched_profile: 0,
        input_policy: 0,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
        reserved_tail: 0,
    };

    /// Production default settings (dual `Win+X | Alt+X`, 100% fullscreen canvas, bottom bar on,
    /// software cursor on, EEVDF interactive input boost on, Tier-1 VirtIO-Input + Tier-0 PS/2 auto).
    pub const DEFAULT_UNSEALED: Self = Self {
        magic: ABI_SYS_SETTINGS_MAGIC,
        abi_version: ABI_VERSION,
        settings_epoch: 1,
        flags: SETTINGS_FLAG_DEFAULT,
        hotkey_enable_mask: GLOBAL_HOTKEY_MASK_DEFAULT,
        menu_custom_keycode: 0,
        menu_custom_mods: 0,
        theme_preset_id: 0,
        canvas_ratio_permille: CANVAS_RATIO_DEFAULT_PERMILLE,
        window_w_permille: WINDOW_WIDTH_DEFAULT_PERMILLE,
        window_h_permille: WINDOW_HEIGHT_DEFAULT_PERMILLE,
        ui_scale_x100: 0,
        sched_quantum_ticks: 2,
        sched_profile: SCHED_PROFILE_LOW_LATENCY_INPUT,
        input_policy: INPUT_POLICY_AUTO_TIER1_WITH_FALLBACK,
        reserved0: 0,
        reserved1: [0; 3],
        crc32c: 0,
        reserved_tail: 0,
    };

    /// Pre-sealed default settings constant.
    pub const DEFAULT_SEALED: Self = {
        let mut s = Self::DEFAULT_UNSEALED;
        let bytes = s.encode_prefix_const();
        s.crc32c = crate::codec::crc32c_const(&bytes);
        s
    };

    /// Normalize out-of-range fields safely and clear reserved bytes prior to sealing.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        self.magic = ABI_SYS_SETTINGS_MAGIC;
        self.abi_version = ABI_VERSION;
        if self.settings_epoch == 0 {
            self.settings_epoch = 1;
        }
        let valid_hk = GLOBAL_HOTKEY_BIT_SUPER_X
            | GLOBAL_HOTKEY_BIT_ALT_X
            | GLOBAL_HOTKEY_BIT_ALT_TAB
            | GLOBAL_HOTKEY_BIT_CUSTOM;
        self.hotkey_enable_mask &= valid_hk;
        if self.hotkey_enable_mask == 0 {
            self.hotkey_enable_mask = GLOBAL_HOTKEY_MASK_DEFAULT;
        }
        if self.theme_preset_id > CONSOLE_THEME_PRESET_MAX_ID {
            self.theme_preset_id = 0;
        }
        self.canvas_ratio_permille = clamp_u16(
            self.canvas_ratio_permille,
            CANVAS_RATIO_MIN_PERMILLE,
            CANVAS_RATIO_DEFAULT_PERMILLE,
            CANVAS_RATIO_DEFAULT_PERMILLE,
        );
        self.window_w_permille = clamp_u16(
            self.window_w_permille,
            WINDOW_RATIO_MIN_PERMILLE,
            CANVAS_RATIO_DEFAULT_PERMILLE,
            WINDOW_WIDTH_DEFAULT_PERMILLE,
        );
        self.window_h_permille = clamp_u16(
            self.window_h_permille,
            WINDOW_RATIO_MIN_PERMILLE,
            CANVAS_RATIO_DEFAULT_PERMILLE,
            WINDOW_HEIGHT_DEFAULT_PERMILLE,
        );
        if self.ui_scale_x100 > 300 {
            self.ui_scale_x100 = 300;
        }
        if self.sched_quantum_ticks == 0 {
            self.sched_quantum_ticks = 2;
        } else if self.sched_quantum_ticks > 16 {
            self.sched_quantum_ticks = 16;
        }
        if self.sched_profile > SCHED_PROFILE_THROUGHPUT {
            self.sched_profile = SCHED_PROFILE_BALANCED;
        }
        if self.input_policy > INPUT_POLICY_FORCE_TIER0_PS2 {
            self.input_policy = INPUT_POLICY_AUTO_TIER1_WITH_FALLBACK;
        }
        self.reserved0 = 0;
        let w0 = self.reserved1[0];
        let valid_w0 = self.reserved1[1] == 0
            && (w0 == 0 || (((w0 >> 54) & 0x1FF) == 0 && (w0 & (1u64 << 63)) != 0));
        let w2 = match TimezoneConfig::unpack_set1_word(self.reserved1[2]) {
            Ok(cfg) => cfg.pack_set1_word(),
            Err(_) => 0,
        };
        self.reserved1 = [if valid_w0 { w0 } else { 0 }, 0, w2];
        self.reserved_tail = 0;
        self
    }

    /// Encode the 56-byte CRC32C-covered prefix in little-endian wire order (0 unsafe).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn encode_prefix_const(&self) -> [u8; 56] {
        let mut b = [0u8; 56];
        put_u32(&mut b, 0, self.magic);
        put_u16(&mut b, 4, self.abi_version);
        put_u16(&mut b, 6, self.settings_epoch);
        put_u32(&mut b, 8, self.flags);
        put_u32(&mut b, 12, self.hotkey_enable_mask);
        put_u16(&mut b, 16, self.menu_custom_keycode);
        b[18] = self.menu_custom_mods;
        b[19] = self.theme_preset_id;
        put_u16(&mut b, 20, self.canvas_ratio_permille);
        put_u16(&mut b, 22, self.window_w_permille);
        put_u16(&mut b, 24, self.window_h_permille);
        put_u16(&mut b, 26, self.ui_scale_x100);
        b[28] = self.sched_quantum_ticks;
        b[29] = self.sched_profile;
        b[30] = self.input_policy;
        b[31] = self.reserved0;
        put_u64(&mut b, 32, self.reserved1[0]);
        put_u64(&mut b, 40, self.reserved1[1]);
        put_u64(&mut b, 48, self.reserved1[2]);
        b
    }

    /// Normalize and stamp CRC32C in-place (avoids 64 B by-value return copies on bare-metal).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn seal_in_place(&mut self) {
        *self = self.normalized();
        let prefix = self.encode_prefix_const();
        self.crc32c = crc32c_abi(&prefix);
    }

    /// Normalize and stamp CRC32C for persistent storage commit.
    #[must_use]
    pub fn seal(mut self) -> Self {
        self.seal_in_place();
        self
    }

    /// Serialize sealed 64 B blob into little-endian bytes for `BlockPoolStore`.
    #[must_use]
    pub fn encode_bytes(&self) -> [u8; 64] {
        let s = self.normalized();
        let prefix = s.encode_prefix_const();
        let crc = crc32c_abi(&prefix);
        let mut out = [0u8; 64];
        out[..56].copy_from_slice(&prefix);
        out[56..60].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Deserialize and strictly validate a persisted 64 B `SystemSettingsBlob`.
    pub fn decode_bytes(raw: &[u8]) -> Result<Self, KernelErrorCode> {
        use crate::codec::{read_u16_le, read_u32_le, read_u64_le};
        if raw.len() < 64 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let magic = read_u32_le(raw, 0);
        if magic != ABI_SYS_SETTINGS_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let abi_version = read_u16_le(raw, 4);
        if abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        let crc_stored = read_u32_le(raw, 56);
        let tail = read_u32_le(raw, 60);
        if tail != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&raw[..56]) != crc_stored {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let w0 = read_u64_le(raw, 32);
        let w1 = read_u64_le(raw, 40);
        let w2 = read_u64_le(raw, 48);
        if raw[31] != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let _ = SurfaceAppearanceSpec::unpack_set1_words([w0, w1])?;
        let _ = TimezoneConfig::unpack_set1_word(w2)?;
        let blob = Self {
            magic,
            abi_version,
            settings_epoch: read_u16_le(raw, 6),
            flags: read_u32_le(raw, 8),
            hotkey_enable_mask: read_u32_le(raw, 12),
            menu_custom_keycode: read_u16_le(raw, 16),
            menu_custom_mods: raw[18],
            theme_preset_id: raw[19],
            canvas_ratio_permille: read_u16_le(raw, 20),
            window_w_permille: read_u16_le(raw, 22),
            window_h_permille: read_u16_le(raw, 24),
            ui_scale_x100: read_u16_le(raw, 26),
            sched_quantum_ticks: raw[28],
            sched_profile: raw[29],
            input_policy: raw[30],
            reserved0: raw[31],
            reserved1: [w0, w1, w2],
            crc32c: crc_stored,
            reserved_tail: tail,
        };
        Ok(blob.seal())
    }

    #[inline]
    #[must_use]
    pub const fn bottom_bar_visible(&self) -> bool {
        (self.flags & SETTINGS_FLAG_BOTTOM_BAR_VISIBLE) != 0
    }

    #[inline]
    #[must_use]
    pub const fn pointer_cursor_enabled(&self) -> bool {
        (self.flags & SETTINGS_FLAG_POINTER_CURSOR) != 0
    }

    #[inline]
    #[must_use]
    pub const fn input_sched_boost_enabled(&self) -> bool {
        (self.flags & SETTINGS_FLAG_INPUT_SCHED_BOOST) != 0
    }

    #[inline]
    #[must_use]
    pub const fn dev_profile_active(&self) -> bool {
        (self.flags & SETTINGS_FLAG_DEV_PROFILE_ACTIVE) != 0
    }

    #[inline]
    #[must_use]
    pub const fn auto_fold_long_output(&self) -> bool {
        (self.flags & SETTINGS_FLAG_AUTO_FOLD_LONG_OUTPUT) != 0
    }

    #[inline]
    #[must_use]
    pub const fn compact_agent_output(&self) -> bool {
        (self.flags & SETTINGS_FLAG_COMPACT_AGENT_OUTPUT) != 0
    }

    /// Canonical packed 64-bit [`SurfaceAppearanceSpec`] mailbox word stored in `SET1`.
    #[inline]
    #[must_use]
    pub const fn appearance_word(&self) -> u64 {
        if self.reserved1[0] != 0 {
            self.reserved1[0]
        } else {
            SurfaceAppearanceSpec::DEFAULT_MAILBOX_WORD
        }
    }

    /// Store a canonical 64-bit [`SurfaceAppearanceSpec`] mailbox word into `SET1` (`0` = default).
    #[inline]
    pub const fn set_appearance_word(&mut self, word: u64) {
        self.reserved1[0] = if word == SurfaceAppearanceSpec::DEFAULT_MAILBOX_WORD {
            0
        } else {
            word
        };
        self.reserved1[1] = 0;
    }

    /// Decode the data-driven [`SurfaceAppearanceSpec`] stored in `SET1` (`reserved1[0..2]`).
    #[inline]
    #[must_use]
    pub const fn appearance_spec(&self) -> SurfaceAppearanceSpec {
        match SurfaceAppearanceSpec::unpack_set1_words([self.reserved1[0], self.reserved1[1]]) {
            Ok(s) => s,
            Err(_) => SurfaceAppearanceSpec::DEFAULT_NEUTRAL,
        }
    }

    /// Store a normalized [`SurfaceAppearanceSpec`] into `SET1` (`reserved1[0..2]`, 0 struct bloat).
    #[inline]
    pub const fn set_appearance_spec(&mut self, spec: SurfaceAppearanceSpec) {
        let words = spec.pack_set1_words();
        self.reserved1[0] = words[0];
        self.reserved1[1] = words[1];
    }

    /// Decode persisted offline [`TimezoneConfig`] stored in `SET1` (`reserved1[2]`).
    #[inline]
    #[must_use]
    pub const fn timezone_config(&self) -> TimezoneConfig {
        match TimezoneConfig::unpack_set1_word(self.reserved1[2]) {
            Ok(cfg) => cfg,
            Err(_) => TimezoneConfig::UTC_DEFAULT,
        }
    }

    /// Persist normalized offline [`TimezoneConfig`] into `SET1` (`reserved1[2]`, 0 struct bloat).
    #[inline]
    pub const fn set_timezone_config(&mut self, cfg: TimezoneConfig) {
        self.reserved1[2] = cfg.pack_set1_word();
    }
}

const fn clamp_u16(v: u16, lo: u16, hi: u16, default: u16) -> u16 {
    if v == 0 {
        default
    } else if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

const fn put_u16(dst: &mut [u8], off: usize, v: u16) {
    let b = v.to_le_bytes();
    dst[off] = b[0];
    dst[off + 1] = b[1];
}

const fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    let b = v.to_le_bytes();
    dst[off] = b[0];
    dst[off + 1] = b[1];
    dst[off + 2] = b[2];
    dst[off + 3] = b[3];
}

const fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    let b = v.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        dst[off + i] = b[i];
        i += 1;
    }
}
