//! 4-Level Translation-Table X-Ray Fault Snapshot (`PageTableFaultSnapshot`, 128 B, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, CRC32C-sealed).
//!
//! Captures complete fault coordinates (`fault_va`, `fault_rip`, `fault_rsp`, `root_table_phys`,
//! `pf_error_code`, 4-level translation entries, `VmaFaultVerdict`, and bounded 4-frame backtrace)
//! so AI agents can pinpoint exact root causes of any page fault or privilege violation in one read.

use crate::codec::Crc32cHasher;
use crate::constants::ABI_VERSION;
use crate::ports::PageTableWalkTrace;

/// Magic tag identifying a CRC32C-sealed `PageTableFaultSnapshot` (`"PTXR"`).
pub const ABI_PT_XRAY_MAGIC: u32 = u32::from_le_bytes(*b"PTXR");

/// Decoded VMA / page-permission fault verdict for single-shot root-cause triage.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmaFaultVerdict {
    #[default]
    Unknown = 0,
    NotMapped = 1,
    WriteOnReadOnly = 2,
    WxViolation = 3,
    UserKernelCross = 4,
    QuotaExceeded = 5,
    DemandAllocFailed = 6,
    NonCanonicalAddr = 7,
}

impl VmaFaultVerdict {
    #[inline(always)]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NotMapped => "not_mapped",
            Self::WriteOnReadOnly => "ro_write_denied",
            Self::WxViolation => "wx_violation",
            Self::UserKernelCross => "user_kernel_cross",
            Self::QuotaExceeded => "quota_exceeded",
            Self::DemandAllocFailed => "demand_alloc_failed",
            Self::NonCanonicalAddr => "non_canonical",
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::NotMapped,
            2 => Self::WriteOnReadOnly,
            3 => Self::WxViolation,
            4 => Self::UserKernelCross,
            5 => Self::QuotaExceeded,
            6 => Self::DemandAllocFailed,
            7 => Self::NonCanonicalAddr,
            _ => Self::Unknown,
        }
    }
}

/// 128-byte (2 cache lines) CRC32C-sealed 4-level page-table X-Ray fault record (`0` unsafe).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTableFaultSnapshot {
    pub magic: u32,
    pub abi_version: u16,
    pub pid: u16,
    pub domain_id: u16,
    pub asid: u16,
    pub cpu_id: u16,
    pub pf_error_code: u16,
    pub seq: u32,
    pub stop_level: u8,
    pub vma_verdict: u8,
    pub leaf_flags: u8,
    pub bt_count: u8,
    pub fault_va: u64,
    pub fault_rip: u64,
    pub root_table_phys: u64,
    pub level_entries: [u64; 4],
    pub backtrace_rip: [u64; 4],
    pub fault_rsp: u64,
    pub crc32c: u32,
    pub reserved0: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PageTableFaultSnapshot>() == 128);
    assert!(core::mem::align_of::<PageTableFaultSnapshot>() == 64);
};

impl PageTableFaultSnapshot {
    pub const EMPTY: Self = Self {
        magic: 0,
        abi_version: 0,
        pid: 0,
        domain_id: 0,
        asid: 0,
        cpu_id: 0,
        pf_error_code: 0,
        seq: 0,
        stop_level: 0,
        vma_verdict: 0,
        leaf_flags: 0,
        bt_count: 0,
        fault_va: 0,
        fault_rip: 0,
        root_table_phys: 0,
        level_entries: [0; 4],
        backtrace_rip: [0; 4],
        fault_rsp: 0,
        crc32c: 0,
        reserved0: 0,
    };

    /// Populate translation walk fields from an architecture-neutral `PageTableWalkTrace`.
    #[must_use]
    pub const fn with_walk(mut self, walk: PageTableWalkTrace) -> Self {
        self.level_entries = walk.level_entries;
        self.stop_level = walk.stop_level;
        self.leaf_flags = (walk.leaf_present & 1)
            | ((walk.leaf_writable & 1) << 1)
            | ((walk.leaf_user & 1) << 2)
            | ((walk.leaf_no_exec & 1) << 3);
        self
    }

    #[inline]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        h.write_u32(self.magic);
        h.write_u32((self.abi_version as u32) | ((self.pid as u32) << 16));
        h.write_u32((self.domain_id as u32) | ((self.asid as u32) << 16));
        h.write_u32((self.cpu_id as u32) | ((self.pf_error_code as u32) << 16));
        h.write_u32(self.seq);
        h.write_u32(u32::from_le_bytes([
            self.stop_level,
            self.vma_verdict,
            self.leaf_flags,
            self.bt_count,
        ]));
        h.write_u64(self.fault_va);
        h.write_u64(self.fault_rip);
        h.write_u64(self.root_table_phys);
        let mut i = 0usize;
        while i < 4 {
            h.write_u64(self.level_entries[i]);
            i += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            h.write_u64(self.backtrace_rip[j]);
            j += 1;
        }
        h.write_u64(self.fault_rsp);
        h.finish()
    }

    /// Seal snapshot with magic, ABI version, and CRC32C integrity digest.
    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_PT_XRAY_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == ABI_PT_XRAY_MAGIC
            && self.abi_version == ABI_VERSION
            && self.crc32c == self.compute_crc()
    }
}

/// Classify a page fault `(pf_error_code, walk)` into a deterministic `VmaFaultVerdict`.
#[must_use]
pub const fn classify_pt_fault(pf_error_code: u16, walk: &PageTableWalkTrace) -> VmaFaultVerdict {
    let present = (pf_error_code & 1) != 0;
    let write = (pf_error_code & 2) != 0;
    let user = (pf_error_code & 4) != 0;
    let instr_fetch = (pf_error_code & 16) != 0;
    if walk.stop_level == 0 {
        return VmaFaultVerdict::NonCanonicalAddr;
    }
    if !present || walk.leaf_present == 0 {
        return VmaFaultVerdict::NotMapped;
    }
    if user && walk.leaf_user == 0 {
        return VmaFaultVerdict::UserKernelCross;
    }
    if instr_fetch && walk.leaf_no_exec != 0 {
        return VmaFaultVerdict::WxViolation;
    }
    if write && walk.leaf_writable == 0 {
        return VmaFaultVerdict::WriteOnReadOnly;
    }
    VmaFaultVerdict::Unknown
}

// ── Consolidated Submodule: `system_settings` ─────────────────────────────────────
/// Authoritative customizable & crash-durable System Settings contract (`SystemSettingsBlob`,
/// exact 64 B `#[repr(C, align(8))]`, CRC32C-sealed, `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Shared across Ring 1 `SYSD.ELF` (`settings.*` / `desktop.*` / `sched.policy` IDL), `BLKDRV.ELF`
/// persistent object storage (`SYSTEM_SETTINGS_OBJ_ID`), Ring 2 Console/Desktop, and future
/// Ring 2 System Settings GUI so every configuration mutation is live-applied and cold-boot durable.
pub mod system_settings {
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
}

// ── Consolidated Submodule: `thread_abi` ─────────────────────────────────────
/// Thread lifecycle, hybrid-core placement hint, and spawn descriptor ABI (`ThreadSpawnDesc`).
pub mod thread_abi {
    use crate::error::KernelErrorCode;

    /// Hybrid multi-core task placement class guiding P-core / E-core / LP-E selection.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum TaskPlacementClass {
        /// Strict-latency RT / MCS task: prefers idle primary P-core in same LLC; never stolen by E-core.
        RtLatencyPinned = 0,
        /// Interactive foreground / compositor / input task: prefers P-core, overflows to E-core only if saturated.
        InteractiveForeground = 1,
        /// Balanced parallel throughput workload: uses same-LLC, P-core, then E-core by weighted capacity.
        #[default]
        ThroughputCompute = 2,
        /// Background maintenance / page scrubber / audit Merkle / AutoGC: isolated to LP-E -> E-core.
        BackgroundMaintenance = 3,
    }

    impl TaskPlacementClass {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::RtLatencyPinned),
                1 => Some(Self::InteractiveForeground),
                2 => Some(Self::ThroughputCompute),
                3 => Some(Self::BackgroundMaintenance),
                _ => None,
            }
        }
    }

    /// Scheduling band selector inside the Dual-Band Hybrid Scheduler.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum SchedBand {
        /// Band 0: seL4 MCS strict-priority real-time band.
        RtMcs = 0,
        /// Band 1: capacity-invariant EEVDF-Lite fair band.
        #[default]
        FairEevdf = 1,
    }

    impl SchedBand {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::RtMcs),
                1 => Some(Self::FairEevdf),
                _ => None,
            }
        }
    }

    /// Canonical 9-state Thread/TCB lifecycle encoding aligned 1:1 with `state_machine::THREAD_FSM`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum ThreadState {
        #[default]
        Free = 0,
        Ready = 1,
        Running = 2,
        BlockedIpc = 3,
        BlockedSleep = 4,
        Depleted = 5,
        Draining = 6,
        Zombie = 7,
        Retired = 8,
    }

    impl ThreadState {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::Free),
                1 => Some(Self::Ready),
                2 => Some(Self::Running),
                3 => Some(Self::BlockedIpc),
                4 => Some(Self::BlockedSleep),
                5 => Some(Self::Depleted),
                6 => Some(Self::Draining),
                7 => Some(Self::Zombie),
                8 => Some(Self::Retired),
                _ => None,
            }
        }
    }

    /// 64-byte cache-line-aligned thread spawn specification passed across Ring 0/1 ABI.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ThreadSpawnDesc {
        pub entry_rip: u64,
        pub stack_top: u64,
        pub tls_fs_base: u64,
        pub affinity_mask: u64,
        pub ipc_buffer_vaddr: u64,
        pub owner_gen: u32,
        pub slice_ticks: u32,
        pub owner_pid: u16,
        pub home_sc_idx: u16,
        pub prio: u8,
        pub nice_idx: u8,
        pub placement_class: u8,
        pub sched_band: u8,
        pub home_cpu: u8,
        pub flags: u8,
        pub reserved0: u16,
        pub reserved1: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<ThreadSpawnDesc>() == 64);
        assert!(core::mem::align_of::<ThreadSpawnDesc>() == 64);
    };

    impl ThreadSpawnDesc {
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.entry_rip == 0
                || self.stack_top == 0
                || !self.stack_top.is_multiple_of(16)
                || self.affinity_mask == 0
                || self.home_cpu >= 64
                || (self.affinity_mask & (1u64 << self.home_cpu)) == 0
                || self.prio > 63
                || self.nice_idx >= 40
                || self.slice_ticks == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if TaskPlacementClass::from_u8(self.placement_class).is_none()
                || SchedBand::from_u8(self.sched_band).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            Ok(())
        }
    }
}
