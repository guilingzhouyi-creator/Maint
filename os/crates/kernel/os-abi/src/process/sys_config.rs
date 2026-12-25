//! Built-in non-JSON CRC32C-sealed binary platform configuration (`OsSystemConfigBlob`,
//! magic `"OSCFG1"`, exact 128 B `#[repr(C, align(8))]`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Inspired by Linux FDT/DTB separation of immutable platform assembly parameters from mutable
//! user preferences (`SystemSettingsBlob` `"SET1"`): zero overlapping fields, zero JSON parsing,
//! zero heap allocation, compiled into `.rodata` with optional CRC32C-verified disk override.

use crate::appearance_abi::{COMP_CAP_ALL, COMP_CAP_DEFAULT_BAND};
use crate::codec::crc32c::{crc32c_abi, crc32c_const};
use crate::constants::ABI_VERSION;
use crate::error::KernelErrorCode;

/// Magic identifying a verified `OsSystemConfigBlob` (`"OSCFG1"`).
pub const ABI_SYS_CONFIG_MAGIC: [u8; 6] = *b"OSCFG1";
/// Reserved persistent storage object ID (`kern.ns://system/platform-config`) in `BlockPoolStore`.
pub const SYS_CONFIG_OBJ_ID: u64 = 0x0001_0002;

/// Platform policy flags inside `OsSystemConfigBlob::platform_flags`.
pub const PLATFORM_FLAG_STRICT_ZERO_ON_FREE: u32 = 1 << 0;
pub const PLATFORM_FLAG_EXPOSE_DAMAGE_ATOMIC: u32 = 1 << 1;
pub const PLATFORM_FLAG_ANIM_ENABLED: u32 = 1 << 2;
pub const PLATFORM_FLAG_DEFAULT: u32 = PLATFORM_FLAG_STRICT_ZERO_ON_FREE
    | PLATFORM_FLAG_EXPOSE_DAMAGE_ATOMIC
    | PLATFORM_FLAG_ANIM_ENABLED;

/// Default bounds for `OsSystemConfigBlob` validation and normalization.
pub const OSCFG_MAX_T2_TTL_SECS: u16 = 3_600;
pub const OSCFG_DEFAULT_MEM_SAMPLE_TICKS: u16 = 16;
pub const OSCFG_MAX_MEM_SAMPLE_TICKS: u16 = 256;
pub const OSCFG_DEFAULT_BAND_HEIGHT_PX: u16 = 64;
pub const OSCFG_DEFAULT_MAX_RENDER_PAGES: u16 = 512;
pub const OSCFG_DEFAULT_AUTO_FOLD_LINES: u16 = 32;
pub const OSCFG_DEFAULT_RES_W: u16 = 1_920;
pub const OSCFG_DEFAULT_RES_H: u16 = 1_080;
pub const OSCFG_DEFAULT_MAX_WINDOWS: u8 = 4;
pub const OSCFG_DEFAULT_VEIL_DIM_SHIFT: u8 = 1;
pub const OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS: u8 = 16;

/// Exact 128-byte CRC32C-sealed binary platform configuration blob (`0` implicit padding).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsSystemConfigBlob {
    pub magic: [u8; 6],
    pub abi_version: u16,
    pub config_epoch: u32,
    pub platform_flags: u32,
    /// `0` = wait indefinitely for human `A`/`D`/`Esc`; `>0` = calibrated seconds before timeout.
    pub t2_modal_ttl_secs: u16,
    /// Ring 0 async memory monitor periodic sampling interval in timer IRQs (`1..=256`).
    pub mem_sample_interval_ticks: u16,
    /// Partitioned scanline band height in pixels (`16..=256`, default `64`).
    pub compositor_band_height_px: u16,
    /// Render buffer GC soft ceiling in 4 KiB pages (`64..=4096`, default `512` = 2 MiB).
    pub max_render_buffer_pages: u16,
    /// Long-command auto-fold hint threshold in output lines (`8..=256`, default `32`).
    pub auto_fold_threshold_lines: u16,
    /// Preferred boot GOP display width (`640..=3840`, default `1920`).
    pub default_res_w: u16,
    /// Preferred boot GOP display height (`480..=2160`, default `1080`).
    pub default_res_h: u16,
    /// Maximum concurrent Ring 2 client window partitions (`1..=4`, default `4`).
    pub partition_max_windows: u8,
    /// Right bit-shift dim factor for L2 Trusted Approval veil (`1..=3`, default `1` = 50%).
    pub t2_veil_dim_shift: u8,
    /// Cold history LZ77 archive block slots (`4..=16`, default `16`).
    pub cold_archive_blocks: u8,
    pub reserved0: u8,
    pub reserved_body: [u8; 90],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<OsSystemConfigBlob>() == 128);
    assert!(core::mem::align_of::<OsSystemConfigBlob>() == 8);
    assert!(core::mem::offset_of!(OsSystemConfigBlob, crc32c) == 124);
};

impl Default for OsSystemConfigBlob {
    fn default() -> Self {
        Self::BUILTIN_PROD_SEALED
    }
}

impl OsSystemConfigBlob {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        magic: [0; 6],
        abi_version: 0,
        config_epoch: 0,
        platform_flags: 0,
        t2_modal_ttl_secs: 0,
        mem_sample_interval_ticks: 0,
        compositor_band_height_px: 0,
        max_render_buffer_pages: 0,
        auto_fold_threshold_lines: 0,
        default_res_w: 0,
        default_res_h: 0,
        partition_max_windows: 0,
        t2_veil_dim_shift: 0,
        cold_archive_blocks: 0,
        reserved0: 0,
        reserved_body: [0; 90],
        crc32c: 0,
    };

    /// Built-in authoritative production platform defaults (no silent T2 modal auto-dismiss).
    pub const BUILTIN_PROD_UNSEALED: Self = Self {
        magic: ABI_SYS_CONFIG_MAGIC,
        abi_version: ABI_VERSION,
        config_epoch: 1,
        platform_flags: PLATFORM_FLAG_DEFAULT,
        t2_modal_ttl_secs: 0,
        mem_sample_interval_ticks: OSCFG_DEFAULT_MEM_SAMPLE_TICKS,
        compositor_band_height_px: OSCFG_DEFAULT_BAND_HEIGHT_PX,
        max_render_buffer_pages: OSCFG_DEFAULT_MAX_RENDER_PAGES,
        auto_fold_threshold_lines: OSCFG_DEFAULT_AUTO_FOLD_LINES,
        default_res_w: OSCFG_DEFAULT_RES_W,
        default_res_h: OSCFG_DEFAULT_RES_H,
        partition_max_windows: OSCFG_DEFAULT_MAX_WINDOWS,
        t2_veil_dim_shift: OSCFG_DEFAULT_VEIL_DIM_SHIFT,
        cold_archive_blocks: OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS,
        reserved0: 0,
        reserved_body: [0; 90],
        crc32c: 0,
    };

    /// Compile-time CRC32C-sealed production configuration embedded in `.rodata`.
    pub const BUILTIN_PROD_SEALED: Self = {
        let mut cfg = Self::BUILTIN_PROD_UNSEALED;
        let prefix = cfg.encode_prefix_const();
        cfg.crc32c = crc32c_const(&prefix);
        cfg
    };

    /// Clamp every tunable field to its safe operational envelope and zero reserved bytes.
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        self.magic = ABI_SYS_CONFIG_MAGIC;
        self.abi_version = ABI_VERSION;
        if self.config_epoch == 0 {
            self.config_epoch = 1;
        }
        self.platform_flags &= PLATFORM_FLAG_DEFAULT;
        if self.t2_modal_ttl_secs > OSCFG_MAX_T2_TTL_SECS {
            self.t2_modal_ttl_secs = OSCFG_MAX_T2_TTL_SECS;
        }
        self.mem_sample_interval_ticks = clamp_u16(
            self.mem_sample_interval_ticks,
            1,
            OSCFG_MAX_MEM_SAMPLE_TICKS,
            OSCFG_DEFAULT_MEM_SAMPLE_TICKS,
        );
        self.compositor_band_height_px = clamp_u16(
            self.compositor_band_height_px,
            16,
            256,
            OSCFG_DEFAULT_BAND_HEIGHT_PX,
        );
        self.max_render_buffer_pages = clamp_u16(
            self.max_render_buffer_pages,
            64,
            4_096,
            OSCFG_DEFAULT_MAX_RENDER_PAGES,
        );
        self.auto_fold_threshold_lines = clamp_u16(
            self.auto_fold_threshold_lines,
            8,
            256,
            OSCFG_DEFAULT_AUTO_FOLD_LINES,
        );
        self.default_res_w = clamp_u16(self.default_res_w, 640, 3_840, OSCFG_DEFAULT_RES_W);
        self.default_res_h = clamp_u16(self.default_res_h, 480, 2_160, OSCFG_DEFAULT_RES_H);
        self.partition_max_windows = clamp_u8(
            self.partition_max_windows,
            1,
            OSCFG_DEFAULT_MAX_WINDOWS,
            OSCFG_DEFAULT_MAX_WINDOWS,
        );
        self.t2_veil_dim_shift =
            clamp_u8(self.t2_veil_dim_shift, 1, 3, OSCFG_DEFAULT_VEIL_DIM_SHIFT);
        self.cold_archive_blocks = clamp_u8(
            self.cold_archive_blocks,
            4,
            OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS,
            OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS,
        );
        self.reserved0 = 0;
        let caps = read_u32(&self.reserved_body, 82) & COMP_CAP_ALL;
        let (lo, hi, cr, st) = (
            self.reserved_body[86],
            self.reserved_body[87],
            self.reserved_body[88],
            self.reserved_body[89],
        );
        self.reserved_body = [0; 90];
        if caps != 0 {
            put_u32(&mut self.reserved_body, 82, caps);
        }
        if lo >= 30 && hi > lo && cr > hi && cr <= 98 {
            self.reserved_body[86] = lo;
            self.reserved_body[87] = hi;
            self.reserved_body[88] = cr;
        }
        if st >= 2 && st <= 32 {
            self.reserved_body[89] = st;
        }
        self
    }

    /// Encode the 124-byte CRC32C-covered prefix in little-endian wire order (`0` unsafe).
    #[must_use]
    pub const fn encode_prefix_const(&self) -> [u8; 124] {
        let mut b = [0u8; 124];
        let mut i = 0usize;
        while i < 6 {
            b[i] = self.magic[i];
            i += 1;
        }
        put_u16(&mut b, 6, self.abi_version);
        put_u32(&mut b, 8, self.config_epoch);
        put_u32(&mut b, 12, self.platform_flags);
        put_u16(&mut b, 16, self.t2_modal_ttl_secs);
        put_u16(&mut b, 18, self.mem_sample_interval_ticks);
        put_u16(&mut b, 20, self.compositor_band_height_px);
        put_u16(&mut b, 22, self.max_render_buffer_pages);
        put_u16(&mut b, 24, self.auto_fold_threshold_lines);
        put_u16(&mut b, 26, self.default_res_w);
        put_u16(&mut b, 28, self.default_res_h);
        b[30] = self.partition_max_windows;
        b[31] = self.t2_veil_dim_shift;
        b[32] = self.cold_archive_blocks;
        b[33] = self.reserved0;
        let mut j = 0usize;
        while j < 90 {
            b[34 + j] = self.reserved_body[j];
            j += 1;
        }
        b
    }

    /// Normalize and compute CRC32C over the 124-byte prefix.
    #[must_use]
    pub fn seal(self) -> Self {
        let mut s = self.normalized();
        let prefix = s.encode_prefix_const();
        s.crc32c = crc32c_abi(&prefix);
        s
    }

    /// Verify magic, ABI version, reserved zeros, bounds, and CRC32C (fail-closed).
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_SYS_CONFIG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 || !crate::crc32c::is_all_zero(&self.reserved_body[..82]) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let caps_raw = read_u32(&self.reserved_body, 82);
        if (caps_raw & !COMP_CAP_ALL) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let (lo, hi, cr, st) = (
            self.reserved_body[86],
            self.reserved_body[87],
            self.reserved_body[88],
            self.reserved_body[89],
        );
        let pct_nonzero = lo != 0 || hi != 0 || cr != 0;
        if pct_nonzero && !(lo >= 30 && hi > lo && cr > hi && cr <= 98) {
            return Err(KernelErrorCode::InvalidField);
        }
        if st != 0 && !(2..=32).contains(&st) {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.platform_flags & !PLATFORM_FLAG_DEFAULT) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.t2_modal_ttl_secs > OSCFG_MAX_T2_TTL_SECS
            || self.mem_sample_interval_ticks == 0
            || self.mem_sample_interval_ticks > OSCFG_MAX_MEM_SAMPLE_TICKS
            || self.compositor_band_height_px < 16
            || self.compositor_band_height_px > 256
            || self.max_render_buffer_pages < 64
            || self.max_render_buffer_pages > 4_096
            || self.auto_fold_threshold_lines < 8
            || self.auto_fold_threshold_lines > 256
            || self.default_res_w < 640
            || self.default_res_w > 3_840
            || self.default_res_h < 480
            || self.default_res_h > 2_160
            || self.partition_max_windows == 0
            || self.partition_max_windows > OSCFG_DEFAULT_MAX_WINDOWS
            || self.t2_veil_dim_shift == 0
            || self.t2_veil_dim_shift > 3
            || self.cold_archive_blocks < 4
            || self.cold_archive_blocks > OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let prefix = self.encode_prefix_const();
        if crc32c_abi(&prefix) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Serialize sealed 128 B binary blob in little-endian order.
    #[must_use]
    pub fn encode_bytes(&self) -> [u8; 128] {
        let sealed = self.seal();
        let mut out = [0u8; 128];
        let prefix = sealed.encode_prefix_const();
        out[..124].copy_from_slice(&prefix);
        out[124..128].copy_from_slice(&sealed.crc32c.to_le_bytes());
        out
    }

    /// Deserialize and strictly validate a 128 B `OSCFG1` binary blob (fail-closed).
    pub fn decode_bytes(raw: &[u8]) -> Result<Self, KernelErrorCode> {
        if raw.len() < 128 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut magic = [0u8; 6];
        magic.copy_from_slice(&raw[..6]);
        let mut reserved_body = [0u8; 90];
        reserved_body.copy_from_slice(&raw[34..124]);
        let blob = Self {
            magic,
            abi_version: read_u16(raw, 6),
            config_epoch: read_u32(raw, 8),
            platform_flags: read_u32(raw, 12),
            t2_modal_ttl_secs: read_u16(raw, 16),
            mem_sample_interval_ticks: read_u16(raw, 18),
            compositor_band_height_px: read_u16(raw, 20),
            max_render_buffer_pages: read_u16(raw, 22),
            auto_fold_threshold_lines: read_u16(raw, 24),
            default_res_w: read_u16(raw, 26),
            default_res_h: read_u16(raw, 28),
            partition_max_windows: raw[30],
            t2_veil_dim_shift: raw[31],
            cold_archive_blocks: raw[32],
            reserved0: raw[33],
            reserved_body,
            crc32c: read_u32(raw, 124),
        };
        blob.validate()?;
        Ok(blob)
    }

    #[inline(always)]
    #[must_use]
    pub const fn strict_zero_on_free(&self) -> bool {
        (self.platform_flags & PLATFORM_FLAG_STRICT_ZERO_ON_FREE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn expose_damage_atomic(&self) -> bool {
        (self.platform_flags & PLATFORM_FLAG_EXPOSE_DAMAGE_ATOMIC) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn anim_enabled(&self) -> bool {
        (self.platform_flags & PLATFORM_FLAG_ANIM_ENABLED) != 0
    }

    /// Platform-advertised compositor capabilities (`0` in legacy blobs resolves to `COMP_CAP_DEFAULT_BAND`).
    #[inline]
    #[must_use]
    pub const fn compositor_caps(&self) -> u32 {
        let raw = read_u32(&self.reserved_body, 82) & COMP_CAP_ALL;
        if raw == 0 { COMP_CAP_DEFAULT_BAND } else { raw }
    }

    #[inline]
    pub const fn set_compositor_caps(&mut self, caps: u32) {
        put_u32(&mut self.reserved_body, 82, caps & COMP_CAP_ALL);
    }

    /// Memory controller percentage watermarks `(low_pct, high_pct, crit_pct, leak_quarantine_streak)`.
    #[inline]
    #[must_use]
    pub const fn mem_governance_policy(&self) -> (u8, u8, u8, u8) {
        let [lo, hi, cr, st] = [
            self.reserved_body[86],
            self.reserved_body[87],
            self.reserved_body[88],
            self.reserved_body[89],
        ];
        let (l, h, c) = if lo >= 30 && hi > lo && cr > hi && cr <= 98 {
            (lo, hi, cr)
        } else {
            (65, 80, 90)
        };
        (l, h, c, if st >= 2 && st <= 32 { st } else { 6 })
    }

    #[inline]
    pub const fn set_mem_governance_policy(&mut self, low: u8, high: u8, crit: u8, streak: u8) {
        (
            self.reserved_body[86],
            self.reserved_body[87],
            self.reserved_body[88],
            self.reserved_body[89],
        ) = (low, high, crit, streak);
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
const fn clamp_u8(v: u8, lo: u8, hi: u8, default: u8) -> u8 {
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
    (dst[off], dst[off + 1]) = (b[0], b[1]);
}
const fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    let b = v.to_le_bytes();
    (dst[off], dst[off + 1], dst[off + 2], dst[off + 3]) = (b[0], b[1], b[2], b[3]);
}
const fn read_u16(src: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([src[off], src[off + 1]])
}
const fn read_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}
