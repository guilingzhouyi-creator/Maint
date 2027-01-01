//! Native standardized authoritative clock ABI (`AuthoritativeClockState`, 64 B Seqlock)
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero float).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use crate::constants::ABI_VERSION;
use crate::error::KernelErrorCode;

pub use crate::process::clock_iso::{
    CivilDateTime, SNTP_IPV4_UDP_FRAME_BYTES, SNTP_MINIMAL_PACKET_BYTES, SNTP_UDP_PORT,
    SNTP_UNIX_EPOCH_DELTA_SECS, SntpMinimalPacket, SntpReplySample, SntpUdpEndpoint, SntpUdpFrame,
    TimeSyncTransportPort, civil_to_unix_secs, parse_tz_offset_mins, unix_secs_to_civil,
};

/// Magic identifying a verified 64 B [`AuthoritativeClockState`] (`"CLK1"`).
pub const ABI_CLOCK_STATE_MAGIC: u32 = u32::from_le_bytes(*b"CLK1");

/// Status flags stored in [`AuthoritativeClockState`] word 0 bits `56..64`.
pub const CLOCK_FLAG_MONOTONIC_CALIBRATED: u8 = 1 << 0;
pub const CLOCK_FLAG_UTC_VALID: u8 = 1 << 1;
pub const CLOCK_FLAG_NET_CALIBRATED: u8 = 1 << 2;
pub const CLOCK_FLAG_ANOMALY_FLAGGED: u8 = 1 << 3;

/// Maximum permitted frequency slew (`±500 ppm` = `±500_000 ppb`).
pub const CLOCK_MAX_DRIFT_PPB: i32 = 500_000;
/// Valid timezone offset range in minutes from UTC (`UTC-12:00 ..= UTC+14:00`).
pub const CLOCK_MIN_TZ_OFFSET_MINS: i16 = -720;
pub const CLOCK_MAX_TZ_OFFSET_MINS: i16 = 840;
/// Conservative fallback TSC frequency (`2 GHz`) when CPUID/firmware reports 0.
pub const CLOCK_DEFAULT_FALLBACK_TSC_KHZ: u32 = 2_000_000;
/// Allowed flag bits inside `TimezoneConfig::tz_flags`.
pub const CLOCK_TZ_FLAG_VALID_MASK: u8 = 0x03;
/// Presence bit (`bit 63`) in `SystemSettingsBlob::reserved1[2]` (`0` = default UTC, 0 drift).
pub const CLOCK_SET1_PRESENT_BIT: u64 = 1u64 << 63;

/// Provenance of the active authoritative UTC wall clock.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClockSourceKind {
    #[default]
    Unseeded = 0,
    BootRtc = 1,
    NetCalibrated = 2,
    ManualT2 = 3,
}

impl ClockSourceKind {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unseeded),
            1 => Some(Self::BootRtc),
            2 => Some(Self::NetCalibrated),
            3 => Some(Self::ManualT2),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unseeded => "unseeded",
            Self::BootRtc => "boot-rtc",
            Self::NetCalibrated => "net-sntp",
            Self::ManualT2 => "manual-t2",
        }
    }
}

/// Persisted offline timezone & learned crystal drift configuration (`SystemSettingsBlob::reserved1[2]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimezoneConfig {
    pub tz_offset_mins: i16,
    pub tz_flags: u8,
    pub drift_ppb: i32,
}

impl TimezoneConfig {
    pub const UTC_DEFAULT: Self = Self {
        tz_offset_mins: 0,
        tz_flags: 0,
        drift_ppb: 0,
    };

    /// Validate fields against strict ABI ranges.
    #[inline]
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.tz_offset_mins < CLOCK_MIN_TZ_OFFSET_MINS
            || self.tz_offset_mins > CLOCK_MAX_TZ_OFFSET_MINS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.tz_flags & !CLOCK_TZ_FLAG_VALID_MASK) != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.drift_ppb < -CLOCK_MAX_DRIFT_PPB || self.drift_ppb > CLOCK_MAX_DRIFT_PPB {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Pack into `SystemSettingsBlob::reserved1[2]` (`0` when identical to `UTC_DEFAULT`).
    #[inline]
    #[must_use]
    pub const fn pack_set1_word(&self) -> u64 {
        let tz = clamp_i16(
            self.tz_offset_mins,
            CLOCK_MIN_TZ_OFFSET_MINS,
            CLOCK_MAX_TZ_OFFSET_MINS,
        );
        let fl = self.tz_flags & CLOCK_TZ_FLAG_VALID_MASK;
        let dr = clamp_i32(self.drift_ppb, -CLOCK_MAX_DRIFT_PPB, CLOCK_MAX_DRIFT_PPB);
        if tz == 0 && fl == 0 && dr == 0 {
            return 0;
        }
        CLOCK_SET1_PRESENT_BIT
            | ((tz as u16) as u64)
            | ((fl as u64) << 16)
            | (((dr as u32) as u64) << 24)
    }

    /// Strictly decode `SystemSettingsBlob::reserved1[2]` (fail-closed on unknown/reserved bits).
    #[inline]
    pub const fn unpack_set1_word(word: u64) -> Result<Self, KernelErrorCode> {
        if word == 0 {
            return Ok(Self::UTC_DEFAULT);
        }
        if (word & CLOCK_SET1_PRESENT_BIT) == 0 || ((word >> 56) & 0x7F) != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let cfg = Self {
            tz_offset_mins: (word & 0xFFFF) as u16 as i16,
            tz_flags: ((word >> 16) & 0xFF) as u8,
            drift_ppb: ((word >> 24) & 0xFFFF_FFFF) as u32 as i32,
        };
        if let Err(e) = cfg.validate() {
            return Err(e);
        }
        Ok(cfg)
    }
}

/// Exact 64-byte cache-line-aligned Seqlock clock anchor in Domain A Page 0 (`R0:RW | R1:RO | R2:RO`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct AuthoritativeClockState {
    seq: AtomicU64,
    magic: AtomicU32,
    abi_src_flags: AtomicU32,
    boot_tsc: AtomicU64,
    utc_anchor_tsc: AtomicU64,
    utc_anchor_secs: AtomicU64,
    tsc_khz: AtomicU32,
    utc_anchor_subsec_us: AtomicU32,
    drift_ppb: AtomicU32,
    tz_packed: AtomicU32,
    cal_generation: AtomicU32,
    last_sync_mono_secs: AtomicU32,
}

const _: () = {
    assert!(core::mem::size_of::<AuthoritativeClockState>() == 64);
    assert!(core::mem::align_of::<AuthoritativeClockState>() == 64);
};

impl AuthoritativeClockState {
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            seq: AtomicU64::new(0),
            magic: AtomicU32::new(0),
            abi_src_flags: AtomicU32::new(0),
            boot_tsc: AtomicU64::new(0),
            utc_anchor_tsc: AtomicU64::new(0),
            utc_anchor_secs: AtomicU64::new(0),
            tsc_khz: AtomicU32::new(0),
            utc_anchor_subsec_us: AtomicU32::new(0),
            drift_ppb: AtomicU32::new(0),
            tz_packed: AtomicU32::new(0),
            cal_generation: AtomicU32::new(0),
            last_sync_mono_secs: AtomicU32::new(0),
        }
    }

    /// Zero-branch fast monotonic millisecond reader for Ring 0 hot paths (no Seqlock loop or 128-bit math).
    #[inline(always)]
    #[must_use]
    pub fn monotonic_ms_fast(&self, now_tsc: u64) -> u64 {
        let khz = u64::from(self.tsc_khz.load(Ordering::Relaxed));
        if khz == 0 {
            return 0;
        }
        now_tsc.saturating_sub(self.boot_tsc.load(Ordering::Relaxed)) / khz
    }

    /// Ring 0 single-BSP boot initialization (32-bit direct stores, zero division, zero `.rodata`).
    #[cold]
    #[inline(never)]
    pub fn init_from_boot(
        &self,
        boot_tsc: u64,
        raw_tsc_khz: u32,
        boot_utc_secs: u64,
        utc_valid: bool,
    ) {
        let cal = raw_tsc_khz >= 1000;
        let khz = if cal {
            raw_tsc_khz
        } else {
            CLOCK_DEFAULT_FALLBACK_TSC_KHZ
        };
        let meta = u32::from(ABI_VERSION)
            | (u32::from(u8::from(utc_valid)) << 16)
            | (u32::from(u8::from(cal) | (u8::from(utc_valid) << 1)) << 24);
        self.magic.store(ABI_CLOCK_STATE_MAGIC, Ordering::Relaxed);
        self.abi_src_flags.store(meta, Ordering::Relaxed);
        self.boot_tsc.store(boot_tsc, Ordering::Relaxed);
        self.utc_anchor_tsc.store(boot_tsc, Ordering::Relaxed);
        self.utc_anchor_secs
            .store(if utc_valid { boot_utc_secs } else { 0 }, Ordering::Relaxed);
        self.tsc_khz.store(khz, Ordering::Relaxed);
        self.utc_anchor_subsec_us.store(0, Ordering::Relaxed);
        self.drift_ppb.store(0, Ordering::Relaxed);
        self.tz_packed.store(0, Ordering::Relaxed);
        self.cal_generation.store(1, Ordering::Relaxed);
        self.last_sync_mono_secs.store(0, Ordering::Relaxed);
        self.seq.store(2, Ordering::Release);
    }

    /// Ring 0 single-writer handler for Ring 1 `PROC_LIFECYCLE_SUBOP_CLOCK_CTL` (zero 64-bit masks).
    #[cold]
    #[inline(never)]
    pub fn apply_ring1_control(
        &self,
        now_tsc: u64,
        utc_secs: u64,
        meta_word: u64,
        drift_tz_word: u64,
        last_sync_mono_secs: u32,
    ) -> bool {
        let subsec_us = meta_word as u32;
        let src_fl = (meta_word >> 32) as u32;
        let src = src_fl as u8;
        let fl = (src_fl >> 8) as u8;
        let dr = drift_tz_word as u32;
        let tz_pack = (drift_tz_word >> 32) as u32;
        let tz_u = (tz_pack as u16).wrapping_sub(CLOCK_MIN_TZ_OFFSET_MINS as u16);
        if self.magic.load(Ordering::Relaxed) != ABI_CLOCK_STATE_MAGIC
            || src > ClockSourceKind::ManualT2 as u8
            || subsec_us >= 1_000_000
            || tz_u > (CLOCK_MAX_TZ_OFFSET_MINS - CLOCK_MIN_TZ_OFFSET_MINS) as u16
            || ((tz_pack >> 16) & !u32::from(CLOCK_TZ_FLAG_VALID_MASK)) != 0
            || dr.wrapping_add(CLOCK_MAX_DRIFT_PPB as u32) > (CLOCK_MAX_DRIFT_PPB as u32) * 2
        {
            return false;
        }
        let s = self.seq.load(Ordering::Relaxed).wrapping_add(1) | 1;
        self.seq.store(s, Ordering::Release);
        fence(Ordering::Release);
        let cur_meta = self.abi_src_flags.load(Ordering::Relaxed);
        let next_meta = if utc_secs != 0 {
            self.utc_anchor_tsc.store(now_tsc, Ordering::Relaxed);
            self.utc_anchor_secs.store(utc_secs, Ordering::Relaxed);
            self.utc_anchor_subsec_us
                .store(subsec_us, Ordering::Relaxed);
            self.last_sync_mono_secs
                .store(last_sync_mono_secs, Ordering::Relaxed);
            let next_fl = (((cur_meta >> 24) as u8) & CLOCK_FLAG_MONOTONIC_CALIBRATED)
                | CLOCK_FLAG_UTC_VALID
                | (fl & (CLOCK_FLAG_NET_CALIBRATED | CLOCK_FLAG_ANOMALY_FLAGGED));
            (cur_meta & 0xFFFF) | (u32::from(src) << 16) | (u32::from(next_fl) << 24)
        } else {
            (cur_meta & !(u32::from(CLOCK_FLAG_ANOMALY_FLAGGED) << 24))
                | (u32::from(fl & CLOCK_FLAG_ANOMALY_FLAGGED) << 24)
        };
        self.abi_src_flags.store(next_meta, Ordering::Relaxed);
        self.drift_ppb.store(dr, Ordering::Relaxed);
        self.tz_packed.store(tz_pack, Ordering::Relaxed);
        let g = self
            .cal_generation
            .load(Ordering::Relaxed)
            .wrapping_add(1)
            .max(1);
        self.cal_generation.store(g, Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Release);
        true
    }

    /// Bump authoritative `cal_generation` atomically on sleep/wake resume without altering
    /// `boot_tsc` or stepping UTC backward, signaling readers and Ring 1 time authority.
    #[cold]
    #[inline(never)]
    pub fn notify_sleep_wake_generation(&self) -> u32 {
        let cur_seq = self.seq.load(Ordering::Acquire);
        if self.magic.load(Ordering::Relaxed) != ABI_CLOCK_STATE_MAGIC {
            return 0;
        }
        let s = cur_seq.wrapping_add(1) | 1;
        self.seq.store(s, Ordering::Release);
        fence(Ordering::Release);
        let next_gen = self
            .cal_generation
            .load(Ordering::Relaxed)
            .wrapping_add(1)
            .max(1);
        self.cal_generation.store(next_gen, Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Release);
        next_gen
    }

    /// Lock-free wait-free bounded consistent snapshot read (0 RMWs, safe across Ring 0/1/2).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn read_consistent(&self) -> Option<AuthoritativeClockSnapshot> {
        let mut attempt = 0usize;
        while attempt < 4 {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) == 0 {
                let magic = self.magic.load(Ordering::Relaxed);
                let meta = self.abi_src_flags.load(Ordering::Relaxed);
                let boot_tsc = self.boot_tsc.load(Ordering::Relaxed);
                let utc_anchor_tsc = self.utc_anchor_tsc.load(Ordering::Relaxed);
                let utc_anchor_secs = self.utc_anchor_secs.load(Ordering::Relaxed);
                let tsc_khz = self.tsc_khz.load(Ordering::Relaxed);
                let utc_anchor_subsec_us = self.utc_anchor_subsec_us.load(Ordering::Relaxed);
                let drift_ppb = self.drift_ppb.load(Ordering::Relaxed) as i32;
                let tz_pack = self.tz_packed.load(Ordering::Relaxed);
                let cal_generation = self.cal_generation.load(Ordering::Relaxed);
                let last_sync_mono_secs = self.last_sync_mono_secs.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == s1 {
                    if magic != ABI_CLOCK_STATE_MAGIC || (meta as u16) != ABI_VERSION {
                        return None;
                    }
                    let source_kind = ClockSourceKind::from_u8((meta >> 16) as u8)?;
                    return Some(AuthoritativeClockSnapshot {
                        source_kind,
                        flags: (meta >> 24) as u8,
                        boot_tsc,
                        utc_anchor_tsc,
                        utc_anchor_secs,
                        tsc_khz,
                        utc_anchor_subsec_us,
                        drift_ppb,
                        tz_offset_mins: tz_pack as u16 as i16,
                        tz_flags: (tz_pack >> 16) as u8,
                        cal_generation,
                        last_sync_mono_secs,
                    });
                }
            }
            core::hint::spin_loop();
            attempt += 1;
        }
        None
    }
}

/// Consistent immutable snapshot of [`AuthoritativeClockState`] with pure 64-bit timebase math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthoritativeClockSnapshot {
    pub source_kind: ClockSourceKind,
    pub flags: u8,
    pub boot_tsc: u64,
    pub utc_anchor_tsc: u64,
    pub utc_anchor_secs: u64,
    pub tsc_khz: u32,
    pub utc_anchor_subsec_us: u32,
    pub drift_ppb: i32,
    pub tz_offset_mins: i16,
    pub tz_flags: u8,
    pub cal_generation: u32,
    pub last_sync_mono_secs: u32,
}

impl AuthoritativeClockSnapshot {
    #[inline]
    #[must_use]
    pub const fn fallback() -> Self {
        Self {
            source_kind: ClockSourceKind::Unseeded,
            flags: 0,
            boot_tsc: 0,
            utc_anchor_tsc: 0,
            utc_anchor_secs: 0,
            tsc_khz: CLOCK_DEFAULT_FALLBACK_TSC_KHZ,
            utc_anchor_subsec_us: 0,
            drift_ppb: 0,
            tz_offset_mins: 0,
            tz_flags: 0,
            cal_generation: 0,
            last_sync_mono_secs: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn effective_tsc_khz(&self) -> u32 {
        if self.tsc_khz >= 1000 {
            self.tsc_khz
        } else {
            CLOCK_DEFAULT_FALLBACK_TSC_KHZ
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_monotonic_calibrated(&self) -> bool {
        (self.flags & CLOCK_FLAG_MONOTONIC_CALIBRATED) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_utc_valid(&self) -> bool {
        (self.flags & CLOCK_FLAG_UTC_VALID) != 0 && self.utc_anchor_secs != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_net_calibrated(&self) -> bool {
        (self.flags & CLOCK_FLAG_NET_CALIBRATED) != 0
    }

    /// Convert a raw TSC delta into exact microseconds via pure 64-bit math (0 `__udivti3`).
    #[inline]
    #[must_use]
    pub const fn ticks_to_us(&self, delta_tsc: u64) -> u64 {
        let khz = self.effective_tsc_khz() as u64;
        let q = delta_tsc / khz;
        let r = delta_tsc % khz;
        q.saturating_mul(1_000).saturating_add((r * 1_000) / khz)
    }

    /// Convert milliseconds into calibrated TSC ticks (`CLOCK_MONOTONIC`).
    #[inline]
    #[must_use]
    pub const fn ms_to_ticks(&self, ms: u64) -> u64 {
        ms.saturating_mul(self.effective_tsc_khz() as u64)
    }

    /// Convert microseconds into calibrated TSC ticks (`CLOCK_MONOTONIC`).
    #[inline]
    #[must_use]
    pub const fn us_to_ticks(&self, us: u64) -> u64 {
        let khz = self.effective_tsc_khz() as u64;
        (us / 1_000)
            .saturating_mul(khz)
            .saturating_add(((us % 1_000) * khz) / 1_000)
    }

    /// Strictly monotonic microseconds since boot (never steps backward or jumps).
    #[inline]
    #[must_use]
    pub const fn monotonic_us(&self, now_tsc: u64) -> u64 {
        self.ticks_to_us(now_tsc.saturating_sub(self.boot_tsc))
    }

    /// Strictly monotonic milliseconds since boot.
    #[inline]
    #[must_use]
    pub const fn monotonic_ms(&self, now_tsc: u64) -> u64 {
        self.monotonic_us(now_tsc) / 1_000
    }

    /// Current authoritative UTC `(unix_secs, subsec_us)` applying bounded `drift_ppb` slew.
    #[inline]
    #[must_use]
    pub const fn utc_now_secs_and_us(&self, now_tsc: u64) -> Option<(u64, u32)> {
        if !self.is_utc_valid() {
            return None;
        }
        let base_us = self.ticks_to_us(now_tsc.saturating_sub(self.utc_anchor_tsc));
        let abs_ppb = self.drift_ppb.unsigned_abs() as u64;
        let clamped_ppb = if abs_ppb > CLOCK_MAX_DRIFT_PPB as u64 {
            CLOCK_MAX_DRIFT_PPB as u64
        } else {
            abs_ppb
        };
        let dq = base_us / 1_000_000_000;
        let dr = base_us % 1_000_000_000;
        let adj_us = dq
            .saturating_mul(clamped_ppb)
            .saturating_add((dr * clamped_ppb) / 1_000_000_000);
        let eff_us = if self.drift_ppb >= 0 {
            base_us.saturating_add(adj_us)
        } else {
            base_us.saturating_sub(adj_us)
        };
        let total_us = (self.utc_anchor_subsec_us as u64).saturating_add(eff_us);
        Some((
            self.utc_anchor_secs.saturating_add(total_us / 1_000_000),
            (total_us % 1_000_000) as u32,
        ))
    }

    /// Current authoritative UTC Unix nanoseconds (`CLOCK_UTC_REALTIME`).
    #[inline]
    #[must_use]
    pub const fn utc_now_ns(&self, now_tsc: u64) -> Option<u64> {
        let Some((secs, us)) = self.utc_now_secs_and_us(now_tsc) else {
            return None;
        };
        Some(
            secs.saturating_mul(1_000_000_000)
                .saturating_add((us as u64) * 1_000),
        )
    }

    /// Offline dynamic local civil datetime for `self.tz_offset_mins` (zero network required).
    #[inline]
    #[must_use]
    pub const fn local_civil_now(&self, now_tsc: u64) -> Option<CivilDateTime> {
        let Some((secs, _)) = self.utc_now_secs_and_us(now_tsc) else {
            return None;
        };
        Some(unix_secs_to_civil(secs, self.tz_offset_mins))
    }
}

pub(crate) const fn clamp_i16(v: i16, lo: i16, hi: i16) -> i16 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

const fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

// ── Consolidated Submodule: `syscall_abi` ─────────────────────────────────────
/// Canonical closed 24-primitive Ring 0 microkernel syscall ABI SSOT (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, strictly non-POSIX).
///
/// Shared identically by Ring 0 (`os-kernel`), Ring 1 services, and Ring 2 (`os-user-rt`) so
/// syscall numbers, register packing, and privilege classification can NEVER drift across rings.
pub mod syscall_abi {
    use crate::display_abi::DirtyRect;

    /// Closed microkernel syscall numbers (1..=24, strictly non-POSIX).
    pub const KERN_SYS_CAP_INVOKE_FAST: u64 = 1;
    pub const KERN_SYS_CAP_ATTENUATE: u64 = 2;
    pub const KERN_SYS_CAP_REVOKE: u64 = 3;
    pub const KERN_SYS_BUDGET_DERIVE: u64 = 4;
    pub const KERN_SYS_AUDIT_DRAIN: u64 = 5;
    pub const KERN_SYS_AUDIT_ACK: u64 = 6;
    pub const KERN_SYS_CLOCK_READ: u64 = 7;
    pub const KERN_SYS_RESCUE_PROBE: u64 = 8;
    pub const KERN_SYS_DRIVER_DMA_CONTROL: u64 = 9;
    pub const KERN_SYS_IRQ_ACK_WAIT: u64 = 10;
    pub const KERN_SYS_CAP_INVOKE_BATCH: u64 = 11;
    pub const KERN_SYS_PREAUTH_BATCH_SUBMIT: u64 = 12;
    pub const KERN_SYS_SERVICE_BIND_CHANNEL: u64 = 13;
    pub const KERN_SYS_MEM_COMMIT_OP: u64 = 14;
    pub const KERN_SYS_THREAD_SCHED_OP: u64 = 15;
    pub const KERN_SYS_TOPOLOGY_QUERY: u64 = 16;
    pub const KERN_SYS_PROC_LIFECYCLE_OP: u64 = 17;
    pub const KERN_SYS_DEVICE_INVENTORY_QUERY: u64 = 18;
    pub const KERN_SYS_DRIVER_GRANT_BIND: u64 = 19;
    pub const KERN_SYS_FIRMWARE_QUERY: u64 = 20;
    pub const KERN_SYS_SURFACE_COMMIT_OP: u64 = 21;
    pub const KERN_SYS_INPUT_QUEUE_OP: u64 = 22;
    pub const KERN_SYS_IDL_CHANNEL_CALL: u64 = 23;
    pub const KERN_SYS_USER_WAIT_NOTIFY: u64 = 24;
    pub const KERN_SYS_MAX_OP: u64 = 24;

    /// Ring 1-only sub-operations for `ClosedSyscallOp::ProcLifecycleOp` (17).
    pub const PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE: u64 = 1;
    pub const PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT: u64 = 2;
    pub const PROC_LIFECYCLE_SUBOP_REAP_SLOT: u64 = 3;
    pub const PROC_LIFECYCLE_SUBOP_SET_FOCUS: u64 = 4;
    pub const PROC_LIFECYCLE_SUBOP_QUERY_EXIT: u64 = 5;
    pub const PROC_LIFECYCLE_SUBOP_COMPACT_MEM: u64 = 6;
    pub const PROC_LIFECYCLE_SUBOP_EMIT_GOS1: u64 = 7;
    pub const PROC_LIFECYCLE_SUBOP_STEP_DAEMON: u64 = 8;
    pub const PROC_LIFECYCLE_SUBOP_CLOCK_CTL: u64 = 9;

    /// Interaction channel classification for Ring 0 <-> Ring 1/2 primitives.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RingInteractionClass {
        /// Zero-copy register-only fast path (single transition, no payload copy).
        FastRegister = 1,
        /// Batched shared-memory ring submission with doorbell coalescing.
        BatchedShmRing = 2,
        /// Privileged Ring 1 control-plane lifecycle / capability / hardware grant call.
        ControlPlaneGrant = 3,
    }

    /// Closed 24-primitive native microkernel syscall enum (single source of truth across all rings).
    #[repr(u64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ClosedSyscallOp {
        CapInvokeFast = KERN_SYS_CAP_INVOKE_FAST,
        CapAttenuate = KERN_SYS_CAP_ATTENUATE,
        CapRevoke = KERN_SYS_CAP_REVOKE,
        BudgetDerive = KERN_SYS_BUDGET_DERIVE,
        AuditDrain = KERN_SYS_AUDIT_DRAIN,
        AuditAck = KERN_SYS_AUDIT_ACK,
        ClockRead = KERN_SYS_CLOCK_READ,
        RescueProbe = KERN_SYS_RESCUE_PROBE,
        DriverDmaControl = KERN_SYS_DRIVER_DMA_CONTROL,
        IrqAckWait = KERN_SYS_IRQ_ACK_WAIT,
        CapInvokeBatch = KERN_SYS_CAP_INVOKE_BATCH,
        PreAuthBatchSubmit = KERN_SYS_PREAUTH_BATCH_SUBMIT,
        ServiceBindChannel = KERN_SYS_SERVICE_BIND_CHANNEL,
        MemCommitOp = KERN_SYS_MEM_COMMIT_OP,
        ThreadSchedOp = KERN_SYS_THREAD_SCHED_OP,
        TopologyQuery = KERN_SYS_TOPOLOGY_QUERY,
        ProcLifecycleOp = KERN_SYS_PROC_LIFECYCLE_OP,
        DeviceInventoryQuery = KERN_SYS_DEVICE_INVENTORY_QUERY,
        DriverGrantBind = KERN_SYS_DRIVER_GRANT_BIND,
        FirmwareQuery = KERN_SYS_FIRMWARE_QUERY,
        SurfaceCommitOp = KERN_SYS_SURFACE_COMMIT_OP,
        InputQueueOp = KERN_SYS_INPUT_QUEUE_OP,
        IdlChannelCall = KERN_SYS_IDL_CHANNEL_CALL,
        UserWaitNotify = KERN_SYS_USER_WAIT_NOTIFY,
    }

    impl ClosedSyscallOp {
        const ALL: [Self; 24] = [
            Self::CapInvokeFast,
            Self::CapAttenuate,
            Self::CapRevoke,
            Self::BudgetDerive,
            Self::AuditDrain,
            Self::AuditAck,
            Self::ClockRead,
            Self::RescueProbe,
            Self::DriverDmaControl,
            Self::IrqAckWait,
            Self::CapInvokeBatch,
            Self::PreAuthBatchSubmit,
            Self::ServiceBindChannel,
            Self::MemCommitOp,
            Self::ThreadSchedOp,
            Self::TopologyQuery,
            Self::ProcLifecycleOp,
            Self::DeviceInventoryQuery,
            Self::DriverGrantBind,
            Self::FirmwareQuery,
            Self::SurfaceCommitOp,
            Self::InputQueueOp,
            Self::IdlChannelCall,
            Self::UserWaitNotify,
        ];

        const CLASSES: [RingInteractionClass; 24] = [
            RingInteractionClass::FastRegister,      // 1 CapInvokeFast
            RingInteractionClass::ControlPlaneGrant, // 2 CapAttenuate
            RingInteractionClass::ControlPlaneGrant, // 3 CapRevoke
            RingInteractionClass::ControlPlaneGrant, // 4 BudgetDerive
            RingInteractionClass::ControlPlaneGrant, // 5 AuditDrain
            RingInteractionClass::ControlPlaneGrant, // 6 AuditAck
            RingInteractionClass::FastRegister,      // 7 ClockRead
            RingInteractionClass::ControlPlaneGrant, // 8 RescueProbe
            RingInteractionClass::ControlPlaneGrant, // 9 DriverDmaControl
            RingInteractionClass::ControlPlaneGrant, // 10 IrqAckWait
            RingInteractionClass::BatchedShmRing,    // 11 CapInvokeBatch
            RingInteractionClass::BatchedShmRing,    // 12 PreAuthBatchSubmit
            RingInteractionClass::ControlPlaneGrant, // 13 ServiceBindChannel
            RingInteractionClass::ControlPlaneGrant, // 14 MemCommitOp
            RingInteractionClass::ControlPlaneGrant, // 15 ThreadSchedOp
            RingInteractionClass::FastRegister,      // 16 TopologyQuery
            RingInteractionClass::ControlPlaneGrant, // 17 ProcLifecycleOp
            RingInteractionClass::ControlPlaneGrant, // 18 DeviceInventoryQuery
            RingInteractionClass::ControlPlaneGrant, // 19 DriverGrantBind
            RingInteractionClass::ControlPlaneGrant, // 20 FirmwareQuery
            RingInteractionClass::FastRegister,      // 21 SurfaceCommitOp
            RingInteractionClass::FastRegister,      // 22 InputQueueOp
            RingInteractionClass::BatchedShmRing,    // 23 IdlChannelCall
            RingInteractionClass::FastRegister,      // 24 UserWaitNotify
        ];

        #[inline(always)]
        #[must_use]
        pub const fn from_u64(raw: u64) -> Option<Self> {
            if raw >= 1 && raw <= KERN_SYS_MAX_OP {
                Some(Self::ALL[(raw - 1) as usize])
            } else {
                None
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn interaction_class(self) -> RingInteractionClass {
            Self::CLASSES[(self as u64 - 1) as usize]
        }
    }

    /// 32-byte register-file snapshot for zero-copy fast syscall arguments.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SyscallFastFrame {
        pub op: u64,
        pub arg0: u64,
        pub arg1: u64,
        pub arg2: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<SyscallFastFrame>() == 32);
        assert!(core::mem::align_of::<SyscallFastFrame>() == 8);
    };

    /// Pack a [`DirtyRect`] into one 64-bit register (`x | y<<16 | w<<32 | h<<48`).
    #[inline(always)]
    #[must_use]
    pub const fn pack_dirty_rect_u64(rect: DirtyRect) -> u64 {
        (rect.x as u64)
            | ((rect.y as u64) << 16)
            | ((rect.width as u64) << 32)
            | ((rect.height as u64) << 48)
    }

    /// Unpack a 64-bit register value back into a [`DirtyRect`].
    #[inline(always)]
    #[must_use]
    pub const fn unpack_dirty_rect_u64(packed: u64) -> DirtyRect {
        DirtyRect {
            x: (packed & 0xFFFF) as u16,
            y: ((packed >> 16) & 0xFFFF) as u16,
            width: ((packed >> 32) & 0xFFFF) as u16,
            height: ((packed >> 48) & 0xFFFF) as u16,
        }
    }
}
