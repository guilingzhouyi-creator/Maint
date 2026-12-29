//! Stable diagnostic call-site IDs, telemetry origin tags, and 4-word `MEM_LEDGER` wire framing
//! (`os-abi`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Enables unambiguous AI-Agent bug localization, state-machine auditing, and 1-page (4 KiB)
//! physical memory conservation verification across COM2/COM1 real-time telemetry streams.

/// Subsystem origin emitting a structured telemetry or memory ledger frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TelemetryOriginId {
    #[default]
    Kernel = 0,
    SysGovernance = 1,
    SvcLogd = 2,
    SvcStoraged = 3,
    SvcCompd = 4,
    DrvBlock = 5,
    DrvInput = 6,
    DrvGpu = 7,
    UiDesktop = 8,
    UiConsole = 9,
}

impl TelemetryOriginId {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SysGovernance,
            2 => Self::SvcLogd,
            3 => Self::SvcStoraged,
            4 => Self::SvcCompd,
            5 => Self::DrvBlock,
            6 => Self::DrvInput,
            7 => Self::DrvGpu,
            8 => Self::UiDesktop,
            9 => Self::UiConsole,
            _ => Self::Kernel,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "core.kernel",
            Self::SysGovernance => "sys.governance",
            Self::SvcLogd => "svc.logd",
            Self::SvcStoraged => "svc.storaged",
            Self::SvcCompd => "svc.compd",
            Self::DrvBlock => "drv.block",
            Self::DrvInput => "drv.input",
            Self::DrvGpu => "drv.gpu",
            Self::UiDesktop => "ui.desktop",
            Self::UiConsole => "ui.console",
        }
    }
}

/// Stable 16-bit diagnostic call-site identifier replacing ambiguous local magic error codes.
/// High byte denotes subsystem domain (`0x01` MM/Leak, `0x02` ProcLifecycle, `0x03` Session,
/// `0x04` Storage, `0x05` Compositor, `0x06` Driver/Input, `0x07` Watchdog/Governance).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiagSiteId {
    #[default]
    Unspecified = 0x0000,
    R0MemLeakSuspected = 0x0101,
    R0MemLeakQuarantine = 0x0102,
    R0MemLedgerSpawn = 0x0103,
    R0MemLedgerReap = 0x0104,
    R0MemLedgerPeriodic = 0x0105,
    R0MemLedgerCompact = 0x0106,
    R1SessionSpawnAllocFail = 0x0301,
    R1SessionSpawnReplaceFail = 0x0302,
    R1SessionSpawnInvalidGen = 0x0303,
    R1SessionReapQuarantine = 0x0304,
    R1SessionLaunchDenied = 0x0305,
    R1MemPressureQuarantine = 0x0310,
    R1MemPressureCompact = 0x0311,
    R1StorageRecoveryState = 0x0401,
    R1StorageWriteDenied = 0x0402,
    R1StoragedCutover = 0x0403,
    R1CompdCutover = 0x0501,
    R1LogdCutover = 0x0502,
    R1DriverInputSwitch = 0x0601,
    R1WatchdogL1 = 0x0701,
    R1WatchdogL2 = 0x0702,
    R1WatchdogL3Kill = 0x0703,
    R1WatchdogCircuitTrip = 0x0704,
}

impl DiagSiteId {
    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0x0101 => Self::R0MemLeakSuspected,
            0x0102 => Self::R0MemLeakQuarantine,
            0x0103 => Self::R0MemLedgerSpawn,
            0x0104 => Self::R0MemLedgerReap,
            0x0105 => Self::R0MemLedgerPeriodic,
            0x0106 => Self::R0MemLedgerCompact,
            0x0301 => Self::R1SessionSpawnAllocFail,
            0x0302 => Self::R1SessionSpawnReplaceFail,
            0x0303 => Self::R1SessionSpawnInvalidGen,
            0x0304 => Self::R1SessionReapQuarantine,
            0x0305 => Self::R1SessionLaunchDenied,
            0x0310 => Self::R1MemPressureQuarantine,
            0x0311 => Self::R1MemPressureCompact,
            0x0401 => Self::R1StorageRecoveryState,
            0x0402 => Self::R1StorageWriteDenied,
            0x0403 => Self::R1StoragedCutover,
            0x0501 => Self::R1CompdCutover,
            0x0502 => Self::R1LogdCutover,
            0x0601 => Self::R1DriverInputSwitch,
            0x0701 => Self::R1WatchdogL1,
            0x0702 => Self::R1WatchdogL2,
            0x0703 => Self::R1WatchdogL3Kill,
            0x0704 => Self::R1WatchdogCircuitTrip,
            _ => Self::Unspecified,
        }
    }
}

/// Pack 4th telemetry word `w3` carrying monotonic `tick_lo`, `origin`, `site`, and `drop_watermark`.
/// Layout: `tick_lo:32 | (origin:8 << 32) | (site:16 << 40) | (drop_watermark:8 << 56)`.
#[inline]
#[must_use]
pub const fn pack_telem_aux_word(
    tick_lo: u32,
    origin: TelemetryOriginId,
    site: DiagSiteId,
    drop_watermark: u8,
) -> u64 {
    (tick_lo as u64)
        | ((origin as u64) << 32)
        | ((site as u64) << 40)
        | ((drop_watermark as u64) << 56)
}

/// Unpack 4th telemetry word `w3` into `(tick_lo, origin, site, drop_watermark)`.
#[inline]
#[must_use]
pub const fn unpack_telem_aux_word(w3: u64) -> (u32, TelemetryOriginId, DiagSiteId, u8) {
    (
        (w3 & 0xFFFF_FFFF) as u32,
        TelemetryOriginId::from_u8(((w3 >> 32) & 0xFF) as u8),
        DiagSiteId::from_u16(((w3 >> 40) & 0xFFFF) as u16),
        ((w3 >> 56) & 0xFF) as u8,
    )
}

/// Lossless 4x`u64` physical page conservation & leak-verdict frame (`MEM_LEDGER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemLedgerWire {
    pub used_pages: u32,
    pub free_pages: u32,
    pub quarantined_pages: u16,
    pub scrubbed_pages_lo: u16,
    pub slot_committed_pages: u32,
    pub slot_idx: u8,
    pub event_kind: u8,
    pub pid: u16,
    pub instance_gen: u32,
    pub tick_lo: u32,
    pub origin: TelemetryOriginId,
    pub site: DiagSiteId,
    pub leak_verdict: u8,
}

impl MemLedgerWire {
    #[inline]
    #[must_use]
    pub const fn pack_words(&self) -> [u64; 4] {
        let w0 = (self.used_pages as u64) | ((self.free_pages as u64) << 32);
        let w1 = (self.quarantined_pages as u64)
            | ((self.scrubbed_pages_lo as u64) << 16)
            | ((self.slot_committed_pages as u64) << 32);
        let w2 = (self.slot_idx as u64)
            | ((self.event_kind as u64) << 8)
            | ((self.pid as u64) << 16)
            | ((self.instance_gen as u64) << 32);
        let w3 = (self.tick_lo as u64)
            | ((self.origin as u64) << 32)
            | ((self.site as u64) << 40)
            | ((self.leak_verdict as u64) << 56);
        [w0, w1, w2, w3]
    }

    #[inline]
    #[must_use]
    pub const fn unpack_words(w: [u64; 4]) -> Self {
        Self {
            used_pages: (w[0] & 0xFFFF_FFFF) as u32,
            free_pages: (w[0] >> 32) as u32,
            quarantined_pages: (w[1] & 0xFFFF) as u16,
            scrubbed_pages_lo: ((w[1] >> 16) & 0xFFFF) as u16,
            slot_committed_pages: (w[1] >> 32) as u32,
            slot_idx: (w[2] & 0xFF) as u8,
            event_kind: ((w[2] >> 8) & 0xFF) as u8,
            pid: ((w[2] >> 16) & 0xFFFF) as u16,
            instance_gen: (w[2] >> 32) as u32,
            tick_lo: (w[3] & 0xFFFF_FFFF) as u32,
            origin: TelemetryOriginId::from_u8(((w[3] >> 32) & 0xFF) as u8),
            site: DiagSiteId::from_u16(((w[3] >> 40) & 0xFFFF) as u16),
            leak_verdict: ((w[3] >> 56) & 0xFF) as u8,
        }
    }
}
