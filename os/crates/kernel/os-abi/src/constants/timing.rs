//! Canonical timing, pacing, retention, and sampling interval SSOT constants (`#![no_std]`).

/// Default 60 Hz compositor frame-pacer period in microseconds (`1_000_000 / 60`).
pub const FRAME_PACER_60HZ_US: u64 = 16_667;
/// High-refresh 120 Hz compositor frame-pacer period in microseconds (`1_000_000 / 120`).
pub const FRAME_PACER_120HZ_US: u64 = 8_333;
/// High-refresh 144 Hz compositor frame-pacer period in microseconds (`1_000_000 / 144`).
pub const FRAME_PACER_144HZ_US: u64 = 6_944;
/// 500 Hz USB HID / VirtIO-Input polling interval in microseconds.
pub const INPUT_POLL_500HZ_US: u32 = 2_000;
/// 1000 Hz USB HID / VirtIO-Input polling interval in microseconds.
pub const INPUT_POLL_1000HZ_US: u32 = 1_000;
/// Default retention window for normal-tier Ring 1 system log entries (TSC ticks).
pub const SYSLOG_NORMAL_TTL_TICKS: u64 = 30_000_000_000;
/// Ring 0 periodic memory monitor sampling mask (`sample every 64 ticks`).
pub const MEM_MONITOR_SAMPLE_TICK_MASK: u64 = 63;
/// Default bounded zero-page folding budget under Elevated memory pressure.
pub const MEM_COMPACT_ELEVATED_BUDGET_PAGES: u32 = 16;
/// Default bounded zero-page folding budget under Critical memory pressure.
pub const MEM_COMPACT_CRITICAL_BUDGET_PAGES: u32 = 32;
/// Maximum bounded zero-page folding pages allowed in a single Ring 0 compaction call.
pub const MEM_COMPACT_MAX_CALL_PAGES: usize = 64;
/// Calibrated Ring 1 render watchdog thresholds in real milliseconds (L1=2s, L2=5s, L3=12s).
pub const SVC_WATCHDOG_L1_STALL_MS: u64 = 2_000;
pub const SVC_WATCHDOG_L2_STALL_MS: u64 = 5_000;
pub const SVC_WATCHDOG_L3_RESTART_MS: u64 = 12_000;
/// Conservative fallback TSC frequency (`3.5 GHz` in kHz) when uncalibrated, preventing fast-CPU false L3.
pub const SVC_WATCHDOG_DEFAULT_TSC_KHZ: u64 = 3_500_000;
/// Fullscreen console bottom status bar modular assembly animation duration (`220 ms`).
pub const CONSOLE_STATUSBAR_ANIM_MS: u64 = 220;
