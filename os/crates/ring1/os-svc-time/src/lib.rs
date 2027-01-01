//! Authoritative Ring 1 ISO-UTC clock, offline dynamic timezone, and edge-triggered
//! single-shot 48 B SNTPv4 network calibration FSM (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, zero float, zero periodic polling).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod sntp_udp;

pub use sntp_udp::SntpIpv4Transport;

use os_abi::clock_abi::{
    AuthoritativeClockSnapshot, CLOCK_FLAG_ANOMALY_FLAGGED, CLOCK_FLAG_NET_CALIBRATED,
    CLOCK_MAX_DRIFT_PPB, CLOCK_MAX_TZ_OFFSET_MINS, CLOCK_MIN_TZ_OFFSET_MINS, CivilDateTime,
    ClockSourceKind, SNTP_MINIMAL_PACKET_BYTES, SntpMinimalPacket, TimeSyncTransportPort,
    TimezoneConfig, unix_secs_to_civil,
};
use os_abi::error::KernelErrorCode;

/// Maximum bounded retry attempts per `Offline -> Online` link recovery edge.
pub const TIME_SYNC_MAX_RETRIES: u8 = 3;
/// Exponential backoff schedule in microseconds (`2 s`, `8 s`, `30 s`) before deferring.
pub const TIME_SYNC_RETRY_BACKOFF_US: [u64; 3] = [2_000_000, 8_000_000, 30_000_000];
/// Per-attempt single-shot reply timeout (`2 s`).
pub const TIME_SYNC_REQUEST_TIMEOUT_US: u64 = 2_000_000;
/// Anti-poisoning RTT ceiling (`500 ms`): asymmetric or delayed replies are rejected.
pub const TIME_SYNC_MAX_RTT_US: u64 = 500_000;
/// Anti-poisoning seeded wall-clock jump cap (`24 h`) unless operator passes `--force`.
/// (`Unseeded` dead-RTC boots accept initial UTC freely; seeded `BootRtc`/`NetCalibrated`
/// anchors reject spoofed >24 h jumps fail-closed unless explicitly forced.)
pub const TIME_SYNC_MAX_STEP_JUMP_SECS: u64 = 86_400;
/// Offsets below `500 ms` over `>= 60 s` refine bounded crystal `drift_ppb` compensation.
pub const TIME_SYNC_SLEW_THRESHOLD_US: u64 = 500_000;
/// Minimum elapsed monotonic seconds between anchors before updating learned `drift_ppb`.
pub const TIME_SYNC_MIN_DRIFT_ELAPSED_SECS: u64 = 60;

/// Explicit lifecycle states of the authoritative single-shot time synchronization FSM.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeSyncState {
    #[default]
    Unseeded = 0,
    OfflineBootRtc = 1,
    PendingNetRecovery = 2,
    CalibratingInflight = 3,
    CalibratedLocked = 4,
    CalibrationDeferred = 5,
}

impl TimeSyncState {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unseeded => "unseeded",
            Self::OfflineBootRtc => "offline-boot-rtc",
            Self::PendingNetRecovery => "pending-net-recovery",
            Self::CalibratingInflight => "calibrating-inflight",
            Self::CalibratedLocked => "calibrated-locked",
            Self::CalibrationDeferred => "calibration-deferred",
        }
    }
}

/// Atomic control payload pushed by Ring 1 (`SYSD`) to Ring 0 via `sys_proc_clock_ctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockCalibrationCommit {
    /// `0` preserves Ring 0's current UTC anchor while updating timezone / drift / anomaly flags.
    pub utc_secs: u64,
    pub subsec_us: u32,
    pub source_kind: ClockSourceKind,
    pub flags: u8,
    pub drift_ppb: i32,
    pub tz_offset_mins: i16,
    pub tz_flags: u8,
    pub last_sync_mono_secs: u32,
}

impl ClockCalibrationCommit {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        utc_secs: 0,
        subsec_us: 0,
        source_kind: ClockSourceKind::Unseeded,
        flags: 0,
        drift_ppb: 0,
        tz_offset_mins: 0,
        tz_flags: 0,
        last_sync_mono_secs: 0,
    };
}

/// Result of one non-blocking `step_network_sync` evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncStepOutcome {
    /// No network traffic emitted (offline, locked with zero polling, deferred, or waiting).
    Idle,
    /// Exactly one minimal 48 B SNTPv4 request was transmitted.
    RequestSent { nonce: u64, attempt: u8 },
    /// Authoritative UTC calibration verified and ready to commit into Ring 0.
    Calibrated(ClockCalibrationCommit),
    /// Server reply failed anti-poisoning validation; prior UTC anchor preserved.
    AnomalyRejected { reason: KernelErrorCode },
    /// Attempt timed out or transport errored; bounded retry scheduled.
    RetryScheduled { next_attempt: u8 },
    /// All 3 bounded retries exhausted; stopped completely until next link recovery edge.
    DeferredExhausted,
}

/// Zero-heap `.bss`-safe authoritative time & offline timezone state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeAuthorityState {
    pub state: TimeSyncState,
    pub tz_config: TimezoneConfig,
    pub link_was_online: bool,
    pub force_next_step: bool,
    pub retry_count: u8,
    pub anomaly_flagged: bool,
    pub rtc_writeback_pending: bool,
    pub inflight_nonce: u64,
    pub inflight_tx_tsc: u64,
    pub inflight_tx_mono_us: u64,
    pub next_retry_mono_us: u64,
    pub nonce_counter: u64,
    pub nonce_seed: u64,
    pub calibrations_ok: u32,
    pub anomalies_rejected: u32,
    pub requests_sent: u32,
    pub last_rtt_us: u32,
    pub last_offset_us: i64,
    pub last_calibrated_utc_secs: u64,
    pub wake_epochs: u32,
}

impl Default for TimeAuthorityState {
    fn default() -> Self {
        Self::ZERO
    }
}

impl TimeAuthorityState {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        state: TimeSyncState::Unseeded,
        tz_config: TimezoneConfig::UTC_DEFAULT,
        link_was_online: false,
        force_next_step: false,
        retry_count: 0,
        anomaly_flagged: false,
        rtc_writeback_pending: false,
        inflight_nonce: 0,
        inflight_tx_tsc: 0,
        inflight_tx_mono_us: 0,
        next_retry_mono_us: 0,
        nonce_counter: 0,
        nonce_seed: 0,
        calibrations_ok: 0,
        anomalies_rejected: 0,
        requests_sent: 0,
        last_rtt_us: 0,
        last_offset_us: 0,
        last_calibrated_utc_secs: 0,
        wake_epochs: 0,
    };

    /// Hydrate Ring 1 time authority from Ring 0's boot clock anchor and persisted `SET1` TZ/drift.
    pub fn init_from_boot(
        &mut self,
        snap: &AuthoritativeClockSnapshot,
        persisted_tz: TimezoneConfig,
    ) -> ClockCalibrationCommit {
        let valid_tz = if persisted_tz.validate().is_ok() {
            persisted_tz
        } else {
            TimezoneConfig::UTC_DEFAULT
        };
        self.tz_config = valid_tz;
        self.state = if snap.is_utc_valid() {
            TimeSyncState::OfflineBootRtc
        } else {
            TimeSyncState::Unseeded
        };
        self.link_was_online = false;
        self.force_next_step = false;
        self.retry_count = 0;
        self.anomaly_flagged = false;
        self.rtc_writeback_pending = false;
        self.inflight_nonce = 0;
        self.inflight_tx_tsc = 0;
        self.inflight_tx_mono_us = 0;
        self.next_retry_mono_us = 0;
        let boot_mix = snap
            .boot_tsc
            .wrapping_add(snap.utc_anchor_secs.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ (u64::from(snap.tsc_khz) << 32)
            ^ u64::from(snap.cal_generation);
        self.nonce_seed = Self::splitmix64(self.nonce_seed ^ boot_mix);
        ClockCalibrationCommit {
            utc_secs: 0,
            subsec_us: 0,
            source_kind: snap.source_kind,
            flags: 0,
            drift_ppb: valid_tz.drift_ppb,
            tz_offset_mins: valid_tz.tz_offset_mins,
            tz_flags: valid_tz.tz_flags,
            last_sync_mono_secs: snap.last_sync_mono_secs,
        }
    }

    /// Update active dynamic timezone offset strictly offline (0 network calls, 0 UTC step).
    pub fn set_timezone_offset(
        &mut self,
        offset_mins: i16,
        snap: &AuthoritativeClockSnapshot,
    ) -> Result<ClockCalibrationCommit, KernelErrorCode> {
        if !(CLOCK_MIN_TZ_OFFSET_MINS..=CLOCK_MAX_TZ_OFFSET_MINS).contains(&offset_mins) {
            return Err(KernelErrorCode::InvalidField);
        }
        self.tz_config.tz_offset_mins = offset_mins;
        Ok(ClockCalibrationCommit {
            utc_secs: 0,
            subsec_us: 0,
            source_kind: snap.source_kind,
            flags: if self.anomaly_flagged {
                CLOCK_FLAG_ANOMALY_FLAGGED
            } else {
                0
            },
            drift_ppb: self.tz_config.drift_ppb,
            tz_offset_mins: self.tz_config.tz_offset_mins,
            tz_flags: self.tz_config.tz_flags,
            last_sync_mono_secs: snap.last_sync_mono_secs,
        })
    }

    /// Request a single-shot network calibration (`time.calibrate [--force]`).
    /// Returns `true` if queued immediately on an online link, or `false` if currently offline
    /// (in which case `force_next_step` is preserved for the next `Offline -> Online` edge).
    pub fn request_single_shot_calibration(&mut self, now_mono_us: u64, force_step: bool) -> bool {
        self.force_next_step = force_step;
        if !self.link_was_online {
            return false;
        }
        self.state = TimeSyncState::PendingNetRecovery;
        self.retry_count = 0;
        self.inflight_nonce = 0;
        self.next_retry_mono_us = now_mono_us;
        true
    }

    /// Handle a system sleep/wake resume transition: bumps `wake_epochs`, discards any stale
    /// inflight nonce / prior `force_next_step`, and if online re-arms ONE single-shot network
    /// calibration (zero polling; remains completely silent when offline).
    pub fn on_sleep_wake(&mut self, now_mono_us: u64) -> bool {
        self.wake_epochs = self.wake_epochs.saturating_add(1);
        self.inflight_nonce = 0;
        self.retry_count = 0;
        if self.link_was_online {
            self.force_next_step = false;
            self.state = TimeSyncState::PendingNetRecovery;
            self.next_retry_mono_us = now_mono_us;
            true
        } else {
            false
        }
    }

    /// Consume pending UTC hardware RTC writeback after a verified network calibration (M18-B hook).
    #[must_use]
    pub fn take_pending_rtc_writeback(&mut self) -> Option<CivilDateTime> {
        if !self.rtc_writeback_pending || self.last_calibrated_utc_secs == 0 {
            return None;
        }
        self.rtc_writeback_pending = false;
        Some(unix_secs_to_civil(self.last_calibrated_utc_secs, 0))
    }

    /// Step the edge-triggered single-shot 48 B SNTPv4 state machine.
    ///
    /// Hard invariants:
    /// - Strictly ZERO periodic polling once `CalibratedLocked` or `CalibrationDeferred`.
    /// - Fires automatically ONLY on `Offline -> Online` link recovery edge (or explicit manual trigger).
    /// - Never modifies `CLOCK_MONOTONIC` (`boot_tsc`).
    pub fn step_network_sync<T: TimeSyncTransportPort>(
        &mut self,
        transport: &mut T,
        snap: &AuthoritativeClockSnapshot,
        now_tsc: u64,
    ) -> TimeSyncStepOutcome {
        let now_mono_us = snap.monotonic_us(now_tsc);
        let online = transport.is_link_online();
        if !online {
            if self.link_was_online
                || matches!(
                    self.state,
                    TimeSyncState::PendingNetRecovery
                        | TimeSyncState::CalibratingInflight
                        | TimeSyncState::CalibrationDeferred
                        | TimeSyncState::CalibratedLocked
                )
            {
                self.link_was_online = false;
                self.inflight_nonce = 0;
                self.retry_count = 0;
                self.state = if snap.is_utc_valid() {
                    TimeSyncState::OfflineBootRtc
                } else {
                    TimeSyncState::Unseeded
                };
            }
            return TimeSyncStepOutcome::Idle;
        }

        if !self.link_was_online {
            self.link_was_online = true;
            self.state = TimeSyncState::PendingNetRecovery;
            self.retry_count = 0;
            self.inflight_nonce = 0;
            self.next_retry_mono_us = now_mono_us;
        }

        match self.state {
            TimeSyncState::Unseeded
            | TimeSyncState::OfflineBootRtc
            | TimeSyncState::CalibratedLocked
            | TimeSyncState::CalibrationDeferred => TimeSyncStepOutcome::Idle,
            TimeSyncState::PendingNetRecovery => {
                if now_mono_us < self.next_retry_mono_us {
                    return TimeSyncStepOutcome::Idle;
                }
                let nonce = self.mint_nonce(now_tsc);
                let frame = SntpMinimalPacket::encode_client_request(nonce);
                if transport.send_sntp_request(&frame).is_ok() {
                    self.inflight_nonce = nonce;
                    self.inflight_tx_tsc = now_tsc;
                    self.inflight_tx_mono_us = now_mono_us;
                    self.requests_sent = self.requests_sent.saturating_add(1);
                    self.state = TimeSyncState::CalibratingInflight;
                    TimeSyncStepOutcome::RequestSent {
                        nonce,
                        attempt: self.retry_count.saturating_add(1),
                    }
                } else {
                    self.schedule_retry_or_defer(now_mono_us)
                }
            }
            TimeSyncState::CalibratingInflight => {
                let mut raw = [0u8; SNTP_MINIMAL_PACKET_BYTES];
                match transport.poll_sntp_reply(&mut raw) {
                    Ok(true) => self.handle_sntp_reply(&raw, snap, now_tsc, now_mono_us),
                    Ok(false) => {
                        if now_mono_us.saturating_sub(self.inflight_tx_mono_us)
                            >= TIME_SYNC_REQUEST_TIMEOUT_US
                        {
                            self.inflight_nonce = 0;
                            self.schedule_retry_or_defer(now_mono_us)
                        } else {
                            TimeSyncStepOutcome::Idle
                        }
                    }
                    Err(_) => {
                        self.inflight_nonce = 0;
                        self.schedule_retry_or_defer(now_mono_us)
                    }
                }
            }
        }
    }

    /// Mix additional hardware or boot entropy (e.g. `RDRAND` / jitter) into the SNTP nonce stream.
    pub fn seed_nonce_entropy(&mut self, entropy: u64) {
        self.nonce_seed = Self::splitmix64(self.nonce_seed ^ entropy);
    }

    #[inline]
    const fn splitmix64(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn mint_nonce(&mut self, now_tsc: u64) -> u64 {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let state = self
            .nonce_seed
            .wrapping_add(now_tsc)
            .wrapping_add(self.nonce_counter.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        self.nonce_seed = state;
        let mixed = Self::splitmix64(state);
        if mixed != 0 {
            mixed
        } else {
            // SplitMix64 is a bijection on u64: if `splitmix64(state) == 0`, advancing
            // `state` by a non-zero odd Weyl step guarantees a non-zero output with zero
            // hard-coded fallback literal.
            let next = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            self.nonce_seed = next;
            Self::splitmix64(next)
        }
    }

    fn schedule_retry_or_defer(&mut self, now_mono_us: u64) -> TimeSyncStepOutcome {
        let idx = usize::from(self.retry_count);
        if idx < TIME_SYNC_MAX_RETRIES as usize {
            let delay = TIME_SYNC_RETRY_BACKOFF_US[idx];
            self.retry_count = self.retry_count.saturating_add(1);
            self.next_retry_mono_us = now_mono_us.saturating_add(delay);
            self.state = TimeSyncState::PendingNetRecovery;
            TimeSyncStepOutcome::RetryScheduled {
                next_attempt: self.retry_count.saturating_add(1),
            }
        } else {
            self.force_next_step = false;
            self.state = TimeSyncState::CalibrationDeferred;
            TimeSyncStepOutcome::DeferredExhausted
        }
    }

    fn handle_sntp_reply(
        &mut self,
        raw: &[u8; SNTP_MINIMAL_PACKET_BYTES],
        snap: &AuthoritativeClockSnapshot,
        now_tsc: u64,
        now_mono_us: u64,
    ) -> TimeSyncStepOutcome {
        let expected = self.inflight_nonce;
        self.inflight_nonce = 0;
        let sample = match SntpMinimalPacket::decode_server_reply(raw, expected) {
            Ok(s) => s,
            Err(reason) => return self.reject_anomaly(reason),
        };
        let rtt_us = snap.ticks_to_us(now_tsc.saturating_sub(self.inflight_tx_tsc));
        if rtt_us > TIME_SYNC_MAX_RTT_US {
            return self.reject_anomaly(KernelErrorCode::InvalidField);
        }
        let half_rtt_us = rtt_us >> 1;
        let total_sub_us = u64::from(sample.tx_subsec_us).saturating_add(half_rtt_us);
        let target_secs = sample.tx_utc_secs.saturating_add(total_sub_us / 1_000_000);
        let target_subsec_us = (total_sub_us % 1_000_000) as u32;

        let mut next_drift_ppb = self.tz_config.drift_ppb;
        let mut offset_us: i64 = 0;
        if let Some((cur_secs, cur_subsec_us)) = snap.utc_now_secs_and_us(now_tsc) {
            let (diff_secs_abs, diff_sub_signed) = if target_secs >= cur_secs {
                (
                    target_secs - cur_secs,
                    i64::from(target_subsec_us) - i64::from(cur_subsec_us),
                )
            } else {
                (
                    cur_secs - target_secs,
                    i64::from(cur_subsec_us) - i64::from(target_subsec_us),
                )
            };
            let diff_us_abs = diff_secs_abs
                .saturating_mul(1_000_000)
                .saturating_add_signed(diff_sub_signed);
            let clamped_abs = diff_us_abs.min(i64::MAX as u64) as i64;
            let server_ahead = target_secs > cur_secs
                || (target_secs == cur_secs && target_subsec_us >= cur_subsec_us);
            offset_us = if server_ahead {
                clamped_abs
            } else {
                -clamped_abs
            };
            let max_jump_us = TIME_SYNC_MAX_STEP_JUMP_SECS.saturating_mul(1_000_000);
            if !self.force_next_step && diff_us_abs > max_jump_us {
                return self.reject_anomaly(KernelErrorCode::InvalidField);
            }
            let elapsed_anchor_us = snap.ticks_to_us(now_tsc.saturating_sub(snap.utc_anchor_tsc));
            let elapsed_anchor_secs = elapsed_anchor_us / 1_000_000;
            if diff_us_abs < TIME_SYNC_SLEW_THRESHOLD_US
                && elapsed_anchor_secs >= TIME_SYNC_MIN_DRIFT_ELAPSED_SECS
            {
                let est_ppb = offset_us.saturating_mul(1_000) / (elapsed_anchor_secs as i64);
                let blended = (i64::from(next_drift_ppb) * 3 + est_ppb) / 4;
                next_drift_ppb = blended.clamp(
                    -i64::from(CLOCK_MAX_DRIFT_PPB),
                    i64::from(CLOCK_MAX_DRIFT_PPB),
                ) as i32;
            }
        }

        self.tz_config.drift_ppb = next_drift_ppb;
        self.force_next_step = false;
        self.anomaly_flagged = false;
        self.retry_count = 0;
        self.calibrations_ok = self.calibrations_ok.saturating_add(1);
        self.last_rtt_us = rtt_us as u32;
        self.last_offset_us = offset_us;
        self.last_calibrated_utc_secs = target_secs;
        self.rtc_writeback_pending = true;
        self.state = TimeSyncState::CalibratedLocked;

        TimeSyncStepOutcome::Calibrated(ClockCalibrationCommit {
            utc_secs: target_secs,
            subsec_us: target_subsec_us,
            source_kind: ClockSourceKind::NetCalibrated,
            flags: CLOCK_FLAG_NET_CALIBRATED,
            drift_ppb: self.tz_config.drift_ppb,
            tz_offset_mins: self.tz_config.tz_offset_mins,
            tz_flags: self.tz_config.tz_flags,
            last_sync_mono_secs: (now_mono_us / 1_000_000).min(u64::from(u32::MAX)) as u32,
        })
    }

    fn reject_anomaly(&mut self, reason: KernelErrorCode) -> TimeSyncStepOutcome {
        self.force_next_step = false;
        self.anomaly_flagged = true;
        self.anomalies_rejected = self.anomalies_rejected.saturating_add(1);
        self.state = TimeSyncState::CalibrationDeferred;
        TimeSyncStepOutcome::AnomalyRejected { reason }
    }
}
