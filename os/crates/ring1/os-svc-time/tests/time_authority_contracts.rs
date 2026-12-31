//! Authoritative ISO-UTC time, offline dynamic timezone, and edge-triggered single-shot
//! 48 B SNTPv4 contract tests (`os-svc-time`).

use os_abi::clock_abi::{
    AuthoritativeClockState, ClockSourceKind, SNTP_MINIMAL_PACKET_BYTES,
    SNTP_UNIX_EPOCH_DELTA_SECS, TimeSyncTransportPort, TimezoneConfig, civil_to_unix_secs,
    parse_tz_offset_mins,
};
use os_abi::error::KernelErrorCode;
use os_svc_time::{
    ClockCalibrationCommit, TIME_SYNC_RETRY_BACKOFF_US, TimeAuthorityState, TimeSyncState,
    TimeSyncStepOutcome,
};

struct MockTimeTransport {
    online: bool,
    sent_count: usize,
    last_sent: [u8; SNTP_MINIMAL_PACKET_BYTES],
    pending_reply: Option<[u8; SNTP_MINIMAL_PACKET_BYTES]>,
    send_error: bool,
}

impl MockTimeTransport {
    const fn new(online: bool) -> Self {
        Self {
            online,
            sent_count: 0,
            last_sent: [0u8; SNTP_MINIMAL_PACKET_BYTES],
            pending_reply: None,
            send_error: false,
        }
    }

    fn queue_server_reply(
        &mut self,
        nonce: u64,
        utc_secs: u64,
        subsec_us: u32,
        stratum: u8,
        li: u8,
    ) {
        let mut pkt = [0u8; SNTP_MINIMAL_PACKET_BYTES];
        pkt[0] = ((li & 0x3) << 6) | (4 << 3) | 4;
        pkt[1] = stratum;
        pkt[24..32].copy_from_slice(&nonce.to_be_bytes());
        let ntp_secs = (utc_secs + SNTP_UNIX_EPOCH_DELTA_SECS) as u32;
        let ntp_frac = ((u64::from(subsec_us) << 32) / 1_000_000) as u32;
        pkt[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        pkt[44..48].copy_from_slice(&ntp_frac.to_be_bytes());
        self.pending_reply = Some(pkt);
    }
}

impl TimeSyncTransportPort for MockTimeTransport {
    fn is_link_online(&self) -> bool {
        self.online
    }

    fn send_sntp_request(
        &mut self,
        frame: &[u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<(), KernelErrorCode> {
        if self.send_error {
            return Err(KernelErrorCode::Busy);
        }
        self.sent_count += 1;
        self.last_sent = *frame;
        Ok(())
    }

    fn poll_sntp_reply(
        &mut self,
        out: &mut [u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<bool, KernelErrorCode> {
        if let Some(pkt) = self.pending_reply.take() {
            *out = pkt;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn commit_to_ring0(clock: &AuthoritativeClockState, now_tsc: u64, c: ClockCalibrationCommit) {
    let meta = u64::from(c.subsec_us)
        | (u64::from(c.source_kind as u8) << 32)
        | (u64::from(c.flags) << 40);
    let drift_tz = u64::from(c.drift_ppb as u32)
        | (u64::from(c.tz_offset_mins as u16) << 32)
        | (u64::from(c.tz_flags) << 48);
    assert!(clock.apply_ring1_control(now_tsc, c.utc_secs, meta, drift_tz, c.last_sync_mono_secs));
}

#[test]
fn offline_boot_rtc_and_dynamic_timezone_conversion_zero_network() {
    let boot_utc = civil_to_unix_secs(2026, 12, 31, 20, 30, 15).unwrap_or(0);
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(1_000_000, 2_000_000, boot_utc, true);
    let Some(snap0) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };

    let mut auth = TimeAuthorityState::ZERO;
    let init_commit = auth.init_from_boot(&snap0, TimezoneConfig::UTC_DEFAULT);
    commit_to_ring0(&clock, 1_000_000, init_commit);
    assert_eq!(auth.state, TimeSyncState::OfflineBootRtc);

    // Offline TZ switch to UTC+08:00 crosses into 2027-01-01T04:30:15+08:00 without network.
    let mut tx = MockTimeTransport::new(false);
    let tz_off = parse_tz_offset_mins(b"+08:00").unwrap_or(0);
    let Ok(tz_commit) = auth.set_timezone_offset(tz_off, &snap0) else {
        assert!(auth.set_timezone_offset(tz_off, &snap0).is_ok());
        return;
    };
    commit_to_ring0(&clock, 1_000_000, tz_commit);

    let Some(snap1) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    assert_eq!(snap1.tz_offset_mins, 480);
    let Some(civil) = snap1.local_civil_now(1_000_000) else {
        assert!(snap1.local_civil_now(1_000_000).is_some());
        return;
    };
    let (buf, len) = civil.format_iso8601();
    assert_eq!(&buf[..len], b"2027-01-01T04:30:15+08:00");

    for step in 0..10 {
        let out = auth.step_network_sync(&mut tx, &snap1, 1_000_000 + step * 2_000_000_000);
        assert_eq!(out, TimeSyncStepOutcome::Idle);
    }
    assert_eq!(tx.sent_count, 0);
}

#[test]
fn single_shot_on_online_edge_zero_periodic_polling_and_retrigger_after_reconnect() {
    let boot_utc = civil_to_unix_secs(2026, 6, 15, 12, 0, 0).unwrap_or(0);
    let clock = AuthoritativeClockState::new_zeroed();
    let tsc_khz = 2_000_000u32; // 2 GHz -> 2_000 ticks/us
    clock.init_from_boot(0, tsc_khz, boot_utc, true);
    let mut auth = TimeAuthorityState::ZERO;
    let Some(snap0) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    let _ = auth.init_from_boot(&snap0, TimezoneConfig::UTC_DEFAULT);

    let mut tx = MockTimeTransport::new(false);
    assert_eq!(
        auth.step_network_sync(&mut tx, &snap0, 2_000_000_000),
        TimeSyncStepOutcome::Idle
    );

    // Offline -> Online recovery edge triggers exactly one 48 B SNTPv4 request.
    tx.online = true;
    let tx_tsc = 120 * 2_000_000_000u64; // +120 s monotonic
    let out = auth.step_network_sync(&mut tx, &snap0, tx_tsc);
    let TimeSyncStepOutcome::RequestSent { nonce, attempt: 1 } = out else {
        assert!(matches!(
            out,
            TimeSyncStepOutcome::RequestSent { attempt: 1, .. }
        ));
        return;
    };
    assert_eq!(tx.sent_count, 1);
    assert_eq!(tx.last_sent[0], (4 << 3) | 3);
    assert!(tx.last_sent[1..40].iter().all(|&b| b == 0));

    // Reply arrives 20 ms later with +120 ms server offset -> learns drift & locks.
    let rx_tsc = tx_tsc + 20_000 * 2_000; // 20 ms RTT -> +10 ms half-RTT
    tx.queue_server_reply(nonce, boot_utc + 120, 110_000, 2, 0);
    let out2 = auth.step_network_sync(&mut tx, &snap0, rx_tsc);
    let TimeSyncStepOutcome::Calibrated(commit) = out2 else {
        assert!(matches!(out2, TimeSyncStepOutcome::Calibrated(_)));
        return;
    };
    assert_eq!(commit.source_kind, ClockSourceKind::NetCalibrated);
    assert!(commit.drift_ppb > 0);
    assert_eq!(auth.state, TimeSyncState::CalibratedLocked);
    assert!(auth.take_pending_rtc_writeback().is_some());
    assert!(auth.take_pending_rtc_writeback().is_none());
    commit_to_ring0(&clock, rx_tsc, commit);

    // Strictly ZERO periodic polling while online across 1,000 future ticks.
    let Some(snap_locked) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    for i in 1..=1_000u64 {
        let t = rx_tsc + i * 2_000_000_000;
        assert_eq!(
            auth.step_network_sync(&mut tx, &snap_locked, t),
            TimeSyncStepOutcome::Idle
        );
    }
    assert_eq!(tx.sent_count, 1);

    // Network drops -> OfflineBootRtc; reconnects -> ONE fresh single-shot request.
    tx.online = false;
    let drop_tsc = rx_tsc + 2_000 * 2_000_000_000;
    assert_eq!(
        auth.step_network_sync(&mut tx, &snap_locked, drop_tsc),
        TimeSyncStepOutcome::Idle
    );
    assert_eq!(auth.state, TimeSyncState::OfflineBootRtc);

    tx.online = true;
    let recon_tsc = drop_tsc + 5 * 2_000_000_000;
    assert!(matches!(
        auth.step_network_sync(&mut tx, &snap_locked, recon_tsc),
        TimeSyncStepOutcome::RequestSent { attempt: 1, .. }
    ));
    assert_eq!(tx.sent_count, 2);
}

#[test]
fn anti_poisoning_rejects_bad_nonce_high_rtt_and_unforced_huge_jump() {
    let boot_utc = civil_to_unix_secs(2026, 6, 15, 12, 0, 0).unwrap_or(0);
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(0, 2_000_000, boot_utc, true);
    let Some(snap) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };

    // 1. Mismatched nonce rejected.
    let mut auth = TimeAuthorityState::ZERO;
    let _ = auth.init_from_boot(&snap, TimezoneConfig::UTC_DEFAULT);
    let mut tx = MockTimeTransport::new(true);
    let r1 = auth.step_network_sync(&mut tx, &snap, 2_000_000_000);
    let TimeSyncStepOutcome::RequestSent { nonce, .. } = r1 else {
        assert!(matches!(r1, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    tx.queue_server_reply(nonce ^ 0xFF, boot_utc + 1, 0, 2, 0);
    assert_eq!(
        auth.step_network_sync(&mut tx, &snap, 2_002_000_000),
        TimeSyncStepOutcome::AnomalyRejected {
            reason: KernelErrorCode::PermissionDenied
        }
    );

    // 2. RTT > 500 ms rejected.
    assert!(auth.request_single_shot_calibration(5_000_000, false));
    let r2 = auth.step_network_sync(&mut tx, &snap, 10_000_000_000);
    let TimeSyncStepOutcome::RequestSent { nonce: nonce2, .. } = r2 else {
        assert!(matches!(r2, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    tx.queue_server_reply(nonce2, boot_utc + 6, 0, 2, 0);
    // 600 ms later -> exceeds 500 ms RTT cap.
    assert_eq!(
        auth.step_network_sync(&mut tx, &snap, 10_000_000_000 + 600_000 * 2_000),
        TimeSyncStepOutcome::AnomalyRejected {
            reason: KernelErrorCode::InvalidField
        }
    );

    // 3. > 24 h jump rejected unless forced.
    assert!(auth.request_single_shot_calibration(12_000_000, false));
    let r3 = auth.step_network_sync(&mut tx, &snap, 24_000_000_000);
    let TimeSyncStepOutcome::RequestSent { nonce: nonce3, .. } = r3 else {
        assert!(matches!(r3, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    tx.queue_server_reply(nonce3, boot_utc + 200_000, 0, 2, 0);
    assert_eq!(
        auth.step_network_sync(&mut tx, &snap, 24_000_000_000 + 10_000 * 2_000),
        TimeSyncStepOutcome::AnomalyRejected {
            reason: KernelErrorCode::InvalidField
        }
    );
    assert!(auth.anomaly_flagged);

    // 4. Same jump succeeds when operator explicitly authorizes `--force`.
    assert!(auth.request_single_shot_calibration(15_000_000, true));
    let r4 = auth.step_network_sync(&mut tx, &snap, 30_000_000_000);
    let TimeSyncStepOutcome::RequestSent { nonce: nonce4, .. } = r4 else {
        assert!(matches!(r4, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    tx.queue_server_reply(nonce4, boot_utc + 200_000, 0, 2, 0);
    assert!(matches!(
        auth.step_network_sync(&mut tx, &snap, 30_000_000_000 + 10_000 * 2_000),
        TimeSyncStepOutcome::Calibrated(_)
    ));
    assert!(!auth.anomaly_flagged);
}

#[test]
fn retry_backoff_exhaustion_stops_traffic_until_next_reconnect() {
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(0, 2_000_000, 0, false);
    let Some(snap) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    let mut auth = TimeAuthorityState::ZERO;
    let _ = auth.init_from_boot(&snap, TimezoneConfig::UTC_DEFAULT);

    let mut tx = MockTimeTransport::new(true);
    let mut now_us = 1_000_000u64;
    // Initial attempt + 3 retries = 4 transmissions max, then CalibrationDeferred.
    for attempt in 1..=4u8 {
        assert!(matches!(
            auth.step_network_sync(&mut tx, &snap, now_us * 2_000),
            TimeSyncStepOutcome::RequestSent { attempt: a, .. } if a == attempt
        ));
        now_us += 2_000_001;
        let timeout_out = auth.step_network_sync(&mut tx, &snap, now_us * 2_000);
        if attempt <= 3 {
            assert_eq!(
                timeout_out,
                TimeSyncStepOutcome::RetryScheduled {
                    next_attempt: attempt + 1
                }
            );
            now_us += TIME_SYNC_RETRY_BACKOFF_US[(attempt - 1) as usize];
        } else {
            assert_eq!(timeout_out, TimeSyncStepOutcome::DeferredExhausted);
        }
    }
    assert_eq!(auth.state, TimeSyncState::CalibrationDeferred);
    let sent_before = tx.sent_count;
    for k in 1..=20u64 {
        assert_eq!(
            auth.step_network_sync(&mut tx, &snap, (now_us + k * 10_000_000) * 2_000),
            TimeSyncStepOutcome::Idle
        );
    }
    assert_eq!(tx.sent_count, sent_before);
}
