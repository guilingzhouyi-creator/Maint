//! Authoritative ISO-UTC time, offline dynamic timezone, and edge-triggered single-shot
//! 48 B SNTPv4 contract tests (`os-svc-time`).

use os_abi::clock_abi::{
    AuthoritativeClockState, ClockSourceKind, SNTP_IPV4_UDP_FRAME_BYTES, SNTP_MINIMAL_PACKET_BYTES,
    SNTP_UDP_PORT, SNTP_UNIX_EPOCH_DELTA_SECS, SntpUdpEndpoint, SntpUdpFrame,
    TimeSyncTransportPort, TimezoneConfig, civil_to_unix_secs, parse_tz_offset_mins,
};
use os_abi::error::KernelErrorCode;
use os_svc_time::{
    ClockCalibrationCommit, SntpIpv4Transport, TIME_SYNC_RETRY_BACKOFF_US, TimeAuthorityState,
    TimeSyncState, TimeSyncStepOutcome,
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

fn build_server_ipv4_udp_sntp_reply(
    ep: &SntpUdpEndpoint,
    nonce: u64,
    utc_secs: u64,
    subsec_us: u32,
) -> [u8; SNTP_IPV4_UDP_FRAME_BYTES] {
    let mut sntp = [0u8; SNTP_MINIMAL_PACKET_BYTES];
    sntp[0] = (4 << 3) | 4;
    sntp[1] = 2;
    sntp[24..32].copy_from_slice(&nonce.to_be_bytes());
    let ntp_secs = (utc_secs + SNTP_UNIX_EPOCH_DELTA_SECS) as u32;
    let ntp_frac = ((u64::from(subsec_us) << 32) / 1_000_000) as u32;
    sntp[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
    sntp[44..48].copy_from_slice(&ntp_frac.to_be_bytes());

    let mut frame = [0u8; SNTP_IPV4_UDP_FRAME_BYTES];
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&(SNTP_IPV4_UDP_FRAME_BYTES as u16).to_be_bytes());
    frame[6] = 0x40;
    frame[8] = 64;
    frame[9] = 17;
    frame[12..16].copy_from_slice(&ep.server_ipv4);
    frame[16..20].copy_from_slice(&ep.local_ipv4);
    let mut ip_sum = 0u32;
    for i in (0..20).step_by(2) {
        ip_sum += u32::from(u16::from_be_bytes([frame[i], frame[i + 1]]));
    }
    while (ip_sum >> 16) != 0 {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    let ip_csum = !(ip_sum as u16);
    frame[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let udp_len = (8 + SNTP_MINIMAL_PACKET_BYTES) as u16;
    frame[20..22].copy_from_slice(&SNTP_UDP_PORT.to_be_bytes());
    frame[22..24].copy_from_slice(&ep.local_port.to_be_bytes());
    frame[24..26].copy_from_slice(&udp_len.to_be_bytes());
    frame[28..76].copy_from_slice(&sntp);

    let mut u_sum = u32::from(u16::from_be_bytes([ep.server_ipv4[0], ep.server_ipv4[1]]))
        + u32::from(u16::from_be_bytes([ep.server_ipv4[2], ep.server_ipv4[3]]))
        + u32::from(u16::from_be_bytes([ep.local_ipv4[0], ep.local_ipv4[1]]))
        + u32::from(u16::from_be_bytes([ep.local_ipv4[2], ep.local_ipv4[3]]))
        + 17u32
        + u32::from(udp_len);
    for i in (20..76).step_by(2) {
        u_sum += u32::from(u16::from_be_bytes([frame[i], frame[i + 1]]));
    }
    while (u_sum >> 16) != 0 {
        u_sum = (u_sum & 0xFFFF) + (u_sum >> 16);
    }
    let u_csum = {
        let c = !(u_sum as u16);
        if c == 0 { 0xFFFF } else { c }
    };
    frame[26..28].copy_from_slice(&u_csum.to_be_bytes());
    frame
}

#[test]
fn invalid_dead_rtc_falls_back_to_unseeded_and_accepts_initial_sntp_ipv4_udp_calibration() {
    // Invalid RTC calendar dates fail closed to None -> Ring 0 boots Unseeded.
    assert_eq!(civil_to_unix_secs(2026, 2, 29, 0, 0, 0), None);
    assert_eq!(civil_to_unix_secs(2026, 13, 1, 0, 0, 0), None);
    assert_eq!(civil_to_unix_secs(1969, 12, 31, 23, 59, 59), None);

    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(500_000, 2_000_000, 0, false);
    let Some(snap0) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    assert!(!snap0.is_utc_valid());
    assert_eq!(snap0.source_kind, ClockSourceKind::Unseeded);
    assert_eq!(snap0.utc_now_secs_and_us(2_500_000), None);
    assert_eq!(snap0.local_civil_now(2_500_000), None);
    // Monotonic clock remains fully operational despite invalid RTC!
    assert_eq!(snap0.monotonic_us(2_500_000), 1_000);

    let ep = SntpUdpEndpoint {
        local_ipv4: [10, 0, 2, 15],
        server_ipv4: [10, 0, 2, 2],
        local_port: 49_152,
    };
    let mut tx = SntpIpv4Transport::new(ep, false);
    let mut auth = TimeAuthorityState::ZERO;
    let init_c = auth.init_from_boot(&snap0, TimezoneConfig::UTC_DEFAULT);
    commit_to_ring0(&clock, 500_000, init_c);
    assert_eq!(auth.state, TimeSyncState::Unseeded);

    // Offline sleep/wake emits ZERO packets.
    assert!(!auth.on_sleep_wake(2_000));
    assert_eq!(tx.take_tx_ipv4_frame(), None);

    // Link comes online -> emits ONE exact 76 B IPv4/UDP/SNTPv4 request.
    tx.set_link_online(true);
    let t_tx = 500_000 + 5_000_000 * 2_000;
    let out = auth.step_network_sync(&mut tx, &snap0, t_tx);
    let TimeSyncStepOutcome::RequestSent { nonce, attempt: 1 } = out else {
        assert!(matches!(
            out,
            TimeSyncStepOutcome::RequestSent { attempt: 1, .. }
        ));
        return;
    };
    let wire_req_opt = tx.take_tx_ipv4_frame();
    assert!(wire_req_opt.is_some());
    let Some(wire_req) = wire_req_opt else {
        return;
    };
    assert_eq!(wire_req.len(), SNTP_IPV4_UDP_FRAME_BYTES);
    assert_eq!(tx.tx_frames_emitted, 1);

    // Anti-tamper checks on raw 76 B IPv4/UDP reply (corrupt checksums, spoofed IP/port, MF flag).
    let target_utc = civil_to_unix_secs(2027, 1, 1, 12, 0, 0).unwrap_or(0);
    let good_reply = build_server_ipv4_udp_sntp_reply(&ep, nonce, target_utc, 250_000);
    for (idx, xor_mask, expected_err) in [
        (10usize, 0x01u8, KernelErrorCode::InternalCorruption), // bad IPv4 csum
        (26usize, 0x01u8, KernelErrorCode::InternalCorruption), // bad UDP csum
        (6usize, 0x20u8, KernelErrorCode::InvalidField),        // fragmented IPv4 MF bit
    ] {
        let mut tampered = good_reply;
        tampered[idx] ^= xor_mask;
        assert_eq!(tx.deliver_rx_ipv4_frame(&tampered), Err(expected_err));
    }
    // Valid-checksum frame from wrong server IP -> PermissionDenied!
    let spoof_ip_ep = SntpUdpEndpoint {
        server_ipv4: [10, 0, 2, 99],
        ..ep
    };
    let spoof_ip_reply = build_server_ipv4_udp_sntp_reply(&spoof_ip_ep, nonce, target_utc, 250_000);
    assert_eq!(
        tx.deliver_rx_ipv4_frame(&spoof_ip_reply),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Valid-checksum frame targeting wrong local UDP port -> PermissionDenied!
    let spoof_port_ep = SntpUdpEndpoint {
        local_port: ep.local_port.wrapping_add(1),
        ..ep
    };
    let spoof_port_reply =
        build_server_ipv4_udp_sntp_reply(&spoof_port_ep, nonce, target_utc, 250_000);
    assert_eq!(
        tx.deliver_rx_ipv4_frame(&spoof_port_reply),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SntpUdpFrame::decode_ipv4_udp_reply(&good_reply[..40], &ep, nonce),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        SntpUdpFrame::decode_ipv4_udp_reply(&good_reply, &ep, nonce ^ 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    // P1-1: Zeroed IPv4 UDP checksum (0x0000) MUST fail closed with InternalCorruption!
    let mut zero_udp_csum = good_reply;
    zero_udp_csum[26] = 0;
    zero_udp_csum[27] = 0;
    assert_eq!(
        tx.deliver_rx_ipv4_frame(&zero_udp_csum),
        Err(KernelErrorCode::InternalCorruption)
    );
    // P2-5: Broadcast / multicast SNTP endpoints fail closed.
    assert!(
        !SntpUdpEndpoint {
            server_ipv4: [255, 255, 255, 255],
            ..ep
        }
        .is_valid()
    );
    assert!(
        !SntpUdpEndpoint {
            server_ipv4: [224, 0, 1, 1],
            ..ep
        }
        .is_valid()
    );

    // P1-2: Duplicate unread RX MUST fail closed (Busy); Unseeded accepts valid UTC!
    assert_eq!(tx.deliver_rx_ipv4_frame(&good_reply), Ok(()));
    assert_eq!(
        tx.deliver_rx_ipv4_frame(&good_reply),
        Err(KernelErrorCode::Busy)
    );
    let t_rx = t_tx + 12_000 * 2_000; // 12 ms RTT
    let out2 = auth.step_network_sync(&mut tx, &snap0, t_rx);
    let TimeSyncStepOutcome::Calibrated(commit) = out2 else {
        assert!(matches!(out2, TimeSyncStepOutcome::Calibrated(_)));
        return;
    };
    commit_to_ring0(&clock, t_rx, commit);
    let Some(snap_cal) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    assert!(snap_cal.is_utc_valid());
    assert_eq!(snap_cal.source_kind, ClockSourceKind::NetCalibrated);

    // Sleep/wake resume while online bumps cal_generation & triggers EXACTLY ONE calibration.
    let gen_before = snap_cal.cal_generation;
    let gen_wake = clock.notify_sleep_wake_generation();
    assert_eq!(gen_wake, gen_before + 1);
    let t_wake = t_rx + 60_000_000 * 2_000;
    assert!(auth.on_sleep_wake(snap_cal.monotonic_us(t_wake)));
    assert_eq!(auth.wake_epochs, 2);
    let out_w = auth.step_network_sync(&mut tx, &snap_cal, t_wake);
    let TimeSyncStepOutcome::RequestSent {
        nonce: nonce_w,
        attempt: 1,
    } = out_w
    else {
        assert!(matches!(
            out_w,
            TimeSyncStepOutcome::RequestSent { attempt: 1, .. }
        ));
        return;
    };
    assert!(tx.take_tx_ipv4_frame().is_some());
    let reply_w = build_server_ipv4_udp_sntp_reply(&ep, nonce_w, target_utc + 60, 260_000);
    assert_eq!(tx.deliver_rx_ipv4_frame(&reply_w), Ok(()));
    assert!(matches!(
        auth.step_network_sync(&mut tx, &snap_cal, t_wake + 8_000 * 2_000),
        TimeSyncStepOutcome::Calibrated(_)
    ));
    // Re-locked -> zero polling across 100 future ticks!
    for k in 1..=100u64 {
        assert_eq!(
            auth.step_network_sync(&mut tx, &snap_cal, t_wake + k * 2_000_000_000),
            TimeSyncStepOutcome::Idle
        );
    }
    assert_eq!(tx.tx_frames_emitted, 2);
}

#[test]
fn sntp_nonce_is_non_zero_diversified_by_entropy_and_distinct_at_zero_tsc() {
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(0, 2_000_000, 0, false);
    let Some(snap) = clock.read_consistent() else {
        assert!(clock.read_consistent().is_some());
        return;
    };
    let mut auth_a = TimeAuthorityState::ZERO;
    let _ = auth_a.init_from_boot(&snap, TimezoneConfig::UTC_DEFAULT);
    let mut auth_b = TimeAuthorityState::ZERO;
    let _ = auth_b.init_from_boot(&snap, TimezoneConfig::UTC_DEFAULT);
    auth_b.seed_nonce_entropy(0xCAFE_BABE_1234_5678);

    let mut tx_a = MockTimeTransport::new(true);
    let mut tx_b = MockTimeTransport::new(true);
    let out_a1 = auth_a.step_network_sync(&mut tx_a, &snap, 0);
    let TimeSyncStepOutcome::RequestSent { nonce: na1, .. } = out_a1 else {
        assert!(matches!(out_a1, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    let out_b1 = auth_b.step_network_sync(&mut tx_b, &snap, 0);
    let TimeSyncStepOutcome::RequestSent { nonce: nb1, .. } = out_b1 else {
        assert!(matches!(out_b1, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    assert_ne!(na1, 0);
    assert_ne!(nb1, 0);
    assert_ne!(na1, nb1);

    // Trigger a second attempt on auth_a at same TSC -> nonce must advance cleanly.
    assert!(auth_a.request_single_shot_calibration(0, false));
    let out_a2 = auth_a.step_network_sync(&mut tx_a, &snap, 0);
    let TimeSyncStepOutcome::RequestSent { nonce: na2, .. } = out_a2 else {
        assert!(matches!(out_a2, TimeSyncStepOutcome::RequestSent { .. }));
        return;
    };
    assert_ne!(na2, 0);
    assert_ne!(na2, na1);
}
