//! Bounded Kani symbolic proofs for M19 SMP `ShardedSlabCore` cross-core remote-free &
//! offline-core reclamation (strict physical frame conservation + `SLAB_NO_MERGE`),
//! authoritative clock UTC backward-jump monotonicity + sleep/wake generation bump,
//! minimal 76 B IPv4/UDP/SNTPv4 wire boundary anti-tampering, and `os-svc-time` fail-closed
//! single-shot transport & sleep/wake invariants.

use os_abi::clock_abi::{
    AuthoritativeClockState, CLOCK_MAX_TZ_OFFSET_MINS, CLOCK_MIN_TZ_OFFSET_MINS, ClockSourceKind,
    SNTP_IPV4_UDP_FRAME_BYTES, SNTP_MINIMAL_PACKET_BYTES, SNTP_UDP_PORT, SntpUdpEndpoint,
    SntpUdpFrame, TimeSyncTransportPort, TimezoneConfig,
};
use os_abi::error::KernelErrorCode;
use os_alloc::{ArenaTag, BoundedMockTreasury, SLAB_PAGE_BYTES, ShardedSlabCore};
use os_svc_time::{SntpIpv4Transport, TimeAuthorityState, TimeSyncState};

#[kani::proof]
#[kani::unwind(6)]
pub fn proof_sharded_slab_cross_core_remote_free_and_offline_reclaim() {
    let adopter_live: bool = kani::any();
    let free_second_before_offline: bool = kani::any();
    let use_wire_tag: bool = kani::any();

    let tag_a = if use_wire_tag {
        ArenaTag::WIRE_PROTO
    } else {
        ArenaTag::GOVERNANCE
    };
    let tag_b = ArenaTag::SECRET_ZEROIZE;
    let mut treasury = BoundedMockTreasury::new(0x1000_0000, SLAB_PAGE_BYTES as u64, 2);
    let mut core: ShardedSlabCore<2, 2> = ShardedSlabCore::new(2);

    // Thread 1 allocates 2 slots in tag_a and 1 slot in tag_b (strict SLAB_NO_MERGE disjoint pages).
    let r_a1 = core.alloc_local(1, tag_a, 64, 8, &mut treasury);
    assert!(r_a1.is_ok());
    let Ok(h_a1) = r_a1 else { return };
    let r_a2 = core.alloc_local(1, tag_a, 64, 8, &mut treasury);
    assert!(r_a2.is_ok());
    let Ok(h_a2) = r_a2 else { return };
    let r_b1 = core.alloc_local(1, tag_b, 64, 8, &mut treasury);
    assert!(r_b1.is_ok());
    let Ok(h_b1) = r_b1 else { return };
    assert_eq!(h_a1.page_idx, h_a2.page_idx);
    assert_ne!(h_a1.page_idx, h_b1.page_idx);
    assert_eq!(treasury.committed_pages(), 2);

    // Foreign core (thread 2) remotely frees h_a1 and h_b1 (and optionally h_a2).
    assert_eq!(core.free(2, h_a1, &mut treasury), Ok(()));
    assert_eq!(core.free(2, h_b1, &mut treasury), Ok(()));
    if free_second_before_offline {
        assert_eq!(core.free(2, h_a2, &mut treasury), Ok(()));
    }

    // Thread 1 goes offline -> reclaim harvests remote + deferred lists & decommits empty pages.
    let adopter = if adopter_live { 2 } else { 0 };
    let rep_res = core.reclaim_offline_thread_pages(1, adopter, &mut treasury);
    assert!(rep_res.is_ok());
    let Ok(rep) = rep_res else { return };
    assert_eq!(rep.pages_inspected, 2);
    assert!(core.verify_accounting_invariants(treasury.committed_pages()));

    if free_second_before_offline {
        assert_eq!(rep.pages_decommitted, 2);
        assert_eq!(rep.pages_adopted, 0);
        assert_eq!(treasury.committed_pages(), 0);
    } else {
        assert_eq!(rep.pages_decommitted, 1);
        assert_eq!(treasury.committed_pages(), 1);
        let owner_after = if adopter_live { 2 } else { 1 };
        assert_eq!(rep.pages_adopted, usize::from(adopter_live));
        if let Some(meta) = core.page_meta(usize::from(h_a2.page_idx)) {
            assert_eq!(meta.owner_thread, owner_after);
            assert_eq!(meta.arena_tag, tag_a);
            assert_eq!(meta.deferred_free_head, os_alloc::FREE_LIST_EMPTY);
        }
        assert_eq!(core.free(2, h_a2, &mut treasury), Ok(()));
        let rep2_res = core.reclaim_offline_thread_pages(owner_after, 0, &mut treasury);
        assert!(rep2_res.is_ok());
        let Ok(rep2) = rep2_res else { return };
        assert_eq!(rep2.pages_decommitted, 1);
        assert_eq!(treasury.committed_pages(), 0);
    }
    assert!(core.verify_accounting_invariants(0));
}

#[kani::proof]
#[kani::unwind(8)]
pub fn proof_clock_utc_backward_jump_monotonic_invariant_and_sleep_wake() {
    let boot_tsc: u64 = kani::any();
    let dt1: u32 = kani::any();
    let dt2: u32 = kani::any();
    let utc1: u64 = kani::any();
    let utc2: u64 = kani::any();
    let tz_mins: i16 = kani::any();

    kani::assume(boot_tsc <= 1_000_000_000_000);
    kani::assume(utc1 >= 1_700_000_000 && utc1 <= 2_000_000_000);
    kani::assume(utc2 >= 1_600_000_000 && utc2 < utc1);
    kani::assume((CLOCK_MIN_TZ_OFFSET_MINS..=CLOCK_MAX_TZ_OFFSET_MINS).contains(&tz_mins));

    // Power-of-two calibrated TSC frequency (2.097 GHz >= 1000 kHz) keeps 64-bit SAT solving < 1s
    // while leaving boot_tsc, dt1, dt2, utc1, utc2, and tz_mins fully symbolic.
    let tsc_khz: u32 = 2_097_152;
    let t1 = boot_tsc + u64::from(dt1);
    let t2 = t1 + u64::from(dt2);
    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(boot_tsc, tsc_khz, utc1, true);
    let s1 = clock.read_consistent();
    assert!(s1.is_some());
    let Some(snap1) = s1 else { return };
    let m1 = snap1.monotonic_us(t1);

    // Force a backward UTC step (utc2 < utc1) via Ring 1 authoritative control.
    let meta = u64::from(ClockSourceKind::NetCalibrated as u8) << 32;
    let drift_tz = u64::from(tz_mins as u16) << 32;
    assert!(clock.apply_ring1_control(t1, utc2, meta, drift_tz, 10));
    let s2 = clock.read_consistent();
    assert!(s2.is_some());
    let Some(snap2) = s2 else { return };

    // Hard invariant: monotonic_us NEVER steps backward on a UTC backward jump!
    let m2 = snap2.monotonic_us(t2);
    assert!(m2 >= m1);
    assert_eq!(snap2.boot_tsc, boot_tsc);
    assert!(snap2.cal_generation > snap1.cal_generation);
    assert_eq!(snap2.utc_anchor_secs, utc2);
    assert_eq!(snap2.tz_offset_mins, tz_mins);

    // Hard invariant: sleep/wake resume bumps cal_generation without altering boot_tsc or UTC.
    let g_wake = clock.notify_sleep_wake_generation();
    let s3 = clock.read_consistent();
    assert!(s3.is_some());
    let Some(snap3) = s3 else { return };
    assert_eq!(g_wake, snap3.cal_generation);
    assert!(snap3.cal_generation > snap2.cal_generation);
    assert_eq!(snap3.boot_tsc, boot_tsc);
    assert_eq!(snap3.utc_anchor_secs, utc2);
    assert_eq!(snap3.monotonic_us(t2), m2);
}

fn recompute_ipv4_and_udp_csum(frame: &mut [u8; SNTP_IPV4_UDP_FRAME_BYTES]) {
    frame[10] = 0;
    frame[11] = 0;
    let mut ip_sum = 0u32;
    let mut i = 0usize;
    while i < 20 {
        ip_sum += u32::from(u16::from_be_bytes([frame[i], frame[i + 1]]));
        i += 2;
    }
    while (ip_sum >> 16) != 0 {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    let ip_c = !(ip_sum as u16);
    frame[10] = (ip_c >> 8) as u8;
    frame[11] = ip_c as u8;

    frame[26] = 0;
    frame[27] = 0;
    let mut u_sum = u32::from(u16::from_be_bytes([frame[12], frame[13]]))
        + u32::from(u16::from_be_bytes([frame[14], frame[15]]))
        + u32::from(u16::from_be_bytes([frame[16], frame[17]]))
        + u32::from(u16::from_be_bytes([frame[18], frame[19]]))
        + 17u32
        + 56u32;
    let mut j = 20usize;
    while j < SNTP_IPV4_UDP_FRAME_BYTES {
        u_sum += u32::from(u16::from_be_bytes([frame[j], frame[j + 1]]));
        j += 2;
    }
    while (u_sum >> 16) != 0 {
        u_sum = (u_sum & 0xFFFF) + (u_sum >> 16);
    }
    let u_c = !(u_sum as u16);
    let u_final = if u_c == 0 { 0xFFFF } else { u_c };
    frame[26] = (u_final >> 8) as u8;
    frame[27] = u_final as u8;
}

#[kani::proof]
#[kani::unwind(52)]
pub fn proof_sntp_ipv4_udp_wire_bounds_and_spoof_rejection() {
    let nonce: u64 = kani::any();
    let local_port: u16 = kani::any();
    let spoof_kind: u8 = kani::any();
    let zero_idx: usize = kani::any();
    kani::assume(nonce != 0 && local_port != 0 && spoof_kind < 6);
    kani::assume((29..68).contains(&zero_idx));

    let ep = SntpUdpEndpoint {
        local_ipv4: [10, 0, 2, 15],
        server_ipv4: [10, 0, 2, 2],
        local_port,
    };
    let req_res = SntpUdpFrame::encode_ipv4_udp_request(&ep, nonce);
    assert!(req_res.is_ok());
    let Ok(req) = req_res else { return };
    assert_eq!(req.len(), SNTP_IPV4_UDP_FRAME_BYTES);
    assert_eq!(req[0], 0x45);
    assert_eq!(req[9], 17);
    assert_eq!(u16::from_be_bytes([req[22], req[23]]), SNTP_UDP_PORT);
    // Strict zero-metadata invariant proved across ALL 39 SNTP bytes [29..68].
    assert_eq!(req[28], (4 << 3) | 3);
    assert_eq!(req[zero_idx], 0);

    // Build a valid server->client reply and prove positive roundtrip succeeds FIRST.
    let mut rep = req;
    rep[12..16].copy_from_slice(&ep.server_ipv4);
    rep[16..20].copy_from_slice(&ep.local_ipv4);
    rep[20..22].copy_from_slice(&SNTP_UDP_PORT.to_be_bytes());
    rep[22..24].copy_from_slice(&local_port.to_be_bytes());
    recompute_ipv4_and_udp_csum(&mut rep);
    let mut expected_sntp = [0u8; SNTP_MINIMAL_PACKET_BYTES];
    expected_sntp.copy_from_slice(&rep[28..76]);
    assert_eq!(
        SntpUdpFrame::extract_verified_sntp_payload(&rep, &ep),
        Ok(expected_sntp)
    );

    // Prove ALL 6 tamper/spoof classes fail closed with exact expected KernelErrorCode.
    let expected_err = match spoof_kind {
        0 => {
            rep[10] ^= 0x01; // Corrupt IPv4 checksum
            KernelErrorCode::InternalCorruption
        }
        1 => {
            rep[12] ^= 0x01; // Valid-checksum spoofed server IP
            recompute_ipv4_and_udp_csum(&mut rep);
            KernelErrorCode::PermissionDenied
        }
        2 => {
            rep[20] ^= 0x01; // Valid-checksum spoofed UDP src port (!= 123)
            recompute_ipv4_and_udp_csum(&mut rep);
            KernelErrorCode::PermissionDenied
        }
        3 => {
            rep[6] |= 0x20; // Fragmented IPv4 MF flag set
            recompute_ipv4_and_udp_csum(&mut rep);
            KernelErrorCode::InvalidField
        }
        4 => {
            rep[26] ^= 0x01; // Corrupt UDP checksum
            KernelErrorCode::InternalCorruption
        }
        _ => {
            rep[26] = 0; // Zeroed IPv4 UDP checksum MUST fail closed
            rep[27] = 0;
            KernelErrorCode::InternalCorruption
        }
    };
    assert_eq!(
        SntpUdpFrame::extract_verified_sntp_payload(&rep, &ep),
        Err(expected_err)
    );
}

#[kani::proof]
#[kani::unwind(52)]
pub fn proof_time_authority_sleep_wake_and_sntp_transport_fail_closed() {
    let online: bool = kani::any();
    let force_prior: bool = kani::any();
    let nonce: u64 = kani::any();
    kani::assume(nonce != 0);

    let clock = AuthoritativeClockState::new_zeroed();
    clock.init_from_boot(0, 2_000_000, 1_750_000_000, true);
    let s0 = clock.read_consistent();
    assert!(s0.is_some());
    let Some(snap) = s0 else { return };

    let mut auth = TimeAuthorityState::ZERO;
    let _ = auth.init_from_boot(&snap, TimezoneConfig::UTC_DEFAULT);
    auth.link_was_online = online;
    auth.force_next_step = force_prior;
    auth.state = if online {
        TimeSyncState::CalibratedLocked
    } else {
        TimeSyncState::OfflineBootRtc
    };

    // Sleep/wake while offline stays silent; while online clears stale force_next_step & re-arms 1 shot.
    let rearmed = auth.on_sleep_wake(5_000_000);
    assert_eq!(rearmed, online);
    assert_eq!(auth.wake_epochs, 1);
    if online {
        assert_eq!(auth.state, TimeSyncState::PendingNetRecovery);
        assert!(!auth.force_next_step);
    } else {
        assert_eq!(auth.state, TimeSyncState::OfflineBootRtc);
    }

    // SntpIpv4Transport: send_sntp_request clears stale rx_pending; duplicate RX fails closed (Busy).
    let ep = SntpUdpEndpoint {
        local_ipv4: [10, 0, 2, 15],
        server_ipv4: [10, 0, 2, 2],
        local_port: 49_152,
    };
    let mut tx = SntpIpv4Transport::new(ep, true);
    let req_sntp = os_abi::clock_abi::SntpMinimalPacket::encode_client_request(nonce);
    assert_eq!(tx.send_sntp_request(&req_sntp), Ok(()));
    let tx_opt = tx.take_tx_ipv4_frame();
    assert!(tx_opt.is_some());
    let Some(mut reply_frame) = tx_opt else {
        return;
    };
    reply_frame[12..16].copy_from_slice(&ep.server_ipv4);
    reply_frame[16..20].copy_from_slice(&ep.local_ipv4);
    reply_frame[20..22].copy_from_slice(&SNTP_UDP_PORT.to_be_bytes());
    reply_frame[22..24].copy_from_slice(&ep.local_port.to_be_bytes());
    recompute_ipv4_and_udp_csum(&mut reply_frame);

    assert_eq!(tx.deliver_rx_ipv4_frame(&reply_frame), Ok(()));
    // Duplicate unread RX MUST fail closed with Busy (never silently overwrite).
    assert_eq!(
        tx.deliver_rx_ipv4_frame(&reply_frame),
        Err(KernelErrorCode::Busy)
    );
    // Issuing a fresh send_sntp_request MUST discard stale rx_pending cleanly.
    assert_eq!(tx.send_sntp_request(&req_sntp), Ok(()));
    let mut polled = [0u8; SNTP_MINIMAL_PACKET_BYTES];
    assert_eq!(tx.poll_sntp_reply(&mut polled), Ok(false));
}
