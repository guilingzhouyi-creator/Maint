//! `TRACE_AND_RECOVERY.md` §3 differential fault-injection contract suite:
//! clean (`exit=0`), seq gap / duplicate / OOO (`exit=10`), `u32::MAX -> 1` wraparound (`exit=0`),
//! cross-boot 3-tuple isolation (`boot_gen` 1 -> 2), mid-frame CRC corruption + resync (`exit=20`),
//! 1-page `Gos1MemLedger` leak (`exit=10`), and COM1 trap / silent-hang timer freeze (`exit=30`).

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_FLAG_TX_DROP_SEEN, GOS1_MAX_FRAME_BYTES, GOS1_PLANE_DATA, GOS1_PLANE_EXEC, Gos1BootEpoch,
    Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind, Gos1MemLedger, Gos1Payload, Gos1SysHealth,
    encode_gos1_frame,
};
use os_abi::trace_log::{TraceEventKind, TraceRing};

use os_obs::codec::stream_reader::Gos1StreamDecoder;
use os_obs::engine::audit::{
    AuditReport, EXIT_ANOMALY, EXIT_CLEAN, EXIT_CORRUPT, EXIT_FATAL_HANG_OR_TRAP, Gos1Auditor,
};

fn make_exec(
    origin: u8,
    boot_gen: u16,
    stream_gen: u16,
    tick: u32,
    seq: u32,
    parent_seq: u32,
) -> Gos1Frame {
    Gos1Frame {
        header: Gos1Header::new(
            Gos1Kind::ExecEvent,
            GOS1_PLANE_EXEC,
            origin,
            tick,
            boot_gen,
            stream_gen,
        ),
        payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
            seq,
            parent_seq,
            corr_id: 1,
            gen_id: 1,
            arg0: 0,
            arg1: 0,
            site_id: DiagSiteId::R1ProcSpawn as u16,
            pid: 2,
            code: 0,
            event_kind: TraceEventKind::ProcSpawn as u8,
            slot: 2,
            ring: TraceRing::Ring1 as u8,
            sev: 1,
            drop_epoch_lo: 0,
            frame_or_aux: 0,
        }),
    }
}

fn encode_frames(frames: &[Gos1Frame]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames.len() * GOS1_MAX_FRAME_BYTES);
    let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
    for f in frames {
        if let Some(n) = encode_gos1_frame(f, &mut wire) {
            out.extend_from_slice(&wire[..n]);
        }
    }
    out
}

fn audit_wire(com1: &str, bytes: &[u8]) -> AuditReport {
    let mut dec = Gos1StreamDecoder::default();
    let mut aud = Gos1Auditor::new();
    aud.scan_com1_text(com1);
    dec.feed_bytes(bytes, |rec| aud.ingest(&rec));
    dec.finish_eof();
    aud.set_decode_stats(dec.stats);
    aud.finish()
}

#[test]
fn clean_stream_and_u32_max_wraparound_report_exit_zero() {
    let origin = TelemetryOriginId::SysGovernance as u8;
    let frames = vec![
        make_exec(origin, 1, 1, 10, u32::MAX - 1, 0),
        make_exec(origin, 1, 1, 20, u32::MAX, u32::MAX - 1),
        make_exec(origin, 1, 1, 30, 1, u32::MAX),
        make_exec(origin, 1, 1, 40, 2, 1),
    ];
    let rep = audit_wire("OS_BOOT_UEFI_H0_OK\n", &encode_frames(&frames));
    assert_eq!(rep.semantic_exit_code(), EXIT_CLEAN);
    assert_eq!(rep.seq_gap_count, 0);
    assert_eq!(rep.out_of_order_count, 0);
    assert_eq!(rep.duplicate_seq_count, 0);
    assert_eq!(rep.unresolved_parent_edges, 0);
    assert_eq!(rep.exec_edges_resolved, 3);
}

#[test]
fn seq_gap_duplicate_and_out_of_order_report_exit_10() {
    let origin = TelemetryOriginId::SysGovernance as u8;

    let gap_rep = audit_wire(
        "",
        &encode_frames(&[
            make_exec(origin, 1, 1, 10, 1, 0),
            make_exec(origin, 1, 1, 20, 2, 1),
            make_exec(origin, 1, 1, 30, 5, 2),
        ]),
    );
    assert_eq!(gap_rep.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(gap_rep.seq_gap_count, 1);

    let dup_rep = audit_wire(
        "",
        &encode_frames(&[
            make_exec(origin, 1, 1, 10, 1, 0),
            make_exec(origin, 1, 1, 20, 2, 1),
            make_exec(origin, 1, 1, 30, 2, 1),
        ]),
    );
    assert_eq!(dup_rep.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(dup_rep.duplicate_seq_count, 1);

    let ooo_rep = audit_wire(
        "",
        &encode_frames(&[
            make_exec(origin, 1, 1, 10, 1, 0),
            make_exec(origin, 1, 1, 20, 2, 1),
            make_exec(origin, 1, 1, 30, 4, 2),
            make_exec(origin, 1, 1, 40, 3, 2),
        ]),
    );
    assert_eq!(ooo_rep.semantic_exit_code(), EXIT_ANOMALY);
    assert!(ooo_rep.out_of_order_count >= 1);
}

#[test]
fn cross_boot_splice_enforces_strict_3tuple_isolation() {
    let origin = TelemetryOriginId::SysGovernance as u8;
    let boot1 = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::BootEpoch, GOS1_PLANE_EXEC, origin, 1, 1, 1),
        payload: Gos1Payload::BootEpoch(Gos1BootEpoch {
            boot_gen_full: 1,
            ..Gos1BootEpoch::default()
        }),
    };
    let boot2 = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::BootEpoch, GOS1_PLANE_EXEC, origin, 1, 2, 1),
        payload: Gos1Payload::BootEpoch(Gos1BootEpoch {
            boot_gen_full: 2,
            ..Gos1BootEpoch::default()
        }),
    };

    // Clean splice with root parent_seq=0 in boot 2 -> EXIT_CLEAN + boot_epoch_switches == 1.
    let clean = audit_wire(
        "",
        &encode_frames(&[
            boot1,
            make_exec(origin, 1, 1, 10, 1, 0),
            make_exec(origin, 1, 1, 20, 2, 1),
            boot2,
            make_exec(origin, 2, 1, 10, 1, 0),
            make_exec(origin, 2, 1, 20, 2, 1),
        ]),
    );
    assert_eq!(clean.semantic_exit_code(), EXIT_CLEAN);
    assert_eq!(clean.boot_epoch_switches, 1);

    // Invalid cross-boot parent_seq=2 from boot 1 referenced inside boot 2 MUST NOT resolve!
    let bad_cross = audit_wire(
        "",
        &encode_frames(&[
            boot1,
            make_exec(origin, 1, 1, 10, 1, 0),
            make_exec(origin, 1, 1, 20, 2, 1),
            boot2,
            make_exec(origin, 2, 1, 10, 1, 2),
        ]),
    );
    assert_eq!(bad_cross.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(bad_cross.unresolved_parent_edges, 1);
}

#[test]
fn mid_frame_crc_bitflip_and_garbage_report_exit_20_and_resync() {
    let origin = TelemetryOriginId::SysGovernance as u8;
    let f1 = encode_frames(&[make_exec(origin, 1, 1, 10, 1, 0)]);
    let mut f2_corrupt = encode_frames(&[make_exec(origin, 1, 1, 20, 2, 1)]);
    // Flip a payload byte so CRC32C fails cleanly!
    f2_corrupt[20] ^= 0x5A;
    let f3 = encode_frames(&[make_exec(origin, 1, 1, 30, 2, 1)]);

    let mut wire = Vec::new();
    wire.extend_from_slice(&f1);
    wire.extend_from_slice(b"NOISE_BYTES");
    wire.extend_from_slice(&f2_corrupt);
    wire.extend_from_slice(&f3);

    let rep = audit_wire("", &wire);
    assert_eq!(rep.semantic_exit_code(), EXIT_CORRUPT);
    assert_eq!(rep.total_frames, 2);
    assert!(rep.decode_stats.crc_mismatch_drops >= 1);
    assert!(rep.decode_stats.corrupt_bytes_skipped >= 11);
}

#[test]
fn mem_ledger_one_page_leak_violation_reports_exit_10() {
    let origin = TelemetryOriginId::Kernel as u8;
    let spawn = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::MemLedger, GOS1_PLANE_DATA, origin, 10, 1, 1),
        payload: Gos1Payload::MemLedger(Gos1MemLedger {
            used_pages: 500,
            free_pages: 65_036,
            slot_committed_pages: 32,
            instance_gen: 7,
            total_managed_pages: 65_536,
            slot_idx: 3,
            pid: 9,
            event_kind: 1, // Spawn
            leak_verdict: 0,
            ..Gos1MemLedger::default()
        }),
    };
    let reap_leak = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::MemLedger, GOS1_PLANE_DATA, origin, 20, 1, 1),
        payload: Gos1Payload::MemLedger(Gos1MemLedger {
            used_pages: 472, // Expected <= 468 (32 pages freed), only 28 reclaimed -> leaked 4 pages!
            free_pages: 65_064,
            slot_committed_pages: 28,
            instance_gen: 7,
            total_managed_pages: 65_536,
            slot_idx: 3,
            pid: 9,
            event_kind: 2, // Reap
            leak_verdict: 0,
            ..Gos1MemLedger::default()
        }),
    };
    let rep = audit_wire("", &encode_frames(&[spawn, reap_leak]));
    assert_eq!(rep.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(rep.mem_leak_violations, 1);

    // Exact 1-page conservation (`reclaimed == spawned == 32`, `verdict == 0`) must be EXIT_CLEAN!
    let reap_ok = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::MemLedger, GOS1_PLANE_DATA, origin, 20, 1, 1),
        payload: Gos1Payload::MemLedger(Gos1MemLedger {
            used_pages: 468,
            free_pages: 65_068,
            slot_committed_pages: 32,
            instance_gen: 7,
            total_managed_pages: 65_536,
            slot_idx: 3,
            pid: 9,
            event_kind: 2, // Reap
            leak_verdict: 0,
            ..Gos1MemLedger::default()
        }),
    };
    let rep_ok = audit_wire("", &encode_frames(&[spawn, reap_ok]));
    assert_eq!(rep_ok.semantic_exit_code(), EXIT_CLEAN);
    assert_eq!(rep_ok.mem_leak_violations, 0);
}

#[test]
fn uefi_ascii_preamble_before_first_frame_is_clean_while_binary_or_midstream_is_corrupt() {
    let origin = TelemetryOriginId::SysGovernance as u8;
    let f1 = encode_frames(&[make_exec(origin, 1, 1, 10, 1, 0)]);

    // Pre-sync OVMF ANSI/BdsDxe ASCII banner before frame 1 -> EXIT_CLEAN with preamble accounted.
    let mut with_uefi = b"\x1b[2J\x1b[01;01HBdsDxe: starting Boot0001\r\n".to_vec();
    with_uefi.extend_from_slice(&f1);
    let rep_ok = audit_wire("", &with_uefi);
    assert_eq!(rep_ok.semantic_exit_code(), EXIT_CLEAN);
    assert_eq!(rep_ok.decode_stats.corrupt_bytes_skipped, 0);
    assert_eq!(rep_ok.decode_stats.preamble_bytes_skipped, 39);
    assert_eq!(rep_ok.total_frames, 1);

    // Non-ASCII binary noise before frame 1 MUST still report EXIT_CORRUPT (20).
    let mut with_bin = vec![0xFF, 0x00, 0xFE, 0x80];
    with_bin.extend_from_slice(&f1);
    let rep_bad = audit_wire("", &with_bin);
    assert_eq!(rep_bad.semantic_exit_code(), EXIT_CORRUPT);
    assert_eq!(rep_bad.decode_stats.corrupt_bytes_skipped, 4);
}

#[test]
fn com1_trap_and_silent_hang_timer_freeze_report_exit_30() {
    let origin = TelemetryOriginId::SysGovernance as u8;
    let trap_rep = audit_wire(
        "OS_KERNEL_TRAP_UNHANDLED vec=14\n",
        &encode_frames(&[make_exec(origin, 1, 1, 10, 1, 0)]),
    );
    assert_eq!(trap_rep.semantic_exit_code(), EXIT_FATAL_HANG_OR_TRAP);
    assert_eq!(trap_rep.com1_traps_seen, 1);

    let health = |tick: u32| Gos1Frame {
        header: Gos1Header::new(Gos1Kind::SysHealth, GOS1_PLANE_DATA, origin, tick, 1, 1),
        payload: Gos1Payload::SysHealth(Gos1SysHealth {
            timer_irq_lo: 4242, // Stagnant across 4 consecutive health pulses!
            idle_hlt_lo: 100,
            used_pages: 500,
            free_pages: 65_036,
            ..Gos1SysHealth::default()
        }),
    };
    let hang_rep = audit_wire(
        "",
        &encode_frames(&[health(100), health(200), health(300), health(400)]),
    );
    assert_eq!(hang_rep.semantic_exit_code(), EXIT_FATAL_HANG_OR_TRAP);
    assert!(hang_rep.silent_hang_detected);

    let rescue_rep = audit_wire(
        "RESCUE_EVT code=0xE001\n",
        &encode_frames(&[make_exec(origin, 1, 1, 10, 1, 0)]),
    );
    assert_eq!(rescue_rep.semantic_exit_code(), EXIT_FATAL_HANG_OR_TRAP);
    assert_eq!(rescue_rep.com1_rescue_events_seen, 1);
}

#[test]
fn post_sync_ascii_truncated_tail_stream_gen_isolation_and_anomaly_flags_fail_closed() {
    let sysd = TelemetryOriginId::SysGovernance as u8;
    let kern = TelemetryOriginId::Kernel as u8;

    // (a) Post-sync mid-stream ASCII corruption MUST report EXIT_CORRUPT (20).
    let f1 = encode_frames(&[make_exec(sysd, 1, 1, 10, 1, 0)]);
    let f2 = encode_frames(&[make_exec(sysd, 1, 1, 20, 2, 1)]);
    let mut mid_ascii = Vec::new();
    mid_ascii.extend_from_slice(&f1);
    mid_ascii.extend_from_slice(b"STRAY_ASCII_AFTER_SYNC\n");
    mid_ascii.extend_from_slice(&f2);
    let rep_mid = audit_wire("", &mid_ascii);
    assert_eq!(rep_mid.semantic_exit_code(), EXIT_CORRUPT);
    assert!(rep_mid.decode_stats.corrupt_bytes_skipped >= 23);

    // (b) Truncated trailing partial frame MUST report EXIT_CORRUPT (20).
    let mut trunc = f1.clone();
    trunc.extend_from_slice(&f2[..24]);
    let rep_trunc = audit_wire("", &trunc);
    assert_eq!(rep_trunc.semantic_exit_code(), EXIT_CORRUPT);
    assert_eq!(rep_trunc.decode_stats.trailing_incomplete_bytes, 24);

    // (c) stream_gen isolation AND Kernel vs SysGovernance isolation.
    let sg_bad = audit_wire(
        "",
        &encode_frames(&[
            make_exec(sysd, 1, 1, 10, 1, 0),
            make_exec(sysd, 1, 2, 20, 1, 1), // parent_seq=1 in stream_gen=1 MUST NOT resolve in stream_gen=2
        ]),
    );
    assert_eq!(sg_bad.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(sg_bad.unresolved_parent_edges, 1);

    let kern_bad = audit_wire(
        "",
        &encode_frames(&[
            make_exec(sysd, 1, 1, 10, 1, 0),
            make_exec(kern, 1, 1, 20, 1, 1), // Kernel domain isolated from SysGovernance domain
        ]),
    );
    assert_eq!(kern_bad.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(kern_bad.unresolved_parent_edges, 1);

    // (d) GOS1_FLAG_TX_DROP_SEEN + HsmIllegalEdge + WatchdogL1 + SysHealth drops -> EXIT_ANOMALY (10).
    let tx_drop_frame = Gos1Frame {
        header: Gos1Header::new(
            Gos1Kind::ExecEvent,
            GOS1_PLANE_EXEC | GOS1_FLAG_TX_DROP_SEEN,
            sysd,
            10,
            1,
            1,
        ),
        payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
            seq: 1,
            parent_seq: 0,
            event_kind: TraceEventKind::ProcSpawn as u8,
            ring: TraceRing::Ring1 as u8,
            ..Gos1ExecEvent::ZERO
        }),
    };
    let rep_tx = audit_wire("", &encode_frames(&[tx_drop_frame]));
    assert_eq!(rep_tx.semantic_exit_code(), EXIT_ANOMALY);
    assert_eq!(rep_tx.flag_tx_drop_frames, 1);

    let hsm_ill = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, sysd, 10, 1, 1),
        payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
            seq: 1,
            event_kind: TraceEventKind::HsmIllegalEdge as u8,
            ..Gos1ExecEvent::ZERO
        }),
    };
    assert_eq!(
        audit_wire("", &encode_frames(&[hsm_ill])).semantic_exit_code(),
        EXIT_ANOMALY
    );

    let wd = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, sysd, 10, 1, 1),
        payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
            seq: 1,
            event_kind: TraceEventKind::WatchdogL1 as u8,
            ..Gos1ExecEvent::ZERO
        }),
    };
    assert_eq!(
        audit_wire("", &encode_frames(&[wd])).semantic_exit_code(),
        EXIT_ANOMALY
    );

    let drop_health = Gos1Frame {
        header: Gos1Header::new(Gos1Kind::SysHealth, GOS1_PLANE_DATA, sysd, 10, 1, 1),
        payload: Gos1Payload::SysHealth(Gos1SysHealth {
            gpu_drops: 1,
            ..Gos1SysHealth::default()
        }),
    };
    assert_eq!(
        audit_wire("", &encode_frames(&[drop_health])).semantic_exit_code(),
        EXIT_ANOMALY
    );
}

#[test]
fn m23_columnar_row_selection_bounded_rle_and_raii_memory_budget_500_seeds() {
    use os_obs::codec::columnar_index::{
        AtomicMemoryBudget, RowSelection, decode_bounded_rle_into, encode_bounded_rle_into,
    };

    // 1. RowSelection auto-crossover (sparse runs < 15%, dense bitmap >= 15%) & exact intersections.
    let sparse_rows: Vec<u32> = (0..10).chain(50..55).collect();
    let sel_sparse = RowSelection::from_sorted_rows(1_000, &sparse_rows);
    assert!(matches!(sel_sparse, RowSelection::Runs { .. }));
    assert_eq!(sel_sparse.selected_count(), 15);

    let dense_rows: Vec<u32> = (0..1_000).filter(|r| r % 4 == 0).collect();
    let sel_dense = RowSelection::from_sorted_rows(1_000, &dense_rows);
    assert!(matches!(sel_dense, RowSelection::Bitmap { .. }));
    assert_eq!(sel_dense.selected_count(), 250);

    let inter = sel_sparse.intersect(&sel_dense);
    assert_eq!(inter.selected_count(), 4); // 0, 4, 8, 52
    for expected in [0u32, 4, 8, 52] {
        assert!(inter.contains(expected));
    }
    assert!(!inter.contains(12));

    // 2. Caller-buffer RLE round-trip & zip-bomb rejection.
    let payload: Vec<u8> = [0xAAu8; 64]
        .into_iter()
        .chain(0u8..20)
        .chain([0x55u8; 40])
        .collect();
    let mut enc = [0u8; 256];
    let enc_res = encode_bounded_rle_into(&payload, &mut enc);
    assert!(enc_res.is_ok(), "RLE encode failed: {enc_res:?}");
    let Ok(enc_n) = enc_res else {
        return;
    };
    assert!(enc_n < payload.len());
    let mut dec = vec![0u8; payload.len()];
    let dec_res = decode_bounded_rle_into(&enc[..enc_n], &mut dec);
    assert!(dec_res.is_ok(), "RLE decode failed: {dec_res:?}");
    let Ok(dec_n) = dec_res else {
        return;
    };
    assert_eq!(&dec[..dec_n], &payload[..]);
    // Zip-bomb / caller buffer overflow MUST fail closed!
    let mut tiny = [0u8; 16];
    assert!(decode_bounded_rle_into(&enc[..enc_n], &mut tiny).is_err());

    // 3. 500-seed deterministic VOPR over AtomicMemoryBudget + RAII MemoryReservation Drop guard.
    let budget = AtomicMemoryBudget::new(64 * 1024);
    for seed in 1u64..=500 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
        let mut held = Vec::new();
        for _ in 0..16 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let req = ((x as usize) % 16_384) + 1;
            if let Ok(g) = budget.try_reserve(req) {
                assert!(budget.used_bytes() <= budget.limit_bytes());
                held.push(g);
            }
            if (x & 3) == 0 && !held.is_empty() {
                held.pop();
            }
        }
        drop(held);
        assert_eq!(
            budget.used_bytes(),
            0,
            "RAII Drop leaked bytes on seed={seed}"
        );
    }
}
