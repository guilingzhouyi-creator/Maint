//! Contract tests for isolated Ring 1 Causal Trace & Dual-Tier Log Daemon (`os-logd-bin`).

use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_LOGD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, LOGD_OP_ENCODE_VAULTS,
    LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER, LOGD_OP_RECORD_GOS1,
    LOGD_OP_RECORD_OP_DAG,
};
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::error::KernelErrorCode;
use os_abi::gos1::{
    GOS1_MAX_FRAME_BYTES, GOS1_PLANE_EXEC, Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind,
    Gos1Payload, Gos1ScanStep, encode_gos1_frame, scan_next_gos1,
};
use os_abi::op_dag::{DIAG_DAG_VAULT_OBJ_ID, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID;
use os_abi::trace_log::{TraceEventKind, TraceRing};
use os_logd_bin::{LogDaemonDigest, LogDaemonService};

fn sample_gos1_exec(
    seq: u32,
    parent_seq: u32,
    kind: TraceEventKind,
    site: DiagSiteId,
) -> Gos1ExecEvent {
    Gos1ExecEvent {
        seq,
        parent_seq,
        corr_id: 0xDEAD_BEEF,
        gen_id: 2,
        arg0: 8,
        arg1: 16,
        site_id: site as u16,
        pid: 17,
        code: 0,
        event_kind: kind as u8,
        slot: 3,
        ring: TraceRing::Ring1 as u8,
        sev: LogSeverity::Info as u8,
        drop_epoch_lo: 0,
        frame_or_aux: 42,
    }
}

#[test]
fn logd_service_roundtrips_gos1_exec_3tuple_isolation_op_dag_and_vaults() {
    let mut svc = Box::new(LogDaemonService::ZERO);
    let rec = svc.record_trace(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        TelemetryOriginId::SysGovernance as u8,
        DiagSiteId::R1ConsoleReplaceBegin as u16,
        3,
        16,
        0,
        1,
        0,
        0,
        0,
        99,
        100,
    );
    assert_eq!(rec.event.seq, 1);
    assert_eq!(rec.event.site_id, DiagSiteId::R1ConsoleReplaceBegin as u16);

    // Full 32-bit sequence (> 20-bit 0xF_FFFF ceiling!) ingests losslessly scoped to (origin=10, boot=1, stream=1).
    let big_seq: u32 = 0x0010_0001;
    let hdr_a = Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, 10, 105, 1, 1);
    let ev_parent = sample_gos1_exec(
        big_seq,
        0,
        TraceEventKind::ConsoleReplaceBegin,
        DiagSiteId::R1ConsoleReplaceBegin,
    );
    let local_p = svc.ingest_gos1_exec(&hdr_a, ev_parent);
    assert_eq!(local_p, Some(2));
    assert_eq!(svc.unresolved_parent_edges, 0);

    // Zero-seq invalid frame MUST be rejected and increment decode_drops.
    assert_eq!(svc.ingest_gos1_exec(&hdr_a, Gos1ExecEvent::ZERO), None);
    assert_eq!(svc.trace_ring.decode_drops(), 1);

    // Child from SAME (origin=10, boot=1, stream=1) referencing parent_seq=0x0010_0001 remaps to local_seq=2.
    let ev_child = sample_gos1_exec(
        big_seq + 1,
        big_seq,
        TraceEventKind::ConsoleReplaceDone,
        DiagSiteId::R1ConsoleReplaceDone,
    );
    let local_c = svc.ingest_gos1_exec(&hdr_a, ev_child);
    assert_eq!(local_c, Some(3));
    let stored = svc.trace_ring.get_recent(8, 2);
    assert_eq!(stored.map(|r| r.event.parent_seq), Some(2));
    assert_eq!(stored.map(|r| r.event.corr_id), Some(0xDEAD_BEEF));
    assert_eq!(stored.map(|r| r.tick_lo), Some(105));
    assert_eq!(svc.unresolved_parent_edges, 0);

    // Same child arriving from DIFFERENT origin (20,1,1), DIFFERENT boot (10,2,1), or DIFFERENT stream (10,1,2)
    // MUST NOT alias local_seq=2: sets parent_seq=0 and increments unresolved_parent_edges.
    let hdr_diff_origin = Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, 20, 109, 1, 1);
    let hdr_diff_boot = Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, 10, 109, 2, 1);
    let hdr_diff_stream = Gos1Header::new(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, 10, 109, 1, 2);
    assert_eq!(svc.ingest_gos1_exec(&hdr_diff_origin, ev_child), Some(4));
    assert_eq!(svc.ingest_gos1_exec(&hdr_diff_boot, ev_child), Some(5));
    assert_eq!(svc.ingest_gos1_exec(&hdr_diff_stream, ev_child), Some(6));
    assert_eq!(svc.unresolved_parent_edges, 3);
    assert_eq!(
        svc.trace_ring.get_recent(8, 3).map(|r| r.event.parent_seq),
        Some(0)
    );
    assert_eq!(
        svc.trace_ring.get_recent(8, 4).map(|r| r.event.parent_seq),
        Some(0)
    );
    assert_eq!(
        svc.trace_ring.get_recent(8, 5).map(|r| r.event.parent_seq),
        Some(0)
    );

    svc.record_dag(
        1,
        OpDagKind::IdlRequest,
        OpDagEdge::Issued,
        16,
        0x0502,
        0,
        110,
    );
    svc.record_event(LogSeverity::Warn, 5, 44, 0x1234, 16, 0x4000, 115);
    svc.step_tick(120);

    let digest = svc.health_digest();
    assert_eq!(digest.trace_total, 6);
    assert_eq!(digest.dag_total, 1);
    assert_eq!(digest.anomaly_count, 1);
    assert_eq!(digest.service_ticks, 1);

    let mut anom_buf = [0u8; 4096];
    let mut dag_buf = [0u8; 4096];
    assert!(svc.encode_anomaly_vault(&mut anom_buf) > 0);
    assert!(svc.encode_dag_vault(8, &mut dag_buf) > 0);
}

#[test]
fn logd_portal_rpc_enforces_write_gen_freeze_and_gos1_tail_roundtrip() {
    let mut svc = Box::new(LogDaemonService::ZERO);
    let mut payload = [0u8; 4096];

    // 1. PING before activation succeeds with active_write_gen == 0.
    let ping = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 1,
        op_code: DAEMON_OP_PING,
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&ping, &mut payload, 10);
    assert_eq!(rep.validate(DAEMON_SERVICE_LOGD), Ok(()));
    assert_eq!(rep.status, 0);
    assert_eq!(rep.write_gen, 0);
    assert_eq!(rep.state_flags, 0);

    // 2. Write before ACTIVATE_GEN rejected with InvalidGeneration.
    let ev = sample_gos1_exec(
        0x0010_0007,
        0,
        TraceEventKind::ConsoleReplaceBegin,
        DiagSiteId::R1ConsoleReplaceBegin,
    );
    let w = ev.to_words();
    let hdr_pack = u64::from(TelemetryOriginId::SysGovernance as u8)
        | (u64::from(GOS1_PLANE_EXEC) << 8)
        | (1u64 << 16)
        | (1u64 << 32);
    let pre_write = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 2,
        write_gen: 1,
        op_code: LOGD_OP_RECORD_GOS1,
        args: [hdr_pack, 12, w[0], w[1], w[2], w[3], w[4], 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&pre_write, &mut payload, 12);
    assert_eq!(rep.status, KernelErrorCode::InvalidGeneration.as_u16());
    assert_eq!(svc.intake.rejected_stale_gen, 1);

    // 3. ACTIVATE_GEN(2) activates daemon; non-monotonic ACTIVATE_GEN(2) rejected.
    let act = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 3,
        write_gen: 2,
        op_code: DAEMON_OP_ACTIVATE_GEN,
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&act, &mut payload, 20);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.write_gen, 2);
    assert_eq!(rep.state_flags, DAEMON_STATE_ACTIVE);
    let rep_dup = svc.handle_portal_call(&act, &mut payload, 21);
    assert_eq!(rep_dup.status, KernelErrorCode::InvalidGeneration.as_u16());

    // 4. Stale gen=1 write rejected; gen=2 GOS1 (register + payload CRC32C) + DAG + DUAL_TIER succeed.
    let rep_stale = svc.handle_portal_call(&pre_write, &mut payload, 22);
    assert_eq!(
        rep_stale.status,
        KernelErrorCode::InvalidGeneration.as_u16()
    );

    let ok_trace = DaemonCallFrame {
        write_gen: 2,
        req_seq: 4,
        ..pre_write
    }
    .seal();
    let rep = svc.handle_portal_call(&ok_trace, &mut payload, 25);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 1);
    assert_eq!(LogDaemonDigest::from_le_bytes(&rep.digest).trace_total, 1);

    // Also test full 60-byte CRC32C-sealed GOS1 payload path.
    let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
    let frame_in = Gos1Frame {
        header: Gos1Header::new(
            Gos1Kind::ExecEvent,
            GOS1_PLANE_EXEC,
            TelemetryOriginId::SysGovernance as u8,
            26,
            1,
            1,
        ),
        payload: Gos1Payload::ExecEvent(sample_gos1_exec(
            0x0010_0008,
            0x0010_0007,
            TraceEventKind::ConsoleReplaceDone,
            DiagSiteId::R1ConsoleReplaceDone,
        )),
    };
    let wn = encode_gos1_frame(&frame_in, &mut wire).unwrap_or(0);
    assert_eq!(wn, GOS1_MAX_FRAME_BYTES);
    payload[..wn].copy_from_slice(&wire[..wn]);
    let pay_call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 40,
        write_gen: 2,
        op_code: LOGD_OP_RECORD_GOS1,
        payload_len: wn as u32,
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&pay_call, &mut payload, 26);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 2);

    let dag_call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 5,
        write_gen: 2,
        op_code: LOGD_OP_RECORD_OP_DAG,
        args: [
            1u64 | ((OpDagKind::ProcSpawn as u64) << 8)
                | ((OpDagEdge::Completed as u64) << 16)
                | (100u64 << 24),
            0x0601,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&dag_call, &mut payload, 26);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 1);

    let tier_call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 6,
        write_gen: 2,
        op_code: LOGD_OP_RECORD_DUAL_TIER,
        args: [
            (LogSeverity::Warn as u64) | (5u64 << 16) | (44u64 << 32),
            0xABCD,
            100,
            0x8000,
            0,
            0,
            0,
            0,
        ],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&tier_call, &mut payload, 27);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 1);

    // 5. QUERY_DIGEST_AND_TAIL enforces explicit LOGD_FLAG_CAP_READ separation and returns GOS1 tail.
    let q_no_cap = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 69,
        write_gen: 2,
        op_code: LOGD_OP_QUERY_DIGEST_AND_TAIL,
        args: [8, 0, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(
        svc.handle_portal_call(&q_no_cap, &mut payload, 28).status,
        KernelErrorCode::PermissionDenied.as_u16()
    );
    let q_export_only = DaemonCallFrame {
        flags: os_abi::LOGD_FLAG_CAP_EXPORT,
        req_seq: 70,
        ..q_no_cap
    }
    .seal();
    assert_eq!(
        svc.handle_portal_call(&q_export_only, &mut payload, 28)
            .status,
        KernelErrorCode::PermissionDenied.as_u16()
    );
    let q_call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        flags: os_abi::LOGD_FLAG_CAP_READ,
        req_seq: 7,
        write_gen: 2,
        op_code: LOGD_OP_QUERY_DIGEST_AND_TAIL,
        args: [8, 0, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&q_call, &mut payload, 28);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 2);
    assert_eq!(rep.payload_len, (2 * GOS1_MAX_FRAME_BYTES) as u32);
    match scan_next_gos1(&payload[GOS1_MAX_FRAME_BYTES..2 * GOS1_MAX_FRAME_BYTES]) {
        Gos1ScanStep::Frame {
            frame:
                Gos1Frame {
                    payload: Gos1Payload::ExecEvent(decoded),
                    ..
                },
            skipped_corrupt: 0,
            ..
        } => {
            assert_eq!(decoded.seq, 2);
            assert_eq!(decoded.parent_seq, 1);
            assert_eq!(decoded.site_id, DiagSiteId::R1ConsoleReplaceDone as u16);
        }
        other => assert_eq!(format!("{other:?}"), "expected valid GOS1 frame"),
    }
    let d = LogDaemonDigest::from_le_bytes(&rep.digest);
    assert_eq!(d.trace_total, 2);
    assert_eq!(d.dag_total, 1);
    assert_eq!(d.anomaly_count, 1);

    // 6. FREEZE_AND_DRAIN blocks new writes (Suspended) while vault encoding still works.
    let frz = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 8,
        write_gen: 2,
        op_code: DAEMON_OP_FREEZE_AND_DRAIN,
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&frz, &mut payload, 30);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.state_flags, DAEMON_STATE_FROZEN);

    let rep_blocked = svc.handle_portal_call(&ok_trace, &mut payload, 31);
    assert_eq!(rep_blocked.status, KernelErrorCode::Suspended.as_u16());

    for vault_id in [DIAG_LOG_VAULT_OBJ_ID, DIAG_DAG_VAULT_OBJ_ID] {
        // Read-only caller MUST be denied export privilege (Read vs Export split).
        let vcall_ro = DaemonCallFrame {
            service_kind: DAEMON_SERVICE_LOGD,
            flags: os_abi::LOGD_FLAG_CAP_READ,
            req_seq: 90,
            write_gen: 2,
            op_code: LOGD_OP_ENCODE_VAULTS,
            args: [vault_id, 8, 0, 0, 0, 0, 0, 0],
            ..DaemonCallFrame::empty()
        }
        .seal();
        assert_eq!(
            svc.handle_portal_call(&vcall_ro, &mut payload, 32).status,
            KernelErrorCode::PermissionDenied.as_u16()
        );

        let vcall = DaemonCallFrame {
            service_kind: DAEMON_SERVICE_LOGD,
            flags: os_abi::LOGD_FLAG_CAP_EXPORT,
            req_seq: 9,
            write_gen: 2,
            op_code: LOGD_OP_ENCODE_VAULTS,
            args: [vault_id, 8, 0, 0, 0, 0, 0, 0],
            ..DaemonCallFrame::empty()
        }
        .seal();
        let rep = svc.handle_portal_call(&vcall, &mut payload, 32);
        assert_eq!(rep.status, 0);
        assert!(rep.payload_len > 0);
    }
}

#[test]
fn logd_audit_critical_flag_tracks_monotonic_ack_and_fails_closed_when_frozen() {
    use os_abi::daemon_portal::{
        LOGD_FLAG_AUDIT_CRITICAL, LOGD_FLAG_EMERGENCY_REVOKE, LOGD_OP_SET_DURABILITY_STATE,
    };

    let mut svc = Box::new(LogDaemonService::ZERO);
    let mut payload = [0u8; 4096];

    let act = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 1,
        write_gen: 2,
        op_code: DAEMON_OP_ACTIVATE_GEN,
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(svc.handle_portal_call(&act, &mut payload, 10).status, 0);

    let crit = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        flags: LOGD_FLAG_AUDIT_CRITICAL,
        req_seq: 2,
        write_gen: 2,
        op_code: LOGD_OP_RECORD_DUAL_TIER,
        args: [
            (LogSeverity::Critical as u64) | (5u64 << 16) | (99u64 << 32),
            0xBEEF,
            42,
            0x1000,
            0,
            0,
            0,
            0,
        ],
        ..DaemonCallFrame::empty()
    }
    .seal();
    // Before durable sink is ready, normal protected audit-critical action MUST fail closed!
    let r_unavail = svc.handle_portal_call(&crit, &mut payload, 10);
    assert_eq!(r_unavail.status, KernelErrorCode::Suspended.as_u16());
    assert_eq!(svc.audit.audit_denied_unavailable, 1);

    // Invalid GOS1 payload (ev.seq == 0) with EMERGENCY_REVOKE MUST NOT bump emergency_revoke_accepted!
    let bad_emerg_gos1 = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        flags: LOGD_FLAG_AUDIT_CRITICAL | LOGD_FLAG_EMERGENCY_REVOKE,
        req_seq: 19,
        write_gen: 2,
        op_code: LOGD_OP_RECORD_GOS1,
        args: [
            u64::from(TelemetryOriginId::SysGovernance as u8)
                | (u64::from(GOS1_PLANE_EXEC) << 8)
                | (1u64 << 16)
                | (1u64 << 32),
            10,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(
        svc.handle_portal_call(&bad_emerg_gos1, &mut payload, 10)
            .status,
        KernelErrorCode::InvalidField.as_u16()
    );
    assert_eq!(svc.audit.emergency_revoke_accepted, 0);

    // Truncated > u32::MAX flushed watermark MUST fail closed with InvalidField.
    let bad_dur = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 18,
        write_gen: 2,
        op_code: LOGD_OP_SET_DURABILITY_STATE,
        args: [1, u64::from(u32::MAX) + 1, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(
        svc.handle_portal_call(&bad_dur, &mut payload, 10).status,
        KernelErrorCode::InvalidField.as_u16()
    );

    // Emergency revocation / halt MUST remain unblocked even when durable sink is unavailable!
    let emerg = DaemonCallFrame {
        flags: LOGD_FLAG_AUDIT_CRITICAL | LOGD_FLAG_EMERGENCY_REVOKE,
        req_seq: 20,
        ..crit
    }
    .seal();
    let r_emerg = svc.handle_portal_call(&emerg, &mut payload, 10);
    assert_eq!(r_emerg.status, 0);
    assert_eq!(r_emerg.results[1], 1);
    assert_eq!(svc.audit.emergency_revoke_accepted, 1);

    // Mark durable sink ready and flush prior watermark -> normal audit-critical ACKs proceed.
    let dur_on = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 21,
        write_gen: 2,
        op_code: LOGD_OP_SET_DURABILITY_STATE,
        args: [1, 1, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rd = svc.handle_portal_call(&dur_on, &mut payload, 10);
    assert_eq!(rd.status, 0);
    assert_eq!(rd.results[0], 1);
    assert_eq!(rd.results[2], 0);

    let r1 = svc.handle_portal_call(&crit, &mut payload, 11);
    assert_eq!(r1.status, 0);
    assert_eq!(r1.results[1], 2);

    let r2 = svc.handle_portal_call(
        &DaemonCallFrame { req_seq: 3, ..crit }.seal(),
        &mut payload,
        12,
    );
    assert_eq!(r2.status, 0);
    assert_eq!(r2.results[1], 3);

    // Saturate unflushed audit queue (`LOGD_MAX_UNFLUSHED_AUDIT = 16`): 17th normal record fails closed,
    // while emergency revocation STILL succeeds, and flushing watermark unblocks normal records!
    for seq in 4..18u32 {
        let r = svc.handle_portal_call(
            &DaemonCallFrame {
                req_seq: seq,
                ..crit
            }
            .seal(),
            &mut payload,
            u64::from(seq) + 10,
        );
        assert_eq!(r.status, 0);
    }
    assert_eq!(svc.audit.audit_pending_flush, 16);
    let r_full = svc.handle_portal_call(
        &DaemonCallFrame {
            req_seq: 40,
            ..crit
        }
        .seal(),
        &mut payload,
        50,
    );
    assert_eq!(r_full.status, KernelErrorCode::Suspended.as_u16());
    let r_emerg_bp = svc.handle_portal_call(
        &DaemonCallFrame {
            flags: LOGD_FLAG_AUDIT_CRITICAL | LOGD_FLAG_EMERGENCY_REVOKE,
            req_seq: 41,
            ..crit
        }
        .seal(),
        &mut payload,
        51,
    );
    assert_eq!(r_emerg_bp.status, 0);

    // Advance flushed watermark to current audit_ack_seq -> unblocks normal audit-critical records.
    let ack_now = svc.audit.audit_ack_seq;
    let flush_ack = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 42,
        write_gen: 2,
        op_code: LOGD_OP_SET_DURABILITY_STATE,
        args: [1, u64::from(ack_now), 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rf = svc.handle_portal_call(&flush_ack, &mut payload, 52);
    assert_eq!(rf.status, 0);
    assert_eq!(rf.results[2], 0);
    let r_after = svc.handle_portal_call(
        &DaemonCallFrame {
            req_seq: 43,
            ..crit
        }
        .seal(),
        &mut payload,
        53,
    );
    assert_eq!(r_after.status, 0);
    let expected_ack = svc.audit.audit_ack_seq;

    // Once frozen, audit-critical records MUST fail closed with Suspended.
    let frz = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 44,
        write_gen: 2,
        op_code: DAEMON_OP_FREEZE_AND_DRAIN,
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(svc.handle_portal_call(&frz, &mut payload, 54).status, 0);
    let r3 = svc.handle_portal_call(
        &DaemonCallFrame {
            req_seq: 45,
            ..crit
        }
        .seal(),
        &mut payload,
        55,
    );
    assert_eq!(r3.status, KernelErrorCode::Suspended.as_u16());
    assert_eq!(svc.audit.audit_ack_seq, expected_ack);
}
