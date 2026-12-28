//! Contract tests for isolated Ring 1 Causal Trace & Dual-Tier Log Daemon (`os-logd-bin`).

use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_LOGD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, LOGD_OP_ENCODE_VAULTS,
    LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER, LOGD_OP_RECORD_OP_DAG,
    LOGD_OP_RECORD_TRACE_V2,
};
use os_abi::error::KernelErrorCode;
use os_abi::op_dag::{DIAG_DAG_VAULT_OBJ_ID, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID;
use os_abi::trace_log::{TraceEventKind, TraceRecord, TraceRing};
use os_logd_bin::{LogDaemonDigest, LogDaemonService};

#[test]
fn logd_service_roundtrips_trace_v2_op_dag_and_vault_encoding() {
    let mut svc = Box::new(LogDaemonService::ZERO);
    let (seq, words) = svc.record_trace(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        3,
        16,
        0,
        1,
        0,
        0,
        0,
        100,
    );
    assert_eq!(seq, 1);
    assert!(TraceRecord::unpack_v2_words(words).is_some());

    // External TRACE_V2 frame ingests cleanly scoped to (origin_id=10, boot_gen=1).
    let local_p = svc.ingest_trace_v2_from_source(10, 1, words, 105);
    assert_eq!(local_p, Some(2));
    assert_eq!(svc.unresolved_parent_edges, 0);
    assert_eq!(svc.ingest_trace_v2_from_source(10, 1, [0, 0, 0], 106), None);

    // Child from SAME (origin=10, boot=1) referencing src_parent_seq=1 MUST remap to local_seq=2 (NOT local_seq=1).
    let mut remote_ring = os_abi::trace_log::TraceRingBuffer::<8>::ZERO;
    let m_child = TraceRecord::pack_meta(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceDone,
        LogSeverity::Info,
        3,
    );
    let (_, child_words) = remote_ring.record_raw_v2(m_child, 17 << 16, 2, 8, 16, 1, 107);
    let local_c = svc.ingest_trace_v2_from_source(10, 1, child_words, 108);
    assert_eq!(local_c, Some(3));
    assert_eq!(
        svc.trace_ring.get_recent(8, 2).map(|r| r.parent_seq),
        Some(2),
        "same-origin parent must remap to local_seq=2"
    );
    assert_eq!(svc.unresolved_parent_edges, 0);

    // Same child frame arriving from DIFFERENT origin (20, 1) or DIFFERENT boot (10, 2)
    // MUST NOT alias local_seq=1 or local_seq=2: sets parent_seq=0 and increments unresolved_parent_edges.
    assert_eq!(
        svc.ingest_trace_v2_from_source(20, 1, child_words, 109),
        Some(4)
    );
    assert_eq!(
        svc.ingest_trace_v2_from_source(10, 2, child_words, 109),
        Some(5)
    );
    assert_eq!(svc.unresolved_parent_edges, 2);
    assert_eq!(
        svc.trace_ring.get_recent(8, 3).map(|r| r.parent_seq),
        Some(0)
    );
    assert_eq!(
        svc.trace_ring.get_recent(8, 4).map(|r| r.parent_seq),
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
    assert_eq!(digest.trace_total, 5);
    assert_eq!(digest.dag_total, 1);
    assert_eq!(digest.anomaly_count, 1);
    assert_eq!(digest.service_ticks, 1);

    let mut anom_buf = [0u8; 4096];
    let mut dag_buf = [0u8; 4096];
    assert!(svc.encode_anomaly_vault(&mut anom_buf) > 0);
    assert!(svc.encode_dag_vault(8, &mut dag_buf) > 0);
}

#[test]
fn logd_portal_rpc_enforces_write_gen_freeze_and_vault_roundtrip() {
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
    let mut src_ring = os_abi::trace_log::TraceRingBuffer::<8>::ZERO;
    let meta = TraceRecord::pack_meta(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        2,
    );
    let (_, words) = src_ring.record_raw_v2(meta, 100 << 16, 1, 7, 9, 0, 12);
    let pre_write = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 2,
        write_gen: 1,
        op_code: LOGD_OP_RECORD_TRACE_V2,
        args: [
            1u64 | (1u64 << 32),
            words[0],
            words[1],
            words[2],
            0,
            0,
            0,
            0,
        ],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&pre_write, &mut payload, 12);
    assert_eq!(rep.status, KernelErrorCode::InvalidGeneration.as_u16());
    assert_eq!(svc.rejected_stale_gen, 1);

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

    // 4. Stale gen=1 write rejected; gen=2 TRACE_V2 + DAG + DUAL_TIER succeed.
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

    // 5. QUERY_DIGEST_AND_TAIL returns live trace tail and digest.
    let q_call = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 7,
        write_gen: 2,
        op_code: LOGD_OP_QUERY_DIGEST_AND_TAIL,
        args: [8, 0, 0, 0, 0, 0, 0, 0],
        ..DaemonCallFrame::empty()
    }
    .seal();
    let rep = svc.handle_portal_call(&q_call, &mut payload, 28);
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], 1);
    assert_eq!(rep.payload_len, 24);
    let d = LogDaemonDigest::from_le_bytes(&rep.digest);
    assert_eq!(d.trace_total, 1);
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
        let vcall = DaemonCallFrame {
            service_kind: DAEMON_SERVICE_LOGD,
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
    use os_abi::daemon_portal::LOGD_FLAG_AUDIT_CRITICAL;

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
    let r1 = svc.handle_portal_call(&crit, &mut payload, 11);
    assert_eq!(r1.status, 0);
    assert_eq!(r1.results[1], 1);

    let r2 = svc.handle_portal_call(
        &DaemonCallFrame { req_seq: 3, ..crit }.seal(),
        &mut payload,
        12,
    );
    assert_eq!(r2.status, 0);
    assert_eq!(r2.results[1], 2);

    // Once frozen, audit-critical records MUST fail closed with Suspended.
    let frz = DaemonCallFrame {
        service_kind: DAEMON_SERVICE_LOGD,
        req_seq: 4,
        write_gen: 2,
        op_code: DAEMON_OP_FREEZE_AND_DRAIN,
        ..DaemonCallFrame::empty()
    }
    .seal();
    assert_eq!(svc.handle_portal_call(&frz, &mut payload, 13).status, 0);
    let r3 = svc.handle_portal_call(
        &DaemonCallFrame { req_seq: 5, ..crit }.seal(),
        &mut payload,
        14,
    );
    assert_eq!(r3.status, KernelErrorCode::Suspended.as_u16());
    assert_eq!(svc.audit_ack_seq, 2);
}
