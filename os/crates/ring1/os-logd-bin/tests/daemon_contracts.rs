//! Contract tests for isolated Ring 1 Causal Trace & Dual-Tier Log Daemon (`os-logd-bin`).

use os_abi::op_dag::{OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{TraceEventKind, TraceRecord, TraceRing};
use os_logd_bin::LogDaemonService;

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
