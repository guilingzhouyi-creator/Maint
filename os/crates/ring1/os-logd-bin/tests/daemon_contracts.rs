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

    // External TRACE_V2 frame ingests cleanly; legacy frame returns None.
    assert_eq!(svc.ingest_trace_v2_words(words, 105), Some(2));
    assert_eq!(svc.ingest_trace_v2_words([0, 0, 0], 106), None);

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
    assert_eq!(digest.trace_total, 2);
    assert_eq!(digest.dag_total, 1);
    assert_eq!(digest.anomaly_count, 1);
    assert_eq!(digest.service_ticks, 1);

    let mut anom_buf = [0u8; 4096];
    let mut dag_buf = [0u8; 4096];
    assert!(svc.encode_anomaly_vault(&mut anom_buf) > 0);
    assert!(svc.encode_dag_vault(8, &mut dag_buf) > 0);
}
