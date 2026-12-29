//! Precision, ordering and redaction of the bounded Agent log view.
use maint_observe::logs::{LogFilterOpts, get_maint_log_analytics};
use std::fmt::Write as _;

#[test]
fn late_rows_cannot_displace_newer_warnings_or_cluster_metadata() {
    let fixture = tempfile::tempdir();
    assert!(fixture.is_ok());
    let Ok(root) = fixture else { return };
    let dir = root.path().join("logs");
    assert!(std::fs::create_dir(&dir).is_ok());
    let mut input = String::new();
    for ns in (1..=30).rev() {
        assert!(writeln!(input,r#"{{"ts":"2026-12-10T00:00:00.{ns:09}Z","traceId":"test","sigId":"net","component":"agent","event":"probe","opId":"op{ns}","message":"update {ns}","level":"WARN"}}"#).is_ok());
    }
    assert!(std::fs::write(dir.join("maintenance.jsonl"), input).is_ok());
    let opts = LogFilterOpts {
        trace_id: "test".into(),
        ..Default::default()
    };
    let result = get_maint_log_analytics(Some(root.path()), root.path(), &opts);
    assert!(result.is_ok());
    let Ok(report) = result else { return };
    assert_eq!(report.total_matched_events, 30);
    assert_eq!(report.recent_warn_errors.len(), 25);
    for (index, row) in report.recent_warn_errors.iter().enumerate() {
        let ns = 30 - index;
        assert_eq!(row.ts.as_ref(), format!("2026-12-10T00:00:00.{ns:09}Z"));
        assert_eq!(row.op_id.as_ref(), format!("op{ns}"));
    }
    let last = &report.last_by_component["agent"];
    assert_eq!(last.op_id, "op30");
    assert_eq!(last.ts, "2026-12-10T00:00:00.000000030Z");
    assert_eq!(report.op_trace[0].ts.as_ref(), last.ts);
    let cluster = &report.warn_error_clusters[0];
    assert_eq!(cluster.first_ts.as_ref(), "2026-12-10T00:00:00.000000001Z");
    assert_eq!(cluster.last_ts.as_ref(), last.ts);
    assert_eq!(cluster.latest_op_id.as_ref(), "op30");
    assert_eq!(cluster.sample_msg.as_ref(), "update 30");
    assert_eq!(cluster.count, 30);
}

#[test]
fn escaped_json_messages_remain_visible_and_redacted() {
    let fixture = tempfile::tempdir();
    assert!(fixture.is_ok());
    let Ok(root) = fixture else { return };
    let dir = root.path().join("logs");
    assert!(std::fs::create_dir(&dir).is_ok());
    let row = serde_json::json!({"ts":"2026-12-10T00:00:00.001Z","opId":"test","level":"ERROR","component":"core","message":"path=a\\b \"value\" Bearer tok_secret_999"});
    assert!(std::fs::write(dir.join("maintenance.jsonl"), row.to_string()).is_ok());
    let opts = LogFilterOpts {
        op_id: "test".into(),
        ..Default::default()
    };
    let result = get_maint_log_analytics(Some(root.path()), root.path(), &opts);
    assert!(result.is_ok());
    let Ok(report) = result else { return };
    assert_eq!(report.total_matched_events, 1);
    let message = &report.recent_warn_errors[0].message;
    assert!(message.contains("a\\b \"value\""));
    assert!(!message.contains("tok_secret_999"));
    assert!(message.contains("Bearer ***"));
}
