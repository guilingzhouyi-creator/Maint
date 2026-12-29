//! Regression tests for rich yet <=120 B AI-Agent-readable MCP `content[0].text` summaries.

use maint_protocol::format_mcp_tool_call_ok;
use serde_json::json;

#[test]
fn mcp_ok_summary_includes_high_signal_audit_and_reclaim_metrics_within_120_bytes() {
    let audit = format_mcp_tool_call_ok(
        json!({
            "schemaVersion": "maint.audit.summary.v1",
            "verdict": "ATTENTION",
            "scope": "Quick",
            "triage": {
                "constraintsPass": 12,
                "constraintsTot": 14,
                "anomalyCounts": { "medium": 2, "high": 0 }
            },
            "drives": {
                "systemFreeGib": 156.57,
                "devFreeGib": 49.40
            }
        }),
        None,
        "2026-12-29T07:00:00Z",
    );
    let txt = audit
        .pointer("/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(txt.len() <= 120, "audit summary >120 B: {txt}");
    assert!(txt.contains("verdict=ATTENTION"), "{txt}");
    assert!(txt.contains("pass=12/14"), "{txt}");
    assert!(txt.contains("anom=2"), "{txt}");
    assert!(txt.contains("dev=49.4G"), "{txt}");
    assert!(txt.contains("sysFree=156.6G"), "{txt}");

    let reclaim = format_mcp_tool_call_ok(
        json!({
            "action": "storage_reclaim",
            "watermark": "GREEN",
            "drives": { "devFreeGib": 50.27 },
            "executedCount": 11,
            "summary": { "totalItems": 31, "safeImmediateGb": 0.0 }
        }),
        None,
        "2026-12-29T07:00:00Z",
    );
    let rtxt = reclaim
        .pointer("/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(rtxt.len() <= 120, "reclaim summary >120 B: {rtxt}");
    assert!(rtxt.contains("wm=GREEN"), "{rtxt}");
    assert!(rtxt.contains("dev=50.3G"), "{rtxt}");
    assert!(rtxt.contains("exec=11"), "{rtxt}");
    assert!(rtxt.contains("items=31"), "{rtxt}");

    let daemons = format_mcp_tool_call_ok(
        json!({
            "sysDaemon": { "mutexAlive": true },
            "userDaemon": { "mutexAlive": true },
            "binaryStale": true
        }),
        None,
        "2026-12-29T07:00:00Z",
    );
    let dtxt = daemons
        .pointer("/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(dtxt.len() <= 120, "daemons summary >120 B: {dtxt}");
    assert!(dtxt.contains("sys=on usr=on stale=1"), "{dtxt}");
}
