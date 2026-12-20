//! Strict stateless MCP `2026-07-28` protocol conformance checks.

use maint_protocol::*;
use serde_json::{Value, json};

#[test]
fn supported_mcp_versions_locks_strictly_to_2026_07_28() {
    assert_eq!(SUPPORTED_MCP_VERSIONS, ["2026-07-28"]);
}

#[test]
fn mcp_http_header_validator_rejects_mismatch_and_legacy_version() {
    assert!(
        validate_mcp_http_headers(
            Some("2026-07-28"),
            Some("server/discover"),
            None,
            "server/discover",
            None,
        )
        .is_ok()
    );

    // Unsupported legacy version MUST fail with -32022.
    let ver_err = validate_mcp_http_headers(
        Some("2024-11-05"),
        Some("server/discover"),
        None,
        "server/discover",
        None,
    );
    assert_eq!(ver_err.err().map(|(code, _)| code), Some(-32022));

    // Method header mismatch MUST fail with -32020.
    let mismatch_err = validate_mcp_http_headers(
        Some("2026-07-28"),
        Some("tools/list"),
        None,
        "server/discover",
        None,
    );
    assert_eq!(mismatch_err.err().map(|(code, _)| code), Some(-32020));

    // Tool name header mismatch MUST fail with -32020.
    assert!(
        validate_mcp_http_headers(
            Some("2026-07-28"),
            Some("tools/call"),
            Some("maint_observe"),
            "tools/call",
            Some("maint_observe"),
        )
        .is_ok()
    );
    let name_err = validate_mcp_http_headers(
        Some("2026-07-28"),
        Some("tools/call"),
        Some("maint_telemetry"),
        "tools/call",
        Some("maint_observe"),
    );
    assert_eq!(name_err.err().map(|(code, _)| code), Some(-32020));
}

#[test]
fn format_mcp_tool_call_ok_deduplicates_text_and_structured_content() {
    let payload = json!({
        "ok": true,
        "healthy": true,
        "passed": 22,
        "total": 22
    });
    let resp = format_mcp_tool_call_ok(payload.clone(), None, "2026-12-20T00:00:00Z");
    let text = resp
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    let structured = resp.get("structuredContent").unwrap_or(&Value::Null);
    assert_eq!(structured, &payload);
    assert!(
        !text.trim_start().starts_with('{'),
        "content[0].text must be a concise 1-line summary, not duplicated JSON: {text}"
    );
    assert!(text.len() <= 120, "summary line too verbose: {text}");
}
