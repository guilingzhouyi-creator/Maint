#![cfg(feature = "telemetry-digest")]
use maint_core::{ExecutionContext, OutPaths, open_bus::CLOUD_EVENT_DIGEST_READY};
use maint_observe::telemetry_digest::{TelemetryCloudEventDataV1, build_cloud_event_envelope};
use maint_ops::mcp::{drain_async_push_notifications, handle_jsonrpc_value_with_ctx};
use serde_json::{Value, json};
use std::{collections::BTreeSet, io::Write, path::Path};

fn seed(dir: &Path, count: u64) -> std::io::Result<()> {
    let file = OutPaths::new(dir).telemetry_push_stream_jsonl();
    std::fs::create_dir_all(file.parent().unwrap_or(dir))?;
    let mut out = std::io::BufWriter::new(std::fs::File::create(file)?);
    for seq in 1..=count {
        let data = TelemetryCloudEventDataV1 {
            window_kind: "1h".into(),
            window_label: "fixture".into(),
            kpis: Default::default(),
            series_ids: vec![],
            delta_highlights: vec!["ok".into()],
        };
        let event =
            build_cloud_event_envelope(seq, CLOUD_EVENT_DIGEST_READY, "fixture", data, None, None)
                .map_err(std::io::Error::other)?;
        serde_json::to_writer(&mut out, &event)?;
        out.write_all(b"\n")?;
    }
    out.flush()
}
fn resource(dir: &Path, query: &str) -> Value {
    let uri = format!("maint://telemetry/push-stream{query}");
    let req = json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":uri,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}});
    handle_jsonrpc_value_with_ctx(
        &req,
        dir,
        dir,
        None,
        None,
        &mut ExecutionContext::batch_readonly(None, None),
    )
    .unwrap_or_default()
}
#[test]
fn async_pages_do_not_skip_backlog() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(t) = tmp else { return };
    let d = t.path();
    assert!(seed(d, 43).is_ok());
    let mut cursor = 0;
    let mut seen = Vec::new();
    let subs = BTreeSet::from(["maint://telemetry/push-stream".to_owned()]);
    for _ in 0..4 {
        let mut buf = Vec::new();
        let page = drain_async_push_notifications(d, &subs, cursor, &mut buf);
        assert!(page.is_ok());
        let Ok((next, count)) = page else { return };
        assert!(count <= maint_core::open_bus::MCP_EVENT_BATCH);
        cursor = next;
        for line in String::from_utf8_lossy(&buf).lines() {
            let row = serde_json::from_str::<Value>(line).unwrap_or_default();
            if let Some(n) = row.pointer("/params/data/seq").and_then(Value::as_u64) {
                seen.push(n);
            }
        }
        assert_eq!(seen.last().copied(), Some(cursor));
    }
    assert_eq!(seen, (1..=43).collect::<Vec<_>>());
}
#[test]
fn strict_stdio_page() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(t) = tmp else { return };
    let d = t.path();
    assert!(seed(d, 9).is_ok());
    let r = resource(d, "?afterSeq=3&limit=2");
    let text = r["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let seq = text
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap_or_default()["maintseq"].as_u64())
        .collect::<Vec<_>>();
    assert_eq!(seq, [Some(4), Some(5)]);
    for q in [
        "?afterSeq=-1",
        "?limit=0",
        "?limit=501",
        "?afterSeq=1&afterSeq=2",
        "?afterSeq=18446744073709551616",
        "?since=1",
        "?limit=1%20",
        "?limit=2&%6cimit=1",
    ] {
        assert_eq!(resource(d, q)["error"]["code"], -32602, "{q}");
    }
}

#[test]
fn gaps_are_reported_before_wake_and_disabled_homes_cannot_read() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(t) = tmp else { return };
    let d = t.path();
    assert!(seed(d, 5).is_ok());
    let path = OutPaths::new(d).telemetry_push_stream_jsonl();
    let raw = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        std::fs::write(
            &path,
            raw.lines().skip(3).collect::<Vec<_>>().join("\n") + "\n"
        )
        .is_ok()
    );
    let mut buf = Vec::new();
    let page = drain_async_push_notifications(d, &BTreeSet::new(), 1, &mut buf);
    assert!(matches!(page, Ok((5, 2))));
    let frames = String::from_utf8_lossy(&buf)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap_or_default())
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["params"]["data"]["expectedSeq"], 2);
    assert_eq!(frames[0]["params"]["data"]["observedSeq"], 4);
    assert_eq!(frames[1]["params"]["data"]["seq"], 4);
    assert!(std::fs::create_dir_all(d.join("config")).is_ok());
    assert!(
        std::fs::write(
            d.join("config/logging-policy.json"),
            r#"{"telemetryDigest":{"enabled":false}}"#
        )
        .is_ok()
    );
    assert!(!maint_ops::mcp::push_notifications_enabled(d));
    assert_eq!(resource(d, "")["error"]["code"], -32002);
}

#[test]
fn byte_budget_cuts_at_record_boundaries() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(t) = tmp else { return };
    let d = t.path();
    assert!(seed(d, 3).is_ok());
    let path = OutPaths::new(d).telemetry_push_stream_jsonl();
    let raw = std::fs::read_to_string(&path).unwrap_or_default();
    let large = raw.replace("fixture", &"a".repeat(400_000));
    assert!(std::fs::write(path, large).is_ok());
    let first = resource(d, "?limit=3");
    let txt = first["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(txt.len() <= maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES);
    assert_eq!(txt.lines().count(), 2);
    assert!(txt.ends_with('\n'));
    let last = resource(d, "?afterSeq=2");
    assert_eq!(
        serde_json::from_str::<Value>(
            last["result"]["contents"][0]["text"]
                .as_str()
                .unwrap_or_default()
        )
        .unwrap_or_default()["maintseq"],
        3
    );
}
