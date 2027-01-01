//! External unit/contract tests for `maint-bus` (zero `#[cfg(test)]` in `src/`).

mod tests {
    use maint_bus::*;
    use maint_core::OutPaths;
    use maint_core::config::TelemetryDigestCfg;
    use maint_observe::telemetry_digest::types::{
        TelemetryCloudEventDataV1, TelemetryCloudEventV1,
    };
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    fn raw_http_roundtrip(host_port: &str, raw_req: &str) -> String {
        let mut sock = match TcpStream::connect(host_port) {
            Ok(s) => s,
            Err(e) => return format!("CONNECT_ERR: {e}"),
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
        if let Err(e) = sock.write_all(raw_req.as_bytes()) {
            return format!("WRITE_ERR: {e}");
        }
        let mut resp = String::new();
        if let Err(e) = sock.read_to_string(&mut resp) {
            return format!("READ_ERR: {e} partial={resp}");
        }
        resp
    }

    fn wait_endpoint(rt: &PushBusRuntime) -> Option<String> {
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                return Some(ep);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    #[test]
    fn parse_digest_window_query_extracts_bucket_tz_and_week_start() {
        let q = parse_digest_window_query(
            "/v1/telemetry/snapshot?window=rolling_14d&bucket=day&tzOffsetMinutes=540&weekStartDay=Mon",
        );
        assert_eq!(q.preset.as_deref(), Some("rolling_14d"));
        assert_eq!(q.bucket.as_deref(), Some("day"));
        assert_eq!(q.tz_offset_minutes, Some(540));
        assert_eq!(q.week_start_day.as_deref(), Some("Mon"));
    }

    #[test]
    fn sse_stream_drains_backlog_beyond_64_events_and_skips_token_when_disabled() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let disabled_cfg = TelemetryDigestCfg {
            enabled: false,
            ..Default::default()
        };
        let _disabled_rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            disabled_cfg,
        );
        assert!(
            !OutPaths::new(out_dir.path())
                .telemetry_push_token_file()
                .exists()
        );

        let stream_p = OutPaths::new(out_dir.path()).telemetry_push_stream_jsonl();
        if let Some(par) = stream_p.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let mut lines = String::new();
        for seq in (1..=75u64).filter(|&n| n != 71) {
            let ev = TelemetryCloudEventV1 {
                specversion: "1.0".to_owned(),
                id: format!("ce-{seq:03}"),
                source: "urn:maint:host-kernel".to_owned(),
                event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
                subject: "rolling_7d".to_owned(),
                time: "2026-12-06T00:00:00Z".to_owned(),
                datacontenttype: "application/json".to_owned(),
                dataschema:
                    "https://maint.local/schemas/telemetry-v1.json#/$defs/TelemetryCloudEventDataV1"
                        .to_owned(),
                maintseq: seq,
                data: TelemetryCloudEventDataV1 {
                    window_kind: "rolling_7d".to_owned(),
                    window_label: "7d".to_owned(),
                    kpis: Default::default(),
                    series_ids: Vec::new(),
                    delta_highlights: Vec::new(),
                },
            };
            if let Ok(js) = serde_json::to_string(&ev) {
                lines.push_str(&js);
                lines.push('\n');
            }
        }
        assert!(std::fs::write(&stream_p, lines).is_ok());

        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        let ep_opt = wait_endpoint(&rt);
        assert!(ep_opt.is_some(), "endpoint did not start");
        let Some(ep) = ep_opt else {
            return;
        };
        let host_port = ep.trim_start_matches("http://");
        for (resume, expected_first) in [("", 1), ("Last-Event-ID: 67\r\n", 68)] {
            let conn = TcpStream::connect(host_port);
            assert!(conn.is_ok());
            let Ok(mut s) = conn else { return };
            assert!(s.set_read_timeout(Some(Duration::from_secs(2))).is_ok());
            assert!(write!(s, "GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n{resume}\r\n").is_ok());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 75\n") {
                    break;
                }
            }
            let ids: Vec<u64> = acc
                .lines()
                .filter_map(|l| l.strip_prefix("id: ")?.parse().ok())
                .collect();
            assert_eq!(
                ids,
                (expected_first..=75)
                    .filter(|n| *n != 71)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                acc.matches("event: dev.maint.telemetry.overrun.v1\n")
                    .count(),
                1
            );
            assert!(acc.contains(r#""expectedSeq":71,"observedSeq":72"#));
        }
    }

    #[test]
    fn sse_http_endpoint_enforces_bearer_auth_and_streams_events() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = true;
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.maybe_refresh_digest(true, maint_core::open_bus::CLOUD_EVENT_DIGEST_READY);

        let ep_opt = wait_endpoint(&rt);
        assert!(ep_opt.is_some(), "endpoint did not start");
        let Some(ep) = ep_opt else {
            return;
        };
        let host_port = ep.trim_start_matches("http://");

        // 1. Unauthorized protected route must fail with 401
        let r1 = raw_http_roundtrip(
            host_port,
            "GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r1.contains("401 Unauthorized"));

        // 2. Unauthenticated /.well-known/* must STILL succeed (200 OK) even when bearer is required
        for wk in [
            "/.well-known/mcp.json",
            "/.well-known/mcp",
            "/.well-known/agent-card.json",
        ] {
            let r_wk = raw_http_roundtrip(
                host_port,
                &format!("GET {wk} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            );
            assert!(r_wk.contains("200 OK"), "{wk} failed with auth on: {r_wk}");
            assert!(r_wk.contains("2026-07-28"));
        }

        // 3. Authorized requests succeed
        let tok_path = OutPaths::new(out_dir.path()).telemetry_push_token_file();
        let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
        let tok = tok.trim();
        let r2 = raw_http_roundtrip(
            host_port,
            &format!(
                "GET /v1/telemetry/snapshot?window=rolling_7d HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            ),
        );
        assert!(r2.contains("200 OK"));
        assert!(r2.contains("storageReclaimedGib"));

        let r3 = raw_http_roundtrip(
            host_port,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            ),
        );
        assert!(r3.contains("application/openmetrics-text"));
        assert!(r3.contains("# EOF"));

        let r4 = raw_http_roundtrip(
            host_port,
            &format!(
                "GET /v1/otlp/metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            ),
        );
        assert!(r4.contains("resourceMetrics"));

        if let Ok(mut s5) = TcpStream::connect(host_port) {
            let _ = s5.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /v1/telemetry/stream?lastEventId=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n"
            );
            let _ = s5.write_all(req.as_bytes());
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s5.read(&mut buf) {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("id: 1\n") {
                    break;
                }
            }
            assert!(acc.contains("text/event-stream"));
            assert!(acc.contains("id: 1\n"));
        }
    }

    #[test]
    fn http_bus_routes_stateless_mcp_headers_cors_and_openapi_contracts() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg_dir = main_dir.path().join("config");
        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(std::fs::create_dir_all(&rep_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.push.enabled = true;
        obs.telemetry_digest.push.sse_enabled = true;
        obs.telemetry_digest.push.sse_port = 0;
        obs.telemetry_digest.push.sse_require_bearer = false;
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(std::fs::write(
            OutPaths::new(out_dir.path()).history_metrics(),
            "{\"ts\":\"2026-12-07T00:00:00Z\",\"verdict\":\"HEALTHY\",\"conPass\":22,\"conTot\":22}\n"
        )
        .is_ok());
        let raw_audit = "{\"ok\":true,\"verdict\":\"HEALTHY\",\"exitCode\":0}\n";
        assert!(
            std::fs::write(OutPaths::new(out_dir.path()).audit_latest_json(), raw_audit).is_ok()
        );

        let rt = PushBusRuntime::start(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            obs.telemetry_digest,
        );
        rt.emit_lifecycle_event(
            "dev.maint.telemetry.audit.completed.v1",
            "Quick",
            vec!["verdict=HEALTHY".to_owned()],
        );
        rt.maybe_refresh_digest(true, "dev.maint.telemetry.digest.ready.v1");

        let endpoint = wait_endpoint(&rt);
        assert!(endpoint.is_some(), "loopback server failed to bind");
        let Some(ep) = endpoint else { return };
        let host_port = ep.trim_start_matches("http://");

        for extra in ["", "Accept: text/event-stream\r\nLast-Event-ID: 1\r\n"] {
            let rejected = raw_http_roundtrip(
                host_port,
                &format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}\r\n"),
            );
            assert!(rejected.starts_with("HTTP/1.1 405 "));
            assert!(rejected.contains("\r\nAllow: POST, OPTIONS\r\n"));
            assert!(!rejected.contains("event: message"));
        }
        let cancel =
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":21}}"#;
        let rejected = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{cancel}",
                cancel.len()
            ),
        );
        assert!(rejected.starts_with("HTTP/1.1 400 "));
        assert!(rejected.ends_with("\r\n\r\n"));

        for (route, needle) in [
            ("/v1/telemetry/discovery", "cloudEventTypes"),
            ("/v1/runtime/daemons", "sysDaemon"),
            ("/v1/runtime/capabilities", "configsPresent"),
            ("/v1/reports/audit-latest", raw_audit),
            ("/v1/reports/memory-file-cache?hours=12", "verdict"),
            ("/v1/reports/storage-reclaim", "summary"),
            ("/v1/reports/digest?hours=24", "kpis"),
            ("/v1/reports/audit-history?limit=5", "HEALTHY"),
            ("/v1/reports/logs?hours=24", "verdict"),
            ("/v1/logs/health", "logHealth"),
            ("/v1/otlp/logs?hours=24&limit=10", "resourceLogs"),
            (
                "/v1/telemetry/series?domain=storage_reclaim",
                "storage_reclaim",
            ),
            ("/v1/telemetry/asyncapi", "asyncapi: '3.1.0'"),
            ("/v1/telemetry/openapi.json", "\"openapi\":\"3.2.1\""),
            ("/v1/streams/logs?hours=24&limit=10", "maint.stream.v1"),
        ] {
            let resp = raw_http_roundtrip(
                host_port,
                &format!(
                    "GET {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\n\r\n"
                ),
            );
            assert!(resp.contains("200 OK"), "route {route} failed: {resp}");
            assert!(resp.contains(needle), "route {route} missing {needle}");
            if !resp.contains("Transfer-Encoding: chunked") {
                assert!(
                    resp.contains("Access-Control-Expose-Headers: MCP-Protocol-Version"),
                    "route {route} missing CORS expose header: {resp}"
                );
            }
        }

        // OpenAPI 3.2 schema checks: non-object text routes, stateless headers, zero Mcp-Session-Id
        let openapi_resp = raw_http_roundtrip(
            host_port,
            "GET /v1/telemetry/openapi.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        let (_, openapi_body) = openapi_resp.split_once("\r\n\r\n").unwrap_or(("", ""));
        let doc: serde_json::Value = serde_json::from_str(openapi_body).unwrap_or_default();
        assert!(doc.pointer("/paths/~1mcp/get").is_none());
        let success = &doc["paths"]["/mcp"]["post"]["responses"]["200"]["content"];
        assert_eq!(
            success["application/json"]["schema"]["$ref"],
            "#/components/schemas/McpJsonRpcResponse"
        );
        assert_eq!(success["text/event-stream"]["itemSchema"]["type"], "object");
        assert!(!openapi_body.contains("Mcp-Session-Id"));
        assert!(!openapi_body.contains("/v1/reports/memcache"));
        assert!(!openapi_body.contains("/v1/reports/gc-trend"));
        assert!(openapi_body.contains("/v1/reports/memory-file-cache"));
        assert!(openapi_body.contains("/v1/reports/storage-reclaim"));
        assert!(openapi_body.contains("/v1/reports/digest"));
        assert!(
            raw_http_roundtrip(
                host_port,
                "GET /v1/reports/memcache HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .contains("404 Not Found")
        );
        assert!(
            raw_http_roundtrip(
                host_port,
                "GET /v1/reports/gc-trend HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            .contains("404 Not Found")
        );
        assert_eq!(
            doc.pointer("/paths/~1metrics/get/responses/200/content/application~1openmetrics-text; version=1.0.0; charset=utf-8/schema/type")
                .and_then(serde_json::Value::as_str),
            Some("string")
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1telemetry~1asyncapi/get/responses/200/content/application~1yaml/schema/type")
                .and_then(serde_json::Value::as_str),
            Some("string")
        );
        assert_eq!(doc.pointer("/paths/~1v1~1telemetry~1stream/get/responses/200/content/text~1event-stream/itemSchema/type")
                .and_then(serde_json::Value::as_str),Some("object"));
        for route in ["/v1/streams/logs", "/v1/streams/audit-history"] {
            let content = &doc["paths"][route]["get"]["responses"]["200"]["content"];
            assert_eq!(
                content["application/x-ndjson"]["itemSchema"]["$ref"],
                "#/components/schemas/MaintStreamFrameV1"
            );
            assert_eq!(
                content["application/json"]["schema"]["$ref"],
                "#/components/schemas/MaintStreamPageReply"
            );
        }
        let frame = &doc["components"]["schemas"]["MaintStreamFrameV1"]["properties"];
        assert_eq!(frame["schema"]["const"], maint_core::STREAM_SCHEMA_V1);
        assert_eq!(
            frame["frame"]["enum"],
            serde_json::json!(["meta", "item", "summary"])
        );
        assert!(openapi_body.contains("MCP-Protocol-Version"));
        assert!(openapi_body.contains("Mcp-Method"));
        assert!(openapi_body.contains("Mcp-Name"));
        assert!(openapi_body.contains("Idempotency-Key"));
        assert!(openapi_body.contains("X-Maint-Audience"));

        // OpenAPI 3.2 cache returns identical Arc<str> pointer across calls
        assert!(std::sync::Arc::ptr_eq(
            &rt.cached_openapi_json(),
            &rt.cached_openapi_json()
        ));

        // Verify POST /mcp stateless header enforcement (-32020, -32022) & server/discover
        let body_list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let missing_hdr = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_list}",
                body_list.len()
            ),
        );
        assert!(
            missing_hdr.contains("-32020"),
            "expected -32020: {missing_hdr}"
        );

        let body_list2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let bad_ver = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2025-11-25\r\nMcp-Method: tools/list\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_list2}",
                body_list2.len()
            ),
        );
        assert!(bad_ver.contains("-32022"), "expected -32022: {bad_ver}");

        assert!(bad_ver.starts_with("HTTP/1.1 400 "));
        let error: serde_json::Value =
            serde_json::from_str(bad_ver.split_once("\r\n\r\n").map_or("", |(_, body)| body))
                .unwrap_or_default();
        assert_eq!(
            error
                .pointer("/error/data/requested")
                .and_then(serde_json::Value::as_str),
            Some("2025-11-25")
        );

        // A supported HTTP header must not hide an unsupported version in the body.
        let version = maint_protocol::SUPPORTED_MCP_VERSIONS[0];
        let bad_meta = serde_json::json!({
            "jsonrpc":"2.0", "id":"meta", "method":"ping",
            "params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"  unsupported  "}}
        })
        .to_string();
        let response = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: {version}\r\nMcp-Method: ping\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_meta}",
                bad_meta.len()
            ),
        );
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        let error: serde_json::Value =
            serde_json::from_str(response.split_once("\r\n\r\n").map_or("", |(_, body)| body))
                .unwrap_or_default();
        assert_eq!(error.get("id"), Some(&serde_json::json!("meta")));
        assert_eq!(
            error.pointer("/error/code"),
            Some(&serde_json::json!(-32022))
        );
        assert_eq!(
            error.pointer("/error/data/requested"),
            Some(&serde_json::json!("unsupported"))
        );
        assert_eq!(
            error.pointer("/error/data/supported"),
            Some(&serde_json::json!([version]))
        );

        // Verify -32021 missing capability enforcement via stateless meta check & CORS OPTIONS
        let meta = maint_protocol::extract_mcp_request_meta(&serde_json::json!({
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }));
        assert_eq!(
            maint_protocol::require_client_capability(&meta, "elicitation.form")
                .err()
                .map(|e| e.0),
            Some(-32021)
        );
        let opts_resp = raw_http_roundtrip(
            host_port,
            "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\n\r\n",
        );
        assert!(opts_resp.contains("204 No Content"));
        assert!(opts_resp.contains("Access-Control-Expose-Headers: MCP-Protocol-Version"));
        assert!(opts_resp.contains("MCP-Protocol-Version, Mcp-Method, Mcp-Name"));

        let body_discover = r#"{"jsonrpc":"2.0","id":21,"method":"server/discover"}"#;
        let discover_resp = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: server/discover\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_discover}",
                body_discover.len()
            ),
        );
        assert!(discover_resp.contains("200 OK") && discover_resp.contains("2026-07-28"));
        assert!(!discover_resp.contains("Mcp-Session-Id"));

        // Verify initialize is rejected with -32601 in stateless MCP 2026-07-28
        let body_init = r#"{"jsonrpc":"2.0","id":22,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#;
        let init_resp = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: initialize\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_init}",
                body_init.len()
            ),
        );
        assert!(
            init_resp.contains("-32601"),
            "expected -32601 on initialize: {init_resp}"
        );

        // DELETE /mcp is no longer allowed in stateless mode (405)
        let del_resp =
            raw_http_roundtrip(host_port, "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(del_resp.contains("405 Method Not Allowed"));

        // Verify Streamable HTTP SSE POST /mcp + compact JSON resources/read + -32004
        let body_prompts = r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#;
        let prompts_sse = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: prompts/list\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_prompts}",
                body_prompts.len()
            ),
        );
        assert!(prompts_sse.contains("text/event-stream"));
        assert!(prompts_sse.contains("Transfer-Encoding: chunked"));
        assert!(prompts_sse.contains("telemetry_health_brief"));
        assert!(prompts_sse.contains("event: message\ndata: "));
        assert!(!prompts_sse.contains("\nid: "));
        assert!(prompts_sse.ends_with("0\r\n\r\n"));

        let body_res = r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"maint://telemetry/push-stream"}}"#;
        let res_ok = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: resources/read\r\nMcp-Name: maint://telemetry/push-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_res}",
                body_res.len()
            ),
        );
        assert!(
            res_ok.contains("200 OK") && res_ok.contains("dev.maint.telemetry.audit.completed.v1")
        );

        for (query, expected) in [
            ("?afterSeq=100&limit=2", r#""text":"""#),
            ("?limit=0", r#""code":-32602"#),
            ("?limit=2&limit=1", r#""code":-32602"#),
        ] {
            let uri = format!("maint://telemetry/push-stream{query}");
            let body = body_res.replace("maint://telemetry/push-stream", &uri);
            let res = raw_http_roundtrip(
                host_port,
                &format!(
                    "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: resources/read\r\nMcp-Name: {uri}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            );
            assert!(res.contains(expected), "{res}");
        }
        let body_missing_res = r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"maint://nonexistent"}}"#;
        let res_404 = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: resources/read\r\nMcp-Name: maint://nonexistent\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_missing_res}",
                body_missing_res.len()
            ),
        );
        assert!(
            res_404.contains("-32004"),
            "expected -32004 for missing resource: {res_404}"
        );

        // Verify DNS-rebinding Host/Origin guards
        let bad_host = raw_http_roundtrip(
            host_port,
            "GET /v1/telemetry/health HTTP/1.1\r\nHost: evil.attacker.local\r\n\r\n",
        );
        assert!(bad_host.contains("403 Forbidden"));
        let bad_origin = raw_http_roundtrip(
            host_port,
            "GET /v1/telemetry/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost.attacker.tld\r\n\r\n",
        );
        assert!(bad_origin.contains("403 Forbidden"));
        assert!(!bad_origin.contains("Access-Control-Allow-Origin"));
    }

    #[test]
    fn unauthenticated_well_known_works_even_when_telemetry_digest_disabled() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg = TelemetryDigestCfg {
            enabled: false,
            push: maint_core::config::DigestPushCfg {
                enabled: true,
                sse_enabled: true,
                sse_port: 0,
                sse_require_bearer: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let rt = PushBusRuntime::start_with_bridge_and_token(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            TelemetryDigestCfg {
                enabled: true,
                push: maint_core::config::DigestPushCfg {
                    enabled: true,
                    sse_enabled: true,
                    sse_port: 0,
                    sse_require_bearer: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
            Some("tok-123".to_owned()),
        );
        rt.maybe_refresh_digest(false, maint_core::open_bus::CLOUD_EVENT_DIGEST_READY);
        let Some(ep) = wait_endpoint(&rt) else { return };
        let host_port = ep.trim_start_matches("http://");

        let mut rt_mut = rt;
        rt_mut.reconcile(&cfg);
        let disabled_cfg = TelemetryDigestCfg {
            enabled: false,
            ..Default::default()
        };
        let (_st, resp, _) = dispatch_open_bus_mcp_in_dirs(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            &disabled_cfg,
            &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"server/discover"}),
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        assert!(resp.pointer("/result/stateless").and_then(|v| v.as_bool()) == Some(true));
        let _ = host_port;
    }

    #[test]
    fn outbound_push_is_fail_closed_and_increments_in_memory_seq_without_disk_reread() {
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };

        struct FailingSerialize;
        impl serde::Serialize for FailingSerialize {
            fn serialize<S: serde::Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("intentional_serialize_failure"))
            }
        }
        assert!(
            serialize_outbound_json(&FailingSerialize).is_err(),
            "serialization error must fail closed rather than emitting empty body"
        );

        let mut bad_ev = TelemetryCloudEventV1 {
            specversion: "1.0".to_owned(),
            id: "ce-1".to_owned(),
            source: "urn:maint:host-kernel".to_owned(),
            event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
            subject: "rolling_7d".to_owned(),
            time: "2026-12-19T00:00:00Z".to_owned(),
            datacontenttype: "application/json".to_owned(),
            dataschema: "/relative/invalid".to_owned(),
            maintseq: 1,
            data: TelemetryCloudEventDataV1 {
                window_kind: "rolling_7d".to_owned(),
                window_label: "7d".to_owned(),
                kpis: Default::default(),
                series_ids: Vec::new(),
                delta_highlights: Vec::new(),
            },
        };
        assert!(
            serialize_outbound_cloud_event(&bad_ev).is_err(),
            "relative dataschema must fail closed"
        );
        bad_ev.dataschema =
            "https://maint.local/schemas/telemetry-v1.json#/$defs/TelemetryCloudEventDataV1"
                .to_owned();
        assert!(serialize_outbound_cloud_event(&bad_ev).is_ok());

        let cfg = TelemetryDigestCfg {
            enabled: true,
            push: maint_core::config::DigestPushCfg {
                enabled: true,
                jsonl_stream_enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let out1 = emit_lifecycle_cloud_event(
            out_dir.path(),
            main_dir.path(),
            maint_core::open_bus::CLOUD_EVENT_AUDIT_COMPLETED,
            "Quick",
            vec!["ok".to_owned()],
            &cfg,
        );
        assert!(out1.is_ok());
        let seq1 = out1.map(|o| o.seq).unwrap_or(0);
        let out2 = emit_lifecycle_cloud_event(
            out_dir.path(),
            main_dir.path(),
            maint_core::open_bus::CLOUD_EVENT_AUDIT_COMPLETED,
            "Quick",
            vec!["ok2".to_owned()],
            &cfg,
        );
        assert!(out2.is_ok());
        let seq2 = out2.map(|o| o.seq).unwrap_or(0);
        assert_eq!(seq2, seq1 + 1);

        // Simulate an external writer appending a higher `maintseq` to push-stream.jsonl.
        let stream_p = maint_core::OutPaths::new(out_dir.path()).telemetry_push_stream_jsonl();
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&stream_p) {
            use std::io::Write as _;
            let mut ext_ev = bad_ev;
            ext_ev.id = "ce-ext-500".to_owned();
            ext_ev.maintseq = seq2 + 500;
            ext_ev.dataschema =
                "https://maint.local/schemas/telemetry-v1.schema.json#/$defs/TelemetryCloudEventDataV1"
                    .to_owned();
            if let Ok(line) = serde_json::to_string(&ext_ev) {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
        let out3 = emit_lifecycle_cloud_event(
            out_dir.path(),
            main_dir.path(),
            maint_core::open_bus::CLOUD_EVENT_AUDIT_COMPLETED,
            "Quick",
            vec!["ok3".to_owned()],
            &cfg,
        );
        assert!(out3.is_ok());
        assert_eq!(out3.map(|o| o.seq).unwrap_or(0), seq2 + 501);
    }

    #[test]
    fn pipe_inbound_command_updates_filter_and_answers_ping() {
        let mut sess = PipeClientSession {
            filter_types: Vec::new(),
            last_seq: 0,
        };
        let pong = handle_pipe_inbound_command(r#"{"op":"ping"}"#, &mut sess, None, 42);
        assert_eq!(pong.len(), 1);
        assert!(pong[0].contains(r#""op":"pong""#));
        assert!(pong[0].contains(r#""latestSeq":42"#));

        let sub = handle_pipe_inbound_command(
            r#"{"op":"subscribe","types":["dev.maint.telemetry.audit.completed.v1"]}"#,
            &mut sess,
            None,
            42,
        );
        assert_eq!(
            sess.filter_types,
            vec!["dev.maint.telemetry.audit.completed.v1"]
        );
        assert_eq!(sub.len(), 1);
        assert!(sub[0].contains(r#""op":"subscribed""#));

        let bad = handle_pipe_inbound_command("not json", &mut sess, None, 42);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].contains(r#""op":"error""#));
        assert!(bad[0].contains("E_INVALID_JSON"));
    }

    #[test]
    fn trusted_hosts_audience_idempotency_and_ops_bridge_enforced_fail_closed() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingBridge {
            calls: AtomicUsize,
        }
        impl McpOpsBridge for CountingBridge {
            fn handle_mcp_request(
                &self,
                call: McpBridgeCall<'_>,
                _sink: Option<&mut dyn maint_core::StreamSink>,
            ) -> McpBridgeReply {
                let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                let id = call
                    .req
                    .get("id")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                McpBridgeReply {
                    response: Some(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "bridgeCalls": n, "opId": call.op_id }
                    })),
                    negotiated_version: maint_protocol::SUPPORTED_MCP_VERSIONS[0],
                }
            }
        }

        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let cfg = TelemetryDigestCfg {
            enabled: true,
            push: maint_core::config::DigestPushCfg {
                enabled: true,
                sse_enabled: true,
                sse_port: 0,
                sse_require_bearer: true,
                trusted_hosts: vec!["peer.example.test".to_owned()],
                require_audience: Some("maint-cloud-debian".to_owned()),
                rate_limit_rps: 50,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        let bridge = Arc::new(CountingBridge {
            calls: AtomicUsize::new(0),
        });
        let rt = PushBusRuntime::start_with_bridge_and_token(
            main_dir.path().to_path_buf(),
            out_dir.path().to_path_buf(),
            cfg,
            Some(Arc::clone(&bridge) as Arc<dyn McpOpsBridge>),
            Some("test-secret-token".to_owned()),
        );

        let Some(ep) = wait_endpoint(&rt) else { return };
        let host_port = ep.trim_start_matches("http://");
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;

        let bad_host = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: evil.attacker.test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(bad_host.contains("403 Forbidden"));
        assert!(bad_host.contains("E_FORBIDDEN_HOST"));

        let no_auth = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test:443\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(no_auth.contains("401 Unauthorized"));
        assert!(no_auth.contains("WWW-Authenticate: Bearer realm=\"maint-mcp\""));

        let bad_aud = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: wrong-aud\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(bad_aud.contains("403 Forbidden"));
        assert!(bad_aud.contains("E_INVALID_AUDIENCE"));

        let ok_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: peer.example.test:443\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: maint-cloud-debian\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/list\r\nIdempotency-Key: idem-001\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let first = raw_http_roundtrip(host_port, &ok_req);
        assert!(first.contains("200 OK"));
        assert!(first.contains(r#""bridgeCalls":1"#));
        for (header, invalid, code) in [
            ("Mcp-Method: tools/list", "Mcp-Method: ping", "-32020"),
            (
                "MCP-Protocol-Version: 2026-07-28",
                "MCP-Protocol-Version: unsupported",
                "-32022",
            ),
        ] {
            let rejected = raw_http_roundtrip(host_port, &ok_req.replace(header, invalid));
            assert!(rejected.starts_with("HTTP/1.1 400 "));
            assert!(rejected.contains(code));
            assert!(!rejected.contains("X-Idempotent-Replay"));
            assert!(!rejected.contains("bridgeCalls"));
        }
        let replay = raw_http_roundtrip(host_port, &ok_req);
        assert!(replay.contains("200 OK"));
        assert!(replay.contains("X-Idempotent-Replay: true"));
        assert!(replay.contains(r#""bridgeCalls":1"#));
        assert_eq!(bridge.calls.load(Ordering::Acquire), 1);

        let body2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let conflict = raw_http_roundtrip(
            host_port,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: peer.example.test\r\nAuthorization: Bearer test-secret-token\r\nX-Maint-Audience: maint-cloud-debian\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/list\r\nIdempotency-Key: idem-001\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body2}",
                body2.len()
            ),
        );
        assert!(conflict.contains("422 Unprocessable Entity"));
        assert!(conflict.contains("E_IDEMPOTENCY_CONFLICT"));
    }
}
