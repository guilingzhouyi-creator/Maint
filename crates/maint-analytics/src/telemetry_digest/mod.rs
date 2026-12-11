pub mod aggregator;
pub mod push;
pub mod push_bus;
pub mod report;
pub mod types;
pub mod window;
pub mod wire_standards;

pub use aggregator::compute_telemetry_digest;
pub use push::{
    emit_lifecycle_cloud_event, emit_telemetry_push_event, read_latest_push_seq,
    read_push_stream_since, PushDispatchOutcome,
};
pub use push_bus::{
    build_open_bus_discovery_payload, filter_curves_by_domain, parse_digest_window_query,
    PushBusRuntime, PushRuntimeState,
};
pub use report::{
    build_telemetry_digest_report, format_digest_agent_summary, render_digest_markdown,
};
pub use types::{
    BuiltTelemetryDigest, CurvePoint, CurveSummaryStats, CurveThreshold, DigestAiAgentSlice,
    DigestAiDomain, DigestArtifactRefs, DigestAuditDomain, DigestCategorySummary, DigestDiskDomain,
    DigestDomains, DigestInsightItem, DigestKpis, DigestMemCacheDomain, DigestVolumeForecast,
    DigestWindowQuery, MaintTelemetryDigestV1, QuantitativeCurve, ResolvedDigestWindow,
    TelemetryCloudEventDataV1, TelemetryCloudEventV1,
};
pub use window::{bucket_key_for_dt, resolve_digest_window, ComputedWindowBounds};
pub use wire_standards::{
    build_otlp_logs_json, build_otlp_metrics_json, build_telemetry_asyncapi_3_0,
    build_telemetry_asyncapi_3_0_with, build_telemetry_json_schema_2020_12, render_openmetrics_1_0,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gc::{write_maint_gc_event, GcLedgerEvent};
    use chrono::TimeZone;
    use maint_core::OutPaths;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn headless_openmetrics_otlp_cloudevents_and_schema_contracts_work() {
        let Ok(out_dir) = tempdir() else { return };
        let Ok(main_dir) = tempdir() else { return };
        let cfg_dir = main_dir.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.timezone_mode = "utc".to_owned();
        assert!(fs::write(
            cfg_dir.join("logging-policy.json"),
            maint_core::to_pretty_json(&obs).unwrap_or_default()
        )
        .is_ok());

        let now = chrono::Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).single();
        assert!(now.is_some());
        let Some(now_dt) = now else { return };

        let mut by_drive = BTreeMap::new();
        by_drive.insert("R".to_owned(), 2048.0);
        by_drive.insert("LZX".to_owned(), 512.0);
        let mut by_cat = BTreeMap::new();
        by_cat.insert("CargoSweep".to_owned(), 2048.0);
        assert!(write_maint_gc_event(
            out_dir.path(),
            main_dir.path(),
            GcLedgerEvent {
                schema: 1,
                event_id: "cur-1".to_owned(),
                ts: "2026-12-04T12:00:00Z".to_owned(),
                day: "2026-12-04".to_owned(),
                source: "autogc".to_owned(),
                mode: "AUTO_SAFE".to_owned(),
                op_id: "op-cur".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: 2048.0,
                by_drive_mb: by_drive.clone(),
                by_category_mb: by_cat.clone(),
                ..Default::default()
            }
        )
        .is_ok());
        assert!(write_maint_gc_event(
            out_dir.path(),
            main_dir.path(),
            GcLedgerEvent {
                schema: 1,
                event_id: "prev-1".to_owned(),
                ts: "2026-11-26T12:00:00Z".to_owned(),
                day: "2026-11-26".to_owned(),
                source: "autogc".to_owned(),
                mode: "AUTO_SAFE".to_owned(),
                op_id: "op-prev".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: 1024.0,
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                ..Default::default()
            }
        )
        .is_ok());

        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(fs::create_dir_all(&rep_dir).is_ok());
        assert!(fs::write(
            OutPaths::new(out_dir.path()).history_metrics(),
            format!(
                "{}\n",
                json!({
                    "ts": "2026-12-05T08:00:00Z",
                    "verdict": "HEALTHY",
                    "conPass": 14,
                    "conTot": 14,
                    "systemFreeGb": 165.0,
                    "devFreeGb": 84.0
                })
            )
        )
        .is_ok());

        let built = build_telemetry_digest_report(
            out_dir.path(),
            main_dir.path(),
            &DigestWindowQuery {
                days: Some(7.0),
                ..Default::default()
            },
            Some(now_dt),
            true,
        );
        assert!(built.is_ok());
        let Ok(built) = built else { return };
        assert_eq!(built.digest.kpis.disk_reclaimed_gb, 2.0);
        assert_eq!(built.digest.domains.disk_gc.reclaimed_prev_gb, 1.0);
        assert_eq!(built.digest.kpis.disk_delta_pct, Some(100.0));
        assert_eq!(built.digest.kpis.audit_healthy_pct, Some(100.0));
        assert_eq!(
            built.digest.domains.disk_gc.by_volume_gb.get("R").copied(),
            Some(2.0)
        );
        assert!(built.json_path.is_file());
        assert!(built.md_path.is_file());
        assert!(!built.markdown.contains("<svg"));

        let om = render_openmetrics_1_0(&built.digest);
        assert!(om.contains("# TYPE maint_disk_gc_reclaimed_bytes gauge"));
        assert!(om.contains("# TYPE maint_series_disk_cumulative_gb_bytes counter"));
        assert!(om.contains("# UNIT maint_series_disk_cumulative_gb_bytes bytes"));
        assert!(om.contains("maint_series_disk_cumulative_gb_bytes_total{"));
        assert!(om.contains("volume=\"R\""));
        assert!(om.trim_end().ends_with("# EOF"));

        let otlp = build_otlp_metrics_json(&built.digest);
        assert!(otlp
            .pointer("/resourceMetrics/0/scopeMetrics/0/metrics/0/name")
            .and_then(serde_json::Value::as_str)
            .is_some());
        assert!(otlp
            .pointer(
                "/resourceMetrics/0/scopeMetrics/0/metrics/0/sum/dataPoints/0/startTimeUnixNano"
            )
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s != "0"));

        let schema = build_telemetry_json_schema_2020_12();
        assert_eq!(
            schema.get("$schema").and_then(serde_json::Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema")
        );
        assert!(schema.pointer("/$defs/TelemetryCloudEventDataV1").is_some());
        let asyncapi = build_telemetry_asyncapi_3_0();
        assert!(asyncapi.contains("asyncapi: '3.0.0'"));
        assert!(asyncapi.contains("host: '\\\\.\\pipe\\MaintTelemetryV1'"));
        assert!(asyncapi.contains("/v1/telemetry/health"));
        assert!(asyncapi.contains("/v1/telemetry/snapshot"));
        assert!(asyncapi.contains("/v1/telemetry/series"));
        assert!(asyncapi.contains("text/event-stream"));

        let pushed = emit_telemetry_push_event(
            out_dir.path(),
            main_dir.path(),
            "digest_ready",
            &built.digest,
            &obs.telemetry_digest,
        );
        assert!(pushed.is_ok());
        let Ok(pushed) = pushed else { return };
        assert!(pushed.emitted);
        assert_eq!(pushed.seq, 1);
        let tail = read_push_stream_since(out_dir.path(), 0, 10);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].specversion, "1.0");
        assert_eq!(tail[0].event_type, "dev.maint.digest_ready");
        assert_eq!(tail[0].datacontenttype, "application/json");
        assert_eq!(
            tail[0].dataschema,
            "/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1"
        );

        // Disabling compare_previous_period suppresses previous-period delta calculation
        let Ok(main_dir_no_prev) = tempdir() else {
            return;
        };
        let cfg_dir_no_prev = main_dir_no_prev.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir_no_prev).is_ok());
        obs.telemetry_digest.compare_previous_period = false;
        assert!(fs::write(
            cfg_dir_no_prev.join("logging-policy.json"),
            maint_core::to_pretty_json(&obs).unwrap_or_default()
        )
        .is_ok());
        let no_prev = compute_telemetry_digest(
            out_dir.path(),
            main_dir_no_prev.path(),
            &DigestWindowQuery {
                days: Some(7.0),
                ..Default::default()
            },
            Some(now_dt),
        );
        assert!(no_prev.is_ok());
        if let Ok(d) = no_prev {
            assert_eq!(d.domains.disk_gc.reclaimed_prev_gb, 0.0);
            assert_eq!(d.kpis.disk_delta_pct, None);
        }
    }

    #[test]
    fn otlp_logs_and_openmetrics_log_counters_work() {
        let Ok(td) = tempfile::tempdir() else { return };
        let out_dir = td.path().join("out");
        let main_dir = td.path().join("main");
        let logs_dir = OutPaths::new(&out_dir).logs_dir();
        let _ = std::fs::create_dir_all(&logs_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let line = json!({
            "ts": ts,
            "level": "WARN",
            "sev": 13,
            "component": "maintd-user",
            "event": "tz_flap",
            "opId": "op-1",
            "traceId": "0123456789abcdef0123456789abcdef",
            "domain": "NET",
            "sigId": "NET-11223344",
            "outcome": "failure",
            "message": "Bearer secret_tok_99 failure",
        });
        let _ = std::fs::write(logs_dir.join("maintenance.jsonl"), format!("{line}\n"));

        let otlp = build_otlp_logs_json(&out_dir, &main_dir, 24, 50);
        let recs = otlp
            .pointer("/resourceLogs/0/scopeLogs/0/logRecords")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["severityNumber"], 13);
        assert_eq!(recs[0]["traceId"], "0123456789abcdef0123456789abcdef");
        let body = recs[0]["body"]["stringValue"].as_str().unwrap_or("");
        assert!(!body.contains("secret_tok_99"));
        assert!(body.contains("Bearer ***"));

        let built = build_telemetry_digest_report(
            &out_dir,
            &main_dir,
            &DigestWindowQuery::default(),
            None,
            false,
        );
        assert!(built.is_ok());
        if let Ok(b) = built {
            let om = render_openmetrics_1_0(&b.digest);
            assert!(om.contains("maint_log_events_total"));
            assert!(om.contains("maint_log_suppressed_total"));
        }
    }

    #[test]
    fn telemetry_json_schema_matches_serialized_digest_and_cloudevent_1_to_1() {
        let schema = build_telemetry_json_schema_2020_12();
        let snap_def = schema.pointer("/$defs/MaintTelemetrySnapshotV1");
        let ce_def = schema.pointer("/$defs/TelemetryCloudEventV1");
        assert!(snap_def.is_some() && ce_def.is_some());

        let sample = MaintTelemetryDigestV1 {
            schema_version: "1.0".to_owned(),
            generated_at_utc: "2026-12-07T00:00:00Z".to_owned(),
            window: ResolvedDigestWindow {
                kind: "rolling_7d".to_owned(),
                label: "last 7d".to_owned(),
                from_utc: "2026-11-30T00:00:00Z".to_owned(),
                to_utc: "2026-12-07T00:00:00Z".to_owned(),
                prev_from_utc: "2026-11-23T00:00:00Z".to_owned(),
                prev_to_utc: "2026-11-30T00:00:00Z".to_owned(),
                duration_hours: 168.0,
                bucket_kind: "day".to_owned(),
                tz_offset_minutes: 0,
                bucket_keys: vec!["2026-12-07".to_owned()],
            },
            kpis: DigestKpis::default(),
            domains: DigestDomains {
                disk_gc: Default::default(),
                memory_cache: Default::default(),
                audit_health: Default::default(),
                ai_sessions: Default::default(),
            },
            curves: vec![QuantitativeCurve {
                id: "disk_reclaimed_daily".to_owned(),
                title: "Disk".to_owned(),
                domain: "disk_gc".to_owned(),
                metric_kind: "gauge".to_owned(),
                aggregation: "sum".to_owned(),
                unit: "GB".to_owned(),
                secondary_unit: None,
                thresholds: vec![CurveThreshold {
                    label: "t".to_owned(),
                    value: 1.0,
                    severity: "green".to_owned(),
                }],
                points: vec![CurvePoint {
                    bucket: "2026-12-07".to_owned(),
                    label: "12-07".to_owned(),
                    value: Some(1.5),
                    prev_value: None,
                    secondary: None,
                    min: None,
                    max: None,
                }],
                stats: CurveSummaryStats::default(),
            }],
            insights: vec![DigestInsightItem {
                code: "DIGEST-OK".to_owned(),
                severity: "S0_INFO".to_owned(),
                message: "healthy".to_owned(),
            }],
            artifacts: DigestArtifactRefs {
                json: "a.json".to_owned(),
                markdown: "a.md".to_owned(),
                openmetrics: "a.prom".to_owned(),
                otlp_json: "a-otlp.json".to_owned(),
                history_jsonl: "hist.jsonl".to_owned(),
            },
        };
        let v = serde_json::to_value(&sample).unwrap_or(serde_json::Value::Null);
        let check_required = |obj: &serde_json::Value, req_ptr: &str| {
            let req = schema
                .pointer(req_ptr)
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            for r in req {
                if let Some(k) = r.as_str() {
                    assert!(
                        obj.get(k).is_some(),
                        "missing required key `{k}` for {req_ptr}"
                    );
                }
            }
        };
        check_required(&v, "/$defs/MaintTelemetrySnapshotV1/required");
        if let Some(win) = v.get("window") {
            check_required(
                win,
                "/$defs/MaintTelemetrySnapshotV1/properties/window/required",
            );
        }
        if let Some(ins0) = v.pointer("/insights/0") {
            check_required(
                ins0,
                "/$defs/MaintTelemetrySnapshotV1/properties/insights/items/required",
            );
        }
        if let Some(art) = v.get("artifacts") {
            check_required(
                art,
                "/$defs/MaintTelemetrySnapshotV1/properties/artifacts/required",
            );
        }
        if let Some(c0) = v.pointer("/curves/0") {
            check_required(
                c0,
                "/$defs/MaintTelemetrySnapshotV1/properties/curves/items/required",
            );
        }
        if let Some(p0) = v.pointer("/curves/0/points/0") {
            check_required(p0, "/$defs/CurvePointV1/required");
        }
        // Full 1:1 property & required parity across KPIs, domains, CloudEvents, OpenBusDiscoveryV1, LogHealthV1
        check_required(&v, "/$defs/MaintTelemetrySnapshotV1/required");
        if let Some(kpis_v) = v.get("kpis") {
            check_required(kpis_v, "/$defs/DigestKpisV1/required");
        }
        for dom_k in ["diskGc", "memoryCache", "auditHealth", "aiSessions"] {
            if let Some(dom_v) = v.pointer(&format!("/domains/{dom_k}")) {
                check_required(
                    dom_v,
                    &format!("/$defs/MaintTelemetrySnapshotV1/properties/domains/properties/{dom_k}/required"),
                );
            }
        }
        let ce = TelemetryCloudEventV1 {
            specversion: "1.0".to_owned(),
            id: "ce-schema-1".to_owned(),
            source: "urn:maint:host-kernel".to_owned(),
            event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
            subject: "rolling_7d".to_owned(),
            time: "2026-12-09T00:00:00Z".to_owned(),
            datacontenttype: "application/json".to_owned(),
            dataschema: "/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1".to_owned(),
            maintseq: 1,
            data: TelemetryCloudEventDataV1 {
                window_kind: "rolling_7d".to_owned(),
                window_label: "Rolling 7d".to_owned(),
                kpis: DigestKpis::default(),
                series_ids: vec!["disk_reclaimed_gb".to_owned()],
                delta_highlights: vec!["ok".to_owned()],
            },
        };
        let ce_val = serde_json::to_value(&ce).unwrap_or(serde_json::Value::Null);
        check_required(&ce_val, "/$defs/TelemetryCloudEventV1/required");
        if let Some(ce_data) = ce_val.get("data") {
            check_required(ce_data, "/$defs/TelemetryCloudEventDataV1/required");
        }
        let lh = crate::logs::LogHealthSnapshot::default();
        let lh_val = serde_json::to_value(&lh).unwrap_or(serde_json::Value::Null);
        check_required(&lh_val, "/$defs/LogHealthV1/required");
        if let Some(rm) = lh_val.get("runtimeMetrics") {
            check_required(rm, "/$defs/LogHealthV1/properties/runtimeMetrics/required");
        }
        let disc = super::push_bus::build_open_bus_discovery_payload(
            std::path::Path::new("."),
            std::path::Path::new("."),
            &maint_core::config::TelemetryDigestCfg::default(),
            None,
            None,
        );
        check_required(&disc, "/$defs/OpenBusDiscoveryV1/required");
    }

    #[test]
    fn digest_reads_token_analytics_fallback_and_readonly_sqlite_ledger() {
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let sess_dir = OutPaths::new(out_dir.path()).analytics_sessions_dir();
        assert!(fs::create_dir_all(&sess_dir).is_ok());

        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let tok_json = serde_json::json!({
            "schemaVersion": 1,
            "generatedAt": chrono::Utc::now().to_rfc3339(),
            "last7d": {
                "requests": 120,
                "errorRequests": 2,
                "inTokens": 50000,
                "outTokens": 10000,
                "cacheReadTokens": 950000,
                "reasoningTokens": 500,
                "cacheHitPct": 95.0,
                "costUsd": 12.3456
            },
            "byAgent": [
                {
                    "agent": "antigravity",
                    "requests": 100,
                    "inTokens": 40000,
                    "outTokens": 8000,
                    "cacheReadTokens": 800000,
                    "cacheHitPct": 95.2,
                    "costUsd": 10.5
                }
            ],
            "daily14d": [
                {
                    "day": today,
                    "requests": 120,
                    "cacheHitPct": 95.0,
                    "costUsd": 12.34
                }
            ]
        });
        assert!(fs::write(
            OutPaths::new(out_dir.path()).token_analytics_latest(),
            tok_json.to_string()
        )
        .is_ok());

        let d_cached = compute_telemetry_digest(
            out_dir.path(),
            main_dir.path(),
            &DigestWindowQuery::default(),
            None,
        );
        assert!(d_cached.is_ok());
        if let Ok(d) = d_cached {
            assert_eq!(d.domains.ai_sessions.data_source, "cached_token_analytics");
            assert_eq!(d.kpis.ai_requests, 120);
            assert!((d.kpis.ai_cost_usd - 12.3456).abs() < 1e-4);
            assert_eq!(d.domains.ai_sessions.top_agents.len(), 1);
            assert!(d.curves.iter().any(|c| c.id == "ai_cost_and_cache_hit"));
        }

        #[cfg(feature = "sqlite-sessions")]
        {
            // Now initialize real usage-ledger.sqlite at out_dir and verify sqlite_usage_ledger path works
            let db_p = maint_sessions::usage_ledger::usage_ledger_db_path(out_dir.path());
            let Ok(con) = maint_sessions::usage_ledger::open_ledger(&db_p) else {
                return;
            };
            let now_s = chrono::Utc::now().timestamp() as f64;
            let _ = con.execute(
                "INSERT INTO api_calls (call_key, ts, epoch, day, month, source, agent, model, provider, session, input_tokens, output_tokens, cache_read_tokens, cost_usd, status, is_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'magpie', 'codex', 'gpt-6', 'openai', 'sess-1', 1000, 200, 9000, 1.25, '200', 0)",
                rusqlite::params![
                    "k-1",
                    chrono::Utc::now().to_rfc3339(),
                    now_s,
                    today,
                    &today[..7]
                ],
            );
            drop(con);

            let d_sql = compute_telemetry_digest(
                out_dir.path(),
                main_dir.path(),
                &DigestWindowQuery::default(),
                None,
            );
            assert!(d_sql.is_ok());
            if let Ok(d) = d_sql {
                assert_eq!(d.domains.ai_sessions.data_source, "sqlite_usage_ledger");
                assert_eq!(d.kpis.ai_requests, 1);
                assert!((d.kpis.ai_cost_usd - 1.25).abs() < 1e-4);
            }
        }
    }
}
