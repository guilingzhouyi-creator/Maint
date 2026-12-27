//! Compact read-only `maint://` MCP resource reader for Open Telemetry Bus Streamable HTTP `/mcp`.

use std::sync::Arc;

use maint_core::config::TelemetryDigestCfg;
use maint_core::{OutPaths, redact_text_cow};
use maint_observe::facade::{
    CachedJsonSessionProvider, CapabilitiesInput, TelemetryQueryReq, build_capabilities_payload,
    build_config_domains_payload, query_telemetry_report, read_bounded_json_text,
};
use maint_observe::telemetry_digest::wire_standards::{
    TELEMETRY_JSON_SCHEMA_2020_12_STR, build_otlp_logs_json, build_otlp_metrics_json,
    build_telemetry_asyncapi_3_1, render_openmetrics_1_0_with_push_stats,
};
use maint_observe::telemetry_digest::{
    DigestWindowQuery, MaintTelemetryDigestV1, build_open_bus_discovery_json,
    read_push_stream_since,
};
use maint_protocol::strings::{
    ERROR_CODE_MCP_NOT_FOUND, MIME_APPLICATION_JSON, MIME_APPLICATION_NDJSON,
    MIME_APPLICATION_SCHEMA_JSON, MIME_OPENMETRICS_UTF8, MIME_YAML,
};
use maint_protocol::{build_mcp_protocol_catalog_payload, parse_maint_resource_uri};

use crate::PushRuntimeState;
use crate::outbound_push::push_telemetry_snapshot;
use crate::routes_telemetry::get_or_build_cached_digest;

const MAX_BOUNDED_MCP_RESOURCE_BYTES: usize = maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES;

fn to_compact_json<T: serde::Serialize>(val: &T) -> Result<String, (i64, String)> {
    serde_json::to_string(val).map_err(|e| (-32603, format!("json serialization failed: {e}")))
}

fn read_digest_cached_or_err(
    shared: &PushRuntimeState,
    q: &DigestWindowQuery,
    query_key: &str,
) -> Result<Arc<MaintTelemetryDigestV1>, (i64, String)> {
    get_or_build_cached_digest(shared, q, query_key)
        .map_err(|e| (-32000, redact_text_cow(&e.to_string()).into_owned()))
}

pub(super) fn read_resource(
    uri: &str,
    shared: &PushRuntimeState,
    cfg: &TelemetryDigestCfg,
    live_ep: Option<&str>,
    live_pipe: Option<&str>,
) -> Result<(&'static str, String), (i64, String)> {
    let parsed = parse_maint_resource_uri(uri);
    let main_dir = &shared.main_dir;
    let out_dir = &shared.out_dir;

    match parsed.base {
        "maint://protocol/catalog" => Ok((
            MIME_APPLICATION_JSON,
            to_compact_json(&build_mcp_protocol_catalog_payload("open_bus_t0", false))?,
        )),
        "maint://telemetry/discovery" | "maint://telemetry/endpoints" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            Ok((
                MIME_APPLICATION_JSON,
                build_open_bus_discovery_json(main_dir, out_dir, cfg, live_ep, live_pipe),
            ))
        }
        "maint://telemetry/snapshot" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            let q = DigestWindowQuery {
                preset: parsed.query.get("window").cloned(),
                bucket: parsed.query.get("bucket").cloned(),
                hours: parsed
                    .query
                    .get("hours")
                    .and_then(|s| s.trim().parse::<i64>().ok()),
                ..Default::default()
            };
            let d = read_digest_cached_or_err(shared, &q, uri)?;
            Ok((MIME_APPLICATION_JSON, to_compact_json(d.as_ref())?))
        }
        "maint://telemetry/series" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            let q = DigestWindowQuery {
                preset: parsed.query.get("window").cloned(),
                bucket: parsed.query.get("bucket").cloned(),
                ..Default::default()
            };
            let d = read_digest_cached_or_err(shared, &q, uri)?;
            let dom = parsed.query.get("domain").map(String::as_str);
            let series = crate::filter_curves_by_domain(&d.curves, dom);
            #[derive(serde::Serialize)]
            struct TelemetrySeriesResource<'a, W: serde::Serialize, S: serde::Serialize> {
                ok: bool,
                #[serde(rename = "schemaVersion")]
                schema_version: &'a str,
                window: &'a W,
                series: &'a S,
            }
            Ok((
                MIME_APPLICATION_JSON,
                to_compact_json(&TelemetrySeriesResource {
                    ok: true,
                    schema_version: &d.schema_version,
                    window: &d.window,
                    series: &series,
                })?,
            ))
        }
        "maint://telemetry/openmetrics" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            let d = read_digest_cached_or_err(shared, &DigestWindowQuery::default(), uri)?;
            let push_stats = push_telemetry_snapshot();
            Ok((
                MIME_OPENMETRICS_UTF8,
                render_openmetrics_1_0_with_push_stats(&d, &push_stats),
            ))
        }
        "maint://telemetry/otlp-metrics" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            let d = read_digest_cached_or_err(shared, &DigestWindowQuery::default(), uri)?;
            Ok((
                MIME_APPLICATION_JSON,
                to_compact_json(&build_otlp_metrics_json(&d))?,
            ))
        }
        "maint://telemetry/push-stream" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            let after_seq = parsed
                .query
                .get("afterSeq")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let limit = parsed
                .query
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(64)
                .clamp(1, 500);
            let events = read_push_stream_since(out_dir, after_seq, limit);
            let mut ndjson = String::new();
            for ev in events {
                if let Ok(line) = serde_json::to_string(&ev) {
                    ndjson.push_str(&line);
                    ndjson.push('\n');
                }
            }
            Ok((MIME_APPLICATION_NDJSON, ndjson))
        }
        "maint://telemetry/schema" => {
            if !cfg.enabled || !cfg.schema_discovery_enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "schema_discovery_disabled".to_owned(),
                ));
            }
            Ok((
                MIME_APPLICATION_SCHEMA_JSON,
                TELEMETRY_JSON_SCHEMA_2020_12_STR.to_owned(),
            ))
        }
        "maint://telemetry/asyncapi" => {
            if !cfg.enabled || !cfg.schema_discovery_enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "schema_discovery_disabled".to_owned(),
                ));
            }
            Ok((MIME_YAML, build_telemetry_asyncapi_3_1()))
        }
        "maint://runtime/daemons" => Ok((
            MIME_APPLICATION_JSON,
            to_compact_json(
                &maint_core::platform_ports()
                    .daemon_control
                    .build_daemon_status_payload(main_dir, out_dir),
            )?,
        )),
        "maint://config/capabilities" => Ok((
            MIME_APPLICATION_JSON,
            to_compact_json(&build_capabilities_payload(&CapabilitiesInput {
                main_dir,
                out_dir,
                home_source: "open_bus",
                initialized: true,
                include_open_bus: false,
                include_mcp_snippet: false,
            }))?,
        )),
        "maint://config/domains" => Ok((
            MIME_APPLICATION_JSON,
            to_compact_json(&build_config_domains_payload(main_dir, out_dir))?,
        )),
        "maint://logs/health" => Ok((
            MIME_APPLICATION_JSON,
            to_compact_json(&maint_observe::logs::build_log_health_snapshot(
                Some(out_dir),
                main_dir,
            ))?,
        )),
        "maint://reports/logs" => {
            let hours = parsed
                .query
                .get("hours")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(24);
            let req = TelemetryQueryReq {
                kind: "logs",
                section: "summary",
                domain: parsed.query.get("domain").map(String::as_str),
                level: parsed.query.get("level").map(String::as_str),
                component: parsed.query.get("component").map(String::as_str),
                op_id: parsed.query.get("opId").map(String::as_str),
                trace_id: parsed.query.get("traceId").map(String::as_str),
                hours,
                limit: 50,
                compact: true,
                ..Default::default()
            };
            let ledger = CachedJsonSessionProvider;
            let (payload, _) = query_telemetry_report(main_dir, out_dir, &req, None, &ledger)
                .map_err(|e| (-32000, redact_text_cow(&e.to_string()).into_owned()))?;
            Ok((MIME_APPLICATION_JSON, to_compact_json(&payload)?))
        }
        "maint://reports/audit-latest" => {
            let p = OutPaths::new(out_dir).audit_latest_json();
            let raw = read_bounded_json_text(&p, MAX_BOUNDED_MCP_RESOURCE_BYTES).map_err(|e| {
                (
                    ERROR_CODE_MCP_NOT_FOUND,
                    redact_text_cow(&e.to_string()).into_owned(),
                )
            })?;
            Ok((MIME_APPLICATION_JSON, raw))
        }
        "maint://telemetry/otlp-logs" => {
            if !cfg.enabled {
                return Err((
                    ERROR_CODE_MCP_NOT_FOUND,
                    "telemetry_digest_disabled".to_owned(),
                ));
            }
            Ok((
                MIME_APPLICATION_JSON,
                to_compact_json(&build_otlp_logs_json(out_dir, main_dir, 24, 100))?,
            ))
        }
        _ => Err((
            ERROR_CODE_MCP_NOT_FOUND,
            format!("resource not found: {uri}"),
        )),
    }
}
