use super::json_compact;
use maint_observe::logs::{
    LogFilterOpts, format_logs_agent_summary_value, get_maint_log_analytics,
};
use serde_json::json;
use std::path::Path;

#[cfg(feature = "telemetry-digest")]
use super::read_mcp_resource_bounded;
#[cfg(feature = "telemetry-digest")]
use maint_bus::parse_digest_window_query;
#[cfg(feature = "telemetry-digest")]
use maint_core::config::OutPaths;
#[cfg(feature = "telemetry-digest")]
use maint_core::sync::read_json_no_bom;
#[cfg(feature = "telemetry-digest")]
use maint_observe::telemetry_digest::{
    DigestWindowQuery, build_open_bus_discovery_json, build_otlp_metrics_json,
    build_telemetry_asyncapi_3_1_with, build_telemetry_digest_report, filter_curves_by_domain,
    render_openmetrics_1_0,
};
#[cfg(feature = "telemetry-digest")]
use serde::Serialize;

pub(super) fn read_memory_file_cache_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    let mut hours = 24_i64;
    if let Some((_, qs)) = uri.split_once('?') {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case("hours")
                && let Ok(h) = v.trim().parse::<i64>()
            {
                hours = h.clamp(1, 24 * 30);
            }
        }
    }
    let built = maint_observe::memory_file_cache::build_maint_memory_file_cache_report(
        out_dir, main_dir, hours, None,
    )
    .map_err(|e| (-32000, e.to_string()))?;
    json_compact(
        "memory_file_cache",
        &json!({ "ok": true, "hours": hours, "analytics": built.analytics }),
    )
}

pub(super) fn read_storage_reclaim_resource(
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    let built =
        maint_observe::storage_reclaim::build_maint_storage_reclaim_report(out_dir, main_dir)
            .map_err(|e| (-32000, e.to_string()))?;
    json_compact(
        "storage_reclaim",
        &json!({ "ok": true, "analytics": built.analytics }),
    )
}

pub(super) fn read_logs_report_resource(
    uri: &str,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    let mut hours = 24_i64;
    let mut domain: Option<String> = None;
    let mut level: Option<String> = None;
    let mut component: Option<String> = None;
    let mut op_id = String::new();
    let mut trace_id = String::new();
    let mut source_scope = "all".to_owned();
    let parsed = maint_protocol::parse_maint_resource_uri(uri);
    for (k, v_raw) in &parsed.query {
        let v = v_raw.trim();
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "hours" => {
                if let Ok(h) = v.parse::<i64>() {
                    hours = h.clamp(1, 24 * 365);
                }
            }
            "domain" => domain = Some(v.to_owned()),
            "level" => level = Some(v.to_owned()),
            "component" => component = Some(v.to_owned()),
            "opId" => op_id = v.to_owned(),
            "traceId" => trace_id = v.to_owned(),
            "scope" => source_scope = v.to_owned(),
            _ => {}
        }
    }
    let an = get_maint_log_analytics(
        Some(out_dir),
        main_dir,
        &LogFilterOpts {
            hours,
            levels: level.into_iter().collect(),
            components: component.into_iter().collect(),
            domains: domain.into_iter().collect(),
            op_id: op_id.clone(),
            trace_id,
            include_external: false,
            source_scope: Some(source_scope),
        },
    )
    .map_err(|e| (-32000, e.to_string()))?;
    json_compact("logs report", &format_logs_agent_summary_value(&an, &op_id))
}

#[cfg(feature = "telemetry-digest")]
pub(super) fn read_telemetry_resource(
    uri: &str,
    obs: &maint_core::config::LoggingPolicy,
    main_dir: &Path,
    out_dir: &Path,
) -> std::result::Result<(String, String), (i64, String)> {
    if !obs.telemetry_digest.enabled {
        return Err((
            -32002,
            "telemetryDigest is disabled in logging-policy".to_owned(),
        ));
    }
    if uri.split('?').next() == Some(maint_core::open_bus::URI_TELEMETRY_PUSH_STREAM) {
        return maint_protocol::open_bus_contract::push_resource(uri, |after, limit| {
            maint_observe::telemetry_digest::read_push_resource(out_dir, after, limit)
        })
        .map(|(mime, text)| (mime.to_owned(), text));
    }
    let parsed = maint_protocol::parse_maint_resource_uri(uri);
    let base_uri = parsed.base;
    let query_opt = uri.split_once('?').map(|(_, q)| q);
    match base_uri {
        "maint://telemetry/snapshot" => {
            if let Some(qs) = query_opt {
                let q = parse_digest_window_query(qs);
                let built = build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                    .map_err(|e| (-32000, e.to_string()))?;
                return json_compact("digest", &built.digest);
            }
            let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
            if p.is_file() {
                let txt =
                    read_mcp_resource_bounded(&p, maint_protocol::strings::MIME_APPLICATION_JSON)
                        .map_err(|e| (-32002, e.to_string()))?;
                Ok((
                    maint_protocol::strings::MIME_APPLICATION_JSON.to_owned(),
                    txt,
                ))
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                let _ = crate::persist::persist_telemetry_digest(main_dir, out_dir, &built);
                json_compact("digest", &built.digest)
            }
        }
        "maint://telemetry/series" => {
            let mut domain_filter: Option<String> = None;
            let mut has_window_override = false;
            if let Some(qs) = query_opt {
                for pair in qs.split('&').filter(|s| !s.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let v = v.trim();
                    if v.is_empty() {
                        continue;
                    }
                    if k.eq_ignore_ascii_case("domain") {
                        domain_filter = Some(v.to_owned());
                    } else if k.eq_ignore_ascii_case("window")
                        || k.eq_ignore_ascii_case("bucket")
                        || k.eq_ignore_ascii_case("days")
                    {
                        has_window_override = true;
                    }
                }
            }
            let digest: maint_observe::telemetry_digest::MaintTelemetryDigestV1 =
                if has_window_override {
                    let q = parse_digest_window_query(query_opt.unwrap_or(""));
                    build_telemetry_digest_report(out_dir, main_dir, &q, None, false)
                        .map_err(|e| (-32000, e.to_string()))?
                        .digest
                } else {
                    let p = OutPaths::new(out_dir).telemetry_digest_latest_json();
                    if p.is_file() {
                        read_json_no_bom(&p).map_err(|e| (-32002, e.to_string()))?
                    } else {
                        let built = build_telemetry_digest_report(
                            out_dir,
                            main_dir,
                            &DigestWindowQuery::default(),
                            None,
                            true,
                        )
                        .map_err(|e| (-32000, e.to_string()))?;
                        let _ = crate::persist::persist_telemetry_digest(main_dir, out_dir, &built);
                        built.digest
                    }
                };
            let curves = filter_curves_by_domain(&digest.curves, domain_filter.as_deref());
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct CurvesResourceReply<'a, W: Serialize, K: Serialize, S: Serialize> {
                ok: bool,
                schema_version: &'a str,
                generated_at_utc: &'a str,
                window: &'a W,
                domain_filter: Option<&'a str>,
                kpis: &'a K,
                series: &'a S,
            }
            json_compact(
                "curves",
                &CurvesResourceReply {
                    ok: true,
                    schema_version: &digest.schema_version,
                    generated_at_utc: &digest.generated_at_utc,
                    window: &digest.window,
                    domain_filter: domain_filter.as_deref(),
                    kpis: &digest.kpis,
                    series: &curves,
                },
            )
        }
        "maint://telemetry/openmetrics" => {
            let p = OutPaths::new(out_dir).telemetry_openmetrics_prom();
            let txt = if p.is_file() {
                read_mcp_resource_bounded(&p, maint_protocol::strings::MIME_OPENMETRICS_UTF8)
                    .map_err(|e| (-32002, e.to_string()))?
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                render_openmetrics_1_0(&built.digest)
            };
            Ok((
                maint_protocol::strings::MIME_OPENMETRICS_UTF8.to_owned(),
                txt,
            ))
        }
        "maint://telemetry/otlp-metrics" => {
            let p = OutPaths::new(out_dir).telemetry_otlp_latest_json();
            if p.is_file() {
                let txt =
                    read_mcp_resource_bounded(&p, maint_protocol::strings::MIME_APPLICATION_JSON)
                        .map_err(|e| (-32002, e.to_string()))?;
                Ok((
                    maint_protocol::strings::MIME_APPLICATION_JSON.to_owned(),
                    txt,
                ))
            } else {
                let built = build_telemetry_digest_report(
                    out_dir,
                    main_dir,
                    &DigestWindowQuery::default(),
                    None,
                    true,
                )
                .map_err(|e| (-32000, e.to_string()))?;
                json_compact("otlp", &build_otlp_metrics_json(&built.digest))
            }
        }
        "maint://telemetry/otlp-logs" => json_compact(
            "otlp_logs",
            &maint_observe::telemetry_digest::build_otlp_logs_json(out_dir, main_dir, 24, 100),
        ),
        "maint://telemetry/otlp-traces" => json_compact(
            "otlp_traces",
            &maint_observe::telemetry_digest::build_otlp_traces_json(out_dir, main_dir, 24, 100),
        ),
        "maint://telemetry/schema" => {
            if !obs.telemetry_digest.schema_discovery_enabled {
                return Err((
                    -32002,
                    "telemetry schema discovery is disabled in logging-policy".to_owned(),
                ));
            }
            let txt = maint_observe::telemetry_digest::telemetry_json_schema_2020_12_raw()
                .map(|raw| raw.get().to_owned())
                .unwrap_or_else(|| {
                    maint_observe::telemetry_digest::TELEMETRY_JSON_SCHEMA_2020_12_STR.to_owned()
                });
            Ok(("application/schema+json".to_owned(), txt))
        }
        "maint://telemetry/network" => {
            #[derive(serde::Serialize)]
            #[serde(rename_all = "camelCase")]
            struct NetworkTelemetryResource {
                ok: bool,
                uri: &'static str,
                network_health: maint_core::network_envelope::NetworkProbeEnvelopeSummary,
            }
            let summary =
                maint_core::network_envelope::summarize_network_probe_envelope(out_dir, None, None);
            json_compact(
                "network",
                &NetworkTelemetryResource {
                    ok: true,
                    uri: "maint://telemetry/network",
                    network_health: summary,
                },
            )
        }
        "maint://telemetry/endpoints" | "maint://telemetry/discovery" => {
            let (live_ep, live_pipe) = crate::agent_ops::read_live_telemetry_binding(out_dir);
            let text = if base_uri == "maint://telemetry/endpoints" {
                maint_observe::telemetry_digest::discovery::build_open_bus_endpoints_json(
                    out_dir,
                    &obs.telemetry_digest,
                    live_ep.as_deref(),
                    live_pipe.as_deref(),
                )
                .map_err(|_| (-32603, "endpoint serialization failed".to_owned()))?
            } else {
                build_open_bus_discovery_json(
                    main_dir,
                    out_dir,
                    &obs.telemetry_digest,
                    live_ep.as_deref(),
                    live_pipe.as_deref(),
                )
            };
            Ok((maint_protocol::strings::MIME_APPLICATION_JSON.into(), text))
        }
        "maint://telemetry/asyncapi" => {
            if !obs.telemetry_digest.schema_discovery_enabled {
                return Err((
                    -32002,
                    "telemetry schema discovery is disabled in logging-policy".to_owned(),
                ));
            }
            let (live_ep, live_pipe) = crate::agent_ops::read_live_telemetry_binding(out_dir);
            let eff_host = live_ep.unwrap_or_else(|| {
                format!(
                    "{}:{}",
                    obs.telemetry_digest.push.resolved_bind_addr(),
                    obs.telemetry_digest.push.sse_port
                )
            });
            let eff_pipe = live_pipe
                .as_deref()
                .unwrap_or_else(|| maint_core::config::catalog::default_digest_ipc_endpoint());
            Ok((
                "application/yaml".to_owned(),
                build_telemetry_asyncapi_3_1_with(&eff_host, eff_pipe),
            ))
        }

        _ => Err((-32002, format!("unknown resource URI `{uri}`"))),
    }
}
