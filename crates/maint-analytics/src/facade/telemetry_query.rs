use maint_core::error::{MaintError, Result};
use maint_core::sync::read_json_no_bom;
use maint_core::{truncate_chars_ellipsis, validate_reports_kind_section, OutPaths};
use serde_json::{json, Value};
use std::io::Read as _;
use std::path::Path;
#[cfg(feature = "telemetry-digest")]
use std::sync::Arc;

#[cfg(feature = "telemetry-digest")]
use crate::telemetry_digest::{
    build_telemetry_digest_report, wire_standards, DigestWindowQuery, MaintTelemetryDigestV1,
};

/// Read a UTF-8 JSON/text artifact bounded cleanly to `max_bytes` (prevents unbounded file slurp).
pub fn read_bounded_json_text(path: &Path, max_bytes: usize) -> Result<String> {
    let mut f = std::fs::File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = f.metadata().map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > max_bytes as u64 {
        return Err(MaintError::InvalidConfig(format!(
            "resource `{}` exceeds bounded read cap ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    let cap = (meta.len() as usize).min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    (&mut f)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > max_bytes {
        return Err(MaintError::InvalidConfig(format!(
            "resource `{}` exceeded bounded read cap ({} bytes)",
            path.display(),
            max_bytes
        )));
    }
    String::from_utf8(buf).map_err(|e| MaintError::InvalidConfig(format!("invalid UTF-8: {e}")))
}

/// Session report query options shared between live SQLite providers and cached JSON fallbacks.
#[derive(Debug, Clone, Default)]
pub struct SessionSectionQuery<'a> {
    pub section: &'a str,
    pub query: Option<&'a str>,
    pub agent: Option<&'a str>,
    pub limit: usize,
}

/// Dynamic trait decoupling read-only `maint_telemetry(kind="sessions")` queries from `rusqlite` in minimal daemons.
pub trait SessionLedgerProvider: Send + Sync {
    fn query_sessions(
        &self,
        main_dir: &Path,
        out_dir: &Path,
        q: &SessionSectionQuery<'_>,
    ) -> Result<Value>;
}

/// Zero-SQLite [`SessionLedgerProvider`] backed by cached `sessions-analytics-latest.json` (used by `maintd-user.exe`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CachedJsonSessionProvider;

impl SessionLedgerProvider for CachedJsonSessionProvider {
    fn query_sessions(
        &self,
        _main_dir: &Path,
        out_dir: &Path,
        q: &SessionSectionQuery<'_>,
    ) -> Result<Value> {
        let p = OutPaths::new(out_dir).sessions_analytics_latest();
        let v = read_json_no_bom::<Value>(&p)?;
        let agents = v.get("agents").cloned().unwrap_or(Value::Null);
        let totals = v.get("totals").cloned().unwrap_or(Value::Null);
        let payload = match q.section {
            "agent" => {
                if let Some(a) = q.agent.map(str::trim).filter(|s| !s.is_empty()) {
                    let filtered: Vec<Value> = agents
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|item| {
                            item.get("agent")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case(a))
                        })
                        .cloned()
                        .collect();
                    json!({ "ok": true, "dataSource": "cached_json", "agent": a, "agents": filtered })
                } else {
                    json!({ "ok": true, "dataSource": "cached_json", "agents": agents })
                }
            }
            "reclaim" => json!({
                "ok": true,
                "dataSource": "cached_json",
                "reclaim": v.get("reclaim").cloned().unwrap_or(Value::Null),
                "totals": totals,
            }),
            "all" => json!({
                "ok": true,
                "dataSource": "cached_json",
                "report": v,
            }),
            _ => json!({
                "ok": true,
                "dataSource": "cached_json",
                "totals": totals,
                "agents": agents,
            }),
        };
        Ok(payload)
    }
}

/// Optional digest cache callback injected by Open Bus `PushRuntimeState::snapshot_cache`.
#[cfg(feature = "telemetry-digest")]
pub type DigestCacheFn<'a> = &'a dyn Fn(&DigestWindowQuery) -> Result<Arc<MaintTelemetryDigestV1>>;
#[cfg(not(feature = "telemetry-digest"))]
pub type DigestCacheFn<'a> = &'a dyn Fn() -> Result<()>;

/// Unified read-only `maint_telemetry` query arguments across CLI, Stdio MCP, Open Bus `/mcp`, and Named Pipe.
#[derive(Debug, Clone, Default)]
pub struct TelemetryQueryReq<'a> {
    pub kind: &'a str,
    pub section: &'a str,
    pub window: Option<&'a str>,
    pub bucket: Option<&'a str>,
    pub days: Option<f64>,
    pub from_utc: Option<&'a str>,
    pub to_utc: Option<&'a str>,
    pub tz_offset_minutes: Option<i32>,
    pub domain: Option<&'a str>,
    pub level: Option<&'a str>,
    pub component: Option<&'a str>,
    pub op_id: Option<&'a str>,
    pub trace_id: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub query: Option<&'a str>,
    pub agent: Option<&'a str>,
    pub hours: i64,
    pub limit: usize,
    pub compact: bool,
    pub include_external: bool,
    pub include_live: bool,
    pub sync_history: bool,
    pub refresh: bool,
}

fn query_gc_section(main_dir: &Path, out_dir: &Path, req: &TelemetryQueryReq<'_>) -> Result<Value> {
    let limit = req.limit.clamp(1, 500);
    let built = crate::gc::build_maint_gc_trend_report(out_dir, main_dir, req.sync_history)?;
    let an = built.analytics;
    let v = match req.section {
        "categories" => json!({
            "ok": true,
            "byCategory": an.by_category.into_iter().take(limit).collect::<Vec<_>>(),
        }),
        "daily" => json!({
            "ok": true,
            "dailySeries": an.daily_series.into_iter().rev().take(limit).collect::<Vec<_>>(),
        }),
        "recent" => json!({
            "ok": true,
            "recentRuns": an.recent_runs.into_iter().take(limit).collect::<Vec<_>>(),
        }),
        "insights" => json!({
            "ok": true,
            "insights": an.insights,
            "summary": an.summary,
        }),
        "all" => {
            let mut val = serde_json::to_value(an)?;
            if let Some(m) = val.as_object_mut() {
                m.insert("ok".to_owned(), Value::Bool(true));
            }
            val
        }
        _ => json!({ "ok": true, "summary": an.summary, "insights": an.insights }),
    };
    Ok(v)
}

fn query_memcache_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<Value> {
    let limit = req.limit.clamp(1, 500);
    let hours = req.hours.clamp(1, 24 * 30);
    let live_val = if req.include_live {
        Some(crate::memcache::sample_live_memcache_value(
            main_dir,
            "query_live",
        )?)
    } else {
        None
    };
    let built =
        crate::memcache::build_maint_mem_cache_report(out_dir, main_dir, hours, live_val.as_ref())?;
    let an = built.analytics;
    let v = match req.section {
        "kpis" => json!({
            "ok": true,
            "hours": hours,
            "verdict": an.verdict,
            "healthy": an.healthy,
            "summary": an.summary,
            "slopes": an.slopes,
        }),
        "curves" => json!({
            "ok": true,
            "hours": hours,
            "hourlySeries": an.hourly_series.into_iter().rev().take(limit).collect::<Vec<_>>(),
            "dailySeries": an.daily_series.into_iter().rev().take(limit).collect::<Vec<_>>(),
            "bootBaseline": an.boot_baseline,
        }),
        "recent" => json!({
            "ok": true,
            "hours": hours,
            "recentSpikes": an.recent_spikes.into_iter().take(limit).collect::<Vec<_>>(),
            "topDrivers": an.top_drivers.into_iter().take(limit).collect::<Vec<_>>(),
        }),
        "insights" => json!({
            "ok": true,
            "hours": hours,
            "verdict": an.verdict,
            "insights": an.insights,
            "nextActions": an.next_actions,
        }),
        "all" => {
            let mut val = serde_json::to_value(an)?;
            if let Some(m) = val.as_object_mut() {
                m.insert("ok".to_owned(), Value::Bool(true));
            }
            val
        }
        _ => json!({
            "ok": true,
            "hours": hours,
            "verdict": an.verdict,
            "healthy": an.healthy,
            "summary": an.summary,
        }),
    };
    Ok(v)
}

fn query_logs_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<(Value, &'static str)> {
    if req.section == "health" {
        let health = crate::logs::build_log_health_snapshot(Some(out_dir), main_dir);
        return Ok((
            json!({ "ok": true, "logHealth": health }),
            "maint://logs/health",
        ));
    }
    let hours = req.hours.clamp(1, 24 * 30);
    let limit = req.limit.clamp(1, 500);
    let op_id = req.op_id.map(str::trim).unwrap_or("");
    let trace_id = req.trace_id.map(str::trim).unwrap_or("");
    let opts = crate::logs::LogFilterOpts {
        hours,
        levels: req
            .level
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        components: req
            .component
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        domains: req
            .domain
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .into_iter()
            .collect(),
        op_id: op_id.to_owned(),
        trace_id: trace_id.to_owned(),
        include_external: req.include_external,
        source_scope: req
            .scope
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
    };
    let an = crate::logs::get_maint_log_analytics(Some(out_dir), main_dir, &opts)?;
    let cfg_gens = maint_core::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.generations);
    let payload = match req.section {
        "agent" => {
            let mut obj = crate::logs::format_logs_agent_summary_value(&an, op_id);
            if let Some(m) = obj.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            obj
        }
        "trace" => {
            let tr: Vec<String> = an
                .op_trace
                .iter()
                .take(limit)
                .map(|t| {
                    let hms = t.ts.get(11..19).unwrap_or(&t.ts);
                    format!(
                        "{hms} [{}|{}|{}] {}",
                        t.level,
                        t.component,
                        t.event,
                        truncate_chars_ellipsis(&t.message, 160)
                    )
                })
                .collect();
            json!({
                "ok": true,
                "opId": op_id,
                "traceId": trace_id,
                "count": tr.len(),
                "trace": tr,
            })
        }
        "recent" => {
            if req.compact {
                let rec: Vec<Value> = an
                    .recent_warn_errors
                    .iter()
                    .take(limit)
                    .map(|r| {
                        let hms = r.ts.get(11..19).unwrap_or(&r.ts);
                        json!({
                            "ts": hms,
                            "lvl": r.level,
                            "dom": r.domain,
                            "ev": r.event,
                            "op": r.op_id,
                            "msg": truncate_chars_ellipsis(&r.message, 160),
                        })
                    })
                    .collect();
                json!({
                    "ok": true,
                    "verdict": an.triage_verdict,
                    "hours": an.window_hours,
                    "recentWarnErrors": rec,
                })
            } else {
                json!({
                    "ok": true,
                    "triageVerdict": an.triage_verdict,
                    "windowHours": an.window_hours,
                    "recentWarnErrors": an.recent_warn_errors.into_iter().take(limit).collect::<Vec<_>>(),
                })
            }
        }
        "categories" | "insights" => json!({
            "ok": true,
            "triageVerdict": an.triage_verdict,
            "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
            "externalAnomalies": an.external_anomalies.into_iter().take(limit).collect::<Vec<_>>(),
        }),
        "all" => {
            let mut val = serde_json::to_value(an)?;
            if let Some(m) = val.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            val
        }
        _ if req.compact => {
            let mut obj = crate::logs::format_logs_agent_summary_value(&an, op_id);
            if let Some(m) = obj.as_object_mut() {
                m.insert("ok".to_owned(), json!(true));
                m.insert("configGenerations".to_owned(), json!(cfg_gens));
            }
            obj
        }
        _ => json!({
            "ok": true,
            "triageVerdict": an.triage_verdict,
            "windowHours": an.window_hours,
            "totalMatchedEvents": an.total_matched_events,
            "warnErrorCount": an.warn_error_count,
            "byLevel": an.by_level,
            "byDomain": an.by_domain,
            "configGenerations": cfg_gens,
            "warnErrorClusters": an.warn_error_clusters.into_iter().take(limit).collect::<Vec<_>>(),
            "recentIncidents": an.recent_incidents.into_iter().take(limit).collect::<Vec<_>>(),
        }),
    };
    Ok((payload, "maint://reports/logs"))
}

/// Shared T0 read-only query entrypoint across CLI, Stdio MCP, Open Bus HTTP `/mcp`, and Named Pipe.
pub fn query_telemetry_report(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
    digest_cache: Option<DigestCacheFn<'_>>,
    sessions_provider: &dyn SessionLedgerProvider,
) -> Result<(Value, Option<&'static str>)> {
    validate_reports_kind_section(req.kind, req.section).map_err(MaintError::InvalidConfig)?;
    match req.kind {
        "gc" => Ok((
            query_gc_section(main_dir, out_dir, req)?,
            Some("maint://reports/gc-trend"),
        )),
        "memcache" => Ok((
            query_memcache_section(main_dir, out_dir, req)?,
            Some("maint://reports/memcache"),
        )),
        "logs" => {
            let (v, uri) = query_logs_section(main_dir, out_dir, req)?;
            Ok((v, Some(uri)))
        }
        "sessions" => {
            let sq = SessionSectionQuery {
                section: req.section,
                query: req.query,
                agent: req.agent,
                limit: req.limit.clamp(1, 500),
            };
            let v = sessions_provider.query_sessions(main_dir, out_dir, &sq)?;
            Ok((v, Some("maint://analytics/sessions")))
        }
        #[cfg(feature = "telemetry-digest")]
        "digest" => {
            let q = DigestWindowQuery {
                preset: req.window.map(ToOwned::to_owned),
                days: req.days,
                hours: (req.hours > 0 && req.window.is_none() && req.days.is_none())
                    .then_some(req.hours),
                from_utc: req.from_utc.map(ToOwned::to_owned),
                to_utc: req.to_utc.map(ToOwned::to_owned),
                bucket: req.bucket.map(ToOwned::to_owned),
                tz_offset_minutes: req.tz_offset_minutes,
                ..Default::default()
            };
            let d = if !req.refresh {
                if let Some(cache_fn) = digest_cache {
                    cache_fn(&q)?
                } else {
                    Arc::new(
                        build_telemetry_digest_report(out_dir, main_dir, &q, None, false)?.digest,
                    )
                }
            } else {
                Arc::new(build_telemetry_digest_report(out_dir, main_dir, &q, None, true)?.digest)
            };
            let dom = req.domain.map(str::trim).filter(|s| !s.is_empty());
            let v = match req.section {
                "kpis" => json!({ "ok": true, "window": d.window, "kpis": d.kpis }),
                "curves" => {
                    let curves = crate::telemetry_digest::filter_curves_by_domain(&d.curves, dom);
                    json!({ "ok": true, "window": d.window, "curves": curves })
                }
                "domains" => json!({ "ok": true, "window": d.window, "domains": d.domains }),
                "insights" => json!({ "ok": true, "insights": d.insights }),
                "openmetrics" => json!({
                    "ok": true,
                    "openmetrics": wire_standards::render_openmetrics_1_0(&d),
                }),
                "otlp" => json!({
                    "ok": true,
                    "otlp": wire_standards::build_otlp_metrics_json(&d),
                }),
                "schema" => json!({
                    "ok": true,
                    "schema": wire_standards::build_telemetry_json_schema_2020_12(),
                }),
                "all" => {
                    let mut val = serde_json::to_value(d.as_ref())?;
                    if let Some(m) = val.as_object_mut() {
                        m.insert("ok".to_owned(), Value::Bool(true));
                    }
                    val
                }
                _ => json!({
                    "ok": true,
                    "generatedAtUtc": d.generated_at_utc,
                    "window": d.window,
                    "kpis": d.kpis,
                    "insights": d.insights,
                }),
            };
            Ok((v, Some("maint://telemetry/snapshot")))
        }
        #[cfg(not(feature = "telemetry-digest"))]
        "digest" => {
            let _ = digest_cache;
            Err(MaintError::InvalidConfig(
                "telemetry-digest feature is not enabled in this build".to_owned(),
            ))
        }
        other => Err(MaintError::InvalidConfig(format!(
            "unsupported report kind `{other}`"
        ))),
    }
}
