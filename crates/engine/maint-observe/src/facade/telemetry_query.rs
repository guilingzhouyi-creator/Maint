use super::telemetry_query_logs::query_logs_section;
use super::telemetry_query_memory_file_cache::query_memory_file_cache_section;
#[cfg(feature = "telemetry-digest")]
use super::telemetry_query_types::DigestSectionEnvelope;
use super::telemetry_query_types::{
    CachedSessionAgentFilter, CachedSessionPayload, OkEnvelope, SimpleOkField,
};
use maint_core::OutPaths;
use maint_core::error::{MaintError, Result};
use maint_core::open_bus::validate_reports_kind_section;
use maint_core::sync::read_json_no_bom;
use serde::Serialize;
use serde_json::Value;
use std::io::Read as _;
use std::path::Path;
#[cfg(feature = "telemetry-digest")]
use std::sync::Arc;

#[cfg(feature = "telemetry-digest")]
use crate::telemetry_digest::{
    DigestWindowQuery, MaintTelemetryDigestV1, build_telemetry_digest_report, wire_standards,
};

#[inline]
pub(super) fn serialize_ok_envelope<T: ?Sized + Serialize>(body: &T) -> Result<Value> {
    Ok(maint_core::to_json_value(OkEnvelope { ok: true, body })?)
}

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
        let agents = v.get("agents").unwrap_or(&Value::Null);
        let totals = v.get("totals").unwrap_or(&Value::Null);
        let payload = match q.section {
            "agent" => {
                if let Some(a) = q.agent.map(str::trim).filter(|s| !s.is_empty()) {
                    let filtered: Vec<&Value> = agents
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|item| {
                            item.get("agent")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case(a))
                        })
                        .collect();
                    maint_core::to_json_value(CachedSessionAgentFilter {
                        ok: true,
                        data_source: "cached_json",
                        agent: a,
                        agents: filtered,
                    })?
                } else {
                    maint_core::to_json_value(CachedSessionPayload {
                        ok: true,
                        data_source: "cached_json",
                        agent: None,
                        agents: Some(agents),
                        filtered_agents: None,
                        reclaim: None,
                        totals: None,
                        report: None,
                    })?
                }
            }
            "reclaim" => maint_core::to_json_value(CachedSessionPayload {
                ok: true,
                data_source: "cached_json",
                agent: None,
                agents: None,
                filtered_agents: None,
                reclaim: Some(v.get("reclaim").unwrap_or(&Value::Null)),
                totals: Some(totals),
                report: None,
            })?,
            "all" => maint_core::to_json_value(CachedSessionPayload {
                ok: true,
                data_source: "cached_json",
                agent: None,
                agents: None,
                filtered_agents: None,
                reclaim: None,
                totals: None,
                report: Some(&v),
            })?,
            _ => maint_core::to_json_value(CachedSessionPayload {
                ok: true,
                data_source: "cached_json",
                agent: None,
                agents: Some(agents),
                filtered_agents: None,
                reclaim: None,
                totals: Some(totals),
                report: None,
            })?,
        };
        Ok(payload)
    }
}

/// Optional digest cache callback injected by Open Bus `PushRuntimeState::snapshot_cache`.
#[cfg(feature = "telemetry-digest")]
pub type DigestCacheFn<'a> = &'a dyn Fn(&DigestWindowQuery) -> Result<Arc<MaintTelemetryDigestV1>>;
#[cfg(not(feature = "telemetry-digest"))]
pub type DigestCacheFn<'a> = &'a dyn Fn() -> Result<()>;

/// Unified read-only `maint_telemetry` query arguments across CLI, Stdio MCP, Open Bus HTTP `/mcp`, and Named Pipe.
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

fn query_storage_reclaim_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<Value> {
    let limit = req.limit.clamp(1, 500);
    let built = crate::storage_reclaim::build_maint_storage_reclaim_report(out_dir, main_dir)?;
    let an = built.analytics;
    let v = match req.section {
        "categories" => maint_core::to_json_value(SimpleOkField {
            ok: true,
            by_category: Some(an.by_category.into_iter().take(limit).collect::<Vec<_>>()),
            daily_series: None::<()>,
            recent_runs: None::<()>,
        })?,
        "daily" => maint_core::to_json_value(SimpleOkField {
            ok: true,
            by_category: None::<()>,
            daily_series: Some(
                an.daily_series
                    .into_iter()
                    .rev()
                    .take(limit)
                    .collect::<Vec<_>>(),
            ),
            recent_runs: None::<()>,
        })?,
        "recent" => maint_core::to_json_value(SimpleOkField {
            ok: true,
            by_category: None::<()>,
            daily_series: None::<()>,
            recent_runs: Some(an.recent_runs.into_iter().take(limit).collect::<Vec<_>>()),
        })?,
        "all" => serialize_ok_envelope(&an)?,
        _ => {
            #[derive(Serialize)]
            struct SummaryInsights<S: Serialize, I: Serialize> {
                ok: bool,
                summary: S,
                insights: I,
            }
            maint_core::to_json_value(SummaryInsights {
                ok: true,
                summary: an.summary,
                insights: an.insights,
            })?
        }
    };
    Ok(v)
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
        "storage_reclaim" => Ok((
            query_storage_reclaim_section(main_dir, out_dir, req)?,
            Some("maint://reports/storage-reclaim"),
        )),
        "memory_file_cache" => Ok((
            query_memory_file_cache_section(main_dir, out_dir, req)?,
            Some("maint://reports/memory-file-cache"),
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
        "network" => {
            let now = maint_core::UtcTimestamp::now();
            let from = if req.hours > 0 {
                Some(now - maint_core::TimeDelta::hours(req.hours))
            } else {
                None
            };
            let env =
                maint_core::network_envelope::summarize_network_probe_envelope(out_dir, from, None);
            let payload = match req.section {
                "targets" => serde_json::json!({
                    "ok": true,
                    "kind": "network",
                    "section": "targets",
                    "totalSamples": env.total_samples,
                    "targets": env.targets,
                }),
                _ => serde_json::json!({
                    "ok": true,
                    "kind": "network",
                    "section": req.section,
                    "networkHealth": env,
                }),
            };
            Ok((payload, Some("maint://telemetry/network")))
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
                "kpis" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: Some(&d.window),
                    kpis: Some(&d.kpis),
                    curves: None,
                    domains: None,
                    insights: None,
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
                "curves" => {
                    let curves = crate::telemetry_digest::filter_curves_by_domain(&d.curves, dom);
                    maint_core::to_json_value(DigestSectionEnvelope {
                        ok: true,
                        generated_at_utc: None,
                        window: Some(&d.window),
                        kpis: None,
                        curves: Some(curves),
                        domains: None,
                        insights: None,
                        openmetrics: None,
                        otlp: None,
                        schema: None,
                    })?
                }
                "domains" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: Some(&d.window),
                    kpis: None,
                    curves: None,
                    domains: Some(&d.domains),
                    insights: None,
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
                "insights" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None,
                    kpis: None,
                    curves: None,
                    domains: None,
                    insights: Some(&d.insights),
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
                "openmetrics" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None,
                    kpis: None,
                    curves: None,
                    domains: None,
                    insights: None,
                    openmetrics: Some(wire_standards::render_openmetrics_1_0(&d)),
                    otlp: None,
                    schema: None,
                })?,
                "otlp" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None,
                    kpis: None,
                    curves: None,
                    domains: None,
                    insights: None,
                    openmetrics: None,
                    otlp: Some(wire_standards::build_otlp_metrics_json(&d)),
                    schema: None,
                })?,
                "schema" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None,
                    kpis: None,
                    curves: None,
                    domains: None,
                    insights: None,
                    openmetrics: None,
                    otlp: None,
                    schema: Some(wire_standards::telemetry_json_schema_2020_12_raw()),
                })?,
                "all" => serialize_ok_envelope(d.as_ref())?,
                _ => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: Some(d.generated_at_utc.as_str()),
                    window: Some(&d.window),
                    kpis: Some(&d.kpis),
                    curves: None,
                    domains: None,
                    insights: Some(&d.insights),
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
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
