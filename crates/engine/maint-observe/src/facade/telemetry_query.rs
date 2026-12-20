use super::telemetry_query_logs::query_logs_section;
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

#[derive(Serialize)]
struct OkEnvelope<'a, T: ?Sized + Serialize> {
    ok: bool,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CachedSessionPayload<'a> {
    ok: bool,
    data_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agents: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filtered_agents: Option<Vec<&'a Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reclaim: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    totals: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CachedSessionAgentFilter<'a> {
    ok: bool,
    data_source: &'static str,
    agent: &'a str,
    agents: Vec<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleOkField<C: Serialize, D: Serialize, R: Serialize> {
    ok: bool,
    #[serde(rename = "byCategory", skip_serializing_if = "Option::is_none")]
    by_category: Option<C>,
    #[serde(rename = "dailySeries", skip_serializing_if = "Option::is_none")]
    daily_series: Option<D>,
    #[serde(rename = "recentRuns", skip_serializing_if = "Option::is_none")]
    recent_runs: Option<R>,
}

#[cfg(not(feature = "memcache-report"))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MemcacheValSection<'a> {
    ok: bool,
    hours: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    healthy: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slopes: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hourly_series: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daily_series: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_baseline: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recent_spikes: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_drivers: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    insights: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_actions: Option<Value>,
}

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DigestSectionEnvelope<
    'a,
    W: Serialize,
    K: Serialize,
    C: Serialize,
    D: Serialize,
    I: Serialize,
> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    generated_at_utc: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window: Option<W>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kpis: Option<K>,
    #[serde(skip_serializing_if = "Option::is_none")]
    curves: Option<C>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domains: Option<D>,
    #[serde(skip_serializing_if = "Option::is_none")]
    insights: Option<I>,
    #[serde(skip_serializing_if = "Option::is_none")]
    openmetrics: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    otlp: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<Option<&'static serde_json::value::RawValue>>,
}

#[inline]
fn serialize_ok_envelope<T: ?Sized + Serialize>(body: &T) -> Result<Value> {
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

fn query_memory_file_cache_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<Value> {
    let limit = req.limit.clamp(1, 500);
    let hours = req.hours.clamp(1, 24 * 30);
    #[cfg(feature = "memcache-report")]
    {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MemcacheKpis<V: Serialize, S: Serialize, SL: Serialize> {
            ok: bool,
            hours: i64,
            verdict: V,
            healthy: bool,
            summary: S,
            #[serde(skip_serializing_if = "Option::is_none")]
            slopes: Option<SL>,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MemcacheCurves<H: Serialize, D: Serialize, B: Serialize> {
            ok: bool,
            hours: i64,
            hourly_series: Vec<H>,
            daily_series: Vec<D>,
            boot_baseline: B,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MemcacheRecent<SP: Serialize, DR: Serialize> {
            ok: bool,
            hours: i64,
            recent_spikes: Vec<SP>,
            top_drivers: Vec<DR>,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MemcacheInsights<V: Serialize, I: Serialize, N: Serialize> {
            ok: bool,
            hours: i64,
            verdict: V,
            insights: I,
            next_actions: N,
        }

        let live_val = if req.include_live {
            Some(
                crate::memory_file_cache::sample_live_memory_file_cache_value(
                    main_dir,
                    "query_live",
                )?,
            )
        } else {
            None
        };
        let built = crate::memory_file_cache::build_maint_memory_file_cache_report(
            out_dir,
            main_dir,
            hours,
            live_val.as_ref(),
        )?;
        let an = built.analytics;
        let v = match req.section {
            "kpis" => maint_core::to_json_value(MemcacheKpis {
                ok: true,
                hours,
                verdict: an.verdict,
                healthy: an.healthy,
                summary: an.summary,
                slopes: Some(an.slopes),
            })?,
            "curves" => maint_core::to_json_value(MemcacheCurves {
                ok: true,
                hours,
                hourly_series: an.hourly_series.into_iter().rev().take(limit).collect(),
                daily_series: an.daily_series.into_iter().rev().take(limit).collect(),
                boot_baseline: an.boot_baseline,
            })?,
            "recent" => maint_core::to_json_value(MemcacheRecent {
                ok: true,
                hours,
                recent_spikes: an.recent_spikes.into_iter().take(limit).collect(),
                top_drivers: an.top_drivers.into_iter().take(limit).collect(),
            })?,
            "insights" => maint_core::to_json_value(MemcacheInsights {
                ok: true,
                hours,
                verdict: an.verdict,
                insights: an.insights,
                next_actions: an.next_actions,
            })?,
            "all" => serialize_ok_envelope(&an)?,
            _ => maint_core::to_json_value(MemcacheKpis {
                ok: true,
                hours,
                verdict: an.verdict,
                healthy: an.healthy,
                summary: an.summary,
                slopes: None::<()>,
            })?,
        };
        Ok(v)
    }
    #[cfg(not(feature = "memcache-report"))]
    {
        let _ = (main_dir, req.include_live);
        let mut an: Value =
            read_json_no_bom(&OutPaths::new(out_dir).memory_file_cache_trend_latest())?;
        if let Some(obj) = an.as_object_mut() {
            obj.entry("ok").or_insert(Value::Bool(true));
        }
        let rev_take = |key: &str| -> Vec<Value> {
            an.get(key)
                .and_then(Value::as_array)
                .map(|arr| arr.iter().rev().take(limit).cloned().collect())
                .unwrap_or_default()
        };
        let fwd_take = |key: &str| -> Vec<Value> {
            an.get(key)
                .and_then(Value::as_array)
                .map(|arr| arr.iter().take(limit).cloned().collect())
                .unwrap_or_default()
        };
        let v = match req.section {
            "kpis" => maint_core::to_json_value(MemcacheValSection {
                ok: true,
                hours,
                verdict: Some(an.get("verdict").unwrap_or(&Value::Null)),
                healthy: Some(an.get("healthy").unwrap_or(&Value::Null)),
                summary: Some(an.get("summary").unwrap_or(&Value::Null)),
                slopes: Some(an.get("slopes").unwrap_or(&Value::Null)),
                hourly_series: None,
                daily_series: None,
                boot_baseline: None,
                recent_spikes: None,
                top_drivers: None,
                insights: None,
                next_actions: None,
            })?,
            "curves" => maint_core::to_json_value(MemcacheValSection {
                ok: true,
                hours,
                verdict: None,
                healthy: None,
                summary: None,
                slopes: None,
                hourly_series: Some(rev_take("hourlySeries")),
                daily_series: Some(rev_take("dailySeries")),
                boot_baseline: Some(an.get("bootBaseline").unwrap_or(&Value::Null)),
                recent_spikes: None,
                top_drivers: None,
                insights: None,
                next_actions: None,
            })?,
            "recent" => maint_core::to_json_value(MemcacheValSection {
                ok: true,
                hours,
                verdict: None,
                healthy: None,
                summary: None,
                slopes: None,
                hourly_series: None,
                daily_series: None,
                boot_baseline: None,
                recent_spikes: Some(fwd_take("recentSpikes")),
                top_drivers: Some(fwd_take("topDrivers")),
                insights: None,
                next_actions: None,
            })?,
            "insights" => maint_core::to_json_value(MemcacheValSection {
                ok: true,
                hours,
                verdict: Some(an.get("verdict").unwrap_or(&Value::Null)),
                healthy: None,
                summary: None,
                slopes: None,
                hourly_series: None,
                daily_series: None,
                boot_baseline: None,
                recent_spikes: None,
                top_drivers: None,
                insights: Some(
                    an.get("insights")
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new())),
                ),
                next_actions: Some(
                    an.get("nextActions")
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new())),
                ),
            })?,
            "all" => an,
            _ => maint_core::to_json_value(MemcacheValSection {
                ok: true,
                hours,
                verdict: Some(an.get("verdict").unwrap_or(&Value::Null)),
                healthy: Some(an.get("healthy").unwrap_or(&Value::Null)),
                summary: Some(an.get("summary").unwrap_or(&Value::Null)),
                slopes: None,
                hourly_series: None,
                daily_series: None,
                boot_baseline: None,
                recent_spikes: None,
                top_drivers: None,
                insights: None,
                next_actions: None,
            })?,
        };
        Ok(v)
    }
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
                    curves: None::<()>,
                    domains: None::<()>,
                    insights: None::<()>,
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
                        kpis: None::<()>,
                        curves: Some(curves),
                        domains: None::<()>,
                        insights: None::<()>,
                        openmetrics: None,
                        otlp: None,
                        schema: None,
                    })?
                }
                "domains" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: Some(&d.window),
                    kpis: None::<()>,
                    curves: None::<()>,
                    domains: Some(&d.domains),
                    insights: None::<()>,
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
                "insights" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None::<()>,
                    kpis: None::<()>,
                    curves: None::<()>,
                    domains: None::<()>,
                    insights: Some(&d.insights),
                    openmetrics: None,
                    otlp: None,
                    schema: None,
                })?,
                "openmetrics" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None::<()>,
                    kpis: None::<()>,
                    curves: None::<()>,
                    domains: None::<()>,
                    insights: None::<()>,
                    openmetrics: Some(wire_standards::render_openmetrics_1_0(&d)),
                    otlp: None,
                    schema: None,
                })?,
                "otlp" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None::<()>,
                    kpis: None::<()>,
                    curves: None::<()>,
                    domains: None::<()>,
                    insights: None::<()>,
                    openmetrics: None,
                    otlp: Some(wire_standards::build_otlp_metrics_json(&d)),
                    schema: None,
                })?,
                "schema" => maint_core::to_json_value(DigestSectionEnvelope {
                    ok: true,
                    generated_at_utc: None,
                    window: None::<()>,
                    kpis: None::<()>,
                    curves: None::<()>,
                    domains: None::<()>,
                    insights: None::<()>,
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
                    curves: None::<()>,
                    domains: None::<()>,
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
