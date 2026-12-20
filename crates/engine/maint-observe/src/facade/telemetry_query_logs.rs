use super::telemetry_query::TelemetryQueryReq;
use maint_core::error::Result;
use maint_core::truncate_chars_ellipsis;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogHealthEnvelope<T: Serialize> {
    ok: bool,
    log_health: T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogTraceEnvelope<'a> {
    ok: bool,
    op_id: &'a str,
    trace_id: &'a str,
    count: usize,
    trace: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactWarnError<'a> {
    timestamp: &'a str,
    level: &'a str,
    domain: &'a str,
    event: &'a str,
    op_id: &'a str,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecentWarnErrorEnvelope<'a, T: Serialize> {
    ok: bool,
    triage_verdict: &'a str,
    window_hours: i64,
    recent_warn_errors: Vec<T>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CategoriesEnvelope<'a, C: Serialize, E: Serialize> {
    ok: bool,
    triage_verdict: &'a str,
    warn_error_clusters: Vec<C>,
    external_anomalies: Vec<E>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogsSummaryEnvelope<'a, D: Serialize, C: Serialize, I: Serialize, G: Serialize> {
    ok: bool,
    triage_verdict: &'a str,
    window_hours: i64,
    total_matched_events: usize,
    warn_error_count: usize,
    by_level: &'a BTreeMap<String, usize>,
    by_domain: &'a BTreeMap<String, D>,
    config_generations: Option<G>,
    warn_error_clusters: Vec<C>,
    recent_incidents: Vec<I>,
}

fn attach_ok_and_gens<G: Serialize>(val: &mut Value, cfg_gens: Option<&G>) -> Result<()> {
    if let Some(m) = val.as_object_mut() {
        m.insert("ok".to_owned(), Value::Bool(true));
        let g = match cfg_gens {
            Some(v) => maint_core::to_json_value(v)?,
            None => Value::Null,
        };
        m.insert("configGenerations".to_owned(), g);
    }
    Ok(())
}

pub(super) fn query_logs_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<(Value, &'static str)> {
    if req.section == "health" {
        let health = crate::logs::build_log_health_snapshot(Some(out_dir), main_dir);
        let v = maint_core::to_json_value(LogHealthEnvelope {
            ok: true,
            log_health: health,
        })?;
        return Ok((v, "maint://logs/health"));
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
            attach_ok_and_gens(&mut obj, cfg_gens.as_ref())?;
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
            maint_core::to_json_value(LogTraceEnvelope {
                ok: true,
                op_id,
                trace_id,
                count: tr.len(),
                trace: tr,
            })?
        }
        "recent" => {
            if req.compact {
                let rec: Vec<CompactWarnError<'_>> = an
                    .recent_warn_errors
                    .iter()
                    .take(limit)
                    .map(|r| CompactWarnError {
                        timestamp: r.ts.get(11..19).unwrap_or(&r.ts),
                        level: &r.level,
                        domain: &r.domain,
                        event: &r.event,
                        op_id: &r.op_id,
                        message: truncate_chars_ellipsis(&r.message, 160),
                    })
                    .collect();
                maint_core::to_json_value(RecentWarnErrorEnvelope {
                    ok: true,
                    triage_verdict: &an.triage_verdict,
                    window_hours: an.window_hours,
                    recent_warn_errors: rec,
                })?
            } else {
                maint_core::to_json_value(RecentWarnErrorEnvelope {
                    ok: true,
                    triage_verdict: &an.triage_verdict,
                    window_hours: an.window_hours,
                    recent_warn_errors: an.recent_warn_errors.into_iter().take(limit).collect(),
                })?
            }
        }
        "categories" | "insights" => maint_core::to_json_value(CategoriesEnvelope {
            ok: true,
            triage_verdict: &an.triage_verdict,
            warn_error_clusters: an.warn_error_clusters.into_iter().take(limit).collect(),
            external_anomalies: an.external_anomalies.into_iter().take(limit).collect(),
        })?,
        "all" => {
            let mut val = maint_core::to_json_value(an)?;
            attach_ok_and_gens(&mut val, cfg_gens.as_ref())?;
            val
        }
        _ if req.compact => {
            let mut obj = crate::logs::format_logs_agent_summary_value(&an, op_id);
            attach_ok_and_gens(&mut obj, cfg_gens.as_ref())?;
            obj
        }
        _ => maint_core::to_json_value(LogsSummaryEnvelope {
            ok: true,
            triage_verdict: &an.triage_verdict,
            window_hours: an.window_hours,
            total_matched_events: an.total_matched_events,
            warn_error_count: an.warn_error_count,
            by_level: &an.by_level,
            by_domain: &an.by_domain,
            config_generations: cfg_gens,
            warn_error_clusters: an.warn_error_clusters.into_iter().take(limit).collect(),
            recent_incidents: an.recent_incidents.into_iter().take(limit).collect(),
        })?,
    };
    Ok((payload, "maint://logs/analytics"))
}
