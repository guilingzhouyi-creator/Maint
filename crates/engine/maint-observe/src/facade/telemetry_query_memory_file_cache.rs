//! `maint_telemetry(kind="memory_file_cache")` query handler (split to keep `telemetry_query.rs` <= 450 lines).

use super::telemetry_query::TelemetryQueryReq;
#[cfg(feature = "memory-file-cache-report")]
use super::telemetry_query::serialize_ok_envelope;
#[cfg(not(feature = "memory-file-cache-report"))]
use super::telemetry_query_types::MemcacheValSection;
#[cfg(not(feature = "memory-file-cache-report"))]
use maint_core::OutPaths;
use maint_core::error::Result;
#[cfg(not(feature = "memory-file-cache-report"))]
use maint_core::sync::read_json_no_bom;
#[cfg(feature = "memory-file-cache-report")]
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

pub(super) fn query_memory_file_cache_section(
    main_dir: &Path,
    out_dir: &Path,
    req: &TelemetryQueryReq<'_>,
) -> Result<Value> {
    let limit = req.limit.clamp(1, 500);
    let hours = req.hours.clamp(1, 24 * 30);
    #[cfg(feature = "memory-file-cache-report")]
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
    #[cfg(not(feature = "memory-file-cache-report"))]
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
