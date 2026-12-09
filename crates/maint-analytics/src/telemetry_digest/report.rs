use super::aggregator::compute_telemetry_digest;
use super::types::{BuiltTelemetryDigest, DigestWindowQuery, MaintTelemetryDigestV1};
use super::wire_standards::{build_otlp_metrics_json, render_openmetrics_1_0};
use chrono::{DateTime, Utc};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::store::RollingStore;
use maint_core::sync::write_atomic_utf8;
use maint_core::{FastHashMap, OutPaths};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct CachedDigestEntry {
    stat_sig: u128,
    cached_at: Instant,
    built: BuiltTelemetryDigest,
}

static DIGEST_REPORT_CACHE: OnceLock<Mutex<FastHashMap<String, CachedDigestEntry>>> =
    OnceLock::new();

fn digest_inputs_stat_sig(out_dir: &Path, main_dir: &Path) -> u128 {
    let paths = OutPaths::new(out_dir);
    let hp = maint_core::HomePaths::new(main_dir);
    maint_core::pool::files_stat_sig(&[
        &paths
            .analytics_dir()
            .join(maint_core::config::catalog::FILE_GC_LEDGER_JSONL),
        &paths.runtime_trend(),
        &paths.history_metrics(),
        &paths.token_analytics_latest(),
        &paths.sessions_analytics_latest(),
        &hp.policy(),
        &hp.policy_local(),
    ])
}

fn digest_cache_key(out_dir: &Path, main_dir: &Path, q: &DigestWindowQuery) -> String {
    format!(
        "{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        maint_core::config::normalize_win_path(out_dir).to_ascii_lowercase(),
        maint_core::config::normalize_win_path(main_dir).to_ascii_lowercase(),
        q.preset,
        q.days,
        q.hours,
        q.from_utc,
        q.to_utc,
        q.bucket,
        q.tz_offset_minutes,
        q.week_start_day
    )
}

#[derive(Serialize)]
struct DigestHistoryEntry {
    ts: String,
    window_kind: String,
    window_label: String,
    from_utc: String,
    to_utc: String,
    disk_reclaimed_gb: f64,
    lzx_saved_gb: f64,
    avg_copy_hit_pct: Option<f64>,
    audit_healthy_pct: Option<f64>,
    ai_requests: i64,
    ai_cache_hit_pct: f64,
    ai_cost_usd: f64,
}

/// Render a pure structured tabular Markdown summary for CLI `--format md` readability (zero charts/SVG).
#[must_use]
pub fn render_digest_markdown(d: &MaintTelemetryDigestV1) -> String {
    let mut md = Vec::new();
    md.push(format!(
        "# Maint Telemetry Snapshot Summary (v{} · {})",
        d.schema_version, d.window.label
    ));
    md.push(format!(
        "- Generated (UTC): `{}` | Window: `{}` .. `{}` (`{}` / `{:.1}h` / bucket `{}` / tz `{:+}m`)",
        d.generated_at_utc,
        d.window.from_utc,
        d.window.to_utc,
        d.window.kind,
        d.window.duration_hours,
        d.window.bucket_kind,
        d.window.tz_offset_minutes
    ));
    md.push(String::new());

    let fmt_delta =
        |opt: Option<f64>| opt.map_or_else(|| "-".to_owned(), |v| format!("{v:+.1}% vs prev"));
    let vol_split = if d.domains.disk_gc.by_volume_gb.is_empty() {
        "-".to_owned()
    } else {
        d.domains
            .disk_gc
            .by_volume_gb
            .iter()
            .map(|(k, v)| format!("`{k}:` {v:.2}G"))
            .collect::<Vec<_>>()
            .join(" · ")
    };

    md.push("## 1. Domain KPI Summary".to_owned());
    md.push("| Domain | Window Total | Prev Delta | Breakdown |".to_owned());
    md.push("|---|---:|---:|---|".to_owned());
    md.push(format!(
        "| **Disk GC** | **{:.2} GB** ({} runs) | {} | {} · LZX {:.2}G |",
        d.kpis.disk_reclaimed_gb,
        d.domains.disk_gc.runs,
        fmt_delta(d.kpis.disk_delta_pct),
        vol_split,
        d.kpis.lzx_saved_gb
    ));
    md.push(format!(
        "| **Memory & Cache** | CopyHit {} | - | AvgRAM {}G · MinStandby {}G · Spikes {} · Mem/VRAM {:.2}G |",
        d.kpis
            .avg_copy_hit_pct
            .map_or_else(|| "-".to_owned(), |v| format!("**{v:.1}%**")),
        d.domains
            .memory_cache
            .avg_used_ram_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
        d.domains
            .memory_cache
            .min_standby_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
        d.domains.memory_cache.spike_events,
        d.kpis.mem_vram_reclaimed_gb
    ));
    md.push(format!(
        "| **Audit Health** | **{}** | - | {} runs · AvgPass {} · Latest `{}` |",
        d.kpis
            .audit_healthy_pct
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.1}% HEALTHY")),
        d.domains.audit_health.runs,
        d.domains
            .audit_health
            .avg_pass_ratio_pct
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.1}%")),
        d.domains
            .audit_health
            .latest_verdict
            .as_deref()
            .unwrap_or("-")
    ));
    md.push(format!(
        "| **AI Token Ledger** | **${:.2}** ({:.1}% Hit) | {} | {} reqs · In {} / Out {} / CacheRead {} |",
        d.kpis.ai_cost_usd,
        d.kpis.ai_cache_hit_pct,
        fmt_delta(d.kpis.ai_cost_delta_pct),
        d.kpis.ai_requests,
        d.domains.ai_sessions.in_tokens,
        d.domains.ai_sessions.out_tokens,
        d.domains.ai_sessions.cache_read_tokens
    ));
    md.push(String::new());

    if !d.curves.is_empty() {
        md.push("## 2. Time-Series Summary Metrics".to_owned());
        md.push("| Series ID | Kind | Unit | Latest | Mean | Total | Prev Delta |".to_owned());
        md.push("|---|---|---|---:|---:|---:|---:|".to_owned());
        for s in &d.curves {
            md.push(format!(
                "| `{}` | `{}/{}` | {} | {} | {} | {} | {} |",
                s.id,
                s.metric_kind,
                s.aggregation,
                s.unit,
                s.stats
                    .latest
                    .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
                s.stats
                    .mean
                    .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
                s.stats
                    .total
                    .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
                fmt_delta(s.stats.delta_pct_vs_prev),
            ));
        }
        md.push(String::new());
    }

    if !d.domains.disk_gc.volume_forecasts.is_empty() {
        md.push("## 3. Volume Headroom & Runway".to_owned());
        md.push(
            "| Volume | Role | Free GB | Burn GB/d | Yellow / Red | Days to Yellow | Watermark |"
                .to_owned(),
        );
        md.push("|---|---|---:|---:|---:|---:|---|".to_owned());
        for vf in &d.domains.disk_gc.volume_forecasts {
            md.push(format!(
                "| `{}` | {} | {:.2} | {} | {:.0}G / {:.0}G | {} | **{}** |",
                vf.drive,
                vf.role,
                vf.free_gb,
                vf.burn_gb_per_day
                    .map_or_else(|| "-".to_owned(), |b| format!("{b:.2}")),
                vf.yellow_gb,
                vf.red_gb,
                vf.days_to_yellow
                    .map_or_else(|| "-".to_owned(), |days| format!("{days:.1}")),
                vf.watermark
            ));
        }
        md.push(String::new());
    }

    if !d.domains.disk_gc.top_categories.is_empty() {
        md.push("## 4. Disk Reclaim Attribution".to_owned());
        md.push("| Category | GB | Share | Count | Max MB |".to_owned());
        md.push("|---|---:|---:|---:|---:|".to_owned());
        for c in &d.domains.disk_gc.top_categories {
            md.push(format!(
                "| `{}` | {:.2} | {:.1}% | {} | {:.1} |",
                c.category, c.gb, c.share_pct, c.count, c.max_mb
            ));
        }
        md.push(String::new());
    }

    if !d.insights.is_empty() {
        md.push("## 5. Diagnostics".to_owned());
        for ins in &d.insights {
            md.push(format!(
                "- **[{} | {}]** {}",
                ins.severity, ins.code, ins.message
            ));
        }
    }
    md.join("\n")
}

/// Build and optionally persist canonical JSON snapshot, OpenMetrics, OTLP JSON, and history JSONL (zero UI/SVG rendering).
pub fn build_telemetry_digest_report(
    out_dir: &Path,
    main_dir: &Path,
    query: &DigestWindowQuery,
    now_override: Option<DateTime<Utc>>,
    write_artifacts: bool,
) -> Result<BuiltTelemetryDigest> {
    let stat_sig = digest_inputs_stat_sig(out_dir, main_dir);
    let cache_key = digest_cache_key(out_dir, main_dir, query);
    if !write_artifacts && now_override.is_none() {
        let map = DIGEST_REPORT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
        if let Ok(guard) = map.lock() {
            if let Some(hit) = guard.get(&cache_key) {
                if hit.stat_sig == stat_sig && hit.cached_at.elapsed().as_secs() < 10 {
                    return Ok(hit.built.clone());
                }
            }
        }
    }

    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    let digest = compute_telemetry_digest(out_dir, main_dir, query, now_override)?;
    let markdown = render_digest_markdown(&digest);

    let paths = OutPaths::new(out_dir);
    let json_path = paths.telemetry_digest_latest_json();
    let md_path = paths.telemetry_digest_latest_md();

    if write_artifacts {
        let rep_dir = paths.reports_dir();
        if !rep_dir.exists() {
            std::fs::create_dir_all(&rep_dir)?;
        }
        if pol.telemetry_digest.emit_snapshot_file {
            write_atomic_utf8(&json_path, &serde_json::to_string_pretty(&digest)?)?;
            write_atomic_utf8(&md_path, &format!("{markdown}\n"))?;
        }
        if pol.telemetry_digest.openmetrics_enabled {
            let om = render_openmetrics_1_0(&digest);
            write_atomic_utf8(&paths.telemetry_openmetrics_prom(), &om)?;
        }
        if pol.telemetry_digest.otlp_http_json_enabled {
            let otlp = build_otlp_metrics_json(&digest);
            write_atomic_utf8(
                &paths.telemetry_otlp_latest_json(),
                &serde_json::to_string_pretty(&otlp)?,
            )?;
        }
        let max_hist = pol.telemetry_digest.history_max_entries.max(8);
        let hist: RollingStore<Value> =
            RollingStore::new(paths.telemetry_digest_history_jsonl(), max_hist)
                .with_compaction_slack((max_hist / 8).clamp(8, 128));
        let entry = DigestHistoryEntry {
            ts: digest.generated_at_utc.clone(),
            window_kind: digest.window.kind.clone(),
            window_label: digest.window.label.clone(),
            from_utc: digest.window.from_utc.clone(),
            to_utc: digest.window.to_utc.clone(),
            disk_reclaimed_gb: digest.kpis.disk_reclaimed_gb,
            lzx_saved_gb: digest.kpis.lzx_saved_gb,
            avg_copy_hit_pct: digest.kpis.avg_copy_hit_pct,
            audit_healthy_pct: digest.kpis.audit_healthy_pct,
            ai_requests: digest.kpis.ai_requests,
            ai_cache_hit_pct: digest.kpis.ai_cache_hit_pct,
            ai_cost_usd: digest.kpis.ai_cost_usd,
        };
        let _ = hist.append_serialized_capped(&entry);
    }

    let built = BuiltTelemetryDigest {
        digest,
        markdown,
        json_path,
        md_path,
    };
    if now_override.is_none() {
        let map = DIGEST_REPORT_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()));
        if let Ok(mut guard) = map.lock() {
            if !guard.contains_key(&cache_key) && guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedDigestEntry {
                    stat_sig,
                    cached_at: Instant::now(),
                    built: built.clone(),
                },
            );
        }
    }
    Ok(built)
}

/// Compact token-efficient JSON payload for `--agent-summary` and MCP digest summaries.
#[must_use]
pub fn format_digest_agent_summary(d: &MaintTelemetryDigestV1) -> Value {
    let curves_compact: Vec<Value> = d
        .curves
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "metricKind": c.metric_kind,
                "unit": c.unit,
                "points": c.points.len(),
                "latest": c.stats.latest,
                "mean": c.stats.mean,
                "total": c.stats.total,
                "deltaPct": c.stats.delta_pct_vs_prev,
            })
        })
        .collect();
    json!({
        "ok": true,
        "schemaVersion": d.schema_version,
        "generatedAtUtc": d.generated_at_utc,
        "window": {
            "kind": d.window.kind,
            "label": d.window.label,
            "fromUtc": d.window.from_utc,
            "toUtc": d.window.to_utc,
            "bucketKind": d.window.bucket_kind,
            "buckets": d.window.bucket_keys.len(),
        },
        "kpis": d.kpis,
        "byVolumeGb": d.domains.disk_gc.by_volume_gb,
        "curves": curves_compact,
        "volumeForecasts": d.domains.disk_gc.volume_forecasts,
        "insights": d.insights,
        "artifacts": {
            "json": d.artifacts.json,
            "openmetrics": d.artifacts.openmetrics,
            "otlpJson": d.artifacts.otlp_json,
            "historyJsonl": d.artifacts.history_jsonl,
        }
    })
}
