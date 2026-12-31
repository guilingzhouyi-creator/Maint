use super::super::types::{MaintTelemetryDigestV1, PushTelemetryStats};
use maint_core::logging::log_metrics_snapshot;
use std::fmt::Write as _;

const GIB_TO_BYTES: f64 = 1_073_741_824.0;
const MIB_TO_BYTES: f64 = 1_048_576.0;
const KIB_TO_BYTES: f64 = 1_024.0;
const GB_TO_BYTES: f64 = 1_000_000_000.0;
const MB_TO_BYTES: f64 = 1_000_000.0;
const KB_TO_BYTES: f64 = 1_000.0;

fn write_escaped_label(out: &mut String, raw: &str) {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'\\' => "\\\\",
            b'"' => "\\\"",
            b'\n' => "\\n",
            _ => continue,
        };
        if idx > start {
            out.push_str(&raw[start..idx]);
        }
        out.push_str(esc);
        start = idx + 1;
    }
    if start < raw.len() {
        out.push_str(&raw[start..]);
    }
}

fn write_sanitized_stripped_id(out: &mut String, raw: &str) {
    let mut norm = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            norm.push(c.to_ascii_lowercase());
        } else {
            norm.push('_');
        }
    }
    let mut trimmed = norm.as_str();
    for suffix in [
        "_seconds", "_bytes", "_ratio", "_gib", "_gb", "_mib", "_mb", "_kib", "_kb", "_pct",
        "_usd", "_sec", "_ms", "_us", "_s",
    ] {
        if let Some(stem) = trimmed.strip_suffix(suffix)
            && !stem.is_empty()
        {
            trimmed = stem;
            break;
        }
    }
    if trimmed.is_empty() {
        out.push_str("series");
    } else {
        out.push_str(trimmed);
    }
}

fn write_om_header(out: &mut String, name: &str, ty: &str, unit: Option<&str>, help: &str) {
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(ty);
    out.push('\n');
    if let Some(u) = unit.filter(|s| !s.is_empty()) {
        out.push_str("# UNIT ");
        out.push_str(name);
        out.push(' ');
        out.push_str(u);
        out.push('\n');
    }
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    write_escaped_label(out, help);
    out.push('\n');
}

fn openmetrics_unit_scale(unit: &str) -> (&'static str, f64) {
    match unit.trim() {
        "GB" => ("bytes", GB_TO_BYTES),
        "GiB" => ("bytes", GIB_TO_BYTES),
        "MB" => ("bytes", MB_TO_BYTES),
        "MiB" => ("bytes", MIB_TO_BYTES),
        "KB" => ("bytes", KB_TO_BYTES),
        "KiB" => ("bytes", KIB_TO_BYTES),
        "By" | "bytes" => ("bytes", 1.0),
        "%" | "pct" => ("ratio", 0.01),
        "ratio" | "1" => ("ratio", 1.0),
        "s" | "sec" | "seconds" => ("seconds", 1.0),
        "ms" => ("seconds", 1e-3),
        "us" | "µs" => ("seconds", 1e-6),
        "USD" | "usd" => ("usd", 1.0),
        _ => ("", 1.0),
    }
}

/// Render [`MaintTelemetryDigestV1`] as CNCF OpenMetrics 1.0 exposition text with default zero push-bus counters.
#[must_use]
pub fn render_openmetrics_1_0(d: &MaintTelemetryDigestV1) -> String {
    render_openmetrics_1_0_with_push_stats(d, &PushTelemetryStats::default())
}

/// Render [`MaintTelemetryDigestV1`] + explicit transport [`PushTelemetryStats`] as CNCF OpenMetrics 1.0 text.
#[must_use]
pub fn render_openmetrics_1_0_with_push_stats(
    d: &MaintTelemetryDigestV1,
    pm: &PushTelemetryStats,
) -> String {
    let mut out = String::with_capacity(4096);
    let mut wk = String::with_capacity(d.window.kind.len() + 4);
    write_escaped_label(&mut wk, &d.window.kind);

    write_om_header(
        &mut out,
        "maint_storage_reclaimed_bytes",
        "gauge",
        Some("bytes"),
        "Storage space reclaimed in rolling window (bytes).",
    );
    for (vol, gib) in &d.domains.storage_reclaim.by_volume_gib {
        let bytes = (*gib * GIB_TO_BYTES).round();
        out.push_str("maint_storage_reclaimed_bytes{window=\"");
        out.push_str(&wk);
        out.push_str("\",volume=\"");
        write_escaped_label(&mut out, vol);
        let _ = writeln!(out, "\"}} {bytes:.0}");
    }
    if d.domains.storage_reclaim.by_volume_gib.is_empty() {
        let bytes = (d.kpis.storage_reclaimed_gib * GIB_TO_BYTES).round();
        let _ = writeln!(
            out,
            "maint_storage_reclaimed_bytes{{window=\"{wk}\",volume=\"all\"}} {bytes:.0}"
        );
    }

    write_om_header(
        &mut out,
        "maint_storage_lzx_saved_bytes",
        "gauge",
        Some("bytes"),
        "Net bytes saved via transparent LZX compression in rolling window.",
    );
    let _ = writeln!(
        out,
        "maint_storage_lzx_saved_bytes{{window=\"{wk}\"}} {:.0}",
        (d.kpis.lzx_saved_gib * GIB_TO_BYTES).round()
    );

    if !d.domains.storage_reclaim.volume_forecasts.is_empty() {
        write_om_header(
            &mut out,
            "maint_volume_free_bytes",
            "gauge",
            Some("bytes"),
            "Current free bytes on monitored fixed volumes.",
        );
        for vf in &d.domains.storage_reclaim.volume_forecasts {
            let bytes = (vf.free_gib * GIB_TO_BYTES).round();
            out.push_str("maint_volume_free_bytes{volume=\"");
            write_escaped_label(&mut out, &vf.volume_id);
            out.push_str("\",role=\"");
            write_escaped_label(&mut out, &vf.role);
            out.push_str("\",watermark=\"");
            write_escaped_label(&mut out, &vf.watermark);
            let _ = writeln!(out, "\"}} {bytes:.0}");
        }
    }

    write_om_header(
        &mut out,
        "maint_memory_vram_reclaimed_bytes",
        "gauge",
        Some("bytes"),
        "RAM and VRAM reclaimed in rolling window (bytes).",
    );
    let _ = writeln!(
        out,
        "maint_memory_vram_reclaimed_bytes{{window=\"{wk}\"}} {:.0}",
        (d.kpis.mem_vram_reclaimed_gib * GIB_TO_BYTES).round()
    );

    if let Some(hit) = d.kpis.avg_copy_hit_pct {
        write_om_header(
            &mut out,
            "maint_memory_file_cache_copy_hit_ratio",
            "gauge",
            Some("ratio"),
            "Average OS file-cache copy-read hit ratio (0..1).",
        );
        let _ = writeln!(
            out,
            "maint_memory_file_cache_copy_hit_ratio{{window=\"{wk}\"}} {:.4}",
            hit / 100.0
        );
    }

    if let Some(healthy) = d.kpis.audit_healthy_pct {
        write_om_header(
            &mut out,
            "maint_audit_healthy_ratio",
            "gauge",
            Some("ratio"),
            "Ratio of HEALTHY governance audits in window (0..1).",
        );
        let _ = writeln!(
            out,
            "maint_audit_healthy_ratio{{window=\"{wk}\"}} {:.4}",
            healthy / 100.0
        );
    }

    write_om_header(
        &mut out,
        "maint_ai_requests",
        "gauge",
        None,
        "Tracked AI assistant API requests in rolling window.",
    );
    let _ = writeln!(
        out,
        "maint_ai_requests{{window=\"{wk}\"}} {}",
        d.kpis.ai_requests
    );

    write_om_header(
        &mut out,
        "maint_ai_cost_usd",
        "gauge",
        Some("usd"),
        "Aggregated AI token cost in USD.",
    );
    let _ = writeln!(
        out,
        "maint_ai_cost_usd{{window=\"{wk}\"}} {:.4}",
        d.kpis.ai_cost_usd
    );

    write_om_header(
        &mut out,
        "maint_ai_cache_hit_ratio",
        "gauge",
        Some("ratio"),
        "Aggregated AI prompt cache hit ratio (0..1).",
    );
    let _ = writeln!(
        out,
        "maint_ai_cache_hit_ratio{{window=\"{wk}\"}} {:.4}",
        d.kpis.ai_cache_hit_pct / 100.0
    );

    let mut family_name = String::with_capacity(64);
    for s in &d.curves {
        if let Some(latest) = s.stats.latest {
            let (om_unit, scale) = openmetrics_unit_scale(&s.unit);
            family_name.clear();
            family_name.push_str("maint_series_");
            write_sanitized_stripped_id(&mut family_name, &s.id);
            if !om_unit.is_empty() {
                family_name.push('_');
                family_name.push_str(om_unit);
            }
            let is_counter = s.metric_kind == "cumulative";
            write_om_header(
                &mut out,
                &family_name,
                if is_counter { "counter" } else { "gauge" },
                (!om_unit.is_empty()).then_some(om_unit),
                &s.title,
            );
            out.push_str(&family_name);
            if is_counter {
                out.push_str("_total");
            }
            out.push_str("{window=\"");
            out.push_str(&wk);
            out.push_str("\",domain=\"");
            write_escaped_label(&mut out, &s.domain);
            let _ = writeln!(out, "\"}} {:.6}", latest * scale);
        }
    }

    let lm = log_metrics_snapshot();
    let static_counters: [(&str, &str, u64); 7] = [
        (
            "maint_log_events",
            "Structured central JSONL log events written in current process.",
            lm.written,
        ),
        (
            "maint_log_component_writes",
            "Redacted component log writes in current process.",
            lm.component_writes,
        ),
        (
            "maint_log_suppressed",
            "Duplicate burst log events collapsed by storm guard.",
            lm.suppressed_storm,
        ),
        (
            "maint_log_dropped",
            "Log writes dropped due to cross-process lock timeout.",
            lm.dropped_lock_timeout,
        ),
        (
            "maint_telemetry_push_delivered",
            "Successfully delivered webhook and OTLP telemetry frames.",
            pm.delivered_total,
        ),
        (
            "maint_telemetry_push_dropped",
            "Failed webhook and OTLP telemetry frames routed to DLQ.",
            pm.dropped_total,
        ),
        (
            "maint_telemetry_push_dlq_written",
            "Telemetry frames persisted to bounded push-dlq.jsonl.",
            pm.dlq_written_total,
        ),
    ];
    for (name, help, val) in static_counters {
        write_om_header(&mut out, name, "counter", None, help);
        let _ = writeln!(out, "{name}_total {val}");
    }

    let nh = &d.domains.network_health;
    if nh.total_samples > 0 {
        if let Some(p50) = nh.p50_ms {
            write_om_header(
                &mut out,
                "maint_network_probe_latency_p50_seconds",
                "gauge",
                Some("seconds"),
                "Network probe median latency in seconds.",
            );
            let _ = writeln!(
                out,
                "maint_network_probe_latency_p50_seconds{{window=\"{wk}\"}} {:.6}",
                p50 / 1000.0
            );
        }
        if let Some(p95) = nh.p95_ms {
            write_om_header(
                &mut out,
                "maint_network_probe_latency_p95_seconds",
                "gauge",
                Some("seconds"),
                "Network probe p95 latency in seconds.",
            );
            let _ = writeln!(
                out,
                "maint_network_probe_latency_p95_seconds{{window=\"{wk}\"}} {:.6}",
                p95 / 1000.0
            );
        }
        if let Some(p99) = nh.p99_ms {
            write_om_header(
                &mut out,
                "maint_network_probe_latency_p99_seconds",
                "gauge",
                Some("seconds"),
                "Network probe p99 latency in seconds.",
            );
            let _ = writeln!(
                out,
                "maint_network_probe_latency_p99_seconds{{window=\"{wk}\"}} {:.6}",
                p99 / 1000.0
            );
        }
        write_om_header(
            &mut out,
            "maint_network_probe_errors",
            "counter",
            None,
            "Total failed network probes in digest window.",
        );
        let _ = writeln!(
            out,
            "maint_network_probe_errors_total{{window=\"{wk}\"}} {}",
            nh.error_samples
        );
        write_om_header(
            &mut out,
            "maint_network_probe_cusum_alerts",
            "counter",
            None,
            "Total CUSUM latency drift alerts detected across network probe targets.",
        );
        let _ = writeln!(
            out,
            "maint_network_probe_cusum_alerts_total{{window=\"{wk}\"}} {}",
            nh.cusum_drift_alerts
        );
    }

    write_om_header(
        &mut out,
        "maint_governance_unconsumed_permits_dropped",
        "counter",
        None,
        "Linear governance permits dropped without consumption.",
    );
    let _ = writeln!(
        out,
        "maint_governance_unconsumed_permits_dropped_total {}",
        maint_governance_core::unconsumed_dropped_count()
    );

    write_om_header(
        &mut out,
        "maint_telemetry_push_last_latency_seconds",
        "gauge",
        Some("seconds"),
        "Last push sink delivery latency in seconds.",
    );
    let _ = writeln!(
        out,
        "maint_telemetry_push_last_latency_seconds {:.6}",
        pm.last_latency_us as f64 / 1_000_000.0
    );

    out.push_str("# EOF\n");
    out
}
