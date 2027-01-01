use super::super::types::{MaintTelemetryDigestV1, QuantitativeCurve};
use super::otlp_types::{
    OtlpAttr, OtlpDataPoint, OtlpExemplar, OtlpGauge, OtlpHistogram, OtlpHistogramDataPoint,
    OtlpMetric, OtlpMetricsRequest, OtlpResource, OtlpResourceMetrics, OtlpScope, OtlpScopeMetrics,
    OtlpStringVal, OtlpSum,
};
use maint_core::logging::parse_utc_datetime;
use serde_json::Value;
use std::borrow::Cow;

const GIB_TO_BYTES: f64 = 1_073_741_824.0;
const MIB_TO_BYTES: f64 = 1_048_576.0;
const KIB_TO_BYTES: f64 = 1_024.0;
const GB_TO_BYTES: f64 = 1_000_000_000.0;
const MB_TO_BYTES: f64 = 1_000_000.0;
const KB_TO_BYTES: f64 = 1_000.0;

#[inline]
pub(super) const fn otlp_attr<'a>(key: &'a str, val: &'a str) -> OtlpAttr<'a> {
    OtlpAttr {
        key,
        value: OtlpStringVal { string_value: val },
    }
}

fn otlp_os_type() -> &'static str {
    let id = maint_core::platform_ports().identity;
    match id.family {
        "windows" => "windows",
        "darwin" | "macos" => "darwin",
        "unix" | "linux" => match id.id {
            "darwin" | "macos" => "darwin",
            "freebsd" => "freebsd",
            "openbsd" => "openbsd",
            "netbsd" => "netbsd",
            _ => "linux",
        },
        _ => id.id,
    }
}

pub(super) fn otlp_resource() -> OtlpResource<'static> {
    OtlpResource {
        attributes: [
            otlp_attr("service.name", "maint"),
            otlp_attr("service.version", env!("CARGO_PKG_VERSION")),
            otlp_attr("os.type", otlp_os_type()),
            otlp_attr("telemetry.sdk.language", "rust"),
        ],
    }
}

/// Convert display unit into strict UCUM base units (`By`, `s`, `1`) plus multiplier.
fn otlp_ucum_unit_scale(unit: &str) -> (&'static str, f64) {
    match unit.trim() {
        "GiB" => ("By", GIB_TO_BYTES),
        "GB" => ("By", GB_TO_BYTES),
        "MiB" => ("By", MIB_TO_BYTES),
        "MB" => ("By", MB_TO_BYTES),
        "KiB" => ("By", KIB_TO_BYTES),
        "KB" => ("By", KB_TO_BYTES),
        "By" | "bytes" => ("By", 1.0),
        "%" | "pct" => ("1", 0.01),
        "s" | "sec" | "seconds" => ("s", 1.0),
        "ms" => ("s", 1e-3),
        "us" | "µs" => ("s", 1e-6),
        _ => ("1", 1.0),
    }
}

fn sum_double_metric<'a>(
    name: &'static str,
    description: &'static str,
    unit: &'static str,
    start_time_nano: &'a str,
    time_nano: &'a str,
    wk: &'a str,
    val: f64,
) -> OtlpMetric<'a> {
    OtlpMetric {
        name: Cow::Borrowed(name),
        description,
        unit,
        sum: Some(OtlpSum {
            data_points: vec![OtlpDataPoint {
                attributes: vec![otlp_attr("maint.window.kind", wk)],
                start_time_unix_nano: Some(start_time_nano),
                time_unix_nano: time_nano,
                as_double: Some(val),
                as_int: None,
            }],
            aggregation_temporality: 1,
            is_monotonic: true,
        }),
        gauge: None,
        histogram: None,
    }
}

fn curve_to_otlp_metric<'a>(
    s: &'a QuantitativeCurve,
    start_time_nano: &'a str,
    time_nano: &'a str,
    wk: &'a str,
) -> OtlpMetric<'a> {
    let latest_raw = s.stats.latest.or(s.stats.mean).unwrap_or(0.0);
    let (ucum_unit, scale) = otlp_ucum_unit_scale(&s.unit);
    let latest_val = latest_raw * scale;
    let mut attrs = vec![
        otlp_attr("maint.window.kind", wk),
        otlp_attr("maint.domain", &s.domain),
        otlp_attr("maint.aggregation", &s.aggregation),
    ];
    if s.unit.eq_ignore_ascii_case("USD") {
        attrs.push(otlp_attr("maint.currency", "USD"));
    }
    let name = Cow::Owned(format!("maint.{}", s.id));
    if s.metric_kind == "cumulative" {
        OtlpMetric {
            name,
            description: &s.title,
            unit: ucum_unit,
            sum: Some(OtlpSum {
                data_points: vec![OtlpDataPoint {
                    attributes: attrs,
                    start_time_unix_nano: Some(start_time_nano),
                    time_unix_nano: time_nano,
                    as_double: Some(latest_val),
                    as_int: None,
                }],
                aggregation_temporality: 2,
                is_monotonic: true,
            }),
            gauge: None,
            histogram: None,
        }
    } else {
        OtlpMetric {
            name,
            description: &s.title,
            unit: ucum_unit,
            sum: None,
            gauge: Some(OtlpGauge {
                data_points: vec![OtlpDataPoint {
                    attributes: attrs,
                    start_time_unix_nano: None,
                    time_unix_nano: time_nano,
                    as_double: Some(latest_val),
                    as_int: None,
                }],
            }),
            histogram: None,
        }
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON (`v1` `ExportMetricsServiceRequest`) payload.
#[must_use]
pub fn build_otlp_metrics_json(d: &MaintTelemetryDigestV1) -> Value {
    let start_time_nano = parse_utc_datetime(&d.window.from_utc)
        .map_or(0i128, |dt| dt.to_unix_nanos())
        .to_string();
    let time_nano = parse_utc_datetime(&d.generated_at_utc)
        .map_or(0i128, |dt| dt.to_unix_nanos())
        .to_string();
    let wk = &d.window.kind;
    let mut metrics: Vec<OtlpMetric<'_>> = vec![
        sum_double_metric(
            "maint.storage.reclaim.reclaimed",
            "Total reclaimed storage space in window",
            "By",
            &start_time_nano,
            &time_nano,
            wk,
            d.kpis.storage_reclaimed_gib * GIB_TO_BYTES,
        ),
        sum_double_metric(
            "maint.storage.reclaim.lzx_saved",
            "Net space saved by transparent LZX compression",
            "By",
            &start_time_nano,
            &time_nano,
            wk,
            d.kpis.lzx_saved_gib * GIB_TO_BYTES,
        ),
        sum_double_metric(
            "maint.memory_vram.reclaimed",
            "RAM/VRAM reclaimed in window",
            "By",
            &start_time_nano,
            &time_nano,
            wk,
            d.kpis.mem_vram_reclaimed_gib * GIB_TO_BYTES,
        ),
        OtlpMetric {
            name: Cow::Borrowed("maint.ai.requests"),
            description: "Tracked AI assistant API requests in window",
            unit: "1",
            sum: Some(OtlpSum {
                data_points: vec![OtlpDataPoint {
                    attributes: vec![otlp_attr("maint.window.kind", wk)],
                    start_time_unix_nano: Some(&start_time_nano),
                    time_unix_nano: &time_nano,
                    as_double: None,
                    as_int: Some(d.kpis.ai_requests.to_string()),
                }],
                aggregation_temporality: 1,
                is_monotonic: true,
            }),
            gauge: None,
            histogram: None,
        },
        OtlpMetric {
            name: Cow::Borrowed("maint.ai.cost"),
            description: "Aggregated AI API token cost in window (USD)",
            unit: "1",
            sum: None,
            gauge: Some(OtlpGauge {
                data_points: vec![OtlpDataPoint {
                    attributes: vec![
                        otlp_attr("maint.window.kind", wk),
                        otlp_attr("maint.currency", "USD"),
                    ],
                    start_time_unix_nano: None,
                    time_unix_nano: &time_nano,
                    as_double: Some(d.kpis.ai_cost_usd),
                    as_int: None,
                }],
            }),
            histogram: None,
        },
    ];

    let vol_points: Vec<OtlpDataPoint<'_>> = d
        .domains
        .storage_reclaim
        .volume_forecasts
        .iter()
        .map(|vf| OtlpDataPoint {
            attributes: vec![
                otlp_attr("maint.window.kind", wk),
                otlp_attr("system.filesystem.mountpoint", &vf.volume_id),
                otlp_attr("maint.volume.role", &vf.role),
                otlp_attr("maint.volume.watermark", &vf.watermark),
            ],
            start_time_unix_nano: None,
            time_unix_nano: &time_nano,
            as_double: Some(vf.free_gib * GIB_TO_BYTES),
            as_int: None,
        })
        .collect();
    if !vol_points.is_empty() {
        metrics.push(OtlpMetric {
            name: Cow::Borrowed("maint.volume.free_space"),
            description: "Current free space across monitored fixed volumes",
            unit: "By",
            sum: None,
            gauge: Some(OtlpGauge {
                data_points: vol_points,
            }),
            histogram: None,
        });
    }

    for c in &d.curves {
        metrics.push(curve_to_otlp_metric(c, &start_time_nano, &time_nano, wk));
    }

    let req = OtlpMetricsRequest {
        resource_metrics: [OtlpResourceMetrics {
            resource: otlp_resource(),
            scope_metrics: [OtlpScopeMetrics {
                scope: OtlpScope {
                    name: "maint_observe::telemetry_digest",
                    version: &d.schema_version,
                },
                metrics,
            }],
        }],
    };
    let mut root = maint_core::to_json_value(req).unwrap_or(Value::Null);
    if !d.domains.network_health.raw_latency_samples.is_empty() {
        let samples: Vec<(f64, Option<&str>, Option<&str>)> = d
            .domains
            .network_health
            .raw_latency_samples
            .iter()
            .map(|(ms, tid)| (*ms, tid.as_deref(), None))
            .collect();
        let hist = build_otlp_latency_histogram(
            "maint.network.probe.latency",
            "Network probe latency distribution (HTTPS, DoH, Peer, Push) in seconds",
            &samples,
            &start_time_nano,
            &time_nano,
        );
        if let Some(arr) = root
            .pointer_mut("/resourceMetrics/0/scopeMetrics/0/metrics")
            .and_then(Value::as_array_mut)
        {
            arr.push(hist);
        }
    }
    root
}

/// Build a standard OTLP/HTTP JSON `histogram` metric in UCUM base unit seconds (`s`) with optional causal exemplars.
#[must_use]
pub fn build_otlp_latency_histogram(
    name: &str,
    description: &str,
    samples_ms: &[(f64, Option<&str>, Option<&str>)],
    start_time_nano: &str,
    time_nano: &str,
) -> Value {
    const BOUNDS_SECS: [f64; 8] = [0.005, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];
    let mut bucket_counts = [0u64; 9];
    let mut sum = 0.0f64;
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut exemplars: Vec<OtlpExemplar<'_>> = Vec::new();

    for &(ms, trace_id, span_id) in samples_ms {
        if !ms.is_finite() || ms < 0.0 {
            continue;
        }
        let secs = ms / 1000.0;
        sum += secs;
        if secs < min_v {
            min_v = secs;
        }
        if secs > max_v {
            max_v = secs;
        }
        let idx = BOUNDS_SECS
            .iter()
            .position(|&b| secs <= b)
            .unwrap_or(BOUNDS_SECS.len());
        bucket_counts[idx] = bucket_counts[idx].saturating_add(1);
        if exemplars.len() < 8
            && let Some(tid) = trace_id.filter(|s| !s.trim().is_empty())
        {
            exemplars.push(OtlpExemplar {
                time_unix_nano: time_nano,
                as_double: secs,
                trace_id: tid,
                span_id: span_id.filter(|s| !s.trim().is_empty()),
            });
        }
    }
    let count: u64 = bucket_counts.iter().sum();
    let bucket_strs = bucket_counts.map(|c| c.to_string());
    let dp = OtlpHistogramDataPoint {
        start_time_unix_nano: start_time_nano,
        time_unix_nano: time_nano,
        count: count.to_string(),
        sum,
        explicit_bounds: &BOUNDS_SECS,
        bucket_counts: bucket_strs,
        min: (count > 0).then_some(min_v),
        max: (count > 0).then_some(max_v),
        exemplars: if count > 0 { exemplars } else { Vec::new() },
    };
    let metric = OtlpMetric {
        name: Cow::Borrowed(name),
        description,
        unit: "s",
        sum: None,
        gauge: None,
        histogram: Some(OtlpHistogram {
            data_points: [dp],
            aggregation_temporality: 1,
        }),
    };
    maint_core::to_json_value(metric).unwrap_or(Value::Null)
}
