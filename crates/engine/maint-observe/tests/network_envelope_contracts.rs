//! Wave 2 contract tests: NetworkProbeEnvelope (DdSketch/EWMA/CUSUM), 5th digest domain,
//! OTLP latency histogram activation, OpenMetrics export, and read-only `collect(network_envelope)`.

use maint_core::network_envelope::{
    NetworkProbeSample, append_network_probe_sample, summarize_network_probe_envelope,
};
use maint_core::probes::Probe;
use maint_core::{ExecutionContext, ExposurePolicy};

#[test]
fn network_envelope_computes_quantiles_jitter_cusum_and_wires_otlp_openmetrics()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let main_dir = tmp.path().join("home");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(main_dir.join("config"))?;
    std::fs::create_dir_all(out_dir.join("analytics"))?;

    let base_ts = maint_core::UtcTimestamp::now();
    // 10 steady baseline samples around 20ms, followed by 8 degraded samples around 250ms to trigger CUSUM
    for i in 0..18usize {
        let is_degraded = i >= 10;
        let ts = (base_ts - maint_core::TimeDelta::minutes((20 - i) as i64)).to_iso_z();
        let ms = if is_degraded {
            240.0 + (i as f64)
        } else {
            18.0 + ((i % 3) as f64)
        };
        append_network_probe_sample(
            &out_dir,
            NetworkProbeSample {
                ts_utc: ts,
                target_id: "doh-primary".to_owned(),
                probe_kind: "doh".to_owned(),
                ok: i != 15,
                elapsed_ms: ms,
                http_status: if i == 15 { Some(504) } else { Some(200) },
                error_code: (i == 15).then(|| "timeout".to_owned()),
                trace_id: Some(format!("trace-net-{i}")),
            },
        )?;
    }

    let summary = summarize_network_probe_envelope(&out_dir, None, None);
    if summary.total_samples != 18 || summary.ok_samples != 17 || summary.error_samples != 1 {
        return Err(format!("unexpected counts: {summary:?}").into());
    }
    if summary.timeout_samples != 1 {
        return Err(format!("expected 1 timeout sample, got {}", summary.timeout_samples).into());
    }
    if summary.cusum_drift_alerts == 0 {
        return Err("expected CUSUM drift alert on 20ms -> 250ms step shift".into());
    }
    if summary.p95_ms.is_none_or(|p95| p95 < 200.0) {
        return Err(format!("expected p95 >= 200ms, got {:?}", summary.p95_ms).into());
    }

    // Verify read-only `maint_observe::facade::collect` with Probe::NetworkEnvelope
    let ctx = ExecutionContext::enter(
        Some("trace-collect"),
        Some("op-collect"),
        None,
        ExposurePolicy {
            telemetry_enabled: true,
            ..Default::default()
        },
        None,
    );
    let collected = maint_observe::facade::collect::collect(
        &[Probe::NetworkEnvelope],
        &main_dir,
        &out_dir,
        &ctx,
        true,
    )?;
    if collected["ok"] != serde_json::Value::Bool(true)
        || collected["results"][0]["probe"] != serde_json::Value::String("network_envelope".into())
        || collected["results"][0]["data"]["totalSamples"] != serde_json::json!(18)
    {
        return Err(format!("unexpected collect payload: {collected}").into());
    }

    #[cfg(feature = "telemetry-digest")]
    {
        let digest = maint_observe::telemetry_digest::compute_telemetry_digest(
            &out_dir,
            &main_dir,
            &maint_observe::telemetry_digest::DigestWindowQuery::default(),
            Some(base_ts),
        )?;
        if digest.domains.network_health.total_samples != 18 {
            return Err(format!(
                "digest network_health mismatch: {:?}",
                digest.domains.network_health
            )
            .into());
        }
        let otlp = maint_observe::telemetry_digest::build_otlp_metrics_json(&digest);
        let has_hist = otlp
            .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|m| {
                    m.get("name").and_then(serde_json::Value::as_str)
                        == Some("maint.network.probe.latency")
                        && m.get("histogram").is_some()
                })
            });
        if !has_hist {
            return Err(
                format!("missing maint.network.probe.latency histogram in OTLP: {otlp}").into(),
            );
        }
        let prom = maint_observe::telemetry_digest::render_openmetrics_1_0(&digest);
        for needle in [
            "maint_network_probe_latency_p50_seconds",
            "maint_network_probe_latency_p95_seconds",
            "maint_network_probe_latency_p99_seconds",
            "maint_network_probe_errors_total",
            "maint_network_probe_cusum_alerts_total",
            "maint_governance_unconsumed_permits_dropped_total",
        ] {
            if !prom.contains(needle) {
                return Err(format!("OpenMetrics missing `{needle}`:\n{prom}").into());
            }
        }
    }
    Ok(())
}
