//! Bounded read-only fan-out. Only typed projections cross the transport boundary.
use maint_core::{ExecutionContext, OutPaths, PortOutcome, UtcTimestamp, probes::Probe};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Collection {
    schema_version: &'static str,
    ok: bool,
    sampled_at_utc: String,
    elapsed_us: u64,
    results: Vec<Row>,
}

#[derive(Serialize)]
struct Row {
    probe: &'static str,
    #[serde(flatten)]
    result: Reading,
}

#[derive(Serialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
enum Reading {
    Ok(Data),
    Missing,
    Invalid,
    Unsupported,
    Unavailable,
    Disabled,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Data {
    Memory {
        total_bytes: String,
        available_bytes: String,
    },
    Uptime {
        seconds: u64,
    },
    Logs {
        central_jsonl_bytes: String,
    },
    Digest {
        generated_at_utc: String,
        ai_requests: i64,
        audit_healthy_pct: Option<f64>,
    },
    NetworkEnvelope {
        total_samples: u64,
        error_samples: u64,
        cusum_drift_alerts: u64,
        p95_ms: Option<f64>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    schema_version: String,
    generated_at_utc: String,
    kpis: Kpis,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kpis {
    ai_requests: i64,
    audit_healthy_pct: Option<f64>,
}

fn cached_digest(path: &Path) -> Reading {
    let raw = match super::read_bounded_json_text(
        path,
        maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES,
    ) {
        Ok(s) => s,
        Err(maint_core::MaintError::IoPath { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Reading::Missing;
        }
        Err(maint_core::MaintError::InvalidConfig(_)) => return Reading::Invalid,
        Err(_) => return Reading::Unavailable,
    };
    let Ok(s) = maint_core::from_json_bytes::<Snapshot>(raw.as_bytes()) else {
        return Reading::Invalid;
    };
    let Some(ts) = maint_core::parse_rfc3339(&s.generated_at_utc) else {
        return Reading::Invalid;
    };
    if s.schema_version != "1.0"
        || s.kpis.ai_requests < 0
        || s.kpis
            .audit_healthy_pct
            .is_some_and(|pct| !(0.0..=100.0).contains(&pct))
    {
        return Reading::Invalid;
    }
    Reading::Ok(Data::Digest {
        generated_at_utc: ts.to_iso_z(),
        ai_requests: s.kpis.ai_requests,
        audit_healthy_pct: s.kpis.audit_healthy_pct,
    })
}

fn read_one(probe: Probe, main: &Path, out: &Path, telemetry: bool) -> Reading {
    let port = maint_core::platform_ports().host_telemetry;
    match probe {
        Probe::Memory => match port.physical_memory() {
            PortOutcome::Ok(m) if m.total_bytes != 0 && m.available_bytes <= m.total_bytes => {
                Reading::Ok(Data::Memory {
                    total_bytes: m.total_bytes.to_string(),
                    available_bytes: m.available_bytes.to_string(),
                })
            }
            PortOutcome::Ok(_) => Reading::Invalid,
            PortOutcome::Unsupported(_) => Reading::Unsupported,
            PortOutcome::Err(_) => Reading::Unavailable,
        },
        Probe::Uptime => match port.query_uptime_secs() {
            PortOutcome::Ok(seconds) => Reading::Ok(Data::Uptime { seconds }),
            PortOutcome::Unsupported(_) => Reading::Unsupported,
            PortOutcome::Err(_) => Reading::Unavailable,
        },
        Probe::Digest | Probe::LogsHealth | Probe::NetworkEnvelope if !telemetry => {
            Reading::Disabled
        }
        Probe::Digest => cached_digest(&OutPaths::new(out).telemetry_digest_latest_json()),
        Probe::NetworkEnvelope => {
            let env_path = maint_core::network_envelope::network_envelope_path(out);
            if !env_path.is_file() {
                Reading::Missing
            } else {
                let s =
                    maint_core::network_envelope::summarize_network_probe_envelope(out, None, None);
                Reading::Ok(Data::NetworkEnvelope {
                    total_samples: s.total_samples,
                    error_samples: s.error_samples,
                    cusum_drift_alerts: s.cusum_drift_alerts,
                    p95_ms: s.p95_ms,
                })
            }
        }
        Probe::LogsHealth => {
            let cfg = maint_core::cached_logging_policy(main);
            let file = Path::new(&cfg.central_jsonl);
            if file.file_name() != Some(file.as_os_str())
                || cfg.central_jsonl.contains(['/', '\\', ':'])
            {
                return Reading::Invalid;
            }
            match std::fs::symlink_metadata(OutPaths::new(out).logs_dir().join(file)) {
                Ok(meta) if meta.is_file() => Reading::Ok(Data::Logs {
                    central_jsonl_bytes: meta.len().to_string(),
                }),
                Ok(_) => Reading::Invalid,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Reading::Missing,
                Err(_) => Reading::Unavailable,
            }
        }
    }
}

fn read_rows(
    ids: &[Probe],
    main: &Path,
    out: &Path,
    telemetry: bool,
    cancel: &AtomicBool,
) -> Vec<Row> {
    ids.iter()
        .take_while(|_| !cancel.load(Ordering::Acquire))
        .map(|&probe| Row {
            probe: probe.name(),
            result: read_one(probe, main, out, telemetry),
        })
        .collect()
}

/// A single helper overlaps independent reads. Never spawn one thread per
/// requested probe. If the OS rejects thread creation use the caller's lane.
pub fn collect(
    ids: &[Probe],
    main: &Path,
    out: &Path,
    ctx: &ExecutionContext<'_>,
    allow_telemetry: bool,
) -> maint_core::error::Result<serde_json::Value> {
    ctx.check_cancelled("collect")?;
    if ids.is_empty()
        || ids.len() > Probe::ALL.len()
        || ids.iter().enumerate().any(|(i, p)| ids[..i].contains(p))
    {
        return Err(maint_core::MaintError::InvalidConfig(
            "invalid probe selection".into(),
        ));
    }
    let start = Instant::now();
    let sampled_at_utc = UtcTimestamp::now()
        .format_iso_nanos_z_stack(&mut [0; 30])
        .to_owned();
    let cancel = ctx.cancel.as_ref();
    let telemetry = allow_telemetry && ctx.exposure.telemetry_enabled;
    let run = |group: &[Probe]| read_rows(group, main, out, telemetry, cancel);
    let results = if ids.len() == 1 {
        run(ids)
    } else {
        std::thread::scope(|scope| {
            let (left, right) = ids.split_at(ids.len().div_ceil(2));
            let Ok(job) = std::thread::Builder::new()
                .name("maint-probes".into())
                .spawn_scoped(scope, || run(right))
            else {
                return run(ids);
            };
            let mut rows = run(left);
            match job.join() {
                Ok(tail) => rows.extend(tail),
                Err(_) => rows.extend(right.iter().map(|p| Row {
                    probe: p.name(),
                    result: Reading::Unavailable,
                })),
            }
            rows
        })
    };
    ctx.check_cancelled("collect")?;
    Ok(maint_core::to_json_value(Collection {
        schema_version: "maint.observe.collect.v1",
        ok: results.iter().all(|r| matches!(r.result, Reading::Ok(_))),
        sampled_at_utc,
        elapsed_us: u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
        results,
    })?)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SamplingLimits {
    max_samples: u64,
    min_interval_ms: u64,
    max_interval_ms: u64,
    replay_frames: usize,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Capabilities<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    sampling: Option<SamplingLimits>,
    ok: bool,
    schema_version: &'static str,
    probe_schema: &'static str,
    platform: &'static str,
    role: &'a str,
    profile: &'a str,
    transport: &'static str,
    workflow: bool,
    tasks: bool,
    sampling_config: bool,
    probes: Vec<maint_core::probes::ProbeDescriptor>,
}

/// Transport adapters supply the authenticated session, never user arguments.
pub fn capabilities(
    profile: &str,
    role: &str,
    stdio: bool,
    telemetry: bool,
    sampling_config: bool,
) -> maint_core::Result<serde_json::Value> {
    Ok(maint_core::to_json_value(Capabilities {
        ok: true,
        schema_version: "maint.capabilities.v1",
        probe_schema: "maint.probe.v1",
        platform: maint_core::platform_ports().identity.id,
        role,
        profile,
        transport: if stdio { "stdio" } else { "http" },
        sampling: stdio.then_some(SamplingLimits {
            max_samples: maint_core::probes::MAX_SAMPLES,
            min_interval_ms: *maint_core::probes::INTERVAL_MS.start(),
            max_interval_ms: *maint_core::probes::INTERVAL_MS.end(),
            replay_frames: maint_core::probes::REPLAY_FRAMES,
        }),
        workflow: stdio,
        tasks: stdio,
        sampling_config: stdio && sampling_config,
        probes: Probe::ALL
            .into_iter()
            .filter_map(|p| p.descriptor(telemetry))
            .collect(),
    })?)
}
