//! Parse `cargo check/build --timings=json` NDJSON into slowest crate units and parallelism bottlenecks.

use crate::hidden_command;
use maint_ops::deploy::resolve_repo_root;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CompileUnitTiming {
    pub package: String,
    pub target_name: String,
    pub mode: String,
    pub duration_sec: f64,
    pub rmeta_sec: Option<f64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimingsHotspotReport {
    pub ok: bool,
    pub schema: u32,
    pub unit_count: usize,
    pub total_cpu_sec: f64,
    pub max_end_sec: f64,
    pub avg_parallelism: f64,
    pub slowest_units: Vec<CompileUnitTiming>,
}

#[must_use]
pub fn parse_cargo_timings_ndjson(raw: &str, top_n: usize) -> TimingsHotspotReport {
    let mut units = Vec::new();
    let mut total_cpu_sec = 0.0_f64;
    let mut max_end_sec = 0.0_f64;

    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if v.get("reason").and_then(Value::as_str) != Some("timing-info") {
            continue;
        }
        let pkg = v
            .get("package_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_owned();
        let target_name = v
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mode = v
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("build")
            .to_owned();
        let duration_sec = v.get("duration").and_then(Value::as_f64).unwrap_or(0.0);
        let rmeta_sec = v.get("rmeta_time").and_then(Value::as_f64);
        let end_sec = duration_sec;
        total_cpu_sec += duration_sec;
        max_end_sec = max_end_sec.max(end_sec);
        units.push(CompileUnitTiming {
            package: pkg,
            target_name,
            mode,
            duration_sec: (duration_sec * 1000.0).round() / 1000.0,
            rmeta_sec: rmeta_sec.map(|r| (r * 1000.0).round() / 1000.0),
        });
    }

    units.sort_by(|a, b| b.duration_sec.total_cmp(&a.duration_sec));
    let unit_count = units.len();
    units.truncate(top_n);
    let avg_parallelism = if max_end_sec > 0.0 {
        ((total_cpu_sec / max_end_sec) * 100.0).round() / 100.0
    } else {
        0.0
    };

    TimingsHotspotReport {
        ok: true,
        schema: 1,
        unit_count,
        total_cpu_sec: (total_cpu_sec * 100.0).round() / 100.0,
        max_end_sec: (max_end_sec * 100.0).round() / 100.0,
        avg_parallelism,
        slowest_units: units,
    }
}

pub fn run_hotspot_timings(
    input_path: Option<&Path>,
    run_check: bool,
    top_n: usize,
) -> anyhow::Result<TimingsHotspotReport> {
    if let Some(p) = input_path {
        let raw = fs::read_to_string(p)?;
        return Ok(parse_cargo_timings_ndjson(&raw, top_n));
    }
    if run_check {
        let root = resolve_repo_root()?;
        let out = hidden_command("cargo")
            .current_dir(&root)
            .args([
                "check",
                "--workspace",
                "--locked",
                "--message-format",
                "json",
                "-Z",
                "unstable-options",
            ])
            .output();
        if let Ok(o) = out {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if stdout.contains("timing-info") {
                return Ok(parse_cargo_timings_ndjson(&stdout, top_n));
            }
        }
        let html_out = hidden_command("cargo")
            .current_dir(&root)
            .args(["check", "--workspace", "--locked", "--timings"])
            .output()?;
        if !html_out.status.success() {
            anyhow::bail!(
                "cargo check --timings failed: {}",
                String::from_utf8_lossy(&html_out.stderr).trim()
            );
        }
    }
    anyhow::bail!(
        "pass `--input <cargo-timings.ndjson>` or inspect `target/cargo-timings/cargo-timing.html`"
    )
}
