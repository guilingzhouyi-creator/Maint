use maint_win32::hidden_command;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct BaselineDoc {
    pub schema: u32,
    #[serde(rename = "updatedAtUtc")]
    pub updated_at_utc: String,
    pub tolerance: ToleranceSpec,
    pub binaries: serde_json::Map<String, Value>,
    pub microbenchmarks: serde_json::Map<String, Value>,
    #[serde(rename = "sandboxCli")]
    pub sandbox_cli: serde_json::Map<String, Value>,
    #[serde(rename = "liveHostReadOnly")]
    pub live_host_read_only: serde_json::Map<String, Value>,
}

impl Default for BaselineDoc {
    fn default() -> Self {
        Self {
            schema: 1,
            updated_at_utc: String::new(),
            tolerance: ToleranceSpec::default(),
            binaries: serde_json::Map::new(),
            microbenchmarks: serde_json::Map::new(),
            sandbox_cli: serde_json::Map::new(),
            live_host_read_only: serde_json::Map::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct ToleranceSpec {
    #[serde(rename = "microRegressionPct")]
    pub micro_regression_pct: f64,
    #[serde(rename = "microMinDeltaUs")]
    pub micro_min_delta_us: f64,
    #[serde(rename = "cliRegressionPct")]
    pub cli_regression_pct: f64,
    #[serde(rename = "cliMinDeltaMs")]
    pub cli_min_delta_ms: f64,
}

impl Default for ToleranceSpec {
    fn default() -> Self {
        Self {
            micro_regression_pct: 50.0,
            micro_min_delta_us: 150.0,
            cli_regression_pct: 45.0,
            cli_min_delta_ms: 40.0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BenchMetricRow {
    pub layer: String,
    pub metric: String,
    pub unit: String,
    pub baseline: f64,
    pub current: f64,
    #[serde(rename = "maxSla")]
    pub max_sla: f64,
    #[serde(rename = "deltaPct")]
    pub delta_pct: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BenchGateReport {
    pub ok: bool,
    pub schema: u32,
    #[serde(rename = "generatedUtc")]
    pub generated_utc: String,
    pub mode: String,
    #[serde(rename = "failCount")]
    pub fail_count: usize,
    #[serde(rename = "warnCount")]
    pub warn_count: usize,
    pub results: Vec<BenchMetricRow>,
}

#[derive(Debug, Clone)]
pub(crate) struct BenchGateOpts {
    pub record: bool,
    pub exe_path: Option<PathBuf>,
    pub live_home: PathBuf,
    pub baseline_path: Option<PathBuf>,
    pub sandbox_only: bool,
    pub include_live_host_readonly: bool,
    pub skip_micro: bool,
    pub strict_baseline: bool,
    pub iterations: usize,
    pub out_json: Option<PathBuf>,
    pub out_md: Option<PathBuf>,
}

pub(crate) fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

pub(crate) fn measure_cmd_median_ms(
    exe: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
    allowed_exits: &[i32],
    runs: usize,
    before_each: Option<&dyn Fn()>,
) -> anyhow::Result<f64> {
    measure_cmd_median_ms_with_env(
        exe,
        args,
        stdin_payload,
        allowed_exits,
        runs,
        before_each,
        &[],
    )
}

pub(crate) fn measure_cmd_median_ms_with_env(
    exe: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
    allowed_exits: &[i32],
    runs: usize,
    before_each: Option<&dyn Fn()>,
    envs: &[(&str, &str)],
) -> anyhow::Result<f64> {
    let run_once = || -> anyhow::Result<f64> {
        if let Some(cb) = before_each {
            cb();
        }
        let start = Instant::now();
        let status_code = if let Some(sin_txt) = stdin_payload {
            let mut cmd = hidden_command(exe);
            for (k, v) in envs {
                cmd.env(k, v);
            }
            let mut child = cmd
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            if let Some(mut sin) = child.stdin.take() {
                let _ = sin.write_all(sin_txt.as_bytes());
            }
            child.wait()?.code().unwrap_or(-1)
        } else {
            let mut cmd = hidden_command(exe);
            for (k, v) in envs {
                cmd.env(k, v);
            }
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?
                .code()
                .unwrap_or(-1)
        };
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if !allowed_exits.contains(&status_code) {
            anyhow::bail!(
                "benchmark command {} {:?} exited code={status_code}",
                exe.display(),
                args
            );
        }
        Ok(elapsed_ms)
    };

    // 1 warmup
    let _ = run_once()?;
    let eff_runs = runs.max(1);
    let mut samples = Vec::with_capacity(eff_runs);
    for _ in 0..eff_runs {
        samples.push(run_once()?);
    }
    Ok(median(&mut samples))
}

pub(crate) fn resolve_default_baseline(exe: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p = cwd.join("benches").join("baseline.json");
        if p.is_file() {
            return Some(p);
        }
    }
    for anc in exe.ancestors() {
        let cand = anc.join("benches").join("baseline.json");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub(crate) fn resolve_cargo_toml_near(baseline: &Path) -> Option<PathBuf> {
    baseline
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("Cargo.toml"))
        .filter(|p| p.is_file())
}

pub(crate) struct BenchAccumulator {
    pub rows: Vec<BenchMetricRow>,
    pub fail_count: usize,
    pub warn_count: usize,
    pub strict_baseline: bool,
}

pub(crate) struct BenchRecord<'a> {
    pub layer: &'a str,
    pub metric: &'a str,
    pub unit: &'a str,
    pub current: f64,
    pub base_val: f64,
    pub max_sla: f64,
    pub reg_pct: f64,
    pub min_delta: f64,
}

impl BenchAccumulator {
    pub fn new(strict_baseline: bool) -> Self {
        Self {
            rows: Vec::new(),
            fail_count: 0,
            warn_count: 0,
            strict_baseline,
        }
    }

    pub fn record_metric(&mut self, rec: BenchRecord<'_>) {
        let delta_pct = if rec.base_val > 0.0 {
            ((rec.current - rec.base_val) / rec.base_val) * 100.0
        } else {
            0.0
        };
        let soft_limit = if rec.base_val > 0.0 {
            (rec.base_val * (1.0 + rec.reg_pct / 100.0)).max(rec.base_val + rec.min_delta)
        } else {
            rec.max_sla
        };
        let status = if rec.current > rec.max_sla {
            self.fail_count += 1;
            "FAIL"
        } else if rec.base_val > 0.0 && rec.current > soft_limit {
            if self.strict_baseline {
                self.fail_count += 1;
                "FAIL"
            } else {
                self.warn_count += 1;
                "WARN"
            }
        } else {
            "PASS"
        };
        self.rows.push(BenchMetricRow {
            layer: rec.layer.to_owned(),
            metric: rec.metric.to_owned(),
            unit: rec.unit.to_owned(),
            baseline: round2(rec.base_val),
            current: round2(rec.current),
            max_sla: round2(rec.max_sla),
            delta_pct: round1(delta_pct),
            status: status.to_owned(),
        });
    }
}

#[must_use]
pub(crate) fn format_bench_table(rep: &BenchGateReport) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "{:<11} {:<36} {:>11} {:>11} {:>11} {:>8} {:<6}",
        "Layer", "Metric", "Baseline", "Current", "MaxSLA", "Delta%", "Status"
    ));
    out.push("-".repeat(100));
    for r in &rep.results {
        let b = format!("{}{}", r.baseline, r.unit);
        let c = format!("{}{}", r.current, r.unit);
        let m = format!("{}{}", r.max_sla, r.unit);
        let d = if r.delta_pct >= 0.0 {
            format!("+{}%", r.delta_pct)
        } else {
            format!("{}%", r.delta_pct)
        };
        out.push(format!(
            "{:<11} {:<36} {:>11} {:>11} {:>11} {:>8} {:<6}",
            r.layer, r.metric, b, c, m, d, r.status
        ));
    }
    out.push(format!(
        "BENCH_SUITE_{} mode={} metrics={} failures={} warnings={}",
        if rep.ok { "PASS" } else { "FAIL" },
        rep.mode,
        rep.results.len(),
        rep.fail_count,
        rep.warn_count
    ));
    out.join("\n")
}
