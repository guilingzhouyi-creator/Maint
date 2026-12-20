use crate::hidden_command;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct BaselineDoc {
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
    #[serde(
        rename = "processResources",
        default,
        skip_serializing_if = "serde_json::Map::is_empty"
    )]
    pub process_resources: serde_json::Map<String, Value>,
    #[serde(
        rename = "diskFootprint",
        default,
        skip_serializing_if = "serde_json::Map::is_empty"
    )]
    pub disk_footprint: serde_json::Map<String, Value>,
    #[serde(
        rename = "layoutBudgets",
        default,
        skip_serializing_if = "serde_json::Map::is_empty"
    )]
    pub layout_budgets: serde_json::Map<String, Value>,
}

impl Default for BaselineDoc {
    fn default() -> Self {
        Self {
            schema: 3,
            updated_at_utc: String::new(),
            tolerance: ToleranceSpec::default(),
            binaries: serde_json::Map::new(),
            microbenchmarks: serde_json::Map::new(),
            sandbox_cli: serde_json::Map::new(),
            live_host_read_only: serde_json::Map::new(),
            process_resources: serde_json::Map::new(),
            disk_footprint: serde_json::Map::new(),
            layout_budgets: serde_json::Map::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ToleranceSpec {
    #[serde(rename = "microDriftPct")]
    pub micro_drift_pct: f64,
    #[serde(rename = "microRegressionPct")]
    pub micro_regression_pct: f64,
    #[serde(rename = "microMinDeltaUs")]
    pub micro_min_delta_us: f64,
    #[serde(rename = "cliDriftPct")]
    pub cli_drift_pct: f64,
    #[serde(rename = "cliRegressionPct")]
    pub cli_regression_pct: f64,
    #[serde(rename = "cliMinDeltaMs")]
    pub cli_min_delta_ms: f64,
    #[serde(rename = "binaryDriftPct")]
    pub binary_drift_pct: f64,
    #[serde(rename = "binaryRegressionPct")]
    pub binary_regression_pct: f64,
    #[serde(rename = "binaryMinDeltaBytes")]
    pub binary_min_delta_bytes: f64,
    #[serde(rename = "p95RatioWarn")]
    pub p95_ratio_warn: f64,
}

impl Default for ToleranceSpec {
    fn default() -> Self {
        Self {
            micro_drift_pct: 20.0,
            micro_regression_pct: 35.0,
            micro_min_delta_us: 25.0,
            cli_drift_pct: 18.0,
            cli_regression_pct: 30.0,
            cli_min_delta_ms: 15.0,
            binary_drift_pct: 8.0,
            binary_regression_pct: 12.0,
            binary_min_delta_bytes: 262_144.0,
            p95_ratio_warn: 3.0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchMetricRow {
    pub layer: String,
    pub metric: String,
    pub unit: String,
    pub baseline: f64,
    pub current: f64,
    #[serde(rename = "warnSla")]
    pub warn_sla: f64,
    #[serde(rename = "maxSla")]
    pub max_sla: f64,
    #[serde(rename = "deltaPct")]
    pub delta_pct: f64,
    #[serde(rename = "headroomPct")]
    pub headroom_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95: Option<f64>,
    pub tier: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchGateReport {
    pub ok: bool,
    pub schema: u32,
    #[serde(rename = "generatedUtc")]
    pub generated_utc: String,
    pub mode: String,
    #[serde(rename = "failCount")]
    pub fail_count: usize,
    #[serde(rename = "warnCount")]
    pub warn_count: usize,
    #[serde(rename = "driftCount")]
    pub drift_count: usize,
    #[serde(rename = "optimizedCount")]
    pub optimized_count: usize,
    #[serde(rename = "tailJitterCount")]
    pub tail_jitter_count: usize,
    #[serde(rename = "ratchetCandidates")]
    pub ratchet_candidates: Vec<String>,
    pub results: Vec<BenchMetricRow>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineCheckReport {
    pub ok: bool,
    pub baseline_path: String,
    pub base_ref: Option<String>,
    pub total_metrics: usize,
    pub tightened_count: usize,
    pub added_count: usize,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BenchGateOpts {
    pub record: bool,
    pub ratchet: bool,
    pub exe_path: Option<PathBuf>,
    pub live_home: PathBuf,
    pub baseline_path: Option<PathBuf>,
    pub sandbox_only: bool,
    pub binaries_only: bool,
    pub include_live_host_readonly: bool,
    pub skip_micro: bool,
    pub strict_baseline: bool,
    pub strict_drift: bool,
    pub iterations: usize,
    pub out_json: Option<PathBuf>,
    pub out_md: Option<PathBuf>,
}

#[inline]
pub fn round2(v: f64) -> f64 {
    maint_core::math::round_n(v, 2)
}

#[inline]
fn round1(v: f64) -> f64 {
    maint_core::math::round_n(v, 1)
}

#[inline]
fn median(values: &[f64]) -> f64 {
    maint_core::math::quantile(values, 0.5).unwrap_or(0.0)
}

pub fn measure_cmd_median_ms(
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

pub fn measure_cmd_median_ms_with_env(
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
    Ok(median(&samples))
}

pub fn resolve_default_baseline(exe: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p = maint_core::RepoPaths::new(&cwd).baseline_json();
        if p.is_file() {
            return Some(p);
        }
    }
    for anc in exe.ancestors() {
        let cand = maint_core::RepoPaths::new(anc).baseline_json();
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_cargo_toml_near(baseline: &Path) -> Option<PathBuf> {
    baseline
        .parent()
        .and_then(Path::parent)
        .map(|p| maint_core::RepoPaths::new(p).cargo_toml())
        .filter(|p| p.is_file())
}

pub struct BenchAccumulator {
    pub rows: Vec<BenchMetricRow>,
    pub fail_count: usize,
    pub warn_count: usize,
    pub drift_count: usize,
    pub optimized_count: usize,
    pub tail_jitter_count: usize,
    pub ratchet_candidates: Vec<String>,
    pub strict_baseline: bool,
    pub strict_drift: bool,
    pub p95_ratio_warn: f64,
}

pub struct BenchRecord<'a> {
    pub layer: &'a str,
    pub metric: &'a str,
    pub unit: &'a str,
    pub current: f64,
    pub base_val: f64,
    pub explicit_warn: Option<f64>,
    pub max_sla: f64,
    pub drift_pct: f64,
    pub reg_pct: f64,
    pub min_delta: f64,
    pub p95: Option<f64>,
}

/// Compute scale-aware effective noise floor so small benchmarks catch real regressions
/// while larger metrics avoid false positives from timer quantization or OS jitter.
#[must_use]
pub fn effective_noise_floor(layer: &str, base_val: f64, configured_min_delta: f64) -> f64 {
    let cap = configured_min_delta.max(1.0);
    if layer == "Binary" {
        return cap;
    }
    if base_val <= 0.0 {
        return cap.clamp(0.5, 2.5);
    }
    if layer == "Micro" {
        (base_val * 0.40).clamp(1.5, cap.max(1.5))
    } else {
        (base_val * 0.30).clamp(4.0, cap.max(4.0))
    }
}

impl BenchAccumulator {
    pub fn new(strict_baseline: bool, strict_drift: bool, p95_ratio_warn: f64) -> Self {
        Self {
            rows: Vec::new(),
            fail_count: 0,
            warn_count: 0,
            drift_count: 0,
            optimized_count: 0,
            tail_jitter_count: 0,
            ratchet_candidates: Vec::new(),
            strict_baseline,
            strict_drift,
            p95_ratio_warn: if p95_ratio_warn >= 1.5 {
                p95_ratio_warn
            } else {
                3.0
            },
        }
    }

    pub fn record_metric(&mut self, rec: BenchRecord<'_>) {
        let delta_pct = if rec.base_val > 0.0 {
            ((rec.current - rec.base_val) / rec.base_val) * 100.0
        } else {
            0.0
        };
        let eff_floor = effective_noise_floor(rec.layer, rec.base_val, rec.min_delta);
        let warn_limit = match rec.explicit_warn {
            Some(w) if w > 0.0 => w.min(rec.max_sla),
            _ if rec.base_val > 0.0 => (rec.base_val * (1.0 + rec.reg_pct / 100.0))
                .max(rec.base_val + eff_floor)
                .min(rec.max_sla),
            _ => rec.max_sla,
        };
        let drift_limit = if rec.base_val > 0.0 {
            (rec.base_val * (1.0 + rec.drift_pct / 100.0))
                .max(rec.base_val + eff_floor * 0.6)
                .min(warn_limit)
        } else {
            warn_limit.min(eff_floor)
        };

        let is_optimized =
            rec.base_val > 0.0 && delta_pct <= -15.0 && (rec.base_val - rec.current) >= eff_floor;

        let (tier, status) = if rec.current > rec.max_sla {
            self.fail_count += 1;
            ("FAIL", "FAIL")
        } else if rec.current > warn_limit {
            if self.strict_baseline {
                self.fail_count += 1;
                ("FAIL", "FAIL")
            } else {
                self.warn_count += 1;
                ("WARN", "WARN")
            }
        } else if rec.current > drift_limit {
            self.drift_count += 1;
            if self.strict_drift {
                self.fail_count += 1;
                ("FAIL", "FAIL")
            } else {
                ("DRIFT", "PASS")
            }
        } else if is_optimized {
            self.optimized_count += 1;
            self.ratchet_candidates
                .push(format!("{}/{}", rec.layer, rec.metric));
            ("OPTIMIZED", "PASS")
        } else {
            ("NOMINAL", "PASS")
        };

        if let Some(p95) = rec.p95
            && p95 >= 50.0
            && rec.current > 0.0
            && (p95 / rec.current) > self.p95_ratio_warn
            && p95 > warn_limit
        {
            self.tail_jitter_count += 1;
        }

        let headroom_pct = if rec.max_sla > 0.0 {
            (((rec.max_sla - rec.current) / rec.max_sla) * 100.0).max(-999.0)
        } else {
            0.0
        };

        self.rows.push(BenchMetricRow {
            layer: rec.layer.to_owned(),
            metric: rec.metric.to_owned(),
            unit: rec.unit.to_owned(),
            baseline: round2(rec.base_val),
            current: round2(rec.current),
            warn_sla: round2(warn_limit),
            max_sla: round2(rec.max_sla),
            delta_pct: round1(delta_pct),
            headroom_pct: round1(headroom_pct),
            p95: rec.p95.map(round2),
            tier: tier.to_owned(),
            status: status.to_owned(),
        });
    }

    /// Record a strict Hard FAIL upper-bound check (`current <= max_sla`, e.g. zero-alloc or zero handle delta).
    pub fn record_hard_upper_bound(
        &mut self,
        layer: &str,
        metric: &str,
        unit: &str,
        current: f64,
        max_sla: f64,
    ) {
        let ok = current <= max_sla + 1e-9;
        let (tier, status) = if ok {
            ("NOMINAL", "PASS")
        } else {
            self.fail_count += 1;
            ("FAIL", "FAIL")
        };
        self.rows.push(BenchMetricRow {
            layer: layer.to_owned(),
            metric: metric.to_owned(),
            unit: unit.to_owned(),
            baseline: round2(max_sla),
            current: round2(current),
            warn_sla: round2(max_sla),
            max_sla: round2(max_sla),
            delta_pct: 0.0,
            headroom_pct: if max_sla > 0.0 {
                round1(((max_sla - current) / max_sla) * 100.0)
            } else if ok {
                0.0
            } else {
                -100.0
            },
            p95: None,
            tier: tier.to_owned(),
            status: status.to_owned(),
        });
    }

    /// Record a strict Hard FAIL lower-bound check (`current >= min_sla`, e.g. throughput or compression ratio).
    pub fn record_hard_lower_bound(
        &mut self,
        layer: &str,
        metric: &str,
        unit: &str,
        current: f64,
        min_sla: f64,
    ) {
        let ok = current + 1e-9 >= min_sla;
        let (tier, status) = if ok {
            ("NOMINAL", "PASS")
        } else {
            self.fail_count += 1;
            ("FAIL", "FAIL")
        };
        self.rows.push(BenchMetricRow {
            layer: layer.to_owned(),
            metric: metric.to_owned(),
            unit: unit.to_owned(),
            baseline: round2(min_sla),
            current: round2(current),
            warn_sla: round2(min_sla),
            max_sla: round2(min_sla),
            delta_pct: 0.0,
            headroom_pct: if min_sla > 0.0 {
                round1(((current - min_sla) / min_sla) * 100.0)
            } else {
                0.0
            },
            p95: None,
            tier: tier.to_owned(),
            status: status.to_owned(),
        });
    }
}

#[must_use]
pub fn format_bench_table(report: &BenchGateReport) -> String {
    let mut lines = Vec::new();
    lines.push(
        "Reference Notice: Stored baseline timings are single-host reference measurements; cross-machine variance from CPU/NVMe/Dev Drive/power/thermal state is expected."
            .to_owned(),
    );
    lines.push(format!(
        "{:<10} {:<38} {:>11} {:>11} {:>11} {:>11} {:>8} {:<9} {:<6}",
        "Layer", "Metric", "Baseline", "Current", "WarnSLA", "MaxSLA", "Delta%", "Tier", "Status"
    ));
    lines.push("-".repeat(120));
    for row in &report.results {
        let base_text = format!("{}{}", row.baseline, row.unit);
        let cur_text = format!("{}{}", row.current, row.unit);
        let warn_text = format!("{}{}", row.warn_sla, row.unit);
        let max_text = format!("{}{}", row.max_sla, row.unit);
        let delta_text = if row.delta_pct >= 0.0 {
            format!("+{}%", row.delta_pct)
        } else {
            format!("{}%", row.delta_pct)
        };
        lines.push(format!(
            "{:<10} {:<38} {:>11} {:>11} {:>11} {:>11} {:>8} {:<9} {:<6}",
            row.layer,
            row.metric,
            base_text,
            cur_text,
            warn_text,
            max_text,
            delta_text,
            row.tier,
            row.status
        ));
    }
    lines.push(format!(
        "BENCH_SUITE_{} mode={} metrics={} failures={} warnings={} drift={} optimized={} tail_jitter={}",
        if report.ok { "PASS" } else { "FAIL" },
        report.mode,
        report.results.len(),
        report.fail_count,
        report.warn_count,
        report.drift_count,
        report.optimized_count,
        report.tail_jitter_count
    ));
    lines.join("\n")
}

#[derive(Clone, Copy)]
struct LayerKeys {
    name: &'static str,
    base_key: &'static str,
    warn_key: &'static str,
    max_key: &'static str,
}

const LAYERS: [LayerKeys; 4] = [
    LayerKeys {
        name: "binaries",
        base_key: "baselineBytes",
        warn_key: "warnBytes",
        max_key: "maxBytes",
    },
    LayerKeys {
        name: "microbenchmarks",
        base_key: "baselineUs",
        warn_key: "warnUs",
        max_key: "maxUs",
    },
    LayerKeys {
        name: "sandboxCli",
        base_key: "baselineMs",
        warn_key: "warnMs",
        max_key: "maxMs",
    },
    LayerKeys {
        name: "liveHostReadOnly",
        base_key: "baselineMs",
        warn_key: "warnMs",
        max_key: "maxMs",
    },
];

fn layer_map<'a>(doc: &'a BaselineDoc, layer: &str) -> &'a serde_json::Map<String, Value> {
    match layer {
        "binaries" => &doc.binaries,
        "microbenchmarks" => &doc.microbenchmarks,
        "sandboxCli" => &doc.sandbox_cli,
        _ => &doc.live_host_read_only,
    }
}

fn validate_local_baseline(doc: &BaselineDoc, violations: &mut Vec<String>) -> usize {
    let t = &doc.tolerance;
    if !(t.micro_drift_pct >= 0.0 && t.micro_drift_pct < t.micro_regression_pct) {
        violations.push(format!(
            "tolerance gradient invalid: microDriftPct ({}) must be in [0, microRegressionPct={})",
            t.micro_drift_pct, t.micro_regression_pct
        ));
    }
    if !(t.cli_drift_pct >= 0.0 && t.cli_drift_pct < t.cli_regression_pct) {
        violations.push(format!(
            "tolerance gradient invalid: cliDriftPct ({}) must be in [0, cliRegressionPct={})",
            t.cli_drift_pct, t.cli_regression_pct
        ));
    }
    if !(t.binary_drift_pct >= 0.0 && t.binary_drift_pct < t.binary_regression_pct) {
        violations.push(format!(
            "tolerance gradient invalid: binaryDriftPct ({}) must be in [0, binaryRegressionPct={})",
            t.binary_drift_pct, t.binary_regression_pct
        ));
    }
    if !(t.p95_ratio_warn.is_finite() && t.p95_ratio_warn >= 1.5) {
        violations.push(format!(
            "tolerance.p95RatioWarn ({}) must be finite and >= 1.5",
            t.p95_ratio_warn
        ));
    }

    let mut total = 0usize;
    for lk in LAYERS {
        let map = layer_map(doc, lk.name);
        if map.is_empty() {
            violations.push(format!("baseline layer `{}` must not be empty", lk.name));
            continue;
        }
        for (metric, val) in map {
            total += 1;
            let Some(obj) = val.as_object() else {
                violations.push(format!("{}.{}: expected JSON object", lk.name, metric));
                continue;
            };
            let base_v = obj.get(lk.base_key).and_then(Value::as_f64);
            let max_v = obj.get(lk.max_key).and_then(Value::as_f64);
            let warn_v = obj.get(lk.warn_key).and_then(Value::as_f64);
            let (Some(b), Some(m)) = (base_v, max_v) else {
                violations.push(format!(
                    "{}.{}: missing numeric `{}` or `{}`",
                    lk.name, metric, lk.base_key, lk.max_key
                ));
                continue;
            };
            if !b.is_finite() || b < 0.0 || !m.is_finite() || m <= 0.0 {
                violations.push(format!(
                    "{}.{}: invalid bounds {}={b}, {}={m}",
                    lk.name, metric, lk.base_key, lk.max_key
                ));
                continue;
            }
            if b > m {
                violations.push(format!(
                    "{}.{}: {} ({b}) exceeds {} ({m})",
                    lk.name, metric, lk.base_key, lk.max_key
                ));
            }
            if let Some(w) = warn_v
                && (!w.is_finite() || w < b || w > m)
            {
                violations.push(format!(
                    "{}.{}: {} ({w}) must satisfy {} ({b}) <= warn <= {} ({m})",
                    lk.name, metric, lk.warn_key, lk.base_key, lk.max_key
                ));
            }
            if lk.name == "microbenchmarks" {
                for opt_key in [
                    "maxAllocsPerIter",
                    "maxAllocBytesPerIter",
                    "maxPeakLiveBytes",
                    "maxNetLiveBytes",
                    "minThroughputMbSec",
                ] {
                    if let Some(v) = obj.get(opt_key).and_then(Value::as_f64)
                        && (!v.is_finite() || v < 0.0)
                    {
                        violations.push(format!(
                            "microbenchmarks.{metric}.{opt_key}: invalid negative/non-finite value {v}"
                        ));
                    }
                }
            }
        }
    }

    if doc.schema >= 3 {
        for (name, val) in &doc.process_resources {
            total += 1;
            let Some(obj) = val.as_object() else {
                violations.push(format!("processResources.{name}: expected JSON object"));
                continue;
            };
            for key in ["maxPrivateBytes", "maxPeakWsBytes", "maxHandleCount"] {
                match obj.get(key).and_then(Value::as_f64) {
                    Some(v) if v.is_finite() && v > 0.0 => {}
                    _ => violations.push(format!(
                        "processResources.{name}.{key}: missing or non-positive hard ceiling"
                    )),
                }
            }
            if let Some(delta) = obj.get("maxHandleDelta").and_then(Value::as_f64)
                && (!delta.is_finite() || delta < 0.0)
            {
                violations.push(format!(
                    "processResources.{name}.maxHandleDelta: invalid negative value {delta}"
                ));
            }
        }

        for (name, val) in &doc.disk_footprint {
            total += 1;
            let Some(obj) = val.as_object() else {
                violations.push(format!("diskFootprint.{name}: expected JSON object"));
                continue;
            };
            let bpr_b = obj.get("baselineBytesPerRecord").and_then(Value::as_f64);
            let bpr_m = obj.get("maxBytesPerRecord").and_then(Value::as_f64);
            match (bpr_b, bpr_m) {
                (Some(b), Some(m))
                    if b.is_finite() && m.is_finite() && b >= 0.0 && m > 0.0 && b <= m => {}
                _ => violations.push(format!(
                    "diskFootprint.{name}: invalid baselineBytesPerRecord/maxBytesPerRecord bounds"
                )),
            }
            if let Some(min_cr) = obj.get("minCompressionRatio").and_then(Value::as_f64)
                && (!min_cr.is_finite() || min_cr < 1.0)
            {
                violations.push(format!(
                    "diskFootprint.{name}.minCompressionRatio ({min_cr}) must be >= 1.0"
                ));
            }
        }

        for (name, val) in &doc.layout_budgets {
            total += 1;
            let Some(obj) = val.as_object() else {
                violations.push(format!("layoutBudgets.{name}: expected JSON object"));
                continue;
            };
            let max_b = obj.get("maxBytes").and_then(Value::as_u64);
            let max_a = obj.get("maxAlign").and_then(Value::as_u64);
            if max_b.is_none_or(|v| v == 0) || max_a.is_none_or(|v| v == 0 || !v.is_power_of_two())
            {
                violations.push(format!("layoutBudgets.{name}: invalid maxBytes/maxAlign"));
            }
        }
    }
    total
}

fn load_base_baseline_from_git(
    repo_root: &Path,
    base_ref: &str,
    rel_baseline: &str,
) -> anyhow::Result<BaselineDoc> {
    let rev_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["rev-parse", "--verify", "--quiet", base_ref])
        .output()?;
    if !rev_out.status.success() {
        anyhow::bail!("base git ref `{base_ref}` could not be verified");
    }
    let spec = format!("{base_ref}:{rel_baseline}");
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["show", &spec])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let parsed: BaselineDoc = serde_json::from_slice(&out.stdout)?;
    Ok(parsed)
}

fn v4_to_v5_renamed_metric(old_name: &str) -> Option<&'static str> {
    let old_report_build = ["mem", "cache_3072_report_build"].concat();
    let old_sandbox_report = ["sandbox_mem", "cache_3072_report"].concat();
    if old_name == "gc_analytics_512_events" {
        Some("storage_reclaim_analytics_512_events")
    } else if old_name == "live_autogc_interleaved_dry" {
        Some("live_storage_reclaim_interleaved_dry")
    } else if old_name == "mded05_edge_cache_lookup" {
        Some("dedup_edge_cache_lookup")
    } else if old_name == "mded06_merge_50k_records" {
        Some("dedup_merge_50k_records")
    } else if old_name == old_report_build {
        Some("memory_file_cache_3072_report_build")
    } else if old_name == old_sandbox_report {
        Some("sandbox_memory_file_cache_3072_report")
    } else if old_name == "mfr1_zero_copy_scan_4k_frames" {
        Some("binary_frame_v1_zero_copy_scan_4k_frames")
    } else {
        None
    }
}

/// Validate `benches/baseline.json` gradient invariants and fail on any SLA relaxation vs `base_ref`.
pub fn check_baseline_contract(
    baseline_path: &Path,
    base_ref: Option<&str>,
) -> anyhow::Result<BaselineCheckReport> {
    let cur: BaselineDoc = maint_core::read_json_no_bom(baseline_path)?;
    let mut violations = Vec::new();
    let total_metrics = validate_local_baseline(&cur, &mut violations);
    let mut tightened_count = 0usize;
    let mut added_count = 0usize;

    if let Some(ref_name) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let repo_root = resolve_cargo_toml_near(baseline_path)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or_else(|| anyhow::anyhow!("cannot resolve repository root near baseline.json"))?;
        let rel = baseline_path
            .strip_prefix(&repo_root)
            .unwrap_or(Path::new("benches/baseline.json"))
            .to_string_lossy()
            .replace('\\', "/");
        let prev = load_base_baseline_from_git(&repo_root, ref_name, &rel)?;

        let tol_checks = [
            (
                "microRegressionPct",
                prev.tolerance.micro_regression_pct,
                cur.tolerance.micro_regression_pct,
            ),
            (
                "microMinDeltaUs",
                prev.tolerance.micro_min_delta_us,
                cur.tolerance.micro_min_delta_us,
            ),
            (
                "cliRegressionPct",
                prev.tolerance.cli_regression_pct,
                cur.tolerance.cli_regression_pct,
            ),
            (
                "cliMinDeltaMs",
                prev.tolerance.cli_min_delta_ms,
                cur.tolerance.cli_min_delta_ms,
            ),
            (
                "binaryRegressionPct",
                prev.tolerance.binary_regression_pct,
                cur.tolerance.binary_regression_pct,
            ),
            (
                "binaryMinDeltaBytes",
                prev.tolerance.binary_min_delta_bytes,
                cur.tolerance.binary_min_delta_bytes,
            ),
            (
                "p95RatioWarn",
                prev.tolerance.p95_ratio_warn,
                cur.tolerance.p95_ratio_warn,
            ),
        ];
        for (field, old_v, new_v) in tol_checks {
            if new_v > old_v + 1e-9 {
                violations.push(format!(
                    "tolerance.{field} was relaxed ({old_v} -> {new_v}); threshold weakening is forbidden"
                ));
            } else if new_v + 1e-9 < old_v {
                tightened_count += 1;
            }
        }

        for lk in LAYERS {
            let prev_map = layer_map(&prev, lk.name);
            let cur_map = layer_map(&cur, lk.name);
            for (metric, prev_val) in prev_map {
                let Some(cur_val) = cur_map
                    .get(metric)
                    .or_else(|| v4_to_v5_renamed_metric(metric).and_then(|n| cur_map.get(n)))
                else {
                    violations.push(format!(
                        "{}.{}: metric was removed vs `{ref_name}`",
                        lk.name, metric
                    ));
                    continue;
                };
                if let (Some(old_max), Some(new_max)) = (
                    prev_val.get(lk.max_key).and_then(Value::as_f64),
                    cur_val.get(lk.max_key).and_then(Value::as_f64),
                ) {
                    if new_max > old_max + 1e-9 {
                        violations.push(format!(
                            "{}.{}.{}: hard SLA relaxed ({old_max} -> {new_max}) vs `{ref_name}`",
                            lk.name, metric, lk.max_key
                        ));
                    } else if new_max + 1e-9 < old_max {
                        tightened_count += 1;
                    }
                }
                if let (Some(old_warn), Some(new_warn)) = (
                    prev_val.get(lk.warn_key).and_then(Value::as_f64),
                    cur_val.get(lk.warn_key).and_then(Value::as_f64),
                ) {
                    if new_warn > old_warn + 1e-9 {
                        violations.push(format!(
                            "{}.{}.{}: gradient warn ceiling relaxed ({old_warn} -> {new_warn}) vs `{ref_name}`",
                            lk.name, metric, lk.warn_key
                        ));
                    } else if new_warn + 1e-9 < old_warn {
                        tightened_count += 1;
                    }
                }
                if lk.name == "microbenchmarks" {
                    for upper_k in [
                        "maxAllocsPerIter",
                        "maxAllocBytesPerIter",
                        "maxPeakLiveBytes",
                        "maxNetLiveBytes",
                    ] {
                        if let (Some(old_u), Some(new_u)) = (
                            prev_val.get(upper_k).and_then(Value::as_f64),
                            cur_val.get(upper_k).and_then(Value::as_f64),
                        ) {
                            if new_u > old_u + 1e-9 {
                                violations.push(format!(
                                    "microbenchmarks.{metric}.{upper_k}: hard alloc ceiling relaxed ({old_u} -> {new_u}) vs `{ref_name}`"
                                ));
                            } else if new_u + 1e-9 < old_u {
                                tightened_count += 1;
                            }
                        }
                    }
                    if let (Some(old_tp), Some(new_tp)) = (
                        prev_val.get("minThroughputMbSec").and_then(Value::as_f64),
                        cur_val.get("minThroughputMbSec").and_then(Value::as_f64),
                    ) {
                        if new_tp + 1e-9 < old_tp {
                            violations.push(format!(
                                "microbenchmarks.{metric}.minThroughputMbSec: hard throughput floor relaxed ({old_tp} -> {new_tp}) vs `{ref_name}`"
                            ));
                        } else if new_tp > old_tp + 1e-9 {
                            tightened_count += 1;
                        }
                    }
                }
            }
            for metric in cur_map.keys() {
                if !prev_map.contains_key(metric) {
                    added_count += 1;
                }
            }
        }

        // Schema v3 extra dimensions anti-relaxation (zero-breakage when `base_ref` is schema v2).
        for (sec_name, prev_sec, cur_sec, upper_keys, lower_keys) in [
            (
                "processResources",
                &prev.process_resources,
                &cur.process_resources,
                [
                    "maxPrivateBytes",
                    "maxPeakWsBytes",
                    "maxHandleCount",
                    "maxHandleDelta",
                ]
                .as_slice(),
                [].as_slice(),
            ),
            (
                "diskFootprint",
                &prev.disk_footprint,
                &cur.disk_footprint,
                [
                    "maxBytesPerRecord",
                    "warnBytesPerRecord",
                    "maxSealPeakLiveBytes",
                ]
                .as_slice(),
                ["minCompressionRatio"].as_slice(),
            ),
            (
                "layoutBudgets",
                &prev.layout_budgets,
                &cur.layout_budgets,
                ["maxBytes", "maxAlign"].as_slice(),
                [].as_slice(),
            ),
        ] {
            for (metric, prev_val) in prev_sec {
                let Some(cur_val) = cur_sec.get(metric) else {
                    violations.push(format!(
                        "{sec_name}.{metric}: metric was removed vs `{ref_name}`"
                    ));
                    continue;
                };
                for &uk in upper_keys {
                    if let (Some(old_u), Some(new_u)) = (
                        prev_val.get(uk).and_then(Value::as_f64),
                        cur_val.get(uk).and_then(Value::as_f64),
                    ) {
                        if new_u > old_u + 1e-9 {
                            violations.push(format!(
                                "{sec_name}.{metric}.{uk}: hard ceiling relaxed ({old_u} -> {new_u}) vs `{ref_name}`"
                            ));
                        } else if new_u + 1e-9 < old_u {
                            tightened_count += 1;
                        }
                    }
                }
                for &lk in lower_keys {
                    if let (Some(old_l), Some(new_l)) = (
                        prev_val.get(lk).and_then(Value::as_f64),
                        cur_val.get(lk).and_then(Value::as_f64),
                    ) {
                        if new_l + 1e-9 < old_l {
                            violations.push(format!(
                                "{sec_name}.{metric}.{lk}: hard floor relaxed ({old_l} -> {new_l}) vs `{ref_name}`"
                            ));
                        } else if new_l > old_l + 1e-9 {
                            tightened_count += 1;
                        }
                    }
                }
            }
            for metric in cur_sec.keys() {
                if !prev_sec.contains_key(metric) {
                    added_count += 1;
                }
            }
        }
    }

    Ok(BaselineCheckReport {
        ok: violations.is_empty(),
        baseline_path: baseline_path.display().to_string(),
        base_ref: base_ref.map(ToOwned::to_owned),
        total_metrics,
        tightened_count,
        added_count,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gradient_tiers_classify_optimized_nominal_drift_warn_and_fail() {
        let mut acc = BenchAccumulator::new(false, false, 3.0);
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "fast_path",
            unit: "us",
            current: 60.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(66.0),
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "steady_path",
            unit: "us",
            current: 110.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(120.0),
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "drifting_path",
            unit: "us",
            current: 128.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(135.0),
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "warning_path",
            unit: "us",
            current: 160.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(520.0),
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "failing_path",
            unit: "us",
            current: 310.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(330.0),
        });

        assert_eq!(acc.rows[0].tier, "OPTIMIZED");
        assert_eq!(acc.rows[1].tier, "NOMINAL");
        assert_eq!(acc.rows[2].tier, "DRIFT");
        assert_eq!(acc.rows[2].status, "PASS");
        assert_eq!(acc.rows[3].tier, "WARN");
        assert_eq!(acc.rows[3].status, "WARN");
        assert_eq!(acc.rows[4].tier, "FAIL");
        assert_eq!(acc.rows[4].status, "FAIL");
        assert_eq!(acc.optimized_count, 1);
        assert_eq!(acc.drift_count, 1);
        assert_eq!(acc.warn_count, 1);
        assert_eq!(acc.fail_count, 1);
        assert_eq!(acc.tail_jitter_count, 1);
        assert_eq!(acc.ratchet_candidates, vec!["Micro/fast_path".to_owned()]);
    }

    #[test]
    fn scale_aware_floor_prevents_small_metric_masking() {
        // 2us metric should NOT get +25us blanket tolerance; floor scales down to 1.5us.
        let floor = effective_noise_floor("Micro", 2.0, 25.0);
        assert!((floor - 1.5).abs() < 1e-6);

        let mut acc = BenchAccumulator::new(false, false, 3.0);
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "tiny_hotpath",
            unit: "us",
            current: 6.0,
            base_val: 2.0,
            explicit_warn: None,
            max_sla: 25.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: None,
        });
        assert_eq!(acc.rows[0].tier, "WARN");
        assert_eq!(acc.warn_count, 1);
    }

    #[test]
    fn local_baseline_validation_detects_inverted_gradient() {
        let mut doc = BaselineDoc::default();
        doc.binaries.insert(
            "maint.exe".to_owned(),
            serde_json::json!({
                "baselineBytes": 1000,
                "warnBytes": 2000,
                "maxBytes": 1500
            }),
        );
        doc.microbenchmarks.insert(
            "m".to_owned(),
            serde_json::json!({"baselineUs": 10.0, "maxUs": 50.0}),
        );
        doc.sandbox_cli.insert(
            "c".to_owned(),
            serde_json::json!({"baselineMs": 10.0, "maxMs": 50.0}),
        );
        doc.live_host_read_only.insert(
            "l".to_owned(),
            serde_json::json!({"baselineMs": 10.0, "maxMs": 50.0}),
        );
        let mut v = Vec::new();
        let _ = validate_local_baseline(&doc, &mut v);
        assert!(v.iter().any(|s| s.contains("warnBytes")));
    }
}
