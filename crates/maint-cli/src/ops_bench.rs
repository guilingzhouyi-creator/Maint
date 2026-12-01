use crate::ops_verify::TempSandbox;
use chrono::Utc;
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
struct BaselineDoc {
    schema: u32,
    #[serde(rename = "updatedAtUtc")]
    updated_at_utc: String,
    tolerance: ToleranceSpec,
    binaries: serde_json::Map<String, Value>,
    microbenchmarks: serde_json::Map<String, Value>,
    #[serde(rename = "sandboxCli")]
    sandbox_cli: serde_json::Map<String, Value>,
    #[serde(rename = "liveHostReadOnly")]
    live_host_read_only: serde_json::Map<String, Value>,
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
struct ToleranceSpec {
    #[serde(rename = "microRegressionPct")]
    micro_regression_pct: f64,
    #[serde(rename = "microMinDeltaUs")]
    micro_min_delta_us: f64,
    #[serde(rename = "cliRegressionPct")]
    cli_regression_pct: f64,
    #[serde(rename = "cliMinDeltaMs")]
    cli_min_delta_ms: f64,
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

fn round2(v: f64) -> f64 {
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

fn measure_cmd_median_ms(
    exe: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
    allowed_exits: &[i32],
    runs: usize,
    before_each: Option<&dyn Fn()>,
) -> anyhow::Result<f64> {
    let run_once = || -> anyhow::Result<f64> {
        if let Some(cb) = before_each {
            cb();
        }
        let start = Instant::now();
        let status_code = if let Some(sin_txt) = stdin_payload {
            let mut child = Command::new(exe)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()?;
            if let Some(mut sin) = child.stdin.take() {
                let _ = sin.write_all(sin_txt.as_bytes());
            }
            child.wait()?.code().unwrap_or(-1)
        } else {
            Command::new(exe)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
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

fn resolve_default_baseline(exe: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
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

fn resolve_cargo_toml_near(baseline: &Path) -> Option<PathBuf> {
    baseline
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("Cargo.toml"))
        .filter(|p| p.is_file())
}

struct BenchAccumulator {
    rows: Vec<BenchMetricRow>,
    fail_count: usize,
    warn_count: usize,
    strict_baseline: bool,
}

struct BenchRecord<'a> {
    layer: &'a str,
    metric: &'a str,
    unit: &'a str,
    current: f64,
    base_val: f64,
    max_sla: f64,
    reg_pct: f64,
    min_delta: f64,
}

impl BenchAccumulator {
    fn new(strict_baseline: bool) -> Self {
        Self {
            rows: Vec::new(),
            fail_count: 0,
            warn_count: 0,
            strict_baseline,
        }
    }

    fn record_metric(&mut self, rec: BenchRecord<'_>) {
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

/// Native Rust replacement for `Invoke-BenchSuite.ps1`: validates stripped binary size, microbenchmarks, sandbox CLI latency, and optional read-only live host SLA.
pub(crate) fn run_bench_gate(opts: &BenchGateOpts) -> anyhow::Result<BenchGateReport> {
    let exe = opts
        .exe_path
        .clone()
        .or_else(|| std::env::current_exe().ok())
        .ok_or_else(|| anyhow::anyhow!("cannot resolve maint.exe path"))?;
    if !exe.is_file() {
        anyhow::bail!("missing release binary: {}", exe.display());
    }
    let baseline_path = resolve_default_baseline(&exe, opts.baseline_path.as_deref())
        .ok_or_else(|| anyhow::anyhow!("missing benches/baseline.json; pass --baseline <PATH>"))?;
    let raw_base = fs::read_to_string(&baseline_path)?;
    let mut base: BaselineDoc =
        serde_json::from_str(raw_base.strip_prefix('\u{FEFF}').unwrap_or(&raw_base))?;

    let bin_dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing binary parent directory"))?;
    let mut acc = BenchAccumulator::new(opts.strict_baseline);

    // 1. Binary Size & PE32+ zero-debug audit
    let bin_keys: Vec<String> = base.binaries.keys().cloned().collect();
    for b_name in bin_keys {
        let bp = bin_dir.join(&b_name);
        if !bp.is_file() {
            anyhow::bail!("missing binary for benchmark size gate: {}", bp.display());
        }
        let info = maint_win32::verify_stripped_pe32_plus(&bp)?;
        let Some(spec) = base
            .binaries
            .get_mut(&b_name)
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        let b_val = spec
            .get("baselineBytes")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let max_val = spec
            .get("maxBytes")
            .and_then(Value::as_f64)
            .unwrap_or(f64::MAX);
        acc.record_metric(BenchRecord {
            layer: "Binary",
            metric: &b_name,
            unit: "B",
            current: info.bytes as f64,
            base_val: b_val,
            max_sla: max_val,
            reg_pct: 20.0,
            min_delta: 524_288.0,
        });
        if opts.record {
            spec.insert("baselineBytes".to_owned(), serde_json::json!(info.bytes));
        }
    }

    // 2. Microbenchmarks (optional when Cargo.toml exists beside baseline.json)
    if !opts.skip_micro {
        if let Some(cargo_toml) = resolve_cargo_toml_near(&baseline_path) {
            let out = Command::new("cargo")
                .args(["bench", "--manifest-path"])
                .arg(&cargo_toml)
                .arg("--workspace")
                .env("MAINT_BENCH_JSON", "1")
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "cargo bench --workspace failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            let stdout_s = String::from_utf8_lossy(&out.stdout);
            let mut micro_p50: HashMap<String, f64> = HashMap::new();
            for line in stdout_s.lines() {
                let t = line.trim();
                if t.starts_with('{') && t.contains("\"v\":1") {
                    if let Ok(v) = serde_json::from_str::<Value>(t) {
                        if let (Some(nm), Some(p50)) = (
                            v.get("name").and_then(Value::as_str),
                            v.get("p50Us").and_then(Value::as_f64),
                        ) {
                            micro_p50.insert(nm.to_owned(), p50);
                        }
                    }
                }
            }
            let m_keys: Vec<String> = base.microbenchmarks.keys().cloned().collect();
            for m_name in m_keys {
                let Some(&cur) = micro_p50.get(&m_name) else {
                    anyhow::bail!("microbenchmark missing from cargo bench output: {m_name}");
                };
                let Some(spec) = base
                    .microbenchmarks
                    .get_mut(&m_name)
                    .and_then(Value::as_object_mut)
                else {
                    continue;
                };
                let b_val = spec
                    .get("baselineUs")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let max_val = spec
                    .get("maxUs")
                    .and_then(Value::as_f64)
                    .unwrap_or(f64::MAX);
                acc.record_metric(BenchRecord {
                    layer: "Micro",
                    metric: &m_name,
                    unit: "us",
                    current: cur,
                    base_val: b_val,
                    max_sla: max_val,
                    reg_pct: base.tolerance.micro_regression_pct,
                    min_delta: base.tolerance.micro_min_delta_us,
                });
                if opts.record {
                    spec.insert("baselineUs".to_owned(), serde_json::json!(round2(cur)));
                }
            }
        }
    }

    // 3. Isolated Sandbox CLI SLA suite
    let td = TempSandbox::create("maint_bench_sbx")?;
    let sbx = td.path();
    let sbx_home = sbx.join("home");
    let sbx_out = sbx.join("out");
    let sbx_init_home = sbx.join("init_home");
    let sbx_mc_out = sbx.join("mc_out");
    let plan_out = sbx.join("clean-plan.json");
    fs::create_dir_all(&sbx_home)?;
    fs::create_dir_all(&sbx_out)?;
    fs::create_dir_all(sbx_mc_out.join("reports"))?;
    fs::create_dir_all(sbx_mc_out.join("logs"))?;

    let sbx_home_s = sbx_home.display().to_string();
    let sbx_out_s = sbx_out.display().to_string();
    let sbx_init_s = sbx_init_home.display().to_string();
    let sbx_mc_s = sbx_mc_out.display().to_string();
    let plan_s = plan_out.display().to_string();

    let init_st = Command::new(&exe)
        .args([
            "--home",
            &sbx_home_s,
            "--out-dir",
            &sbx_out_s,
            "init",
            "--discover",
            "--quiet",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !init_st.success() {
        anyhow::bail!("sandbox init --discover failed");
    }

    let mut trend_buf = String::with_capacity(3072 * 250);
    let t0 = Utc::now() - chrono::Duration::hours(256);
    for i in 0..3072i64 {
        let ts = (t0 + chrono::Duration::minutes(i * 5))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let row = format!(
            "{{\"ts\":\"{ts}\",\"reason\":\"scheduled\",\"usedGb\":15.4,\"freeGb\":16.0,\"commitPct\":38.2,\"standbyGb\":15.2,\"freeZeroGb\":1.1,\"compMb\":180,\"pagesInSec\":12.5,\"copyActive\":true,\"copyOpsSec\":48.0,\"copyHitPct\":98.4,\"copyHitDeltaPct\":98.4,\"copyBootPct\":97.5,\"softHitPct\":99.1,\"regime\":\"HEALTHY_WARM\",\"top3\":[\"Code#1:820M\"]}}\n"
        );
        trend_buf.push_str(&row);
    }
    write_atomic_utf8(&sbx_mc_out.join(r"reports\runtime-trend.jsonl"), &trend_buf)?;

    let mcp_payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let clean_init_dir = || {
        let _ = fs::remove_dir_all(&sbx_init_home);
    };

    let s_keys: Vec<String> = base.sandbox_cli.keys().cloned().collect();
    for c_name in s_keys {
        let cur_ms = match c_name.as_str() {
            "cli_help" => {
                measure_cmd_median_ms(&exe, &["--help"], None, &[0], opts.iterations, None)?
            }
            "cli_capabilities_jsonl" => measure_cmd_median_ms(
                &exe,
                &[
                    "--home",
                    &sbx_home_s,
                    "--out-dir",
                    &sbx_out_s,
                    "--format",
                    "jsonl",
                    "capabilities",
                ],
                None,
                &[0],
                opts.iterations,
                None,
            )?,
            "cli_schema_audit" => measure_cmd_median_ms(
                &exe,
                &["--format", "json", "schema", "audit"],
                None,
                &[0],
                opts.iterations,
                None,
            )?,
            "mcp_serve_init_list" => measure_cmd_median_ms(
                &exe,
                &["--home", &sbx_home_s, "--out-dir", &sbx_out_s, "mcp-serve"],
                Some(mcp_payload),
                &[0],
                opts.iterations,
                None,
            )?,
            "sandbox_init_discover" => measure_cmd_median_ms(
                &exe,
                &[
                    "--home",
                    &sbx_init_s,
                    "--out-dir",
                    &sbx_out_s,
                    "init",
                    "--discover",
                    "--force",
                    "--quiet",
                ],
                None,
                &[0],
                opts.iterations,
                Some(&clean_init_dir),
            )?,
            "sandbox_audit_quick" => measure_cmd_median_ms(
                &exe,
                &[
                    "--home",
                    &sbx_home_s,
                    "--out-dir",
                    &sbx_out_s,
                    "audit",
                    "--scope",
                    "Quick",
                    "--no-wsl",
                    "--json-only",
                ],
                None,
                &[0, 10],
                opts.iterations,
                None,
            )?,
            "sandbox_plan_clean" => measure_cmd_median_ms(
                &exe,
                &[
                    "--home",
                    &sbx_home_s,
                    "--out-dir",
                    &sbx_out_s,
                    "plan",
                    "--target",
                    "clean",
                    "--out",
                    &plan_s,
                ],
                None,
                &[0],
                opts.iterations,
                None,
            )?,
            "sandbox_memcache_3072_report" => measure_cmd_median_ms(
                &exe,
                &[
                    "--home",
                    &sbx_home_s,
                    "--out-dir",
                    &sbx_mc_s,
                    "report",
                    "memcache",
                    "--hours",
                    "48",
                    "--agent-summary",
                ],
                None,
                &[0],
                opts.iterations,
                None,
            )?,
            other => anyhow::bail!("unknown sandboxCli metric in baseline.json: {other}"),
        };
        let Some(spec) = base
            .sandbox_cli
            .get_mut(&c_name)
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        let b_val = spec
            .get("baselineMs")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let max_val = spec
            .get("maxMs")
            .and_then(Value::as_f64)
            .unwrap_or(f64::MAX);
        acc.record_metric(BenchRecord {
            layer: "SandboxCLI",
            metric: &c_name,
            unit: "ms",
            current: cur_ms,
            base_val: b_val,
            max_sla: max_val,
            reg_pct: base.tolerance.cli_regression_pct,
            min_delta: base.tolerance.cli_min_delta_ms,
        });
        if opts.record {
            spec.insert("baselineMs".to_owned(), serde_json::json!(round2(cur_ms)));
        }
    }

    // 4. Optional Read-Only Live Host SLA
    if !opts.sandbox_only && opts.include_live_host_readonly {
        let pol_path = opts.live_home.join(r"config\policy.json");
        if !pol_path.is_file() {
            anyhow::bail!(
                "missing live home policy for LiveHost benchmark: {}",
                pol_path.display()
            );
        }
        let live_out = sbx.join("live_out");
        fs::create_dir_all(live_out.join("logs"))?;
        fs::create_dir_all(live_out.join("reports"))?;
        fs::create_dir_all(live_out.join("state"))?;
        let lh_s = opts.live_home.display().to_string();
        let lo_s = live_out.display().to_string();

        let l_keys: Vec<String> = base.live_host_read_only.keys().cloned().collect();
        let live_runs = opts.iterations.min(3);
        for l_name in l_keys {
            let cur_ms = match l_name.as_str() {
                "live_audit_network" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "audit",
                        "--scope",
                        "Network",
                        "--no-wsl",
                        "--agent-summary",
                    ],
                    None,
                    &[0, 10],
                    live_runs,
                    None,
                )?,
                "live_audit_context" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "audit",
                        "--scope",
                        "Context",
                        "--no-wsl",
                        "--agent-summary",
                    ],
                    None,
                    &[0, 10],
                    live_runs,
                    None,
                )?,
                "live_audit_security" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "audit",
                        "--scope",
                        "Security",
                        "--no-wsl",
                        "--agent-summary",
                    ],
                    None,
                    &[0, 10],
                    live_runs,
                    None,
                )?,
                "live_audit_quick_interleaved" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "audit",
                        "--scope",
                        "Quick",
                        "--no-wsl",
                        "--agent-summary",
                    ],
                    None,
                    &[0, 10],
                    live_runs,
                    None,
                )?,
                "live_autogc_interleaved_dry" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "autogc",
                        "--dry-run",
                        "--interleaved",
                        "--skip-context-audit",
                    ],
                    None,
                    &[0],
                    live_runs,
                    None,
                )?,
                "live_governor_dry" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "governor",
                        "--once",
                        "--dry-run",
                        "--skip-wsl",
                    ],
                    None,
                    &[0],
                    live_runs,
                    None,
                )?,
                "live_context_summary" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &lh_s,
                        "--out-dir",
                        &lo_s,
                        "context",
                        "--agent-summary",
                    ],
                    None,
                    &[0],
                    live_runs,
                    None,
                )?,
                other => anyhow::bail!("unknown liveHostReadOnly metric in baseline.json: {other}"),
            };
            let Some(spec) = base
                .live_host_read_only
                .get_mut(&l_name)
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            let b_val = spec
                .get("baselineMs")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let max_val = spec
                .get("maxMs")
                .and_then(Value::as_f64)
                .unwrap_or(f64::MAX);
            acc.record_metric(BenchRecord {
                layer: "LiveHost",
                metric: &l_name,
                unit: "ms",
                current: cur_ms,
                base_val: b_val,
                max_sla: max_val,
                reg_pct: base.tolerance.cli_regression_pct,
                min_delta: base.tolerance.cli_min_delta_ms,
            });
            if opts.record {
                spec.insert("baselineMs".to_owned(), serde_json::json!(round2(cur_ms)));
            }
        }
    }

    if opts.record {
        base.updated_at_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut pretty = serde_json::to_string_pretty(&base)?;
        pretty.push('\n');
        write_atomic_utf8(&baseline_path, &pretty)?;
    }

    let mode_str = if opts.record { "Record" } else { "Verify" };
    let rep = BenchGateReport {
        ok: acc.fail_count == 0 || opts.record,
        schema: 1,
        generated_utc: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        mode: mode_str.to_owned(),
        fail_count: acc.fail_count,
        warn_count: acc.warn_count,
        results: acc.rows,
    };

    if let Some(ref jp) = opts.out_json {
        write_atomic_utf8(jp, &format!("{}\n", serde_json::to_string_pretty(&rep)?))?;
    }
    if let Some(ref mp) = opts.out_md {
        let mut md = Vec::new();
        md.push(format!(
            "## `pc-maintenance-rs` Benchmark Report ({mode_str})"
        ));
        md.push(String::new());
        md.push(format!(
            "- Generated UTC: {} | Metrics: {} | Failures: {} | Warnings: {}",
            rep.generated_utc,
            rep.results.len(),
            rep.fail_count,
            rep.warn_count
        ));
        md.push(String::new());
        md.push("| Layer | Metric | Baseline | Current | Hard SLA | Delta | Status |".to_owned());
        md.push("| :--- | :--- | ---: | ---: | ---: | ---: | :--- |".to_owned());
        for r in &rep.results {
            let d = if r.delta_pct >= 0.0 {
                format!("+{}%", r.delta_pct)
            } else {
                format!("{}%", r.delta_pct)
            };
            md.push(format!(
                "| {} | `{}` | {} {} | {} {} | {} {} | {} | **{}** |",
                r.layer,
                r.metric,
                r.baseline,
                r.unit,
                r.current,
                r.unit,
                r.max_sla,
                r.unit,
                d,
                r.status
            ));
        }
        write_atomic_utf8(mp, &format!("{}\n", md.join("\n")))?;
    }

    Ok(rep)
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
