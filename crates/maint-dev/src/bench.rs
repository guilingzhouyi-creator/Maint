pub use crate::bench_baseline::{
    check_baseline_contract, format_bench_table, BaselineCheckReport, BenchGateOpts,
};
use crate::bench_baseline::{
    measure_cmd_median_ms, measure_cmd_median_ms_with_env, resolve_cargo_toml_near,
    resolve_default_baseline, round2, BaselineDoc, BenchAccumulator, BenchGateReport, BenchRecord,
};
use chrono::Utc;
use maint_core::sync::write_atomic_utf8;
use maint_core::{format_utc_iso, TempSandboxDir};
use maint_win32::hidden_command;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Verify `benches/baseline.json` gradient invariants and block any SLA ceiling relaxation against `base_ref`.
pub fn run_check_baseline_gate(
    exe_path: Option<&Path>,
    explicit_baseline: Option<&Path>,
    base_ref: Option<&str>,
) -> anyhow::Result<BaselineCheckReport> {
    let exe_fallback = exe_path
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let baseline_path = resolve_default_baseline(&exe_fallback, explicit_baseline)
        .ok_or_else(|| anyhow::anyhow!("missing benches/baseline.json; pass --baseline <PATH>"))?;
    check_baseline_contract(&baseline_path, base_ref)
}

struct MetricUpdate<'a> {
    base_key: &'a str,
    warn_key: &'a str,
    max_key: &'a str,
    cur_val: f64,
    old_base: f64,
    reg_pct: f64,
    record: bool,
    ratchet: bool,
    as_int: bool,
}

fn apply_record_or_ratchet(
    spec: &mut serde_json::Map<String, Value>,
    u: &MetricUpdate<'_>,
) -> bool {
    let new_val = if u.as_int {
        serde_json::json!(u.cur_val.round() as u64)
    } else {
        serde_json::json!(round2(u.cur_val))
    };
    if u.record {
        spec.insert(u.base_key.to_owned(), new_val);
        if let Some(old_warn) = spec.get(u.warn_key).and_then(Value::as_f64) {
            if old_warn < u.cur_val {
                let max_cap = spec
                    .get(u.max_key)
                    .and_then(Value::as_f64)
                    .unwrap_or(u.cur_val);
                let bumped = (u.cur_val * (1.0 + u.reg_pct / 100.0)).min(max_cap);
                let w_val = if u.as_int {
                    serde_json::json!(bumped.round() as u64)
                } else {
                    serde_json::json!(round2(bumped))
                };
                spec.insert(u.warn_key.to_owned(), w_val);
            }
        }
        return true;
    }
    if u.ratchet && u.old_base > 0.0 && u.cur_val < u.old_base * 0.90 {
        spec.insert(u.base_key.to_owned(), new_val);
        if let Some(old_warn) = spec.get(u.warn_key).and_then(Value::as_f64) {
            let max_cap = spec
                .get(u.max_key)
                .and_then(Value::as_f64)
                .unwrap_or(old_warn);
            let tightened_warn = (u.cur_val * (1.0 + u.reg_pct / 100.0))
                .max(u.cur_val)
                .min(old_warn)
                .min(max_cap);
            if tightened_warn + 1e-6 < old_warn {
                let w_val = if u.as_int {
                    serde_json::json!(tightened_warn.round() as u64)
                } else {
                    serde_json::json!(round2(tightened_warn))
                };
                spec.insert(u.warn_key.to_owned(), w_val);
            }
        }
        return true;
    }
    false
}

/// Native Rust replacement for `Invoke-BenchSuite.ps1`: validates stripped binary size, microbenchmarks, sandbox CLI latency, and optional read-only live host SLA.
pub fn run_bench_gate(opts: &BenchGateOpts) -> anyhow::Result<BenchGateReport> {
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
    let mut base: BaselineDoc = maint_core::read_json_no_bom(&baseline_path)?;

    let bin_dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing binary parent directory"))?;
    let mut acc = BenchAccumulator::new(
        opts.strict_baseline,
        opts.strict_drift,
        base.tolerance.p95_ratio_warn,
    );
    let mut mutated_baseline = false;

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
        let warn_val = spec.get("warnBytes").and_then(Value::as_f64);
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
            explicit_warn: warn_val,
            max_sla: max_val,
            drift_pct: base.tolerance.binary_drift_pct,
            reg_pct: base.tolerance.binary_regression_pct,
            min_delta: base.tolerance.binary_min_delta_bytes,
            p95: None,
        });
        if apply_record_or_ratchet(
            spec,
            &MetricUpdate {
                base_key: "baselineBytes",
                warn_key: "warnBytes",
                max_key: "maxBytes",
                cur_val: info.bytes as f64,
                old_base: b_val,
                reg_pct: base.tolerance.binary_regression_pct,
                record: opts.record,
                ratchet: opts.ratchet,
                as_int: true,
            },
        ) {
            mutated_baseline = true;
        }
    }

    // 2. Microbenchmarks (optional when Cargo.toml exists beside baseline.json)
    if !opts.binaries_only && !opts.skip_micro {
        if let Some(cargo_toml) = resolve_cargo_toml_near(&baseline_path) {
            let out = hidden_command("cargo")
                .args(["bench", "--manifest-path"])
                .arg(&cargo_toml)
                .arg("--workspace")
                .env("MAINT_BENCH_JSON", "1")
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "cargo bench --workspace failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            let stdout_s = String::from_utf8_lossy(&out.stdout);
            let mut micro_stats: HashMap<String, (f64, Option<f64>)> = HashMap::new();
            for line in stdout_s.lines() {
                let t = line.trim();
                if t.starts_with('{') && t.contains("\"v\":1") {
                    if let Ok(v) = serde_json::from_str::<Value>(t) {
                        if let (Some(nm), Some(p50)) = (
                            v.get("name").and_then(Value::as_str),
                            v.get("p50Us").and_then(Value::as_f64),
                        ) {
                            let p95 = v.get("p95Us").and_then(Value::as_f64);
                            micro_stats.insert(nm.to_owned(), (p50, p95));
                        }
                    }
                }
            }
            let mut unregistered: Vec<String> = micro_stats
                .keys()
                .filter(|k| !opts.record && !base.microbenchmarks.contains_key(k.as_str()))
                .cloned()
                .collect();
            unregistered.sort();
            if !unregistered.is_empty() {
                anyhow::bail!(
                    "unregistered microbenchmark(s) missing from baseline.json: {}",
                    unregistered.join(", ")
                );
            }
            let m_keys: Vec<String> = base.microbenchmarks.keys().cloned().collect();
            for m_name in m_keys {
                let Some(&(cur, cur_p95)) = micro_stats.get(&m_name) else {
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
                let warn_val = spec.get("warnUs").and_then(Value::as_f64);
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
                    explicit_warn: warn_val,
                    max_sla: max_val,
                    drift_pct: base.tolerance.micro_drift_pct,
                    reg_pct: base.tolerance.micro_regression_pct,
                    min_delta: base.tolerance.micro_min_delta_us,
                    p95: cur_p95,
                });
                if apply_record_or_ratchet(
                    spec,
                    &MetricUpdate {
                        base_key: "baselineUs",
                        warn_key: "warnUs",
                        max_key: "maxUs",
                        cur_val: cur,
                        old_base: b_val,
                        reg_pct: base.tolerance.micro_regression_pct,
                        record: opts.record,
                        ratchet: opts.ratchet,
                        as_int: false,
                    },
                ) {
                    mutated_baseline = true;
                }
            }
        }
    }

    // 3. Isolated Sandbox CLI SLA suite & 4. Optional Read-Only Live Host SLA
    if !opts.binaries_only {
        let td = TempSandboxDir::create("maint_bench_sbx")?;
        let sbx = td.path();
        let sbx_home = sbx.join("home");
        let sbx_out = sbx.join("out");
        let sbx_init_home = sbx.join("init_home");
        let sbx_mc_out = sbx.join("mc_out");
        let sbx_profile = sbx.join("profile");
        let sbx_localapp = sbx_profile.join(r"AppData\Local");
        let sbx_roaming = sbx_profile.join(r"AppData\Roaming");
        let sbx_temp = sbx_localapp.join("Temp");
        let plan_out = sbx.join("clean-plan.json");
        fs::create_dir_all(&sbx_home)?;
        fs::create_dir_all(&sbx_out)?;
        fs::create_dir_all(sbx_mc_out.join("reports"))?;
        fs::create_dir_all(sbx_mc_out.join("logs"))?;
        fs::create_dir_all(&sbx_temp)?;
        fs::create_dir_all(&sbx_roaming)?;
        write_atomic_utf8(&sbx_temp.join("bench_sample.tmp"), "bench\n")?;

        let sbx_home_s = sbx_home.display().to_string();
        let sbx_out_s = sbx_out.display().to_string();
        let sbx_init_s = sbx_init_home.display().to_string();
        let sbx_mc_s = sbx_mc_out.display().to_string();
        let sbx_profile_s = sbx_profile.display().to_string();
        let sbx_localapp_s = sbx_localapp.display().to_string();
        let sbx_roaming_s = sbx_roaming.display().to_string();
        let sbx_temp_s = sbx_temp.display().to_string();
        let plan_s = plan_out.display().to_string();

        let init_st = hidden_command(&exe)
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
            .status()?;
        if !init_st.success() {
            anyhow::bail!("sandbox init --discover failed");
        }

        let mut trend_buf = String::with_capacity(3072 * 250);
        let t0 = Utc::now() - chrono::Duration::hours(256);
        for i in 0..3072i64 {
            let ts = format_utc_iso(t0 + chrono::Duration::minutes(i * 5));
            let row = format!(
            "{{\"ts\":\"{ts}\",\"reason\":\"scheduled\",\"usedGb\":15.4,\"freeGb\":16.0,\"commitPct\":38.2,\"standbyGb\":15.2,\"freeZeroGb\":1.1,\"compMb\":180,\"pagesInSec\":12.5,\"copyActive\":true,\"copyOpsSec\":48.0,\"copyHitPct\":98.4,\"copyHitDeltaPct\":98.4,\"copyBootPct\":97.5,\"softHitPct\":99.1,\"regime\":\"HEALTHY_WARM\",\"top3\":[\"Code#1:820M\"]}}\n"
        );
            trend_buf.push_str(&row);
        }
        write_atomic_utf8(&sbx_mc_out.join(r"reports\runtime-trend.jsonl"), &trend_buf)?;

        let mcp_payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        let mcp_roundtrip_payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"maint_observe\",\"arguments\":{\"action\":\"inspect\",\"target\":\"capabilities\"}}}\n";
        let user_daemon_exe = bin_dir.join(maint_core::config::catalog::BIN_MAINTD_USER_EXE);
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
                "sandbox_audit_quick" => measure_cmd_median_ms_with_env(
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
                        "--format",
                        "json",
                    ],
                    None,
                    &[0, 10],
                    opts.iterations,
                    None,
                    &[
                        ("USERPROFILE", &sbx_profile_s),
                        ("LOCALAPPDATA", &sbx_localapp_s),
                        ("APPDATA", &sbx_roaming_s),
                        ("TEMP", &sbx_temp_s),
                        ("TMP", &sbx_temp_s),
                    ],
                )?,
                "sandbox_plan_clean" => measure_cmd_median_ms_with_env(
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
                    &[
                        ("USERPROFILE", &sbx_profile_s),
                        ("LOCALAPPDATA", &sbx_localapp_s),
                        ("APPDATA", &sbx_roaming_s),
                        ("TEMP", &sbx_temp_s),
                        ("TMP", &sbx_temp_s),
                    ],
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
                "cli_audit_stream_ndjson" => measure_cmd_median_ms_with_env(
                    &exe,
                    &[
                        "--home",
                        &sbx_home_s,
                        "--out-dir",
                        &sbx_out_s,
                        "--stream",
                        "--format",
                        "jsonl",
                        "audit",
                        "--scope",
                        "Quick",
                        "--no-wsl",
                    ],
                    None,
                    &[0, 10],
                    opts.iterations,
                    None,
                    &[
                        ("USERPROFILE", &sbx_profile_s),
                        ("LOCALAPPDATA", &sbx_localapp_s),
                        ("APPDATA", &sbx_roaming_s),
                        ("TEMP", &sbx_temp_s),
                        ("TMP", &sbx_temp_s),
                    ],
                )?,
                "cli_config_doctor" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &sbx_home_s,
                        "--out-dir",
                        &sbx_out_s,
                        "--format",
                        "json",
                        "config",
                        "doctor",
                    ],
                    None,
                    &[0],
                    opts.iterations,
                    None,
                )?,
                "cli_report_digest" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &sbx_home_s,
                        "--out-dir",
                        &sbx_mc_s,
                        "--format",
                        "json",
                        "report",
                        "digest",
                        "--window",
                        "24h",
                    ],
                    None,
                    &[0],
                    opts.iterations,
                    None,
                )?,
                "mcp_serve_tool_roundtrip" => measure_cmd_median_ms(
                    &exe,
                    &["--home", &sbx_home_s, "--out-dir", &sbx_out_s, "mcp-serve"],
                    Some(mcp_roundtrip_payload),
                    &[0],
                    opts.iterations,
                    None,
                )?,
                "cli_config_domains" => measure_cmd_median_ms(
                    &exe,
                    &[
                        "--home",
                        &sbx_home_s,
                        "--out-dir",
                        &sbx_out_s,
                        "--format",
                        "json",
                        "config",
                        "domains",
                    ],
                    None,
                    &[0],
                    opts.iterations,
                    None,
                )?,
                "daemon_user_help_startup" => {
                    if !user_daemon_exe.is_file() {
                        anyhow::bail!(
                            "missing sibling daemon binary for benchmark: {}",
                            user_daemon_exe.display()
                        );
                    }
                    measure_cmd_median_ms(
                        &user_daemon_exe,
                        &["--help"],
                        None,
                        &[0],
                        opts.iterations,
                        None,
                    )?
                }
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
            let warn_val = spec.get("warnMs").and_then(Value::as_f64);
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
                explicit_warn: warn_val,
                max_sla: max_val,
                drift_pct: base.tolerance.cli_drift_pct,
                reg_pct: base.tolerance.cli_regression_pct,
                min_delta: base.tolerance.cli_min_delta_ms,
                p95: None,
            });
            if apply_record_or_ratchet(
                spec,
                &MetricUpdate {
                    base_key: "baselineMs",
                    warn_key: "warnMs",
                    max_key: "maxMs",
                    cur_val: cur_ms,
                    old_base: b_val,
                    reg_pct: base.tolerance.cli_regression_pct,
                    record: opts.record,
                    ratchet: opts.ratchet,
                    as_int: false,
                },
            ) {
                mutated_baseline = true;
            }
        }

        // 4. Optional Read-Only Live Host SLA
        if !opts.sandbox_only && opts.include_live_host_readonly {
            let pol_path = opts.live_home.join(r"config\policy.json");
            if !pol_path.is_file() {
                anyhow::bail!(
                "missing live home policy for LiveHost benchmark: {} (pass `--home <MAINT_HOME>` or set `MAINT_HOME`)",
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
                    other => {
                        anyhow::bail!("unknown liveHostReadOnly metric in baseline.json: {other}")
                    }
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
                let warn_val = spec.get("warnMs").and_then(Value::as_f64);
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
                    explicit_warn: warn_val,
                    max_sla: max_val,
                    drift_pct: base.tolerance.cli_drift_pct,
                    reg_pct: base.tolerance.cli_regression_pct,
                    min_delta: base.tolerance.cli_min_delta_ms,
                    p95: None,
                });
                if apply_record_or_ratchet(
                    spec,
                    &MetricUpdate {
                        base_key: "baselineMs",
                        warn_key: "warnMs",
                        max_key: "maxMs",
                        cur_val: cur_ms,
                        old_base: b_val,
                        reg_pct: base.tolerance.cli_regression_pct,
                        record: opts.record,
                        ratchet: opts.ratchet,
                        as_int: false,
                    },
                ) {
                    mutated_baseline = true;
                }
            }
        }
    }

    if opts.record || (opts.ratchet && mutated_baseline) {
        base.updated_at_utc = maint_core::now_iso_utc();
        let mut pretty = maint_core::to_pretty_json(&base)?;
        pretty.push('\n');
        write_atomic_utf8(&baseline_path, &pretty)?;
    }

    let mode_str = if opts.record {
        "Record"
    } else if opts.ratchet {
        "Ratchet"
    } else {
        "Verify"
    };
    let rep = BenchGateReport {
        ok: acc.fail_count == 0 || opts.record,
        schema: 1,
        generated_utc: maint_core::now_iso_utc(),
        mode: mode_str.to_owned(),
        fail_count: acc.fail_count,
        warn_count: acc.warn_count,
        drift_count: acc.drift_count,
        optimized_count: acc.optimized_count,
        tail_jitter_count: acc.tail_jitter_count,
        ratchet_candidates: acc.ratchet_candidates,
        results: acc.rows,
    };

    if let Some(ref jp) = opts.out_json {
        write_atomic_utf8(jp, &format!("{}\n", maint_core::to_pretty_json(&rep)?))?;
    }
    if let Some(ref mp) = opts.out_md {
        let mut md = Vec::new();
        md.push(format!("## `Maint` Benchmark Report ({mode_str})"));
        md.push(String::new());
        md.push(format!(
            "- Generated UTC: {} | Metrics: {} | Failures: {} | Warnings: {} | Drift: {} | Optimized: {} | Tail Jitter: {}",
            rep.generated_utc,
            rep.results.len(),
            rep.fail_count,
            rep.warn_count,
            rep.drift_count,
            rep.optimized_count,
            rep.tail_jitter_count
        ));
        md.push(String::new());
        md.push(
            "| Layer | Metric | Baseline | Current | Warn SLA | Hard SLA | Delta | Tier | Status |"
                .to_owned(),
        );
        md.push("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- | :--- |".to_owned());
        for r in &rep.results {
            let d = if r.delta_pct >= 0.0 {
                format!("+{}%", r.delta_pct)
            } else {
                format!("{}%", r.delta_pct)
            };
            md.push(format!(
                "| {} | `{}` | {} {} | {} {} | {} {} | {} {} | {} | `{}` | **{}** |",
                r.layer,
                r.metric,
                r.baseline,
                r.unit,
                r.current,
                r.unit,
                r.warn_sla,
                r.unit,
                r.max_sla,
                r.unit,
                d,
                r.tier,
                r.status
            ));
        }
        write_atomic_utf8(mp, &format!("{}\n", md.join("\n")))?;
    }

    Ok(rep)
}
