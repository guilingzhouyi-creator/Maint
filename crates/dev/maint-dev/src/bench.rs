pub use crate::bench_baseline::{
    BaselineCheckReport, BenchGateOpts, check_baseline_contract, format_bench_table,
};
use crate::bench_baseline::{
    BaselineDoc, BenchAccumulator, BenchGateReport, BenchRecord, resolve_cargo_toml_near,
    resolve_default_baseline, round2,
};
use crate::bench_stats::{
    AdaptiveSampleOpts, compute_host_factor, detect_runner_class, measure_cmd_adaptive,
};
use crate::hidden_command;
use maint_core::sync::write_atomic_utf8;
use maint_core::{TempStageDir, TimeDelta, UtcTimestamp, format_utc_iso};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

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
        if let Some(old_warn) = spec.get(u.warn_key).and_then(Value::as_f64)
            && old_warn < u.cur_val
        {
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
    let runner_class = detect_runner_class(opts.runner_class.as_deref());
    let cmd_timeout = Duration::from_secs(base.tolerance.cmd_timeout_sec.clamp(5, 300));
    let adaptive_max = base.tolerance.adaptive_max_samples.max(opts.iterations);
    let mut host_factor: Option<f64> = None;

    let mut acc = BenchAccumulator::with_mad_multipliers(
        opts.strict_baseline,
        opts.strict_drift,
        base.tolerance.p95_ratio_warn,
        base.tolerance.mad_multiplier_drift,
        base.tolerance.mad_multiplier_warn,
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
            mad: None,
            ref_mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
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
    if !opts.binaries_only
        && !opts.skip_micro
        && let Some(cargo_toml) = resolve_cargo_toml_near(&baseline_path)
    {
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
        struct MicroSample {
            p50: f64,
            p95: Option<f64>,
            mad: Option<f64>,
            iqr: Option<f64>,
            cv_pct: Option<f64>,
            samples: Option<usize>,
            allocs: Option<f64>,
            alloc_bytes: Option<f64>,
            peak_live: Option<f64>,
            net_live: Option<f64>,
            throughput_mb: Option<f64>,
            bytes_per_rec: Option<f64>,
            comp_ratio: Option<f64>,
        }
        let mut micro_stats: HashMap<String, MicroSample> = HashMap::new();
        for line in stdout_s.lines() {
            let t = line.trim();
            if t.starts_with('{')
                && t.contains("\"v\":1")
                && let Ok(v) = serde_json::from_str::<Value>(t)
                && let (Some(nm), Some(p50)) = (
                    v.get("name").and_then(Value::as_str),
                    v.get("p50Us").and_then(Value::as_f64),
                )
            {
                micro_stats.insert(
                    nm.to_owned(),
                    MicroSample {
                        p50,
                        p95: v.get("p95Us").and_then(Value::as_f64),
                        mad: v.get("madUs").and_then(Value::as_f64),
                        iqr: v.get("iqrUs").and_then(Value::as_f64),
                        cv_pct: v.get("cvPct").and_then(Value::as_f64),
                        samples: v
                            .get("samples")
                            .and_then(Value::as_u64)
                            .and_then(|n| usize::try_from(n).ok()),
                        allocs: v.get("allocsPerIter").and_then(Value::as_f64),
                        alloc_bytes: v.get("allocBytesPerIter").and_then(Value::as_f64),
                        peak_live: v.get("peakLiveBytes").and_then(Value::as_f64),
                        net_live: v.get("netLiveBytes").and_then(Value::as_f64),
                        throughput_mb: v.get("throughputMbSec").and_then(Value::as_f64),
                        bytes_per_rec: v.get("bytesPerRecord").and_then(Value::as_f64),
                        comp_ratio: v.get("compressionRatio").and_then(Value::as_f64),
                    },
                );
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
        let anchor_pairs: Vec<(f64, f64)> = base
            .anchor_metrics
            .iter()
            .filter_map(|name| {
                let s = micro_stats.get(name.as_str())?;
                let b = base
                    .microbenchmarks
                    .get(name.as_str())
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("baselineUs"))
                    .and_then(Value::as_f64)?;
                Some((s.p50, b))
            })
            .collect();
        host_factor = compute_host_factor(&anchor_pairs);

        let m_keys: Vec<String> = base.microbenchmarks.keys().cloned().collect();
        for m_name in m_keys {
            let Some(sample) = micro_stats.get(&m_name) else {
                anyhow::bail!("microbenchmark missing from cargo bench output: {m_name}");
            };
            let cur = sample.p50;
            let cur_p95 = sample.p95;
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
            let ref_mad = spec.get("refMadUs").and_then(Value::as_f64);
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
                mad: sample.mad,
                ref_mad,
                iqr: sample.iqr,
                cv_pct: sample.cv_pct,
                samples: sample.samples,
            });
            // Schema v3 Dimension 2 & 1B: First-Pass Hard FAIL Allocation, Peak-Live, Net-Leak & Throughput Gates.
            if let (Some(cur_a), Some(max_a)) = (
                sample.allocs,
                spec.get("maxAllocsPerIter").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound(
                    "Alloc",
                    &format!("{m_name}.allocs"),
                    "op",
                    cur_a,
                    max_a,
                );
            }
            if let (Some(cur_b), Some(max_b)) = (
                sample.alloc_bytes,
                spec.get("maxAllocBytesPerIter").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound("Alloc", &format!("{m_name}.bytes"), "B", cur_b, max_b);
            }
            if let (Some(cur_pk), Some(max_pk)) = (
                sample.peak_live,
                spec.get("maxPeakLiveBytes").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound(
                    "HeapPeak",
                    &format!("{m_name}.peak"),
                    "B",
                    cur_pk,
                    max_pk,
                );
            }
            if let (Some(cur_net), Some(max_net)) = (
                sample.net_live,
                spec.get("maxNetLiveBytes").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound(
                    "HeapLeak",
                    &format!("{m_name}.net"),
                    "B",
                    cur_net,
                    max_net,
                );
            }
            if let (Some(cur_tp), Some(min_tp)) = (
                sample.throughput_mb,
                spec.get("minThroughputMbSec").and_then(Value::as_f64),
            ) {
                acc.record_hard_lower_bound(
                    "Thruput",
                    &format!("{m_name}.mb_s"),
                    "MB/s",
                    cur_tp,
                    min_tp,
                );
            }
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

        // Schema v3 Dimension 4: First-Pass Hard FAIL Disk Footprint & Compression Ratio Gates.
        let disk_keys: Vec<String> = base.disk_footprint.keys().cloned().collect();
        for d_name in disk_keys {
            let Some(sample) = micro_stats.get(&d_name) else {
                continue;
            };
            let Some(spec) = base.disk_footprint.get(&d_name).and_then(Value::as_object) else {
                continue;
            };
            if let (Some(cur_bpr), Some(max_bpr)) = (
                sample.bytes_per_rec,
                spec.get("maxBytesPerRecord").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound(
                    "Disk",
                    &format!("{d_name}.bpr"),
                    "B/r",
                    cur_bpr,
                    max_bpr,
                );
            }
            if let (Some(cur_cr), Some(min_cr)) = (
                sample.comp_ratio,
                spec.get("minCompressionRatio").and_then(Value::as_f64),
            ) {
                acc.record_hard_lower_bound(
                    "Disk",
                    &format!("{d_name}.ratio"),
                    "x",
                    cur_cr,
                    min_cr,
                );
            }
            if let (Some(cur_pk), Some(max_pk)) = (
                sample.peak_live,
                spec.get("maxSealPeakLiveBytes").and_then(Value::as_f64),
            ) {
                acc.record_hard_upper_bound(
                    "DiskHeap",
                    &format!("{d_name}.peak"),
                    "B",
                    cur_pk,
                    max_pk,
                );
            }
        }

        // Schema v3 Dimension 3: Self-process steady-state Private Bytes & Handle Delta == 0 soak gate.
        if let Some(soak_spec) = base
            .process_resources
            .get("self_steady_idle_soak")
            .and_then(Value::as_object)
        {
            let _ = maint_core::pool::shrink_idle_caches_aggressive();
            let _ = maint_win32::drop_idle_dfs_scratch();
            let _ = maint_win32::trim_current_process_idle_memory();
            let before = maint_win32::query_self_process_resources();
            for _ in 0..8 {
                let _ = maint_win32::query_self_process_resources();
                let _ = maint_core::pool::shrink_idle_caches_aggressive();
                let _ = maint_win32::trim_current_process_idle_memory();
            }
            let after = maint_win32::query_self_process_resources();
            let handle_delta = after.handle_count.saturating_sub(before.handle_count);
            if let Some(max_priv) = soak_spec.get("maxPrivateBytes").and_then(Value::as_f64) {
                acc.record_hard_upper_bound(
                    "ProcRes",
                    "self_steady_idle_soak.private",
                    "B",
                    after.private_bytes as f64,
                    max_priv,
                );
            }
            if let Some(max_ws) = soak_spec.get("maxPeakWsBytes").and_then(Value::as_f64) {
                acc.record_hard_upper_bound(
                    "ProcRes",
                    "self_steady_idle_soak.peakWs",
                    "B",
                    after.peak_working_set_bytes as f64,
                    max_ws,
                );
            }
            if let Some(max_h) = soak_spec.get("maxHandleCount").and_then(Value::as_f64) {
                acc.record_hard_upper_bound(
                    "ProcRes",
                    "self_steady_idle_soak.handles",
                    "cnt",
                    f64::from(after.handle_count),
                    max_h,
                );
            }
            if let Some(max_d) = soak_spec.get("maxHandleDelta").and_then(Value::as_f64) {
                acc.record_hard_upper_bound(
                    "ProcRes",
                    "self_steady_idle_soak.handleDelta",
                    "cnt",
                    f64::from(handle_delta),
                    max_d,
                );
            }
        }
    }

    // 3. Isolated Sandbox CLI SLA suite & 4. Optional Read-Only Live Host SLA
    if !opts.binaries_only {
        let td = TempStageDir::create("maint_bench_sbx")?;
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
        let t0 = UtcTimestamp::now() - TimeDelta::hours(256);
        for i in 0..3072i64 {
            let ts = format_utc_iso(t0 + TimeDelta::minutes(i * 5));
            let row = format!(
                "{{\"ts\":\"{ts}\",\"reason\":\"scheduled\",\"usedGb\":15.4,\"freeGb\":16.0,\"commitPct\":38.2,\"standbyGb\":15.2,\"freeZeroGb\":1.1,\"compMb\":180,\"pagesInSec\":12.5,\"copyActive\":true,\"copyOpsSec\":48.0,\"copyHitPct\":98.4,\"copyHitDeltaPct\":98.4,\"copyBootPct\":97.5,\"softHitPct\":99.1,\"regime\":\"HEALTHY_WARM\",\"top3\":[\"Code#1:820M\"]}}\n"
            );
            trend_buf.push_str(&row);
        }
        write_atomic_utf8(&sbx_mc_out.join(r"reports\runtime-trend.jsonl"), &trend_buf)?;

        let mcp_payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        let mcp_roundtrip_payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"maint_observe\",\"arguments\":{\"action\":\"inspect\",\"target\":\"capabilities\"}}}\n";
        let user_daemon_exe = bin_dir.join(maint_core::config::catalog::BIN_MAINTD_USER_EXE);
        let clean_init_dir = || {
            let _ = fs::remove_dir_all(&sbx_init_home);
        };

        let s_keys: Vec<String> = base.sandbox_cli.keys().cloned().collect();
        let sbx_env = [
            ("USERPROFILE", sbx_profile_s.as_str()),
            ("LOCALAPPDATA", sbx_localapp_s.as_str()),
            ("APPDATA", sbx_roaming_s.as_str()),
            ("TEMP", sbx_temp_s.as_str()),
            ("TMP", sbx_temp_s.as_str()),
        ];
        for c_name in s_keys {
            let border_ms = base
                .sandbox_cli
                .get(&c_name)
                .and_then(Value::as_object)
                .and_then(|o| o.get("baselineMs"))
                .and_then(Value::as_f64)
                .map(|b| b * (1.0 + base.tolerance.cli_drift_pct / 100.0));
            let measure_sbx = |target_exe: &Path,
                               cmd_args: &[&str],
                               stdin_p: Option<&str>,
                               exits: &[i32],
                               before: Option<&dyn Fn()>,
                               envs: &[(&str, &str)]| {
                measure_cmd_adaptive(&AdaptiveSampleOpts {
                    exe: target_exe,
                    args: cmd_args,
                    stdin_payload: stdin_p,
                    allowed_exits: exits,
                    base_runs: opts.iterations,
                    max_runs: adaptive_max,
                    borderline_threshold_ms: border_ms,
                    before_each: before,
                    envs,
                    timeout: cmd_timeout,
                })
            };
            let summary = match c_name.as_str() {
                "cli_help" => measure_sbx(&exe, &["--help"], None, &[0], None, &[])?,
                "cli_capabilities_jsonl" => measure_sbx(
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
                    None,
                    &[],
                )?,
                "cli_schema_audit" => measure_sbx(
                    &exe,
                    &["--format", "json", "schema", "audit"],
                    None,
                    &[0],
                    None,
                    &[],
                )?,
                "mcp_serve_init_list" => measure_sbx(
                    &exe,
                    &["--home", &sbx_home_s, "--out-dir", &sbx_out_s, "mcp-serve"],
                    Some(mcp_payload),
                    &[0],
                    None,
                    &[],
                )?,
                "sandbox_init_discover" => measure_sbx(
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
                    Some(&clean_init_dir),
                    &[],
                )?,
                "sandbox_audit_quick" => measure_sbx(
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
                    None,
                    &sbx_env,
                )?,
                "sandbox_plan_clean" => measure_sbx(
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
                    None,
                    &sbx_env,
                )?,
                "sandbox_memory_file_cache_3072_report" => measure_sbx(
                    &exe,
                    &[
                        "--home",
                        &sbx_home_s,
                        "--out-dir",
                        &sbx_mc_s,
                        "report",
                        "memory-file-cache",
                        "--hours",
                        "48",
                        "--agent-summary",
                    ],
                    None,
                    &[0],
                    None,
                    &[],
                )?,
                "cli_audit_stream_ndjson" => measure_sbx(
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
                    None,
                    &sbx_env,
                )?,
                "cli_config_doctor" => measure_sbx(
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
                    None,
                    &[],
                )?,
                "cli_report_digest" => measure_sbx(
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
                    None,
                    &[],
                )?,
                "mcp_serve_tool_roundtrip" => measure_sbx(
                    &exe,
                    &["--home", &sbx_home_s, "--out-dir", &sbx_out_s, "mcp-serve"],
                    Some(mcp_roundtrip_payload),
                    &[0],
                    None,
                    &[],
                )?,
                "cli_config_domains" => measure_sbx(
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
                    None,
                    &[],
                )?,
                "daemon_user_help_startup" => {
                    if !user_daemon_exe.is_file() {
                        anyhow::bail!(
                            "missing sibling daemon binary for benchmark: {}",
                            user_daemon_exe.display()
                        );
                    }
                    measure_sbx(&user_daemon_exe, &["--help"], None, &[0], None, &[])?
                }
                other => anyhow::bail!("unknown sandboxCli metric in baseline.json: {other}"),
            };
            let cur_ms = summary.median;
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
            let ref_mad = spec.get("refMadMs").and_then(Value::as_f64);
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
                p95: Some(summary.p95),
                mad: Some(summary.mad),
                ref_mad,
                iqr: Some(summary.iqr),
                cv_pct: Some(summary.robust_cv_pct),
                samples: Some(summary.samples),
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
                let border_ms = base
                    .live_host_read_only
                    .get(&l_name)
                    .and_then(Value::as_object)
                    .and_then(|o| o.get("baselineMs"))
                    .and_then(Value::as_f64)
                    .map(|b| b * (1.0 + base.tolerance.cli_drift_pct / 100.0));
                let measure_live = |cmd_args: &[&str], exits: &[i32]| {
                    measure_cmd_adaptive(&AdaptiveSampleOpts {
                        exe: &exe,
                        args: cmd_args,
                        stdin_payload: None,
                        allowed_exits: exits,
                        base_runs: live_runs,
                        max_runs: adaptive_max.min(7),
                        borderline_threshold_ms: border_ms,
                        before_each: None,
                        envs: &[],
                        timeout: cmd_timeout,
                    })
                };
                let summary = match l_name.as_str() {
                    "live_audit_network" => measure_live(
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
                        &[0, 10],
                    )?,
                    "live_audit_context" => measure_live(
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
                        &[0, 10],
                    )?,
                    "live_audit_security" => measure_live(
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
                        &[0, 10],
                    )?,
                    "live_audit_quick_interleaved" => measure_live(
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
                        &[0, 10],
                    )?,
                    "live_storage_reclaim_interleaved_dry" => measure_live(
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
                        &[0],
                    )?,
                    "live_governor_dry" => measure_live(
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
                        &[0],
                    )?,
                    "live_context_summary" => measure_live(
                        &[
                            "--home",
                            &lh_s,
                            "--out-dir",
                            &lo_s,
                            "context",
                            "--agent-summary",
                        ],
                        &[0],
                    )?,
                    other => {
                        anyhow::bail!("unknown liveHostReadOnly metric in baseline.json: {other}")
                    }
                };
                let cur_ms = summary.median;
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
                let ref_mad = spec.get("refMadMs").and_then(Value::as_f64);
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
                    p95: Some(summary.p95),
                    mad: Some(summary.mad),
                    ref_mad,
                    iqr: Some(summary.iqr),
                    cv_pct: Some(summary.robust_cv_pct),
                    samples: Some(summary.samples),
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
        schema: 2,
        generated_utc: maint_core::now_iso_utc(),
        mode: mode_str.to_owned(),
        runner_class,
        host_factor,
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
        let host_factor_s = rep
            .host_factor
            .map_or_else(|| "n/a".to_owned(), |f| format!("{f:.3}x"));
        md.push(format!(
            "- Generated UTC: {} | Runner: `{}` | Host Factor: `{host_factor_s}` | Metrics: {} | Failures: {} | Warnings: {} | Drift: {} | Optimized: {} | Tail Jitter: {}",
            rep.generated_utc,
            rep.runner_class,
            rep.results.len(),
            rep.fail_count,
            rep.warn_count,
            rep.drift_count,
            rep.optimized_count,
            rep.tail_jitter_count
        ));
        md.push(String::new());
        md.push(
            "> Reference Notice: Stored `benches/baseline.json` timings represent single-host reference measurements for relative regression tracking. Actual timings vary across user machines due to CPU, NVMe/Dev Drive hardware, background load, thermal state, and power plan."
                .to_owned(),
        );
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
