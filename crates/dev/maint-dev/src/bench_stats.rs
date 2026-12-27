//! Robust benchmark sampling, adaptive borderline re-sampling, and hard-timeout subprocess runner.

use crate::hidden_command;
use maint_core::math::{RobustSummary, summarize_sorted};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Resolve the default benchmark runner class (`"ci_shared"` inside GitHub Actions, else `"local_ref"`).
#[must_use]
pub fn detect_runner_class(explicit: Option<&str>) -> String {
    if let Some(val) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return val.to_owned();
    }
    if matches!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true") | Ok("1") | Ok("TRUE")
    ) {
        "ci_shared".to_owned()
    } else {
        "local_ref".to_owned()
    }
}

/// Kill a timed-out subprocess tree best-effort without leaking zombie handles.
fn terminate_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        let pid_s = pid.to_string();
        let _ = hidden_command("taskkill")
            .args(["/F", "/T", "/PID", &pid_s])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let pid_s = pid.to_string();
        let _ = hidden_command("kill")
            .args(["-9", &pid_s])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Run a single benchmark subprocess invocation with an enforced wall-clock hard timeout.
///
/// Uses a dedicated wait thread + `mpsc::recv_timeout` so the normal path pays zero polling sleep
/// jitter while stalled commands terminate deterministically at `timeout`.
pub fn run_timed_cmd_once(
    exe: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
    allowed_exits: &[i32],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> anyhow::Result<f64> {
    let mut cmd = hidden_command(exe);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args).stdout(Stdio::null()).stderr(Stdio::null());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let sin_owned = stdin_payload.map(str::to_owned);

    let (tx, rx) = mpsc::channel();
    let wait_thread = std::thread::Builder::new()
        .name("maint-bench-wait".to_owned())
        .spawn(move || {
            if let Some(payload) = sin_owned
                && let Some(mut sin) = child.stdin.take()
            {
                let _ = sin.write_all(payload.as_bytes());
            }
            let res = child
                .wait()
                .map(|st| (st.code().unwrap_or(-1), start.elapsed()));
            let _ = tx.send(res);
        })?;

    let (status_code, elapsed) = match rx.recv_timeout(timeout) {
        Ok(res) => res?,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            terminate_process_tree(pid);
            let _ = wait_thread.join();
            anyhow::bail!(
                "benchmark command {} {:?} timed out after {}s",
                exe.display(),
                args,
                timeout.as_secs()
            );
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = wait_thread.join();
            anyhow::bail!(
                "benchmark wait thread exited unexpectedly for {} {:?}",
                exe.display(),
                args
            );
        }
    };
    let _ = wait_thread.join();

    if !allowed_exits.contains(&status_code) {
        anyhow::bail!(
            "benchmark command {} {:?} exited code={status_code}",
            exe.display(),
            args
        );
    }
    Ok(elapsed.as_secs_f64() * 1000.0)
}

/// Request parameters for two-stage adaptive CLI command sampling.
pub struct AdaptiveSampleOpts<'a> {
    pub exe: &'a Path,
    pub args: &'a [&'a str],
    pub stdin_payload: Option<&'a str>,
    pub allowed_exits: &'a [i32],
    pub base_runs: usize,
    pub max_runs: usize,
    pub borderline_threshold_ms: Option<f64>,
    pub before_each: Option<&'a dyn Fn()>,
    pub envs: &'a [(&'a str, &'a str)],
    pub timeout: Duration,
}

/// Measure a CLI command with 1 warmup + Stage 1 `base_runs` samples; when the Stage 1 median
/// exceeds `borderline_threshold_ms`, automatically expand up to `max_runs` to dampen VM jitter.
pub fn measure_cmd_adaptive(opts: &AdaptiveSampleOpts<'_>) -> anyhow::Result<RobustSummary> {
    let run_once = || -> anyhow::Result<f64> {
        if let Some(cb) = opts.before_each {
            cb();
        }
        run_timed_cmd_once(
            opts.exe,
            opts.args,
            opts.stdin_payload,
            opts.allowed_exits,
            opts.envs,
            opts.timeout,
        )
    };

    let _ = run_once()?;
    let stage1 = opts.base_runs.max(1);
    let cap = opts.max_runs.max(stage1);
    let mut samples = Vec::with_capacity(cap);
    for _ in 0..stage1 {
        samples.push(run_once()?);
    }

    let mut scratch = Vec::with_capacity(cap);
    samples.sort_by(f64::total_cmp);
    scratch.resize(samples.len(), 0.0);
    let mut summary = summarize_sorted(&samples, &mut scratch)
        .ok_or_else(|| anyhow::anyhow!("no samples collected"))?;

    if let Some(border) = opts.borderline_threshold_ms
        && border > 0.0
        && summary.median > border
        && samples.len() < cap
    {
        for _ in samples.len()..cap {
            samples.push(run_once()?);
        }
        samples.sort_by(f64::total_cmp);
        scratch.resize(samples.len(), 0.0);
        summary = summarize_sorted(&samples, &mut scratch)
            .ok_or_else(|| anyhow::anyhow!("no samples collected after expansion"))?;
    }

    Ok(summary)
}

/// Compute advisory host normalization factor (`median(current / baseline)`) over anchor metrics.
#[must_use]
pub fn compute_host_factor(anchors: &[(f64, f64)]) -> Option<f64> {
    let mut ratios: Vec<f64> = anchors
        .iter()
        .filter(|&&(cur, base)| base > 0.0 && cur > 0.0 && cur.is_finite() && base.is_finite())
        .map(|&(cur, base)| cur / base)
        .collect();
    if ratios.is_empty() {
        return None;
    }
    ratios.sort_by(f64::total_cmp);
    let mut scratch = vec![0.0; ratios.len()];
    summarize_sorted(&ratios, &mut scratch).map(|s| maint_core::math::round_n(s.median, 3))
}
