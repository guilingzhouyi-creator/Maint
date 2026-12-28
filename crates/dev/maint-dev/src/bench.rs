pub use crate::bench_baseline::{
    BaselineCheckReport, BenchGateOpts, check_baseline_contract, format_bench_table,
};
use crate::bench_baseline::{BenchGateReport, resolve_default_baseline};
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::run_bench_gate;

#[cfg(not(windows))]
pub fn run_bench_gate(_opts: &BenchGateOpts) -> anyhow::Result<BenchGateReport> {
    anyhow::bail!(
        "native PE and process benchmarks require Windows; use --check-baseline for portable validation"
    )
}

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
