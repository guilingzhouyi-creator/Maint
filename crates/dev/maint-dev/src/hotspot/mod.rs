//! Unified developer hotspot diagnostics (`maint-dev hotspot <size|deps|alloc|cpu|timings>`).
//! Normalizes binary/link-map/IR/heap/CPU/compile timings into low-token JSON for AI agents.

pub mod alloc_dhat;
pub mod cpu_trace;
pub mod deps_audit;
pub mod size_map;
pub mod timings;

use crate::cli::{DevOutFormat, print_val, take_val};
use std::path::PathBuf;

pub fn help_text() -> &'static str {
    "maint-dev hotspot — Normalized JSON/Markdown hotspots for binary size, deps, heap allocs, CPU & build timings\n\
     USAGE:\n\
       maint-dev hotspot <SUBCOMMAND> [OPTIONS]\n\n\
     SUBCOMMANDS:\n\
       size     [--package maint-cli] [--bin maint] [--profile size-audit] [--with-map] [--with-llvm-lines] [--with-bloat] [--full] [--top 20]\n\
       deps     [--with-shear] [--with-tree] [--with-features]\n\
       alloc    [--input dhat-heap.json] [--bench-json file.jsonl] [--run-cmd <ARGS...>] [--top 20]\n\
       cpu      [--trace trace-chrome.json] [--wperf wperf.json] [--samply profile.json.gz] [--syms profile.syms.json] [--top 20]\n\
       timings  [--input target/cargo-timings/...] [--run-check] [--top 20]\n"
}

pub(crate) fn run_hotspot_cmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", help_text());
        return Ok(0);
    }

    let sub = args[0].as_str();
    let tail = &args[1..];
    match sub {
        "size" => run_size_subcmd(tail, out_fmt),
        "deps" => run_deps_subcmd(tail, out_fmt),
        "alloc" => run_alloc_subcmd(tail, out_fmt),
        "cpu" => run_cpu_subcmd(tail, out_fmt),
        "timings" => run_timings_subcmd(tail, out_fmt),
        other => {
            anyhow::bail!("unknown hotspot subcommand `{other}` (run `maint-dev hotspot --help`)")
        }
    }
}

fn run_size_subcmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    let mut opts = size_map::SizeHotspotOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--package" | "-p" => opts.package = take_val(args, &mut i, "--package")?,
            "--bin" => opts.bin_name = take_val(args, &mut i, "--bin")?,
            "--profile" => opts.profile = take_val(args, &mut i, "--profile")?,
            "--top" => {
                let raw = take_val(args, &mut i, "--top")?;
                opts.top_n = raw.parse::<usize>()?.clamp(1, 200);
            }
            "--with-map" => opts.with_lld_map = true,
            "--with-llvm-lines" => opts.with_llvm_lines = true,
            "--with-bloat" => opts.with_cargo_bloat = true,
            "--full" => {
                opts.with_lld_map = true;
                opts.with_llvm_lines = true;
                opts.with_cargo_bloat = true;
            }
            other => anyhow::bail!("unknown `hotspot size` option `{other}`"),
        }
        i += 1;
    }
    let rep = size_map::run_hotspot_size(&opts)?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_deps_subcmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    let mut opts = deps_audit::DepsHotspotOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--with-shear" => opts.with_shear = true,
            "--with-tree" => opts.with_tree = true,
            "--with-features" => opts.with_features = true,
            "--quick" => {
                opts.with_shear = false;
            }
            other => anyhow::bail!("unknown `hotspot deps` option `{other}`"),
        }
        i += 1;
    }
    let rep = deps_audit::run_hotspot_deps(&opts)?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_alloc_subcmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    let mut input_dhat: Option<PathBuf> = None;
    let mut bench_json: Option<PathBuf> = None;
    let mut run_cli_args: Vec<String> = Vec::new();
    let mut top_n = 20usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => {
                input_dhat = Some(PathBuf::from(take_val(args, &mut i, "--input")?))
            }
            "--bench-json" => {
                bench_json = Some(PathBuf::from(take_val(args, &mut i, "--bench-json")?));
            }
            "--top" => {
                let raw = take_val(args, &mut i, "--top")?;
                top_n = raw.parse::<usize>()?.clamp(1, 200);
            }
            "--run-cli" => {
                run_cli_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            other => anyhow::bail!("unknown `hotspot alloc` option `{other}`"),
        }
        i += 1;
    }
    let rep = alloc_dhat::run_hotspot_alloc(
        input_dhat.as_deref(),
        bench_json.as_deref(),
        &run_cli_args,
        top_n,
    )?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_cpu_subcmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    let mut opts = cpu_trace::CpuHotspotOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                opts.trace_chrome = Some(PathBuf::from(take_val(args, &mut i, "--trace")?))
            }
            "--wperf" => opts.wperf_json = Some(PathBuf::from(take_val(args, &mut i, "--wperf")?)),
            "--samply" => opts.samply_gz = Some(PathBuf::from(take_val(args, &mut i, "--samply")?)),
            "--syms" => opts.samply_syms = Some(PathBuf::from(take_val(args, &mut i, "--syms")?)),
            "--top" => {
                let raw = take_val(args, &mut i, "--top")?;
                opts.top_n = raw.parse::<usize>()?.clamp(1, 200);
            }
            other => anyhow::bail!("unknown `hotspot cpu` option `{other}`"),
        }
        i += 1;
    }
    let rep = cpu_trace::run_hotspot_cpu(&opts)?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_timings_subcmd(args: &[String], out_fmt: DevOutFormat) -> anyhow::Result<i32> {
    let mut input_path: Option<PathBuf> = None;
    let mut run_check = false;
    let mut top_n = 20usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => {
                input_path = Some(PathBuf::from(take_val(args, &mut i, "--input")?))
            }
            "--run-check" => run_check = true,
            "--top" => {
                let raw = take_val(args, &mut i, "--top")?;
                top_n = raw.parse::<usize>()?.clamp(1, 200);
            }
            other => anyhow::bail!("unknown `hotspot timings` option `{other}`"),
        }
        i += 1;
    }
    let rep = timings::run_hotspot_timings(input_path.as_deref(), run_check, top_n)?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.ok { 0 } else { 1 })
}
