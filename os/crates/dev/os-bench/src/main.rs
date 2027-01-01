//! CLI entry point for `os-bench` (`record` / `check` / `diff` 6D performance baseline envelope).

mod alloc_counter;
mod diff;
mod envelope;
mod fanout_ab;
mod fanout_ab_atg;
mod sampler;
mod suites;
mod suites_arch_subsystems;
mod suites_color_stream;
mod suites_compositor_sched;
mod suites_control_plane;
mod suites_controllers_sdk;
mod suites_drivers;
mod suites_idl_alloc;
mod suites_mm_preauth;
mod suites_pipeline_procmgr;
mod suites_render_simd;
mod suites_smp_pools;
mod tail_probe;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alloc_counter::CountingAlloc;
use diff::{
    build_metric_diff_rows, check_baseline_contract_vs_base, load_baseline_from_git,
    load_linux_references, parse_baseline_snapshot, print_diff_and_binaries,
};
use envelope::{build_baseline_json, check_against_baseline};
use suites::{collect_binaries, collect_footprints, run_all_benchmarks};

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn locate_os_root() -> Result<PathBuf, String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve os/ workspace root".to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("check");
    if mode == "fanout-ab" {
        return fanout_ab::run(&args[1..]);
    }
    let mut baseline_rel = "benches/baseline.json".to_owned();
    let mut linux_ref_rel = "benches/linux-reference.json".to_owned();
    let mut base_ref: Option<String> = None;
    let mut json_out = false;
    let mut require_binaries = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--baseline" if i + 1 < args.len() => {
                baseline_rel = args[i + 1].clone();
                i += 2;
            }
            "--linux-ref" if i + 1 < args.len() => {
                linux_ref_rel = args[i + 1].clone();
                i += 2;
            }
            "--base" if i + 1 < args.len() => {
                base_ref = Some(args[i + 1].clone());
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--require-binaries" => {
                require_binaries = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let os_root = match locate_os_root() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("os-bench fatal: {e}");
            return ExitCode::from(2);
        }
    };
    let baseline_path = if Path::new(&baseline_rel).is_absolute() {
        PathBuf::from(&baseline_rel)
    } else {
        os_root.join(&baseline_rel)
    };
    let linux_ref_path = if Path::new(&linux_ref_rel).is_absolute() {
        PathBuf::from(&linux_ref_rel)
    } else {
        os_root.join(&linux_ref_rel)
    };
    let linux_refs = load_linux_references(&linux_ref_path);

    let baseline_raw = fs::read_to_string(&baseline_path).ok();
    let cur_snapshot = baseline_raw
        .as_deref()
        .map(parse_baseline_snapshot)
        .transpose();
    let cur_snapshot = match cur_snapshot {
        Ok(s) => s,
        Err(e) => {
            eprintln!("os-bench baseline error: {e}");
            return ExitCode::from(1);
        }
    };

    if mode == "check-baseline" {
        let Some(cur) = cur_snapshot else {
            eprintln!(
                "os-bench baseline error: missing {}",
                baseline_path.display()
            );
            return ExitCode::from(1);
        };
        let eff_base = base_ref.as_deref().unwrap_or("HEAD");
        match load_baseline_from_git(&os_root, eff_base, &baseline_rel) {
            Ok(Some(prev)) => {
                let (violations, tightened) =
                    check_baseline_contract_vs_base(&cur, &prev, eff_base);
                for v in &violations {
                    eprintln!("FAIL: {v}");
                }
                if violations.is_empty() {
                    println!(
                        "os-bench check-baseline: PASS ({} metrics vs `{eff_base}`, {tightened} tightened)",
                        cur.metrics.len()
                    );
                    return ExitCode::SUCCESS;
                }
                return ExitCode::from(1);
            }
            Ok(None) => {
                println!(
                    "os-bench check-baseline: PASS ({} metrics, no prior `{eff_base}` snapshot to compare)",
                    cur.metrics.len()
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("os-bench check-baseline error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let samples = match run_all_benchmarks() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("os-bench suite error: {e}");
            return ExitCode::from(1);
        }
    };
    let footprints = collect_footprints();
    let binaries = collect_binaries(&os_root);

    if mode == "record" {
        let prev_snap = base_ref
            .as_deref()
            .and_then(|b| {
                load_baseline_from_git(&os_root, b, &baseline_rel)
                    .ok()
                    .flatten()
            })
            .or(cur_snapshot);
        if let Some(parent) = baseline_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = build_baseline_json(
            &samples,
            &footprints,
            &binaries,
            prev_snap.as_ref().map(|p| p.metrics.as_slice()),
        );
        if let Err(e) = fs::write(&baseline_path, &json) {
            eprintln!("os-bench write failed: {e}");
            return ExitCode::from(1);
        }
        print_table(&samples, &footprints, &binaries);
        if let Some(ref prev) = prev_snap {
            let diff_rows = build_metric_diff_rows(&samples, &prev.metrics, &linux_refs);
            print_diff_and_binaries(
                &diff_rows,
                &footprints,
                Some(&prev.footprints),
                &binaries,
                Some(&prev.binaries),
                "prior baseline.json",
            );
        }
        println!("os-bench: recorded baseline to {}", baseline_path.display());
        return ExitCode::SUCCESS;
    }

    let Some(cur) = cur_snapshot else {
        eprintln!(
            "os-bench baseline error: missing {}",
            baseline_path.display()
        );
        return ExitCode::from(1);
    };
    let (warnings, mut failures) = check_against_baseline(
        &samples,
        &cur.metrics,
        &footprints,
        &binaries,
        require_binaries,
    );
    let git_prev = if let Some(ref b) = base_ref {
        load_baseline_from_git(&os_root, b, &baseline_rel)
            .ok()
            .flatten()
    } else {
        None
    };
    if let (Some(b), Some(prev)) = (base_ref.as_deref(), git_prev.as_ref()) {
        let (contract_errs, _) = check_baseline_contract_vs_base(&cur, prev, b);
        failures.extend(contract_errs);
    }
    let diff_snap = git_prev.as_ref().unwrap_or(&cur);
    let diff_label = git_prev
        .as_ref()
        .and(base_ref.as_deref())
        .unwrap_or("benches/baseline.json");
    let diff_rows = build_metric_diff_rows(&samples, &diff_snap.metrics, &linux_refs);
    let improved = diff_rows.iter().filter(|r| r.verdict == "IMPROVED").count();
    let regressed = diff_rows
        .iter()
        .filter(|r| r.verdict == "REGRESSED")
        .count();

    let tail_failures = tail_probe::run_and_check_ddsketch_tail_probes(!json_out);
    failures.extend(tail_failures);

    if json_out {
        println!(
            "{{\"schemaVersion\":3,\"metricsCount\":{},\"improved\":{},\"regressed\":{},\"warnings\":{},\"failures\":{},\"status\":\"{}\"}}",
            samples.len(),
            improved,
            regressed,
            warnings.len(),
            failures.len(),
            if failures.is_empty() { "PASS" } else { "FAIL" }
        );
    } else {
        print_table(&samples, &footprints, &binaries);
        print_diff_and_binaries(
            &diff_rows,
            &footprints,
            Some(&diff_snap.footprints),
            &binaries,
            Some(&diff_snap.binaries),
            diff_label,
        );
        for w in &warnings {
            eprintln!("WARN: {w}");
        }
        for f in &failures {
            eprintln!("FAIL: {f}");
        }
    }

    if failures.is_empty() {
        if !json_out {
            println!(
                "os-bench: PASS ({}/{} metrics, {}/{} footprints, 0 heap allocs, {improved} improved, {regressed} regressed, {} warning(s))",
                samples.len(),
                samples.len(),
                footprints.len(),
                footprints.len(),
                warnings.len()
            );
        }
        ExitCode::SUCCESS
    } else {
        if !json_out {
            eprintln!("os-bench: FAIL ({} violation(s))", failures.len());
        }
        ExitCode::from(1)
    }
}

fn print_table(
    samples: &[envelope::MetricSample],
    footprints: &[envelope::FootprintCheck],
    binaries: &[envelope::BinaryCheck],
) {
    println!(
        "{:<42} {:>8} {:>8} {:>8} {:>7} {:>7} {:>8} {:>5} {:>5}",
        "Metric", "p50(ns)", "p95(ns)", "p99(ns)", "mad", "cyc/op", "ok", "err", "alloc"
    );
    println!("{}", "-".repeat(108));
    for s in samples {
        println!(
            "{:<42} {:>8.2} {:>8.2} {:>8.2} {:>7.2} {:>7.1} {:>8} {:>5} {:>5}",
            s.name,
            s.p50_ns,
            s.p95_ns,
            s.p99_ns,
            s.mad_ns,
            s.cycles_per_op,
            s.ok_count,
            s.err_count,
            s.alloc_calls
        );
    }
    println!("\nStruct Footprints:");
    for f in footprints {
        println!(
            "  {:<24} size={:>6} B  align={:>2} B",
            f.name, f.actual_bytes, f.actual_align
        );
    }
    println!("Bare-Metal Binaries:");
    for b in binaries {
        match b.actual_bytes {
            Some(sz) if b.is_elf => {
                let text = b.elf_text_bytes.unwrap_or(0);
                let ro = b.elf_rodata_bytes.unwrap_or(0);
                let carry_pct = text.saturating_add(ro).saturating_mul(100) / sz.max(1);
                println!(
                    "  {:<24} size={:>6} B / {:>6} B  .text={:>5}  .ro={:>5}  carry={:>2}%  .data={}  .bss={:>6}/{}  W^X={}",
                    b.name,
                    sz,
                    b.max_bytes,
                    text,
                    ro,
                    carry_pct,
                    b.elf_data_bytes.unwrap_or(0),
                    b.elf_bss_bytes.unwrap_or(0),
                    b.max_bss_bytes,
                    if b.elf_wx_violations == 0 {
                        "OK"
                    } else {
                        "FAIL"
                    }
                );
            }
            Some(sz) => println!(
                "  {:<24} size={:>6} B / ceiling {} B  (PE/UEFI)",
                b.name, sz, b.max_bytes
            ),
            None => println!("  {:<24} not built (ceiling {} B)", b.name, b.max_bytes),
        }
    }
}
