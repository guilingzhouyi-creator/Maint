//! `os-obs` CLI binary — Million-scale GateOS `GOS1` Observability, Audit, Query, Frame Diff,
//! Flight Recorder, Live Monitor, Deterministic Replay, and 21-Mode QEMU CI Engine.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use os_obs::codec::columnar_index::Gix1Index;
use os_obs::engine::audit::{EXIT_CLEAN, escape_json_str};
use os_obs::engine::diff_runs::diff_audit_reports;
use os_obs::engine::perfetto::export_perfetto_json;
use os_obs::engine::query::{QueryRequest, execute_query, format_frame_line};
use os_obs::frame::exporter::FrameStreamExporter;
use os_obs::frame::ppm_diff::{PpmImage, RoiRect, diff_frames};
use os_obs::modes::{ModeRunConfig, run_all_modes, run_single_mode};
use os_obs::monitor::tui::run_live_monitor;
use os_obs::runtime::bench_ab::{
    parse_bench_mode_id, parse_bench_pairs, parse_offline_sample_pair, parse_tol_pct,
    run_alternating_mode_ab, summarize_offline_samples,
};
use os_obs::runtime::qemu_runner::{QemuLaunchSpec, spawn_qemu};
use os_obs::runtime::qmp_hub::{QmpClient, QmpMuxServer};
use os_obs::runtime::replay::{execute_replay_steps, read_recording_jsonl};
use os_obs::runtime::serial_mux::stream_audit_files;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    match dispatch(&args) {
        Ok(code) => ExitCode::from((code.clamp(0, 255)) as u8),
        Err(e) => {
            eprintln!("os-obs error: {e}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(args: &[String]) -> io::Result<i32> {
    match args[0].as_str() {
        "index" => cmd_index(&args[1..]),
        "audit" | "triage" => cmd_audit(&args[1..]),
        "query" => cmd_query(&args[1..]),
        "perfetto" => cmd_perfetto(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "frame-diff" => cmd_frame_diff(&args[1..]),
        "monitor" => cmd_monitor(&args[1..]),
        "gui" => cmd_gui(&args[1..], false, false),
        "gui-mon" => cmd_gui(&args[1..], true, false),
        "gui-record" => cmd_gui(&args[1..], true, true),
        "replay" => cmd_replay(&args[1..]),
        "ci" => cmd_ci(&args[1..]),
        "bench-ab" => cmd_bench_ab(&args[1..]),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown subcommand `{other}` (run `os-obs --help`)"),
        )),
    }
}

fn flag_value(args: &[String], key: &str) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == key && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{key}=")) {
            return Some(rest.to_owned());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn resolve_os_root(args: &[String]) -> PathBuf {
    if let Some(p) = flag_value(args, "--os-root") {
        return PathBuf::from(p);
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("crates/kernel/os-abi").is_dir() {
        return cwd;
    }
    if cwd.join("os/crates/kernel/os-abi").is_dir() {
        return cwd.join("os");
    }
    cwd
}

fn cmd_index(args: &[String]) -> io::Result<i32> {
    let gos1 = PathBuf::from(
        flag_value(args, "--gos1")
            .or_else(|| args.first().cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing <com2.gos1>"))?,
    );
    let out = flag_value(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| gos1.with_extension("gix1"));
    let t0 = Instant::now();
    let (idx, stats) = Gix1Index::build_from_file(&gos1)?;
    idx.write_to_file(&out)?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"index\":\"{}\",\"frames\":{},\"blocks\":{},\"bytes\":{},\"corrupt_bytes\":{},\"elapsed_ms\":{ms:.2}}}",
        escape_json_str(&out.display().to_string()),
        idx.total_frames,
        idx.blocks.len(),
        stats.bytes_processed,
        stats.corrupt_bytes_skipped,
    );
    Ok(EXIT_CLEAN)
}

fn cmd_audit(args: &[String]) -> io::Result<i32> {
    let gos1 = PathBuf::from(
        flag_value(args, "--gos1")
            .or_else(|| args.first().cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing <com2.gos1>"))?,
    );
    let com1 = flag_value(args, "--com1").map(PathBuf::from).or_else(|| {
        let p = gos1.with_file_name("com1.log");
        p.is_file().then_some(p)
    });
    let report = stream_audit_files(com1.as_deref(), &gos1)?;
    print!("{}", report.to_json());
    Ok(report.semantic_exit_code())
}

fn cmd_query(args: &[String]) -> io::Result<i32> {
    let gos1 = PathBuf::from(
        flag_value(args, "--gos1")
            .or_else(|| args.first().filter(|a| !a.starts_with('-')).cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing <com2.gos1>"))?,
    );
    let gix_path = flag_value(args, "--index")
        .map(PathBuf::from)
        .unwrap_or_else(|| gos1.with_extension("gix1"));
    let index = if gix_path.is_file() {
        Gix1Index::load_from_file(&gix_path).ok()
    } else {
        None
    };
    let around_seq = flag_value(args, "--around-seq").and_then(|s| {
        let mut it = s.split(':');
        let c = it.next()?.parse::<u32>().ok()?;
        let r = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(16);
        Some((c, r))
    });
    let frame_range = flag_value(args, "--by-frame").and_then(|s| {
        let mut it = s.split("..");
        let lo = it.next()?.parse::<u32>().ok()?;
        let hi = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(lo);
        Some((lo, hi))
    });
    let req = QueryRequest {
        exec_flow: has_flag(args, "--exec-flow"),
        data_flow: has_flag(args, "--data-flow"),
        anomalies_only: has_flag(args, "--anomalies-only"),
        around_seq,
        pid: flag_value(args, "--by-pid").and_then(|v| v.parse::<u16>().ok()),
        origin_id: flag_value(args, "--origin").and_then(|v| v.parse::<u8>().ok()),
        frame_range,
        limit: flag_value(args, "--limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200),
        ndjson: has_flag(args, "--json") || has_flag(args, "--ndjson"),
    };
    let res = execute_query(&gos1, index.as_ref(), &req)?;
    for rec in &res.frames {
        println!("{}", format_frame_line(rec, req.ndjson));
    }
    if !req.ndjson {
        eprintln!(
            "# matched={} blocks_scanned={}/{}",
            res.frames.len(),
            res.blocks_scanned,
            res.total_blocks
        );
    }
    Ok(EXIT_CLEAN)
}

fn cmd_perfetto(args: &[String]) -> io::Result<i32> {
    let gos1 = PathBuf::from(
        flag_value(args, "--gos1")
            .or_else(|| args.first().cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing <com2.gos1>"))?,
    );
    let out = flag_value(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| gos1.with_extension("perfetto.json"));
    let max_events = flag_value(args, "--max-events")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(250_000);
    let n = export_perfetto_json(&gos1, &out, max_events)?;
    println!(
        "{{\"out\":\"{}\",\"events\":{n}}}",
        escape_json_str(&out.display().to_string())
    );
    Ok(EXIT_CLEAN)
}

fn cmd_diff(args: &[String]) -> io::Result<i32> {
    let a = PathBuf::from(args.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "usage: diff <a.gos1> <b.gos1>")
    })?);
    let b = PathBuf::from(args.get(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "usage: diff <a.gos1> <b.gos1>")
    })?);
    let rep_a = stream_audit_files(None, &a)?;
    let rep_b = stream_audit_files(None, &b)?;
    let d = diff_audit_reports(&rep_a, &rep_b);
    print!("{}", d.to_json());
    Ok(if d.regressed { 10 } else { 0 })
}

fn cmd_frame_diff(args: &[String]) -> io::Result<i32> {
    let pa = PathBuf::from(args.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: frame-diff <a.ppm> <b.ppm> [--roi x,y,w,h] [--threshold N]",
        )
    })?);
    let pb = PathBuf::from(args.get(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: frame-diff <a.ppm> <b.ppm> [--roi x,y,w,h] [--threshold N]",
        )
    })?);
    let roi = flag_value(args, "--roi").and_then(|s| RoiRect::parse_csv(&s));
    let threshold = flag_value(args, "--threshold")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(0);
    let img_a = PpmImage::load_p6_file(&pa)?;
    let img_b = PpmImage::load_p6_file(&pb)?;
    let rep = diff_frames(&img_a, &img_b, roi, threshold)?;
    print!("{}", rep.to_json());
    Ok(0)
}

fn cmd_monitor(args: &[String]) -> io::Result<i32> {
    let gos1 = PathBuf::from(
        flag_value(args, "--gos1")
            .or_else(|| args.first().cloned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing <com2.gos1>"))?,
    );
    let flight_dir = flag_value(args, "--flight-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            gos1.parent()
                .unwrap_or_else(|| Path::new("."))
                .join("flight")
        });
    let duration_secs = flag_value(args, "--duration-secs")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let ansi = !has_flag(args, "--plain");
    run_live_monitor(&gos1, &flight_dir, duration_secs, ansi, None)?;
    Ok(0)
}

fn cmd_gui(args: &[String], monitor: bool, record_frames: bool) -> io::Result<i32> {
    let os_root = resolve_os_root(args);
    let mut spec = QemuLaunchSpec::default_for(os_root, "gui", true);
    let boot_mode = flag_value(args, "--bootmode").unwrap_or_else(|| "DESKTOP".to_owned());
    let res = flag_value(args, "--res").unwrap_or_else(|| "1920x1080".to_owned());
    let prof = env::var("OS_BOOT_PROFILE").unwrap_or_else(|_| "DEV".to_owned());
    spec.bootmode_cfg = Some(format!("{} {res} {prof}\n", boot_mode.to_ascii_uppercase()));
    if let Some((w_s, h_s)) = res.split_once('x')
        && let (Ok(w), Ok(h)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
    {
        spec.display = os_obs::runtime::qemu_runner::DisplayBackend::VirtioVga {
            width: w,
            height: h,
            iommu: true,
        };
    }
    if let Ok(disk_env) = env::var("GUI_DISK_IMG")
        && !disk_env.is_empty()
    {
        spec.disk = os_obs::runtime::qemu_runner::DiskBackend::VirtioBlk {
            path: Some(PathBuf::from(disk_env)),
            iommu: true,
        };
    }
    if has_flag(args, "--tcg") {
        spec.force_tcg = true;
    }
    let mut vm = spawn_qemu(&spec)?;
    let accel = if vm.kvm_enabled {
        "KVM (hw accel)"
    } else {
        "TCG (software — add user to `kvm` group for 15x speedup)"
    };
    eprintln!(
        "[os-obs] GateOS GUI launched: pid={} accel={} bundle={}\n  COM1={}\n  COM2={}\n  QMP={}",
        vm.child.id(),
        accel,
        vm.bundle_dir.display(),
        vm.com1_path.display(),
        vm.com2_path.display(),
        vm.qmp_path.display(),
    );
    if has_flag(args, "--detach") {
        vm.detach();
        return Ok(0);
    }
    let _mux = QmpMuxServer::start(
        &vm.qmp_path,
        &vm.bundle_dir.join("qmp-mux.sock"),
        Duration::from_secs(10),
    )
    .ok();
    if monitor {
        let flight_dir = vm.bundle_dir.join("flight");
        let com2 = vm.com2_path.clone();
        let plain = has_flag(args, "--plain");
        let mux_sock = vm.bundle_dir.join("qmp-mux.sock");
        let frames_root = vm.bundle_dir.clone();
        let stop_rec = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rec_handle = if record_frames {
            let stop_c = std::sync::Arc::clone(&stop_rec);
            Some(std::thread::spawn(move || {
                if let (Ok(mut qmp), Ok(mut exp)) = (
                    QmpClient::connect_retry(&mux_sock, Duration::from_secs(8)),
                    FrameStreamExporter::new(&frames_root),
                ) {
                    let scratch = frames_root.join("live-capture.ppm");
                    let t0 = Instant::now();
                    while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
                        if qmp.screendump(&scratch).is_ok()
                            && let Ok(img) = PpmImage::load_p6_file(&scratch)
                        {
                            let _ = exp.push_image(
                                img,
                                "heartbeat",
                                t0.elapsed().as_millis() as u64,
                                0,
                                0,
                                0,
                            );
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }))
        } else {
            None
        };
        let duration_secs = flag_value(args, "--duration-secs")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let stop_mon = std::sync::Arc::clone(&stop_rec);
        let mon_thread = std::thread::spawn(move || {
            let _ = run_live_monitor(&com2, &flight_dir, duration_secs, !plain, Some(stop_mon));
        });
        let _ = vm.child.wait();
        stop_rec.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = rec_handle {
            let _ = h.join();
        }
        let _ = mon_thread.join();
    } else {
        let _ = vm.child.wait();
    }
    let report = stream_audit_files(Some(&vm.com1_path), &vm.com2_path)?;
    eprintln!(
        "[os-obs] GUI session ended: frames={} exit_code={} bundle={}",
        report.total_frames,
        report.semantic_exit_code(),
        vm.bundle_dir.display(),
    );
    Ok(0)
}

fn cmd_replay(args: &[String]) -> io::Result<i32> {
    let rec_path = PathBuf::from(
        flag_value(args, "--recording")
            .or_else(|| args.first().cloned())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: replay <recording.jsonl> [--bootmode desktop]",
                )
            })?,
    );
    let steps = read_recording_jsonl(&rec_path)?;
    let os_root = resolve_os_root(args);
    let mut spec = QemuLaunchSpec::desktop_1080p_ci(os_root, "replay", has_flag(args, "--tcg"));
    let bm = flag_value(args, "--bootmode").unwrap_or_else(|| "DESKTOP".to_owned());
    spec.bootmode_cfg = Some(format!("{} 1920x1080 DEV\n", bm.to_ascii_uppercase()));
    spec.com1_interactive = false;
    let mut vm = spawn_qemu(&spec)?;
    let mut qmp = QmpClient::connect_retry(&vm.qmp_path, Duration::from_secs(15))?;
    let mut exporter = FrameStreamExporter::new(&vm.bundle_dir)?;
    let scratch = vm.bundle_dir.join("replay-frame.ppm");
    let captured = execute_replay_steps(&mut qmp, &steps, &scratch, Some(&mut exporter))?;
    let _ = qmp.quit();
    let _ = vm.wait_with_timeout(Duration::from_secs(5))?;
    let report = stream_audit_files(Some(&vm.com1_path), &vm.com2_path)?;
    let _ = fs::write(vm.bundle_dir.join("audit.json"), report.to_json());
    println!(
        "{{\"bundle\":\"{}\",\"steps\":{},\"frames_captured\":{},\"unique_pngs\":{},\"dedup_hits\":{},\"gos1_frames\":{},\"exit_code\":{}}}",
        escape_json_str(&vm.bundle_dir.display().to_string()),
        steps.len(),
        captured,
        exporter.unique_pngs_written,
        exporter.dedup_hits,
        report.total_frames,
        report.semantic_exit_code(),
    );
    Ok(report.semantic_exit_code())
}

fn cmd_ci(args: &[String]) -> io::Result<i32> {
    let os_root = resolve_os_root(args);
    let parallel = flag_value(args, "--parallel")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let force_tcg = has_flag(args, "--tcg");
    let keep_bundles = has_flag(args, "--keep-bundles");
    let cfg = ModeRunConfig {
        os_root,
        parallel,
        force_tcg,
        keep_bundles,
    };
    if let Some(m_str) = flag_value(args, "--mode") {
        let mode_id = m_str.parse::<u8>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --mode `{m_str}` (expected 1..=21)"),
            )
        })?;
        let res = run_single_mode(&cfg, mode_id);
        println!(
            "[mode {:02}] {} — {} ({:.1}s, gos1={} frames, exit={})",
            res.mode_id,
            res.name,
            if res.passed { "PASS" } else { "FAIL" },
            res.elapsed_ms as f64 / 1000.0,
            res.gos1_frames,
            res.audit_exit_code,
        );
        if !res.detail.is_empty() {
            println!("  detail: {}", res.detail);
        }
        return Ok(if res.passed { 0 } else { 1 });
    }
    let summary = run_all_modes(&cfg);
    println!(
        "os-obs CI summary: {}/{} PASSED ({} FAILED) in {:.1}s",
        summary.passed,
        summary.total,
        summary.failed,
        summary.elapsed_ms as f64 / 1000.0,
    );
    Ok(if summary.failed == 0 { 0 } else { 1 })
}

/// Strict single-pass value extraction for `bench-ab` rejecting missing, flag-like, or duplicate args.
fn take_unique_flag_val(
    args: &[String],
    idx: &mut usize,
    name: &str,
    inline: Option<&str>,
    slot: &mut Option<String>,
) -> io::Result<()> {
    if slot.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("duplicate flag `{name}`"),
        ));
    }
    let val = if let Some(v) = inline {
        v.to_owned()
    } else {
        let next = args.get(*idx + 1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing value for `{name}`"),
            )
        })?;
        if next.starts_with("--") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing value for `{name}` before `{next}`"),
            ));
        }
        *idx += 1;
        next.clone()
    };
    *slot = Some(val);
    Ok(())
}

/// Run paired alternating A/B QEMU benchmarks or offline paired sample analysis.
fn cmd_bench_ab(args: &[String]) -> io::Result<i32> {
    let mut mode_raw = None;
    let mut pairs_raw = None;
    let mut tol_raw = None;
    let mut root_raw = None;
    let mut root_a_raw = None;
    let mut root_b_raw = None;
    let mut samples_a = None;
    let mut samples_b = None;
    let (mut a_tcg, mut b_tcg, mut both_tcg, mut keep_bundles, mut json_out) =
        (false, false, false, false, false);

    // Strict single-pass flag parser: rejects unknown, misspelled, duplicate, or valueless flags.
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        let (key, inline) = tok
            .split_once('=')
            .map_or((tok, None), |(k, v)| (k, Some(v)));
        match key {
            "--mode" => take_unique_flag_val(args, &mut i, key, inline, &mut mode_raw)?,
            "--pairs" => take_unique_flag_val(args, &mut i, key, inline, &mut pairs_raw)?,
            "--tol-pct" => take_unique_flag_val(args, &mut i, key, inline, &mut tol_raw)?,
            "--os-root" => take_unique_flag_val(args, &mut i, key, inline, &mut root_raw)?,
            "--os-root-a" => take_unique_flag_val(args, &mut i, key, inline, &mut root_a_raw)?,
            "--os-root-b" => take_unique_flag_val(args, &mut i, key, inline, &mut root_b_raw)?,
            "--samples-a" => take_unique_flag_val(args, &mut i, key, inline, &mut samples_a)?,
            "--samples-b" => take_unique_flag_val(args, &mut i, key, inline, &mut samples_b)?,
            "--a-tcg" if inline.is_none() => a_tcg = true,
            "--b-tcg" if inline.is_none() => b_tcg = true,
            "--tcg" if inline.is_none() => both_tcg = true,
            "--keep-bundles" if inline.is_none() => keep_bundles = true,
            "--json" if inline.is_none() => json_out = true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown or invalid bench-ab argument `{tok}`"),
                ));
            }
        }
        i += 1;
    }

    let tol_pct = parse_tol_pct(tol_raw.as_deref())?;

    // Offline paired sample analysis bypasses QEMU for deterministic statistical checks.
    let summary = match (samples_a, samples_b) {
        (Some(raw_a), Some(raw_b)) => {
            let (a_ms, b_ms) = parse_offline_sample_pair(&raw_a, &raw_b)?;
            summarize_offline_samples("offline-samples", &a_ms, &b_ms, tol_pct)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--samples-a and --samples-b must both be provided",
            ));
        }
        (None, None) => {
            let mode_id = parse_bench_mode_id(mode_raw.as_deref())?;
            let pairs = parse_bench_pairs(pairs_raw.as_deref())?;
            let default_root = root_raw
                .map(PathBuf::from)
                .unwrap_or_else(|| resolve_os_root(&[]));
            let cfg_a = ModeRunConfig {
                os_root: root_a_raw
                    .map(PathBuf::from)
                    .unwrap_or_else(|| default_root.clone()),
                parallel: 1,
                force_tcg: a_tcg || both_tcg,
                keep_bundles,
            };
            let cfg_b = ModeRunConfig {
                os_root: root_b_raw.map(PathBuf::from).unwrap_or(default_root),
                parallel: 1,
                force_tcg: b_tcg || both_tcg,
                keep_bundles,
            };
            run_alternating_mode_ab(pairs, mode_id, &cfg_a, &cfg_b, tol_pct)
        }
    };

    if json_out {
        print!("{}", summary.to_json());
    } else {
        print!("{}", summary.format_human());
    }
    Ok(summary.verdict.exit_code())
}

fn print_usage() {
    println!(
        "os-obs — GateOS Million-Scale Pure-Rust GOS1 Observability & 21-Mode QEMU CI Engine\n\
         \n\
         USAGE:\n\
         \tos-obs index <com2.gos1> [--out index.gix1]\n\
         \tos-obs audit|triage <com2.gos1> [--com1 com1.log]\n\
         \tos-obs query <com2.gos1> [--exec-flow|--data-flow] [--around-seq S:R] [--by-pid P] [--by-frame A..B] [--anomalies-only] [--json]\n\
         \tos-obs perfetto <com2.gos1> [--out trace.perfetto.json]\n\
         \tos-obs diff <a.gos1> <b.gos1>\n\
         \tos-obs frame-diff <a.ppm> <b.ppm> [--roi x,y,w,h] [--threshold N]\n\
         \tos-obs monitor <com2.gos1> [--flight-dir DIR] [--duration-secs N] [--plain]\n\
         \tos-obs gui|gui-mon|gui-record [--bootmode desktop|console] [--tcg] [--detach] [--plain]\n\
         \tos-obs replay <recording.jsonl> [--bootmode desktop]\n\
         \tos-obs ci [--mode 1..=21] [--parallel N] [--tcg] [--keep-bundles]\n\
         \tos-obs bench-ab [--mode 1..=21] [--pairs N] [--tol-pct P] [--os-root-a DIR] [--os-root-b DIR]\n\
         \t       [--a-tcg] [--b-tcg] [--samples-a CSV --samples-b CSV] [--json]"
    );
}
