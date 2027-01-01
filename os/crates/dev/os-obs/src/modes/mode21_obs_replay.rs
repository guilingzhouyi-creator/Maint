//! Mode 21 (NEW M16-B): End-to-End `GOS1` Observability, Columnar `index.gix1`, Deduplicated
//! Frame-Stream Export (`frames.jsonl` + PNG Integrity), Deterministic Timed QMP Replay
//! (`recording.jsonl`), Perfetto Export, and Text-First `frame-diff` Verification.

use std::fs;
use std::time::Duration;

use os_abi::gos1::Gos1Kind;

use crate::codec::columnar_index::Gix1Index;
use crate::codec::sha256_png::verify_png_integrity;
use crate::engine::audit::EXIT_CLEAN;
use crate::engine::perfetto::export_perfetto_json;
use crate::engine::query::{QueryRequest, execute_query};
use crate::frame::exporter::FrameStreamExporter;
use crate::frame::ppm_diff::{PpmImage, diff_frames};
use crate::modes::{
    InteractiveSession, ModeError, ModePass, ModeResult, ModeRunConfig,
    assert_no_trap_and_gos1_clean,
};
use crate::runtime::qemu_runner::QemuLaunchSpec;
use crate::runtime::replay::{
    ReplayAction, ReplayStep, execute_replay_steps, read_recording_jsonl, write_recording_jsonl,
};
use crate::runtime::serial_mux::stream_audit_files;

/// Mode 21: End-to-end M16-B observability + deduplicated frame stream + timed replay pipeline.
pub fn run_mode_21(cfg: &ModeRunConfig) -> ModeResult {
    let spec = QemuLaunchSpec::desktop_1080p_ci(cfg.os_root.clone(), "mode21", cfg.force_tcg);
    let mut sess = InteractiveSession::launch(&spec, 1920, 1080)?;
    sess.wait_ready(26)?;
    sess.com1.drain(Duration::from_millis(1200));

    // 1. Author a deterministic timed QMP recording, roundtrip through recording.jsonl!
    let rec_path = sess.vm.bundle_dir.join("recording.jsonl");
    let script = vec![
        ReplayStep {
            at_ms: 0,
            action: ReplayAction::CaptureFrame {
                label: "m21_desktop".to_owned(),
            },
        },
        ReplayStep {
            at_ms: 150,
            action: ReplayAction::SendKey {
                chord: "alt-x".to_owned(),
                hold_ms: 80,
            },
        },
        ReplayStep {
            at_ms: 600,
            action: ReplayAction::WaitMs(100),
        },
        ReplayStep {
            at_ms: 700,
            action: ReplayAction::CaptureFrame {
                label: "m21_menu".to_owned(),
            },
        },
        ReplayStep {
            at_ms: 850,
            action: ReplayAction::SendKey {
                chord: "i".to_owned(),
                hold_ms: 80,
            },
        },
        ReplayStep {
            at_ms: 1900,
            action: ReplayAction::WaitMs(100),
        },
        ReplayStep {
            at_ms: 2100,
            action: ReplayAction::CaptureFrame {
                label: "m21_term_a".to_owned(),
            },
        },
        // Immediate back-to-back capture after settle proves SHA-256 0-byte frame dedup even under slow TCG!
        ReplayStep {
            at_ms: 2100,
            action: ReplayAction::CaptureFrame {
                label: "m21_term_b".to_owned(),
            },
        },
        ReplayStep {
            at_ms: 2250,
            action: ReplayAction::MouseMoveAbs {
                x: 16_384,
                y: 16_384,
            },
        },
        ReplayStep {
            at_ms: 2500,
            action: ReplayAction::SendKey {
                chord: "alt-x".to_owned(),
                hold_ms: 80,
            },
        },
        ReplayStep {
            at_ms: 3050,
            action: ReplayAction::SendKey {
                chord: "u".to_owned(),
                hold_ms: 80,
            },
        },
        ReplayStep {
            at_ms: 3700,
            action: ReplayAction::SendKey {
                chord: "a".to_owned(),
                hold_ms: 80,
            },
        },
    ];
    write_recording_jsonl(&rec_path, &script)?;
    let loaded = read_recording_jsonl(&rec_path)?;
    if loaded.len() != script.len() {
        return Err(
            ModeError::msg("Mode 21 recording.jsonl roundtrip count mismatch")
                .with_bundle(sess.vm.bundle_dir.clone()),
        );
    }

    // 2. Execute timed replay while exporting deduplicated PNG files + frames.jsonl!
    let mut exporter = FrameStreamExporter::new(&sess.vm.bundle_dir)?;
    let scratch_ppm = sess.vm.bundle_dir.join("replay-scratch.ppm");
    let captured = execute_replay_steps(&mut sess.qmp, &loaded, &scratch_ppm, Some(&mut exporter))?;

    // Wait for T2 Halt initiated by the replay script; if slow TCG rendering delayed the chord,
    // fall back to one clean bounded retry via `t2_halt_and_audit` (same T2 approval path).
    let (bundle, dir) = if sess
        .com1
        .wait_for("OS_USER_CONSOLE_HALT_REQ", Duration::from_secs(6))
        || sess.vm.child.try_wait().ok().flatten().is_some()
    {
        sess.wait_exit_and_audit(33, 15)?
    } else {
        let _ = sess.send_keys("esc", 80, 400);
        sess.t2_halt_and_audit("alt-x", 15)?
    };
    assert_no_trap_and_gos1_clean(&bundle, "Mode 21", &dir)?;

    // 3. Verify FrameStreamExporter metadata, dedup hits, and PNG integrity (IHDR/CRC32/IDAT/IEND).
    if captured < 4 || exporter.unique_pngs_written < 2 || exporter.dedup_hits < 1 {
        return Err(ModeError::msg(format!(
            "Mode 21 FrameStreamExporter check failed: captured={captured} unique_pngs={} dedup_hits={}",
            exporter.unique_pngs_written, exporter.dedup_hits
        ))
        .with_bundle(dir));
    }
    let frames_jsonl = fs::read_to_string(dir.join("frames.jsonl"))?;
    let jsonl_lines = frames_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    if jsonl_lines != captured as usize {
        return Err(ModeError::msg(format!(
            "Mode 21 frames.jsonl line mismatch: {jsonl_lines} vs {captured}"
        ))
        .with_bundle(dir));
    }
    let mut verified_pngs = 0usize;
    for entry in fs::read_dir(dir.join("frames"))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("png") {
            let bytes = fs::read(&path)?;
            let dims = verify_png_integrity(&bytes).ok_or_else(|| {
                ModeError::msg(format!("Mode 21 corrupt PNG `{}`", path.display()))
                    .with_bundle(dir.clone())
            })?;
            if dims != (1920, 1080) {
                return Err(ModeError::msg(format!(
                    "Mode 21 unexpected PNG dims {dims:?} in `{}`",
                    path.display()
                ))
                .with_bundle(dir));
            }
            verified_pngs += 1;
        }
    }
    if verified_pngs as u32 != exporter.unique_pngs_written {
        return Err(ModeError::msg(format!(
            "Mode 21 verified PNG count {verified_pngs} != written {}",
            exporter.unique_pngs_written
        ))
        .with_bundle(dir));
    }

    // 4. Verify columnar index.gix1 + O(1) stream_audit_files + indexed query + Perfetto export!
    let com2_path = dir.join("com2.gos1");
    let gix_path = dir.join("com2.gix1");
    let (idx, stats) = Gix1Index::build_from_file(&com2_path)?;
    if stats.corrupt_bytes_skipped != 0 || idx.total_frames < 10 {
        return Err(ModeError::msg(format!(
            "Mode 21 Gix1Index build check failed: frames={} corrupt={}",
            idx.total_frames, stats.corrupt_bytes_skipped
        ))
        .with_bundle(dir));
    }
    idx.write_to_file(&gix_path)?;
    let reloaded = Gix1Index::load_from_file(&gix_path)?;
    if reloaded.total_frames != idx.total_frames {
        return Err(ModeError::msg("Mode 21 Gix1Index reload mismatch").with_bundle(dir));
    }

    let streamed = stream_audit_files(Some(&dir.join("com1.log")), &com2_path)?;
    if streamed.semantic_exit_code() != EXIT_CLEAN
        || streamed.counts_by_kind[Gos1Kind::BootEpoch as usize] < 1
        || streamed.counts_by_kind[Gos1Kind::ExecEvent as usize] < 8
    {
        return Err(ModeError::msg(format!(
            "Mode 21 stream_audit_files failed: exit={} boot={} exec={}",
            streamed.semantic_exit_code(),
            streamed.counts_by_kind[Gos1Kind::BootEpoch as usize],
            streamed.counts_by_kind[Gos1Kind::ExecEvent as usize],
        ))
        .with_bundle(dir));
    }

    let qres = execute_query(
        &com2_path,
        Some(&reloaded),
        &QueryRequest {
            exec_flow: true,
            limit: 64,
            ..QueryRequest::default()
        },
    )?;
    if qres.frames.is_empty() {
        return Err(
            ModeError::msg("Mode 21 indexed exec_flow query returned 0 frames").with_bundle(dir),
        );
    }

    let perf_path = dir.join("trace.perfetto.json");
    let perf_events = export_perfetto_json(&com2_path, &perf_path, 50_000)?;
    if perf_events < 4 {
        return Err(
            ModeError::msg(format!("Mode 21 Perfetto export too sparse: {perf_events}"))
                .with_bundle(dir),
        );
    }

    // 5. Verify text-first diff_frames on a synthetic delta of the captured scratch frame.
    let img_a = PpmImage::load_p6_file(&scratch_ppm)?;
    let mut img_b = img_a.clone();
    img_b.rgb[0] = img_b.rgb[0].wrapping_add(32);
    let diff = diff_frames(&img_a, &img_b, None, 0)?;
    if diff.identical || diff.changed_px != 1 || diff.bbox.is_none() {
        return Err(ModeError::msg("Mode 21 frame-diff sanity check failed").with_bundle(dir));
    }

    Ok(ModePass {
        gos1_frames: streamed.total_frames,
        audit_exit_code: EXIT_CLEAN,
        detail: format!(
            "gix1={}f query={} perfetto={} pngs={} dedup={} frames_jsonl={jsonl_lines}",
            reloaded.total_frames,
            qres.frames.len(),
            perf_events,
            verified_pngs,
            exporter.dedup_hits,
        ),
        cleanup_dirs: vec![dir],
    })
}
