//! P6 PPM parsing, text-first `diff_frames` ROI/bbox/changed-rows accuracy, `FrozenFrameDetector`
//! (stagnant & 2-frame ping-pong), and `FrameStreamExporter` SHA-256 zero-byte dedup + PNG integrity.

use std::fs;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use os_obs::codec::sha256_png::verify_png_integrity;
use os_obs::frame::exporter::FrameStreamExporter;
use os_obs::frame::ppm_diff::{FrozenFrameDetector, PpmImage, RoiRect, diff_frames};

fn solid_image(w: u32, h: u32, rgb: [u8; 3]) -> PpmImage {
    let mut buf = Vec::with_capacity((w as usize) * (h as usize) * 3);
    for _ in 0..(w as usize * h as usize) {
        buf.extend_from_slice(&rgb);
    }
    PpmImage {
        width: w,
        height: h,
        rgb: buf,
    }
}

fn paint_rect(img: &mut PpmImage, r: RoiRect, rgb: [u8; 3]) {
    let stride = (img.width as usize) * 3;
    for y in r.y..(r.y + r.h).min(img.height) {
        let row = (y as usize) * stride;
        for x in r.x..(r.x + r.w).min(img.width) {
            let o = row + (x as usize) * 3;
            img.rgb[o] = rgb[0];
            img.rgb[o + 1] = rgb[1];
            img.rgb[o + 2] = rgb[2];
        }
    }
}

fn check(cond: bool, msg: &str) -> io::Result<()> {
    if cond {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}

#[test]
fn ppm_roundtrip_diff_frames_bbox_and_roi_are_exact() -> io::Result<()> {
    let a = solid_image(64, 36, [0x1E, 0x1E, 0x2E]);
    let mut raw_with_comment = b"P6\n# GateOS test comment\n64 36\n255\n".to_vec();
    raw_with_comment.extend_from_slice(&a.rgb);
    let parsed = PpmImage::parse_p6(&raw_with_comment)?;
    check(parsed == a, "ppm comment parse mismatch")?;
    check(
        PpmImage::parse_p6(&a.to_p6_bytes())? == a,
        "ppm roundtrip mismatch",
    )?;

    let same = diff_frames(&a, &parsed, None, 0)?;
    check(
        same.identical && same.changed_px == 0 && same.bbox.is_none(),
        "same diff failed",
    )?;

    let mut b = a.clone();
    paint_rect(&mut b, RoiRect::new(10, 8, 6, 4), [0x50, 0x60, 0x90]);
    let diff = diff_frames(&a, &b, None, 0)?;
    check(!diff.identical, "diff should not be identical")?;
    check(diff.changed_px == 24, "changed_px != 24")?;
    check(diff.changed_rows_count == 4, "changed_rows != 4")?;
    check(
        diff.bbox == Some(RoiRect::new(10, 8, 6, 4)),
        "bbox mismatch",
    )?;
    check(diff.aa_intermediate_px == 24, "aa_intermediate_px != 24")?;

    // Disjoint ROI must observe 0 changes.
    let disjoint = diff_frames(&a, &b, Some(RoiRect::new(0, 0, 8, 8)), 0)?;
    check(
        disjoint.identical && disjoint.changed_px == 0,
        "disjoint ROI mismatch",
    )?;
    Ok(())
}

#[test]
fn frozen_frame_detector_catches_stagnant_and_ping_pong_loops() {
    let mut det = FrozenFrameDetector::new(8);
    let a = [10u8; 144];
    let b = [200u8; 144];

    assert!(!det.observe(a));
    assert!(!det.observe(a));
    assert!(!det.observe(a));
    assert!(!det.observe(a));
    assert!(
        det.observe(a),
        "4 consecutive identical deltas must trip stagnant alarm"
    );

    let mut det2 = FrozenFrameDetector::new(8);
    let mut tripped = false;
    for i in 0..8 {
        if det2.observe(if i % 2 == 0 { a } else { b }) {
            tripped = true;
        }
    }
    assert!(tripped, "alternating 2-frame ping-pong must trip alarm");
}

#[test]
fn frame_stream_exporter_deduplicates_sha256_and_writes_valid_pngs() -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("gateos-obs-fexp-{}-{ts}", std::process::id()));
    let mut exp = FrameStreamExporter::new(&dir)?;

    let frame_a = solid_image(32, 18, [0x1E, 0x1E, 0x2E]);
    let mut frame_b = frame_a.clone();
    paint_rect(&mut frame_b, RoiRect::new(4, 4, 8, 6), [0x89, 0xB4, 0xFA]);

    let e1 = exp.push_image(frame_a.clone(), "boot", 0, 10, 1, 0x0101)?;
    let e2 = exp.push_image(frame_a.clone(), "idle_dup", 100, 20, 2, 0x0101)?;
    let e3 = exp.push_image(frame_b, "menu_open", 200, 30, 3, 0x0102)?;
    let e4 = exp.push_image(frame_a, "menu_close_return_to_a", 300, 40, 4, 0x0101)?;

    check(!e1.deduplicated, "e1 must not dedup")?;
    check(
        e2.deduplicated && e2.png_file == e1.png_file,
        "e2 must dedup to e1",
    )?;
    check(
        !e3.deduplicated && e3.changed_px == 48,
        "e3 changed_px != 48",
    )?;
    check(
        e4.deduplicated && e4.png_file == e1.png_file,
        "cyclic return to prior identical frame must also 0-byte dedup",
    )?;
    check(
        exp.unique_pngs_written == 2 && exp.dedup_hits == 2,
        "png/dedup counts mismatch",
    )?;

    let png1 = fs::read(dir.join(&e1.png_file))?;
    let png3 = fs::read(dir.join(&e3.png_file))?;
    check(
        verify_png_integrity(&png1) == Some((32, 18)),
        "png1 integrity failed",
    )?;
    check(
        verify_png_integrity(&png3) == Some((32, 18)),
        "png3 integrity failed",
    )?;

    let jsonl = fs::read_to_string(exp.jsonl_path())?;
    check(jsonl.lines().count() == 4, "frames.jsonl line count != 4")?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn replay_virtual_clock_preserves_inter_step_delta_after_capture_stall() {
    use os_obs::runtime::replay::compute_replay_sleep_ms;

    // Even if virtual_elapsed already passed step_at_ms due to a stall, recorded inter-step
    // delta (`3050 - 2500 = 550 ms`) is preserved so chords never collapse to 0 ms.
    assert_eq!(compute_replay_sleep_ms(3050, 2500, 4000, 0), 550);
    // Back-to-back captures at identical at_ms (2100 -> 2100) still sleep 0 ms for dedup tests.
    assert_eq!(compute_replay_sleep_ms(2100, 2100, 2100, 0), 0);
    // Normal un-stalled pacing waits until step_at_ms.
    assert_eq!(compute_replay_sleep_ms(700, 600, 200, 50), 500);
}
