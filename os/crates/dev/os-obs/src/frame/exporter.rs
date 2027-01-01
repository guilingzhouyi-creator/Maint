//! Event-triggered + optional interval deduplicated frame-stream exporter (`frames.jsonl` +
//! zero-byte SHA-256 deduplicated PNG files + optional `ffmpeg` WebP/MP4 export).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::codec::sha256_png::{bytes_to_hex, encode_rgb24_png};
use crate::engine::audit::escape_json_str;
use crate::frame::ppm_diff::{FrozenFrameDetector, PpmImage, RoiRect, diff_frames};

/// One frame capture record indexed in `frames.jsonl` (synced to `GOS1` telemetry timeline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameStreamEntry {
    pub frame_idx: u32,
    pub trigger: String,
    pub ts_ms: u64,
    pub tick_lo: u32,
    pub trace_seq: u32,
    pub hsm_packed: u32,
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub deduplicated: bool,
    pub png_file: String,
    pub changed_px: u64,
    pub changed_rows: u32,
    pub bbox: Option<RoiRect>,
    pub luma_16x9_hex: String,
    pub frozen_warning: bool,
}

/// Stateful deduplicated frame-stream exporter.
/// Identical consecutive frames reuse the previous PNG file (`0` extra disk bytes) while still
/// recording their exact timeline trigger and telemetry coordinates in `frames.jsonl`.
pub struct FrameStreamExporter {
    out_dir: PathBuf,
    frames_dir: PathBuf,
    jsonl_path: PathBuf,
    prev_image: Option<PpmImage>,
    prev_key: Option<(u32, u32, String)>,
    seen_pngs: HashMap<(u32, u32, String), String>,
    detector: FrozenFrameDetector,
    pub entries: Vec<FrameStreamEntry>,
    pub unique_pngs_written: u32,
    pub dedup_hits: u32,
}

impl FrameStreamExporter {
    pub fn new(out_dir: impl Into<PathBuf>) -> io::Result<Self> {
        let out_dir = out_dir.into();
        let frames_dir = out_dir.join("frames");
        fs::create_dir_all(&frames_dir)?;
        let jsonl_path = out_dir.join("frames.jsonl");
        Ok(Self {
            out_dir,
            frames_dir,
            jsonl_path,
            prev_image: None,
            prev_key: None,
            seen_pngs: HashMap::new(),
            detector: FrozenFrameDetector::default(),
            entries: Vec::new(),
            unique_pngs_written: 0,
            dedup_hits: 0,
        })
    }

    #[must_use]
    pub fn out_dir(&self) -> &Path {
        &self.out_dir
    }

    #[must_use]
    pub fn jsonl_path(&self) -> &Path {
        &self.jsonl_path
    }

    /// Record one captured RGB24 `PpmImage`, performing SHA-256 zero-byte deduplication,
    /// text-first visual diff against the previous frame, and pure-Rust PNG persistence.
    pub fn push_image(
        &mut self,
        img: PpmImage,
        trigger: &str,
        ts_ms: u64,
        tick_lo: u32,
        trace_seq: u32,
        hsm_packed: u32,
    ) -> io::Result<FrameStreamEntry> {
        let frame_idx = (self.entries.len() as u32) + 1;
        let sha = img.sha256_hex();
        let luma = img.luma_16x9();
        let luma_hex = bytes_to_hex(&luma);
        let frozen_warning = self.detector.observe(luma);

        let key = (img.width, img.height, sha.clone());
        let (deduplicated, png_file, changed_px, changed_rows, bbox) = if let Some(reused) =
            self.seen_pngs.get(&key).cloned()
        {
            self.dedup_hits += 1;
            let (cpx, crows, bb) = if self.prev_key.as_ref() == Some(&key) {
                (0, 0, None)
            } else if let Some(prev) = self.prev_image.as_ref() {
                if let Ok(d) = diff_frames(prev, &img, None, 0) {
                    (d.changed_px, d.changed_rows_count, d.bbox)
                } else {
                    (0, 0, None)
                }
            } else {
                (0, 0, None)
            };
            self.prev_key = Some(key);
            self.prev_image = Some(img.clone());
            (true, reused, cpx, crows, bb)
        } else {
            let (cpx, crows, bb) = if let Some(prev) = self.prev_image.as_ref() {
                if let Ok(d) = diff_frames(prev, &img, None, 0) {
                    (d.changed_px, d.changed_rows_count, d.bbox)
                } else {
                    (
                        u64::from(img.width) * u64::from(img.height),
                        img.height,
                        None,
                    )
                }
            } else {
                (
                    u64::from(img.width) * u64::from(img.height),
                    img.height,
                    None,
                )
            };
            let rel_png = format!("frames/f{frame_idx:05}.png");
            let abs_png = self.frames_dir.join(format!("f{frame_idx:05}.png"));
            let png_bytes = encode_rgb24_png(img.width, img.height, &img.rgb).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "failed to encode RGB24 PNG")
            })?;
            let mut f = File::create(&abs_png)?;
            f.write_all(&png_bytes)?;
            self.unique_pngs_written += 1;
            if self.seen_pngs.len() < 4096 {
                self.seen_pngs.insert(key.clone(), rel_png.clone());
            }
            self.prev_key = Some(key);
            self.prev_image = Some(img.clone());
            (false, rel_png, cpx, crows, bb)
        };

        let entry = FrameStreamEntry {
            frame_idx,
            trigger: trigger.to_owned(),
            ts_ms,
            tick_lo,
            trace_seq,
            hsm_packed,
            width: img.width,
            height: img.height,
            sha256: sha,
            deduplicated,
            png_file,
            changed_px,
            changed_rows,
            bbox,
            luma_16x9_hex: luma_hex,
            frozen_warning,
        };
        self.append_jsonl(&entry)?;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    fn append_jsonl(&self, e: &FrameStreamEntry) -> io::Result<()> {
        let bbox_str = match e.bbox {
            Some(r) => format!(
                "{{\"x\":{},\"y\":{},\"w\":{},\"h\":{}}}",
                r.x, r.y, r.w, r.h
            ),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"idx\":{},\"trigger\":\"{}\",\"ts_ms\":{},\"tick_lo\":{},\"trace_seq\":{},\"hsm\":\"0x{:08x}\",\"w\":{},\"h\":{},\"sha256\":\"{}\",\"dedup\":{},\"png\":\"{}\",\"changed_px\":{},\"changed_rows\":{},\"bbox\":{},\"frozen\":{},\"luma16x9\":\"{}\"}}\n",
            e.frame_idx,
            escape_json_str(&e.trigger),
            e.ts_ms,
            e.tick_lo,
            e.trace_seq,
            e.hsm_packed,
            e.width,
            e.height,
            e.sha256,
            e.deduplicated,
            escape_json_str(&e.png_file),
            e.changed_px,
            e.changed_rows,
            bbox_str,
            e.frozen_warning,
            e.luma_16x9_hex,
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.jsonl_path)?;
        f.write_all(line.as_bytes())
    }

    /// Optional `ffmpeg` muxing of captured frames into `.webp` or `.mp4` (soft-probed; never fails
    /// core export if `ffmpeg` is absent).
    pub fn try_mux_video(&self, out_file: &Path, fps: u32) -> io::Result<bool> {
        if self.unique_pngs_written == 0 {
            return Ok(false);
        }
        let concat_path = self.out_dir.join("frames_concat.txt");
        let dur = 1.0 / f64::from(fps.max(1));
        let mut body = String::new();
        for e in &self.entries {
            let p = self.out_dir.join(&e.png_file);
            body.push_str(&format!("file '{}'\nduration {:.3}\n", p.display(), dur));
        }
        fs::write(&concat_path, body)?;
        let status = Command::new("ffmpeg")
            .args([
                "-y",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                &concat_path.to_string_lossy(),
                "-pix_fmt",
                "yuv420p",
                &out_file.to_string_lossy(),
            ])
            .output();
        match status {
            Ok(out) => Ok(out.status.success()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}
