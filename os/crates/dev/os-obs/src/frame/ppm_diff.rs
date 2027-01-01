//! Zero-dependency P6 PPM image parser (`< 2 ms` at 1080p), exact text-first pixel/ROI diff,
//! bounding-box & changed-row report, anti-aliasing smoothness check, and 16×9 luma fingerprint
//! for zero-image-bloat AI Agent visual diagnostics.

use std::fs;
use std::io;
use std::path::Path;

use crate::codec::sha256_png::sha256_hex;

/// Decoded RGB24 framebuffer captured via QMP `screendump` (P6 PPM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpmImage {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

/// Rectangular ROI inside a framebuffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoiRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl RoiRect {
    #[must_use]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Parse `"x,y,w,h"` ASCII ROI specification.
    #[must_use]
    pub fn parse_csv(s: &str) -> Option<Self> {
        let mut it = s.split(',');
        let x = it.next()?.trim().parse::<u32>().ok()?;
        let y = it.next()?.trim().parse::<u32>().ok()?;
        let w = it.next()?.trim().parse::<u32>().ok()?;
        let h = it.next()?.trim().parse::<u32>().ok()?;
        if it.next().is_some() || w == 0 || h == 0 {
            return None;
        }
        Some(Self { x, y, w, h })
    }
}

/// Text-first pixel difference summary between two equal-sized frames (0 PNG tokens needed!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameDiffReport {
    pub width: u32,
    pub height: u32,
    pub identical: bool,
    pub changed_px: u64,
    pub max_channel_diff: u8,
    pub bbox: Option<RoiRect>,
    pub changed_rows_count: u32,
    pub changed_rows_sample: Vec<u32>,
    pub aa_intermediate_px: u64,
    pub sha256_a: String,
    pub sha256_b: String,
}

impl FrameDiffReport {
    #[must_use]
    pub fn to_json(&self) -> String {
        let bbox_str = match self.bbox {
            Some(r) => format!(
                "{{\"x\":{},\"y\":{},\"w\":{},\"h\":{}}}",
                r.x, r.y, r.w, r.h
            ),
            None => "null".to_owned(),
        };
        let rows_str: Vec<String> = self
            .changed_rows_sample
            .iter()
            .map(ToString::to_string)
            .collect();
        format!(
            "{{\n  \"width\": {},\n  \"height\": {},\n  \"identical\": {},\n  \"changed_px\": {},\n  \"max_channel_diff\": {},\n  \"bbox\": {},\n  \"changed_rows_count\": {},\n  \"changed_rows_sample\": [{}],\n  \"aa_intermediate_px\": {},\n  \"sha256_a\": \"{}\",\n  \"sha256_b\": \"{}\"\n}}\n",
            self.width,
            self.height,
            self.identical,
            self.changed_px,
            self.max_channel_diff,
            bbox_str,
            self.changed_rows_count,
            rows_str.join(","),
            self.aa_intermediate_px,
            self.sha256_a,
            self.sha256_b,
        )
    }
}

/// Summary statistics inside a single ROI region (used by Modes 2, 10–21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoiStats {
    pub pixels: u64,
    pub non_black_px: u64,
    pub distinct_luma_bins: u32,
    pub mean_r: u8,
    pub mean_g: u8,
    pub mean_b: u8,
    pub min_luma: u8,
    pub max_luma: u8,
}

impl PpmImage {
    /// Parse a binary P6 PPM byte buffer (`#` comments supported).
    pub fn parse_p6(raw: &[u8]) -> io::Result<Self> {
        let mut pos = 0usize;
        let magic = next_ppm_token(raw, &mut pos)?;
        if magic != b"P6" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected P6 PPM magic",
            ));
        }
        let w = parse_token_u32(next_ppm_token(raw, &mut pos)?)?;
        let h = parse_token_u32(next_ppm_token(raw, &mut pos)?)?;
        let maxv = parse_token_u32(next_ppm_token(raw, &mut pos)?)?;
        if w == 0 || h == 0 || maxv != 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported PPM dimensions or maxval",
            ));
        }
        // Single whitespace separator immediately after maxval.
        if pos >= raw.len() || !raw[pos].is_ascii_whitespace() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing whitespace after PPM header",
            ));
        }
        pos += 1;
        let expected = (w as usize)
            .checked_mul(h as usize)
            .and_then(|p| p.checked_mul(3))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PPM dimension overflow"))?;
        if raw.len().saturating_sub(pos) < expected {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated P6 PPM pixel payload",
            ));
        }
        Ok(Self {
            width: w,
            height: h,
            rgb: raw[pos..pos + expected].to_vec(),
        })
    }

    pub fn load_p6_file(path: &Path) -> io::Result<Self> {
        let raw = fs::read(path)?;
        Self::parse_p6(&raw)
    }

    /// Encode this RGB24 image back into binary P6 PPM bytes (useful for tests/fixtures).
    #[must_use]
    pub fn to_p6_bytes(&self) -> Vec<u8> {
        let hdr = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(hdr.len() + self.rgb.len());
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(&self.rgb);
        out
    }

    #[must_use]
    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.rgb)
    }

    /// Compute a compact 16×9 downsampled luma fingerprint (144 bytes) for fast frozen-frame
    /// and ping-pong visual stagnation detection.
    #[must_use]
    pub fn luma_16x9(&self) -> [u8; 144] {
        let mut out = [0u8; 144];
        let w = self.width as usize;
        let h = self.height as usize;
        for gy in 0..9usize {
            let y0 = gy * h / 9;
            let y1 = ((gy + 1) * h / 9).max(y0 + 1).min(h);
            for gx in 0..16usize {
                let x0 = gx * w / 16;
                let x1 = ((gx + 1) * w / 16).max(x0 + 1).min(w);
                let mut sum = 0u64;
                let mut cnt = 0u64;
                let step_y = ((y1 - y0) / 8).max(1);
                let step_x = ((x1 - x0) / 8).max(1);
                let mut y = y0;
                while y < y1 {
                    let row = y * w * 3;
                    let mut x = x0;
                    while x < x1 {
                        let o = row + x * 3;
                        let r = u64::from(self.rgb[o]);
                        let g = u64::from(self.rgb[o + 1]);
                        let b = u64::from(self.rgb[o + 2]);
                        sum += (r * 77 + g * 150 + b * 29) >> 8;
                        cnt += 1;
                        x += step_x;
                    }
                    y += step_y;
                }
                out[gy * 16 + gx] = sum.checked_div(cnt).unwrap_or(0) as u8;
            }
        }
        out
    }

    /// Inspect RGB/luma distribution inside `roi`.
    #[must_use]
    pub fn roi_stats(&self, roi: RoiRect) -> RoiStats {
        let x0 = roi.x.min(self.width);
        let y0 = roi.y.min(self.height);
        let x1 = roi.x.saturating_add(roi.w).min(self.width);
        let y1 = roi.y.saturating_add(roi.h).min(self.height);
        let mut pixels = 0u64;
        let mut non_black = 0u64;
        let mut sum_r = 0u64;
        let mut sum_g = 0u64;
        let mut sum_b = 0u64;
        let mut min_l = 255u8;
        let mut max_l = 0u8;
        let mut bins = [false; 64];
        let stride = (self.width as usize) * 3;
        for y in (y0 as usize)..(y1 as usize) {
            let row = y * stride;
            for x in (x0 as usize)..(x1 as usize) {
                let o = row + x * 3;
                let (r, g, b) = (self.rgb[o], self.rgb[o + 1], self.rgb[o + 2]);
                pixels += 1;
                if (r | g | b) != 0 {
                    non_black += 1;
                }
                sum_r += u64::from(r);
                sum_g += u64::from(g);
                sum_b += u64::from(b);
                let luma =
                    ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29) >> 8) as u8;
                min_l = min_l.min(luma);
                max_l = max_l.max(luma);
                bins[(luma >> 2) as usize] = true;
            }
        }
        let distinct_luma_bins = bins.iter().filter(|&&b| b).count() as u32;
        if pixels == 0 {
            return RoiStats {
                pixels: 0,
                non_black_px: 0,
                distinct_luma_bins: 0,
                mean_r: 0,
                mean_g: 0,
                mean_b: 0,
                min_luma: 0,
                max_luma: 0,
            };
        }
        RoiStats {
            pixels,
            non_black_px: non_black,
            distinct_luma_bins,
            mean_r: (sum_r / pixels) as u8,
            mean_g: (sum_g / pixels) as u8,
            mean_b: (sum_b / pixels) as u8,
            min_luma: min_l,
            max_luma: max_l,
        }
    }

    /// Count exact RGB matches within `tolerance` inside `roi`.
    #[must_use]
    pub fn count_color_in_roi(&self, roi: RoiRect, target: [u8; 3], tol: u8) -> u64 {
        let x0 = roi.x.min(self.width);
        let y0 = roi.y.min(self.height);
        let x1 = roi.x.saturating_add(roi.w).min(self.width);
        let y1 = roi.y.saturating_add(roi.h).min(self.height);
        let stride = (self.width as usize) * 3;
        let mut hits = 0u64;
        for y in (y0 as usize)..(y1 as usize) {
            let row = y * stride;
            for x in (x0 as usize)..(x1 as usize) {
                let o = row + x * 3;
                if self.rgb[o].abs_diff(target[0]) <= tol
                    && self.rgb[o + 1].abs_diff(target[1]) <= tol
                    && self.rgb[o + 2].abs_diff(target[2]) <= tol
                {
                    hits += 1;
                }
            }
        }
        hits
    }
}

/// Compare two equal-sized frames (optionally restricted to `roi`) and produce a compact
/// text-first `FrameDiffReport`.
pub fn diff_frames(
    a: &PpmImage,
    b: &PpmImage,
    roi: Option<RoiRect>,
    threshold: u8,
) -> io::Result<FrameDiffReport> {
    if a.width != b.width || a.height != b.height {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "frame size mismatch: {}x{} vs {}x{}",
                a.width, a.height, b.width, b.height
            ),
        ));
    }
    let sha_a = a.sha256_hex();
    let sha_b = b.sha256_hex();
    let area = roi.unwrap_or(RoiRect::new(0, 0, a.width, a.height));
    let x0 = area.x.min(a.width);
    let y0 = area.y.min(a.height);
    let x1 = area.x.saturating_add(area.w).min(a.width);
    let y1 = area.y.saturating_add(area.h).min(a.height);

    if roi.is_none() && sha_a == sha_b {
        return Ok(FrameDiffReport {
            width: a.width,
            height: a.height,
            identical: true,
            changed_px: 0,
            max_channel_diff: 0,
            bbox: None,
            changed_rows_count: 0,
            changed_rows_sample: Vec::new(),
            aa_intermediate_px: 0,
            sha256_a: sha_a,
            sha256_b: sha_b,
        });
    }

    let stride = (a.width as usize) * 3;
    let mut changed_px = 0u64;
    let mut aa_intermediate_px = 0u64;
    let mut max_diff = 0u8;
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (u32::MAX, u32::MAX, 0u32, 0u32);
    let mut changed_rows_count = 0u32;
    let mut changed_rows_sample = Vec::new();

    for y in y0..y1 {
        let row = (y as usize) * stride;
        let mut row_changed = false;
        for x in x0..x1 {
            let o = row + (x as usize) * 3;
            let dr = a.rgb[o].abs_diff(b.rgb[o]);
            let dg = a.rgb[o + 1].abs_diff(b.rgb[o + 1]);
            let db = a.rgb[o + 2].abs_diff(b.rgb[o + 2]);
            let d = dr.max(dg).max(db);
            if d > max_diff {
                max_diff = d;
            }
            if d > threshold {
                changed_px += 1;
                row_changed = true;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
                if d < 180 {
                    aa_intermediate_px += 1;
                }
            }
        }
        if row_changed {
            changed_rows_count += 1;
            if changed_rows_sample.len() < 32 {
                changed_rows_sample.push(y);
            }
        }
    }

    let bbox = if changed_px > 0 {
        Some(RoiRect::new(
            min_x,
            min_y,
            max_x - min_x + 1,
            max_y - min_y + 1,
        ))
    } else {
        None
    };

    Ok(FrameDiffReport {
        width: a.width,
        height: a.height,
        identical: changed_px == 0,
        changed_px,
        max_channel_diff: max_diff,
        bbox,
        changed_rows_count,
        changed_rows_sample,
        aa_intermediate_px,
        sha256_a: sha_a,
        sha256_b: sha_b,
    })
}

/// Sliding-window frozen-frame / 2-frame ping-pong detector over 16×9 luma fingerprints.
#[derive(Debug, Clone)]
pub struct FrozenFrameDetector {
    history: Vec<[u8; 144]>,
    limit: usize,
    pub stagnant_streak: u32,
    pub ping_pong_streak: u32,
}

impl Default for FrozenFrameDetector {
    fn default() -> Self {
        Self::new(8)
    }
}

impl FrozenFrameDetector {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            history: Vec::with_capacity(limit.max(4)),
            limit: limit.max(4),
            stagnant_streak: 0,
            ping_pong_streak: 0,
        }
    }

    /// Record a new frame fingerprint. Returns `true` if frozen (`>= 4` identical) or
    /// alternating 2-frame ping-pong (`>= 4` cycles) is detected.
    pub fn observe(&mut self, luma: [u8; 144]) -> bool {
        if let Some(prev) = self.history.last() {
            if *prev == luma {
                self.stagnant_streak += 1;
            } else {
                self.stagnant_streak = 0;
            }
        }
        if self.history.len() >= 2 && self.history[self.history.len() - 2] == luma {
            self.ping_pong_streak += 1;
        } else {
            self.ping_pong_streak = 0;
        }
        if self.history.len() >= self.limit {
            self.history.remove(0);
        }
        self.history.push(luma);
        self.stagnant_streak >= 4 || self.ping_pong_streak >= 4
    }
}

fn next_ppm_token<'a>(raw: &'a [u8], pos: &mut usize) -> io::Result<&'a [u8]> {
    loop {
        while *pos < raw.len() && raw[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos < raw.len() && raw[*pos] == b'#' {
            while *pos < raw.len() && raw[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }
    let start = *pos;
    while *pos < raw.len() && !raw[*pos].is_ascii_whitespace() && raw[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF in PPM header",
        ));
    }
    Ok(&raw[start..*pos])
}

fn parse_token_u32(tok: &[u8]) -> io::Result<u32> {
    let s = std::str::from_utf8(tok)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 PPM header token"))?;
    s.parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid integer in PPM header"))
}
