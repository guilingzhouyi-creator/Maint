//! Timed input recording (`recording.jsonl`) & deterministic headless QMP replay engine.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::engine::audit::escape_json_str;
use crate::frame::exporter::FrameStreamExporter;
use crate::frame::ppm_diff::PpmImage;
use crate::runtime::qmp_hub::QmpClient;

/// One deterministic timed input or checkpoint action persisted in `recording.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayAction {
    WaitMs(u64),
    SendKey { chord: String, hold_ms: u32 },
    SendText { text: String, delay_ms: u64 },
    MouseMoveAbs { x: u32, y: u32 },
    MouseMoveRel { dx: i32, dy: i32 },
    MouseClickAbs { x: u32, y: u32, button: String },
    CaptureFrame { label: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayStep {
    pub at_ms: u64,
    pub action: ReplayAction,
}

/// Serialize a timed sequence of `ReplayStep`s into `recording.jsonl`.
pub fn write_recording_jsonl(path: &Path, steps: &[ReplayStep]) -> io::Result<()> {
    let mut f = File::create(path)?;
    for s in steps {
        let line = match &s.action {
            ReplayAction::WaitMs(ms) => {
                format!("{{\"at_ms\":{},\"op\":\"wait\",\"ms\":{ms}}}\n", s.at_ms)
            }
            ReplayAction::SendKey { chord, hold_ms } => format!(
                "{{\"at_ms\":{},\"op\":\"key\",\"chord\":\"{}\",\"hold_ms\":{hold_ms}}}\n",
                s.at_ms,
                escape_json_str(chord)
            ),
            ReplayAction::SendText { text, delay_ms } => format!(
                "{{\"at_ms\":{},\"op\":\"text\",\"text\":\"{}\",\"delay_ms\":{delay_ms}}}\n",
                s.at_ms,
                escape_json_str(text)
            ),
            ReplayAction::MouseMoveAbs { x, y } => format!(
                "{{\"at_ms\":{},\"op\":\"mouse_abs\",\"x\":{x},\"y\":{y}}}\n",
                s.at_ms
            ),
            ReplayAction::MouseMoveRel { dx, dy } => format!(
                "{{\"at_ms\":{},\"op\":\"mouse_rel\",\"dx\":{dx},\"dy\":{dy}}}\n",
                s.at_ms
            ),
            ReplayAction::MouseClickAbs { x, y, button } => format!(
                "{{\"at_ms\":{},\"op\":\"mouse_click\",\"x\":{x},\"y\":{y},\"button\":\"{}\"}}\n",
                s.at_ms,
                escape_json_str(button)
            ),
            ReplayAction::CaptureFrame { label } => format!(
                "{{\"at_ms\":{},\"op\":\"capture\",\"label\":\"{}\"}}\n",
                s.at_ms,
                escape_json_str(label)
            ),
        };
        f.write_all(line.as_bytes())?;
    }
    f.flush()
}

/// Parse a `recording.jsonl` file using zero external JSON crates.
pub fn read_recording_jsonl(path: &Path) -> io::Result<Vec<ReplayStep>> {
    let raw = fs::read_to_string(path)?;
    let mut steps = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let at_ms = parse_json_u64(t, "at_ms").unwrap_or(0);
        let op = parse_json_str(t, "op").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("recording.jsonl line {} missing op", idx + 1),
            )
        })?;
        let action = match op.as_str() {
            "wait" => ReplayAction::WaitMs(parse_json_u64(t, "ms").unwrap_or(100)),
            "key" => ReplayAction::SendKey {
                chord: parse_json_str(t, "chord").unwrap_or_default(),
                hold_ms: parse_json_u64(t, "hold_ms").unwrap_or(40) as u32,
            },
            "text" => ReplayAction::SendText {
                text: parse_json_str(t, "text").unwrap_or_default(),
                delay_ms: parse_json_u64(t, "delay_ms").unwrap_or(40),
            },
            "mouse_abs" => ReplayAction::MouseMoveAbs {
                x: parse_json_u64(t, "x").unwrap_or(0) as u32,
                y: parse_json_u64(t, "y").unwrap_or(0) as u32,
            },
            "mouse_rel" => ReplayAction::MouseMoveRel {
                dx: parse_json_i64(t, "dx").unwrap_or(0) as i32,
                dy: parse_json_i64(t, "dy").unwrap_or(0) as i32,
            },
            "mouse_click" => ReplayAction::MouseClickAbs {
                x: parse_json_u64(t, "x").unwrap_or(0) as u32,
                y: parse_json_u64(t, "y").unwrap_or(0) as u32,
                button: parse_json_str(t, "button").unwrap_or_else(|| "left".to_owned()),
            },
            "capture" => ReplayAction::CaptureFrame {
                label: parse_json_str(t, "label").unwrap_or_else(|| format!("step_{}", idx + 1)),
            },
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown replay op `{other}` at line {}", idx + 1),
                ));
            }
        };
        steps.push(ReplayStep { at_ms, action });
    }
    Ok(steps)
}

/// Replay a sequence of `ReplayStep`s deterministically over an open `QmpClient`,
/// optionally capturing deduplicated frames into `exporter`.
pub fn execute_replay_steps(
    qmp: &mut QmpClient,
    steps: &[ReplayStep],
    scratch_ppm: &Path,
    mut exporter: Option<&mut FrameStreamExporter>,
) -> io::Result<u32> {
    let start = Instant::now();
    let mut captured = 0u32;
    for s in steps {
        let elapsed = start.elapsed().as_millis() as u64;
        if s.at_ms > elapsed {
            thread::sleep(Duration::from_millis(s.at_ms - elapsed));
        }
        match &s.action {
            ReplayAction::WaitMs(ms) => thread::sleep(Duration::from_millis(*ms)),
            ReplayAction::SendKey { chord, hold_ms } => qmp.send_key(chord, *hold_ms)?,
            ReplayAction::SendText { text, delay_ms } => qmp.send_text(text, *delay_ms)?,
            ReplayAction::MouseMoveAbs { x, y } => qmp.mouse_move_abs(*x, *y)?,
            ReplayAction::MouseMoveRel { dx, dy } => qmp.mouse_move_rel(*dx, *dy)?,
            ReplayAction::MouseClickAbs { x, y, button } => {
                qmp.mouse_click_abs(*x, *y, button, 60)?;
            }
            ReplayAction::CaptureFrame { label } => {
                qmp.screendump(scratch_ppm)?;
                if let Some(exp) = exporter.as_deref_mut() {
                    let img = PpmImage::load_p6_file(scratch_ppm)?;
                    let _ =
                        exp.push_image(img, label, start.elapsed().as_millis() as u64, 0, 0, 0)?;
                    captured += 1;
                }
            }
        }
    }
    Ok(captured)
}

pub(crate) fn parse_json_u64(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let pos = line.find(&pat)? + pat.len();
    let rest = line[pos..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

pub(crate) fn parse_json_i64(line: &str, key: &str) -> Option<i64> {
    let pat = format!("\"{key}\":");
    let pos = line.find(&pat)? + pat.len();
    let rest = line[pos..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<i64>().ok()
}

pub(crate) fn parse_json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let pos = line.find(&pat)? + pat.len();
    let rest = line[pos..].trim_start();
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                other => out.push(other),
            }
        } else if b == b'"' {
            return Some(String::from_utf8_lossy(&out).into_owned());
        } else {
            out.push(b);
        }
        i += 1;
    }
    None
}
