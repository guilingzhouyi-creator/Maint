//! Interactive / live ANSI TUI monitor (`f` freeze-view decoupled from ingest, sparklines,
//! `s` flight snapshot trigger, O(1) bounded memory).

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::codec::stream_reader::DecodedGos1;
use crate::codec::tail_follower::Gos1TailFollower;
use crate::engine::audit::Gos1Auditor;
use crate::engine::flight_recorder::{FlightRecorder, FlightRecorderConfig};
use crate::engine::query::format_frame_line;

const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Render an 8-level ASCII/Unicode sparkline over bounded integer samples.
#[must_use]
pub fn render_sparkline(samples: &VecDeque<u64>) -> String {
    if samples.is_empty() {
        return "--------".to_owned();
    }
    let max_v = samples.iter().copied().max().unwrap_or(1).max(1);
    let mut out = String::with_capacity(samples.len());
    for &v in samples {
        let idx = ((v.saturating_mul(7)) / max_v).min(7) as usize;
        out.push(SPARK_CHARS[idx]);
    }
    out
}

/// Live TUI view state (strictly decoupled from background `Gos1Auditor` + `FlightRecorder` ingest).
pub struct LiveMonitorState {
    pub auditor: Gos1Auditor,
    pub recorder: FlightRecorder,
    pub frozen_view: bool,
    pub rate_history: VecDeque<u64>,
    pub mem_history: VecDeque<u64>,
    pub recent_lines: VecDeque<String>,
    pub frozen_snapshot_lines: Vec<String>,
    pub frames_in_window: u64,
}

impl LiveMonitorState {
    #[must_use]
    pub fn new(flight_dir: &Path) -> Self {
        Self {
            auditor: Gos1Auditor::new(),
            recorder: FlightRecorder::new(FlightRecorderConfig::new(flight_dir)),
            frozen_view: false,
            rate_history: VecDeque::with_capacity(32),
            mem_history: VecDeque::with_capacity(32),
            recent_lines: VecDeque::with_capacity(24),
            frozen_snapshot_lines: Vec::new(),
            frames_in_window: 0,
        }
    }

    pub fn toggle_freeze(&mut self) {
        self.frozen_view = !self.frozen_view;
        if self.frozen_view {
            self.frozen_snapshot_lines = self.recent_lines.iter().cloned().collect();
        }
    }

    pub fn on_frame(&mut self, rec: DecodedGos1, now_secs: u64) {
        let prev_anomalies = self.auditor.report.samples.len();
        self.auditor.ingest(&rec);
        self.recorder.push_frame(rec);
        self.frames_in_window += 1;
        if self.auditor.report.samples.len() > prev_anomalies
            && let Some(last) = self.auditor.report.samples.last()
        {
            let _ = self.recorder.maybe_trigger(last.kind, now_secs);
        }
        let line = format_frame_line(&rec, false);
        if self.recent_lines.len() >= 20 {
            self.recent_lines.pop_front();
        }
        self.recent_lines.push_back(line);
    }

    pub fn tick_metrics(&mut self) {
        if self.rate_history.len() >= 24 {
            self.rate_history.pop_front();
        }
        self.rate_history.push_back(self.frames_in_window);
        self.frames_in_window = 0;

        if self.mem_history.len() >= 24 {
            self.mem_history.pop_front();
        }
        self.mem_history
            .push_back(u64::from(self.auditor.report.last_used_pages));
    }

    #[must_use]
    pub fn render_screen(&self) -> String {
        let r = &self.auditor.report;
        let rate_spark = render_sparkline(&self.rate_history);
        let mem_spark = render_sparkline(&self.mem_history);
        let freeze_tag = if self.frozen_view {
            " [VIEW FROZEN - INGEST LIVE]"
        } else {
            ""
        };
        let mut s = String::with_capacity(2048);
        s.push_str("\x1b[2J\x1b[H");
        s.push_str(&format!(
            "=== GateOS GOS1 Live Monitor{freeze_tag} ===\n\
             Frames: {:<8} Rate: [{}]  Mem: {:>4}p/{:<4}p [{}]  HSM: 0x{:08x}  FrameSeq: {}\n\
             ExecEdges: ok={} unres={} dup={} gap={} ooo={}  Drops: u={} g={} i={} tx={}  FlightSnaps: {}\n\
             --------------------------------------------------------------------------------\n",
            r.total_frames,
            rate_spark,
            r.last_used_pages,
            r.last_free_pages,
            mem_spark,
            r.last_hsm_packed,
            r.last_present_frame_seq,
            r.exec_edges_resolved,
            r.unresolved_parent_edges,
            r.duplicate_seq_count,
            r.seq_gap_count,
            r.out_of_order_count,
            r.max_upcall_drops,
            r.max_gpu_drops,
            r.max_input_drops,
            r.max_com2_tx_drops,
            self.recorder.snapshots.len(),
        ));
        let lines: Vec<&String> = if self.frozen_view {
            self.frozen_snapshot_lines.iter().collect()
        } else {
            self.recent_lines.iter().collect()
        };
        for l in lines {
            s.push_str(l);
            s.push('\n');
        }
        s
    }
}

/// Tail a live `.gos1` stream for `duration_secs` (or indefinitely when `duration_secs == 0`),
/// rendering compact ANSI dashboard updates to stdout.
pub fn run_live_monitor(
    gos1_path: &Path,
    flight_dir: &Path,
    duration_secs: u64,
    ansi_tui: bool,
    stop_flag: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let mut follower = Gos1TailFollower::new(gos1_path);
    let mut state = LiveMonitorState::new(flight_dir);
    let start = Instant::now();
    let mut last_render = Instant::now();
    let mut stdout = io::stdout();

    loop {
        if stop_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }
        let elapsed_secs = start.elapsed().as_secs();
        let _ = follower.poll_once(|rec| state.on_frame(rec, elapsed_secs))?;
        if last_render.elapsed() >= Duration::from_millis(250) {
            state.tick_metrics();
            if ansi_tui {
                stdout.write_all(state.render_screen().as_bytes())?;
            } else {
                let r = &state.auditor.report;
                writeln!(
                    stdout,
                    "[t+{elapsed_secs:03}s] frames={} mem={}/{}p hsm=0x{:08x} fseq={} unres={} drops=({},{},{},{}) snaps={}",
                    r.total_frames,
                    r.last_used_pages,
                    r.last_free_pages,
                    r.last_hsm_packed,
                    r.last_present_frame_seq,
                    r.unresolved_parent_edges,
                    r.max_upcall_drops,
                    r.max_gpu_drops,
                    r.max_input_drops,
                    r.max_com2_tx_drops,
                    state.recorder.snapshots.len(),
                )?;
            }
            stdout.flush()?;
            last_render = Instant::now();
        }
        if duration_secs > 0 && elapsed_secs >= duration_secs {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
