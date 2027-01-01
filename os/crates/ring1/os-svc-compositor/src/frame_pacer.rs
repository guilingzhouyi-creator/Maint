//! Frame-deadline pacer, multi-window occlusion subtraction pass, and dual-backend
//! scanout coordinator (`FramePacer`, `RenderGraphCoordinator`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Eliminates idle wakeups when surfaces are clean, coalesces backpressured commits to the
//! next vblank deadline, subtracts upper opaque occluders before raster/upload, and dispatches
//! scanout cleanly across `RenderBackendPort` (GOP WC-RAM or isolated VirtIO-GPU 2D).

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::ports::RenderBackendPort;

use crate::clip::OcclusionClipper;

/// Explicit 5-state frame commit progression flags for [`FramePacer::record_commit_stages`].
pub const FRAME_STAGE_SUBMITTED: u8 = 1 << 0;
pub const FRAME_STAGE_FLUSH_ACKED: u8 = 1 << 1;
pub const FRAME_STAGE_PRESENTED: u8 = 1 << 2;
pub const FRAME_STAGE_RELEASED: u8 = 1 << 3;

/// Decision emitted by `FramePacer::evaluate_tick` on each compositor tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePaceDecision {
    /// No pending dirty surfaces; stay asleep (0 CPU wakeup, 0 blit).
    SleepClean,
    /// Pending damage exists, waiting for the target vblank deadline window.
    DeferToDeadline { remaining_ticks: u64 },
    /// Deadline reached or urgent Layer 2 trusted overlay requires immediate present.
    PresentNow {
        frame_seq: u64,
        deadline_missed: bool,
    },
}

/// Zero-heap TSC-tick frame deadline pacer with coalesced backpressure telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramePacer {
    frame_period_ticks: u64,
    next_deadline_tick: u64,
    frame_seq: u64,
    pending_commits: u32,
    urgent_overlay: bool,
    pace_decisions: u64,
    frames_submitted: u64,
    frames_flush_acked: u64,
    frames_presented: u64,
    buffers_released: u64,
    failed_submits: u64,
    coalesced_commits: u64,
    deadline_misses: u64,
    occluded_pixels_saved: u64,
}

impl FramePacer {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`). Call `set_frame_period` at runtime.
    pub const ZERO: Self = Self {
        frame_period_ticks: 0,
        next_deadline_tick: 0,
        frame_seq: 0,
        pending_commits: 0,
        urgent_overlay: false,
        pace_decisions: 0,
        frames_submitted: 0,
        frames_flush_acked: 0,
        frames_presented: 0,
        buffers_released: 0,
        failed_submits: 0,
        coalesced_commits: 0,
        deadline_misses: 0,
        occluded_pixels_saved: 0,
    };

    /// Construct a pacer with `frame_period_ticks` (e.g. calibrated 60/120/144 Hz in us/ticks).
    #[must_use]
    pub const fn new(frame_period_ticks: u64) -> Self {
        Self {
            frame_period_ticks: if frame_period_ticks == 0 {
                1
            } else {
                frame_period_ticks
            },
            next_deadline_tick: 0,
            frame_seq: 0,
            pending_commits: 0,
            urgent_overlay: false,
            pace_decisions: 0,
            frames_submitted: 0,
            frames_flush_acked: 0,
            frames_presented: 0,
            buffers_released: 0,
            failed_submits: 0,
            coalesced_commits: 0,
            deadline_misses: 0,
            occluded_pixels_saved: 0,
        }
    }

    /// Reconfigure target display refresh cadence (`60`, `120`, `144`, or any `30..=240` Hz)
    /// without dropping pending dirty state (`FRAME_PACER_{60,120,144}HZ_US`).
    pub fn set_refresh_hz(&mut self, hz: u16) -> Result<u64, KernelErrorCode> {
        if !(30..=240).contains(&hz) {
            return Err(KernelErrorCode::InvalidField);
        }
        let period = match hz {
            60 => os_abi::constants::FRAME_PACER_60HZ_US,
            120 => os_abi::constants::FRAME_PACER_120HZ_US,
            144 => os_abi::constants::FRAME_PACER_144HZ_US,
            other => 1_000_000u64 / u64::from(other),
        };
        self.frame_period_ticks = period.max(1);
        Ok(self.frame_period_ticks)
    }

    #[inline(always)]
    #[must_use]
    pub const fn frame_period_ticks(&self) -> u64 {
        self.frame_period_ticks
    }

    /// Record a surface commit arrival; multiple commits before vblank coalesce cleanly.
    #[inline]
    pub fn mark_surface_dirty(&mut self, now_tick: u64, is_trusted_overlay: bool) {
        if self.pending_commits > 0 {
            self.coalesced_commits = self.coalesced_commits.wrapping_add(1);
        } else {
            self.next_deadline_tick = now_tick.saturating_add(self.frame_period_ticks);
        }
        self.pending_commits = self.pending_commits.wrapping_add(1);
        if is_trusted_overlay {
            self.urgent_overlay = true;
        }
    }

    /// Evaluate whether the compositor should sleep, defer, or present at `now_tick`.
    #[inline]
    pub fn evaluate_tick(&mut self, now_tick: u64) -> FramePaceDecision {
        if self.pending_commits == 0 {
            return FramePaceDecision::SleepClean;
        }
        if !self.urgent_overlay && now_tick < self.next_deadline_tick {
            return FramePaceDecision::DeferToDeadline {
                remaining_ticks: self.next_deadline_tick.saturating_sub(now_tick),
            };
        }
        let missed = !self.urgent_overlay
            && now_tick.saturating_sub(self.next_deadline_tick) >= self.frame_period_ticks;
        if missed {
            self.deadline_misses = self.deadline_misses.wrapping_add(1);
        }
        self.frame_seq = self.frame_seq.wrapping_add(1);
        self.pace_decisions = self.pace_decisions.wrapping_add(1);
        self.next_deadline_tick = now_tick.saturating_add(self.frame_period_ticks);
        FramePaceDecision::PresentNow {
            frame_seq: self.frame_seq,
            deadline_missed: missed,
        }
    }

    /// Clip `damage` against an ordered list of upper opaque `occluders` (Z-order subtraction),
    /// writing visible dirty rectangles into `out_visible` and accounting saved pixels.
    pub fn clip_damage_against_occluders(
        &mut self,
        damage: &[DirtyRect],
        occluders: &[DirtyRect],
        out_visible: &mut [DirtyRect],
    ) -> usize {
        let mut raw_px = 0u64;
        for d in damage {
            raw_px = raw_px.saturating_add(u64::from(d.width) * u64::from(d.height));
        }
        let mut cur_buf = [DirtyRect::default(); 32];
        let mut next_buf = [DirtyRect::default(); 32];
        let mut cur_len = 0usize;
        for d in damage {
            if !d.is_empty() && cur_len < cur_buf.len() {
                cur_buf[cur_len] = *d;
                cur_len += 1;
            }
        }
        for occ in occluders {
            if occ.is_empty() || cur_len == 0 {
                continue;
            }
            let mut next_len = 0usize;
            let mut i = 0usize;
            while i < cur_len {
                let (frags, n) = OcclusionClipper::subtract_occluder(cur_buf[i], *occ);
                for f in &frags[..n] {
                    if !f.is_empty() && next_len < next_buf.len() {
                        next_buf[next_len] = *f;
                        next_len += 1;
                    }
                }
                i += 1;
            }
            cur_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
            cur_len = next_len;
        }
        let take = cur_len.min(out_visible.len());
        out_visible[..take].copy_from_slice(&cur_buf[..take]);
        let mut vis_px = 0u64;
        for v in &out_visible[..take] {
            vis_px = vis_px.saturating_add(u64::from(v.width) * u64::from(v.height));
        }
        self.occluded_pixels_saved = self
            .occluded_pixels_saved
            .saturating_add(raw_px.saturating_sub(vis_px));
        take
    }

    /// Execute the 4-stage render graph present step over any `RenderBackendPort` (GOP or VirtIO-GPU).
    // ALLOW_REASON: zero-heap bare-metal render graph passes band slices directly without heap structs.
    #[allow(clippy::too_many_arguments)]
    pub fn present_band_if_due<B: RenderBackendPort>(
        &mut self,
        now_tick: u64,
        band_y_origin: u16,
        stride_px: u16,
        pixels: &[u32],
        damage: &[DirtyRect],
        occluders: &[DirtyRect],
        backend: &mut B,
    ) -> Result<u64, KernelErrorCode> {
        let FramePaceDecision::PresentNow { frame_seq, .. } = self.evaluate_tick(now_tick) else {
            return Ok(0);
        };
        let mut visible = [DirtyRect::default(); 32];
        let n = self.clip_damage_against_occluders(damage, occluders, &mut visible);
        if n == 0 {
            return Ok(0);
        }
        let px = backend.present_dirty_rects(band_y_origin, stride_px, pixels, &visible[..n])?;
        self.frames_submitted = self.frames_submitted.saturating_add(1);
        backend.flush_frame(frame_seq)?;
        self.frames_flush_acked = self.frames_flush_acked.saturating_add(1);
        self.frames_presented = self.frames_presented.saturating_add(1);
        self.pending_commits = 0;
        self.urgent_overlay = false;
        Ok(px)
    }

    /// Record explicit 5-state commit outcome flags (`FRAME_STAGE_*`) from an external
    /// syscall/backend (`COMPD.ELF`). Dirty state (`pending_commits > 0`) is cleared ONLY when
    /// `FRAME_STAGE_PRESENTED` is set, preventing false `SleepClean` after a failed commit.
    #[inline]
    pub fn record_commit_stages(&mut self, stage_mask: u8) {
        let submitted = (stage_mask & FRAME_STAGE_SUBMITTED) != 0;
        let flush_acked = (stage_mask & FRAME_STAGE_FLUSH_ACKED) != 0;
        let presented = (stage_mask & FRAME_STAGE_PRESENTED) != 0;
        let released = (stage_mask & FRAME_STAGE_RELEASED) != 0;
        if submitted {
            self.frames_submitted = self.frames_submitted.saturating_add(1);
        }
        if !submitted || !flush_acked || !presented {
            self.failed_submits = self.failed_submits.saturating_add(1);
            self.next_deadline_tick = 0;
            if self.pending_commits == 0 {
                self.pending_commits = 1;
            }
        }
        if flush_acked {
            self.frames_flush_acked = self.frames_flush_acked.saturating_add(1);
        }
        if presented {
            self.frames_presented = self.frames_presented.saturating_add(1);
            self.pending_commits = 0;
            self.urgent_overlay = false;
        }
        if released {
            self.buffers_released = self.buffers_released.saturating_add(1);
        }
    }

    /// Clear dirty/urgent commit flags after a verified zero-write empty-damage skip
    /// without falsely inflating `frames_submitted` / `frames_presented` / `buffers_released`.
    #[inline(always)]
    pub fn clear_clean_skip(&mut self) {
        self.pending_commits = 0;
        self.urgent_overlay = false;
    }

    /// Record explicit scanout buffer release confirmation from the presentation backend.
    #[inline(always)]
    pub fn record_buffer_released(&mut self) {
        self.buffers_released = self.buffers_released.saturating_add(1);
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_commits(&self) -> u32 {
        self.pending_commits
    }

    #[inline(always)]
    #[must_use]
    pub const fn pace_decisions(&self) -> u64 {
        self.pace_decisions
    }

    #[inline(always)]
    #[must_use]
    pub const fn frames_submitted(&self) -> u64 {
        self.frames_submitted
    }

    #[inline(always)]
    #[must_use]
    pub const fn frames_flush_acked(&self) -> u64 {
        self.frames_flush_acked
    }

    #[inline(always)]
    #[must_use]
    pub const fn frames_presented(&self) -> u64 {
        self.frames_presented
    }

    #[inline(always)]
    #[must_use]
    pub const fn buffers_released(&self) -> u64 {
        self.buffers_released
    }

    #[inline(always)]
    #[must_use]
    pub const fn failed_submits(&self) -> u64 {
        self.failed_submits
    }

    #[inline(always)]
    #[must_use]
    pub const fn coalesced_commits(&self) -> u64 {
        self.coalesced_commits
    }

    #[inline(always)]
    #[must_use]
    pub const fn deadline_misses(&self) -> u64 {
        self.deadline_misses
    }

    #[inline(always)]
    #[must_use]
    pub const fn occluded_pixels_saved(&self) -> u64 {
        self.occluded_pixels_saved
    }
}
