//! Ring 1 Governance Render Liveness Watchdog (`RenderLivenessWatchdog`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Runs inside Ring 1 (`SYSD.ELF`), woken periodically by Ring 0 timer preemption so a frozen or
//! flooded Ring 2 console process can NEVER lock up the screen or stall governance monitoring.
//! Inspects [`StreamRenderHeartbeat`] with zero syscalls on healthy frames and escalates cleanly:
//! - L1 (`ThrottleAndResync`): switches stream ring to non-blocking `DropOldestWithGapMarker`.
//! - L2 (`ForceFullRerender`): bumps `watchdog_requested_epoch` and triggers full viewport redraw.
//! - L3 (`RestartTerminalAndRerender`): restarts `CONSOLE.ELF` via `TerminalLifecycleAnchor` while
//!   preserving Ring 1 session state and mounts, then replays the last viewport snapshot.

use core::sync::atomic::Ordering;

use os_abi::constants::{
    SVC_WATCHDOG_DEFAULT_TSC_KHZ, SVC_WATCHDOG_L1_STALL_MS, SVC_WATCHDOG_L1_STALL_TICKS,
    SVC_WATCHDOG_L2_STALL_MS, SVC_WATCHDOG_L2_STALL_TICKS, SVC_WATCHDOG_L3_RESTART_MS,
    SVC_WATCHDOG_L3_RESTART_TICKS, SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
};
use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};

/// Tunable tick thresholds for the 3-level governance render-liveness watchdog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderWatchdogConfig {
    pub l1_stall_ticks: u64,
    pub l2_stall_ticks: u64,
    pub l3_stall_ticks: u64,
    pub max_consecutive_l2: u16,
}

impl Default for RenderWatchdogConfig {
    fn default() -> Self {
        Self::DEFAULT_INTERACTIVE
    }
}

impl RenderWatchdogConfig {
    pub const DEFAULT_INTERACTIVE: Self = Self {
        l1_stall_ticks: SVC_WATCHDOG_L1_STALL_TICKS,
        l2_stall_ticks: SVC_WATCHDOG_L2_STALL_TICKS,
        l3_stall_ticks: SVC_WATCHDOG_L3_RESTART_TICKS,
        max_consecutive_l2: SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
    };

    /// Calibrate stall thresholds to real milliseconds using measured/conservative `tsc_khz`
    /// so 4–5 GHz CPUs never falsely trip L3 after 3 seconds.
    #[must_use]
    pub const fn for_tsc_khz(tsc_khz: u64) -> Self {
        let khz = if tsc_khz == 0 {
            SVC_WATCHDOG_DEFAULT_TSC_KHZ
        } else {
            tsc_khz
        };
        Self {
            l1_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L1_STALL_MS),
            l2_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L2_STALL_MS),
            l3_stall_ticks: khz.saturating_mul(SVC_WATCHDOG_L3_RESTART_MS),
            max_consecutive_l2: SVC_WATCHDOG_MAX_CONSECUTIVE_L2,
        }
    }
}

/// Structured verdict returned by [`RenderLivenessWatchdog::poll_heartbeat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderWatchdogDirective {
    pub state: RenderWatchdogState,
    pub action: RenderWatchdogAction,
    pub target_render_epoch: u32,
    pub stall_ticks: u64,
    pub pending_stream_depth: u16,
}

/// Live watchdog health counters for `sys.status` / `gov.policy.inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RenderWatchdogStats {
    pub l1_throttles: u64,
    pub l2_forced_rerenders: u64,
    pub l3_terminal_restarts: u64,
    pub recoveries_completed: u64,
}

/// Stateful Ring 1 governance monitor detecting render stalls and commanding automatic rerender.
#[derive(Debug, Clone)]
pub struct RenderLivenessWatchdog {
    cfg: RenderWatchdogConfig,
    state: RenderWatchdogState,
    consecutive_l2: u16,
    last_observed_frame_seq: u64,
    last_progress_tick: u64,
    stats: RenderWatchdogStats,
}

impl Default for RenderLivenessWatchdog {
    fn default() -> Self {
        Self::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE)
    }
}

impl RenderLivenessWatchdog {
    pub const ZERO: Self = Self::new(RenderWatchdogConfig {
        l1_stall_ticks: 0,
        l2_stall_ticks: 0,
        l3_stall_ticks: 0,
        max_consecutive_l2: 0,
    });

    pub fn set_config(&mut self, cfg: RenderWatchdogConfig) {
        self.cfg = cfg;
    }

    #[must_use]
    pub const fn new(cfg: RenderWatchdogConfig) -> Self {
        Self {
            cfg,
            state: RenderWatchdogState::Healthy,
            consecutive_l2: 0,
            last_observed_frame_seq: 0,
            last_progress_tick: 0,
            stats: RenderWatchdogStats {
                l1_throttles: 0,
                l2_forced_rerenders: 0,
                l3_terminal_restarts: 0,
                recoveries_completed: 0,
            },
        }
    }

    #[must_use]
    pub const fn state(&self) -> RenderWatchdogState {
        self.state
    }

    #[must_use]
    pub const fn stats(&self) -> RenderWatchdogStats {
        self.stats
    }

    /// Inspect shared atomic [`StreamRenderHeartbeat`] using an external [`RenderWatchdogConfig`].
    pub fn poll_heartbeat_with_cfg(
        &mut self,
        cfg: &RenderWatchdogConfig,
        hb: &StreamRenderHeartbeat,
        now_tick: u64,
    ) -> RenderWatchdogDirective {
        let loop_tick = hb.loop_heartbeat_tick.load(Ordering::Acquire);
        let commit_tick = hb.last_commit_tick.load(Ordering::Acquire);
        let frame_seq = hb.last_committed_frame_seq.load(Ordering::Acquire);
        let cur_epoch = hb.render_epoch.load(Ordering::Acquire).max(1);
        let pending = hb.pending_stream_depth.load(Ordering::Acquire);

        if frame_seq > self.last_observed_frame_seq {
            self.last_observed_frame_seq = frame_seq;
            self.last_progress_tick = self.last_progress_tick.max(commit_tick);
        } else if self.last_progress_tick == 0 {
            self.last_progress_tick = loop_tick.max(commit_tick);
        }

        let effective_loop_tick = loop_tick.max(self.last_progress_tick);
        let loop_age = now_tick.saturating_sub(effective_loop_tick);
        let commit_age = now_tick.saturating_sub(commit_tick.max(self.last_progress_tick));
        let stalled_loop = !hb.is_idle_sleeping()
            && loop_tick > 0
            && loop_age >= cfg.l1_stall_ticks
            && (pending > 0
                || hb.requested_rerender_epoch() > cur_epoch
                || loop_age >= cfg.l2_stall_ticks);
        let stalled_stream = pending > 0 && commit_age >= cfg.l1_stall_ticks;

        if !stalled_loop && !stalled_stream {
            if self.state != RenderWatchdogState::Healthy {
                self.stats.recoveries_completed = self.stats.recoveries_completed.saturating_add(1);
            }
            self.state = RenderWatchdogState::Healthy;
            self.consecutive_l2 = 0;
            hb.stall_flags.store(0, Ordering::Release);
            return RenderWatchdogDirective {
                state: RenderWatchdogState::Healthy,
                action: RenderWatchdogAction::None,
                target_render_epoch: cur_epoch,
                stall_ticks: 0,
                pending_stream_depth: pending,
            };
        }

        let stall_ticks = if stalled_loop && stalled_stream {
            loop_age.max(commit_age)
        } else if stalled_loop {
            loop_age
        } else {
            commit_age
        };

        let base_ep = hb.requested_rerender_epoch().max(cur_epoch);
        let (state, action, target_render_epoch, flag) =
            if stall_ticks >= cfg.l3_stall_ticks || self.consecutive_l2 >= cfg.max_consecutive_l2 {
                let next_ep = base_ep.saturating_add(1);
                hb.request_rerender_epoch(next_ep);
                self.stats.l3_terminal_restarts = self.stats.l3_terminal_restarts.saturating_add(1);
                (
                    RenderWatchdogState::L3RestartRequired,
                    RenderWatchdogAction::RestartTerminalAndRerender,
                    next_ep,
                    3u16,
                )
            } else if stall_ticks >= cfg.l2_stall_ticks {
                let next_ep = base_ep.saturating_add(1);
                hb.request_rerender_epoch(next_ep);
                self.consecutive_l2 = self.consecutive_l2.saturating_add(1);
                self.stats.l2_forced_rerenders = self.stats.l2_forced_rerenders.saturating_add(1);
                (
                    RenderWatchdogState::L2RerenderForced,
                    RenderWatchdogAction::ForceFullRerender,
                    next_ep,
                    2u16,
                )
            } else {
                self.stats.l1_throttles = self.stats.l1_throttles.saturating_add(1);
                (
                    RenderWatchdogState::L1Throttled,
                    RenderWatchdogAction::ThrottleAndResync,
                    base_ep,
                    1u16,
                )
            };
        hb.stall_flags.store(flag, Ordering::Release);
        self.state = state;
        RenderWatchdogDirective {
            state,
            action,
            target_render_epoch,
            stall_ticks,
            pending_stream_depth: pending,
        }
    }

    /// Inspect shared atomic [`StreamRenderHeartbeat`] and emit a deterministic recovery directive.
    pub fn poll_heartbeat(
        &mut self,
        hb: &StreamRenderHeartbeat,
        now_tick: u64,
    ) -> RenderWatchdogDirective {
        let cfg = self.cfg;
        self.poll_heartbeat_with_cfg(&cfg, hb, now_tick)
    }

    /// Reset watchdog state cleanly when Ring 1 spawns, reaps, or switches the focused client.
    pub fn reset_for_client(&mut self, now_tick: u64) {
        self.state = RenderWatchdogState::Healthy;
        self.consecutive_l2 = 0;
        self.last_observed_frame_seq = 0;
        self.last_progress_tick = now_tick;
    }

    /// Reset escalation counters after Ring 1 successfully restarts `CONSOLE.ELF`.
    pub fn acknowledge_terminal_restart(&mut self, hb: &StreamRenderHeartbeat, now_tick: u64) {
        self.state = RenderWatchdogState::Healthy;
        self.consecutive_l2 = 0;
        self.last_progress_tick = now_tick;
        hb.pulse_loop(now_tick, 0);
        hb.stall_flags.store(0, Ordering::Release);
        self.stats.recoveries_completed = self.stats.recoveries_completed.saturating_add(1);
    }
}
