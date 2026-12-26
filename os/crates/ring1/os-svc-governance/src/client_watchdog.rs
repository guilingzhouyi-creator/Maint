//! Per-client isolated O(1) Ring 1 render watchdog table (`ClientWatchdogTable<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, `.bss`-safe) with bounded 3-strike cooldown breaker.

use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};

use crate::render_watchdog::{
    RenderLivenessWatchdog, RenderWatchdogConfig, RenderWatchdogDirective, RenderWatchdogStats,
};

const WATCHDOG_CB_MAX_STRIKES: u8 = 3;
const WATCHDOG_CB_COOLDOWN_TICKS: u64 = 15_000_000_000;

#[derive(Debug, Clone)]
struct ClientWatchdogSlot {
    active: bool,
    pid: u16,
    generation: u32,
    l3_strikes: u8,
    cooldown_until_tick: u64,
    wd: RenderLivenessWatchdog,
}

impl ClientWatchdogSlot {
    const EMPTY: Self = Self {
        active: false,
        pid: 0,
        generation: 0,
        l3_strikes: 0,
        cooldown_until_tick: 0,
        wd: RenderLivenessWatchdog::ZERO,
    };
}

/// Direct slot-indexed O(1) Ring 1 per-client watchdog supervisor (`1 <= N <= 16`, `.bss`-safe).
#[derive(Debug, Clone)]
pub struct ClientWatchdogTable<const N: usize = 16> {
    cfg: RenderWatchdogConfig,
    slots: [ClientWatchdogSlot; N],
}

impl<const N: usize> Default for ClientWatchdogTable<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> ClientWatchdogTable<N> {
    pub const ZERO: Self = Self {
        cfg: RenderWatchdogConfig {
            l1_stall_ticks: 0,
            l2_stall_ticks: 0,
            l3_stall_ticks: 0,
            max_consecutive_l2: 0,
        },
        slots: [const { ClientWatchdogSlot::EMPTY }; N],
    };

    pub fn set_config(&mut self, cfg: RenderWatchdogConfig) {
        self.cfg = cfg;
    }

    fn bind_slot(
        &mut self,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        now_tick: u64,
    ) -> Option<&mut ClientWatchdogSlot> {
        let s = self.slots.get_mut(usize::from(slot_idx))?;
        if !s.active || s.pid != pid || s.generation != generation {
            s.active = true;
            s.pid = pid;
            s.generation = generation;
            s.l3_strikes = 0;
            s.cooldown_until_tick = 0;
            s.wd.reset_for_client(now_tick);
        }
        Some(s)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn reset_client_grace(&mut self, slot_idx: u16, pid: u16, generation: u32, now_tick: u64) {
        if let Some(s) = self.bind_slot(slot_idx, pid, generation, now_tick) {
            s.wd.reset_for_client(now_tick);
        }
    }

    pub fn remove_client(&mut self, slot_idx: u16) {
        if let Some(s) = self.slots.get_mut(usize::from(slot_idx)) {
            s.active = false;
            s.pid = 0;
            s.generation = 0;
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn poll_client(
        &mut self,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        hb: &StreamRenderHeartbeat,
        now_tick: u64,
    ) -> RenderWatchdogDirective {
        let cfg = self.cfg;
        let Some(s) = self.bind_slot(slot_idx, pid, generation, now_tick) else {
            return RenderWatchdogDirective {
                state: RenderWatchdogState::Healthy,
                action: RenderWatchdogAction::None,
                target_render_epoch: 1,
                stall_ticks: 0,
                pending_stream_depth: 0,
            };
        };
        let dir = s.wd.poll_heartbeat_with_cfg(&cfg, hb, now_tick);
        if dir.action == RenderWatchdogAction::RestartTerminalAndRerender {
            s.l3_strikes = s.l3_strikes.saturating_add(1);
            if s.l3_strikes >= WATCHDOG_CB_MAX_STRIKES {
                s.cooldown_until_tick = now_tick.saturating_add(WATCHDOG_CB_COOLDOWN_TICKS);
            }
        } else if dir.state == RenderWatchdogState::Healthy
            && s.l3_strikes > 0
            && now_tick >= s.cooldown_until_tick
        {
            s.l3_strikes = 0;
        }
        dir
    }

    #[must_use]
    pub fn can_auto_restart(&mut self, slot_idx: u16, now_tick: u64) -> bool {
        let Some(s) = self.slots.get_mut(usize::from(slot_idx)) else {
            return true;
        };
        if !s.active || s.l3_strikes < WATCHDOG_CB_MAX_STRIKES {
            return true;
        }
        if now_tick >= s.cooldown_until_tick {
            s.l3_strikes = WATCHDOG_CB_MAX_STRIKES - 1;
            return true;
        }
        false
    }

    #[must_use]
    pub fn worst_state(&self) -> RenderWatchdogState {
        let mut worst = RenderWatchdogState::Healthy;
        for s in &self.slots {
            if s.active && (s.wd.state() as u8) > (worst as u8) {
                worst = s.wd.state();
            }
        }
        worst
    }

    #[must_use]
    pub fn aggregate_stats(&self) -> RenderWatchdogStats {
        let mut out = RenderWatchdogStats::default();
        for s in &self.slots {
            let st = s.wd.stats();
            out.l1_throttles = out.l1_throttles.saturating_add(st.l1_throttles);
            out.l2_forced_rerenders = out
                .l2_forced_rerenders
                .saturating_add(st.l2_forced_rerenders);
            out.l3_terminal_restarts = out
                .l3_terminal_restarts
                .saturating_add(st.l3_terminal_restarts);
            out.recoveries_completed = out
                .recoveries_completed
                .saturating_add(st.recoveries_completed);
        }
        out
    }
}
