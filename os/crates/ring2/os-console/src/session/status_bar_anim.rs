//! Zero-FPU, zero-heap `Q16.16` modular assembly reveal animation for the fullscreen
//! console bottom status bar (`StatusBarAssemblyAnim`, `#![no_std]`, `.bss`-safe, 0 idle wakeups).

use os_abi::constants::CONSOLE_STATUSBAR_ANIM_MS;
use os_abi::display::render_partition::ANIM_Q16_ONE;

/// Default assembly duration in monotonic ticks (`220 ms` @ ~1 GHz baseline; fast & smooth across 1–4 GHz).
pub const DEFAULT_STATUSBAR_ANIM_TICKS: u64 = CONSOLE_STATUSBAR_ANIM_MS * 1_000_000;

/// Number of staggered telemetry modules in the refactored fullscreen bottom status bar.
pub const STATUSBAR_MODULE_COUNT: usize = 4;

/// Staggered phase start offsets in `Q16.16` (`0%`, `16.7%`, `33.3%`, `50%`).
const MODULE_DELAYS_Q16: [i32; STATUSBAR_MODULE_COUNT] = [0, 10_922, 21_845, 32_768];

/// Compact `.bss`-safe (`0 B` `.data`) animation state for fullscreen bottom status bar assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusBarAssemblyAnim {
    active: bool,
    start_tick: u64,
    duration_ticks: u64,
    progress_q16: i32,
}

impl Default for StatusBarAssemblyAnim {
    fn default() -> Self {
        Self::ZERO
    }
}

impl StatusBarAssemblyAnim {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`active == false` yields `ANIM_Q16_ONE`).
    pub const ZERO: Self = Self {
        active: false,
        start_tick: 0,
        duration_ticks: 0,
        progress_q16: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[inline(always)]
    #[must_use]
    pub const fn progress_q16(&self) -> i32 {
        if self.active {
            self.progress_q16
        } else {
            ANIM_Q16_ONE
        }
    }

    /// Start the modular assembly animation from `0 -> ANIM_Q16_ONE` over `DEFAULT_STATUSBAR_ANIM_TICKS`.
    pub fn start(&mut self, now_tick: u64) {
        self.start_with_duration(now_tick, DEFAULT_STATUSBAR_ANIM_TICKS);
    }

    /// Start with an explicit tick duration (deterministic for host contract tests).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn start_with_duration(&mut self, now_tick: u64, duration_ticks: u64) {
        if duration_ticks == 0 {
            self.complete_immediately();
            return;
        }
        self.active = true;
        self.start_tick = now_tick;
        self.duration_ticks = duration_ticks;
        self.progress_q16 = 0;
    }

    /// Immediately settle at full visibility (`0` wakeups).
    pub fn complete_immediately(&mut self) {
        self.active = false;
        self.progress_q16 = ANIM_Q16_ONE;
    }

    /// Disable animation cleanly (e.g., windowed Desktop terminal mode).
    pub fn reset_inactive(&mut self) {
        self.active = false;
        self.start_tick = 0;
        self.duration_ticks = 0;
        self.progress_q16 = ANIM_Q16_ONE;
    }

    /// Advance animation state at `now_tick`; returns `true` iff visual progress changed.
    /// Once settled (`ANIM_Q16_ONE`), flips `active = false` and returns `false` forever.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn tick(&mut self, now_tick: u64) -> bool {
        if !self.active {
            return false;
        }
        let elapsed = now_tick.saturating_sub(self.start_tick);
        let next = if elapsed >= self.duration_ticks || self.duration_ticks == 0 {
            self.active = false;
            ANIM_Q16_ONE
        } else {
            (elapsed.saturating_mul(ANIM_Q16_ONE as u64) / self.duration_ticks)
                .min(ANIM_Q16_ONE as u64) as i32
        };
        let changed = next != self.progress_q16 || !self.active;
        self.progress_q16 = next;
        changed
    }

    /// Per-module eased reveal progress (`0..=ANIM_Q16_ONE`) for module `0..4`.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn module_progress_q16(&self, module_idx: usize) -> i32 {
        if !self.active {
            return ANIM_Q16_ONE;
        }
        let idx = if module_idx < STATUSBAR_MODULE_COUNT {
            module_idx
        } else {
            STATUSBAR_MODULE_COUNT - 1
        };
        let rel = self.progress_q16 - MODULE_DELAYS_Q16[idx];
        if rel <= 0 {
            return 0;
        }
        let norm = rel << 1;
        if norm >= ANIM_Q16_ONE {
            return ANIM_Q16_ONE;
        }
        let inv = ANIM_Q16_ONE - norm;
        let sq = (((inv as i64) * (inv as i64)) >> 16) as i32;
        let cb = (((sq as i64) * (inv as i64)) >> 16) as i32;
        ANIM_Q16_ONE - cb
    }
}
