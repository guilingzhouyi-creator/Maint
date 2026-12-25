//! Zero-heap, zero-FPU, `Q16.16` fixed-point declarative animation scheduler (`AnimationScheduler<N>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `.data == 0 B`).
//!
//! Inspired by Windows 11 DWM DirectComposition (`Independent Animation` batched at VSync commit)
//! and Fuchsia Scenic/Flatland (`FrameScheduler` with 0 wakeups while idle):
//! - Interruptible retargeting: re-submitting an opposing intent for the same `(partition, channel)`
//!   smoothly reverses from the live `current_q16` value with zero visual snap.
//! - Single-pass coalesced dirty rect: every active track advancing in one tick unions its damage
//!   into one batched `DirtyRect` handed to [`FramePacer`].
//! - Zero idle wakeups: when `active_count == 0`, [`AnimationScheduler::step_batch`] does 0 work.

use os_abi::display_abi::DirtyRect;
use os_abi::render_partition::{ANIM_Q16_ONE, AnimEasingCurve, AnimIntentKind};

use crate::frame_pacer::FramePacer;

/// 17-point exact `ease-out-cubic` lookup table (`1 - (1 - t)^3`, `t = k/16`) in `Q16.16`.
const CUBIC_OUT_LUT_Q16: [i32; 17] = [
    0, 11_536, 21_632, 30_384, 37_888, 44_240, 49_536, 53_872, 57_344, 60_048, 62_080, 63_536,
    64_512, 65_104, 65_408, 65_520, 65_536,
];

/// 17-point exact `ease-in-out-cubic` lookup table in `Q16.16`.
const CUBIC_IN_OUT_LUT_Q16: [i32; 17] = [
    0, 64, 512, 1_728, 4_096, 8_000, 13_824, 21_952, 32_768, 43_584, 51_712, 57_536, 61_440,
    63_808, 65_024, 65_472, 65_536,
];

/// 17-point critically-damped Win11-style spring response table (gentle ~3% settle, `Q16.16`).
const SPRING_DAMPED_LUT_Q16: [i32; 17] = [
    0, 9_800, 21_500, 33_400, 44_200, 53_100, 59_800, 64_200, 66_600, 67_400, 67_100, 66_400,
    65_900, 65_650, 65_560, 65_540, 65_536,
];

/// Evaluate `curve` at normalized progress `t_q16` (`0..=65536`) using zero-FPU integer interpolation.
#[inline]
#[must_use]
pub const fn eval_curve_q16(curve: AnimEasingCurve, t_q16: i32) -> i32 {
    let clamped = if t_q16 <= 0 {
        return 0;
    } else if t_q16 >= ANIM_Q16_ONE {
        return ANIM_Q16_ONE;
    } else {
        t_q16
    };
    let lut = match curve {
        AnimEasingCurve::Linear => return clamped,
        AnimEasingCurve::EaseOutCubic => &CUBIC_OUT_LUT_Q16,
        AnimEasingCurve::EaseInOutCubic => &CUBIC_IN_OUT_LUT_Q16,
        AnimEasingCurve::SpringDamped => &SPRING_DAMPED_LUT_Q16,
    };
    let seg = ((clamped as u32) >> 12) as usize;
    let frac = (clamped & 0x0FFF) as i64;
    let a = lut[seg] as i64;
    let b = lut[seg + 1] as i64;
    (a + (((b - a) * frac) >> 12)) as i32
}

/// Map opposing intents onto a single logical animation channel so mid-flight reversals retarget cleanly.
#[inline]
#[must_use]
pub const fn intent_channel(kind: AnimIntentKind) -> u8 {
    match kind {
        AnimIntentKind::None => 0,
        AnimIntentKind::TaskbarPillEnter | AnimIntentKind::TaskbarPillExit => 1,
        AnimIntentKind::QuickMenuReveal | AnimIntentKind::QuickMenuHide => 2,
        AnimIntentKind::WindowOpen | AnimIntentKind::WindowClose => 3,
        AnimIntentKind::TrustedVeilFade => 4,
    }
}

/// Canonical target value (`ANIM_Q16_ONE` for enter/open/reveal, `0` for exit/close/hide).
#[inline]
#[must_use]
pub const fn intent_target_q16(kind: AnimIntentKind) -> i32 {
    match kind {
        AnimIntentKind::TaskbarPillEnter
        | AnimIntentKind::QuickMenuReveal
        | AnimIntentKind::WindowOpen
        | AnimIntentKind::TrustedVeilFade => ANIM_Q16_ONE,
        AnimIntentKind::None
        | AnimIntentKind::TaskbarPillExit
        | AnimIntentKind::QuickMenuHide
        | AnimIntentKind::WindowClose => 0,
    }
}

/// Compact 40-byte `.bss`-safe animation track (`0` heap, `0` FPU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnimationTrack {
    pub active: bool,
    pub partition_id: u8,
    pub channel: u8,
    pub curve: AnimEasingCurve,
    pub intent: AnimIntentKind,
    pub start_tick: u64,
    pub duration_ticks: u64,
    pub from_q16: i32,
    pub to_q16: i32,
    pub current_q16: i32,
    pub damage_rect: DirtyRect,
}

impl AnimationTrack {
    pub const EMPTY: Self = Self {
        active: false,
        partition_id: 0,
        channel: 0,
        curve: AnimEasingCurve::Linear,
        intent: AnimIntentKind::None,
        start_tick: 0,
        duration_ticks: 0,
        from_q16: 0,
        to_q16: 0,
        current_q16: 0,
        damage_rect: DirtyRect::ZERO,
    };
}

/// Single-pass coalesced result produced by [`AnimationScheduler::step_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnimBatchFrame {
    pub any_advanced: bool,
    pub active_tracks: u8,
    pub active_mask: u32,
    pub coalesced_damage: DirtyRect,
}

impl AnimBatchFrame {
    pub const IDLE: Self = Self {
        any_advanced: false,
        active_tracks: 0,
        active_mask: 0,
        coalesced_damage: DirtyRect::ZERO,
    };
}

/// Runtime telemetry counters for `compositor.stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnimSchedulerStats {
    pub tracks_submitted: u64,
    pub tracks_retargeted: u64,
    pub tracks_completed: u64,
    pub batches_emitted: u64,
}

/// Fixed-capacity Ring 1 batched declarative animation engine (`0` heap, `0` FPU, `.data == 0 B`).
#[derive(Debug, Clone)]
pub struct AnimationScheduler<const N: usize = 16> {
    tracks: [AnimationTrack; N],
    stats: AnimSchedulerStats,
}

impl<const N: usize> Default for AnimationScheduler<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> AnimationScheduler<N> {
    pub const ZERO: Self = Self {
        tracks: [AnimationTrack::EMPTY; N],
        stats: AnimSchedulerStats {
            tracks_submitted: 0,
            tracks_retargeted: 0,
            tracks_completed: 0,
            batches_emitted: 0,
        },
    };

    #[inline]
    #[must_use]
    pub const fn stats(&self) -> AnimSchedulerStats {
        self.stats
    }

    /// Count currently active tracks (`0` means compositor sleeps with zero animation wakeups).
    #[must_use]
    pub fn active_count(&self) -> u8 {
        let mut n = 0u8;
        for t in &self.tracks {
            if t.active {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// Read latest `Q16.16` values for channels `1..=4` of `partition_id` in one pass.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn channel_values_4(&self, partition_id: u8) -> [u32; 4] {
        let mut out = [0u32; 4];
        for t in &self.tracks {
            if t.partition_id == partition_id
                && t.intent != AnimIntentKind::None
                && (1..=4).contains(&t.channel)
            {
                out[(t.channel - 1) as usize] = t.current_q16.clamp(0, ANIM_Q16_ONE) as u32;
            }
        }
        out
    }

    /// Read latest `Q16.16` value (`0..=65536`) for `(partition_id, channel)`, or `default_q16`.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn channel_value_q16(&self, partition_id: u8, channel: u8, default_q16: i32) -> i32 {
        for t in &self.tracks {
            if t.partition_id == partition_id
                && t.channel == channel
                && t.intent != AnimIntentKind::None
            {
                return t.current_q16.clamp(0, ANIM_Q16_ONE);
            }
        }
        default_q16
    }

    /// Submit a new animation track or smoothly retarget an existing track on the same channel.
    /// When `anim_enabled == false` (accessibility / reduced motion), snaps immediately to target.
    // ALLOW_REASON: zero-heap bare-metal track submission passes scalar parameters directly.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn submit_or_retarget(
        &mut self,
        partition_id: u8,
        intent: AnimIntentKind,
        curve: AnimEasingCurve,
        duration_ticks: u64,
        now_tick: u64,
        damage_rect: DirtyRect,
        anim_enabled: bool,
    ) -> bool {
        let channel = intent_channel(intent);
        if channel == 0 {
            return false;
        }
        let target = intent_target_q16(intent);
        let existing_idx = self.tracks.iter().position(|t| {
            t.partition_id == partition_id
                && t.channel == channel
                && t.intent != AnimIntentKind::None
        });
        let slot_idx = if let Some(idx) = existing_idx {
            idx
        } else if let Some(idx) = self.tracks.iter().position(|t| !t.active) {
            idx
        } else {
            return false;
        };

        let cur = if let Some(idx) = existing_idx {
            self.stats.tracks_retargeted = self.stats.tracks_retargeted.saturating_add(1);
            self.tracks[idx].current_q16
        } else {
            ANIM_Q16_ONE.saturating_sub(target)
        };
        let immediate = !anim_enabled || duration_ticks == 0 || cur == target;
        self.tracks[slot_idx] = AnimationTrack {
            active: !immediate,
            partition_id,
            channel,
            curve,
            intent,
            start_tick: now_tick,
            duration_ticks: duration_ticks.max(1),
            from_q16: cur,
            to_q16: target,
            current_q16: if immediate { target } else { cur },
            damage_rect,
        };
        self.stats.tracks_submitted = self.stats.tracks_submitted.saturating_add(1);
        if immediate {
            self.stats.tracks_completed = self.stats.tracks_completed.saturating_add(1);
        }
        true
    }

    /// Advance all active tracks at `now_tick` in ONE pass, coalescing all affected dirty rects
    /// and notifying [`FramePacer`] only when at least one track advanced (0 idle wakeups).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn step_batch(&mut self, now_tick: u64, pacer: &mut FramePacer) -> AnimBatchFrame {
        let mut any = false;
        let mut still_active = 0u8;
        let mut active_mask = 0u32;
        let mut damage = DirtyRect::ZERO;
        let mut has_veil = false;

        for t in &mut self.tracks {
            if !t.active {
                continue;
            }
            any = true;
            let elapsed = now_tick.saturating_sub(t.start_tick);
            if elapsed >= t.duration_ticks {
                t.current_q16 = t.to_q16;
                t.active = false;
                self.stats.tracks_completed = self.stats.tracks_completed.saturating_add(1);
            } else {
                let shift = (64 - t.duration_ticks.leading_zeros()).saturating_sub(47);
                let num = (elapsed >> shift).saturating_mul(ANIM_Q16_ONE as u64);
                let den = (t.duration_ticks >> shift).max(1);
                let t_q16 = (num / den).min(ANIM_Q16_ONE as u64) as i32;
                let eased = eval_curve_q16(t.curve, t_q16) as i64;
                let delta = (t.to_q16 as i64) - (t.from_q16 as i64);
                t.current_q16 = ((t.from_q16 as i64) + ((delta * eased) >> 16)) as i32;
                still_active = still_active.saturating_add(1);
                active_mask |= 1u32 << u32::from(t.channel & 31);
            }
            if t.intent == AnimIntentKind::TrustedVeilFade {
                has_veil = true;
            }
            if !t.damage_rect.is_empty() {
                damage = if damage.is_empty() {
                    t.damage_rect
                } else {
                    damage.union(t.damage_rect)
                };
            }
        }
        if any {
            self.stats.batches_emitted = self.stats.batches_emitted.saturating_add(1);
            pacer.mark_surface_dirty(now_tick, has_veil);
        }
        AnimBatchFrame {
            any_advanced: any,
            active_tracks: still_active,
            active_mask,
            coalesced_damage: damage,
        }
    }
}
