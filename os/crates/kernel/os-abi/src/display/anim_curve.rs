//! Shared zero-FPU `Q16.16` fixed-point animation easing curves (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Single source of truth reused by Ring 1 `os-svc-compositor::AnimationScheduler` and Ring 2
//! `os-console::StatusBarAssemblyAnim` (zero duplicate LUTs, zero heap, zero floating point).

use crate::display::render_partition::{ANIM_Q16_ONE, AnimEasingCurve};

/// 17-point exact `ease-out-cubic` LUT (`1 - (1 - t)^3`, `t = k/16`) in `Q16.16`.
const CUBIC_OUT_LUT_Q16: [i32; 17] = [
    0, 11_536, 21_632, 30_384, 37_888, 44_240, 49_536, 53_872, 57_344, 60_048, 62_080, 63_536,
    64_512, 65_104, 65_408, 65_520, 65_536,
];

/// 17-point exact `ease-in-out-cubic` LUT in `Q16.16`.
const CUBIC_IN_OUT_LUT_Q16: [i32; 17] = [
    0, 64, 512, 1_728, 4_096, 8_000, 13_824, 21_952, 32_768, 43_584, 51_712, 57_536, 61_440,
    63_808, 65_024, 65_472, 65_536,
];

/// 17-point critically-damped Win11-style spring response table (gentle ~3% settle, `Q16.16`).
const SPRING_DAMPED_LUT_Q16: [i32; 17] = [
    0, 9_800, 21_500, 33_400, 44_200, 53_100, 59_800, 64_200, 66_600, 67_400, 67_100, 66_400,
    65_900, 65_650, 65_560, 65_540, 65_536,
];

/// Evaluate `curve` at normalized progress `t_q16` (`0..=ANIM_Q16_ONE`) with zero FPU.
#[cfg_attr(target_os = "none", inline(never))]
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

/// Evaluate a staggered sub-phase progress in `Q16.16` for modular assembly animations.
/// `delay_q16` is the start offset (`0..ANIM_Q16_ONE`), `span_q16` is the active duration (`> 0`).
#[inline]
#[must_use]
pub const fn eval_staggered_phase_q16(
    curve: AnimEasingCurve,
    global_t_q16: i32,
    delay_q16: i32,
    span_q16: i32,
) -> i32 {
    if global_t_q16 <= delay_q16 || span_q16 <= 0 {
        return 0;
    }
    let rel = global_t_q16.saturating_sub(delay_q16);
    if rel >= span_q16 {
        return ANIM_Q16_ONE;
    }
    let local_t = (((rel as i64) << 16) / (span_q16 as i64)) as i32;
    eval_curve_q16(curve, local_t)
}
