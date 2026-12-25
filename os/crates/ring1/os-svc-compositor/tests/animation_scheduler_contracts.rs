//! Contract tests for Ring 1 zero-heap `Q16.16` `AnimationScheduler<16>` & `ClientAnimStateSlot`.

use os_abi::display_abi::DirtyRect;
use os_abi::render_partition::{
    ANIM_Q16_ONE, AnimEasingCurve, AnimIntentKind, ClientAnimStateSlot,
};
use os_svc_compositor::animation::{
    AnimBatchFrame, AnimationScheduler, eval_curve_q16, intent_channel,
};
use os_svc_compositor::{FramePaceDecision, FramePacer};

#[test]
fn idle_scheduler_emits_zero_wakeups_and_sleeps_clean() {
    let mut anim = AnimationScheduler::<16>::ZERO;
    let mut pacer = FramePacer::new(16_667);
    let batch = anim.step_batch(100_000, &mut pacer);
    assert_eq!(batch, AnimBatchFrame::IDLE);
    assert_eq!(pacer.evaluate_tick(100_000), FramePaceDecision::SleepClean);
}

#[test]
fn cubic_and_spring_curves_converge_monotonically_without_overflow() {
    for curve in [
        AnimEasingCurve::Linear,
        AnimEasingCurve::EaseOutCubic,
        AnimEasingCurve::EaseInOutCubic,
        AnimEasingCurve::SpringDamped,
    ] {
        assert_eq!(eval_curve_q16(curve, 0), 0);
        assert_eq!(eval_curve_q16(curve, ANIM_Q16_ONE), ANIM_Q16_ONE);
        let mid = eval_curve_q16(curve, ANIM_Q16_ONE / 2);
        assert!(mid > 0 && mid <= 72_000);
    }
}

#[test]
fn interruptible_retargeting_and_single_pass_coalescing() {
    let mut anim = AnimationScheduler::<16>::ZERO;
    let mut pacer = FramePacer::new(100);
    let menu_r = DirtyRect {
        x: 700,
        y: 800,
        width: 240,
        height: 200,
    };
    let bar_r = DirtyRect {
        x: 0,
        y: 1036,
        width: 1920,
        height: 44,
    };
    assert!(anim.submit_or_retarget(
        1,
        AnimIntentKind::QuickMenuReveal,
        AnimEasingCurve::EaseOutCubic,
        1000,
        10_000,
        menu_r,
        true,
    ));
    assert!(anim.submit_or_retarget(
        1,
        AnimIntentKind::TaskbarPillEnter,
        AnimEasingCurve::SpringDamped,
        1000,
        10_000,
        bar_r,
        true,
    ));
    let f1 = anim.step_batch(10_500, &mut pacer);
    assert!(f1.any_advanced);
    assert_eq!(f1.active_tracks, 2);
    assert_eq!(f1.coalesced_damage, menu_r.union(bar_r));
    let mid_menu = anim.channel_value_q16(1, intent_channel(AnimIntentKind::QuickMenuReveal), 0);
    assert!(mid_menu > ANIM_Q16_ONE / 2 && mid_menu < ANIM_Q16_ONE);

    // Interrupt mid-flight: QuickMenuHide smoothly retargets from `mid_menu` -> 0.
    assert!(anim.submit_or_retarget(
        1,
        AnimIntentKind::QuickMenuHide,
        AnimEasingCurve::EaseOutCubic,
        1000,
        10_500,
        menu_r,
        true,
    ));
    assert_eq!(anim.stats().tracks_retargeted, 1);
    let f2 = anim.step_batch(11_000, &mut pacer);
    assert!(f2.any_advanced);
    let retreating = anim.channel_value_q16(1, intent_channel(AnimIntentKind::QuickMenuHide), 0);
    assert!(retreating < mid_menu && retreating > 0);

    // Complete cleanly to exact terminal values.
    let f3 = anim.step_batch(12_000, &mut pacer);
    assert!(f3.any_advanced);
    assert_eq!(f3.active_tracks, 0);
    assert_eq!(
        anim.channel_value_q16(1, intent_channel(AnimIntentKind::QuickMenuHide), 99),
        0
    );
    assert_eq!(
        anim.channel_value_q16(1, intent_channel(AnimIntentKind::TaskbarPillEnter), 0),
        ANIM_Q16_ONE
    );
}

#[test]
fn reduced_motion_mode_snaps_instantly_and_anim_slot_roundtrips() {
    let mut anim = AnimationScheduler::<8>::ZERO;
    let mut pacer = FramePacer::new(100);
    assert!(anim.submit_or_retarget(
        1,
        AnimIntentKind::QuickMenuReveal,
        AnimEasingCurve::EaseOutCubic,
        1000,
        500,
        DirtyRect::ZERO,
        false,
    ));
    assert_eq!(anim.active_count(), 0);
    assert_eq!(
        anim.channel_value_q16(1, intent_channel(AnimIntentKind::QuickMenuReveal), 0),
        ANIM_Q16_ONE
    );
    assert_eq!(anim.step_batch(600, &mut pacer), AnimBatchFrame::IDLE);

    let slot = ClientAnimStateSlot::new_zeroed();
    assert!(slot.poll_intent().is_none());
    slot.submit_intent(
        AnimIntentKind::TaskbarPillExit,
        AnimEasingCurve::EaseOutCubic,
        140,
    );
    assert_eq!(
        slot.poll_intent(),
        Some((
            AnimIntentKind::TaskbarPillExit,
            AnimEasingCurve::EaseOutCubic,
            140
        ))
    );
    assert!(slot.poll_intent().is_none());
    slot.publish_progress(0b10, 32_768, 0, 65_536, 0);
    let prog = slot.read_progress();
    assert_eq!(prog.anim_epoch, 1);
    assert_eq!(prog.pill_q16, 32_768);
    assert_eq!(prog.window_q16, 65_536);
}
