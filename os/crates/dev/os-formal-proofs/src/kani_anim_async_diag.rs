//! Kani symbolic proofs for `AnimationScheduler` `Q16.16` fixed-point easing (zero overflow)
//! and `PendingAsyncApprovalQueue` anti-TOCTOU version/epoch safety.

#![forbid(unsafe_code)]

use os_abi::error::KernelErrorCode;
use os_abi::render_partition::{ANIM_Q16_ONE, AnimEasingCurve};
use os_svc_compositor::animation::eval_curve_q16;
use os_svc_governance::{PendingAsyncApprovalQueue, StateObjectRef};

#[kani::proof]
#[kani::unwind(4)]
pub fn verify_q16_animation_easing_zero_overflow_and_bounded() {
    let raw_curve: u8 = kani::any();
    let t_q16: i32 = kani::any();
    let curve = AnimEasingCurve::from_u8(raw_curve);
    let y = eval_curve_q16(curve, t_q16);
    assert!(y >= 0);
    if !matches!(curve, AnimEasingCurve::SpringDamped) {
        assert!(y <= ANIM_Q16_ONE);
    } else {
        assert!(y <= 72_000);
    }
}

#[kani::proof]
#[kani::unwind(6)]
pub fn verify_async_approval_toctou_version_drift_never_approves() {
    let mut q = PendingAsyncApprovalQueue::<4>::ZERO;
    let obj_id: u64 = kani::any();
    kani::assume(obj_id > 0);
    let expected_ver: u64 = kani::any();
    let live_ver: u64 = kani::any();
    kani::assume(live_ver != expected_ver);
    let epoch: u64 = kani::any();
    kani::assume(epoch > 0);

    let anchor = StateObjectRef {
        object_id: obj_id,
        expected_version: expected_ver,
        policy_epoch: epoch,
    };
    if let Ok(id) = q.enqueue(1, 2, 16, anchor, b"op", 100, 1_000) {
        let res = q.decide(id, true, live_ver, epoch, 200);
        assert_eq!(res, Err(KernelErrorCode::ApprovalConflict));
    }
}
