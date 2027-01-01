//! Contract tests for M9-B Smithay-inspired `OutputDamageTracker` (Buffer-Age historical
//! damage union + top-down opaque layer occlusion culling + bounded coalescing).

use os_abi::display_abi::DirtyRect;
use os_svc_compositor::OutputDamageTracker;

#[test]
fn output_damage_tracker_honors_buffer_age_history_and_opaque_occlusion_culling() {
    let mut tr: OutputDamageTracker<4, 8> = OutputDamageTracker::new(1920, 1080);

    // Frame 1 with buffer_age=0 (uninitialized swapchain) MUST return full output rect.
    let r1 = DirtyRect {
        x: 10,
        y: 20,
        width: 100,
        height: 40,
    };
    let d1 = tr.plan_damage(0, &[r1], &[]);
    assert_eq!(
        d1.as_slice(),
        &[DirtyRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080
        }]
    );
    assert_eq!(tr.full_resets(), 1);

    // Frame 2 with buffer_age=2 (double-buffered ping-pong) returns union of Frame 2 + Frame 1!
    let r2 = DirtyRect {
        x: 400,
        y: 500,
        width: 80,
        height: 60,
    };
    let d2 = tr.plan_damage(2, &[r2], &[]);
    assert_eq!(d2.len(), 2);
    assert!(d2.as_slice().contains(&r1));
    assert!(d2.as_slice().contains(&r2));

    // Frame 3 with opaque occluder covering r3 completely culls current damage (`buffer_age=1`).
    let r3 = DirtyRect {
        x: 200,
        y: 200,
        width: 120,
        height: 80,
    };
    let occ = DirtyRect {
        x: 180,
        y: 180,
        width: 200,
        height: 200,
    };
    let d3 = tr.plan_damage(1, &[r3], &[occ]);
    assert!(d3.is_empty());
    assert_eq!(tr.rects_culled(), 1);

    // Output resize resets history -> next buffer_age=2 falls back safely to full output repaint.
    tr.set_output_size(2560, 1600);
    let d4 = tr.plan_damage(2, &[r1], &[]);
    assert_eq!(
        d4.as_slice(),
        &[DirtyRect {
            x: 0,
            y: 0,
            width: 2560,
            height: 1600
        }]
    );
    assert_eq!(tr.full_resets(), 2);

    // Argus exact-once omit_repair removes newly covered historical repair rect cleanly.
    let mut tr2: OutputDamageTracker<4, 8> = OutputDamageTracker::new(1280, 720);
    let _ = tr2.plan_damage(0, &[r1], &[]);
    let _ = tr2.plan_damage(1, &[r2], &[]);
    let culled = tr2.omit_repair(r2);
    assert!(culled >= 1);
    let d_after = tr2.plan_damage(2, &[], &[]);
    assert!(
        d_after.is_empty(),
        "omitted historical rect should not be re-repaired: {:?}",
        d_after.as_slice()
    );
}
