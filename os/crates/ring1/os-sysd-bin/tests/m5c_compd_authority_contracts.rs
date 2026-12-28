//! M5-C contracts for Ring 1 `SYSD` authoritative Z-order hit-testing (`T7 > T5 > T3 > T1 > T0`)
//! and generation-checked layer cleanup.

use os_abi::compositor_abi::{CompositorZTier, SurfaceLayerDesc};
use os_abi::constants::{DOMAIN_CONSOLE, UI_PIXEL_FMT_BGRX8888};
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_sysd_bin::SysdRuntimeState;

fn make_layer(
    sid: u32,
    z: CompositorZTier,
    realm: ProcessRealm,
    rect: DirtyRect,
) -> SurfaceLayerDesc {
    SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: z as u8,
        visible: 1,
        surface_id: sid,
        owner_domain_id: u32::from(DOMAIN_CONSOLE),
        clip_rect: rect,
        shm_va_or_phys: 0x2000,
        width: u32::from(rect.width),
        height: u32::from(rect.height),
        stride_pixels: u32::from(rect.width),
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: 0,
        generation: 1,
        sub_order: 0,
        owner_realm: realm as u8,
        reserved0: 0,
        crc32c: 0,
    }
    .seal()
}

#[test]
fn sysd_hit_test_pointer_topmost_enforces_strict_z_tier_and_modal_exclusivity() {
    let mut st = Box::new(SysdRuntimeState::new());
    let bg = DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    };
    let app = DirtyRect {
        x: 128,
        y: 72,
        width: 1024,
        height: 536,
    };
    let bar = DirtyRect {
        x: 0,
        y: 680,
        width: 1280,
        height: 40,
    };
    let popup = DirtyRect {
        x: 8,
        y: 546,
        width: 240,
        height: 126,
    };
    assert!(
        st.compositor
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(
                &make_layer(
                    1,
                    CompositorZTier::DesktopBackdrop,
                    ProcessRealm::UserSession,
                    bg
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );
    assert!(
        st.compositor
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(
                &make_layer(
                    2,
                    CompositorZTier::AppNormalWindow,
                    ProcessRealm::UserApplication,
                    app
                ),
                3,
                5,
                true,
            )
            .is_ok()
    );
    assert!(
        st.compositor
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(
                &make_layer(
                    101,
                    CompositorZTier::SystemBarDock,
                    ProcessRealm::UserSession,
                    bar
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );
    assert!(
        st.compositor
            .scene_mut()
            .upsert_layer_for_pid_gen_ref(
                &make_layer(
                    201,
                    CompositorZTier::SystemPopup,
                    ProcessRealm::UserSession,
                    popup
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );

    // Overlap corner (150, 560) MUST hit SystemPopup (Tier 5), outranking AppNormalWindow (Tier 1).
    let Some(h_pop) = st.hit_test_pointer_topmost(150, 560) else {
        unreachable!("hit popup");
    };
    assert_eq!(h_pop.z_tier, CompositorZTier::SystemPopup);
    assert_eq!(h_pop.owner_pid, 2);

    // Bottom dock (640, 700) MUST hit SystemBarDock (Tier 3).
    let Some(h_bar) = st.hit_test_pointer_topmost(640, 700) else {
        unreachable!("hit bar");
    };
    assert_eq!(h_bar.z_tier, CompositorZTier::SystemBarDock);

    // Non-overlapped terminal region (500, 300) MUST hit AppNormalWindow (Tier 1) with local coords.
    let Some(h_app) = st.hit_test_pointer_topmost(500, 300) else {
        unreachable!("hit app");
    };
    assert_eq!(h_app.z_tier, CompositorZTier::AppNormalWindow);
    assert_eq!(h_app.owner_pid, 3);
    assert_eq!(h_app.owner_gen, 5);
    assert_eq!((h_app.local_x, h_app.local_y), (500 - 128, 300 - 72));

    // Active T2 modal MUST intercept even SystemPopup coordinates at Tier 7.
    st.pending_modal.active = true;
    let Some(h_t7) = st.hit_test_pointer_topmost(150, 560) else {
        unreachable!("hit modal");
    };
    assert_eq!(h_t7.z_tier, CompositorZTier::TrustedApprovalModal);
    st.pending_modal.active = false;

    // Generation-checked removal protects live gen=5 from stale gen=4 removal.
    assert!(
        st.compositor
            .scene_mut()
            .remove_layers_by_pid_gen(3, 4)
            .is_none()
    );
    assert!(
        st.compositor
            .scene_mut()
            .remove_layers_by_pid_gen(3, 5)
            .is_some()
    );
    assert_eq!(
        st.hit_test_pointer_topmost(500, 300).map(|h| h.z_tier),
        Some(CompositorZTier::DesktopBackdrop)
    );
}
