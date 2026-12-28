//! M5-A strict 9-level compositor Z-order hierarchy, realm least-privilege, disjoint multi-lease
//! export, conservative occluder overflow, and SSOT `hit_test_topmost` contract tests.

#![forbid(unsafe_code)]

use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SURFACE_LEASE_MAX_OCCLUDERS, SurfaceLayerDesc,
    SurfaceLease, clip_rect_against_lease,
};
use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV, UI_PIXEL_FMT_BGRX8888};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::{CompositorPartitionPort, ExposedPartitionDamage};
use os_svc_compositor::{CompositorPartitionTable, LayerScene, OcclusionClipper, PartitionKind};

fn make_tiered_layer(
    sid: u32,
    dom: u32,
    z: CompositorZTier,
    sub_order: u8,
    realm: ProcessRealm,
    rect: DirtyRect,
    flags: u16,
) -> SurfaceLayerDesc {
    SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: z as u8,
        visible: 1,
        surface_id: sid,
        owner_domain_id: dom,
        clip_rect: rect,
        shm_va_or_phys: 0x1000,
        width: u32::from(rect.width),
        height: u32::from(rect.height),
        stride_pixels: u32::from(rect.width),
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags,
        generation: 1,
        sub_order,
        owner_realm: realm as u8,
        reserved0: 0,
        crc32c: 0,
    }
    .seal()
}

#[test]
fn system_popup_and_bar_strictly_outrank_app_window_with_disjoint_leases() {
    let lay = DisplayScaleMetrics::new(1280, 720).compute_layout(true);
    let overlap = OcclusionClipper::intersect(lay.console_window_rect, lay.quick_menu_rect);
    assert!(
        !overlap.is_empty(),
        "720p windowed terminal and bottom-left system popup must overlap for Fig. 2 regression"
    );

    let mut scene = LayerScene::<12>::new();
    let toast_rect = DirtyRect {
        x: 200,
        y: 620,
        width: 240,
        height: 48,
    };

    // Desktop (PID 2, gen 1) owns Backdrop(0), SystemBarDock(3), SystemOverlayNotification(4), SystemPopup(5).
    assert!(
        scene
            .upsert_layer_for_pid_gen(
                make_tiered_layer(
                    1,
                    u32::from(DOMAIN_CONSOLE),
                    CompositorZTier::DesktopBackdrop,
                    0,
                    ProcessRealm::UserSession,
                    lay.canvas_rect,
                    SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );
    assert!(
        scene
            .upsert_layer_for_pid_gen(
                make_tiered_layer(
                    101,
                    u32::from(DOMAIN_CONSOLE),
                    CompositorZTier::SystemBarDock,
                    0,
                    ProcessRealm::UserSession,
                    lay.bottom_bar_rect,
                    0,
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );
    assert!(
        scene
            .upsert_layer_for_pid_gen(
                make_tiered_layer(
                    102,
                    u32::from(DOMAIN_CONSOLE),
                    CompositorZTier::SystemOverlayNotification,
                    0,
                    ProcessRealm::UserSession,
                    toast_rect,
                    0,
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );
    assert!(
        scene
            .upsert_layer_for_pid_gen(
                make_tiered_layer(
                    103,
                    u32::from(DOMAIN_CONSOLE),
                    CompositorZTier::SystemPopup,
                    0,
                    ProcessRealm::UserSession,
                    lay.quick_menu_rect,
                    0,
                ),
                2,
                1,
                false,
            )
            .is_ok()
    );

    // Windowed GateOS Terminal (PID 16, gen 2) sits at AppNormalWindow(1).
    assert!(
        scene
            .upsert_layer_for_pid_gen(
                make_tiered_layer(
                    2,
                    u32::from(DOMAIN_CONSOLE),
                    CompositorZTier::AppNormalWindow,
                    0,
                    ProcessRealm::UserApplication,
                    lay.console_window_rect,
                    0,
                ),
                16,
                2,
                true,
            )
            .is_ok()
    );

    // Export leases and verify strict Z-order occlusion invariants.
    let mut leases = [SurfaceLease::EMPTY; 8];
    let n = scene.export_surface_leases(&mut leases);
    assert_eq!(n, 5);

    let find = |sid: u32| leases[..n].iter().find(|l| l.surface_id == sid).copied();
    let (Some(l_bg), Some(l_app), Some(l_bar), Some(l_toast), Some(l_popup)) =
        (find(1), find(2), find(101), find(102), find(103))
    else {
        assert_eq!(0, 1, "all 5 surface leases must be exported");
        return;
    };

    // SystemPopup(5) has 0 occluders; SystemBarDock(3) is NOT occluded by AppNormalWindow(1).
    assert_eq!(l_popup.occluder_count, 0);
    assert_eq!(l_bar.occluder_count, 0);
    // SystemOverlayNotification(4) is occluded by SystemPopup(5) where they intersect, never by App(1).
    assert_eq!(l_toast.occluder_count, 1);
    assert_eq!(
        l_toast.occluders[0],
        OcclusionClipper::intersect(toast_rect, lay.quick_menu_rect)
    );
    // AppNormalWindow(1) is clipped against SystemPopup(5) overlap so terminal repaints 0-bleed!
    let mut app_strips = [DirtyRect::ZERO; 8];
    let an = clip_rect_against_lease(&l_app, 1280, 720, lay.console_window_rect, &mut app_strips);
    assert!(an > 0);
    for s in app_strips.iter().take(an) {
        assert!(OcclusionClipper::intersect(*s, lay.quick_menu_rect).is_empty());
        assert!(OcclusionClipper::intersect(*s, lay.bottom_bar_rect).is_empty());
    }
    // Backdrop(0) is disjoint from App(1), Bar(3), Toast(4), and Popup(5).
    let mut bg_strips = [DirtyRect::ZERO; 16];
    let bn = clip_rect_against_lease(&l_bg, 1280, 720, lay.canvas_rect, &mut bg_strips);
    for s in bg_strips.iter().take(bn) {
        assert!(OcclusionClipper::intersect(*s, lay.quick_menu_rect).is_empty());
        assert!(OcclusionClipper::intersect(*s, lay.console_window_rect).is_empty());
        assert!(OcclusionClipper::intersect(*s, lay.bottom_bar_rect).is_empty());
    }

    // SSOT hit_test_topmost checks across every priority boundary.
    let Some(hit_overlap) = scene.hit_test_topmost(overlap.x + 4, overlap.y + 4) else {
        assert_eq!(0, 1, "overlap hit");
        return;
    };
    assert_eq!(hit_overlap.z_tier, CompositorZTier::SystemPopup);
    assert_eq!(hit_overlap.surface_id, 103);
    assert_eq!(hit_overlap.owner_pid, 2);

    let Some(hit_toast_overlap) = scene.hit_test_topmost(210, 630) else {
        assert_eq!(0, 1, "popup over toast");
        return;
    };
    assert_eq!(hit_toast_overlap.z_tier, CompositorZTier::SystemPopup);

    let Some(hit_toast_only) = scene.hit_test_topmost(320, 630) else {
        assert_eq!(0, 1, "toast only");
        return;
    };
    assert_eq!(
        hit_toast_only.z_tier,
        CompositorZTier::SystemOverlayNotification
    );

    let Some(hit_bar) = scene.hit_test_topmost(640, lay.bottom_bar_rect.y + 10) else {
        assert_eq!(0, 1, "bar hit");
        return;
    };
    assert_eq!(hit_bar.z_tier, CompositorZTier::SystemBarDock);

    let Some(hit_app) = scene.hit_test_topmost(500, 200) else {
        assert_eq!(0, 1, "app hit");
        return;
    };
    assert_eq!(hit_app.z_tier, CompositorZTier::AppNormalWindow);
    assert_eq!(hit_app.owner_pid, 16);
    assert_eq!(hit_app.owner_gen, 2);
}

#[test]
fn realm_least_privilege_blocks_system_and_trusted_escalation_and_overflow_is_fail_closed() {
    let mut scene = LayerScene::<12>::new();
    let r = DirtyRect {
        x: 20,
        y: 20,
        width: 200,
        height: 100,
    };

    // UserApplication cannot claim SystemBarDock(3), SystemPopup(5), or TrustedApprovalModal(7).
    for forbidden in [
        CompositorZTier::DesktopBackdrop,
        CompositorZTier::SystemBarDock,
        CompositorZTier::SystemOverlayNotification,
        CompositorZTier::SystemPopup,
        CompositorZTier::SystemCursorPlane,
        CompositorZTier::TrustedApprovalModal,
        CompositorZTier::TrustedLockRescue,
    ] {
        let desc = make_tiered_layer(
            50 + u32::from(forbidden as u8),
            u32::from(DOMAIN_CONSOLE),
            forbidden,
            0,
            ProcessRealm::UserApplication,
            r,
            SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        );
        assert_eq!(
            scene.upsert_layer(desc),
            Err(KernelErrorCode::PermissionDenied),
            "UserApplication must not own {forbidden:?}"
        );
    }

    // UserSession cannot claim TrustedApprovalModal(7) or TrustedLockRescue(8).
    for trusted in [
        CompositorZTier::TrustedApprovalModal,
        CompositorZTier::TrustedLockRescue,
    ] {
        let desc = make_tiered_layer(
            80 + u32::from(trusted as u8),
            u32::from(DOMAIN_CONSOLE),
            trusted,
            0,
            ProcessRealm::UserSession,
            r,
            SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        );
        assert_eq!(
            scene.upsert_layer(desc),
            Err(KernelErrorCode::PermissionDenied)
        );
    }

    // GovernanceControl with capability bit succeeds for TrustedApprovalModal(7) & TrustedLockRescue(8).
    let t7 = make_tiered_layer(
        200,
        u32::from(DOMAIN_GOV),
        CompositorZTier::TrustedApprovalModal,
        0,
        ProcessRealm::GovernanceControl,
        r,
        SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
    );
    let t8 = make_tiered_layer(
        201,
        u32::from(DOMAIN_GOV),
        CompositorZTier::TrustedLockRescue,
        0,
        ProcessRealm::GovernanceControl,
        r,
        SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
    );
    assert!(scene.upsert_layer(t7).is_ok());
    assert!(scene.upsert_layer(t8).is_ok());
    assert_eq!(
        scene.hit_test_topmost(40, 40).map(|h| h.z_tier),
        Some(CompositorZTier::TrustedLockRescue)
    );

    // Conservative overflow: pushing > SURFACE_LEASE_MAX_OCCLUDERS unions into last slot cleanly.
    let mut lease = SurfaceLease {
        surface_id: 1,
        owner_gen: 7,
        owner_pid: 16,
        z_tier: CompositorZTier::AppNormalWindow as u8,
        occluder_count: 0,
        active: os_abi::compositor_abi::SURFACE_LEASE_FLAG_ACTIVE,
        sub_order: 0,
        reserved0: 0,
        clip_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 800,
            height: 600,
        },
        occluders: [DirtyRect::ZERO; SURFACE_LEASE_MAX_OCCLUDERS],
    };
    assert!(lease.matches_owner(16, 7));
    assert!(!lease.matches_owner(16, 8));
    for i in 0..(SURFACE_LEASE_MAX_OCCLUDERS + 3) {
        let occ = DirtyRect {
            x: (i as u16) * 20,
            y: 10,
            width: 12,
            height: 12,
        };
        assert!(lease.push_occluder(occ));
    }
    assert_eq!(
        usize::from(lease.occluder_count),
        SURFACE_LEASE_MAX_OCCLUDERS
    );
    let mut strips = [DirtyRect::ZERO; 16];
    let last_occ = DirtyRect {
        x: ((SURFACE_LEASE_MAX_OCCLUDERS + 2) as u16) * 20,
        y: 10,
        width: 12,
        height: 12,
    };
    let sn = clip_rect_against_lease(&lease, 800, 600, last_occ, &mut strips);
    assert_eq!(
        sn, 0,
        "overflowed occluder must still be clipped fail-closed"
    );

    // Partition expose damage when SystemPopup(5) closes exposes AppWindow(1) and DesktopBackdrop(0).
    let mut ptab = CompositorPartitionTable::<12>::ZERO;
    let lay = DisplayScaleMetrics::new(1280, 720).compute_layout(true);
    assert!(
        ptab.upsert_partition(PartitionKind::DesktopBackdrop, 2, 1, lay.canvas_rect, 128)
            .is_ok()
    );
    assert!(
        ptab.upsert_partition(PartitionKind::AppWindow, 16, 3, lay.console_window_rect, 64)
            .is_ok()
    );
    assert!(
        ptab.upsert_partition(PartitionKind::SystemPopup, 2, 1, lay.quick_menu_rect, 0)
            .is_ok()
    );
    let Some(vacated) = ptab.remove_partition_by_pid_kind(2, PartitionKind::SystemPopup) else {
        assert_eq!(0, 1, "vacated popup rect");
        return;
    };
    let mut exposed = [ExposedPartitionDamage::ZERO; 8];
    let en = ptab.compute_expose_damage_on_removal(
        vacated,
        CompositorZTier::SystemPopup as u8,
        &mut exposed,
    );
    assert_eq!(en, 2);
    assert!(exposed[..en].iter().any(|e| e.owner_pid == 16
        && e.exposed_rect
            == OcclusionClipper::intersect(lay.console_window_rect, lay.quick_menu_rect)));
}
