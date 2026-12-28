//! Wave D2 compositor contracts: real per-PID `SurfaceLease` export, Layer 0/1/2 occluder
//! subtraction, `WINDOW_LOCAL` flags, and `remove_layers_by_pid` exposed-damage zero-ghosting.

use os_abi::compositor_abi::{
    CompositorZTier, SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SURFACE_LEASE_FLAG_WINDOW_LOCAL, SurfaceLayerDesc,
    SurfaceLease,
};
use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV, UI_PIXEL_FMT_BGRX8888};
use os_abi::display_abi::DirtyRect;
use os_abi::display_scale::DisplayScaleMetrics;
use os_svc_compositor::LayerScene;

fn make_layer(
    id: u32,
    dom: u32,
    z: CompositorZTier,
    rect: DirtyRect,
    flags: u16,
) -> SurfaceLayerDesc {
    SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: z as u8,
        visible: 1,
        surface_id: id,
        owner_domain_id: dom,
        clip_rect: rect,
        shm_va_or_phys: 0x1000,
        width: u32::from(rect.width),
        height: u32::from(rect.height),
        stride_pixels: u32::from(rect.width),
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags,
        generation: 1,
        sub_order: 0,
        owner_realm: 0,
        reserved0: 0,
        crc32c: 0,
    }
    .seal()
}

#[test]
fn desktop_layer0_occluded_by_windowed_console_layer1_and_exposed_on_close() {
    let lay = DisplayScaleMetrics::new(1920, 1080).compute_layout(true);
    let mut scene: LayerScene<8> = LayerScene::new();

    let desk = make_layer(
        1,
        u32::from(DOMAIN_CONSOLE),
        CompositorZTier::DesktopBackdrop,
        lay.canvas_rect,
        SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    );
    let con = make_layer(
        2,
        u32::from(DOMAIN_CONSOLE),
        CompositorZTier::AppNormalWindow,
        lay.console_window_rect,
        0,
    );
    assert!(scene.upsert_layer_for_pid(desk, 2, false).is_ok());
    assert!(scene.upsert_layer_for_pid(con, 16, true).is_ok());

    let mut leases = [SurfaceLease::EMPTY; 4];
    let n = scene.export_surface_leases(&mut leases);
    assert_eq!(n, 2);

    let Some(desk_lease) = leases[..n].iter().find(|l| l.owner_pid == 2) else {
        assert_eq!(0, 1, "desktop lease");
        return;
    };
    let Some(con_lease) = leases[..n].iter().find(|l| l.owner_pid == 16) else {
        assert_eq!(0, 1, "console lease");
        return;
    };
    assert!(!desk_lease.is_window_local());
    assert!(con_lease.is_window_local());
    assert_eq!(desk_lease.occluder_count, 1);
    assert_eq!(desk_lease.occluders[0], lay.console_window_rect);
    assert_eq!(con_lease.occluder_count, 0);

    // Layer 2 Trusted Approval occludes BOTH Desktop and Console
    let modal_rect = DirtyRect {
        x: 700,
        y: 400,
        width: 520,
        height: 112,
    };
    let modal = make_layer(
        99,
        u32::from(DOMAIN_GOV),
        CompositorZTier::TrustedApprovalModal,
        modal_rect,
        SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
    );
    assert!(scene.upsert_layer(modal).is_ok());
    let n2 = scene.export_surface_leases(&mut leases);
    assert_eq!(n2, 2);
    let Some(con_lease2) = leases[..n2].iter().find(|l| l.owner_pid == 16) else {
        assert_eq!(0, 1, "console lease 2");
        return;
    };
    assert_eq!(con_lease2.occluder_count, 1);
    assert_eq!(con_lease2.occluders[0], modal_rect);

    // Console (PID 16) closes -> exact exposed rect returned, lease vanished, Desktop intact!
    let exposed = scene.remove_layers_by_pid(16);
    assert_eq!(exposed, Some(lay.console_window_rect));
    assert_eq!(scene.remove_layers_by_pid(16), None);
    let n3 = scene.export_surface_leases(&mut leases);
    assert_eq!(n3, 1);
    assert_eq!(leases[0].owner_pid, 2);
    assert_eq!(leases[0].active & SURFACE_LEASE_FLAG_WINDOW_LOCAL, 0);
}
