//! Contract tests for isolated Ring 1 Compositor & Animation Daemon (`os-compd-bin`).

use os_abi::compositor_abi::{
    CompositorLayerKind, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLayerDesc, SurfaceLease,
};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
use os_abi::display_abi::DirtyRect;
use os_abi::render_partition::{AnimEasingCurve, AnimIntentKind};
use os_compd_bin::CompositorDaemonService;

#[test]
fn compd_service_manages_layers_leases_modal_exclusivity_and_animations() {
    let mut svc = Box::new(CompositorDaemonService::ZERO);
    svc.init_zeroed();

    let rect = DirtyRect {
        x: 100,
        y: 80,
        width: 800,
        height: 480,
    };
    let layer = SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorLayerKind::Layer0ClientFullscreen as u8,
        visible: 1,
        surface_id: 2,
        owner_domain_id: 13,
        clip_rect: rect,
        shm_va_or_phys: 0x0010_0000,
        width: 800,
        height: 480,
        stride_pixels: 800,
        pixel_format: UI_PIXEL_FMT_BGRX8888,
        flags: 0,
        generation: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(svc.register_client_layer(layer, 16, 3, true, 16).is_ok());
    assert!(svc.submit_animation(
        3,
        AnimIntentKind::WindowOpen,
        AnimEasingCurve::EaseOutCubic,
        200_000_000,
        100,
        rect,
        true
    ));

    let mut leases = [SurfaceLease::EMPTY; SURFACE_LEASE_SYNC_MAX_SLOTS];
    assert!(svc.export_leases(&mut leases) >= 1);

    let epoch = svc.set_trusted_modal_exclusive(true, rect);
    assert!(epoch >= 1);
    let _ = svc.step_tick(150);
    let d1 = svc.health_digest();
    assert_eq!(d1.active_layers, 1);
    assert_eq!(d1.modal_exclusive, 1);
    assert_eq!(d1.service_ticks, 1);

    let (exposed, pages) = svc.remove_client_by_pid(16);
    assert!(exposed.is_some());
    assert_eq!(pages, 16);
    assert_eq!(svc.health_digest().active_layers, 0);
}
