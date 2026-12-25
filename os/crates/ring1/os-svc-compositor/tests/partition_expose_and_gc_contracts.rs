//! Contract tests for partitioned compositor L2 dismissal expose-damage propagation and
//! render-buffer GC page conservation (`os-svc-compositor`).

#![forbid(unsafe_code)]

use os_abi::display_abi::DirtyRect;
use os_abi::ports::{CompositorPartitionPort, ExposedPartitionDamage, RenderBufferGcPort};
use os_abi::sys_config::OsSystemConfigBlob;
use os_svc_compositor::{CompositorPartitionTable, DynamicCompositorAssembler, PartitionKind};

#[test]
fn l2_modal_removal_exposes_both_desktop_l0_and_windowed_console_l1() {
    let cfg = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    let mut table: CompositorPartitionTable<8> = DynamicCompositorAssembler::from_config(&cfg);
    assert_eq!(
        table.assembly().band_height_px,
        cfg.compositor_band_height_px
    );
    assert_eq!(table.assembly().max_windows, cfg.partition_max_windows);
    assert!(table.assembly().expose_damage_atomic);

    let full = DirtyRect {
        x: 0,
        y: 0,
        width: 1_920,
        height: 1_080,
    };
    let win = DirtyRect {
        x: 160,
        y: 90,
        width: 1_600,
        height: 840,
    };
    assert!(
        table
            .upsert_partition(PartitionKind::DesktopBackdrop, 2, 1, full, 128)
            .is_ok()
    );
    assert!(
        table
            .upsert_partition(PartitionKind::ClientWindow, 16, 3, win, 64)
            .is_ok()
    );

    let ep_on = table.set_trusted_modal_exclusive(true, full);
    assert!(table.is_trusted_modal_exclusive());
    let ep_off = table.set_trusted_modal_exclusive(false, DirtyRect::ZERO);
    assert!(!table.is_trusted_modal_exclusive());
    assert!(ep_off > ep_on);

    let mut exposed = [ExposedPartitionDamage::ZERO; 8];
    let n = table.compute_expose_damage_on_removal(full, 2, &mut exposed);
    assert_eq!(n, 2);
    assert!(
        exposed[..n]
            .iter()
            .any(|e| e.owner_pid == 2 && e.exposed_rect == full)
    );
    assert!(
        exposed[..n]
            .iter()
            .any(|e| e.owner_pid == 16 && e.exposed_rect == win)
    );
}

#[test]
fn render_buffer_gc_tracks_peak_and_reclaims_cleanly() {
    let mut table = CompositorPartitionTable::<8>::ZERO;
    table.record_surface_alloc(1, 128);
    table.record_surface_alloc(3, 64);
    assert_eq!(table.gc_stats().active_surface_pages, 192);
    assert_eq!(table.gc_stats().peak_surface_pages, 192);

    table.record_surface_reclaim(3, 64, 16, 12);
    let st = table.gc_stats();
    assert_eq!(st.active_surface_pages, 128);
    assert_eq!(st.peak_surface_pages, 192);
    assert_eq!(st.surface_pages_reclaimed, 64);
    assert_eq!(st.portal_pages_reclaimed, 16);
    assert_eq!(st.vspace_pages_reclaimed, 12);
    assert_eq!(st.total_pages_reclaimed(), 92);
    assert_eq!(st.gc_cycles, 1);
}
