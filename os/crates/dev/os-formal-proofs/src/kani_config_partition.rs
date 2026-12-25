//! Kani formal verification harnesses for Wave H0–H5:
//! 1. `OSCFG1` binary platform configuration CRC32C tamper detection & normalization bounds
//! 2. Partitioned compositor L2 modal dismissal exposing ALL lower layers + Render Buffer GC conservation

use os_abi::display_abi::DirtyRect;
use os_abi::ports::{CompositorPartitionPort, ExposedPartitionDamage, RenderBufferGcPort};
use os_abi::sys_config::{
    OSCFG_DEFAULT_MAX_WINDOWS, OSCFG_MAX_MEM_SAMPLE_TICKS, OSCFG_MAX_T2_TTL_SECS,
    OsSystemConfigBlob, PLATFORM_FLAG_DEFAULT,
};
use os_svc_compositor::{CompositorPartitionTable, DynamicCompositorAssembler, PartitionKind};

#[kani::proof]
#[kani::unwind(130)]
fn proof_oscfg1_binary_config_crc_and_bounds() {
    let raw_cfg = OsSystemConfigBlob {
        magic: kani::any(),
        abi_version: kani::any(),
        config_epoch: kani::any(),
        platform_flags: kani::any(),
        t2_modal_ttl_secs: kani::any(),
        mem_sample_interval_ticks: kani::any(),
        compositor_band_height_px: kani::any(),
        max_render_buffer_pages: kani::any(),
        auto_fold_threshold_lines: kani::any(),
        default_res_w: kani::any(),
        default_res_h: kani::any(),
        partition_max_windows: kani::any(),
        t2_veil_dim_shift: kani::any(),
        cold_archive_blocks: kani::any(),
        reserved0: kani::any(),
        reserved_body: [0; 90],
        crc32c: 0,
    };
    let norm = raw_cfg.normalized();
    assert!(norm.config_epoch >= 1);
    assert!((norm.platform_flags & !PLATFORM_FLAG_DEFAULT) == 0);
    assert!(norm.t2_modal_ttl_secs <= OSCFG_MAX_T2_TTL_SECS);
    assert!((1..=OSCFG_MAX_MEM_SAMPLE_TICKS).contains(&norm.mem_sample_interval_ticks));
    assert!((16..=256).contains(&norm.compositor_band_height_px));
    assert!((64..=4_096).contains(&norm.max_render_buffer_pages));
    assert!((8..=256).contains(&norm.auto_fold_threshold_lines));
    assert!((640..=3_840).contains(&norm.default_res_w));
    assert!((480..=2_160).contains(&norm.default_res_h));
    assert!((1..=OSCFG_DEFAULT_MAX_WINDOWS).contains(&norm.partition_max_windows));
    assert!((1..=3).contains(&norm.t2_veil_dim_shift));
    assert!((4..=16).contains(&norm.cold_archive_blocks));
    assert_eq!(norm.reserved0, 0);

    let sealed = OsSystemConfigBlob::BUILTIN_PROD_SEALED;
    assert_eq!(sealed.t2_modal_ttl_secs, 0);
    let wire = sealed.encode_bytes();
    assert!(OsSystemConfigBlob::decode_bytes(&wire) == Ok(sealed));

    let mut bad_magic = wire;
    bad_magic[0] ^= 0x01;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_magic).is_err());

    let mut bad_res = wire;
    bad_res[33] = 1;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_res).is_err());

    let mut bad_crc = wire;
    bad_crc[124] ^= 0x01;
    assert!(OsSystemConfigBlob::decode_bytes(&bad_crc).is_err());
    assert!(OsSystemConfigBlob::decode_bytes(&wire[..127]).is_err());
}

#[kani::proof]
#[kani::unwind(12)]
fn proof_partitioned_compositor_l2_dismiss_exposes_all_lower_layers() {
    let mut table: CompositorPartitionTable<4> =
        DynamicCompositorAssembler::from_config(&OsSystemConfigBlob::BUILTIN_PROD_SEALED);
    let fb_w: u16 = kani::any();
    let fb_h: u16 = kani::any();
    kani::assume((1024..=3840).contains(&fb_w));
    kani::assume((720..=2160).contains(&fb_h));

    let full = DirtyRect {
        x: 0,
        y: 0,
        width: fb_w,
        height: fb_h,
    };
    let win = DirtyRect {
        x: 80,
        y: 60,
        width: fb_w - 160,
        height: fb_h - 140,
    };
    let surf_pg: u16 = kani::any();
    kani::assume((1..=256).contains(&surf_pg));

    assert!(
        table
            .upsert_partition(PartitionKind::DesktopBackdrop, 2, 1, full, surf_pg)
            .is_ok()
    );
    table.record_surface_alloc(1, surf_pg);
    assert!(
        table
            .upsert_partition(PartitionKind::ClientWindow, 16, 3, win, surf_pg)
            .is_ok()
    );
    table.record_surface_alloc(3, surf_pg);

    let ep1 = table.set_trusted_modal_exclusive(true, full);
    assert!(table.is_trusted_modal_exclusive());
    let ep2 = table.set_trusted_modal_exclusive(false, DirtyRect::ZERO);
    assert!(!table.is_trusted_modal_exclusive());
    assert!(ep2 > ep1);

    // Dismissing L2 (z=2) MUST expose BOTH Desktop (z=0, slot=1) and Windowed Console (z=1, slot=3).
    let mut exposed = [ExposedPartitionDamage::ZERO; 4];
    let n = table.compute_expose_damage_on_removal(full, 2, &mut exposed);
    assert_eq!(n, 2);
    let mut saw_desktop = false;
    let mut saw_window = false;
    for item in exposed.iter().take(n) {
        assert!(!item.exposed_rect.is_empty());
        if item.owner_pid == 2 && item.slot_idx == 1 && item.partition_z == 0 {
            saw_desktop = true;
        }
        if item.owner_pid == 16 && item.slot_idx == 3 && item.partition_z == 1 {
            saw_window = true;
        }
    }
    assert!(saw_desktop && saw_window);

    // Reaping both surfaces conserves exact active/reclaimed page counts with zero leak.
    let (exp_win, rec_win) = table.remove_partitions_by_pid(16);
    assert!(exp_win.is_some());
    assert_eq!(rec_win, surf_pg);
    table.record_surface_reclaim(3, rec_win, 16, 4);

    let (exp_desk, rec_desk) = table.remove_partitions_by_pid(2);
    assert!(exp_desk.is_some());
    assert_eq!(rec_desk, surf_pg);
    table.record_surface_reclaim(1, rec_desk, 16, 4);

    let st = table.gc_stats();
    assert_eq!(st.active_surface_pages, 0);
    assert_eq!(st.surface_pages_reclaimed, u32::from(surf_pg) * 2);
    assert_eq!(st.gc_cycles, 2);
}
