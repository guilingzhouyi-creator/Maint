//! M4-C Contract Tests: VirtIO-GPU 2D hardware cursor plane (`UPDATE_CURSOR` / `MOVE_CURSOR`),
//! 64x64 RGBA8888 supersampled AA cursor tile upload, adaptive 60/120/144 Hz `FramePacer`,
//! and 500-1000 Hz VirtIO-Input / xHCI HID burst coalescing & quiesce revocation.

use os_abi::constants::{
    FRAME_PACER_60HZ_US, FRAME_PACER_120HZ_US, FRAME_PACER_144HZ_US, INPUT_POLL_500HZ_US,
    INPUT_POLL_1000HZ_US,
};
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CMD_RESOURCE_FLUSH,
    VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_CMD_UPDATE_CURSOR,
};
use os_abi::pointer_abi::{PTR_BTN_LEFT, PointerEvent, PointerEventKind};
use os_drv_accel::VirtioGpu2dEncoder;
use os_drv_input::{HighHzPointerPoller, XhciHidMouseDecoder};
use os_gfx_raster::{CursorShape, rasterize_hw_cursor_rgba64};
use os_svc_compositor::{FramePaceDecision, FramePacer};

#[test]
fn virtio_gpu_2d_scanout_and_hw_cursor_plane_with_aa_rgba64_tile() {
    let mut enc = VirtioGpu2dEncoder::new();
    let Ok(create) = enc.build_create_2d(1, 1280, 720) else {
        unreachable!("create_2d must succeed");
    };
    assert_eq!(create.opcode, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    let scan = enc.build_set_scanout(1, 1280, 720);
    assert_eq!(scan.opcode, VIRTIO_GPU_CMD_SET_SCANOUT);
    let Ok([xfer, flush]) = enc.build_transfer_and_flush(1, 0, 0, 1280, 720, 1) else {
        unreachable!("transfer+flush must succeed");
    };
    assert_eq!(xfer.opcode, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    assert_eq!(flush.opcode, VIRTIO_GPU_CMD_RESOURCE_FLUSH);

    // Rasterize all 5 polymorphic AA shadowed cursors into 64x64 RGBA8888 hardware cursor tiles.
    let mut tile = Box::new([0u32; 64 * 64]);
    for shape in [
        CursorShape::Arrow,
        CursorShape::TextIBeam,
        CursorShape::PointerHand,
        CursorShape::ResizeNs,
        CursorShape::Busy,
    ] {
        let (hx, hy) = rasterize_hw_cursor_rgba64(shape, 2, 0x0011_111B, 0x00FF_FFFF, &mut tile);
        assert!(hx < 64 && hy < 64);
        let opaque_px = tile.iter().filter(|&&px| (px >> 24) == 0xFF).count();
        let soft_aa_px = tile
            .iter()
            .filter(|&&px| {
                let a = px >> 24;
                a > 0 && a < 0xFF
            })
            .count();
        assert!(
            opaque_px > 20,
            "cursor {shape:?} must contain opaque core pixels"
        );
        assert!(
            soft_aa_px > 10,
            "cursor {shape:?} must contain AA/shadow alpha pixels"
        );

        let Ok(upd) = enc.build_update_cursor(100 + shape as u32, 640, 360, hx, hy, 0x1000_0000)
        else {
            unreachable!("update_cursor must succeed");
        };
        assert_eq!(upd.opcode, VIRTIO_GPU_CMD_UPDATE_CURSOR);
        assert_eq!(upd.vram_bytes, 64 * 64 * 4);
    }

    let Ok(mv) = enc.build_move_cursor(700, 410) else {
        unreachable!("move_cursor must succeed after update_cursor");
    };
    assert_eq!(mv.opcode, VIRTIO_GPU_CMD_MOVE_CURSOR);
    assert_eq!((mv.rect_x, mv.rect_y), (700, 410));
    assert_eq!(enc.cursor_moves, 6);
}

#[test]
fn adaptive_frame_pacer_60_120_144_hz_and_high_hz_hid_coalescing() {
    let mut pacer = FramePacer::new(FRAME_PACER_60HZ_US);
    assert_eq!(pacer.set_refresh_hz(120), Ok(FRAME_PACER_120HZ_US));
    pacer.mark_surface_dirty(10_000, false);
    assert!(matches!(
        pacer.evaluate_tick(15_000),
        FramePaceDecision::DeferToDeadline { .. }
    ));
    assert!(matches!(
        pacer.evaluate_tick(10_000 + FRAME_PACER_120HZ_US),
        FramePaceDecision::PresentNow {
            deadline_missed: false,
            ..
        }
    ));

    assert_eq!(pacer.set_refresh_hz(144), Ok(FRAME_PACER_144HZ_US));
    assert_eq!(pacer.set_refresh_hz(10), Err(KernelErrorCode::InvalidField));
    assert_eq!(
        pacer.set_refresh_hz(500),
        Err(KernelErrorCode::InvalidField)
    );

    // High-Hz 1000 Hz / 500 Hz xHCI HID mouse burst coalescing + button ordering + quiesce.
    let mut poller = HighHzPointerPoller::new_1000hz();
    assert_eq!(poller.poll_interval_us, INPUT_POLL_1000HZ_US);
    assert_eq!(poller.set_poll_rate_hz(500), Ok(INPUT_POLL_500HZ_US));
    assert_eq!(poller.set_poll_rate_hz(1000), Ok(INPUT_POLL_1000HZ_US));

    let mut mouse = XhciHidMouseDecoder::default();
    let burst: [[u8; 4]; 5] = [
        [0, 3, 2, 0],
        [0, 4, 1, 0],
        [0, 5, 3, 0],
        [PTR_BTN_LEFT, 0, 0, 0],
        [PTR_BTN_LEFT, 2, 1, 0],
    ];
    let mut out = [PointerEvent::default(); 8];
    let n = poller.ingest_xhci_burst(&mut mouse, &burst, 1, &mut out);
    assert_eq!(n, 3);
    assert_eq!((out[0].dx, out[0].dy), (12, 6));
    assert_eq!(out[1].event_kind, PointerEventKind::Button as u8);
    assert_eq!(out[1].buttons, PTR_BTN_LEFT);
    assert_eq!((out[2].dx, out[2].dy), (2, 1));
    assert_eq!(poller.reports_coalesced, 2);

    // Quiesce immediately halts further HID ingestion.
    poller.quiesce();
    assert_eq!(
        poller.ingest_xhci_burst(&mut mouse, &[[0, 10, 10, 0]], 1, &mut out),
        0
    );
}
