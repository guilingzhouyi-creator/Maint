//! Contract tests for M9-B Modern VirtIO 1.2 GPU 2D transport (`VirtioGpuModernTransport`)
//! over mock PCI MMIO + DMA memory verifying `ControlQ #0` ping-pong double buffering and
//! `CursorQ #1` hardware cursor updates.

use core::cell::RefCell;

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::constants::UI_PIXEL_FMT_BGRX8888;
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
};
use os_drv_accel::{VIRTIO_GPU_DMA_BYTES, VirtioGpuBarLayout, VirtioGpuModernTransport};
use std::rc::Rc;

struct MockGpuDev {
    status: u8,
    dev_feat_sel: u32,
    q_sel: u16,
    dma: Vec<u8>,
    iova_base: u64,
    ctrl_cmds: Vec<(u32, u32)>,
    cursor_cmds: Vec<(u32, u32, u32)>,
    ctrl_used_idx: u16,
    cur_used_idx: u16,
}

impl MockGpuDev {
    fn new(iova_base: u64) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            status: 0,
            dev_feat_sel: 0,
            q_sel: 0,
            dma: vec![0u8; VIRTIO_GPU_DMA_BYTES],
            iova_base,
            ctrl_cmds: Vec::new(),
            cursor_cmds: Vec::new(),
            ctrl_used_idx: 0,
            cur_used_idx: 0,
        }))
    }

    fn handle_kick(&mut self, q_idx: u16) {
        if q_idx == 0 {
            let cmd_type = u32::from_le_bytes(self.dma[0x600..0x604].try_into().unwrap_or([0; 4]));
            let res_id = match cmd_type {
                VIRTIO_GPU_CMD_SET_SCANOUT => u32::from_le_bytes(
                    self.dma[0x600 + 44..0x600 + 48]
                        .try_into()
                        .unwrap_or([0; 4]),
                ),
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => u32::from_le_bytes(
                    self.dma[0x600 + 48..0x600 + 52]
                        .try_into()
                        .unwrap_or([0; 4]),
                ),
                VIRTIO_GPU_CMD_RESOURCE_FLUSH => u32::from_le_bytes(
                    self.dma[0x600 + 40..0x600 + 44]
                        .try_into()
                        .unwrap_or([0; 4]),
                ),
                _ => u32::from_le_bytes(
                    self.dma[0x600 + 24..0x600 + 28]
                        .try_into()
                        .unwrap_or([0; 4]),
                ),
            };
            self.ctrl_cmds.push((cmd_type, res_id));
            if cmd_type == VIRTIO_GPU_CMD_GET_DISPLAY_INFO {
                self.dma[0x900..0x904]
                    .copy_from_slice(&VIRTIO_GPU_RESP_OK_DISPLAY_INFO.to_le_bytes());
                self.dma[0x900 + 32..0x900 + 36].copy_from_slice(&1920u32.to_le_bytes());
                self.dma[0x900 + 36..0x900 + 40].copy_from_slice(&1080u32.to_le_bytes());
                self.dma[0x900 + 40..0x900 + 44].copy_from_slice(&1u32.to_le_bytes());
            } else {
                self.dma[0x900..0x904].copy_from_slice(&VIRTIO_GPU_RESP_OK_NODATA.to_le_bytes());
            }
            self.ctrl_used_idx = self.ctrl_used_idx.wrapping_add(1);
            self.dma[0x402..0x404].copy_from_slice(&self.ctrl_used_idx.to_le_bytes());
        } else if q_idx == 1 {
            let base = 0x1600;
            let cmd = u32::from_le_bytes(self.dma[base..base + 4].try_into().unwrap_or([0; 4]));
            let x = u32::from_le_bytes(self.dma[base + 28..base + 32].try_into().unwrap_or([0; 4]));
            let y = u32::from_le_bytes(self.dma[base + 32..base + 36].try_into().unwrap_or([0; 4]));
            self.cursor_cmds.push((cmd, x, y));
            self.cur_used_idx = self.cur_used_idx.wrapping_add(1);
            self.dma[0x1402..0x1404].copy_from_slice(&self.cur_used_idx.to_le_bytes());
        }
    }
}

struct MockMmio(Rc<RefCell<MockGpuDev>>);
struct MockDma(Rc<RefCell<MockGpuDev>>);

impl MmioWindowPort for MockMmio {
    fn len(&self) -> usize {
        0x4000
    }
    fn read(&self, off: usize, _w: MmioWidth) -> Result<u64, KernelErrorCode> {
        let d = self.0.borrow();
        Ok(match off {
            0x04 => {
                if d.dev_feat_sel == 1 {
                    0x3 // VERSION_1 | ACCESS_PLATFORM
                } else {
                    0
                }
            }
            0x14 => u64::from(d.status),
            0x18 => 64,
            0x1E => u64::from(d.q_sel),
            _ => 0,
        })
    }
    fn write(&self, off: usize, _w: MmioWidth, val: u64) -> Result<(), KernelErrorCode> {
        let mut d = self.0.borrow_mut();
        match off {
            0x00 => d.dev_feat_sel = val as u32,
            0x14 => d.status = val as u8,
            0x16 => d.q_sel = val as u16,
            0x1000 => d.handle_kick(0),
            0x1004 => d.handle_kick(1),
            _ => {}
        }
        Ok(())
    }
}

impl DmaRegionPort for MockDma {
    fn iova_base(&self) -> u64 {
        self.0.borrow().iova_base
    }
    fn len(&self) -> usize {
        self.0.borrow().dma.len()
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        dst.copy_from_slice(&self.0.borrow().dma[offset..offset + dst.len()]);
        Ok(())
    }
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        self.0.borrow_mut().dma[offset..offset + src.len()].copy_from_slice(src);
        Ok(())
    }
    fn fence_release(&self) {}
    fn fence_acquire(&self) {}
}

#[test]
fn virtio_gpu_modern_transport_double_buffers_scanout_and_drives_cursorq() {
    let dev = MockGpuDev::new(0x1000_0000);
    let layout = VirtioGpuBarLayout {
        common_off: 0,
        notify_off: 0x1000,
        notify_off_multiplier: 4,
        device_off: 0x2000,
    };
    let Ok(mut tr) = VirtioGpuModernTransport::init(
        MockMmio(Rc::clone(&dev)),
        MockDma(Rc::clone(&dev)),
        layout,
        true,
    ) else {
        assert_eq!(0, 1, "VirtioGpuModernTransport::init should succeed");
        return;
    };
    let Ok(info) = tr.get_display_info() else {
        assert_eq!(0, 1, "get_display_info failed");
        return;
    };
    assert_eq!((info.width, info.height, info.enabled), (1920, 1080, true));

    assert!(
        tr.init_double_buffered_scanout(
            1920,
            1080,
            1920,
            UI_PIXEL_FMT_BGRX8888,
            0x2000_0000,
            1920 * 1080 * 4
        )
        .is_ok()
    );
    assert_eq!(tr.active_resource_id(), 1);
    assert!(tr.init_cursor_resource(0x1001_0000).is_ok());

    // Partial dirty rect stays on active resource 1.
    assert!(tr.present_rect(100, 200, 320, 64, false).is_ok());
    assert_eq!(tr.active_resource_id(), 1);
    assert_eq!(tr.atomic_flips(), 0);

    // Full-screen flip atomically swaps ping-pong scanout resource 1 -> 2 -> 1.
    assert!(tr.present_rect(0, 0, 1920, 1080, true).is_ok());
    assert_eq!(tr.active_resource_id(), 2);
    assert_eq!(tr.atomic_flips(), 1);
    assert!(tr.present_rect(0, 0, 1920, 1080, true).is_ok());
    assert_eq!(tr.active_resource_id(), 1);
    assert_eq!(tr.atomic_flips(), 2);

    // M22-B zero-copy partial ping-pong flip: transfer directly to backbuffer (2), then flip+flush.
    assert!(tr.transfer_dirty_rect_to_back(16, 32, 256, 24).is_ok());
    assert_eq!(tr.active_resource_id(), 1);
    assert!(tr.flip_and_flush_back(16, 32, 256, 24).is_ok());
    assert_eq!(tr.active_resource_id(), 2);
    assert_eq!(tr.atomic_flips(), 3);

    // Hardware cursor upload + move on CursorQ #1.
    assert!(tr.set_cursor(true, 640, 360, 1, 1).is_ok());
    assert!(tr.set_cursor(false, 700, 420, 1, 1).is_ok());

    let d = dev.borrow();
    assert!(
        d.ctrl_cmds
            .contains(&(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 1))
    );
    assert!(
        d.ctrl_cmds
            .contains(&(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, 2))
    );
    assert!(
        d.ctrl_cmds
            .contains(&(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, 1))
    );
    assert!(d.ctrl_cmds.contains(&(VIRTIO_GPU_CMD_SET_SCANOUT, 2)));
    assert!(
        d.ctrl_cmds
            .contains(&(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, 2))
    );
    assert!(d.ctrl_cmds.contains(&(VIRTIO_GPU_CMD_RESOURCE_FLUSH, 2)));
    assert_eq!(
        d.cursor_cmds,
        vec![
            (VIRTIO_GPU_CMD_UPDATE_CURSOR, 640, 360),
            (VIRTIO_GPU_CMD_MOVE_CURSOR, 700, 420),
        ]
    );
}
