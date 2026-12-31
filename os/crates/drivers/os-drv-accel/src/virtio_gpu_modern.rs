//! OASIS VirtIO 1.2 Modern PCI MMIO GPU 2D (`0x1AF4:0x1050`) zero-alloc `controlq #0` +
//! `cursorq #1` transport (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Performs full Modern VirtIO 1.2 initialization (`VERSION_1` + optional `ACCESS_PLATFORM`),
//! creates ping-pong 2D scanout resources (`1` & `2`) backed by Ring 0's read-only VT-d
//! `ShadowScanout` IOVA, executes atomic `TRANSFER_TO_HOST_2D + SET_SCANOUT + RESOURCE_FLUSH`,
//! and drives hardware cursor resource `3` (`64x64` RGBA8888) on `cursorq #1`.

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::codec::{read_u16_le, read_u32_le};
use os_abi::constants::UI_PIXEL_FMT_RGBX8888;
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_CURSOR_DIM_PX, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM,
    VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
};

const COMMON_DEV_FEATURE_SELECT: usize = 0x00;
const COMMON_DEV_FEATURE: usize = 0x04;
const COMMON_DRV_FEATURE_SELECT: usize = 0x08;
const COMMON_DRV_FEATURE: usize = 0x0C;
const COMMON_DEV_STATUS: usize = 0x14;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DESC_HI: usize = 0x24;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

/// Minimum 2-page DMA aperture (8 KiB) hosting `controlq #0` (page 0) + `cursorq #1` (page 1).
pub const VIRTIO_GPU_DMA_BYTES: usize = 8192;
const CTRL_Q_SIZE: u16 = 16;
const CUR_Q_SIZE: u16 = 8;
const CTRL_PAGE_OFF: usize = 0x0000;
const CUR_PAGE_OFF: usize = 0x1000;

const DESC_OFF: usize = 0x000;
const AVAIL_OFF: usize = 0x200;
const USED_OFF: usize = 0x400;
const REQ_BUF_OFF: usize = 0x600;
const RESP_BUF_OFF: usize = 0x900;

const SCANOUT_RES_A: u32 = 1;
const SCANOUT_RES_B: u32 = 2;
const CURSOR_RES_ID: u32 = 3;
const CMD_POLL_SPINS: usize = 500_000;

/// BAR capability offsets discovered by Ring 0 PCIe ECAM for one VirtIO-GPU function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuBarLayout {
    pub common_off: usize,
    pub notify_off: usize,
    pub notify_off_multiplier: u32,
    pub device_off: usize,
}

/// Probed display geometry returned by `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` for scanout 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioGpuDisplayInfo {
    pub width: u32,
    pub height: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy)]
struct QueueState {
    q_idx: u16,
    q_size: u16,
    page_off: usize,
    notify_reg_off: usize,
    avail_idx: u16,
    last_used_idx: u16,
}

/// Zero-unsafe Modern VirtIO 1.2 GPU 2D `controlq #0` + `cursorq #1` transport.
pub struct VirtioGpuModernTransport<M: MmioWindowPort, D: DmaRegionPort> {
    mmio: M,
    dma: D,
    layout: VirtioGpuBarLayout,
    ctrl_q: QueueState,
    cursor_q: QueueState,
    scanout_w: u16,
    scanout_h: u16,
    scanout_stride_px: u16,
    active_res_id: u32,
    cursor_ready: bool,
    ready: bool,
    frames_flushed: u64,
    atomic_flips: u64,
}

impl<M: MmioWindowPort, D: DmaRegionPort> VirtioGpuModernTransport<M, D> {
    /// Initialize Modern VirtIO 1.2 GPU `controlq #0` and `cursorq #1`, entering `DRIVER_OK`.
    pub fn init(
        mmio: M,
        mut dma: D,
        layout: VirtioGpuBarLayout,
        require_access_platform: bool,
    ) -> Result<Self, KernelErrorCode> {
        if dma.len() < VIRTIO_GPU_DMA_BYTES || !os_abi::constants::is_page_aligned(dma.iova_base())
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let status_reg = layout.common_off + COMMON_DEV_STATUS;
        mmio.write(status_reg, MmioWidth::U8, 0)?;
        let mut reset_ok = false;
        for _ in 0..10_000 {
            if mmio.read(status_reg, MmioWidth::U8)? == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            return Err(KernelErrorCode::Overrun);
        }

        let mut st = STATUS_ACKNOWLEDGE;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        st |= STATUS_DRIVER;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;

        mmio.write(
            layout.common_off + COMMON_DEV_FEATURE_SELECT,
            MmioWidth::U32,
            1,
        )?;
        let feat_hi = mmio.read(layout.common_off + COMMON_DEV_FEATURE, MmioWidth::U32)? as u32;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        if require_access_platform && (feat_hi & VIRTIO_F_ACCESS_PLATFORM_HI) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let drv_hi = VIRTIO_F_VERSION_1_HI
            | if (feat_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0 {
                VIRTIO_F_ACCESS_PLATFORM_HI
            } else {
                0
            };
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            0,
        )?;
        mmio.write(layout.common_off + COMMON_DRV_FEATURE, MmioWidth::U32, 0)?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            1,
        )?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE,
            MmioWidth::U32,
            u64::from(drv_hi),
        )?;

        st |= STATUS_FEATURES_OK;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        let confirmed = mmio.read(status_reg, MmioWidth::U8)? as u8;
        if (confirmed & STATUS_FEATURES_OK) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }

        let zeros = [0u8; 256];
        for off in (0..VIRTIO_GPU_DMA_BYTES).step_by(256) {
            dma.write_bytes(off, &zeros)?;
        }
        dma.fence_release();

        let ctrl_q = Self::setup_queue(&mmio, &dma, layout, 0, CTRL_Q_SIZE, CTRL_PAGE_OFF)?;
        let cursor_q = Self::setup_queue(&mmio, &dma, layout, 1, CUR_Q_SIZE, CUR_PAGE_OFF)?;

        st |= STATUS_DRIVER_OK;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;

        Ok(Self {
            mmio,
            dma,
            layout,
            ctrl_q,
            cursor_q,
            scanout_w: 0,
            scanout_h: 0,
            scanout_stride_px: 0,
            active_res_id: 0,
            cursor_ready: false,
            ready: true,
            frames_flushed: 0,
            atomic_flips: 0,
        })
    }

    fn setup_queue(
        mmio: &M,
        dma: &D,
        layout: VirtioGpuBarLayout,
        q_idx: u16,
        q_size: u16,
        page_off: usize,
    ) -> Result<QueueState, KernelErrorCode> {
        mmio.write(
            layout.common_off + COMMON_QUEUE_SELECT,
            MmioWidth::U16,
            u64::from(q_idx),
        )?;
        let hw_qsz = mmio.read(layout.common_off + COMMON_QUEUE_SIZE, MmioWidth::U16)? as u16;
        if hw_qsz < q_size {
            return Err(KernelErrorCode::Unsupported);
        }
        mmio.write(
            layout.common_off + COMMON_QUEUE_SIZE,
            MmioWidth::U16,
            u64::from(q_size),
        )?;
        let q_notify_off =
            mmio.read(layout.common_off + COMMON_QUEUE_NOTIFY_OFF, MmioWidth::U16)? as u32;
        let notify_reg_off = layout
            .notify_off
            .checked_add(
                q_notify_off
                    .checked_mul(layout.notify_off_multiplier)
                    .ok_or(KernelErrorCode::InvalidField)? as usize,
            )
            .ok_or(KernelErrorCode::InvalidField)?;

        let base = dma.iova_base() + (page_off as u64);
        for (lo_reg, hi_reg, addr) in [
            (
                COMMON_QUEUE_DESC_LO,
                COMMON_QUEUE_DESC_HI,
                base + (DESC_OFF as u64),
            ),
            (
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                base + (AVAIL_OFF as u64),
            ),
            (
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                base + (USED_OFF as u64),
            ),
        ] {
            mmio.write(
                layout.common_off + lo_reg,
                MmioWidth::U32,
                addr & 0xFFFF_FFFF,
            )?;
            mmio.write(layout.common_off + hi_reg, MmioWidth::U32, addr >> 32)?;
        }
        mmio.write(layout.common_off + COMMON_QUEUE_ENABLE, MmioWidth::U16, 1)?;
        Ok(QueueState {
            q_idx,
            q_size,
            page_off,
            notify_reg_off,
            avail_idx: 0,
            last_used_idx: 0,
        })
    }

    fn write_ctrl_hdr(dst: &mut [u8], cmd_type: u32) {
        dst[0..4].copy_from_slice(&cmd_type.to_le_bytes());
        dst[4..24].fill(0);
    }

    fn submit_ctrl_sync(&mut self, req: &[u8], resp: &mut [u8]) -> Result<u32, KernelErrorCode> {
        if !self.ready || req.len() > 768 || resp.len() < 24 || resp.len() > 768 {
            return Err(KernelErrorCode::InvalidField);
        }
        let q = &mut self.ctrl_q;
        let base_iova = self.dma.iova_base() + (q.page_off as u64);
        self.dma.write_bytes(q.page_off + REQ_BUF_OFF, req)?;
        resp.fill(0);
        self.dma.write_bytes(q.page_off + RESP_BUF_OFF, resp)?;

        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&(base_iova + REQ_BUF_OFF as u64).to_le_bytes());
        d0[8..12].copy_from_slice(&(req.len() as u32).to_le_bytes());
        d0[12..14].copy_from_slice(&VRING_DESC_F_NEXT.to_le_bytes());
        d0[14..16].copy_from_slice(&1u16.to_le_bytes());

        let mut d1 = [0u8; 16];
        d1[0..8].copy_from_slice(&(base_iova + RESP_BUF_OFF as u64).to_le_bytes());
        d1[8..12].copy_from_slice(&(resp.len() as u32).to_le_bytes());
        d1[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());

        self.dma.write_bytes(q.page_off + DESC_OFF, &d0)?;
        self.dma.write_bytes(q.page_off + DESC_OFF + 16, &d1)?;
        let slot = usize::from(q.avail_idx & (q.q_size - 1));
        self.dma
            .write_bytes(q.page_off + AVAIL_OFF + 4 + slot * 2, &0u16.to_le_bytes())?;
        q.avail_idx = q.avail_idx.wrapping_add(1);
        self.dma.fence_release();
        self.dma
            .write_bytes(q.page_off + AVAIL_OFF + 2, &q.avail_idx.to_le_bytes())?;
        self.dma.fence_release();
        self.mmio
            .write(q.notify_reg_off, MmioWidth::U16, u64::from(q.q_idx))?;

        let mut used_hdr = [0u8; 4];
        for _ in 0..CMD_POLL_SPINS {
            self.dma.fence_acquire();
            self.dma.read_bytes(q.page_off + USED_OFF, &mut used_hdr)?;
            let used_idx = read_u16_le(&used_hdr, 2);
            if used_idx != q.last_used_idx {
                q.last_used_idx = used_idx;
                self.dma.read_bytes(q.page_off + RESP_BUF_OFF, resp)?;
                return Ok(read_u32_le(resp, 0));
            }
            core::hint::spin_loop();
        }
        Err(KernelErrorCode::Overrun)
    }

    fn submit_cursor_sync(&mut self, req: &[u8; 56]) -> Result<(), KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let q = &mut self.cursor_q;
        let base_iova = self.dma.iova_base() + (q.page_off as u64);
        self.dma.write_bytes(q.page_off + REQ_BUF_OFF, req)?;
        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&(base_iova + REQ_BUF_OFF as u64).to_le_bytes());
        d0[8..12].copy_from_slice(&(req.len() as u32).to_le_bytes());
        self.dma.write_bytes(q.page_off + DESC_OFF, &d0)?;
        let slot = usize::from(q.avail_idx & (q.q_size - 1));
        self.dma
            .write_bytes(q.page_off + AVAIL_OFF + 4 + slot * 2, &0u16.to_le_bytes())?;
        q.avail_idx = q.avail_idx.wrapping_add(1);
        self.dma.fence_release();
        self.dma
            .write_bytes(q.page_off + AVAIL_OFF + 2, &q.avail_idx.to_le_bytes())?;
        self.dma.fence_release();
        self.mmio
            .write(q.notify_reg_off, MmioWidth::U16, u64::from(q.q_idx))?;

        let mut used_hdr = [0u8; 4];
        for _ in 0..CMD_POLL_SPINS {
            self.dma.fence_acquire();
            self.dma.read_bytes(q.page_off + USED_OFF, &mut used_hdr)?;
            let used_idx = read_u16_le(&used_hdr, 2);
            if used_idx != q.last_used_idx {
                q.last_used_idx = used_idx;
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernelErrorCode::Overrun)
    }

    /// Query host scanout 0 geometry via `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`.
    pub fn get_display_info(&mut self) -> Result<VirtioGpuDisplayInfo, KernelErrorCode> {
        let mut req = [0u8; 24];
        Self::write_ctrl_hdr(&mut req, VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
        let mut resp = [0u8; 408];
        let rtype = self.submit_ctrl_sync(&req, &mut resp)?;
        if rtype != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(VirtioGpuDisplayInfo {
            width: read_u32_le(&resp, 32),
            height: read_u32_le(&resp, 36),
            enabled: read_u32_le(&resp, 40) != 0,
        })
    }

    fn create_and_attach_resource(
        &mut self,
        res_id: u32,
        format: u32,
        width: u32,
        height: u32,
        backing_iova: u64,
        backing_bytes: u32,
    ) -> Result<(), KernelErrorCode> {
        let mut create = [0u8; 40];
        Self::write_ctrl_hdr(&mut create, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
        create[24..28].copy_from_slice(&res_id.to_le_bytes());
        create[28..32].copy_from_slice(&format.to_le_bytes());
        create[32..36].copy_from_slice(&width.to_le_bytes());
        create[36..40].copy_from_slice(&height.to_le_bytes());
        let mut resp = [0u8; 24];
        if self.submit_ctrl_sync(&create, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernelErrorCode::InvalidRequest);
        }

        let mut attach = [0u8; 48];
        Self::write_ctrl_hdr(&mut attach, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING);
        attach[24..28].copy_from_slice(&res_id.to_le_bytes());
        attach[28..32].copy_from_slice(&1u32.to_le_bytes());
        attach[32..40].copy_from_slice(&backing_iova.to_le_bytes());
        attach[40..44].copy_from_slice(&backing_bytes.to_le_bytes());
        if self.submit_ctrl_sync(&attach, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    fn set_scanout_res(&mut self, res_id: u32, w: u16, h: u16) -> Result<(), KernelErrorCode> {
        let mut req = [0u8; 48];
        Self::write_ctrl_hdr(&mut req, VIRTIO_GPU_CMD_SET_SCANOUT);
        req[32..36].copy_from_slice(&u32::from(w).to_le_bytes());
        req[36..40].copy_from_slice(&u32::from(h).to_le_bytes());
        req[40..44].copy_from_slice(&0u32.to_le_bytes());
        req[44..48].copy_from_slice(&res_id.to_le_bytes());
        let mut resp = [0u8; 24];
        if self.submit_ctrl_sync(&req, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    /// Create double-buffered ping-pong scanout resources (`1` & `2`) backed by `scanout_iova`,
    /// perform initial full transfer, and bind scanout 0 atomically.
    pub fn init_double_buffered_scanout(
        &mut self,
        width: u16,
        height: u16,
        stride_px: u16,
        pixel_format: u16,
        scanout_iova: u64,
        scanout_bytes: u32,
    ) -> Result<(), KernelErrorCode> {
        if width == 0 || height == 0 || stride_px < width || scanout_iova == 0 || scanout_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let fmt = if pixel_format == UI_PIXEL_FMT_RGBX8888 {
            VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
        } else {
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
        };
        let res_w = u32::from(stride_px);
        let res_h = u32::from(height);
        self.create_and_attach_resource(
            SCANOUT_RES_A,
            fmt,
            res_w,
            res_h,
            scanout_iova,
            scanout_bytes,
        )?;
        self.create_and_attach_resource(
            SCANOUT_RES_B,
            fmt,
            res_w,
            res_h,
            scanout_iova,
            scanout_bytes,
        )?;
        self.scanout_w = width;
        self.scanout_h = height;
        self.scanout_stride_px = stride_px;
        self.active_res_id = SCANOUT_RES_A;
        self.transfer_rect(SCANOUT_RES_A, 0, 0, width, height)?;
        self.set_scanout_res(SCANOUT_RES_A, width, height)?;
        self.flush_rect(SCANOUT_RES_A, 0, 0, width, height)
    }

    /// Create and attach the dedicated `64x64` RGBA8888 hardware cursor resource (`3`).
    pub fn init_cursor_resource(&mut self, cursor_iova: u64) -> Result<(), KernelErrorCode> {
        if cursor_iova == 0 || !os_abi::constants::is_page_aligned(cursor_iova) {
            return Err(KernelErrorCode::InvalidField);
        }
        let dim = u32::from(VIRTIO_GPU_CURSOR_DIM_PX);
        self.create_and_attach_resource(
            CURSOR_RES_ID,
            VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
            dim,
            dim,
            cursor_iova,
            dim * dim * 4,
        )?;
        self.cursor_ready = true;
        Ok(())
    }

    fn transfer_rect(
        &mut self,
        res_id: u32,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
    ) -> Result<(), KernelErrorCode> {
        let byte_off = ((u64::from(y) * u64::from(self.scanout_stride_px)) + u64::from(x)) * 4;
        let mut req = [0u8; 56];
        Self::write_ctrl_hdr(&mut req, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
        req[24..28].copy_from_slice(&u32::from(x).to_le_bytes());
        req[28..32].copy_from_slice(&u32::from(y).to_le_bytes());
        req[32..36].copy_from_slice(&u32::from(w).to_le_bytes());
        req[36..40].copy_from_slice(&u32::from(h).to_le_bytes());
        req[40..48].copy_from_slice(&byte_off.to_le_bytes());
        req[48..52].copy_from_slice(&res_id.to_le_bytes());
        let mut resp = [0u8; 24];
        if self.submit_ctrl_sync(&req, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    fn flush_rect(
        &mut self,
        res_id: u32,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
    ) -> Result<(), KernelErrorCode> {
        let mut req = [0u8; 48];
        Self::write_ctrl_hdr(&mut req, VIRTIO_GPU_CMD_RESOURCE_FLUSH);
        req[24..28].copy_from_slice(&u32::from(x).to_le_bytes());
        req[28..32].copy_from_slice(&u32::from(y).to_le_bytes());
        req[32..36].copy_from_slice(&u32::from(w).to_le_bytes());
        req[36..40].copy_from_slice(&u32::from(h).to_le_bytes());
        req[40..44].copy_from_slice(&res_id.to_le_bytes());
        let mut resp = [0u8; 24];
        if self.submit_ctrl_sync(&req, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    /// Present one clipped rectangle; full-screen flips atomically swap ping-pong scanout resources.
    pub fn present_rect(
        &mut self,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        full_flip: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.active_res_id == 0 || w == 0 || h == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if full_flip && x == 0 && y == 0 && w >= self.scanout_w && h >= self.scanout_h {
            let next_res = if self.active_res_id == SCANOUT_RES_A {
                SCANOUT_RES_B
            } else {
                SCANOUT_RES_A
            };
            self.transfer_rect(next_res, 0, 0, self.scanout_w, self.scanout_h)?;
            self.set_scanout_res(next_res, self.scanout_w, self.scanout_h)?;
            self.flush_rect(next_res, 0, 0, self.scanout_w, self.scanout_h)?;
            self.active_res_id = next_res;
            self.atomic_flips = self.atomic_flips.saturating_add(1);
        } else {
            let cx = x.min(self.scanout_w);
            let cy = y.min(self.scanout_h);
            let cw = w.min(self.scanout_w.saturating_sub(cx));
            let ch = h.min(self.scanout_h.saturating_sub(cy));
            if cw == 0 || ch == 0 {
                return Ok(());
            }
            let res = self.active_res_id;
            self.transfer_rect(res, cx, cy, cw, ch)?;
            self.flush_rect(res, cx, cy, cw, ch)?;
        }
        self.frames_flushed = self.frames_flushed.saturating_add(1);
        Ok(())
    }

    /// Upload (`is_update = true`) or move (`is_update = false`) the hardware cursor on `cursorq #1`,
    /// or hide it (`visible = false`, `resource_id = 0`) while a Tier 7 TCB modal is active.
    pub fn set_cursor_visible(
        &mut self,
        is_update: bool,
        visible: bool,
        x: u16,
        y: u16,
        hot_x: u16,
        hot_y: u16,
    ) -> Result<(), KernelErrorCode> {
        if !self.cursor_ready {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let res_id = if visible { CURSOR_RES_ID } else { 0 };
        if is_update && visible {
            let dim = VIRTIO_GPU_CURSOR_DIM_PX;
            let mut tx = [0u8; 56];
            Self::write_ctrl_hdr(&mut tx, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
            tx[32..36].copy_from_slice(&u32::from(dim).to_le_bytes());
            tx[36..40].copy_from_slice(&u32::from(dim).to_le_bytes());
            tx[48..52].copy_from_slice(&CURSOR_RES_ID.to_le_bytes());
            let mut resp = [0u8; 24];
            if self.submit_ctrl_sync(&tx, &mut resp)? != VIRTIO_GPU_RESP_OK_NODATA {
                return Err(KernelErrorCode::InvalidRequest);
            }
        }
        let mut req = [0u8; 56];
        Self::write_ctrl_hdr(
            &mut req,
            if is_update || !visible {
                VIRTIO_GPU_CMD_UPDATE_CURSOR
            } else {
                VIRTIO_GPU_CMD_MOVE_CURSOR
            },
        );
        req[28..32].copy_from_slice(&u32::from(x).to_le_bytes());
        req[32..36].copy_from_slice(&u32::from(y).to_le_bytes());
        req[40..44].copy_from_slice(&res_id.to_le_bytes());
        req[44..48].copy_from_slice(&u32::from(hot_x).to_le_bytes());
        req[48..52].copy_from_slice(&u32::from(hot_y).to_le_bytes());
        self.submit_cursor_sync(&req)
    }

    /// Upload (`is_update = true`) or move (`is_update = false`) the hardware cursor on `cursorq #1`.
    pub fn set_cursor(
        &mut self,
        is_update: bool,
        x: u16,
        y: u16,
        hot_x: u16,
        hot_y: u16,
    ) -> Result<(), KernelErrorCode> {
        self.set_cursor_visible(is_update, true, x, y, hot_x, hot_y)
    }

    #[must_use]
    pub const fn active_resource_id(&self) -> u32 {
        self.active_res_id
    }

    #[must_use]
    pub const fn frames_flushed(&self) -> u64 {
        self.frames_flushed
    }

    #[must_use]
    pub const fn atomic_flips(&self) -> u64 {
        self.atomic_flips
    }

    pub fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        self.ready = false;
        self.mmio
            .write(self.layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8, 0)
    }
}
