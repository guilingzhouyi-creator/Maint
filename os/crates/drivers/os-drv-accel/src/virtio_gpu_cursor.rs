//! Hardware cursor (`cursorq #1`) and lifecycle telemetry helpers for
//! [`VirtioGpuModernTransport`] (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_CMD_UPDATE_CURSOR,
    VIRTIO_GPU_CURSOR_DIM_PX, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VIRTIO_GPU_RESP_OK_NODATA,
};

use crate::virtio_gpu_modern::VirtioGpuModernTransport;
use crate::virtio_gpu_regs::{COMMON_DEV_STATUS, CURSOR_RES_ID};

impl<M: MmioWindowPort, D: DmaRegionPort> VirtioGpuModernTransport<M, D> {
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
