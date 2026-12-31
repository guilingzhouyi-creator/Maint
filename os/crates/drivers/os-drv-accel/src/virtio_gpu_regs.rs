//! VirtIO 1.2 Modern PCI MMIO common-config register offsets, feature bits, and queue layout
//! constants for [`crate::virtio_gpu_modern::VirtioGpuModernTransport`] (`#![no_std]`).

pub(crate) const COMMON_DEV_FEATURE_SELECT: usize = 0x00;
pub(crate) const COMMON_DEV_FEATURE: usize = 0x04;
pub(crate) const COMMON_DRV_FEATURE_SELECT: usize = 0x08;
pub(crate) const COMMON_DRV_FEATURE: usize = 0x0C;
pub(crate) const COMMON_DEV_STATUS: usize = 0x14;
pub(crate) const COMMON_QUEUE_SELECT: usize = 0x16;
pub(crate) const COMMON_QUEUE_SIZE: usize = 0x18;
pub(crate) const COMMON_QUEUE_ENABLE: usize = 0x1C;
pub(crate) const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
pub(crate) const COMMON_QUEUE_DESC_LO: usize = 0x20;
pub(crate) const COMMON_QUEUE_DESC_HI: usize = 0x24;
pub(crate) const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
pub(crate) const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
pub(crate) const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
pub(crate) const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

pub(crate) const STATUS_ACKNOWLEDGE: u8 = 1;
pub(crate) const STATUS_DRIVER: u8 = 2;
pub(crate) const STATUS_DRIVER_OK: u8 = 4;
pub(crate) const STATUS_FEATURES_OK: u8 = 8;

pub(crate) const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub(crate) const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

pub(crate) const VRING_DESC_F_NEXT: u16 = 1;
pub(crate) const VRING_DESC_F_WRITE: u16 = 2;

/// Minimum 2-page DMA aperture (8 KiB) hosting `controlq #0` (page 0) + `cursorq #1` (page 1).
pub const VIRTIO_GPU_DMA_BYTES: usize = 8192;
pub(crate) const CTRL_Q_SIZE: u16 = 16;
pub(crate) const CUR_Q_SIZE: u16 = 8;
pub(crate) const CTRL_PAGE_OFF: usize = 0x0000;
pub(crate) const CUR_PAGE_OFF: usize = 0x1000;

pub(crate) const DESC_OFF: usize = 0x000;
pub(crate) const AVAIL_OFF: usize = 0x200;
pub(crate) const USED_OFF: usize = 0x400;
pub(crate) const REQ_BUF_OFF: usize = 0x600;
pub(crate) const RESP_BUF_OFF: usize = 0x900;

pub(crate) const SCANOUT_RES_A: u32 = 1;
pub(crate) const SCANOUT_RES_B: u32 = 2;
pub(crate) const CURSOR_RES_ID: u32 = 3;
pub(crate) const CMD_POLL_SPINS: usize = 500_000;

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
