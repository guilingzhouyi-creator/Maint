//! OASIS VirtIO 1.2 PCI Modern block specification constants & BAR region layout (`#![no_std]`).

use os_abi::constants::{
    ABI_PAGE_BYTES, BLK_SECTOR_BYTES, VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL,
    VIRTIO_SPEC_PCI_VENDOR_ID,
};

/// Standard OASIS VirtIO PCI identifiers & capability types (VirtIO 1.2 §4.1.2 / §4.1.4; SSOT in `os-abi`).
pub const VIRTIO_PCI_VENDOR_ID: u16 = VIRTIO_SPEC_PCI_VENDOR_ID;
pub const VIRTIO_PCI_DEVICE_BLK_TRANSITIONAL: u16 = VIRTIO_SPEC_DEV_BLK_TRANSITIONAL;
pub const VIRTIO_PCI_DEVICE_BLK_MODERN: u16 = VIRTIO_SPEC_DEV_BLK_MODERN;
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

// VirtIO 1.2 Common Configuration register offsets.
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

// VirtIO 1.2 Device Status flags.
pub(crate) const STATUS_ACKNOWLEDGE: u8 = 1;
pub(crate) const STATUS_DRIVER: u8 = 2;
pub(crate) const STATUS_DRIVER_OK: u8 = 4;
pub(crate) const STATUS_FEATURES_OK: u8 = 8;

// Feature bits (lo word: bits 0..31; hi word: bits 32..63).
pub(crate) const VIRTIO_BLK_F_RO: u32 = 1 << 5;
pub(crate) const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
pub(crate) const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32
pub(crate) const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1; // bit 33

// Split Virtqueue layout inside the 8 KiB authorized DMA region (Q=8).
pub const VIRTQ_QUEUE_SIZE: u16 = 8;
pub const VIRTQ_MIN_DMA_BYTES: usize = 8192;
pub(crate) const DESC_TABLE_OFF: usize = 0; // 8 * 16 B = 128 B
pub(crate) const AVAIL_RING_OFF: usize = 128; // flags(2) + idx(2) + ring[8](16) + used_ev(2)
pub(crate) const USED_RING_OFF: usize = 256; // flags(2) + idx(2) + ring[8](64) + avail_ev(2)
pub(crate) const REQ_HDR_OFF: usize = BLK_SECTOR_BYTES; // 16 B VirtioBlkReqHdr
pub(crate) const REQ_STATUS_OFF: usize = BLK_SECTOR_BYTES + 16; // 1 B status byte
pub(crate) const DATA_BUF_OFF: usize = ABI_PAGE_BYTES; // 4096 B sector bounce buffer
pub(crate) const MAX_XFER_BYTES: usize = ABI_PAGE_BYTES;

pub(crate) const VRING_DESC_F_NEXT: u16 = 1;
pub(crate) const VRING_DESC_F_WRITE: u16 = 2;

pub(crate) const VIRTIO_BLK_T_IN: u32 = 0;
pub(crate) const VIRTIO_BLK_T_OUT: u32 = 1;
pub(crate) const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub(crate) const VIRTIO_BLK_S_OK: u8 = 0;
pub(crate) const VIRTIO_BLK_S_SENTINEL: u8 = 0xFF;

pub(crate) const DEFAULT_POLL_SPINS: u32 = 5_000_000;

/// Validated BAR-relative offsets for Modern VirtIO 1.2 PCI capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioBlkBarLayout {
    pub common_off: usize,
    pub notify_off: usize,
    pub notify_off_multiplier: u32,
    pub isr_off: usize,
    pub device_off: usize,
}
