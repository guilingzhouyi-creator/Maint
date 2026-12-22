//! Centralized UEFI GOP framebuffer, display surface grant, and dirty-rect constants.

/// Canonical higher-half virtual base where linear framebuffer VRAM is mapped (PAT WC + NX).
pub const KERN_FB_BASE_VA: u64 = 0xFFFF_B000_0000_0000;
/// Maximum linear framebuffer bytes mapped at boot (32 MiB supports up to 4K 32bpp).
pub const KERN_FB_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Preferred boot framebuffer geometry (1280x720x32bpp 16:9 widescreen = 3.5 MiB VRAM).
pub const KERN_FB_PREF_WIDTH: u32 = 1280;
pub const KERN_FB_PREF_HEIGHT: u32 = 720;
/// Full-bleed edge-to-edge bottom status dock height (`1 px` hairline + `3 px` top + `16 px` text + `2 px` bottom).
pub const UI_STATUS_BAR_HEIGHT_PX: u16 = 22;
/// Vertical glyph offset inside the docked bottom status bar (`1 px` hairline + `3 px` top pad).
pub const UI_STATUS_BAR_TEXT_OFF_Y: u16 = 4;
/// Symmetrical top viewport padding (`10 px`: `720-22-10=43*16`, `768-22-10=46*16`, `800-22-10=48*16`).
pub const UI_VIEWPORT_PAD_TOP_PX: u16 = 10;

/// Pixel format identifiers (`BootFramebufferDescV2::pixel_format`).
pub const UI_PIXEL_FMT_BGRX8888: u16 = 1;
pub const UI_PIXEL_FMT_RGBX8888: u16 = 2;

/// Framebuffer descriptor flags (`BootFramebufferDescV2::flags`).
pub const KERN_FB_FLAG_PAT_WC_MAPPED: u16 = 1 << 0;
pub const KERN_FB_FLAG_VIRTIO_GPU: u16 = 1 << 1;
pub const KERN_FB_FLAG_ALL: u16 = 0x0003;

/// Maximum dirty rectangles batched into one `SurfaceCommitReqV2`.
pub const UI_MAX_DIRTY_RECTS: usize = 16;
/// Fixed bitmap glyph cell size in pixels (8x16 monospace).
pub const UI_GLYPH_WIDTH_PX: u16 = 8;
pub const UI_GLYPH_HEIGHT_PX: u16 = 16;

/// OASIS VirtIO 1.2 standard PCI transport identifiers for declarative matching.
pub const VIRTIO_SPEC_PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_SPEC_DEV_BLK_TRANSITIONAL: u16 = 0x1001;
pub const VIRTIO_SPEC_DEV_BLK_MODERN: u16 = 0x1042;
pub const VIRTIO_SPEC_DEV_GPU: u16 = 0x1050;
pub const VIRTIO_SPEC_DEV_INPUT: u16 = 0x1052;
/// Standard hardware block sector size (512 B).
pub const BLK_SECTOR_BYTES: usize = 512;
pub const BLK_SECTOR_BYTES_U64: u64 = 512;
