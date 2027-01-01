//! Isolated CPL3 GPU / Accelerator Driver Portal SHM ABI (`GpuDrvPortal`, 4 KiB, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Shared exclusively between Ring 1 compositor/scheduler and isolated `GPUDRV.ELF` (`CR3 #6 / ASID=6`).
//! Supports both VirtIO-GPU 2D scanout commands (`RESOURCE_CREATE_2D`, `TRANSFER_TO_HOST_2D`,
//! `RESOURCE_FLUSH`) and multi-engine PASID compute/copy submissions with atomic TDR poisoning.

pub const GPUDRV_PORTAL_MAGIC: u32 = u32::from_le_bytes(*b"GPUD");
pub const GPUDRV_SHM_BYTES: usize = 4096;
pub const GPUDRV_CMD_RING_SLOTS: usize = 32;

pub const GPUDRV_STATE_UNBOUND: u16 = 0;
pub const GPUDRV_STATE_READY: u16 = 1;
pub const GPUDRV_STATE_TDR_RESET: u16 = 2;
pub const GPUDRV_STATE_QUARANTINED: u16 = 3;

/// GPU hardware execution engine classes for fair multi-engine EEVDF arbitration.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GpuEngineClass {
    #[default]
    Render = 0,
    Compute = 1,
    CopyDma = 2,
}

impl GpuEngineClass {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Render),
            1 => Some(Self::Compute),
            2 => Some(Self::CopyDma),
            _ => None,
        }
    }
}

/// VirtIO-GPU 2D specification command opcodes (VirtIO 1.2 §5.7).
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
/// VirtIO-GPU 2D hardware cursor plane opcodes (VirtIO 1.2 §5.7.6.10, `cursorq`).
pub const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
pub const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
/// VirtIO-GPU 2D canonical pixel formats (VirtIO 1.2 §5.7.6.8).
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 68;
/// Canonical VirtIO-GPU hardware cursor tile dimension (`64 x 64` RGBA8888 = 16 KiB).
pub const VIRTIO_GPU_CURSOR_DIM_PX: u16 = 64;

/// Active display backend kind reported by `GPUDRV.ELF` at `GPUPORTAL_OFF_BACKEND_KIND`.
pub const GPUDRV_BACKEND_NONE: u8 = 0;
pub const GPUDRV_BACKEND_VIRTIO_GPU_2D: u8 = 1;

/// Hardware grant flags stored at `GPUPORTAL_OFF_HW_GRANT + GPUHW_OFF_FLAGS`.
pub const GPUDRV_HW_FLAG_IOMMU_REQUIRED: u32 = 1 << 0;
pub const GPUDRV_HW_FLAG_HW_CURSOR: u32 = 1 << 1;

/// Per-command flag inside `GpuCommandDesc::flags` requesting double-buffered ping-pong `SET_SCANOUT`.
pub const GPUDRV_CMD_FLAG_FULL_FLIP: u8 = 1 << 0;
/// Per-command flag on `UPDATE_CURSOR` requesting hardware cursor plane hide (`resource_id = 0`, Tier 7 modal).
pub const GPUDRV_CMD_FLAG_HIDE_CURSOR: u8 = 1 << 1;
/// Per-command flag requesting `TRANSFER_TO_HOST_2D` only without an immediate `RESOURCE_FLUSH`
/// (used when submitting 2..=4 disjoint dirty rects followed by one merged flush).
pub const GPUDRV_CMD_FLAG_NO_FLUSH: u8 = 1 << 2;
/// Per-command flag requesting `RESOURCE_FLUSH` only (after preceding `NO_FLUSH` transfers).
pub const GPUDRV_CMD_FLAG_FLUSH_ONLY: u8 = 1 << 3;
/// Per-command flag on `UPDATE_CURSOR` requesting `64x64` cursor tile rebake from `GPUPORTAL_OFF_CURSOR_SPEC`.
pub const GPUDRV_CMD_FLAG_REBAKE_CURSOR: u8 = 1 << 4;
/// Per-command flag directing `TRANSFER_TO_HOST_2D` to the inactive ping-pong backbuffer
/// (`next_res`) ahead of a dual-IOVA `FLUSH_ONLY | FULL_FLIP` scanout swap.
pub const GPUDRV_CMD_FLAG_TARGET_BACK: u8 = 1 << 5;

/// Portal header field byte offsets inside the 4 KiB `GpuDrvPortal` page.
pub const GPUPORTAL_OFF_MAGIC: usize = 0;
pub const GPUPORTAL_OFF_ABI_VER: usize = 4;
pub const GPUPORTAL_OFF_STATE: usize = 6;
pub const GPUPORTAL_OFF_DRIVER_READY: usize = 8;
pub const GPUPORTAL_OFF_BACKEND_KIND: usize = 9;
pub const GPUPORTAL_OFF_CMD_PROD_HEAD: usize = 16;
pub const GPUPORTAL_OFF_CMD_CONS_TAIL: usize = 20;
pub const GPUPORTAL_OFF_COMPLETED_FENCE: usize = 24;
pub const GPUPORTAL_OFF_TDR_RESETS: usize = 32;
pub const GPUPORTAL_OFF_FRAMES_FLUSHED: usize = 40;
/// Producer head of the 32-slot symmetric [`GpuCompletionDesc`] ring (`GPUDRV -> Ring 0/COMPD`).
pub const GPUPORTAL_OFF_CQE_PROD_HEAD: usize = 48;
/// Consumer tail of the 32-slot symmetric [`GpuCompletionDesc`] ring (`Ring 0/COMPD -> GPUDRV`).
pub const GPUPORTAL_OFF_CQE_CONS_TAIL: usize = 52;
/// Live [`os_abi::ports::DriverHostState`] mirrored by `GPUDRV.ELF` (`0..=4`).
pub const GPUPORTAL_OFF_HOST_STATE: usize = 56;
pub const GPUPORTAL_OFF_CMD_RING: usize = 64;

/// Ring 0 hardware BAR/DMA/scanout grant block inside `GpuDrvPortal` (`2112..2208`, 96 B).
pub const GPUPORTAL_OFF_HW_GRANT: usize = 2112;
pub const GPUHW_OFF_BAR_VA: usize = 0;
pub const GPUHW_OFF_CTRL_DMA_VA: usize = 8;
pub const GPUHW_OFF_CTRL_DMA_IOVA: usize = 16;
pub const GPUHW_OFF_SCANOUT_IOVA: usize = 24;
pub const GPUHW_OFF_CURSOR_DMA_VA: usize = 32;
pub const GPUHW_OFF_CURSOR_DMA_IOVA: usize = 40;
pub const GPUHW_OFF_BAR_LEN_BYTES: usize = 48;
pub const GPUHW_OFF_COMMON_OFF: usize = 52;
pub const GPUHW_OFF_NOTIFY_OFF: usize = 56;
pub const GPUHW_OFF_NOTIFY_MULT: usize = 60;
pub const GPUHW_OFF_DEVICE_OFF: usize = 64;
pub const GPUHW_OFF_SCANOUT_BYTES: usize = 68;
pub const GPUHW_OFF_SCANOUT_W: usize = 72;
pub const GPUHW_OFF_SCANOUT_H: usize = 74;
pub const GPUHW_OFF_SCANOUT_STRIDE_PX: usize = 76;
pub const GPUHW_OFF_PIXEL_FMT: usize = 78;
pub const GPUHW_OFF_FLAGS: usize = 80;
/// Optional secondary WB-RAM scanout IOVA for true dual-IOVA ping-pong (`0` when single-buffered).
pub const GPUHW_OFF_SCANOUT_IOVA_ALT: usize = 88;
pub const GPUHW_GRANT_BYTES: usize = 96;

/// Live cursor appearance parameters mirrored from Ring 0 into `GpuDrvPortal` (`2208..2240`, 32 B).
pub const GPUPORTAL_OFF_CURSOR_SPEC: usize = 2208;
pub const GPUCUR_OFF_EPOCH: usize = 0;
pub const GPUCUR_OFF_SIZE_PCT: usize = 4;
pub const GPUCUR_OFF_COMP_MASK: usize = 6;
pub const GPUCUR_OFF_SHAPE: usize = 8;
pub const GPUCUR_OFF_SHADOW_ALPHA: usize = 9;
pub const GPUCUR_OFF_OPACITY: usize = 10;
pub const GPUCUR_OFF_HOT_XY: usize = 11;
pub const GPUCUR_OFF_FILL_BGRX: usize = 12;
pub const GPUCUR_OFF_OUTLINE_BGRX: usize = 16;
pub const GPUCUR_OFF_ACCENT_BGRX: usize = 20;

/// 64-byte cache-line-aligned GPU submission command entry (`32 slots = 2,048 B`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GpuCommandDesc {
    pub opcode: u32,
    pub domain_id: u32,
    pub pasid: u32,
    pub resource_id: u32,
    pub rect_x: u16,
    pub rect_y: u16,
    pub rect_w: u16,
    pub rect_h: u16,
    pub engine_class: u8,
    pub flags: u8,
    pub reserved0: u16,
    pub revocation_epoch: u32,
    pub vram_bytes: u64,
    pub fence_seq: u64,
    pub submit_tick: u64,
    pub backing_phys: u64,
}

/// Symmetric 32-slot completion ring (`32 x 32 B = 1,024 B` at `2240..3264`, +0 extra pages).
pub const GPUPORTAL_OFF_CQE_RING: usize = 2240;
pub const GPUDRV_CQE_RING_SLOTS: usize = 32;

/// `GpuCompletionDesc::stage_mask` 4-stage presentation fence bits.
pub const GPU_CQE_STAGE_SUBMITTED: u8 = 1 << 0;
pub const GPU_CQE_STAGE_FLUSH_ACKED: u8 = 1 << 1;
pub const GPU_CQE_STAGE_PRESENTED: u8 = 1 << 2;
pub const GPU_CQE_STAGE_RELEASED: u8 = 1 << 3;

/// 32-byte symmetric GPU completion entry written by `GPUDRV.ELF` into `GPUPORTAL_OFF_CQE_RING`.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GpuCompletionDesc {
    pub fence_seq: u64,
    pub present_ts_us: u64,
    pub stage_mask: u8,
    pub active_slot: u8,
    pub status: u16,
    pub err_code: u32,
    pub revocation_epoch: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<GpuCommandDesc>() == 64);
    assert!(core::mem::align_of::<GpuCommandDesc>() == 64);
    assert!(core::mem::size_of::<GpuCompletionDesc>() == 32);
    assert!(core::mem::align_of::<GpuCompletionDesc>() == 32);
    assert!(GPUPORTAL_OFF_CMD_RING + GPUDRV_CMD_RING_SLOTS * 64 == GPUPORTAL_OFF_HW_GRANT);
    assert!(GPUPORTAL_OFF_HW_GRANT + GPUHW_GRANT_BYTES <= GPUPORTAL_OFF_CURSOR_SPEC);
    assert!(GPUPORTAL_OFF_CURSOR_SPEC + 32 == GPUPORTAL_OFF_CQE_RING);
    assert!(GPUPORTAL_OFF_CQE_RING + GPUDRV_CQE_RING_SLOTS * 32 <= GPUDRV_SHM_BYTES);
};

impl GpuCompletionDesc {
    pub const ZERO: Self = Self {
        fence_seq: 0,
        present_ts_us: 0,
        stage_mask: 0,
        active_slot: 0,
        status: 0,
        err_code: 0,
        revocation_epoch: 0,
        reserved: 0,
    };
}

impl GpuCommandDesc {
    pub const ZERO: Self = Self {
        opcode: 0,
        domain_id: 0,
        pasid: 0,
        resource_id: 0,
        rect_x: 0,
        rect_y: 0,
        rect_w: 0,
        rect_h: 0,
        engine_class: 0,
        flags: 0,
        reserved0: 0,
        revocation_epoch: 0,
        vram_bytes: 0,
        fence_seq: 0,
        submit_tick: 0,
        backing_phys: 0,
    };
}
