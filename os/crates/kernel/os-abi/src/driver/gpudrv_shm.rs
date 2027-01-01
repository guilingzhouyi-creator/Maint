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

// ── Consolidated Submodule: `nvme` ─────────────────────────────────────
/// Strict V2 NVMe FDP/queue and storage placement hint descriptors.
pub mod nvme {
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
    use crate::constants::{ABI_NVME_FDP_MAGIC, ABI_NVME_QUEUE_MAGIC, ABI_VERSION};
    use crate::error::KernelErrorCode;
    /// 64 B NVMe FDP / ZNS zone descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NvmeFdpZoneDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub nsid: u32,
        pub zone_id: u32,
        pub zone_size_bytes: u64,
        pub block_size_bytes: u32,
        pub placement_handle: u16,
        pub reclaim_group_id: u16,
        pub capacity_blocks: u64,
        pub reserved0: u64,
        pub reserved1: u64,
        pub crc32c: u32,
        pub reserved2: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<NvmeFdpZoneDesc>() == 64);
        assert!(core::mem::align_of::<NvmeFdpZoneDesc>() == 8);
        assert!(core::mem::offset_of!(NvmeFdpZoneDesc, crc32c) == 56);
    };

    impl NvmeFdpZoneDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.nsid.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.zone_id.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.zone_size_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.block_size_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 28, &self.placement_handle.to_le_bytes());
            let _ = write_bytes(&mut out, 30, &self.reclaim_group_id.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.capacity_blocks.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.reserved1.to_le_bytes());
            let _ = write_bytes(&mut out, 60, &self.reserved2.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                nsid: read_u32_le(buf, 8),
                zone_id: read_u32_le(buf, 12),
                zone_size_bytes: read_u64_le(buf, 16),
                block_size_bytes: read_u32_le(buf, 24),
                placement_handle: read_u16_le(buf, 28),
                reclaim_group_id: read_u16_le(buf, 30),
                capacity_blocks: read_u64_le(buf, 32),
                reserved0: read_u64_le(buf, 40),
                reserved1: read_u64_le(buf, 48),
                crc32c: read_u32_le(buf, 56),
                reserved2: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_NVME_FDP_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.nsid == 0 || self.block_size_bytes == 0 || self.zone_size_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if !self
                .zone_size_bytes
                .is_multiple_of(u64::from(self.block_size_bytes))
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            if self.placement_handle > 0x0FFF || self.reclaim_group_id > 0x0FFF {
                return Err(KernelErrorCode::InvalidField);
            }
            if self
                .capacity_blocks
                .checked_mul(u64::from(self.block_size_bytes))
                .is_none()
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 64 B NVMe queue capability descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NvmeQueueCapDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub queue_id: u32,
        pub queue_depth: u16,
        pub reserved0: u16,
        pub doorbell_cap_id: u32,
        pub doorbell_cap_generation: u32,
        pub queue_frame_cap_id: u32,
        pub queue_frame_cap_generation: u32,
        pub reserved1: u64,
        pub reserved2: [u8; 16],
        pub crc32c: u32,
        pub reserved3: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<NvmeQueueCapDesc>() == 64);
        assert!(core::mem::align_of::<NvmeQueueCapDesc>() == 8);
        assert!(core::mem::offset_of!(NvmeQueueCapDesc, crc32c) == 56);
    };

    impl NvmeQueueCapDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.queue_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.queue_depth.to_le_bytes());
            let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.doorbell_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.doorbell_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.queue_frame_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 28, &self.queue_frame_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.reserved1.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.reserved2);
            let _ = write_bytes(&mut out, 60, &self.reserved3.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_NVME_QUEUE_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.queue_id == 0
                || self.queue_depth == 0
                || self.doorbell_cap_id == 0
                || self.doorbell_cap_generation == 0
                || self.queue_frame_cap_id == 0
                || self.queue_frame_cap_generation == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0
                || self.reserved0 != 0
                || self.reserved1 != 0
                || self.reserved2.iter().any(|b| *b != 0)
                || self.reserved3 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 32 B storage placement hint (mutability/replica tier + FDP zone hint).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ZnsObjectZoneHint {
        pub magic: u32,
        pub abi_version: u16,
        pub mutability: u8,
        pub replica_tier: u8,
        pub object_id_hash_prefix: u64,
        pub zone_hint: u32,
        pub placement_handle: u16,
        pub flags: u16,
        pub crc32c: u32,
        pub reserved0: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<ZnsObjectZoneHint>() == 32);
        assert!(core::mem::align_of::<ZnsObjectZoneHint>() == 8);
    };

    impl ZnsObjectZoneHint {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &[self.mutability, self.replica_tier]);
            let _ = write_bytes(&mut out, 8, &self.object_id_hash_prefix.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.zone_hint.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.placement_handle.to_le_bytes());
            let _ = write_bytes(&mut out, 22, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 28, &self.reserved0.to_le_bytes());
            let crc = crc32c_abi(&out[..24]);
            let _ = write_bytes(&mut out, 24, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                mutability: *buf.get(6).unwrap_or(&0),
                replica_tier: *buf.get(7).unwrap_or(&0),
                object_id_hash_prefix: read_u64_le(buf, 8),
                zone_hint: read_u32_le(buf, 16),
                placement_handle: read_u16_le(buf, 20),
                flags: read_u16_le(buf, 22),
                crc32c: read_u32_le(buf, 24),
                reserved0: read_u32_le(buf, 28),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_NVME_FDP_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.mutability > 2 || self.replica_tier > 2 || self.placement_handle > 0x0FFF {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0 || self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..24]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `driver_cluster` ─────────────────────────────────────
/// Canonical 6-cluster architectural driver taxonomy, mount policy, and isolation tier ABI
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod driver_cluster {
    use crate::constants::{
        BUS_KIND_FIRMWARE_TABLE, BUS_KIND_USB_XHCI_HID, VIRTIO_SPEC_DEV_BLK_MODERN,
        VIRTIO_SPEC_DEV_BLK_TRANSITIONAL, VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_DEV_INPUT,
        VIRTIO_SPEC_PCI_VENDOR_ID,
    };
    use crate::device_abi::DeviceDesc;

    /// Strict hardware peripheral class governing activation policy and isolation boundaries.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum PeripheralClass {
        #[default]
        PlatformAux = 0,
        /// Console keyboards & serial rescue input (`AlwaysActive` across GUI and non-GUI).
        ConsoleTextInput = 1,
        /// Mice, tablets, touchpads (`Ring2GuiOnly` — strictly quiesced outside Ring 2 GUI!).
        GuiPointer = 2,
        /// Display scanout & GPU acceleration (`AlwaysActive`; hardware cursor plane GUI-gated).
        DisplayScanout = 3,
        /// Persistent block & storage devices (`AlwaysActive`).
        BlockStorage = 4,
        /// Network interfaces (`OnDemandLinkEvent`).
        NetworkNic = 5,
    }

    impl PeripheralClass {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v {
                1 => Self::ConsoleTextInput,
                2 => Self::GuiPointer,
                3 => Self::DisplayScanout,
                4 => Self::BlockStorage,
                5 => Self::NetworkNic,
                _ => Self::PlatformAux,
            }
        }

        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::PlatformAux => "platform-aux",
                Self::ConsoleTextInput => "console-kbd",
                Self::GuiPointer => "gui-pointer",
                Self::DisplayScanout => "display-gpu",
                Self::BlockStorage => "block-storage",
                Self::NetworkNic => "network-nic",
            }
        }

        #[inline]
        #[must_use]
        pub const fn activation_policy(self) -> PeripheralActivationPolicy {
            match self {
                Self::GuiPointer => PeripheralActivationPolicy::Ring2GuiOnly,
                Self::NetworkNic => PeripheralActivationPolicy::OnDemandLinkEvent,
                Self::PlatformAux => PeripheralActivationPolicy::BootCore,
                Self::ConsoleTextInput | Self::DisplayScanout | Self::BlockStorage => {
                    PeripheralActivationPolicy::AlwaysActive
                }
            }
        }

        /// Classify a discovered device into its strict peripheral class.
        #[inline]
        #[must_use]
        pub const fn classify_device(desc: &DeviceDesc) -> Self {
            match DriverClassCluster::classify_device(desc) {
                DriverClassCluster::StorageBlock => Self::BlockStorage,
                DriverClassCluster::DisplayGpu => Self::DisplayScanout,
                DriverClassCluster::AccelNet => Self::NetworkNic,
                DriverClassCluster::InputHid => {
                    if desc.class_code == 0x09 && desc.subclass == 0x02 {
                        Self::GuiPointer
                    } else {
                        Self::ConsoleTextInput
                    }
                }
                DriverClassCluster::BootCore | DriverClassCluster::PlatformBus => Self::PlatformAux,
            }
        }

        /// Classify a VirtIO-Input device by its verified hardware capability bits `(has_key, has_rel, has_abs)`.
        #[inline]
        #[must_use]
        pub const fn classify_virtio_input_caps(
            has_key: bool,
            has_rel: bool,
            has_abs: bool,
        ) -> Self {
            if has_abs || (has_rel && !has_key) {
                Self::GuiPointer
            } else {
                Self::ConsoleTextInput
            }
        }
    }

    /// Strict runtime activation policy bound to each [`PeripheralClass`].
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PeripheralActivationPolicy {
        #[default]
        BootCore = 0,
        AlwaysActive = 1,
        /// Hardware driver MUST ONLY be driven while Ring 2 GUI rendering is active.
        Ring2GuiOnly = 2,
        OnDemandLinkEvent = 3,
    }

    impl PeripheralActivationPolicy {
        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::BootCore => "boot-core",
                Self::AlwaysActive => "always-on",
                Self::Ring2GuiOnly => "ring2-gui-only",
                Self::OnDemandLinkEvent => "link-event",
            }
        }
    }

    /// Canonical 6-cluster architectural driver taxonomy for centralized Ring 1 management.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum DriverClassCluster {
        /// Ring 0 early boot/platform core (ACPI, APIC, IOMMU, HPET).
        #[default]
        BootCore = 0,
        /// Human input & HID devices (VirtIO-Input, xHCI HID, Tier-0 PS/2 fallback).
        InputHid = 1,
        /// Graphics, display scanout, and GPU acceleration (GOP, Bochs, VirtIO-GPU).
        DisplayGpu = 2,
        /// Persistent block & storage controllers (VirtIO-Blk, NVMe, AHCI).
        StorageBlock = 3,
        /// PCIe bridges, host controllers, and serial/platform management buses.
        PlatformBus = 4,
        /// Network interfaces & offloaded compute/crypto accelerators.
        AccelNet = 5,
    }

    impl DriverClassCluster {
        #[inline]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::BootCore),
                1 => Some(Self::InputHid),
                2 => Some(Self::DisplayGpu),
                3 => Some(Self::StorageBlock),
                4 => Some(Self::PlatformBus),
                5 => Some(Self::AccelNet),
                _ => None,
            }
        }

        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::BootCore => "boot-core",
                Self::InputHid => "input-hid",
                Self::DisplayGpu => "display-gpu",
                Self::StorageBlock => "storage-blk",
                Self::PlatformBus => "platform-bus",
                Self::AccelNet => "accel-net",
            }
        }

        /// Classify a discovered hardware device into its canonical architectural cluster.
        #[inline]
        #[must_use]
        pub const fn classify_device(desc: &DeviceDesc) -> Self {
            if desc.vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID {
                return match desc.device_id {
                    VIRTIO_SPEC_DEV_INPUT => Self::InputHid,
                    VIRTIO_SPEC_DEV_GPU => Self::DisplayGpu,
                    VIRTIO_SPEC_DEV_BLK_MODERN | VIRTIO_SPEC_DEV_BLK_TRANSITIONAL => {
                        Self::StorageBlock
                    }
                    _ => Self::AccelNet,
                };
            }
            if desc.bus_kind == BUS_KIND_USB_XHCI_HID {
                return Self::InputHid;
            }
            if desc.bus_kind == BUS_KIND_FIRMWARE_TABLE {
                return Self::BootCore;
            }
            match desc.class_code {
                0x01 => Self::StorageBlock,
                0x02 | 0x0B | 0x10 | 0x12 => Self::AccelNet,
                0x03 => Self::DisplayGpu,
                0x09 => Self::InputHid,
                0x0C if desc.subclass == 0x03 => Self::InputHid,
                0x06..=0x08 => Self::PlatformBus,
                _ => Self::BootCore,
            }
        }
    }

    /// Centralized Ring 1 driver mount policy.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DriverMountPolicy {
        #[default]
        BootRequired = 0,
        HotplugAuto = 1,
        OnDemand = 2,
        ManualAdmin = 3,
    }

    impl DriverMountPolicy {
        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::BootRequired => "boot-req",
                Self::HotplugAuto => "hotplug",
                Self::OnDemand => "on-demand",
                Self::ManualAdmin => "manual",
            }
        }
    }

    /// Hardware isolation tier governing where a driver executes.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DriverIsolationTier {
        #[default]
        Tier0EmergencyRing0 = 0,
        Tier1IsolatedCpl3 = 1,
        Tier2ServiceProxy = 2,
    }

    impl DriverIsolationTier {
        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Tier0EmergencyRing0 => "T0:R0",
                Self::Tier1IsolatedCpl3 => "T1:CPL3",
                Self::Tier2ServiceProxy => "T2:R1",
            }
        }
    }
}
