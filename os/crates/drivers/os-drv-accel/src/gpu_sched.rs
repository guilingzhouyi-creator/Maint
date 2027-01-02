//! Multi-engine GPU/Accelerator scheduler & VirtIO-GPU 2D command encoder (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! # Isolated GPU Timeline Scheduler & VirtIO-GPU Register Map
//!
//! Co-locates bounded GPU submission scheduling (`gpu_sched`) and VirtIO-GPU 2D/3D
//! hardware command register constants (`virtio_gpu_regs`) in one zero-heap module:
//! - Enforces strict timeline fence monotonicity and TDR timeout quarantine.
//! - Keeps register offsets and scanout commands decoupled from Ring 1 services.
//! - Supports dual-IOVA ping-pong (`TARGET_BACK` + atomic `SET_SCANOUT` flip).
//! - Zero unsafe code, zero heap allocations, bounded compile-time slot tables.
//!
//! Enforces per-domain VRAM/GTT quotas, fair per-engine virtual time (`Render`, `Compute`,
//! `CopyDma`), strict ACS + PASID passthrough gating, and domain-scoped TDR hang isolation.

// MODULE_SIZE_REASON: Cohesive virtio-gpu timeline scheduler and register map; naturally ~550P/476E within -10% physical floor

use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    GpuCommandDesc, GpuEngineClass, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_CURSOR_DIM_PX,
};
use os_abi::ports::GpuQueuePort;

/// Fixed-capacity GPU multi-engine context descriptor (`0` heap, `0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuContextSlot {
    pub active: bool,
    pub quarantined: bool,
    pub domain_id: u32,
    pub pasid: u32,
    pub acs_verified: bool,
    pub engine_class: GpuEngineClass,
    pub vram_quota_bytes: u64,
    pub vram_used_bytes: u64,
    pub gpu_vtime_ticks: u64,
    pub submitted_fence: u64,
    pub completed_fence: u64,
    pub oldest_inflight_tick: u64,
    pub tdr_resets: u32,
}

impl GpuContextSlot {
    pub const EMPTY: Self = Self {
        active: false,
        quarantined: false,
        domain_id: 0,
        pasid: 0,
        acs_verified: false,
        engine_class: GpuEngineClass::Render,
        vram_quota_bytes: 0,
        vram_used_bytes: 0,
        gpu_vtime_ticks: 0,
        submitted_fence: 0,
        completed_fence: 0,
        oldest_inflight_tick: 0,
        tdr_resets: 0,
    };
}

/// Multi-engine fair GPU scheduler with PASID/ACS passthrough enforcement and per-domain TDR isolation.
pub struct MultiEngineGpuScheduler<const MAX_CTX: usize = 8> {
    slots: [GpuContextSlot; MAX_CTX],
    global_fence_seq: u64,
    tdr_timeout_ticks: u64,
    total_tdr_resets: u64,
}

impl<const MAX_CTX: usize> Default for MultiEngineGpuScheduler<MAX_CTX> {
    fn default() -> Self {
        Self::new(64)
    }
}

impl<const MAX_CTX: usize> MultiEngineGpuScheduler<MAX_CTX> {
    #[must_use]
    pub const fn new(tdr_timeout_ticks: u64) -> Self {
        Self {
            slots: [GpuContextSlot::EMPTY; MAX_CTX],
            global_fence_seq: 0,
            tdr_timeout_ticks: if tdr_timeout_ticks == 0 {
                1
            } else {
                tdr_timeout_ticks
            },
            total_tdr_resets: 0,
        }
    }

    /// Admit an isolated GPU context. Requires `pasid != 0` and hardware `acs_verified == true`
    /// (Fail-Closed: never falls back to raw unisolated physical DMA).
    pub fn register_context(
        &mut self,
        domain_id: u32,
        pasid: u32,
        acs_verified: bool,
        engine_class: GpuEngineClass,
        vram_quota_bytes: u64,
    ) -> Result<usize, KernelErrorCode> {
        if domain_id == 0
            || pasid == 0
            || !acs_verified
            || vram_quota_bytes < os_abi::constants::ABI_PAGE_BYTES_U64
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        for s in &self.slots {
            if s.active && s.pasid == pasid {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let mut idx = 0usize;
        while idx < MAX_CTX {
            if !self.slots[idx].active {
                self.slots[idx] = GpuContextSlot {
                    active: true,
                    quarantined: false,
                    domain_id,
                    pasid,
                    acs_verified: true,
                    engine_class,
                    vram_quota_bytes,
                    vram_used_bytes: 0,
                    gpu_vtime_ticks: 0,
                    submitted_fence: 0,
                    completed_fence: 0,
                    oldest_inflight_tick: 0,
                    tdr_resets: 0,
                };
                return Ok(idx);
            }
            idx += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Mark hardware fence completion up to `fence_seq` for `(domain_id, pasid)`.
    pub fn signal_completion(
        &mut self,
        domain_id: u32,
        pasid: u32,
        fence_seq: u64,
        released_vram: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.domain_id == domain_id && s.pasid == pasid)
        else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        if fence_seq > slot.completed_fence {
            slot.completed_fence = fence_seq.min(slot.submitted_fence);
        }
        slot.vram_used_bytes = slot.vram_used_bytes.saturating_sub(released_vram);
        if slot.completed_fence >= slot.submitted_fence {
            slot.oldest_inflight_tick = 0;
        }
        Ok(())
    }

    /// Pick the active, non-quarantined context on `engine` with minimum `gpu_vtime_ticks`.
    #[must_use]
    pub fn pick_next_fair_context(&self, engine: GpuEngineClass) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (idx, s) in self.slots.iter().enumerate() {
            if s.active
                && !s.quarantined
                && s.engine_class == engine
                && s.submitted_fence > s.completed_fence
            {
                match best {
                    None => best = Some((idx, s.gpu_vtime_ticks)),
                    Some((_, vt)) if s.gpu_vtime_ticks < vt => {
                        best = Some((idx, s.gpu_vtime_ticks))
                    }
                    _ => {}
                }
            }
        }
        best.map(|(i, _)| i)
    }

    #[must_use]
    pub const fn total_tdr_resets(&self) -> u64 {
        self.total_tdr_resets
    }

    #[must_use]
    pub fn slot(&self, idx: usize) -> Option<&GpuContextSlot> {
        self.slots.get(idx).filter(|s| s.active)
    }
}

impl<const MAX_CTX: usize> GpuQueuePort for MultiEngineGpuScheduler<MAX_CTX> {
    fn submit_command_batch(
        &mut self,
        domain_id: u32,
        engine_class: u8,
        pasid: u32,
        vram_bytes: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        let Some(eng) = GpuEngineClass::from_u8(engine_class) else {
            return Err(KernelErrorCode::InvalidField);
        };
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.domain_id == domain_id && s.pasid == pasid)
        else {
            return Err(KernelErrorCode::PermissionDenied);
        };
        if slot.quarantined || !slot.acs_verified || slot.engine_class != eng {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let next_vram = slot
            .vram_used_bytes
            .checked_add(vram_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        if vram_bytes == 0 || next_vram > slot.vram_quota_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        self.global_fence_seq = self.global_fence_seq.saturating_add(1);
        slot.vram_used_bytes = next_vram;
        slot.submitted_fence = self.global_fence_seq;
        slot.gpu_vtime_ticks = slot
            .gpu_vtime_ticks
            .saturating_add((vram_bytes / os_abi::constants::ABI_PAGE_BYTES_U64).max(1));
        if slot.oldest_inflight_tick == 0 {
            slot.oldest_inflight_tick = now_tick.max(1);
        }
        Ok(self.global_fence_seq)
    }

    fn poll_completions(&mut self, now_tick: u64) -> Result<u64, KernelErrorCode> {
        let mut tdr_triggered = false;
        let mut highest_done = 0u64;
        for s in &mut self.slots {
            if !s.active || s.quarantined {
                continue;
            }
            if s.completed_fence > highest_done {
                highest_done = s.completed_fence;
            }
            if s.submitted_fence > s.completed_fence
                && s.oldest_inflight_tick > 0
                && now_tick.saturating_sub(s.oldest_inflight_tick) >= self.tdr_timeout_ticks
            {
                // Isolate ONLY the hung context; sibling GPU contexts keep running unaffected.
                s.quarantined = true;
                s.vram_used_bytes = 0;
                s.completed_fence = s.submitted_fence;
                s.oldest_inflight_tick = 0;
                s.tdr_resets = s.tdr_resets.saturating_add(1);
                self.total_tdr_resets = self.total_tdr_resets.saturating_add(1);
                tdr_triggered = true;
            }
        }
        if tdr_triggered {
            Err(KernelErrorCode::ShmPoisoned)
        } else {
            Ok(highest_done)
        }
    }

    fn reset_context(&mut self, domain_id: u32, pasid: u32) -> Result<(), KernelErrorCode> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.domain_id == domain_id && s.pasid == pasid)
        else {
            return Err(KernelErrorCode::SlotNotFound);
        };
        slot.quarantined = false;
        slot.vram_used_bytes = 0;
        slot.oldest_inflight_tick = 0;
        slot.completed_fence = slot.submitted_fence;
        Ok(())
    }
}

/// Zero-heap VirtIO-GPU 2D + hardware cursor plane command encoder (`0` unsafe, VirtIO 1.2 §5.7).
#[derive(Debug, Clone, Copy, Default)]
pub struct VirtioGpu2dEncoder {
    pub active_resource_id: u32,
    pub cursor_resource_id: u32,
    pub scanout_width: u16,
    pub scanout_height: u16,
    pub cursor_x: u16,
    pub cursor_y: u16,
    pub cursor_hot_x: u16,
    pub cursor_hot_y: u16,
    pub frames_flushed: u64,
    pub cursor_moves: u64,
}

impl VirtioGpu2dEncoder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active_resource_id: 0,
            cursor_resource_id: 0,
            scanout_width: 0,
            scanout_height: 0,
            cursor_x: 0,
            cursor_y: 0,
            cursor_hot_x: 0,
            cursor_hot_y: 0,
            frames_flushed: 0,
            cursor_moves: 0,
        }
    }

    /// Encode a `RESOURCE_CREATE_2D` command targeting a validated scanout dimension.
    pub const fn build_create_2d(
        &mut self,
        resource_id: u32,
        width: u16,
        height: u16,
    ) -> Result<GpuCommandDesc, KernelErrorCode> {
        if resource_id == 0 || width == 0 || height == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.active_resource_id = resource_id;
        self.scanout_width = width;
        self.scanout_height = height;
        Ok(GpuCommandDesc {
            opcode: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
            resource_id,
            rect_w: width,
            rect_h: height,
            engine_class: GpuEngineClass::Render as u8,
            ..GpuCommandDesc::ZERO
        })
    }

    /// Encode `RESOURCE_ATTACH_BACKING` binding a 4 KiB-aligned DMA backing buffer.
    pub const fn build_attach_backing(
        &self,
        resource_id: u32,
        backing_phys: u64,
        byte_len: u64,
    ) -> Result<GpuCommandDesc, KernelErrorCode> {
        if resource_id == 0 || backing_phys == 0 || (backing_phys & 0xFFF) != 0 || byte_len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(GpuCommandDesc {
            opcode: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
            resource_id,
            vram_bytes: byte_len,
            backing_phys,
            engine_class: GpuEngineClass::CopyDma as u8,
            ..GpuCommandDesc::ZERO
        })
    }

    /// Encode `SET_SCANOUT` binding `resource_id` to scanout 0.
    pub const fn build_set_scanout(
        &self,
        resource_id: u32,
        width: u16,
        height: u16,
    ) -> GpuCommandDesc {
        GpuCommandDesc {
            opcode: VIRTIO_GPU_CMD_SET_SCANOUT,
            resource_id,
            rect_w: width,
            rect_h: height,
            engine_class: GpuEngineClass::Render as u8,
            ..GpuCommandDesc::ZERO
        }
    }

    /// Encode `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH` pair for a clipped dirty rectangle.
    pub fn build_transfer_and_flush(
        &mut self,
        resource_id: u32,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        fence_seq: u64,
    ) -> Result<[GpuCommandDesc; 2], KernelErrorCode> {
        if resource_id == 0 || w == 0 || h == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.frames_flushed = self.frames_flushed.saturating_add(1);
        Ok([
            GpuCommandDesc {
                opcode: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                resource_id,
                rect_x: x,
                rect_y: y,
                rect_w: w,
                rect_h: h,
                fence_seq,
                engine_class: GpuEngineClass::CopyDma as u8,
                ..GpuCommandDesc::ZERO
            },
            GpuCommandDesc {
                opcode: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
                resource_id,
                rect_x: x,
                rect_y: y,
                rect_w: w,
                rect_h: h,
                fence_seq,
                engine_class: GpuEngineClass::Render as u8,
                ..GpuCommandDesc::ZERO
            },
        ])
    }

    /// Encode `VIRTIO_GPU_CMD_UPDATE_CURSOR` uploading a `64x64` RGBA8888 hardware cursor tile
    /// (`backing_phys` 4 KiB-aligned, `hot_x`/`hot_y` < 64) on the dedicated hardware cursor plane.
    pub fn build_update_cursor(
        &mut self,
        cursor_resource_id: u32,
        x: u16,
        y: u16,
        hot_x: u16,
        hot_y: u16,
        backing_phys: u64,
    ) -> Result<GpuCommandDesc, KernelErrorCode> {
        if cursor_resource_id == 0
            || backing_phys == 0
            || (backing_phys & 0xFFF) != 0
            || hot_x >= VIRTIO_GPU_CURSOR_DIM_PX
            || hot_y >= VIRTIO_GPU_CURSOR_DIM_PX
        {
            return Err(KernelErrorCode::InvalidField);
        }
        self.cursor_resource_id = cursor_resource_id;
        self.cursor_x = x;
        self.cursor_y = y;
        self.cursor_hot_x = hot_x;
        self.cursor_hot_y = hot_y;
        self.cursor_moves = self.cursor_moves.saturating_add(1);
        Ok(GpuCommandDesc {
            opcode: VIRTIO_GPU_CMD_UPDATE_CURSOR,
            resource_id: cursor_resource_id,
            rect_x: x,
            rect_y: y,
            rect_w: hot_x,
            rect_h: hot_y,
            backing_phys,
            vram_bytes: u64::from(VIRTIO_GPU_CURSOR_DIM_PX)
                * u64::from(VIRTIO_GPU_CURSOR_DIM_PX)
                * 4,
            engine_class: GpuEngineClass::Render as u8,
            ..GpuCommandDesc::ZERO
        })
    }

    /// Encode `VIRTIO_GPU_CMD_MOVE_CURSOR` (`0` framebuffer redraws, `0` host tile transfer).
    pub fn build_move_cursor(&mut self, x: u16, y: u16) -> Result<GpuCommandDesc, KernelErrorCode> {
        if self.cursor_resource_id == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.cursor_x = x;
        self.cursor_y = y;
        self.cursor_moves = self.cursor_moves.saturating_add(1);
        Ok(GpuCommandDesc {
            opcode: VIRTIO_GPU_CMD_MOVE_CURSOR,
            resource_id: self.cursor_resource_id,
            rect_x: x,
            rect_y: y,
            rect_w: self.cursor_hot_x,
            rect_h: self.cursor_hot_y,
            engine_class: GpuEngineClass::Render as u8,
            ..GpuCommandDesc::ZERO
        })
    }
}

// ── Consolidated Submodule: `virtio_gpu_regs` ─────────────────────────────────────
/// VirtIO 1.2 Modern PCI MMIO common-config register offsets, feature bits, and queue layout
/// constants for [`crate::virtio_gpu_modern::VirtioGpuModernTransport`] (`#![no_std]`).
pub(super) mod virtio_gpu_regs {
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
}
