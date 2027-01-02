//! Zero-unsafe Isolated CPL3 GPU & Accelerator Driver Process (`os-gpudrv-bin`, `\EFI\OS\GPUDRV.ELF`).
//!
//! Executes strictly inside isolated hardware address space `ASID=6` (`ProcessRealm::DriverHost`):
//! - Zero Ring 1 service dependencies, zero `os-alloc`, zero access to `ConsoleShmPortal` or storage schemas.
//! - Services opaque `GpuCommandDesc` submissions from its dedicated 4 KiB [`GpuDrvPortal`] SHM
//!   using `MultiEngineGpuScheduler` (PASID + ACS + TDR isolation) and `VirtioGpu2dEncoder`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use core::sync::atomic::{Ordering, fence};

use os_abi::block_abi::{MmioWidth, MmioWindowPort};
use os_abi::constants::{ABI_VERSION, KERN_DRV_GPU_SHM_VA};
use os_abi::cursor_config::{CURSOR_COMP_DEFAULT, CURSOR_SIZE_PCT_DEFAULT};
use os_abi::cursor_plane::{CursorRenderStyle, sample_custom_cursor_bgra};
use os_abi::display_scale::DisplayScaleMetrics;
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    GPU_CQE_STAGE_FLUSH_ACKED, GPU_CQE_STAGE_PRESENTED, GPU_CQE_STAGE_RELEASED,
    GPU_CQE_STAGE_SUBMITTED, GPUCUR_OFF_ACCENT_BGRX, GPUCUR_OFF_COMP_MASK, GPUCUR_OFF_FILL_BGRX,
    GPUCUR_OFF_HOT_XY, GPUCUR_OFF_OPACITY, GPUCUR_OFF_OUTLINE_BGRX, GPUCUR_OFF_SHADOW_ALPHA,
    GPUCUR_OFF_SIZE_PCT, GPUDRV_BACKEND_NONE, GPUDRV_BACKEND_VIRTIO_GPU_2D,
    GPUDRV_CMD_FLAG_FLUSH_ONLY, GPUDRV_CMD_FLAG_FULL_FLIP, GPUDRV_CMD_FLAG_HIDE_CURSOR,
    GPUDRV_CMD_FLAG_NO_FLUSH, GPUDRV_CMD_FLAG_REBAKE_CURSOR, GPUDRV_CMD_FLAG_TARGET_BACK,
    GPUDRV_CMD_RING_SLOTS, GPUDRV_CQE_RING_SLOTS, GPUDRV_HW_FLAG_HW_CURSOR,
    GPUDRV_HW_FLAG_IOMMU_REQUIRED, GPUDRV_PORTAL_MAGIC, GPUDRV_SHM_BYTES, GPUDRV_STATE_READY,
    GPUDRV_STATE_TDR_RESET, GPUHW_OFF_BAR_LEN_BYTES, GPUHW_OFF_BAR_VA, GPUHW_OFF_COMMON_OFF,
    GPUHW_OFF_CTRL_DMA_IOVA, GPUHW_OFF_CTRL_DMA_VA, GPUHW_OFF_CURSOR_DMA_IOVA,
    GPUHW_OFF_CURSOR_DMA_VA, GPUHW_OFF_DEVICE_OFF, GPUHW_OFF_FLAGS, GPUHW_OFF_NOTIFY_MULT,
    GPUHW_OFF_NOTIFY_OFF, GPUHW_OFF_PIXEL_FMT, GPUHW_OFF_SCANOUT_BYTES, GPUHW_OFF_SCANOUT_H,
    GPUHW_OFF_SCANOUT_IOVA, GPUHW_OFF_SCANOUT_IOVA_ALT, GPUHW_OFF_SCANOUT_STRIDE_PX,
    GPUHW_OFF_SCANOUT_W, GPUPORTAL_OFF_ABI_VER, GPUPORTAL_OFF_BACKEND_KIND,
    GPUPORTAL_OFF_CMD_CONS_TAIL, GPUPORTAL_OFF_CMD_PROD_HEAD, GPUPORTAL_OFF_CMD_RING,
    GPUPORTAL_OFF_COMPLETED_FENCE, GPUPORTAL_OFF_CQE_CONS_TAIL, GPUPORTAL_OFF_CQE_PROD_HEAD,
    GPUPORTAL_OFF_CQE_RING, GPUPORTAL_OFF_CURSOR_SPEC, GPUPORTAL_OFF_DRIVER_READY,
    GPUPORTAL_OFF_FRAMES_FLUSHED, GPUPORTAL_OFF_HOST_STATE, GPUPORTAL_OFF_HW_GRANT,
    GPUPORTAL_OFF_MAGIC, GPUPORTAL_OFF_STATE, GPUPORTAL_OFF_TDR_RESETS, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_CURSOR_DIM_PX,
};
use os_abi::ports::{
    DRIVER_HOST_KIND_GPU, DriverHealthDigest, DriverHostPort, DriverHostState, GpuQueuePort,
};
use os_arch_x86_64::{CheckedMmioWindow, WindowDmaRegion};
use os_drv_accel::{
    MultiEngineGpuScheduler, VIRTIO_GPU_DMA_BYTES, VirtioGpuBarLayout, VirtioGpuModernTransport,
};
use os_user_rt::{sys_clock_read, sys_exit_console, sys_wait_notify};

/// Zero-heap lifecycle & health state implementing [`DriverHostPort`] for `os-gpudrv-bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuDrvHostState {
    pub state: DriverHostState,
    pub grant_epoch: u32,
    pub completed_fence: u64,
    pub frames_flushed: u64,
    pub tdr_resets: u32,
}

impl GpuDrvHostState {
    pub const ZERO: Self = Self {
        state: DriverHostState::Unbound,
        grant_epoch: 0,
        completed_fence: 0,
        frames_flushed: 0,
        tdr_resets: 0,
    };
}

impl DriverHostPort for GpuDrvHostState {
    fn driver_kind(&self) -> u8 {
        DRIVER_HOST_KIND_GPU
    }

    fn init_host(&mut self, grant_epoch: u32) -> Result<(), KernelErrorCode> {
        if grant_epoch == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.grant_epoch = grant_epoch;
        self.state = DriverHostState::Ready;
        Ok(())
    }

    fn step_once(&mut self) -> Result<u32, KernelErrorCode> {
        if self.state != DriverHostState::Ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(0)
    }

    fn health_digest(&self) -> DriverHealthDigest {
        DriverHealthDigest {
            driver_kind: DRIVER_HOST_KIND_GPU,
            state: self.state as u8,
            restart_count: 0,
            grant_epoch: self.grant_epoch,
            ops_completed: self.frames_flushed,
            fault_count: self.tdr_resets,
            last_err_code: 0,
            reserved0: 0,
            queue_depth: 0,
            reserved1: 0,
        }
    }

    fn quiesce_host(&mut self) -> Result<(), KernelErrorCode> {
        self.state = DriverHostState::Quiesced;
        Ok(())
    }
}

type HwGpuTransport = VirtioGpuModernTransport<CheckedMmioWindow, WindowDmaRegion>;

fn read_cursor_style(shm: &CheckedMmioWindow, base_scale: u16) -> CursorRenderStyle {
    let cs = GPUPORTAL_OFF_CURSOR_SPEC;
    let size_pct = shm
        .read(cs + GPUCUR_OFF_SIZE_PCT, MmioWidth::U16)
        .unwrap_or(0) as u16;
    if size_pct == 0 {
        return CursorRenderStyle {
            base_scale,
            ..CursorRenderStyle::NATIVE_DEFAULT
        };
    }
    let hot_xy = shm
        .read(cs + GPUCUR_OFF_HOT_XY, MmioWidth::U8)
        .unwrap_or(0x11) as u8;
    let comp_mask = shm
        .read(cs + GPUCUR_OFF_COMP_MASK, MmioWidth::U16)
        .unwrap_or(u64::from(CURSOR_COMP_DEFAULT)) as u16;
    let shadow_alpha = shm
        .read(cs + GPUCUR_OFF_SHADOW_ALPHA, MmioWidth::U8)
        .unwrap_or(108) as u8;
    let opacity = shm
        .read(cs + GPUCUR_OFF_OPACITY, MmioWidth::U8)
        .unwrap_or(255) as u8;
    let fill_px = shm
        .read(cs + GPUCUR_OFF_FILL_BGRX, MmioWidth::U32)
        .unwrap_or(u64::from(os_abi::color_abi::CURSOR_DEFAULT_FILL_RGB)) as u32;
    let outline_px =
        shm.read(cs + GPUCUR_OFF_OUTLINE_BGRX, MmioWidth::U32)
            .unwrap_or(u64::from(os_abi::color_abi::CURSOR_DEFAULT_OUTLINE_RGB)) as u32;
    let accent_px =
        shm.read(cs + GPUCUR_OFF_ACCENT_BGRX, MmioWidth::U32)
            .unwrap_or(u64::from(os_abi::color_abi::CURSOR_DEFAULT_ACCENT_RGB)) as u32;
    CursorRenderStyle {
        base_scale,
        size_pct: if size_pct == 0 {
            CURSOR_SIZE_PCT_DEFAULT
        } else {
            size_pct
        },
        component_mask: comp_mask,
        fill_px,
        outline_px,
        accent_px,
        shadow_alpha,
        opacity: opacity.max(64),
        hot_x_16: (hot_xy & 0x0F).min(15),
        hot_y_16: ((hot_xy >> 4) & 0x0F).min(15),
    }
}

fn rebake_cursor_tile(shm: &CheckedMmioWindow, cursor_va: u64, base_scale: u16) {
    let dim = usize::from(VIRTIO_GPU_CURSOR_DIM_PX);
    if cursor_va == 0 {
        return;
    }
    let Ok(cwin) = CheckedMmioWindow::new_checked(cursor_va, dim * dim * 4) else {
        return;
    };
    let style = read_cursor_style(shm, base_scale);
    let mut py = 0u32;
    while py < dim as u32 {
        let mut px = 0u32;
        while px < dim as u32 {
            let argb = sample_custom_cursor_bgra(px, py, &style);
            let off = ((py as usize) * dim + (px as usize)) * 4;
            let _ = cwin.write(off, MmioWidth::U32, u64::from(argb));
            px += 1;
        }
        py += 1;
    }
    fence(Ordering::Release);
}

fn init_granted_virtio_gpu(shm: &CheckedMmioWindow) -> (Option<HwGpuTransport>, u64, u16) {
    let g = GPUPORTAL_OFF_HW_GRANT;
    let bar_va = shm.read(g + GPUHW_OFF_BAR_VA, MmioWidth::U64).unwrap_or(0);
    let dma_va = shm
        .read(g + GPUHW_OFF_CTRL_DMA_VA, MmioWidth::U64)
        .unwrap_or(0);
    let dma_iova = shm
        .read(g + GPUHW_OFF_CTRL_DMA_IOVA, MmioWidth::U64)
        .unwrap_or(0);
    let scanout_iova = shm
        .read(g + GPUHW_OFF_SCANOUT_IOVA, MmioWidth::U64)
        .unwrap_or(0);
    let cursor_va = shm
        .read(g + GPUHW_OFF_CURSOR_DMA_VA, MmioWidth::U64)
        .unwrap_or(0);
    let cursor_iova = shm
        .read(g + GPUHW_OFF_CURSOR_DMA_IOVA, MmioWidth::U64)
        .unwrap_or(0);
    let bar_len = shm
        .read(g + GPUHW_OFF_BAR_LEN_BYTES, MmioWidth::U32)
        .unwrap_or(0) as usize;
    let common_off = shm
        .read(g + GPUHW_OFF_COMMON_OFF, MmioWidth::U32)
        .unwrap_or(0) as usize;
    let notify_off = shm
        .read(g + GPUHW_OFF_NOTIFY_OFF, MmioWidth::U32)
        .unwrap_or(0) as usize;
    let notify_mult = shm
        .read(g + GPUHW_OFF_NOTIFY_MULT, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let device_off = shm
        .read(g + GPUHW_OFF_DEVICE_OFF, MmioWidth::U32)
        .unwrap_or(0) as usize;
    let scanout_bytes = shm
        .read(g + GPUHW_OFF_SCANOUT_BYTES, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let scanout_w = shm
        .read(g + GPUHW_OFF_SCANOUT_W, MmioWidth::U16)
        .unwrap_or(0) as u16;
    let scanout_h = shm
        .read(g + GPUHW_OFF_SCANOUT_H, MmioWidth::U16)
        .unwrap_or(0) as u16;
    let scanout_stride_px = shm
        .read(g + GPUHW_OFF_SCANOUT_STRIDE_PX, MmioWidth::U16)
        .unwrap_or(0) as u16;
    let pixel_fmt = shm
        .read(g + GPUHW_OFF_PIXEL_FMT, MmioWidth::U16)
        .unwrap_or(0) as u16;
    let hw_flags = shm.read(g + GPUHW_OFF_FLAGS, MmioWidth::U32).unwrap_or(0) as u32;
    let scanout_iova_alt = shm
        .read(g + GPUHW_OFF_SCANOUT_IOVA_ALT, MmioWidth::U64)
        .unwrap_or(0);

    if bar_va == 0 || dma_va == 0 || dma_iova == 0 || bar_len < 4096 {
        return (None, 0, 1);
    }
    let Ok(mmio) = CheckedMmioWindow::new_checked(bar_va, bar_len) else {
        return (None, 0, 1);
    };
    let Ok(dma_win) = CheckedMmioWindow::new_checked(dma_va, VIRTIO_GPU_DMA_BYTES) else {
        return (None, 0, 1);
    };
    let Ok(dma) = WindowDmaRegion::new(dma_iova, dma_win) else {
        return (None, 0, 1);
    };
    let layout = VirtioGpuBarLayout {
        common_off,
        notify_off,
        notify_off_multiplier: notify_mult,
        device_off,
    };
    let req_iommu = (hw_flags & GPUDRV_HW_FLAG_IOMMU_REQUIRED) != 0;
    let Ok(mut tr) = HwGpuTransport::init(mmio, dma, layout, req_iommu) else {
        return (None, 0, 1);
    };
    let _ = tr.get_display_info();
    if scanout_iova != 0
        && scanout_w != 0
        && scanout_h != 0
        && scanout_bytes != 0
        && tr
            .init_double_buffered_scanout_dual(
                scanout_w,
                scanout_h,
                scanout_stride_px.max(scanout_w),
                pixel_fmt,
                scanout_iova,
                if scanout_iova_alt != 0 {
                    scanout_iova_alt
                } else {
                    scanout_iova
                },
                scanout_bytes,
            )
            .is_err()
    {
        return (None, 0, 1);
    }
    let cur_scale = DisplayScaleMetrics::new(scanout_w, scanout_h).pointer_scale_px();
    if (hw_flags & GPUDRV_HW_FLAG_HW_CURSOR) != 0 && cursor_iova != 0 {
        rebake_cursor_tile(shm, cursor_va, cur_scale);
        let _ = tr.init_cursor_resource(cursor_iova);
    }
    (Some(tr), cursor_va, cur_scale)
}

#[derive(Clone, Copy)]
struct GpuCqeRecord {
    fence_seq: u64,
    present_ts_us: u64,
    stage_mask: u8,
    active_slot: u8,
    status: u16,
    err_code: u32,
    revocation_epoch: u32,
}

fn push_gpu_cqe(shm: &CheckedMmioWindow, cqe: GpuCqeRecord) {
    let head = shm
        .read(GPUPORTAL_OFF_CQE_PROD_HEAD, MmioWidth::U32)
        .unwrap_or(0) as u32;
    let tail = shm
        .read(GPUPORTAL_OFF_CQE_CONS_TAIL, MmioWidth::U32)
        .unwrap_or(0) as u32;
    if head.wrapping_sub(tail) >= GPUDRV_CQE_RING_SLOTS as u32 {
        return;
    }
    let off = GPUPORTAL_OFF_CQE_RING + ((head as usize) & (GPUDRV_CQE_RING_SLOTS - 1)) * 32;
    let meta = u64::from(cqe.stage_mask)
        | (u64::from(cqe.active_slot) << 8)
        | (u64::from(cqe.status) << 16)
        | (u64::from(cqe.err_code) << 32);
    let _ = shm.write(off, MmioWidth::U64, cqe.fence_seq);
    let _ = shm.write(off + 8, MmioWidth::U64, cqe.present_ts_us);
    let _ = shm.write(off + 16, MmioWidth::U64, meta);
    let _ = shm.write(off + 24, MmioWidth::U64, u64::from(cqe.revocation_epoch));
    fence(Ordering::Release);
    let _ = shm.write(
        GPUPORTAL_OFF_CQE_PROD_HEAD,
        MmioWidth::U32,
        u64::from(head.wrapping_add(1)),
    );
}

/// Safe entry point executed inside isolated CPL3 `GPUDRV.ELF` (`ASID=9`, `ProcessRealm::DriverHost`).
pub fn run_gpudrv(shm_va: u64) -> ! {
    let base = if shm_va != 0 {
        shm_va
    } else {
        KERN_DRV_GPU_SHM_VA
    };
    let Ok(shm) = CheckedMmioWindow::new_checked(base, GPUDRV_SHM_BYTES) else {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    };
    let magic = shm.read(GPUPORTAL_OFF_MAGIC, MmioWidth::U32).unwrap_or(0) as u32;
    let ver = shm.read(GPUPORTAL_OFF_ABI_VER, MmioWidth::U16).unwrap_or(0) as u16;
    if magic != GPUDRV_PORTAL_MAGIC || ver != ABI_VERSION {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    }

    let mut host = GpuDrvHostState::ZERO;
    let _ = host.init_host(1);
    let (mut hw_gpu, cursor_va, cur_scale) = init_granted_virtio_gpu(&shm);
    let backend_kind = if hw_gpu.is_some() {
        GPUDRV_BACKEND_VIRTIO_GPU_2D
    } else {
        GPUDRV_BACKEND_NONE
    };
    let _ = shm.write(
        GPUPORTAL_OFF_BACKEND_KIND,
        MmioWidth::U8,
        u64::from(backend_kind),
    );
    let _ = shm.write(GPUPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 1);
    let _ = shm.write(
        GPUPORTAL_OFF_STATE,
        MmioWidth::U16,
        u64::from(GPUDRV_STATE_READY),
    );
    let _ = shm.write(
        GPUPORTAL_OFF_HOST_STATE,
        MmioWidth::U8,
        u64::from(host.state as u8),
    );
    fence(Ordering::Release);

    let mut sched: MultiEngineGpuScheduler<8> = MultiEngineGpuScheduler::new(64);
    let mut completed_fence = 0u64;
    let mut frames_flushed = 0u64;

    let _ = sys_wait_notify(0);
    loop {
        fence(Ordering::Acquire);
        let head = shm
            .read(GPUPORTAL_OFF_CMD_PROD_HEAD, MmioWidth::U32)
            .unwrap_or(0) as u32;
        let mut tail = shm
            .read(GPUPORTAL_OFF_CMD_CONS_TAIL, MmioWidth::U32)
            .unwrap_or(0) as u32;
        let now_tick = sys_clock_read();
        if head == tail {
            if sched.poll_completions(now_tick).is_err() {
                host.state = DriverHostState::Faulted;
                host.tdr_resets = host.tdr_resets.saturating_add(1);
                let _ = shm.write(
                    GPUPORTAL_OFF_HOST_STATE,
                    MmioWidth::U8,
                    u64::from(host.state as u8),
                );
                let _ = shm.write(
                    GPUPORTAL_OFF_TDR_RESETS,
                    MmioWidth::U64,
                    sched.total_tdr_resets(),
                );
                let _ = shm.write(
                    GPUPORTAL_OFF_STATE,
                    MmioWidth::U16,
                    u64::from(GPUDRV_STATE_TDR_RESET),
                );
            }
            let _ = sys_wait_notify(0);
            continue;
        }
        let mut budget = GPUDRV_CMD_RING_SLOTS;
        while tail != head && budget > 0 {
            budget -= 1;
            let slot_off =
                GPUPORTAL_OFF_CMD_RING + ((tail as usize) & (GPUDRV_CMD_RING_SLOTS - 1)) * 64;
            let opcode = shm.read(slot_off, MmioWidth::U32).unwrap_or(0) as u32;
            let domain_id = shm.read(slot_off + 4, MmioWidth::U32).unwrap_or(0) as u32;
            let pasid = shm.read(slot_off + 8, MmioWidth::U32).unwrap_or(0) as u32;
            let rect_x = shm.read(slot_off + 16, MmioWidth::U16).unwrap_or(0) as u16;
            let rect_y = shm.read(slot_off + 18, MmioWidth::U16).unwrap_or(0) as u16;
            let rect_w = shm.read(slot_off + 20, MmioWidth::U16).unwrap_or(0) as u16;
            let rect_h = shm.read(slot_off + 22, MmioWidth::U16).unwrap_or(0) as u16;
            let engine_class = shm.read(slot_off + 24, MmioWidth::U8).unwrap_or(0) as u8;
            let flags = shm.read(slot_off + 25, MmioWidth::U8).unwrap_or(0) as u8;
            let rev_epoch = shm.read(slot_off + 28, MmioWidth::U32).unwrap_or(0) as u32;
            let vram_bytes = shm.read(slot_off + 32, MmioWidth::U64).unwrap_or(0);
            let fence_seq = shm.read(slot_off + 40, MmioWidth::U64).unwrap_or(0);
            if opcode == VIRTIO_GPU_CMD_RESOURCE_FLUSH
                || opcode == VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D
            {
                let no_flush = (flags & GPUDRV_CMD_FLAG_NO_FLUSH) != 0;
                let flush_only = (flags & GPUDRV_CMD_FLAG_FLUSH_ONLY) != 0;
                let full_flip = (flags & GPUDRV_CMD_FLAG_FULL_FLIP) != 0;
                let target_back = (flags & GPUDRV_CMD_FLAG_TARGET_BACK) != 0;
                let mut gpu_failed = false;
                if let Some(gpu) = hw_gpu.as_mut() {
                    let res = if no_flush && target_back {
                        gpu.transfer_dirty_rect_to_back(rect_x, rect_y, rect_w, rect_h)
                    } else if no_flush {
                        gpu.transfer_dirty_rect(rect_x, rect_y, rect_w, rect_h)
                    } else if flush_only && full_flip {
                        gpu.flip_and_flush_back(rect_x, rect_y, rect_w, rect_h)
                    } else if flush_only {
                        gpu.flush_dirty_rect(rect_x, rect_y, rect_w, rect_h)
                    } else {
                        gpu.present_rect(rect_x, rect_y, rect_w, rect_h, full_flip)
                    };
                    if res.is_err() {
                        let _ = gpu.quiesce_and_reset();
                        gpu_failed = true;
                    }
                }
                if gpu_failed {
                    hw_gpu = None;
                    host.state = DriverHostState::Faulted;
                    host.tdr_resets = host.tdr_resets.saturating_add(1);
                    let _ = shm.write(
                        GPUPORTAL_OFF_HOST_STATE,
                        MmioWidth::U8,
                        u64::from(host.state as u8),
                    );
                    let _ = shm.write(GPUPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 0);
                    let _ = shm.write(
                        GPUPORTAL_OFF_BACKEND_KIND,
                        MmioWidth::U8,
                        u64::from(GPUDRV_BACKEND_NONE),
                    );
                    let _ = shm.write(
                        GPUPORTAL_OFF_STATE,
                        MmioWidth::U16,
                        u64::from(GPUDRV_STATE_TDR_RESET),
                    );
                    let _ = shm.write(
                        GPUPORTAL_OFF_TDR_RESETS,
                        MmioWidth::U64,
                        sched.total_tdr_resets().saturating_add(1),
                    );
                    push_gpu_cqe(
                        &shm,
                        GpuCqeRecord {
                            fence_seq,
                            present_ts_us: now_tick,
                            stage_mask: GPU_CQE_STAGE_SUBMITTED,
                            active_slot: u8::from(full_flip),
                            status: 1,
                            err_code: KernelErrorCode::Busy as u32,
                            revocation_epoch: rev_epoch,
                        },
                    );
                    fence(Ordering::Release);
                } else {
                    let stages = if no_flush {
                        GPU_CQE_STAGE_SUBMITTED
                    } else {
                        frames_flushed = frames_flushed.saturating_add(1);
                        GPU_CQE_STAGE_SUBMITTED
                            | GPU_CQE_STAGE_FLUSH_ACKED
                            | GPU_CQE_STAGE_PRESENTED
                            | GPU_CQE_STAGE_RELEASED
                    };
                    push_gpu_cqe(
                        &shm,
                        GpuCqeRecord {
                            fence_seq,
                            present_ts_us: now_tick,
                            stage_mask: stages,
                            active_slot: u8::from(full_flip),
                            status: 0,
                            err_code: 0,
                            revocation_epoch: rev_epoch,
                        },
                    );
                }
                if fence_seq > completed_fence {
                    completed_fence = fence_seq;
                }
            } else if opcode == VIRTIO_GPU_CMD_UPDATE_CURSOR || opcode == VIRTIO_GPU_CMD_MOVE_CURSOR
            {
                if let Some(gpu) = hw_gpu.as_mut() {
                    let hide = (flags & GPUDRV_CMD_FLAG_HIDE_CURSOR) != 0;
                    let rebake = (flags & GPUDRV_CMD_FLAG_REBAKE_CURSOR) != 0;
                    if rebake {
                        rebake_cursor_tile(&shm, cursor_va, cur_scale);
                    }
                    let _ = gpu.set_cursor_visible(
                        opcode == VIRTIO_GPU_CMD_UPDATE_CURSOR || hide || rebake,
                        !hide,
                        rect_x,
                        rect_y,
                        rect_w,
                        rect_h,
                    );
                }
                if fence_seq > completed_fence {
                    completed_fence = fence_seq;
                }
            } else if let Ok(seq) =
                sched.submit_command_batch(domain_id, engine_class, pasid, vram_bytes, now_tick)
            {
                let _ = sched.signal_completion(domain_id, pasid, seq, vram_bytes);
                completed_fence = completed_fence.max(seq);
                push_gpu_cqe(
                    &shm,
                    GpuCqeRecord {
                        fence_seq: seq,
                        present_ts_us: now_tick,
                        stage_mask: GPU_CQE_STAGE_SUBMITTED | GPU_CQE_STAGE_RELEASED,
                        active_slot: 0,
                        status: 0,
                        err_code: 0,
                        revocation_epoch: rev_epoch,
                    },
                );
            }
            tail = tail.wrapping_add(1);
        }
        host.completed_fence = completed_fence;
        host.frames_flushed = frames_flushed;
        let _ = host.step_once();
        let _ = shm.write(
            GPUPORTAL_OFF_COMPLETED_FENCE,
            MmioWidth::U64,
            completed_fence,
        );
        let _ = shm.write(GPUPORTAL_OFF_FRAMES_FLUSHED, MmioWidth::U64, frames_flushed);
        fence(Ordering::Release);
        let _ = shm.write(GPUPORTAL_OFF_CMD_CONS_TAIL, MmioWidth::U32, u64::from(tail));
        let _ = sys_wait_notify(0);
    }
}
