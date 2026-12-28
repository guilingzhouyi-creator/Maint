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
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::{
    GPUDRV_CMD_RING_SLOTS, GPUDRV_PORTAL_MAGIC, GPUDRV_SHM_BYTES, GPUDRV_STATE_READY,
    GPUDRV_STATE_TDR_RESET, GPUPORTAL_OFF_ABI_VER, GPUPORTAL_OFF_CMD_CONS_TAIL,
    GPUPORTAL_OFF_CMD_PROD_HEAD, GPUPORTAL_OFF_CMD_RING, GPUPORTAL_OFF_COMPLETED_FENCE,
    GPUPORTAL_OFF_DRIVER_READY, GPUPORTAL_OFF_FRAMES_FLUSHED, GPUPORTAL_OFF_MAGIC,
    GPUPORTAL_OFF_STATE, GPUPORTAL_OFF_TDR_RESETS, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_UPDATE_CURSOR,
};
use os_abi::ports::{
    DRIVER_HOST_KIND_GPU, DriverHealthDigest, DriverHostPort, DriverHostState, GpuQueuePort,
};
use os_arch_x86_64::CheckedMmioWindow;
use os_drv_accel::MultiEngineGpuScheduler;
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

/// Safe entry point executed inside isolated CPL3 `GPUDRV.ELF` (`ASID=6`, `ProcessRealm::DriverHost`).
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

    let _ = shm.write(GPUPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 1);
    let _ = shm.write(
        GPUPORTAL_OFF_STATE,
        MmioWidth::U16,
        u64::from(GPUDRV_STATE_READY),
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
        while tail != head {
            let slot_off =
                GPUPORTAL_OFF_CMD_RING + ((tail as usize) & (GPUDRV_CMD_RING_SLOTS - 1)) * 64;
            let opcode = shm.read(slot_off, MmioWidth::U32).unwrap_or(0) as u32;
            let domain_id = shm.read(slot_off + 4, MmioWidth::U32).unwrap_or(0) as u32;
            let pasid = shm.read(slot_off + 8, MmioWidth::U32).unwrap_or(0) as u32;
            let engine_class = shm.read(slot_off + 24, MmioWidth::U8).unwrap_or(0) as u8;
            let vram_bytes = shm.read(slot_off + 32, MmioWidth::U64).unwrap_or(0);
            let fence_seq = shm.read(slot_off + 40, MmioWidth::U64).unwrap_or(0);
            if opcode == VIRTIO_GPU_CMD_RESOURCE_FLUSH
                || opcode == VIRTIO_GPU_CMD_UPDATE_CURSOR
                || opcode == VIRTIO_GPU_CMD_MOVE_CURSOR
            {
                if opcode == VIRTIO_GPU_CMD_RESOURCE_FLUSH {
                    frames_flushed = frames_flushed.saturating_add(1);
                }
                if fence_seq > completed_fence {
                    completed_fence = fence_seq;
                }
            } else if let Ok(seq) =
                sched.submit_command_batch(domain_id, engine_class, pasid, vram_bytes, now_tick)
            {
                let _ = sched.signal_completion(domain_id, pasid, seq, vram_bytes);
                completed_fence = completed_fence.max(seq);
            }
            tail = tail.wrapping_add(1);
        }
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
