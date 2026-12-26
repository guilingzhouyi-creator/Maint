//! Isolated block driver SHM request/response I/O loop and `DriverHostPort` state
//! split from `os-blkdrv-bin/src/lib.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use core::sync::atomic::{Ordering, fence};

use os_abi::blkdrv_shm::{
    BLKDRV_REQ_FAULT_INJECT, BLKDRV_REQ_FLUSH, BLKDRV_REQ_QUIESCE, BLKDRV_REQ_READ,
    BLKDRV_REQ_WRITE, BLKDRV_SHM_DATA_OFF, BLKPORTAL_OFF_COMPLETED_OPS, BLKPORTAL_OFF_REQ_EPOCH,
    BLKPORTAL_OFF_REQ_LBA, BLKPORTAL_OFF_REQ_LEN, BLKPORTAL_OFF_REQ_OP, BLKPORTAL_OFF_REQ_SEQ,
    BLKPORTAL_OFF_RESP_EPOCH, BLKPORTAL_OFF_RESP_SEQ, BLKPORTAL_OFF_RESP_STATUS,
};
use os_abi::block_abi::{BlockTransportPort, MmioWidth, MmioWindowPort};
use os_abi::error::KernelErrorCode;
use os_abi::ports::{DRIVER_HOST_KIND_BLOCK, DriverHealthDigest, DriverHostPort, DriverHostState};
use os_arch_x86_64::CheckedMmioWindow;

const UNMAPPED_FAULT_PROBE_VA: u64 = 0x0000_0000_0000_1000;

/// Zero-heap, all-zero `.bss` lifecycle & health state for `os-blkdrv-bin` (`DriverHostPort`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlkDrvHostState {
    pub state: DriverHostState,
    pub grant_epoch: u32,
    pub ops_completed: u64,
    pub fault_count: u32,
    pub last_err_code: u16,
    pub total_sectors: u64,
    pub supports_flush: bool,
}

impl BlkDrvHostState {
    pub const ZERO: Self = Self {
        state: DriverHostState::Unbound,
        grant_epoch: 0,
        ops_completed: 0,
        fault_count: 0,
        last_err_code: 0,
        total_sectors: 0,
        supports_flush: false,
    };

    #[inline]
    pub fn record_outcome(&mut self, res: Result<(), KernelErrorCode>) -> u32 {
        match res {
            Ok(()) => {
                self.ops_completed = self.ops_completed.saturating_add(1);
                self.last_err_code = 0;
                0
            }
            Err(e) => {
                self.fault_count = self.fault_count.saturating_add(1);
                self.last_err_code = e.as_u16();
                e as u32
            }
        }
    }
}

impl DriverHostPort for BlkDrvHostState {
    fn driver_kind(&self) -> u8 {
        DRIVER_HOST_KIND_BLOCK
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
            driver_kind: DRIVER_HOST_KIND_BLOCK,
            state: self.state as u8,
            restart_count: 0,
            grant_epoch: self.grant_epoch,
            ops_completed: self.ops_completed,
            fault_count: self.fault_count,
            last_err_code: self.last_err_code,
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

fn copy_sector_shm_to_buf(
    shm: &CheckedMmioWindow,
    base_off: usize,
    dst: &mut [u8; 512],
) -> Result<(), KernelErrorCode> {
    let mut i = 0usize;
    while i < 512 {
        let w = shm.read(BLKDRV_SHM_DATA_OFF + base_off + i, MmioWidth::U64)?;
        dst[i..i + 8].copy_from_slice(&w.to_le_bytes());
        i += 8;
    }
    Ok(())
}

fn copy_sector_buf_to_shm(
    shm: &CheckedMmioWindow,
    base_off: usize,
    src: &[u8; 512],
) -> Result<(), KernelErrorCode> {
    let mut i = 0usize;
    while i < 512 {
        let w = u64::from_le_bytes([
            src[i],
            src[i + 1],
            src[i + 2],
            src[i + 3],
            src[i + 4],
            src[i + 5],
            src[i + 6],
            src[i + 7],
        ]);
        shm.write(BLKDRV_SHM_DATA_OFF + base_off + i, MmioWidth::U64, w)?;
        i += 8;
    }
    Ok(())
}

/// Process one pending `BlkDrvPortal` request if `req_seq != resp_seq`; returns `true` when serviced.
pub(crate) fn step_portal_request<T: BlockTransportPort>(
    shm: &CheckedMmioWindow,
    transport: &mut T,
    host: &mut BlkDrvHostState,
    sector_buf: &mut [u8; 512],
) -> bool {
    fence(Ordering::Acquire);
    let req_seq = shm.read(BLKPORTAL_OFF_REQ_SEQ, MmioWidth::U32).unwrap_or(0) as u32;
    let resp_seq = shm
        .read(BLKPORTAL_OFF_RESP_SEQ, MmioWidth::U32)
        .unwrap_or(0) as u32;
    if req_seq == 0 || req_seq == resp_seq {
        return false;
    }

    let req_op = shm.read(BLKPORTAL_OFF_REQ_OP, MmioWidth::U32).unwrap_or(0) as u32;
    let req_lba = shm.read(BLKPORTAL_OFF_REQ_LBA, MmioWidth::U64).unwrap_or(0);
    let req_len = shm.read(BLKPORTAL_OFF_REQ_LEN, MmioWidth::U32).unwrap_or(0) as usize;
    let req_epoch = shm
        .read(BLKPORTAL_OFF_REQ_EPOCH, MmioWidth::U32)
        .unwrap_or(0) as u32;

    let res: Result<(), KernelErrorCode> = if req_epoch != host.grant_epoch {
        Err(KernelErrorCode::OwnerMismatch)
    } else {
        match req_op {
            BLKDRV_REQ_READ | BLKDRV_REQ_WRITE => {
                if req_len == 0 || req_len > 4096 || !req_len.is_multiple_of(512) {
                    Err(KernelErrorCode::InvalidLength)
                } else {
                    let is_write = req_op == BLKDRV_REQ_WRITE;
                    let mut ok = Ok(());
                    for s in 0..(req_len / 512) {
                        let step = if is_write {
                            copy_sector_shm_to_buf(shm, s * 512, sector_buf).and_then(|()| {
                                transport.write_sectors(req_lba + s as u64, sector_buf, false)
                            })
                        } else {
                            transport
                                .read_sectors(req_lba + s as u64, sector_buf)
                                .and_then(|()| copy_sector_buf_to_shm(shm, s * 512, sector_buf))
                        };
                        if let Err(e) = step {
                            ok = Err(e);
                            break;
                        }
                    }
                    ok
                }
            }
            BLKDRV_REQ_FLUSH => transport.flush(),
            BLKDRV_REQ_QUIESCE => {
                let r = transport.quiesce_and_reset();
                let _ = host.quiesce_host();
                r
            }
            BLKDRV_REQ_FAULT_INJECT => {
                if let Ok(bad) = CheckedMmioWindow::new_checked(UNMAPPED_FAULT_PROBE_VA, 4096) {
                    let _ = bad.read(0, MmioWidth::U32);
                }
                Err(KernelErrorCode::InternalCorruption)
            }
            _ => Err(KernelErrorCode::InvalidRequest),
        }
    };

    let status = host.record_outcome(res);
    let _ = shm.write(BLKPORTAL_OFF_RESP_STATUS, MmioWidth::U32, u64::from(status));
    let _ = shm.write(
        BLKPORTAL_OFF_RESP_EPOCH,
        MmioWidth::U32,
        u64::from(host.grant_epoch),
    );
    let _ = shm.write(
        BLKPORTAL_OFF_COMPLETED_OPS,
        MmioWidth::U64,
        host.ops_completed,
    );
    fence(Ordering::Release);
    let _ = shm.write(BLKPORTAL_OFF_RESP_SEQ, MmioWidth::U32, u64::from(req_seq));
    true
}
