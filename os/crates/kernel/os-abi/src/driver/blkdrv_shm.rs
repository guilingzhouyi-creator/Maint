//! Isolated Ring 1 (`SYSD.ELF`, CR3 #1) <-> Ring 1.5 (`BLKDRV.ELF`, CR3 #3) block driver
//! shared-memory mailbox ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Mapped strictly into `SYSD.ELF` and `BLKDRV.ELF` at `KERN_DRV_BLK_SHM_VA` (8 KiB = 2 pages),
//! and STRICTLY UNMAPPED in Ring 2 `CONSOLE.ELF` (`CR3 #2`).

use crate::constants::ABI_VERSION;
use crate::error::KernelErrorCode;

/// Magic identifying an initialized `BlkDrvPortal` (`"BLKP"`).
pub const BLKDRV_PORTAL_MAGIC: u32 = 0x424C_4B50;
/// Total shared memory size between `SYSD.ELF` and `BLKDRV.ELF` (`2 * 4096 B`).
pub const BLKDRV_SHM_BYTES: usize = 8192;
/// Byte offset of the 4 KiB I/O bounce payload page within `KERN_DRV_BLK_SHM_VA`.
pub const BLKDRV_SHM_DATA_OFF: usize = 4096;
/// Maximum restarts permitted by Ring 1 supervision before quarantining a faulty driver slot.
pub const MAX_DRIVER_RESTARTS: u32 = 3;

/// `BlkDrvPortal::state` lifecycle states.
pub const BLKDRV_STATE_UNBOUND: u16 = 0;
pub const BLKDRV_STATE_READY: u16 = 1;
pub const BLKDRV_STATE_FAULTED: u16 = 2;
pub const BLKDRV_STATE_QUARANTINED: u16 = 3;

/// `BlkDrvPortal::req_op` block driver request opcodes.
pub const BLKDRV_REQ_NOP: u32 = 0;
pub const BLKDRV_REQ_READ: u32 = 1;
pub const BLKDRV_REQ_WRITE: u32 = 2;
pub const BLKDRV_REQ_FLUSH: u32 = 3;
pub const BLKDRV_REQ_FAULT_INJECT: u32 = 4;
pub const BLKDRV_REQ_QUIESCE: u32 = 5;

/// `ClosedSyscallOp::DriverGrantBind` Ring 1 control commands (`a0 = slot, a1 = cmd`).
pub const DRV_GRANT_CMD_QUERY: u64 = 0;
pub const DRV_GRANT_CMD_BIND: u64 = 1;
pub const DRV_GRANT_CMD_STEP: u64 = 2;
pub const DRV_GRANT_CMD_REVOKE: u64 = 3;
pub const DRV_GRANT_CMD_LOG_MARKER: u64 = 4;
/// Atomically quiesce `SLOT_BLKDRV`, unmap `KERN_DRV_BLK_SHM_VA` from `SYSD`, map it into
/// an isolated `STORAGED.ELF` (`SystemDaemon`, `DOMAIN_STORAGE`) slot, and transfer exclusive
/// `DriverGrantBind` ownership (`a2 = (target_gen << 16) | target_slot`).
pub const DRV_GRANT_CMD_TRANSFER_OWNER: u64 = 5;

/// Structured serial markers emitted via `DRV_GRANT_CMD_LOG_MARKER`.
pub const BLKDRV_MARKER_PERSIST_WRITE: u64 = 1;
pub const BLKDRV_MARKER_PERSIST_RECOVER: u64 = 2;
pub const BLKDRV_MARKER_DRIVER_RESTART: u64 = 3;

/// `BlkDrvPortal::transport_kind` PCIe block transport selector.
pub const BLKDRV_TRANSPORT_VIRTIO_MODERN: u32 = 0;
pub const BLKDRV_TRANSPORT_NVME_PCIE: u32 = 1;

/// Fixed byte offsets inside `BlkDrvPortal` (enabling zero-unsafe volatile window I/O in `BLKDRV.ELF`).
pub const BLKPORTAL_OFF_MAGIC: usize = 0;
pub const BLKPORTAL_OFF_ABI_VER: usize = 4;
pub const BLKPORTAL_OFF_STATE: usize = 6;
pub const BLKPORTAL_OFF_GRANT_EPOCH: usize = 8;
pub const BLKPORTAL_OFF_RESTART_COUNT: usize = 12;
pub const BLKPORTAL_OFF_BAR_VA: usize = 16;
pub const BLKPORTAL_OFF_BAR_LEN: usize = 24;
pub const BLKPORTAL_OFF_COMMON_OFF: usize = 28;
pub const BLKPORTAL_OFF_NOTIFY_OFF: usize = 32;
pub const BLKPORTAL_OFF_NOTIFY_MULT: usize = 36;
pub const BLKPORTAL_OFF_DEVICE_OFF: usize = 40;
pub const BLKPORTAL_OFF_TRANSPORT_KIND: usize = 44;
pub const BLKPORTAL_OFF_DMA_VA: usize = 48;
pub const BLKPORTAL_OFF_DMA_IOVA: usize = 56;
pub const BLKPORTAL_OFF_TOTAL_SECTORS: usize = 64;
pub const BLKPORTAL_OFF_SECTOR_BYTES: usize = 72;
pub const BLKPORTAL_OFF_SUPPORTS_FLUSH: usize = 76;
pub const BLKPORTAL_OFF_DRIVER_READY: usize = 77;
pub const BLKPORTAL_OFF_REQ_SEQ: usize = 80;
pub const BLKPORTAL_OFF_REQ_OP: usize = 84;
pub const BLKPORTAL_OFF_REQ_LBA: usize = 88;
pub const BLKPORTAL_OFF_REQ_LEN: usize = 96;
pub const BLKPORTAL_OFF_REQ_EPOCH: usize = 100;
pub const BLKPORTAL_OFF_RESP_SEQ: usize = 104;
pub const BLKPORTAL_OFF_RESP_STATUS: usize = 108;
pub const BLKPORTAL_OFF_RESP_EPOCH: usize = 112;
pub const BLKPORTAL_OFF_RESERVED2: usize = 116;
pub const BLKPORTAL_OFF_COMPLETED_OPS: usize = 120;

/// 128-byte aligned shared mailbox header between `SYSD.ELF` (`CR3 #1`) and `BLKDRV.ELF` (`CR3 #3`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlkDrvPortal {
    pub magic: u32,
    pub abi_version: u16,
    pub state: u16,
    pub grant_epoch: u32,
    pub restart_count: u32,
    pub bar_user_va: u64,
    pub bar_len_bytes: u32,
    pub common_off: u32,
    pub notify_off: u32,
    pub notify_mult: u32,
    pub device_off: u32,
    pub transport_kind: u32,
    pub dma_user_va: u64,
    pub dma_iova_base: u64,
    pub total_sectors: u64,
    pub sector_bytes: u32,
    pub supports_flush: u8,
    pub driver_ready: u8,
    pub reserved1: u16,
    pub req_seq: u32,
    pub req_op: u32,
    pub req_lba: u64,
    pub req_len: u32,
    pub req_grant_epoch: u32,
    pub resp_seq: u32,
    pub resp_status: u32,
    pub resp_grant_epoch: u32,
    pub reserved2: u32,
    pub completed_ops: u64,
}

const _: () = {
    assert!(core::mem::size_of::<BlkDrvPortal>() == 128);
    assert!(core::mem::align_of::<BlkDrvPortal>() == 64);
    assert!(core::mem::offset_of!(BlkDrvPortal, bar_user_va) == BLKPORTAL_OFF_BAR_VA);
    assert!(core::mem::offset_of!(BlkDrvPortal, dma_user_va) == BLKPORTAL_OFF_DMA_VA);
    assert!(core::mem::offset_of!(BlkDrvPortal, dma_iova_base) == BLKPORTAL_OFF_DMA_IOVA);
    assert!(core::mem::offset_of!(BlkDrvPortal, total_sectors) == BLKPORTAL_OFF_TOTAL_SECTORS);
    assert!(core::mem::offset_of!(BlkDrvPortal, req_seq) == BLKPORTAL_OFF_REQ_SEQ);
    assert!(core::mem::offset_of!(BlkDrvPortal, req_lba) == BLKPORTAL_OFF_REQ_LBA);
    assert!(core::mem::offset_of!(BlkDrvPortal, resp_seq) == BLKPORTAL_OFF_RESP_SEQ);
    assert!(core::mem::offset_of!(BlkDrvPortal, completed_ops) == BLKPORTAL_OFF_COMPLETED_OPS);
};

impl BlkDrvPortal {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: BLKDRV_PORTAL_MAGIC,
            abi_version: ABI_VERSION,
            state: BLKDRV_STATE_UNBOUND,
            grant_epoch: 0,
            restart_count: 0,
            bar_user_va: 0,
            bar_len_bytes: 0,
            common_off: 0,
            notify_off: 0,
            notify_mult: 0,
            device_off: 0,
            transport_kind: BLKDRV_TRANSPORT_VIRTIO_MODERN,
            dma_user_va: 0,
            dma_iova_base: 0,
            total_sectors: 0,
            sector_bytes: 0,
            supports_flush: 0,
            driver_ready: 0,
            reserved1: 0,
            req_seq: 0,
            req_op: BLKDRV_REQ_NOP,
            req_lba: 0,
            req_len: 0,
            req_grant_epoch: 0,
            resp_seq: 0,
            resp_status: 0,
            resp_grant_epoch: 0,
            reserved2: 0,
            completed_ops: 0,
        }
    }

    pub const fn validate_header(&self) -> Result<(), KernelErrorCode> {
        if self.magic != BLKDRV_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        Ok(())
    }
}
