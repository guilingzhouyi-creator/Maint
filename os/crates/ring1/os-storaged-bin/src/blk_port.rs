//! Zero-unsafe Ring 1 `STORAGED.ELF` isolated `BLKDRV.ELF` (`CR3 #3`) block transport port
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`).

use core::sync::atomic::{Ordering, fence};

use os_abi::blkdrv_shm::{
    BLKDRV_REQ_FLUSH, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY,
    DRV_GRANT_CMD_STEP,
};
use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::constants::{
    ABI_PAGE_BYTES, BLK_SECTOR_BYTES, BLK_SECTOR_BYTES_U64, KERN_DRV_BLK_SHM_VA,
};
use os_abi::error::KernelErrorCode;
use os_user_rt::{DaemonPortalServerView, sys_driver_grant_bind};

const SLOT_BLKDRV: u64 = 2;
const SECTORS_PER_4K_BLOCK: u64 = (ABI_PAGE_BYTES as u64) / BLK_SECTOR_BYTES_U64;

/// Verified media ownership & recovery classification (`SUBSYSTEM_CONTRACTS.md §2.7`).
/// Cold start is strictly `Detached`; writes are permitted ONLY in `Recovered`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskMediaState {
    #[default]
    Detached = 0,
    Recovered = 1,
    BlankUninitialized = 2,
    ForeignPool = 3,
    CorruptOrIoError = 4,
}

/// Persistent zero-`.data` handle to the Ring 0-transferred `BLKDRV.ELF` transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragedBlkHandle {
    pub attached: bool,
    pub media_state: DiskMediaState,
    pub grant_epoch: u32,
    pub next_seq: u32,
    pub total_sectors: u64,
    pub supports_flush: bool,
    pub read_only: bool,
}

impl StoragedBlkHandle {
    pub const ZERO: Self = Self {
        attached: false,
        media_state: DiskMediaState::Detached,
        grant_epoch: 0,
        next_seq: 0,
        total_sectors: 0,
        supports_flush: false,
        read_only: false,
    };

    #[inline]
    #[must_use]
    pub const fn total_4k_blocks(&self) -> u64 {
        self.total_sectors / SECTORS_PER_4K_BLOCK
    }

    /// Bind and start `BLKDRV.ELF` after Ring 0 has physically transferred `KERN_DRV_BLK_SHM_VA`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn bind_and_start(
        &mut self,
        portal: &mut DaemonPortalServerView,
    ) -> Result<(), KernelErrorCode> {
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1
            || portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err()
        {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let epoch = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_BIND, 0, 0);
        if epoch == 0 || epoch == u64::MAX {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        fence(Ordering::Acquire);
        let (ready, sectors, supports_flush) = portal.with_regions(|r| {
            let Some((hdr, _)) = r.blkdrv_shm else {
                return (false, 0, false);
            };
            (
                hdr.driver_ready != 0,
                hdr.total_sectors,
                hdr.supports_flush != 0,
            )
        });
        if !ready || sectors == 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.attached = true;
        self.grant_epoch = epoch as u32;
        self.next_seq = 1;
        self.total_sectors = sectors;
        self.supports_flush = supports_flush;
        Ok(())
    }

    /// Borrow `portal` transiently to issue VT-d-enforced sector I/O or `FLUSH`.
    pub fn with_port<R>(
        &mut self,
        portal: &mut DaemonPortalServerView,
        f: impl FnOnce(&mut StoragedBlkPort<'_>) -> R,
    ) -> Option<R> {
        if !self.attached || self.grant_epoch == 0 || self.total_sectors == 0 {
            return None;
        }
        let mut port = StoragedBlkPort {
            portal,
            grant_epoch: self.grant_epoch,
            next_seq: self.next_seq.max(1),
            total_sectors: self.total_sectors,
            supports_flush: self.supports_flush,
        };
        let out = f(&mut port);
        self.next_seq = port.next_seq;
        Some(out)
    }
}

pub struct StoragedBlkPort<'a> {
    portal: &'a mut DaemonPortalServerView,
    grant_epoch: u32,
    next_seq: u32,
    total_sectors: u64,
    supports_flush: bool,
}

impl StoragedBlkPort<'_> {
    #[cfg_attr(target_os = "none", inline(never))]
    fn submit_cmd(
        &mut self,
        op: u32,
        lba: u64,
        len: usize,
        write_src: Option<&[u8]>,
        read_dst: Option<&mut [u8]>,
    ) -> Result<(), KernelErrorCode> {
        if (op == BLKDRV_REQ_READ || op == BLKDRV_REQ_WRITE)
            && (len == 0 || !len.is_multiple_of(BLK_SECTOR_BYTES) || len > ABI_PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let epoch = self.grant_epoch;
        self.portal.with_regions(|r| {
            let Some((hdr, data)) = r.blkdrv_shm else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if let Some(src) = write_src {
                if src.len() > data.len() {
                    return Err(KernelErrorCode::InvalidLength);
                }
                os_abi::codec::write_bytes(data, 0, src);
            }
            hdr.req_op = op;
            hdr.req_lba = lba;
            hdr.req_len = len as u32;
            hdr.req_grant_epoch = epoch;
            fence(Ordering::Release);
            hdr.req_seq = seq;
            Ok(())
        })?;
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        fence(Ordering::Acquire);
        self.portal.with_regions(|r| {
            let Some((hdr, data)) = r.blkdrv_shm else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if hdr.resp_seq != seq || hdr.resp_grant_epoch != epoch || hdr.resp_status != 0 {
                return Err(KernelErrorCode::InternalCorruption);
            }
            if let Some(dst) = read_dst {
                if dst.len() > data.len() {
                    return Err(KernelErrorCode::InvalidLength);
                }
                if let Some(src_slice) = data.get(..dst.len()) {
                    os_abi::codec::write_bytes(dst, 0, src_slice);
                }
            }
            Ok(())
        })
    }
}

impl BlockTransportPort for StoragedBlkPort<'_> {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: BLK_SECTOR_BYTES as u32,
            total_sectors: self.total_sectors,
            supports_flush: self.supports_flush,
            read_only: false,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        self.submit_cmd(BLKDRV_REQ_READ, lba, dst.len(), None, Some(dst))
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        self.submit_cmd(BLKDRV_REQ_WRITE, lba, src.len(), Some(src), None)?;
        if flush_fua {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        if !self.supports_flush {
            return Ok(());
        }
        self.submit_cmd(BLKDRV_REQ_FLUSH, 0, 0, None, None)
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}
