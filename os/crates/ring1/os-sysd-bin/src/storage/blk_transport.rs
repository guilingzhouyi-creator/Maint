//! Zero-unsafe Ring 1 `SYSD.ELF` supervision & crash-durable block persistence probe over
//! isolated CPL3 `BLKDRV.ELF` (`CR3 #3 / ASID=3`), driven via `BlkDrvPortal` + `DriverGrantBind`.

use core::sync::atomic::{Ordering, fence};

use os_abi::blkdrv_shm::{BLKDRV_REQ_FLUSH, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, DRV_GRANT_CMD_STEP};
#[cfg(feature = "dev-mode")]
use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
#[cfg(feature = "dev-mode")]
use os_abi::constants::KERN_DRV_BLK_SHM_VA;
use os_abi::constants::{ABI_PAGE_BYTES, BLK_SECTOR_BYTES, BLK_SECTOR_BYTES_U64};
use os_abi::error::KernelErrorCode;
use os_user_rt::{Ring1PortalView, sys_driver_grant_bind};

use crate::storage::state::SysdStorageState;

const SLOT_BLKDRV: u64 = 2;
pub const BOOT_PERSIST_POOL_UUID: u64 = 0x4741_5445_4F53_5132;
const SECTORS_PER_4K_BLOCK: u64 = (ABI_PAGE_BYTES as u64) / BLK_SECTOR_BYTES_U64;

/// Verified media ownership & recovery classification (`SUBSYSTEM_CONTRACTS.md §2.7`).
/// Regular writes are permitted ONLY when `DiskMediaState::Recovered`.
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

/// Persistent zero-`.data` value handle to the live CPL3 `BLKDRV.ELF` transport (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlkDrvHandle {
    pub attached: bool,
    pub media_state: DiskMediaState,
    pub grant_epoch: u32,
    pub next_seq: u32,
    pub total_sectors: u64,
    pub supports_flush: bool,
}

impl BlkDrvHandle {
    pub const ZERO: Self = Self {
        attached: false,
        media_state: DiskMediaState::Detached,
        grant_epoch: 0,
        next_seq: 0,
        total_sectors: 0,
        supports_flush: false,
    };

    #[inline]
    #[must_use]
    pub const fn total_4k_blocks(&self) -> u64 {
        self.total_sectors / SECTORS_PER_4K_BLOCK
    }

    /// Borrow `portal` transiently to issue live VT-d-enforced sector I/O or `FLUSH`.
    pub fn with_port<R>(
        &mut self,
        portal: &mut Ring1PortalView,
        f: impl FnOnce(&mut IsolatedBlkDrvPort<'_>) -> R,
    ) -> Option<R> {
        if !self.attached || self.grant_epoch == 0 || self.total_sectors == 0 {
            return None;
        }
        let mut port = IsolatedBlkDrvPort {
            portal,
            grant_epoch: self.grant_epoch,
            next_seq: self.next_seq.max(1),
            total_sectors: self.total_sectors,
            supports_flush: self.supports_flush,
            #[cfg(feature = "dev-mode")]
            restart_count: 0,
        };
        let out = f(&mut port);
        self.next_seq = port.next_seq;
        Some(out)
    }
}

pub struct IsolatedBlkDrvPort<'a> {
    portal: &'a mut Ring1PortalView,
    pub(crate) grant_epoch: u32,
    next_seq: u32,
    total_sectors: u64,
    supports_flush: bool,
    #[cfg(feature = "dev-mode")]
    pub(crate) restart_count: u32,
}

impl<'a> IsolatedBlkDrvPort<'a> {
    #[cfg(feature = "dev-mode")]
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn bind_and_start(portal: &'a mut Ring1PortalView) -> Result<Self, KernelErrorCode> {
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1
            || portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err()
        {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let epoch = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_BIND, 0, 0);
        if epoch == 0 || epoch == u64::MAX {
            return Err(KernelErrorCode::PermissionDenied);
        }
        // Step into isolated `BLKDRV.ELF` (`CR3 #3`) so it initializes VirtIO 1.2 & reports geometry.
        let rc = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0);
        if rc != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        fence(Ordering::Acquire);
        let (ready, sectors, supports_flush, _restart_count) = portal.with_regions(|r| {
            let Some((hdr, _)) = r.blkdrv_shm else {
                return (false, 0, false, u32::MAX);
            };
            (
                hdr.driver_ready != 0,
                hdr.total_sectors,
                hdr.supports_flush != 0,
                hdr.restart_count,
            )
        });
        if !ready || sectors == 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        Ok(Self {
            portal,
            grant_epoch: epoch as u32,
            next_seq: 1,
            total_sectors: sectors,
            supports_flush,
            #[cfg(feature = "dev-mode")]
            restart_count: _restart_count,
        })
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn submit_cmd(
        &mut self,
        op: u32,
        lba: u64,
        len: usize,
        write_src: Option<&[u8]>,
        read_dst: Option<&mut [u8]>,
    ) -> Result<u64, KernelErrorCode> {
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

        let wake = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0);
        if wake != 0 {
            #[cfg(feature = "dev-mode")]
            if op == os_abi::blkdrv_shm::BLKDRV_REQ_FAULT_INJECT {
                return Ok(wake);
            }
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
            Ok(0)
        })
    }
}

impl BlockTransportPort for IsolatedBlkDrvPort<'_> {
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
            .map(|_| ())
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
            .map(|_| ())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

/// Durable CoW write to `BLKDRV.ELF` + `FLUSH`. Forbids implicit `format_fresh` (`SUBSYSTEM_CONTRACTS.md §2.7`).
#[inline(never)]
pub fn put_blk_object(
    portal: &mut Ring1PortalView,
    storage: &mut SysdStorageState,
    obj_id: u64,
    src: &[u8],
) -> bool {
    if storage.blk_handle.media_state != DiskMediaState::Recovered
        || storage.blk_store.gen_epoch() == 0
    {
        return false;
    }
    let ok = storage
        .blk_handle
        .with_port(portal, |b| {
            storage.blk_store.put_durable_object(b, obj_id, src).is_ok()
        })
        .unwrap_or(false);
    if ok {
        let purpose = match obj_id {
            os_abi::system_settings::SYSTEM_SETTINGS_OBJ_ID => {
                os_svc_storage::GrowthPurposeKind::SettingsPersist
            }
            os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID
            | os_abi::process::op_dag::DIAG_DAG_VAULT_OBJ_ID => {
                os_svc_storage::GrowthPurposeKind::DiagVault
            }
            _ => os_svc_storage::GrowthPurposeKind::StateCow,
        };
        storage.growth_ledger.record_io(
            u32::from(os_abi::constants::DOMAIN_STORAGE),
            purpose,
            src.len() as u64,
            0,
            0,
        );
    }
    ok
}

/// Compact zero-heap Ring 1 `SYSD.ELF` block persistence probe.
#[cfg(feature = "dev-mode")]
pub(crate) use crate::storage::diag_persist::run_boot_block_persistence_probe;
