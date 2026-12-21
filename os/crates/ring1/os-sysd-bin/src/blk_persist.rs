//! Zero-unsafe Ring 1 `SYSD.ELF` supervision & crash-durable block persistence probe over
//! isolated CPL3 `BLKDRV.ELF` (`CR3 #3 / ASID=3`), driven via `BlkDrvPortalV2` + `DriverGrantBind`.

use core::sync::atomic::{Ordering, fence};

use os_abi::blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    BLKDRV_REQ_FAULT_INJECT, BLKDRV_REQ_FLUSH, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE,
    DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_STEP,
    MAX_DRIVER_RESTARTS,
};
use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::console_shm::SYSD_WAKE_DRIVER_FAULT;
use os_abi::constants::KERN_DRV_BLK_SHM_VA;
use os_abi::error::KernelErrorCode;
use os_abi::upcall_abi::KernelUpcallKind;
use os_svc_storage::{BlockPoolStore, MemoryVolumeTable};
use os_user_rt::{Ring1PortalView, sys_driver_grant_bind};

const SLOT_BLKDRV: u64 = 2;
const Q2_PERSIST_POOL_UUID: u64 = 0x4741_5445_4F53_5132;
const Q2_PERSIST_OBJ_ID: u64 = 0x2026;
const Q2_PERSIST_PAYLOAD: &[u8] = b"GATEOS_Q2_VTD_VIRTIO_PERSIST_V1";
const Q3_POST_RESTART_OBJ_ID: u64 = 0x2027;
const Q3_POST_RESTART_PAYLOAD: &[u8] = b"GATEOS_Q3_BLKDRV_POST_RESTART_OK";

struct IsolatedBlkDrvPort<'a> {
    portal: &'a mut Ring1PortalView,
    grant_epoch: u32,
    next_seq: u32,
    total_sectors: u64,
    supports_flush: bool,
}

impl<'a> IsolatedBlkDrvPort<'a> {
    fn bind_and_start(portal: &'a mut Ring1PortalView) -> Result<Self, KernelErrorCode> {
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
        Ok(Self {
            portal,
            grant_epoch: epoch as u32,
            next_seq: 1,
            total_sectors: sectors,
            supports_flush,
        })
    }

    fn submit_cmd(
        &mut self,
        op: u32,
        lba: u64,
        len: usize,
        write_src: Option<&[u8]>,
        read_dst: Option<&mut [u8]>,
    ) -> Result<u64, KernelErrorCode> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let epoch = self.grant_epoch;
        self.portal.with_regions(|r| {
            let Some((hdr, data)) = r.blkdrv_shm else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if let Some(src) = write_src {
                if src.len() > data.len() {
                    return Err(KernelErrorCode::InvalidLength);
                }
                data[..src.len()].copy_from_slice(src);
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
            return Ok(wake);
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
                dst.copy_from_slice(&data[..dst.len()]);
            }
            Ok(0)
        })
    }
}

impl BlockTransportPort for IsolatedBlkDrvPort<'_> {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.total_sectors,
            supports_flush: self.supports_flush,
            read_only: false,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        if dst.is_empty() || !dst.len().is_multiple_of(512) || dst.len() > 4096 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let w = self.submit_cmd(BLKDRV_REQ_READ, lba, dst.len(), None, Some(dst))?;
        if w == 0 {
            Ok(())
        } else {
            Err(KernelErrorCode::InternalCorruption)
        }
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if src.is_empty() || !src.len().is_multiple_of(512) || src.len() > 4096 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let w = self.submit_cmd(BLKDRV_REQ_WRITE, lba, src.len(), Some(src), None)?;
        if w != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if flush_fua {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        if !self.supports_flush {
            return Ok(());
        }
        let w = self.submit_cmd(BLKDRV_REQ_FLUSH, 0, 0, None, None)?;
        if w == 0 {
            Ok(())
        } else {
            Err(KernelErrorCode::InternalCorruption)
        }
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

/// Non-destructively bind an isolated CPL3 `BLKDRV.ELF` disk during interactive boot and register
/// its real geometry/generation into `volumes` (`0` fake volumes if no VT-d disk is attached).
pub fn probe_and_seed_online_volumes(
    portal: &mut Ring1PortalView,
    volumes: &mut MemoryVolumeTable<8, 16>,
) -> u64 {
    if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1 {
        return 0;
    }
    if portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err() {
        return 0;
    }
    let Ok(mut blk) = IsolatedBlkDrvPort::bind_and_start(portal) else {
        return 0;
    };
    let mut pool = BlockPoolStore::<16>::new(Q2_PERSIST_POOL_UUID);
    let sb_gen = pool
        .recover_from_disk(&mut blk)
        .map_or(1u32, |rep| (rep.recovered_records as u32).saturating_add(1));
    let _ = volumes.register_volume(1, sb_gen, "blk0", false, false);
    blk.total_sectors / 8
}

/// Supervise isolated CPL3 `BLKDRV.ELF` (`CR3 #3`), prove cold-reboot `S0SuperblockV2` + `CommitLog`
/// SHA-256 persistence, and verify Ring 0 fault containment + automatic Ring 1 driver restart.
pub fn run_boot_block_persistence_probe(portal: &mut Ring1PortalView) {
    if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1 {
        return;
    }
    if portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err() {
        return;
    }

    let Ok(mut blk) = IsolatedBlkDrvPort::bind_and_start(portal) else {
        return;
    };
    let mut pool = BlockPoolStore::<16>::new(Q2_PERSIST_POOL_UUID);
    let mut read_buf = [0u8; 64];

    if let Ok(rep) = pool.recover_from_disk(&mut blk)
        && rep.recovered_records >= 1
        && let Ok(n) = pool.read_verified_object(&mut blk, Q2_PERSIST_OBJ_ID, &mut read_buf)
        && &read_buf[..n] == Q2_PERSIST_PAYLOAD
    {
        let _ = sys_driver_grant_bind(
            SLOT_BLKDRV,
            DRV_GRANT_CMD_LOG_MARKER,
            BLKDRV_MARKER_PERSIST_RECOVER,
            0,
        );

        // Mode 5 isolation proof on Boot #2: inject a real `#PF` inside `BLKDRV.ELF` (`CR3 #3`),
        // observe Ring 0 fault containment (`DomainFault` upcall + PCI Bus Master & VT-d revocation),
        // enforce restart budget, re-bind `BLKDRV.ELF` (`grant_epoch += 1`), and verify post-restart
        // SHA-256 read + durable write!
        if rep.recovered_records == 1 {
            let fault_wake = blk
                .submit_cmd(BLKDRV_REQ_FAULT_INJECT, 0, 0, None, None)
                .unwrap_or(0);
            if fault_wake == SYSD_WAKE_DRIVER_FAULT {
                let mut saw_fault_upcall = false;
                while let Some(ev) = portal.poll_upcall_event() {
                    if ev.validate().is_ok() && ev.kind == KernelUpcallKind::DomainFault as u16 {
                        saw_fault_upcall = true;
                    }
                }
                let restarts = portal.with_regions(|r| {
                    r.blkdrv_shm
                        .map_or(MAX_DRIVER_RESTARTS, |(h, _)| h.restart_count)
                });
                if saw_fault_upcall
                    && restarts < MAX_DRIVER_RESTARTS
                    && let Ok(mut restarted) = IsolatedBlkDrvPort::bind_and_start(portal)
                    && restarted.grant_epoch >= 2
                {
                    let mut p2 = BlockPoolStore::<16>::new(Q2_PERSIST_POOL_UUID);
                    if p2.recover_from_disk(&mut restarted).is_ok()
                        && let Ok(n1) = p2.read_verified_object(
                            &mut restarted,
                            Q2_PERSIST_OBJ_ID,
                            &mut read_buf,
                        )
                        && &read_buf[..n1] == Q2_PERSIST_PAYLOAD
                        && p2
                            .put_durable_object(
                                &mut restarted,
                                Q3_POST_RESTART_OBJ_ID,
                                Q3_POST_RESTART_PAYLOAD,
                            )
                            .is_ok()
                        && let Ok(n2) = p2.read_verified_object(
                            &mut restarted,
                            Q3_POST_RESTART_OBJ_ID,
                            &mut read_buf,
                        )
                        && &read_buf[..n2] == Q3_POST_RESTART_PAYLOAD
                    {
                        let _ = sys_driver_grant_bind(
                            SLOT_BLKDRV,
                            DRV_GRANT_CMD_LOG_MARKER,
                            BLKDRV_MARKER_DRIVER_RESTART,
                            0,
                        );
                    }
                }
            }
        } else if rep.recovered_records >= 2
            && let Ok(n2) =
                pool.read_verified_object(&mut blk, Q3_POST_RESTART_OBJ_ID, &mut read_buf)
            && &read_buf[..n2] == Q3_POST_RESTART_PAYLOAD
        {
            // Boot #3 verified BOTH pre-crash AND post-restart objects survived cold reboot!
            let _ = sys_driver_grant_bind(
                SLOT_BLKDRV,
                DRV_GRANT_CMD_LOG_MARKER,
                BLKDRV_MARKER_DRIVER_RESTART,
                0,
            );
        }
    } else if pool.format_fresh(&mut blk).is_ok()
        && pool
            .put_durable_object(&mut blk, Q2_PERSIST_OBJ_ID, Q2_PERSIST_PAYLOAD)
            .is_ok()
        && let Ok(n) = pool.read_verified_object(&mut blk, Q2_PERSIST_OBJ_ID, &mut read_buf)
        && &read_buf[..n] == Q2_PERSIST_PAYLOAD
    {
        let _ = sys_driver_grant_bind(
            SLOT_BLKDRV,
            DRV_GRANT_CMD_LOG_MARKER,
            BLKDRV_MARKER_PERSIST_WRITE,
            0,
        );
    }
}
