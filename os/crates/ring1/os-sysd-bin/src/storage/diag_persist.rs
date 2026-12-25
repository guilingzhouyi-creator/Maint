//! Crash-durable asynchronous anomaly log persistence over `BLKDRV.ELF` (`BlockPoolStore` CoW
//! object `DIAG_LOG_VAULT_OBJ_ID = 0x1002`, CRC32C-sealed, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::process::kernel_diag::{
    DIAG_LOG_VAULT_OBJ_ID, decode_anomaly_vault, encode_anomaly_vault,
};
use os_abi::process::op_dag::{DIAG_DAG_VAULT_OBJ_ID, OpDagNode, OpDagRing, decode_op_dag_vault};
use os_abi::process::sys_log::AnomalyLogRecord;
use os_user_rt::Ring1PortalView;

use crate::storage::state::SysdStorageState;

/// Compact zero-generic 8-slot FIFO queue for concurrent Ring 0 -> Ring 1 upcalls (`0 B` `.data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ring8U32 {
    buf: [u32; 8],
    head: u8,
    len: u8,
}

impl Ring8U32 {
    pub const ZERO: Self = Self {
        buf: [0; 8],
        head: 0,
        len: 0,
    };

    pub fn push(&mut self, v: u32) {
        if self.len >= 8 {
            self.head = (self.head + 1) & 7;
            self.len = 7;
        }
        self.buf[usize::from((self.head + self.len) & 7)] = v;
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let v = self.buf[usize::from(self.head)];
        self.head = (self.head + 1) & 7;
        self.len -= 1;
        Some(v)
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Load surviving persisted anomaly (`0x1002`) & causal DAG (`0x1003`) vaults at boot.
#[inline(never)]
pub fn load_persisted_vaults(
    portal: &mut Ring1PortalView,
    storage: &mut SysdStorageState,
    out_diag: &mut [AnomalyLogRecord],
    out_dag: &mut [OpDagNode],
) -> (u8, u8) {
    let mut raw = [0u8; 1024];
    let dc = crate::storage::blk_transport::read_blk_object(
        portal,
        storage,
        DIAG_LOG_VAULT_OBJ_ID,
        &mut raw,
    )
    .map_or(0, |n| decode_anomaly_vault(&raw[..n], out_diag)) as u8;
    let gc = crate::storage::blk_transport::read_blk_object(
        portal,
        storage,
        DIAG_DAG_VAULT_OBJ_ID,
        &mut raw,
    )
    .map_or(0, |n| decode_op_dag_vault(&raw[..n], out_dag)) as u8;
    (dc, gc)
}

/// Flush sticky deduplicated anomalies (`0x1002`) and/or causal DAG (`0x1003`) to `BLKDRV.ELF`.
#[inline(never)]
pub fn flush_persisted_vaults(
    portal: &mut Ring1PortalView,
    storage: &mut SysdStorageState,
    anomalies: Option<&[AnomalyLogRecord]>,
    dag: Option<&OpDagRing<32>>,
) -> (bool, bool) {
    let mut raw = [0u8; 1024];
    let diag_ok = anomalies.is_some_and(|a| {
        let n = encode_anomaly_vault(a, &mut raw);
        n > 0
            && crate::storage::blk_transport::put_blk_object(
                portal,
                storage,
                DIAG_LOG_VAULT_OBJ_ID,
                &raw[..n],
            )
    });
    let dag_ok = dag.is_some_and(|r| {
        let n = r.encode_recent_vault(16, &mut raw);
        n > 0
            && crate::storage::blk_transport::put_blk_object(
                portal,
                storage,
                DIAG_DAG_VAULT_OBJ_ID,
                &raw[..n],
            )
    });
    (diag_ok, dag_ok)
}

#[cfg(feature = "dev-mode")]
#[inline(never)]
fn put_and_verify_probe(
    pool: &mut os_svc_storage::BlockPoolStore<16>,
    blk: &mut crate::storage::blk_transport::IsolatedBlkDrvPort<'_>,
    id: u64,
    exp: &[u8],
) -> bool {
    pool.put_durable_object(blk, id, exp).is_ok() && verify_probe_obj(pool, blk, id, exp)
}

#[cfg(feature = "dev-mode")]
#[inline(never)]
fn verify_probe_obj(
    pool: &os_svc_storage::BlockPoolStore<16>,
    blk: &mut crate::storage::blk_transport::IsolatedBlkDrvPort<'_>,
    id: u64,
    exp: &[u8],
) -> bool {
    let mut rbuf = [0u8; 64];
    pool.read_verified_object(blk, id, &mut rbuf)
        .is_ok_and(|n| &rbuf[..n] == exp)
}

/// Supervise `BLKDRV.ELF`, prove cold-reboot persistence, and verify Ring 0 fault containment.
#[cfg(feature = "dev-mode")]
#[cold]
#[inline(never)]
pub fn run_boot_block_persistence_probe(portal: &mut Ring1PortalView) {
    use os_abi::blkdrv_shm::{
        BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
        BLKDRV_REQ_FAULT_INJECT, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY,
        MAX_DRIVER_RESTARTS,
    };
    use os_abi::console_shm::SYSD_WAKE_DRIVER_FAULT;
    use os_abi::constants::KERN_DRV_BLK_SHM_VA;
    use os_abi::upcall_abi::KernelUpcallKind;
    use os_svc_storage::BlockPoolStore;
    use os_user_rt::sys_driver_grant_bind;

    use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, IsolatedBlkDrvPort};

    const ID1: u64 = 0x2026;
    const P1: &[u8] = b"GATEOS_Q2_VTD_VIRTIO_PERSIST_V1";
    const ID2: u64 = 0x2027;
    const P2: &[u8] = b"GATEOS_Q3_BLKDRV_POST_RESTART_OK";

    if sys_driver_grant_bind(2, DRV_GRANT_CMD_QUERY, 0, 0) != 1
        || portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err()
    {
        return;
    }
    let Ok(mut blk) = IsolatedBlkDrvPort::bind_and_start(portal) else {
        return;
    };
    let mut pool = BlockPoolStore::<16>::new(BOOT_PERSIST_POOL_UUID);
    let marker = if let Ok(rep) = pool.recover_from_disk(&mut blk)
        && rep.recovered_records >= 1
        && verify_probe_obj(&pool, &mut blk, ID1, P1)
    {
        let _ = sys_driver_grant_bind(
            2,
            DRV_GRANT_CMD_LOG_MARKER,
            BLKDRV_MARKER_PERSIST_RECOVER,
            0,
        );
        let ok = if rep.recovered_records == 1 {
            if blk
                .submit_cmd(BLKDRV_REQ_FAULT_INJECT, 0, 0, None, None)
                .unwrap_or(0)
                != SYSD_WAKE_DRIVER_FAULT
            {
                false
            } else {
                let mut saw_fault = false;
                while let Some(ev) = portal.poll_upcall_event() {
                    saw_fault |=
                        ev.validate().is_ok() && ev.kind == KernelUpcallKind::DomainFault as u16;
                }
                let restarts = portal.with_regions(|r| {
                    r.blkdrv_shm
                        .map_or(MAX_DRIVER_RESTARTS, |(h, _)| h.restart_count)
                });
                saw_fault
                    && restarts < MAX_DRIVER_RESTARTS
                    && IsolatedBlkDrvPort::bind_and_start(portal).is_ok_and(|mut rb| {
                        pool.init_zeroed(BOOT_PERSIST_POOL_UUID);
                        rb.grant_epoch >= 2
                            && pool.recover_from_disk(&mut rb).is_ok()
                            && verify_probe_obj(&pool, &mut rb, ID1, P1)
                            && put_and_verify_probe(&mut pool, &mut rb, ID2, P2)
                    })
            }
        } else {
            verify_probe_obj(&pool, &mut blk, ID2, P2)
        };
        ok.then_some(BLKDRV_MARKER_DRIVER_RESTART)
    } else if pool.format_fresh(&mut blk).is_ok()
        && put_and_verify_probe(&mut pool, &mut blk, ID1, P1)
    {
        Some(BLKDRV_MARKER_PERSIST_WRITE)
    } else {
        None
    };
    if let Some(mk) = marker {
        let _ = sys_driver_grant_bind(2, DRV_GRANT_CMD_LOG_MARKER, mk, 0);
    }
}
