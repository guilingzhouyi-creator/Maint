//! Compact Ring 1 upcall FIFO queue & `dev-mode` block persistence probe (`#![no_std]`, `#![forbid(unsafe_code)]`).

#[cfg(feature = "dev-mode")]
use os_user_rt::Ring1PortalView;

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

#[cfg(feature = "dev-mode")]
#[cold]
#[inline(never)]
fn probe_obj(
    pool: &mut os_svc_storage::BlockPoolStore<16>,
    blk: &mut crate::storage::blk_transport::IsolatedBlkDrvPort<'_>,
    second: bool,
    write: bool,
) -> bool {
    let (id, exp): (u64, &[u8]) = if second {
        (0x2027, b"GATEOS_Q3_BLKDRV_POST_RESTART_OK")
    } else {
        (0x2026, b"GATEOS_Q2_VTD_VIRTIO_PERSIST_V1")
    };
    if write && pool.put_durable_object(blk, id, exp).is_err() {
        return false;
    }
    let mut rbuf = [0u8; 64];
    pool.read_verified_object(blk, id, &mut rbuf)
        .is_ok_and(|n| n == exp.len() && rbuf.get(..n) == Some(exp))
}

#[cfg(feature = "dev-mode")]
#[inline]
fn log_blk_marker(mk: u64) {
    let _ =
        os_user_rt::sys_driver_grant_bind(2, os_abi::blkdrv_shm::DRV_GRANT_CMD_LOG_MARKER, mk, 0);
}

/// Supervise `BLKDRV.ELF`, prove cold-reboot persistence, and verify Ring 0 fault containment.
#[cfg(feature = "dev-mode")]
#[cold]
#[inline(never)]
pub(crate) fn run_boot_block_persistence_probe(
    portal: &mut Ring1PortalView,
    pool: &mut os_svc_storage::BlockPoolStore<16>,
) {
    use os_abi::blkdrv_shm::{
        BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
        BLKDRV_REQ_FAULT_INJECT, MAX_DRIVER_RESTARTS,
    };
    use os_abi::console_shm::SYSD_WAKE_DRIVER_FAULT;
    use os_abi::upcall_abi::KernelUpcallKind;

    use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, IsolatedBlkDrvPort};

    let Ok(mut blk) = IsolatedBlkDrvPort::bind_and_start(portal) else {
        return;
    };
    pool.init_zeroed(BOOT_PERSIST_POOL_UUID);
    let mut mk = 0u64;
    if let Ok(rep) = pool.recover_from_disk(&mut blk)
        && rep.recovered_records >= 1
        && probe_obj(pool, &mut blk, false, false)
    {
        log_blk_marker(BLKDRV_MARKER_PERSIST_RECOVER);
        let ok = if rep.recovered_records == 1 {
            let mut saw = blk
                .submit_cmd(BLKDRV_REQ_FAULT_INJECT, 0, 0, None, None)
                .ok()
                == Some(SYSD_WAKE_DRIVER_FAULT);
            if saw {
                saw = false;
                while let Some(ev) = portal.poll_upcall_event() {
                    saw |= ev.kind == KernelUpcallKind::DomainFault as u16;
                }
            }
            if saw && let Ok(mut rb) = IsolatedBlkDrvPort::bind_and_start(portal) {
                pool.init_zeroed(BOOT_PERSIST_POOL_UUID);
                rb.restart_count < MAX_DRIVER_RESTARTS
                    && rb.grant_epoch >= 2
                    && pool.recover_from_disk(&mut rb).is_ok()
                    && probe_obj(pool, &mut rb, false, false)
                    && probe_obj(pool, &mut rb, true, true)
            } else {
                false
            }
        } else {
            probe_obj(pool, &mut blk, true, false)
        };
        if ok {
            mk = BLKDRV_MARKER_DRIVER_RESTART;
        }
    } else if pool.format_fresh(&mut blk).is_ok() && probe_obj(pool, &mut blk, false, true) {
        mk = BLKDRV_MARKER_PERSIST_WRITE;
    }
    if mk != 0 {
        log_blk_marker(mk);
    }
    pool.init_zeroed(BOOT_PERSIST_POOL_UUID);
}
