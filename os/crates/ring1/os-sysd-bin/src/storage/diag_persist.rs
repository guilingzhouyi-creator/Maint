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
fn probe_sector(
    blk: &mut crate::storage::blk_transport::IsolatedBlkDrvPort<'_>,
    lba: u64,
    exp: &[u8],
    write: bool,
) -> bool {
    use os_abi::block_abi::BlockTransportPort;
    let mut sec = [0u8; 512];
    let crc = os_abi::codec::crc32c_abi(exp);
    if write {
        os_abi::codec::write_bytes(&mut sec, 0, exp);
        os_abi::codec::write_bytes(&mut sec, 60, &crc.to_le_bytes());
        if blk.write_sectors(lba, &sec, true).is_err() {
            return false;
        }
        sec.fill(0);
    }
    blk.read_sectors(lba, &mut sec).is_ok()
        && sec.get(..exp.len()) == Some(exp)
        && os_abi::codec::read_u32_le(&sec, 60) == crc
}

#[cfg(feature = "dev-mode")]
#[inline]
fn log_blk_marker(mk: u64) {
    let _ =
        os_user_rt::sys_driver_grant_bind(2, os_abi::blkdrv_shm::DRV_GRANT_CMD_LOG_MARKER, mk, 0);
}

/// Supervise `BLKDRV.ELF`, prove cold-reboot persistence, and verify Ring 0 fault containment.
/// Uses direct CRC32C-sealed raw sector probes (all production `MultiExtentPool` persistence
/// runs exclusively inside isolated `STORAGED.ELF`, avoiding duplicate pool instantiation in `SYSD`).
#[cfg(feature = "dev-mode")]
#[cold]
#[inline(never)]
pub(crate) fn run_boot_block_persistence_probe(
    portal: &mut Ring1PortalView,
    _pool: &mut os_svc_storage::BlockPoolStore<16>,
) {
    use os_abi::blkdrv_shm::{
        BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
        BLKDRV_REQ_FAULT_INJECT, MAX_DRIVER_RESTARTS,
    };
    use os_abi::console_shm::SYSD_WAKE_DRIVER_FAULT;
    use os_abi::upcall_abi::KernelUpcallKind;

    use crate::storage::blk_transport::IsolatedBlkDrvPort;

    const LBA_S1: u64 = 64;
    const LBA_S2: u64 = 65;
    const S1: &[u8] = b"GATEOS_Q2_VTD_VIRTIO_PERSIST_V1";
    const S2: &[u8] = b"GATEOS_Q3_BLKDRV_POST_RESTART_OK";

    let Ok(mut blk) = IsolatedBlkDrvPort::bind_and_start(portal) else {
        return;
    };
    let mut mk = 0u64;
    if probe_sector(&mut blk, LBA_S1, S1, false) {
        log_blk_marker(BLKDRV_MARKER_PERSIST_RECOVER);
        let ok = if !probe_sector(&mut blk, LBA_S2, S2, false) {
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
                rb.restart_count < MAX_DRIVER_RESTARTS
                    && rb.grant_epoch >= 2
                    && probe_sector(&mut rb, LBA_S1, S1, false)
                    && probe_sector(&mut rb, LBA_S2, S2, true)
            } else {
                false
            }
        } else {
            true
        };
        if ok {
            mk = BLKDRV_MARKER_DRIVER_RESTART;
        }
    } else if probe_sector(&mut blk, LBA_S1, S1, true) {
        mk = BLKDRV_MARKER_PERSIST_WRITE;
    }
    if mk != 0 {
        log_blk_marker(mk);
    }
}
