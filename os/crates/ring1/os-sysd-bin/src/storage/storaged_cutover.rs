//! Ring 1 `SYSD.ELF` -> isolated `STORAGED.ELF` 5-step single-writer runtime cutover with
//! physical Ring 0 `BLKDRV` ownership transfer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
use os_abi::boot_image_catalog::BOOT_IMAGE_ID_STORAGED;
use os_abi::daemon_portal::{
    DAEMON_SERVICE_STORAGED, STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_FLUSH_SYNC,
    STORAGED_OP_QUERY_DIGEST,
};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_STORAGED};
use os_user_rt::{sys_driver_grant_bind, sys_driver_transfer_blk_owner};

use crate::SysdRuntimeState;
use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};
use crate::storage::state::PendingBlkOp;
use crate::storage::trace_sink::trace_u64_pair;

const SLOT_BLKDRV: u64 = 2;
/// Canonical `TRACE_V2` code emitted upon verified 5-step `STORAGED.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_STORAGED_CUTOVER_OK: u16 = 0xD007;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_STORAGED_PERSIST_OK: u16 = 0xD008;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_STORAGED_REBOOT_RECOVER_OK: u16 = 0xD009;

impl SysdRuntimeState {
    /// Attempt 5-step single-writer runtime cutover to isolated `STORAGED.ELF` with physical Ring 0
    /// `BLKDRV` ownership transfer (`DRV_GRANT_CMD_TRANSFER_OWNER`) and old-writer revoke proof.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_storaged_boot(&mut self, allow_format_blank: bool) -> bool {
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1 {
            return false;
        }
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_STORAGED,
            CutoverServiceKind::Storaged,
            DAEMON_SERVICE_STORAGED,
        ) else {
            return false;
        };
        self.storage.pending_op = PendingBlkOp::None;
        self.storage.blk_handle.attached = false;
        self.storage.blk_handle.media_state = DiskMediaState::Detached;
        let transfer_ok = sys_driver_transfer_blk_owner(slot, dgen) == 0
            && sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) == 0
            && sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_BIND, 0, 0) == u64::MAX;
        let finished = if transfer_ok {
            self.run_daemon_cutover_steps(
                DAEMON_SERVICE_STORAGED,
                self.storaged_req_seq,
                REVOKE_MASK_STORAGED,
                STORAGED_OP_FLUSH_SYNC,
                &[],
            )
            .and_then(|new_gen| {
                let attach = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_STORAGED,
                        STORAGED_OP_ATTACH_RECOVER,
                        new_gen,
                        &[BOOT_PERSIST_POOL_UUID, 0],
                    )
                    .ok()?;
                let qr = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_STORAGED,
                        STORAGED_OP_QUERY_DIGEST,
                        new_gen,
                        &[],
                    )
                    .ok()?;
                let rejected_stale = qr[3] as u32;
                if rejected_stale < 1 {
                    return None;
                }
                self.finish_daemon_publish(DAEMON_SERVICE_STORAGED, new_gen)
                    .map(|g| (g, attach[0] as u8, rejected_stale))
            })
        } else {
            None
        };
        let Some((new_gen, media_state, rejected_stale)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_STORAGED, slot, dgen);
        };
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_STORAGED_CUTOVER_OK,
            trace_u64_pair(
                (new_gen << 16) | u32::from(media_state),
                (u32::from(slot) << 16) | (rejected_stale & 0xFFFF),
            ),
        );
        #[cfg(feature = "dev-mode")]
        if allow_format_blank {
            self.run_storaged_mode9_selfcheck(pid, slot, dgen, new_gen, media_state);
        }
        let _ = allow_format_blank;
        true
    }

    #[cfg(feature = "dev-mode")]
    #[cold]
    #[inline(never)]
    fn run_storaged_mode9_selfcheck(
        &mut self,
        pid: u16,
        slot: u16,
        dgen: u32,
        write_gen: u32,
        media_state: u8,
    ) {
        use os_abi::codec::crc32c_abi;
        use os_abi::daemon_portal::{
            STORAGED_OP_MOUNT_COMMIT, STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_STAT_MEDIA,
            STORAGED_OP_UNMOUNT,
        };
        use os_abi::error::KernelErrorCode;

        const SENTINEL_ID: u64 = 0x2029;
        const SENTINEL: &[u8] = b"GATEOS_M2_SD_V1";
        const RO_PATH: &[u8] = b"/mnt/ro";
        const BAD_PATH: &[u8] = b"/mnt/rx";
        let mut rbuf = [0u8; 32];
        let (code, io_ok) = if media_state == DiskMediaState::BlankUninitialized as u8 {
            let ok = self
                .rpc_daemon_simple(
                    DAEMON_SERVICE_STORAGED,
                    STORAGED_OP_ATTACH_RECOVER,
                    write_gen,
                    &[BOOT_PERSIST_POOL_UUID, 1],
                )
                .is_ok_and(|r| r[0] == u64::from(DiskMediaState::Recovered as u8))
                && self
                    .rpc_daemon(
                        DAEMON_SERVICE_STORAGED,
                        STORAGED_OP_PERSIST_JOURNAL,
                        write_gen,
                        &[SENTINEL_ID, u64::from(crc32c_abi(SENTINEL))],
                        SENTINEL,
                        None,
                    )
                    .is_ok()
                && self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_STORAGED,
                        STORAGED_OP_FLUSH_SYNC,
                        write_gen,
                        &[],
                    )
                    .is_ok();
            (TRACE_CODE_STORAGED_PERSIST_OK, ok)
        } else if media_state == DiskMediaState::Recovered as u8 {
            (TRACE_CODE_STORAGED_REBOOT_RECOVER_OK, true)
        } else {
            return;
        };
        let ro_crc = u64::from(crc32c_abi(RO_PATH));
        let bad_crc = u64::from(crc32c_abi(BAD_PATH));
        let ok = io_ok
            && self
                .rpc_daemon(
                    DAEMON_SERVICE_STORAGED,
                    STORAGED_OP_STAT_MEDIA,
                    write_gen,
                    &[SENTINEL_ID],
                    &[],
                    Some(&mut rbuf),
                )
                .is_ok_and(|(_, n)| n == SENTINEL.len() && &rbuf[..n] == SENTINEL)
            && self
                .rpc_daemon(
                    DAEMON_SERVICE_STORAGED,
                    STORAGED_OP_MOUNT_COMMIT,
                    write_gen,
                    &[1, 100, 0, 1, ro_crc],
                    RO_PATH,
                    None,
                )
                .is_ok()
            && self.rpc_daemon(
                DAEMON_SERVICE_STORAGED,
                STORAGED_OP_UNMOUNT,
                write_gen,
                &[100, 1, 0, bad_crc],
                BAD_PATH,
                None,
            ) == Err(KernelErrorCode::ResourceNotFound.as_u16())
            && self
                .rpc_daemon(
                    DAEMON_SERVICE_STORAGED,
                    STORAGED_OP_UNMOUNT,
                    write_gen,
                    &[100, 1, 0, ro_crc],
                    RO_PATH,
                    None,
                )
                .is_ok();
        if ok {
            self.emit_daemon_trace(
                pid,
                slot,
                dgen,
                code,
                trace_u64_pair(
                    (write_gen << 16) | (SENTINEL.len() as u32),
                    (u32::from(slot) << 16) | 0x7F,
                ),
            );
        }
    }
}
