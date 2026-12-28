//! Ring 1 `SYSD.ELF` -> isolated `STORAGED.ELF` 5-step single-writer runtime cutover with
//! physical Ring 0 `BLKDRV` ownership transfer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
use os_abi::boot_image_catalog::BOOT_IMAGE_ID_STORAGED;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_SERVICE_STORAGED, STORAGED_OP_ATTACH_RECOVER,
    STORAGED_OP_FLUSH_SYNC, STORAGED_OP_QUERY_DIGEST,
};
use os_abi::error::KernelErrorCode;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::TraceEventKind;
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_STORAGED};
use os_user_rt::{sys_driver_grant_bind, sys_driver_transfer_blk_owner};

use crate::SysdRuntimeState;
use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};
use crate::storage::logd_cutover::{reap_daemon_slot, rpc_daemon_raw, spawn_and_preflight_daemon};
use crate::storage::state::PendingBlkOp;
use crate::storage::trace_sink::{trace_meta, trace_pid_code, trace_u64_pair};

const SLOT_BLKDRV: u64 = 2;
/// Canonical `TRACE_V2` code emitted upon verified 5-step `STORAGED.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_STORAGED_CUTOVER_OK: u16 = 0xD007;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_STORAGED_PERSIST_OK: u16 = 0xD008;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_STORAGED_REBOOT_RECOVER_OK: u16 = 0xD009;

impl SysdRuntimeState {
    #[cfg(feature = "dev-mode")]
    #[cold]
    #[inline(never)]
    fn rpc_storaged_a5(
        &mut self,
        op_code: u16,
        write_gen: u32,
        a: &[u64; 5],
        p_in: &[u8],
    ) -> Result<([u64; 4], usize), u16> {
        rpc_daemon_raw(
            &mut self.storaged_cutover,
            &mut self.storaged_req_seq,
            &mut self.storaged_digest,
            DAEMON_SERVICE_STORAGED,
            op_code,
            write_gen,
            a,
            p_in,
            None,
        )
    }

    #[cold]
    #[inline(never)]
    fn rpc_storaged(
        &mut self,
        op_code: u16,
        write_gen: u32,
        a0: u64,
        a1: u64,
        p_in: &[u8],
        p_out: Option<&mut [u8]>,
    ) -> Result<([u64; 4], usize), u16> {
        rpc_daemon_raw(
            &mut self.storaged_cutover,
            &mut self.storaged_req_seq,
            &mut self.storaged_digest,
            DAEMON_SERVICE_STORAGED,
            op_code,
            write_gen,
            &[a0, a1, 0, 0, 0],
            p_in,
            p_out,
        )
    }

    #[cold]
    #[inline(never)]
    fn emit_storaged_trace(
        &mut self,
        pid: u16,
        slot: u16,
        dgen: u32,
        code: u16,
        arg0_arg1: u64,
        write_gen: u32,
    ) {
        let _ = self.emit_trace_packed(
            trace_meta(TraceEventKind::ProcSpawn, LogSeverity::Info, slot as u8),
            trace_pid_code(pid, code),
            arg0_arg1,
            trace_u64_pair(0, dgen),
        );
        let _ = write_gen;
    }

    /// Attempt 5-step single-writer runtime cutover to isolated `STORAGED.ELF` with physical Ring 0
    /// `BLKDRV` ownership transfer (`DRV_GRANT_CMD_TRANSFER_OWNER`) and old-writer revoke proof.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_storaged_boot(&mut self, allow_format_blank: bool) -> bool {
        if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1 {
            return false;
        }
        let Some((pid, slot, dgen)) = spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_STORAGED,
            CutoverServiceKind::Storaged,
            DAEMON_SERVICE_STORAGED,
            &mut self.storaged_cutover,
            &mut self.storaged_req_seq,
            &mut self.storaged_digest,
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
            self.storaged_cutover
                .advance_freeze_revoke_publish(self.storaged_req_seq, REVOKE_MASK_STORAGED)
                .ok()
                .and_then(|new_gen| {
                    if self
                        .rpc_storaged(DAEMON_OP_ACTIVATE_GEN, new_gen, 0, 0, &[], None)
                        .is_err()
                        || self.rpc_storaged(STORAGED_OP_FLUSH_SYNC, 1, 0, 0, &[], None)
                            != Err(KernelErrorCode::InvalidGeneration.as_u16())
                    {
                        return None;
                    }
                    let (attach_res, _) = self
                        .rpc_storaged(
                            STORAGED_OP_ATTACH_RECOVER,
                            new_gen,
                            BOOT_PERSIST_POOL_UUID,
                            0,
                            &[],
                            None,
                        )
                        .ok()?;
                    let (qres, _) = self
                        .rpc_storaged(STORAGED_OP_QUERY_DIGEST, new_gen, 0, 0, &[], None)
                        .ok()?;
                    let rejected_stale = qres[3] as u32;
                    if rejected_stale < 1 {
                        return None;
                    }
                    let live_seq = self.storaged_req_seq;
                    self.storaged_cutover
                        .complete_publish(new_gen, live_seq)
                        .ok()
                        .map(|g| (g, attach_res[0] as u8, rejected_stale))
                })
        } else {
            None
        };
        let Some((new_gen, media_state, rejected_stale)) = finished else {
            let _ = self.storaged_cutover.record_fault();
            reap_daemon_slot(slot, dgen);
            return false;
        };
        self.emit_storaged_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_STORAGED_CUTOVER_OK,
            trace_u64_pair(
                (new_gen << 16) | u32::from(media_state),
                (u32::from(slot) << 16) | (rejected_stale & 0xFFFF),
            ),
            new_gen,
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

        const SENTINEL_ID: u64 = 0x2029;
        const SENTINEL: &[u8] = b"GATEOS_M2_SD_V1";
        const RO_PATH: &[u8] = b"/mnt/ro";
        const BAD_PATH: &[u8] = b"/mnt/rx";
        let mut rbuf = [0u8; 32];
        let mut mask = 0u32;
        let code = if media_state == DiskMediaState::BlankUninitialized as u8 {
            if self
                .rpc_storaged(
                    STORAGED_OP_ATTACH_RECOVER,
                    write_gen,
                    BOOT_PERSIST_POOL_UUID,
                    1,
                    &[],
                    None,
                )
                .is_ok_and(|(r, _)| r[0] == u64::from(DiskMediaState::Recovered as u8))
            {
                mask |= 1 << 0;
            }
            if self
                .rpc_storaged(
                    STORAGED_OP_PERSIST_JOURNAL,
                    write_gen,
                    SENTINEL_ID,
                    u64::from(crc32c_abi(SENTINEL)),
                    SENTINEL,
                    None,
                )
                .is_ok()
            {
                mask |= 1 << 1;
            }
            if self
                .rpc_storaged(STORAGED_OP_FLUSH_SYNC, write_gen, 0, 0, &[], None)
                .is_ok()
            {
                mask |= 1 << 2;
            }
            TRACE_CODE_STORAGED_PERSIST_OK
        } else if media_state == DiskMediaState::Recovered as u8 {
            mask |= 0b111;
            TRACE_CODE_STORAGED_REBOOT_RECOVER_OK
        } else {
            return;
        };
        let ro_crc = u64::from(crc32c_abi(RO_PATH));
        let bad_crc = u64::from(crc32c_abi(BAD_PATH));
        if self
            .rpc_storaged(
                STORAGED_OP_STAT_MEDIA,
                write_gen,
                SENTINEL_ID,
                0,
                &[],
                Some(&mut rbuf),
            )
            .is_ok_and(|(_, n)| n == SENTINEL.len() && &rbuf[..n] == SENTINEL)
        {
            mask |= 1 << 3;
        }
        if self
            .rpc_storaged_a5(
                STORAGED_OP_MOUNT_COMMIT,
                write_gen,
                &[1, 100, 0, 1, ro_crc],
                RO_PATH,
            )
            .is_ok()
        {
            mask |= 1 << 4;
        }
        if self.rpc_storaged_a5(
            STORAGED_OP_UNMOUNT,
            write_gen,
            &[100, 1, 0, bad_crc, 0],
            BAD_PATH,
        ) == Err(KernelErrorCode::ResourceNotFound.as_u16())
        {
            mask |= 1 << 5;
        }
        if self
            .rpc_storaged_a5(
                STORAGED_OP_UNMOUNT,
                write_gen,
                &[100, 1, 0, ro_crc, 0],
                RO_PATH,
            )
            .is_ok()
        {
            mask |= 1 << 6;
        }
        self.emit_storaged_trace(
            pid,
            slot,
            dgen,
            code,
            trace_u64_pair(
                (write_gen << 16) | (SENTINEL.len() as u32),
                (u32::from(slot) << 16) | mask,
            ),
            write_gen,
        );
    }
}
