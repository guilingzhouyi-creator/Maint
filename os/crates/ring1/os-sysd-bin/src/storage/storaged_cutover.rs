//! Ring 1 `SYSD.ELF` -> isolated `STORAGED.ELF` 5-step single-writer runtime cutover with
//! physical Ring 0 `BLKDRV` ownership transfer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
use os_abi::boot_image_catalog::BOOT_IMAGE_ID_STORAGED;
use os_abi::codec::crc32c_abi;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::daemon_portal::{
    DAEMON_SERVICE_STORAGED, STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_FLUSH_SYNC,
    STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_QUERY_DIGEST, STORAGED_OP_STAT_MEDIA,
};
use os_abi::error::KernelErrorCode;
use os_abi::system_settings::{SYSTEM_SETTINGS_OBJ_ID, SystemSettingsBlob};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_STORAGED};
use os_user_rt::{Ring1PortalView, sys_driver_grant_bind, sys_driver_transfer_blk_owner};

use crate::SysdRuntimeState;
use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};
use crate::storage::state::{
    INLINE_OBJ_MAX_BYTES, INLINE_OBJ_SLOTS, PendingBlkOp, SNAPSHOT_OBJECT_ID_BASE,
    USER_OBJECT_ID_BASE,
};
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
                    .storaged_simple(
                        STORAGED_OP_ATTACH_RECOVER,
                        new_gen,
                        &[BOOT_PERSIST_POOL_UUID, 0],
                    )
                    .ok()?;
                let qr = self
                    .storaged_simple(STORAGED_OP_QUERY_DIGEST, new_gen, &[])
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

    /// Persist a durable CoW object strictly through isolated `STORAGED.ELF` RPC.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_persist_object(
        &mut self,
        obj_id: u64,
        data: &[u8],
    ) -> Result<(), KernelErrorCode> {
        if !self.storaged_cutover.is_active_new_writer() {
            return Err(KernelErrorCode::Suspended);
        }
        let g = self.storaged_cutover.new_write_gen;
        self.rpc_daemon(
            DAEMON_SERVICE_STORAGED,
            STORAGED_OP_PERSIST_JOURNAL,
            g,
            &[obj_id, u64::from(crc32c_abi(data))],
            data,
            None,
        )
        .map(|_| ())
        .map_err(|_| KernelErrorCode::InternalCorruption)
    }

    /// Read a CRC32C-verified CoW object strictly through isolated `STORAGED.ELF` RPC.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_read_object(&mut self, obj_id: u64, dst: &mut [u8]) -> Option<usize> {
        if !self.storaged_cutover.is_active_new_writer() {
            return None;
        }
        let g = self.storaged_cutover.new_write_gen;
        self.rpc_daemon(
            DAEMON_SERVICE_STORAGED,
            STORAGED_OP_STAT_MEDIA,
            g,
            &[obj_id],
            &[],
            Some(dst),
        )
        .ok()
        .map(|(_, n)| n)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn read_storaged_settings(&mut self) -> Option<SystemSettingsBlob> {
        let mut raw = [0u8; 64];
        let n = self.storaged_read_object(SYSTEM_SETTINGS_OBJ_ID, &mut raw)?;
        SystemSettingsBlob::decode_bytes(raw.get(..n)?).ok()
    }

    /// Hydrate `blk0` volume capacity and persisted `SET1` settings from `STORAGED.ELF` at boot.
    #[cold]
    pub(crate) fn hydrate_runtime_from_storaged(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
    ) {
        if !self.storaged_cutover.is_active_new_writer() {
            return;
        }
        let g = self.storaged_cutover.new_write_gen;
        if let Ok(st) = self.storaged_simple(STORAGED_OP_STAT_MEDIA, g, &[0])
            && st[1] > 0
        {
            let cap_4k = st[1] / 8;
            if let Ok(dg) = self.storaged_simple(STORAGED_OP_QUERY_DIGEST, g, &[]) {
                self.storage.sync_online_blk0(cap_4k, dg[1], dg[0]);
            }
            if self.volumes.find_volume_by_id(1).is_none() {
                let _ = self.volumes.register_volume(1, 1, "blk0", false, false);
                let _ = self.volumes.bind_volume_device(1, 1);
            }
        }
        if let Some(loaded) = self.read_storaged_settings() {
            self.apply_settings_blob(loaded);
            self.sync_desktop_and_mirror(
                portal,
                hdr,
                os_abi::client_mailbox::MAILBOX_EVENT_CONFIG_SYNC,
                None,
            );
        }
        let mut vbuf = [0u8; 1024];
        if let Some(n) = self.storaged_read_object(
            os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID,
            &mut vbuf,
        ) {
            self.persisted_diag_count = os_abi::process::kernel_diag::decode_anomaly_vault(
                vbuf.get(..n).unwrap_or(&[]),
                &mut self.persisted_diags,
            ) as u8;
        }
        if let Some(n) =
            self.storaged_read_object(os_abi::process::op_dag::DIAG_DAG_VAULT_OBJ_ID, &mut vbuf)
        {
            self.persisted_dag_count = os_abi::process::op_dag::decode_op_dag_vault(
                vbuf.get(..n).unwrap_or(&[]),
                &mut self.persisted_dag,
            ) as u8;
        }
    }

    /// Flush sticky anomaly (`0x1002`) and OpDAG (`0x1003`) vaults strictly via `STORAGED.ELF`.
    #[cold]
    pub(crate) fn flush_persisted_vaults_to_storaged(
        &mut self,
        want_diag: bool,
        want_dag: bool,
    ) -> (bool, bool) {
        if !self.storaged_cutover.is_active_new_writer() {
            return (false, false);
        }
        let mut raw = [0u8; 1024];
        let d_ok = want_diag && {
            let n = os_abi::process::kernel_diag::encode_anomaly_vault(
                self.sys_log.anomalies(),
                &mut raw,
            );
            n > 0
                && self
                    .storaged_persist_object(
                        os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID,
                        raw.get(..n).unwrap_or(&[]),
                    )
                    .is_ok()
        };
        let g_ok = want_dag && {
            let n = self.op_dag.encode_recent_vault(16, &mut raw);
            n > 0
                && self
                    .storaged_persist_object(
                        os_abi::process::op_dag::DIAG_DAG_VAULT_OBJ_ID,
                        raw.get(..n).unwrap_or(&[]),
                    )
                    .is_ok()
        };
        (d_ok, g_ok)
    }

    /// Drain pending block/object/flush work strictly via `STORAGED.ELF` (zero legacy `BLKDRV`
    /// fallback: fail-closed whenever `STORAGED` is unavailable or in `ForwardRecovery`).
    #[cold]
    #[inline(never)]
    pub(crate) fn drain_runtime_blk_op(&mut self) {
        let op = self.storage.pending_op;
        self.storage.pending_op = PendingBlkOp::None;
        match op {
            PendingBlkOp::None | PendingBlkOp::PersistCatalogJournal => {}
            PendingBlkOp::FlushBlk0 => {
                let res = if self.storaged_cutover.is_active_new_writer() {
                    let g = self.storaged_cutover.new_write_gen;
                    self.storaged_simple(STORAGED_OP_FLUSH_SYNC, g, &[])
                        .map(|_| ())
                        .map_err(|_| KernelErrorCode::InternalCorruption)
                } else {
                    Err(KernelErrorCode::Suspended)
                };
                self.storage.record_flush_result(res);
            }
            PendingBlkOp::PersistObject { entry_id, slot_idx } => {
                let idx = usize::from(slot_idx).min(INLINE_OBJ_SLOTS - 1);
                let len = usize::from(self.storage.obj_cache_lens[idx]).min(INLINE_OBJ_MAX_BYTES);
                if self.storage.obj_cache_ids[idx] == entry_id && len > 0 {
                    let mut tmp = [0u8; INLINE_OBJ_MAX_BYTES];
                    if let Some(src) = self.storage.obj_cache_data[idx].get(..len) {
                        let _ = os_abi::codec::write_bytes(&mut tmp, 0, src);
                        let _ = self.storaged_persist_object(
                            USER_OBJECT_ID_BASE | (entry_id & 0xFFFF_FFFF),
                            &tmp[..len],
                        );
                    }
                }
            }
            PendingBlkOp::PersistSnapshot(snap_id) => {
                let _ = self.storaged_persist_object(
                    SNAPSHOT_OBJECT_ID_BASE | u64::from(snap_id),
                    &snap_id.to_le_bytes(),
                );
            }
        }
    }

    /// Persist `SET1` system settings strictly via `STORAGED.ELF` (zero legacy `BLKDRV` fallback).
    #[cold]
    pub(crate) fn persist_runtime_settings(&mut self) -> bool {
        let raw = self.config.settings.encode_bytes();
        self.storaged_persist_object(SYSTEM_SETTINGS_OBJ_ID, &raw)
            .is_ok()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn storaged_simple(&mut self, op: u16, wg: u32, args: &[u64]) -> Result<[u64; 4], u16> {
        self.rpc_daemon_simple(DAEMON_SERVICE_STORAGED, op, wg, args)
    }

    #[cfg(feature = "dev-mode")]
    #[cfg_attr(target_os = "none", inline(never))]
    fn storaged_m9_status(&mut self, op_fl_wg: u64, args: &[u64], pay: &[u8]) -> u16 {
        match self.rpc_daemon_flags(
            DAEMON_SERVICE_STORAGED,
            op_fl_wg as u16,
            (op_fl_wg >> 16) as u8,
            (op_fl_wg >> 32) as u32,
            args,
            pay,
            None,
        ) {
            Ok(_) => 0,
            Err(e) => e,
        }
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
            STORAGED_FLAG_REQUIRE_RW_MOUNT, STORAGED_OP_MOUNT_COMMIT, STORAGED_OP_MOUNT_PREVIEW,
            STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_UNMOUNT,
        };
        use os_abi::error::KernelErrorCode;

        const SENTINEL_ID: u64 = 0x2029;
        const SENTINEL: &[u8] = b"GATEOS_M2_SD_V1";
        const RO_PATH: &[u8] = b"/mnt/ro";
        const BAD_PATH: &[u8] = b"/mnt/rx";
        const RO_CRC: u64 = crc32c_abi(RO_PATH) as u64;
        const BAD_CRC: u64 = crc32c_abi(BAD_PATH) as u64;
        const SENTINEL_CRC: u64 = crc32c_abi(SENTINEL) as u64;
        let mut rbuf = [0u8; 64];
        let (code, io_ok) = if media_state == DiskMediaState::BlankUninitialized as u8 {
            let mut cfg_blob = self.config.settings;
            cfg_blob.settings_epoch = 7;
            let cfg_raw = cfg_blob.encode_bytes();
            let ok = self
                .storaged_simple(
                    STORAGED_OP_ATTACH_RECOVER,
                    write_gen,
                    &[BOOT_PERSIST_POOL_UUID, 1],
                )
                .is_ok_and(|r| r[0] == u64::from(DiskMediaState::Recovered as u8))
                && self.storaged_persist_object(SENTINEL_ID, SENTINEL).is_ok()
                && self
                    .storaged_persist_object(SYSTEM_SETTINGS_OBJ_ID, &cfg_raw)
                    .is_ok()
                && self
                    .storaged_simple(STORAGED_OP_FLUSH_SYNC, write_gen, &[])
                    .is_ok();
            (TRACE_CODE_STORAGED_PERSIST_OK, ok)
        } else if media_state == DiskMediaState::Recovered as u8 {
            (TRACE_CODE_STORAGED_REBOOT_RECOVER_OK, true)
        } else {
            return;
        };
        let mut mnt = [1u64, 100, 0, 1, RO_CRC, 0];
        let digest = self
            .rpc_daemon(
                DAEMON_SERVICE_STORAGED,
                STORAGED_OP_MOUNT_PREVIEW,
                write_gen,
                &mnt[..5],
                RO_PATH,
                None,
            )
            .ok()
            .map_or(0, |(r, _)| r[2]);
        let set_ok = self
            .read_storaged_settings()
            .is_some_and(|b| b.settings_epoch == 7);
        let audit_ok = self
            .record_audit_critical_to_logd(
                os_abi::ports::LogSeverity::Warn,
                os_abi::constants::DOMAIN_STORAGE,
                0,
                0xD00D,
                u64::from(pid),
                u64::from(write_gen),
                1,
            )
            .is_ok_and(|ack| ack >= 1);
        let wg_hi = u64::from(write_gen) << 32;
        let mnt_bad = [1u64, 100, 0, 1, RO_CRC, digest ^ 1];
        mnt[5] = digest;
        let ro_put = [SENTINEL_ID, SENTINEL_CRC, 1, 1];
        let um_bad = [100u64, 1, 0, BAD_CRC];
        let um_ok = [100u64, 1, 0, RO_CRC];
        let checks: [(u64, &[u64], &[u8], u16); 5] = [
            (
                wg_hi | u64::from(STORAGED_OP_MOUNT_COMMIT),
                &mnt_bad,
                RO_PATH,
                KernelErrorCode::StalePolicyEpoch.as_u16(),
            ),
            (
                wg_hi | u64::from(STORAGED_OP_MOUNT_COMMIT),
                &mnt,
                RO_PATH,
                0,
            ),
            (
                wg_hi
                    | (u64::from(STORAGED_FLAG_REQUIRE_RW_MOUNT) << 16)
                    | u64::from(STORAGED_OP_PERSIST_JOURNAL),
                &ro_put,
                SENTINEL,
                KernelErrorCode::PermissionDenied.as_u16(),
            ),
            (
                wg_hi | u64::from(STORAGED_OP_UNMOUNT),
                &um_bad,
                BAD_PATH,
                KernelErrorCode::ResourceNotFound.as_u16(),
            ),
            (wg_hi | u64::from(STORAGED_OP_UNMOUNT), &um_ok, RO_PATH, 0),
        ];
        let mut ok = io_ok
            && set_ok
            && audit_ok
            && digest != 0
            && self
                .storaged_read_object(SENTINEL_ID, &mut rbuf)
                .is_some_and(|n| n == SENTINEL.len() && &rbuf[..n] == SENTINEL);
        let mut ci = 0usize;
        while ok && ci < checks.len() {
            let (op_fl, args, pay, exp) = checks[ci];
            ok = self.storaged_m9_status(op_fl, args, pay) == exp;
            ci += 1;
        }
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
