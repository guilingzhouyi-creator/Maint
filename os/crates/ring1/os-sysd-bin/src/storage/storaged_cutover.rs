//! Ring 1 `SYSD.ELF` -> isolated `STORAGED.ELF` 5-step single-writer runtime cutover with
//! physical Ring 0 `BLKDRV` ownership transfer (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

//! # Consolidated Domain Module (`storaged_cutover`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `diag_persist`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`storaged_cutover`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `diag_persist`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
use os_abi::boot_image_catalog::BOOT_IMAGE_ID_STORAGED;
use os_abi::codec::crc32c_abi;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
#[cfg(feature = "dev-mode")]
use os_abi::daemon_portal::STORAGED_OP_SNAPSHOT_READ;
use os_abi::daemon_portal::{
    DAEMON_SERVICE_STORAGED, STORAGED_FLAG_REQUIRE_RW_MOUNT, STORAGED_FLAG_SYS_JOURNAL_INTERNAL,
    STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_FLUSH_SYNC, STORAGED_OP_PERSIST_JOURNAL,
    STORAGED_OP_QUERY_DIGEST, STORAGED_OP_SNAPSHOT_CREATE, STORAGED_OP_STAT_MEDIA,
};
use os_abi::error::KernelErrorCode;
use os_abi::system_settings::{SYSTEM_SETTINGS_OBJ_ID, SystemSettingsBlob};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_STORAGED};
use os_user_rt::{Ring1PortalView, sys_driver_grant_bind, sys_driver_transfer_blk_owner};

use crate::SysdRuntimeState;
use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};
use crate::storage::state::{
    INLINE_OBJ_MAX_BYTES, INLINE_OBJ_SLOTS, PendingBlkOp, USER_OBJECT_ID_BASE,
};
use crate::storage::trace_sink::trace_u64_pair;

const SLOT_BLKDRV: u64 = 2;
/// Canonical `GOS1` trace code emitted upon verified 5-step `STORAGED.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_STORAGED_CUTOVER_OK: u16 = 0xD007;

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
        self.emit_daemon_trace_packed(
            pid,
            slot,
            dgen,
            TRACE_CODE_STORAGED_CUTOVER_OK,
            new_gen,
            u32::from(media_state),
            rejected_stale,
        );
        if media_state == DiskMediaState::Recovered as u8
            && self
                .storaged_simple(STORAGED_OP_STAT_MEDIA, new_gen, &[0])
                .is_ok_and(|st| {
                    os_svc_storage::CatalogRecoveryState::from_u8((st[3] >> 32) as u8)
                        .allows_mutation()
                        && ((st[3] >> 40) & 1) == 0
                })
        {
            self.sync_logd_durability_state(true, 0);
        }
        #[cfg(feature = "dev-mode")]
        if allow_format_blank {
            self.run_storaged_mode9_selfcheck(pid, slot, dgen, new_gen, media_state);
        }
        let _ = allow_format_blank;
        true
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_persist_with(
        &mut self,
        obj_id: u64,
        data: &[u8],
        flags: u8,
        vol_id: u64,
        session_id: u32,
    ) -> Result<(), KernelErrorCode> {
        if !self.storaged_cutover.is_active_new_writer() {
            return Err(KernelErrorCode::Suspended);
        }
        let g = self.storaged_cutover.new_write_gen;
        self.rpc_daemon_flags(
            DAEMON_SERVICE_STORAGED,
            STORAGED_OP_PERSIST_JOURNAL,
            flags,
            g,
            &[
                obj_id,
                u64::from(crc32c_abi(data)),
                vol_id,
                u64::from(session_id),
            ],
            data,
            None,
        )
        .map(|_| ())
        .map_err(|_| KernelErrorCode::InternalCorruption)
    }

    /// Persist a durable CoW system metadata object strictly through isolated `STORAGED.ELF` RPC.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_persist_object(
        &mut self,
        obj_id: u64,
        data: &[u8],
    ) -> Result<(), KernelErrorCode> {
        self.storaged_persist_with(obj_id, data, STORAGED_FLAG_SYS_JOURNAL_INTERNAL, 0, 0)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn read_storaged_object_with_args(
        &mut self,
        op: u16,
        args: &[u64],
        dst: &mut [u8],
    ) -> Option<usize> {
        if !self.storaged_cutover.is_active_new_writer() {
            return None;
        }
        let g = self.storaged_cutover.new_write_gen;
        self.rpc_daemon(DAEMON_SERVICE_STORAGED, op, g, args, &[], Some(dst))
            .ok()
            .map(|(_, n)| n)
    }

    /// Read a CRC32C-verified CoW object strictly through isolated `STORAGED.ELF` RPC.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_read_object(&mut self, obj_id: u64, dst: &mut [u8]) -> Option<usize> {
        self.read_storaged_object_with_args(STORAGED_OP_STAT_MEDIA, &[obj_id], dst)
    }

    /// Pin an immutable CoW RO snapshot (`0x020C`) via isolated `STORAGED.ELF`.
    #[cold]
    #[inline(never)]
    pub(crate) fn storaged_create_ro_snapshot(&mut self) -> Result<(u32, u64), KernelErrorCode> {
        if !self.storaged_cutover.is_active_new_writer() {
            return Err(KernelErrorCode::Suspended);
        }
        let g = self.storaged_cutover.new_write_gen;
        self.storaged_simple(STORAGED_OP_SNAPSHOT_CREATE, g, &[])
            .map(|r| (r[0] as u32, r[1]))
            .map_err(|_| KernelErrorCode::InternalCorruption)
    }

    /// Read an object as pinned in RO snapshot `snap_id` (`0x020D`) via isolated `STORAGED.ELF`.
    #[cfg(feature = "dev-mode")]
    #[inline]
    pub(crate) fn storaged_read_snapshot_object(
        &mut self,
        snap_id: u32,
        obj_id: u64,
        dst: &mut [u8],
    ) -> Option<usize> {
        self.read_storaged_object_with_args(
            STORAGED_OP_SNAPSHOT_READ,
            &[u64::from(snap_id), obj_id],
            dst,
        )
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn read_storaged_settings(&mut self) -> Option<SystemSettingsBlob> {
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
            self.storage.catalog_state =
                os_svc_storage::CatalogRecoveryState::from_u8((st[3] >> 32) as u8);
            let _ = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta(
                    os_abi::trace_log::TraceEventKind::StorageRecoveryState,
                    os_abi::ports::LogSeverity::Info,
                    self.storaged_cutover.daemon_slot as u8,
                ),
                crate::storage::trace_sink::trace_pid_code(
                    self.storaged_cutover.daemon_pid,
                    u16::from(self.storage.catalog_state as u8),
                ),
                trace_u64_pair(g, st[1] as u32),
                u64::from(self.storaged_cutover.daemon_gen),
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SvcStoraged,
                    os_abi::diag_site::DiagSiteId::R1StorageRecoveryState,
                ),
            );
            let cap_4k = st[1] / 8;
            self.storage.blk_handle.total_sectors = st[1];
            if let Ok(dg) = self.storaged_simple(STORAGED_OP_QUERY_DIGEST, g, &[]) {
                self.storage.sync_online_blk0(cap_4k, dg[1], dg[0]);
            }
            if self.volumes.find_volume_by_id(1).is_none() {
                let ro = !self.storage.catalog_state.allows_mutation();
                let vg = (st[2] as u32).max(1);
                if let Err(e) = self
                    .volumes
                    .register_volume(1, vg, "blk0", ro, false)
                    .and_then(|_| self.volumes.bind_volume_device(1, 1))
                {
                    self.storage.record_flush_result(Err(e));
                    return;
                }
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
        let mut cursor_loaded = false;

        const CUR_OBJS: [(u8, u8, u8); 4] = [
            (
                (os_abi::cursor_config::CURSOR_CONFIG_THEME_OBJ_ID
                    - os_abi::cursor_config::CURSOR_CONFIG_USER_OBJ_ID) as u8,
                os_svc_compositor::CURSOR_LAYER_ID_THEME as u8,
                os_abi::config_dag::ConfigLayerTier::ThemePack as u8,
            ),
            (
                (os_abi::cursor_config::CURSOR_CONFIG_SITE_OBJ_ID
                    - os_abi::cursor_config::CURSOR_CONFIG_USER_OBJ_ID) as u8,
                os_svc_compositor::CURSOR_LAYER_ID_SITE as u8,
                os_abi::config_dag::ConfigLayerTier::SiteOverlay as u8,
            ),
            (
                0,
                os_svc_compositor::CURSOR_LAYER_ID_USER as u8,
                os_abi::config_dag::ConfigLayerTier::UserConfig as u8,
            ),
            (
                (os_abi::cursor_config::CURSOR_CONFIG_POLICY_OBJ_ID
                    - os_abi::cursor_config::CURSOR_CONFIG_USER_OBJ_ID) as u8,
                os_svc_compositor::CURSOR_LAYER_ID_POLICY as u8,
                os_abi::config_dag::ConfigLayerTier::PolicyLock as u8,
            ),
        ];
        for (off, lid, tier_u8) in CUR_OBJS {
            let obj_id = os_abi::cursor_config::CURSOR_CONFIG_USER_OBJ_ID + u64::from(off);
            if let Some(n) = self.storaged_read_object(obj_id, &mut vbuf)
                && n > 0
            {
                let tier = os_abi::config_dag::ConfigLayerTier::from_u8(tier_u8);
                let _ = self.cursor_lib.ingest_config_bytes(
                    &vbuf[..n],
                    u32::from(lid),
                    tier,
                    tier.label(),
                );
                cursor_loaded = true;
            }
        }
        if cursor_loaded {
            self.cursor_cfg = self.cursor_lib.resolve();
            self.sync_cursor_runtime_to_ring0(portal, hdr);
        }
    }

    /// Flush sticky anomaly (`0x1002`) and OpDAG (`0x1003`) vaults strictly from single-writer
    /// `LOGD.ELF` (`LOGD_FLAG_CAP_EXPORT`) into isolated `STORAGED.ELF` (zero duplicate local encoders).
    #[cold]
    #[inline(never)]
    pub(crate) fn flush_persisted_vaults_to_storaged(
        &mut self,
        want_diag: bool,
        want_dag: bool,
    ) -> (bool, bool) {
        if !self.storaged_cutover.is_active_new_writer()
            || !self.logd_cutover.is_active_new_writer()
        {
            return (false, false);
        }
        let lg = self.logd_cutover.new_write_gen;
        let mut raw = [0u8; 1024];
        let mut out = [false; 2];
        let mut idx = 0usize;
        while idx < 2 {
            let want = if idx == 0 { want_diag } else { want_dag };
            if want {
                let obj_id = if idx == 0 {
                    os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID
                } else {
                    os_abi::process::op_dag::DIAG_DAG_VAULT_OBJ_ID
                };
                let n = self
                    .rpc_daemon_flags(
                        os_abi::daemon_portal::DAEMON_SERVICE_LOGD,
                        os_abi::daemon_portal::LOGD_OP_ENCODE_VAULTS,
                        os_abi::daemon_portal::LOGD_FLAG_CAP_EXPORT,
                        lg,
                        &[obj_id, 16],
                        &[],
                        Some(&mut raw),
                    )
                    .map_or(0, |(_, written)| written);
                out[idx] = n > 0
                    && self
                        .storaged_persist_object(obj_id, raw.get(..n).unwrap_or(&[]))
                        .is_ok();
            }
            idx += 1;
        }
        if out[0] && self.logd_last_audit_ack_seq > self.logd_last_audit_flushed_seq {
            self.logd_last_audit_flushed_seq = self.logd_last_audit_ack_seq;
            self.sync_logd_durability_state(true, self.logd_last_audit_flushed_seq);
        }
        (out[0], out[1])
    }

    /// Drain pending block/object/flush work strictly via `STORAGED.ELF` (zero legacy `BLKDRV`
    /// fallback: fail-closed whenever `STORAGED` is unavailable or in `ForwardRecovery`).
    #[cold]
    #[inline(never)]
    pub(crate) fn drain_runtime_blk_op(&mut self) {
        let op = self.storage.pending_op;
        self.storage.pending_op = PendingBlkOp::None;
        let res = match op {
            PendingBlkOp::None => return,
            PendingBlkOp::PersistCatalogJournal | PendingBlkOp::FlushBlk0 => {
                let is_cat = matches!(op, PendingBlkOp::PersistCatalogJournal);
                if is_cat && !self.storage.catalog_state.allows_mutation() {
                    Err(KernelErrorCode::PermissionDenied)
                } else if self.storaged_cutover.is_active_new_writer() {
                    let g = self.storaged_cutover.new_write_gen;
                    let (rpc_op, args): (u16, &[u64]) = if is_cat {
                        (STORAGED_OP_PERSIST_JOURNAL, &[0])
                    } else {
                        (STORAGED_OP_FLUSH_SYNC, &[])
                    };
                    self.storaged_simple(rpc_op, g, args)
                        .map(|_| ())
                        .map_err(|_| KernelErrorCode::InternalCorruption)
                } else {
                    Err(KernelErrorCode::Suspended)
                }
            }
            PendingBlkOp::PersistObject {
                entry_id,
                slot_idx,
                session_id,
            } => {
                let idx = usize::from(slot_idx).min(INLINE_OBJ_SLOTS - 1);
                let len = usize::from(self.storage.obj_cache_lens[idx]).min(INLINE_OBJ_MAX_BYTES);
                if self.storage.obj_cache_ids[idx] != entry_id || len == 0 {
                    return;
                }
                let mut tmp = [0u8; INLINE_OBJ_MAX_BYTES];
                let Some(src) = self.storage.obj_cache_data[idx].get(..len) else {
                    return;
                };
                let _ = os_abi::codec::write_bytes(&mut tmp, 0, src);
                self.storaged_persist_with(
                    USER_OBJECT_ID_BASE | (entry_id & 0xFFFF_FFFF),
                    &tmp[..len],
                    STORAGED_FLAG_REQUIRE_RW_MOUNT,
                    1,
                    session_id,
                )
            }
            PendingBlkOp::PersistSnapshot(_snap_id) => {
                self.storaged_create_ro_snapshot().map(|_| ())
            }
        };
        self.storage.record_flush_result(res);
    }

    /// Persist `SET1` system settings strictly via `STORAGED.ELF` (zero legacy `BLKDRV` fallback).
    #[cold]
    pub(crate) fn persist_runtime_settings(&mut self) -> bool {
        let raw = self.config.settings.encode_bytes();
        self.storaged_persist_object(SYSTEM_SETTINGS_OBJ_ID, &raw)
            .is_ok()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn storaged_simple(
        &mut self,
        op: u16,
        wg: u32,
        args: &[u64],
    ) -> Result<[u64; 4], u16> {
        self.rpc_daemon_simple(DAEMON_SERVICE_STORAGED, op, wg, args)
    }
}

// ── Consolidated Submodule: `diag_persist` ─────────────────────────────────────
/// Compact Ring 1 upcall FIFO queue & `dev-mode` block persistence probe (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod diag_persist {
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
        let _ = os_user_rt::sys_driver_grant_bind(
            2,
            os_abi::blkdrv_shm::DRV_GRANT_CMD_LOG_MARKER,
            mk,
            0,
        );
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
            BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER,
            BLKDRV_MARKER_PERSIST_WRITE, BLKDRV_REQ_FAULT_INJECT, MAX_DRIVER_RESTARTS,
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
}
