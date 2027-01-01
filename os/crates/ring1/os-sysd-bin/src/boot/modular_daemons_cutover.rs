//! Ring 1 `SYSD.ELF` -> isolated `DEVMGRD.ELF` (`svc.devmgr`) and read-only `FONTD.ELF`
//! (`svc.font`) 5-step single-writer runtime cutovers (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! `0` heap, `0 B` `.data`).

use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_DEVMGRD, BOOT_IMAGE_ID_FONTD};
use os_abi::daemon_portal::{
    DAEMON_SERVICE_DEVMGRD, DAEMON_SERVICE_FONTD, DEVMGR_ENTRY_WIRE_BYTES, DEVMGRD_OP_BIND_DEVICE,
    DEVMGRD_OP_QUARANTINE_DEVICE, DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_QUERY_REGISTRY_TABLE,
    DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY, FONTD_OP_BAKE_GLYPH_A8,
    FONTD_OP_BAKE_ICON_A8, FONTD_OP_EXPORT_SHARED_ATLAS, FONTD_OP_QUERY_DIGEST,
    decode_devmgr_entry_16,
};
use os_abi::device_abi::DeviceLifecycleState;
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_DEVMGRD, REVOKE_MASK_FONTD};

use crate::SysdRuntimeState;

/// Canonical `GOS1` trace code emitted upon verified 5-step `DEVMGRD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_DEVMGRD_CUTOVER_OK: u16 = 0xD00D;
/// Canonical `GOS1` trace code emitted upon verified 5-step `FONTD.ELF` read-only bakery cutover.
pub(crate) const TRACE_CODE_FONTD_CUTOVER_OK: u16 = 0xD00E;

impl SysdRuntimeState {
    /// Attempt 5-step single-writer runtime cutover to isolated `DEVMGRD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_devmgrd_boot(&mut self) -> bool {
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_DEVMGRD,
            CutoverServiceKind::Devmgrd,
            DAEMON_SERVICE_DEVMGRD,
        ) else {
            return false;
        };
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_DEVMGRD,
                self.devmgrd_req_seq,
                REVOKE_MASK_DEVMGRD,
                DEVMGRD_OP_SYNC_INVENTORY,
                &[],
            )
            .and_then(|new_gen| {
                let sync_r = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_DEVMGRD,
                        DEVMGRD_OP_SYNC_INVENTORY,
                        new_gen,
                        &[],
                    )
                    .ok()?;
                let q = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_DEVMGRD,
                        DEVMGRD_OP_QUERY_DIGEST,
                        new_gen,
                        &[],
                    )
                    .ok()
                    .filter(|r| r[3] >= 1)?;
                self.finish_daemon_publish(DAEMON_SERVICE_DEVMGRD, new_gen)
                    .map(|g| (g, sync_r[0] as u32, q[3] as u32))
            });
        let Some((new_gen, devs, stale)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_DEVMGRD, slot, dgen);
        };
        self.emit_daemon_trace_packed(
            pid,
            slot,
            dgen,
            TRACE_CODE_DEVMGRD_CUTOVER_OK,
            new_gen,
            devs,
            stale,
        );
        true
    }

    /// Sync live `DEVMGRD.ELF` authoritative driver registry into `SYSD`'s read-only projection cache.
    #[cold]
    #[inline(never)]
    pub(crate) fn pull_devmgrd_projection(&mut self) -> bool {
        if !self.devmgrd_cutover.is_active_new_writer() {
            return false;
        }
        let g = self.devmgrd_cutover.new_write_gen;
        let _ = self.rpc_daemon_simple(
            DAEMON_SERVICE_DEVMGRD,
            DEVMGRD_OP_SYNC_INVENTORY,
            g,
            &[
                u64::from(self.storage.device_count),
                u64::from(self.runtime_telem.blk_grant_epoch),
                u64::from(self.runtime_telem.input_transport_flags),
                u64::from(self.runtime_telem.driver_restarts),
            ],
        );
        let mut wire = [0u8; 24 * DEVMGR_ENTRY_WIRE_BYTES];
        let Ok((res, plen)) = self.rpc_daemon(
            DAEMON_SERVICE_DEVMGRD,
            DEVMGRD_OP_QUERY_REGISTRY_TABLE,
            g,
            &[],
            &[],
            Some(&mut wire),
        ) else {
            return false;
        };
        let hw_n = usize::from(self.hw_device_count).min(self.hw_devices.len());
        self.drv_registry.sync_from_inventory(
            &self.hw_devices[..hw_n],
            res[1] as u32,
            &self.runtime_telem,
            u16::from(self.storage.device_count),
        );
        let n = (res[0] as usize)
            .min(plen / DEVMGR_ENTRY_WIRE_BYTES)
            .min(wire.len() / DEVMGR_ENTRY_WIRE_BYTES);
        let slice = wire
            .get(..n.saturating_mul(DEVMGR_ENTRY_WIRE_BYTES))
            .unwrap_or(&[]);
        for chunk in slice.as_chunks::<DEVMGR_ENTRY_WIRE_BYTES>().0 {
            if let Some((uid, epoch, _, _, _, state_u8, restarts, flags)) =
                decode_devmgr_entry_16(chunk)
                && let Some(ent) = self
                    .drv_registry
                    .entries
                    .iter_mut()
                    .take(usize::from(self.drv_registry.count))
                    .find(|e| e.active && e.device_uid == uid)
            {
                ent.grant_epoch = epoch;
                ent.restart_count = restarts;
                ent.quarantined = (flags & 1) != 0;
                ent.state = DeviceLifecycleState::from_u8(state_u8).unwrap_or(ent.state);
            }
        }
        true
    }

    /// Forward `drv.bind` / `drv.quarantine` mutations authoritatively to `DEVMGRD.ELF` post-cutover.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_devmgrd_mutate_device(
        &mut self,
        uid: u32,
        preview: bool,
        is_bind: bool,
    ) -> Result<(), os_abi::error::KernelErrorCode> {
        if !self.devmgrd_cutover.is_active_new_writer() {
            return Err(os_abi::error::KernelErrorCode::Unsupported);
        }
        let g = self.devmgrd_cutover.new_write_gen;
        let op = if is_bind {
            DEVMGRD_OP_BIND_DEVICE
        } else {
            DEVMGRD_OP_QUARANTINE_DEVICE
        };
        let _ = self
            .rpc_daemon_simple(
                DAEMON_SERVICE_DEVMGRD,
                op,
                g,
                &[u64::from(uid), u64::from(preview)],
            )
            .map_err(|code| {
                os_abi::error::KernelErrorCode::from_u16(code)
                    .unwrap_or(os_abi::error::KernelErrorCode::BackpressureFull)
            })?;
        if !preview {
            let _ = self.pull_devmgrd_projection();
        }
        Ok(())
    }

    /// Report live isolated driver health (`drv.block`/`drv.input`/`drv.gpu`) into `DEVMGRD.ELF`.
    #[cold]
    #[inline(never)]
    pub(crate) fn notify_devmgrd_driver_health(
        &mut self,
        slot: u16,
        pid: u16,
        flags: u16,
        restarts: u32,
    ) {
        if !self.devmgrd_cutover.is_active_new_writer() || slot == 0 {
            return;
        }
        let g = self.devmgrd_cutover.new_write_gen;
        let _ = self.rpc_daemon_simple(
            DAEMON_SERVICE_DEVMGRD,
            DEVMGRD_OP_RECORD_DRV_HEALTH,
            g,
            &[
                u64::from(slot),
                u64::from(pid),
                u64::from(flags),
                u64::from(restarts),
            ],
        );
    }

    /// Attempt 5-step single-writer runtime cutover to isolated read-only `FONTD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_fontd_boot(&mut self) -> bool {
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_FONTD,
            CutoverServiceKind::Fontd,
            DAEMON_SERVICE_FONTD,
        ) else {
            return false;
        };
        let glyph_args = [u64::from(b'A'), 12, 24, 150];
        let icon_args = [0u64, 20, 1, 1];
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_FONTD,
                self.fontd_req_seq,
                REVOKE_MASK_FONTD,
                FONTD_OP_BAKE_GLYPH_A8,
                &glyph_args,
            )
            .and_then(|new_gen| {
                let g1 = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_FONTD,
                        FONTD_OP_BAKE_GLYPH_A8,
                        new_gen,
                        &glyph_args,
                    )
                    .ok()
                    .filter(|r| r[0] == 12 * 24 && r[1] >= 16 && r[2] >= 8)?;
                let ic = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_FONTD,
                        FONTD_OP_BAKE_ICON_A8,
                        new_gen,
                        &icon_args,
                    )
                    .ok()
                    .filter(|r| r[0] == 20 * 20 && r[1] == 20)?;
                // Publish 12x24 smooth A8 ASCII atlas into the 96 KiB RO+NX shared window (`GFA1`).
                let _ = self.rpc_daemon_simple(
                    DAEMON_SERVICE_FONTD,
                    FONTD_OP_EXPORT_SHARED_ATLAS,
                    new_gen,
                    &[12, 24],
                );
                let q = self
                    .rpc_daemon_simple(DAEMON_SERVICE_FONTD, FONTD_OP_QUERY_DIGEST, new_gen, &[])
                    .ok()
                    .filter(|r| r[0] >= 1 && r[1] >= 1 && r[3] >= 1)?;
                let bakes = (q[0].saturating_add(q[1]) as u32).min(0xFFFF);
                let _ = ic;
                self.finish_daemon_publish(DAEMON_SERVICE_FONTD, new_gen)
                    .map(|g| (g, g1[2] as u32, bakes))
            });
        let Some((new_gen, aa_edge, bakes)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_FONTD, slot, dgen);
        };
        self.emit_daemon_trace_packed(
            pid,
            slot,
            dgen,
            TRACE_CODE_FONTD_CUTOVER_OK,
            new_gen,
            aa_edge,
            bakes,
        );
        true
    }
}
