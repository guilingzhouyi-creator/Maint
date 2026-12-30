//! Ring 1 `SYSD.ELF` -> isolated `DEVMGRD.ELF` (`svc.devmgr`) and read-only `FONTD.ELF`
//! (`svc.font`) 5-step single-writer runtime cutovers (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! `0` heap, `0 B` `.data`).

use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_DEVMGRD, BOOT_IMAGE_ID_FONTD};
use os_abi::daemon_portal::{
    DAEMON_SERVICE_DEVMGRD, DAEMON_SERVICE_FONTD, DEVMGRD_OP_QUERY_DIGEST,
    DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY, FONTD_OP_BAKE_GLYPH_A8,
    FONTD_OP_BAKE_ICON_A8, FONTD_OP_QUERY_DIGEST,
};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_DEVMGRD, REVOKE_MASK_FONTD};

use crate::SysdRuntimeState;
use crate::storage::trace_sink::trace_u64_pair;

/// Canonical `TRACE_V2` code emitted upon verified 5-step `DEVMGRD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_DEVMGRD_CUTOVER_OK: u16 = 0xD00D;
/// Canonical `TRACE_V2` code emitted upon verified 5-step `FONTD.ELF` read-only bakery cutover.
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
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_DEVMGRD_CUTOVER_OK,
            trace_u64_pair(
                (new_gen << 16) | (devs & 0xFFFF),
                (u32::from(slot) << 16) | (stale & 0xFFFF),
            ),
        );
        true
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
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_FONTD_CUTOVER_OK,
            trace_u64_pair(
                (new_gen << 16) | (aa_edge & 0xFFFF),
                (u32::from(slot) << 16) | (bakes & 0xFFFF),
            ),
        );
        true
    }
}
