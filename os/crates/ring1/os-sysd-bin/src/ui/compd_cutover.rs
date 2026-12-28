//! Ring 1 `SYSD.ELF` -> isolated `COMPD.ELF` 5-step single-writer compositor runtime cutover
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`).
//!
//! Layer 2 T2 human-approval modal (`TrustedOverlaySurface`) remains permanently exclusive to
//! `SYSD.ELF`; `COMPD.ELF` crash transitions to `ForwardRecovery` without blocking rescue or halt.

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_COMPD;
use os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::daemon_portal::{
    COMPD_OP_COMMIT_FRAME, COMPD_OP_MOVE_CURSOR, COMPD_OP_PROBE_OVERLAY_DENIED,
    COMPD_OP_QUERY_DIGEST, COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_UPSERT_LAYER,
    DAEMON_SERVICE_COMPD,
};
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_COMPD};
use os_user_rt::{Ring1PortalView, user_monotonic_ticks};

use crate::storage::trace_sink::trace_u64_pair;
use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState};
#[cfg(feature = "dev-mode")]
use os_user_rt::sys_proc_terminate_slot;

/// Canonical `TRACE_V2` code emitted upon verified 5-step `COMPD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_COMPD_CUTOVER_OK: u16 = 0xD00A;
/// Canonical `TRACE_V2` code proving Ring 0 blocked `COMPD.ELF` from `TRUSTED_OVERLAY` flag.
pub(crate) const TRACE_CODE_COMPD_OVERLAY_DENIED_OK: u16 = 0xD00B;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_COMPD_FAULT_NONBLOCK_OK: u16 = 0xD00C;

impl SysdRuntimeState {
    /// Attempt 5-step single-writer runtime cutover to isolated `COMPD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_compd_boot(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        verify_fault_nonblock: bool,
    ) -> bool {
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_COMPD,
            CutoverServiceKind::Compd,
            DAEMON_SERVICE_COMPD,
        ) else {
            return false;
        };
        let rect = self.current_layout(hdr).canvas_rect;
        let surf_pages = (hdr.surface_bytes >> 12) as u16;
        let meta =
            u64::from(RING2_CONSOLE_CLIENT_PID) | (1u64 << 16) | (u64::from(surf_pages) << 48);
        let commit_args = [1u64, user_monotonic_ticks()];
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_COMPD,
                self.compd_req_seq,
                REVOKE_MASK_COMPD,
                COMPD_OP_COMMIT_FRAME,
                &commit_args,
            )
            .and_then(|new_gen| {
                self.rpc_daemon_simple(
                    DAEMON_SERVICE_COMPD,
                    COMPD_OP_UPSERT_LAYER,
                    new_gen,
                    &[1, meta, pack_dirty_rect_u64(rect), hdr.portal_user_va],
                )
                .ok()?;
                let exp = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_COMPD,
                        COMPD_OP_STEP_TICK_EXPORT_LEASES,
                        new_gen,
                        &[],
                    )
                    .ok()?;
                let com = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_COMPD,
                        COMPD_OP_COMMIT_FRAME,
                        new_gen,
                        &commit_args,
                    )
                    .ok()?;
                let ov = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_COMPD,
                        COMPD_OP_PROBE_OVERLAY_DENIED,
                        new_gen,
                        &[],
                    )
                    .ok()?;
                let cur_a0 = (4u16 as u64)
                    | ((2u16 as u64) << 16)
                    | (1u64 << 32)
                    | (2u64 << 40)
                    | (2u64 << 48);
                let cur_a1 =
                    u64::from(hdr.fb_width as u16) | (u64::from(hdr.fb_height as u16) << 16);
                let cmv = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_COMPD,
                        COMPD_OP_MOVE_CURSOR,
                        new_gen,
                        &[cur_a0, cur_a1],
                    )
                    .ok()?;
                let qr = self
                    .rpc_daemon_simple(DAEMON_SERVICE_COMPD, COMPD_OP_QUERY_DIGEST, new_gen, &[])
                    .ok()?;
                let (ep, pres, stale) = (com[1] as u32, com[2] as u32, qr[3] as u32);
                if exp[1] < 1
                    || com[0] != 2
                    || ep < 2
                    || pres < 1
                    || ov[0] != 1
                    || cmv[3] < 1
                    || stale < 1
                {
                    return None;
                }
                self.finish_daemon_publish(DAEMON_SERVICE_COMPD, new_gen)
                    .map(|g| (g, ep, pres, stale))
            });
        let Some((new_gen, display_epoch, presented, rejected_stale)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_COMPD, slot, dgen);
        };
        self.broadcast_clients_mailbox(
            portal,
            true,
            false,
            MAILBOX_EVENT_EXPOSE_DAMAGE,
            Some(rect),
        );
        let slot_hi = u32::from(slot) << 16;
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_COMPD_CUTOVER_OK,
            trace_u64_pair(
                (new_gen << 16) | (display_epoch & 0xFFFF),
                slot_hi | (rejected_stale & 0xFFFF),
            ),
        );
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_COMPD_OVERLAY_DENIED_OK,
            trace_u64_pair((new_gen << 16) | 1, slot_hi | (presented & 0xFFFF)),
        );
        #[cfg(feature = "dev-mode")]
        if verify_fault_nonblock {
            let _ = sys_proc_terminate_slot(slot, 0);
            if self
                .rpc_daemon_simple(DAEMON_SERVICE_COMPD, COMPD_OP_QUERY_DIGEST, new_gen, &[])
                .is_err()
                && !self.compd_cutover.can_old_writer_commit()
                && !self.compd_cutover.can_new_writer_commit()
            {
                self.emit_daemon_trace(
                    pid,
                    slot,
                    dgen,
                    TRACE_CODE_COMPD_FAULT_NONBLOCK_OK,
                    trace_u64_pair((new_gen << 16) | 1, slot_hi | 1),
                );
            }
        }
        let _ = verify_fault_nonblock;
        true
    }
}
