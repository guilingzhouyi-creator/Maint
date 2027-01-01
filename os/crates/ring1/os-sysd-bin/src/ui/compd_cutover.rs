//! Ring 1 `SYSD.ELF` -> isolated `COMPD.ELF` 5-step single-writer compositor runtime cutover
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`).
//!
//! Layer 2 T2 human-approval modal (`TrustedOverlaySurface`) remains permanently exclusive to
//! `SYSD.ELF`; `COMPD.ELF` crash transitions to `ForwardRecovery` without blocking rescue or halt.

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_COMPD;
use os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE;
use os_abi::compositor_abi::{CompositorZTier, ConsoleShmPortalHeader};
use os_abi::daemon_portal::{
    COMPD_OP_COMMIT_FRAME, COMPD_OP_MOVE_CURSOR, COMPD_OP_PROBE_OVERLAY_DENIED,
    COMPD_OP_QUERY_DIGEST, COMPD_OP_STEP_TICK_EXPORT_LEASES, COMPD_OP_SYNC_MODAL_STATE,
    COMPD_OP_UPSERT_LAYER, DAEMON_SERVICE_COMPD,
};
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_abi::syscall_abi::pack_dirty_rect_u64;
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_COMPD};
use os_user_rt::Ring1PortalView;

use crate::storage::trace_sink::trace_u64_pair;
use crate::{RING2_CONSOLE_CLIENT_PID, SysdRuntimeState};
#[cfg(feature = "dev-mode")]
use os_user_rt::sys_proc_terminate_slot_gen;

/// Canonical `GOS1` trace code emitted upon verified 5-step `COMPD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_COMPD_CUTOVER_OK: u16 = 0xD00A;
/// Canonical `GOS1` trace code proving Ring 0 blocked `COMPD.ELF` from `TRUSTED_OVERLAY` flag.
pub(crate) const TRACE_CODE_COMPD_OVERLAY_DENIED_OK: u16 = 0xD00B;
#[cfg(feature = "dev-mode")]
const TRACE_CODE_COMPD_FAULT_NONBLOCK_OK: u16 = 0xD00C;

impl SysdRuntimeState {
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn compd_simple(&mut self, op: u16, wg: u32, args: &[u64]) -> Result<[u64; 4], u16> {
        self.rpc_daemon_simple(DAEMON_SERVICE_COMPD, op, wg, args)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn compd_active(&mut self, op: u16, args: &[u64]) -> Option<[u64; 4]> {
        if !self.compd_cutover.is_active_new_writer() {
            return None;
        }
        let g = self.compd_cutover.new_write_gen;
        self.compd_simple(op, g, args).ok()
    }

    #[inline]
    pub(crate) fn compd_sync_modal_state(&mut self, active: bool, rect: DirtyRect) {
        let _ = self.compd_active(
            COMPD_OP_SYNC_MODAL_STATE,
            &[u64::from(active), pack_dirty_rect_u64(rect)],
        );
    }

    /// Attempt 5-step single-writer runtime cutover to isolated `COMPD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_compd_boot(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        verify_fault_nonblock: bool,
    ) -> bool {
        const CUR_A0: u64 = 4 | (2 << 16) | (1 << 32) | (2 << 40) | (2 << 48);
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_COMPD,
            CutoverServiceKind::Compd,
            DAEMON_SERVICE_COMPD,
        ) else {
            return false;
        };
        let lay = self.current_layout(hdr);
        let rect = lay.canvas_rect;
        let surf_pages = (hdr.surface_bytes >> 12) as u16;
        let a0_bg = 1u64 | (u64::from(ProcessRealm::UserSession as u8) << 48);
        let meta =
            u64::from(RING2_CONSOLE_CLIENT_PID) | (1u64 << 16) | (u64::from(surf_pages) << 48);
        let commit_args = [1u64, portal.monotonic_us()];
        let cur_a1 = u64::from(hdr.fb_width as u16) | (u64::from(hdr.fb_height as u16) << 16);
        let up_args = [
            a0_bg,
            meta,
            pack_dirty_rect_u64(rect),
            hdr.portal_user_va,
            1,
        ];
        let cur_args = [CUR_A0, cur_a1];
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_COMPD,
                self.compd_req_seq,
                REVOKE_MASK_COMPD,
                COMPD_OP_COMMIT_FRAME,
                &commit_args,
            )
            .and_then(|new_gen| {
                let steps: [(u16, &[u64]); 6] = [
                    (COMPD_OP_UPSERT_LAYER, &up_args),
                    (COMPD_OP_STEP_TICK_EXPORT_LEASES, &[]),
                    (COMPD_OP_COMMIT_FRAME, &commit_args),
                    (COMPD_OP_PROBE_OVERLAY_DENIED, &[]),
                    (COMPD_OP_MOVE_CURSOR, &cur_args),
                    (COMPD_OP_QUERY_DIGEST, &[]),
                ];
                let mut r = [[0u64; 4]; 6];
                let mut i = 0usize;
                while i < 6 {
                    r[i] = self.compd_simple(steps[i].0, new_gen, steps[i].1).ok()?;
                    i += 1;
                }
                let (ep, pres, stale) = (r[2][1] as u32, r[2][2] as u32, r[5][3] as u32);
                if r[1][1] < 1
                    || r[2][0] != 2
                    || ep < 2
                    || pres < 1
                    || r[3][0] != 1
                    || r[4][3] < 1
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
        if self.session.desktop.active
            && self.session.config.bottom_bar_visible
            && !lay.bottom_bar_rect.is_empty()
        {
            self.register_one_layer(
                hdr,
                101,
                CompositorZTier::SystemBarDock,
                lay.bottom_bar_rect,
                u64::from(RING2_CONSOLE_CLIENT_PID) | (1u64 << 16) | (1u64 << 32),
                ProcessRealm::UserSession as u8,
                0,
            );
        }
        self.publish_compositor_leases(portal, self.pending_modal.active);
        self.broadcast_clients_mailbox(
            portal,
            true,
            false,
            MAILBOX_EVENT_EXPOSE_DAMAGE,
            Some(rect),
        );
        self.emit_daemon_trace_packed(
            pid,
            slot,
            dgen,
            TRACE_CODE_COMPD_CUTOVER_OK,
            new_gen,
            display_epoch,
            rejected_stale,
        );
        self.emit_daemon_trace_packed(
            pid,
            slot,
            dgen,
            TRACE_CODE_COMPD_OVERLAY_DENIED_OK,
            new_gen,
            1,
            presented,
        );
        self.last_compd_presents_seen = u64::from(presented);
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::CompositorFenceEvent,
                os_abi::ports::LogSeverity::Info,
                slot as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(pid, display_epoch as u16),
            trace_u64_pair(presented, display_epoch),
            u64::from(dgen),
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SvcCompd,
                os_abi::diag_site::DiagSiteId::R1CompdFenceSubmit,
            ),
        );
        #[cfg(feature = "dev-mode")]
        if verify_fault_nonblock {
            let _ = sys_proc_terminate_slot_gen(slot, 0, dgen);
            if self
                .compd_simple(COMPD_OP_QUERY_DIGEST, new_gen, &[])
                .is_err()
                && !self.compd_cutover.can_old_writer_commit()
                && !self.compd_cutover.can_new_writer_commit()
            {
                self.emit_daemon_trace_packed(
                    pid,
                    slot,
                    dgen,
                    TRACE_CODE_COMPD_FAULT_NONBLOCK_OK,
                    new_gen,
                    1,
                    1,
                );
            }
        }
        let _ = verify_fault_nonblock;
        true
    }
}
