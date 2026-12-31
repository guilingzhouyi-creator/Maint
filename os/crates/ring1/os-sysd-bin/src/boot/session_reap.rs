//! Authoritative Ring 1 client reclamation & fractal subtree teardown (`os-sysd-bin`).

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_CONSOLE;
use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_svc_procmgr::SessionExitDirective;
use os_user_rt::{
    Ring1PortalView, sys_proc_reap_slot, sys_proc_terminate_slot_gen, user_monotonic_ticks,
};

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    pub(crate) fn terminate_and_reap_console_slot(
        &mut self,
        cidx: usize,
        exit_code: u16,
    ) -> Option<u64> {
        let c = self.session.consoles[cidx];
        let _ = sys_proc_terminate_slot_gen(c.slot_idx, exit_code, c.generation);
        match self.reap_single_slot(c.slot_idx, c.pid, c.generation) {
            Ok((_, freed)) => {
                self.session.clear_console_slot(cidx);
                Some(freed)
            }
            Err(_) => None,
        }
    }

    /// Record a `ReapFailedQuarantine` diagnostic across all 3 structured lifecycle sinks.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_reap_quarantine_fault(&mut self, slot_idx: u16, pid: u16, generation: u32) {
        self.emit_lifecycle_event(
            crate::storage::lifecycle_log::pack_lifecycle_evt(
                OpDagKind::ProcReap,
                OpDagEdge::Faulted,
                LogSeverity::Error,
                LifecycleFailureReason::ReapFailedQuarantine as u16,
            ),
            (u32::from(slot_idx) << 16) | u32::from(pid),
            u64::from(generation),
            user_monotonic_ticks(),
        );
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reap_single_slot(
        &mut self,
        slot_idx: u16,
        pid: u16,
        generation: u32,
    ) -> Result<(Option<DirtyRect>, u64), KernelErrorCode> {
        let freed = sys_proc_reap_slot(slot_idx, generation);
        let ok = freed != u64::MAX;
        let _ = self
            .activation
            .release_and_reap_by_owner_gen(u32::from(pid), generation, ok);
        if !ok {
            self.emit_reap_quarantine_fault(slot_idx, pid, generation);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if slot_idx < 16 {
            self.mapped_secondary_slots_mask &= !(1u16 << slot_idx);
        }
        self.watchdog.remove_client(slot_idx);
        let exposed = self
            .compd_active(
                os_abi::daemon_portal::COMPD_OP_REMOVE_PID,
                &[u64::from(pid) | (u64::from(generation) << 32)],
            )
            .and_then(|r| {
                let rect = DirtyRect {
                    x: r[0] as u16,
                    y: (r[0] >> 16) as u16,
                    width: (r[0] >> 32) as u16,
                    height: (r[0] >> 48) as u16,
                };
                (!rect.is_empty()).then_some(rect)
            });
        let (_, surf_pg) = self.partitions.remove_partitions_by_pid(pid);
        self.session.record_pages_reclaimed(freed);
        let vspace_pg = (freed as u16).saturating_sub(surf_pg.saturating_add(16));
        os_abi::ports::RenderBufferGcPort::record_surface_reclaim(
            &mut self.partitions,
            slot_idx,
            surf_pg,
            16,
            vspace_pg,
        );
        Ok((exposed, freed))
    }

    /// Authoritative full GC when any Ring 2 process exits, faults, or hits Watchdog L3.
    #[cold]
    #[inline(never)]
    pub(crate) fn reap_exited_client(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        exited_pid: u16,
    ) {
        self.release_t2_modal_layer(portal, hdr);
        match self.session.on_client_exited(exited_pid) {
            SessionExitDirective::Noop | SessionExitDirective::SelfcheckComplete { .. } => {}
            SessionExitDirective::ReapConsoleKeepDesktop {
                slot_idx,
                pid,
                generation,
                desktop_slot,
                desktop_pid,
            } => {
                self.sync_session_mirror(portal);
                let (exposed, freed) = self
                    .reap_single_slot(slot_idx, pid, generation)
                    .unwrap_or((None, 0));
                let _ = self.emit_trace_packed(
                    crate::storage::trace_sink::trace_meta(
                        os_abi::trace_log::TraceEventKind::ProcReap,
                        LogSeverity::Info,
                        slot_idx as u8,
                    ),
                    crate::storage::trace_sink::trace_pid_code(pid, 0),
                    crate::storage::trace_sink::trace_u64_pair(
                        freed as u32,
                        u32::from(desktop_pid),
                    ),
                    u64::from(generation),
                );
                self.publish_compositor_leases(portal, false);
                self.apply_single_focus(
                    portal,
                    hdr,
                    desktop_slot,
                    desktop_pid,
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                        | MAILBOX_EVENT_CONFIG_SYNC
                        | MAILBOX_EVENT_FOCUS_CHANGED,
                    exposed,
                    false,
                    os_abi::diag_site::FocusSwitchReason::ClientReaped,
                    0,
                );
            }
            SessionExitDirective::CascadeDesktopToSystemConsole {
                desktop_slot,
                desktop_pid,
                desktop_gen,
                child_slots,
                child_count,
            } => {
                if child_count > 0 {
                    self.record_r1_dag(
                        OpDagKind::SubtreeCascade,
                        OpDagEdge::Accepted,
                        desktop_pid,
                        u32::from(child_count),
                        0,
                        user_monotonic_ticks(),
                    );
                }
                for &(cs, cp, cg) in child_slots.iter().take(usize::from(child_count)) {
                    let _ = sys_proc_terminate_slot_gen(
                        cs,
                        LifecycleFailureReason::ParentCascadeExit as u16,
                        cg,
                    );
                    let _ = self.reap_single_slot(cs, cp, cg);
                }
                self.reap_and_respawn_console(portal, hdr, desktop_slot, desktop_pid, desktop_gen);
            }
            SessionExitDirective::RespawnSystemConsole {
                old_slot,
                old_pid,
                old_gen,
            } => {
                self.reap_and_respawn_console(portal, hdr, old_slot, old_pid, old_gen);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn reap_and_respawn_console(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        old_slot: u16,
        old_pid: u16,
        old_gen: u32,
    ) {
        let _ = self.reap_single_slot(old_slot, old_pid, old_gen);
        self.publish_compositor_leases(portal, false);
        let packed =
            self.spawn_client_image_with_hint(portal, hdr, BOOT_IMAGE_ID_CONSOLE, false, 0);
        if packed != 0 {
            let pid = (packed & 0xFFFF) as u16;
            let slot_idx = ((packed >> 16) & 0xFFFF) as u16;
            let canvas = self.current_layout(hdr).canvas_rect;
            self.session.focused_pid = old_pid;
            self.apply_single_focus(
                portal,
                hdr,
                slot_idx,
                pid,
                MAILBOX_EVENT_CONFIG_SYNC
                    | MAILBOX_EVENT_FOCUS_CHANGED
                    | MAILBOX_EVENT_EXPOSE_DAMAGE,
                Some(canvas),
                true,
                os_abi::diag_site::FocusSwitchReason::Spawned,
                0,
            );
        } else {
            self.session.focused_pid = 0;
            self.sync_session_mirror(portal);
        }
    }
}
