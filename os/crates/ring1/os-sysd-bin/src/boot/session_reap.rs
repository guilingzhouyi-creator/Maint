//! Authoritative Ring 1 client reclamation & fractal subtree teardown (`os-sysd-bin`).

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_CONSOLE;
use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::display_abi::DirtyRect;
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_svc_procmgr::SessionExitDirective;
use os_user_rt::{
    Ring1PortalView, sys_proc_reap_slot, sys_proc_terminate_slot, user_monotonic_ticks,
};

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    pub(crate) fn terminate_and_reap_console_slot(&mut self, cidx: usize, exit_code: u16) -> u64 {
        let c = self.session.consoles[cidx];
        let _ = sys_proc_terminate_slot(c.slot_idx, exit_code);
        let (_, freed) = self.reap_single_slot(c.slot_idx, c.pid, c.generation);
        self.session.clear_console_slot(cidx);
        freed
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reap_single_slot(
        &mut self,
        slot_idx: u16,
        pid: u16,
        generation: u32,
    ) -> (Option<DirtyRect>, u64) {
        if slot_idx < 16 {
            self.mapped_secondary_slots_mask &= !(1u16 << slot_idx);
        }
        self.watchdog.remove_client(slot_idx);
        let exposed = self.compositor.scene_mut().remove_layers_by_pid(pid);
        let (_, surf_pg) = self.partitions.remove_partitions_by_pid(pid);
        let freed = sys_proc_reap_slot(slot_idx, generation);
        let _ = self.activation.release_and_reap_by_owner_gen(
            u32::from(pid),
            generation,
            freed != u64::MAX,
        );
        let reclaimed_pg = if freed != u64::MAX {
            self.session.record_pages_reclaimed(freed);
            let vspace_pg = (freed as u16).saturating_sub(surf_pg.saturating_add(16));
            os_abi::ports::RenderBufferGcPort::record_surface_reclaim(
                &mut self.partitions,
                slot_idx,
                surf_pg,
                16,
                vspace_pg,
            );
            freed
        } else {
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
            0
        };
        (exposed, reclaimed_pg)
    }

    /// Authoritative full GC when any Ring 2 process exits, faults, or hits Watchdog L3.
    #[cold]
    #[inline(never)]
    pub(crate) fn reap_exited_client(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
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
                let (exposed, freed) = self.reap_single_slot(slot_idx, pid, generation);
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
                    let _ = sys_proc_terminate_slot(
                        cs,
                        LifecycleFailureReason::ParentCascadeExit as u16,
                    );
                    let _ = self.reap_single_slot(cs, cp, cg);
                }
                let _ = self.reap_single_slot(desktop_slot, desktop_pid, desktop_gen);
                self.respawn_system_console(portal, hdr);
            }
            SessionExitDirective::RespawnSystemConsole {
                old_slot,
                old_pid,
                old_gen,
            } => {
                let _ = self.reap_single_slot(old_slot, old_pid, old_gen);
                self.respawn_system_console(portal, hdr);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn respawn_system_console(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
    ) {
        self.publish_compositor_leases(portal, false);
        let _ = self.spawn_client_image_with_hint(portal, hdr, BOOT_IMAGE_ID_CONSOLE, false, 0);
    }
}
