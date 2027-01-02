//! Authoritative Ring 1 client reclamation & fractal subtree teardown (`os-sysd-bin`).

//! # Consolidated Domain Module (`session_reap`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `modular_daemons_cutover`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`session_reap`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `modular_daemons_cutover`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_CONSOLE;
use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
};
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{
    KERN_USER_EXIT_SELFCHECK_OK, SYSD_WAKE_RING2_EXITED, SYSD_WAKE_RING2_FAULTED,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::LogSeverity;
use os_svc_procmgr::SessionExitDirective;
use os_user_rt::{
    Ring1PortalView, sys_exit_console, sys_proc_query_exit, sys_proc_reap_slot,
    sys_proc_terminate_slot_gen, user_monotonic_ticks,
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
        if slot_idx < 32 {
            self.mapped_secondary_slots_mask &= !(1u32 << slot_idx);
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
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::MemReclaimSlot,
                LogSeverity::Info,
                slot_idx as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(pid, surf_pg),
            crate::storage::trace_sink::trace_u64_pair(freed as u32, u32::from(vspace_pg)),
            u64::from(generation),
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1ProcReap,
            ),
        );
        Ok((exposed, freed))
    }

    /// Authoritative HSM-driven exit reconciliation combining edge upcalls (`pending_exited_pids`)
    /// with level-triggered Ring 0 `exit_latch` queries (`sys_proc_query_exit`) so dropped upcalls
    /// or exited `SystemDaemon` slots can never livelock `SYSD`.
    #[cold]
    #[inline(never)]
    pub(crate) fn reconcile_exits_via_hsm(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        wake: u64,
        modal_was_active: bool,
        selfcheck_mode: bool,
        now_tick: u64,
    ) -> bool {
        let _ = self.hsm.dispatch_proc(os_svc_procmgr::PROC_EV_EXIT_WAKE, 0);
        let mut reaped_any = false;
        while let Some(exited_raw) = self.pending_exited_pids.pop() {
            let exited_pid = exited_raw as u16;
            if !modal_was_active && selfcheck_mode && wake == SYSD_WAKE_RING2_EXITED {
                self.release_t2_modal_layer(portal, hdr);
                self.teardown_explicit_session_logout(hdr.session_id.max(1), now_tick);
                sys_exit_console(KERN_USER_EXIT_SELFCHECK_OK);
            }
            if exited_pid != 0 {
                self.reap_exited_client(portal, hdr, exited_pid);
                reaped_any = true;
            }
        }
        if self.reconcile_kernel_exit_latch(portal, hdr) {
            reaped_any = true;
        }
        if !reaped_any
            && !modal_was_active
            && self.pending_modal.active
            && (wake == SYSD_WAKE_RING2_EXITED || wake == SYSD_WAKE_RING2_FAULTED)
        {
            self.release_t2_modal_layer(portal, hdr);
        }
        let _ = self
            .hsm
            .dispatch_proc(os_svc_procmgr::PROC_EV_RECLAIM_CLEAN, 0);
        reaped_any
    }

    /// Reconcile any unacknowledged slots still set in Ring 0 `exit_latch.pending_mask`.
    #[cold]
    #[inline(never)]
    pub(crate) fn reconcile_kernel_exit_latch(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
    ) -> bool {
        let mut reaped_any = false;
        let mut prev_key = 0u64;
        let mut entered_from_idle = false;
        for _ in 0..16 {
            let raw = sys_proc_query_exit();
            if raw == 0 {
                break;
            }
            if self.hsm.proc_sup.current == os_svc_procmgr::PROC_MONITOR_IDLE {
                let _ = self.hsm.dispatch_proc(os_svc_procmgr::PROC_EV_EXIT_WAKE, 0);
                entered_from_idle = true;
            }
            if raw == prev_key {
                self.hsm.livelock_breaks = self.hsm.livelock_breaks.saturating_add(1);
                let _ = self
                    .hsm
                    .dispatch_proc(os_svc_procmgr::PROC_EV_BUDGET_EXHAUSTED, 0);
                break;
            }
            prev_key = raw;
            self.hsm.latch_reconciles_total = self.hsm.latch_reconciles_total.saturating_add(1);
            let _ = self
                .hsm
                .dispatch_proc(os_svc_procmgr::PROC_EV_LATCH_PENDING, 0);
            let slot = (raw & 0xFF) as u16;
            let pid = ((raw >> 8) & 0xFFFF) as u16;
            let realm = ((raw >> 24) & 0xFF) as u8;
            let gen_id = (raw >> 32) as u32;
            if realm == ProcessRealm::SystemDaemon as u8 {
                let _ = self
                    .hsm
                    .dispatch_proc(os_svc_procmgr::PROC_EV_DAEMON_EXITED, 0);
                let mut storaged_faulted = false;
                let mut svc_id = os_abi::daemon_portal::DAEMON_SERVICE_LOGD;
                while svc_id <= os_abi::daemon_portal::DAEMON_SERVICE_FONTD {
                    let fsm = self.daemon_ctrl_mut(svc_id).0;
                    if fsm.daemon_slot == slot && fsm.daemon_gen == gen_id {
                        let _ = fsm.record_fault();
                        if svc_id == os_abi::daemon_portal::DAEMON_SERVICE_STORAGED {
                            storaged_faulted = true;
                        }
                    }
                    svc_id += 1;
                }
                if storaged_faulted {
                    self.sync_logd_durability_state(false, 0);
                }
                let _ = sys_proc_reap_slot(slot, gen_id);
                self.hsm.daemon_fault_reaps = self.hsm.daemon_fault_reaps.saturating_add(1);
                reaped_any = true;
            } else if pid != 0 {
                self.reap_exited_client(portal, hdr, pid);
                if sys_proc_query_exit() == raw {
                    let _ = sys_proc_reap_slot(slot, gen_id);
                    self.hsm.latch_fallback_reaps = self.hsm.latch_fallback_reaps.saturating_add(1);
                }
                let _ = self
                    .hsm
                    .dispatch_proc(os_svc_procmgr::PROC_EV_SLOT_REAPED, 0);
                reaped_any = true;
            } else {
                let _ = sys_proc_reap_slot(slot, gen_id);
                let _ = self
                    .hsm
                    .dispatch_proc(os_svc_procmgr::PROC_EV_REAP_FAILED, 0);
                reaped_any = true;
            }
        }
        if entered_from_idle {
            let _ = self
                .hsm
                .dispatch_proc(os_svc_procmgr::PROC_EV_RECLAIM_CLEAN, 0);
        }
        reaped_any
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
                let _ = self.emit_trace_with_site(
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
                    crate::storage::trace_sink::trace_origin_site(
                        os_abi::diag_site::TelemetryOriginId::SysGovernance,
                        os_abi::diag_site::DiagSiteId::R1ProcReap,
                    ),
                );
                self.publish_compositor_leases(portal, false);
                self.dispatch_session_hsm(portal, hdr, os_svc_procmgr::SESS_EV_FOCUS_DESKTOP, 0);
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
                self.dispatch_session_hsm(portal, hdr, os_svc_procmgr::SESS_EV_LEAVE_DESKTOP, 0);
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
            self.session.focused_pid = old_pid;
            self.apply_single_focus(
                portal,
                hdr,
                slot_idx,
                pid,
                MAILBOX_EVENT_CONFIG_SYNC | MAILBOX_EVENT_FOCUS_CHANGED,
                None,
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

// ── Consolidated Submodule: `modular_daemons_cutover` ─────────────────────────────────────
/// Ring 1 `SYSD.ELF` -> isolated `DEVMGRD.ELF` (`svc.devmgr`) and read-only `FONTD.ELF`
/// (`svc.font`) 5-step single-writer runtime cutovers (`#![no_std]`, `#![forbid(unsafe_code)]`,
/// `0` heap, `0 B` `.data`).
pub mod modular_daemons_cutover {
    use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_DEVMGRD, BOOT_IMAGE_ID_FONTD};
    use os_abi::daemon_portal::{
        DAEMON_SERVICE_DEVMGRD, DAEMON_SERVICE_FONTD, DEVMGR_ENTRY_WIRE_BYTES,
        DEVMGRD_OP_BIND_DEVICE, DEVMGRD_OP_QUARANTINE_DEVICE, DEVMGRD_OP_QUERY_DIGEST,
        DEVMGRD_OP_QUERY_REGISTRY_TABLE, DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY,
        FONTD_OP_BAKE_GLYPH_A8, FONTD_OP_BAKE_ICON_A8, FONTD_OP_EXPORT_SHARED_ATLAS,
        FONTD_OP_QUERY_DIGEST, decode_devmgr_entry_16,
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
                        .rpc_daemon_simple(
                            DAEMON_SERVICE_FONTD,
                            FONTD_OP_QUERY_DIGEST,
                            new_gen,
                            &[],
                        )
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
}
