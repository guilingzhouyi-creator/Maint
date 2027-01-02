//! Multi-client isolated `SYSD_WAKE_IDL_REQUEST` dispatcher for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, reads/writes strictly from caller's own portal).

//! # Consolidated Domain Module (`client_wake`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `watchdog_wake`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`client_wake`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `watchdog_wake`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::{CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_PROCMGR, DOMAIN_STORAGE,
    OP_CONSOLE_POWER_HALT,
};
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness};
use os_abi::ports::LogSeverity;
use os_abi::stream_abi::STREAM_FLAG_RERENDER_EPOCH;
use os_abi::trace_log::TraceEventKind;
use os_user_rt::Ring1PortalView;

use crate::SysdRuntimeState;
use crate::storage::trace_sink::{trace_meta, trace_origin_site, trace_pid_code, trace_u64_pair};

#[cold]
#[inline(never)]
fn fail_client_reply(
    target: &mut Ring1PortalView,
    req: &os_abi::console_shm::ConsoleIpcRequest,
    fresh: DataFreshness,
    ep: u32,
    err: os_abi::error::KernelErrorCode,
    label: &str,
) {
    target.with_regions(|r| {
        let _ = crate::dispatch::reply_fmt::fail_reply(
            r.ipc_reply,
            r.typed_table,
            req,
            fresh,
            ep,
            err,
            label,
        );
    });
}

impl SysdRuntimeState {
    /// Dispatch an incoming `SYSD_WAKE_IDL_REQUEST` strictly from the caller's own isolated portal.
    // ALLOW_REASON: bare-metal wake handler borrows primary portal and loop state directly.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn handle_client_idl_wake(
        &mut self,
        primary_portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        peer: &AuthenticatedPeer,
        status: &KernelFastStatusSnapshot,
        now_tick: u64,
        selfcheck_mode: bool,
        selfcheck_watchdog_injected: &mut bool,
    ) {
        let Some(c) = self.session.find_client_by_pid(peer.caller_pid) else {
            return;
        };
        let (caller_slot, caller_gen) = (c.slot_idx, c.generation);
        let mut dyn_view = None;
        let Some(target) = self.open_client_portal(primary_portal, caller_slot, &mut dyn_view)
        else {
            return;
        };
        let req = target.with_regions(|r| *r.ipc_req);

        // Classify request kind and intercept T2 / RW-mount modal approval flows before dispatch.
        let is_cancel = (req.request_flags & CONSOLE_IPC_FLAG_CANCEL_JOB) != 0;
        let is_preview = !is_cancel && (req.request_flags & CONSOLE_IPC_FLAG_PREVIEW) != 0;
        let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
        let is_t2 = self.t2_routes.has_route(req.domain_id, req.operation_id);
        let rw_modal = !is_preview
            && crate::boot::services::mount_args_need_rw_approval(
                req.domain_id,
                req.operation_id,
                req.schema_fingerprint,
                req.wire_args.get(..wire_len).unwrap_or(&[]),
            );
        if !is_cancel && !is_preview && (is_t2 || rw_modal) {
            if let Err(err) = crate::dispatch::reply_fmt::validate_operation_ir_ref(
                &self.registry,
                &req,
                peer,
                true,
            ) {
                let ep = self.render_epoch;
                let fresh =
                    DataFreshness::from_u8(status.freshness).unwrap_or(DataFreshness::Unavailable);
                fail_client_reply(
                    dyn_view.as_mut().unwrap_or(primary_portal),
                    &req,
                    fresh,
                    ep,
                    err,
                    "invalid IR",
                );
                return;
            }
            self.emit_ui_action_trace(caller_slot, peer.caller_pid, &req, 0);
            if !self.begin_t2_approval_modal(
                primary_portal,
                hdr,
                caller_slot,
                caller_gen,
                peer,
                &req,
                wire_len,
                status.policy_epoch.max(1),
            ) {
                let ep = self.render_epoch;
                fail_client_reply(
                    dyn_view.as_mut().unwrap_or(primary_portal),
                    &req,
                    DataFreshness::Live,
                    ep,
                    os_abi::error::KernelErrorCode::Busy,
                    "T2 modal busy",
                );
            }
            return;
        }

        // Refresh Domain A telemetry snapshots and dispatch request into caller's isolated portal.
        #[cfg(feature = "dev-mode")]
        let inject_rr = selfcheck_mode && !*selfcheck_watchdog_injected;
        #[cfg(not(feature = "dev-mode"))]
        let inject_rr = false;
        #[cfg(not(feature = "dev-mode"))]
        let _ = (selfcheck_mode, selfcheck_watchdog_injected);
        if inject_rr {
            #[cfg(feature = "dev-mode")]
            {
                *selfcheck_watchdog_injected = true;
            }
            let next_ep = self.bump_render_epoch();
            primary_portal.with_regions(|r| r.heartbeat.request_rerender_epoch(next_ep));
        }
        self.refresh_domain_a_from_portal(primary_portal);
        let target = dyn_view.as_mut().unwrap_or(primary_portal);
        let reply_status = target.with_regions(|r| {
            let _ = self.dispatch_request_ref(
                &req,
                peer,
                status,
                now_tick,
                crate::DEFAULT_BOOT_WORKSPACES,
                r.typed_table,
                r.ipc_reply,
            );
            if inject_rr {
                r.typed_table.flags |= u32::from(STREAM_FLAG_RERENDER_EPOCH);
                r.typed_table.seal_in_place();
            }
            r.ipc_reply.status
        });
        if !is_cancel
            && !is_preview
            && (matches!(req.domain_id, DOMAIN_PROCMGR | DOMAIN_COMPOSITOR)
                || (req.domain_id == DOMAIN_CONSOLE && req.operation_id == OP_CONSOLE_POWER_HALT)
                || self
                    .handler_routes
                    .resolve(req.domain_id, req.operation_id)
                    .is_some())
        {
            self.emit_ui_action_trace(caller_slot, peer.caller_pid, &req, reply_status);
        }

        // Drain deferred clock control, cursor sync/persist, block I/O, settings, and notices.
        if core::mem::take(&mut self.pending_clock_ctl_active) {
            let commit = self.pending_clock_ctl;
            self.apply_clock_commit_to_ring0(primary_portal, commit);
        }
        if core::mem::take(&mut self.pending_cursor_sync) {
            self.sync_cursor_runtime_to_ring0(primary_portal, hdr);
            let c = self.cursor_cfg;
            let _ = self.emit_trace_with_site(
                trace_meta(
                    TraceEventKind::CursorPolicySync,
                    LogSeverity::Info,
                    c.provenance,
                ),
                trace_pid_code(peer.caller_pid, c.size_pct),
                trace_u64_pair(
                    u32::from(c.config_epoch),
                    u32::from(c.component_mask) | (u32::from(c.conflict_count) << 16),
                ),
                u64::from(c.idle_hide_ms),
                trace_origin_site(
                    TelemetryOriginId::SysGovernance,
                    DiagSiteId::R1CursorPolicySync,
                ),
            );
            if c.conflict_count > 0 {
                let _ = self.emit_trace_with_site(
                    trace_meta(
                        TraceEventKind::ConfigDagConflict,
                        LogSeverity::Warn,
                        c.active_layers,
                    ),
                    trace_pid_code(peer.caller_pid, c.conflict_count),
                    u64::from(self.cursor_lib.last_report.conflict_field_mask),
                    u64::from(c.config_epoch),
                    trace_origin_site(
                        TelemetryOriginId::SysGovernance,
                        DiagSiteId::R1ConfigDagConflict,
                    ),
                );
            }
        }
        if core::mem::take(&mut self.pending_cursor_persist) {
            let mut cbuf = [0u8; 320];
            let cn = if let Some(user_layer) = self
                .cursor_lib
                .find_layer(os_svc_compositor::CURSOR_LAYER_ID_USER)
            {
                os_svc_compositor::encode_cursor_patch_text(user_layer, &mut cbuf)
            } else {
                os_abi::ascii_fmt::copy_ascii_at(&mut cbuf, 0, "# reset\n")
            };
            if cn > 0 {
                let _ = self.storaged_persist_object(
                    os_abi::cursor_config::CURSOR_CONFIG_USER_OBJ_ID,
                    &cbuf[..cn],
                );
            }
        }
        self.drain_runtime_blk_op();
        let flush_err = if core::mem::take(&mut self.storage.pending_flush_failed) {
            let e = self.storage.last_flush_err;
            if self
                .record_audit_critical_to_logd(
                    LogSeverity::Error,
                    DOMAIN_STORAGE,
                    e,
                    os_abi::constants::OP_STORAGE_UNMOUNT,
                    u64::from(peer.caller_pid),
                    u64::from(e),
                    now_tick,
                )
                .is_err()
            {
                self.audit_critical_failures = self.audit_critical_failures.saturating_add(1);
            }
            e
        } else {
            0
        };
        self.storage.flush_pending_watch(primary_portal);

        let target_ep = self.config.settings.settings_epoch;
        let persisted_ok = self.config.take_dirty_persist() && {
            let ok = self.persist_runtime_settings();
            if ok {
                self.config.mark_persisted(target_ep);
            } else {
                self.config.mark_persist_failed();
            }
            ok
        };

        let dismiss_id = self.pending_notify_dismiss_id.take();
        let pending_async = self.async_approvals.pending_count();
        let notice = if flush_err != 0 {
            Some((
                os_abi::public_notify::PublicNotificationKind::StorageError,
                DOMAIN_STORAGE,
                u64::from(flush_err),
                b"storage flush failed".as_slice(),
            ))
        } else if persisted_ok {
            Some((
                os_abi::public_notify::PublicNotificationKind::StoragePersisted,
                DOMAIN_GOV,
                u64::from(target_ep),
                b"settings persisted".as_slice(),
            ))
        } else {
            None
        };
        primary_portal.with_regions(|r| {
            if let Some((kind, dom, rid, msg)) = notice {
                let _ = r.public_notify.publish(kind, dom, rid, msg, now_tick, 0);
            }
            if let Some(did) = dismiss_id {
                let _ = r.public_notify.dismiss(did);
            }
            r.public_notify.set_pending_async_approvals(pending_async);
        });

        self.execute_pending_session_action(primary_portal, hdr);
    }

    #[cold]
    #[inline(never)]
    fn emit_ui_action_trace(
        &mut self,
        caller_slot: u16,
        caller_pid: u16,
        req: &os_abi::console_shm::ConsoleIpcRequest,
        reply_status: u16,
    ) {
        let origin = if self.session.desktop.active && caller_pid == self.session.desktop.pid {
            TelemetryOriginId::UiDesktop
        } else {
            TelemetryOriginId::UiConsole
        };
        let sev = if reply_status == 0 {
            LogSeverity::Info
        } else {
            LogSeverity::Warn
        };
        let _ = self.emit_trace_with_site(
            trace_meta(TraceEventKind::UiActionDispatch, sev, caller_slot as u8),
            trace_pid_code(caller_pid, reply_status),
            trace_u64_pair(
                u32::from(req.domain_id) | (req.operation_id << 16),
                req.req_seq,
            ),
            0,
            trace_origin_site(origin, DiagSiteId::R1UiActionDispatch),
        );
    }

    #[inline(never)]
    pub(crate) fn open_client_portal<'a>(
        &self,
        primary: &'a mut Ring1PortalView,
        slot_idx: u16,
        scratch: &'a mut Option<Ring1PortalView>,
    ) -> Option<&'a mut Ring1PortalView> {
        if slot_idx == 1 && (self.mapped_secondary_slots_mask & (1u32 << 1)) == 0 {
            return Some(primary);
        }
        if slot_idx >= 32 || (self.mapped_secondary_slots_mask & (1u32 << slot_idx)) == 0 {
            return None;
        }
        let va = os_abi::constants::KERN_RING1_CLIENT_PORTAL_BASE_VA.wrapping_add(
            u64::from(slot_idx).wrapping_mul(os_abi::constants::KERN_RING1_CLIENT_PORTAL_STRIDE),
        );
        *scratch = Ring1PortalView::from_user_va(va).ok();
        scratch.as_mut()
    }

    #[inline(never)]
    pub(crate) fn focused_watchdog_client(&self) -> Option<(u16, u16, u32, bool)> {
        let s = &self.session;
        let c = s.find_client_by_pid(s.focused_pid).or_else(|| {
            if s.desktop.active {
                Some(s.desktop)
            } else {
                s.active_console()
            }
        })?;
        Some((c.slot_idx, c.pid, c.generation, c.is_windowed))
    }

    #[inline(never)]
    pub(crate) fn sync_focused_client_heartbeat(
        &mut self,
        portal: &mut Ring1PortalView,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        now_tick: Option<u64>,
    ) -> (u64, Option<os_svc_governance::RenderWatchdogDirective>) {
        let mut dyn_view = None;
        let Some(target) = self.open_client_portal(portal, slot_idx, &mut dyn_view) else {
            return (self.hot.observed_l0_frames, None);
        };
        let (l0_frames, render_ep, directive) = target.with_regions(|r| {
            let dir = now_tick.map(|t| {
                self.watchdog
                    .poll_client(slot_idx, pid, generation, r.heartbeat, t)
            });
            (
                r.heartbeat
                    .last_committed_frame_seq
                    .load(core::sync::atomic::Ordering::Acquire),
                r.heartbeat
                    .render_epoch
                    .load(core::sync::atomic::Ordering::Acquire),
                dir,
            )
        });
        if render_ep >= 2 {
            portal.with_regions(|r| r.surface_leases.mark_watchdog_rerender_acked());
        }
        (l0_frames, directive)
    }
}

// ── Consolidated Submodule: `watchdog_wake` ─────────────────────────────────────
/// Per-client Ring 1 watchdog supervision, real L3 containment/restart, banner clearing,
/// and declarative client animation stepping (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Lifecycle containment policy:
/// - L1/L2 throttle and force rerender without killing responsive clients.
/// - L3 terminates hung slots, reclaims resources, emits unified lifecycle logs, and obeys circuit breakers.
pub mod watchdog_wake {
    use os_abi::compositor_abi::ConsoleShmPortalHeader;
    use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
    use os_abi::ports::LogSeverity;
    use os_abi::stream_abi::RenderWatchdogAction;
    use os_user_rt::{Ring1PortalView, sys_proc_terminate_slot_gen};

    use crate::SysdRuntimeState;

    impl SysdRuntimeState {
        #[inline(never)]
        pub(crate) fn handle_watchdog_tick_wake(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            now_tick: u64,
            selfcheck_mode: bool,
            selfcheck_watchdog_injected: bool,
        ) {
            self.proc_loop.record_watchdog_tick();
            self.dev_loop.record_watchdog_tick();
            self.gov_loop.record_watchdog_tick();
            let selfcheck_mode = cfg!(feature = "dev-mode") && selfcheck_mode;
            let Some((slot_idx, pid, generation, is_windowed)) = (if selfcheck_mode {
                Some((1u16, 2u16, 1u32, false))
            } else {
                self.focused_watchdog_client()
            }) else {
                return;
            };
            if selfcheck_mode && selfcheck_watchdog_injected {
                portal.with_regions(|r| {
                    let next = r.heartbeat.requested_rerender_epoch().wrapping_add(1);
                    r.heartbeat.request_rerender_epoch(next);
                });
            }
            self.refresh_domain_a_from_portal(portal);
            self.emit_periodic_observability_pulse();
            let (_, Some(directive)) = self.sync_focused_client_heartbeat(
                portal,
                slot_idx,
                pid,
                generation,
                Some(now_tick),
            ) else {
                return;
            };
            self.step_client_animations(portal, hdr, slot_idx, now_tick);
            let _ = os_abi::ports::EventLogSinkPort::expire_normal_before(
                &mut self.sys_log,
                now_tick.saturating_sub(os_abi::constants::SYSLOG_NORMAL_TTL_TICKS),
            );
            let want_diag = self.sys_log.stats().pending_flush_anomalies > 0
                || self.logd_last_audit_ack_seq > self.logd_last_audit_flushed_seq;
            let want_dag = self.op_dag_dirty && self.op_dag.total_recorded() > 0;
            if want_diag || want_dag {
                let (d_ok, g_ok) = self.flush_persisted_vaults_to_storaged(want_diag, want_dag);
                if d_ok {
                    let _ = self.sys_log.mark_anomalies_flushed();
                }
                if g_ok {
                    self.op_dag_dirty = false;
                }
            }
            let sp = (u32::from(slot_idx) << 16) | u32::from(pid);
            let mut should_clear_banner = false;
            if directive.action == RenderWatchdogAction::None {
                should_clear_banner = self.hot.watchdog_banner_visible;
            } else {
                let is_l3 = directive.action == RenderWatchdogAction::RestartTerminalAndRerender;
                let is_l2 = directive.action == RenderWatchdogAction::ForceFullRerender;
                let _ = self.bump_render_epoch();
                let mut paint_banner = is_l2;
                let mut circuit_tripped = false;
                if is_l3 && !selfcheck_mode && slot_idx > 0 {
                    let allow_respawn =
                        !is_windowed && self.watchdog.can_auto_restart(slot_idx, now_tick);
                    let _ = sys_proc_terminate_slot_gen(
                        slot_idx,
                        LifecycleFailureReason::WatchdogL3HungKill as u16,
                        generation,
                    );
                    if allow_respawn || is_windowed {
                        self.reap_exited_client(portal, hdr, pid);
                        should_clear_banner = self.hot.watchdog_banner_visible;
                    } else {
                        circuit_tripped = true;
                        paint_banner = true;
                    }
                }

                const WD_META: [(OpDagEdge, LogSeverity, LifecycleFailureReason); 4] = [
                    (
                        OpDagEdge::Accepted,
                        LogSeverity::Warn,
                        LifecycleFailureReason::WatchdogL1Throttle,
                    ),
                    (
                        OpDagEdge::Accepted,
                        LogSeverity::Warn,
                        LifecycleFailureReason::WatchdogL2Rerender,
                    ),
                    (
                        OpDagEdge::Faulted,
                        LogSeverity::Error,
                        LifecycleFailureReason::WatchdogL3HungKill,
                    ),
                    (
                        OpDagEdge::Rejected,
                        LogSeverity::Critical,
                        LifecycleFailureReason::CircuitTripped,
                    ),
                ];
                let idx = if circuit_tripped {
                    3
                } else if is_l3 {
                    2
                } else {
                    usize::from(is_l2)
                };
                let (edge, sev, reason) = WD_META[idx];
                self.emit_lifecycle_event(
                    crate::storage::lifecycle_log::pack_lifecycle_evt(
                        OpDagKind::WatchdogAlert,
                        edge,
                        sev,
                        reason as u16,
                    ),
                    sp,
                    if circuit_tripped {
                        0
                    } else {
                        directive.stall_ticks
                    },
                    now_tick,
                );
                if paint_banner {
                    self.paint_watchdog_banner(portal, hdr, directive.state);
                }
            }
            if should_clear_banner {
                self.clear_watchdog_banner(portal, hdr);
            }
        }

        #[cold]
        fn paint_watchdog_banner(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            state: os_abi::stream_abi::RenderWatchdogState,
        ) {
            if (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP) == 0 {
                return;
            }
            let next_seq = self.frame_seq.wrapping_add(1);
            let n = portal.with_regions(|r| {
                let Some((batch, dst)) = r.trusted_overlay else {
                    return 0;
                };
                let banner = self.color_pipeline.rasterize_watchdog_banner(
                    dst,
                    hdr.fb_stride_pixels as usize,
                    hdr.fb_width as u16,
                    hdr.pixel_format,
                    state,
                );
                if banner.is_empty() {
                    0
                } else {
                    batch.stage_band_rects(&[banner], 0, next_seq)
                }
            });
            if n > 0 {
                self.frame_seq = next_seq;
                let _ = os_user_rt::sys_trusted_overlay_commit_batch(n, next_seq);
                self.hot.watchdog_banner_visible = true;
            }
        }

        #[cold]
        pub(crate) fn clear_watchdog_banner(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
        ) {
            self.hot.watchdog_banner_visible = false;
            let strip = os_abi::display_abi::DirtyRect {
                x: 0,
                y: 0,
                width: hdr.fb_width as u16,
                height: 24,
            };
            self.broadcast_clients_mailbox(
                portal,
                true,
                false,
                os_abi::client_mailbox::MAILBOX_EVENT_EXPOSE_DAMAGE,
                Some(strip),
            );
        }

        /// Forward client declarative animation intents to authoritative `COMPD.ELF` (`COMPD_OP_SUBMIT_ANIM`).
        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn step_client_animations(
            &mut self,
            portal: &mut Ring1PortalView,
            hdr: &ConsoleShmPortalHeader,
            slot_idx: u16,
            _now_tick: u64,
        ) {
            let anim_on = self.config.platform.anim_enabled();
            let mut dv = None;
            let Some(target) = self.open_client_portal(portal, slot_idx, &mut dv) else {
                return;
            };
            let intent = target.with_regions(|r| r.anim_state.poll_intent());
            if let Some((kind, curve, dur_ms)) = intent {
                let full = os_abi::display_abi::DirtyRect {
                    x: 0,
                    y: 0,
                    width: hdr.fb_width as u16,
                    height: hdr.fb_height as u16,
                };
                let _ = self.compd_active(
                    os_abi::daemon_portal::COMPD_OP_SUBMIT_ANIM,
                    &[
                        u64::from(slot_idx),
                        u64::from(kind as u8) | (u64::from(curve as u8) << 8),
                        u64::from(dur_ms) * 1_000,
                        os_abi::syscall_abi::pack_dirty_rect_u64(full),
                        u64::from(anim_on),
                    ],
                );
            }
        }
    }
}
