//! Per-client Ring 1 watchdog supervision, real L3 containment/restart, banner clearing,
//! and declarative client animation stepping (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Lifecycle containment policy:
//! - L1/L2 throttle and force rerender without killing responsive clients.
//! - L3 terminates hung slots, reclaims resources, emits unified lifecycle logs, and obeys circuit breakers.

use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_abi::stream_abi::RenderWatchdogAction;
use os_user_rt::{Ring1PortalView, sys_proc_terminate_slot};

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
        portal.with_regions(|r| {
            if selfcheck_mode && selfcheck_watchdog_injected {
                let next = r.heartbeat.requested_rerender_epoch().saturating_add(1);
                r.heartbeat.request_rerender_epoch(next);
            }
            self.drain_diag_ring(r.diag_ring);
        });
        let (_, Some(directive)) =
            self.sync_focused_client_heartbeat(portal, slot_idx, pid, generation, Some(now_tick))
        else {
            return;
        };
        self.step_client_animations(portal, hdr, slot_idx, now_tick);
        let _ = os_abi::ports::EventLogSinkPort::expire_normal_before(
            &mut self.sys_log,
            now_tick.saturating_sub(os_abi::constants::SYSLOG_NORMAL_TTL_TICKS),
        );
        let want_diag = self.sys_log.stats().pending_flush_anomalies > 0;
        let want_dag = self.op_dag_dirty && self.op_dag.total_recorded() > 0;
        if want_diag || want_dag {
            let (d_ok, g_ok) = crate::storage::diag_persist::flush_persisted_vaults(
                portal,
                &mut self.storage,
                want_diag.then(|| self.sys_log.anomalies()),
                want_dag.then_some(&self.op_dag),
            );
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
                let _ = sys_proc_terminate_slot(
                    slot_idx,
                    LifecycleFailureReason::WatchdogL3HungKill as u16,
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
        let next_seq = self.frame_seq.saturating_add(1);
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

    /// Consume client declarative animation intents and step `AnimationScheduler<16>` in one batch.
    pub(crate) fn step_client_animations(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        slot_idx: u16,
        now_tick: u64,
    ) {
        let anim_on = self.config.platform.anim_enabled();
        let mut dv = None;
        let Some(target) = self.open_client_portal(portal, slot_idx, &mut dv) else {
            return;
        };
        target.with_regions(|r| {
            if let Some((kind, curve, dur_ms)) = r.anim_state.poll_intent() {
                let full = os_abi::display_abi::DirtyRect {
                    x: 0,
                    y: 0,
                    width: hdr.fb_width as u16,
                    height: hdr.fb_height as u16,
                };
                let _ = self.animator.submit_or_retarget(
                    slot_idx as u8,
                    kind,
                    curve,
                    u64::from(dur_ms).saturating_mul(1_000_000),
                    now_tick,
                    full,
                    anim_on,
                );
            }
            let batch = self.animator.step_batch(now_tick, &mut self.frame_pacer);
            if batch.any_advanced {
                let ch = self.animator.channel_values_4(slot_idx as u8);
                r.anim_state
                    .publish_progress(batch.active_mask, ch[0], ch[1], ch[2], ch[3]);
            }
        });
    }
}
