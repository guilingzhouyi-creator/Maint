//! Multi-client isolated `SYSD_WAKE_IDL_REQUEST` dispatcher for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, reads/writes strictly from caller's own portal).

use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::console_shm::CONSOLE_IPC_FLAG_PREVIEW;
use os_abi::constants::{DOMAIN_GOV, IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MSG_FLAG_PREVIEW};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness};
use os_abi::stream_abi::STREAM_FLAG_RERENDER_EPOCH;
use os_user_rt::Ring1PortalView;

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    /// Dispatch an incoming `SYSD_WAKE_IDL_REQUEST` strictly from the caller's own isolated portal.
    // ALLOW_REASON: bare-metal wake handler borrows primary portal and loop state directly.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn handle_client_idl_wake(
        &mut self,
        primary_portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        peer: AuthenticatedPeer,
        status: KernelFastStatusSnapshot,
        now_tick: u64,
        selfcheck_mode: bool,
        selfcheck_watchdog_injected: &mut bool,
    ) {
        let (caller_slot, caller_gen) = self
            .session
            .find_client_by_pid(peer.caller_pid)
            .map_or((1, 0), |c| (c.slot_idx, c.generation));
        let mut dyn_view = self.open_mapped_secondary_portal(caller_slot, hdr.portal_user_va);
        let req = dyn_view
            .as_mut()
            .unwrap_or(primary_portal)
            .with_regions(|r| *r.ipc_req);
        let is_preview =
            (req.request_flags & (CONSOLE_IPC_FLAG_PREVIEW | IDL_MSG_FLAG_PREVIEW)) != 0;
        let wire_len = usize::from(req.wire_len).min(req.wire_args.len());
        let is_t2 = self
            .registry
            .lookup_by_id(req.domain_id, req.operation_id)
            .is_some_and(|c| (c.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0);
        let rw_modal = !is_preview
            && crate::boot::services::mount_args_need_rw_approval(
                req.domain_id,
                req.operation_id,
                req.schema_fingerprint,
                &req.wire_args[..wire_len],
            );
        let ir_ok =
            crate::dispatch::reply_fmt::validate_operation_ir(&self.registry, &req, peer, true)
                .is_ok();
        if !is_preview && (is_t2 || rw_modal) && ir_ok {
            if !self.begin_t2_approval_modal(
                primary_portal,
                caller_slot,
                caller_gen,
                peer,
                req.domain_id,
                req.operation_id,
                req.req_seq,
                req.schema_fingerprint,
                &req.wire_args[..wire_len],
                status.policy_epoch.max(1),
            ) {
                let ep = self.stream_ring.render_epoch();
                let target = dyn_view.as_mut().unwrap_or(primary_portal);
                target.with_regions(|r| {
                    crate::dispatch::reply_fmt::seal_error_table_reply(
                        r.ipc_reply,
                        r.typed_table,
                        req.req_seq,
                        req.domain_id,
                        DataFreshness::Live,
                        ep,
                        os_abi::error::KernelErrorCode::Busy,
                        "failed to stage T2 modal",
                    );
                });
            }
            return;
        }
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
            let next_ep = self
                .stream_ring
                .force_rerender_resync(false, DOMAIN_GOV, now_tick);
            primary_portal.with_regions(|r| r.heartbeat.request_rerender_epoch(next_ep));
        }
        primary_portal.with_regions(|r| self.refresh_domain_a_snapshots(&r));
        let target = dyn_view.as_mut().unwrap_or(primary_portal);
        target.with_regions(|r| {
            let _ = self.dispatch_request(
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
        });
        self.storage.drain_pending_blk_op(primary_portal);
        self.storage.flush_pending_watch(primary_portal);
        let persisted_ok = if self.settings_dirty_persist {
            self.settings_dirty_persist = false;
            crate::storage::blk_transport::persist_system_settings(
                primary_portal,
                &mut self.storage,
                &self.settings,
            )
        } else {
            false
        };
        let dismiss_id = self.pending_notify_dismiss_id.take();
        let pending_async = self.async_approvals.pending_count();
        primary_portal.with_regions(|r| {
            if persisted_ok {
                let _ = r.public_notify.publish(
                    os_abi::public_notify::PublicNotificationKind::StoragePersisted,
                    DOMAIN_GOV,
                    u64::from(self.settings.settings_epoch),
                    b"settings persisted",
                    now_tick,
                    0,
                );
            }
            if let Some(did) = dismiss_id {
                let _ = r.public_notify.dismiss(did);
            }
            r.public_notify.set_pending_async_approvals(pending_async);
        });
        self.execute_pending_session_action(primary_portal, hdr);
    }

    pub(crate) fn client_portal_va(slot_idx: u16, primary_va: u64) -> u64 {
        if slot_idx == 1 {
            primary_va
        } else {
            os_abi::constants::KERN_RING1_CLIENT_PORTAL_BASE_VA.wrapping_add(
                u64::from(slot_idx)
                    .wrapping_mul(os_abi::constants::KERN_RING1_CLIENT_PORTAL_STRIDE),
            )
        }
    }

    #[inline(never)]
    pub(crate) fn open_mapped_secondary_portal(
        &self,
        slot_idx: u16,
        primary_va: u64,
    ) -> Option<Ring1PortalView> {
        if slot_idx <= 1
            || slot_idx >= 16
            || (self.mapped_secondary_slots_mask & (1u16 << slot_idx)) == 0
        {
            return None;
        }
        let va = Self::client_portal_va(slot_idx, primary_va);
        Ring1PortalView::from_user_va(va).ok()
    }

    #[inline]
    pub(crate) fn focused_watchdog_slot(&self) -> Option<u16> {
        let s = &self.session;
        s.find_client_by_pid(s.focused_pid)
            .map(|c| c.slot_idx)
            .or_else(|| s.desktop.active.then_some(s.desktop.slot_idx))
            .or_else(|| s.first_active_console().map(|c| c.slot_idx))
    }

    #[inline(never)]
    pub(crate) fn sync_focused_client_heartbeat(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        slot_idx: u16,
        now_tick: Option<u64>,
    ) -> (u64, Option<os_svc_governance::RenderWatchdogDirective>) {
        let mut dyn_view = self.open_mapped_secondary_portal(slot_idx, hdr.portal_user_va);
        let (live_theme_id, l0_frames, render_ep, directive) =
            dyn_view.as_mut().unwrap_or(portal).with_regions(|r| {
                let dir = now_tick.map(|t| self.watchdog.poll_heartbeat(r.heartbeat, t));
                (
                    r.heartbeat.active_theme(hdr.theme_preset_id),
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
        if let Some(p) = os_abi::color_abi::ConsoleThemePreset::from_u16(live_theme_id) {
            self.color_pipeline.set_preset(p);
            self.active_theme_id = p as u16;
        }
        (l0_frames, directive)
    }

    #[inline(never)]
    pub(crate) fn handle_watchdog_tick_wake(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        now_tick: u64,
        selfcheck_mode: bool,
        selfcheck_watchdog_injected: bool,
    ) {
        self.proc_loop.record_watchdog_tick();
        self.dev_loop.record_watchdog_tick();
        self.gov_loop.record_watchdog_tick();
        let Some(slot_idx) = (if selfcheck_mode {
            Some(1)
        } else {
            self.focused_watchdog_slot()
        }) else {
            return;
        };
        if selfcheck_mode && selfcheck_watchdog_injected {
            portal.with_regions(|r| {
                let next = r.heartbeat.requested_rerender_epoch().saturating_add(1);
                r.heartbeat.request_rerender_epoch(next);
            });
        }
        let (_, Some(directive)) =
            self.sync_focused_client_heartbeat(portal, hdr, slot_idx, Some(now_tick))
        else {
            return;
        };
        self.step_client_animations(portal, hdr, slot_idx, now_tick);
        portal.with_regions(|r| {
            let _ = r.diag_ring.drain_into_log(&mut self.sys_log);
        });
        let _ = os_abi::ports::EventLogSinkPort::expire_normal_before(
            &mut self.sys_log,
            now_tick.saturating_sub(30_000_000_000),
        );
        if self.sys_log.stats().pending_flush_anomalies > 0
            && crate::storage::diag_persist::persist_diag_vault(
                portal,
                &mut self.storage,
                self.sys_log.anomalies(),
            )
        {
            let _ = self.sys_log.mark_anomalies_flushed();
        }
        if directive.action != os_abi::stream_abi::RenderWatchdogAction::None {
            let _ = self.stream_ring.force_rerender_resync(
                directive.action != os_abi::stream_abi::RenderWatchdogAction::ThrottleAndResync,
                DOMAIN_GOV,
                now_tick,
            );
            if (hdr.boot_mode_flags & os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
                let banner = portal.with_regions(|r| {
                    let Some((_, dst)) = r.trusted_overlay else {
                        return os_abi::display_abi::DirtyRect::ZERO;
                    };
                    self.color_pipeline.rasterize_watchdog_banner(
                        dst,
                        hdr.fb_stride_pixels as usize,
                        hdr.fb_width as u16,
                        hdr.pixel_format,
                        directive.state,
                    )
                });
                if !banner.is_empty() {
                    self.frame_seq = self.frame_seq.saturating_add(1);
                    let n = portal.stage_trusted_overlay_band_rects(&[banner], 0, self.frame_seq);
                    let _ = os_user_rt::sys_trusted_overlay_commit_batch(n, self.frame_seq);
                    self.watchdog_banner_visible = true;
                }
            }
        } else if self.watchdog_banner_visible {
            self.watchdog_banner_visible = false;
            let strip = os_abi::display_abi::DirtyRect {
                x: 0,
                y: 0,
                width: hdr.fb_width as u16,
                height: 24,
            };
            self.broadcast_expose_damage_to_all_clients(portal, &hdr, strip, 2);
        }
    }

    /// Consume client declarative animation intents and step `AnimationScheduler<16>` in one batch.
    #[inline(never)]
    pub(crate) fn step_client_animations(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        slot_idx: u16,
        now_tick: u64,
    ) {
        let anim_on = self.platform_config.anim_enabled();
        let mut dv = self.open_mapped_secondary_portal(slot_idx, hdr.portal_user_va);
        dv.as_mut().unwrap_or(portal).with_regions(|r| {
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
