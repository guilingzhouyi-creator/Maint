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
        let Some(c) = self.session.find_client_by_pid(peer.caller_pid) else {
            return;
        };
        let (caller_slot, caller_gen) = (c.slot_idx, c.generation);
        let mut dyn_view = None;
        let Some(req) = self
            .open_client_portal(
                primary_portal,
                caller_slot,
                hdr.portal_user_va,
                &mut dyn_view,
            )
            .map(|p| p.with_regions(|r| *r.ipc_req))
        else {
            return;
        };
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
        if !is_preview
            && (is_t2 || rw_modal)
            && crate::dispatch::reply_fmt::validate_operation_ir(&self.registry, &req, peer, true)
                .is_ok()
        {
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
    pub(crate) fn open_client_portal<'a>(
        &self,
        primary: &'a mut Ring1PortalView,
        slot_idx: u16,
        primary_va: u64,
        scratch: &'a mut Option<Ring1PortalView>,
    ) -> Option<&'a mut Ring1PortalView> {
        if slot_idx <= 1 {
            return Some(primary);
        }
        *scratch = self.open_mapped_secondary_portal(slot_idx, primary_va);
        scratch.as_mut()
    }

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

    #[inline(never)]
    pub(crate) fn focused_watchdog_client(&self) -> Option<(u16, u16, u32, bool)> {
        let s = &self.session;
        let c = s.find_client_by_pid(s.focused_pid).or_else(|| {
            if s.desktop.active {
                Some(s.desktop)
            } else {
                s.first_active_console()
            }
        })?;
        Some((c.slot_idx, c.pid, c.generation, c.is_windowed))
    }

    #[inline(never)]
    pub(crate) fn sync_focused_client_heartbeat(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        now_tick: Option<u64>,
    ) -> (u64, Option<os_svc_governance::RenderWatchdogDirective>) {
        let mut dyn_view = None;
        let Some(target) =
            self.open_client_portal(portal, slot_idx, hdr.portal_user_va, &mut dyn_view)
        else {
            return (self.observed_l0_frames, None);
        };
        let (live_theme_id, l0_frames, render_ep, directive) = target.with_regions(|r| {
            let dir = now_tick.map(|t| {
                self.watchdog
                    .poll_client(slot_idx, pid, generation, r.heartbeat, t)
            });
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
}
