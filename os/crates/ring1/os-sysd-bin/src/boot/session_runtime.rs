//! Ring 1 bare-metal session orchestration, multi-client portal projection, `Win+X` hotkey
//! arbitration, and full GC teardown (`os-sysd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::boot_image_catalog::{BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP};
use os_abi::client_mailbox::{
    MAILBOX_EVENT_CONFIG_SYNC, MAILBOX_EVENT_EXPOSE_DAMAGE, MAILBOX_EVENT_FOCUS_CHANGED,
    MAILBOX_EVENT_TOGGLE_QUICK_MENU, MAILBOX_WIN_FLAG_BAR_VISIBLE, MAILBOX_WIN_FLAG_FOCUSED,
    MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::compositor_abi::{
    CompositorLayerKind, ConsoleShmPortalHeader, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SurfaceLayerDesc,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, HOTKEY_ID_FOCUS_CYCLE, HOTKEY_ID_QUICK_MENU, UI_FB_MIN_HEIGHT_PX,
    UI_FB_MIN_WIDTH_PX,
};
use os_abi::display_abi::DirtyRect;
use os_abi::operation_abi::ProcessRealm;
use os_svc_bus::project_registry_to_view_checked;
use os_svc_procmgr::SessionExitDirective;
use os_user_rt::{
    Ring1PortalView, sys_proc_reap_slot, sys_proc_set_focus, sys_proc_spawn_image,
    sys_proc_terminate_slot, sys_service_bind_channel,
};

use crate::SysdRuntimeState;
use crate::providers::session_provider::PendingSessionAction;

impl SysdRuntimeState {
    /// Mirror Ring 1 session state, hotkey mask, and viewport scaling into Domain B -> Domain A.
    #[inline(never)]
    pub(crate) fn sync_session_mirror(&self, portal: &mut Ring1PortalView) {
        let (hk, lo, pids, sc_lo, sc_hi) = self.session.pack_domain_b_mirror();
        portal.with_regions(|r| {
            r.surface_leases
                .publish_session_mirror(hk, lo, pids, sc_lo, sc_hi);
        });
    }

    /// Project capability-scoped IDL catalog into `target_portal`.
    #[inline(never)]
    pub(crate) fn project_catalog_to_portal(
        &self,
        target_portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        domains_mask: u32,
    ) {
        target_portal.with_regions(|r| {
            let _ = project_registry_to_view_checked(
                &self.registry,
                hdr.session_max_tier,
                hdr.session_rights_mask,
                domains_mask,
                |dom, op| {
                    self.query_routes.resolve(dom, op).is_some()
                        || self.handler_routes.resolve(dom, op).is_some()
                        || self.t2_routes.has_route(dom, op)
                },
                r.catalog,
            );
        });
    }

    #[inline(never)]
    pub(crate) fn make_client_layer(
        hdr: ConsoleShmPortalHeader,
        surface_id: u32,
        z: CompositorLayerKind,
        rect: DirtyRect,
        direct_blit: bool,
    ) -> SurfaceLayerDesc {
        SurfaceLayerDesc {
            magic: 0,
            abi_version: 0,
            z_layer: z as u8,
            visible: 1,
            surface_id,
            owner_domain_id: u32::from(DOMAIN_CONSOLE),
            clip_rect: rect,
            shm_va_or_phys: hdr.portal_user_va,
            width: u32::from(rect.width),
            height: u32::from(rect.height),
            stride_pixels: hdr.fb_stride_pixels.max(u32::from(rect.width)),
            pixel_format: hdr.pixel_format,
            flags: if direct_blit {
                SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE
            } else {
                0
            },
            generation: 1,
            reserved0: 0,
            crc32c: 0,
        }
        .seal()
    }

    fn current_layout(
        &self,
        hdr: ConsoleShmPortalHeader,
    ) -> os_abi::display_scale::DesktopViewportLayout {
        let fb_w = hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16;
        let fb_h = hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16;
        self.session
            .config
            .scale_metrics(fb_w, fb_h)
            .compute_layout(self.session.config.bottom_bar_visible)
    }

    #[inline(never)]
    pub(crate) fn sync_desktop_and_mirror(
        &self,
        primary_portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        event_bits: u32,
        expose: Option<DirtyRect>,
    ) {
        self.sync_desktop_mailbox(primary_portal, hdr, event_bits, expose);
        self.sync_session_mirror(primary_portal);
    }

    /// Notify Desktop Shell mailbox about config/child-window/expose-damage changes (0 syscalls).
    #[inline(never)]
    pub(crate) fn sync_desktop_mailbox(
        &self,
        primary_portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        event_bits: u32,
        expose: Option<DirtyRect>,
    ) {
        if !self.session.desktop.active {
            return;
        }
        let lay = self.current_layout(hdr);
        let wflags = (u16::from(self.session.config.bottom_bar_visible)
            * MAILBOX_WIN_FLAG_BAR_VISIBLE)
            | (u16::from(self.session.focused_pid == self.session.desktop.pid)
                * MAILBOX_WIN_FLAG_FOCUSED);
        let child_pid = self.session.first_active_console().map_or(0, |c| c.pid);
        let mut dyn_view =
            self.open_mapped_secondary_portal(self.session.desktop.slot_idx, hdr.portal_user_va);
        let target = dyn_view.as_mut().unwrap_or(primary_portal);
        target.with_regions(|r| {
            r.mailbox.update_window_state(
                lay.canvas_rect,
                wflags,
                lay.scale_factor.saturating_mul(100),
                child_pid,
            );
            if event_bits != 0 {
                r.mailbox.post_event(event_bits, expose);
            }
        });
    }

    /// Unified dynamic spawner for `DESKTOP.ELF` (`UserSession`, Layer 0) and `CONSOLE.ELF`
    /// (windowed Layer 1 under Desktop, or fullscreen Layer 0 System Console).
    #[inline(never)]
    pub(crate) fn spawn_client_image(
        &mut self,
        primary_portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        image_id: u16,
        windowed: bool,
    ) -> bool {
        let is_desktop = image_id == BOOT_IMAGE_ID_DESKTOP;
        let cidx = if is_desktop {
            0
        } else if let Ok(idx) = self.session.find_free_console_slot() {
            idx
        } else {
            return false;
        };
        let lay = self.current_layout(hdr);
        let rect = if is_desktop {
            lay.canvas_rect
        } else if windowed {
            lay.console_window_rect
        } else {
            DirtyRect {
                x: 0,
                y: 0,
                width: hdr.fb_width.max(UI_FB_MIN_WIDTH_PX) as u16,
                height: hdr.fb_height.max(UI_FB_MIN_HEIGHT_PX) as u16,
            }
        };
        let realm = if !is_desktop && windowed {
            ProcessRealm::UserApplication
        } else {
            ProcessRealm::UserSession
        };
        let preferred_slot = if is_desktop { 5 } else { 3 };
        let packed = sys_proc_spawn_image(image_id, realm as u8, preferred_slot, rect);
        if packed == u64::MAX {
            return false;
        }
        let pid = (packed & 0xFFFF) as u16;
        let slot_idx = ((packed >> 16) & 0xFFFF) as u16;
        let instance_gen = ((packed >> 32) & 0xFFFF_FFFF) as u32;
        let bind_rc = sys_service_bind_channel(
            pid,
            hdr.session_id.max(1),
            hdr.session_rights_mask,
            u16::from(hdr.session_max_tier) | (u16::from(realm as u8) << 8),
        );
        if bind_rc == u64::MAX {
            let _ = sys_proc_terminate_slot(slot_idx, 1);
            let _ = sys_proc_reap_slot(slot_idx, instance_gen);
            return false;
        }
        let sid = if is_desktop {
            self.session
                .record_desktop_spawned(slot_idx, pid, instance_gen)
        } else {
            self.session
                .record_console_spawned(cidx, slot_idx, pid, instance_gen, windowed)
        };
        if slot_idx > 1 && slot_idx < 16 {
            self.mapped_secondary_slots_mask |= 1u16 << slot_idx;
        }
        let domains = primary_portal
            .read_fast_status()
            .map_or(0, |s| s.attached_domains_mask);
        let c_va = Self::client_portal_va(slot_idx, hdr.portal_user_va);
        if let Ok(mut view) = Ring1PortalView::from_user_va(c_va) {
            self.project_catalog_to_portal(&mut view, hdr, domains);
            if !is_desktop {
                let wflags =
                    MAILBOX_WIN_FLAG_FOCUSED | (u16::from(windowed) * MAILBOX_WIN_FLAG_WINDOWED);
                view.with_regions(|r| {
                    r.mailbox.init_viewport(
                        pid,
                        instance_gen,
                        rect,
                        wflags,
                        lay.scale_factor * 100,
                    );
                });
            }
        }
        let z = if !is_desktop && windowed {
            CompositorLayerKind::Layer1FloatingPopover
        } else {
            CompositorLayerKind::Layer0ClientFullscreen
        };
        let layer = Self::make_client_layer(hdr, sid, z, rect, is_desktop || !windowed);
        let _ =
            self.compositor
                .scene_mut()
                .upsert_layer_for_pid(layer, pid, !is_desktop && windowed);
        let pkind = if is_desktop {
            os_svc_compositor::PartitionKind::DesktopBackdrop
        } else {
            os_svc_compositor::PartitionKind::ClientWindow
        };
        let surf_pg = (hdr.surface_bytes >> 12) as u16;
        let _ = self
            .partitions
            .upsert_partition(pkind, pid, slot_idx, rect, surf_pg);
        os_abi::ports::RenderBufferGcPort::record_surface_alloc(
            &mut self.partitions,
            slot_idx,
            surf_pg,
        );
        self.publish_compositor_leases(primary_portal, self.pending_modal.active);
        self.watchdog
            .reset_for_client(os_user_rt::user_monotonic_ticks());
        self.sync_desktop_and_mirror(primary_portal, hdr, MAILBOX_EVENT_CONFIG_SYNC, None);
        true
    }

    fn reap_single_slot(&mut self, slot_idx: u16, pid: u16, generation: u32) -> Option<DirtyRect> {
        if slot_idx < 16 {
            self.mapped_secondary_slots_mask &= !(1u16 << slot_idx);
        }
        let exposed = self.compositor.scene_mut().remove_layers_by_pid(pid);
        let (_, surf_pg) = self.partitions.remove_partitions_by_pid(pid);
        let freed = sys_proc_reap_slot(slot_idx, generation);
        if freed != u64::MAX {
            self.session.record_pages_reclaimed(freed);
            let vspace_pg = (freed as u16).saturating_sub(surf_pg.saturating_add(16));
            os_abi::ports::RenderBufferGcPort::record_surface_reclaim(
                &mut self.partitions,
                slot_idx,
                surf_pg,
                16,
                vspace_pg,
            );
        }
        exposed
    }

    /// Execute any pending post-reply Ring 1 session action (`LaunchConsole`/`LeaveDesktop`/etc.).
    pub(crate) fn execute_pending_session_action(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
    ) {
        match core::mem::take(&mut self.pending_session_action) {
            PendingSessionAction::None => {}
            PendingSessionAction::LaunchConsole => {
                let _ = self.spawn_client_image(portal, hdr, BOOT_IMAGE_ID_CONSOLE, true);
            }
            PendingSessionAction::CloseClient(pid) => {
                if let Some(c) = self.session.find_client_by_pid(pid) {
                    let _ = sys_proc_terminate_slot(c.slot_idx, 0);
                    self.reap_exited_client(portal, hdr, pid);
                }
            }
            PendingSessionAction::LeaveDesktop => {
                if self.session.desktop.active {
                    let (dpid, dslot) = (self.session.desktop.pid, self.session.desktop.slot_idx);
                    let _ = sys_proc_terminate_slot(dslot, 0);
                    self.reap_exited_client(portal, hdr, dpid);
                }
            }
            PendingSessionAction::EnterDesktop => {
                if let Some(c) = self.session.first_active_console() {
                    let _ = sys_proc_terminate_slot(c.slot_idx, 0);
                    let _ = self.reap_single_slot(c.slot_idx, c.pid, c.generation);
                    for slot in &mut self.session.consoles {
                        if slot.pid == c.pid {
                            *slot = os_svc_procmgr::LiveClientSlot::EMPTY;
                        }
                    }
                    self.session.reaps_total = self.session.reaps_total.saturating_add(1);
                }
                let _ = self.spawn_client_image(portal, hdr, BOOT_IMAGE_ID_DESKTOP, false);
            }
            PendingSessionAction::SyncDesktopConfig => {
                self.sync_desktop_and_mirror(portal, hdr, MAILBOX_EVENT_CONFIG_SYNC, None);
            }
        }
    }

    /// Handle Ring 0 `KernelUpcallKind::GlobalHotkey` (`Win+X` quick menu / `Alt+Tab` focus cycle).
    pub(crate) fn handle_global_hotkey(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        hotkey_id: u32,
    ) {
        if !self.session.desktop_alive() {
            return;
        }
        match hotkey_id {
            HOTKEY_ID_QUICK_MENU => {
                self.session.quick_menu_open = !self.session.quick_menu_open;
                if self.session.quick_menu_open {
                    let _ = sys_proc_set_focus(u64::from(self.session.desktop.slot_idx));
                    self.session.focused_pid = self.session.desktop.pid;
                } else if let Some(c) = self.session.first_active_console() {
                    let _ = sys_proc_set_focus(u64::from(c.slot_idx));
                    self.session.focused_pid = c.pid;
                }
                self.watchdog
                    .reset_for_client(os_user_rt::user_monotonic_ticks());
                self.sync_desktop_and_mirror(
                    portal,
                    hdr,
                    MAILBOX_EVENT_TOGGLE_QUICK_MENU | MAILBOX_EVENT_FOCUS_CHANGED,
                    None,
                );
            }
            HOTKEY_ID_FOCUS_CYCLE => {
                let next_pid = sys_proc_set_focus(u64::MAX);
                if next_pid != 0 && next_pid != u64::MAX {
                    self.session.focused_pid = next_pid as u16;
                    self.watchdog
                        .reset_for_client(os_user_rt::user_monotonic_ticks());
                    self.sync_desktop_and_mirror(portal, hdr, MAILBOX_EVENT_FOCUS_CHANGED, None);
                }
            }
            _ => {}
        }
    }

    /// Authoritative full GC when any Ring 2 process exits or faults.
    #[inline(never)]
    pub(crate) fn reap_exited_client(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
        exited_pid: u16,
    ) {
        self.release_t2_modal_layer(portal, hdr);
        self.watchdog
            .reset_for_client(os_user_rt::user_monotonic_ticks());
        match self.session.on_client_exited(exited_pid) {
            SessionExitDirective::Noop | SessionExitDirective::SelfcheckComplete { .. } => {}
            SessionExitDirective::ReapConsoleKeepDesktop {
                slot_idx,
                pid,
                generation,
                desktop_slot,
                ..
            } => {
                self.sync_session_mirror(portal);
                let exposed = self.reap_single_slot(slot_idx, pid, generation);
                self.publish_compositor_leases(portal, false);
                let _ = sys_proc_set_focus(u64::from(desktop_slot));
                self.sync_desktop_and_mirror(
                    portal,
                    hdr,
                    MAILBOX_EVENT_EXPOSE_DAMAGE
                        | MAILBOX_EVENT_CONFIG_SYNC
                        | MAILBOX_EVENT_FOCUS_CHANGED,
                    exposed,
                );
            }
            SessionExitDirective::CascadeDesktopToSystemConsole {
                desktop_slot,
                desktop_pid,
                desktop_gen,
                child_slots,
                child_count,
            } => {
                for &(cs, cp, cg) in child_slots.iter().take(usize::from(child_count)) {
                    let _ = sys_proc_terminate_slot(cs, 0);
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

    #[inline(never)]
    fn respawn_system_console(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: ConsoleShmPortalHeader,
    ) {
        self.publish_compositor_leases(portal, false);
        let _ = self.spawn_client_image(portal, hdr, BOOT_IMAGE_ID_CONSOLE, false);
    }
}
